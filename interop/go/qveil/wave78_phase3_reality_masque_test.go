package qveil

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type wave78Pay struct{}

func (wave78Pay) VerifyPayment(_ context.Context, r string) (int, string, error) { return 1, r, nil }

// TestWave78Phase3AutoRealityFallbackActiveProbeAndMasque verifies under -race:
//  1. Unblockable AutoConnect fallback: when UDP QUIC is blocked (127.0.0.1:1), AutoConnect
//     automatically connects via Chrome uTLS 1.3 REALITY with strict Guard+Exit IDHex pinning
//     and proxies real HTTP traffic.
//  2. Active-prober defense: an unauthenticated TLS prober hitting the REALITY Guard is
//     transparently spliced to the decoy HTTPS origin (zero Q-Veil fingerprint!).
//  3. RFC 9484 MASQUE CONNECT-IP ADDRESS_ASSIGN capsules + ContextID=0 IP datagram codec.
func TestWave78Phase3AutoRealityFallbackActiveProbeAndMasque(t *testing.T) {
	// 1. Decoy HTTPS upstream server (what active probers like GFW/TSPU/Censys see!)
	decoy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("REAL-ORIGIN-DECOY-OK"))
	}))
	defer decoy.Close()
	decoyAddr := decoy.Listener.Addr().String()

	secret := "qveil-phase3-reality-bridge-secret-32b"
	rg, err := StartRealityGuard(RealityGuardConfig{
		ListenAddr:            "127.0.0.1:0",
		BridgeSecret:          []byte(secret),
		ServerName:            "vpn.tsotchke.net",
		UpstreamAddr:          decoyAddr,
		PadCells:              true,
		AllowLoopbackUpstream: true,
	})
	if err != nil {
		t.Fatalf("StartRealityGuard: %v", err)
	}
	defer rg.Close()

	// 2. Verify active-prober resistance: unauthenticated TLS client receives decoy origin response!
	probeClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := probeClient.Get("https://" + rg.Listener.Addr().String() + "/")
	if err != nil {
		t.Fatalf("active probe against REALITY guard failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "REAL-ORIGIN-DECOY-OK" {
		t.Fatalf("active prober did not receive genuine decoy response: got %q", string(body))
	}

	// 3. Verify AutoConnect automatic UDP-blocked -> Chrome uTLS 1.3 REALITY fallback!
	exitSrv, err := StartExit("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, true)
	if err != nil {
		t.Fatalf("StartExit: %v", err)
	}
	defer exitSrv.Close()

	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	relays := []RelayDescriptor{
		{
			Role:          "guard",
			Addr:          "127.0.0.1:1", // Plain TCP also blocked -> ONLY REALITY works!
			QuicAddr:      "127.0.0.1:1", // UDP QUIC blocked!
			RealityAddr:   rg.Listener.Addr().String(),
			RealitySNI:    "vpn.tsotchke.net",
			RealitySecret: secret,
			Region:        "us-central",
			Jurisdiction:  "US",
			ASN:           64520,
			Identity:      rg.Identity.Public(),
		},
		{
			Role:         "exit",
			Addr:         exitSrv.Listener.Addr().String(),
			QuicAddr:     "127.0.0.1:1", // UDP QUIC blocked!
			Region:       "ch-zurich",
			Jurisdiction: "CH",
			ASN:          64521,
			Identity:     exitSrv.Identity.Public(),
		},
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, relays, wave78Pay{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dirTS := httptest.NewServer(srv.Handler())
	defer dirTS.Close()

	ac, err := AutoConnect(context.Background(), AutoConnectConfig{
		IssuerURL:            dirTS.URL,
		PinnedAuthorityIDHex: auth.IDHex,
		SOCKSListen:          "127.0.0.1:0",
		PadCells:             true,
	})
	if err != nil {
		t.Fatalf("AutoConnect failed to fall back from blocked UDP to REALITY TLS 1.3: %v", err)
	}
	defer ac.Close()

	// Verify real HTTP traffic flows through the REALITY-fallback circuit!
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("QVEIL-REALITY-E2E-OK"))
	}))
	defer target.Close()

	c, err := dialSOCKS5(ac.VPN.SOCKSAddr, target.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dialSOCKS5 over REALITY fallback: %v", err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"))
	got, _ := io.ReadAll(c)
	if !bytes.Contains(got, []byte("QVEIL-REALITY-E2E-OK")) {
		t.Fatalf("expected proxied HTTP body over REALITY fallback, got %q", string(got))
	}

	// 4. Verify RFC 9484 MASQUE CONNECT-IP capsule & datagram codec
	capBytes, err := EncodeMasqueAddressAssignCapsule([]MasqueAssignedAddress{
		{RequestID: 1, IP: net.ParseIP("10.77.0.2"), PrefixLen: 32},
		{RequestID: 2, IP: net.ParseIP("fd77::2"), PrefixLen: 128},
	})
	if err != nil {
		t.Fatalf("EncodeMasqueAddressAssignCapsule: %v", err)
	}
	ct, val, n, err := DecodeMasqueCapsule(capBytes)
	if err != nil || ct != MasqueCapsuleAddressAssign || n != len(capBytes) {
		t.Fatalf("DecodeMasqueCapsule failed: ct=%d n=%d err=%v", ct, n, err)
	}
	addrs, err := DecodeMasqueAddressAssignBody(val)
	if err != nil || len(addrs) != 2 || addrs[0].IP.String() != "10.77.0.2" || addrs[1].IP.String() != "fd77::2" {
		t.Fatalf("DecodeMasqueAddressAssignBody mismatch: %+v err=%v", addrs, err)
	}

	rawIP := []byte{0x45, 0, 0, 20, 0, 1, 0, 0, 64, 17, 0, 0, 10, 77, 0, 2, 1, 1, 1, 1}
	dg := EncodeMasqueIPDatagram(7, rawIP)
	qsid, gotIP, err := DecodeMasqueIPDatagram(dg)
	if err != nil || qsid != 7 || !bytes.Equal(gotIP, rawIP) {
		t.Fatalf("MASQUE IP datagram round-trip mismatch: qsid=%d err=%v", qsid, err)
	}
}
