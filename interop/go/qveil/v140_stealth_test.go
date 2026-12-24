package qveil

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestV140_RealityGuardTransparentUpstreamProxyAndAuthenticatedTunnel(t *testing.T) {
	// 1. Real local HTTPS decoy upstream server (simulates cloudflare.com:443 / apple.com:443)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "GENUINE-UPSTREAM-ORIGIN-RESPONSE")
	}))
	defer upstream.Close()
	upstreamAddr := strings.TrimPrefix(upstream.URL, "https://")

	// 2. Start Q-Veil Exit + REALITY Guard pointing unauthenticated probes to upstream
	exitSrv, err := StartExit("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer exitSrv.Close()

	secret := []byte("v140-reality-test-bridge-secret-32b!")
	guardSrv, err := StartRealityGuard(RealityGuardConfig{
		ListenAddr:            "127.0.0.1:0",
		BridgeSecret:          secret,
		ServerName:            "cloudflare.com",
		UpstreamAddr:          upstreamAddr,
		PadCells:              true,
		AllowLoopbackUpstream: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer guardSrv.Close()

	// 3. Active prober (standard HTTPS client without REALITY token) hits Guard -> transparently proxied to upstream!
	proberClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 5 * time.Second,
	}
	resp, err := proberClient.Get("https://" + guardSrv.Listener.Addr().String() + "/")
	if err != nil {
		t.Fatalf("active probe failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "GENUINE-UPSTREAM-ORIGIN-RESPONSE" {
		t.Fatalf("expected transparent upstream response, got %d %q", resp.StatusCode, string(body))
	}
	if guardSrv.UpstreamProxied.Load() != 1 || guardSrv.StealthUpgrades.Load() != 0 {
		t.Fatalf("expected UpstreamProxied=1 StealthUpgrades=0, got %d / %d", guardSrv.UpstreamProxied.Load(), guardSrv.StealthUpgrades.Load())
	}

	// 4. Authenticated Q-Veil client dials EXACT SAME Guard port using uTLS Chrome + masked legacy_session_id
	outer, inner, err := DialRealityStealth(
		guardSrv.Listener.Addr().String(),
		"cloudflare.com",
		exitSrv.Listener.Addr().String(),
		secret,
		FingerprintChrome,
		nil,
		true,
	)
	if err != nil {
		t.Fatalf("DialRealityStealth failed: %v", err)
	}
	defer inner.Close()
	defer outer.Close()

	if guardSrv.StealthUpgrades.Load() != 1 {
		t.Fatalf("expected StealthUpgrades=1, got %d", guardSrv.StealthUpgrades.Load())
	}

	// 5. Verify replay defense on MakeRealitySessionID / claimReplayToken
	var rand32 [32]byte
	rand32[0] = 0x42
	tok, err := MakeRealitySessionID(secret, rand32[:], time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyRealitySessionID(secret, rand32[:], tok, time.Now()) {
		t.Fatal("expected valid REALITY session ID to verify")
	}
	if !guardSrv.claimReplayToken(tok) {
		t.Fatal("first claim should succeed")
	}
	if guardSrv.claimReplayToken(tok) {
		t.Fatal("replayed REALITY session ID must be rejected")
	}
}

func TestV140_VoucherGatedBridgeDistributionAntiScraping(t *testing.T) {
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("dir_authority")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, &mockPaidReceiptVerifier{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// Create 10 unlisted Stealth/REALITY bridges
	bridges := make([]StealthBridgeDescriptor, 10)
	for i := 0; i < 10; i++ {
		id, _ := GenerateScopedIdentity("guard_reality")
		bridges[i] = StealthBridgeDescriptor{
			RelayDescriptor: RelayDescriptor{
				Role:         "guard",
				Addr:         "198.51.100." + string(rune('1'+i)) + ":443",
				Jurisdiction: "CH",
				ASN:          uint32(20000 + i),
				Identity:     id.Public(),
			},
			SNI:             "cloudflare.com",
			RealityUpstream: "cloudflare.com:443",
		}
	}
	dist, err := NewBridgeDistributor(bridges, 2, []byte("distributor-master-hmac-secret-32b!"))
	if err != nil {
		t.Fatal(err)
	}
	srv.BridgeDistributor = dist
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Unauthenticated / forged voucher must fail 401
	badReq, _ := json.Marshal(AccessVoucher{Epoch: "2026-12", PreparedMessage: []byte("fake"), Signature: []byte("bad")})
	rBad, err := http.Post(ts.URL+"/v1/bridges/claim", "application/json", bytes.NewReader(badReq))
	if err != nil {
		t.Fatal(err)
	}
	rBad.Body.Close()
	if rBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for forged voucher, got %d", rBad.StatusCode)
	}

	// 2. Mint a real RFC 9474 blind voucher and claim bridges twice -> must return EXACT SAME 2 bridges
	blindedMsg, pending, err := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	blindSig, err := issuer.BlindSign(blindedMsg)
	if err != nil {
		t.Fatal(err)
	}
	voucher, err := pending.Finalize(blindSig)
	if err != nil {
		t.Fatal(err)
	}
	vRaw, _ := json.Marshal(voucher)

	claimOnce := func() []StealthBridgeDescriptor {
		r, err := http.Post(ts.URL+"/v1/bridges/claim", "application/json", bytes.NewReader(vRaw))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(r.Body)
			t.Fatalf("expected 200 on bridge claim, got %d: %s", r.StatusCode, string(b))
		}
		if r.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("unexpected CORS header on /v1/bridges/claim: %q", r.Header.Get("Access-Control-Allow-Origin"))
		}
		var out struct {
			Bridges []StealthBridgeDescriptor `json:"bridges"`
		}
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out.Bridges
	}

	b1 := claimOnce()
	b2 := claimOnce()
	if len(b1) != 2 || len(b2) != 2 {
		t.Fatalf("expected 2 partitioned bridges, got %d / %d", len(b1), len(b2))
	}
	if b1[0].Addr != b2[0].Addr || b1[1].Addr != b2[1].Addr {
		t.Fatalf("repeated claim with same voucher returned different bridges (enumeration leak!): %v vs %v", b1, b2)
	}

	// 3. Voucher must NOT be spent by bridge claiming — it must still redeem for a VPN tunnel!
	if err := srv.VoucherVerifier.Redeem(voucher); err != nil {
		t.Fatalf("voucher was unexpectedly consumed by bridge claim: %v", err)
	}
}

func TestV140_ThresholdDirectoryQuorumAndCompromisedIssuerDefense(t *testing.T) {
	a1, _ := GenerateScopedIdentity("dir_authority")
	a2, _ := GenerateScopedIdentity("dir_authority")
	a3, _ := GenerateScopedIdentity("dir_authority")
	evil, _ := GenerateScopedIdentity("dir_authority")
	issuer, _ := NewVoucherIssuer("2026-12", 2048)
	rsaDER, _ := EncodeRSAPublicKeyDER(issuer.PublicKey())

	now := time.Now().UTC()
	payload := DirectoryPayload{
		Version:         "QVEIL-DIR-V1",
		Epoch:           "2026-12",
		IssuedAtUnix:    now.Unix(),
		ExpiresAtUnix:   now.Add(time.Hour).Unix(),
		IssuerRSAPubDER: rsaDER,
	}

	pinned := []string{a1.IDHex, a2.IDHex, a3.IDHex}

	// 1. Valid 2-of-3 quorum (a1 + a2) -> PASS
	tsd, err := SignThresholdDirectory(payload, []*ScopedIdentity{a1, a2}, 2)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := VerifyThresholdDirectory(tsd, pinned, 2, now)
	if err != nil || pk == nil {
		t.Fatalf("expected valid 2-of-3 threshold directory to pass: err=%v", err)
	}

	// 2. Compromised single authority (a1 duplicated twice) -> FAIL-CLOSED
	dup := &ThresholdSignedDirectory{
		Version:    tsd.Version,
		Threshold:  2,
		Payload:    payload,
		Signatures: []AuthoritySignature{tsd.Signatures[0], tsd.Signatures[0]},
	}
	if _, err := VerifyThresholdDirectory(dup, pinned, 2, now); err == nil {
		t.Fatal("expected duplicate single-authority signatures to fail quorum")
	}

	// 3. Compromised single authority + unpinned evil authority (even with forged IDHex) -> FAIL-CLOSED
	raw, _ := json.Marshal(payload)
	forgedEvilPub := evil.Public()
	forgedEvilPub.IDHex = a2.IDHex // Attempt IDHex impersonation!
	compromised := &ThresholdSignedDirectory{
		Version:   tsd.Version,
		Threshold: 2,
		Payload:   payload,
		Signatures: []AuthoritySignature{
			tsd.Signatures[0],
			{Authority: forgedEvilPub, Sigs: evil.DualSign(raw)},
		},
	}
	if _, err := VerifyThresholdDirectory(compromised, pinned, 2, now); err == nil {
		t.Fatal("expected forged IDHex + compromised single authority to fail quorum")
	}

	// 4. Serve over HTTP GET /v1/directory/threshold on IssuerHTTPServer
	srv, err := NewIssuerHTTPServer(issuer, a1, nil, &mockPaidReceiptVerifier{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv.AttachThresholdDirectory(tsd)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/v1/directory/threshold")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /v1/directory/threshold, got %d", resp.StatusCode)
	}
	var fetched ThresholdSignedDirectory
	if err := json.NewDecoder(resp.Body).Decode(&fetched); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyThresholdDirectory(&fetched, pinned, 2, now); err != nil {
		t.Fatalf("fetched threshold directory failed verification: %v", err)
	}
}
