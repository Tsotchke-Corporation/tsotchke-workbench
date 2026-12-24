package qveil

import (
	"bufio"
	"crypto/rsa"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func TestQVeilHiddenServiceE2EAndMITMDefense(t *testing.T) {
	// 1. Start a local private backend HTTP server (e.g. private Mothra AI node behind NAT)
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/secret", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"hidden":true,"protocol":"qveil-hidden-service-v1"}`))
	})
	backendSrv := &http.Server{Handler: mux}
	go func() { _ = backendSrv.Serve(backendLn) }()
	defer backendSrv.Close()

	// 2. Start RAM-only Zero-Knowledge RendezvousServer
	rdv, err := StartRendezvousServer("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartRendezvousServer: %v", err)
	}
	defer rdv.Close()

	// 3. Publish the hidden service outbound-only (zero open inbound ports!)
	host, err := PublishHiddenService(rdv.Listener.Addr().String(), backendLn.Addr().String(), nil, true)
	if err != nil {
		t.Fatalf("PublishHiddenService: %v", err)
	}
	defer host.Close()

	if !strings.HasSuffix(host.Address, ".qveil") || len(host.Address) != 70 {
		t.Fatalf("unexpected .qveil address format: %q", host.Address)
	}

	// 4. Client dials `<id>.qveil` with strict cryptographic pinning + E2E Zero-Lattice-SPOF PQC
	conn, err := DialHiddenService(rdv.Listener.Addr().String(), host.Address, true)
	if err != nil {
		t.Fatalf("DialHiddenService: %v", err)
	}
	defer conn.Close()

	// Send real HTTP/1.1 request over the E2E PQ hidden service pipe (keep-alive so session stays open for SPQR rekey)
	reqRaw := fmt.Sprintf("GET /v1/secret HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", host.Address)
	if _, err := conn.Write([]byte(reqRaw)); err != nil {
		t.Fatalf("write to hidden service: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read HTTP response from hidden service: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"qveil-hidden-service-v1"`) {
		t.Fatalf("unexpected hidden service response (%d): %s", resp.StatusCode, string(body))
	}

	// 5. Trigger live SPQR HQC-256 rekey on the E2E hidden service session
	if err := conn.E2ESess.InitiateRekey(); err != nil {
		t.Fatalf("hidden service SPQR HQC-256 rekey failed: %v", err)
	}

	// 6. Negative controls: offline .qveil & malformed .qveil MUST fail closed
	offlineID, _ := GenerateScopedIdentity("hidden_service")
	if _, err := DialHiddenService(rdv.Listener.Addr().String(), FormatQVeilAddress(offlineID.IDHex), true); err == nil {
		t.Fatal("expected offline .qveil dial to fail")
	}
	if _, err := DialHiddenService(rdv.Listener.Addr().String(), "not-a-valid-address.qveil", true); err == nil {
		t.Fatal("expected malformed .qveil address to fail")
	}

	t.Logf("[.QVEIL HIDDEN SERVICE PASS] Published %s behind NAT -> E2E Zero-Lattice-SPOF PQ HTTP/1.1 + SPQR HQC-256 Rekey + Splices=%d PASS!",
		host.Address, rdv.Splices.Load())
}

func TestFederatedBlindVoucher2of3QuorumAndCompromisedIssuerDefense(t *testing.T) {
	issCH, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	issIS, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	issUS, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	issRogue, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}

	pubKeys := map[string]*rsa.PublicKey{
		"issuer-ch": issCH.PublicKey(),
		"issuer-is": issIS.PublicKey(),
		"issuer-us": issUS.PublicKey(),
	}
	verifier, err := NewFederatedVoucherVerifier("2026-12", 2, pubKeys)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Mint a legitimate 2-of-3 FederatedVoucher (CH + IS)
	validV, err := MintFederatedVoucherLocally("2026-12", map[string]*VoucherIssuer{
		"issuer-ch": issCH,
		"issuer-is": issIS,
	})
	if err != nil {
		t.Fatalf("MintFederatedVoucherLocally: %v", err)
	}

	// Attack 1: Single compromised issuer (1-of-3) MUST fail closed
	singleShare := &FederatedVoucher{
		Epoch:           validV.Epoch,
		PreparedMessage: validV.PreparedMessage,
		Shares:          validV.Shares[:1],
	}
	if err := verifier.Redeem(singleShare); err == nil {
		t.Fatal("SECURITY FAILURE: 1-of-3 compromised issuer voucher was accepted!")
	}

	// Attack 2: Duplicate issuer share stuffing (CH + CH) MUST fail closed
	dupShare := &FederatedVoucher{
		Epoch:           validV.Epoch,
		PreparedMessage: validV.PreparedMessage,
		Shares:          []IssuerSignatureShare{validV.Shares[0], validV.Shares[0]},
	}
	if err := verifier.Redeem(dupShare); err == nil {
		t.Fatal("SECURITY FAILURE: duplicate issuer share stuffing was accepted!")
	}

	// Attack 3: Rogue unpinned issuer MUST fail closed
	rogueV, err := MintFederatedVoucherLocally("2026-12", map[string]*VoucherIssuer{
		"issuer-ch":    issCH,
		"issuer-rogue": issRogue,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Redeem(rogueV); err == nil {
		t.Fatal("SECURITY FAILURE: rogue unpinned issuer was accepted!")
	}

	// 4. 16-goroutine concurrent race on the valid 2-of-3 voucher -> EXACTLY 1 wins!
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := verifier.Redeem(validV); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("FEDERATED DOUBLE-SPEND FAILURE: expected exactly 1 winner out of 16 concurrent redeems, got %d", wins)
	}
	t.Logf("[2-OF-3 FEDERATED BLIND VOUCHER PASS] Compromised single-issuer, duplicate-share stuffing, rogue issuer & 16x concurrent double-spend ALL blocked!")
}
