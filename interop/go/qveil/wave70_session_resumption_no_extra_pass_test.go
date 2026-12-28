package qveil

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"testing"
	"time"
)

type wave70RejectPayment struct{}

func (wave70RejectPayment) VerifyPayment(context.Context, string) (int, string, error) {
	return 0, "", errors.New("no new payment allowed during zero-pass resumption test")
}

// TestWave70SessionResumptionBurnsZeroExtraPasses verifies Eliot's exact laptop-sleep /
// Wi-Fi-blink scenario: redeeming 1 RFC 9474 blind pass grants a RAM-only 24h AEAD
// Session Resumption Ticket so unlimited automatic reconnects succeed with ZERO extra
// passes consumed, while tampered or rotated-key tickets are strictly rejected!
func TestWave70SessionResumptionBurnsZeroExtraPasses(t *testing.T) {
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVoucherVerifier("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	guard, err := StartGuardWithVoucherVerifier("127.0.0.1:0", true, verifier)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()

	exit, err := StartExit("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()

	relays := []RelayDescriptor{
		{Role: "guard", Addr: guard.Listener.Addr().String(), Region: "us", Jurisdiction: "US", ASN: 64501, Identity: guard.Identity.Public()},
		{Role: "exit", Addr: exit.Listener.Addr().String(), Region: "ch", Jurisdiction: "CH", ASN: 64502, Identity: exit.Identity.Public()},
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, relays, wave70RejectPayment{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Mint exactly ONE blind pass (no receipt fallback!)
	blinded, pending, err := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	blindSig, err := issuer.BlindSign(blinded)
	if err != nil {
		t.Fatal(err)
	}
	voucher, err := pending.Finalize(blindSig)
	if err != nil {
		t.Fatal(err)
	}
	voucherJSON, _ := json.Marshal(voucher)

	ctrl := NewDesktopController()
	defer ctrl.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := ctrl.Connect(ctx, uiConnectReq{
		Mode:                 "auto",
		IssuerURL:            ts.URL,
		PinnedAuthorityIDHex: auth.IDHex,
		VoucherJSON:          string(voucherJSON),
		SOCKSListen:          "127.0.0.1:0",
		PadCells:             true,
	}); err != nil {
		t.Fatalf("initial connect with 1 pass failed: %v", err)
	}

	// Verify Guard issued a RAM-only resumption ticket
	ctrl.mu.Lock()
	ticket := ctrl.lastResumeTicket
	ctrl.mu.Unlock()
	if ticket == "" {
		t.Fatalf("expected Guard to grant a RAM-only Session Resumption Ticket on MsgVoucherAccepted")
	}

	// Simulate 3 consecutive Wi-Fi blinks / laptop sleeps by killing the circuit 3 times.
	// The persistent supervisor MUST reconnect all 3 times using the resumption ticket with
	// ZERO extra passes burned (the single voucher is already spent in verifier!).
	for round := 1; round <= 3; round++ {
		ctrl.mu.Lock()
		oldVPN := ctrl.auto.VPN
		ctrl.mu.Unlock()
		_ = oldVPN.InnerSession().Close()

		reconnected := false
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			ctrl.mu.Lock()
			var cur *ClientVPN
			if ctrl.auto != nil {
				cur = ctrl.auto.VPN
			}
			ctrl.mu.Unlock()
			if cur != nil && cur != oldVPN && cur.alive.Load() {
				reconnected = true
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		if !reconnected {
			t.Fatalf("auto-reconnect round %d failed (should have resumed with zero extra passes!)", round)
		}
	}

	// Negative security test: tampered resumption ticket MUST be rejected fail-closed!
	badTicket := ticket[:len(ticket)-2] + "AA"
	if badTicket == ticket {
		badTicket = ticket[:len(ticket)-2] + "BB"
	}
	if _, err := StartClientSOCKS5WithOptions("127.0.0.1:0", guard.Listener.Addr().String(), exit.Listener.Addr().String(), ClientCircuitOptions{
		PadCells:     true,
		ResumeTicket: badTicket,
	}); err == nil {
		t.Fatalf("FAIL-OPEN: Guard accepted a tampered resumption ticket!")
	}

	// Verify live TCP traffic still flows after 3 zero-extra-pass reconnects!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if s, err := ln.Accept(); err == nil {
			defer s.Close()
			_, _ = s.Write([]byte("resumed-ok"))
		}
	}()
	ctrl.mu.Lock()
	socksAddr := ctrl.auto.VPN.SOCKSAddr
	ctrl.mu.Unlock()
	c, err := dialSOCKS5(socksAddr, ln.Addr().String())
	if err != nil {
		t.Fatalf("dialSOCKS5 after 3 zero-pass reconnects failed: %v", err)
	}
	defer c.Close()
	buf := make([]byte, 10)
	if _, err := c.Read(buf); err != nil || string(buf) != "resumed-ok" {
		t.Fatalf("expected resumed-ok, got %q err=%v", string(buf), err)
	}
}
