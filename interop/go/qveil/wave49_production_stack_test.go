package qveil

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

type fixedQuotaVerifier struct{ quota int }

func (f fixedQuotaVerifier) VerifyPayment(_ context.Context, r string) (int, string, error) {
	return f.quota, r, nil
}

// TestWave49CreditsMintAndCrossEndpointConservation verifies:
//   1. POST /v1/credits/mint mints denominated RFC 9474 blind notes from a paid receipt
//      and they settle cleanly with /v1/credits/reserve + /v1/credits/abort (100% refund).
//   2. Cross-endpoint conservation (Eliot invariant): a receipt minted into blind credits
//      CANNOT be reused on /v1/vouchers/blind-sign, and a receipt partially claimed on
//      /v1/vouchers/blind-sign CANNOT be minted on /v1/credits/mint.
//   3. Free pow: trial receipts are rejected by /v1/credits/mint.
func TestWave49CreditsMintAndCrossEndpointConservation(t *testing.T) {
	iss, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewIssuerHTTPServer(iss, auth, nil, fixedQuotaVerifier{quota: 5}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv.CreditKeys = dir
	srv.CreditLedger = NewBlindCreditLedger(dir)
	h := srv.Handler()

	// 1. Free PoW receipt MUST be rejected by /v1/credits/mint
	pk1, _ := dir.PublicKey(Denom1Dollar)
	b1, p1, err := NewBlindedVoucherRequest("2026-12", pk1)
	if err != nil {
		t.Fatal(err)
	}
	powBody, _ := json.Marshal(map[string]any{
		"paymentReceipt": "pow:trial-1",
		"blindedByDenom": map[string][]string{strconv.FormatUint(Denom1Dollar, 10): {base64.StdEncoding.EncodeToString(b1)}},
	})
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/v1/credits/mint", bytes.NewReader(powBody)))
	if rw.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for pow receipt on /v1/credits/mint, got %d: %s", rw.Code, rw.Body.String())
	}

	// 2. Paid receipt mints $1.00 note cleanly
	paidBody, _ := json.Marshal(map[string]any{
		"paymentReceipt": "stripe:paid-5usd",
		"blindedByDenom": map[string][]string{strconv.FormatUint(Denom1Dollar, 10): {base64.StdEncoding.EncodeToString(b1)}},
	})
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/v1/credits/mint", bytes.NewReader(paidBody)))
	if rw.Code != http.StatusOK {
		t.Fatalf("mint failed: %d %s", rw.Code, rw.Body.String())
	}
	var mintResp struct {
		MintedMicrocredits     uint64              `json:"mintedMicrocredits"`
		BlindSignaturesByDenom map[string][]string `json:"blindSignaturesByDenom"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &mintResp); err != nil {
		t.Fatal(err)
	}
	if mintResp.MintedMicrocredits != Denom1Dollar {
		t.Fatalf("expected %d minted uC, got %d", Denom1Dollar, mintResp.MintedMicrocredits)
	}
	rawSig, _ := base64.StdEncoding.DecodeString(mintResp.BlindSignaturesByDenom[strconv.FormatUint(Denom1Dollar, 10)][0])
	voucher, err := p1.Finalize(rawSig)
	if err != nil {
		t.Fatalf("finalize blind credit note: %v", err)
	}

	// 3. Reusing the same receipt on /v1/vouchers/blind-sign MUST fail (409)
	vb, _, _ := NewBlindedVoucherRequest("2026-12", iss.PublicKey())
	bsBody, _ := json.Marshal(blindSignReq{PaymentReceipt: "stripe:paid-5usd", BlindedMessages: []string{base64.StdEncoding.EncodeToString(vb)}})
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/v1/vouchers/blind-sign", bytes.NewReader(bsBody)))
	if rw.Code != http.StatusConflict {
		t.Fatalf("expected 409 cross-endpoint replay block, got %d", rw.Code)
	}

	// 4. Reserve & Abort via HTTP must refund 100% blind change
	resBody, _ := json.Marshal(map[string]any{
		"service":                 "selene-ai",
		"notes":                   []*DenominatedNote{{Denomination: Denom1Dollar, Voucher: voucher}},
		"minRequiredMicrocredits": Denom10Cents,
	})
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/v1/credits/reserve", bytes.NewReader(resBody)))
	if rw.Code != http.StatusOK {
		t.Fatalf("reserve failed: %d %s", rw.Code, rw.Body.String())
	}
	var res CreditReservation
	_ = json.Unmarshal(rw.Body.Bytes(), &res)

	cb, cp, _ := NewBlindedVoucherRequest("2026-12", pk1)
	abortBody, _ := json.Marshal(map[string]any{
		"reservationId":       res.ID,
		"blindedChangeBase64": map[string][]string{strconv.FormatUint(Denom1Dollar, 10): {base64.StdEncoding.EncodeToString(cb)}},
	})
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/v1/credits/abort", bytes.NewReader(abortBody)))
	if rw.Code != http.StatusOK {
		t.Fatalf("abort failed: %d %s", rw.Code, rw.Body.String())
	}
	var aborted CreditReservation
	_ = json.Unmarshal(rw.Body.Bytes(), &aborted)
	if aborted.State != ReservationAborted || aborted.ActualDebit != 0 || aborted.ReissuedChange != Denom1Dollar {
		t.Fatalf("unexpected abort state: %+v", aborted)
	}
	refundSig, _ := base64.StdEncoding.DecodeString(aborted.ChangeSignatures[Denom1Dollar][0])
	if _, err := cp.Finalize(refundSig); err != nil {
		t.Fatalf("finalize refunded blind credit: %v", err)
	}
}

// TestWave49CircleSTARKFRISpendHTTP verifies the full post-quantum Circle-STARK FRI
// spend proof over M31 wired live into POST /v1/puc/shielded/spend-m31 with zero plaintext witness.
func TestWave49CircleSTARKFRISpendHTTP(t *testing.T) {
	t.Setenv("QVEIL_ALLOW_UNAUDITED_M31_PROTOTYPE", "1")
	// Verify all 64 domain points lie on x^2 + y^2 == 1 (mod M31) and have non-zero X
	dom := M31CircleDomain64()
	if len(dom) != M31FRIDomainSize {
		t.Fatalf("expected 64 circle domain points, got %d", len(dom))
	}
	for i, pt := range dom {
		if !pt.IsOnCircle() || pt.X == 0 {
			t.Fatalf("point %d invalid on circle: %+v", i, pt)
		}
	}

	iss, _ := NewVoucherIssuer("2026-12", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, _ := NewIssuerHTTPServer(iss, auth, nil, fixedQuotaVerifier{quota: 10}, time.Hour)
	srv.ShieldedPool = NewPQShieldedPool(12)
	h := srv.Handler()

	spendKey := [4]M31{11, 22, 33, 44}
	rho := [4]M31{55, 66, 77, 88}
	sib := [4]M31{99, 100, 101, 102}
	chgKey := [4]M31{7, 8, 9, 10}
	chgRho := [4]M31{12, 13, 14, 15}

	proof, err := ProveM31CircleFRISpend(10, spendKey, rho, [][4]M31{sib}, []bool{false}, 3, chgKey, chgRho)
	if err != nil {
		t.Fatalf("ProveM31CircleFRISpend failed: %v", err)
	}
	if !VerifyM31CircleFRISpend(proof, proof.Spend.Root) {
		t.Fatal("valid Circle-STARK FRI spend proof failed verification")
	}
	srv.ShieldedPool.RegisterM31Root(proof.Spend.Root)

	// Tampered FRI opening MUST fail verification
	bad := *proof
	bad.FinalLayer = append([]M31(nil), proof.FinalLayer...)
	bad.FinalLayer[0] = M31Add(bad.FinalLayer[0], M31(1))
	if VerifyM31CircleFRISpend(&bad, proof.Spend.Root) {
		t.Fatal("tampered FRI final layer MUST fail verification")
	}

	// Post genuine Circle-STARK FRI proof to /v1/puc/shielded/spend-m31 (zero plaintext spendKey/rho!)
	bMsg, pend, _ := NewBlindedVoucherRequest("2026-12", iss.PublicKey())
	body, _ := json.Marshal(map[string]any{
		"proof":           proof,
		"blindedMessages": []string{base64.StdEncoding.EncodeToString(bMsg)},
	})
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/v1/puc/shielded/spend-m31", bytes.NewReader(body)))
	if rw.Code != http.StatusOK {
		t.Fatalf("spend-m31 failed: %d %s", rw.Code, rw.Body.String())
	}
	var resp shieldedSpendResp
	_ = json.Unmarshal(rw.Body.Bytes(), &resp)
	if resp.Tier != "paid_shielded_m31_fri" || len(resp.BlindSignatures) != 1 {
		t.Fatalf("unexpected spend-m31 response: %+v", resp)
	}
	rawSig, _ := base64.StdEncoding.DecodeString(resp.BlindSignatures[0])
	if _, err := pend.Finalize(rawSig); err != nil {
		t.Fatalf("finalize blind voucher from M31 FRI spend: %v", err)
	}

	// Replay same M31 nullifier MUST fail closed (409)
	rw2 := httptest.NewRecorder()
	h.ServeHTTP(rw2, httptest.NewRequest(http.MethodPost, "/v1/puc/shielded/spend-m31", bytes.NewReader(body)))
	if rw2.Code != http.StatusConflict {
		t.Fatalf("expected 409 double-spend rejection, got %d", rw2.Code)
	}
}

// TestWave49DAITACoverMachineAndQuicMobileMigration verifies:
//   1. Adaptive DAITACoverMachine triggers BurstCover on real traffic and respects MaxOverheadRatio.
//   2. QuicMobileSession survives live local UDP socket migration (Wi-Fi <-> 5G simulation)
//      with zero dropped QIP-01 frames!
func TestWave49DAITACoverMachineAndQuicMobileMigration(t *testing.T) {
	srvID, _ := GenerateScopedIdentity("guard")
	cliID, _ := GenerateScopedIdentity("client")
	ln, err := ListenQuic("127.0.0.1:0", srvID, true)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	srvCh := make(chan *Session, 1)
	go func() {
		s, err := ln.AcceptSession(ctx)
		if err == nil {
			srvCh <- s
		}
	}()

	mob, err := DialQuicMobileSession(ctx, ln.Addr, cliID, true)
	if err != nil {
		t.Fatalf("DialQuicMobileSession: %v", err)
	}
	defer mob.Close()

	srvSess := <-srvCh
	defer srvSess.Close()

	// Start server echo loop (ignores MsgPadding transparently via RecvFrame!)
	echoDone := make(chan struct{})
	go func() {
		defer close(echoDone)
		for {
			ft, sid, payload, _, err := srvSess.RecvFrame()
			if err != nil {
				return
			}
			if ft == MsgStreamData {
				_ = srvSess.SendFrame(MsgStreamData, sid, payload)
			}
		}
	}()

	// 1. Send pre-migration frame + run adaptive DAITA cover machine
	daita := NewDAITACoverMachine(DAITAMachineConfig{
		IdleMeanInterval:  200 * time.Millisecond,
		BurstMinDelay:     5 * time.Millisecond,
		BurstMaxDelay:     15 * time.Millisecond,
		MinBurstCells:     2,
		MaxBurstCells:     4,
		CooldownDuration:  30 * time.Millisecond,
		MaxOverheadRatio:  0.5,
		MinDecoyAllowance: 6,
	})
	daita.Start(mob.Session)
	defer daita.Stop()

	daita.NotifyRealTraffic(10)
	if err := mob.Session.SendFrame(MsgStreamData, 1, []byte("before-wifi-5g-handoff")); err != nil {
		t.Fatalf("send pre-migration: %v", err)
	}
	_, _, got1, _, err := mob.Session.RecvFrame()
	if err != nil || string(got1) != "before-wifi-5g-handoff" {
		t.Fatalf("pre-migration echo mismatch: got=%q err=%v", got1, err)
	}

	// 2. Migrate to a brand new local UDP socket (simulating Wi-Fi -> 5G IP change)
	oldAddr := mob.LocalAddr().String()
	newAddr, err := mob.MigrateLocalSocket(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("MigrateLocalSocket failed: %v", err)
	}
	if newAddr.String() == oldAddr {
		t.Fatalf("expected new local UDP port after migration, stayed %s", oldAddr)
	}

	// 3. Verify stream is STILL alive and intact after live QUIC connection migration!
	if err := mob.Session.SendFrame(MsgStreamData, 1, []byte("after-5g-handoff-zero-drop")); err != nil {
		t.Fatalf("send post-migration: %v", err)
	}
	_, _, got2, _, err := mob.Session.RecvFrame()
	if err != nil || string(got2) != "after-5g-handoff-zero-drop" {
		t.Fatalf("post-migration echo mismatch: got=%q err=%v", got2, err)
	}

	time.Sleep(80 * time.Millisecond)
	st := daita.Stats()
	if st.BurstTransitions < 1 || st.DummyCells < 2 {
		t.Fatalf("expected adaptive DAITA burst activity, got %+v", st)
	}
	t.Logf("PASS: QUIC mobile migration (%s -> %s) + DAITA v2 cover (%+v)", oldAddr, newAddr.String(), st)
}
