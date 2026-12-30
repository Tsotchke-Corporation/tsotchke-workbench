package qveil

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestWave57CircularComputeToBlindCreditEconomy proves the COMPLETE circular
// Tsotchkeverse economy under -race:
//   1. Independent Browser WebGPU worker registers & executes verified MatMul -> earns $1.00 (1,000,000 uC).
//   2. ComputeMarketplace crashes & restarts from its fsync WAL -> balance persists!
//   3. Worker withdraws $1.00 as a real RFC 9474 blind-credit note via /v1/compute/workers/withdraw-credits.
//   4. Worker spends that exact earned blind-credit note on BlindCreditLedger (Private Selene / VPN)!
//   5. Double-withdrawal fails closed (409) and GET /worker contains real navigator.gpu compute pipeline dispatch.
func TestWave57CircularComputeToBlindCreditEconomy(t *testing.T) {
	dir, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	ledger := NewBlindCreditLedger(dir)
	walPath := filepath.Join(t.TempDir(), "market_payouts.wal")

	srv := NewComputeHTTPServer(NewComputeCoordinator(100.0), ledger)
	srv.CreditKeys = dir
	if err := srv.Market.AttachWAL(walPath); err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Verify /worker serves real WebGPU createComputePipeline dispatch
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/worker", nil))
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "createComputePipeline") {
		t.Fatalf("expected real WebGPU compute pipeline in /worker, got HTTP %d", rw.Code)
	}

	// 2. Worker earns $1.00 via Freivalds-verified 4x4 MatMul
	workerID, err := GenerateScopedIdentity("compute_worker")
	if err != nil {
		t.Fatal(err)
	}
	workerPub := workerID.Public()
	w, err := srv.Market.RegisterWorker(&ComputeWorker{
		Class: ParticipantBrowserWebGPU, Accelerator: "WebGPU", VRAMGB: 8, Identity: &workerPub,
	})
	if err != nil {
		t.Fatal(err)
	}
	const n = 4
	A := make([]float64, n*n)
	B := make([]float64, n*n)
	C := make([]float64, n*n)
	for i := range A {
		A[i] = float64(i + 1)
		B[i] = float64((i % 3) + 1)
	}
	for i := 0; i < n; i++ {
		for k := 0; k < n; k++ {
			for j := 0; j < n; j++ {
				C[i*n+j] += A[i*n+k] * B[k*n+j]
			}
		}
	}
	task, err := srv.Market.EnqueueTask(&MarketplaceTask{
		Kind: TaskFreivaldsMatMul, RewardMicros: Denom1Dollar, MatrixN: n, MatrixA: A, MatrixB: B,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Market.ClaimNextTask(w.WorkerID); err != nil {
		t.Fatal(err)
	}
	sub, err := srv.Market.SubmitAndVerify(VerifiedSubmissionReq{
		WorkerID: w.WorkerID, TaskID: task.TaskID, MatrixC: C,
	})
	if err != nil || !sub.Verified || sub.PayoutMicrocredits != Denom1Dollar {
		t.Fatalf("expected $1.00 verified payout, got %+v err=%v", sub, err)
	}

	// 3. Simulate crash & restart of ComputeMarketplace from fsync WAL
	srv2 := NewComputeHTTPServer(NewComputeCoordinator(100.0), ledger)
	srv2.CreditKeys = dir
	if err := srv2.Market.AttachWAL(walPath); err != nil {
		t.Fatal(err)
	}
	h2 := srv2.Handler()

	// 4. Withdraw earned $1.00 as a real RFC 9474 blind-credit note
	pk1, _ := dir.PublicKey(Denom1Dollar)
	bReq, pend, err := NewBlindedVoucherRequest("2026-12", pk1)
	if err != nil {
		t.Fatal(err)
	}
	wdSig := workerID.DualSign(WorkerWithdrawSignBytes(w.WorkerID, Denom1Dollar, "wave57-nonce-1"))
	wdBody, _ := json.Marshal(map[string]any{
		"workerId":       w.WorkerID,
		"blindedByDenom": map[string][]string{strconv.FormatUint(Denom1Dollar, 10): {base64.StdEncoding.EncodeToString(bReq)}},
		"nonce":          "wave57-nonce-1",
		"sig":            wdSig,
	})
	rec := httptest.NewRecorder()
	h2.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/compute/workers/withdraw-credits", bytes.NewReader(wdBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("withdraw-credits failed after WAL restart: HTTP %d %s", rec.Code, rec.Body.String())
	}
	var wdResp struct {
		WithdrawnMicrocredits  uint64              `json:"withdrawnMicrocredits"`
		RemainingMicrocredits  uint64              `json:"remainingMicrocredits"`
		BlindSignaturesByDenom map[string][]string `json:"blindSignaturesByDenom"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &wdResp)
	if wdResp.WithdrawnMicrocredits != Denom1Dollar || wdResp.RemainingMicrocredits != 0 {
		t.Fatalf("unexpected withdraw resp: %+v", wdResp)
	}
	rawSig, _ := base64.StdEncoding.DecodeString(wdResp.BlindSignaturesByDenom[strconv.FormatUint(Denom1Dollar, 10)][0])
	voucher, err := pend.Finalize(rawSig)
	if err != nil {
		t.Fatalf("finalize earned blind credit note: %v", err)
	}

	// 5. Spend that exact earned blind-credit note on Private Selene / BlindCreditLedger!
	res, err := ledger.Reserve("private_selene_ai", []*DenominatedNote{{Denomination: Denom1Dollar, Voucher: voucher}}, Denom10Cents)
	if err != nil || res.Tendered != Denom1Dollar {
		t.Fatalf("failed to spend compute-earned blind credit on Private Selene: %+v err=%v", res, err)
	}

	// 6. Second withdrawal with a fresh nonce MUST fail closed (409 — balance is now 0)
	wdSig2 := workerID.DualSign(WorkerWithdrawSignBytes(w.WorkerID, Denom1Dollar, "wave57-nonce-2"))
	wdBody2, _ := json.Marshal(map[string]any{
		"workerId":       w.WorkerID,
		"blindedByDenom": map[string][]string{strconv.FormatUint(Denom1Dollar, 10): {base64.StdEncoding.EncodeToString(bReq)}},
		"nonce":          "wave57-nonce-2",
		"sig":            wdSig2,
	})
	rec2 := httptest.NewRecorder()
	h2.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/v1/compute/workers/withdraw-credits", bytes.NewReader(wdBody2)))
	if rec2.Code != http.StatusConflict {
		t.Fatalf("expected 409 on over-withdrawal, got %d", rec2.Code)
	}
}

// TestWave58DesktopMintCreditsFromReceiptEndToEnd verifies the one-click desktop
// POST /api/credits/mint flow: DesktopController fetches /v1/credits/directory,
// blinds $2.00 in standard notes, calls /v1/credits/mint, unblinds, and persists
// directly into DurableBlindCreditWallet!
func TestWave58DesktopMintCreditsFromReceiptEndToEnd(t *testing.T) {
	iss, _ := NewVoucherIssuer("2026-12", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, _ := NewIssuerHTTPServer(iss, auth, nil, fixedQuotaVerifier{quota: 5}, time.Hour)
	dir, _ := NewDenominatedKeyDirectory("2026-12", 2048)
	srv.CreditKeys = dir
	srv.CreditLedger = NewBlindCreditLedger(dir)
	issTS := httptest.NewServer(srv.Handler())
	defer issTS.Close()

	cw, err := OpenDurableBlindCreditWallet(filepath.Join(t.TempDir(), "credits.json"))
	if err != nil {
		t.Fatal(err)
	}
	dc := NewDesktopController()
	defer dc.Close()
	dc.AttachCreditWallet(cw, nil)
	h := dc.Handler()

	body, _ := json.Marshal(map[string]any{
		"issuerUrl":      issTS.URL,
		"paymentReceipt": "stripe:cs_live_test_2usd",
		"microcredits":   2 * Denom1Dollar,
	})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9099/api/credits/mint", bytes.NewReader(body))
	req.Host = "127.0.0.1:9099"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-QVeil-Token", dc.AuthToken())
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK {
		t.Fatalf("desktop /api/credits/mint failed: HTTP %d %s", rw.Code, rw.Body.String())
	}
	if cw.BalanceMicrocredits() != 2*Denom1Dollar {
		t.Fatalf("expected wallet balance %d, got %d", 2*Denom1Dollar, cw.BalanceMicrocredits())
	}
}
