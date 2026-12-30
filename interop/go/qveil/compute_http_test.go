package qveil

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestComputeHTTPServerEndToEndFourPrimitives(t *testing.T) {
	srv := NewComputeHTTPServer(NewComputeCoordinator(50.0), nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. BLOB upload & fetch
	blobResp, err := http.Post(ts.URL+"/v1/compute/blobs", "application/octet-stream", bytes.NewReader([]byte(`{"schema":"selene-v1"}`)))
	if err != nil || blobResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT blob failed: err=%v resp=%v", err, blobResp)
	}
	var blobOut struct {
		BlobHash string `json:"blobHash"`
		Bytes    int    `json:"bytes"`
	}
	_ = json.NewDecoder(blobResp.Body).Decode(&blobOut)
	blobResp.Body.Close()
	if len(blobOut.BlobHash) != 64 {
		t.Fatalf("expected 64-char blobHash, got %q", blobOut.BlobHash)
	}

	// 2. LEASE registration
	leaseEnv, _ := NewWireEnvelope(PrimitiveLease, "job-http-1", "lease-http-1", 1, 0, 1, ComputeLeasePayload{
		Reducer:       ReducerDiLoCoDelta,
		ManifestHash:  blobOut.BlobHash,
		InputBlobHash: blobOut.BlobHash,
		RNGSeed:       7,
		BudgetMicros:  500_000,
	})
	leaseBytes, _ := json.Marshal(leaseEnv)
	lResp, err := http.Post(ts.URL+"/v1/compute/lease", "application/json", bytes.NewReader(leaseBytes))
	if err != nil || lResp.StatusCode != http.StatusOK {
		t.Fatalf("POST lease failed: err=%v resp=%v", err, lResp)
	}
	lResp.Body.Close()

	// 3. Submit heterogeneous RESULTS (JAX TPU + MLX Mac + WARMING cold-joiner)
	for _, p := range []ComputeResultPayload{
		{WorkerID: "jax-tpu-0", Framework: "jax_tpu", BaseGen: 0, Reducer: ReducerDiLoCoDelta, EvidenceType: EvidenceMetered, Weight: 1.0, DeltaValues: []float64{1.0, 3.0}},
		{WorkerID: "mlx-mac-1", Framework: "mlx", BaseGen: 0, Reducer: ReducerDiLoCoDelta, EvidenceType: EvidenceMetered, Weight: 1.0, DeltaValues: []float64{3.0, 5.0}},
		{WorkerID: "spot-warm-2", Framework: "pytorch", BaseGen: 0, Reducer: ReducerDiLoCoDelta, EvidenceType: EvidenceMetered, Weight: 0.0, DeltaValues: []float64{99.0, 99.0}},
	} {
		env, _ := NewWireEnvelope(PrimitiveResult, "job-http-1", "lease-http-1", 1, 0, 1, p)
		raw, _ := json.Marshal(env)
		resp, err := http.Post(ts.URL+"/v1/compute/result", "application/json", bytes.NewReader(raw))
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("POST result failed for %s: err=%v resp=%v", p.WorkerID, err, resp)
		}
		resp.Body.Close()
	}

	// 4. COMMIT generation
	commitReq, _ := json.Marshal(map[string]any{
		"job_id":     "job-http-1",
		"lease_id":   "lease-http-1",
		"generation": 0,
		"reducer":    ReducerDiLoCoDelta,
	})
	cResp, err := http.Post(ts.URL+"/v1/compute/commit", "application/json", bytes.NewReader(commitReq))
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("POST commit failed: err=%v resp=%v", err, cResp)
	}
	var cOut struct {
		Envelope WireEnvelope         `json:"envelope"`
		Commit   ComputeCommitPayload `json:"commit"`
	}
	_ = json.NewDecoder(cResp.Body).Decode(&cOut)
	cResp.Body.Close()

	if err := cOut.Envelope.Validate(); err != nil {
		t.Fatalf("returned commit envelope invalid: %v", err)
	}
	if len(cOut.Commit.AcceptedWorkers) != 2 || len(cOut.Commit.RejectedWorkers) != 1 {
		t.Fatalf("unexpected accepted/rejected: %+v", cOut.Commit)
	}
	if math.Abs(cOut.Commit.ReducedDelta[0]-2.0) > 1e-9 || math.Abs(cOut.Commit.ReducedDelta[1]-4.0) > 1e-9 {
		t.Fatalf("expected [2, 4], got %v", cOut.Commit.ReducedDelta)
	}
}


func TestComputeHTTPServerMeteredBlindCreditsAndChangeReissuance(t *testing.T) {
	keys, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	ledger := NewBlindCreditLedger(keys)
	srv := NewComputeHTTPServer(NewComputeCoordinator(50.0), ledger)
	srv.CreditKeys = keys
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Mint a $1.00 (1,000,000 microcredits) blind note
	pub1, ok := keys.PublicKey(Denom1Dollar)
	if !ok {
		t.Fatal("missing $1 denomination key")
	}
	blinded, pend, err := NewBlindedVoucherRequest("2026-12", pub1)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := keys.Issuers[Denom1Dollar].BlindSign(blinded)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := pend.Finalize(sig)
	if err != nil {
		t.Fatal(err)
	}
	note := &DenominatedNote{Denomination: Denom1Dollar, Voucher: v1}

	// 1. Unpaid metered lease MUST be rejected with 402 Payment Required
	leaseEnv, _ := NewWireEnvelope(PrimitiveLease, "job-metered-1", "lease-m1", 1, 0, 1, ComputeLeasePayload{
		Reducer:      ReducerQuantumShots,
		ManifestHash: ComputePayloadHash([]byte("bell")),
		BudgetMicros: 500_000, // $0.50
	})
	bareLease, _ := json.Marshal(leaseEnv)
	unpaidResp, err := http.Post(ts.URL+"/v1/compute/lease", "application/json", bytes.NewReader(bareLease))
	if err != nil || unpaidResp.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("expected 402 for unpaid metered lease, got err=%v resp=%v", err, unpaidResp)
	}
	unpaidResp.Body.Close()

	// 2. Prepaid lease with $1.00 note succeeds and returns reservationId
	paidLease, _ := json.Marshal(map[string]any{
		"envelope":    leaseEnv,
		"creditNotes": []*DenominatedNote{note},
	})
	paidResp, err := http.Post(ts.URL+"/v1/compute/lease", "application/json", bytes.NewReader(paidLease))
	if err != nil || paidResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for prepaid metered lease, got err=%v resp=%v", err, paidResp)
	}
	paidResp.Body.Close()

	// 3. Submit Moonlab shot result
	resEnv, _ := NewWireEnvelope(PrimitiveResult, "job-metered-1", "lease-m1", 1, 0, 1, ComputeResultPayload{
		WorkerID:     "moonlab-0",
		Framework:    "moonlab",
		BaseGen:      0,
		Reducer:      ReducerQuantumShots,
		EvidenceType: EvidenceProviderConfirmed,
		ShotCounts:   map[string]uint64{"00": 500, "11": 500},
	})
	resRaw, _ := json.Marshal(resEnv)
	rResp, err := http.Post(ts.URL+"/v1/compute/result", "application/json", bytes.NewReader(resRaw))
	if err != nil || rResp.StatusCode != http.StatusOK {
		t.Fatalf("POST result failed: err=%v resp=%v", err, rResp)
	}
	rResp.Body.Close()

	// 4. COMMIT settles server-side reservation ceiling (BudgetMicros = $0.50, NOT caller-supplied $0.40)
	// and reissues $0.50 (5 x $0.10) blind change!
	pub10c, _ := keys.PublicKey(Denom10Cents)
	changeReqs := make([]string, 5)
	for i := 0; i < 5; i++ {
		bm, _, err := NewBlindedVoucherRequest("2026-12", pub10c)
		if err != nil {
			t.Fatal(err)
		}
		changeReqs[i] = base64.StdEncoding.EncodeToString(bm)
	}
	commitBody, _ := json.Marshal(map[string]any{
		"job_id":                    "job-metered-1",
		"lease_id":                  "lease-m1",
		"generation":                0,
		"reducer":                   ReducerQuantumShots,
		"actual_debit_microcredits": 0, // Must be ignored in favor of server-side budget ceiling
		"blinded_change_base64":     map[string][]string{"100000": changeReqs},
	})
	cResp, err := http.Post(ts.URL+"/v1/compute/commit", "application/json", bytes.NewReader(commitBody))
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("POST metered commit failed: err=%v resp=%v", err, cResp)
	}
	var out struct {
		Settlement CreditReservation `json:"settlement"`
	}
	_ = json.NewDecoder(cResp.Body).Decode(&out)
	cResp.Body.Close()

	if out.Settlement.ActualDebit != 500_000 || out.Settlement.ReissuedChange != 500_000 {
		t.Fatalf("unexpected settlement totals: %+v", out.Settlement)
	}
	if len(out.Settlement.ChangeSignatures[Denom10Cents]) != 5 {
		t.Fatalf("expected 5 signed $0.10 change notes, got %d", len(out.Settlement.ChangeSignatures[Denom10Cents]))
	}
}
