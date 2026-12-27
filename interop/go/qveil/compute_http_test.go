package qveil

import (
	"bytes"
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
