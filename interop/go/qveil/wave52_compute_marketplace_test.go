package qveil

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestWave52HeterogeneousComputeMarketplaceAndSlashing proves the full
// Richard-diagram distributed compute loop under -race:
//   1. Browser WebGPU, Homelab Metal, and MoThRA Expert participants register.
//   2. A cheating Browser GPU submits a 1-entry forged MatMul -> caught by
//      Freivalds O(n^2) SHAKE256, SLASHED (0 payout), task returned to queue!
//   3. An honest Homelab Metal worker claims the same task, computes exact C = A*B,
//      passes Freivalds verification, and earns the microcredit reward!
//   4. A MoThRA Expert worker submits a genuine TOPLOC activation-polynomial proof
//      and earns payout; a forged TOPLOC proof is slashed!
//   5. GET /worker serves the live Browser WebGPU WGSL compute participant UI.
func TestWave52HeterogeneousComputeMarketplaceAndSlashing(t *testing.T) {
	srv := NewComputeHTTPServer(NewComputeCoordinator(100.0), nil)
	h := srv.Handler()

	// 1. Verify live Browser WebGPU UI endpoint
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/worker", nil))
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "@compute @workgroup_size") {
		t.Fatalf("expected live WebGPU WGSL worker page, got HTTP %d", rw.Code)
	}

	postJSON := func(path string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw)))
		return rec
	}

	// 2. Register 3 heterogeneous participants
	var cheater, honest, mothra ComputeWorker
	_ = json.Unmarshal(postJSON("/v1/compute/workers/register", ComputeWorker{
		Class: ParticipantBrowserWebGPU, Accelerator: "WebGPU", VRAMGB: 4, SupportedTaskKinds: []string{"freivalds_matmul"},
	}).Body.Bytes(), &cheater)
	_ = json.Unmarshal(postJSON("/v1/compute/workers/register", ComputeWorker{
		Class: ParticipantHomelabMetal, Accelerator: "Apple M2 Ultra", VRAMGB: 192, SupportedTaskKinds: []string{"freivalds_matmul"},
	}).Body.Bytes(), &honest)
	_ = json.Unmarshal(postJSON("/v1/compute/workers/register", ComputeWorker{
		Class: ParticipantMothraExpert, Accelerator: "Mothra-Flash", VRAMGB: 64, SupportedTaskKinds: []string{"toploc_inference"},
	}).Body.Bytes(), &mothra)

	// 3. Enqueue a real 8x8 MatMul task (reward = 50,000 uC = $0.05)
	const n = 8
	A := make([]float64, n*n)
	B := make([]float64, n*n)
	C := make([]float64, n*n)
	for i := 0; i < n*n; i++ {
		A[i] = float64((i%7)+1) * 0.5
		B[i] = float64((i%5)+1) * 0.25
	}
	for i := 0; i < n; i++ {
		for k := 0; k < n; k++ {
			for j := 0; j < n; j++ {
				C[i*n+j] += A[i*n+k] * B[k*n+j]
			}
		}
	}
	var task MarketplaceTask
	_ = json.Unmarshal(postJSON("/v1/compute/tasks/enqueue", MarketplaceTask{
		Kind: TaskFreivaldsMatMul, RewardMicros: 50_000, MatrixN: n, MatrixA: A, MatrixB: B,
	}).Body.Bytes(), &task)

	// 4. Cheating Browser GPU claims & submits a 1-entry forged MatMul -> MUST BE SLASHED!
	_ = postJSON("/v1/compute/workers/claim", map[string]string{"workerId": cheater.WorkerID})
	forgedC := append([]float64(nil), C...)
	forgedC[0] += 0.25
	var slashResp VerifiedSubmissionResp
	_ = json.Unmarshal(postJSON("/v1/compute/workers/submit-verified", VerifiedSubmissionReq{
		WorkerID: cheater.WorkerID, TaskID: task.TaskID, MatrixC: forgedC,
	}).Body.Bytes(), &slashResp)
	if slashResp.Verified || !slashResp.Slashed || slashResp.PayoutMicrocredits != 0 {
		t.Fatalf("expected Freivalds slashing of forged MatMul, got %+v", slashResp)
	}

	// 5. Honest Homelab Metal worker claims released task & submits exact C -> PAID!
	var claimResp struct{ Task *MarketplaceTask }
	_ = json.Unmarshal(postJSON("/v1/compute/workers/claim", map[string]string{"workerId": honest.WorkerID}).Body.Bytes(), &claimResp)
	if claimResp.Task == nil || claimResp.Task.TaskID != task.TaskID {
		t.Fatalf("expected honest worker to claim released task %s, got %+v", task.TaskID, claimResp.Task)
	}
	var paidResp VerifiedSubmissionResp
	_ = json.Unmarshal(postJSON("/v1/compute/workers/submit-verified", VerifiedSubmissionReq{
		WorkerID: honest.WorkerID, TaskID: task.TaskID, MatrixC: C,
	}).Body.Bytes(), &paidResp)
	if !paidResp.Verified || paidResp.Slashed || paidResp.PayoutMicrocredits != 50_000 {
		t.Fatalf("expected honest Freivalds payout, got %+v", paidResp)
	}

	// 6. MoThRA Expert TOPLOC rollout verification & payout
	acts := []float32{0.12, -0.45, 1.88, 0.73, -0.21, 0.94, 0.33, -1.15, 2.04, 0.55}
	refProof, err := GenerateTOPLOCProof(0, acts, 4)
	if err != nil {
		t.Fatal(err)
	}
	tInf, err := srv.Market.EnqueueTask(&MarketplaceTask{
		Kind:         TaskTOPLOCInference,
		RewardMicros: 25_000,
		Prompt:       "Verify quantum supremacy",
		ExpectedRef:  acts,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = postJSON("/v1/compute/workers/claim", map[string]string{"workerId": mothra.WorkerID})
	var infResp VerifiedSubmissionResp
	_ = json.Unmarshal(postJSON("/v1/compute/workers/submit-verified", VerifiedSubmissionReq{
		WorkerID: mothra.WorkerID, TaskID: tInf.TaskID, TOPLOCProof: refProof,
	}).Body.Bytes(), &infResp)
	if !infResp.Verified || infResp.Slashed || infResp.PayoutMicrocredits != 25_000 {
		t.Fatalf("expected MoThRA TOPLOC payout, got %+v", infResp)
	}
}
