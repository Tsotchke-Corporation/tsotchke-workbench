package qveil

import (
	"math"
	"testing"
)

func TestComputeCoordinatorDiLoCoWarmingAndNormQuarantine(t *testing.T) {
	coord := NewComputeCoordinator(10.0)
	blobHash := coord.PutBlob([]byte(`{"manifest":"selene-7b-v1"}`))
	if got, ok := coord.GetBlob(blobHash); !ok || len(got) == 0 {
		t.Fatalf("expected content-addressed blob %s", blobHash)
	}

	leaseEnv, err := NewWireEnvelope(PrimitiveLease, "job-1", "lease-1", 1, 0, 1, ComputeLeasePayload{
		Reducer:       ReducerDiLoCoDelta,
		ManifestHash:  blobHash,
		InputBlobHash: blobHash,
		RNGSeed:       42,
		BudgetMicros:  1_000_000,
	})
	if err != nil {
		t.Fatalf("NewWireEnvelope lease: %v", err)
	}
	if err := coord.RegisterLease(leaseEnv); err != nil {
		t.Fatalf("RegisterLease: %v", err)
	}

	// Rank 0 (JAX TPU BF16) weight=1.0, delta=[2.0, 4.0]
	r0, _ := NewWireEnvelope(PrimitiveResult, "job-1", "lease-1", 1, 0, 1, ComputeResultPayload{
		WorkerID:     "jax-tpu-0",
		Framework:    "jax_tpu",
		BaseGen:      0,
		Reducer:      ReducerDiLoCoDelta,
		EvidenceType: EvidenceMetered,
		Weight:       1.0,
		DeltaValues:  []float64{2.0, 4.0},
	})
	// Rank 1 (MLX Mac FP16) weight=1.0, delta=[4.0, 6.0]
	r1, _ := NewWireEnvelope(PrimitiveResult, "job-1", "lease-1", 1, 0, 2, ComputeResultPayload{
		WorkerID:     "mlx-mac-1",
		Framework:    "mlx",
		BaseGen:      0,
		Reducer:      ReducerDiLoCoDelta,
		EvidenceType: EvidenceMetered,
		Weight:       1.0,
		DeltaValues:  []float64{4.0, 6.0},
	})
	// Rank 2 (Cold-joiner WARMING) weight=0.0, huge shadow delta must be excluded
	rWarm, _ := NewWireEnvelope(PrimitiveResult, "job-1", "lease-1", 1, 0, 3, ComputeResultPayload{
		WorkerID:     "spot-cold-2",
		Framework:    "pytorch",
		BaseGen:      0,
		Reducer:      ReducerDiLoCoDelta,
		EvidenceType: EvidenceMetered,
		Weight:       0.0,
		DeltaValues:  []float64{999.0, -999.0},
	})
	// Rank 3 (Poisoned NaN / huge norm) must be quarantined
	rBad, _ := NewWireEnvelope(PrimitiveResult, "job-1", "lease-1", 1, 0, 4, ComputeResultPayload{
		WorkerID:     "byzantine-3",
		Framework:    "pytorch",
		BaseGen:      0,
		Reducer:      ReducerDiLoCoDelta,
		EvidenceType: EvidenceSampled,
		Weight:       1.0,
		DeltaValues:  []float64{500.0, 500.0},
	})

	for _, env := range []*WireEnvelope{r0, r0, r1, rWarm, rBad} { // r0 sent twice to verify idempotency
		if err := coord.SubmitResult(env); err != nil {
			t.Fatalf("SubmitResult: %v", err)
		}
	}

	commitEnv, commit, err := coord.CommitGeneration("job-1", "lease-1", 0, ReducerDiLoCoDelta)
	if err != nil {
		t.Fatalf("CommitGeneration: %v", err)
	}
	if err := commitEnv.Validate(); err != nil {
		t.Fatalf("commitEnv.Validate: %v", err)
	}
	if len(commit.AcceptedWorkers) != 2 {
		t.Fatalf("expected 2 accepted workers, got %v", commit.AcceptedWorkers)
	}
	if len(commit.RejectedWorkers) != 2 {
		t.Fatalf("expected 2 rejected workers (warming + norm), got %v", commit.RejectedWorkers)
	}
	if math.Abs(commit.ReducedDelta[0]-3.0) > 1e-9 || math.Abs(commit.ReducedDelta[1]-5.0) > 1e-9 {
		t.Fatalf("expected reduced delta [3, 5], got %v", commit.ReducedDelta)
	}

	// Idempotent second commit returns identical NewStateRoot
	_, commit2, err := coord.CommitGeneration("job-1", "lease-1", 0, ReducerDiLoCoDelta)
	if err != nil || commit2.NewStateRoot != commit.NewStateRoot {
		t.Fatalf("expected idempotent state root %s, got %+v err=%v", commit.NewStateRoot, commit2, err)
	}
}

func TestComputeCoordinatorMoonlabShotMergeAndGeoRefine(t *testing.T) {
	coord := NewComputeCoordinator(100.0)
	s0, _ := NewWireEnvelope(PrimitiveResult, "qpu-bell", "lease-q", 1, 0, 1, ComputeResultPayload{
		WorkerID:     "moonlab-metal-0",
		Framework:    "moonlab",
		BaseGen:      0,
		Reducer:      ReducerQuantumShots,
		EvidenceType: EvidenceProviderConfirmed,
		ShotCounts:   map[string]uint64{"00": 510, "11": 490},
	})
	s1, _ := NewWireEnvelope(PrimitiveResult, "qpu-bell", "lease-q", 1, 0, 2, ComputeResultPayload{
		WorkerID:     "peercompute-webgpu-1",
		Framework:    "peercompute",
		BaseGen:      0,
		Reducer:      ReducerQuantumShots,
		EvidenceType: EvidenceReplayMatch,
		ShotCounts:   map[string]uint64{"00": 495, "11": 505},
	})
	_ = coord.SubmitResult(s0)
	_ = coord.SubmitResult(s1)

	_, commit, err := coord.CommitGeneration("qpu-bell", "lease-q", 0, ReducerQuantumShots)
	if err != nil {
		t.Fatalf("CommitGeneration shots: %v", err)
	}
	if commit.MergedShotCounts["00"] != 1005 || commit.MergedShotCounts["11"] != 995 {
		t.Fatalf("unexpected merged shot counts: %+v", commit.MergedShotCounts)
	}
}
