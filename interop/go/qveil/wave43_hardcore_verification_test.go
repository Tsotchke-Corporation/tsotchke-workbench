package qveil

import (
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

// TestWave43FreivaldsSublinearMatMulVerification proves O(n^2) Freivalds verification
// accepts honest cross-architecture FP32 matmuls (with 1e-6 ULP drift) AND catches
// 100/100 single-entry adversarial forgeries with zero false accepts!
func TestWave43FreivaldsSublinearMatMulVerification(t *testing.T) {
	rng := rand.New(rand.NewSource(20261227))
	const m, k, n = 48, 64, 48
	A := make([]float64, m*k)
	B := make([]float64, k*n)
	C := make([]float64, m*n)
	for i := range A {
		A[i] = rng.NormFloat64() * 0.1
	}
	for i := range B {
		B[i] = rng.NormFloat64() * 0.1
	}
	for i := 0; i < m; i++ {
		for j := 0; j < n; j++ {
			var s float64
			for p := 0; p < k; p++ {
				s += A[i*k+p] * B[p*n+j]
			}
			// Inject realistic 1e-6 cross-architecture (Metal vs CUDA) ULP jitter
			C[i*n+j] = s + (rng.Float64()-0.5)*1e-6
		}
	}

	ok, maxErr, err := VerifyMatMulFreivalds(A, B, C, m, k, n, 24, 1e-4, []byte("honest-seed"))
	if err != nil || !ok {
		t.Fatalf("honest cross-arch matmul rejected: ok=%v maxErr=%g err=%v", ok, maxErr, err)
	}

	// Adversarial single-element forgery across 100 trials -> MUST catch 100%
	for trial := 0; trial < 100; trial++ {
		Cbad := append([]float64(nil), C...)
		idx := rng.Intn(len(Cbad))
		Cbad[idx] += 0.05 // single corrupted output entry out of 2,304!
		okBad, _, err := VerifyMatMulFreivalds(A, B, Cbad, m, k, n, 24, 1e-4, []byte{byte(trial)})
		if err != nil {
			t.Fatalf("trial %d err: %v", trial, err)
		}
		if okBad {
			t.Fatalf("CRITICAL: Freivalds missed single-entry forgery on trial %d!", trial)
		}
	}
}

// TestWave43ByzantineTrimmedMeanNeutralizesPoisonedWorker proves that when 1 Byzantine
// worker submits -50.0 poisoned deltas alongside 3 honest heterogeneous workers (+1.0,
// +1.05, +0.95), ReducerDiLoCoByzantineTrimmed completely neutralizes the attacker.
func TestWave43ByzantineTrimmedMeanNeutralizesPoisonedWorker(t *testing.T) {
	coord := NewComputeCoordinator(1000.0)
	workers := []struct {
		id    string
		delta []float64
	}{
		{"honest-m2-ultra", []float64{1.0, 2.0, -0.5, 4.0}},
		{"honest-rtx3090", []float64{1.05, 1.95, -0.52, 4.02}},
		{"honest-webgpu", []float64{0.95, 2.05, -0.48, 3.98}},
		{"byzantine-sybil", []float64{-50.0, -50.0, 50.0, -50.0}},
	}
	for i, w := range workers {
		env, err := NewWireEnvelope(PrimitiveResult, "job-byz", "lease-1", 1, 0, uint64(i+1), ComputeResultPayload{
			WorkerID:     w.id,
			Framework:    "tensorcore",
			BaseGen:      0,
			Reducer:      ReducerDiLoCoByzantineTrimmed,
			EvidenceType: EvidenceProofValid,
			Weight:       1.0,
			DeltaValues:  w.delta,
		})
		if err != nil {
			t.Fatalf("NewWireEnvelope: %v", err)
		}
		if err := coord.SubmitResult(env); err != nil {
			t.Fatalf("SubmitResult: %v", err)
		}
	}
	_, commit, err := coord.CommitGeneration("job-byz", "lease-1", 0, ReducerDiLoCoByzantineTrimmed)
	if err != nil {
		t.Fatalf("CommitGeneration: %v", err)
	}
	want := []float64{0.975, 2.0, -0.5, 4.0}
	for i, got := range commit.ReducedDelta {
		if math.Abs(got-want[i]) > 0.1 {
			t.Fatalf("Byzantine attacker corrupted coord %d: got %g, want ~%g", i, got, want[i])
		}
	}
}

// TestWave43WALTornWriteFaultInjection simulates power-loss / SIGKILL mid-write
// (truncated trailing JSONL line) on BlindCreditLedger WAL and proves:
//   1. Recovery truncates the torn tail cleanly and preserves all committed spent serials
//   2. Replaying any pre-crash spent blind credit note STILL FAILS CLOSED
//   3. Mid-file (interior) corruption STILL FAILS CLOSED (never silently skipped!)
func TestWave43WALTornWriteFaultInjection(t *testing.T) {
	dir, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewDenominatedKeyDirectory: %v", err)
	}
	walPath := filepath.Join(t.TempDir(), "fault_inject.wal")
	l1 := NewBlindCreditLedger(dir)
	if err := l1.AttachWAL(walPath); err != nil {
		t.Fatalf("AttachWAL 1: %v", err)
	}

	bReq, pend, err := NewBlindedVoucherRequest("2026-12", dir.Issuers[Denom1Dollar].PublicKey())
	if err != nil {
		t.Fatalf("NewBlindedVoucherRequest: %v", err)
	}
	bSig, err := dir.Issuers[Denom1Dollar].BlindSign(bReq)
	if err != nil {
		t.Fatalf("BlindSign: %v", err)
	}
	v1, err := pend.Finalize(bSig)
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	note := &DenominatedNote{Denomination: Denom1Dollar, Voucher: v1}
	res, err := l1.Reserve("selene_zk_inference", []*DenominatedNote{note}, Denom10Cents)
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	if _, err := l1.Settle(res.ID, 200_000, nil); err != nil {
		t.Fatalf("Settle: %v", err)
	}

	// Inject a torn trailing write (simulating SIGKILL / power loss mid-write)
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open WAL for fault injection: %v", err)
	}
	_, _ = f.WriteString(`{"kind":"reserve","serials":["torn-half-written-entry`)
	_ = f.Close()

	// Recover after torn write -> must succeed and STILL block replay of spent $1.00 note!
	l2 := NewBlindCreditLedger(dir)
	if err := l2.AttachWAL(walPath); err != nil {
		t.Fatalf("AttachWAL failed to recover from torn trailing write: %v", err)
	}
	if _, err := l2.Reserve("selene_zk_inference", []*DenominatedNote{note}, Denom10Cents); err == nil {
		t.Fatalf("CRITICAL: spent note replayed after torn-write WAL recovery!")
	}
	if _, _, _, _, err := l2.AuditValueConservation(); err != nil {
		t.Fatalf("AuditValueConservation failed post-recovery: %v", err)
	}

	// Inject interior corruption (corrupt line followed by newline + valid line) -> MUST FAIL CLOSED!
	badPath := filepath.Join(t.TempDir(), "interior_corrupt.wal")
	_ = os.WriteFile(badPath, []byte("{corrupt-interior}\n{\"kind\":\"reserve\"}\n"), 0o600)
	l3 := NewBlindCreditLedger(dir)
	if err := l3.AttachWAL(badPath); err == nil {
		t.Fatalf("CRITICAL: interior WAL corruption was not rejected fail-closed!")
	}
}
