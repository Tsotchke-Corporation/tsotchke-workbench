package qveil

import (
	"math"
	"math/rand"
	"testing"
)

func TestWave47SparseLoCo2BitTopKAndErrorFeedbackConservation(t *testing.T) {
	rng := rand.New(rand.NewSource(20261227))
	const n = 65536
	state := &SparseLoCoState{}

	// 1. Verify ~90x+ compression at 1% Top-k (99% sparsity) + 2-bit quantization
	delta := make([]float32, n)
	for i := range delta {
		delta[i] = float32(rng.NormFloat64() * 0.01)
	}
	wire, err := EncodeSparseLoCo(delta, 0.01, state)
	if err != nil {
		t.Fatalf("EncodeSparseLoCo: %v", err)
	}
	denseBytes := n * 4
	ratio := float64(denseBytes) / float64(len(wire))
	if ratio < 80.0 {
		t.Fatalf("expected >=80x SparseLoCo compression at 1%% density, got %.2fx (%d -> %d B)", ratio, denseBytes, len(wire))
	}

	// 2. Verify exact error-feedback conservation: decoded + residual == original delta!
	decoded, err := DecodeSparseLoCo(wire)
	if err != nil {
		t.Fatalf("DecodeSparseLoCo: %v", err)
	}
	var maxErr float64
	for i := 0; i < n; i++ {
		e := math.Abs(float64(decoded[i]+state.Residual[i]) - float64(delta[i]))
		if e > maxErr {
			maxErr = e
		}
	}
	if maxErr > 1e-6 {
		t.Fatalf("error-feedback conservation violated: max_err=%g > 1e-6", maxErr)
	}
}
