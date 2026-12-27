package qveil

import (
	"math/rand"
	"testing"
)

func TestWave46TOPLOCRolloutVerification(t *testing.T) {
	rng := rand.New(rand.NewSource(20261227))
	const hiddenDim = 4096
	refAct := make([]float32, hiddenDim)
	honestCrossVendor := make([]float32, hiddenDim)
	cheatingModel := make([]float32, hiddenDim)

	for i := 0; i < hiddenDim; i++ {
		v := float32(rng.NormFloat64() * 2.0)
		refAct[i] = v
		// Honest cross-vendor GPU (Metal vs CUDA BF16 jitter ~0.5%)
		honestCrossVendor[i] = v * (1.0 + float32(rng.Float64()-0.5)*0.005)
		// Cheating worker substituting a cheaper model or random activations
		cheatingModel[i] = float32(rng.NormFloat64() * 2.0)
	}

	honestProof, err := GenerateTOPLOCProof(17, honestCrossVendor, 64)
	if err != nil {
		t.Fatalf("GenerateTOPLOCProof honest: %v", err)
	}
	ok, overlap, maxRel, err := VerifyTOPLOCProof(honestProof, refAct, 0.85, 0.05)
	if err != nil || !ok {
		t.Fatalf("honest cross-vendor TOPLOC rejected: ok=%v overlap=%.3f maxRel=%.4f err=%v", ok, overlap, maxRel, err)
	}

	cheatProof, err := GenerateTOPLOCProof(17, cheatingModel, 64)
	if err != nil {
		t.Fatalf("GenerateTOPLOCProof cheat: %v", err)
	}
	okBad, overlapBad, _, err := VerifyTOPLOCProof(cheatProof, refAct, 0.85, 0.05)
	if err != nil {
		t.Fatalf("VerifyTOPLOCProof cheat err: %v", err)
	}
	if okBad {
		t.Fatalf("CRITICAL: TOPLOC failed to catch substituted cheating model (overlap=%.3f)", overlapBad)
	}
}
