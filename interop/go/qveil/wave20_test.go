package qveil

import (
	"fmt"
	"testing"
)

func TestPUCMerkleInclusionProofsAllSizesAndTamperDefense(t *testing.T) {
	prov, _ := GenerateScopedIdentity("puc_prov")
	att, _ := GenerateScopedIdentity("puc_att")
	pulse := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

	// Test across 1, 2, 3 (odd), 5 (odd), and 7 (odd) receipt batch sizes
	for _, n := range []int{1, 2, 3, 5, 7} {
		receipts := make([]*PUCComputeReceipt, n)
		for i := 0; i < n; i++ {
			r, err := SignPUCComputeReceipt(prov, PUCWorkKindRelayTransport, "2026-12", uint64(100+i), fmt.Sprintf("in-%d", i), fmt.Sprintf("out-%d", i), uint64(5000+i), pulse)
			if err != nil {
				t.Fatalf("SignPUCComputeReceipt: %v", err)
			}
			if err := AttestPUCComputeReceipt(r, att); err != nil {
				t.Fatalf("AttestPUCComputeReceipt: %v", err)
			}
			receipts[i] = r
		}
		batch, err := BuildPUCReceiptBatch("2026-12", receipts, true)
		if err != nil {
			t.Fatalf("BuildPUCReceiptBatch(n=%d): %v", n, err)
		}
		for idx := 0; idx < n; idx++ {
			proof, err := GeneratePUCInclusionProof(receipts, idx)
			if err != nil {
				t.Fatalf("GeneratePUCInclusionProof(n=%d, idx=%d): %v", n, idx, err)
			}
			if err := VerifyPUCInclusionProof(receipts[idx], proof, batch.MerkleRootHex); err != nil {
				t.Fatalf("VerifyPUCInclusionProof(n=%d, idx=%d) failed: %v", n, idx, err)
			}
			// Tampered workUnits MUST fail Merkle root verification!
			tampered := *receipts[idx]
			tampered.WorkUnits += 1
			if err := VerifyPUCInclusionProof(&tampered, proof, batch.MerkleRootHex); err == nil {
				t.Fatalf("SECURITY FAILURE: tampered receipt verified against Merkle root (n=%d, idx=%d)", n, idx)
			}
		}
	}
}
