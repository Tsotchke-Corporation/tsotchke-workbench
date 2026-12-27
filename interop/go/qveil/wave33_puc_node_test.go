package qveil

import (
	"crypto/sha3"
	"encoding/hex"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestWave33MultiNodePUCDevnetTriplePQBlocksAndTamperRejection(t *testing.T) {
	dir1 := filepath.Join(t.TempDir(), "node1")
	dir2 := filepath.Join(t.TempDir(), "node2")
	dir3 := filepath.Join(t.TempDir(), "node3")

	id1, err := GenerateScopedIdentity("puc_validator")
	if err != nil {
		t.Fatal(err)
	}
	id2, err := GenerateScopedIdentity("puc_validator")
	if err != nil {
		t.Fatal(err)
	}
	id3, err := GenerateScopedIdentity("puc_validator")
	if err != nil {
		t.Fatal(err)
	}

	node2, err := NewPUCNode("tsotchke-puc-devnet-1", id2, nil, dir2)
	if err != nil {
		t.Fatal(err)
	}
	node3, err := NewPUCNode("tsotchke-puc-devnet-1", id3, nil, dir3)
	if err != nil {
		t.Fatal(err)
	}
	ts2 := httptest.NewServer(node2.Handler())
	defer ts2.Close()
	ts3 := httptest.NewServer(node3.Handler())
	defer ts3.Close()

	// Node 1 gossips directly to Node 2 and Node 3
	node1, err := NewPUCNode("tsotchke-puc-devnet-1", id1, []string{ts2.URL, ts3.URL}, dir1)
	if err != nil {
		t.Fatal(err)
	}

	// Submit a real useful compute work receipt (e.g., Moonlab QRE Shor circuit)
	resHash := sha3.Sum256([]byte("moonlab-qre-shor-curve25519-result"))
	if err := node1.SubmitWork(PUCWorkReceipt{
		JobID:        "puc-job-001",
		CircuitKind:  "qre_shor",
		WorkerID:     "worker-us-01",
		ResultDigest: hex.EncodeToString(resHash[:]),
		ComputeUnits: 42_000,
	}); err != nil {
		t.Fatalf("SubmitWork: %v", err)
	}

	blk1, err := node1.ProduceBlock()
	if err != nil {
		t.Fatalf("ProduceBlock: %v", err)
	}
	if blk1.Height != 1 || len(blk1.WorkReceipts) != 1 {
		t.Fatalf("unexpected block #1: %+v", blk1)
	}

	// Both peer validators must have received, triple-PQ verified, and persisted Block #1!
	for name, nd := range map[string]*PUCNode{"node2": node2, "node3": node3} {
		st := nd.Status()
		if st.Height != 1 || st.TipHashHex != blk1.BlockHashHex || st.TotalComputeUnits != 42_000 {
			t.Fatalf("%s failed to sync block #1: %+v", name, st)
		}
	}

	// Adversarial check: tampered block with forged compute units MUST fail closed on node2
	tampered := *blk1
	tampered.Height = 2
	tampered.PrevHashHex = blk1.BlockHashHex
	tampered.WorkReceipts = []PUCWorkReceipt{{
		JobID:        "puc-job-forged",
		CircuitKind:  "zk_infer",
		WorkerID:     "attacker",
		ResultDigest: hex.EncodeToString(resHash[:]),
		ComputeUnits: 999_999,
	}}
	if err := node2.AcceptBlock(&tampered); err == nil {
		t.Fatalf("SECURITY FAILURE: node2 accepted tampered PUC block!")
	}

	// Crash-restart node1 from WAL -> must recover Height=1 & TipHashHex cleanly
	reloaded1, err := NewPUCNode("tsotchke-puc-devnet-1", id1, nil, dir1)
	if err != nil {
		t.Fatalf("WAL reload node1: %v", err)
	}
	st1 := reloaded1.Status()
	if st1.Height != 1 || st1.TipHashHex != blk1.BlockHashHex || st1.TotalComputeUnits != 42_000 {
		t.Fatalf("reloaded node1 state mismatch: %+v", st1)
	}
}
