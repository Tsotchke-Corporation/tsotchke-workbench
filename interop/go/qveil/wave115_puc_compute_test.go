package qveil

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mustRandomNonceHex(t *testing.T) string {
	t.Helper()
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return hex.EncodeToString(buf[:])
}

func makeDeterministicPayload(size int, seed byte) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte((i*31 + int(seed)*17 + 7) & 0xff)
	}
	return out
}

func TestWave115_PUCJobReceipt_SignVerifyAndTamperFailClosed(t *testing.T) {
	worker, err := GenerateScopedIdentity("puc_worker")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(worker): %v", err)
	}
	otherWorker, err := GenerateScopedIdentity("puc_worker")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(otherWorker): %v", err)
	}

	inputDAG, err := BuildSwarmDAG(makeDeterministicPayload(40*1024, 1))
	if err != nil {
		t.Fatalf("BuildSwarmDAG(input): %v", err)
	}
	outputDAG, err := BuildSwarmDAG(makeDeterministicPayload(48*1024, 2))
	if err != nil {
		t.Fatalf("BuildSwarmDAG(output): %v", err)
	}

	receipt := &PUCJobReceipt{
		JobID:            "job-wave115-quantum-001",
		WorkerID:         worker.IDHex,
		JobClass:         PUCJobClassQuantumSim,
		InputMerkleRoot:  inputDAG.Root,
		OutputMerkleRoot: outputDAG.Root,
		ComputeUnits:     250,
		CompletedAtUnix:  1700001000,
		DeadlineUnix:     1700002000,
		NonceHex:         mustRandomNonceHex(t),
	}

	if err := SignPUCReceipt(worker, receipt); err != nil {
		t.Fatalf("SignPUCReceipt: %v", err)
	}
	if err := VerifyPUCReceiptWithDAGs(receipt, worker.Public(), inputDAG, outputDAG); err != nil {
		t.Fatalf("VerifyPUCReceiptWithDAGs valid receipt failed: %v", err)
	}

	// 1-bit tamper on OutputMerkleRoot must fail closed on signature verification.
	tamperedOutput := *receipt
	tamperedOutput.OutputMerkleRoot[0] ^= 0x01
	if err := VerifyPUCReceipt(&tamperedOutput, worker.Public()); !errors.Is(err, ErrPUCInvalidSignature) {
		t.Fatalf("expected ErrPUCInvalidSignature on 1-bit OutputMerkleRoot tamper, got: %v", err)
	}

	// 1-bit tamper on InputMerkleRoot must fail closed.
	tamperedInput := *receipt
	tamperedInput.InputMerkleRoot[31] ^= 0x80
	if err := VerifyPUCReceipt(&tamperedInput, worker.Public()); !errors.Is(err, ErrPUCInvalidSignature) {
		t.Fatalf("expected ErrPUCInvalidSignature on 1-bit InputMerkleRoot tamper, got: %v", err)
	}

	// Mismatched output SwarmDAG must fail closed with ErrPUCMerkleRootMismatch.
	altOutputDAG, err := BuildSwarmDAG(makeDeterministicPayload(48*1024, 9))
	if err != nil {
		t.Fatalf("BuildSwarmDAG(altOutput): %v", err)
	}
	if err := VerifyPUCReceiptWithDAGs(receipt, worker.Public(), inputDAG, altOutputDAG); !errors.Is(err, ErrPUCMerkleRootMismatch) {
		t.Fatalf("expected ErrPUCMerkleRootMismatch on mismatched output DAG, got: %v", err)
	}

	// Wrong public key must fail closed.
	if err := VerifyPUCReceipt(receipt, otherWorker.Public()); !errors.Is(err, ErrPUCInvalidSignature) {
		t.Fatalf("expected ErrPUCInvalidSignature with wrong worker public key, got: %v", err)
	}

	// Expired deadline must fail closed.
	expired := *receipt
	expired.CompletedAtUnix = expired.DeadlineUnix + 1
	if err := VerifyPUCReceipt(&expired, worker.Public()); !errors.Is(err, ErrPUCDeadlineExpired) {
		t.Fatalf("expected ErrPUCDeadlineExpired, got: %v", err)
	}

	// Invalid job class must fail closed.
	badClass := *receipt
	badClass.JobClass = PUCJobClass(9)
	if err := VerifyPUCReceipt(&badClass, worker.Public()); !errors.Is(err, ErrPUCInvalidJobClass) {
		t.Fatalf("expected ErrPUCInvalidJobClass, got: %v", err)
	}

	// Tampered Ed25519 / ML-DSA-87 / SLH-DSA signature bytes must fail closed.
	tamperedSig := *receipt
	tamperedSig.WorkerSig.EdSig = append([]byte(nil), receipt.WorkerSig.EdSig...)
	tamperedSig.WorkerSig.EdSig[0] ^= 0xff
	if err := VerifyPUCReceipt(&tamperedSig, worker.Public()); !errors.Is(err, ErrPUCInvalidSignature) {
		t.Fatalf("expected ErrPUCInvalidSignature on tampered EdSig, got: %v", err)
	}

	tamperedDSA := *receipt
	tamperedDSA.WorkerSig.DsaSig = append([]byte(nil), receipt.WorkerSig.DsaSig...)
	tamperedDSA.WorkerSig.DsaSig[0] ^= 0xff
	if err := VerifyPUCReceipt(&tamperedDSA, worker.Public()); !errors.Is(err, ErrPUCInvalidSignature) {
		t.Fatalf("expected ErrPUCInvalidSignature on tampered DsaSig, got: %v", err)
	}

	tamperedSLH := *receipt
	tamperedSLH.WorkerSig.SlhSig = append([]byte(nil), receipt.WorkerSig.SlhSig...)
	tamperedSLH.WorkerSig.SlhSig[0] ^= 0xff
	if err := VerifyPUCReceipt(&tamperedSLH, worker.Public()); !errors.Is(err, ErrPUCInvalidSignature) {
		t.Fatalf("expected ErrPUCInvalidSignature on tampered SlhSig, got: %v", err)
	}
}

func TestWave115_PUCReceiptLedger_QuorumReplayAndRewardSafety(t *testing.T) {
	worker, err := GenerateScopedIdentity("puc_worker")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(worker): %v", err)
	}
	v1, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(v1): %v", err)
	}
	v2, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(v2): %v", err)
	}
	untrusted, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(untrusted): %v", err)
	}

	ledger, err := NewPUCReceiptLedger(PUCLedgerConfig{
		MinQuorum: 2,
		UnitRate:  25,
		MaxReward: 10000,
		TrustedVerifiers: map[string]PublicIdentity{
			v1.IDHex: v1.Public(),
			v2.IDHex: v2.Public(),
		},
		NowFunc: func() time.Time { return time.Unix(1700001600, 0).UTC() },
	})
	if err != nil {
		t.Fatalf("NewPUCReceiptLedger: %v", err)
	}

	inputDAG, err := BuildSwarmDAG(makeDeterministicPayload(32*1024, 3))
	if err != nil {
		t.Fatalf("BuildSwarmDAG(input): %v", err)
	}
	outputDAG, err := BuildSwarmDAG(makeDeterministicPayload(32*1024, 4))
	if err != nil {
		t.Fatalf("BuildSwarmDAG(output): %v", err)
	}

	receipt := &PUCJobReceipt{
		JobID:            "job-wave115-georefine-001",
		WorkerID:         worker.IDHex,
		JobClass:         PUCJobClassGeoRefineQuant,
		InputMerkleRoot:  inputDAG.Root,
		OutputMerkleRoot: outputDAG.Root,
		ComputeUnits:     120,
		CompletedAtUnix:  1700001500,
		DeadlineUnix:     1700002000,
		NonceHex:         mustRandomNonceHex(t),
	}
	if err := SignPUCReceipt(worker, receipt); err != nil {
		t.Fatalf("SignPUCReceipt: %v", err)
	}

	att1, err := SignPUCVerifierAttestation(v1, receipt)
	if err != nil {
		t.Fatalf("SignPUCVerifierAttestation(v1): %v", err)
	}
	att2, err := SignPUCVerifierAttestation(v2, receipt)
	if err != nil {
		t.Fatalf("SignPUCVerifierAttestation(v2): %v", err)
	}
	attUntrusted, err := SignPUCVerifierAttestation(untrusted, receipt)
	if err != nil {
		t.Fatalf("SignPUCVerifierAttestation(untrusted): %v", err)
	}

	// Insufficient quorum (1 < 2) must be rejected without consuming nonce.
	if _, err := ledger.SubmitReceipt(receipt, worker.Public(), []PUCVerifierAttestation{att1}); !errors.Is(err, ErrPUCInsufficientQuorum) {
		t.Fatalf("expected ErrPUCInsufficientQuorum for 1 verifier, got: %v", err)
	}
	// Duplicate verifier attestation (v1 + v1) must NOT satisfy quorum of 2.
	if _, err := ledger.SubmitReceipt(receipt, worker.Public(), []PUCVerifierAttestation{att1, att1}); !errors.Is(err, ErrPUCInsufficientQuorum) {
		t.Fatalf("expected ErrPUCInsufficientQuorum for duplicate verifier, got: %v", err)
	}
	// Untrusted verifier + 1 trusted verifier must NOT satisfy quorum of 2.
	if _, err := ledger.SubmitReceipt(receipt, worker.Public(), []PUCVerifierAttestation{att1, attUntrusted}); !errors.Is(err, ErrPUCInsufficientQuorum) {
		t.Fatalf("expected ErrPUCInsufficientQuorum with untrusted verifier, got: %v", err)
	}

	// Valid quorum of 2 independent trusted verifiers succeeds.
	reward, err := ledger.SubmitReceipt(receipt, worker.Public(), []PUCVerifierAttestation{att1, att2})
	if err != nil {
		t.Fatalf("SubmitReceipt valid quorum failed: %v", err)
	}
	if want := uint64(120 * 25); reward != want {
		t.Fatalf("expected reward %d, got %d", want, reward)
	}
	if got := ledger.CreditBalance(worker.IDHex); got != 3000 {
		t.Fatalf("expected CreditBalance 3000, got %d", got)
	}
	if !ledger.SeenNonce(receipt.NonceHex) {
		t.Fatalf("expected SeenNonce to report true after submission")
	}

	// Replay / double-claim with same nonce must fail closed with ErrPUCReceiptReplay.
	if _, err := ledger.SubmitReceipt(receipt, worker.Public(), []PUCVerifierAttestation{att1, att2}); !errors.Is(err, ErrPUCReceiptReplay) {
		t.Fatalf("expected ErrPUCReceiptReplay on double-claim, got: %v", err)
	}
	if got := ledger.CreditBalance(worker.IDHex); got != 3000 {
		t.Fatalf("balance mutated on replay: got %d", got)
	}

	// Reward overflow (401 * 25 = 10025 > 10000) must fail closed with ErrPUCRewardOverflow.
	overflowReceipt := &PUCJobReceipt{
		JobID:            "job-wave115-overflow",
		WorkerID:         worker.IDHex,
		JobClass:         PUCJobClassInferenceVerify,
		InputMerkleRoot:  inputDAG.Root,
		OutputMerkleRoot: outputDAG.Root,
		ComputeUnits:     401,
		CompletedAtUnix:  1700001600,
		DeadlineUnix:     1700002000,
		NonceHex:         mustRandomNonceHex(t),
	}
	if err := SignPUCReceipt(worker, overflowReceipt); err != nil {
		t.Fatalf("SignPUCReceipt(overflow): %v", err)
	}
	ovAtt1, _ := SignPUCVerifierAttestation(v1, overflowReceipt)
	ovAtt2, _ := SignPUCVerifierAttestation(v2, overflowReceipt)
	if _, err := ledger.SubmitReceipt(overflowReceipt, worker.Public(), []PUCVerifierAttestation{ovAtt1, ovAtt2}); !errors.Is(err, ErrPUCRewardOverflow) {
		t.Fatalf("expected ErrPUCRewardOverflow, got: %v", err)
	}
}

func TestWave115_PUCReceiptLedger_ConcurrentRaceSafety(t *testing.T) {
	worker, err := GenerateScopedIdentity("puc_worker")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(worker): %v", err)
	}
	v1, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(v1): %v", err)
	}
	v2, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(v2): %v", err)
	}

	ledger, err := NewPUCReceiptLedger(PUCLedgerConfig{
		MinQuorum: 2,
		UnitRate:  10,
		MaxReward: 100000,
		TrustedVerifiers: map[string]PublicIdentity{
			v1.IDHex: v1.Public(),
			v2.IDHex: v2.Public(),
		},
		NowFunc: func() time.Time { return time.Unix(1700001100, 0).UTC() },
	})
	if err != nil {
		t.Fatalf("NewPUCReceiptLedger: %v", err)
	}

	inputDAG, err := BuildSwarmDAG(makeDeterministicPayload(20*1024, 5))
	if err != nil {
		t.Fatalf("BuildSwarmDAG(input): %v", err)
	}
	outputDAG, err := BuildSwarmDAG(makeDeterministicPayload(20*1024, 6))
	if err != nil {
		t.Fatalf("BuildSwarmDAG(output): %v", err)
	}

	const uniqueJobs = 12
	type submission struct {
		receipt *PUCJobReceipt
		atts    []PUCVerifierAttestation
	}
	subs := make([]submission, uniqueJobs)
	for i := 0; i < uniqueJobs; i++ {
		r := &PUCJobReceipt{
			JobID:            fmt.Sprintf("job-wave115-race-%02d", i),
			WorkerID:         worker.IDHex,
			JobClass:         PUCJobClass(i % 4),
			InputMerkleRoot:  inputDAG.Root,
			OutputMerkleRoot: outputDAG.Root,
			ComputeUnits:     50,
			CompletedAtUnix:  1700001000 + int64(i),
			DeadlineUnix:     1700005000,
			NonceHex:         mustRandomNonceHex(t),
		}
		if err := SignPUCReceipt(worker, r); err != nil {
			t.Fatalf("SignPUCReceipt(%d): %v", i, err)
		}
		a1, err := SignPUCVerifierAttestation(v1, r)
		if err != nil {
			t.Fatalf("SignPUCVerifierAttestation(v1, %d): %v", i, err)
		}
		a2, err := SignPUCVerifierAttestation(v2, r)
		if err != nil {
			t.Fatalf("SignPUCVerifierAttestation(v2, %d): %v", i, err)
		}
		subs[i] = submission{receipt: r, atts: []PUCVerifierAttestation{a1, a2}}
	}

	// Launch 2 goroutines per unique receipt (24 total) racing to submit the same nonces.
	// Exactly 12 must succeed and 12 must fail with ErrPUCReceiptReplay.
	var wg sync.WaitGroup
	var accepted atomic.Int64
	var replayed atomic.Int64
	var unexpected atomic.Int64

	for i := 0; i < uniqueJobs; i++ {
		sub := subs[i]
		for dup := 0; dup < 2; dup++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := ledger.SubmitReceipt(sub.receipt, worker.Public(), sub.atts)
				if err == nil {
					accepted.Add(1)
				} else if errors.Is(err, ErrPUCReceiptReplay) {
					replayed.Add(1)
				} else {
					unexpected.Add(1)
				}
				_ = ledger.CreditBalance(worker.IDHex)
			}()
		}
	}
	wg.Wait()

	if unexpected.Load() != 0 {
		t.Fatalf("unexpected errors during concurrent submission: %d", unexpected.Load())
	}
	if accepted.Load() != uniqueJobs {
		t.Fatalf("expected %d accepted receipts, got %d", uniqueJobs, accepted.Load())
	}
	if replayed.Load() != uniqueJobs {
		t.Fatalf("expected %d replayed rejections, got %d", uniqueJobs, replayed.Load())
	}
	wantBalance := uint64(uniqueJobs * 50 * 10)
	if got := ledger.CreditBalance(worker.IDHex); got != wantBalance {
		t.Fatalf("expected final CreditBalance %d, got %d", wantBalance, got)
	}
	if got := ledger.AcceptedCount(); got != uniqueJobs {
		t.Fatalf("expected AcceptedCount %d, got %d", uniqueJobs, got)
	}
}
