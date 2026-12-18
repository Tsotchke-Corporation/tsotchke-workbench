package qveil

import (
	"bytes"
	"encoding/hex"
	"sync"
	"testing"
	"time"
)

func TestPQAnonymousMerkleVoucherZeroRSAAndAdversarialSuite(t *testing.T) {
	issuerID, err := GenerateScopedIdentity("pq_voucher_issuer")
	if err != nil {
		t.Fatal(err)
	}
	rogueID, err := GenerateScopedIdentity("pq_voucher_issuer")
	if err != nil {
		t.Fatal(err)
	}

	// Odd batch size (B=7) explicitly exercises CVE-2012-2459 0x02 odd-tail promotion at multiple levels!
	const batchSize = 7
	commitments := make([]*PQVoucherCommitment, batchSize)
	leaves := make([][32]byte, batchSize)
	for i := 0; i < batchSize; i++ {
		c, err := NewPQVoucherCommitment("2026-12")
		if err != nil {
			t.Fatal(err)
		}
		commitments[i] = c
		leaves[i] = c.Leaf
	}

	batch, proofs, err := IssuePQVoucherBatch("2026-12", issuerID, leaves)
	if err != nil {
		t.Fatalf("IssuePQVoucherBatch: %v", err)
	}

	verifier, err := NewPQVoucherVerifier("2026-12", issuerID.IDHex, 4)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Verify ALL 7 odd-batch vouchers redeem cleanly (100% Zero-RSA, SLH-DSA+ML-DSA-87+SHA3-256)
	vouchers := make([]*PQAnonymousVoucher, batchSize)
	for i := 0; i < batchSize; i++ {
		vouchers[i] = &PQAnonymousVoucher{
			Epoch:     "2026-12",
			Salt:      commitments[i].Salt,
			Nullifier: commitments[i].Nullifier,
			Proof:     proofs[i],
			Batch:     batch,
		}
	}

	// Adversarial Test A: Tampered salt MUST fail Merkle proof
	badSalt := *vouchers[0]
	badSalt.Salt[0] ^= 0x01
	if err := verifier.Redeem(&badSalt); err == nil {
		t.Fatal("SECURITY FAILURE: tampered salt passed PQ Merkle proof!")
	}

	// Adversarial Test B: Tampered nullifier MUST fail Merkle proof
	badNull := *vouchers[0]
	badNull.Nullifier[0] ^= 0x01
	if err := verifier.Redeem(&badNull); err == nil {
		t.Fatal("SECURITY FAILURE: tampered nullifier passed PQ Merkle proof!")
	}

	// Adversarial Test C: Rogue unpinned issuer MUST fail closed
	rogueBatch, rogueProofs, err := IssuePQVoucherBatch("2026-12", rogueID, leaves)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Redeem(&PQAnonymousVoucher{
		Epoch: "2026-12", Salt: commitments[0].Salt, Nullifier: commitments[0].Nullifier,
		Proof: rogueProofs[0], Batch: rogueBatch,
	}); err == nil {
		t.Fatal("SECURITY FAILURE: rogue unpinned issuer PQ voucher accepted!")
	}

	// Adversarial Test D: Undersized anonymity set (BatchSize=2 < MinAnonymitySet=4) MUST fail closed
	tinyBatch, tinyProofs, err := IssuePQVoucherBatch("2026-12", issuerID, leaves[:2])
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Redeem(&PQAnonymousVoucher{
		Epoch: "2026-12", Salt: commitments[0].Salt, Nullifier: commitments[0].Nullifier,
		Proof: tinyProofs[0], Batch: tinyBatch,
	}); err == nil {
		t.Fatal("SECURITY FAILURE: undersized anonymity batch was accepted!")
	}

	// 2. Concurrent 16-goroutine double-spend race on voucher #0 -> EXACTLY 1 wins!
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := verifier.Redeem(vouchers[0]); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("PQ VOUCHER DOUBLE-SPEND FAILURE: expected 1 winner, got %d", wins)
	}

	// Remaining 6 vouchers (indices 1..6, including odd tail leaf #6) MUST all redeem cleanly
	for i := 1; i < batchSize; i++ {
		if err := verifier.Redeem(vouchers[i]); err != nil {
			t.Fatalf("valid PQ voucher #%d failed redeem: %v", i, err)
		}
	}
	t.Logf("[ZERO-RSA PQ ANONYMOUS MERKLE VOUCHER PASS] 7/7 odd-batch SLH-DSA+ML-DSA-87+SHA3-256 vouchers verified, all 4 attacks + 16x race blocked!")
}

func TestZeroLatticeSPOFMixnetEpochExpiryAndHQCBitFlip(t *testing.T) {
	node, err := StartMixNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	nowEp := CurrentMixEpoch(time.Now())
	hops := []MixHopSpec{{Node: node.Public(), DelayMs: 0}}

	// 1. Expired epoch (nowEp - 2) MUST be rejected fail-closed
	expiredPkt, err := BuildPQMixPacketAtEpoch(nowEp-2, hops, []byte("expired"))
	if err != nil {
		t.Fatal(err)
	}
	if err := node.ProcessPacket(expiredPkt); err == nil {
		t.Fatal("SECURITY FAILURE: expired mixnet epoch packet was accepted!")
	}

	// 2. Future epoch (nowEp + 2) MUST be rejected fail-closed
	futurePkt, err := BuildPQMixPacketAtEpoch(nowEp+2, hops, []byte("future"))
	if err != nil {
		t.Fatal(err)
	}
	if err := node.ProcessPacket(futurePkt); err == nil {
		t.Fatal("SECURITY FAILURE: future mixnet epoch packet was accepted!")
	}
	if node.ExpiredBlocked.Load() != 2 {
		t.Fatalf("expected 2 expired/future blocks, got %d", node.ExpiredBlocked.Load())
	}

	// 3. 1-bit flip inside the HQC-256 ciphertext region (offset 2000) MUST trigger FO implicit rejection + AEAD fail!
	validPkt, err := BuildPQMixPacketAtEpoch(nowEp, hops, []byte("hqc-tamper-check"))
	if err != nil {
		t.Fatal(err)
	}
	hqcFlipped := bytes.Clone(validPkt)
	hqcFlipped[2000] ^= 0x80
	if err := node.ProcessPacket(hqcFlipped); err == nil {
		t.Fatal("SECURITY FAILURE: 1-bit flip inside HQC-256 ciphertext was accepted!")
	}
}

func TestQIP01DeterministicConformanceVectors(t *testing.T) {
	// Deterministic Vector 1: PQ Anonymous Voucher Leaf Commitment
	salt := bytes.Repeat([]byte{0x11}, 32)
	nullifier := bytes.Repeat([]byte{0x22}, 32)
	leaf1 := ComputePQVoucherLeaf("2026-12", salt, nullifier)
	leaf2 := ComputePQVoucherLeaf("2026-12", salt, nullifier)
	if !bytes.Equal(leaf1[:], leaf2[:]) {
		t.Fatal("ComputePQVoucherLeaf is non-deterministic")
	}
	// Changing epoch MUST domain-separate leaf commitment
	leafDiffEpoch := ComputePQVoucherLeaf("2027-01", salt, nullifier)
	if bytes.Equal(leaf1[:], leafDiffEpoch[:]) {
		t.Fatal("ComputePQVoucherLeaf failed epoch domain separation")
	}

	// Deterministic Vector 2: Triple-Family Mixnet Key Schedule (X25519 + ML-KEM-1024 + HQC-256)
	k1, n1, r1 := DeriveMixHopKeys(1000, salt, nullifier, salt, salt, nullifier, salt)
	k2, n2, r2 := DeriveMixHopKeys(1000, salt, nullifier, salt, salt, nullifier, salt)
	if k1 != k2 || n1 != n2 || r1 != r2 {
		t.Fatal("DeriveMixHopKeys is non-deterministic")
	}
	// Changing ONLY HQC-256 shared secret MUST completely change derived AEAD key (Zero-Lattice-SPOF binding!)
	hqcAlt := bytes.Repeat([]byte{0x33}, 32)
	kAlt, _, _ := DeriveMixHopKeys(1000, salt, nullifier, hqcAlt, salt, nullifier, salt)
	if k1 == kAlt {
		t.Fatal("DeriveMixHopKeys failed to bind HQC-256 shared secret!")
	}

	// Deterministic Vector 3: Stealth Knock HMAC-SHA3-256
	mac1 := stealthKnockMAC(salt, nullifier[:16], 59000000)
	mac2 := stealthKnockMAC(salt, nullifier[:16], 59000000)
	if !bytes.Equal(mac1, mac2) || len(mac1) != 32 {
		t.Fatal("stealthKnockMAC conformance check failed")
	}

	t.Logf("[QIP-01 CONFORMANCE VECTORS PASS] leaf=%s... mixKey=%s... stealthMAC=%s...",
		hex.EncodeToString(leaf1[:8]), hex.EncodeToString(k1[:8]), hex.EncodeToString(mac1[:8]))
}
