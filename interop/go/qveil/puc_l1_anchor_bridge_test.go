package qveil

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/sha3"
)

func goldenTestReceipt() *PUCJobReceipt {
	var inRoot, outRoot [32]byte
	for i := range inRoot {
		inRoot[i] = byte(0x10 + i)
		outRoot[i] = byte(0xa0 + i)
	}
	return &PUCJobReceipt{
		JobID:            "puc-golden-vector-001",
		WorkerID:         strings.Repeat("ab", 32),
		JobClass:         PUCJobClassInferenceVerify,
		InputMerkleRoot:  inRoot,
		OutputMerkleRoot: outRoot,
		ComputeUnits:     1024,
		CompletedAtUnix:  1798675200,
		DeadlineUnix:     1798678800,
		NonceHex:         "00112233445566778899aabbccddeeff0123456789abcdef0123456789abcdef",
		WorkerPub: PublicIdentity{
			Role:  "puc_worker",
			IDHex: strings.Repeat("ab", 32),
		},
	}
}

func cborHeadTest(b *bytes.Buffer, major byte, n uint64) {
	switch {
	case n < 24:
		b.WriteByte(major<<5 | byte(n))
	case n <= 255:
		b.Write([]byte{major<<5 | 24, byte(n)})
	case n <= 65535:
		b.WriteByte(major<<5 | 25)
		b.Write([]byte{byte(n >> 8), byte(n)})
	default:
		b.WriteByte(major<<5 | 26)
		b.Write([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
	}
}

func cborTextTest(b *bytes.Buffer, s string) {
	cborHeadTest(b, 3, uint64(len(s)))
	b.WriteString(s)
}

func cborBytesTest(b *bytes.Buffer, p []byte) {
	cborHeadTest(b, 2, uint64(len(p)))
	b.Write(p)
}

func cborUintTest(b *bytes.Buffer, v uint64) {
	cborHeadTest(b, 0, v)
}

func TestPUCL1Anchor_QuantumBlockchainGoldenVector48ByteSHA3_384(t *testing.T) {
	r := goldenTestReceipt()
	const requester = "puc1goldenrequester000000000000000000"

	rec, err := ToQuantumBlockchainRecord(r, WithQBRequester(requester), WithQBCredits(10240))
	if err != nil {
		t.Fatalf("ToQuantumBlockchainRecord: %v", err)
	}
	if err := ValidateQuantumBlockchainRecord(rec); err != nil {
		t.Fatalf("ValidateQuantumBlockchainRecord: %v", err)
	}

	// Independently build RFC 8949 canonical CBOR matching quantum_blockchain/x/jobs/types/external.go
	// exact key order: length-first, then lexicographic across all 18 consensus fields.
	var wantCBOR bytes.Buffer
	cborHeadTest(&wantCBOR, 5, 18) // map(18)

	// len 5: "nonce"
	cborTextTest(&wantCBOR, "nonce")
	cborBytesTest(&wantCBOR, rec.Nonce[:])
	// len 6: "shards"
	cborTextTest(&wantCBOR, "shards")
	cborUintTest(&wantCBOR, 1)
	// len 9: "input_uri"
	cborTextTest(&wantCBOR, "input_uri")
	cborTextTest(&wantCBOR, rec.InputURI)
	// len 10: "adapter_id", "input_blob"
	cborTextTest(&wantCBOR, "adapter_id")
	cborTextTest(&wantCBOR, "qveil.puc.inference_verify")
	cborTextTest(&wantCBOR, "input_blob")
	cborBytesTest(&wantCBOR, nil)
	// len 13: "inputs_digest"
	cborTextTest(&wantCBOR, "inputs_digest")
	cborBytesTest(&wantCBOR, rec.InputsDigest[:])
	// len 14: "execution_kind", "outputs_digest"
	cborTextTest(&wantCBOR, "execution_kind")
	cborUintTest(&wantCBOR, uint64(QBExecutionKindNewExecution))
	cborTextTest(&wantCBOR, "outputs_digest")
	cborBytesTest(&wantCBOR, rec.OutputsDigest[:])
	// len 15: "adapter_version", "claim_bond_apuc"
	cborTextTest(&wantCBOR, "adapter_version")
	cborUintTest(&wantCBOR, 1)
	cborTextTest(&wantCBOR, "claim_bond_apuc")
	cborTextTest(&wantCBOR, "0")
	// len 17: "prior_receipt_ref"
	cborTextTest(&wantCBOR, "prior_receipt_ref")
	wantCBOR.WriteByte(0xf6) // CBOR null
	// len 18: "environment_digest", "input_availability"
	cborTextTest(&wantCBOR, "environment_digest")
	cborBytesTest(&wantCBOR, rec.EnvironmentDigest[:])
	cborTextTest(&wantCBOR, "input_availability")
	cborUintTest(&wantCBOR, uint64(QBInputAvailabilityContentAddressedURI))
	// len 19: "claimed_result_root", "environment_binding"
	cborTextTest(&wantCBOR, "claimed_result_root")
	cborBytesTest(&wantCBOR, rec.ClaimedResultRoot[:])
	cborTextTest(&wantCBOR, "environment_binding")
	cborUintTest(&wantCBOR, uint64(QBEnvironmentBindingDeclared))
	// len 20: "adapter_profile_root"
	cborTextTest(&wantCBOR, "adapter_profile_root")
	cborBytesTest(&wantCBOR, rec.AdapterProfileRoot[:])
	// len 23: "environment_attestation", "production_event_digest"
	cborTextTest(&wantCBOR, "environment_attestation")
	cborBytesTest(&wantCBOR, nil)
	cborTextTest(&wantCBOR, "production_event_digest")
	cborBytesTest(&wantCBOR, nil)

	gotCBOR, err := rec.CanonicalCBOR()
	if err != nil {
		t.Fatalf("rec.CanonicalCBOR: %v", err)
	}
	if !bytes.Equal(gotCBOR, wantCBOR.Bytes()) {
		t.Fatalf("CanonicalCBOR golden mismatch:\ngot:  %x\nwant: %x", gotCBOR, wantCBOR.Bytes())
	}

	// Verify exact 48-byte SHA3-384 ExternalRecordRoot under domain "PUC-EXTERNAL-RECORD-v1\x00".
	wantRootInput := append(append([]byte("PUC-EXTERNAL-RECORD-v1"), 0x00), wantCBOR.Bytes()...)
	wantRoot := sha3.Sum384(wantRootInput)
	if rec.ExternalRecordRoot != wantRoot {
		t.Fatalf("ExternalRecordRoot mismatch:\ngot:  %x\nwant: %x", rec.ExternalRecordRoot, wantRoot)
	}
	if len(rec.ExternalRecordRoot) != 48 || len(rec.ExternalRecordRootHex) != 96 {
		t.Fatalf("expected 48-byte / 96-hex SHA3-384 ExternalRecordRoot")
	}

	// Verify exact 48-byte SHA3-384 DerivedJobID under domain "PUC-EXTERNAL-JOB-ID-v1\x00".
	var wantJobCBOR bytes.Buffer
	cborHeadTest(&wantJobCBOR, 5, 2)
	cborTextTest(&wantJobCBOR, "requester")
	cborTextTest(&wantJobCBOR, requester)
	cborTextTest(&wantJobCBOR, "external_record_root")
	cborBytesTest(&wantJobCBOR, wantRoot[:])
	wantJobID := sha3.Sum384(append(append([]byte("PUC-EXTERNAL-JOB-ID-v1"), 0x00), wantJobCBOR.Bytes()...))
	if rec.DerivedJobID != wantJobID {
		t.Fatalf("DerivedJobID mismatch:\ngot:  %x\nwant: %x", rec.DerivedJobID, wantJobID)
	}

	// Verify exact ExternalSemanticKey under domain "PUC-EXTERNAL-SEMANTIC-v1.1\x00".
	semKey, err := rec.ExternalSemanticKey()
	if err != nil {
		t.Fatalf("ExternalSemanticKey: %v", err)
	}
	var wantSemCBOR bytes.Buffer
	cborHeadTest(&wantSemCBOR, 5, 5)
	cborTextTest(&wantSemCBOR, "requester")
	cborTextTest(&wantSemCBOR, requester)
	cborTextTest(&wantSemCBOR, "inputs_digest")
	cborBytesTest(&wantSemCBOR, rec.InputsDigest[:])
	cborTextTest(&wantSemCBOR, "environment_digest")
	cborBytesTest(&wantSemCBOR, rec.EnvironmentDigest[:])
	cborTextTest(&wantSemCBOR, "claimed_result_root")
	cborBytesTest(&wantSemCBOR, rec.ClaimedResultRoot[:])
	cborTextTest(&wantSemCBOR, "adapter_profile_root")
	cborBytesTest(&wantSemCBOR, rec.AdapterProfileRoot[:])
	wantSemKey := sha3.Sum384(append(append([]byte("PUC-EXTERNAL-SEMANTIC-v1.1"), 0x00), wantSemCBOR.Bytes()...))
	if semKey != wantSemKey {
		t.Fatalf("ExternalSemanticKey mismatch:\ngot:  %x\nwant: %x", semKey, wantSemKey)
	}

	// Verify ExternalRecordSignatureCBOR matches ExternalRecordSignatureObject ("job_id", "requester", "external_record_root").
	sigCBOR, err := rec.ExternalRecordSignatureCBOR()
	if err != nil {
		t.Fatalf("ExternalRecordSignatureCBOR: %v", err)
	}
	var wantSigCBOR bytes.Buffer
	cborHeadTest(&wantSigCBOR, 5, 3)
	cborTextTest(&wantSigCBOR, "job_id")
	cborBytesTest(&wantSigCBOR, rec.DerivedJobID[:])
	cborTextTest(&wantSigCBOR, "requester")
	cborTextTest(&wantSigCBOR, requester)
	cborTextTest(&wantSigCBOR, "external_record_root")
	cborBytesTest(&wantSigCBOR, rec.ExternalRecordRoot[:])
	if !bytes.Equal(sigCBOR, wantSigCBOR.Bytes()) {
		t.Fatalf("ExternalRecordSignatureCBOR mismatch:\ngot:  %x\nwant: %x", sigCBOR, wantSigCBOR.Bytes())
	}

	// Verify JSON marshaling round-trip & tokenomics fields.
	rawJSON, err := rec.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if decoded["external_record_root_hex"] != rec.ExternalRecordRootHex {
		t.Fatalf("JSON external_record_root_hex mismatch")
	}
	if decoded["derived_job_id_hex"] != rec.DerivedJobIDHex {
		t.Fatalf("JSON derived_job_id_hex mismatch")
	}
	if decoded["claim_bond_apuc"] != "0" {
		t.Fatalf("JSON claim_bond_apuc=%v want \"0\"", decoded["claim_bond_apuc"])
	}
	if decoded["settlement_model"] != SettlementModelConsumptionOnly {
		t.Fatalf("JSON settlement_model=%v want %q", decoded["settlement_model"], SettlementModelConsumptionOnly)
	}
	if decoded["staking_yield_bps"] != float64(0) || decoded["consensus_weight"] != float64(0) {
		t.Fatalf("JSON tokenomics guardrail mismatch: staking=%v weight=%v", decoded["staking_yield_bps"], decoded["consensus_weight"])
	}

	// Verify BuildCommitReceiptPayload enforces quantum_blockchain design D-E4:
	// output_root MUST equal external_record.claimed_result_root (NOT outputs_digest).
	providerRoot := sha3.Sum384([]byte("golden-provider-root"))
	commitPayload, err := rec.BuildCommitReceiptPayload("puc1provider000000", providerRoot, 1, 8, 8)
	if err != nil {
		t.Fatalf("BuildCommitReceiptPayload: %v", err)
	}
	if commitPayload.OutputRoot != rec.ClaimedResultRoot || commitPayload.OutputRootHex != rec.ClaimedResultRootHex {
		t.Fatalf("CommitReceipt OutputRoot must equal ClaimedResultRoot per quantum_blockchain externalCommitGuard")
	}
	if commitPayload.OutputRoot == rec.OutputsDigest {
		t.Fatalf("OutputsDigest and ClaimedResultRoot unexpectedly collided")
	}
}

func TestPUCL1Anchor_SolanaCreatePQAnchorGoldenVectorAndBorshLayout(t *testing.T) {
	r := goldenTestReceipt()
	payer := makeRandomSolanaPubkeyB58(t)
	anchorPDA := makeRandomSolanaPubkeyB58(t)
	configPDA := makeRandomSolanaPubkeyB58(t)
	subATA := makeRandomSolanaPubkeyB58(t)
	treasuryATA := makeRandomSolanaPubkeyB58(t)
	referrerATA := makeRandomSolanaPubkeyB58(t)

	const seq uint64 = 0x0102030405060708 // asymmetric u64 proves exact little-endian Borsh byte order
	const uri = "puc://v1/inference_verify/golden-vector"

	ix, err := ToSolanaPQAnchorInstruction(
		r,
		SolanaTSOTCHKEPQCProgramID,
		payer,
		anchorPDA,
		WithSolanaTSASequence(seq),
		WithSolanaMetadataURI(uri),
		WithSolanaAccounts(configPDA, SolanaTSOTCHKEMint, subATA, treasuryATA, referrerATA),
	)
	if err != nil {
		t.Fatalf("ToSolanaPQAnchorInstruction: %v", err)
	}
	if err := ValidateSolanaPQAnchorInstruction(ix); err != nil {
		t.Fatalf("ValidateSolanaPQAnchorInstruction: %v", err)
	}

	// 1. Exact 8-byte Anchor discriminator = sha256("global:create_pq_anchor")[0..8].
	discHash := sha256.Sum256([]byte("global:create_pq_anchor"))
	wantDisc := discHash[:8]
	if !bytes.Equal(ix.Discriminator[:], wantDisc) {
		t.Fatalf("discriminator mismatch: got %x want %x", ix.Discriminator[:], wantDisc)
	}
	if ix.DiscriminatorHex != hex.EncodeToString(wantDisc) {
		t.Fatalf("discriminatorHex mismatch: got %s want %x", ix.DiscriminatorHex, wantDisc)
	}

	// 2. Independently recompute 32-byte SHA3-256 root_hash under QVEIL-SOLANA-PQ-ANCHOR-V1:.
	receiptDigest, err := PUCReceiptDigest(r)
	if err != nil {
		t.Fatalf("PUCReceiptDigest: %v", err)
	}
	var numBuf [16]byte
	binary.BigEndian.PutUint64(numBuf[0:8], r.ComputeUnits)
	binary.BigEndian.PutUint64(numBuf[8:16], uint64(r.CompletedAtUnix))
	h := sha3.New256()
	_, _ = h.Write([]byte("QVEIL-SOLANA-PQ-ANCHOR-V1:"))
	_, _ = h.Write(receiptDigest[:])
	_, _ = h.Write(r.InputMerkleRoot[:])
	_, _ = h.Write(r.OutputMerkleRoot[:])
	_, _ = h.Write(numBuf[:])
	var wantRoot [32]byte
	copy(wantRoot[:], h.Sum(nil))
	if ix.RootHash != wantRoot {
		t.Fatalf("Solana root_hash mismatch:\ngot:  %x\nwant: %x", ix.RootHash, wantRoot)
	}

	// 3. Exact Borsh binary layout verification byte-for-byte.
	var wantData bytes.Buffer
	wantData.Write(wantDisc)
	wantData.Write(wantRoot[:])
	wantData.Write([]byte{0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01}) // u64 LE
	var uriLenLE [4]byte
	binary.LittleEndian.PutUint32(uriLenLE[:], uint32(len(uri)))
	wantData.Write(uriLenLE[:])
	wantData.WriteString(uri)
	if !bytes.Equal(ix.Data, wantData.Bytes()) {
		t.Fatalf("Borsh instruction data mismatch:\ngot:  %x\nwant: %x", ix.Data, wantData.Bytes())
	}

	// 4. Verify optional referrer account meta when present (writable) vs absent (programID readonly).
	if ix.Accounts[6].Pubkey != referrerATA || !ix.Accounts[6].IsWritable {
		t.Fatalf("expected writable referrer ATA, got %+v", ix.Accounts[6])
	}
	ixNoRef, err := ToSolanaPQAnchorInstruction(
		r,
		"", // defaults to SolanaTSOTCHKEPQCProgramID
		payer,
		anchorPDA,
		WithSolanaTSASequence(seq),
		WithSolanaMetadataURI(uri),
		WithSolanaAccounts(configPDA, SolanaTSOTCHKEMint, subATA, treasuryATA, ""),
	)
	if err != nil {
		t.Fatalf("ToSolanaPQAnchorInstruction(no referrer): %v", err)
	}
	if ixNoRef.ProgramID != SolanaTSOTCHKEPQCProgramID || ixNoRef.Accounts[6].Pubkey != SolanaTSOTCHKEPQCProgramID || ixNoRef.Accounts[6].IsWritable {
		t.Fatalf("expected Anchor programID readonly placeholder for omitted referrer, got %+v", ixNoRef.Accounts[6])
	}

	// 5. DecodeSolanaPQAnchorData negative checks (corrupt discriminator, truncated, trailing bytes, invalid UTF-8).
	badDisc := append([]byte(nil), ix.Data...)
	badDisc[0] ^= 0x01
	if _, _, _, err := DecodeSolanaPQAnchorData(badDisc); !errors.Is(err, ErrInvalidAnchorInstructionData) {
		t.Fatalf("expected ErrInvalidAnchorInstructionData on bad discriminator, got %v", err)
	}
	if _, _, _, err := DecodeSolanaPQAnchorData(ix.Data[:51]); !errors.Is(err, ErrInvalidAnchorInstructionData) {
		t.Fatalf("expected ErrInvalidAnchorInstructionData on truncated buffer, got %v", err)
	}
	if _, _, _, err := DecodeSolanaPQAnchorData(append(append([]byte(nil), ix.Data...), 0x00)); !errors.Is(err, ErrInvalidAnchorInstructionData) {
		t.Fatalf("expected ErrInvalidAnchorInstructionData on trailing bytes, got %v", err)
	}
	badUTF8 := append([]byte(nil), ix.Data...)
	badUTF8[len(badUTF8)-1] = 0xff
	if _, _, _, err := DecodeSolanaPQAnchorData(badUTF8); !errors.Is(err, ErrInvalidAnchorInstructionData) {
		t.Fatalf("expected ErrInvalidAnchorInstructionData on invalid UTF-8 URI, got %v", err)
	}

	// 6. Tokenomics legal guardrail check.
	if ix.EconomicModel != SolanaEconomicModelBurnForCredits || ix.StakingYieldBps != 0 || ix.ConsensusWeight != 0 {
		t.Fatalf("tokenomics guardrail mismatch: %+v", ix)
	}
}

func TestPUCL1Anchor_NegativeRejectTamperedQuorumTokenomicsZeroRoots(t *testing.T) {
	worker, err := GenerateScopedIdentity("puc_worker")
	if err != nil {
		t.Fatal(err)
	}
	v1, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatal(err)
	}
	v2, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatal(err)
	}
	rogue, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatal(err)
	}

	trusted := map[string]PublicIdentity{
		v1.IDHex: v1.Public(),
		v2.IDHex: v2.Public(),
	}
	now := time.Now().UTC().Unix()
	receipt, _, _ := makeWave122SignedReceipt(t, worker, now, 300)
	att1, err := SignPUCVerifierAttestation(v1, receipt)
	if err != nil {
		t.Fatal(err)
	}
	att2, err := SignPUCVerifierAttestation(v2, receipt)
	if err != nil {
		t.Fatal(err)
	}
	rogueAtt, err := SignPUCVerifierAttestation(rogue, receipt)
	if err != nil {
		t.Fatal(err)
	}
	payer := makeRandomSolanaPubkeyB58(t)
	anchorPDA := makeRandomSolanaPubkeyB58(t)

	// 1. Reject tampered receipt (ComputeUnits altered +1) on BOTH QB and Solana verified bridges.
	tampered := *receipt
	tampered.ComputeUnits++
	if _, err := BridgeVerifiedPUCReceiptToQuantumBlockchain(&tampered, worker.Public(), []PUCVerifierAttestation{att1, att2}, 2, trusted); !errors.Is(err, ErrPUCInvalidSignature) {
		t.Fatalf("expected ErrPUCInvalidSignature on tampered QB receipt, got %v", err)
	}
	if _, err := BridgeVerifiedPUCReceiptToSolana(&tampered, worker.Public(), []PUCVerifierAttestation{att1, att2}, 2, trusted, SolanaTSOTCHKEPQCProgramID, payer, anchorPDA); !errors.Is(err, ErrPUCInvalidSignature) {
		t.Fatalf("expected ErrPUCInvalidSignature on tampered Solana receipt, got %v", err)
	}

	// 2. Reject missing verifier quorum, empty trusted set, duplicate verifier, self-attestation, untrusted verifier.
	if _, err := BridgeVerifiedPUCReceiptToQuantumBlockchain(receipt, worker.Public(), []PUCVerifierAttestation{att1, att2}, 2, nil); !errors.Is(err, ErrNoTrustedVerifiers) {
		t.Fatalf("expected ErrNoTrustedVerifiers with empty trusted set, got %v", err)
	}
	if _, err := BridgeVerifiedPUCReceiptToQuantumBlockchain(receipt, worker.Public(), nil, 2, trusted); !errors.Is(err, ErrPUCInsufficientQuorum) {
		t.Fatalf("expected ErrPUCInsufficientQuorum with nil attestations, got %v", err)
	}
	if _, err := BridgeVerifiedPUCReceiptToQuantumBlockchain(receipt, worker.Public(), []PUCVerifierAttestation{att1}, 2, trusted); !errors.Is(err, ErrPUCInsufficientQuorum) {
		t.Fatalf("expected ErrPUCInsufficientQuorum with 1/2 attestations, got %v", err)
	}
	if _, err := BridgeVerifiedPUCReceiptToQuantumBlockchain(receipt, worker.Public(), []PUCVerifierAttestation{att1, att1}, 2, trusted); !errors.Is(err, ErrPUCInsufficientQuorum) {
		t.Fatalf("expected ErrPUCInsufficientQuorum with duplicate verifier, got %v", err)
	}
	if _, err := BridgeVerifiedPUCReceiptToQuantumBlockchain(receipt, worker.Public(), []PUCVerifierAttestation{att1, rogueAtt}, 2, trusted); !errors.Is(err, ErrPUCInsufficientQuorum) || !errors.Is(err, ErrPUCUntrustedVerifier) {
		t.Fatalf("expected ErrPUCInsufficientQuorum + ErrPUCUntrustedVerifier with rogue verifier, got %v", err)
	}
	if _, err := BridgeVerifiedPUCReceiptToSolana(receipt, worker.Public(), []PUCVerifierAttestation{att1, rogueAtt}, 2, trusted, SolanaTSOTCHKEPQCProgramID, payer, anchorPDA); !errors.Is(err, ErrPUCInsufficientQuorum) || !errors.Is(err, ErrPUCUntrustedVerifier) {
		t.Fatalf("expected ErrPUCInsufficientQuorum + ErrPUCUntrustedVerifier on Solana bridge, got %v", err)
	}

	// Self-attestation by worker MUST fail even if worker were mistakenly added to trusted set.
	dig, _ := PUCReceiptDigest(receipt)
	selfDig, _ := pucVerifierAttestDigest(dig, worker.IDHex)
	selfAtt := PUCVerifierAttestation{
		VerifierID:  worker.IDHex,
		VerifierPub: worker.Public(),
		Signature:   worker.DualSign(selfDig[:]),
	}
	trustedWithWorker := map[string]PublicIdentity{
		v1.IDHex:     v1.Public(),
		worker.IDHex: worker.Public(),
	}
	if _, err := BridgeVerifiedPUCReceiptToQuantumBlockchain(receipt, worker.Public(), []PUCVerifierAttestation{att1, selfAtt}, 2, trustedWithWorker); !errors.Is(err, ErrPUCInsufficientQuorum) {
		t.Fatalf("expected ErrPUCInsufficientQuorum on worker self-attestation, got %v", err)
	}

	// 3. Reject zero Merkle roots in PUCJobReceipt.
	zeroIn := *receipt
	zeroIn.InputMerkleRoot = [32]byte{}
	if _, err := ToQuantumBlockchainRecord(&zeroIn); !errors.Is(err, ErrPUCInvalidReceipt) {
		t.Fatalf("expected ErrPUCInvalidReceipt for zero InputMerkleRoot on QB, got %v", err)
	}
	if _, err := ToSolanaPQAnchorInstruction(&zeroIn, SolanaTSOTCHKEPQCProgramID, payer, anchorPDA); !errors.Is(err, ErrPUCInvalidReceipt) {
		t.Fatalf("expected ErrPUCInvalidReceipt for zero InputMerkleRoot on Solana, got %v", err)
	}
	zeroOut := *receipt
	zeroOut.OutputMerkleRoot = [32]byte{}
	if _, err := ToQuantumBlockchainRecord(&zeroOut); !errors.Is(err, ErrPUCInvalidReceipt) {
		t.Fatalf("expected ErrPUCInvalidReceipt for zero OutputMerkleRoot on QB, got %v", err)
	}

	// 4. Reject non-zero StakingYieldBps, non-zero ConsensusWeight, non-zero ClaimBondApuc, and zero L1 roots!
	validRec, err := BridgeVerifiedPUCReceiptToQuantumBlockchain(receipt, worker.Public(), []PUCVerifierAttestation{att1, att2}, 2, trusted, WithQBRequester("puc1validreq"))
	if err != nil {
		t.Fatalf("BridgeVerifiedPUCReceiptToQuantumBlockchain: %v", err)
	}

	badYield := *validRec
	badYield.StakingYieldBps = 500
	if err := ValidateQuantumBlockchainRecord(&badYield); !errors.Is(err, ErrTokenomicsInvariantViolation) {
		t.Fatalf("expected ErrTokenomicsInvariantViolation for StakingYieldBps=500, got %v", err)
	}
	if _, err := badYield.BuildSubmitExternalJobPayload("puc1validreq", "1000", "50", "2000", QBJobDeadlines{
		FundingDeadlineHeight: 10, AssignmentDeadlineHeight: 20, ExecutionDeadlineHeight: 30,
		VerificationDeadlineHeight: 40, SettlementDeadlineHeight: 50, Sequence: 1, ValidUntilHeight: 60,
	}); !errors.Is(err, ErrTokenomicsInvariantViolation) {
		t.Fatalf("BuildSubmitExternalJobPayload must reject StakingYieldBps!=0, got %v", err)
	}

	badWeight := *validRec
	badWeight.ConsensusWeight = 1
	if err := ValidateQuantumBlockchainRecord(&badWeight); !errors.Is(err, ErrTokenomicsInvariantViolation) {
		t.Fatalf("expected ErrTokenomicsInvariantViolation for ConsensusWeight=1, got %v", err)
	}

	badBond := *validRec
	badBond.ClaimBondApuc = "100"
	if err := ValidateQuantumBlockchainRecord(&badBond); !errors.Is(err, ErrTokenomicsInvariantViolation) {
		t.Fatalf("expected ErrTokenomicsInvariantViolation for ClaimBondApuc=\"100\", got %v", err)
	}

	badRoot := *validRec
	badRoot.ClaimedResultRoot = [48]byte{}
	if err := ValidateQuantumBlockchainRecord(&badRoot); !errors.Is(err, ErrZeroL1Root) {
		t.Fatalf("expected ErrZeroL1Root for zero ClaimedResultRoot, got %v", err)
	}

	// Invalid quantum_blockchain jamount strings and zero provider/trace roots must be rejected.
	validDeadlines := QBJobDeadlines{
		FundingDeadlineHeight: 10, AssignmentDeadlineHeight: 20, ExecutionDeadlineHeight: 30,
		VerificationDeadlineHeight: 40, SettlementDeadlineHeight: 50, Sequence: 1, ValidUntilHeight: 60,
	}
	for _, badAmt := range []string{"", "0", "-10", "+10", "0100", "abc"} {
		if _, err := validRec.BuildSubmitExternalJobPayload("puc1validreq", badAmt, "50", "2000", validDeadlines); !errors.Is(err, ErrInvalidQBAmount) {
			t.Fatalf("expected ErrInvalidQBAmount for compute_price=%q, got %v", badAmt, err)
		}
	}
	if _, err := validRec.BuildCommitReceiptPayload("puc1provider", [48]byte{}, 1, 8, 8); !errors.Is(err, ErrZeroL1Root) {
		t.Fatalf("expected ErrZeroL1Root for zero providerRoot, got %v", err)
	}
	if _, err := validRec.BuildCommitReceiptPayload("puc1provider", sha3.Sum384([]byte("p")), 0, 8, 8); err == nil {
		t.Fatalf("expected error for assignmentSequence=0")
	}
	if _, err := validRec.BuildAttestExternalReceiptPayload("puc1attestor", [48]byte{}); !errors.Is(err, ErrZeroL1Root) {
		t.Fatalf("expected ErrZeroL1Root for zero traceRoot, got %v", err)
	}

	// 5. Solana instruction negative validations (non-zero StakingYieldBps, ConsensusWeight, zero RootHash).
	validIx, err := BridgeVerifiedPUCReceiptToSolana(receipt, worker.Public(), []PUCVerifierAttestation{att1, att2}, 2, trusted, SolanaTSOTCHKEPQCProgramID, payer, anchorPDA)
	if err != nil {
		t.Fatalf("BridgeVerifiedPUCReceiptToSolana: %v", err)
	}
	badSolYield := *validIx
	badSolYield.StakingYieldBps = 100
	if err := ValidateSolanaPQAnchorInstruction(&badSolYield); !errors.Is(err, ErrTokenomicsInvariantViolation) {
		t.Fatalf("expected ErrTokenomicsInvariantViolation for Solana StakingYieldBps=100, got %v", err)
	}
	badSolWeight := *validIx
	badSolWeight.ConsensusWeight = 42
	if err := ValidateSolanaPQAnchorInstruction(&badSolWeight); !errors.Is(err, ErrTokenomicsInvariantViolation) {
		t.Fatalf("expected ErrTokenomicsInvariantViolation for Solana ConsensusWeight=42, got %v", err)
	}
	badSolRoot := *validIx
	badSolRoot.RootHash = [32]byte{}
	if err := ValidateSolanaPQAnchorInstruction(&badSolRoot); !errors.Is(err, ErrZeroL1Root) {
		t.Fatalf("expected ErrZeroL1Root for Solana zero RootHash, got %v", err)
	}
}

func TestPUCL1Anchor_CrossCheckWithRealTripleFamilyPQLedgerAndOrderIndependence(t *testing.T) {
	worker, err := GenerateScopedIdentity("puc_worker")
	if err != nil {
		t.Fatal(err)
	}
	v1, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatal(err)
	}
	v2, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatal(err)
	}

	inDAG, err := BuildSwarmDAG([]byte(`{"model":"tsotchke-q4","messages":[{"role":"user","content":"verify post-quantum anchor"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	outDAG, err := BuildSwarmDAG([]byte(`{"id":"chatcmpl-l1","choices":[{"message":{"role":"assistant","content":"verified"}}],"usage":{"total_tokens":128}}`))
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	receipt := &PUCJobReceipt{
		JobID:            "job-l1-crosscheck-001",
		WorkerID:         worker.IDHex,
		JobClass:         PUCJobClassInferenceVerify,
		InputMerkleRoot:  inDAG.Root,
		OutputMerkleRoot: outDAG.Root,
		ComputeUnits:     128,
		CompletedAtUnix:  now.Unix(),
		DeadlineUnix:     now.Unix() + 3600,
		NonceHex:         mustRandomNonceHex(t),
	}
	if err := SignPUCReceipt(worker, receipt); err != nil {
		t.Fatalf("SignPUCReceipt: %v", err)
	}
	if err := VerifyPUCReceiptWithDAGs(receipt, worker.Public(), inDAG, outDAG); err != nil {
		t.Fatalf("VerifyPUCReceiptWithDAGs: %v", err)
	}

	att1, err := SignPUCVerifierAttestation(v1, receipt)
	if err != nil {
		t.Fatal(err)
	}
	att2, err := SignPUCVerifierAttestation(v2, receipt)
	if err != nil {
		t.Fatal(err)
	}

	trusted := map[string]PublicIdentity{
		v1.IDHex: v1.Public(),
		v2.IDHex: v2.Public(),
	}
	walPath := filepath.Join(t.TempDir(), "l1_bridge_ledger.wal.jsonl")
	ledger, err := OpenPUCReceiptLedgerWAL(walPath, PUCLedgerConfig{
		MinQuorum:        2,
		UnitRate:         15,
		MaxReward:        100000,
		TrustedVerifiers: trusted,
		NowFunc:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("OpenPUCReceiptLedgerWAL: %v", err)
	}
	defer ledger.Close()

	reward, err := ledger.VerifyAndSettle(receipt, worker.Public(), []PUCVerifierAttestation{att1, att2})
	if err != nil {
		t.Fatalf("VerifyAndSettle: %v", err)
	}
	if reward != 1920 || ledger.CreditBalance(worker.IDHex) != 1920 {
		t.Fatalf("unexpected ledger reward=%d balance=%d", reward, ledger.CreditBalance(worker.IDHex))
	}
	if _, err := ledger.VerifyAndSettle(receipt, worker.Public(), []PUCVerifierAttestation{att1, att2}); !errors.Is(err, ErrPUCReceiptReplay) {
		t.Fatalf("expected ErrPUCReceiptReplay on duplicate ledger submit, got %v", err)
	}

	// Cross-check verified bridge order-independence: [att1, att2] vs [att2, att1] produce bit-exact L1 records!
	recA, err := BridgeVerifiedPUCReceiptToQuantumBlockchain(
		receipt, worker.Public(), []PUCVerifierAttestation{att1, att2}, 2, trusted,
		WithQBRequester("puc1crosscheck"), WithQBCredits(reward),
	)
	if err != nil {
		t.Fatalf("BridgeVerifiedPUCReceiptToQuantumBlockchain(A): %v", err)
	}
	recB, err := BridgeVerifiedPUCReceiptToQuantumBlockchain(
		receipt, worker.Public(), []PUCVerifierAttestation{att2, att1}, 2, trusted,
		WithQBRequester("puc1crosscheck"), WithQBCredits(reward),
	)
	if err != nil {
		t.Fatalf("BridgeVerifiedPUCReceiptToQuantumBlockchain(B): %v", err)
	}
	if recA.ExternalRecordRoot != recB.ExternalRecordRoot || recA.DerivedJobID != recB.DerivedJobID || recA.VerificationDigest != recB.VerificationDigest {
		t.Fatalf("quorum attestation ordering changed L1 ExternalRecordRoot / DerivedJobID")
	}

	// Build full quantum_blockchain lifecycle payloads from settled receipt.
	submitPayload, err := recA.BuildSubmitExternalJobPayload("puc1crosscheck", "1920", "100", "3840", QBJobDeadlines{
		FundingDeadlineHeight:      100,
		AssignmentDeadlineHeight:   200,
		ExecutionDeadlineHeight:    400,
		VerificationDeadlineHeight: 600,
		SettlementDeadlineHeight:   800,
		Sequence:                   1,
		ValidUntilHeight:           1000,
	})
	if err != nil {
		t.Fatalf("BuildSubmitExternalJobPayload: %v", err)
	}
	commitPayload, err := recA.BuildCommitReceiptPayload("puc1provider01", sha3.Sum384([]byte("provider-01")), 1, 4, 4)
	if err != nil {
		t.Fatalf("BuildCommitReceiptPayload: %v", err)
	}
	if commitPayload.OutputRoot != recA.ClaimedResultRoot {
		t.Fatalf("CommitReceipt OutputRoot must match ClaimedResultRoot")
	}
	attestPayload, err := recA.BuildAttestExternalReceiptPayload("puc1attestor01", commitPayload.TraceRoot)
	if err != nil {
		t.Fatalf("BuildAttestExternalReceiptPayload: %v", err)
	}
	if len(attestPayload.Attestations) != 2 {
		t.Fatalf("expected 2 PQ verifier attestations in AttestExternalReceiptPayload, got %d", len(attestPayload.Attestations))
	}

	// Cross-check verified Solana anchor instruction for the same settled receipt.
	payer := makeRandomSolanaPubkeyB58(t)
	anchorPDA := makeRandomSolanaPubkeyB58(t)
	ix, err := BridgeVerifiedPUCReceiptToSolana(
		receipt, worker.Public(), []PUCVerifierAttestation{att1, att2}, 2, trusted,
		SolanaTSOTCHKEPQCProgramID, payer, anchorPDA,
		WithSolanaTSASequence(uint64(now.Unix())),
	)
	if err != nil {
		t.Fatalf("BridgeVerifiedPUCReceiptToSolana: %v", err)
	}
	if submitPayload.StakingYieldBps != 0 || submitPayload.ConsensusWeight != 0 ||
		commitPayload.StakingYieldBps != 0 || commitPayload.ConsensusWeight != 0 ||
		attestPayload.StakingYieldBps != 0 || attestPayload.ConsensusWeight != 0 ||
		ix.StakingYieldBps != 0 || ix.ConsensusWeight != 0 {
		t.Fatalf("tokenomics guardrail violated in end-to-end settled bridge flow")
	}
}
