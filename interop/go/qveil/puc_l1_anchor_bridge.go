package qveil

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/sha3"
)

// ============================================================================
// CANONICAL PUC RECEIPT -> L1 SETTLEMENT & ANCHOR BRIDGE (WAVE 122C / C-4)
//
// Zero-drift canonical adapters translating Q-Veil Triple-Family PQ
// `PUCJobReceipt` proofs into:
//   1. `quantum_blockchain` `x/jobs` `ExternalExecutionRecord` (48-byte SHA3-384
//      `RootSize = 48`, canonical CBOR commitments, `SubmitExternalJob` /
//      `CommitReceipt` / `AttestExternalReceipt` SDK payloads).
//   2. Solana `tsotchke_pqc_protocol` (`3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu`)
//      `create_pq_anchor(root_hash: [u8; 32], tsa_sequence: u64, metadata_uri: String)`
//      Anchor instruction with exact 8-byte discriminator and Borsh serialization.
//
// TOKENOMICS LEGAL GUARDRAIL:
//   Strictly verifiable compute consumption / payment / credit anchoring
//   (one-way SPL burn-for-credits on Solana, non-transferable compute credits
//   with `claim_bond_apuc = "0"` on quantum_blockchain).
//   ZERO staking yield. ZERO consensus weight.
// ============================================================================

const (
	// QuantumBlockchainRootSize matches `quantum_blockchain/x/jobs/types.RootSize = 48` (SHA3-384).
	QuantumBlockchainRootSize = 48

	// QuantumBlockchainNonceSize matches `quantum_blockchain/x/jobs/types.NonceSize = 32`.
	QuantumBlockchainNonceSize = 32

	// Canonical `quantum_blockchain` x/jobs constants (verified against x/jobs/types/*.go).
	QuantumBlockchainSchemaV1                  = "puc.jobs.v1"
	QuantumBlockchainProfileClassicalOnly      = "classical-only"
	QuantumBlockchainVerificationProfileDevnet = "puc.verification.devnet-certificate.v1"
	QuantumBlockchainExternalRecordSchemaV1    = "puc.external_record.v1"
	QuantumBlockchainExternalRecordRootDomain  = "PUC-EXTERNAL-RECORD-v1"
	QuantumBlockchainExternalJobIDDomain       = "PUC-EXTERNAL-JOB-ID-v1"
	QuantumBlockchainReservedClaimBond         = "0"

	// QuantumBlockchainExecDomain domain-separates Q-Veil -> quantum_blockchain SHA3-384 expansions.
	QuantumBlockchainExecDomain = "QVEIL-QB-EXEC-V1"

	// Exact protobuf enum values from quantum_blockchain/x/adapters/types and x/jobs/types.
	QBInputAvailabilityOnchainBlob         uint32 = 1
	QBInputAvailabilityContentAddressedURI uint32 = 2
	QBEnvironmentBindingDeclared           uint32 = 1
	QBExecutionKindNewExecution            uint32 = 1

	// Solana `tsotchke_pqc_protocol` canonical addresses & limits (verified against QuantumFluxSolana lib.rs).
	SolanaTSOTCHKEPQCProgramID          = "3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu"
	SolanaTSOTCHKEMint                  = "4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump"
	SolanaTSOTCHKETreasury              = "3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc"
	SolanaSPLTokenProgramID             = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
	SolanaSystemProgramID               = "11111111111111111111111111111111"
	SolanaCreatePQAnchorInstructionName = "global:create_pq_anchor"
	SolanaMaxMetadataURILen             = 128
	SolanaPQAnchorDomain                = "QVEIL-SOLANA-PQ-ANCHOR-V1"

	// Tokenomics legal guardrails — consumption & compute credit anchoring ONLY.
	SettlementModelConsumptionOnly    = "consumption_compute_credit_only"
	SolanaEconomicModelBurnForCredits = "one_way_spl_burn_for_compute_credits"
)

var (
	// ErrInvalidSolanaPubkey is returned when a Solana base58 pubkey is malformed or not 32 bytes.
	ErrInvalidSolanaPubkey = errors.New("puc l1 bridge: invalid 32-byte base58 Solana pubkey")

	// ErrSolanaMetadataURITooLong is returned when metadata_uri exceeds MAX_METADATA_URI_LEN (128).
	ErrSolanaMetadataURITooLong = errors.New("puc l1 bridge: Solana metadata_uri exceeds 128-byte limit")

	// ErrInvalidAnchorInstructionData is returned when Borsh anchor data fails decoding or discriminator check.
	ErrInvalidAnchorInstructionData = errors.New("puc l1 bridge: invalid Solana create_pq_anchor instruction data")
)

// ============================================================================
// PART 1: CANONICAL CBOR + SHA3-384 HELPERS (BIT-EXACT WITH quantum_blockchain)
// ============================================================================

type qbCanonicalBytes []byte
type qbCanonicalMap map[string]any

func qbPutCBORHead(b *bytes.Buffer, major byte, n uint64) {
	switch {
	case n < 24:
		b.WriteByte(major<<5 | byte(n))
	case n <= 255:
		b.Write([]byte{major<<5 | 24, byte(n)})
	case n <= 65535:
		b.WriteByte(major<<5 | 25)
		b.Write([]byte{byte(n >> 8), byte(n)})
	case n <= uint64(^uint32(0)):
		b.WriteByte(major<<5 | 26)
		for s := 24; s >= 0; s -= 8 {
			b.WriteByte(byte(n >> s))
		}
	default:
		b.WriteByte(major<<5 | 27)
		for s := 56; s >= 0; s -= 8 {
			b.WriteByte(byte(n >> s))
		}
	}
}

// qbEncodeCanonicalCBOR matches quantum_blockchain/pkg/canonical.Encode bit-for-bit:
// deterministic CBOR with RFC 8949 canonical map key sorting (length-first, then lexicographic).
func qbEncodeCanonicalCBOR(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := qbEncodeCBORValue(&b, v, 0); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func qbEncodeCBORValue(b *bytes.Buffer, v any, depth int) error {
	if depth > 32 {
		return errors.New("qb canonical cbor: nesting depth exceeded")
	}
	switch x := v.(type) {
	case nil:
		b.WriteByte(0xf6)
	case bool:
		if x {
			b.WriteByte(0xf5)
		} else {
			b.WriteByte(0xf4)
		}
	case string:
		if !utf8.ValidString(x) {
			return errors.New("qb canonical cbor: invalid utf-8 string")
		}
		qbPutCBORHead(b, 3, uint64(len(x)))
		b.WriteString(x)
	case []byte:
		qbPutCBORHead(b, 2, uint64(len(x)))
		b.Write(x)
	case qbCanonicalBytes:
		qbPutCBORHead(b, 2, uint64(len(x)))
		b.Write(x)
	case uint64:
		qbPutCBORHead(b, 0, x)
	case uint32:
		qbPutCBORHead(b, 0, uint64(x))
	case int64:
		if x >= 0 {
			qbPutCBORHead(b, 0, uint64(x))
		} else {
			qbPutCBORHead(b, 1, uint64(-(x + 1)))
		}
	case qbCanonicalMap:
		type kv struct {
			k   string
			enc []byte
		}
		entries := make([]kv, 0, len(x))
		for k := range x {
			enc, err := qbEncodeCanonicalCBOR(k)
			if err != nil {
				return err
			}
			entries = append(entries, kv{k: k, enc: enc})
		}
		sort.Slice(entries, func(i, j int) bool {
			if len(entries[i].enc) != len(entries[j].enc) {
				return len(entries[i].enc) < len(entries[j].enc)
			}
			return bytes.Compare(entries[i].enc, entries[j].enc) < 0
		})
		qbPutCBORHead(b, 5, uint64(len(entries)))
		for _, e := range entries {
			b.Write(e.enc)
			if err := qbEncodeCBORValue(b, x[e.k], depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("qb canonical cbor: unsupported type %T", v)
	}
	return nil
}

// qbHashSHA3_384 matches quantum_blockchain/pkg/canonical.HashSHA3_384 bit-for-bit:
// SHA3-384(domain || 0x00 || payload).
func qbHashSHA3_384(domain string, payload []byte) [QuantumBlockchainRootSize]byte {
	buf := make([]byte, 0, len(domain)+1+len(payload))
	buf = append(buf, []byte(domain)...)
	buf = append(buf, 0x00)
	buf = append(buf, payload...)
	return sha3.Sum384(buf)
}

// qbExpandDomainSHA3_384 computes a domain-separated 48-byte SHA3-384 root under QVEIL-QB-EXEC-V1.
func qbExpandDomainSHA3_384(subDomain string, parts ...[]byte) [QuantumBlockchainRootSize]byte {
	var buf bytes.Buffer
	buf.WriteString(QuantumBlockchainExecDomain)
	buf.WriteByte(':')
	buf.WriteString(subDomain)
	buf.WriteByte(0x00)
	var lenBuf [4]byte
	for _, p := range parts {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(p)))
		buf.Write(lenBuf[:])
		buf.Write(p)
	}
	return sha3.Sum384(buf.Bytes())
}

// ============================================================================
// PART 2: `quantum_blockchain` `x/jobs` ExternalExecutionRecord ADAPTER
// ============================================================================

// QBPQAttestationBundle captures the Triple-Family PQ cryptographic proof attached
// to a bridged PUC execution record (worker signature + independent verifier quorum).
type QBPQAttestationBundle struct {
	WorkerID        string                   `json:"worker_id"`
	WorkerPub       PublicIdentity           `json:"worker_pub"`
	WorkerSig       DualSig                  `json:"worker_sig"`
	Attestations    []PUCVerifierAttestation `json:"attestations,omitempty"`
	ReceiptDigest32 [32]byte                 `json:"-"`
	ReceiptDigestHex string                  `json:"receipt_digest_blake2b256_hex"`
}

// QuantumBlockchainExternalRecord is the canonical, zero-drift representation of a
// Q-Veil `PUCJobReceipt` mapped onto `quantum_blockchain/x/jobs/types.ExternalExecutionRecord`
// (exact `RootSize = 48` SHA3-384 roots, `NonceSize = 32`, `ClaimBondApuc = "0"`).
type QuantumBlockchainExternalRecord struct {
	// Exact quantum_blockchain/x/jobs ExternalExecutionRecord fields (1..18)
	SchemaID               string   `json:"schema_id"`
	AdapterID              string   `json:"adapter_id"`
	AdapterVersion         uint64   `json:"adapter_version"`
	AdapterProfileRoot     [48]byte `json:"-"`
	AdapterProfileRootHex  string   `json:"adapter_profile_root_hex"`
	InputsDigest           [48]byte `json:"-"`
	InputsDigestHex        string   `json:"inputs_digest_hex"`
	InputAvailability      uint32   `json:"input_availability"`
	InputBlob              []byte   `json:"input_blob,omitempty"`
	InputURI               string   `json:"input_uri"`
	EnvironmentDigest      [48]byte `json:"-"`
	EnvironmentDigestHex   string   `json:"environment_digest_hex"`
	EnvironmentBinding     uint32   `json:"environment_binding"`
	EnvironmentAttestation []byte   `json:"environment_attestation,omitempty"`
	OutputsDigest          [48]byte `json:"-"`
	OutputsDigestHex       string   `json:"outputs_digest_hex"`
	ClaimedResultRoot      [48]byte `json:"-"`
	ClaimedResultRootHex   string   `json:"claimed_result_root_hex"`
	Shards                 uint64   `json:"shards"`
	Nonce                  [32]byte `json:"-"`
	NonceHex               string   `json:"nonce_hex"`
	ClaimBondApuc          string   `json:"claim_bond_apuc"`
	ExecutionKind          uint32   `json:"execution_kind"`

	// Derived quantum_blockchain consensus commitments (exact ExternalRecordRoot & ExternalJobID)
	ExternalRecordRoot    [48]byte `json:"-"`
	ExternalRecordRootHex string   `json:"external_record_root_hex"`
	DerivedJobID          [48]byte `json:"-"`
	DerivedJobIDHex       string   `json:"derived_job_id_hex"`
	Requester             string   `json:"requester"`

	// Q-Veil execution & verification metadata
	SourceJobID          string                `json:"source_job_id"`
	WorkerID             string                `json:"worker_id"`
	JobClass             PUCJobClass           `json:"job_class"`
	JobClassName         string                `json:"job_class_name"`
	ModelDatasetDigest   [48]byte              `json:"-"`
	ModelDatasetDigestHex string               `json:"model_dataset_digest_hex"`
	VerificationDigest   [48]byte              `json:"-"`
	VerificationDigestHex string               `json:"verification_digest_hex"`
	ComputeUnits         uint64                `json:"compute_units"`
	Credits              uint64                `json:"credits"`
	CompletedAtUnix      int64                 `json:"completed_at_unix"`
	DeadlineUnix         int64                 `json:"deadline_unix"`
	PQAttestationBundle  QBPQAttestationBundle `json:"pq_attestation_bundle"`

	// Tokenomics legal guardrail: consumption / compute credit anchoring ONLY.
	SettlementModel string `json:"settlement_model"`
	StakingYieldBps uint16 `json:"staking_yield_bps"`
	ConsensusWeight uint64 `json:"consensus_weight"`
}

// QBRecordOption customizes optional fields when converting a PUCJobReceipt to a
// QuantumBlockchainExternalRecord.
type QBRecordOption func(*qbRecordOptions)

type qbRecordOptions struct {
	requester      string
	adapterVersion uint64
	inputURI       string
	credits        uint64
	attestations   []PUCVerifierAttestation
}

// WithQBRequester sets the on-chain quantum_blockchain requester address used to derive ExternalJobID.
func WithQBRequester(requester string) QBRecordOption {
	return func(o *qbRecordOptions) { o.requester = strings.TrimSpace(requester) }
}

// WithQBAdapterVersion sets the x/adapters profile version (defaults to 1).
func WithQBAdapterVersion(version uint64) QBRecordOption {
	return func(o *qbRecordOptions) {
		if version > 0 {
			o.adapterVersion = version
		}
	}
}

// WithQBInputURI overrides the content-addressed SwarmDAG input URI (must be <= 256 UTF-8 bytes).
func WithQBInputURI(uri string) QBRecordOption {
	return func(o *qbRecordOptions) { o.inputURI = strings.TrimSpace(uri) }
}

// WithQBCredits sets the settled compute credit amount (defaults to receipt.ComputeUnits).
func WithQBCredits(credits uint64) QBRecordOption {
	return func(o *qbRecordOptions) { o.credits = credits }
}

// WithQBAttestations attaches independent verifier PQ attestations to the bridged record.
func WithQBAttestations(attestations []PUCVerifierAttestation) QBRecordOption {
	return func(o *qbRecordOptions) {
		o.attestations = append([]PUCVerifierAttestation(nil), attestations...)
	}
}

func qbCanonicalAdapterID(c PUCJobClass) string {
	return "qveil.puc." + c.String()
}

// ToQuantumBlockchainRecord converts a Q-Veil PUCJobReceipt into a canonical, deterministic
// 48-byte SHA3-384 `ExternalExecutionRecord` matching `quantum_blockchain`'s `x/jobs`
// `RootSize = 48` layout, domain-separated via `QVEIL-QB-EXEC-V1`.
func ToQuantumBlockchainRecord(r *PUCJobReceipt, opts ...QBRecordOption) (*QuantumBlockchainExternalRecord, error) {
	normNonce, err := validatePUCReceiptFields(r)
	if err != nil {
		return nil, err
	}
	receiptDigest, err := PUCReceiptDigest(r)
	if err != nil {
		return nil, err
	}

	cfg := qbRecordOptions{
		adapterVersion: 1,
		credits:        r.ComputeUnits,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.requester == "" {
		cfg.requester = "qveil:worker:" + r.WorkerID
	}
	if cfg.inputURI == "" {
		cfg.inputURI = "swarmdag://blake2b256/" + hex.EncodeToString(r.InputMerkleRoot[:])
	}
	if len(cfg.inputURI) > 256 || !utf8.ValidString(cfg.inputURI) {
		return nil, errors.New("puc l1 bridge: input_uri must be valid UTF-8 and <= 256 bytes")
	}

	adapterID := qbCanonicalAdapterID(r.JobClass)
	var verBuf [8]byte
	binary.BigEndian.PutUint64(verBuf[:], cfg.adapterVersion)
	adapterProfileRoot := qbExpandDomainSHA3_384("adapter_profile", []byte(adapterID), verBuf[:])

	// Expand 32-byte BLAKE2b SwarmDAG roots into canonical 48-byte SHA3-384 roots under QVEIL-QB-EXEC-V1.
	inputsDigest := qbExpandDomainSHA3_384("inputs", []byte{byte(r.JobClass)}, r.InputMerkleRoot[:])
	outputsDigest := qbExpandDomainSHA3_384("outputs", []byte{byte(r.JobClass)}, r.OutputMerkleRoot[:])
	envDigest := qbExpandDomainSHA3_384("environment", []byte(adapterID), []byte(r.WorkerID), []byte(r.WorkerPub.Role))

	// Verification digest binds receipt BLAKE2b digest + worker PQ pubkey/sig + verifier attestations.
	verifyParts := [][]byte{
		receiptDigest[:],
		[]byte(r.WorkerPub.IDHex),
		r.WorkerPub.EdPub,
		r.WorkerPub.SlhPub,
		r.WorkerPub.DsaPub,
		r.WorkerSig.EdSig,
		r.WorkerSig.SlhSig,
		r.WorkerSig.DsaSig,
	}
	for _, att := range cfg.attestations {
		verifyParts = append(verifyParts,
			[]byte(att.VerifierID),
			att.VerifierPub.EdPub,
			att.VerifierPub.SlhPub,
			att.VerifierPub.DsaPub,
			att.Signature.EdSig,
			att.Signature.SlhSig,
			att.Signature.DsaSig,
		)
	}
	verificationDigest := qbExpandDomainSHA3_384("verification", verifyParts...)

	var numBuf [24]byte
	binary.BigEndian.PutUint64(numBuf[0:8], r.ComputeUnits)
	binary.BigEndian.PutUint64(numBuf[8:16], uint64(r.CompletedAtUnix))
	binary.BigEndian.PutUint64(numBuf[16:24], uint64(r.DeadlineUnix))

	claimedResultRoot := qbExpandDomainSHA3_384(
		"claimed_result",
		[]byte(r.JobID),
		[]byte(r.WorkerID),
		[]byte{byte(r.JobClass)},
		inputsDigest[:],
		outputsDigest[:],
		numBuf[:],
		[]byte(normNonce),
		verificationDigest[:],
	)

	// Deterministic 32-byte nonce (matching x/jobs NonceSize = 32 for any 16..64 byte PUC nonce).
	nonceHash := sha3.Sum256(append([]byte(QuantumBlockchainExecDomain+":nonce:"), []byte(normNonce)...))

	// Compute canonical quantum_blockchain ExternalRecordRoot over exact fields 1..18.
	canonicalRecord := qbCanonicalMap{
		"adapter_id":              adapterID,
		"adapter_version":         cfg.adapterVersion,
		"adapter_profile_root":    qbCanonicalBytes(adapterProfileRoot[:]),
		"inputs_digest":           qbCanonicalBytes(inputsDigest[:]),
		"input_availability":      uint64(QBInputAvailabilityContentAddressedURI),
		"input_blob":              qbCanonicalBytes(nil),
		"input_uri":               cfg.inputURI,
		"environment_digest":      qbCanonicalBytes(envDigest[:]),
		"environment_binding":     uint64(QBEnvironmentBindingDeclared),
		"environment_attestation": qbCanonicalBytes(nil),
		"outputs_digest":          qbCanonicalBytes(outputsDigest[:]),
		"claimed_result_root":     qbCanonicalBytes(claimedResultRoot[:]),
		"shards":                  uint64(1),
		"nonce":                   qbCanonicalBytes(nonceHash[:]),
		"claim_bond_apuc":         QuantumBlockchainReservedClaimBond,
		"execution_kind":          uint64(QBExecutionKindNewExecution),
		"prior_receipt_ref":       nil,
		"production_event_digest": qbCanonicalBytes(nil),
	}
	encodedRecord, err := qbEncodeCanonicalCBOR(canonicalRecord)
	if err != nil {
		return nil, fmt.Errorf("encode ExternalExecutionRecord CBOR: %w", err)
	}
	externalRecordRoot := qbHashSHA3_384(QuantumBlockchainExternalRecordRootDomain, encodedRecord)

	derivedJobID, err := DeriveQuantumBlockchainJobID(externalRecordRoot, cfg.requester)
	if err != nil {
		return nil, err
	}

	rec := &QuantumBlockchainExternalRecord{
		SchemaID:               QuantumBlockchainExternalRecordSchemaV1,
		AdapterID:              adapterID,
		AdapterVersion:         cfg.adapterVersion,
		AdapterProfileRoot:     adapterProfileRoot,
		AdapterProfileRootHex:  hex.EncodeToString(adapterProfileRoot[:]),
		InputsDigest:           inputsDigest,
		InputsDigestHex:        hex.EncodeToString(inputsDigest[:]),
		InputAvailability:      QBInputAvailabilityContentAddressedURI,
		InputURI:               cfg.inputURI,
		EnvironmentDigest:      envDigest,
		EnvironmentDigestHex:   hex.EncodeToString(envDigest[:]),
		EnvironmentBinding:     QBEnvironmentBindingDeclared,
		OutputsDigest:          outputsDigest,
		OutputsDigestHex:       hex.EncodeToString(outputsDigest[:]),
		ClaimedResultRoot:      claimedResultRoot,
		ClaimedResultRootHex:   hex.EncodeToString(claimedResultRoot[:]),
		Shards:                 1,
		Nonce:                  nonceHash,
		NonceHex:               hex.EncodeToString(nonceHash[:]),
		ClaimBondApuc:          QuantumBlockchainReservedClaimBond,
		ExecutionKind:          QBExecutionKindNewExecution,
		ExternalRecordRoot:     externalRecordRoot,
		ExternalRecordRootHex:  hex.EncodeToString(externalRecordRoot[:]),
		DerivedJobID:           derivedJobID,
		DerivedJobIDHex:        hex.EncodeToString(derivedJobID[:]),
		Requester:              cfg.requester,
		SourceJobID:            r.JobID,
		WorkerID:               r.WorkerID,
		JobClass:               r.JobClass,
		JobClassName:           r.JobClass.String(),
		ModelDatasetDigest:     inputsDigest,
		ModelDatasetDigestHex:  hex.EncodeToString(inputsDigest[:]),
		VerificationDigest:     verificationDigest,
		VerificationDigestHex:  hex.EncodeToString(verificationDigest[:]),
		ComputeUnits:           r.ComputeUnits,
		Credits:                cfg.credits,
		CompletedAtUnix:        r.CompletedAtUnix,
		DeadlineUnix:           r.DeadlineUnix,
		PQAttestationBundle: QBPQAttestationBundle{
			WorkerID:         r.WorkerID,
			WorkerPub:        r.WorkerPub,
			WorkerSig:        r.WorkerSig,
			Attestations:     cfg.attestations,
			ReceiptDigest32:  receiptDigest,
			ReceiptDigestHex: hex.EncodeToString(receiptDigest[:]),
		},
		SettlementModel: SettlementModelConsumptionOnly,
		StakingYieldBps: 0,
		ConsensusWeight: 0,
	}
	return rec, nil
}

// DeriveQuantumBlockchainJobID computes the exact `quantum_blockchain/x/jobs/types.ExternalJobID`
// commitment: SHA3-384("PUC-EXTERNAL-JOB-ID-v1\x00" || canonicalCBOR({"external_record_root", "requester"})).
func DeriveQuantumBlockchainJobID(externalRecordRoot [QuantumBlockchainRootSize]byte, requester string) ([QuantumBlockchainRootSize]byte, error) {
	var zero [QuantumBlockchainRootSize]byte
	if strings.TrimSpace(requester) == "" {
		return zero, errors.New("puc l1 bridge: requester is required for ExternalJobID")
	}
	encoded, err := qbEncodeCanonicalCBOR(qbCanonicalMap{
		"external_record_root": qbCanonicalBytes(externalRecordRoot[:]),
		"requester":            requester,
	})
	if err != nil {
		return zero, err
	}
	return qbHashSHA3_384(QuantumBlockchainExternalJobIDDomain, encoded), nil
}

// CanonicalJSON serializes the bridged ExternalExecutionRecord deterministically for SDK / HTTP transport.
func (rec *QuantumBlockchainExternalRecord) CanonicalJSON() ([]byte, error) {
	if rec == nil {
		return nil, errors.New("puc l1 bridge: nil record")
	}
	return json.Marshal(rec)
}

// QBJobDeadlines holds strictly-ordered block height deadlines for MsgSubmitExternalJob.
type QBJobDeadlines struct {
	FundingDeadlineHeight      uint64 `json:"funding_deadline_height"`
	AssignmentDeadlineHeight   uint64 `json:"assignment_deadline_height"`
	ExecutionDeadlineHeight    uint64 `json:"execution_deadline_height"`
	VerificationDeadlineHeight uint64 `json:"verification_deadline_height"`
	SettlementDeadlineHeight   uint64 `json:"settlement_deadline_height"`
	Sequence                   uint64 `json:"sequence"`
	ValidUntilHeight           uint64 `json:"valid_until_height"`
}

// QBSubmitExternalJobPayload is the SDK-ready payload for `quantum_blockchain/client.SubmitExternalJob`.
type QBSubmitExternalJobPayload struct {
	Method                       string                           `json:"method"`
	Schema                       string                           `json:"schema"`
	Profile                      string                           `json:"profile"`
	VerificationProfile          string                           `json:"verification_profile"`
	Requester                    string                           `json:"requester"`
	JobIDHex                     string                           `json:"job_id_hex"`
	ManifestRootHex              string                           `json:"manifest_root_hex"`
	CapabilityRootHex            string                           `json:"capability_root_hex"`
	VerificationStatementRootHex string                           `json:"verification_statement_root_hex"`
	Adapter                      string                           `json:"adapter"`
	AdapterVersion               uint64                           `json:"adapter_version"`
	AdapterProfileRootHex        string                           `json:"adapter_profile_root_hex"`
	ComputePriceApuc             string                           `json:"compute_price_apuc"`
	ProtocolFeeApuc              string                           `json:"protocol_fee_apuc"`
	ExecutionBondApuc            string                           `json:"execution_bond_apuc"`
	DeclaredClaimExposureApuc    string                           `json:"declared_claim_exposure_apuc"`
	Deadlines                    QBJobDeadlines                   `json:"deadlines"`
	ExternalRecord               *QuantumBlockchainExternalRecord `json:"external_record"`
	SettlementModel              string                           `json:"settlement_model"`
	StakingYieldBps              uint16                           `json:"staking_yield_bps"`
	ConsensusWeight              uint64                           `json:"consensus_weight"`
}

// BuildSubmitExternalJobPayload constructs a canonical payload ready for `quantum_blockchain`'s
// `client.SubmitExternalJob` RPC/SDK flow.
func (rec *QuantumBlockchainExternalRecord) BuildSubmitExternalJobPayload(
	requester string,
	computePriceApuc, protocolFeeApuc, executionBondApuc string,
	deadlines QBJobDeadlines,
) (*QBSubmitExternalJobPayload, error) {
	if rec == nil {
		return nil, errors.New("puc l1 bridge: nil QuantumBlockchainExternalRecord")
	}
	if strings.TrimSpace(requester) == "" {
		requester = rec.Requester
	}
	if deadlines.FundingDeadlineHeight == 0 ||
		deadlines.FundingDeadlineHeight >= deadlines.AssignmentDeadlineHeight ||
		deadlines.AssignmentDeadlineHeight >= deadlines.ExecutionDeadlineHeight ||
		deadlines.ExecutionDeadlineHeight >= deadlines.VerificationDeadlineHeight ||
		deadlines.VerificationDeadlineHeight >= deadlines.SettlementDeadlineHeight {
		return nil, errors.New("puc l1 bridge: deadlines must be positive and strictly ordered")
	}
	if deadlines.Sequence == 0 || deadlines.ValidUntilHeight == 0 {
		return nil, errors.New("puc l1 bridge: sequence and valid_until_height must be positive")
	}
	jobID, err := DeriveQuantumBlockchainJobID(rec.ExternalRecordRoot, requester)
	if err != nil {
		return nil, err
	}
	manifestRoot := qbExpandDomainSHA3_384("manifest", rec.ExternalRecordRoot[:], rec.InputsDigest[:])
	capabilityRoot := qbExpandDomainSHA3_384("capability", []byte(rec.AdapterID), rec.EnvironmentDigest[:])
	statementRoot := qbExpandDomainSHA3_384("verification_statement", rec.ClaimedResultRoot[:], rec.VerificationDigest[:])

	return &QBSubmitExternalJobPayload{
		Method:                       "SubmitExternalJob",
		Schema:                       QuantumBlockchainSchemaV1,
		Profile:                      QuantumBlockchainProfileClassicalOnly,
		VerificationProfile:          QuantumBlockchainVerificationProfileDevnet,
		Requester:                    requester,
		JobIDHex:                     hex.EncodeToString(jobID[:]),
		ManifestRootHex:              hex.EncodeToString(manifestRoot[:]),
		CapabilityRootHex:            hex.EncodeToString(capabilityRoot[:]),
		VerificationStatementRootHex: hex.EncodeToString(statementRoot[:]),
		Adapter:                      rec.AdapterID,
		AdapterVersion:               rec.AdapterVersion,
		AdapterProfileRootHex:        rec.AdapterProfileRootHex,
		ComputePriceApuc:             computePriceApuc,
		ProtocolFeeApuc:              protocolFeeApuc,
		ExecutionBondApuc:            executionBondApuc,
		DeclaredClaimExposureApuc:    computePriceApuc,
		Deadlines:                    deadlines,
		ExternalRecord:               rec,
		SettlementModel:              SettlementModelConsumptionOnly,
		StakingYieldBps:              0,
		ConsensusWeight:              0,
	}, nil
}

// QBCommitReceiptPayload is the SDK-ready payload for `quantum_blockchain/client.CommitReceipt`.
type QBCommitReceiptPayload struct {
	Method              string   `json:"method"`
	Schema              string   `json:"schema"`
	Profile             string   `json:"profile"`
	ProviderAddress     string   `json:"provider_address"`
	JobIDHex            string   `json:"job_id_hex"`
	ProviderRootHex     string   `json:"provider_root_hex"`
	AssignmentSequence  uint64   `json:"assignment_sequence"`
	ReceiptRootHex      string   `json:"receipt_root_hex"`
	OutputRootHex       string   `json:"output_root_hex"`
	EvidenceRootHex     string   `json:"evidence_root_hex"`
	TraceRootHex        string   `json:"trace_root_hex"`
	TraceLeafCount      uint64   `json:"trace_leaf_count"`
	CheckpointLeafCount uint64   `json:"checkpoint_leaf_count"`
	ReceiptRoot         [48]byte `json:"-"`
	OutputRoot          [48]byte `json:"-"`
	EvidenceRoot        [48]byte `json:"-"`
	TraceRoot           [48]byte `json:"-"`
	SettlementModel     string   `json:"settlement_model"`
	StakingYieldBps     uint16   `json:"staking_yield_bps"`
	ConsensusWeight     uint64   `json:"consensus_weight"`
}

// BuildCommitReceiptPayload builds a canonical 48-byte SHA3-384 payload for `client.CommitReceipt`.
func (rec *QuantumBlockchainExternalRecord) BuildCommitReceiptPayload(
	providerAddress string,
	providerRoot [QuantumBlockchainRootSize]byte,
	assignmentSequence uint64,
	traceLeafCount, checkpointLeafCount uint64,
) (*QBCommitReceiptPayload, error) {
	if rec == nil {
		return nil, errors.New("puc l1 bridge: nil QuantumBlockchainExternalRecord")
	}
	if strings.TrimSpace(providerAddress) == "" {
		return nil, errors.New("puc l1 bridge: provider_address is required")
	}
	if traceLeafCount == 0 || checkpointLeafCount == 0 {
		return nil, errors.New("puc l1 bridge: external CommitReceipt requires positive trace and checkpoint leaf counts")
	}
	receiptRoot := qbExpandDomainSHA3_384("commit_receipt", rec.ExternalRecordRoot[:], rec.PQAttestationBundle.ReceiptDigest32[:])
	evidenceRoot := rec.VerificationDigest
	var leafBuf [16]byte
	binary.BigEndian.PutUint64(leafBuf[0:8], traceLeafCount)
	binary.BigEndian.PutUint64(leafBuf[8:16], checkpointLeafCount)
	traceRoot := qbExpandDomainSHA3_384("trace_root", rec.InputsDigest[:], rec.OutputsDigest[:], leafBuf[:])

	return &QBCommitReceiptPayload{
		Method:              "CommitReceipt",
		Schema:              QuantumBlockchainSchemaV1,
		Profile:             QuantumBlockchainProfileClassicalOnly,
		ProviderAddress:     providerAddress,
		JobIDHex:            rec.DerivedJobIDHex,
		ProviderRootHex:     hex.EncodeToString(providerRoot[:]),
		AssignmentSequence:  assignmentSequence,
		ReceiptRootHex:      hex.EncodeToString(receiptRoot[:]),
		OutputRootHex:       rec.OutputsDigestHex,
		EvidenceRootHex:     hex.EncodeToString(evidenceRoot[:]),
		TraceRootHex:        hex.EncodeToString(traceRoot[:]),
		TraceLeafCount:      traceLeafCount,
		CheckpointLeafCount: checkpointLeafCount,
		ReceiptRoot:         receiptRoot,
		OutputRoot:          rec.OutputsDigest,
		EvidenceRoot:        evidenceRoot,
		TraceRoot:           traceRoot,
		SettlementModel:     SettlementModelConsumptionOnly,
		StakingYieldBps:     0,
		ConsensusWeight:     0,
	}, nil
}

// QBAttestExternalReceiptPayload is the SDK-ready payload for `quantum_blockchain/client.AttestExternalReceipt`.
type QBAttestExternalReceiptPayload struct {
	Method          string                   `json:"method"`
	JobIDHex        string                   `json:"job_id_hex"`
	AttestorAddress string                   `json:"attestor_address"`
	EvidenceRootHex string                   `json:"evidence_root_hex"`
	TraceRootHex    string                   `json:"trace_root_hex"`
	EvidenceRoot    [48]byte                 `json:"-"`
	TraceRoot       [48]byte                 `json:"-"`
	Attestations    []PUCVerifierAttestation `json:"attestations,omitempty"`
	SettlementModel string                   `json:"settlement_model"`
	StakingYieldBps uint16                   `json:"staking_yield_bps"`
	ConsensusWeight uint64                   `json:"consensus_weight"`
}

// BuildAttestExternalReceiptPayload builds a canonical 48-byte SHA3-384 payload for `client.AttestExternalReceipt`.
func (rec *QuantumBlockchainExternalRecord) BuildAttestExternalReceiptPayload(
	attestorAddress string,
	traceRoot [QuantumBlockchainRootSize]byte,
) (*QBAttestExternalReceiptPayload, error) {
	if rec == nil {
		return nil, errors.New("puc l1 bridge: nil QuantumBlockchainExternalRecord")
	}
	if strings.TrimSpace(attestorAddress) == "" {
		return nil, errors.New("puc l1 bridge: attestor_address is required")
	}
	evidenceRoot := qbExpandDomainSHA3_384("attest_evidence", rec.VerificationDigest[:], []byte(attestorAddress), traceRoot[:])
	return &QBAttestExternalReceiptPayload{
		Method:          "AttestExternalReceipt",
		JobIDHex:        rec.DerivedJobIDHex,
		AttestorAddress: attestorAddress,
		EvidenceRootHex: hex.EncodeToString(evidenceRoot[:]),
		TraceRootHex:    hex.EncodeToString(traceRoot[:]),
		EvidenceRoot:    evidenceRoot,
		TraceRoot:       traceRoot,
		Attestations:    append([]PUCVerifierAttestation(nil), rec.PQAttestationBundle.Attestations...),
		SettlementModel: SettlementModelConsumptionOnly,
		StakingYieldBps: 0,
		ConsensusWeight: 0,
	}, nil
}

// ============================================================================
// PART 3: SOLANA `tsotchke_pqc_protocol` `create_pq_anchor` INSTRUCTION ADAPTER
// ============================================================================

// SolanaAccountMeta matches Solana's TransactionInstruction AccountMeta layout.
type SolanaAccountMeta struct {
	Name       string `json:"name"`
	Pubkey     string `json:"pubkey"`
	IsSigner   bool   `json:"isSigner"`
	IsWritable bool   `json:"isWritable"`
}

// SolanaPQAnchorInstruction is an exact Anchor 0.31 instruction for Solana
// `tsotchke_pqc_protocol` (`3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu`) `create_pq_anchor`.
type SolanaPQAnchorInstruction struct {
	ProgramID       string              `json:"programId"`
	InstructionName string              `json:"instructionName"`
	Discriminator   [8]byte             `json:"-"`
	DiscriminatorHex string             `json:"discriminatorHex"`
	RootHash        [32]byte            `json:"-"`
	RootHashHex     string              `json:"rootHashHex"`
	TSASequence     uint64              `json:"tsaSequence"`
	MetadataURI     string              `json:"metadataUri"`
	Accounts        []SolanaAccountMeta `json:"accounts"`
	Data            []byte              `json:"data"`
	DataHex         string              `json:"dataHex"`

	// Tokenomics legal guardrail: one-way SPL fee burn for verifiable compute credit anchoring.
	// ZERO staking yield. ZERO consensus weight.
	EconomicModel   string `json:"economicModel"`
	StakingYieldBps uint16 `json:"stakingYieldBps"`
	ConsensusWeight uint64 `json:"consensusWeight"`
}

// SolanaAnchorOption customizes optional Anchor instruction arguments and account metas.
type SolanaAnchorOption func(*solanaAnchorOptions)

type solanaAnchorOptions struct {
	tsaSequence       uint64
	hasTSASequence    bool
	metadataURI       string
	configPDA         string
	tsotchkeMint      string
	submitterTokenATA string
	treasuryTokenATA  string
	referrerTokenATA  string
}

// WithSolanaTSASequence sets the Anchor `tsa_sequence: u64` argument.
func WithSolanaTSASequence(seq uint64) SolanaAnchorOption {
	return func(o *solanaAnchorOptions) {
		o.tsaSequence = seq
		o.hasTSASequence = true
	}
}

// WithSolanaMetadataURI sets the Anchor `metadata_uri: String` argument (strictly <= 128 bytes).
func WithSolanaMetadataURI(uri string) SolanaAnchorOption {
	return func(o *solanaAnchorOptions) { o.metadataURI = uri }
}

// WithSolanaAccounts populates the CreatePqAnchor SPL fee-burn & config PDA account metas.
func WithSolanaAccounts(configPDA, tsotchkeMint, submitterTokenATA, treasuryTokenATA, referrerTokenATA string) SolanaAnchorOption {
	return func(o *solanaAnchorOptions) {
		o.configPDA = configPDA
		o.tsotchkeMint = tsotchkeMint
		o.submitterTokenATA = submitterTokenATA
		o.treasuryTokenATA = treasuryTokenATA
		o.referrerTokenATA = referrerTokenATA
	}
}

// SolanaCreatePQAnchorDiscriminator returns the exact 8-byte Anchor discriminator:
// sha256("global:create_pq_anchor")[0..8].
func SolanaCreatePQAnchorDiscriminator() [8]byte {
	sum := sha256.Sum256([]byte(SolanaCreatePQAnchorInstructionName))
	var disc [8]byte
	copy(disc[:], sum[:8])
	return disc
}

func validateSolanaPubkeyBase58(label, pubkey string) error {
	trimmed := strings.TrimSpace(pubkey)
	if trimmed == "" {
		return fmt.Errorf("%w: empty %s", ErrInvalidSolanaPubkey, label)
	}
	raw, err := decodeBase58(trimmed)
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("%w: %s=%q", ErrInvalidSolanaPubkey, label, pubkey)
	}
	return nil
}

// ComputeSolanaPQAnchorRootHash derives the deterministic 32-byte SHA3-256 `root_hash: [u8; 32]`
// anchored on Solana for a PUCJobReceipt.
func ComputeSolanaPQAnchorRootHash(r *PUCJobReceipt) ([32]byte, error) {
	var zero [32]byte
	digest, err := PUCReceiptDigest(r)
	if err != nil {
		return zero, err
	}
	var numBuf [16]byte
	binary.BigEndian.PutUint64(numBuf[0:8], r.ComputeUnits)
	binary.BigEndian.PutUint64(numBuf[8:16], uint64(r.CompletedAtUnix))

	h := sha3.New256()
	_, _ = h.Write([]byte(SolanaPQAnchorDomain + ":"))
	_, _ = h.Write(digest[:])
	_, _ = h.Write(r.InputMerkleRoot[:])
	_, _ = h.Write(r.OutputMerkleRoot[:])
	_, _ = h.Write(numBuf[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// ToSolanaPQAnchorInstruction produces the exact Anchor instruction payload for Solana
// `tsotchke_pqc_protocol` (`3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu`) `create_pq_anchor`
// with exact 8-byte discriminator `sha256("global:create_pq_anchor")[0..8]` and exact Borsh
// argument layout `(root_hash: [u8; 32], tsa_sequence: u64, metadata_uri: String)`.
func ToSolanaPQAnchorInstruction(
	r *PUCJobReceipt,
	programID, payer, anchorPDA string,
	opts ...SolanaAnchorOption,
) (*SolanaPQAnchorInstruction, error) {
	if _, err := validatePUCReceiptFields(r); err != nil {
		return nil, err
	}
	if strings.TrimSpace(programID) == "" {
		programID = SolanaTSOTCHKEPQCProgramID
	}
	if err := validateSolanaPubkeyBase58("programID", programID); err != nil {
		return nil, err
	}
	if err := validateSolanaPubkeyBase58("payer", payer); err != nil {
		return nil, err
	}
	if err := validateSolanaPubkeyBase58("anchorPDA", anchorPDA); err != nil {
		return nil, err
	}

	rootHash, err := ComputeSolanaPQAnchorRootHash(r)
	if err != nil {
		return nil, err
	}
	receiptDigest, err := PUCReceiptDigest(r)
	if err != nil {
		return nil, err
	}

	cfg := solanaAnchorOptions{
		tsaSequence:  uint64(r.CompletedAtUnix),
		tsotchkeMint: SolanaTSOTCHKEMint,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.metadataURI == "" {
		cfg.metadataURI = fmt.Sprintf("puc://v1/%s/%s", r.JobClass.String(), hex.EncodeToString(receiptDigest[:16]))
	}
	if !utf8.ValidString(cfg.metadataURI) || len(cfg.metadataURI) > SolanaMaxMetadataURILen {
		return nil, fmt.Errorf("%w: got %d bytes (max %d)", ErrSolanaMetadataURITooLong, len(cfg.metadataURI), SolanaMaxMetadataURILen)
	}

	for label, maybeKey := range map[string]string{
		"configPDA":         cfg.configPDA,
		"tsotchkeMint":      cfg.tsotchkeMint,
		"submitterTokenATA": cfg.submitterTokenATA,
		"treasuryTokenATA":  cfg.treasuryTokenATA,
		"referrerTokenATA":  cfg.referrerTokenATA,
	} {
		if strings.TrimSpace(maybeKey) != "" {
			if err := validateSolanaPubkeyBase58(label, maybeKey); err != nil {
				return nil, err
			}
		}
	}

	// Exact Anchor Borsh instruction serialization:
	//   [0..8]           : sha256("global:create_pq_anchor")[0..8]
	//   [8..40]          : root_hash ([u8; 32])
	//   [40..48]         : tsa_sequence (u64 little-endian)
	//   [48..52]         : len(metadata_uri) (u32 little-endian)
	//   [52..52+uriLen]  : metadata_uri UTF-8 bytes
	disc := SolanaCreatePQAnchorDiscriminator()
	uriBytes := []byte(cfg.metadataURI)
	data := make([]byte, 8+32+8+4+len(uriBytes))
	copy(data[0:8], disc[:])
	copy(data[8:40], rootHash[:])
	binary.LittleEndian.PutUint64(data[40:48], cfg.tsaSequence)
	binary.LittleEndian.PutUint32(data[48:52], uint32(len(uriBytes)))
	copy(data[52:], uriBytes)

	// Anchor 0.31 convention: omitted `Option<Account>` passes the program ID as a read-only placeholder.
	referrerKey := cfg.referrerTokenATA
	referrerWritable := true
	if strings.TrimSpace(referrerKey) == "" {
		referrerKey = programID
		referrerWritable = false
	}

	// Exact account order matching `struct CreatePqAnchor<'info>` in QuantumFluxSolana lib.rs.
	accounts := []SolanaAccountMeta{
		{Name: "submitter", Pubkey: payer, IsSigner: true, IsWritable: true},
		{Name: "config", Pubkey: cfg.configPDA, IsSigner: false, IsWritable: true},
		{Name: "anchor", Pubkey: anchorPDA, IsSigner: false, IsWritable: true},
		{Name: "tsotchke_mint", Pubkey: cfg.tsotchkeMint, IsSigner: false, IsWritable: true},
		{Name: "submitter_token_account", Pubkey: cfg.submitterTokenATA, IsSigner: false, IsWritable: true},
		{Name: "treasury_token_account", Pubkey: cfg.treasuryTokenATA, IsSigner: false, IsWritable: true},
		{Name: "referrer_token_account", Pubkey: referrerKey, IsSigner: false, IsWritable: referrerWritable},
		{Name: "token_program", Pubkey: SolanaSPLTokenProgramID, IsSigner: false, IsWritable: false},
		{Name: "system_program", Pubkey: SolanaSystemProgramID, IsSigner: false, IsWritable: false},
	}

	return &SolanaPQAnchorInstruction{
		ProgramID:        programID,
		InstructionName:  SolanaCreatePQAnchorInstructionName,
		Discriminator:    disc,
		DiscriminatorHex: hex.EncodeToString(disc[:]),
		RootHash:         rootHash,
		RootHashHex:      hex.EncodeToString(rootHash[:]),
		TSASequence:      cfg.tsaSequence,
		MetadataURI:      cfg.metadataURI,
		Accounts:         accounts,
		Data:             data,
		DataHex:          hex.EncodeToString(data),
		EconomicModel:    SolanaEconomicModelBurnForCredits,
		StakingYieldBps:  0,
		ConsensusWeight:  0,
	}, nil
}

// DecodeSolanaPQAnchorData decodes and validates a Borsh-encoded `create_pq_anchor` instruction buffer.
func DecodeSolanaPQAnchorData(data []byte) (rootHash [32]byte, tsaSequence uint64, metadataURI string, err error) {
	if len(data) < 8+32+8+4 {
		return rootHash, 0, "", fmt.Errorf("%w: truncated (%d bytes)", ErrInvalidAnchorInstructionData, len(data))
	}
	wantDisc := SolanaCreatePQAnchorDiscriminator()
	if !bytes.Equal(data[0:8], wantDisc[:]) {
		return rootHash, 0, "", fmt.Errorf("%w: discriminator mismatch", ErrInvalidAnchorInstructionData)
	}
	copy(rootHash[:], data[8:40])
	tsaSequence = binary.LittleEndian.Uint64(data[40:48])
	uriLen := binary.LittleEndian.Uint32(data[48:52])
	if uriLen > SolanaMaxMetadataURILen {
		return rootHash, 0, "", fmt.Errorf("%w: metadata_uri length %d exceeds %d", ErrSolanaMetadataURITooLong, uriLen, SolanaMaxMetadataURILen)
	}
	if uint64(52)+uint64(uriLen) != uint64(len(data)) {
		return rootHash, 0, "", fmt.Errorf("%w: length mismatch (want %d, got %d)", ErrInvalidAnchorInstructionData, 52+uriLen, len(data))
	}
	metadataURI = string(data[52:])
	if !utf8.ValidString(metadataURI) {
		return rootHash, 0, "", fmt.Errorf("%w: metadata_uri is not valid UTF-8", ErrInvalidAnchorInstructionData)
	}
	return rootHash, tsaSequence, metadataURI, nil
}
