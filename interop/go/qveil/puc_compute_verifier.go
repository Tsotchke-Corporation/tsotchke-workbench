package qveil

import (
	"bufio"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/blake2b"
)

// PUCJobClass identifies the useful-compute workload class attested by a PUC receipt.
// Numeric values match eshkol/qveil_puc_verify.esk.
type PUCJobClass uint8

const (
	PUCJobClassQuantumSim      PUCJobClass = 0
	PUCJobClassGeoRefineQuant  PUCJobClass = 1
	PUCJobClassInferenceVerify PUCJobClass = 2
	PUCJobClassMerkleRelay     PUCJobClass = 3

	pucMinNonceBytes = 16
	pucMaxNonceBytes = 64

	// DefaultPUCTimestampWindow is the default ±24h freshness window enforced before
	// expensive PQ signature verification (prevents ancient-receipt replay & CPU DoS).
	DefaultPUCTimestampWindow = 24 * time.Hour
)

// Valid reports whether c is a recognized Proof-of-Useful-Compute job class.
func (c PUCJobClass) Valid() bool {
	return c <= PUCJobClassMerkleRelay
}

// String returns the canonical snake_case name of the PUC job class.
func (c PUCJobClass) String() string {
	switch c {
	case PUCJobClassQuantumSim:
		return "quantum_sim"
	case PUCJobClassGeoRefineQuant:
		return "georefine_quant"
	case PUCJobClassInferenceVerify:
		return "inference_verify"
	case PUCJobClassMerkleRelay:
		return "merkle_relay"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(c))
	}
}

var (
	// ErrPUCInvalidJobClass is returned when a receipt specifies an unrecognized PUCJobClass.
	ErrPUCInvalidJobClass = errors.New("puc: invalid job class")

	// ErrPUCInvalidReceipt is returned when required receipt fields are missing or malformed.
	ErrPUCInvalidReceipt = errors.New("puc: malformed compute receipt")

	// ErrPUCDeadlineExpired is returned when CompletedAtUnix > DeadlineUnix.
	ErrPUCDeadlineExpired = errors.New("puc: receipt completed after deadline")

	// ErrPUCInvalidSignature is returned when Triple-Family PQ verification fails.
	ErrPUCInvalidSignature = errors.New("puc: invalid triple-family PQ signature")

	// ErrPUCMerkleRootMismatch is returned when an input or output SwarmDAG Merkle root does not match.
	ErrPUCMerkleRootMismatch = errors.New("puc: SwarmDAG BLAKE2b Merkle root mismatch")

	// ErrPUCReceiptReplay is returned when a receipt nonce has already been claimed in the ledger.
	ErrPUCReceiptReplay = errors.New("puc: receipt nonce replay / double-claim rejected")

	// ErrPUCInsufficientQuorum is returned when fewer than MinQuorum independent verifiers attested the receipt.
	ErrPUCInsufficientQuorum = errors.New("puc: insufficient independent verifier quorum")

	// ErrPUCRewardOverflow is returned when ComputeUnits * UnitRate exceeds MaxReward or overflows uint64.
	ErrPUCRewardOverflow = errors.New("puc: compute reward exceeds maximum safe bound")

	// ErrPUCUntrustedVerifier is returned when a verifier is not in the ledger's configured trusted set.
	ErrPUCUntrustedVerifier = errors.New("puc: verifier not in trusted verifier set")

	// ErrNoTrustedVerifiers is returned fail-closed when a ledger has no configured trusted verifiers,
	// preventing arbitrary Sybil keys from self-attesting receipts and minting unlimited credits.
	ErrNoTrustedVerifiers = errors.New("puc: no trusted verifiers configured (fail-closed)")

	// ErrPUCTimestampOutOfWindow is returned when CompletedAtUnix falls outside the ledger's freshness window.
	ErrPUCTimestampOutOfWindow = errors.New("puc: receipt timestamp outside freshness window")
)

// PUCVerifierAttestation is an independent verifier's Triple-Family PQ attestation
// over a PUCJobReceipt digest.
type PUCVerifierAttestation struct {
	VerifierID  string         `json:"verifierId"`
	VerifierPub PublicIdentity `json:"verifierPub"`
	Signature   DualSig        `json:"signature"`
}

// PUCJobReceipt cryptographically binds a useful-compute execution's input & output
// BLAKE2b SwarmDAG Merkle roots, compute units, deadline, and unique nonce under the
// worker's Triple-Family PQ identity (Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87).
type PUCJobReceipt struct {
	JobID            string         `json:"jobId"`
	WorkerID         string         `json:"workerId"`
	JobClass         PUCJobClass    `json:"jobClass"`
	InputMerkleRoot  [32]byte       `json:"inputMerkleRoot"`
	OutputMerkleRoot [32]byte       `json:"outputMerkleRoot"`
	ComputeUnits     uint64         `json:"computeUnits"`
	CompletedAtUnix  int64          `json:"completedAtUnix"`
	DeadlineUnix     int64          `json:"deadlineUnix"`
	NonceHex         string         `json:"nonceHex"`
	WorkerPub        PublicIdentity `json:"workerPub"`
	WorkerSig        DualSig        `json:"workerSig"`
}

func isZeroRoot32(r [32]byte) bool {
	var zero [32]byte
	return subtle.ConstantTimeCompare(r[:], zero[:]) == 1
}

func normalizePUCNonceHex(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < pucMinNonceBytes*2 || len(trimmed) > pucMaxNonceBytes*2 || len(trimmed)%2 != 0 {
		return "", fmt.Errorf("%w: nonce must be %d..%d hex-encoded bytes", ErrPUCInvalidReceipt, pucMinNonceBytes, pucMaxNonceBytes)
	}
	decoded, err := hex.DecodeString(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid nonce hex: %v", ErrPUCInvalidReceipt, err)
	}
	return hex.EncodeToString(decoded), nil
}

func validatePUCReceiptFields(receipt *PUCJobReceipt) (string, error) {
	if receipt == nil {
		return "", fmt.Errorf("%w: nil receipt", ErrPUCInvalidReceipt)
	}
	if !receipt.JobClass.Valid() {
		return "", fmt.Errorf("%w: %d", ErrPUCInvalidJobClass, uint8(receipt.JobClass))
	}
	if strings.TrimSpace(receipt.JobID) == "" {
		return "", fmt.Errorf("%w: empty jobId", ErrPUCInvalidReceipt)
	}
	if strings.TrimSpace(receipt.WorkerID) == "" {
		return "", fmt.Errorf("%w: empty workerId", ErrPUCInvalidReceipt)
	}
	if isZeroRoot32(receipt.InputMerkleRoot) {
		return "", fmt.Errorf("%w: zero inputMerkleRoot", ErrPUCInvalidReceipt)
	}
	if isZeroRoot32(receipt.OutputMerkleRoot) {
		return "", fmt.Errorf("%w: zero outputMerkleRoot", ErrPUCInvalidReceipt)
	}
	if receipt.ComputeUnits == 0 {
		return "", fmt.Errorf("%w: computeUnits must be >= 1", ErrPUCInvalidReceipt)
	}
	if receipt.CompletedAtUnix < 0 || receipt.DeadlineUnix < 0 {
		return "", fmt.Errorf("%w: timestamps must be non-negative", ErrPUCInvalidReceipt)
	}
	if receipt.CompletedAtUnix > receipt.DeadlineUnix {
		return "", fmt.Errorf("%w: completedAt=%d > deadline=%d", ErrPUCDeadlineExpired, receipt.CompletedAtUnix, receipt.DeadlineUnix)
	}
	normNonce, err := normalizePUCNonceHex(receipt.NonceHex)
	if err != nil {
		return "", err
	}
	return normNonce, nil
}

func writeLenPrefixedString(h interface{ Write([]byte) (int, error) }, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(s))
}

// PUCReceiptDigest computes the domain-separated BLAKE2b-256 signing digest for a PUCJobReceipt.
func PUCReceiptDigest(receipt *PUCJobReceipt) ([32]byte, error) {
	var out [32]byte
	normNonce, err := validatePUCReceiptFields(receipt)
	if err != nil {
		return out, err
	}
	h, err := blake2b.New256(nil)
	if err != nil {
		return out, fmt.Errorf("blake2b init: %w", err)
	}
	_, _ = h.Write([]byte("qveil-puc-receipt-v1:"))
	writeLenPrefixedString(h, receipt.JobID)
	writeLenPrefixedString(h, receipt.WorkerID)
	_, _ = h.Write([]byte{byte(receipt.JobClass)})
	_, _ = h.Write(receipt.InputMerkleRoot[:])
	_, _ = h.Write(receipt.OutputMerkleRoot[:])

	var numBuf [24]byte
	binary.BigEndian.PutUint64(numBuf[0:8], receipt.ComputeUnits)
	binary.BigEndian.PutUint64(numBuf[8:16], uint64(receipt.CompletedAtUnix))
	binary.BigEndian.PutUint64(numBuf[16:24], uint64(receipt.DeadlineUnix))
	_, _ = h.Write(numBuf[:])

	writeLenPrefixedString(h, normNonce)
	copy(out[:], h.Sum(nil))
	return out, nil
}

func pucVerifierAttestDigest(receiptDigest [32]byte, verifierID string) ([32]byte, error) {
	var out [32]byte
	h, err := blake2b.New256(nil)
	if err != nil {
		return out, fmt.Errorf("blake2b init: %w", err)
	}
	_, _ = h.Write([]byte("qveil-puc-verifier-attest-v1:"))
	_, _ = h.Write(receiptDigest[:])
	writeLenPrefixedString(h, verifierID)
	copy(out[:], h.Sum(nil))
	return out, nil
}

// SignPUCReceipt binds WorkerID/WorkerPub and signs receipt with workerID's Triple-Family PQ keypair.
func SignPUCReceipt(workerID *ScopedIdentity, receipt *PUCJobReceipt) error {
	if workerID == nil {
		return fmt.Errorf("%w: nil worker identity", ErrPUCInvalidReceipt)
	}
	if receipt == nil {
		return fmt.Errorf("%w: nil receipt", ErrPUCInvalidReceipt)
	}
	if receipt.WorkerID == "" {
		receipt.WorkerID = workerID.IDHex
	} else if receipt.WorkerID != workerID.IDHex {
		return fmt.Errorf("%w: receipt workerId does not match signing identity", ErrPUCInvalidReceipt)
	}
	normNonce, err := normalizePUCNonceHex(receipt.NonceHex)
	if err != nil {
		return err
	}
	receipt.NonceHex = normNonce

	digest, err := PUCReceiptDigest(receipt)
	if err != nil {
		return err
	}
	receipt.WorkerPub = workerID.Public()
	receipt.WorkerSig = workerID.DualSign(digest[:])
	return nil
}

// SignPUCVerifierAttestation produces an independent verifier's Triple-Family PQ attestation
// over a verified PUCJobReceipt.
func SignPUCVerifierAttestation(verifierID *ScopedIdentity, receipt *PUCJobReceipt) (PUCVerifierAttestation, error) {
	if verifierID == nil {
		return PUCVerifierAttestation{}, fmt.Errorf("%w: nil verifier identity", ErrPUCInvalidReceipt)
	}
	if receipt == nil {
		return PUCVerifierAttestation{}, fmt.Errorf("%w: nil receipt", ErrPUCInvalidReceipt)
	}
	if err := VerifyPUCReceipt(receipt, receipt.WorkerPub); err != nil {
		return PUCVerifierAttestation{}, err
	}
	if verifierID.IDHex == receipt.WorkerID {
		return PUCVerifierAttestation{}, fmt.Errorf("%w: worker cannot self-attest as verifier", ErrPUCInsufficientQuorum)
	}
	receiptDigest, err := PUCReceiptDigest(receipt)
	if err != nil {
		return PUCVerifierAttestation{}, err
	}
	attestDigest, err := pucVerifierAttestDigest(receiptDigest, verifierID.IDHex)
	if err != nil {
		return PUCVerifierAttestation{}, err
	}
	return PUCVerifierAttestation{
		VerifierID:  verifierID.IDHex,
		VerifierPub: verifierID.Public(),
		Signature:   verifierID.DualSign(attestDigest[:]),
	}, nil
}

// VerifyPUCReceipt validates all receipt fields, deadline, job class, and Triple-Family PQ signature
// fail-closed against workerPub.
func VerifyPUCReceipt(receipt *PUCJobReceipt, workerPub PublicIdentity) error {
	digest, err := PUCReceiptDigest(receipt)
	if err != nil {
		return err
	}
	if err := workerPub.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrPUCInvalidSignature, err)
	}
	if subtle.ConstantTimeCompare([]byte(workerPub.IDHex), []byte(receipt.WorkerID)) != 1 {
		return fmt.Errorf("%w: workerPub IDHex mismatch", ErrPUCInvalidSignature)
	}
	if err := DualVerify(workerPub, digest[:], receipt.WorkerSig); err != nil {
		return fmt.Errorf("%w: %v", ErrPUCInvalidSignature, err)
	}
	return nil
}

// VerifyPUCReceiptWithDAGs verifies the receipt signature and checks that its InputMerkleRoot
// and OutputMerkleRoot exactly match the provided BLAKE2b SwarmDAGs.
func VerifyPUCReceiptWithDAGs(receipt *PUCJobReceipt, workerPub PublicIdentity, inputDAG, outputDAG *SwarmDAG) error {
	if err := VerifyPUCReceipt(receipt, workerPub); err != nil {
		return err
	}
	if inputDAG == nil || outputDAG == nil {
		return fmt.Errorf("%w: nil SwarmDAG", ErrPUCMerkleRootMismatch)
	}
	if subtle.ConstantTimeCompare(receipt.InputMerkleRoot[:], inputDAG.Root[:]) != 1 {
		return fmt.Errorf("%w: input root mismatch", ErrPUCMerkleRootMismatch)
	}
	if subtle.ConstantTimeCompare(receipt.OutputMerkleRoot[:], outputDAG.Root[:]) != 1 {
		return fmt.Errorf("%w: output root mismatch", ErrPUCMerkleRootMismatch)
	}
	return nil
}

// PUCRewardSafe computes computeUnits * unitRate iff computeUnits >= 1, unitRate >= 1,
// maxReward >= 1, and computeUnits <= maxReward / unitRate (matching eshkol/qveil_puc_verify.esk).
func PUCRewardSafe(computeUnits, unitRate, maxReward uint64) (uint64, error) {
	if computeUnits == 0 || unitRate == 0 || maxReward == 0 {
		return 0, fmt.Errorf("%w: computeUnits, unitRate, and maxReward must be >= 1", ErrPUCRewardOverflow)
	}
	if computeUnits > maxReward/unitRate {
		return 0, fmt.Errorf("%w: computeUnits=%d exceeds maxReward/unitRate=%d", ErrPUCRewardOverflow, computeUnits, maxReward/unitRate)
	}
	return computeUnits * unitRate, nil
}

// PUCLedgerConfig configures quorum, pricing, trusted verifiers, freshness window,
// and optional durable WAL persistence for PUCReceiptLedger.
type PUCLedgerConfig struct {
	MinQuorum        int
	UnitRate         uint64
	MaxReward        uint64
	TrustedVerifiers map[string]PublicIdentity

	// AllowSelfAttestForTests relaxes the empty-TrustedVerifiers fail-closed check
	// STRICTLY for unit tests. Production deployments MUST configure TrustedVerifiers.
	AllowSelfAttestForTests bool

	// TimestampWindow bounds |now - receipt.CompletedAtUnix| before PQ signature verification.
	// Zero defaults to DefaultPUCTimestampWindow (24h). Negative disables window checks (tests only).
	TimestampWindow time.Duration

	// NowFunc optionally overrides wall-clock time for deterministic testing.
	NowFunc func() time.Time

	// LedgerWALPath optionally enables crash-safe append-only JSONL WAL persistence so
	// settled nonces and worker credit balances survive restarts cleanly.
	LedgerWALPath string
}

type pucLedgerWALEntry struct {
	NonceHex        string `json:"nonceHex"`
	WorkerID        string `json:"workerId"`
	JobID           string `json:"jobId"`
	Reward          uint64 `json:"reward"`
	CompletedAtUnix int64  `json:"completedAtUnix"`
	SettledAtUnix   int64  `json:"settledAtUnix"`
}

// PUCReceiptLedger is a concurrency-safe, replay-proof Proof-of-Useful-Compute credit ledger.
type PUCReceiptLedger struct {
	mu                      sync.RWMutex
	minQuorum               int
	unitRate                uint64
	maxReward               uint64
	trustedVerifiers        map[string]PublicIdentity
	allowSelfAttestForTests bool
	timestampWindow         time.Duration
	nowFunc                 func() time.Time
	walPath                 string
	seenNonces              map[string]struct{}
	balances                map[string]uint64
	acceptedCount           int
}

// OpenPUCReceiptLedgerWAL opens (or creates) a WAL-backed PUCReceiptLedger at path,
// replaying any previously settled nonces and worker credit balances on startup.
func OpenPUCReceiptLedgerWAL(path string, cfg PUCLedgerConfig) (*PUCReceiptLedger, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty WAL path", ErrPUCInvalidReceipt)
	}
	cfg.LedgerWALPath = trimmed
	return NewPUCReceiptLedger(cfg)
}

// NewPUCReceiptLedger constructs a validated PUCReceiptLedger and replays any configured WAL.
func NewPUCReceiptLedger(cfg PUCLedgerConfig) (*PUCReceiptLedger, error) {
	if cfg.MinQuorum < 1 {
		return nil, fmt.Errorf("%w: minQuorum must be >= 1", ErrPUCInsufficientQuorum)
	}
	if cfg.UnitRate == 0 || cfg.MaxReward == 0 {
		return nil, fmt.Errorf("%w: unitRate and maxReward must be >= 1", ErrPUCRewardOverflow)
	}
	trusted := make(map[string]PublicIdentity, len(cfg.TrustedVerifiers))
	for id, pub := range cfg.TrustedVerifiers {
		if err := pub.Validate(); err != nil {
			return nil, fmt.Errorf("invalid trusted verifier %q: %w", id, err)
		}
		if id != "" && id != pub.IDHex {
			return nil, fmt.Errorf("trusted verifier key %q does not match IDHex %q", id, pub.IDHex)
		}
		trusted[pub.IDHex] = pub
	}
	window := cfg.TimestampWindow
	if window == 0 {
		window = DefaultPUCTimestampWindow
	}
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	walPath := strings.TrimSpace(cfg.LedgerWALPath)
	l := &PUCReceiptLedger{
		minQuorum:               cfg.MinQuorum,
		unitRate:                cfg.UnitRate,
		maxReward:               cfg.MaxReward,
		trustedVerifiers:        trusted,
		allowSelfAttestForTests: cfg.AllowSelfAttestForTests,
		timestampWindow:         window,
		nowFunc:                 nowFn,
		walPath:                 walPath,
		seenNonces:              make(map[string]struct{}),
		balances:                make(map[string]uint64),
	}
	if walPath != "" {
		if err := os.MkdirAll(filepath.Dir(walPath), 0o700); err != nil {
			return nil, fmt.Errorf("puc ledger WAL mkdir: %w", err)
		}
		if err := l.replayWAL(); err != nil {
			return nil, err
		}
	}
	return l, nil
}

func (l *PUCReceiptLedger) replayWAL() error {
	f, err := os.Open(l.walPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("puc ledger WAL open: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var entry pucLedgerWALEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return fmt.Errorf("puc ledger WAL corrupt JSON at line %d: %w", lineNo, err)
		}
		normNonce, err := normalizePUCNonceHex(entry.NonceHex)
		if err != nil {
			return fmt.Errorf("puc ledger WAL invalid nonce at line %d: %w", lineNo, err)
		}
		if strings.TrimSpace(entry.WorkerID) == "" || entry.Reward == 0 {
			return fmt.Errorf("puc ledger WAL malformed entry at line %d", lineNo)
		}
		if _, dup := l.seenNonces[normNonce]; dup {
			return fmt.Errorf("puc ledger WAL duplicate nonce %s at line %d", normNonce, lineNo)
		}
		cur := l.balances[entry.WorkerID]
		if entry.Reward > math.MaxUint64-cur {
			return fmt.Errorf("puc ledger WAL balance overflow at line %d", lineNo)
		}
		l.seenNonces[normNonce] = struct{}{}
		l.balances[entry.WorkerID] = cur + entry.Reward
		l.acceptedCount++
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("puc ledger WAL scan: %w", err)
	}
	return nil
}

func (l *PUCReceiptLedger) appendWALLocked(entry pucLedgerWALEntry) error {
	if l.walPath == "" {
		return nil
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("puc ledger WAL marshal: %w", err)
	}
	raw = append(raw, '\n')
	f, err := os.OpenFile(l.walPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("puc ledger WAL open append: %w", err)
	}
	_, wErr := f.Write(raw)
	sErr := f.Sync()
	cErr := f.Close()
	if wErr != nil {
		return fmt.Errorf("puc ledger WAL write: %w", wErr)
	}
	if sErr != nil {
		return fmt.Errorf("puc ledger WAL sync: %w", sErr)
	}
	if cErr != nil {
		return fmt.Errorf("puc ledger WAL close: %w", cErr)
	}
	return nil
}

// RegisterTrustedVerifier validates and registers an independent verifier's pinned public identity.
func (l *PUCReceiptLedger) RegisterTrustedVerifier(pub PublicIdentity) error {
	if err := pub.Validate(); err != nil {
		return fmt.Errorf("invalid trusted verifier: %w", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.trustedVerifiers[pub.IDHex] = pub
	return nil
}

// Close flushes/releases ledger resources (each WAL append is already fsynced atomically).
func (l *PUCReceiptLedger) Close() error {
	return nil
}

// SubmitReceipt is an alias for VerifyAndSettle for backwards compatibility.
func (l *PUCReceiptLedger) SubmitReceipt(
	receipt *PUCJobReceipt,
	workerPub PublicIdentity,
	attestations []PUCVerifierAttestation,
) (uint64, error) {
	return l.VerifyAndSettle(receipt, workerPub, attestations)
}

// VerifyAndSettle enforces fail-closed trusted verifiers, cheap pre-crypto timestamp freshness
// & nonce replay rejection (CPU DoS protection), Triple-Family PQ receipt & quorum verification,
// overflow-safe reward calculation, and atomic WAL-persisted credit settlement.
func (l *PUCReceiptLedger) VerifyAndSettle(
	receipt *PUCJobReceipt,
	workerPub PublicIdentity,
	attestations []PUCVerifierAttestation,
) (uint64, error) {
	// 1. Prevent Sybil self-attestation: FAIL CLOSED if TrustedVerifiers is empty
	//    (unless explicitly opted in for unit tests via AllowSelfAttestForTests).
	l.mu.RLock()
	trustedCount := len(l.trustedVerifiers)
	l.mu.RUnlock()
	if trustedCount == 0 && !l.allowSelfAttestForTests {
		return 0, ErrNoTrustedVerifiers
	}

	// 2. Cheap structural & field validation BEFORE any expensive PQ cryptography.
	normNonce, err := validatePUCReceiptFields(receipt)
	if err != nil {
		return 0, err
	}
	reward, err := PUCRewardSafe(receipt.ComputeUnits, l.unitRate, l.maxReward)
	if err != nil {
		return 0, err
	}

	// 3. Timestamp freshness window check BEFORE expensive ML-DSA-87 / SLH-DSA verification.
	nowUnix := l.nowFunc().UTC().Unix()
	if l.timestampWindow > 0 {
		windowSec := int64(l.timestampWindow / time.Second)
		if receipt.CompletedAtUnix < nowUnix-windowSec || receipt.CompletedAtUnix > nowUnix+windowSec {
			return 0, fmt.Errorf("%w: completedAt=%d outside ±%ds of now=%d",
				ErrPUCTimestampOutOfWindow, receipt.CompletedAtUnix, windowSec, nowUnix)
		}
	}

	// 4. Nonce replay fast-path check BEFORE expensive ML-DSA-87 / SLH-DSA verification (CPU DoS shield).
	l.mu.RLock()
	if _, replayed := l.seenNonces[normNonce]; replayed {
		l.mu.RUnlock()
		return 0, fmt.Errorf("%w: nonce %s", ErrPUCReceiptReplay, normNonce)
	}
	trustedSnapshot := make(map[string]PublicIdentity, len(l.trustedVerifiers))
	for k, v := range l.trustedVerifiers {
		trustedSnapshot[k] = v
	}
	l.mu.RUnlock()

	if len(trustedSnapshot) == 0 && !l.allowSelfAttestForTests {
		return 0, ErrNoTrustedVerifiers
	}
	if len(attestations) < l.minQuorum {
		return 0, fmt.Errorf("%w: got %d attestations, need >= %d", ErrPUCInsufficientQuorum, len(attestations), l.minQuorum)
	}

	// 5. Expensive Triple-Family PQ worker signature verification (only reached for fresh, non-replayed receipts).
	if err := VerifyPUCReceipt(receipt, workerPub); err != nil {
		return 0, err
	}
	receiptDigest, err := PUCReceiptDigest(receipt)
	if err != nil {
		return 0, err
	}

	// 6. Verify independent verifier quorum before mutating ledger state.
	seenVerifiers := make(map[string]struct{}, len(attestations))
	validVerifiers := 0
	for _, att := range attestations {
		if err := att.VerifierPub.Validate(); err != nil {
			continue
		}
		if att.VerifierID != att.VerifierPub.IDHex {
			continue
		}
		// Worker cannot self-attest as an independent verifier.
		if subtle.ConstantTimeCompare([]byte(att.VerifierID), []byte(receipt.WorkerID)) == 1 {
			continue
		}
		if _, dup := seenVerifiers[att.VerifierID]; dup {
			continue
		}
		if len(trustedSnapshot) > 0 || !l.allowSelfAttestForTests {
			pinned, ok := trustedSnapshot[att.VerifierID]
			if !ok {
				continue
			}
			att.VerifierPub = pinned
		}
		attestDigest, err := pucVerifierAttestDigest(receiptDigest, att.VerifierID)
		if err != nil {
			continue
		}
		if err := DualVerify(att.VerifierPub, attestDigest[:], att.Signature); err != nil {
			continue
		}
		seenVerifiers[att.VerifierID] = struct{}{}
		validVerifiers++
	}
	if validVerifiers < l.minQuorum {
		return 0, fmt.Errorf("%w: got %d valid independent verifiers, need >= %d", ErrPUCInsufficientQuorum, validVerifiers, l.minQuorum)
	}

	// 7. Atomic commit under write lock with durable fsync WAL append.
	l.mu.Lock()
	defer l.mu.Unlock()

	if _, replayed := l.seenNonces[normNonce]; replayed {
		return 0, fmt.Errorf("%w: nonce %s", ErrPUCReceiptReplay, normNonce)
	}
	cur := l.balances[receipt.WorkerID]
	if reward > math.MaxUint64-cur {
		return 0, fmt.Errorf("%w: worker credit balance overflow", ErrPUCRewardOverflow)
	}
	if err := l.appendWALLocked(pucLedgerWALEntry{
		NonceHex:        normNonce,
		WorkerID:        receipt.WorkerID,
		JobID:           receipt.JobID,
		Reward:          reward,
		CompletedAtUnix: receipt.CompletedAtUnix,
		SettledAtUnix:   nowUnix,
	}); err != nil {
		return 0, err
	}
	l.seenNonces[normNonce] = struct{}{}
	l.balances[receipt.WorkerID] = cur + reward
	l.acceptedCount++
	return reward, nil
}

// CreditBalance returns the accumulated PUC credit balance for workerID.
func (l *PUCReceiptLedger) CreditBalance(workerID string) uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.balances[workerID]
}

// SeenNonce reports whether nonceHex has already been accepted by the ledger.
func (l *PUCReceiptLedger) SeenNonce(nonceHex string) bool {
	norm, err := normalizePUCNonceHex(nonceHex)
	if err != nil {
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	_, ok := l.seenNonces[norm]
	return ok
}

// AcceptedCount returns the total number of accepted PUC receipts.
func (l *PUCReceiptLedger) AcceptedCount() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.acceptedCount
}
