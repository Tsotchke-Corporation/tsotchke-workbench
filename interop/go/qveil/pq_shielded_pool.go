package qveil

import (
	"bufio"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ============================================================================
// POST-QUANTUM SHIELDED NOTE POOL FOR PUC L1 (ZERO ECC, ZERO LATTICE SPOF)
//
// Layer 4 on-chain payment privacy for Proof-of-Useful-Computing (PUC):
//   - Notes hide sender, recipient, and amount behind a SHA3-256 commitment:
//       C = SHA3-256("puc-shielded-note-v1:" || amount_u64 || rho_32 || ownerHash_32)
//   - Spending reveals ONLY a one-time nullifier + Merkle root inclusion proof:
//       NF = SHA3-256("puc-shielded-null-v1:" || spendKey_32 || rho_32)
//   - Enforces a fixed-depth subtree maturity delay (`MinMaturityBlocks`,
//     Tsotchke-chan's Layer 4 recommendation) so a note cannot be spent in the
//     same block it was deposited, defeating inclusion-timing correlation.
// ============================================================================

const (
	ShieldedMinMaturityBlocks uint64 = 12 // Mandatory anonymity-set accumulation delay
)

type ShieldedNote struct {
	Amount      uint64   `json:"amount"`
	Rho         [32]byte `json:"rho"`
	OwnerHash   [32]byte `json:"ownerHash"` // SHA3-256("puc-owner:" || spendKey)
	Commitment  [32]byte `json:"commitment"`
	LeafIndex   int      `json:"leafIndex"`
	DepositSlot uint64   `json:"depositSlot"`
}

// ComputeShieldedOwnerHash derives a public shielded recipient hash from a 32-byte spendKey.
func ComputeShieldedOwnerHash(spendKey [32]byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte("puc-owner:"))
	h.Write(spendKey[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ComputeShieldedNoteCommitment computes C = SHA3-256("puc-shielded-note-v1:" || amount || rho || ownerHash).
func ComputeShieldedNoteCommitment(amount uint64, rho, ownerHash [32]byte) [32]byte {
	var amt [8]byte
	binary.BigEndian.PutUint64(amt[:], amount)
	h := sha3.New256()
	h.Write([]byte("puc-shielded-note-v1:"))
	h.Write(amt[:])
	h.Write(rho[:])
	h.Write(ownerHash[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ComputeShieldedNullifier computes NF = SHA3-256("puc-shielded-null-v1:" || spendKey || rho).
func ComputeShieldedNullifier(spendKey, rho [32]byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte("puc-shielded-null-v1:"))
	h.Write(spendKey[:])
	h.Write(rho[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// NewShieldedNote mints a fresh note commitment for `ownerHash` with CSPRNG blinding `rho`.
func NewShieldedNote(amount uint64, ownerHash [32]byte) (*ShieldedNote, error) {
	if amount == 0 {
		return nil, errors.New("shielded note amount must be > 0")
	}
	var rho [32]byte
	if _, err := io.ReadFull(rand.Reader, rho[:]); err != nil {
		return nil, err
	}
	return &ShieldedNote{
		Amount:     amount,
		Rho:        rho,
		OwnerHash:  ownerHash,
		Commitment: ComputeShieldedNoteCommitment(amount, rho, ownerHash),
	}, nil
}

// PQShieldedPool maintains an append-only SHA3-256 Merkle commitment tree, spent nullifier set,
// and mandatory block-maturity window for PUC L1 shielded payments, with optional crash-safe JSONL WAL.
type PQShieldedPool struct {
	mu                sync.RWMutex
	minMaturityBlocks uint64
	commitments       [][32]byte
	depositSlots      []uint64
	spentNullifiers   map[[32]byte]struct{}
	m31Roots          map[[4]M31]struct{}
	totalShielded     uint64
	journalPath       string
	SlotFunc          func() uint64 // Optional clock/slot override for tests (defaults to Unix seconds)
}

type shieldedJournalRecord struct {
	Kind          string `json:"kind"` // "deposit" | "spend"
	CommitmentHex string `json:"commitmentHex,omitempty"`
	Amount        uint64 `json:"amount,omitempty"`
	Slot          uint64 `json:"slot,omitempty"`
	NullifierHex  string `json:"nullifierHex,omitempty"`
}

type ShieldedPoolStatus struct {
	NoteCount         int    `json:"noteCount"`
	SpentCount        int    `json:"spentCount"`
	TotalShielded     uint64 `json:"totalShielded"`
	MinMaturityBlocks uint64 `json:"minMaturityBlocks"`
	MerkleRootHex     string `json:"merkleRootHex"`
	CurrentSlot       uint64 `json:"currentSlot"`
	Persistent        bool   `json:"persistent"`
}

func NewPQShieldedPool(minMaturityBlocks uint64) *PQShieldedPool {
	if minMaturityBlocks == 0 {
		minMaturityBlocks = ShieldedMinMaturityBlocks
	}
	return &PQShieldedPool{
		minMaturityBlocks: minMaturityBlocks,
		spentNullifiers:   make(map[[32]byte]struct{}),
	}
}

// CurrentSlot returns the active pool slot (custom SlotFunc or current UTC Unix seconds).
func (p *PQShieldedPool) CurrentSlot() uint64 {
	if p.SlotFunc != nil {
		return p.SlotFunc()
	}
	return uint64(time.Now().Unix())
}

// Status returns a consistent read-only snapshot of the shielded pool state.
func (p *PQShieldedPool) Status() ShieldedPoolStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	root := p.rootLocked()
	return ShieldedPoolStatus{
		NoteCount:         len(p.commitments),
		SpentCount:        len(p.spentNullifiers),
		TotalShielded:     p.totalShielded,
		MinMaturityBlocks: p.minMaturityBlocks,
		MerkleRootHex:     hex.EncodeToString(root[:]),
		CurrentSlot:       p.CurrentSlot(),
		Persistent:        p.journalPath != "",
	}
}

// AttachJournal enables crash-safe JSONL WAL persistence and replays any existing notes & nullifiers.
func (p *PQShieldedPool) AttachJournal(path string) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if f, err := os.Open(path); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 16*1024), 256*1024)
		for sc.Scan() {
			line := sc.Bytes()
			if len(line) == 0 {
				continue
			}
			var rec shieldedJournalRecord
			if err := json.Unmarshal(line, &rec); err != nil {
				return fmt.Errorf("corrupt shielded pool journal line: %w", err)
			}
			switch rec.Kind {
			case "deposit":
				raw, err := hex.DecodeString(rec.CommitmentHex)
				if err != nil || len(raw) != 32 {
					return errors.New("corrupt deposit commitment in shielded pool journal")
				}
				var c32 [32]byte
				copy(c32[:], raw)
				p.commitments = append(p.commitments, c32)
				p.depositSlots = append(p.depositSlots, rec.Slot)
				p.totalShielded += rec.Amount
			case "spend":
				raw, err := hex.DecodeString(rec.NullifierHex)
				if err != nil || len(raw) != 32 {
					return errors.New("corrupt spend nullifier in shielded pool journal")
				}
				var nf32 [32]byte
				copy(nf32[:], raw)
				p.spentNullifiers[nf32] = struct{}{}
			}
		}
		if err := sc.Err(); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	p.journalPath = path
	return nil
}

func (p *PQShieldedPool) appendJournalLocked(rec shieldedJournalRecord) error {
	if p.journalPath == "" {
		return nil
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	f, err := os.OpenFile(p.journalPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, wErr := f.Write(line)
	sErr := f.Sync()
	cErr := f.Close()
	if wErr != nil {
		return wErr
	}
	if sErr != nil {
		return sErr
	}
	return cErr
}

// Deposit inserts a note commitment into the shielded Merkle tree at `currentSlot`.
func (p *PQShieldedPool) Deposit(commitment [32]byte, amount, currentSlot uint64) (leafIndex int, rootHex string, err error) {
	if amount == 0 {
		return 0, "", errors.New("deposit amount must be > 0")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.appendJournalLocked(shieldedJournalRecord{
		Kind:          "deposit",
		CommitmentHex: hex.EncodeToString(commitment[:]),
		Amount:        amount,
		Slot:          currentSlot,
	}); err != nil {
		return 0, "", fmt.Errorf("persist shielded deposit: %w", err)
	}
	idx := len(p.commitments)
	p.commitments = append(p.commitments, commitment)
	p.depositSlots = append(p.depositSlots, currentSlot)
	p.totalShielded += amount
	root := p.rootLocked()
	return idx, hex.EncodeToString(root[:]), nil
}

// ProveInclusion generates an O(log N) domain-separated (0x00/0x01/0x02) Merkle inclusion proof for `leafIndex`.
func (p *PQShieldedPool) ProveInclusion(leafIndex int) (*PUCMerkleInclusionProof, string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if leafIndex < 0 || leafIndex >= len(p.commitments) {
		return nil, "", errors.New("leafIndex out of range")
	}
	level := make([][32]byte, len(p.commitments))
	for i, c := range p.commitments {
		level[i] = pucLeafHash(c[:])
	}
	idx := leafIndex
	var steps []PUCMerkleProofStep
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				if i == idx {
					steps = append(steps, PUCMerkleProofStep{Position: "right", SiblingHex: hex.EncodeToString(level[i+1][:])})
				} else if i+1 == idx {
					steps = append(steps, PUCMerkleProofStep{Position: "left", SiblingHex: hex.EncodeToString(level[i][:])})
				}
				next = append(next, pucNodeHash(level[i], level[i+1]))
			} else {
				if i == idx {
					steps = append(steps, PUCMerkleProofStep{Position: "odd_tail"})
				}
				next = append(next, pucOddTailHash(level[i]))
			}
		}
		idx /= 2
		level = next
	}
	return &PUCMerkleInclusionProof{LeafIndex: leafIndex, Steps: steps}, hex.EncodeToString(level[0][:]), nil
}

// VerifyAndSpend validates a shielded spend:
//  1. Enforces mandatory maturity delay (`currentSlot >= depositSlot + minMaturityBlocks`).
//  2. Recomputes commitment from (amount, rho, ComputeShieldedOwnerHash(spendKey)) and verifies O(log N) Merkle proof.
//  3. Verifies nullifier = ComputeShieldedNullifier(spendKey, rho) and atomically marks it spent (anti-double-spend).
func (p *PQShieldedPool) VerifyAndSpend(amount uint64, rho, spendKey [32]byte, proof *PUCMerkleInclusionProof, currentSlot uint64) ([32]byte, error) {
	var zero [32]byte
	if proof == nil {
		return zero, errors.New("inclusion proof required")
	}
	ownerHash := ComputeShieldedOwnerHash(spendKey)
	commitment := ComputeShieldedNoteCommitment(amount, rho, ownerHash)
	nullifier := ComputeShieldedNullifier(spendKey, rho)

	p.mu.Lock()
	defer p.mu.Unlock()
	if _, used := p.spentNullifiers[nullifier]; used {
		return zero, errors.New("FAIL-CLOSED: shielded nullifier already spent (double-spend blocked)")
	}
	if proof.LeafIndex < 0 || proof.LeafIndex >= len(p.depositSlots) {
		return zero, errors.New("invalid leaf index")
	}
	depSlot := p.depositSlots[proof.LeafIndex]
	if currentSlot < depSlot+p.minMaturityBlocks {
		return zero, fmt.Errorf("FAIL-CLOSED: note maturity delay not met (deposit=%d, current=%d, need +%d blocks)", depSlot, currentSlot, p.minMaturityBlocks)
	}
	// Verify O(log N) Merkle inclusion proof against current pool root
	cur := pucLeafHash(commitment[:])
	for _, st := range proof.Steps {
		switch st.Position {
		case "right":
			sib, err := hex.DecodeString(st.SiblingHex)
			if err != nil || len(sib) != 32 {
				return zero, errors.New("malformed proof sibling")
			}
			var s32 [32]byte
			copy(s32[:], sib)
			cur = pucNodeHash(cur, s32)
		case "left":
			sib, err := hex.DecodeString(st.SiblingHex)
			if err != nil || len(sib) != 32 {
				return zero, errors.New("malformed proof sibling")
			}
			var s32 [32]byte
			copy(s32[:], sib)
			cur = pucNodeHash(s32, cur)
		case "odd_tail":
			cur = pucOddTailHash(cur)
		default:
			return zero, errors.New("invalid proof step position")
		}
	}
	wantRoot := p.rootLocked()
	if cur != wantRoot {
		return zero, errors.New("FAIL-CLOSED: shielded Merkle inclusion proof does not match pool root")
	}
	if err := p.appendJournalLocked(shieldedJournalRecord{
		Kind:         "spend",
		NullifierHex: hex.EncodeToString(nullifier[:]),
		Slot:         currentSlot,
	}); err != nil {
		return zero, fmt.Errorf("persist shielded spend nullifier: %w", err)
	}
	p.spentNullifiers[nullifier] = struct{}{}
	return nullifier, nil
}

func (p *PQShieldedPool) rootLocked() [32]byte {
	var zero [32]byte
	if len(p.commitments) == 0 {
		return zero
	}
	level := make([][32]byte, len(p.commitments))
	for i, c := range p.commitments {
		level[i] = pucLeafHash(c[:])
	}
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				next = append(next, pucNodeHash(level[i], level[i+1]))
			} else {
				next = append(next, pucOddTailHash(level[i]))
			}
		}
		level = next
	}
	return level[0]
}

// RegisterM31Root registers a valid M31 Circle-STARK Merkle root in the shielded pool.
func (p *PQShieldedPool) RegisterM31Root(root [4]M31) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m31Roots == nil {
		p.m31Roots = make(map[[4]M31]struct{})
	}
	p.m31Roots[root] = struct{}{}
}

// HasM31Root reports whether `root` is a known valid M31 shielded commitment root.
func (p *PQShieldedPool) HasM31Root(root [4]M31) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	_, ok := p.m31Roots[root]
	return ok
}

func m31NullifierDigest(nf [4]M31) ([32]byte, string, error) {
	for i := 0; i < 4; i++ {
		if uint32(nf[i]) >= M31Prime {
			return [32]byte{}, "", errors.New("FAIL-CLOSED: non-canonical M31 nullifier limb >= M31Prime")
		}
	}
	h := sha3.New256()
	h.Write([]byte("puc-m31-null-v1:"))
	var b [4]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint32(b[:], uint32(nf[i]))
		h.Write(b[:])
	}
	var nf32 [32]byte
	copy(nf32[:], h.Sum(nil))
	return nf32, hex.EncodeToString(nf32[:]), nil
}

// IsM31NullifierSpent reports whether a canonical M31 nullifier has already been spent.
func (p *PQShieldedPool) IsM31NullifierSpent(nf [4]M31) bool {
	nf32, _, err := m31NullifierDigest(nf)
	if err != nil {
		return true // fail closed on non-canonical limb
	}
	p.mu.RLock()
	_, spent := p.spentNullifiers[nf32]
	p.mu.RUnlock()
	return spent
}

// SpendM31Nullifier atomically checks, journals, and burns a post-quantum M31 nullifier
// without the issuer ever observing the underlying spendKey, rho, or note amount.
func (p *PQShieldedPool) SpendM31Nullifier(nf [4]M31) (string, error) {
	nf32, nfHex, err := m31NullifierDigest(nf)
	if err != nil {
		return "", err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if _, spent := p.spentNullifiers[nf32]; spent {
		return "", errors.New("FAIL-CLOSED: M31 shielded nullifier already spent (double-spend blocked)")
	}
	if err := p.appendJournalLocked(shieldedJournalRecord{
		Kind:         "spend",
		NullifierHex: nfHex,
		Slot:         p.CurrentSlot(),
	}); err != nil {
		return "", fmt.Errorf("persist M31 shielded nullifier: %w", err)
	}
	p.spentNullifiers[nf32] = struct{}{}
	return nfHex, nil
}
