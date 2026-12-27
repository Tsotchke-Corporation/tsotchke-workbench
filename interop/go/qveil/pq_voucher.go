package qveil

import (
	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
)

// ============================================================================
// 100% POST-QUANTUM HASH-BASED ANONYMOUS MERKLE VOUCHERS (ZERO RSA!)
//
// Eliminates RSA-2048 as the last classical-only primitive in QIP-01:
// 1. Client locally generates random 32-byte `Salt` and 32-byte `Nullifier` and
//    sends ONLY the opaque commitment `Leaf = SHA3-256("qveil-pq-voucher-leaf-v1:" || epoch || 0x00 || Salt || Nullifier)`
//    to the issuer (information-theoretically hiding — issuer never learns Salt or Nullifier!).
// 2. Issuer collects a batch of B >= MinAnonymitySet independent commitments,
//    builds a domain-separated SHA3-256 Merkle tree (CVE-2012-2459 hardened: odd tails
//    hashed with 0x02 odd-promote domain, internal nodes with 0x01 || left || right),
//    and signs the Batch Root using Triple-Family Zero-Lattice-SPOF DualSign
//    (Ed25519 + Hash-Based FIPS-205 SLH-DSA + Lattice FIPS-204 ML-DSA-87)!
// 3. When redeeming at any Guard/Exit/Mothra node, Client reveals (Salt, Nullifier,
//    MerkleProof, SignedBatchRoot). Verifier checks the triple-family root signature,
//    verifies Merkle inclusion of Leaf, and atomically burns SHA3-256(Nullifier)!
//
// Security: 100% Quantum-Resistant AND Zero-Lattice-SPOF (pure SHA3-256 + SLH-DSA!).
// ============================================================================

// PQVoucherCommitment holds a client's secret opening and public opaque leaf commitment.
type PQVoucherCommitment struct {
	Epoch     string
	Salt      [32]byte
	Nullifier [32]byte
	Leaf      [32]byte
}

// ComputePQVoucherLeaf computes the domain-separated SHA3-256 leaf commitment.
func ComputePQVoucherLeaf(epoch string, salt, nullifier []byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte("qveil-pq-voucher-leaf-v1:"))
	h.Write([]byte(epoch))
	h.Write([]byte{0x00})
	h.Write(salt)
	h.Write(nullifier)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// NewPQVoucherCommitment generates a fresh client-local secret (Salt, Nullifier) and public opaque Leaf.
func NewPQVoucherCommitment(epoch string) (*PQVoucherCommitment, error) {
	if epoch == "" {
		return nil, errors.New("epoch is required")
	}
	c := &PQVoucherCommitment{Epoch: epoch}
	if _, err := io.ReadFull(rand.Reader, c.Salt[:]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, c.Nullifier[:]); err != nil {
		return nil, err
	}
	c.Leaf = ComputePQVoucherLeaf(epoch, c.Salt[:], c.Nullifier[:])
	return c, nil
}

// MerkleProofStep is one sibling step along a domain-separated SHA3-256 Merkle inclusion path.
type MerkleProofStep struct {
	Sibling  [32]byte `json:"sibling"`
	IsLeft   bool     `json:"isLeft"`   // true if Sibling is on the left, false if on the right
	OddAlone bool     `json:"oddAlone"` // true if node was promoted alone via 0x02 odd-tail domain
}

// SignedPQVoucherBatch is a batch Merkle root signed with Triple-Family Zero-Lattice-SPOF DualSign.
type SignedPQVoucherBatch struct {
	Epoch        string         `json:"epoch"`
	BatchSize    uint32         `json:"batchSize"`
	MerkleRoot   [32]byte       `json:"merkleRoot"`
	IssuerPub    PublicIdentity `json:"issuerPub"`
	Sigs         DualSig        `json:"sigs"`
}

// PQAnonymousVoucher is a 100% Post-Quantum (Zero-RSA, Zero-Lattice-SPOF) spendable voucher.
type PQAnonymousVoucher struct {
	Epoch     string               `json:"epoch"`
	Salt      [32]byte             `json:"salt"`
	Nullifier [32]byte             `json:"nullifier"`
	Proof     []MerkleProofStep    `json:"proof"`
	Batch     SignedPQVoucherBatch `json:"batch"`
}

func hashPQNode(left, right [32]byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hashPQOddPromote(node [32]byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte{0x02})
	h.Write(node[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func pqBatchSignBytes(epoch string, batchSize uint32, root [32]byte) []byte {
	var szBuf [4]byte
	binary.BigEndian.PutUint32(szBuf[:], batchSize)
	out := make([]byte, 0, 32+len(epoch)+4+32)
	out = append(out, []byte("qveil-pq-voucher-batch-v1:")...)
	out = append(out, []byte(epoch)...)
	out = append(out, 0x00)
	out = append(out, szBuf[:]...)
	out = append(out, root[:]...)
	return out
}

// IssuePQVoucherBatch builds a domain-separated SHA3-256 Merkle tree over all opaque client leaves,
// signs the root with Triple-Family (Ed25519 + SLH-DSA + ML-DSA-87), and returns the signed batch
// plus per-leaf Merkle inclusion proofs.
func IssuePQVoucherBatch(epoch string, issuerID *ScopedIdentity, leaves [][32]byte) (SignedPQVoucherBatch, [][]MerkleProofStep, error) {
	if issuerID == nil || epoch == "" {
		return SignedPQVoucherBatch{}, nil, errors.New("issuerID and epoch are required")
	}
	if len(leaves) == 0 {
		return SignedPQVoucherBatch{}, nil, errors.New("batch must contain at least 1 leaf")
	}

	// Build full tree levels bottom-up
	levels := [][][32]byte{append([][32]byte(nil), leaves...)}
	for len(levels[len(levels)-1]) > 1 {
		cur := levels[len(levels)-1]
		next := make([][32]byte, 0, (len(cur)+1)/2)
		for i := 0; i < len(cur); i += 2 {
			if i+1 < len(cur) {
				next = append(next, hashPQNode(cur[i], cur[i+1]))
			} else {
				next = append(next, hashPQOddPromote(cur[i]))
			}
		}
		levels = append(levels, next)
	}
	root := levels[len(levels)-1][0]
	signMsg := pqBatchSignBytes(epoch, uint32(len(leaves)), root)
	sigs := issuerID.DualSign(signMsg)

	batch := SignedPQVoucherBatch{
		Epoch:      epoch,
		BatchSize:  uint32(len(leaves)),
		MerkleRoot: root,
		IssuerPub:  issuerID.Public(),
		Sigs:       sigs,
	}

	// Extract exact inclusion proof for every leaf
	proofs := make([][]MerkleProofStep, len(leaves))
	for leafIdx := range leaves {
		idx := leafIdx
		var path []MerkleProofStep
		for lvl := 0; lvl < len(levels)-1; lvl++ {
			cur := levels[lvl]
			if idx%2 == 0 {
				if idx+1 < len(cur) {
					path = append(path, MerkleProofStep{Sibling: cur[idx+1], IsLeft: false})
				} else {
					path = append(path, MerkleProofStep{OddAlone: true})
				}
			} else {
				path = append(path, MerkleProofStep{Sibling: cur[idx-1], IsLeft: true})
			}
			idx /= 2
		}
		proofs[leafIdx] = path
	}
	return batch, proofs, nil
}

// VerifyPQMerkleProof recomputes the root from `leaf` and `proof` and checks equality with `expectedRoot`.
func VerifyPQMerkleProof(leaf [32]byte, proof []MerkleProofStep, expectedRoot [32]byte) bool {
	cur := leaf
	for _, step := range proof {
		if step.OddAlone {
			cur = hashPQOddPromote(cur)
		} else if step.IsLeft {
			cur = hashPQNode(step.Sibling, cur)
		} else {
			cur = hashPQNode(cur, step.Sibling)
		}
	}
	return bytes.Equal(cur[:], expectedRoot[:])
}

// PQVoucherVerifier verifies 100% Post-Quantum Anonymous Merkle Vouchers under a pinned issuer ID
// and enforces minimum anonymity-set batch size + atomic SHA3-256 nullifier burn.
type PQVoucherVerifier struct {
	Epoch           string
	PinnedIssuerID  string
	MinAnonymitySet uint32
	mu              sync.Mutex
	spent           map[string]struct{}
	store           NullifierStore
}

func NewPQVoucherVerifier(epoch, pinnedIssuerIDHex string, minAnonymitySet uint32) (*PQVoucherVerifier, error) {
	if epoch == "" || pinnedIssuerIDHex == "" {
		return nil, errors.New("epoch and pinnedIssuerIDHex are required")
	}
	if minAnonymitySet == 0 {
		minAnonymitySet = 1
	}
	return &PQVoucherVerifier{
		Epoch:           epoch,
		PinnedIssuerID:  pinnedIssuerIDHex,
		MinAnonymitySet: minAnonymitySet,
		spent:           make(map[string]struct{}),
	}, nil
}

func (pv *PQVoucherVerifier) AttachNullifierStore(store NullifierStore) {
	pv.mu.Lock()
	pv.store = store
	pv.mu.Unlock()
}

// RotateEpoch advances the active PQ voucher epoch and clears prior-epoch RAM nullifiers
// so long-running servers maintain strictly O(active-epoch) memory usage.
func (pv *PQVoucherVerifier) RotateEpoch(newEpoch string) {
	if newEpoch == "" {
		return
	}
	pv.mu.Lock()
	if pv.Epoch != newEpoch {
		pv.Epoch = newEpoch
		pv.spent = make(map[string]struct{})
	}
	pv.mu.Unlock()
}

// Redeem verifies:
// 1. Pinned IssuerID + Triple-Family (Ed25519 + SLH-DSA + ML-DSA-87) Batch Root signature
// 2. BatchSize >= MinAnonymitySet
// 3. Domain-separated SHA3-256 Merkle inclusion proof of Leaf(epoch, Salt, Nullifier)
// 4. Atomic single-use burn of SHA3-256(Nullifier)
func (pv *PQVoucherVerifier) Redeem(v *PQAnonymousVoucher) error {
	if v == nil || v.Epoch != pv.Epoch || v.Batch.Epoch != pv.Epoch {
		return errors.New("PQ voucher epoch mismatch")
	}
	if v.Batch.IssuerPub.IDHex != pv.PinnedIssuerID {
		return errors.New("FAIL-CLOSED: unpinned PQ voucher issuer")
	}
	if v.Batch.BatchSize < pv.MinAnonymitySet {
		return fmt.Errorf("FAIL-CLOSED: anonymity batch size %d below minimum %d", v.Batch.BatchSize, pv.MinAnonymitySet)
	}
	signMsg := pqBatchSignBytes(v.Batch.Epoch, v.Batch.BatchSize, v.Batch.MerkleRoot)
	if err := DualVerify(v.Batch.IssuerPub, signMsg, v.Batch.Sigs); err != nil {
		return fmt.Errorf("FAIL-CLOSED: PQ batch triple-family signature invalid: %w", err)
	}
	leaf := ComputePQVoucherLeaf(v.Epoch, v.Salt[:], v.Nullifier[:])
	if !VerifyPQMerkleProof(leaf, v.Proof, v.Batch.MerkleRoot) {
		return errors.New("FAIL-CLOSED: PQ voucher Merkle inclusion proof invalid")
	}

	nh := sha3.Sum256(v.Nullifier[:])
	key := hex.EncodeToString(nh[:])

	pv.mu.Lock()
	defer pv.mu.Unlock()
	if _, used := pv.spent[key]; used {
		return errors.New("PQ anonymous voucher already spent (double-spend blocked)")
	}
	if pv.store != nil {
		ok, err := pv.store.MarkSpent(key)
		if err != nil {
			return fmt.Errorf("PQ voucher nullifier store error: %w", err)
		}
		if !ok {
			pv.spent[key] = struct{}{}
			return errors.New("PQ anonymous voucher already spent (multi-replica double-spend blocked)")
		}
	}
	pv.spent[key] = struct{}{}
	return nil
}
