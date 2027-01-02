package qveil

import (
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"time"
)

// ============================================================================
// Q-VEIL <-> PUC (PROOF-OF-USEFUL-COMPUTING) VERIFIABLE RECEIPT BRIDGE
//
// Cryptographically binds Q-Veil relay transport & ZK-inference work into
// canonical, beacon-anchored, dual-PQ-signed PUC receipts with domain-separated
// SHA3-256 Merkle batch roots ready for direct settlement on `quantum_blockchain`
// (`x/receipts` + `x/disputes`) with ZERO user PII.
// ============================================================================

const (
	PUCWorkKindRelayTransport = "qveil.relay.transport.v1"
	PUCWorkKindZKInference    = "qveil.zk.inference.v1"
	PUCWorkKindQuantumJob     = "puc.quantum.circuit.v1"
)

// PUCComputeReceipt is a zero-PII verifiable proof of useful work (VPN cells relayed,
// ZK inference tokens served, or hybrid quantum-classical circuit shots executed).
type PUCComputeReceipt struct {
	Version          string         `json:"version"`          // "PUC-RECEIPT-V1"
	WorkKind         string         `json:"workKind"`         // PUCWorkKind*
	Epoch            string         `json:"epoch"`            // e.g. "2026-12"
	ProviderID       PublicIdentity `json:"providerId"`       // Ed25519 + SLH-DSA + ML-DSA-87
	WorkUnits        uint64         `json:"workUnits"`        // 4096B cells, tokens, or shots
	InputCommitHex   string         `json:"inputCommitHex"`   // SHA3-256 of workload spec (zero user PII)
	OutputCommitHex  string         `json:"outputCommitHex"`  // SHA3-256 of verified output/aggregate
	BeaconSeq        uint64         `json:"beaconSeq"`        // api.tsotchke.net entropy beacon sequence
	BeaconPulseHex   string         `json:"beaconPulseHex"`   // Liveness anchor preventing precomputation
	CompletedAtUnix  int64          `json:"completedAtUnix"`
	ProviderSig      DualSig        `json:"providerSig"`
	AttestorID       *PublicIdentity `json:"attestorId,omitempty"`  // Independent dual-attestation verifier
	AttestorSig      *DualSig        `json:"attestorSig,omitempty"` // Required for high-value PUC settlement
}

// CanonicalDigest computes the deterministic SHA3-256 domain-separated digest of a PUCComputeReceipt.
func (r *PUCComputeReceipt) CanonicalDigest() []byte {
	h := sha3.New256()
	h.Write([]byte("puc-verifiable-receipt-v1:"))
	h.Write([]byte(r.Version))
	h.Write([]byte{0})
	h.Write([]byte(r.WorkKind))
	h.Write([]byte{0})
	h.Write([]byte(r.Epoch))
	h.Write([]byte{0})
	h.Write([]byte(r.ProviderID.IDHex))
	var buf [24]byte
	binary.BigEndian.PutUint64(buf[0:8], r.WorkUnits)
	binary.BigEndian.PutUint64(buf[8:16], r.BeaconSeq)
	binary.BigEndian.PutUint64(buf[16:24], uint64(r.CompletedAtUnix))
	h.Write(buf[:])
	h.Write([]byte(r.InputCommitHex))
	h.Write([]byte{0})
	h.Write([]byte(r.OutputCommitHex))
	h.Write([]byte{0})
	h.Write([]byte(r.BeaconPulseHex))
	return h.Sum(nil)
}

// SignPUCComputeReceipt creates and triple-signs a verifiable PUC compute/transport receipt.
func SignPUCComputeReceipt(provider *ScopedIdentity, workKind, epoch string, workUnits uint64, inputCommitHex, outputCommitHex string, beaconSeq uint64, beaconPulseHex string) (*PUCComputeReceipt, error) {
	if provider == nil || workUnits == 0 || workKind == "" || epoch == "" {
		return nil, errors.New("provider, workKind, epoch, and positive workUnits are required")
	}
	if len(beaconPulseHex) < 32 {
		return nil, errors.New("beaconPulseHex liveness anchor is required")
	}
	rec := &PUCComputeReceipt{
		Version:         "PUC-RECEIPT-V1",
		WorkKind:        workKind,
		Epoch:           epoch,
		ProviderID:      provider.Public(),
		WorkUnits:       workUnits,
		InputCommitHex:  inputCommitHex,
		OutputCommitHex: outputCommitHex,
		BeaconSeq:       beaconSeq,
		BeaconPulseHex:  beaconPulseHex,
		CompletedAtUnix: time.Now().UTC().Unix(),
	}
	rec.ProviderSig = provider.DualSign(rec.CanonicalDigest())
	return rec, nil
}

// AttestPUCComputeReceipt attaches an independent bonded verifier's dual PQ attestation
// (matching quantum_blockchain/x/receipts dual-attestation quorum rules).
func AttestPUCComputeReceipt(rec *PUCComputeReceipt, attestor *ScopedIdentity) error {
	if rec == nil || attestor == nil {
		return errors.New("receipt and attestor are required")
	}
	if attestor.Public().IDHex == rec.ProviderID.IDHex {
		return errors.New("FAIL-CLOSED: provider cannot self-attest its own PUC receipt")
	}
	if err := DualVerify(rec.ProviderID, rec.CanonicalDigest(), rec.ProviderSig); err != nil {
		return errors.New("cannot attest receipt with invalid provider signature: " + err.Error())
	}
	pub := attestor.Public()
	sig := attestor.DualSign(rec.CanonicalDigest())
	rec.AttestorID = &pub
	rec.AttestorSig = &sig
	return nil
}

// VerifyPUCComputeReceipt verifies the provider signature and (if requireDualAttestation) the
// independent non-self attestor signature.
func VerifyPUCComputeReceipt(rec *PUCComputeReceipt, requireDualAttestation bool) error {
	if rec == nil || rec.Version != "PUC-RECEIPT-V1" || rec.WorkUnits == 0 {
		return errors.New("invalid PUC receipt structure")
	}
	digest := rec.CanonicalDigest()
	if err := DualVerify(rec.ProviderID, digest, rec.ProviderSig); err != nil {
		return errors.New("invalid provider PQ signature: " + err.Error())
	}
	if requireDualAttestation {
		if rec.AttestorID == nil || rec.AttestorSig == nil {
			return errors.New("FAIL-CLOSED: missing independent dual-attestation signature")
		}
		if rec.AttestorID.IDHex == rec.ProviderID.IDHex {
			return errors.New("FAIL-CLOSED: self-attestation forbidden")
		}
		if err := DualVerify(*rec.AttestorID, digest, *rec.AttestorSig); err != nil {
			return errors.New("invalid attestor PQ signature: " + err.Error())
		}
	}
	return nil
}

// PUCReceiptBatch represents a Merkle-committed batch of verified PUC receipts for L1 anchoring.
type PUCReceiptBatch struct {
	Epoch          string               `json:"epoch"`
	ReceiptCount   int                  `json:"receiptCount"`
	TotalWorkUnits uint64               `json:"totalWorkUnits"`
	MerkleRootHex  string               `json:"merkleRootHex"`
	Receipts       []*PUCComputeReceipt `json:"receipts"`
}

func pucLeafHash(digest []byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte{0x00})
	h.Write(digest)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func pucNodeHash(left, right [32]byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func pucOddTailHash(node [32]byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte{0x02})
	h.Write(node[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// BuildPUCReceiptBatch validates all receipts and computes the domain-separated (0x00/0x01/0x02)
// SHA3-256 Merkle root immune to CVE-2012-2459 odd-leaf duplication attacks.
func BuildPUCReceiptBatch(epoch string, receipts []*PUCComputeReceipt, requireDualAttestation bool) (*PUCReceiptBatch, error) {
	if len(receipts) == 0 {
		return nil, errors.New("empty PUC receipt batch")
	}
	var total uint64
	seen := make(map[string]struct{}, len(receipts))
	level := make([][32]byte, len(receipts))
	for i, r := range receipts {
		if r == nil {
			return nil, fmt.Errorf("nil receipt at index %d", i)
		}
		if r.Epoch != epoch {
			return nil, errors.New("receipt epoch mismatch in batch")
		}
		if err := VerifyPUCComputeReceipt(r, requireDualAttestation); err != nil {
			return nil, err
		}
		digest := r.CanonicalDigest()
		key := string(digest)
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("duplicate PUC receipt at index %d", i)
		}
		seen[key] = struct{}{}
		if r.WorkUnits > math.MaxUint64-total {
			return nil, errors.New("PUC batch total work units overflow")
		}
		total += r.WorkUnits
		level[i] = pucLeafHash(digest)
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
	return &PUCReceiptBatch{
		Epoch:          epoch,
		ReceiptCount:   len(receipts),
		TotalWorkUnits: total,
		MerkleRootHex:  hex.EncodeToString(level[0][:]),
		Receipts:       receipts,
	}, nil
}

// PUCMerkleProofStep is a single step in an O(log N) domain-separated (0x00/0x01/0x02) inclusion proof.
type PUCMerkleProofStep struct {
	Position   string `json:"position"`             // "left", "right", or "odd_tail"
	SiblingHex string `json:"siblingHex,omitempty"` // 64-char hex sibling hash (empty when position=="odd_tail")
}

// PUCMerkleInclusionProof proves a single PUCComputeReceipt belongs to an anchored L1 Merkle root.
type PUCMerkleInclusionProof struct {
	LeafIndex int                  `json:"leafIndex"`
	Steps     []PUCMerkleProofStep `json:"steps"`
}

// GeneratePUCInclusionProof builds an O(log N) Merkle inclusion proof for receipts[index].
func GeneratePUCInclusionProof(receipts []*PUCComputeReceipt, index int) (*PUCMerkleInclusionProof, error) {
	if len(receipts) == 0 || index < 0 || index >= len(receipts) {
		return nil, errors.New("invalid receipt index for Merkle proof")
	}
	level := make([][32]byte, len(receipts))
	for i, r := range receipts {
		level[i] = pucLeafHash(r.CanonicalDigest())
	}
	idx := index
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
	return &PUCMerkleInclusionProof{LeafIndex: index, Steps: steps}, nil
}

// VerifyPUCInclusionProof verifies a single PUCComputeReceipt against an L1-anchored Merkle root.
func VerifyPUCInclusionProof(receipt *PUCComputeReceipt, proof *PUCMerkleInclusionProof, expectedRootHex string) error {
	if receipt == nil || proof == nil || len(expectedRootHex) != 64 {
		return errors.New("invalid receipt, proof, or expectedRootHex")
	}
	cur := pucLeafHash(receipt.CanonicalDigest())
	for _, st := range proof.Steps {
		switch st.Position {
		case "odd_tail":
			cur = pucOddTailHash(cur)
		case "left", "right":
			sibBytes, err := hex.DecodeString(st.SiblingHex)
			if err != nil || len(sibBytes) != 32 {
				return errors.New("invalid 32-byte sibling hash in Merkle proof")
			}
			var sib [32]byte
			copy(sib[:], sibBytes)
			if st.Position == "left" {
				cur = pucNodeHash(sib, cur)
			} else {
				cur = pucNodeHash(cur, sib)
			}
		default:
			return errors.New("unknown Merkle proof step position")
		}
	}
	if hex.EncodeToString(cur[:]) != expectedRootHex {
		return errors.New("PUC Merkle inclusion proof root mismatch")
	}
	return nil
}

// handleOverlayAnnounce admits a blind-pass-gated, dual-signed P2P overlay middle relay into the gossip table.
func (s *IssuerHTTPServer) handleOverlayAnnounce(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.bridgeRateLimiter != nil && !s.bridgeRateLimiter.Allow(clientIPFromRequest(r)) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	if s.OverlayPeers == nil {
		http.Error(w, "overlay gossip disabled", http.StatusServiceUnavailable)
		return
	}
	var ann OverlayPeerAnnouncement
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&ann); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := s.OverlayPeers.Admit(&ann, time.Now().UTC()); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":         true,
		"peerIdHex":  ann.Identity.IDHex,
		"totalPeers": s.OverlayPeers.Count(),
	})
}

// handleOverlayPeers serves a CSPRNG-shuffled batch of verified P2P overlay middle relays.
func (s *IssuerHTTPServer) handleOverlayPeers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.OverlayPeers == nil {
		http.Error(w, "overlay gossip disabled", http.StatusServiceUnavailable)
		return
	}
	peers := s.OverlayPeers.SampleGossipBatch(time.Now().UTC())
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"count": len(peers),
		"peers": peers,
	})
}

// handlePUCVerifyBatch verifies a batch of dual-attested PUC compute/relay receipts and returns
// the canonical domain-separated SHA3-256 Merkle root ready for PUC L1 x/receipts settlement.
func (s *IssuerHTTPServer) handlePUCVerifyBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.bridgeRateLimiter != nil && !s.bridgeRateLimiter.Allow(clientIPFromRequest(r)) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	var req struct {
		Epoch                  string               `json:"epoch"`
		RequireDualAttestation bool                 `json:"requireDualAttestation"`
		Receipts               []*PUCComputeReceipt `json:"receipts"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	batch, err := BuildPUCReceiptBatch(req.Epoch, req.Receipts, req.RequireDualAttestation)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"verified":       true,
		"epoch":          batch.Epoch,
		"receiptCount":   batch.ReceiptCount,
		"totalWorkUnits": batch.TotalWorkUnits,
		"merkleRootHex":  batch.MerkleRootHex,
	})
}
