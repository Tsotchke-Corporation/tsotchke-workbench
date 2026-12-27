package qveil

import (
	"bufio"
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// WAVE 33: PROOF-OF-USEFUL-COMPUTING (PUC) L1 BLOCKCHAIN VALIDATOR NODE
//
// Integrates:
//   - Triple-family Post-Quantum block signing (Ed25519 + ML-DSA-87 + SLH-DSA)
//     with PublicIdentity.Validate() pin verification.
//   - Layer 4 SHA3-256 Post-Quantum Shielded Note Pool state root commitment.
//   - Useful quantum-classical compute work receipts (Merkle-committed per block).
//   - Crash-safe JSONL block ledger + multi-validator peer gossip propagation.
// ============================================================================

// PUCEvidenceType classifies what a PUCWorkReceipt actually proves (Astra Phase 0 audit:
// never conflate proposer authentication with computational correctness!).
type PUCEvidenceType string

const (
	EvidenceMetered            PUCEvidenceType = "METERED"             // Identified service signed usage counters
	EvidenceReplayMatch        PUCEvidenceType = "REPLAY_MATCH"        // Independent execution reproduced the result
	EvidenceSampled            PUCEvidenceType = "SAMPLED"             // Statistical spot-audit population passed
	EvidenceProofValid         PUCEvidenceType = "PROOF_VALID"         // Cryptographic verifier accepted computation
	EvidenceProviderConfirmed  PUCEvidenceType = "PROVIDER_CONFIRMED"  // External QPU provider corroborated physical execution
	EvidenceSyndromeConsistent PUCEvidenceType = "SYNDROME_CONSISTENT" // QEC decoder output satisfies H*e == s
)

type PUCWorkReceipt struct {
	JobID        string            `json:"jobId"`
	CircuitKind  string            `json:"circuitKind"`  // e.g. "qre_shor", "vqe_h2", "zk_infer", "qgtl_ionq"
	WorkerID     string            `json:"workerId"`
	ResultDigest string            `json:"resultDigest"` // 64 hex chars (32-byte SHA3-256)
	ComputeUnits uint64            `json:"computeUnits"`
	Evidence     []PUCEvidenceType `json:"evidence,omitempty"`
	Simulated    bool              `json:"simulated"` // True if executed on simulator/fallback (NEVER billed as physical QPU!)
	SubmittedAt  int64             `json:"submittedAt"`
}

type PUCBlock struct {
	Height              uint64           `json:"height"`
	PrevHashHex         string           `json:"prevHashHex"`
	TimestampUnix       int64            `json:"timestampUnix"`
	Proposer            PublicIdentity   `json:"proposer"`
	ShieldedRootHex     string           `json:"shieldedRootHex"`
	ComputeBatchRootHex string           `json:"computeBatchRootHex"`
	WorkReceipts        []PUCWorkReceipt `json:"workReceipts"`
	BlockHashHex        string           `json:"blockHashHex"`
	BlockSig            DualSig          `json:"blockSig"`
}

type PUCChainStatus struct {
	ChainID           string             `json:"chainId"`
	ValidatorID       string             `json:"validatorId"`
	Height            uint64             `json:"height"`
	TipHashHex        string             `json:"tipHashHex"`
	PendingWorkCount  int                `json:"pendingWorkCount"`
	TotalWorkReceipts uint64             `json:"totalWorkReceipts"`
	TotalComputeUnits uint64             `json:"totalComputeUnits"`
	PeerCount         int                `json:"peerCount"`
	ShieldedPool      ShieldedPoolStatus `json:"shieldedPool"`
}

func computeWorkBatchRoot(receipts []PUCWorkReceipt) string {
	if len(receipts) == 0 {
		return strings.Repeat("00", 32)
	}
	level := make([][32]byte, len(receipts))
	for i, r := range receipts {
		raw, _ := json.Marshal(r)
		level[i] = pucLeafHash(raw)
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
	return hex.EncodeToString(level[0][:])
}

func ComputePUCBlockHash(b *PUCBlock) [32]byte {
	h := sha3.New256()
	h.Write([]byte("tsotchke-puc-block-v1:"))
	var buf8 [8]byte
	binary.BigEndian.PutUint64(buf8[:], b.Height)
	h.Write(buf8[:])
	h.Write([]byte(b.PrevHashHex))
	binary.BigEndian.PutUint64(buf8[:], uint64(b.TimestampUnix))
	h.Write(buf8[:])
	h.Write([]byte(b.Proposer.IDHex))
	h.Write([]byte(b.ShieldedRootHex))
	h.Write([]byte(b.ComputeBatchRootHex))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// PUCNode is a live Proof-of-Useful-Computing L1 validator node.
type PUCNode struct {
	ChainID      string
	Identity     *ScopedIdentity
	ShieldedPool *PQShieldedPool
	HTTPClient   *http.Client

	mu           sync.RWMutex
	blocks       []*PUCBlock
	pendingWork  []PUCWorkReceipt
	seenJobs     map[string]struct{}
	totalJobs    uint64
	totalCU      uint64
	peers        []string
	blocksWAL    string
	trustedPeers map[string]struct{} // Optional validator allowlist by IDHex (open devnet if empty)
}

func NewPUCNode(chainID string, id *ScopedIdentity, peers []string, dataDir string) (*PUCNode, error) {
	if id == nil {
		return nil, errors.New("validator ScopedIdentity required")
	}
	if chainID == "" {
		chainID = "tsotchke-puc-devnet-1"
	}
	pool := NewPQShieldedPool(ShieldedMinMaturityBlocks)
	n := &PUCNode{
		ChainID:      chainID,
		Identity:     id,
		ShieldedPool: pool,
		HTTPClient:   &http.Client{Timeout: 5 * time.Second},
		seenJobs:     make(map[string]struct{}),
		peers:        append([]string(nil), peers...),
		trustedPeers: make(map[string]struct{}),
	}
	if dataDir != "" {
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return nil, err
		}
		if err := pool.AttachJournal(filepath.Join(dataDir, "shielded_pool.jsonl")); err != nil {
			return nil, err
		}
		n.blocksWAL = filepath.Join(dataDir, "blocks.jsonl")
		if err := n.replayBlocksWAL(); err != nil {
			return nil, err
		}
	}
	return n, nil
}

func (n *PUCNode) replayBlocksWAL() error {
	f, err := os.Open(n.blocksWAL)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var blk PUCBlock
		if err := json.Unmarshal(line, &blk); err != nil {
			return fmt.Errorf("corrupt blocks.jsonl: %w", err)
		}
		if err := n.acceptBlockLocked(&blk, false); err != nil {
			return fmt.Errorf("invalid block %d in WAL: %w", blk.Height, err)
		}
	}
	return sc.Err()
}

func (n *PUCNode) appendBlockWALLocked(blk *PUCBlock) error {
	if n.blocksWAL == "" {
		return nil
	}
	raw, err := json.Marshal(blk)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	f, err := os.OpenFile(n.blocksWAL, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, wErr := f.Write(raw)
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

// SubmitWork validates and queues a useful quantum-classical compute receipt for the next block.
func (n *PUCNode) SubmitWork(r PUCWorkReceipt) error {
	if strings.TrimSpace(r.JobID) == "" || strings.TrimSpace(r.CircuitKind) == "" || r.ComputeUnits == 0 {
		return errors.New("jobId, circuitKind, and positive computeUnits required")
	}
	if raw, err := hex.DecodeString(r.ResultDigest); err != nil || len(raw) != 32 {
		return errors.New("resultDigest must be 64 hex chars (32-byte SHA3-256)")
	}
	if r.SubmittedAt == 0 {
		r.SubmittedAt = time.Now().Unix()
	}
	if len(r.Evidence) == 0 {
		r.Evidence = []PUCEvidenceType{EvidenceMetered}
	}
	for _, ev := range r.Evidence {
		switch ev {
		case EvidenceMetered, EvidenceReplayMatch, EvidenceSampled, EvidenceProofValid, EvidenceProviderConfirmed, EvidenceSyndromeConsistent:
		default:
			return fmt.Errorf("unknown PUC evidence type: %q", ev)
		}
		if r.Simulated && ev == EvidenceProviderConfirmed {
			return errors.New("FAIL-CLOSED: simulated execution cannot claim PROVIDER_CONFIRMED hardware evidence")
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, dup := n.seenJobs[r.JobID]; dup {
		return errors.New("duplicate jobId")
	}
	n.seenJobs[r.JobID] = struct{}{}
	n.pendingWork = append(n.pendingWork, r)
	return nil
}

// ProduceBlock seals pending compute receipts + shielded pool root into a triple-PQ signed block
// and gossips it to all configured peers.
func (n *PUCNode) ProduceBlock() (*PUCBlock, error) {
	n.mu.Lock()
	height := uint64(len(n.blocks) + 1)
	prevHash := strings.Repeat("00", 32)
	if len(n.blocks) > 0 {
		prevHash = n.blocks[len(n.blocks)-1].BlockHashHex
	}
	work := append([]PUCWorkReceipt(nil), n.pendingWork...)
	n.pendingWork = nil
	st := n.ShieldedPool.Status()
	blk := &PUCBlock{
		Height:              height,
		PrevHashHex:         prevHash,
		TimestampUnix:       time.Now().Unix(),
		Proposer:            n.Identity.Public(),
		ShieldedRootHex:     st.MerkleRootHex,
		ComputeBatchRootHex: computeWorkBatchRoot(work),
		WorkReceipts:        work,
	}
	h := ComputePUCBlockHash(blk)
	blk.BlockHashHex = hex.EncodeToString(h[:])
	blk.BlockSig = n.Identity.DualSign(h[:])
	if err := n.acceptBlockLocked(blk, true); err != nil {
		n.mu.Unlock()
		return nil, err
	}
	peers := append([]string(nil), n.peers...)
	n.mu.Unlock()

	// Best-effort parallel gossip to peer validators
	if len(peers) > 0 {
		payload, _ := json.Marshal(blk)
		var wg sync.WaitGroup
		for _, p := range peers {
			wg.Add(1)
			go func(peerURL string) {
				defer wg.Done()
				req, err := http.NewRequest(http.MethodPost, strings.TrimRight(peerURL, "/")+"/v1/puc/blocks/gossip", bytes.NewReader(payload))
				if err != nil {
					return
				}
				req.Header.Set("Content-Type", "application/json")
				resp, err := n.HTTPClient.Do(req)
				if err == nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
					resp.Body.Close()
				}
			}(p)
		}
		wg.Wait()
	}
	return blk, nil
}

// AcceptBlock validates a peer-gossiped block (height, prevHash, batch root, blockHash, triple-PQ sig).
func (n *PUCNode) AcceptBlock(blk *PUCBlock) error {
	if blk == nil {
		return errors.New("nil block")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.acceptBlockLocked(blk, true)
}

func (n *PUCNode) acceptBlockLocked(blk *PUCBlock, persist bool) error {
	wantHeight := uint64(len(n.blocks) + 1)
	if blk.Height != wantHeight {
		if blk.Height < wantHeight && blk.Height >= 1 && n.blocks[blk.Height-1].BlockHashHex == blk.BlockHashHex {
			return nil // idempotent already-accepted block
		}
		return fmt.Errorf("unexpected block height %d (want %d)", blk.Height, wantHeight)
	}
	wantPrev := strings.Repeat("00", 32)
	if len(n.blocks) > 0 {
		wantPrev = n.blocks[len(n.blocks)-1].BlockHashHex
	}
	if blk.PrevHashHex != wantPrev {
		return errors.New("FAIL-CLOSED: prevHash mismatch")
	}
	if len(n.trustedPeers) > 0 {
		if _, ok := n.trustedPeers[blk.Proposer.IDHex]; !ok {
			return errors.New("FAIL-CLOSED: untrusted block proposer")
		}
	}
	if computeWorkBatchRoot(blk.WorkReceipts) != blk.ComputeBatchRootHex {
		return errors.New("FAIL-CLOSED: computeBatchRootHex mismatch")
	}
	wantHash := ComputePUCBlockHash(blk)
	if hex.EncodeToString(wantHash[:]) != blk.BlockHashHex {
		return errors.New("FAIL-CLOSED: blockHashHex mismatch")
	}
	// Enforces PublicIdentity.Validate() + Ed25519 + ML-DSA-87 + SLH-DSA triple-family verification!
	if err := DualVerify(blk.Proposer, wantHash[:], blk.BlockSig); err != nil {
		return fmt.Errorf("FAIL-CLOSED: invalid triple-PQ block signature: %w", err)
	}
	if persist {
		if err := n.appendBlockWALLocked(blk); err != nil {
			return err
		}
	}
	n.blocks = append(n.blocks, blk)
	for _, r := range blk.WorkReceipts {
		n.seenJobs[r.JobID] = struct{}{}
		n.totalJobs++
		n.totalCU += r.ComputeUnits
	}
	return nil
}

func (n *PUCNode) Status() PUCChainStatus {
	n.mu.RLock()
	defer n.mu.RUnlock()
	tip := strings.Repeat("00", 32)
	if len(n.blocks) > 0 {
		tip = n.blocks[len(n.blocks)-1].BlockHashHex
	}
	return PUCChainStatus{
		ChainID:           n.ChainID,
		ValidatorID:       n.Identity.IDHex,
		Height:            uint64(len(n.blocks)),
		TipHashHex:        tip,
		PendingWorkCount:  len(n.pendingWork),
		TotalWorkReceipts: n.totalJobs,
		TotalComputeUnits: n.totalCU,
		PeerCount:         len(n.peers),
		ShieldedPool:      n.ShieldedPool.Status(),
	}
}

func (n *PUCNode) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/puc/chain/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(n.Status())
	})
	mux.HandleFunc("/v1/puc/blocks/", func(w http.ResponseWriter, r *http.Request) {
		suffix := strings.TrimPrefix(r.URL.Path, "/v1/puc/blocks/")
		switch suffix {
		case "gossip":
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var blk PUCBlock
			if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&blk); err != nil {
				http.Error(w, "invalid block json", http.StatusBadRequest)
				return
			}
			if err := n.AcceptBlock(&blk); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"accepted": true, "height": blk.Height, "hash": blk.BlockHashHex})
		case "produce":
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			blk, err := n.ProduceBlock()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(blk)
		default:
			h, err := strconv.ParseUint(suffix, 10, 64)
			if err != nil || h == 0 {
				http.Error(w, "invalid block height", http.StatusBadRequest)
				return
			}
			n.mu.RLock()
			if h > uint64(len(n.blocks)) {
				n.mu.RUnlock()
				http.Error(w, "block not found", http.StatusNotFound)
				return
			}
			blk := n.blocks[h-1]
			n.mu.RUnlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(blk)
		}
	})
	mux.HandleFunc("/v1/puc/work/submit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var wr PUCWorkReceipt
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&wr); err != nil {
			http.Error(w, "invalid work receipt json", http.StatusBadRequest)
			return
		}
		if err := n.SubmitWork(wr); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"queued": true, "jobId": wr.JobID})
	})
	return mux
}
