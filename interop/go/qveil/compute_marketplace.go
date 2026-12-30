package qveil

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// WAVE 52: UNIVERSAL HETEROGENEOUS COMPUTE MARKETPLACE & VERIFIED PAYOUTS
//
// Connects Independent Compute Participants (Browser WebGPU, Homelabs/Metal,
// MoThRA Expert Nodes, and Compute Clusters) to the Blind-Credit Metered
// Q-Veil Compute Coordinator with cryptographic verification & slashing:
//   - Freivalds O(n^2) SHAKE256 MatMul verification (catches single-entry forgery)
//   - TOPLOC activation-polynomial rollout verification for MoThRA/Selene inference
//   - SparseLoCo 2-bit Top-k + Byzantine-Robust Trimmed Mean for DiLoCo training
//   - Honest verified workers earn microcredit payouts; cheaters are slashed!
// ============================================================================

type ParticipantClass string

const (
	ParticipantBrowserWebGPU ParticipantClass = "browser_webgpu"
	ParticipantHomelabMetal  ParticipantClass = "homelab_metal"
	ParticipantClusterGPU    ParticipantClass = "cluster_gpu"
	ParticipantMothraExpert  ParticipantClass = "mothra_expert"
)

type ComputeWorker struct {
	WorkerID            string           `json:"workerId"`
	Class               ParticipantClass `json:"participantClass"`
	Accelerator         string           `json:"accelerator"`
	VRAMGB              float64          `json:"vramGb"`
	SupportedTaskKinds  []string         `json:"supportedTaskKinds"`
	PQCPubKeyHex        string           `json:"pqcPubKeyHex,omitempty"`
	Identity            *PublicIdentity  `json:"identity,omitempty"`
	RegisteredAtUnix    int64            `json:"registeredAtUnix"`
	LastHeartbeatUnix   int64            `json:"lastHeartbeatUnix"`
	VerifiedJobs        uint64           `json:"verifiedJobs"`
	SlashedCount        uint64           `json:"slashedCount"`
	EarnedMicrocredits  uint64           `json:"earnedMicrocredits"`
	SlashedMicrocredits uint64           `json:"slashedMicrocredits"`
	Banned              bool             `json:"banned"`
}

var errWithdrawUnauthorized = errors.New("unauthorized worker withdrawal")

// WorkerWithdrawSignBytes returns the canonical domain-separated message a worker
// must sign with DualSig (Ed25519 + SLH-DSA + ML-DSA-87) to withdraw blind credits.
func WorkerWithdrawSignBytes(workerID string, amount uint64, nonce string) []byte {
	return []byte("qveil-worker-withdraw:" + workerID + ":" + strconv.FormatUint(amount, 10) + ":" + nonce)
}

type VerifiedTaskKind string

const (
	TaskFreivaldsMatMul VerifiedTaskKind = "freivalds_matmul"
	TaskTOPLOCInference VerifiedTaskKind = "toploc_inference"
)

type MarketplaceTask struct {
	TaskID            string           `json:"taskId"`
	Kind              VerifiedTaskKind `json:"kind"`
	RewardMicros      uint64           `json:"rewardMicrocredits"`
	Demo              bool             `json:"demo,omitempty"`
	ClaimedByWorkerID string           `json:"claimedByWorkerId,omitempty"`
	Completed         bool             `json:"completed"`
	// For freivalds_matmul (square N x N matrices A, B):
	MatrixN int       `json:"matrixN,omitempty"`
	MatrixA []float64 `json:"matrixA,omitempty"`
	MatrixB []float64 `json:"matrixB,omitempty"`
	// For toploc_inference (expected reference activations from referee prefill):
	Prompt      string    `json:"prompt,omitempty"`
	ExpectedRef []float32 `json:"-"`
}

type ComputeMarketplace struct {
	mu                 sync.Mutex
	workers            map[string]*ComputeWorker
	tasks              map[string]*MarketplaceTask
	usedWithdrawNonces map[string]struct{}
	order              []string
	walPath            string
}

type marketplaceWALRecord struct {
	Kind          string         `json:"kind"` // "worker_state" | "withdraw_nonce"
	Worker        *ComputeWorker `json:"worker,omitempty"`
	WithdrawNonce string         `json:"withdrawNonce,omitempty"`
}

func NewComputeMarketplace() *ComputeMarketplace {
	return &ComputeMarketplace{
		workers:            make(map[string]*ComputeWorker),
		tasks:              make(map[string]*MarketplaceTask),
		usedWithdrawNonces: make(map[string]struct{}),
	}
}

// AttachWAL enables crash-safe fsynced persistence for worker balances, verified counts,
// and slash bans (with torn-tail recovery on SIGKILL).
func (m *ComputeMarketplace) AttachWAL(path string) error {
	if path == "" {
		return errors.New("marketplace wal path required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var validEnd int64
	pos := 0
	for pos < len(raw) {
		nl := strings.IndexByte(string(raw[pos:]), '\n')
		var line []byte
		isLast := false
		if nl < 0 {
			line = raw[pos:]
			isLast = true
		} else {
			line = raw[pos : pos+nl]
		}
		trimmed := strings.TrimSpace(string(line))
		if trimmed != "" {
			var rec marketplaceWALRecord
			if uErr := json.Unmarshal([]byte(trimmed), &rec); uErr != nil {
				if isLast {
					break // Torn write on crash; truncate tail below
				}
				return fmt.Errorf("corrupted marketplace WAL: %w", uErr)
			}
			if rec.Worker != nil && rec.Worker.WorkerID != "" {
				cp := *rec.Worker
				m.workers[cp.WorkerID] = &cp
			}
			if rec.WithdrawNonce != "" {
				if m.usedWithdrawNonces == nil {
					m.usedWithdrawNonces = make(map[string]struct{})
				}
				m.usedWithdrawNonces[rec.WithdrawNonce] = struct{}{}
			}
		}
		if isLast {
			validEnd = int64(len(raw))
			break
		}
		pos += nl + 1
		validEnd = int64(pos)
	}
	if validEnd < int64(len(raw)) {
		_ = os.Truncate(path, validEnd)
	}
	m.walPath = path
	return nil
}

func (m *ComputeMarketplace) persistRecordLocked(rec marketplaceWALRecord) {
	if m.walPath == "" {
		return
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	f, err := os.OpenFile(m.walPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Sync()
	_ = f.Close()
}

func (m *ComputeMarketplace) persistWorkerLocked(w *ComputeWorker) {
	if w == nil {
		return
	}
	m.persistRecordLocked(marketplaceWALRecord{Kind: "worker_state", Worker: w})
}

func randHexID(prefix string) string {
	var b [8]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}

func (m *ComputeMarketplace) RegisterWorker(w *ComputeWorker) (*ComputeWorker, error) {
	if w == nil || w.Class == "" {
		return nil, errors.New("participantClass is required")
	}
	var clonedID *PublicIdentity
	if w.Identity != nil {
		if err := w.Identity.Validate(); err != nil {
			return nil, fmt.Errorf("invalid worker public identity: %w", err)
		}
		clonedID = &PublicIdentity{
			Role:   w.Identity.Role,
			IDHex:  w.Identity.IDHex,
			EdPub:  append([]byte(nil), w.Identity.EdPub...),
			SlhPub: append([]byte(nil), w.Identity.SlhPub...),
			DsaPub: append([]byte(nil), w.Identity.DsaPub...),
		}
	}
	now := time.Now().Unix()
	m.mu.Lock()
	defer m.mu.Unlock()
	if w.WorkerID == "" {
		w.WorkerID = randHexID(string(w.Class))
	}
	if existing, ok := m.workers[w.WorkerID]; ok {
		existing.LastHeartbeatUnix = now
		existing.Accelerator = w.Accelerator
		existing.VRAMGB = w.VRAMGB
		if len(w.SupportedTaskKinds) > 0 {
			existing.SupportedTaskKinds = w.SupportedTaskKinds
		}
		// Never overwrite or attach an Identity on re-registration (prevents worker takeover).
		cp := *existing
		return &cp, nil
	}
	cp := *w
	cp.Identity = clonedID
	cp.VerifiedJobs = 0
	cp.SlashedCount = 0
	cp.EarnedMicrocredits = 0
	cp.SlashedMicrocredits = 0
	cp.Banned = false
	cp.RegisteredAtUnix = now
	cp.LastHeartbeatUnix = now
	m.workers[cp.WorkerID] = &cp
	m.persistWorkerLocked(&cp)
	out := cp
	return &out, nil
}

func (m *ComputeMarketplace) ListWorkers() []ComputeWorker {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ComputeWorker, 0, len(m.workers))
	for _, w := range m.workers {
		out = append(out, *w)
	}
	return out
}

func (m *ComputeMarketplace) EnqueueTask(t *MarketplaceTask) (*MarketplaceTask, error) {
	if t == nil || t.Kind == "" || (!t.Demo && t.RewardMicros == 0) {
		return nil, errors.New("kind and rewardMicrocredits > 0 required (or demo=true for 0-reward self-test)")
	}
	if t.Demo {
		t.RewardMicros = 0
	}
	if t.Kind == TaskFreivaldsMatMul {
		if t.MatrixN <= 0 || len(t.MatrixA) != t.MatrixN*t.MatrixN || len(t.MatrixB) != t.MatrixN*t.MatrixN {
			return nil, errors.New("freivalds_matmul requires square matrixN and matrixA/matrixB of length N*N")
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if t.TaskID == "" {
		t.TaskID = randHexID("task")
	}
	cp := *t
	m.tasks[cp.TaskID] = &cp
	m.order = append(m.order, cp.TaskID)
	out := cp
	return &out, nil
}

func (m *ComputeMarketplace) ClaimNextTask(workerID string) (*MarketplaceTask, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.workers[workerID]
	if !ok {
		return nil, errors.New("unknown workerId")
	}
	if w.Banned {
		return nil, errors.New("worker is banned due to previous verification slashing")
	}
	w.LastHeartbeatUnix = time.Now().Unix()

	supports := func(kind VerifiedTaskKind) bool {
		if len(w.SupportedTaskKinds) == 0 {
			return true
		}
		for _, k := range w.SupportedTaskKinds {
			if k == string(kind) {
				return true
			}
		}
		return false
	}

	for _, tid := range m.order {
		t := m.tasks[tid]
		if t == nil || t.Completed || t.ClaimedByWorkerID != "" {
			continue
		}
		if !supports(t.Kind) {
			continue
		}
		t.ClaimedByWorkerID = workerID
		cp := *t
		return &cp, nil
	}
	return nil, nil
}

type VerifiedSubmissionReq struct {
	WorkerID    string       `json:"workerId"`
	TaskID      string       `json:"taskId"`
	MatrixC     []float64    `json:"matrixC,omitempty"`
	TOPLOCProof *TOPLOCProof `json:"toplocProof,omitempty"`
	SeedHex     string       `json:"seedHex,omitempty"`
}

type VerifiedSubmissionResp struct {
	Verified           bool   `json:"verified"`
	Slashed            bool   `json:"slashed"`
	PayoutMicrocredits uint64 `json:"payoutMicrocredits"`
	Reason             string `json:"reason"`
	WorkerTotalEarned  uint64 `json:"workerTotalEarnedMicrocredits"`
}

// SubmitAndVerify verifies a worker's result via Freivalds O(n^2) SHAKE256 or TOPLOC
// polynomial rollout verification, crediting honest workers and slashing cheaters!
func (m *ComputeMarketplace) SubmitAndVerify(req VerifiedSubmissionReq) (*VerifiedSubmissionResp, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.workers[req.WorkerID]
	if !ok {
		return nil, errors.New("unknown workerId")
	}
	if w.Banned {
		return nil, errors.New("worker is banned")
	}
	t, ok := m.tasks[req.TaskID]
	if !ok {
		return nil, errors.New("unknown taskId")
	}
	if t.Completed {
		return nil, errors.New("task already completed")
	}
	if t.ClaimedByWorkerID != "" && t.ClaimedByWorkerID != req.WorkerID {
		return nil, errors.New("task claimed by a different worker")
	}

	var verified bool
	var reason string

	switch t.Kind {
	case TaskFreivaldsMatMul:
		if len(req.MatrixC) != t.MatrixN*t.MatrixN {
			verified = false
			reason = "matrixC length mismatch"
		} else {
			seed := []byte(req.TaskID + ":" + req.WorkerID + ":" + req.SeedHex)
			if ok, _, err := VerifyMatMulFreivalds(t.MatrixA, t.MatrixB, req.MatrixC, t.MatrixN, t.MatrixN, t.MatrixN, 16, 1e-4, seed); err == nil && ok {
				verified = true
				reason = "Freivalds O(n^2) SHAKE256 16-round verification PASSED"
			} else {
				verified = false
				reason = fmt.Sprintf("SLASHED: Freivalds MatMul forgery detected: %v", err)
			}
		}
	case TaskTOPLOCInference:
		if req.TOPLOCProof == nil || len(t.ExpectedRef) == 0 {
			verified = false
			reason = "missing TOPLOC rollout proof"
		} else if ok, overlap, _, err := VerifyTOPLOCProof(req.TOPLOCProof, t.ExpectedRef, 0.75, 0.05); err == nil && ok {
			verified = true
			reason = fmt.Sprintf("TOPLOC activation-polynomial rollout verification PASSED (overlap=%.2f)", overlap)
		} else {
			verified = false
			reason = fmt.Sprintf("SLASHED: TOPLOC rollout mismatch: %v", err)
		}
	default:
		return nil, fmt.Errorf("unsupported task kind %q", t.Kind)
	}

	if verified {
		t.Completed = true
		w.VerifiedJobs++
		w.EarnedMicrocredits += t.RewardMicros
		m.persistWorkerLocked(w)
		return &VerifiedSubmissionResp{
			Verified:           true,
			Slashed:            false,
			PayoutMicrocredits: t.RewardMicros,
			Reason:             reason,
			WorkerTotalEarned:  w.EarnedMicrocredits,
		}, nil
	}

	// Slash dishonest worker and release task back to pool for an honest worker!
	t.ClaimedByWorkerID = ""
	w.SlashedCount++
	w.SlashedMicrocredits += t.RewardMicros
	if w.SlashedCount >= 2 {
		w.Banned = true
	}
	m.persistWorkerLocked(w)
	return &VerifiedSubmissionResp{
		Verified:           false,
		Slashed:            true,
		PayoutMicrocredits: 0,
		Reason:             reason,
		WorkerTotalEarned:  w.EarnedMicrocredits,
	}, nil
}

func sumBlindedDenomTotal(blindedByDenom map[uint64][][]byte, keys *DenominatedKeyDirectory) (uint64, error) {
	if keys == nil {
		return 0, errors.New("denominated blind-credit keys not enabled")
	}
	if len(blindedByDenom) == 0 {
		return 0, errors.New("blindedByDenom required")
	}
	var totalReq uint64
	for d, msgs := range blindedByDenom {
		if _, ok := keys.Issuers[d]; !ok {
			return 0, fmt.Errorf("unsupported denomination %d", d)
		}
		for range msgs {
			if totalReq > math.MaxUint64-d {
				return 0, errors.New("withdrawal amount overflow")
			}
			totalReq += d
		}
	}
	if totalReq == 0 {
		return 0, errors.New("zero withdrawal requested")
	}
	return totalReq, nil
}

// WithdrawBlindCreditsAuthorized verifies a worker's DualSig over
// "qveil-worker-withdraw:<workerID>:<amount>:<nonce>" and replay-checks nonce before
// blind-signing or debiting earned microcredits.
func (m *ComputeMarketplace) WithdrawBlindCreditsAuthorized(
	workerID string,
	blindedByDenom map[uint64][][]byte,
	keys *DenominatedKeyDirectory,
	nonce string,
	sig *DualSig,
) (withdrawn uint64, remaining uint64, sigsByDenom map[string][]string, err error) {
	if nonce == "" || sig == nil {
		return 0, 0, nil, fmt.Errorf("%w: nonce and DualSig required", errWithdrawUnauthorized)
	}
	totalReq, err := sumBlindedDenomTotal(blindedByDenom, keys)
	if err != nil {
		return 0, 0, nil, err
	}
	nonceKey := workerID + ":" + nonce

	m.mu.Lock()
	w, ok := m.workers[workerID]
	if !ok {
		m.mu.Unlock()
		return 0, 0, nil, errors.New("unknown workerId")
	}
	if w.Banned {
		m.mu.Unlock()
		return 0, 0, nil, errors.New("banned worker cannot withdraw")
	}
	if w.Identity == nil {
		m.mu.Unlock()
		return 0, 0, nil, fmt.Errorf("%w: worker has no registered PublicIdentity", errWithdrawUnauthorized)
	}
	if m.usedWithdrawNonces == nil {
		m.usedWithdrawNonces = make(map[string]struct{})
	}
	if _, reused := m.usedWithdrawNonces[nonceKey]; reused {
		m.mu.Unlock()
		return 0, w.EarnedMicrocredits, nil, errors.New("withdrawal nonce already used")
	}
	if w.EarnedMicrocredits < totalReq {
		bal := w.EarnedMicrocredits
		m.mu.Unlock()
		return 0, bal, nil, fmt.Errorf("insufficient earned balance (%d < %d)", bal, totalReq)
	}
	pub := *w.Identity
	m.mu.Unlock()

	if vErr := DualVerify(pub, WorkerWithdrawSignBytes(workerID, totalReq, nonce), *sig); vErr != nil {
		return 0, 0, nil, fmt.Errorf("%w: %v", errWithdrawUnauthorized, vErr)
	}

	sigsByDenom, err = signBlindedByDenom(blindedByDenom, keys)
	if err != nil {
		return 0, 0, nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok = m.workers[workerID]
	if !ok {
		return 0, 0, nil, errors.New("unknown workerId")
	}
	if w.Banned {
		return 0, 0, nil, errors.New("banned worker cannot withdraw")
	}
	if _, reused := m.usedWithdrawNonces[nonceKey]; reused {
		return 0, w.EarnedMicrocredits, nil, errors.New("withdrawal nonce already used")
	}
	if w.EarnedMicrocredits < totalReq {
		return 0, w.EarnedMicrocredits, nil, fmt.Errorf("insufficient earned balance (%d < %d)", w.EarnedMicrocredits, totalReq)
	}
	w.EarnedMicrocredits -= totalReq
	m.usedWithdrawNonces[nonceKey] = struct{}{}
	m.persistWorkerLocked(w)
	m.persistRecordLocked(marketplaceWALRecord{Kind: "withdraw_nonce", WithdrawNonce: nonceKey})
	return totalReq, w.EarnedMicrocredits, sigsByDenom, nil
}

func signBlindedByDenom(blindedByDenom map[uint64][][]byte, keys *DenominatedKeyDirectory) (map[string][]string, error) {
	sigsByDenom := make(map[string][]string, len(blindedByDenom))
	for d, msgs := range blindedByDenom {
		iss := keys.Issuers[d]
		keyStr := strconv.FormatUint(d, 10)
		for _, msg := range msgs {
			sig, sErr := iss.BlindSign(msg)
			if sErr != nil {
				return nil, fmt.Errorf("blind sign failed: %w", sErr)
			}
			sigsByDenom[keyStr] = append(sigsByDenom[keyStr], base64.StdEncoding.EncodeToString(sig))
		}
	}
	return sigsByDenom, nil
}

// WithdrawBlindCredits converts a verified worker's earned microcredits into real
// denominated RFC 9474 blind-credit notes (immediately spendable on Q-Veil VPN or Private Selene!).
func (m *ComputeMarketplace) WithdrawBlindCredits(
	workerID string,
	blindedByDenom map[uint64][][]byte,
	keys *DenominatedKeyDirectory,
) (withdrawn uint64, remaining uint64, sigsByDenom map[string][]string, err error) {
	totalReq, err := sumBlindedDenomTotal(blindedByDenom, keys)
	if err != nil {
		return 0, 0, nil, err
	}

	m.mu.Lock()
	w, ok := m.workers[workerID]
	if !ok {
		m.mu.Unlock()
		return 0, 0, nil, errors.New("unknown workerId")
	}
	if w.Banned {
		m.mu.Unlock()
		return 0, 0, nil, errors.New("banned worker cannot withdraw")
	}
	if w.EarnedMicrocredits < totalReq {
		bal := w.EarnedMicrocredits
		m.mu.Unlock()
		return 0, bal, nil, fmt.Errorf("insufficient earned balance (%d < %d)", bal, totalReq)
	}
	m.mu.Unlock()

	sigsByDenom, err = signBlindedByDenom(blindedByDenom, keys)
	if err != nil {
		return 0, 0, nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok = m.workers[workerID]
	if !ok {
		return 0, 0, nil, errors.New("unknown workerId")
	}
	if w.Banned {
		return 0, 0, nil, errors.New("banned worker cannot withdraw")
	}
	if w.EarnedMicrocredits < totalReq {
		return 0, w.EarnedMicrocredits, nil, fmt.Errorf("insufficient earned balance (%d < %d)", w.EarnedMicrocredits, totalReq)
	}
	w.EarnedMicrocredits -= totalReq
	m.persistWorkerLocked(w)
	return totalReq, w.EarnedMicrocredits, sigsByDenom, nil
}

func (s *ComputeHTTPServer) handleWorkerRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req ComputeWorker
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	out, err := s.Market.RegisterWorker(&req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *ComputeHTTPServer) handleWorkerList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"workers": s.Market.ListWorkers(),
	})
}

func (s *ComputeHTTPServer) handleTaskEnqueue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		MarketplaceTask
		FundingNotes []*DenominatedNote `json:"fundingNotes,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.Demo {
		req.RewardMicros = 0
	}
	// Anti-counterfeiting conservation of money: in production (RequireTaskFunding=true),
	// any paid compute task MUST be pre-funded by burning/escrowing real blind credits >= rewardMicrocredits!
	if s.RequireTaskFunding && req.RewardMicros > 0 {
		if s.Credits == nil || len(req.FundingNotes) == 0 {
			http.Error(w, "paid compute tasks require prepaid fundingNotes blind credits", http.StatusPaymentRequired)
			return
		}
		res, err := s.Credits.Reserve("compute_task_escrow", req.FundingNotes, req.RewardMicros)
		if err != nil {
			http.Error(w, "task escrow funding failed: "+err.Error(), http.StatusPaymentRequired)
			return
		}
		if _, err := s.Credits.Settle(res.ID, req.RewardMicros, nil); err != nil {
			http.Error(w, "task escrow settlement failed: "+err.Error(), http.StatusConflict)
			return
		}
	}
	out, err := s.Market.EnqueueTask(&req.MarketplaceTask)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *ComputeHTTPServer) handleWorkerClaim(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		WorkerID string `json:"workerId"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	task, err := s.Market.ClaimNextTask(req.WorkerID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"task": task,
	})
}

func (s *ComputeHTTPServer) handleWorkerSubmitVerified(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req VerifiedSubmissionReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	resp, err := s.Market.SubmitAndVerify(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *ComputeHTTPServer) handleWorkerWithdrawCredits(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		WorkerID       string              `json:"workerId"`
		BlindedByDenom map[string][]string `json:"blindedByDenom"`
		Nonce          string              `json:"nonce"`
		Sig            *DualSig            `json:"sig"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2*1024*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.Nonce == "" || req.Sig == nil {
		http.Error(w, "worker withdrawal requires nonce and DualSig over qveil-worker-withdraw:<workerId>:<amount>:<nonce>", http.StatusUnauthorized)
		return
	}
	decoded := make(map[uint64][][]byte, len(req.BlindedByDenom))
	for k, list := range req.BlindedByDenom {
		d, err := strconv.ParseUint(k, 10, 64)
		if err != nil {
			http.Error(w, "invalid denomination key", http.StatusBadRequest)
			return
		}
		for _, b64 := range list {
			raw, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				http.Error(w, "invalid base64 blinded message", http.StatusBadRequest)
				return
			}
			decoded[d] = append(decoded[d], raw)
		}
	}
	withdrawn, rem, sigs, err := s.Market.WithdrawBlindCreditsAuthorized(req.WorkerID, decoded, s.CreditKeys, req.Nonce, req.Sig)
	if err != nil {
		if errors.Is(err, errWithdrawUnauthorized) {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"epoch":                  s.CreditKeys.Epoch,
		"withdrawnMicrocredits":  withdrawn,
		"remainingMicrocredits":  rem,
		"blindSignaturesByDenom": sigs,
	})
}

func (s *ComputeHTTPServer) handleBrowserWebGPUWorker(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := strings.Replace(browserWebGPUWorkerHTML, "__BROWSER_RFC9474_JS__", BrowserRFC9474JS, 1)
	_, _ = w.Write([]byte(html))
}

const browserWebGPUWorkerHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Tsotchkeverse Compute Mesh — Browser WebGPU Participant</title>
<style>
  body { margin:0; font-family:ui-sans-serif,system-ui,sans-serif; background:#070b14; color:#e2e8f0; display:flex; justify-content:center; padding:28px 16px; }
  .card { width:100%; max-width:640px; background:#0f172a; border:1px solid #1e293b; border-radius:16px; padding:24px; }
  h1 { font-size:20px; margin:0 0 8px; color:#22d3ee; }
  p { font-size:13px; color:#94a3b8; margin:0 0 16px; }
  button { background:#0891b2; color:#fff; border:0; border-radius:10px; padding:10px 18px; font-weight:700; cursor:pointer; }
  pre { background:#020617; border:1px solid #1e293b; border-radius:10px; padding:12px; font-size:12px; color:#7dd3fc; max-height:300px; overflow:auto; }
</style>
</head>
<body>
<div class="card">
  <h1>Tsotchkeverse Browser WebGPU Compute Participant</h1>
  <p>Contribute GPU tiles over Q-Veil PQC, pass Freivalds O(n²) SHAKE256 verification, and earn denominated blind microcredits.</p>
  <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:12px;">
    <button id="joinBtn" onclick="joinAndRun(false)">Join Compute Mesh (WebGPU)</button>
    <button id="demoBtn" style="background:#059669;" onclick="joinAndRun(true)">Run Live Self-Test Job (Freivalds Verified)</button>
    <button id="withdrawBtn" style="background:#7c3aed;" onclick="withdrawBlindCredit()">Withdraw Blind Credit (10,000 uC)</button>
  </div>
  <pre id="log">Ready. Click to register, execute verified MatMul tiles, and withdraw real RFC 9474 blind credits...</pre>
</div>
<script>
__BROWSER_RFC9474_JS__
let activeWorkerId = null;
const MATMUL_WGSL = ` + "`" + `
struct Uniforms { n: u32 };
@group(0) @binding(0) var<uniform> u: Uniforms;
@group(0) @binding(1) var<storage, read> a: array<f32>;
@group(0) @binding(2) var<storage, read> b: array<f32>;
@group(0) @binding(3) var<storage, read_write> c: array<f32>;
@compute @workgroup_size(8, 8)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
  let row = gid.y; let col = gid.x;
  if (row >= u.n || col >= u.n) { return; }
  var acc: f32 = 0.0;
  for (var k: u32 = 0u; k < u.n; k = k + 1u) {
    acc = acc + a[row * u.n + k] * b[k * u.n + col];
  }
  c[row * u.n + col] = acc;
}
` + "`" + `;
function log(m){ const el=document.getElementById('log'); el.textContent += '\n' + m; }
function cpuMatMul(A, B, n) {
  const C = new Array(n * n).fill(0);
  for (let i = 0; i < n; i++)
    for (let k = 0; k < n; k++) {
      const aik = A[i*n + k];
      for (let j = 0; j < n; j++) C[i*n + j] += aik * B[k*n + j];
    }
  return C;
}
async function webgpuMatMul(A, B, n) {
  const adapter = await navigator.gpu.requestAdapter();
  if (!adapter) throw new Error('no WebGPU adapter');
  const device = await adapter.requestDevice();
  const aData = new Float32Array(A);
  const bData = new Float32Array(B);
  const byteLen = n * n * 4;
  const uBuf = device.createBuffer({ size: 16, usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST });
  device.queue.writeBuffer(uBuf, 0, new Uint32Array([n, 0, 0, 0]));
  const aBuf = device.createBuffer({ size: byteLen, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST });
  device.queue.writeBuffer(aBuf, 0, aData);
  const bBuf = device.createBuffer({ size: byteLen, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST });
  device.queue.writeBuffer(bBuf, 0, bData);
  const cBuf = device.createBuffer({ size: byteLen, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC });
  const readBuf = device.createBuffer({ size: byteLen, usage: GPUBufferUsage.COPY_DST | GPUBufferUsage.MAP_READ });
  const module = device.createShaderModule({ code: MATMUL_WGSL });
  const pipeline = device.createComputePipeline({ layout: 'auto', compute: { module, entryPoint: 'main' } });
  const bg = device.createBindGroup({
    layout: pipeline.getBindGroupLayout(0),
    entries: [
      { binding: 0, resource: { buffer: uBuf } },
      { binding: 1, resource: { buffer: aBuf } },
      { binding: 2, resource: { buffer: bBuf } },
      { binding: 3, resource: { buffer: cBuf } }
    ]
  });
  const enc = device.createCommandEncoder();
  const pass = enc.beginComputePass();
  pass.setPipeline(pipeline);
  pass.setBindGroup(0, bg);
  pass.dispatchWorkgroups(Math.ceil(n / 8), Math.ceil(n / 8));
  pass.end();
  enc.copyBufferToBuffer(cBuf, 0, readBuf, 0, byteLen);
  device.queue.submit([enc.finish()]);
  await readBuf.mapAsync(GPUMapMode.READ);
  const out = Array.from(new Float32Array(readBuf.getMappedRange()));
  readBuf.unmap();
  return out;
}
async function joinAndRun(seedDemo) {
  const hasWebGPU = !!navigator.gpu;
  log('WebGPU available: ' + hasWebGPU + ' (WGSL compute pipeline ready)');
  const reg = await (await fetch('/v1/compute/workers/register', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ participantClass: 'browser_webgpu', accelerator: hasWebGPU ? 'WebGPU' : 'JS-Fallback', vramGb: 4, supportedTaskKinds: ['freivalds_matmul'] })
  })).json();
  activeWorkerId = reg.workerId;
  log('Registered workerId=' + reg.workerId);
  if (seedDemo) {
    const n = 16;
    const A = Array.from({length: n*n}, (_, i) => ((i * 7 + 3) % 11) * 0.25);
    const B = Array.from({length: n*n}, (_, i) => ((i * 5 + 1) % 9) * 0.25);
    const enq = await (await fetch('/v1/compute/tasks/enqueue', {
      method: 'POST', headers: {'Content-Type':'application/json'},
      body: JSON.stringify({ kind: 'freivalds_matmul', demo: true, rewardMicrocredits: 0, matrixN: n, matrixA: A, matrixB: B })
    })).json();
    log('Seeded live Freivalds 16x16 WebGPU self-test taskId=' + (enq.taskId || 'ok') + ' (demo mode, 0 uC)');
  }
  const claimed = await (await fetch('/v1/compute/workers/claim', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ workerId: reg.workerId })
  })).json();
  if (!claimed.task) { log('No open tasks in queue right now. Click "Run Live Self-Test Job" to verify your GPU immediately.'); return; }
  const t = claimed.task;
  let C;
  if (hasWebGPU) {
    try {
      C = await webgpuMatMul(t.matrixA, t.matrixB, t.matrixN);
      log('Executed on REAL WebGPU compute shader!');
    } catch (e) {
      log('WebGPU fallback (' + e.message + '): using CPU FP32');
      C = cpuMatMul(t.matrixA, t.matrixB, t.matrixN);
    }
  } else {
    C = cpuMatMul(t.matrixA, t.matrixB, t.matrixN);
  }
  const res = await (await fetch('/v1/compute/workers/submit-verified', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ workerId: reg.workerId, taskId: t.taskId, matrixC: C })
  })).json();
  log('Result: ' + JSON.stringify(res));
}
async function withdrawBlindCredit() {
  if (!activeWorkerId) { log('Run a verified compute job first to earn at least 10,000 uC.'); return; }
  const dir = await (await fetch('/v1/compute/credits/directory')).json();
  const pubDer = dir.denominationPubKeys && dir.denominationPubKeys['10000'];
  if (!pubDer) { log('Blind-credit directory unavailable.'); return; }
  log('Blinding 10,000 uC ($0.01) token locally via RFC 9474 RSABSSA-SHA384-PSS...');
  const pending = await QVeilRFC9474.blindVoucher(pubDer);
  const resp = await fetch('/v1/compute/workers/withdraw-credits', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ workerId: activeWorkerId, blindedByDenom: { '10000': [pending.blindedMessageB64] } })
  });
  if (!resp.ok) { log('Withdraw failed (' + resp.status + '): ' + await resp.text()); return; }
  const out = await resp.json();
  const blindSig = out.blindSignaturesByDenom['10000'][0];
  const voucher = QVeilRFC9474.finalizeVoucher(out.epoch, pending, blindSig);
  const creditToken = { denomination: 10000, voucher };
  const wallet = JSON.parse(localStorage.getItem('qveil_blind_credits') || '[]');
  wallet.push(creditToken);
  localStorage.setItem('qveil_blind_credits', JSON.stringify(wallet));
  log('WITHDRAWN & UNBLINDED 10,000 uC RFC 9474 Blind Credit! Remaining=' + out.remainingMicrocredits + ' uC | Wallet tokens=' + wallet.length);
  const blob = new Blob([JSON.stringify(creditToken, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'qveil-credit-10000uC.json';
  a.click();
}
</script>
</body>
</html>`
