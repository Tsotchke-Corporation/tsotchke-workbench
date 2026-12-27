package qveil

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"
)

// WirePrimitive is the canonical 4-primitive envelope for universal distributed
// compute over Q-Veil PQC QUIC (DiLoCo, QGTL, Moonlab, GeoRefine, PeerCompute).
type WirePrimitive string

const (
	PrimitiveLease  WirePrimitive = "LEASE"
	PrimitiveBlob   WirePrimitive = "BLOB"
	PrimitiveResult WirePrimitive = "RESULT"
	PrimitiveCommit WirePrimitive = "COMMIT"
)

// ReducerKind selects workload-specific mathematical reduction semantics.
type ReducerKind string

const (
	ReducerDiLoCoDelta  ReducerKind = "diloco_weighted_delta"
	ReducerQuantumShots ReducerKind = "moonlab_shot_histogram"
	ReducerGeoRefine    ReducerKind = "georefine_pareto_filter"
	ReducerQGTLFisher   ReducerKind = "qgtl_fisher_accumulate"
)

// WireEnvelope is the idempotent message header + content-addressed payload.
type WireEnvelope struct {
	Primitive       WirePrimitive   `json:"primitive"`
	ProtocolVersion uint32          `json:"protocol_version"`
	JobID           string          `json:"job_id"`
	LeaseID         string          `json:"lease_id"`
	Attempt         uint32          `json:"attempt"`
	Generation      uint64          `json:"generation"`
	Sequence        uint64          `json:"sequence"`
	PayloadHash     string          `json:"payload_hash"`
	Payload         json.RawMessage `json:"payload"`
}

// ComputePayloadHash returns the canonical SHA-256 hex digest of payload bytes.
func ComputePayloadHash(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// NewWireEnvelope constructs a verified, content-addressed WireEnvelope.
func NewWireEnvelope(prim WirePrimitive, jobID, leaseID string, attempt uint32, gen, seq uint64, payload any) (*WireEnvelope, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return &WireEnvelope{
		Primitive:       prim,
		ProtocolVersion: 1,
		JobID:           jobID,
		LeaseID:         leaseID,
		Attempt:         attempt,
		Generation:      gen,
		Sequence:        seq,
		PayloadHash:     ComputePayloadHash(raw),
		Payload:         raw,
	}, nil
}

// Validate checks envelope integrity and payload hash binding.
func (e *WireEnvelope) Validate() error {
	if e == nil || e.ProtocolVersion != 1 || e.JobID == "" || e.LeaseID == "" {
		return errors.New("qveil/compute: invalid envelope header")
	}
	if ComputePayloadHash(e.Payload) != e.PayloadHash {
		return errors.New("qveil/compute: payload hash mismatch")
	}
	return nil
}

// ComputeLeasePayload describes an assigned unit of heterogeneous work.
type ComputeLeasePayload struct {
	Reducer       ReducerKind `json:"reducer"`
	ManifestHash  string      `json:"manifest_hash"`
	InputBlobHash string      `json:"input_blob_hash"`
	RNGSeed       uint64      `json:"rng_seed"`
	BudgetMicros  uint64      `json:"budget_micros"`
	DeadlineUnix  int64       `json:"deadline_unix"`
}

// ComputeResultPayload carries a worker's typed output + honest PUC evidence class.
type ComputeResultPayload struct {
	WorkerID      string            `json:"worker_id"`
	Framework     string            `json:"framework"` // pytorch, mlx, jax_tpu, eshkol, moonlab, qgtl, peercompute
	BaseGen       uint64            `json:"base_generation"`
	Reducer       ReducerKind       `json:"reducer"`
	EvidenceType  PUCEvidenceType   `json:"evidence_type"`
	Simulated     bool              `json:"simulated"`
	Weight        float64           `json:"weight"` // 0.0 for WARMING cold-joiners
	DeltaValues   []float64         `json:"delta_values,omitempty"`
	ShotCounts    map[string]uint64 `json:"shot_counts,omitempty"`
	CandidateLoss float64           `json:"candidate_loss,omitempty"`
}

// ComputeCommitPayload records the deterministic, idempotent state transition.
type ComputeCommitPayload struct {
	JobID            string            `json:"job_id"`
	Generation       uint64            `json:"generation"`
	NewStateRoot     string            `json:"new_state_root"`
	AcceptedWorkers  []string          `json:"accepted_workers"`
	RejectedWorkers  []string          `json:"rejected_workers,omitempty"`
	ReducedDelta     []float64         `json:"reduced_delta,omitempty"`
	MergedShotCounts map[string]uint64 `json:"merged_shot_counts,omitempty"`
	BestCandidate    string            `json:"best_candidate,omitempty"`
	CommittedAtUnix  int64             `json:"committed_at_unix"`
}

// ComputeCoordinator manages leases, content-addressed blobs, idempotent
// result collection, workload-specific reducers, and generation commits.
type ComputeCoordinator struct {
	mu               sync.Mutex
	maxDeltaL2Norm   float64
	blobs            map[string][]byte
	leases           map[string]ComputeLeasePayload
	resultsByJobGen  map[string][]ComputeResultPayload
	commitsByJobGen  map[string]*ComputeCommitPayload
	seenResultDigest map[string]struct{}
}

// NewComputeCoordinator creates a coordinator with a finite/norm safety ceiling.
func NewComputeCoordinator(maxDeltaL2Norm float64) *ComputeCoordinator {
	if maxDeltaL2Norm <= 0 {
		maxDeltaL2Norm = 100.0
	}
	return &ComputeCoordinator{
		maxDeltaL2Norm:   maxDeltaL2Norm,
		blobs:            make(map[string][]byte),
		leases:           make(map[string]ComputeLeasePayload),
		resultsByJobGen:  make(map[string][]ComputeResultPayload),
		commitsByJobGen:  make(map[string]*ComputeCommitPayload),
		seenResultDigest: make(map[string]struct{}),
	}
}

// PutBlob stores an immutable content-addressed blob and returns its SHA-256 hash.
func (c *ComputeCoordinator) PutBlob(data []byte) string {
	hash := ComputePayloadHash(data)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.blobs[hash]; !ok {
		cp := make([]byte, len(data))
		copy(cp, data)
		c.blobs[hash] = cp
	}
	return hash
}

// GetBlob retrieves an immutable blob by SHA-256 hash.
func (c *ComputeCoordinator) GetBlob(hash string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, ok := c.blobs[hash]
	if !ok {
		return nil, false
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp, true
}

// RegisterLease records an active lease envelope.
func (c *ComputeCoordinator) RegisterLease(env *WireEnvelope) error {
	if err := env.Validate(); err != nil {
		return err
	}
	if env.Primitive != PrimitiveLease {
		return errors.New("qveil/compute: expected LEASE primitive")
	}
	var p ComputeLeasePayload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.leases[env.LeaseID] = p
	return nil
}

// SubmitResult validates and records a worker RESULT envelope idempotently.
func (c *ComputeCoordinator) SubmitResult(env *WireEnvelope) error {
	if err := env.Validate(); err != nil {
		return err
	}
	if env.Primitive != PrimitiveResult {
		return errors.New("qveil/compute: expected RESULT primitive")
	}
	var res ComputeResultPayload
	if err := json.Unmarshal(env.Payload, &res); err != nil {
		return err
	}
	if res.WorkerID == "" {
		return errors.New("qveil/compute: empty worker_id")
	}
	key := fmt.Sprintf("%s:%d", env.JobID, res.BaseGen)
	dedupKey := fmt.Sprintf("%s:%s:%s", key, res.WorkerID, env.PayloadHash)

	c.mu.Lock()
	defer c.mu.Unlock()
	if _, seen := c.seenResultDigest[dedupKey]; seen {
		return nil // idempotent retry
	}
	c.seenResultDigest[dedupKey] = struct{}{}
	c.resultsByJobGen[key] = append(c.resultsByJobGen[key], res)
	return nil
}

// CommitGeneration executes the workload-specific reducer deterministically and
// returns an idempotent COMMIT envelope.
func (c *ComputeCoordinator) CommitGeneration(jobID, leaseID string, gen uint64, reducer ReducerKind) (*WireEnvelope, *ComputeCommitPayload, error) {
	key := fmt.Sprintf("%s:%d", jobID, gen)

	c.mu.Lock()
	defer c.mu.Unlock()

	if existing, ok := c.commitsByJobGen[key]; ok {
		env, err := NewWireEnvelope(PrimitiveCommit, jobID, leaseID, 1, gen+1, 1, existing)
		return env, existing, err
	}

	results := c.resultsByJobGen[key]
	if len(results) == 0 {
		return nil, nil, errors.New("qveil/compute: no results submitted for generation")
	}
	// Sort by WorkerID for strictly deterministic reduction order
	sorted := make([]ComputeResultPayload, len(results))
	copy(sorted, results)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].WorkerID < sorted[j].WorkerID })

	commit := &ComputeCommitPayload{
		JobID:           jobID,
		Generation:      gen + 1,
		CommittedAtUnix: time.Now().Unix(),
	}

	switch reducer {
	case ReducerDiLoCoDelta:
		var acc []float64
		var totalW float64
		for _, r := range sorted {
			if r.Weight <= 0 {
				// Non-voting WARMING cold-joiner excluded from average
				commit.RejectedWorkers = append(commit.RejectedWorkers, r.WorkerID+":warming")
				continue
			}
			if !isFiniteWithinNorm(r.DeltaValues, c.maxDeltaL2Norm) {
				commit.RejectedWorkers = append(commit.RejectedWorkers, r.WorkerID+":norm_or_nonfinite")
				continue
			}
			if acc == nil {
				acc = make([]float64, len(r.DeltaValues))
			} else if len(r.DeltaValues) != len(acc) {
				commit.RejectedWorkers = append(commit.RejectedWorkers, r.WorkerID+":shape_mismatch")
				continue
			}
			for i, v := range r.DeltaValues {
				acc[i] += r.Weight * v
			}
			totalW += r.Weight
			commit.AcceptedWorkers = append(commit.AcceptedWorkers, r.WorkerID)
		}
		if totalW == 0 {
			return nil, nil, errors.New("qveil/compute: zero voting weight in DiLoCo commit")
		}
		for i := range acc {
			acc[i] /= totalW
		}
		commit.ReducedDelta = acc

	case ReducerDiLoCoByzantineTrimmed:
		var deltas [][]float64
		var weights []float64
		for _, r := range sorted {
			if r.Weight <= 0 {
				commit.RejectedWorkers = append(commit.RejectedWorkers, r.WorkerID+":warming")
				continue
			}
			if !isFiniteWithinNorm(r.DeltaValues, c.maxDeltaL2Norm) {
				commit.RejectedWorkers = append(commit.RejectedWorkers, r.WorkerID+":norm_or_nonfinite")
				continue
			}
			if len(deltas) > 0 && len(r.DeltaValues) != len(deltas[0]) {
				commit.RejectedWorkers = append(commit.RejectedWorkers, r.WorkerID+":shape_mismatch")
				continue
			}
			deltas = append(deltas, r.DeltaValues)
			weights = append(weights, r.Weight)
			commit.AcceptedWorkers = append(commit.AcceptedWorkers, r.WorkerID)
		}
		if len(deltas) == 0 {
			return nil, nil, errors.New("qveil/compute: zero valid workers for Byzantine trimmed commit")
		}
		trimCount := 0
		if len(deltas) >= 3 {
			trimCount = 1
			if len(deltas) >= 7 {
				trimCount = len(deltas) / 4
			}
		}
		reduced, err := ComputeByzantineTrimmedMean(deltas, weights, trimCount)
		if err != nil {
			return nil, nil, err
		}
		commit.ReducedDelta = reduced

	case ReducerQuantumShots:
		merged := make(map[string]uint64)
		for _, r := range sorted {
			for bitstring, count := range r.ShotCounts {
				merged[bitstring] += count
			}
			commit.AcceptedWorkers = append(commit.AcceptedWorkers, r.WorkerID)
		}
		commit.MergedShotCounts = merged

	case ReducerGeoRefine:
		bestLoss := math.Inf(1)
		bestWorker := ""
		for _, r := range sorted {
			if !math.IsNaN(r.CandidateLoss) && !math.IsInf(r.CandidateLoss, 0) {
				commit.AcceptedWorkers = append(commit.AcceptedWorkers, r.WorkerID)
				if r.CandidateLoss < bestLoss {
					bestLoss = r.CandidateLoss
					bestWorker = r.WorkerID
				}
			} else {
				commit.RejectedWorkers = append(commit.RejectedWorkers, r.WorkerID+":nonfinite_loss")
			}
		}
		commit.BestCandidate = bestWorker

	default:
		return nil, nil, fmt.Errorf("qveil/compute: unsupported reducer %q", reducer)
	}

	rootBytes, _ := json.Marshal(commit)
	commit.NewStateRoot = ComputePayloadHash(rootBytes)
	c.commitsByJobGen[key] = commit

	env, err := NewWireEnvelope(PrimitiveCommit, jobID, leaseID, 1, gen+1, 1, commit)
	return env, commit, err
}

func isFiniteWithinNorm(vals []float64, maxL2 float64) bool {
	if len(vals) == 0 {
		return false
	}
	var sumSq float64
	for _, v := range vals {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return false
		}
		sumSq += v * v
	}
	return math.Sqrt(sumSq) <= maxL2
}
