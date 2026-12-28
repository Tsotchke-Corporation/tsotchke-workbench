package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// WAVE 59: MULTI-REGION COMETPQC NULLIFIER CONSENSUS (BFT 2f+1 FINALITY)
//
// Eliminates single-region PostgreSQL/WAL bottlenecks by replicating spent
// SHA3-256 voucher, receipt, and shielded-credit nullifiers across a BFT
// CometPQC validator set (US / EU / AP regions):
//   - Zero PII: only 32-byte SHA3-256 nullifier digests ever cross the wire.
//   - Fail-closed BFT quorum: requires >= floor(2N/3)+1 honest validator
//     commits before returning (true, nil). Network partitions or Byzantine
//     disagreements fail closed with an error rather than allowing double-spend.
//   - Instant local duplicate rejection (<1µs) backed by optional local WAL.
// ============================================================================

type CometPQCCommitRequest struct {
	Namespace string `json:"namespace"`
	Nullifier string `json:"nullifier"`
	AttemptID string `json:"attemptId"`
}

type CometPQCCommitResponse struct {
	ValidatorID string `json:"validatorId"`
	Namespace   string `json:"namespace"`
	Nullifier   string `json:"nullifier"`
	Fresh       bool   `json:"fresh"`
	Duplicate   bool   `json:"duplicate"`
	Height      uint64 `json:"height"`
	CommitHash  string `json:"commitHash"`
}

// CometPQCNullifierStore implements NullifierStore over a multi-region CometPQC BFT cluster.
type CometPQCNullifierStore struct {
	Namespace   string
	Endpoints   []string
	Quorum      int
	BearerToken string // Optional shared secret sent as X-CometPQC-Token for validator auth
	HTTPClient  *http.Client
	LocalWAL    NullifierStore // Optional local fsync WAL cache for instant repeat rejection

	mu        sync.Mutex
	seenLocal map[string]struct{}
}

// NewCometPQCNullifierStore creates a BFT multi-region nullifier store with strict 2f+1 quorum.
func NewCometPQCNullifierStore(namespace string, endpoints []string, localWAL NullifierStore) (*CometPQCNullifierStore, error) {
	cleaned := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		ep = strings.TrimRight(strings.TrimSpace(ep), "/")
		if ep != "" {
			cleaned = append(cleaned, ep)
		}
	}
	if len(cleaned) == 0 {
		return nil, errors.New("at least one CometPQC endpoint is required")
	}
	if namespace == "" {
		namespace = "qveil-nullifiers"
	}
	quorum := (2*len(cleaned))/3 + 1
	return &CometPQCNullifierStore{
		Namespace:  namespace,
		Endpoints:  cleaned,
		Quorum:     quorum,
		HTTPClient: &http.Client{Timeout: 5 * time.Second},
		LocalWAL:   localWAL,
		seenLocal:  make(map[string]struct{}),
	}, nil
}

// MarkSpent commits hexKey across the CometPQC validator set with strict 2f+1 BFT finality.
func (c *CometPQCNullifierStore) MarkSpent(hexKey string) (bool, error) {
	key := strings.ToLower(strings.TrimSpace(hexKey))
	if key == "" {
		return false, errors.New("empty nullifier key")
	}
	// Fast local duplicate check
	c.mu.Lock()
	if _, exists := c.seenLocal[key]; exists {
		c.mu.Unlock()
		return false, nil
	}
	c.mu.Unlock()

	var attemptBytes [16]byte
	_, _ = rand.Read(attemptBytes[:])
	attemptID := hex.EncodeToString(attemptBytes[:])

	payload, err := json.Marshal(CometPQCCommitRequest{
		Namespace: c.Namespace,
		Nullifier: key,
		AttemptID: attemptID,
	})
	if err != nil {
		return false, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sendCommit := func(baseURL string) (CometPQCCommitResponse, error) {
		req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/cometpqc/nullifiers/commit", bytes.NewReader(payload))
		if rErr != nil {
			return CometPQCCommitResponse{}, rErr
		}
		req.Header.Set("Content-Type", "application/json")
		if c.BearerToken != "" {
			req.Header.Set("X-CometPQC-Token", c.BearerToken)
		}
		resp, hErr := c.HTTPClient.Do(req)
		if hErr != nil {
			return CometPQCCommitResponse{}, hErr
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return CometPQCCommitResponse{}, fmt.Errorf("validator %s returned HTTP %d", baseURL, resp.StatusCode)
		}
		var out CometPQCCommitResponse
		if dErr := json.NewDecoder(resp.Body).Decode(&out); dErr != nil {
			return CometPQCCommitResponse{}, dErr
		}
		return out, nil
	}

	// Phase 1 (Deterministic Proposer Ordering): sequence AttemptID on the first reachable validator
	// to prevent concurrent cross-region split-vote livelock.
	freshVotes := 0
	dupVotes := 0
	var lastErr error
	proposerIdx := -1
	for i, ep := range c.Endpoints {
		out, pErr := sendCommit(ep)
		if pErr != nil {
			lastErr = pErr
			continue
		}
		proposerIdx = i
		if out.Duplicate {
			dupVotes++
		} else if out.Fresh {
			freshVotes++
		}
		break
	}
	if dupVotes > 0 {
		c.mu.Lock()
		c.seenLocal[key] = struct{}{}
		c.mu.Unlock()
		if c.LocalWAL != nil {
			_, _ = c.LocalWAL.MarkSpent(key)
		}
		return false, nil
	}
	if proposerIdx < 0 {
		return false, fmt.Errorf("cometpqc bft quorum not reached (0/%d): %w", c.Quorum, lastErr)
	}

	// Phase 2 (Parallel 2f+1 BFT Quorum Replication across remaining validators)
	type vote struct {
		resp CometPQCCommitResponse
		err  error
	}
	remaining := len(c.Endpoints) - 1
	votes := make(chan vote, remaining)
	for i, ep := range c.Endpoints {
		if i == proposerIdx {
			continue
		}
		go func(baseURL string) {
			out, vErr := sendCommit(baseURL)
			votes <- vote{resp: out, err: vErr}
		}(ep)
	}
	for i := 0; i < remaining; i++ {
		v := <-votes
		if v.err != nil {
			lastErr = v.err
			continue
		}
		if v.resp.Duplicate {
			dupVotes++
		} else if v.resp.Fresh {
			freshVotes++
		}
	}

	// If any honest validator already has the nullifier committed, reject as double-spend!
	if dupVotes > 0 {
		c.mu.Lock()
		c.seenLocal[key] = struct{}{}
		c.mu.Unlock()
		if c.LocalWAL != nil {
			_, _ = c.LocalWAL.MarkSpent(key)
		}
		return false, nil
	}
	if freshVotes < c.Quorum {
		if lastErr != nil {
			return false, fmt.Errorf("cometpqc bft quorum not reached (%d/%d): %w", freshVotes, c.Quorum, lastErr)
		}
		return false, fmt.Errorf("cometpqc bft quorum not reached (%d/%d)", freshVotes, c.Quorum)
	}

	c.mu.Lock()
	c.seenLocal[key] = struct{}{}
	c.mu.Unlock()
	if c.LocalWAL != nil {
		if _, wErr := c.LocalWAL.MarkSpent(key); wErr != nil {
			return false, fmt.Errorf("local WAL mirror failed after BFT commit: %w", wErr)
		}
	}
	return true, nil
}

// CometPQCValidatorNode is an embeddable, race-safe CometPQC nullifier validator node
// for multi-region replication clusters and BFT chaos testing.
type CometPQCValidatorNode struct {
	ValidatorID string
	BearerToken string // Optional required X-CometPQC-Token secret (fail-closed if set)

	mu     sync.Mutex
	height uint64
	seen   map[string]uint64 // "namespace:nullifier" -> committed block height
	wal    NullifierStore
}

func NewCometPQCValidatorNode(validatorID string, wal NullifierStore) *CometPQCValidatorNode {
	return &CometPQCValidatorNode{
		ValidatorID: validatorID,
		seen:        make(map[string]uint64),
		wal:         wal,
	}
}

func (v *CometPQCValidatorNode) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		v.mu.Lock()
		h := v.height
		v.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "validatorId": v.ValidatorID, "height": h})
	})
	mux.HandleFunc("/v1/cometpqc/nullifiers/commit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		if v.BearerToken != "" {
			got := r.Header.Get("X-CometPQC-Token")
			if len(got) != len(v.BearerToken) || subtle.ConstantTimeCompare([]byte(got), []byte(v.BearerToken)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		var req CometPQCCommitRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		key := strings.ToLower(strings.TrimSpace(req.Nullifier))
		if key == "" {
			http.Error(w, "nullifier required", http.StatusBadRequest)
			return
		}
		fullKey := req.Namespace + ":" + key

		v.mu.Lock()
		if h, exists := v.seen[fullKey]; exists {
			v.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(CometPQCCommitResponse{
				ValidatorID: v.ValidatorID,
				Namespace:   req.Namespace,
				Nullifier:   key,
				Fresh:       false,
				Duplicate:   true,
				Height:      h,
				CommitHash:  cometPQCCommitHash(v.ValidatorID, fullKey, h),
			})
			return
		}
		if v.wal != nil {
			fresh, err := v.wal.MarkSpent(fullKey)
			if err != nil {
				v.mu.Unlock()
				http.Error(w, "wal error", http.StatusInternalServerError)
				return
			}
			if !fresh {
				v.seen[fullKey] = v.height
				h := v.height
				v.mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(CometPQCCommitResponse{
					ValidatorID: v.ValidatorID,
					Namespace:   req.Namespace,
					Nullifier:   key,
					Fresh:       false,
					Duplicate:   true,
					Height:      h,
					CommitHash:  cometPQCCommitHash(v.ValidatorID, fullKey, h),
				})
				return
			}
		}
		v.height++
		h := v.height
		v.seen[fullKey] = h
		v.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(CometPQCCommitResponse{
			ValidatorID: v.ValidatorID,
			Namespace:   req.Namespace,
			Nullifier:   key,
			Fresh:       true,
			Duplicate:   false,
			Height:      h,
			CommitHash:  cometPQCCommitHash(v.ValidatorID, fullKey, h),
		})
	})
	return mux
}

func cometPQCCommitHash(validatorID, fullKey string, height uint64) string {
	sum := sha3.Sum256([]byte(fmt.Sprintf("cometpqc-commit-v1:%s:%s:%d", validatorID, fullKey, height)))
	return hex.EncodeToString(sum[:])
}
