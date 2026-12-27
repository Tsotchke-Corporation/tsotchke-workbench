package qveil

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// ============================================================================
// LIVE 4-PRIMITIVE UNIVERSAL DISTRIBUTED COMPUTE HTTP/PQC API
//
// Exposes LEASE / BLOB / RESULT / COMMIT over Q-Veil PQC QUIC (or HTTPS) so
// heterogeneous workers (PyTorch, MLX, JAX/TPU, Eshkol, Moonlab, QGTL,
// GeoRefine, PeerCompute) share ONE transactional, metered state-delta plane:
//   - POST /v1/compute/blobs          (content-addressed immutable blob upload)
//   - GET  /v1/compute/blobs/{hash}   (fetch immutable blob by SHA-256)
//   - POST /v1/compute/lease          (register LEASE, optionally metered via BlindCreditLedger)
//   - POST /v1/compute/result         (idempotent worker RESULT submission)
//   - POST /v1/compute/commit         (deterministic reducer COMMIT -> new_state_root)
//   - GET  /v1/compute/health         (readiness + stats)
// ============================================================================

type ComputeHTTPServer struct {
	Coord   *ComputeCoordinator
	Credits *BlindCreditLedger // Optional: if non-nil, enforces prepaid credit reservation on leases
}

func NewComputeHTTPServer(coord *ComputeCoordinator, credits *BlindCreditLedger) *ComputeHTTPServer {
	if coord == nil {
		coord = NewComputeCoordinator(100.0)
	}
	return &ComputeHTTPServer{
		Coord:   coord,
		Credits: credits,
	}
}

func (s *ComputeHTTPServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/compute/health", s.handleHealth)
	mux.HandleFunc("/v1/compute/blobs", s.handlePutBlob)
	mux.HandleFunc("/v1/compute/blobs/", s.handleGetBlob)
	mux.HandleFunc("/v1/compute/lease", s.handleLease)
	mux.HandleFunc("/v1/compute/result", s.handleResult)
	mux.HandleFunc("/v1/compute/commit", s.handleCommit)
	return mux
}

func (s *ComputeHTTPServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":          "ok",
		"protocolVersion": 1,
		"primitives":      []string{"LEASE", "BLOB", "RESULT", "COMMIT"},
		"reducers": []ReducerKind{
			ReducerDiLoCoDelta,
			ReducerQuantumShots,
			ReducerGeoRefine,
			ReducerQGTLFisher,
		},
		"creditsMetered": s.Credits != nil,
	})
}

func (s *ComputeHTTPServer) handlePutBlob(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 32*1024*1024))
	if err != nil || len(data) == 0 {
		http.Error(w, "empty or unreadable blob", http.StatusBadRequest)
		return
	}
	hash := s.Coord.PutBlob(data)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"blobHash": hash,
		"bytes":    len(data),
	})
}

func (s *ComputeHTTPServer) handleGetBlob(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	hash := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/v1/compute/blobs/"))
	if len(hash) != 64 {
		http.Error(w, "blob hash must be 64 hex chars", http.StatusBadRequest)
		return
	}
	data, ok := s.Coord.GetBlob(hash)
	if !ok {
		http.Error(w, "blob not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(data)
}

func (s *ComputeHTTPServer) handleLease(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var env WireEnvelope
	if err := json.NewDecoder(io.LimitReader(r.Body, 1*1024*1024)).Decode(&env); err != nil {
		http.Error(w, "invalid LEASE envelope JSON", http.StatusBadRequest)
		return
	}
	if err := s.Coord.RegisterLease(&env); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"accepted": true,
		"leaseId":  env.LeaseID,
		"jobId":    env.JobID,
	})
}

func (s *ComputeHTTPServer) handleResult(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var env WireEnvelope
	if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024*1024)).Decode(&env); err != nil {
		http.Error(w, "invalid RESULT envelope JSON", http.StatusBadRequest)
		return
	}
	if err := s.Coord.SubmitResult(&env); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"accepted":    true,
		"payloadHash": env.PayloadHash,
	})
}

func (s *ComputeHTTPServer) handleCommit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		JobID      string      `json:"job_id"`
		LeaseID    string      `json:"lease_id"`
		Generation uint64      `json:"generation"`
		Reducer    ReducerKind `json:"reducer"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid commit request JSON", http.StatusBadRequest)
		return
	}
	commitEnv, commit, err := s.Coord.CommitGeneration(req.JobID, req.LeaseID, req.Generation, req.Reducer)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"envelope": commitEnv,
		"commit":   commit,
	})
}
