package qveil

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// ============================================================================
// LIVE 4-PRIMITIVE UNIVERSAL DISTRIBUTED COMPUTE HTTP/PQC API
//
// Exposes LEASE / BLOB / RESULT / COMMIT over Q-Veil PQC QUIC (or HTTPS) with
// optional BlindCreditLedger prepaid metering & blind change reissuance so
// heterogeneous workers (PyTorch, MLX, JAX/TPU, Eshkol, Moonlab, QGTL,
// GeoRefine, PeerCompute) share ONE transactional, metered state-delta plane:
//   - GET  /v1/compute/health         (readiness + capabilities)
//   - GET  /v1/compute/credits/dir    (denomination RSA keys when credits enabled)
//   - POST /v1/compute/blobs          (content-addressed immutable blob upload)
//   - GET  /v1/compute/blobs/{hash}   (fetch immutable blob by SHA-256)
//   - POST /v1/compute/lease          (register LEASE + optional BlindCredit reservation)
//   - POST /v1/compute/result         (idempotent worker RESULT submission)
//   - POST /v1/compute/commit         (deterministic reducer COMMIT + credit settlement)
// ============================================================================

type leaseReservationState struct {
	reservationID string
	lease         ComputeLeasePayload
	tendered      uint64
}

type ComputeHTTPServer struct {
	Coord              *ComputeCoordinator
	Market             *ComputeMarketplace
	CreditKeys         *DenominatedKeyDirectory
	Credits            *BlindCreditLedger // Optional: if non-nil, enforces prepaid credit reservation on leases
	RequireTaskFunding bool               // Production anti-counterfeiting gate: paid tasks require prepaid fundingNotes
	MeterFunc          func(lease ComputeLeasePayload, commit *ComputeCommitPayload) uint64

	resMu             sync.Mutex
	leaseReservations map[string]leaseReservationState // leaseID -> server-side billing state
}

func NewComputeHTTPServer(coord *ComputeCoordinator, credits *BlindCreditLedger) *ComputeHTTPServer {
	if coord == nil {
		coord = NewComputeCoordinator(100.0)
	}
	return &ComputeHTTPServer{
		Coord:             coord,
		Market:            NewComputeMarketplace(),
		Credits:           credits,
		leaseReservations: make(map[string]leaseReservationState),
	}
}

func (s *ComputeHTTPServer) Handler() http.Handler {
	if s.Market == nil {
		s.Market = NewComputeMarketplace()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/worker", s.handleBrowserWebGPUWorker)
	mux.HandleFunc("/v1/compute/health", s.handleHealth)
	mux.HandleFunc("/v1/compute/credits/directory", s.handleCreditDirectory)
	mux.HandleFunc("/v1/compute/blobs", s.handlePutBlob)
	mux.HandleFunc("/v1/compute/blobs/", s.handleGetBlob)
	mux.HandleFunc("/v1/compute/lease", s.handleLease)
	mux.HandleFunc("/v1/compute/result", s.handleResult)
	mux.HandleFunc("/v1/compute/commit", s.handleCommit)
	mux.HandleFunc("/v1/compute/workers/register", s.handleWorkerRegister)
	mux.HandleFunc("/v1/compute/workers", s.handleWorkerList)
	mux.HandleFunc("/v1/compute/tasks/enqueue", s.handleTaskEnqueue)
	mux.HandleFunc("/v1/compute/workers/claim", s.handleWorkerClaim)
	mux.HandleFunc("/v1/compute/workers/submit-verified", s.handleWorkerSubmitVerified)
	mux.HandleFunc("/v1/compute/workers/withdraw-credits", s.handleWorkerWithdrawCredits)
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

func (s *ComputeHTTPServer) handleCreditDirectory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.CreditKeys == nil {
		http.Error(w, "denominated blind-credit keys not enabled", http.StatusServiceUnavailable)
		return
	}
	keys := make(map[string]string, len(StandardDenominations))
	for _, d := range StandardDenominations {
		if pk, ok := s.CreditKeys.PublicKey(d); ok {
			if der, err := x509.MarshalPKIXPublicKey(pk); err == nil {
				keys[strconv.FormatUint(d, 10)] = base64.StdEncoding.EncodeToString(der)
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"epoch":                 s.CreditKeys.Epoch,
		"unit":                  "microcredits (1,000,000 = $1.00 USD)",
		"standardDenominations": StandardDenominations,
		"denominationPubKeys":   keys,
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
	raw, err := io.ReadAll(io.LimitReader(r.Body, 2*1024*1024))
	if err != nil {
		http.Error(w, "unreadable request body", http.StatusBadRequest)
		return
	}

	// Accept either a bare WireEnvelope OR a metered wrapper {"envelope": ..., "creditNotes": [...]}
	var wrapper struct {
		Envelope    *WireEnvelope      `json:"envelope"`
		CreditNotes []*DenominatedNote `json:"creditNotes,omitempty"`
	}
	var env WireEnvelope
	var notes []*DenominatedNote
	if json.Unmarshal(raw, &wrapper) == nil && wrapper.Envelope != nil {
		env = *wrapper.Envelope
		notes = wrapper.CreditNotes
	} else if err := json.Unmarshal(raw, &env); err != nil {
		http.Error(w, "invalid LEASE envelope JSON", http.StatusBadRequest)
		return
	}

	if err := env.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var leasePayload ComputeLeasePayload
	if err := json.Unmarshal(env.Payload, &leasePayload); err != nil {
		http.Error(w, "invalid LEASE payload", http.StatusBadRequest)
		return
	}

	var resID string
	var tendered uint64
	if s.Credits != nil && leasePayload.BudgetMicros > 0 {
		if len(notes) == 0 {
			http.Error(w, "prepaid blind creditNotes required for metered compute lease", http.StatusPaymentRequired)
			return
		}
		res, err := s.Credits.Reserve("qveil_compute", notes, leasePayload.BudgetMicros)
		if err != nil {
			http.Error(w, "credit reservation failed: "+err.Error(), http.StatusPaymentRequired)
			return
		}
		resID = res.ID
		tendered = res.Tendered
	}

	if err := s.Coord.RegisterLease(&env); err != nil {
		if resID != "" && s.Credits != nil {
			_, _ = s.Credits.AbortAndRefund(resID, nil)
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if resID != "" {
		s.resMu.Lock()
		s.leaseReservations[env.LeaseID] = leaseReservationState{
			reservationID: resID,
			lease:         leasePayload,
			tendered:      tendered,
		}
		s.resMu.Unlock()
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"accepted":             true,
		"leaseId":              env.LeaseID,
		"jobId":                env.JobID,
		"reservationId":        resID,
		"tenderedMicrocredits": tendered,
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
		JobID               string              `json:"job_id"`
		LeaseID             string              `json:"lease_id"`
		Generation          uint64              `json:"generation"`
		Reducer             ReducerKind         `json:"reducer"`
		ActualDebitMicros   uint64              `json:"actual_debit_microcredits,omitempty"`
		BlindedChangeBase64 map[string][]string `json:"blinded_change_base64,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid commit request JSON", http.StatusBadRequest)
		return
	}
	commitEnv, commit, err := s.Coord.CommitGeneration(req.JobID, req.LeaseID, req.Generation, req.Reducer)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}

	var settlement any
	if s.Credits != nil && req.LeaseID != "" {
		s.resMu.Lock()
		state, ok := s.leaseReservations[req.LeaseID]
		s.resMu.Unlock()
		if ok && state.reservationID != "" {
			decoded := make(map[uint64][][]byte, len(req.BlindedChangeBase64))
			for k, list := range req.BlindedChangeBase64 {
				d, err := strconv.ParseUint(k, 10, 64)
				if err != nil {
					http.Error(w, fmt.Sprintf("invalid denomination key %q", k), http.StatusBadRequest)
					return
				}
				for _, b64 := range list {
					raw, err := base64.StdEncoding.DecodeString(b64)
					if err != nil {
						http.Error(w, "invalid base64 blinded change request", http.StatusBadRequest)
						return
					}
					decoded[d] = append(decoded[d], raw)
				}
			}
			// Never trust caller-supplied actual_debit_microcredits (prevents 0-debit 100% refund theft).
			// Compute debit strictly from server-side metering or the lease's reservation ceiling.
			actualDebit := state.lease.BudgetMicros
			if s.MeterFunc != nil {
				actualDebit = s.MeterFunc(state.lease, commit)
			}
			if actualDebit > state.tendered {
				actualDebit = state.tendered
			}
			settled, sErr := s.Credits.Settle(state.reservationID, actualDebit, decoded)
			if sErr != nil {
				http.Error(w, "credit settlement failed: "+sErr.Error(), http.StatusConflict)
				return
			}
			s.resMu.Lock()
			delete(s.leaseReservations, req.LeaseID)
			s.resMu.Unlock()
			settlement = settled
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"envelope":   commitEnv,
		"commit":     commit,
		"settlement": settlement,
	})
}
