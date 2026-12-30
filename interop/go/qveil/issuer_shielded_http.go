package qveil

import (
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// ============================================================================
// WAVE 30: LIVE PUC L1 POST-QUANTUM SHIELDED NOTE POOL HTTP API
//
// Closes the full Layer 4 on-chain privacy loop:
//   1. POST /v1/puc/shielded/deposit  — redeem a verified payment receipt into a
//      SHA3-256 note commitment inside the append-only shielded Merkle tree.
//   2. GET  /v1/puc/shielded/status   — inspect live Merkle root, anonymity set,
//      maturity delay, and current slot.
//   3. GET  /v1/puc/shielded/proof/{i} — fetch an O(log N) domain-separated
//      Merkle inclusion proof for any leaf index.
//   4. POST /v1/puc/shielded/spend    — prove maturity + Merkle inclusion +
//      fresh SHA3-256 nullifier and atomically receive RFC 9474 blind-signed
//      paid Q-Veil / ZK-Inference passes with ZERO deposit-to-spend correlation.
// ============================================================================

type shieldedDepositReq struct {
	PaymentReceipt string `json:"paymentReceipt"`
	CommitmentHex  string `json:"commitmentHex"`
}

type shieldedDepositResp struct {
	LeafIndex     int    `json:"leafIndex"`
	MerkleRootHex string `json:"merkleRootHex"`
	DepositSlot   uint64 `json:"depositSlot"`
	MatureAtSlot  uint64 `json:"matureAtSlot"`
	Quota         int    `json:"quota"`
}

type shieldedProofResp struct {
	LeafIndex     int                      `json:"leafIndex"`
	MerkleRootHex string                   `json:"merkleRootHex"`
	Proof         *PUCMerkleInclusionProof `json:"proof"`
}

type shieldedSpendReq struct {
	Amount          uint64                   `json:"amount"`
	RhoHex          string                   `json:"rhoHex"`
	SpendKeyHex     string                   `json:"spendKeyHex"`
	Proof           *PUCMerkleInclusionProof `json:"proof"`
	BlindedMessages []string                 `json:"blindedMessages"`
}

type shieldedSpendResp struct {
	Epoch           string   `json:"epoch"`
	Tier            string   `json:"tier"`
	NullifierHex    string   `json:"nullifierHex"`
	BlindSignatures []string `json:"blindSignatures"`
}

func (s *IssuerHTTPServer) handleShieldedStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.ShieldedPool == nil {
		http.Error(w, "shielded pool not enabled", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.ShieldedPool.Status())
}

func (s *IssuerHTTPServer) handleShieldedDeposit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.ShieldedPool == nil {
		http.Error(w, "shielded pool not enabled", http.StatusServiceUnavailable)
		return
	}
	var req shieldedDepositReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json request", http.StatusBadRequest)
		return
	}
	rawCommit, err := hex.DecodeString(strings.TrimSpace(req.CommitmentHex))
	if err != nil || len(rawCommit) != 32 {
		http.Error(w, "commitmentHex must be 64 hex chars (32 bytes)", http.StatusBadRequest)
		return
	}
	var commit32 [32]byte
	copy(commit32[:], rawCommit)

	quota, receiptID, err := s.Verifier.VerifyPayment(r.Context(), req.PaymentReceipt)
	if err != nil {
		http.Error(w, "payment verification failed: "+err.Error(), http.StatusPaymentRequired)
		return
	}
	if strings.HasPrefix(receiptID, "pow:") {
		http.Error(w, "free PoW trial receipts cannot deposit into the paid shielded pool", http.StatusForbidden)
		return
	}
	if quota <= 0 || quota > 365 {
		http.Error(w, "invalid receipt quota", http.StatusBadRequest)
		return
	}

	// Atomically reserve the full receipt quota in the shared EntitlementLedger
	// BEFORE touching ShieldedPool so partially-claimed receipts (e.g., 29/30 via
	// /v1/vouchers/blind-sign) CANNOT be double-spent into the shielded pool!
	rh := sha3.Sum256([]byte(receiptID))
	receiptKey := hex.EncodeToString(rh[:])
	s.mu.RLock()
	_, alreadyUsed := s.usedReceipt[receiptKey]
	s.mu.RUnlock()
	if alreadyUsed {
		http.Error(w, "payment receipt already redeemed", http.StatusConflict)
		return
	}
	if s.entitlements != nil {
		if _, _, rErr := s.entitlements.Reserve(receiptKey, quota, quota, ""); rErr != nil {
			http.Error(w, "payment receipt already partially or fully redeemed: "+rErr.Error(), http.StatusConflict)
			return
		}
	}

	slot := s.ShieldedPool.CurrentSlot()
	leafIdx, rootHex, err := s.ShieldedPool.Deposit(commit32, uint64(quota), slot)
	if err != nil {
		if s.entitlements != nil {
			s.entitlements.Release(receiptKey, quota)
		}
		http.Error(w, "shielded deposit failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	if s.entitlements != nil {
		if _, _, wErr := s.entitlements.CommitCount(receiptKey, "", quota, nil); wErr != nil {
			http.Error(w, "entitlement WAL write failed", http.StatusInternalServerError)
			return
		}
	}
	s.mu.Lock()
	if s.receiptStore != nil {
		_, _ = s.receiptStore.MarkSpent(receiptKey)
	}
	s.usedReceipt[receiptKey] = struct{}{}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(shieldedDepositResp{
		LeafIndex:     leafIdx,
		MerkleRootHex: rootHex,
		DepositSlot:   slot,
		MatureAtSlot:  slot + s.ShieldedPool.minMaturityBlocks,
		Quota:         quota,
	})
}

func (s *IssuerHTTPServer) handleShieldedProof(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.ShieldedPool == nil {
		http.Error(w, "shielded pool not enabled", http.StatusServiceUnavailable)
		return
	}
	leafStr := strings.TrimPrefix(r.URL.Path, "/v1/puc/shielded/proof/")
	leafIdx, err := strconv.Atoi(strings.TrimSpace(leafStr))
	if err != nil || leafIdx < 0 {
		http.Error(w, "invalid leafIndex", http.StatusBadRequest)
		return
	}
	proof, rootHex, err := s.ShieldedPool.ProveInclusion(leafIdx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(shieldedProofResp{
		LeafIndex:     leafIdx,
		MerkleRootHex: rootHex,
		Proof:         proof,
	})
}

func (s *IssuerHTTPServer) handleShieldedSpend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.ShieldedPool == nil {
		http.Error(w, "shielded pool not enabled", http.StatusServiceUnavailable)
		return
	}
	var req shieldedSpendReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1*1024*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json request", http.StatusBadRequest)
		return
	}
	if req.Amount == 0 || req.Amount > 365 {
		http.Error(w, "amount must be 1..365", http.StatusBadRequest)
		return
	}
	if len(req.BlindedMessages) == 0 || uint64(len(req.BlindedMessages)) > req.Amount {
		http.Error(w, fmt.Sprintf("blindedMessages count must be 1..%d", req.Amount), http.StatusBadRequest)
		return
	}
	rhoRaw, err := hex.DecodeString(strings.TrimSpace(req.RhoHex))
	if err != nil || len(rhoRaw) != 32 {
		http.Error(w, "rhoHex must be 64 hex chars (32 bytes)", http.StatusBadRequest)
		return
	}
	skRaw, err := hex.DecodeString(strings.TrimSpace(req.SpendKeyHex))
	if err != nil || len(skRaw) != 32 {
		http.Error(w, "spendKeyHex must be 64 hex chars (32 bytes)", http.StatusBadRequest)
		return
	}
	decodedMsgs := make([][]byte, 0, len(req.BlindedMessages))
	for _, b64 := range req.BlindedMessages {
		b, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			http.Error(w, "invalid base64 blindedMessage", http.StatusBadRequest)
			return
		}
		decodedMsgs = append(decodedMsgs, b)
	}

	// Verify spend proof and burn nullifier BEFORE calling BlindSign so unverified
	// or replayed spends can never obtain blind signatures from the issuer key.
	var rho32, sk32 [32]byte
	copy(rho32[:], rhoRaw)
	copy(sk32[:], skRaw)
	nullifier, err := s.ShieldedPool.VerifyAndSpend(req.Amount, rho32, sk32, req.Proof, s.ShieldedPool.CurrentSlot())
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}

	s.mu.RLock()
	activeIssuer := s.Issuer
	s.mu.RUnlock()
	sigs := make([]string, 0, len(decodedMsgs))
	for _, blinded := range decodedMsgs {
		sig, err := activeIssuer.BlindSign(blinded)
		if err != nil {
			http.Error(w, "blind signing failed: "+err.Error(), http.StatusBadRequest)
			return
		}
		sigs = append(sigs, base64.StdEncoding.EncodeToString(sig))
	}
	if s.Analytics != nil {
		s.Analytics.RecordBlindMint("puc_shielded", len(sigs))
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(shieldedSpendResp{
		Epoch:           activeIssuer.Epoch,
		Tier:            "paid_shielded",
		NullifierHex:    hex.EncodeToString(nullifier[:]),
		BlindSignatures: sigs,
	})
}

// handleShieldedSpendM31 verifies a post-quantum Circle-STARK M31 spend proof
// (either 3-round Circle-FRI `proof` or full DEEP-ALI Merkle+OOD `deepAliProof`)
// WITHOUT ever receiving spendKey, rho, or amountIn in plaintext!
func (s *IssuerHTTPServer) handleShieldedSpendM31(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if os.Getenv("QVEIL_ALLOW_UNAUDITED_M31_PROTOTYPE") != "1" {
		http.Error(w, "M31 prototype disabled in production pending Stwo/Plonky3 audit", http.StatusNotImplemented)
		return
	}
	if s.ShieldedPool == nil {
		http.Error(w, "shielded pool not enabled", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		Proof           *M31CircleFRISpendProof  `json:"proof"`
		DeepAliProof    *M31DeepAliShieldedProof `json:"deepAliProof"`
		BlindedMessages []string                 `json:"blindedMessages"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json request", http.StatusBadRequest)
		return
	}

	var root, nullifier [4]M31
	var debit uint32
	var tier string
	var analyticsKind string

	switch {
	case req.DeepAliProof != nil:
		root = req.DeepAliProof.Root
		nullifier = req.DeepAliProof.Nullifier
		debit = req.DeepAliProof.Debit
		tier = "paid_shielded_m31_deep_ali"
		analyticsKind = "puc_shielded_m31_deep_ali"
	case req.Proof != nil && req.Proof.Spend != nil:
		root = req.Proof.Spend.Root
		nullifier = req.Proof.Spend.Nullifier
		debit = req.Proof.Spend.Debit
		tier = "paid_shielded_m31_fri"
		analyticsKind = "puc_shielded_m31_fri"
	default:
		http.Error(w, "proof required", http.StatusBadRequest)
		return
	}

	if debit == 0 || debit > 365 || len(req.BlindedMessages) == 0 || uint32(len(req.BlindedMessages)) > debit {
		http.Error(w, "invalid debit or blindedMessages count", http.StatusBadRequest)
		return
	}
	if !s.ShieldedPool.HasM31Root(root) {
		http.Error(w, "unknown M31 shielded Merkle root", http.StatusConflict)
		return
	}
	if req.DeepAliProof != nil {
		if !VerifyM31DeepAliSpend(req.DeepAliProof, root) {
			http.Error(w, "invalid M31 DEEP-ALI Circle-STARK spend proof", http.StatusForbidden)
			return
		}
	} else {
		if !VerifyM31CircleFRISpend(req.Proof, root) {
			http.Error(w, "invalid M31 Circle-STARK FRI spend proof", http.StatusForbidden)
			return
		}
	}

	decodedMsgs := make([][]byte, 0, len(req.BlindedMessages))
	for _, b64 := range req.BlindedMessages {
		b, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			http.Error(w, "invalid base64 blindedMessage", http.StatusBadRequest)
			return
		}
		decodedMsgs = append(decodedMsgs, b)
	}
	nfHex, err := s.ShieldedPool.SpendM31Nullifier(nullifier)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	s.mu.RLock()
	activeIssuer := s.Issuer
	s.mu.RUnlock()
	sigs := make([]string, 0, len(decodedMsgs))
	for _, blinded := range decodedMsgs {
		sig, err := activeIssuer.BlindSign(blinded)
		if err != nil {
			http.Error(w, "blind signing failed: "+err.Error(), http.StatusBadRequest)
			return
		}
		sigs = append(sigs, base64.StdEncoding.EncodeToString(sig))
	}
	if s.Analytics != nil {
		s.Analytics.RecordBlindMint(analyticsKind, len(sigs))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(shieldedSpendResp{
		Epoch:           activeIssuer.Epoch,
		Tier:            tier,
		NullifierHex:    nfHex,
		BlindSignatures: sigs,
	})
}
