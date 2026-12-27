package qveil

import (
	"crypto/sha3"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// ============================================================================
// WAVE 36 (PHASE 0 LIVE): DENOMINATED BLIND-CREDIT HTTP API (/v1/credits/*)
//
// Exposes Astra's Phase 0 Universal Blind-Credit Settlement Spine live on
// qveil-issuer so Q-Veil VPN, streaming Private Selene (tsotchke.ai), Moonlab,
// and QGTL all settle in one USD-pegged unit (1 credit = $1.00 = 1,000,000 uC):
//   - GET  /v1/credits/directory -> denomination-specific RSA public keys ($10/$1/$0.10/$0.01)
//   - POST /v1/credits/reserve   -> atomically verify & burn blind notes, open reservation
//   - POST /v1/credits/settle    -> meter actual debit, blind-sign change notes, enforce conservation
//   - POST /v1/credits/abort     -> 0-debit abort, 100% blind change refund
// ============================================================================

func (s *IssuerHTTPServer) handleCreditsDirectory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.CreditKeys == nil {
		http.Error(w, "denominated blind-credit ledger not enabled", http.StatusServiceUnavailable)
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

func (s *IssuerHTTPServer) handleCreditsReserve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.CreditLedger == nil {
		http.Error(w, "denominated blind-credit ledger not enabled", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		Service     string             `json:"service"`
		Notes       []*DenominatedNote `json:"notes"`
		MinRequired uint64             `json:"minRequiredMicrocredits"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1*1024*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	res, err := s.CreditLedger.Reserve(req.Service, req.Notes, req.MinRequired)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func (s *IssuerHTTPServer) handleCreditsSettle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.CreditLedger == nil {
		http.Error(w, "denominated blind-credit ledger not enabled", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		ReservationID       string              `json:"reservationId"`
		ActualDebit         uint64              `json:"actualDebitMicrocredits"`
		BlindedChangeBase64 map[string][]string `json:"blindedChangeBase64"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1*1024*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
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
	res, err := s.CreditLedger.Settle(req.ReservationID, req.ActualDebit, decoded)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func (s *IssuerHTTPServer) handleCreditsAbort(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.CreditLedger == nil {
		http.Error(w, "denominated blind-credit ledger not enabled", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		ReservationID       string              `json:"reservationId"`
		BlindedChangeBase64 map[string][]string `json:"blindedChangeBase64"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1*1024*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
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
	res, err := s.CreditLedger.AbortAndRefund(req.ReservationID, decoded)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

// handleCreditsMint redeems a verified Stripe or $TSOTCHKE payment receipt into
// denominated RFC 9474 blind-credit notes (1 quota unit = $1.00 = 1,000,000 microcredits),
// enforcing cross-endpoint receipt conservation via the shared EntitlementLedger.
func (s *IssuerHTTPServer) handleCreditsMint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.CreditKeys == nil || s.Verifier == nil {
		http.Error(w, "denominated blind-credit minting not enabled", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		PaymentReceipt string              `json:"paymentReceipt"`
		BlindedByDenom map[string][]string `json:"blindedByDenom"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2*1024*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.PaymentReceipt) == "" || len(req.BlindedByDenom) == 0 {
		http.Error(w, "paymentReceipt and blindedByDenom required", http.StatusBadRequest)
		return
	}
	quota, receiptID, err := s.Verifier.VerifyPayment(r.Context(), req.PaymentReceipt)
	if err != nil {
		http.Error(w, "payment verification failed: "+err.Error(), http.StatusPaymentRequired)
		return
	}
	if strings.HasPrefix(receiptID, "pow:") {
		http.Error(w, "free PoW trial receipts cannot mint denominated USD blind credits", http.StatusForbidden)
		return
	}
	if quota <= 0 || quota > 1000 {
		http.Error(w, "invalid receipt quota", http.StatusBadRequest)
		return
	}
	maxMicrocredits := uint64(quota) * MicrocreditsPerDollar

	var totalReq uint64
	decoded := make(map[uint64][][]byte, len(req.BlindedByDenom))
	for k, list := range req.BlindedByDenom {
		d, err := strconv.ParseUint(k, 10, 64)
		if err != nil {
			http.Error(w, fmt.Sprintf("invalid denomination key %q", k), http.StatusBadRequest)
			return
		}
		if _, ok := s.CreditKeys.Issuers[d]; !ok {
			http.Error(w, fmt.Sprintf("unsupported denomination %d", d), http.StatusBadRequest)
			return
		}
		for _, b64 := range list {
			raw, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				http.Error(w, "invalid base64 blinded message", http.StatusBadRequest)
				return
			}
			if d > maxMicrocredits || totalReq > maxMicrocredits-d {
				http.Error(w, fmt.Sprintf("requested microcredits exceed paid receipt quota (%d uC)", maxMicrocredits), http.StatusBadRequest)
				return
			}
			totalReq += d
			decoded[d] = append(decoded[d], raw)
		}
	}
	if totalReq == 0 {
		http.Error(w, "at least one blinded note required", http.StatusBadRequest)
		return
	}

	// Pre-sign all blinded notes BEFORE reserving/burning the receipt so malformed RSA
	// payloads can never burn a valid paid receipt.
	sigsByDenom := make(map[string][]string, len(decoded))
	for d, msgs := range decoded {
		iss := s.CreditKeys.Issuers[d]
		keyStr := strconv.FormatUint(d, 10)
		for _, m := range msgs {
			sig, sErr := iss.BlindSign(m)
			if sErr != nil {
				http.Error(w, "blind signing failed: "+sErr.Error(), http.StatusBadRequest)
				return
			}
			sigsByDenom[keyStr] = append(sigsByDenom[keyStr], base64.StdEncoding.EncodeToString(sig))
		}
	}

	rh := sha3.Sum256([]byte(receiptID))
	receiptKey := hex.EncodeToString(rh[:])

	// Atomically claim the receipt under write lock BEFORE committing so concurrent
	// requests with the same receipt can NEVER pass a TOCTOU check.
	s.mu.Lock()
	if _, alreadyUsed := s.usedReceipt[receiptKey]; alreadyUsed {
		s.mu.Unlock()
		http.Error(w, "payment receipt already redeemed", http.StatusConflict)
		return
	}
	s.usedReceipt[receiptKey] = struct{}{}
	s.mu.Unlock()

	if s.entitlements != nil {
		if _, _, rErr := s.entitlements.Reserve(receiptKey, quota, quota, ""); rErr != nil {
			s.mu.Lock()
			delete(s.usedReceipt, receiptKey)
			s.mu.Unlock()
			http.Error(w, "payment receipt already partially or fully redeemed: "+rErr.Error(), http.StatusConflict)
			return
		}
		if _, _, wErr := s.entitlements.CommitCount(receiptKey, "", quota, nil); wErr != nil {
			s.entitlements.Release(receiptKey, quota)
			s.mu.Lock()
			delete(s.usedReceipt, receiptKey)
			s.mu.Unlock()
			http.Error(w, "entitlement WAL write failed", http.StatusInternalServerError)
			return
		}
	}
	s.mu.Lock()
	if s.receiptStore != nil {
		_, _ = s.receiptStore.MarkSpent(receiptKey)
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"epoch":                  s.CreditKeys.Epoch,
		"mintedMicrocredits":     totalReq,
		"blindSignaturesByDenom": sigsByDenom,
	})
}
