package qveil

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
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
