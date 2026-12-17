package qveil

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// PaymentVerifier verifies a commercial payment receipt (fiat checkout token or Solana $TSOTCHKE tx signature)
// and returns the number of blind VPN vouchers entitled by that payment.
type PaymentVerifier interface {
	VerifyPayment(ctx context.Context, receipt string) (voucherQuota int, receiptID string, err error)
}

// SolanaTreasuryVerifier verifies finalized Solana transactions paying the configured treasury address via JSON-RPC.
type SolanaTreasuryVerifier struct {
	RPCURL          string
	TreasuryAddress string
	VouchersPerTx   int
	HTTPClient      *http.Client
}

func (s *SolanaTreasuryVerifier) VerifyPayment(ctx context.Context, txSig string) (int, string, error) {
	if len(txSig) < 32 {
		return 0, "", errors.New("invalid Solana transaction signature")
	}
	client := s.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	reqBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "getTransaction",
		"params": []any{
			txSig,
			map[string]any{"encoding": "jsonParsed", "commitment": "finalized", "maxSupportedTransactionVersion": 0},
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.RPCURL, bytes.NewReader(reqBody))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", fmt.Errorf("solana RPC error: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return 0, "", err
	}
	if !bytes.Contains(raw, []byte(s.TreasuryAddress)) {
		return 0, "", errors.New("transaction does not reference configured Squads treasury")
	}
	var parsed struct {
		Result *struct {
			Meta *struct {
				Err any `json:"err"`
			} `json:"meta"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.Result == nil || parsed.Result.Meta == nil {
		return 0, "", errors.New("transaction not finalized or not found")
	}
	if parsed.Result.Meta.Err != nil {
		return 0, "", errors.New("Solana transaction failed on-chain")
	}
	quota := s.VouchersPerTx
	if quota <= 0 {
		quota = 10
	}
	return quota, "solana:" + txSig, nil
}

// IssuerHTTPServer serves the dual-signed (Ed25519 + ML-DSA-87) Relay Directory and the
// RFC 9474 blind-voucher minting API. It never stores user identities or unblinded vouchers.
type IssuerHTTPServer struct {
	Issuer          *VoucherIssuer
	Authority       *ScopedIdentity
	Verifier        PaymentVerifier
	VoucherVerifier *VoucherVerifier // RAM-only verifier for POST /v1/vouchers/verify (Mothra / API gateway integration)

	mu          sync.RWMutex
	signedDir   *SignedDirectory
	usedReceipt map[string]struct{}
}

func NewIssuerHTTPServer(issuer *VoucherIssuer, authority *ScopedIdentity, relays []RelayDescriptor, verifier PaymentVerifier, dirTTL time.Duration) (*IssuerHTTPServer, error) {
	if issuer == nil || authority == nil || verifier == nil {
		return nil, errors.New("issuer, authority, and payment verifier are required")
	}
	rsaDER, err := EncodeRSAPublicKeyDER(issuer.PublicKey())
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if dirTTL <= 0 {
		dirTTL = 24 * time.Hour
	}
	payload := DirectoryPayload{
		Version:         "QVEIL-DIR-V1",
		Epoch:           issuer.Epoch,
		IssuedAtUnix:    now.Unix(),
		ExpiresAtUnix:   now.Add(dirTTL).Unix(),
		IssuerRSAPubDER: rsaDER,
		Relays:          relays,
	}
	sd, err := SignDirectory(payload, authority)
	if err != nil {
		return nil, err
	}
	vv, err := NewVoucherVerifier(issuer.Epoch, issuer.PublicKey())
	if err != nil {
		return nil, err
	}
	return &IssuerHTTPServer{
		Issuer:          issuer,
		Authority:       authority,
		Verifier:        verifier,
		VoucherVerifier: vv,
		signedDir:       sd,
		usedReceipt:     make(map[string]struct{}),
	}, nil
}

func (s *IssuerHTTPServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/v1/directory", s.handleDirectory)
	mux.HandleFunc("/v1/vouchers/blind-sign", s.handleBlindSign)
	mux.HandleFunc("/v1/vouchers/verify", s.handleVoucherVerify)
	return mux
}

// handleVoucherVerify allows downstream services (e.g. Mothra api.tsotchke.ai/v1 Zero-Knowledge Inference)
// to verify and redeem an unblinded RFC 9474 AccessVoucher in RAM without ever learning who paid for it.
func (s *IssuerHTTPServer) handleVoucherVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var v AccessVoucher
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&v); err != nil {
		http.Error(w, "invalid voucher json", http.StatusBadRequest)
		return
	}
	if err := s.VoucherVerifier.Redeem(&v); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	nh := sha3.Sum256(v.PreparedMessage)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"valid":         true,
		"epoch":         v.Epoch,
		"nullifierHash": hex.EncodeToString(nh[:]),
	})
}

func (s *IssuerHTTPServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":           true,
		"service":      "qveil-issuer",
		"epoch":        s.Issuer.Epoch,
		"authorityId":  s.Authority.IDHex,
		"blindScheme":  "RFC9474-RSABSSA-SHA384-PSS-Randomized",
		"directorySig": "Ed25519+ML-DSA-87",
	})
}

func (s *IssuerHTTPServer) handleDirectory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	sd := s.signedDir
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(sd)
}

type blindSignReq struct {
	PaymentReceipt  string   `json:"paymentReceipt"`
	BlindedMessages []string `json:"blindedMessages"` // base64-encoded RFC 9474 blinded messages
}

type blindSignResp struct {
	Epoch           string   `json:"epoch"`
	BlindSignatures []string `json:"blindSignatures"` // base64-encoded RFC 9474 blind signatures
}

func (s *IssuerHTTPServer) handleBlindSign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req blindSignReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1*1024*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json request", http.StatusBadRequest)
		return
	}
	if len(req.BlindedMessages) == 0 || len(req.BlindedMessages) > 32 {
		http.Error(w, "blindedMessages must contain 1..32 items", http.StatusBadRequest)
		return
	}

	quota, receiptID, err := s.Verifier.VerifyPayment(r.Context(), req.PaymentReceipt)
	if err != nil {
		http.Error(w, "payment verification failed: "+err.Error(), http.StatusPaymentRequired)
		return
	}
	if len(req.BlindedMessages) > quota {
		http.Error(w, fmt.Sprintf("requested %d vouchers, receipt quota is %d", len(req.BlindedMessages), quota), http.StatusBadRequest)
		return
	}

	// Mark payment receipt spent in RAM (hashed) so one payment cannot mint unlimited blind vouchers
	rh := sha3.Sum256([]byte(receiptID))
	receiptKey := hex.EncodeToString(rh[:])

	s.mu.Lock()
	if _, used := s.usedReceipt[receiptKey]; used {
		s.mu.Unlock()
		http.Error(w, "payment receipt already redeemed", http.StatusConflict)
		return
	}
	s.usedReceipt[receiptKey] = struct{}{}
	s.mu.Unlock()

	sigs := make([]string, 0, len(req.BlindedMessages))
	for _, b64 := range req.BlindedMessages {
		blinded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			http.Error(w, "invalid base64 blindedMessage", http.StatusBadRequest)
			return
		}
		sig, err := s.Issuer.BlindSign(blinded)
		if err != nil {
			http.Error(w, "blind signing failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		sigs = append(sigs, base64.StdEncoding.EncodeToString(sig))
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(blindSignResp{
		Epoch:           s.Issuer.Epoch,
		BlindSignatures: sigs,
	})
}
