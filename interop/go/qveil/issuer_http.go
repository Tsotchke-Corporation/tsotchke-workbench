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
	"strconv"
	"strings"
	"sync"
	"time"
)

// PaymentVerifier verifies a commercial payment receipt (fiat checkout token or Solana $TSOTCHKE tx signature)
// and returns the number of blind VPN vouchers entitled by that payment.
type PaymentVerifier interface {
	VerifyPayment(ctx context.Context, receipt string) (voucherQuota int, receiptID string, err error)
}

// SolanaTreasuryVerifier verifies finalized Solana transactions paying the configured treasury address via JSON-RPC.
// Strictly verifies actual positive SOL lamport delta or SPL token balance delta credited to TreasuryAddress
// (defeats 0-lamport Memo-spoofing / read-only account-key injection free-mint attacks).
type SolanaTreasuryVerifier struct {
	RPCURL          string
	TreasuryAddress string
	MinLamports     uint64 // minimum SOL lamport increase credited to TreasuryAddress (default 1 if MinTokenUnits == 0)
	VouchersPerTx   int
	HTTPClient      *http.Client
}

func (s *SolanaTreasuryVerifier) VerifyPayment(ctx context.Context, txSig string) (int, string, error) {
	if len(txSig) < 32 || txSig != strings.TrimSpace(txSig) {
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
	var parsed struct {
		Result *struct {
			Meta *struct {
				Err          any      `json:"err"`
				PreBalances  []uint64 `json:"preBalances"`
				PostBalances []uint64 `json:"postBalances"`
				PreTokenBalances []struct {
					Owner         string `json:"owner"`
					UITokenAmount struct {
						Amount string `json:"amount"`
					} `json:"uiTokenAmount"`
				} `json:"preTokenBalances"`
				PostTokenBalances []struct {
					Owner         string `json:"owner"`
					UITokenAmount struct {
						Amount string `json:"amount"`
					} `json:"uiTokenAmount"`
				} `json:"postTokenBalances"`
			} `json:"meta"`
			Transaction *struct {
				Message *struct {
					AccountKeys []json.RawMessage `json:"accountKeys"`
				} `json:"message"`
			} `json:"transaction"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.Result == nil || parsed.Result.Meta == nil {
		return 0, "", errors.New("transaction not finalized or not found")
	}
	if parsed.Result.Meta.Err != nil {
		return 0, "", errors.New("Solana transaction failed on-chain")
	}

	// Verify positive SOL lamport credit to TreasuryAddress
	minLamports := s.MinLamports
	if minLamports == 0 {
		minLamports = 1
	}
	credited := false
	if parsed.Result.Transaction != nil && parsed.Result.Transaction.Message != nil {
		keys := parsed.Result.Transaction.Message.AccountKeys
		pre := parsed.Result.Meta.PreBalances
		post := parsed.Result.Meta.PostBalances
		for i, rawKey := range keys {
			var pubkey string
			if err := json.Unmarshal(rawKey, &pubkey); err != nil {
				var obj struct {
					Pubkey string `json:"pubkey"`
				}
				if err2 := json.Unmarshal(rawKey, &obj); err2 == nil {
					pubkey = obj.Pubkey
				}
			}
			if pubkey == s.TreasuryAddress && i < len(pre) && i < len(post) {
				if post[i] > pre[i] && (post[i]-pre[i]) >= minLamports {
					credited = true
					break
				}
			}
		}
	}
	// Also check SPL token balance credit to TreasuryAddress owner (e.g., $TSOTCHKE SPL transfer)
	if !credited && len(parsed.Result.Meta.PostTokenBalances) > 0 {
		var preTotal, postTotal uint64
		for _, b := range parsed.Result.Meta.PreTokenBalances {
			if b.Owner == s.TreasuryAddress {
				if v, err := strconv.ParseUint(b.UITokenAmount.Amount, 10, 64); err == nil {
					preTotal += v
				}
			}
		}
		for _, b := range parsed.Result.Meta.PostTokenBalances {
			if b.Owner == s.TreasuryAddress {
				if v, err := strconv.ParseUint(b.UITokenAmount.Amount, 10, 64); err == nil {
					postTotal += v
				}
			}
		}
		if postTotal > preTotal && (postTotal-preTotal) >= minLamports {
			credited = true
		}
	}
	if !credited {
		return 0, "", errors.New("transaction did not credit configured Squads treasury with required positive balance delta")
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

	mu             sync.RWMutex
	signedDir      *SignedDirectory
	usedReceipt    map[string]struct{}
	receiptJournal *NullifierJournal
}

// AttachNullifierJournals binds crash-safe append-only SHA3-256 WALs for spent voucher nullifiers
// and spent payment receipts so SIGKILL/power-loss restarts cannot trigger double-spend arbitrage.
func (s *IssuerHTTPServer) AttachNullifierJournals(voucherWAL, receiptWAL *NullifierJournal) {
	if s.VoucherVerifier != nil && voucherWAL != nil {
		s.VoucherVerifier.AttachNullifierJournal(voucherWAL)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.receiptJournal = receiptWAL
	if receiptWAL != nil {
		receiptWAL.mu.Lock()
		for k := range receiptWAL.seen {
			s.usedReceipt[k] = struct{}{}
		}
		receiptWAL.mu.Unlock()
	}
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

	// Pre-decode all blinded messages BEFORE burning the payment receipt so a malformed request
	// never destroys a user's valid Stripe/Solana payment!
	decodedMsgs := make([][]byte, 0, len(req.BlindedMessages))
	for _, b64 := range req.BlindedMessages {
		blinded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			http.Error(w, "invalid base64 blindedMessage", http.StatusBadRequest)
			return
		}
		decodedMsgs = append(decodedMsgs, blinded)
	}

	// Sign all blinded messages first before committing receipt spend (validates degenerate RSA inputs too)
	sigs := make([]string, 0, len(decodedMsgs))
	for _, blinded := range decodedMsgs {
		sig, err := s.Issuer.BlindSign(blinded)
		if err != nil {
			http.Error(w, "blind signing failed: "+err.Error(), http.StatusBadRequest)
			return
		}
		sigs = append(sigs, base64.StdEncoding.EncodeToString(sig))
	}

	// Atomically mark payment receipt spent (RAM + optional crash-safe WAL) ONLY after signing succeeds
	rh := sha3.Sum256([]byte(receiptID))
	receiptKey := hex.EncodeToString(rh[:])

	s.mu.Lock()
	if _, used := s.usedReceipt[receiptKey]; used {
		s.mu.Unlock()
		http.Error(w, "payment receipt already redeemed", http.StatusConflict)
		return
	}
	if s.receiptJournal != nil {
		ok, err := s.receiptJournal.MarkSpent(receiptKey)
		if err != nil {
			s.mu.Unlock()
			http.Error(w, "receipt journal write failed", http.StatusInternalServerError)
			return
		}
		if !ok {
			s.usedReceipt[receiptKey] = struct{}{}
			s.mu.Unlock()
			http.Error(w, "payment receipt already redeemed", http.StatusConflict)
			return
		}
	}
	s.usedReceipt[receiptKey] = struct{}{}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(blindSignResp{
		Epoch:           s.Issuer.Epoch,
		BlindSignatures: sigs,
	})
}
