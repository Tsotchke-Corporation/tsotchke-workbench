package qveil

import (
	"bytes"
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// ONE-TIME SOLANA STEALTH DEPOSIT INVOICES (ON-CHAIN PAYMENT PRIVACY)
//
// Defeats Solscan / chain-analytics clustering of Q-Veil buyers:
//   1. Every purchase gets a brand-new, unlinkable one-time Ed25519 Solana
//      deposit address derived deterministically from (MasterSeed, InvoiceID,
//      ClaimCommit). On-chain observers see ONLY Wallet -> RandomFreshAddress
//      — NEVER the public Q-Veil Squads treasury!
//   2. Anti-front-running WITHOUT exposing main wallet or requiring signMessage:
//      The buyer generates a 32-byte local `claimSecret` and sends only
//      `claimCommit = SHA3-256("qveil-stealth-claim-v1:" || claimSecret)` when
//      creating the invoice. Anyone (including CEX withdrawals, hardware wallets,
//      or burners) can fund the stealth address, and ONLY the holder of
//      `claimSecret` can redeem `stealthclaim:<invoiceId>:<txSig>:<claimSecretHex>`.
//   3. Locked 30-minute 25%-off $TSOTCHKE quote eliminates post-payment slippage
//      downgrades and price-option arbitrage (Astra H7).
//   4. Sweeper recovers the exact one-time Ed25519 private key offline from
//      (MasterSeed, InvoiceID, ClaimCommit) and sweeps into Squads on a
//      randomized Poisson delay (hours later) to break timing correlation.
// ============================================================================

const (
	StealthInvoiceTTL       = 30 * time.Minute
	StealthMaxActiveInvoice = 10000
)

// StealthInvoice represents a locked, privacy-preserving one-time Solana deposit quote.
type StealthInvoice struct {
	InvoiceID      string `json:"invoiceId"`
	PackID         string `json:"packId"`
	VoucherQuota   int    `json:"voucherQuota"`
	StealthAddress string `json:"stealthAddress"` // Unique one-time Base58 Solana address (never reused!)
	TokenMint      string `json:"tokenMint"`
	RequiredUnits  uint64 `json:"requiredUnits"` // 6-decimal SPL base units (locked for TTL)
	RequiredTokens string `json:"requiredTokens"`
	SpotPriceUSD   float64 `json:"spotPriceUsd"`
	ClaimCommitHex string `json:"claimCommitHex"` // SHA3-256("qveil-stealth-claim-v1:" || claimSecret)
	CreatedAtUnix  int64  `json:"createdAtUnix"`
	ExpiresAtUnix  int64  `json:"expiresAtUnix"`
	FundedTxSig    string `json:"fundedTxSig,omitempty"`
}

// StealthInvoiceStore derives unlinkable one-time Solana stealth addresses and verifies
// `stealthclaim:<invoiceId>:<txSig>:<claimSecretHex>` receipts against finalized Solana RPC.
type StealthInvoiceStore struct {
	MasterSeed       []byte // 32-byte secret seed (persisted in keystore / env; never exposed)
	RPCURL           string
	TokenMintAddress string
	PriceOracle      *TokenPriceOracle
	HTTPClient       *http.Client

	mu          sync.RWMutex
	invoices    map[string]*StealthInvoice
	journalPath string
}

// AttachInvoiceJournal binds a crash-safe append-only JSONL journal so active & funded
// stealth invoices survive issuer restarts/redeploys cleanly.
func (s *StealthInvoiceStore) AttachInvoiceJournal(path string) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.journalPath = path
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var inv StealthInvoice
		if json.Unmarshal([]byte(line), &inv) == nil && inv.InvoiceID != "" {
			cp := inv
			s.invoices[inv.InvoiceID] = &cp
		}
	}
	return sc.Err()
}

func (s *StealthInvoiceStore) appendJournalLocked(inv *StealthInvoice) {
	if s.journalPath == "" || inv == nil {
		return
	}
	b, err := json.Marshal(inv)
	if err != nil {
		return
	}
	f, err := os.OpenFile(s.journalPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND|os.O_SYNC, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
}

// NewStealthInvoiceStore constructs a stealth invoice manager backed by a 32-byte master seed.
func NewStealthInvoiceStore(masterSeed []byte, rpcURL, tokenMint string, oracle *TokenPriceOracle) *StealthInvoiceStore {
	seed := make([]byte, 32)
	if len(masterSeed) >= 32 {
		copy(seed, masterSeed[:32])
	} else if len(masterSeed) > 0 {
		h := sha3.Sum256(masterSeed)
		copy(seed, h[:])
	} else {
		_, _ = io.ReadFull(rand.Reader, seed)
	}
	if rpcURL == "" {
		rpcURL = "https://api.mainnet-beta.solana.com"
	}
	if tokenMint == "" {
		tokenMint = "4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump"
	}
	if oracle == nil {
		oracle = NewTSOTCHKEPriceOracle(tokenMint)
	}
	return &StealthInvoiceStore{
		MasterSeed:       seed,
		RPCURL:           rpcURL,
		TokenMintAddress: tokenMint,
		PriceOracle:      oracle,
		HTTPClient:       &http.Client{Timeout: 10 * time.Second},
		invoices:         make(map[string]*StealthInvoice),
	}
}

// ComputeStealthClaimCommit returns hex(SHA-256("qveil-stealth-claim-v1:" || claimSecret)).
// Uses SHA-256 so browsers compute the exact commitment natively via WebCrypto crypto.subtle.digest
// with 128-bit post-quantum preimage security (Grover's on 256-bit secret) and zero JS dependencies.
func ComputeStealthClaimCommit(claimSecret []byte) string {
	h := sha256.New()
	h.Write([]byte("qveil-stealth-claim-v1:"))
	h.Write(claimSecret)
	return hex.EncodeToString(h.Sum(nil))
}

// DeriveStealthKeypair deterministically derives the one-time Ed25519 Solana keypair for an invoice.
// The offline sweeper uses this exact function to sweep funded stealth addresses into Squads later.
func (s *StealthInvoiceStore) DeriveStealthKeypair(invoiceID, claimCommitHex string) (ed25519.PublicKey, ed25519.PrivateKey) {
	mac := hmac.New(newSha3Hash, s.MasterSeed)
	mac.Write([]byte("qveil-solana-stealth-v1:"))
	mac.Write([]byte(invoiceID))
	mac.Write([]byte(":"))
	mac.Write([]byte(strings.ToLower(claimCommitHex)))
	seed := mac.Sum(nil) // 32 bytes
	priv := ed25519.NewKeyFromSeed(seed)
	zeroBytes(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv
}

// encodeBase58 encodes bytes to Bitcoin/Solana Base58 without external dependencies.
func encodeBase58(input []byte) string {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	if len(input) == 0 {
		return ""
	}
	zeros := 0
	for zeros < len(input) && input[zeros] == 0 {
		zeros++
	}
	// Base58 expansion factor is <= 138/100 + 1
	size := (len(input)-zeros)*138/100 + 1
	buf := make([]byte, size)
	length := 0
	for _, b := range input[zeros:] {
		carry := int(b)
		i := 0
		for j := size - 1; (carry != 0 || i < length) && j >= 0; j, i = j-1, i+1 {
			carry += 256 * int(buf[j])
			buf[j] = byte(carry % 58)
			carry /= 58
		}
		length = i
	}
	start := size - length
	for start < size && buf[start] == 0 {
		start++
	}
	out := make([]byte, zeros+(size-start))
	for i := 0; i < zeros; i++ {
		out[i] = '1'
	}
	for i := start; i < size; i++ {
		out[zeros+i-start] = alphabet[buf[i]]
	}
	return string(out)
}

// CreateInvoice creates a locked 30-minute one-time stealth deposit invoice for the requested pack.
func (s *StealthInvoiceStore) CreateInvoice(ctx context.Context, packID, claimCommitHex string) (*StealthInvoice, error) {
	commit := strings.ToLower(strings.TrimSpace(claimCommitHex))
	if len(commit) != 64 {
		return nil, errors.New("claimCommitHex must be 64 hex chars (SHA3-256)")
	}
	if _, err := hex.DecodeString(commit); err != nil {
		return nil, errors.New("invalid hex in claimCommitHex")
	}

	var usdCents int64
	var quota int
	switch strings.ToLower(strings.TrimSpace(packID)) {
	case "30day", "monthly", "30":
		packID = "30day"
		usdCents = 900
		quota = 30
	case "1year", "annual", "365":
		packID = "1year"
		usdCents = 7900
		quota = 365
	case "zk_starter", "20":
		packID = "zk_starter"
		usdCents = 1000
		quota = 20
	case "zk_pro", "125":
		packID = "zk_pro"
		usdCents = 5000
		quota = 125
	default:
		return nil, errors.New("unsupported packId (use 30day, 1year, zk_starter, or zk_pro)")
	}

	units, tokensFloat, spotUSD, err := s.PriceOracle.QuoteDiscountedUnits(ctx, usdCents, 25)
	if err != nil || spotUSD <= 0 || units == 0 {
		return nil, errors.New("live $TSOTCHKE price oracle unavailable — retry shortly (fail-closed)")
	}

	var idBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, idBytes[:]); err != nil {
		return nil, err
	}
	invoiceID := hex.EncodeToString(idBytes[:])
	pub, priv := s.DeriveStealthKeypair(invoiceID, commit)
	zeroBytes(priv)
	stealthAddr := encodeBase58(pub)

	now := time.Now().UTC()
	inv := &StealthInvoice{
		InvoiceID:      invoiceID,
		PackID:         packID,
		VoucherQuota:   quota,
		StealthAddress: stealthAddr,
		TokenMint:      s.TokenMintAddress,
		RequiredUnits:  units,
		RequiredTokens: fmt.Sprintf("%.0f", tokensFloat),
		SpotPriceUSD:   spotUSD,
		ClaimCommitHex: commit,
		CreatedAtUnix:  now.Unix(),
		ExpiresAtUnix:  now.Add(StealthInvoiceTTL).Unix(),
	}

	s.mu.Lock()
	// Evict expired invoices when map grows large
	if len(s.invoices) >= StealthMaxActiveInvoice {
		nowUnix := now.Unix()
		for k, v := range s.invoices {
			if v.ExpiresAtUnix < nowUnix {
				delete(s.invoices, k)
			}
		}
	}
	s.invoices[invoiceID] = inv
	s.appendJournalLocked(inv)
	s.mu.Unlock()

	cp := *inv
	return &cp, nil
}

// VerifyPayment implements PaymentVerifier for `stealthclaim:<invoiceId>:<txSig>:<claimSecretHex>` receipts.
func (s *StealthInvoiceStore) VerifyPayment(ctx context.Context, rawReceipt string) (int, string, error) {
	if !strings.HasPrefix(rawReceipt, "stealthclaim:") {
		return 0, "", errors.New("not a stealthclaim receipt")
	}
	parts := strings.SplitN(rawReceipt, ":", 4)
	if len(parts) != 4 || len(parts[1]) != 32 || len(parts[2]) < 32 || len(parts[3]) != 64 {
		return 0, "", errors.New("malformed stealthclaim:<invoiceId>:<txSig>:<claimSecretHex> receipt")
	}
	invoiceID, txSig, secretHex := parts[1], parts[2], parts[3]
	secretBytes, err := hex.DecodeString(secretHex)
	if err != nil || len(secretBytes) != 32 {
		return 0, "", errors.New("claimSecretHex must be 32 bytes (64 hex chars)")
	}

	s.mu.RLock()
	inv, ok := s.invoices[invoiceID]
	var invCopy StealthInvoice
	if ok {
		invCopy = *inv
	}
	s.mu.RUnlock()
	if !ok {
		return 0, "", errors.New("stealth invoice not found or expired")
	}
	if time.Now().UTC().Unix() > invCopy.ExpiresAtUnix+300 { // 5-min finality grace beyond expiry
		return 0, "", errors.New("stealth invoice expired")
	}

	// Constant-time preimage verification: ONLY the invoice creator holding claimSecret can claim!
	computedCommit := ComputeStealthClaimCommit(secretBytes)
	if subtle.ConstantTimeCompare([]byte(computedCommit), []byte(invCopy.ClaimCommitHex)) != 1 {
		return 0, "", errors.New("FAIL-CLOSED: claimSecret does not match stealth invoice commitment (front-run blocked)")
	}

	// Verify finalized Solana transaction credited invCopy.StealthAddress with >= 99% of locked RequiredUnits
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
				Err              any `json:"err"`
				PreTokenBalances []struct {
					Mint          string `json:"mint"`
					Owner         string `json:"owner"`
					UITokenAmount struct {
						Amount string `json:"amount"`
					} `json:"uiTokenAmount"`
				} `json:"preTokenBalances"`
				PostTokenBalances []struct {
					Mint          string `json:"mint"`
					Owner         string `json:"owner"`
					UITokenAmount struct {
						Amount string `json:"amount"`
					} `json:"uiTokenAmount"`
				} `json:"postTokenBalances"`
			} `json:"meta"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.Result == nil || parsed.Result.Meta == nil {
		return 0, "", errors.New("stealth transaction not finalized or not found")
	}
	if parsed.Result.Meta.Err != nil {
		return 0, "", errors.New("stealth Solana transaction failed on-chain")
	}

	var preTotal, postTotal uint64
	for _, b := range parsed.Result.Meta.PreTokenBalances {
		if b.Owner == invCopy.StealthAddress && b.Mint == invCopy.TokenMint {
			if v, pErr := strconv.ParseUint(b.UITokenAmount.Amount, 10, 64); pErr == nil {
				preTotal += v
			}
		}
	}
	for _, b := range parsed.Result.Meta.PostTokenBalances {
		if b.Owner == invCopy.StealthAddress && b.Mint == invCopy.TokenMint {
			if v, pErr := strconv.ParseUint(b.UITokenAmount.Amount, 10, 64); pErr == nil {
				postTotal += v
			}
		}
	}
	minRequired := (invCopy.RequiredUnits * 99) / 100
	if postTotal <= preTotal || (postTotal-preTotal) < minRequired {
		return 0, "", fmt.Errorf("stealth address %s did not receive required %d base units of %s", invCopy.StealthAddress, minRequired, invCopy.TokenMint)
	}

	// Record funded tx signature so the delayed Poisson sweeper knows which stealth addresses hold funds
	s.mu.Lock()
	if cur, exists := s.invoices[invoiceID]; exists {
		cur.FundedTxSig = txSig
		s.appendJournalLocked(cur)
	}
	s.mu.Unlock()

	// Canonical receipt ID matches SolanaTreasuryVerifier ("solana:"+txSig) so one tx can NEVER be double-claimed!
	return invCopy.VoucherQuota, "solana:" + txSig, nil
}

// handleStealthInvoiceCreate serves POST /v1/billing/stealth-invoice to generate an unlinkable
// one-time Solana stealth deposit address bound to the client's local SHA3-256(claimSecret).
func (s *IssuerHTTPServer) handleStealthInvoiceCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.StealthInvoices == nil {
		http.Error(w, "stealth billing not configured", http.StatusServiceUnavailable)
		return
	}
	if s.bridgeRateLimiter != nil && !s.bridgeRateLimiter.Allow(clientIPFromRequest(r)) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	var req struct {
		PackID         string `json:"packId"`
		ClaimCommitHex string `json:"claimCommitHex"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	inv, err := s.StealthInvoices.CreateInvoice(r.Context(), req.PackID, req.ClaimCommitHex)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(inv)
}
