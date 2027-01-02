package qveil

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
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
// Strictly verifies actual positive SOL lamport delta OR pinned SPL token mint balance delta credited to
// TreasuryAddress (defeats both 0-lamport Memo-spoofing AND worthless fake-SPL scam-token spoofing!).
type SolanaTreasuryVerifier struct {
	RPCURL                       string
	TreasuryAddress              string
	TokenMintAddress             string            // Required exact SPL mint address (e.g. $TSOTCHKE mint) to accept SPL token transfers
	MinLamports                  uint64            // Minimum SOL lamport increase credited to TreasuryAddress (default 1)
	MinTokenUnits                uint64            // Minimum SPL base-unit increase for TokenMintAddress (defaults to MinLamports if 0)
	VouchersPerTx                int               // Base starter tier quota (default 10)
	PriceOracle                  *TokenPriceOracle // Optional live 25%-off oracle for automatic 30-Day (30) & 1-Year (365) tier upgrades
	AllowLegacyUnauthenticatedTx bool              // Default false (FAIL-CLOSED): requires solclaim:<txSig>:<ed25519SigB64> payer proof against front-running
	HTTPClient                   *http.Client
}

// decodeBase58 decodes a Bitcoin/Solana base58 string without external dependencies.
func decodeBase58(s string) ([]byte, error) {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	if s == "" {
		return nil, errors.New("empty base58 string")
	}
	res := []byte{0}
	for i := 0; i < len(s); i++ {
		idx := strings.IndexByte(alphabet, s[i])
		if idx < 0 {
			return nil, errors.New("invalid base58 character")
		}
		carry := idx
		for j := len(res) - 1; j >= 0; j-- {
			carry += int(res[j]) * 58
			res[j] = byte(carry & 0xff)
			carry >>= 8
		}
		for carry > 0 {
			res = append([]byte{byte(carry & 0xff)}, res...)
			carry >>= 8
		}
	}
	// Strip leading zero placeholder if any, then prepend leading '1' zero bytes
	start := 0
	for start < len(res) && res[start] == 0 {
		start++
	}
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	out := make([]byte, zeros+len(res)-start)
	copy(out[zeros:], res[start:])
	return out, nil
}

// verifySolanaClaimProof verifies that the caller controls the transaction's fee-payer Ed25519 key
// by checking ed25519.Verify(feePayerPub, "qveil-claim-v1:"+txSig, claimSig). Defeats on-chain front-running!
func verifySolanaClaimProof(feePayerBase58, txSig, sigB64 string) error {
	pubBytes, err := decodeBase58(feePayerBase58)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return errors.New("invalid Solana fee-payer public key")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return errors.New("invalid base64 Ed25519 claim signature")
	}
	msg := []byte("qveil-claim-v1:" + txSig)
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sigBytes) {
		return errors.New("FAIL-CLOSED: wallet claim signature does not match transaction fee-payer (front-run blocked)")
	}
	return nil
}

func (s *SolanaTreasuryVerifier) VerifyPayment(ctx context.Context, rawReceipt string) (int, string, error) {
	if rawReceipt != strings.TrimSpace(rawReceipt) || len(rawReceipt) < 32 {
		return 0, "", errors.New("invalid Solana payment receipt")
	}
	txSig := rawReceipt
	claimSigB64 := ""
	if strings.HasPrefix(rawReceipt, "solclaim:") {
		parts := strings.SplitN(rawReceipt, ":", 3)
		if len(parts) != 3 || len(parts[1]) < 32 || parts[2] == "" {
			return 0, "", errors.New("malformed solclaim:<txSig>:<ed25519SigB64> receipt")
		}
		txSig = parts[1]
		claimSigB64 = parts[2]
	} else if !s.AllowLegacyUnauthenticatedTx {
		return 0, "", errors.New("anti-front-run protection: Solana claims require wallet signature format solclaim:<txSig>:<ed25519SigB64> signing 'qveil-claim-v1:<txSig>'")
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

	// Anti-front-run payer ownership check: AccountKeys[0] is always the Solana transaction fee-payer/signer.
	if claimSigB64 != "" {
		if parsed.Result.Transaction == nil || parsed.Result.Transaction.Message == nil || len(parsed.Result.Transaction.Message.AccountKeys) == 0 {
			return 0, "", errors.New("transaction missing fee-payer account key")
		}
		rawFirst := parsed.Result.Transaction.Message.AccountKeys[0]
		var feePayer string
		if err := json.Unmarshal(rawFirst, &feePayer); err != nil {
			var obj struct {
				Pubkey string `json:"pubkey"`
			}
			if err2 := json.Unmarshal(rawFirst, &obj); err2 == nil {
				feePayer = obj.Pubkey
			}
		}
		if err := verifySolanaClaimProof(feePayer, txSig, claimSigB64); err != nil {
			return 0, "", err
		}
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
	// Also check SPL token balance credit to TreasuryAddress ONLY for the pinned TokenMintAddress
	// (prevents attackers from minting worthless fake SPL scam tokens and sending them to TreasuryAddress!)
	var creditedTokenDelta uint64
	if !credited && s.TokenMintAddress != "" && len(parsed.Result.Meta.PostTokenBalances) > 0 {
		minTokens := s.MinTokenUnits
		if minTokens == 0 {
			minTokens = minLamports
		}
		var preTotal, postTotal uint64
		for _, b := range parsed.Result.Meta.PreTokenBalances {
			if b.Owner == s.TreasuryAddress && b.Mint == s.TokenMintAddress {
				if v, err := strconv.ParseUint(b.UITokenAmount.Amount, 10, 64); err == nil {
					preTotal += v
				}
			}
		}
		for _, b := range parsed.Result.Meta.PostTokenBalances {
			if b.Owner == s.TreasuryAddress && b.Mint == s.TokenMintAddress {
				if v, err := strconv.ParseUint(b.UITokenAmount.Amount, 10, 64); err == nil {
					postTotal += v
				}
			}
		}
		if postTotal > preTotal && (postTotal-preTotal) >= minTokens {
			credited = true
			creditedTokenDelta = postTotal - preTotal
		}
	}
	if !credited {
		return 0, "", errors.New("transaction did not credit configured Squads treasury with required positive balance delta")
	}
	quota := s.VouchersPerTx
	if quota <= 0 {
		quota = 10
	}
	// Automatic 25%-off oracle tier upgrade (with 5% confirmation slippage grace).
	// FAIL-CLOSED: require a positive live/cached spotUSD > 0 so an offline fallback quote
	// NEVER collapses starter payments into the 365-day annual tier!
	if creditedTokenDelta > 0 && s.PriceOracle != nil {
		if u1y, _, spot1y, err := s.PriceOracle.QuoteDiscountedUnits(ctx, 7900, 25); err == nil && spot1y > 0 && u1y > 0 && creditedTokenDelta >= (u1y*95)/100 {
			quota = 365
		} else if u30, _, spot30, err := s.PriceOracle.QuoteDiscountedUnits(ctx, 900, 25); err == nil && spot30 > 0 && u30 > 0 && creditedTokenDelta >= (u30*95)/100 {
			quota = 30
		}
	}
	return quota, "solana:" + txSig, nil
}

// IssuerHTTPServer serves the dual-signed (Ed25519 + SLH-DSA + ML-DSA-87) Relay Directory,
// the RFC 9474 blind-voucher minting/verification API, and the official Stripe Checkout webhook.
type IssuerHTTPServer struct {
	Issuer              *VoucherIssuer
	TrialIssuer         *VoucherIssuer             // Optional isolated RSA blind-signing key for free PoW trial vouchers (zero paid-key mixing)
	Authority           *ScopedIdentity
	Verifier            PaymentVerifier
	VoucherVerifier     *VoucherVerifier           // Active-epoch verifier
	MultiEpoch          *MultiEpochVoucherVerifier // Supports live month-end epoch rollover grace windows
	PQVerifier          *PQVoucherVerifier         // 100% Post-Quantum (Zero-RSA) Merkle anonymous voucher verifier
	ShieldedPool        *PQShieldedPool            // Layer 4 PUC Post-Quantum Shielded Note Pool (/v1/puc/shielded/*)
	CreditKeys          *DenominatedKeyDirectory   // Fixed-denomination RFC 9474 keys ($10/$1/$0.10/$0.01)
	CreditLedger        *BlindCreditLedger         // Universal metered reservation + blind-change settlement ledger
	RelayBondVerifier   *SolanaRelayBondVerifier   // Sybil-resistant DePIN relay operator bond verifier (role == 1)
	WhisperDeadDrop     *WhisperDeadDropServer     // Zero-metadata RAM-only Q-Veil Whisper async mailbox relay
	BridgeDistributor   *BridgeDistributor         // Optional v1.4.0 voucher-gated partitioned Stealth/REALITY bridge distributor
	PoWVerifier         *PoWTrialVerifier          // Optional server-signed PoW challenge issuer (GET /v1/pow/challenge)
	PriceOracle         *TokenPriceOracle          // Live bounded DexScreener $TSOTCHKE USD spot oracle (25% off quotes)
	StealthInvoices     *StealthInvoiceStore       // One-time unlinkable Solana stealth deposit addresses (POST /v1/billing/stealth-invoice)
	ZKProxy             *ZKInferenceProxy          // Optional zero-knowledge padded LLM inference proxy (/v1/zk/*)
	ComputeServer       *ComputeHTTPServer         // Heterogeneous WebGPU/Metal/Cluster Compute Marketplace (/worker, /v1/compute/*)
	OverlayPeers        *OverlayPeerTable          // Blind-pass-gated, anti-eclipse P2P overlay gossip table (/v1/overlay/*)
	Analytics           *PrivacyAnalytics          // Zero-PII, zero-IP, zero-cookie aggregate operational counters
	AnalyticsToken      []byte                     // Required bearer/cookie secret for admin portal & /v1/analytics (fail-closed 404 if unset)
	AdminPath           string                     // Secret high-entropy URL prefix for the owner-only admin console (e.g. "/_ops-<rand>")
	StripeAPIKey        string                     // Optional sk_live_... / sk_test_... for POST /v1/billing/stripe-checkout
	StripeAPIBase       string                     // Optional override for tests (defaults to https://api.stripe.com)
	PublicURL           string                     // Optional canonical public origin (e.g. https://issuer.tsotchke.net)
	StripeWebhookSecret []byte                     // Optional whsec_... for POST /v1/billing/stripe-webhook
	StripeReceiptSecret []byte                     // Optional HMAC key for minting signed stripe:<id>:<quota>:<mac> receipts
	DefaultStripeQuota  int                        // Deprecated: paid checkouts use the verified plan quota only.
	Subscriptions                        *SubscriptionStore // Zero-account SHA3-256(accessKey) recurring subscription store
	TierRing                             *TierVoucherRing   // Isolated RSA-2048 blind keys per tier (<epoch>:free|pro|sovereign|team)
	WallSharedSecret                     []byte             // Required (>=16 bytes) QVEIL_WALL_SHARED_SECRET on POST /v1/subscriptions/verify (fail-closed 503 if unset)
	AllowUnauthenticatedSubVerifyForTest bool               // Explicit unit-test-only opt-out for /v1/subscriptions/verify fail-closed secret check
	EnforceFreeTierPoW                   bool               // Default true: all pow: blind-sign requests MUST sign with isolated <epoch>:free key

	mu                   sync.RWMutex
	regMu                sync.Mutex
	operatorRelays       map[string]map[string]struct{}
	signedDir            *SignedDirectory
	thresholdDir         *ThresholdSignedDirectory
	dirTTL               time.Duration
	relays               []RelayDescriptor
	prevEpoch            string
	prevRSAPubDER        string
	prober               *DirectoryHealthProber
	bridgeRateLimiter    *IPRateLimiter
	billingRateLimiter   *IPRateLimiter
	subVerifyAuthLimiter *IPRateLimiter
	usedReceipt          map[string]struct{}
	entitlements         *EntitlementLedger
	receiptStore         NullifierStore
	webhookEvents        map[string]struct{}
	webhookEventSeenAt   map[string]time.Time
}

// AttachThresholdDirectory binds a k-of-n ThresholdSignedDirectory served at GET /v1/directory/threshold.
func (s *IssuerHTTPServer) AttachThresholdDirectory(tsd *ThresholdSignedDirectory) {
	s.mu.Lock()
	s.thresholdDir = tsd
	s.mu.Unlock()
}

// AttachHealthProber binds a live DirectoryHealthProber so GET /v1/health/relays reports live relay telemetry.
func (s *IssuerHTTPServer) AttachHealthProber(p *DirectoryHealthProber) {
	s.mu.Lock()
	s.prober = p
	s.mu.Unlock()
}

// CurrentEpoch returns the active billing epoch safely under read lock.
func (s *IssuerHTTPServer) CurrentEpoch() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.Issuer == nil {
		return ""
	}
	return s.Issuer.Epoch
}

// resignDirectoryLocked rebuilds and dual-signs DirectoryPayload (including any attached
// TierRing public keys in TierRSAPubDER) while the caller holds s.mu.Lock().
func (s *IssuerHTTPServer) resignDirectoryLocked() error {
	if s.Authority == nil || s.Issuer == nil {
		return nil
	}
	rsaDER, err := EncodeRSAPublicKeyDER(s.Issuer.PublicKey())
	if err != nil {
		return err
	}
	var tierDER map[string]string
	if s.TierRing != nil {
		tierDER = s.TierRing.PublicKeysDER()
	}
	now := time.Now().UTC()
	ttl := s.dirTTL
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	payload := DirectoryPayload{
		Version:                 "QVEIL-DIR-V1",
		Epoch:                   s.Issuer.Epoch,
		PreviousEpoch:           s.prevEpoch,
		PreviousIssuerRSAPubDER: s.prevRSAPubDER,
		IssuedAtUnix:            now.Unix(),
		ExpiresAtUnix:           now.Add(ttl).Unix(),
		IssuerRSAPubDER:         rsaDER,
		TierRSAPubDER:           tierDER,
		Relays:                  s.relays,
	}
	sd, err := SignDirectory(payload, s.Authority)
	if err != nil {
		return err
	}
	s.signedDir = sd
	return nil
}

// UpdateLiveRelays replaces the active relay set in the directory and re-signs it with Ed25519 + SLH-DSA + ML-DSA-87.
func (s *IssuerHTTPServer) UpdateLiveRelays(live []RelayDescriptor) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := append([]RelayDescriptor(nil), live...)
	prevRelays := s.relays
	s.relays = copied
	if err := s.resignDirectoryLocked(); err != nil {
		s.relays = prevRelays
		return err
	}
	return nil
}

// AttachNullifierStores binds pluggable atomic NullifierStores (e.g. NullifierJournal WAL, Redis SETNX,
// or Postgres CAS) for spent voucher nullifiers and spent payment receipts across multi-replica fleets.
func (s *IssuerHTTPServer) AttachNullifierStores(voucherStore, receiptStore NullifierStore) {
	if s.VoucherVerifier != nil && voucherStore != nil {
		s.VoucherVerifier.AttachNullifierStore(voucherStore)
	}
	if s.PQVerifier != nil && voucherStore != nil {
		s.PQVerifier.AttachNullifierStore(voucherStore)
	}
	if s.MultiEpoch != nil && voucherStore != nil {
		s.MultiEpoch.AttachNullifierStore(voucherStore)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.receiptStore = receiptStore
	if j, ok := receiptStore.(*NullifierJournal); ok && j != nil {
		j.mu.Lock()
		for k := range j.seen {
			s.usedReceipt[k] = struct{}{}
		}
		walPath := j.path
		j.mu.Unlock()
		if walPath != "" && s.entitlements != nil {
			_ = s.entitlements.AttachWAL(walPath + ".entitlements.jsonl")
		}
		if walPath != "" && (s.Subscriptions == nil || s.Subscriptions.path == "") {
			if subStore, err := OpenSubscriptionStore(walPath + ".subscriptions.jsonl"); err == nil {
				s.Subscriptions = subStore
			}
		}
	}
}

// AttachNullifierJournals binds crash-safe append-only SHA3-256 WALs for spent voucher nullifiers
// and spent payment receipts so SIGKILL/power-loss restarts cannot trigger double-spend arbitrage.
func (s *IssuerHTTPServer) AttachNullifierJournals(voucherWAL, receiptWAL *NullifierJournal) {
	s.AttachNullifierStores(voucherWAL, receiptWAL)
}

// PreviousMonthEpoch returns the previous YYYY-MM epoch for a valid YYYY-MM string (e.g. "2027-01" -> "2026-12").
func PreviousMonthEpoch(epoch string) string {
	t, err := time.Parse("2006-01", epoch)
	if err != nil {
		return ""
	}
	return t.AddDate(0, -1, 0).Format("2006-01")
}

// RotateEpoch transitions qveil-issuer to a new billing epoch while optionally retaining the previous
// epoch in MultiEpochVoucherVerifier's grace window and re-signing the Relay Directory.
func (s *IssuerHTTPServer) RotateEpoch(newIssuer *VoucherIssuer, keepPrevEpoch bool) error {
	if newIssuer == nil {
		return errors.New("newIssuer is required")
	}
	rsaDER, err := EncodeRSAPublicKeyDER(newIssuer.PublicKey())
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prevEpoch := s.Issuer.Epoch
	var prevPub *rsa.PublicKey
	var prevDER string
	if keepPrevEpoch && prevEpoch != "" && prevEpoch != newIssuer.Epoch && s.Issuer != nil {
		prevPub = s.Issuer.PublicKey()
		prevDER, _ = EncodeRSAPublicKeyDER(prevPub)
	}
	if err := s.MultiEpoch.AddEpoch(newIssuer.Epoch, newIssuer.PublicKey()); err != nil {
		return err
	}
	if !keepPrevEpoch && prevEpoch != newIssuer.Epoch {
		s.MultiEpoch.RemoveEpoch(prevEpoch)
		for _, tier := range AllVoucherTiers {
			s.MultiEpoch.RemoveEpoch(FormatTierEpoch(prevEpoch, tier))
		}
	}
	if s.TierRing != nil {
		if err := s.TierRing.Rotate(newIssuer.Epoch, newIssuer, keepPrevEpoch); err != nil {
			return err
		}
		if err := s.TierRing.RegisterIntoVerifier(s.MultiEpoch); err != nil {
			return err
		}
	}
	if s.VoucherVerifier != nil {
		_ = s.VoucherVerifier.SetActiveAndGraceEpochs(newIssuer.Epoch, newIssuer.PublicKey(), prevEpoch, prevPub)
	}
	if s.PoWVerifier != nil {
		s.PoWVerifier.SetEpoch(newIssuer.Epoch)
	}
	if s.TrialIssuer != nil {
		cp := *s.TrialIssuer
		cp.Epoch = newIssuer.Epoch
		s.TrialIssuer = &cp
	}
	var tierDER map[string]string
	if s.TierRing != nil {
		tierDER = s.TierRing.PublicKeysDER()
	}
	now := time.Now().UTC()
	payload := DirectoryPayload{
		Version:                 "QVEIL-DIR-V1",
		Epoch:                   newIssuer.Epoch,
		PreviousEpoch:           prevEpoch,
		PreviousIssuerRSAPubDER: prevDER,
		IssuedAtUnix:            now.Unix(),
		ExpiresAtUnix:           now.Add(s.dirTTL).Unix(),
		IssuerRSAPubDER:         rsaDER,
		TierRSAPubDER:           tierDER,
		Relays:                  s.relays,
	}
	if !keepPrevEpoch || prevEpoch == newIssuer.Epoch {
		payload.PreviousEpoch = ""
		payload.PreviousIssuerRSAPubDER = ""
	}
	sd, err := SignDirectory(payload, s.Authority)
	if err != nil {
		return err
	}
	s.Issuer = newIssuer
	s.prevEpoch = payload.PreviousEpoch
	s.prevRSAPubDER = payload.PreviousIssuerRSAPubDER
	s.signedDir = sd
	return nil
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
	prevEpoch := PreviousMonthEpoch(issuer.Epoch)
	prevDER := ""
	if prevEpoch != "" {
		prevDER = rsaDER
	}
	payload := DirectoryPayload{
		Version:                 "QVEIL-DIR-V1",
		Epoch:                   issuer.Epoch,
		PreviousEpoch:           prevEpoch,
		PreviousIssuerRSAPubDER: prevDER,
		IssuedAtUnix:            now.Unix(),
		ExpiresAtUnix:           now.Add(dirTTL).Unix(),
		IssuerRSAPubDER:         rsaDER,
		Relays:                  relays,
	}
	sd, err := SignDirectory(payload, authority)
	if err != nil {
		return nil, err
	}
	vv, err := NewVoucherVerifier(issuer.Epoch, issuer.PublicKey())
	if err != nil {
		return nil, err
	}
	mev := NewMultiEpochVoucherVerifier()
	vv.AttachNullifierStore(mev.store)
	if err := mev.AddEpoch(issuer.Epoch, issuer.PublicKey()); err != nil {
		return nil, err
	}
	if prevEpoch != "" {
		_ = mev.AddEpoch(prevEpoch, issuer.PublicKey())
		_ = vv.SetActiveAndGraceEpochs(issuer.Epoch, issuer.PublicKey(), prevEpoch, issuer.PublicKey())
	}
	pqv, err := NewPQVoucherVerifier(issuer.Epoch, authority.Public().IDHex, 1)
	if err != nil {
		return nil, err
	}
	var wallSecret []byte
	if ws := strings.TrimSpace(os.Getenv("QVEIL_WALL_SHARED_SECRET")); ws != "" {
		wallSecret = []byte(ws)
	}
	return &IssuerHTTPServer{
		Issuer:               issuer,
		Authority:            authority,
		Verifier:             verifier,
		VoucherVerifier:      vv,
		MultiEpoch:           mev,
		PQVerifier:           pqv,
		WhisperDeadDrop:      NewWhisperDeadDropServer(WhisperDefaultBoxTTL),
		OverlayPeers:         NewOverlayPeerTable(vv),
		Analytics:            NewPrivacyAnalytics(),
		DefaultStripeQuota:   10,
		Subscriptions:        NewSubscriptionStore(),
		WallSharedSecret:     wallSecret,
		EnforceFreeTierPoW:   true,
		signedDir:            sd,
		dirTTL:               dirTTL,
		relays:               relays,
		prevEpoch:            prevEpoch,
		prevRSAPubDER:        prevDER,
		bridgeRateLimiter:    NewIPRateLimiter(10, 20),
		billingRateLimiter:   NewIPRateLimiter(60, 120),
		subVerifyAuthLimiter: NewIPRateLimiter(5, 15),
		usedReceipt:          make(map[string]struct{}),
		entitlements:         NewEntitlementLedger(),
		webhookEvents:        make(map[string]struct{}),
		webhookEventSeenAt:   make(map[string]time.Time),
	}, nil
}

func (s *IssuerHTTPServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handlePortal)
	mux.HandleFunc("/og-vpn.jpg", s.handleOGVPNImage)
	mux.HandleFunc("/og-whisper.jpg", s.handleOGWhisperImage)
	mux.HandleFunc("/whisper", s.handleWhisperPortal)
	mux.HandleFunc("/whisper/", s.handleWhisperPortal)
	mux.HandleFunc("/v1/whisper/info", s.handleWhisperInfo)
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/status", s.handleStatusPage)
	mux.HandleFunc("/v1/status", s.handleStatusJSON)
	mux.HandleFunc("/analytics", s.handleAnalyticsPage)
	mux.HandleFunc("/v1/analytics", s.handleAnalyticsJSON)
	mux.HandleFunc("/download/", s.handleDownloadRedirect)
	if s.AdminPath != "" {
		base := "/" + strings.Trim(s.AdminPath, "/")
		mux.HandleFunc(base, s.handleSecretAdmin)
		mux.HandleFunc(base+"/", s.handleSecretAdmin)
	}
	mux.HandleFunc("/v1/health/relays", s.handleRelayHealth)
	mux.HandleFunc("/v1/directory", s.handleDirectory)
	mux.HandleFunc("/v1/directory/threshold", s.handleThresholdDirectory)
	mux.HandleFunc("/v1/uft/relays", s.handleUFTRelays)
	mux.HandleFunc("/v1/relays/descriptor-refresh", s.handleRelayDescriptorRefresh)
	mux.HandleFunc("/v1/pow/challenge", s.handlePoWChallenge)
	mux.HandleFunc("/v1/pricing/tsotchke", s.handleTSOTCHKEPricing)
	mux.HandleFunc("/v1/security/posture", s.handleSecurityPosture)
	mux.HandleFunc("/v1/overlay/announce", s.handleOverlayAnnounce)
	mux.HandleFunc("/v1/overlay/peers", s.handleOverlayPeers)
	mux.HandleFunc("/v1/puc/verify-batch", s.handlePUCVerifyBatch)
	mux.HandleFunc("/v1/puc/shielded/status", s.handleShieldedStatus)
	mux.HandleFunc("/v1/puc/shielded/deposit", s.handleShieldedDeposit)
	mux.HandleFunc("/v1/puc/shielded/proof/", s.handleShieldedProof)
	mux.HandleFunc("/v1/puc/shielded/spend", s.handleShieldedSpend)
	mux.HandleFunc("/v1/puc/shielded/spend-m31", s.handleShieldedSpendM31)
	mux.HandleFunc("/v1/credits/directory", s.handleCreditsDirectory)
	mux.HandleFunc("/v1/credits/mint", s.handleCreditsMint)
	mux.HandleFunc("/v1/credits/reserve", s.handleCreditsReserve)
	mux.HandleFunc("/v1/credits/settle", s.handleCreditsSettle)
	mux.HandleFunc("/v1/credits/abort", s.handleCreditsAbort)
	mux.HandleFunc("/v1/bridges/claim", s.handleBridgeClaim)
	mux.HandleFunc("/v1/relays/register", s.handleRelayRegister)
	mux.HandleFunc("/v1/vouchers/blind-sign", s.handleBlindSign)
	mux.HandleFunc("/v1/vouchers/verify", s.handleVoucherVerify)
	mux.HandleFunc("/v1/pq-vouchers/mint", s.handlePQVoucherMint)
	mux.HandleFunc("/v1/pq-vouchers/verify", s.handlePQVoucherVerify)
	mux.HandleFunc("/v1/federated/verify-quorum", s.handleFederatedVerifyQuorum)
	mux.HandleFunc("/v1/tee/verify", s.handleTEEVerify)
	mux.HandleFunc("/v1/tee/attestation-policy", s.handleTEEPolicy)
	if s.WhisperDeadDrop != nil {
		ddh := s.WhisperDeadDrop.Handler()
		mux.Handle("/v1/whisper/drop/", ddh)
		mux.Handle("/v1/whisper/fetch/", ddh)
	}
	if s.ZKProxy != nil {
		mux.Handle("/v1/zk/", http.StripPrefix("/v1/zk", s.ZKProxy.Handler()))
	}
	if s.ComputeServer != nil {
		ch := s.ComputeServer.Handler()
		mux.Handle("/worker", ch)
		mux.Handle("/v1/compute/", ch)
	}
	mux.HandleFunc("/v1/billing/stripe-checkout", s.handleStripeCheckout)
	mux.HandleFunc("/v1/billing/stripe-session", s.handleStripeSessionVerify)
	mux.HandleFunc("/v1/billing/stripe-webhook", s.handleStripeWebhook)
	mux.HandleFunc("/v1/billing/portal-session", s.handleStripeBillingPortal)
	mux.HandleFunc("/v1/billing/stealth-invoice", s.handleStealthInvoiceCreate)
	mux.HandleFunc("/v1/subscriptions/auto-mint", s.handleSubscriptionAutoMint)
	mux.HandleFunc("/v1/subscriptions/verify", s.handleSubscriptionVerify)
	mux.HandleFunc("/billing", s.handleBillingPage)
	mux.HandleFunc("/llms.txt", s.handleIssuerLlmsTxt)
	mux.HandleFunc("/robots.txt", s.handleIssuerRobotsTxt)
	mux.HandleFunc("/sitemap.xml", s.handleIssuerSitemapXml)
	mux.HandleFunc("/checkout/success", s.handleCheckoutSuccess)
	mux.HandleFunc("/terms", s.handleLegalTerms)
	mux.HandleFunc("/privacy", s.handleLegalPrivacy)
	mux.HandleFunc("/refunds", s.handleLegalRefunds)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(self)")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://vpn.tsotchke.net https://whisper.tsotchke.net; frame-ancestors 'none'; base-uri 'self'")
		origin := r.Header.Get("Origin")
		if r.URL.Path == "/v1/uft/relays" {
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			if isAllowedUFTRelaysCORSOrigin(origin) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
			}
			if r.Method == http.MethodOptions {
				if origin != "" && !isAllowedUFTRelaysCORSOrigin(origin) {
					http.Error(w, "CORS origin forbidden", http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			mux.ServeHTTP(w, r)
			return
		}
		// Do not expose wildcard CORS on relay directory, threshold directory, bridges, or health endpoints (anti-scraping defense).
		if r.URL.Path != "/v1/directory" && r.URL.Path != "/v1/directory/threshold" && r.URL.Path != "/v1/bridges/claim" && r.URL.Path != "/v1/health/relays" {
			allowedOrigin := origin == "https://pq.tsotchke.net" || origin == "https://vpn.tsotchke.net" || origin == "https://whisper.tsotchke.net" || origin == "https://workbench.tsotchke.net" || (s.PublicURL != "" && origin == s.PublicURL)
			if !allowedOrigin && origin != "" {
				if u, uErr := url.Parse(origin); uErr == nil && u.Scheme == "http" {
					h := u.Hostname()
					if h == "127.0.0.1" || h == "localhost" || h == "::1" {
						allowedOrigin = true
					}
				}
			}
			if allowedOrigin {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-QVeil-Voucher, X-QVeil-Wall-Secret")
			}
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *IssuerHTTPServer) handleRelayHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	p := s.prober
	relays := append([]RelayDescriptor(nil), s.relays...)
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	if p != nil {
		snap := p.Snapshot()
		// Return aggregate fleet health only (do not leak individual dead IPs/latencies to unauthenticated scrapers).
		_ = json.NewEncoder(w).Encode(map[string]any{
			"totalRelays": snap["totalRelays"],
			"aliveRelays": snap["aliveRelays"],
			"resignCount": snap["resignCount"],
			"prober":      "active",
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"totalRelays": len(relays),
		"aliveRelays": len(relays),
		"prober":      "disabled",
	})
}

// handlePortal is implemented in issuer_portal.go with browser-native RFC 9474 blinding & multi-wallet checkout.

// handleStripeWebhook verifies official Stripe Checkout webhooks (Stripe-Signature t=...,v1=... with 5-min replay window),
// deduplicates event IDs, and returns a signed commercial stripe:<sessionId>:<quota>:<hmac> receipt.
func (s *IssuerHTTPServer) handleStripeWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if len(s.StripeWebhookSecret) < 8 || len(s.StripeReceiptSecret) < 16 {
		http.Error(w, "stripe webhook not configured", http.StatusServiceUnavailable)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 256*1024+1))
	if err != nil || len(raw) > 256*1024 {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}
	if err := VerifyStripeWebhookSignature(raw, r.Header.Get("Stripe-Signature"), s.StripeWebhookSecret, time.Now().UTC(), 5*time.Minute); err != nil {
		http.Error(w, "webhook signature rejected: "+err.Error(), http.StatusUnauthorized)
		return
	}
	var evt struct {
		ID   string `json:"id"`
		Type string `json:"type"`
		Data struct {
			Object json.RawMessage `json:"object"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &evt); err != nil || evt.ID == "" {
		http.Error(w, "invalid stripe event json", http.StatusBadRequest)
		return
	}
	// Handle recurring Stripe subscription lifecycle events (checkout.session.completed mode=subscription,
	// invoice.paid, customer.subscription.deleted, invoice.payment_failed).
	if s.handleStripeSubscriptionWebhookEvent(w, evt.ID, evt.Type, evt.Data.Object) {
		return
	}
	var session stripeCheckoutSession
	_ = json.Unmarshal(evt.Data.Object, &session)
	quota, eligible := session.grantQuota()
	if evt.Type != "checkout.session.completed" || !eligible {
		// Return 200 OK for valid, authenticated non-fulfillment Stripe events so Stripe marks
		// them delivered instead of retrying for 72h and disabling the webhook endpoint.
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":        true,
			"ignored":   true,
			"eventId":   evt.ID,
			"eventType": evt.Type,
		})
		return
	}

	if !s.recordWebhookEventOnce(evt.ID) {
		http.Error(w, "stripe event already processed", http.StatusConflict)
		return
	}

	signedReceipt := SignStripeReceipt(s.StripeReceiptSecret, session.ID, quota)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":             true,
		"eventId":        evt.ID,
		"voucherQuota":   quota,
		"paymentReceipt": signedReceipt,
	})
}

// handleVoucherVerify allows downstream services (e.g. Mothra api.tsotchke.ai/v1 Zero-Knowledge Inference)
// to verify and redeem an unblinded RFC 9474 AccessVoucher across active & grace-window epochs.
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
	if s.MultiEpoch != nil && strings.Contains(v.Epoch, ":") {
		_, _ = s.ensureTierRing()
	}
	var redeemErr error
	if s.MultiEpoch != nil {
		redeemErr = s.MultiEpoch.Redeem(&v)
	} else {
		redeemErr = s.VoucherVerifier.Redeem(&v)
	}
	if redeemErr != nil {
		http.Error(w, redeemErr.Error(), http.StatusForbidden)
		return
	}
	nh := sha3.Sum256(v.PreparedMessage)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"valid":         true,
		"epoch":         v.Epoch,
		"tier":          ParseVoucherTier(v.Epoch),
		"nullifierHash": hex.EncodeToString(nh[:]),
	})
}

func (s *IssuerHTTPServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	epoch := s.Issuer.Epoch
	s.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":           true,
		"service":      "qveil-issuer",
		"epoch":        epoch,
		"authorityId":  s.Authority.IDHex,
		"blindScheme":  "RFC9474-RSABSSA-SHA384-PSS-Randomized",
		"directorySig": "Ed25519+SLH-DSA+ML-DSA-87",
	})
}

func (s *IssuerHTTPServer) handleDirectory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.Analytics != nil {
		s.Analytics.DirectoryFetches.Add(1)
	}
	// Ensure TierRing is initialized and its tier RSA public keys are cryptographically signed
	// INSIDE DirectoryPayload.TierRSAPubDER (never exposed via unsigned outer fields).
	_, _ = s.ensureTierRing()

	s.mu.RLock()
	sd := s.signedDir
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(sd)
}

func (s *IssuerHTTPServer) handleThresholdDirectory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	tsd := s.thresholdDir
	s.mu.RUnlock()
	if tsd == nil {
		http.Error(w, "threshold directory not configured", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(tsd)
}

// handleRelayDescriptorRefresh accepts a Triple-Family PQ self-signed RelayDescriptor from a pinned
// fleet relay to atomically refresh its rotating UFT v2 WebTransport/QUIC cert hashes without restart.
func (s *IssuerHTTPServer) handleRelayDescriptorRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.bridgeRateLimiter != nil && !s.bridgeRateLimiter.Allow(clientIPFromRequest(r)) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	var desc RelayDescriptor
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&desc); err != nil {
		http.Error(w, "invalid descriptor json", http.StatusBadRequest)
		return
	}
	if desc.DescriptorSig == nil {
		http.Error(w, "missing PQ descriptorSig", http.StatusForbidden)
		return
	}
	if err := VerifyRelayDescriptor(&desc); err != nil {
		http.Error(w, "invalid PQ relay descriptor signature", http.StatusForbidden)
		return
	}
	if err := ValidateRelayUFTFields(desc); err != nil || desc.UFTWebTransportAddr == "" || len(desc.UFTWebTransportCertHashes) == 0 {
		http.Error(w, "invalid UFT WebTransport metadata", http.StatusBadRequest)
		return
	}

	s.mu.RLock()
	prober := s.prober
	s.mu.RUnlock()

	if prober != nil {
		if err := prober.UpdateRelayUFTMetadata(desc); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
	} else {
		s.mu.Lock()
		matchedIdx := -1
		for i := range s.relays {
			if samePinnedRelayIdentity(s.relays[i].Identity, desc.Identity) {
				matchedIdx = i
				break
			}
		}
		if matchedIdx < 0 {
			s.mu.Unlock()
			http.Error(w, "relay identity not found in pinned directory", http.StatusForbidden)
			return
		}
		pinned := s.relays[matchedIdx]
		if err := verifyUFTHostMatchesRelay(pinned.Addr, desc.UFTWebTransportAddr); err != nil {
			s.mu.Unlock()
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if err := verifyUFTHostMatchesRelay(pinned.Addr, desc.UFTQUICAddr); err != nil {
			s.mu.Unlock()
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		updated := append([]RelayDescriptor(nil), s.relays...)
		updated[matchedIdx].UFTWebTransportAddr = desc.UFTWebTransportAddr
		updated[matchedIdx].UFTQUICAddr = desc.UFTQUICAddr
		updated[matchedIdx].UFTWebTransportCertHashes = append([]string(nil), desc.UFTWebTransportCertHashes...)
		if pinned.Addr == desc.Addr && pinned.QuicAddr == desc.QuicAddr &&
			pinned.Role == desc.Role && pinned.Jurisdiction == desc.Jurisdiction && pinned.ASN == desc.ASN {
			sigCopy := *desc.DescriptorSig
			updated[matchedIdx].DescriptorSig = &sigCopy
		} else {
			updated[matchedIdx].DescriptorSig = nil
		}
		s.mu.Unlock()
		if err := s.UpdateLiveRelays(updated); err != nil {
			http.Error(w, "directory resign failed", http.StatusInternalServerError)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":         true,
		"idHex":      desc.Identity.IDHex,
		"certHashes": desc.UFTWebTransportCertHashes,
	})
}

// isAllowedUFTRelaysCORSOrigin enforces the strict CORS allowlist for GET /v1/uft/relays.
func isAllowedUFTRelaysCORSOrigin(origin string) bool {
	switch origin {
	case "https://workbench.tsotchke.net",
		"https://whisper.tsotchke.net",
		"https://vpn.tsotchke.net",
		"https://tsotchke.net":
		return true
	}
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	h := u.Hostname()
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

// UFTRelayDiscoveryEntry is a single verified HTTP/3 WebTransport + QUIC UFT v2 relay advertised by GET /v1/uft/relays.
type UFTRelayDiscoveryEntry struct {
	IDHex                   string   `json:"idHex"`
	Jurisdiction            string   `json:"jurisdiction"`
	ASN                     uint32   `json:"asn"`
	WebTransportURL         string   `json:"webTransportUrl"`
	QUICAddr                string   `json:"quicAddr,omitempty"`
	ServerCertificateHashes []string `json:"serverCertificateHashes"`
	Alive                   bool     `json:"alive"`
	RTTMs                   int64    `json:"rttMs"`
}

// UFTRelaysDiscoveryResponse is the JSON body returned by GET /v1/uft/relays.
type UFTRelaysDiscoveryResponse struct {
	OK      bool                     `json:"ok"`
	Version string                   `json:"version"`
	Epoch   string                   `json:"epoch"`
	Relays  []UFTRelayDiscoveryEntry `json:"relays"`
}

// handleUFTRelays serves live verified HTTP/3 WebTransport UFT v2 relays sourced strictly from
// the cryptographically verified signed directory (Ed25519 + SLH-DSA + ML-DSA-87), skipping any
// relay missing valid host:port or strict lowercase 64-hex SHA-256 certificate pins.
func (s *IssuerHTTPServer) handleUFTRelays(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.mu.RLock()
	sd := s.signedDir
	prober := s.prober
	var authID string
	if s.Authority != nil {
		authID = s.Authority.IDHex
	}
	s.mu.RUnlock()

	if sd == nil || authID == "" {
		http.Error(w, "signed directory unavailable", http.StatusServiceUnavailable)
		return
	}
	if _, err := VerifyDirectory(sd, authID, time.Now().UTC()); err != nil {
		http.Error(w, "signed directory verification failed", http.StatusServiceUnavailable)
		return
	}

	healthByAddr := make(map[string]RelayHealthStatus)
	if prober != nil {
		snap := prober.Snapshot()
		if rawList, ok := snap["relays"].([]RelayHealthStatus); ok {
			for _, st := range rawList {
				healthByAddr[st.Addr] = st
			}
		}
	}

	relays := make([]UFTRelayDiscoveryEntry, 0, len(sd.Payload.Relays))
	for _, rd := range sd.Payload.Relays {
		if rd.Draining {
			continue
		}
		if rd.DescriptorSig != nil {
			rdCopy := rd
			if err := VerifyRelayDescriptor(&rdCopy); err != nil {
				continue
			}
		}
		if rd.UFTWebTransportAddr == "" || validateUFTHostPort(rd.UFTWebTransportAddr) != nil {
			continue
		}
		if len(rd.UFTWebTransportCertHashes) == 0 || len(rd.UFTWebTransportCertHashes) > maxUFTCertHashesPerRelay {
			continue
		}
		seenHash := make(map[string]struct{}, len(rd.UFTWebTransportCertHashes))
		validHashes := make([]string, 0, len(rd.UFTWebTransportCertHashes))
		hashesOK := true
		for _, h := range rd.UFTWebTransportCertHashes {
			if !IsValidSHA256Hex(h) {
				hashesOK = false
				break
			}
			if _, dup := seenHash[h]; dup {
				continue
			}
			seenHash[h] = struct{}{}
			validHashes = append(validHashes, h)
		}
		if !hashesOK || len(validHashes) == 0 {
			continue
		}

		quicAddr := ""
		if rd.UFTQUICAddr != "" && validateUFTHostPort(rd.UFTQUICAddr) == nil {
			quicAddr = rd.UFTQUICAddr
		}

		alive := true
		var rttMs int64
		if st, ok := healthByAddr[rd.Addr]; ok {
			alive = st.Alive
			rttMs = st.LatencyMs
		}

		relays = append(relays, UFTRelayDiscoveryEntry{
			IDHex:                   rd.Identity.IDHex,
			Jurisdiction:            rd.Jurisdiction,
			ASN:                     rd.ASN,
			WebTransportURL:         "https://" + rd.UFTWebTransportAddr + UFTWebTransportAltPath,
			QUICAddr:                quicAddr,
			ServerCertificateHashes: validHashes,
			Alive:                   alive,
			RTTMs:                   rttMs,
		})
	}

	sort.SliceStable(relays, func(i, j int) bool {
		if relays[i].Alive != relays[j].Alive {
			return relays[i].Alive
		}
		return relays[i].RTTMs < relays[j].RTTMs
	})

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(UFTRelaysDiscoveryResponse{
		OK:      true,
		Version: "2",
		Epoch:   sd.Payload.Epoch,
		Relays:  relays,
	})
}

// clientIPFromRequest extracts the client IP for rate limiting. When behind a
// loopback or private reverse proxy (e.g. cloudflared/nginx/load balancer), it
// respects CF-Connecting-IP and then the rightmost untrusted X-Forwarded-For IP.
// Direct public connections cannot spoof proxy headers.
func clientIPFromRequest(r *http.Request) string {
	remoteHost := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remoteHost = host
	}
	remoteIP := net.ParseIP(remoteHost)
	if remoteIP != nil && !isTrustedProxyIP(remoteIP) {
		return r.RemoteAddr
	}
	if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
		if ip := net.ParseIP(cfIP); ip != nil {
			return ip.String()
		}
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		var fallbackValid string
		for i := len(parts) - 1; i >= 0; i-- {
			cand := strings.TrimSpace(parts[i])
			ip := net.ParseIP(cand)
			if ip == nil {
				continue
			}
			if fallbackValid == "" {
				fallbackValid = ip.String()
			}
			if !isTrustedProxyIP(ip) {
				return ip.String()
			}
		}
		if fallbackValid != "" {
			return fallbackValid
		}
	}
	return r.RemoteAddr
}

func candidateReceiptKeys(rawReceipt string) []string {
	var ids []string
	switch {
	case strings.HasPrefix(rawReceipt, "stripe:"):
		parts := strings.Split(rawReceipt, ":")
		if len(parts) >= 2 && parts[1] != "" {
			ids = append(ids, "stripe:"+parts[1])
		}
	case strings.HasPrefix(rawReceipt, "solclaim:"):
		parts := strings.SplitN(rawReceipt, ":", 3)
		if len(parts) >= 2 && parts[1] != "" {
			ids = append(ids, "solana:"+parts[1])
		}
	case strings.HasPrefix(rawReceipt, "stealthclaim:"):
		parts := strings.SplitN(rawReceipt, ":", 4)
		if len(parts) >= 3 && parts[2] != "" {
			ids = append(ids, "solana:"+parts[2])
		}
	case strings.HasPrefix(rawReceipt, "pow:"):
		parts := strings.Split(rawReceipt, ":")
		if len(parts) >= 3 && parts[1] != "" && parts[2] != "" {
			ids = append(ids, "pow:"+parts[1]+":"+parts[2])
		}
	default:
		if rawReceipt != "" {
			ids = append(ids, rawReceipt, "solana:"+rawReceipt)
		}
	}
	keys := make([]string, 0, len(ids))
	for _, id := range ids {
		rh := sha3.Sum256([]byte(id))
		keys = append(keys, hex.EncodeToString(rh[:]))
	}
	return keys
}

func (s *IssuerHTTPServer) handleBridgeClaim(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.BridgeDistributor == nil {
		http.Error(w, "stealth bridge distributor not configured", http.StatusNotFound)
		return
	}
	if s.bridgeRateLimiter != nil && !s.bridgeRateLimiter.Allow(clientIPFromRequest(r)) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	var voucher AccessVoucher
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&voucher); err != nil {
		http.Error(w, "invalid voucher json", http.StatusBadRequest)
		return
	}
	nullifierHex, err := s.VoucherVerifier.VerifySignatureOnly(&voucher)
	if err != nil {
		http.Error(w, "unauthorized voucher: "+err.Error(), http.StatusUnauthorized)
		return
	}
	bridges, err := s.BridgeDistributor.ClaimForNullifier(nullifierHex)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"epoch":   voucher.Epoch,
		"bridges": bridges,
	})
}

type blindSignReq struct {
	PaymentReceipt  string   `json:"paymentReceipt"`
	BlindedMessages []string `json:"blindedMessages"` // base64-encoded RFC 9474 blinded messages
	Tier            string   `json:"tier,omitempty"`  // optional tier tag ("free" for PoW trials, "pro" for paid passes)
}

type blindSignResp struct {
	Epoch           string   `json:"epoch"`
	BlindSignatures []string `json:"blindSignatures"` // base64-encoded RFC 9474 blind signatures
}

// handlePoWChallenge issues a rate-limited, server-signed 5-minute PoW challenge
// to prevent offline GPU pre-computation/farming of free trial vouchers.
func (s *IssuerHTTPServer) handlePoWChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.bridgeRateLimiter != nil && !s.bridgeRateLimiter.Allow(clientIPFromRequest(r)) {
		http.Error(w, "too many PoW challenge requests", http.StatusTooManyRequests)
		return
	}
	s.mu.RLock()
	epoch := s.Issuer.Epoch
	s.mu.RUnlock()
	diff := 20
	var chal string
	var err error
	if s.PoWVerifier != nil {
		if pe := s.PoWVerifier.GetEpoch(); pe != "" {
			epoch = pe
		}
		if s.PoWVerifier.DifficultyBits > 0 {
			diff = s.PoWVerifier.DifficultyBits
		}
		chal, err = s.PoWVerifier.IssueChallenge(time.Now())
	} else {
		tmp := &PoWTrialVerifier{Epoch: epoch, DifficultyBits: diff}
		chal, err = tmp.IssueChallenge(time.Now())
	}
	if err != nil {
		http.Error(w, "challenge generation failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"epoch":          epoch,
		"difficultyBits": diff,
		"challengeHex":   chal,
		"ttlSeconds":     300,
	})
}

func (s *IssuerHTTPServer) handleBlindSign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.billingRateLimiter != nil && !s.billingRateLimiter.Allow(clientIPFromRequest(r)) {
		http.Error(w, "too many blind-sign requests — please wait a moment", http.StatusTooManyRequests)
		return
	}
	var req blindSignReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1*1024*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json request", http.StatusBadRequest)
		return
	}
	if len(req.BlindedMessages) == 0 || len(req.BlindedMessages) > 365 {
		http.Error(w, "blindedMessages must contain 1..365 items", http.StatusBadRequest)
		return
	}

	// Pre-decode blinded messages BEFORE calling external payment verifiers or burning receipts.
	decodedMsgs := make([][]byte, 0, len(req.BlindedMessages))
	for _, b64 := range req.BlindedMessages {
		blinded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			http.Error(w, "invalid base64 blindedMessage", http.StatusBadRequest)
			return
		}
		decodedMsgs = append(decodedMsgs, blinded)
	}
	batchDigest := ComputeBlindBatchDigest(decodedMsgs)
	idemHeader := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	idemComposite := ""
	if idemHeader != "" {
		idemComposite = idemHeader + ":" + batchDigest
	}
	lookupIdem := idemComposite
	if lookupIdem == "" {
		lookupIdem = "auto:" + batchDigest
	}

	// Fast-reject already-spent receipts BEFORE calling external s.Verifier.VerifyPayment
	// to stop replayed-receipt RPC amplification (while still letting exact idempotent
	// retries on paid receipts proceed to verification).
	isRawPoW := strings.HasPrefix(req.PaymentReceipt, "pow:")
	for _, candKey := range candidateReceiptKeys(req.PaymentReceipt) {
		s.mu.RLock()
		_, alreadyUsed := s.usedReceipt[candKey]
		s.mu.RUnlock()
		if !alreadyUsed {
			continue
		}
		if !isRawPoW && s.entitlements != nil {
			if _, ok := s.entitlements.LookupIdempotent(candKey, lookupIdem); ok {
				continue
			}
		}
		http.Error(w, "payment receipt already redeemed", http.StatusConflict)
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

	rh := sha3.Sum256([]byte(receiptID))
	receiptKey := hex.EncodeToString(rh[:])
	allowPartial := idemHeader != "" || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-QVeil-Partial-Claim")), "true")
	isSingleShotPoW := strings.HasPrefix(receiptID, "pow:")
	if isSingleShotPoW {
		allowPartial = false
	} else {
		// Paid receipts ALWAYS allow partial claims AND deterministic batch-digest
		// idempotent retries even when the client omits Idempotency-Key (e.g. website,
		// desktop app, or AutoConnect), preventing both lost replies and stranded passes!
		allowPartial = true
		if idemComposite == "" {
			idemComposite = "auto:" + batchDigest
		}
	}

	// Select tier-tagged or legacy blind RSA issuer BEFORE reserving entitlements so rejected
	// tier escalation attempts NEVER leak InFlight quota or burn valid receipts.
	reqTier := strings.ToLower(strings.TrimSpace(req.Tier))
	if isSingleShotPoW {
		if reqTier != "" && reqTier != TierFree {
			http.Error(w, "free PoW trial receipts cannot mint paid tier vouchers", http.StatusForbidden)
			return
		}
	} else if reqTier != "" && reqTier != TierPro {
		http.Error(w, "requested tier requires an active subscription via /v1/subscriptions/auto-mint", http.StatusForbidden)
		return
	}

	s.mu.RLock()
	enforceFreePoW := s.EnforceFreeTierPoW
	hasTierRing := s.TierRing != nil
	s.mu.RUnlock()

	var activeIssuer *VoucherIssuer
	var responseEpoch string
	if isSingleShotPoW && (reqTier == TierFree || enforceFreePoW || hasTierRing) {
		ring, rErr := s.ensureTierRing()
		if rErr != nil {
			http.Error(w, "tier ring unavailable", http.StatusInternalServerError)
			return
		}
		var tErr error
		activeIssuer, responseEpoch, tErr = ring.IssuerForTier(TierFree)
		if tErr != nil {
			http.Error(w, "free tier issuer unavailable", http.StatusInternalServerError)
			return
		}
	} else if !isSingleShotPoW && reqTier == TierPro {
		ring, rErr := s.ensureTierRing()
		if rErr != nil {
			http.Error(w, "tier ring unavailable", http.StatusInternalServerError)
			return
		}
		var tErr error
		activeIssuer, responseEpoch, tErr = ring.IssuerForTier(TierPro)
		if tErr != nil {
			http.Error(w, "pro tier issuer unavailable", http.StatusInternalServerError)
			return
		}
	} else {
		s.mu.RLock()
		activeIssuer = s.Issuer
		if isSingleShotPoW && s.TrialIssuer != nil {
			activeIssuer = s.TrialIssuer
		}
		responseEpoch = activeIssuer.Epoch
		s.mu.RUnlock()
	}

	// Check spent receipt BEFORE reserving or signing (anti-CPU-DoS).
	// If the caller supplied an Idempotency-Key, allow exact replay lookup even after full spend
	// so a lost HTTP response on the final claim NEVER strands the customer's passes!
	if idemComposite != "" && s.entitlements != nil {
		if cachedSigs, ok := s.entitlements.LookupIdempotent(receiptKey, idemComposite); ok {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(blindSignResp{
				Epoch:           responseEpoch,
				BlindSignatures: cachedSigs,
			})
			return
		}
	}

	s.mu.RLock()
	_, alreadyUsed := s.usedReceipt[receiptKey]
	s.mu.RUnlock()
	if alreadyUsed {
		http.Error(w, "payment receipt already redeemed", http.StatusConflict)
		return
	}

	// Atomically reserve quota in EntitlementLedger BEFORE any RSA signing.
	// Enforces Minted + InFlight <= quota across ALL concurrent, partial, and full claims:
	//   - In partial/idempotent mode: reserve len(decodedMsgs) so remaining passes stay claimable.
	//   - In single-shot mode: reserve the full remaining quota atomically so concurrent requests
	//     can NEVER mix partial+full to over-mint > quota, and mark receipt spent immediately.
	reserveCount := len(decodedMsgs)
	if !allowPartial {
		reserveCount = quota
	}
	if s.entitlements != nil {
		cachedSigs, replayed, rErr := s.entitlements.Reserve(receiptKey, quota, reserveCount, idemComposite)
		if rErr != nil {
			http.Error(w, rErr.Error(), http.StatusConflict)
			return
		}
		if replayed {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(blindSignResp{
				Epoch:           responseEpoch,
				BlindSignatures: cachedSigs,
			})
			return
		}
	}

	// Sign all blinded messages while holding the InFlight reservation.
	// On any signing error, release the reservation so malformed inputs never burn paid passes.
	sigs := make([]string, 0, len(decodedMsgs))
	for _, blinded := range decodedMsgs {
		sig, err := activeIssuer.BlindSign(blinded)
		if err != nil {
			if s.entitlements != nil {
				s.entitlements.ReleaseWithKey(receiptKey, idemComposite, reserveCount)
			}
			http.Error(w, "blind signing failed: "+err.Error(), http.StatusBadRequest)
			return
		}
		sigs = append(sigs, base64.StdEncoding.EncodeToString(sig))
	}

	fullyConsumed := true
	if s.entitlements != nil {
		if !allowPartial {
			// Single-shot mode reserved the entire quota: release unused delta only after committing full spend
			s.entitlements.Release(receiptKey, reserveCount-len(sigs))
		}
		var walErr error
		fullyConsumed, _, walErr = s.entitlements.CommitCount(receiptKey, idemComposite, len(sigs), sigs)
		if walErr != nil {
			http.Error(w, "entitlement WAL write failed", http.StatusInternalServerError)
			return
		}
	}
	if !allowPartial {
		fullyConsumed = true
	}
	s.mu.Lock()
	if _, used := s.usedReceipt[receiptKey]; used {
		s.mu.Unlock()
		http.Error(w, "payment receipt already redeemed", http.StatusConflict)
		return
	}
	if fullyConsumed {
		if s.receiptStore != nil {
			ok, err := s.receiptStore.MarkSpent(receiptKey)
			if err != nil {
				s.mu.Unlock()
				http.Error(w, "receipt store write failed", http.StatusInternalServerError)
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
	}
	s.mu.Unlock()
	if s.Analytics != nil {
		s.Analytics.RecordBlindMint(receiptID, len(sigs))
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(blindSignResp{
		Epoch:           responseEpoch,
		BlindSignatures: sigs,
	})
}
