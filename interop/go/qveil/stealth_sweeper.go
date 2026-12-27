package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// ============================================================================
// PRIVACY-PRESERVING MULTI-INPUT STEALTH SWEEPER & ZERO-IP TUNNELED CLAIMING
//
// Defeats on-chain sweep-consolidation clustering & rent-payer oracles
// (incorporating Tsotchke-chan's presence-2026-12-27-145853-219e defenses):
//   1. Refuses 1-in-1-out single-address sweeps into Squads (MinBatchSize >= 3).
//   2. Routes randomized 10%-25% change to a fresh one-time change-hop stealth
//      address so deposits never cleanly drain 100% into a singleton sink.
//   3. Rotates fee/rent payers across a configured FeePayerPool so no single
//      hot key acts as a permanent clustering oracle.
//   4. Schedules sweeps on memoryless Poisson delays (hours) to break timing
//      correlation between user deposit and treasury consolidation.
//   5. MintVouchersViaTunnel lets clients claim stealth/Stripe/Solana passes
//      INSIDE a free PoW Q-Veil circuit so the issuer never sees the buyer's IP!
// ============================================================================

// StealthSweepInput represents a funded one-time stealth address ready for batched sweeping.
type StealthSweepInput struct {
	InvoiceID      string `json:"invoiceId"`
	ClaimCommitHex string `json:"claimCommitHex"`
	StealthAddress string `json:"stealthAddress"`
	AmountUnits    uint64 `json:"amountUnits"`
}

// StealthSweepBatchPlan is a privacy-preserving multi-input sweep plan for offline/hardware signing.
type StealthSweepBatchPlan struct {
	BatchID             string              `json:"batchId"`
	Inputs              []StealthSweepInput `json:"inputs"`
	TotalInputUnits     uint64              `json:"totalInputUnits"`
	TreasuryAddress     string              `json:"treasuryAddress"`
	TreasuryOutputUnits uint64              `json:"treasuryOutputUnits"`
	ChangeHopAddress    string              `json:"changeHopAddress"`
	ChangeOutputUnits   uint64              `json:"changeOutputUnits"`
	SelectedFeePayer    string              `json:"selectedFeePayer"`
	RecommendedDelayMs  float64             `json:"recommendedDelayMs"`
	CreatedAtUnix       int64               `json:"createdAtUnix"`
}

// StealthSweepPolicy governs anti-clustering invariants for sweeping funded stealth addresses.
type StealthSweepPolicy struct {
	MinBatchSize    int      // Default 3 (NEVER allow 1-in-1-out single-address sweeps!)
	TreasuryAddress string   // Squads multisig destination
	FeePayerPool    []string // Rotated fee/rent payer addresses (never 1 static hot key)
	MeanDelayHours  float64  // Poisson mean delay between batches (default 12h)
}

// PlanBatchedSweep validates anti-clustering invariants and builds a multi-input sweep plan
// with a fresh change-hop stealth output and rotated fee payer.
func (s *StealthInvoiceStore) PlanBatchedSweep(inputs []StealthSweepInput, policy StealthSweepPolicy) (*StealthSweepBatchPlan, error) {
	minBatch := policy.MinBatchSize
	if minBatch < 3 {
		minBatch = 3
	}
	if len(inputs) < minBatch {
		return nil, fmt.Errorf("FAIL-CLOSED ANTI-CLUSTERING: refusing sweep with %d inputs (require >= %d to defeat 1-in-1-out graph clustering)", len(inputs), minBatch)
	}
	if strings.TrimSpace(policy.TreasuryAddress) == "" {
		return nil, errors.New("treasury address required")
	}
	if len(policy.FeePayerPool) == 0 {
		return nil, errors.New("FAIL-CLOSED ANTI-CLUSTERING: FeePayerPool must contain >= 1 rotated fee payer")
	}

	var total uint64
	seenAddr := make(map[string]struct{}, len(inputs))
	for _, in := range inputs {
		if in.AmountUnits == 0 || in.StealthAddress == "" {
			return nil, errors.New("invalid zero-amount or empty stealth input")
		}
		if _, dup := seenAddr[in.StealthAddress]; dup {
			return nil, fmt.Errorf("duplicate stealth input address %s", in.StealthAddress)
		}
		seenAddr[in.StealthAddress] = struct{}{}
		total += in.AmountUnits
	}

	// CSPRNG batch ID + fresh one-time change-hop stealth address (retains 10%-25% change)
	var bID [16]byte
	_, _ = io.ReadFull(rand.Reader, bID[:])
	batchID := hex.EncodeToString(bID[:])
	changeCommit := ComputeStealthClaimCommit(bID[:])
	changePub, changePriv := s.DeriveStealthKeypair("change-"+batchID, changeCommit)
	zeroBytes(changePriv)
	changeAddr := encodeBase58(changePub)

	var rb [8]byte
	_, _ = io.ReadFull(rand.Reader, rb[:])
	changePct := 10 + (binary.BigEndian.Uint32(rb[:4]) % 16) // 10%..25%
	changeUnits := (total * uint64(changePct)) / 100
	if changeUnits == 0 && total > 1 {
		changeUnits = 1
	}
	treasuryUnits := total - changeUnits

	// Rotate fee payer via CSPRNG selection from pool
	payerIdx := int(binary.BigEndian.Uint32(rb[4:8]) % uint32(len(policy.FeePayerPool)))
	meanHours := policy.MeanDelayHours
	if meanHours <= 0 {
		meanHours = 12.0
	}
	// Sample exponential Poisson delay in seconds scaled from SamplePoissonDelayMs
	delayMs := float64(SamplePoissonDelayMs(meanHours*60.0)) * 60.0 * 1000.0

	return &StealthSweepBatchPlan{
		BatchID:             batchID,
		Inputs:              append([]StealthSweepInput(nil), inputs...),
		TotalInputUnits:     total,
		TreasuryAddress:     policy.TreasuryAddress,
		TreasuryOutputUnits: treasuryUnits,
		ChangeHopAddress:    changeAddr,
		ChangeOutputUnits:   changeUnits,
		SelectedFeePayer:    policy.FeePayerPool[payerIdx],
		RecommendedDelayMs:  delayMs,
		CreatedAtUnix:       time.Now().UTC().Unix(),
	}, nil
}

// NewTunneledHTTPClient builds an http.Client whose TCP dials route exclusively through
// an active Q-Veil ClientVPN circuit (zero clear-net IP leakage when creating stealth invoices
// or claiming RFC 9474 blind vouchers!).
func NewTunneledHTTPClient(vpn *ClientVPN, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if vpn == nil {
				return nil, errors.New("FAIL-CLOSED: nil Q-Veil VPN circuit for tunneled HTTP client")
			}
			return vpn.Dial(addr)
		},
		DisableKeepAlives: true,
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// ParseRSAPublicKeyDER decodes a base64 PKIX DER RSA public key from DirectoryPayload.IssuerRSAPubDER.
func ParseRSAPublicKeyDER(b64 string) (*rsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, err
	}
	pubAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pub, ok := pubAny.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}
	return pub, nil
}

// FetchVerifiedDirectory fetches and cryptographically verifies a SignedDirectory (Ed25519 + SLH-DSA + ML-DSA-87
// + PublicIdentity.Validate() pin check) from dirURL.
func FetchVerifiedDirectory(ctx context.Context, dirURL, pinnedAuthorityIDHex string) (*SignedDirectory, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dirURL, nil)
	if err != nil {
		return nil, err
	}
	cli := &http.Client{Timeout: 10 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("directory HTTP %d", resp.StatusCode)
	}
	var sd SignedDirectory
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&sd); err != nil {
		return nil, err
	}
	if _, err := VerifyDirectory(&sd, pinnedAuthorityIDHex, time.Now().UTC()); err != nil {
		return nil, err
	}
	return &sd, nil
}

// MintVouchersViaTunnel executes RFC 9474 blind voucher minting INSIDE a live Q-Veil tunnel
// (e.g. a free PoW bootstrap circuit) so the issuer NEVER sees the buyer's real IP address
// alongside their stealthclaim / solclaim / stripe receipt!
func MintVouchersViaTunnel(ctx context.Context, vpn *ClientVPN, issuerURL, epoch, issuerRSAPubB64, paymentReceipt string, count int) ([]*AccessVoucher, error) {
	if count < 1 || count > 365 {
		return nil, errors.New("voucher count must be 1..365")
	}
	pub, err := ParseRSAPublicKeyDER(issuerRSAPubB64)
	if err != nil {
		return nil, err
	}
	blindedB64 := make([]string, count)
	pendings := make([]*PendingVoucher, count)
	for i := 0; i < count; i++ {
		bm, pv, err := NewBlindedVoucherRequest(epoch, pub)
		if err != nil {
			return nil, err
		}
		blindedB64[i] = base64.StdEncoding.EncodeToString(bm)
		pendings[i] = pv
	}

	reqBody, _ := json.Marshal(blindSignReq{
		PaymentReceipt:  paymentReceipt,
		BlindedMessages: blindedB64,
	})
	httpCli := NewTunneledHTTPClient(vpn, 25*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(issuerURL, "/")+"/v1/vouchers/blind-sign", bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpCli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("tunneled blind-sign failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("issuer HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var out blindSignResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&out); err != nil {
		return nil, err
	}
	if len(out.BlindSignatures) != count {
		return nil, fmt.Errorf("expected %d blind signatures, got %d", count, len(out.BlindSignatures))
	}
	vouchers := make([]*AccessVoucher, count)
	for i := 0; i < count; i++ {
		sigRaw, err := base64.StdEncoding.DecodeString(out.BlindSignatures[i])
		if err != nil {
			return nil, err
		}
		v, err := pendings[i].Finalize(sigRaw)
		if err != nil {
			return nil, err
		}
		vouchers[i] = v
	}
	return vouchers, nil
}
