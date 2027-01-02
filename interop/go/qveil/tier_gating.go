package qveil

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cloudflare/circl/blindsign/blindrsa"
)

// Commercial service tier identifiers embedded in tier-tagged blind voucher epochs
// (e.g. "2027-01:free", "2027-01:pro", "2027-01:sovereign", "2027-01:team").
const (
	TierFree      = "free"
	TierPro       = "pro"
	TierSovereign = "sovereign"
	TierTeam      = "team"
)

// Free-tier Guard bandwidth and session transfer limits.
const (
	FreeTierMaxBytesPerSec  int64 = 1_875_000           // 15 Mbps = 15,000,000 bits/s = 1,875,000 B/s
	FreeTierMaxSessionBytes int64 = 2 * 1024 * 1024 * 1024 // 2 GiB per session transfer cap
)

var (
	ErrTierSessionCapExceeded = errors.New("free tier 2 GiB session transfer cap exceeded — upgrade to Q-Veil Pro for unlimited transfer")
	ErrTierMultiHopNotAllowed = errors.New("3-hop / premium multi-hop routing requires Q-Veil Pro or Sovereign")
)

// AllVoucherTiers lists all supported cryptographic voucher tiers in deterministic order.
var AllVoucherTiers = []string{TierFree, TierPro, TierSovereign, TierTeam}

// ParseVoucherTier extracts the service tier from a voucher epoch string.
//   - "2027-01:free"      -> "free"
//   - "2027-01:pro"       -> "pro"
//   - "2027-01:sovereign" -> "sovereign"
//   - "2027-01:team"      -> "team"
//   - Legacy bare "2027-01" (no ":" suffix) -> "pro" (100% backward compatibility with existing paid clients/tests)
//   - Any unknown suffix  -> "free" (fail-closed to lowest privilege)
func ParseVoucherTier(epoch string) string {
	ep := strings.TrimSpace(epoch)
	if ep == "" {
		return TierFree
	}
	_, suffix, hasColon := strings.Cut(ep, ":")
	if !hasColon {
		return TierPro
	}
	switch strings.ToLower(strings.TrimSpace(suffix)) {
	case TierFree:
		return TierFree
	case TierPro:
		return TierPro
	case TierSovereign:
		return TierSovereign
	case TierTeam:
		return TierTeam
	default:
		return TierFree
	}
}

// BaseVoucherEpoch strips any ":<tier>" suffix from an epoch string ("2027-01:pro" -> "2027-01").
func BaseVoucherEpoch(epoch string) string {
	ep := strings.TrimSpace(epoch)
	if base, _, ok := strings.Cut(ep, ":"); ok {
		return strings.TrimSpace(base)
	}
	return ep
}

// FormatTierEpoch produces the canonical "<baseEpoch>:<tier>" voucher epoch tag.
func FormatTierEpoch(epoch, tier string) string {
	base := BaseVoucherEpoch(epoch)
	t := strings.ToLower(strings.TrimSpace(tier))
	switch t {
	case TierFree, TierPro, TierSovereign, TierTeam:
	default:
		t = TierFree
	}
	if base == "" {
		base = time.Now().UTC().Format("2006-01")
	}
	return base + ":" + t
}

// TierPolicy defines Guard relay enforcement parameters for a verified voucher tier.
type TierPolicy struct {
	Tier            string
	MaxBytesPerSec  int64 // 0 = unlimited
	MaxSessionBytes int64 // 0 = unlimited
	BurstBytes      int64 // 0 = defaults to MaxBytesPerSec (1 second burst)
	AllowMultiHop3  bool
	AllowResumption bool
}

// PolicyForTier returns the canonical Guard enforcement policy for the given tier.
func PolicyForTier(tier string) TierPolicy {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case TierPro:
		return TierPolicy{Tier: TierPro, MaxBytesPerSec: 0, MaxSessionBytes: 0, AllowMultiHop3: true, AllowResumption: true}
	case TierSovereign:
		return TierPolicy{Tier: TierSovereign, MaxBytesPerSec: 0, MaxSessionBytes: 0, AllowMultiHop3: true, AllowResumption: true}
	case TierTeam:
		return TierPolicy{Tier: TierTeam, MaxBytesPerSec: 0, MaxSessionBytes: 0, AllowMultiHop3: true, AllowResumption: true}
	default:
		return TierPolicy{
			Tier:            TierFree,
			MaxBytesPerSec:  FreeTierMaxBytesPerSec,
			MaxSessionBytes: FreeTierMaxSessionBytes,
			BurstBytes:      FreeTierMaxBytesPerSec,
			AllowMultiHop3:  false,
			AllowResumption: false,
		}
	}
}

// TierBandwidthLimiter enforces per-session token-bucket bandwidth throttling, cumulative
// session transfer caps, and multi-hop tier gating on Q-Veil Guard relays.
// For paid tiers (pro/sovereign/team and legacy bare epochs), WaitAndAccount is a lock-free no-op.
type TierBandwidthLimiter struct {
	policy     TierPolicy
	unlimited  bool
	totalBytes atomic.Int64

	mu     sync.Mutex
	tokens float64
	last   time.Time
}

// NewTierBandwidthLimiter builds a Guard session limiter from the canonical tier policy.
func NewTierBandwidthLimiter(tier string) *TierBandwidthLimiter {
	return NewTierBandwidthLimiterWithPolicy(PolicyForTier(tier))
}

// NewTierBandwidthLimiterWithPolicy builds a Guard session limiter from an explicit TierPolicy.
func NewTierBandwidthLimiterWithPolicy(p TierPolicy) *TierBandwidthLimiter {
	unlimited := p.MaxBytesPerSec <= 0 && p.MaxSessionBytes <= 0
	burst := p.BurstBytes
	if burst <= 0 && p.MaxBytesPerSec > 0 {
		burst = p.MaxBytesPerSec
	}
	return &TierBandwidthLimiter{
		policy:    p,
		unlimited: unlimited,
		tokens:    float64(burst),
		last:      time.Now(),
	}
}

// Tier returns the normalized tier name enforced by this limiter.
func (l *TierBandwidthLimiter) Tier() string {
	if l == nil {
		return TierPro
	}
	return l.policy.Tier
}

// Policy returns a copy of the active TierPolicy.
func (l *TierBandwidthLimiter) Policy() TierPolicy {
	if l == nil {
		return PolicyForTier(TierPro)
	}
	return l.policy
}

// IsUnlimited returns true when neither rate limiting nor transfer caps apply.
func (l *TierBandwidthLimiter) IsUnlimited() bool {
	return l == nil || l.unlimited
}

// TotalBytes returns the cumulative bytes relayed through this session.
func (l *TierBandwidthLimiter) TotalBytes() int64 {
	if l == nil {
		return 0
	}
	return l.totalBytes.Load()
}

// CheckHopPolicy rejects 3-hop / premium multi-hop requests on tiers where AllowMultiHop3 is false.
func (l *TierBandwidthLimiter) CheckHopPolicy(hops int) error {
	if l == nil || hops <= 2 || l.policy.AllowMultiHop3 {
		return nil
	}
	return ErrTierMultiHopNotAllowed
}

// WaitAndAccount accounts n relayed bytes against the session transfer cap and throttles via
// a smooth token bucket if MaxBytesPerSec > 0. Returns ErrTierSessionCapExceeded when the
// cumulative transfer exceeds MaxSessionBytes, or ctx.Err() if cancelled while waiting.
func (l *TierBandwidthLimiter) WaitAndAccount(ctx context.Context, n int) error {
	if l == nil || n <= 0 {
		return nil
	}
	total := l.totalBytes.Add(int64(n))
	if l.unlimited {
		return nil
	}
	if l.policy.MaxSessionBytes > 0 && total > l.policy.MaxSessionBytes {
		return ErrTierSessionCapExceeded
	}
	if l.policy.MaxBytesPerSec <= 0 {
		return nil
	}

	rate := float64(l.policy.MaxBytesPerSec)
	burst := float64(l.policy.BurstBytes)
	if burst <= 0 {
		burst = rate
	}

	l.mu.Lock()
	now := time.Now()
	elapsed := now.Sub(l.last).Seconds()
	if elapsed > 0 {
		l.tokens += elapsed * rate
		if l.tokens > burst {
			l.tokens = burst
		}
		l.last = now
	}
	l.tokens -= float64(n)
	var waitDur time.Duration
	if l.tokens < 0 {
		waitDur = time.Duration((-l.tokens / rate) * float64(time.Second))
	}
	l.mu.Unlock()

	if waitDur <= 0 {
		return nil
	}
	if ctx == nil {
		time.Sleep(waitDur)
		return nil
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// ParseDialExitTarget parses Guard's MsgGuardDialExit payload, extracting optional tier/hop flags
// (e.g. "exit:443|hops=3" or "exit:443|3hop") while preserving plain "host:port" untouched.
func ParseDialExitTarget(payload []byte) (addr string, hops int) {
	raw := strings.TrimSpace(string(payload))
	hops = 2
	addrPart, flagsPart, hasFlags := strings.Cut(raw, "|")
	addr = strings.TrimSpace(addrPart)
	if !hasFlags {
		return addr, hops
	}
	for _, tok := range strings.Split(flagsPart, ",") {
		t := strings.ToLower(strings.TrimSpace(tok))
		if t == "3hop" || t == "hops=3" || t == "multihop=3" || t == "premium-multihop" {
			if hops < 3 {
				hops = 3
			}
			continue
		}
		if val, ok := strings.CutPrefix(t, "hops="); ok {
			if n, err := strconv.Atoi(val); err == nil && n > hops {
				hops = n
			}
		} else if val, ok := strings.CutPrefix(t, "multihop="); ok {
			if n, err := strconv.Atoi(val); err == nil && n > hops {
				hops = n
			}
		}
	}
	return addr, hops
}

// EncodeRSAPublicKeyPEM encodes an *rsa.PublicKey as standard PKIX "PUBLIC KEY" PEM.
func EncodeRSAPublicKeyPEM(pk *rsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pk)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// ParseRSAPublicKeyPEMOrDER parses either a PKIX PEM public key or base64-encoded PKIX DER key.
func ParseRSAPublicKeyPEMOrDER(raw string) (*rsa.PublicKey, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty RSA public key")
	}
	var der []byte
	if strings.Contains(s, "BEGIN ") {
		blk, _ := pem.Decode([]byte(s))
		if blk == nil {
			return nil, errors.New("invalid RSA public key PEM")
		}
		der = blk.Bytes
	} else {
		var err error
		der, err = base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("decode RSA public key DER: %w", err)
		}
	}
	if pubAny, err := x509.ParsePKIXPublicKey(der); err == nil {
		if pk, ok := pubAny.(*rsa.PublicKey); ok {
			return pk, nil
		}
		return nil, errors.New("public key is not RSA")
	}
	if pk, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return pk, nil
	}
	return nil, errors.New("failed to parse RSA public key")
}

// TierVoucherRing manages cryptographically isolated RSA-2048 RFC 9474 blind-signing keys
// per (epoch, tier) ("<epoch>:free", "<epoch>:pro", "<epoch>:sovereign", "<epoch>:team")
// so a lower-tier blind voucher can never be relabeled to escalate privileges and keys are
// never reused across tiers, bare-epoch legacy keys, or epoch rotations.
type TierVoucherRing struct {
	mu          sync.RWMutex
	stateDir    string
	baseEpoch   string
	prevEpoch   string
	issuers     map[string]*VoucherIssuer // tier ("free"|"pro"|"sovereign"|"team") -> VoucherIssuer
	prevPubKeys map[string]*rsa.PublicKey // "<prevEpoch>:<tier>" -> grace pubkey
}

func modulusInForbidden(n *big.Int, forbidden []*big.Int) bool {
	if n == nil {
		return true
	}
	for _, f := range forbidden {
		if f != nil && n.Cmp(f) == 0 {
			return true
		}
	}
	return false
}

func generateDistinctTierIssuer(tierEpoch string, forbidden []*big.Int) (*VoucherIssuer, error) {
	for attempt := 0; attempt < 8; attempt++ {
		vi, err := NewVoucherIssuer(tierEpoch, 2048)
		if err != nil {
			return nil, err
		}
		if !modulusInForbidden(vi.PublicKey().N, forbidden) {
			return vi, nil
		}
	}
	return nil, fmt.Errorf("failed to generate distinct RSA-2048 key for %s", tierEpoch)
}

func sanitizeTierKeyComponent(s string) (string, error) {
	clean := strings.TrimSpace(s)
	if clean == "" || strings.ContainsAny(clean, `/\:*?"<>|`) || strings.Contains(clean, "..") {
		return "", fmt.Errorf("invalid tier key filename component %q", s)
	}
	return clean, nil
}

func writeRSAPrivateKeyPEMAtomic(path string, sk *rsa.PrivateKey) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir tier key dir %s: %w", dir, err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(sk),
	})
	defer zeroBytes(pemBytes)

	tmp, err := os.CreateTemp(dir, ".tier-key-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp tier key: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp tier key: %w", err)
	}
	if _, err := tmp.Write(pemBytes); err != nil {
		cleanup()
		return fmt.Errorf("write temp tier key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("fsync temp tier key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp tier key: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("atomic rename tier key: %w", err)
	}
	return nil
}

func loadRSAPrivateKeyPEM(path string) (*rsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(raw)
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, fmt.Errorf("invalid PEM in tier key %s", path)
	}
	if sk, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return sk, nil
	}
	if keyAny, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		if sk, ok := keyAny.(*rsa.PrivateKey); ok {
			return sk, nil
		}
	}
	return nil, fmt.Errorf("parse RSA private key %s failed", path)
}

func loadOrCreatePersistedTierIssuer(keyDir, baseEpoch, tier string, forbidden []*big.Int) (*VoucherIssuer, error) {
	safeBase, err := sanitizeTierKeyComponent(baseEpoch)
	if err != nil {
		return nil, err
	}
	safeTier, err := sanitizeTierKeyComponent(tier)
	if err != nil {
		return nil, err
	}
	tierEpoch := FormatTierEpoch(safeBase, safeTier)
	path := filepath.Join(keyDir, fmt.Sprintf("%s-%s.pem", safeBase, safeTier))

	sk, err := loadRSAPrivateKeyPEM(path)
	if err == nil {
		if modulusInForbidden(sk.N, forbidden) {
			return nil, fmt.Errorf("FAIL-CLOSED: persisted tier key %s collides with another tier or legacy key", path)
		}
		return &VoucherIssuer{
			Epoch:  tierEpoch,
			sk:     sk,
			signer: blindrsa.NewSigner(sk),
		}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	vi, err := generateDistinctTierIssuer(tierEpoch, forbidden)
	if err != nil {
		return nil, err
	}
	if err := writeRSAPrivateKeyPEMAtomic(path, vi.sk); err != nil {
		return nil, err
	}
	return vi, nil
}

// NewTierVoucherRing constructs an in-memory TierVoucherRing for baseEpoch with strictly distinct
// RSA-2048 keys per tier (never reusing legacyIssuer's RSA key for ":pro" or any other tier).
//   - legacyIssuer: optional bare-epoch legacy issuer; its RSA modulus is explicitly excluded so
//     "<epoch>" and "<epoch>:pro" ALWAYS use distinct keys.
//   - freeIssuer: optional isolated PoW/trial issuer (used for "<epoch>:free" only when distinct
//     from legacyIssuer; otherwise a fresh key is generated).
func NewTierVoucherRing(baseEpoch string, legacyIssuer, freeIssuer *VoucherIssuer) (*TierVoucherRing, error) {
	base := BaseVoucherEpoch(baseEpoch)
	if base == "" {
		base = time.Now().UTC().Format("2006-01")
	}
	var forbidden []*big.Int
	if legacyIssuer != nil && legacyIssuer.PublicKey() != nil {
		forbidden = append(forbidden, legacyIssuer.PublicKey().N)
	}

	issuers := make(map[string]*VoucherIssuer, len(AllVoucherTiers))
	if freeIssuer != nil && freeIssuer.PublicKey() != nil && !modulusInForbidden(freeIssuer.PublicKey().N, forbidden) {
		cp := *freeIssuer
		cp.Epoch = FormatTierEpoch(base, TierFree)
		issuers[TierFree] = &cp
		forbidden = append(forbidden, cp.PublicKey().N)
	} else {
		vi, err := generateDistinctTierIssuer(FormatTierEpoch(base, TierFree), forbidden)
		if err != nil {
			return nil, err
		}
		issuers[TierFree] = vi
		forbidden = append(forbidden, vi.PublicKey().N)
	}

	for _, tier := range []string{TierPro, TierSovereign, TierTeam} {
		vi, err := generateDistinctTierIssuer(FormatTierEpoch(base, tier), forbidden)
		if err != nil {
			return nil, err
		}
		issuers[tier] = vi
		forbidden = append(forbidden, vi.PublicKey().N)
	}

	return &TierVoucherRing{
		baseEpoch:   base,
		issuers:     issuers,
		prevPubKeys: make(map[string]*rsa.PublicKey),
	}, nil
}

// OpenTierVoucherRing opens or atomically creates persisted RSA-2048 keys per (epoch, tier) under
// <stateDir>/tier-keys/<epoch>-<tier>.pem (mode 0600) so issuer restarts preserve all active tier
// keys without invalidating existing user vouchers. Every tier key is strictly distinct from
// legacyIssuer and from every sibling tier. If stateDir is empty, falls back to NewTierVoucherRing.
func OpenTierVoucherRing(stateDir, epoch string, legacyIssuer *VoucherIssuer) (*TierVoucherRing, error) {
	base := BaseVoucherEpoch(epoch)
	if base == "" {
		base = time.Now().UTC().Format("2006-01")
	}
	trimmedDir := strings.TrimSpace(stateDir)
	if trimmedDir == "" {
		return NewTierVoucherRing(base, legacyIssuer, nil)
	}

	keyDir := filepath.Join(trimmedDir, "tier-keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create tier-keys dir: %w", err)
	}

	var forbidden []*big.Int
	if legacyIssuer != nil && legacyIssuer.PublicKey() != nil {
		forbidden = append(forbidden, legacyIssuer.PublicKey().N)
	}

	issuers := make(map[string]*VoucherIssuer, len(AllVoucherTiers))
	for _, tier := range AllVoucherTiers {
		vi, err := loadOrCreatePersistedTierIssuer(keyDir, base, tier, forbidden)
		if err != nil {
			return nil, err
		}
		issuers[tier] = vi
		forbidden = append(forbidden, vi.PublicKey().N)
	}

	// Reload previous epoch's persisted tier public keys into the grace-window map if present.
	prevPubKeys := make(map[string]*rsa.PublicKey)
	prevEpoch := ""
	if candPrev := PreviousMonthEpoch(base); candPrev != "" && candPrev != base {
		for _, tier := range AllVoucherTiers {
			prevPath := filepath.Join(keyDir, fmt.Sprintf("%s-%s.pem", candPrev, tier))
			if sk, err := loadRSAPrivateKeyPEM(prevPath); err == nil {
				prevPubKeys[FormatTierEpoch(candPrev, tier)] = &sk.PublicKey
				prevEpoch = candPrev
			}
		}
	}

	return &TierVoucherRing{
		stateDir:    trimmedDir,
		baseEpoch:   base,
		prevEpoch:   prevEpoch,
		issuers:     issuers,
		prevPubKeys: prevPubKeys,
	}, nil
}

// IssuerForTier returns the blind-signing VoucherIssuer for tier ("free"|"pro"|"sovereign"|"team")
// and its full tier-tagged epoch string ("<baseEpoch>:<tier>").
func (r *TierVoucherRing) IssuerForTier(tier string) (*VoucherIssuer, string, error) {
	t := strings.ToLower(strings.TrimSpace(tier))
	r.mu.RLock()
	defer r.mu.RUnlock()
	vi, ok := r.issuers[t]
	if !ok || vi == nil {
		return nil, "", fmt.Errorf("unknown voucher tier %q", tier)
	}
	return vi, FormatTierEpoch(r.baseEpoch, t), nil
}

// PublicKeysPEM returns a map of "<epoch>:<tier>" -> PKIX PEM public key for all active
// (and grace-window) tier keys, suitable for publication in GET /v1/directory.
func (r *TierVoucherRing) PublicKeysPEM() map[string]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]string, len(r.issuers)+len(r.prevPubKeys))
	for tier, vi := range r.issuers {
		if vi == nil {
			continue
		}
		if pemStr, err := EncodeRSAPublicKeyPEM(vi.PublicKey()); err == nil {
			out[FormatTierEpoch(r.baseEpoch, tier)] = pemStr
		}
	}
	for ep, pk := range r.prevPubKeys {
		if pk == nil {
			continue
		}
		if pemStr, err := EncodeRSAPublicKeyPEM(pk); err == nil {
			out[ep] = pemStr
		}
	}
	return out
}

// PublicKeysDER returns a map of "<epoch>:<tier>" -> base64 PKIX DER public key
// matching DirectoryPayload.IssuerRSAPubDER encoding for browser & Go RFC 9474 blinding.
func (r *TierVoucherRing) PublicKeysDER() map[string]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]string, len(r.issuers)+len(r.prevPubKeys))
	for tier, vi := range r.issuers {
		if vi == nil {
			continue
		}
		if derStr, err := EncodeRSAPublicKeyDER(vi.PublicKey()); err == nil {
			out[FormatTierEpoch(r.baseEpoch, tier)] = derStr
		}
	}
	for ep, pk := range r.prevPubKeys {
		if pk == nil {
			continue
		}
		if derStr, err := EncodeRSAPublicKeyDER(pk); err == nil {
			out[ep] = derStr
		}
	}
	return out
}

// PublicKeysByTierDER returns a map of "<tier>" ("free"|"pro"|"sovereign"|"team") -> base64 PKIX DER
// for the active epoch so SubscriptionClient can select the exact tier blind-signing key directly.
func (r *TierVoucherRing) PublicKeysByTierDER() map[string]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]string, len(r.issuers))
	for tier, vi := range r.issuers {
		if vi == nil {
			continue
		}
		if derStr, err := EncodeRSAPublicKeyDER(vi.PublicKey()); err == nil {
			out[tier] = derStr
		}
	}
	return out
}

// RegisterIntoVerifier adds all active and grace tier public keys into mev.
func (r *TierVoucherRing) RegisterIntoVerifier(mev *MultiEpochVoucherVerifier) error {
	if mev == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for tier, vi := range r.issuers {
		if vi == nil {
			continue
		}
		if err := mev.AddEpoch(FormatTierEpoch(r.baseEpoch, tier), vi.PublicKey()); err != nil {
			return err
		}
	}
	for ep, pk := range r.prevPubKeys {
		if pk == nil {
			continue
		}
		if err := mev.AddEpoch(ep, pk); err != nil {
			return err
		}
	}
	return nil
}

// HasEpoch reports whether epoch (including tier-tagged epochs like "2027-01:free") is registered.
func (m *MultiEpochVoucherVerifier) HasEpoch(epoch string) bool {
	if m == nil || epoch == "" {
		return false
	}
	m.mu.RLock()
	_, ok := m.verifiers[epoch]
	m.mu.RUnlock()
	return ok
}

// Rotate transitions the TierVoucherRing to newBaseEpoch by generating (and atomically persisting
// when stateDir is set) fresh distinct RSA-2048 keys for every tier of newBaseEpoch.
// Never copies prior epoch RSA keys and never reuses newLegacyIssuer's RSA key.
// When keepPrev is true, retains the previous epoch's tier public keys in the grace map.
func (r *TierVoucherRing) Rotate(newBaseEpoch string, newLegacyIssuer *VoucherIssuer, keepPrev bool) error {
	base := BaseVoucherEpoch(newBaseEpoch)
	if base == "" {
		return errors.New("newBaseEpoch is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	oldBase := r.baseEpoch
	if oldBase == base {
		if !keepPrev {
			r.prevEpoch = ""
			r.prevPubKeys = make(map[string]*rsa.PublicKey)
		}
		return nil
	}

	// Exclude legacy issuer and all previous epoch tier keys from reuse.
	var forbidden []*big.Int
	if newLegacyIssuer != nil && newLegacyIssuer.PublicKey() != nil {
		forbidden = append(forbidden, newLegacyIssuer.PublicKey().N)
	}
	for _, vi := range r.issuers {
		if vi != nil && vi.PublicKey() != nil {
			forbidden = append(forbidden, vi.PublicKey().N)
		}
	}

	newIssuers := make(map[string]*VoucherIssuer, len(AllVoucherTiers))
	keyDir := ""
	if r.stateDir != "" {
		keyDir = filepath.Join(r.stateDir, "tier-keys")
	}
	for _, tier := range AllVoucherTiers {
		var (
			vi  *VoucherIssuer
			err error
		)
		if keyDir != "" {
			vi, err = loadOrCreatePersistedTierIssuer(keyDir, base, tier, forbidden)
		} else {
			vi, err = generateDistinctTierIssuer(FormatTierEpoch(base, tier), forbidden)
		}
		if err != nil {
			return err
		}
		newIssuers[tier] = vi
		forbidden = append(forbidden, vi.PublicKey().N)
	}

	if keepPrev && oldBase != "" {
		r.prevEpoch = oldBase
		r.prevPubKeys = make(map[string]*rsa.PublicKey, len(r.issuers))
		for tier, vi := range r.issuers {
			if vi != nil {
				r.prevPubKeys[FormatTierEpoch(oldBase, tier)] = vi.PublicKey()
			}
		}
	} else if !keepPrev {
		r.prevEpoch = ""
		r.prevPubKeys = make(map[string]*rsa.PublicKey)
	}

	r.baseEpoch = base
	r.issuers = newIssuers
	return nil
}
