package qveil

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// WAVE 132D / WAVE 133: ZERO-ACCOUNT SUBSCRIPTION ACTIVATION & SILENT RFC 9474 AUTO-MINT
//
// Lets a customer activate a subscription once via `qveil://activate?k=QV-...`
// (or manual Access Key paste). Locally blinds N fresh RFC 9474 voucher
// nullifiers, calls POST /v1/subscriptions/auto-mint, unblinds locally, and
// stores unlinkable AccessVouchers directly in DurableVoucherWallet so the
// Guard/Exit relays never see the Access Key or billing identity.
//
// Wave 133 Security Hardening:
//   - C6: Trusts ONLY cryptographically signed DirectoryPayload.TierRSAPubDER
//     and DirectoryPayload.IssuerRSAPubDER verified via VerifyDirectory().
//     NEVER reads unsigned top-level tier key fields outside payload.
//   - H8: Rejects loopback/private/metadata issuers and unpinned custom issuers
//     by default (AllowLoopbackIssuerForTest=false); VerifyAndActivate() verifies
//     and mints initial unlinkable vouchers in RAM BEFORE persisting on disk.
// ============================================================================

const (
	DefaultSubscriptionIssuerURL     = "https://vpn.tsotchke.net"
	DefaultSubscriptionAuthorityHex  = "c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c"
	DefaultSubscriptionMinBalance    = 10
	DefaultSubscriptionBatchSize     = 15
	MaxSubscriptionAutoMintBatchSize = 30
)

// ErrSubscriptionNotConfigured is returned when no local Access Key has been activated.
var ErrSubscriptionNotConfigured = errors.New("subscription access key not configured")

// ActivateURIOptions controls optional activation URI validation parameters.
// Production callers MUST leave AllowLoopbackIssuerForTest=false.
type ActivateURIOptions struct {
	AllowLoopbackIssuerForTest bool
	PinnedAuthorityIDHex       string
}

// ValidateAccessKey strictly validates and normalizes a Q-Veil subscription Access Key
// in `QV-XXXX-XXXX-XXXX-XXXX` (4 to 8 hyphen-separated 4-char alphanumeric groups).
func ValidateAccessKey(raw string) (string, error) {
	if containsControlChars(raw) {
		return "", errors.New("access key contains control characters")
	}
	trimmed := strings.ToUpper(strings.TrimSpace(raw))
	if !strings.HasPrefix(trimmed, "QV-") {
		return "", errors.New("access key must start with QV-")
	}
	parts := strings.Split(trimmed[3:], "-")
	if len(parts) < 4 || len(parts) > 8 {
		return "", errors.New("access key must have 4 to 8 hyphen-separated groups")
	}
	for _, grp := range parts {
		if len(grp) != 4 {
			return "", errors.New("each access key group must be 4 alphanumeric characters")
		}
		for i := 0; i < len(grp); i++ {
			c := grp[i]
			if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
				return "", errors.New("access key contains invalid characters")
			}
		}
	}
	return trimmed, nil
}

// validateIssuerURL enforces strict anti-SSRF and authority-pinning rules on subscription issuer URLs.
// In production (AllowLoopbackIssuerForTest == false), rejects http://127.0.0.1, http://localhost,
// [::1], RFC1918, CGNAT, link-local, cloud metadata, IPv4-mapped IPv6, and any custom non-default
// issuer without an explicit valid 64-hex pinnedAuthorityIDHex.
func validateIssuerURL(rawURL string, opts ActivateURIOptions) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	if trimmed == "" {
		return DefaultSubscriptionIssuerURL, nil
	}
	if len(trimmed) > 512 || containsControlChars(trimmed) || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", errors.New("issuer URL contains whitespace or control characters")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("malformed issuer URL")
	}
	if u.User != nil || u.Fragment != "" {
		return "", errors.New("issuer URL must not contain credentials or fragment")
	}
	if p := u.Port(); p != "" {
		n, pErr := strconv.Atoi(p)
		if pErr != nil || n < 1 || n > 65535 || n == 25 {
			return "", fmt.Errorf("invalid or disallowed issuer port %q", p)
		}
	}
	host := u.Hostname()
	if err := validateNodeHost(host, opts.AllowLoopbackIssuerForTest); err != nil {
		return "", err
	}
	isLoopback := isLoopbackHostOrAddr(host)
	if isLoopback {
		if !opts.AllowLoopbackIssuerForTest {
			return "", errors.New("loopback issuer URL blocked in production (anti-SSRF)")
		}
		if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
			return "", errors.New("loopback issuer URL must use http:// or https://")
		}
	} else {
		if !strings.EqualFold(u.Scheme, "https") {
			return "", errors.New("issuer URL must use https://")
		}
	}

	// Any custom non-default issuer MUST have an explicit pinned 64-hex PQ authority ID!
	if !strings.EqualFold(trimmed, DefaultSubscriptionIssuerURL) {
		pinned := strings.ToLower(strings.TrimSpace(opts.PinnedAuthorityIDHex))
		if !IsValidSHA256Hex(pinned) {
			return "", errors.New("FAIL-CLOSED: custom non-default issuer requires explicit pinnedAuthorityIDHex")
		}
	}
	return trimmed, nil
}

// ParseActivateURI parses and strictly validates a `qveil://activate?k=QV-XXXX-XXXX-XXXX-XXXX[&issuer=...]`
// deep link / QR code using strict production defaults (AllowLoopbackIssuerForTest=false; custom non-default
// issuers rejected unless verified with an explicit pinned authority via ParseActivateURIWithOptions).
func ParseActivateURI(raw string) (accessKey, issuerURL string, err error) {
	return ParseActivateURIWithOptions(raw, ActivateURIOptions{})
}

// ParseActivateURIWithOptions parses and validates a `qveil://activate?...` URI with explicit options.
func ParseActivateURIWithOptions(raw string, opts ActivateURIOptions) (accessKey, issuerURL string, err error) {
	if raw == "" || len(raw) > 2048 {
		return "", "", errors.New("activate URI empty or exceeds 2048 bytes")
	}
	if containsControlChars(raw) {
		return "", "", errors.New("activate URI contains control characters")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed != raw || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", "", errors.New("activate URI contains unescaped whitespace")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("malformed activate URI: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "qveil") || !strings.EqualFold(u.Hostname(), "activate") {
		return "", "", errors.New("activate URI must use qveil://activate")
	}
	if u.User != nil {
		return "", "", errors.New("activate URI must not contain userinfo")
	}
	if u.Path != "" && u.Path != "/" {
		return "", "", errors.New("activate URI must not contain a path")
	}
	if u.Fragment != "" {
		return "", "", errors.New("activate URI must not contain a fragment")
	}
	q := u.Query()
	rawKey := q.Get("k")
	if rawKey == "" {
		return "", "", errors.New("activate URI missing required k= access key")
	}
	accessKey, err = ValidateAccessKey(rawKey)
	if err != nil {
		return "", "", err
	}
	rawIssuer := strings.TrimRight(strings.TrimSpace(q.Get("issuer")), "/")
	issuerURL, err = validateIssuerURL(rawIssuer, opts)
	if err != nil {
		return "", "", fmt.Errorf("invalid issuer URL: %w", err)
	}
	return accessKey, issuerURL, nil
}

// SubscriptionStatus is the safe, non-sensitive status payload exposed by GET /api/subscription.
// It NEVER includes the raw Access Key.
type SubscriptionStatus struct {
	Configured      bool   `json:"configured"`
	IssuerURL       string `json:"issuerUrl,omitempty"`
	Tier            string `json:"tier,omitempty"`
	Epoch           string `json:"epoch,omitempty"`
	ActiveUntil     string `json:"activeUntil,omitempty"`
	RemainingPasses int    `json:"remainingPasses"`
	WalletBalance   int    `json:"walletBalance"`
}

// AutoMintResult reports the result of a silent RFC 9474 subscription voucher batch mint.
type AutoMintResult struct {
	MintedCount     int    `json:"mintedCount"`
	Epoch           string `json:"epoch"`
	Tier            string `json:"tier"`
	RemainingPasses int    `json:"remainingPasses"`
	ActiveUntil     string `json:"activeUntil"`
	WalletBalance   int    `json:"walletBalance"`
}

type persistedSubscriptionState struct {
	AccessKey       string    `json:"accessKey"`
	IssuerURL       string    `json:"issuerUrl"`
	Tier            string    `json:"tier,omitempty"`
	Epoch           string    `json:"epoch,omitempty"`
	ActiveUntil     string    `json:"activeUntil,omitempty"`
	RemainingPasses int       `json:"remainingPasses,omitempty"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

// SubscriptionClient persists the user's Access Key locally (0600, optionally AEAD-encrypted)
// and silently keeps DurableVoucherWallet replenished with unlinkable RFC 9474 vouchers.
type SubscriptionClient struct {
	// AllowLoopbackIssuerForTest permits loopback http://127.0.0.1 / localhost / [::1] issuers
	// strictly in unit tests. MUST remain false in production.
	AllowLoopbackIssuerForTest bool

	mu                   sync.Mutex
	statePath            string
	wallet               *DurableVoucherWallet
	httpClient           *http.Client
	pinnedAuthorityIDHex string
	state                persistedSubscriptionState
	loaded               bool
}

// NewSubscriptionClient initializes a SubscriptionClient backed by statePath (0600 file)
// and a DurableVoucherWallet.
func NewSubscriptionClient(statePath string, wallet *DurableVoucherWallet) *SubscriptionClient {
	sc := &SubscriptionClient{
		statePath: statePath,
		wallet:    wallet,
	}
	_, _, _ = sc.LoadAccessKey()
	return sc
}

func (c *SubscriptionClient) SetWallet(w *DurableVoucherWallet) {
	c.mu.Lock()
	c.wallet = w
	c.mu.Unlock()
}

func (c *SubscriptionClient) SetHTTPClient(hc *http.Client) {
	c.mu.Lock()
	c.httpClient = hc
	c.mu.Unlock()
}

func (c *SubscriptionClient) SetPinnedAuthority(authorityIDHex string) {
	c.mu.Lock()
	c.pinnedAuthorityIDHex = strings.ToLower(strings.TrimSpace(authorityIDHex))
	c.mu.Unlock()
}

func (c *SubscriptionClient) PinnedAuthority() string {
	c.mu.Lock()
	p := c.pinnedAuthorityIDHex
	c.mu.Unlock()
	return p
}

func (c *SubscriptionClient) SetAllowLoopbackIssuerForTest(allow bool) {
	c.mu.Lock()
	c.AllowLoopbackIssuerForTest = allow
	c.mu.Unlock()
}

func (c *SubscriptionClient) activationOptions() ActivateURIOptions {
	c.mu.Lock()
	opts := ActivateURIOptions{
		AllowLoopbackIssuerForTest: c.AllowLoopbackIssuerForTest,
		PinnedAuthorityIDHex:       c.pinnedAuthorityIDHex,
	}
	c.mu.Unlock()
	return opts
}

// ParseActivateURI parses an activation URI using this client's configured pinning and loopback options.
func (c *SubscriptionClient) ParseActivateURI(raw string) (accessKey, issuerURL string, err error) {
	return ParseActivateURIWithOptions(raw, c.activationOptions())
}

// ValidateIssuerURL validates an issuer URL using this client's configured pinning and loopback options.
func (c *SubscriptionClient) ValidateIssuerURL(rawURL string) (string, error) {
	return validateIssuerURL(rawURL, c.activationOptions())
}

// SaveAccessKey validates and durably persists an Access Key + issuer URL with 0600 permissions.
func (c *SubscriptionClient) SaveAccessKey(accessKey, issuerURL string) error {
	normKey, err := ValidateAccessKey(accessKey)
	if err != nil {
		return err
	}
	issuer, err := c.ValidateIssuerURL(issuerURL)
	if err != nil {
		return fmt.Errorf("invalid issuer URL: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	prev := c.state
	prevLoaded := c.loaded
	c.state.AccessKey = normKey
	c.state.IssuerURL = issuer
	c.state.UpdatedAt = time.Now().UTC()
	c.loaded = true
	if err := c.persistLocked(); err != nil {
		c.state = prev
		c.loaded = prevLoaded
		return err
	}
	return nil
}

// LoadAccessKey returns the configured Access Key and issuer URL (loading from disk if needed).
func (c *SubscriptionClient) LoadAccessKey() (accessKey, issuerURL string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loaded && c.statePath != "" {
		if loadErr := c.loadLocked(); loadErr != nil && !os.IsNotExist(loadErr) {
			return "", "", loadErr
		}
		c.loaded = true
	}
	if c.state.AccessKey == "" {
		return "", "", ErrSubscriptionNotConfigured
	}
	issuer := c.state.IssuerURL
	if issuer == "" {
		issuer = DefaultSubscriptionIssuerURL
	}
	return c.state.AccessKey, issuer, nil
}

// HasAccessKey reports whether a validated Access Key is currently stored locally.
func (c *SubscriptionClient) HasAccessKey() bool {
	k, _, err := c.LoadAccessKey()
	return err == nil && k != ""
}

// ClearAccessKey erases the local Access Key from memory and disk.
func (c *SubscriptionClient) ClearAccessKey() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state = persistedSubscriptionState{}
	c.loaded = true
	if c.statePath == "" {
		return nil
	}
	if err := os.Remove(c.statePath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Status returns safe subscription metadata for UI/API responses without exposing AccessKey.
func (c *SubscriptionClient) Status() SubscriptionStatus {
	c.mu.Lock()
	if !c.loaded && c.statePath != "" {
		_ = c.loadLocked()
		c.loaded = true
	}
	st := c.state
	wal := c.wallet
	c.mu.Unlock()

	bal := 0
	if wal != nil {
		bal = wal.AvailableCount()
	}
	return SubscriptionStatus{
		Configured:      st.AccessKey != "",
		IssuerURL:       st.IssuerURL,
		Tier:            st.Tier,
		Epoch:           st.Epoch,
		ActiveUntil:     st.ActiveUntil,
		RemainingPasses: st.RemainingPasses,
		WalletBalance:   bal,
	}
}

func (c *SubscriptionClient) loadLocked() error {
	raw, err := os.ReadFile(c.statePath)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	plain, err := decryptKeystoreBlob(raw, os.Getenv("QVEIL_KEYSTORE_PASSPHRASE"))
	if err != nil {
		return fmt.Errorf("decrypt subscription state: %w", err)
	}
	defer zeroBytes(plain)
	var st persistedSubscriptionState
	if err := json.Unmarshal(plain, &st); err != nil {
		return fmt.Errorf("decode subscription state: %w", err)
	}
	if st.AccessKey != "" {
		if norm, vErr := ValidateAccessKey(st.AccessKey); vErr == nil {
			st.AccessKey = norm
		} else {
			return vErr
		}
	}
	c.state = st
	return nil
}

func (c *SubscriptionClient) persistLocked() error {
	if c.statePath == "" {
		return nil
	}
	dir := filepath.Dir(c.statePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(c.state, "", "  ")
	if err != nil {
		return err
	}
	defer zeroBytes(raw)
	out, err := encryptKeystoreBlob(raw, os.Getenv("QVEIL_KEYSTORE_PASSPHRASE"))
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".subscription-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(out); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, c.statePath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func (c *SubscriptionClient) getHTTPClient() *http.Client {
	c.mu.Lock()
	hc := c.httpClient
	c.mu.Unlock()
	if hc != nil {
		return hc
	}
	return &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type fetchedDirectoryKeys struct {
	epoch      string
	defaultKey *rsa.PublicKey
	tierKeys   map[string]*rsa.PublicKey
}

func parseRSAPubKeyB64(b64 string) (*rsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, err
	}
	pkAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pk, ok := pkAny.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("issuer public key is not RSA")
	}
	return pk, nil
}

func (c *SubscriptionClient) fetchDirectoryRSAKeys(ctx context.Context, issuerURL string) (*fetchedDirectoryKeys, error) {
	normIssuer, err := c.ValidateIssuerURL(issuerURL)
	if err != nil {
		return nil, fmt.Errorf("invalid issuer URL: %w", err)
	}

	pinned := c.PinnedAuthority()
	if pinned == "" && strings.EqualFold(normIssuer, DefaultSubscriptionIssuerURL) {
		pinned = DefaultSubscriptionAuthorityHex
	}
	if !IsValidSHA256Hex(pinned) {
		return nil, errors.New("FAIL-CLOSED: subscription issuer requires a valid 64-hex pinnedAuthorityIDHex")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, normIssuer+"/v1/directory", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.getHTTPClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch issuer directory: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("issuer directory HTTP %d", resp.StatusCode)
	}
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}

	var sd SignedDirectory
	if err := json.Unmarshal(rawBody, &sd); err != nil {
		return nil, fmt.Errorf("decode issuer directory: %w", err)
	}

	// C6: ALWAYS verify Ed25519 + SLH-DSA + ML-DSA-87 signature against pinnedAuthorityIDHex FIRST!
	defaultKey, err := VerifyDirectory(&sd, pinned, time.Now())
	if err != nil {
		return nil, fmt.Errorf("verify issuer directory: %w", err)
	}

	// C6: Read tier blind-signing RSA public keys STRICTLY from sd.Payload.TierRSAPubDER
	// (covered by the directory signature). NEVER fall back to unsigned top-level JSON fields!
	tierKeys := make(map[string]*rsa.PublicKey, len(sd.Payload.TierRSAPubDER))
	baseEpoch := strings.ToLower(strings.TrimSpace(sd.Payload.Epoch))
	if idx := strings.IndexByte(baseEpoch, ':'); idx > 0 {
		baseEpoch = baseEpoch[:idx]
	}
	for rawKey, b64 := range sd.Payload.TierRSAPubDER {
		k := strings.ToLower(strings.TrimSpace(rawKey))
		if k == "" || strings.TrimSpace(b64) == "" {
			continue
		}
		pk, pErr := parseRSAPubKeyB64(b64)
		if pErr != nil {
			return nil, fmt.Errorf("parse signed tierRsaPubDer[%q]: %w", rawKey, pErr)
		}
		tierKeys[k] = pk
		// Map active-epoch "<epoch>:<tier>" entries (e.g. "2027-01:pro") onto bare "<tier>" too.
		if colon := strings.LastIndexByte(k, ':'); colon > 0 && colon < len(k)-1 {
			epPart := k[:colon]
			tierPart := k[colon+1:]
			if baseEpoch == "" || epPart == baseEpoch {
				if _, exists := tierKeys[tierPart]; !exists {
					tierKeys[tierPart] = pk
				}
			}
		}
	}

	if defaultKey == nil && len(tierKeys) == 0 {
		return nil, errors.New("verified issuer directory missing RSA blind-signing public key")
	}
	return &fetchedDirectoryKeys{
		epoch:      sd.Payload.Epoch,
		defaultKey: defaultKey,
		tierKeys:   tierKeys,
	}, nil
}

type ramMintOutcome struct {
	vouchers        []*AccessVoucher
	epoch           string
	tier            string
	remainingPasses int
	activeUntil     string
}

func (c *SubscriptionClient) mintVouchersInRAM(
	ctx context.Context,
	accessKey string,
	issuerURL string,
	knownTier string,
	batchSize int,
) (*ramMintOutcome, error) {
	if batchSize <= 0 {
		batchSize = DefaultSubscriptionBatchSize
	}
	if batchSize > MaxSubscriptionAutoMintBatchSize {
		batchSize = MaxSubscriptionAutoMintBatchSize
	}

	dirKeys, err := c.fetchDirectoryRSAKeys(ctx, issuerURL)
	if err != nil {
		return nil, err
	}
	rsaPub := dirKeys.defaultKey
	normKnownTier := strings.ToLower(strings.TrimSpace(knownTier))
	if normKnownTier != "" {
		if tk, ok := dirKeys.tierKeys[normKnownTier]; ok && tk != nil {
			rsaPub = tk
		}
	} else if proKey, ok := dirKeys.tierKeys["pro"]; ok && proKey != nil {
		// Paid QV-... access keys default to tier-matched RSA keys ("pro" first, with automatic
		// 1-shot retry + persistent tier caching if the key belongs to "sovereign" or "team").
		rsaPub = proKey
	}
	if rsaPub == nil {
		for _, tk := range dirKeys.tierKeys {
			rsaPub = tk
			break
		}
	}

	epoch := dirKeys.epoch
	if epoch == "" {
		epoch = time.Now().UTC().Format("2006-01")
	}

	mintOnce := func(signingPK *rsa.PublicKey) (*ramMintOutcome, string, error) {
		blindedB64 := make([]string, 0, batchSize)
		pendings := make([]*PendingVoucher, 0, batchSize)
		for i := 0; i < batchSize; i++ {
			bMsg, pend, bErr := NewBlindedVoucherRequest(epoch, signingPK)
			if bErr != nil {
				return nil, "", fmt.Errorf("blind voucher request[%d]: %w", i, bErr)
			}
			blindedB64 = append(blindedB64, base64.StdEncoding.EncodeToString(bMsg))
			pendings = append(pendings, pend)
		}

		reqBody, _ := json.Marshal(map[string]any{
			"accessKey":       accessKey,
			"blindedMessages": blindedB64,
		})
		hReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(issuerURL, "/")+"/v1/subscriptions/auto-mint", bytes.NewReader(reqBody))
		if err != nil {
			return nil, "", err
		}
		hReq.Header.Set("Content-Type", "application/json")
		hResp, err := c.getHTTPClient().Do(hReq)
		if err != nil {
			return nil, "", fmt.Errorf("auto-mint HTTP request failed: %w", err)
		}
		defer hResp.Body.Close()
		if hResp.StatusCode != http.StatusOK {
			msg, _ := io.ReadAll(io.LimitReader(hResp.Body, 1024))
			return nil, "", fmt.Errorf("auto-mint rejected (%d): %s", hResp.StatusCode, strings.TrimSpace(string(msg)))
		}
		var out struct {
			Epoch             string   `json:"epoch"`
			Tier              string   `json:"tier"`
			BlindedSignatures []string `json:"blindedSignatures"`
			BlindSignatures   []string `json:"blindSignatures"` // defensive compatibility alias
			RemainingPasses   int      `json:"remainingPasses"`
			ActiveUntil       string   `json:"activeUntil"`
		}
		if err := json.NewDecoder(io.LimitReader(hResp.Body, 4*1024*1024)).Decode(&out); err != nil {
			return nil, "", fmt.Errorf("decode auto-mint response: %w", err)
		}
		respTier := strings.ToLower(strings.TrimSpace(out.Tier))
		sigs := out.BlindedSignatures
		if len(sigs) == 0 {
			sigs = out.BlindSignatures
		}
		if len(sigs) == 0 {
			return nil, respTier, errors.New("auto-mint response contained no blinded signatures")
		}

		vouchers := make([]*AccessVoucher, 0, len(sigs))
		var lastFinErr error
		for i, sigB64 := range sigs {
			if i >= len(pendings) {
				break
			}
			sigBytes, decErr := base64.StdEncoding.DecodeString(sigB64)
			if decErr != nil {
				lastFinErr = decErr
				continue
			}
			v, finErr := pendings[i].Finalize(sigBytes)
			if finErr != nil {
				lastFinErr = finErr
				continue
			}
			if out.Epoch != "" {
				v.Epoch = out.Epoch
			}
			vouchers = append(vouchers, v)
		}
		if len(vouchers) == 0 {
			if lastFinErr != nil {
				return nil, respTier, fmt.Errorf("failed to unblind auto-minted vouchers: %w", lastFinErr)
			}
			return nil, respTier, errors.New("no valid vouchers finalized from auto-mint response")
		}
		return &ramMintOutcome{
			vouchers:        vouchers,
			epoch:           out.Epoch,
			tier:            respTier,
			remainingPasses: out.RemainingPasses,
			activeUntil:     out.ActiveUntil,
		}, respTier, nil
	}

	outcome, respTier, err := mintOnce(rsaPub)
	if err != nil && respTier != "" {
		// If the server signed under a signed tier-specific RSA key that differs from the initial key,
		// retry once using ONLY the verified signed key from sd.Payload.TierRSAPubDER.
		if tierPK, ok := dirKeys.tierKeys[respTier]; ok && tierPK != nil && tierPK != rsaPub {
			outcome, _, err = mintOnce(tierPK)
		}
	}
	if err != nil {
		return nil, err
	}
	return outcome, nil
}

// VerifyAndActivate validates accessKey + issuerURL, fetches and cryptographically verifies the
// issuer directory, and mints + unblinds initial unlinkable RFC 9474 vouchers strictly in RAM
// BEFORE persisting the Access Key on disk. If verification or minting fails for any reason,
// any existing paid Access Key stored on disk and in memory remains completely untouched!
func (c *SubscriptionClient) VerifyAndActivate(
	ctx context.Context,
	accessKey string,
	issuerURL string,
	minBalance int,
	batchSize int,
) (*AutoMintResult, error) {
	normKey, err := ValidateAccessKey(accessKey)
	if err != nil {
		return nil, err
	}
	normIssuer, err := c.ValidateIssuerURL(issuerURL)
	if err != nil {
		return nil, fmt.Errorf("invalid issuer URL: %w", err)
	}

	c.mu.Lock()
	wal := c.wallet
	c.mu.Unlock()

	if minBalance <= 0 {
		minBalance = DefaultSubscriptionMinBalance
	}
	if batchSize <= 0 {
		batchSize = DefaultSubscriptionBatchSize
	}
	if batchSize > MaxSubscriptionAutoMintBatchSize {
		batchSize = MaxSubscriptionAutoMintBatchSize
	}

	// Always verify the candidate Access Key against the live issuer before persisting.
	// If the wallet is already above minBalance, mint 1 verification voucher so a bad QR key
	// can never bypass verification and clobber an existing paid key!
	mintCount := batchSize
	if wal != nil && wal.AvailableCount() >= minBalance {
		mintCount = 1
	}

	outcome, err := c.mintVouchersInRAM(ctx, normKey, normIssuer, "", mintCount)
	if err != nil {
		return nil, err
	}

	added := len(outcome.vouchers)
	walBal := 0
	if wal != nil {
		added, err = wal.Import(outcome.vouchers)
		if err != nil {
			return nil, fmt.Errorf("import verified activation vouchers: %w", err)
		}
		walBal = wal.AvailableCount()
	}

	// Only NOW persist the verified Access Key + metadata atomically to disk.
	c.mu.Lock()
	prevState := c.state
	prevLoaded := c.loaded
	c.state = persistedSubscriptionState{
		AccessKey:       normKey,
		IssuerURL:       normIssuer,
		Tier:            outcome.tier,
		Epoch:           outcome.epoch,
		ActiveUntil:     outcome.activeUntil,
		RemainingPasses: outcome.remainingPasses,
		UpdatedAt:       time.Now().UTC(),
	}
	c.loaded = true
	persistErr := c.persistLocked()
	if persistErr != nil {
		c.state = prevState
		c.loaded = prevLoaded
		c.mu.Unlock()
		return nil, persistErr
	}
	c.mu.Unlock()

	return &AutoMintResult{
		MintedCount:     added,
		Epoch:           outcome.epoch,
		Tier:            outcome.tier,
		RemainingPasses: outcome.remainingPasses,
		ActiveUntil:     outcome.activeUntil,
		WalletBalance:   walBal,
	}, nil
}

// AutoMintBatch blinds `batchSize` fresh RFC 9474 voucher nullifiers locally, calls
// POST /v1/subscriptions/auto-mint with the stored Access Key, unblinds the returned
// signatures locally, and imports the unlinkable AccessVouchers into DurableVoucherWallet.
func (c *SubscriptionClient) AutoMintBatch(ctx context.Context, batchSize int) (*AutoMintResult, error) {
	accessKey, issuerURL, err := c.LoadAccessKey()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	wal := c.wallet
	knownTier := strings.ToLower(strings.TrimSpace(c.state.Tier))
	c.mu.Unlock()
	if wal == nil {
		return nil, errors.New("durable voucher wallet not attached")
	}

	outcome, err := c.mintVouchersInRAM(ctx, accessKey, issuerURL, knownTier, batchSize)
	if err != nil {
		return nil, err
	}
	added, err := wal.Import(outcome.vouchers)
	if err != nil {
		return nil, fmt.Errorf("import auto-minted vouchers: %w", err)
	}

	c.mu.Lock()
	if outcome.tier != "" {
		c.state.Tier = outcome.tier
	}
	if outcome.epoch != "" {
		c.state.Epoch = outcome.epoch
	}
	if outcome.activeUntil != "" {
		c.state.ActiveUntil = outcome.activeUntil
	}
	c.state.RemainingPasses = outcome.remainingPasses
	c.state.UpdatedAt = time.Now().UTC()
	_ = c.persistLocked()
	c.mu.Unlock()

	return &AutoMintResult{
		MintedCount:     added,
		Epoch:           outcome.epoch,
		Tier:            outcome.tier,
		RemainingPasses: outcome.remainingPasses,
		ActiveUntil:     outcome.activeUntil,
		WalletBalance:   wal.AvailableCount(),
	}, nil
}

// EnsureWalletReplenished silently mints a fresh batch of unlinkable RFC 9474 vouchers
// whenever an Access Key is configured and DurableVoucherWallet balance drops below minBalance
// (defaults: minBalance=10, batchSize=15).
func (c *SubscriptionClient) EnsureWalletReplenished(ctx context.Context, minBalance int, batchSize int) (int, error) {
	if !c.HasAccessKey() {
		return 0, nil
	}
	c.mu.Lock()
	wal := c.wallet
	c.mu.Unlock()
	if wal == nil {
		return 0, errors.New("durable voucher wallet not attached")
	}
	if minBalance <= 0 {
		minBalance = DefaultSubscriptionMinBalance
	}
	if batchSize <= 0 {
		batchSize = DefaultSubscriptionBatchSize
	}
	if wal.AvailableCount() >= minBalance {
		return 0, nil
	}
	res, err := c.AutoMintBatch(ctx, batchSize)
	if err != nil {
		return 0, err
	}
	return res.MintedCount, nil
}
