package qveil

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// WAVE 132D: BYO-SERVER FEDERATION REGISTRY & WHISPER DEAD-DROP FANOUT
//
// Lets any Q-Veil user self-host their own Guard / Exit / Overlay / Whisper
// dead-drop / File Drop / Rendezvous node and import it across Desktop, TUI,
// and Android via a single pinned `qveil-node://` URI or QR code.
// ============================================================================

var allowedCustomServerRoles = map[string]struct{}{
	"exit":       {},
	"guard":      {},
	"overlay":    {},
	"whisper":    {},
	"drop":       {},
	"rendezvous": {},
}

// CustomServerEntry describes a user-added BYO Q-Veil server with mandatory
// 64-hex PQ identity pinning (Ed25519 + SLH-DSA + ML-DSA-87) and optional TLS
// leaf certificate SHA-256 fingerprint pinning.
type CustomServerEntry struct {
	ID                   string    `json:"id"`
	Label                string    `json:"label"`
	Host                 string    `json:"host"`
	Port                 int       `json:"port"`
	WhisperPort          int       `json:"whisperPort,omitempty"`
	IdentityIDHex        string    `json:"identityIdHex"`
	Roles                []string  `json:"roles"`
	TLSFingerprintSHA256 string    `json:"tlsFingerprintSha256,omitempty"`
	PersonalAccessToken  string    `json:"personalAccessToken,omitempty"`
	Pinned               bool      `json:"pinned"`
	Enabled              bool      `json:"enabled"`
	AddedAt              time.Time `json:"addedAt"`
}

// NodeURIOptions controls optional host admission relaxations (tests only).
type NodeURIOptions struct {
	AllowLoopback bool
}

func containsControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateNodeHost(host string, allowLoopback bool) error {
	h := strings.TrimSpace(host)
	if h == "" || len(h) > 253 || h != host {
		return errors.New("invalid node host")
	}
	if containsControlChars(h) || strings.ContainsAny(h, " \t\r\n/\\@<>\"'`;?&#") {
		return errors.New("node host contains disallowed characters")
	}
	lower := strings.TrimSuffix(strings.ToLower(h), ".")
	if lower == "" {
		return errors.New("empty node host")
	}
	// Always block cloud metadata hostnames and internal suffix aliases.
	if lower == "metadata.google.internal" || lower == "metadata.goog" ||
		lower == "metadata" || strings.HasSuffix(lower, ".internal") ||
		strings.HasSuffix(lower, ".local") {
		return errors.New("node host blocked by anti-SSRF policy")
	}
	isLoopbackName := lower == "localhost" || strings.HasSuffix(lower, ".localhost")
	if isLoopbackName {
		if !allowLoopback {
			return errors.New("loopback node host blocked by anti-SSRF policy")
		}
		return nil
	}
	if ip := net.ParseIP(lower); ip != nil {
		// Always block IPv4-mapped IPv6 literals (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254)
		// even when allowLoopback is enabled for local tests.
		if strings.Contains(lower, ":") && ip.To4() != nil {
			return errors.New("IPv4-mapped IPv6 literal blocked by anti-SSRF policy")
		}
		if ip.IsLoopback() {
			if !allowLoopback {
				return errors.New("loopback IP blocked by anti-SSRF policy")
			}
			return nil
		}
		if IsPrivateOrMetadataIP(ip) || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return errors.New("private/link-local/metadata IP blocked by anti-SSRF policy")
		}
		return nil
	}
	// Validate DNS hostname labels (RFC 1123 subset; allows .qveil hidden hosts too).
	labels := strings.Split(lower, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return errors.New("invalid DNS label in node host")
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return errors.New("invalid hyphenated label in node host")
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return errors.New("invalid character in node hostname")
			}
		}
	}
	return nil
}

func normalizeAndValidateRoles(rawRoles []string) ([]string, error) {
	if len(rawRoles) == 0 {
		return []string{"exit", "whisper"}, nil
	}
	seen := make(map[string]struct{}, len(rawRoles))
	out := make([]string, 0, len(rawRoles))
	for _, r := range rawRoles {
		role := strings.ToLower(strings.TrimSpace(r))
		if role == "" {
			continue
		}
		if _, ok := allowedCustomServerRoles[role]; !ok {
			return nil, fmt.Errorf("unsupported node role %q", role)
		}
		if _, dup := seen[role]; !dup {
			seen[role] = struct{}{}
			out = append(out, role)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one valid role is required")
	}
	return out, nil
}

func sanitizeNodeLabel(raw, fallback string) (string, error) {
	lbl := strings.TrimSpace(raw)
	if lbl == "" {
		lbl = fallback
	}
	if containsControlChars(lbl) {
		return "", errors.New("node label contains control characters")
	}
	if strings.ContainsAny(lbl, "<>\"'`") {
		return "", errors.New("node label contains disallowed HTML/quote characters")
	}
	if len(lbl) > 64 {
		lbl = lbl[:64]
	}
	return lbl, nil
}

func validateCustomServerEntry(entry *CustomServerEntry, opts NodeURIOptions) error {
	if entry == nil {
		return errors.New("nil custom server entry")
	}
	if err := validateNodeHost(entry.Host, opts.AllowLoopback); err != nil {
		return err
	}
	if entry.Port < 1 || entry.Port > 65535 || entry.Port == 25 {
		return fmt.Errorf("invalid node port %d", entry.Port)
	}
	if entry.WhisperPort != 0 && (entry.WhisperPort < 1 || entry.WhisperPort > 65535 || entry.WhisperPort == 25) {
		return fmt.Errorf("invalid whisper port %d", entry.WhisperPort)
	}
	idHex := strings.ToLower(strings.TrimSpace(entry.IdentityIDHex))
	if !IsValidSHA256Hex(idHex) {
		return errors.New("identityIdHex must be a 64-char hex PQ identity fingerprint")
	}
	entry.IdentityIDHex = idHex

	if entry.TLSFingerprintSHA256 != "" {
		pin := strings.ToLower(strings.TrimSpace(entry.TLSFingerprintSHA256))
		if !IsValidSHA256Hex(pin) {
			return errors.New("tlsFingerprintSha256 must be a 64-char hex SHA-256 digest")
		}
		entry.TLSFingerprintSHA256 = pin
	}
	if entry.PersonalAccessToken != "" {
		tok := strings.ToLower(strings.TrimSpace(entry.PersonalAccessToken))
		if !IsValidSHA256Hex(tok) {
			return errors.New("personalAccessToken must be a 64-char hex token")
		}
		entry.PersonalAccessToken = tok
	}
	roles, err := normalizeAndValidateRoles(entry.Roles)
	if err != nil {
		return err
	}
	entry.Roles = roles

	lbl, err := sanitizeNodeLabel(entry.Label, entry.Host)
	if err != nil {
		return err
	}
	entry.Label = lbl
	if entry.ID == "" {
		entry.ID = "node-" + idHex[:16]
	}
	if entry.AddedAt.IsZero() {
		entry.AddedAt = time.Now().UTC()
	}
	entry.Pinned = true
	return nil
}

// FormatNodeURI formats a CustomServerEntry into a canonical, copyable `qveil-node://` URI:
//
//	qveil-node://<host>:<port>?id=<64-hex>&roles=exit,whisper,drop&label=<name>&pin=<sha256>
func FormatNodeURI(entry CustomServerEntry) (string, error) {
	return FormatNodeURIWithOptions(entry, NodeURIOptions{})
}

// FormatNodeURIWithOptions formats a CustomServerEntry with explicit validation options.
func FormatNodeURIWithOptions(entry CustomServerEntry, opts NodeURIOptions) (string, error) {
	cp := entry
	if err := validateCustomServerEntry(&cp, opts); err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("id", cp.IdentityIDHex)
	q.Set("roles", strings.Join(cp.Roles, ","))
	if cp.Label != "" {
		q.Set("label", cp.Label)
	}
	if cp.TLSFingerprintSHA256 != "" {
		q.Set("pin", cp.TLSFingerprintSHA256)
	}
	if cp.PersonalAccessToken != "" {
		q.Set("token", cp.PersonalAccessToken)
	}
	if cp.WhisperPort > 0 && cp.WhisperPort != cp.Port {
		q.Set("whisper_port", strconv.Itoa(cp.WhisperPort))
	}
	u := &url.URL{
		Scheme:   "qveil-node",
		Host:     net.JoinHostPort(cp.Host, strconv.Itoa(cp.Port)),
		RawQuery: q.Encode(),
	}
	return u.String(), nil
}

// ParseNodeURI strictly parses and validates a `qveil-node://` URI, rejecting malformed
// 64-hex PQ identities, invalid ports, control-char/CRLF injection, and SSRF targets
// (loopback, RFC1918, link-local, cloud metadata).
func ParseNodeURI(rawURI string) (*CustomServerEntry, error) {
	return ParseNodeURIWithOptions(rawURI, NodeURIOptions{})
}

// ParseNodeURIWithOptions parses a `qveil-node://` URI with explicit validation options.
func ParseNodeURIWithOptions(rawURI string, opts NodeURIOptions) (*CustomServerEntry, error) {
	if rawURI == "" || len(rawURI) > 2048 {
		return nil, errors.New("node URI empty or exceeds 2048 bytes")
	}
	if containsControlChars(rawURI) {
		return nil, errors.New("node URI contains forbidden control characters")
	}
	trimmed := strings.TrimSpace(rawURI)
	if trimmed != rawURI || strings.ContainsAny(trimmed, " \t\r\n") {
		return nil, errors.New("node URI must not contain unescaped whitespace")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("malformed node URI: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "qveil-node") {
		return nil, fmt.Errorf("unsupported URI scheme %q (want qveil-node)", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("node URI must not contain userinfo credentials")
	}
	if u.Path != "" && u.Path != "/" {
		return nil, errors.New("node URI must not contain a path")
	}
	if u.Fragment != "" {
		return nil, errors.New("node URI must not contain a fragment")
	}
	host := u.Hostname()
	portStr := u.Port()
	if host == "" || portStr == "" {
		return nil, errors.New("node URI must specify explicit host:port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || port == 25 {
		return nil, fmt.Errorf("invalid node port %q", portStr)
	}

	q := u.Query()
	idHex := strings.ToLower(strings.TrimSpace(q.Get("id")))
	if !IsValidSHA256Hex(idHex) {
		return nil, errors.New("node URI requires 64-hex PQ identity pin in id=")
	}

	var roles []string
	if rawRoles := strings.TrimSpace(q.Get("roles")); rawRoles != "" {
		if containsControlChars(rawRoles) {
			return nil, errors.New("roles contains control characters")
		}
		roles = strings.Split(rawRoles, ",")
	}
	pin := strings.ToLower(strings.TrimSpace(q.Get("pin")))
	token := strings.ToLower(strings.TrimSpace(q.Get("token")))
	label := strings.TrimSpace(q.Get("label"))

	var whisperPort int
	if wpStr := strings.TrimSpace(q.Get("whisper_port")); wpStr != "" {
		wp, wpErr := strconv.Atoi(wpStr)
		if wpErr != nil || wp < 1 || wp > 65535 || wp == 25 {
			return nil, fmt.Errorf("invalid whisper_port %q", wpStr)
		}
		whisperPort = wp
	}

	entry := &CustomServerEntry{
		ID:                   "node-" + idHex[:16],
		Label:                label,
		Host:                 host,
		Port:                 port,
		WhisperPort:          whisperPort,
		IdentityIDHex:        idHex,
		Roles:                roles,
		TLSFingerprintSHA256: pin,
		PersonalAccessToken:  token,
		Pinned:               true,
		Enabled:              true,
		AddedAt:              time.Now().UTC(),
	}
	if err := validateCustomServerEntry(entry, opts); err != nil {
		return nil, err
	}
	return entry, nil
}

// CustomServerRegistry is a thread-safe persistent JSON store (0600 perms, atomic rename)
// managing user-added BYO Q-Veil servers.
type CustomServerRegistry struct {
	mu            sync.RWMutex
	path          string
	allowLoopback bool
	entries       map[string]CustomServerEntry // keyed by IdentityIDHex
	order         []string
}

type customServerRegistryDisk struct {
	Version int                 `json:"version"`
	Servers []CustomServerEntry `json:"servers"`
}

// OpenCustomServerRegistry loads (or initializes) a persistent custom server registry at path.
// Passing path == "" creates an in-memory registry.
func OpenCustomServerRegistry(path string) (*CustomServerRegistry, error) {
	r := &CustomServerRegistry{
		path:    path,
		entries: make(map[string]CustomServerEntry),
	}
	if path == "" {
		return r, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return r, nil
		}
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return r, nil
	}
	var disk customServerRegistryDisk
	if err := json.Unmarshal(raw, &disk); err != nil {
		return nil, fmt.Errorf("decode custom servers registry: %w", err)
	}
	for _, ent := range disk.Servers {
		idHex := strings.ToLower(strings.TrimSpace(ent.IdentityIDHex))
		if !IsValidSHA256Hex(idHex) {
			continue
		}
		ent.IdentityIDHex = idHex
		if ent.ID == "" {
			ent.ID = "node-" + idHex[:16]
		}
		if _, exists := r.entries[idHex]; !exists {
			r.order = append(r.order, idHex)
		}
		r.entries[idHex] = ent
	}
	return r, nil
}

// SetAllowLoopback enables loopback host parsing/registration (for local unit tests only).
func (r *CustomServerRegistry) SetAllowLoopback(allow bool) {
	r.mu.Lock()
	r.allowLoopback = allow
	r.mu.Unlock()
}

// AddFromURI strictly parses a `qveil-node://` URI, upserts the server, and atomically persists.
func (r *CustomServerRegistry) AddFromURI(rawURI string) (*CustomServerEntry, error) {
	r.mu.RLock()
	opts := NodeURIOptions{AllowLoopback: r.allowLoopback}
	r.mu.RUnlock()
	ent, err := ParseNodeURIWithOptions(rawURI, opts)
	if err != nil {
		return nil, err
	}
	return r.AddEntry(*ent)
}

// AddEntry validates, upserts, and atomically persists a CustomServerEntry.
func (r *CustomServerRegistry) AddEntry(entry CustomServerEntry) (*CustomServerEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := validateCustomServerEntry(&entry, NodeURIOptions{AllowLoopback: r.allowLoopback}); err != nil {
		return nil, err
	}
	if _, exists := r.entries[entry.IdentityIDHex]; !exists {
		r.order = append(r.order, entry.IdentityIDHex)
	}
	cp := cloneCustomServerEntry(entry)
	r.entries[cp.IdentityIDHex] = cp
	if err := r.persistLocked(); err != nil {
		return nil, err
	}
	out := cloneCustomServerEntry(cp)
	return &out, nil
}

// Remove deletes a custom server matching either entry.ID or entry.IdentityIDHex.
func (r *CustomServerRegistry) Remove(id string) (bool, error) {
	needle := strings.ToLower(strings.TrimSpace(id))
	if needle == "" {
		return false, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var targetKey string
	for key, ent := range r.entries {
		if strings.ToLower(ent.ID) == needle || key == needle {
			targetKey = key
			break
		}
	}
	if targetKey == "" {
		return false, nil
	}
	delete(r.entries, targetKey)
	nextOrder := make([]string, 0, len(r.order))
	for _, k := range r.order {
		if k != targetKey {
			nextOrder = append(nextOrder, k)
		}
	}
	r.order = nextOrder
	if err := r.persistLocked(); err != nil {
		return true, err
	}
	return true, nil
}

// SetEnabled toggles whether a registered custom server participates in routing/fanout.
func (r *CustomServerRegistry) SetEnabled(id string, enabled bool) (bool, error) {
	needle := strings.ToLower(strings.TrimSpace(id))
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, ent := range r.entries {
		if strings.ToLower(ent.ID) == needle || key == needle {
			ent.Enabled = enabled
			r.entries[key] = ent
			return true, r.persistLocked()
		}
	}
	return false, nil
}

// List returns defensive copies of all registered custom servers in insertion order.
func (r *CustomServerRegistry) List() []CustomServerEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]CustomServerEntry, 0, len(r.order))
	for _, k := range r.order {
		if ent, ok := r.entries[k]; ok {
			out = append(out, cloneCustomServerEntry(ent))
		}
	}
	return out
}

func entryHasRole(ent CustomServerEntry, role string) bool {
	for _, r := range ent.Roles {
		if strings.EqualFold(r, role) {
			return true
		}
	}
	return false
}

// WhisperEndpointURL returns the HTTP(S) base URL for an entry's Whisper dead-drop endpoint.
func (e CustomServerEntry) WhisperEndpointURL(allowLoopbackHTTP bool) string {
	port := e.WhisperPort
	if port <= 0 {
		port = e.Port
	}
	scheme := "https"
	if allowLoopbackHTTP && isLoopbackHostOrAddr(e.Host) && e.TLSFingerprintSHA256 == "" {
		scheme = "http"
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(e.Host, strconv.Itoa(port)))
}

// ActiveWhisperEndpoints returns base URLs for all enabled BYO servers serving the
// "whisper" or "drop" roles.
func (r *CustomServerRegistry) ActiveWhisperEndpoints() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.order))
	seen := make(map[string]struct{})
	for _, k := range r.order {
		ent, ok := r.entries[k]
		if !ok || !ent.Enabled {
			continue
		}
		if !entryHasRole(ent, "whisper") && !entryHasRole(ent, "drop") {
			continue
		}
		ep := ent.WhisperEndpointURL(r.allowLoopback)
		if _, dup := seen[ep]; !dup {
			seen[ep] = struct{}{}
			out = append(out, ep)
		}
	}
	return out
}

// ActiveExitNodes returns all enabled BYO servers advertising the "exit" role.
func (r *CustomServerRegistry) ActiveExitNodes() []CustomServerEntry {
	return r.activeByRole("exit")
}

// ActiveGuardNodes returns all enabled BYO servers advertising the "guard" role.
func (r *CustomServerRegistry) ActiveGuardNodes() []CustomServerEntry {
	return r.activeByRole("guard")
}

// ActiveOverlayNodes returns all enabled BYO servers advertising the "overlay" role.
func (r *CustomServerRegistry) ActiveOverlayNodes() []CustomServerEntry {
	return r.activeByRole("overlay")
}

func (r *CustomServerRegistry) activeByRole(role string) []CustomServerEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]CustomServerEntry, 0)
	for _, k := range r.order {
		ent, ok := r.entries[k]
		if !ok || !ent.Enabled || !entryHasRole(ent, role) {
			continue
		}
		out = append(out, cloneCustomServerEntry(ent))
	}
	return out
}

func cloneCustomServerEntry(e CustomServerEntry) CustomServerEntry {
	cp := e
	if len(e.Roles) > 0 {
		cp.Roles = append([]string(nil), e.Roles...)
	}
	return cp
}

func (r *CustomServerRegistry) persistLocked() error {
	if r.path == "" {
		return nil
	}
	dir := filepath.Dir(r.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	servers := make([]CustomServerEntry, 0, len(r.order))
	for _, k := range r.order {
		if ent, ok := r.entries[k]; ok {
			servers = append(servers, ent)
		}
	}
	raw, err := json.MarshalIndent(customServerRegistryDisk{
		Version: 1,
		Servers: servers,
	}, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp, err := os.CreateTemp(dir, ".custom-servers-*.tmp")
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
	if _, err := tmp.Write(raw); err != nil {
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
	if err := os.Rename(tmpName, r.path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// BuildMultiEpochVerifierFromDirectory cryptographically verifies a SignedDirectory
// against pinnedAuthorityIDHex (Ed25519 + SLH-DSA + ML-DSA-87 + expiration) and loads
// ALL signed TierRSAPubDER keys plus the base IssuerRSAPubDER (and grace PreviousIssuerRSAPubDER)
// into a MultiEpochVoucherVerifier and base VoucherVerifier. Fails closed on any verification
// error or if no valid RSA keys exist in the signed payload.
func BuildMultiEpochVerifierFromDirectory(
	sd *SignedDirectory,
	pinnedAuthorityIDHex string,
	now time.Time,
) (*MultiEpochVoucherVerifier, *VoucherVerifier, error) {
	pinned := strings.ToLower(strings.TrimSpace(pinnedAuthorityIDHex))
	if !IsValidSHA256Hex(pinned) {
		return nil, nil, errors.New("FAIL-CLOSED: valid 64-hex pinnedAuthorityIDHex is required")
	}
	basePK, err := VerifyDirectory(sd, pinned, now)
	if err != nil {
		return nil, nil, fmt.Errorf("FAIL-CLOSED: directory verification failed: %w", err)
	}
	mev := NewMultiEpochVoucherVerifier()
	loaded := 0
	var baseVV *VoucherVerifier

	if basePK != nil && strings.TrimSpace(sd.Payload.Epoch) != "" {
		if err := mev.AddEpoch(sd.Payload.Epoch, basePK); err != nil {
			return nil, nil, fmt.Errorf("register base epoch %q: %w", sd.Payload.Epoch, err)
		}
		vv, err := NewVoucherVerifier(sd.Payload.Epoch, basePK)
		if err != nil {
			return nil, nil, fmt.Errorf("init base voucher verifier: %w", err)
		}
		baseVV = vv
		loaded++
	}
	if strings.TrimSpace(sd.Payload.PreviousEpoch) != "" && strings.TrimSpace(sd.Payload.PreviousIssuerRSAPubDER) != "" {
		prevPK, pErr := ParseRSAPublicKeyPEMOrDER(sd.Payload.PreviousIssuerRSAPubDER)
		if pErr != nil {
			return nil, nil, fmt.Errorf("parse signed previousIssuerRsaPubDer: %w", pErr)
		}
		if err := mev.AddEpoch(sd.Payload.PreviousEpoch, prevPK); err != nil {
			return nil, nil, fmt.Errorf("register previous epoch %q: %w", sd.Payload.PreviousEpoch, err)
		}
		if baseVV != nil && basePK != nil {
			_ = baseVV.SetActiveAndGraceEpochs(sd.Payload.Epoch, basePK, sd.Payload.PreviousEpoch, prevPK)
		}
		loaded++
	}

	// Strictly trust ONLY cryptographically signed TierRSAPubDER entries inside sd.Payload.
	for rawTag, derB64 := range sd.Payload.TierRSAPubDER {
		tag := strings.TrimSpace(rawTag)
		if tag == "" || strings.TrimSpace(derB64) == "" {
			return nil, nil, fmt.Errorf("invalid empty signed tierRsaPubDer entry %q", rawTag)
		}
		tierPK, pErr := ParseRSAPublicKeyPEMOrDER(derB64)
		if pErr != nil {
			return nil, nil, fmt.Errorf("parse signed tierRsaPubDer[%q]: %w", tag, pErr)
		}
		epochTag := tag
		if !strings.Contains(tag, ":") {
			epochTag = FormatTierEpoch(sd.Payload.Epoch, tag)
		}
		if err := mev.AddEpoch(epochTag, tierPK); err != nil {
			return nil, nil, fmt.Errorf("register signed tier epoch %q: %w", epochTag, err)
		}
		loaded++
	}

	if loaded == 0 {
		return nil, nil, errors.New("FAIL-CLOSED: verified directory contains no signed voucher RSA keys")
	}
	return mev, baseVV, nil
}

// FetchAndBuildMultiEpochVerifier fetches GET <issuerURL>/v1/directory, strictly verifies
// the signed directory against pinnedAuthorityIDHex, and returns a populated
// MultiEpochVoucherVerifier + base VoucherVerifier + verified SignedDirectory.
func FetchAndBuildMultiEpochVerifier(
	ctx context.Context,
	httpClient *http.Client,
	issuerURL string,
	pinnedAuthorityIDHex string,
) (*SignedDirectory, *MultiEpochVoucherVerifier, *VoucherVerifier, error) {
	base := strings.TrimRight(strings.TrimSpace(issuerURL), "/")
	if base == "" {
		return nil, nil, nil, errors.New("issuerURL is required")
	}
	pinned := strings.ToLower(strings.TrimSpace(pinnedAuthorityIDHex))
	if !IsValidSHA256Hex(pinned) {
		return nil, nil, nil, errors.New("FAIL-CLOSED: valid 64-hex pinnedAuthorityIDHex is required")
	}
	hc := httpClient
	if hc == nil {
		hc = &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/directory", nil)
	if err != nil {
		return nil, nil, nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("fetch issuer directory: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, nil, fmt.Errorf("issuer directory HTTP %d", resp.StatusCode)
	}
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, nil, nil, err
	}
	var sd SignedDirectory
	if err := json.Unmarshal(rawBody, &sd); err != nil {
		return nil, nil, nil, fmt.Errorf("decode signed directory: %w", err)
	}
	mev, baseVV, err := BuildMultiEpochVerifierFromDirectory(&sd, pinned, time.Now())
	if err != nil {
		return nil, nil, nil, err
	}
	return &sd, mev, baseVV, nil
}

// StartGuardWithMultiEpochVerifier boots a GuardServer with BOTH VoucherVerifier and
// MultiEpochVerifier attached synchronously BEFORE accepting any connections, eliminating
// any open-relay window or data race. Fails closed if both verifiers are nil.
func StartGuardWithMultiEpochVerifier(
	listenAddr string,
	padCells bool,
	vv *VoucherVerifier,
	mev *MultiEpochVoucherVerifier,
	id *ScopedIdentity,
) (*GuardServer, error) {
	if vv == nil && mev == nil {
		return nil, errors.New("FAIL-CLOSED: guard requires non-nil VoucherVerifier or MultiEpochVoucherVerifier")
	}
	if id == nil {
		var err error
		id, err = GenerateScopedIdentity("guard_relay")
		if err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	g := &GuardServer{
		Identity:           id,
		Listener:           ln,
		PadCells:           padCells,
		VoucherVerifier:    vv,
		MultiEpochVerifier: mev,
		Resumption:         NewResumptionTicketIssuer(DefaultResumptionTicketTTL),
	}
	g.rateLimiter.Store(NewIPRateLimiter(20, 40))
	g.handshakeTimeoutNs.Store(int64(10 * time.Second))
	g.maxConcurrentConns.Store(4096)
	go g.serve()
	return g, nil
}

// ============================================================================
// FEDERATED WHISPER DEAD-DROP FANOUT (BYO + DEFAULT TSOTCHKE FALLBACK)
// ============================================================================

// FederatedWhisperMessage represents an encrypted dead-drop envelope fetched from
// one or more federated Whisper dead-drop servers.
type FederatedWhisperMessage struct {
	ID        string          `json:"id"`
	Envelope  json.RawMessage `json:"envelope"`
	ExpiresAt time.Time       `json:"expiresAt,omitempty"`
	SourceURL string          `json:"sourceUrl"`
}

// WhisperFanoutPushResult summarizes encrypted envelope push results across federated servers.
type WhisperFanoutPushResult struct {
	Succeeded []string          `json:"succeeded"`
	Failed    map[string]string `json:"failed,omitempty"`
}

// WhisperFanoutFetchResult summarizes deduplicated envelopes fetched across federated servers.
type WhisperFanoutFetchResult struct {
	Messages  []FederatedWhisperMessage `json:"messages"`
	Responded []string                  `json:"responded"`
	Failed    map[string]string         `json:"failed,omitempty"`
}

// FederatedWhisperFanout fans out encrypted Whisper dead-drop pushes and fetches across
// the user's enabled BYO servers plus the default Tsotchke dead-drop with graceful failover.
// Uses cached per-target HTTP transports with a single-resolution DNS-pinned DialContext
// to prevent DNS rebinding TOCTOU SSRF and transport/socket leaks.
type FederatedWhisperFanout struct {
	Registry        *CustomServerRegistry
	DefaultEndpoint string
	HTTPClient      *http.Client
	AllowLoopback   bool

	// Optional DNS lookup override for deterministic DNS-rebinding unit tests.
	lookupIPAddr func(ctx context.Context, host string) ([]net.IPAddr, error)

	clientMu    sync.Mutex
	clientCache map[string]*http.Client
	transports  []*http.Transport
}

// NewFederatedWhisperFanout creates a fanout helper using reg plus an optional default Tsotchke dead-drop URL.
func NewFederatedWhisperFanout(reg *CustomServerRegistry, defaultEndpoint string) *FederatedWhisperFanout {
	if defaultEndpoint == "" {
		defaultEndpoint = "https://vpn.tsotchke.net"
	}
	return &FederatedWhisperFanout{
		Registry:        reg,
		DefaultEndpoint: strings.TrimRight(defaultEndpoint, "/"),
		clientCache:     make(map[string]*http.Client),
	}
}

// Close releases all cached HTTP transports and closes idle connections cleanly.
func (f *FederatedWhisperFanout) Close() {
	f.clientMu.Lock()
	transports := f.transports
	f.transports = nil
	f.clientCache = make(map[string]*http.Client)
	f.clientMu.Unlock()
	for _, tr := range transports {
		if tr != nil {
			tr.CloseIdleConnections()
		}
	}
}

type fanoutTarget struct {
	url       string
	tlsPinHex string
}

func (f *FederatedWhisperFanout) targets() []fanoutTarget {
	seen := make(map[string]struct{})
	out := make([]fanoutTarget, 0, 4)
	if f.Registry != nil {
		for _, ent := range f.Registry.List() {
			if !ent.Enabled || (!entryHasRole(ent, "whisper") && !entryHasRole(ent, "drop")) {
				continue
			}
			ep := strings.TrimRight(ent.WhisperEndpointURL(f.AllowLoopback), "/")
			if _, dup := seen[ep]; !dup {
				seen[ep] = struct{}{}
				out = append(out, fanoutTarget{url: ep, tlsPinHex: ent.TLSFingerprintSHA256})
			}
		}
	}
	if def := strings.TrimRight(strings.TrimSpace(f.DefaultEndpoint), "/"); def != "" {
		if _, dup := seen[def]; !dup {
			seen[def] = struct{}{}
			out = append(out, fanoutTarget{url: def})
		}
	}
	return out
}

func validateFanoutIP(ip net.IP, allowLoopback bool) error {
	if ip == nil {
		return errors.New("nil resolved IP blocked (anti-SSRF)")
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return errors.New("loopback IP blocked (anti-SSRF)")
	}
	if IsPrivateOrMetadataIP(ip) {
		return errors.New("private/link-local/CGNAT/metadata IP blocked (anti-SSRF)")
	}
	return nil
}

// safeDialContext resolves DNS ONCE per dial, validates EVERY resolved IP via
// IsPrivateOrMetadataIP (permitting loopback only when allowLoopback == true), and dials
// the validated IP literal directly so DNS rebinding TOCTOU is impossible while Go's
// http.Transport preserves the original URL hostname for TLS SNI and cert verification.
func (f *FederatedWhisperFanout) safeDialContext(allowLoopback bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	lookup := f.lookupIPAddr
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
		}
		portNum, pErr := strconv.Atoi(port)
		if pErr != nil || portNum < 1 || portNum > 65535 || portNum == 25 {
			return nil, fmt.Errorf("invalid or disallowed dial port %q", port)
		}
		if err := validateNodeHost(host, allowLoopback); err != nil {
			return nil, err
		}
		if literalIP := net.ParseIP(host); literalIP != nil {
			if err := validateFanoutIP(literalIP, allowLoopback); err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(literalIP.String(), port))
		}
		ipAddrs, err := lookup(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("DNS lookup failed for %q: %w", host, err)
		}
		if len(ipAddrs) == 0 {
			return nil, fmt.Errorf("DNS lookup returned no IPs for %q", host)
		}
		// Fail closed if ANY resolved IP violates anti-SSRF policy (prevents dual-A rebinding tricks).
		for _, ipAddr := range ipAddrs {
			if err := validateFanoutIP(ipAddr.IP, allowLoopback); err != nil {
				return nil, fmt.Errorf("blocked resolved IP %s for %q: %w", ipAddr.IP.String(), host, err)
			}
		}
		var lastErr error
		for _, ipAddr := range ipAddrs {
			conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			if dErr == nil {
				return conn, nil
			}
			lastErr = dErr
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("failed to dial validated IPs for %q", host)
	}
}

func (f *FederatedWhisperFanout) validateTargetURLSyntax(rawURL string) error {
	if err := validateSafeRemoteURLWithOptions(rawURL, f.AllowLoopback, true); err != nil {
		return err
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return errors.New("malformed target URL")
	}
	return validateNodeHost(u.Hostname(), f.AllowLoopback)
}

func (f *FederatedWhisperFanout) clientForTarget(t fanoutTarget) *http.Client {
	if f.HTTPClient != nil && t.tlsPinHex == "" {
		return f.HTTPClient
	}
	allowLoopback := f.AllowLoopback
	expectedPin := strings.ToLower(strings.TrimSpace(t.tlsPinHex))
	cacheKey := fmt.Sprintf("%t|%s|%s", allowLoopback, t.url, expectedPin)

	f.clientMu.Lock()
	defer f.clientMu.Unlock()
	if f.clientCache == nil {
		f.clientCache = make(map[string]*http.Client)
	}
	if cached, ok := f.clientCache[cacheKey]; ok {
		return cached
	}

	var tlsCfg *tls.Config
	if expectedPin != "" && strings.HasPrefix(strings.ToLower(t.url), "https://") {
		var serverName string
		if u, err := url.Parse(t.url); err == nil {
			serverName = u.Hostname()
		}
		tlsCfg = &tls.Config{
			MinVersion:         tls.VersionTLS13,
			ServerName:         serverName,
			InsecureSkipVerify: true, // Verified strictly by SHA-256 leaf pin below
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("server presented no TLS certificate")
				}
				sum := sha256.Sum256(rawCerts[0])
				got := hex.EncodeToString(sum[:])
				if subtle.ConstantTimeCompare([]byte(got), []byte(expectedPin)) != 1 {
					return fmt.Errorf("TLS leaf SHA-256 pin mismatch: got %s want %s", got, expectedPin)
				}
				return nil
			},
		}
	} else {
		tlsCfg = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}

	tr := &http.Transport{
		DialContext:           f.safeDialContext(allowLoopback),
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	cli := &http.Client{
		Timeout:   10 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	f.clientCache[cacheKey] = cli
	f.transports = append(f.transports, tr)
	return cli
}

// PushEnvelope pushes an encrypted WhisperEnvelope JSON payload across all active BYO
// dead-drop servers plus the default Tsotchke dead-drop. Succeeds if at least one server stores it.
func (f *FederatedWhisperFanout) PushEnvelope(ctx context.Context, mailboxTag string, envelopeJSON []byte) (*WhisperFanoutPushResult, error) {
	tag := strings.ToLower(strings.TrimSpace(mailboxTag))
	if !IsValidSHA256Hex(tag) {
		return nil, errors.New("mailboxTag must be 64-char hex")
	}
	if len(envelopeJSON) == 0 || len(envelopeJSON) > 128*1024 {
		return nil, errors.New("invalid encrypted envelope payload size")
	}
	targets := f.targets()
	if len(targets) == 0 {
		return nil, errors.New("no whisper dead-drop endpoints configured")
	}

	res := &WhisperFanoutPushResult{
		Failed: make(map[string]string),
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, tgt := range targets {
		wg.Add(1)
		go func(t fanoutTarget) {
			defer wg.Done()
			if err := f.validateTargetURLSyntax(t.url); err != nil {
				mu.Lock()
				res.Failed[t.url] = err.Error()
				mu.Unlock()
				return
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url+"/v1/whisper/drop/"+tag, bytes.NewReader(envelopeJSON))
			if err != nil {
				mu.Lock()
				res.Failed[t.url] = err.Error()
				mu.Unlock()
				return
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := f.clientForTarget(t).Do(req)
			if err != nil {
				mu.Lock()
				res.Failed[t.url] = err.Error()
				mu.Unlock()
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
				mu.Lock()
				res.Failed[t.url] = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
				mu.Unlock()
				return
			}
			mu.Lock()
			res.Succeeded = append(res.Succeeded, t.url)
			mu.Unlock()
		}(tgt)
	}
	wg.Wait()
	sort.Strings(res.Succeeded)
	if len(res.Succeeded) == 0 {
		return res, fmt.Errorf("all %d whisper dead-drop endpoints failed", len(targets))
	}
	if len(res.Failed) == 0 {
		res.Failed = nil
	}
	return res, nil
}

// FetchEnvelopes fetches encrypted Whisper dead-drop envelopes from all active BYO servers
// plus the default Tsotchke dead-drop, deduplicating by envelope content hash and succeeding
// gracefully even when some endpoints are offline.
func (f *FederatedWhisperFanout) FetchEnvelopes(ctx context.Context, mailboxTag string, burn bool, burnSecret string) (*WhisperFanoutFetchResult, error) {
	tag := strings.ToLower(strings.TrimSpace(mailboxTag))
	if !IsValidSHA256Hex(tag) {
		return nil, errors.New("mailboxTag must be 64-char hex")
	}
	targets := f.targets()
	if len(targets) == 0 {
		return nil, errors.New("no whisper dead-drop endpoints configured")
	}

	res := &WhisperFanoutFetchResult{
		Messages: make([]FederatedWhisperMessage, 0),
		Failed:   make(map[string]string),
	}
	seenContent := make(map[string]struct{})
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, tgt := range targets {
		wg.Add(1)
		go func(t fanoutTarget) {
			defer wg.Done()
			if err := f.validateTargetURLSyntax(t.url); err != nil {
				mu.Lock()
				res.Failed[t.url] = err.Error()
				mu.Unlock()
				return
			}
			endpoint := t.url + "/v1/whisper/fetch/" + tag
			if burn {
				endpoint += "?burn=1"
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
			if err != nil {
				mu.Lock()
				res.Failed[t.url] = err.Error()
				mu.Unlock()
				return
			}
			if burn && burnSecret != "" {
				req.Header.Set("X-QVeil-Burn-Secret", burnSecret)
			}
			resp, err := f.clientForTarget(t).Do(req)
			if err != nil {
				mu.Lock()
				res.Failed[t.url] = err.Error()
				mu.Unlock()
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
				mu.Lock()
				res.Failed[t.url] = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
				mu.Unlock()
				return
			}
			var payload struct {
				Messages []struct {
					ID        string          `json:"id"`
					Envelope  json.RawMessage `json:"envelope"`
					ExpiresAt time.Time       `json:"expiresAt"`
				} `json:"messages"`
			}
			if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&payload); err != nil {
				mu.Lock()
				res.Failed[t.url] = "invalid json response: " + err.Error()
				mu.Unlock()
				return
			}
			mu.Lock()
			res.Responded = append(res.Responded, t.url)
			for _, m := range payload.Messages {
				if len(m.Envelope) == 0 {
					continue
				}
				h := sha3.Sum256(m.Envelope)
				key := hex.EncodeToString(h[:])
				if _, dup := seenContent[key]; dup {
					continue
				}
				seenContent[key] = struct{}{}
				res.Messages = append(res.Messages, FederatedWhisperMessage{
					ID:        m.ID,
					Envelope:  m.Envelope,
					ExpiresAt: m.ExpiresAt,
					SourceURL: t.url,
				})
			}
			mu.Unlock()
		}(tgt)
	}
	wg.Wait()
	sort.Strings(res.Responded)
	if len(res.Responded) == 0 {
		return res, fmt.Errorf("all %d whisper dead-drop endpoints unreachable", len(targets))
	}
	if len(res.Failed) == 0 {
		res.Failed = nil
	}
	return res, nil
}
