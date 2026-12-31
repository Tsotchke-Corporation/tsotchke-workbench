package qveil

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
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
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/hkdf"
)

const (
	asyncDropMaxMetaRespBytes = 128 * 1024
	asyncDropMaxChunkBytes    = 2*1024*1024 + 4096
	asyncDropMaxChunks        = 2048
	asyncDropMaxFileBytes     = 600 * 1024 * 1024
	asyncDropDefaultWorkers   = 4
	asyncDropMaxWorkers       = 8
)

var (
	asyncDropIDRe   = regexp.MustCompile(`^qd-[0-9a-f]{24}$`)
	asyncDropSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ParsedDropURL represents a parsed Q-Veil Drop URL (either async offline drop or live room link).
type ParsedDropURL struct {
	Mode        string // "async" | "live" | "broadcast"
	BaseURL     string // e.g. "https://workbench.tsotchke.net"
	DropID      string // async: "qd-<24hex>"
	DropKey     []byte // async: 32 raw key bytes from #ak=
	PinRequired bool   // true when &pin=1 is present in fragment
	RoomID      string // live/broadcast: #r=...
	InitiatorIK string // live/broadcast: #ik=...
	BroadcastBK string // broadcast: #bk=...
}

// AsyncDropMeta is the decrypted zero-knowledge metadata payload stored in metaCiphertextB64.
type AsyncDropMeta struct {
	Name         string `json:"name"`
	Size         int64  `json:"size"`
	Mime         string `json:"mime"`
	TotalChunks  int    `json:"totalChunks"`
	ChunkSize    int    `json:"chunkSize"`
	SHA256       string `json:"sha256"`
	ConsumeToken string `json:"consumeToken,omitempty"`
}

// AsyncDropProgress reports real-time download progress for CLI or background service callers.
type AsyncDropProgress struct {
	DropID      string `json:"dropId"`
	Filename    string `json:"filename"`
	DoneChunks  int    `json:"doneChunks"`
	TotalChunks int    `json:"totalChunks"`
	BytesDone   int64  `json:"bytesDone"`
	TotalBytes  int64  `json:"totalBytes"`
}

// AsyncDropReceiveOptions configures ReceiveAsyncDrop.
type AsyncDropReceiveOptions struct {
	URL               string
	PIN               string
	OutputDir         string // defaults to ~/Downloads when empty
	HTTPClient        *http.Client
	Concurrency       int  // defaults to 4 (clamped 1..8)
	AllowLoopbackHTTP bool // permits http://127.0.0.1 or http://localhost for local testing
	SkipLocalDNSCheck bool // when true (e.g. routed via VPN SOCKS5 proxy), skips local clearnet DNS lookup
	NoConsume         bool // when false (default), calls /consume if burnAfterDownload is set
	OnProgress        func(AsyncDropProgress)
}

// AsyncDropReceiveResult describes a verified, atomically saved file from ReceiveAsyncDrop.
type AsyncDropReceiveResult struct {
	DropID            string `json:"dropId"`
	Filename          string `json:"filename"`
	SavedPath         string `json:"savedPath"`
	Size              int64  `json:"size"`
	TotalChunks       int    `json:"totalChunks"`
	SHA256            string `json:"sha256"`
	BurnAfterDownload bool   `json:"burnAfterDownload"`
	Consumed          bool   `json:"consumed"`
}

type asyncDropServerMeta struct {
	DropID            string `json:"dropId"`
	TotalChunks       int    `json:"totalChunks"`
	TotalCipherBytes  int64  `json:"totalCipherBytes"`
	MetaCiphertextB64 string `json:"metaCiphertextB64"`
	BurnAfterDownload bool   `json:"burnAfterDownload"`
	ExpiresAt         int64  `json:"expiresAt"`
}

// ParseDropURL parses a Q-Veil Drop URL supporting both async links
// (`#async=<dropId>&ak=<base64url>[&pin=1]`) and live/broadcast room links (`#r=...&ik=...`).
func ParseDropURL(rawURL string) (*ParsedDropURL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("drop URL is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("malformed drop URL: %w", err)
	}
	if (u.Scheme != "https" && u.Scheme != "http") || strings.TrimSpace(u.Host) == "" {
		return nil, errors.New("drop URL must include https:// (or http://) scheme and host")
	}
	baseURL := u.Scheme + "://" + u.Host
	fragParams, err := url.ParseQuery(u.Fragment)
	if err != nil {
		return nil, fmt.Errorf("malformed URL fragment: %w", err)
	}

	if dropID := strings.TrimSpace(fragParams.Get("async")); dropID != "" {
		if !asyncDropIDRe.MatchString(dropID) {
			return nil, fmt.Errorf("invalid async dropId %q", dropID)
		}
		ak := strings.TrimSpace(fragParams.Get("ak"))
		if ak == "" {
			return nil, errors.New("missing #ak= decryption key in async drop URL")
		}
		keyBytes, decErr := decodeBase64URL(ak)
		if decErr != nil {
			return nil, fmt.Errorf("invalid #ak= base64url key: %w", decErr)
		}
		if len(keyBytes) != 32 {
			return nil, fmt.Errorf("invalid async drop key length: got %d bytes, want 32", len(keyBytes))
		}
		return &ParsedDropURL{
			Mode:        "async",
			BaseURL:     baseURL,
			DropID:      dropID,
			DropKey:     keyBytes,
			PinRequired: strings.TrimSpace(fragParams.Get("pin")) == "1",
		}, nil
	}

	roomID := strings.TrimSpace(fragParams.Get("r"))
	if roomID == "" {
		roomID = strings.TrimSpace(u.Query().Get("room"))
	}
	if roomID != "" {
		mode := "live"
		if strings.EqualFold(strings.TrimSpace(fragParams.Get("m")), "broadcast") {
			mode = "broadcast"
		}
		return &ParsedDropURL{
			Mode:        mode,
			BaseURL:     baseURL,
			RoomID:      roomID,
			InitiatorIK: strings.ToLower(strings.TrimSpace(fragParams.Get("ik"))),
			BroadcastBK: strings.ToLower(strings.TrimSpace(fragParams.Get("bk"))),
			PinRequired: strings.TrimSpace(fragParams.Get("pin")) == "1",
		}, nil
	}

	return nil, errors.New("URL is neither an #async=... offline drop link nor an #r=... live room link")
}

func decodeBase64URL(raw string) ([]byte, error) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return nil, errors.New("empty base64url string")
	}
	if b, err := base64.RawURLEncoding.DecodeString(clean); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(clean)
}

// DeriveAsyncDropKey derives the 256-bit AES-GCM key matching the browser's exact
// WebCrypto derivation: raw dropKey when pin is empty, or
// HKDF-SHA-256(ikm=dropKey, salt="qveil-async-pin-v1:"+dropId, info=pin) when pin is set.
func DeriveAsyncDropKey(dropKey []byte, dropID, pin string) ([]byte, error) {
	if len(dropKey) != 32 {
		return nil, fmt.Errorf("dropKey must be 32 bytes, got %d", len(dropKey))
	}
	if !asyncDropIDRe.MatchString(dropID) {
		return nil, fmt.Errorf("invalid dropId %q", dropID)
	}
	trimmedPin := strings.TrimSpace(pin)
	if trimmedPin == "" {
		return bytes.Clone(dropKey), nil
	}
	r := hkdf.New(sha256.New, dropKey, []byte("qveil-async-pin-v1:"+dropID), []byte(trimmedPin))
	derived := make([]byte, 32)
	if _, err := io.ReadFull(r, derived); err != nil {
		return nil, fmt.Errorf("HKDF-SHA-256 key derivation failed: %w", err)
	}
	return derived, nil
}

// EncryptAsyncDropMeta seals AsyncDropMeta with AES-256-GCM matching the browser wire format.
func EncryptAsyncDropMeta(aesKey []byte, dropID string, meta AsyncDropMeta) (string, error) {
	if len(aesKey) != 32 {
		return "", errors.New("aesKey must be 32 bytes")
	}
	if !asyncDropIDRe.MatchString(dropID) {
		return "", errors.New("invalid dropId")
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	pt, err := json.Marshal(meta)
	if err != nil {
		return "", err
	}
	aad := []byte("qveil-async-meta-v1:" + dropID)
	ct := gcm.Seal(nil, iv, pt, aad)
	out := make([]byte, 12+len(ct))
	copy(out[:12], iv)
	copy(out[12:], ct)
	return base64.StdEncoding.EncodeToString(out), nil
}

// DecryptAsyncDropMeta opens and strictly validates metaCiphertextB64.
func DecryptAsyncDropMeta(aesKey []byte, dropID, metaCiphertextB64 string) (*AsyncDropMeta, error) {
	if len(aesKey) != 32 {
		return nil, errors.New("aesKey must be 32 bytes")
	}
	if !asyncDropIDRe.MatchString(dropID) {
		return nil, errors.New("invalid dropId")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(metaCiphertextB64))
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(metaCiphertextB64))
		if err != nil {
			return nil, fmt.Errorf("invalid base64 metadata ciphertext: %w", err)
		}
	}
	if len(raw) < 12+16 {
		return nil, errors.New("truncated metadata ciphertext")
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := []byte("qveil-async-meta-v1:" + dropID)
	pt, err := gcm.Open(nil, raw[:12], raw[12:], aad)
	if err != nil {
		return nil, errors.New("metadata decryption failed (check link key and pairing PIN)")
	}
	var meta AsyncDropMeta
	if err := json.Unmarshal(pt, &meta); err != nil {
		return nil, fmt.Errorf("malformed decrypted metadata JSON: %w", err)
	}
	meta.SHA256 = strings.ToLower(strings.TrimSpace(meta.SHA256))
	if strings.TrimSpace(meta.Name) == "" || len(meta.Name) > 512 {
		return nil, errors.New("invalid decrypted filename")
	}
	if meta.Size <= 0 || meta.Size > asyncDropMaxFileBytes {
		return nil, fmt.Errorf("invalid decrypted file size: %d", meta.Size)
	}
	if meta.ChunkSize <= 0 || meta.ChunkSize > 2*1024*1024 {
		return nil, fmt.Errorf("invalid decrypted chunkSize: %d", meta.ChunkSize)
	}
	expectedChunks := int((meta.Size + int64(meta.ChunkSize) - 1) / int64(meta.ChunkSize))
	if meta.TotalChunks < 1 || meta.TotalChunks > asyncDropMaxChunks || meta.TotalChunks != expectedChunks {
		return nil, fmt.Errorf("invalid decrypted totalChunks: got %d, want %d", meta.TotalChunks, expectedChunks)
	}
	if !asyncDropSHA256.MatchString(meta.SHA256) {
		return nil, errors.New("invalid decrypted sha256 digest")
	}
	if strings.TrimSpace(meta.Mime) == "" {
		meta.Mime = "application/octet-stream"
	}
	return &meta, nil
}

// EncryptAsyncDropChunk seals a single plaintext chunk using AES-256-GCM with exact AAD
// `qveil-async-v1:<dropId>:<idx>:<totalChunks>`.
func EncryptAsyncDropChunk(aesKey []byte, dropID string, chunkIdx, totalChunks int, plaintext []byte) ([]byte, error) {
	if len(aesKey) != 32 {
		return nil, errors.New("aesKey must be 32 bytes")
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	aad := []byte(fmt.Sprintf("qveil-async-v1:%s:%d:%d", dropID, chunkIdx, totalChunks))
	ct := gcm.Seal(nil, iv, plaintext, aad)
	out := make([]byte, 12+len(ct))
	copy(out[:12], iv)
	copy(out[12:], ct)
	return out, nil
}

// DecryptAsyncDropChunk authenticates and decrypts a single chunk ciphertext using exact AAD
// `qveil-async-v1:<dropId>:<idx>:<totalChunks>`.
func DecryptAsyncDropChunk(aesKey []byte, dropID string, chunkIdx, totalChunks int, cipherBytes []byte) ([]byte, error) {
	if len(aesKey) != 32 {
		return nil, errors.New("aesKey must be 32 bytes")
	}
	if len(cipherBytes) < 12+16 {
		return nil, fmt.Errorf("chunk #%d ciphertext truncated", chunkIdx)
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := []byte(fmt.Sprintf("qveil-async-v1:%s:%d:%d", dropID, chunkIdx, totalChunks))
	pt, err := gcm.Open(nil, cipherBytes[:12], cipherBytes[12:], aad)
	if err != nil {
		return nil, fmt.Errorf("chunk #%d AEAD authentication failed (tampered ciphertext or AAD mismatch)", chunkIdx)
	}
	return pt, nil
}

// SanitizeDropFilename prevents path traversal, hidden dotfiles, control chars, and invalid OS path chars.
func SanitizeDropFilename(raw string) string {
	normalized := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	// Strip trailing slashes before taking basename
	normalized = strings.TrimRight(normalized, "/")
	base := path.Base(normalized)
	if base == "" || base == "." || base == "/" || base == ".." {
		return "qveil-drop-file.bin"
	}

	var b strings.Builder
	b.Grow(len(base))
	for _, r := range base {
		switch {
		case r < 0x20 || r == 0x7f:
			b.WriteByte('_')
		case r == '/' || r == '\\' || r == ':' || r == '*' || r == '?' || r == '"' || r == '<' || r == '>' || r == '|':
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	cleaned := strings.TrimSpace(b.String())
	// Strip leading dots to block hidden files and traversal sequences like "..foo"
	cleaned = strings.TrimLeft(cleaned, ".")
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" || cleaned == "." || cleaned == ".." {
		return "qveil-drop-file.bin"
	}
	if len(cleaned) > 200 {
		ext := filepath.Ext(cleaned)
		if len(ext) > 0 && len(ext) <= 24 {
			stem := cleaned[:200-len(ext)]
			cleaned = stem + ext
		} else {
			cleaned = cleaned[:200]
		}
	}
	return cleaned
}

// ResolveDefaultDownloadsDir returns ~/Downloads for the current user.
func ResolveDefaultDownloadsDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("resolve user home directory: %w", err)
	}
	return filepath.Join(home, "Downloads"), nil
}

// ExpandDropOutputDir expands a leading "~" or defaults to ~/Downloads when empty.
func ExpandDropOutputDir(rawDir string) (string, error) {
	trimmed := strings.TrimSpace(rawDir)
	if trimmed == "" {
		return ResolveDefaultDownloadsDir()
	}
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, "~\\") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve user home directory: %w", err)
		}
		if trimmed == "~" {
			return home, nil
		}
		return filepath.Join(home, trimmed[2:]), nil
	}
	return filepath.Clean(trimmed), nil
}

// UniqueOutputPath computes a collision-free output path strictly inside dir.
// Uses os.Lstat (not os.Stat) so dangling symlinks are detected and never overwritten.
func UniqueOutputPath(dir, rawFilename string) (string, error) {
	cleanDir, err := filepath.Abs(filepath.Clean(dir))
	if err != nil {
		return "", fmt.Errorf("resolve output dir: %w", err)
	}
	safeName := SanitizeDropFilename(rawFilename)
	candidate := filepath.Join(cleanDir, safeName)
	if filepath.Dir(candidate) != cleanDir {
		return "", errors.New("refused path outside output directory")
	}
	if _, statErr := os.Lstat(candidate); errors.Is(statErr, os.ErrNotExist) {
		return candidate, nil
	}

	ext := filepath.Ext(safeName)
	stem := strings.TrimSuffix(safeName, ext)
	for n := 1; n <= 9999; n++ {
		alt := filepath.Join(cleanDir, fmt.Sprintf("%s (%d)%s", stem, n, ext))
		if filepath.Dir(alt) != cleanDir {
			return "", errors.New("refused path outside output directory")
		}
		if _, statErr := os.Lstat(alt); errors.Is(statErr, os.ErrNotExist) {
			return alt, nil
		}
	}
	var suffix [4]byte
	_, _ = rand.Read(suffix[:])
	return filepath.Join(cleanDir, fmt.Sprintf("%s-%s%s", stem, hex.EncodeToString(suffix[:]), ext)), nil
}

func isHardLinkUnsupportedErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errors.ErrUnsupported) ||
		errors.Is(err, syscall.EXDEV) ||
		errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.EPERM) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not supported") ||
		strings.Contains(msg, "cross-device") ||
		strings.Contains(msg, "operation not permitted")
}

func commitTempFileRenameFallback(tmpPath, cleanDir, safeName string) (string, error) {
	finalPath, err := UniqueOutputPath(cleanDir, safeName)
	if err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return "", fmt.Errorf("commit downloaded file to %s: %w", finalPath, err)
	}
	return finalPath, nil
}

// commitTempFileUnique atomically commits tmpPath into outputDir under a collision-free filename
// using os.Link(tmpPath, candidate) + os.Remove(tmpPath). Because link(2) fails atomically with
// EEXIST on any existing file or symlink (including dangling symlinks), concurrent downloads of
// the same filename never clobber each other or follow symlinks. Falls back to UniqueOutputPath +
// os.Rename only if the filesystem does not support hard links (e.g. EXDEV / ENOSYS / ENOTSUP).
func commitTempFileUnique(tmpPath, outputDir, rawFilename string) (string, error) {
	cleanDir, err := filepath.Abs(filepath.Clean(outputDir))
	if err != nil {
		return "", fmt.Errorf("resolve output dir: %w", err)
	}
	safeName := SanitizeDropFilename(rawFilename)
	ext := filepath.Ext(safeName)
	stem := strings.TrimSuffix(safeName, ext)

	tryCommit := func(candidate string) (committed bool, fallback bool, err error) {
		if filepath.Dir(candidate) != cleanDir {
			return false, false, errors.New("refused path outside output directory")
		}
		linkErr := os.Link(tmpPath, candidate)
		if linkErr == nil {
			_ = os.Remove(tmpPath)
			return true, false, nil
		}
		if errors.Is(linkErr, os.ErrExist) {
			return false, false, nil
		}
		if isHardLinkUnsupportedErr(linkErr) {
			return false, true, nil
		}
		return false, false, fmt.Errorf("commit downloaded file to %s: %w", candidate, linkErr)
	}

	first := filepath.Join(cleanDir, safeName)
	if ok, fb, err := tryCommit(first); err != nil {
		return "", err
	} else if ok {
		return first, nil
	} else if fb {
		return commitTempFileRenameFallback(tmpPath, cleanDir, safeName)
	}

	for n := 1; n <= 9999; n++ {
		alt := filepath.Join(cleanDir, fmt.Sprintf("%s (%d)%s", stem, n, ext))
		ok, fb, err := tryCommit(alt)
		if err != nil {
			return "", err
		}
		if ok {
			return alt, nil
		}
		if fb {
			return commitTempFileRenameFallback(tmpPath, cleanDir, safeName)
		}
	}

	for attempt := 0; attempt < 32; attempt++ {
		var suffix [4]byte
		_, _ = rand.Read(suffix[:])
		alt := filepath.Join(cleanDir, fmt.Sprintf("%s-%s%s", stem, hex.EncodeToString(suffix[:]), ext))
		ok, fb, err := tryCommit(alt)
		if err != nil {
			return "", err
		}
		if ok {
			return alt, nil
		}
		if fb {
			return commitTempFileRenameFallback(tmpPath, cleanDir, safeName)
		}
	}
	return "", errors.New("exhausted collision-free output filenames")
}

func validateDropDialIP(ip net.IP, allowLoopbackHTTP bool) error {
	if ip == nil {
		return errors.New("nil IP blocked (anti-SSRF)")
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() {
		if allowLoopbackHTTP {
			return nil
		}
		return errors.New("loopback IP blocked (anti-SSRF)")
	}
	if IsPrivateOrMetadataIP(ip) {
		return errors.New("private/link-local/metadata/multicast IP blocked (anti-SSRF)")
	}
	return nil
}

// newPinnedSafeDialContext resolves DNS itself, verifies EVERY returned IP against
// IsPrivateOrMetadataIP (permitting loopback ONLY when allowLoopbackHTTP && ip.IsLoopback()),
// and dials the validated IP literal directly so DNS rebinding TOCTOU is impossible.
// Go's net/http Transport preserves the original URL hostname for TLS SNI / certificate verification.
func newPinnedSafeDialContext(allowLoopbackHTTP bool, resolver *net.Resolver, dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if dialer == nil {
		dialer = &net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
		}
		portNum, pErr := strconv.Atoi(port)
		if pErr != nil || portNum < 1 || portNum > 65535 {
			return nil, fmt.Errorf("invalid dial port %q", port)
		}

		if literalIP := net.ParseIP(host); literalIP != nil {
			if err := validateDropDialIP(literalIP, allowLoopbackHTTP); err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(literalIP.String(), port))
		}

		ipAddrs, err := resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("DNS resolution failed for %q: %w", host, err)
		}
		if len(ipAddrs) == 0 {
			return nil, fmt.Errorf("DNS resolution returned no IPs for %q", host)
		}
		for _, ipAddr := range ipAddrs {
			if err := validateDropDialIP(ipAddr.IP, allowLoopbackHTTP); err != nil {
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
		return nil, fmt.Errorf("failed to dial any validated IP for %q", host)
	}
}

// NewSafeDropTransport returns an *http.Transport with a DNS-pinning anti-SSRF DialContext
// that blocks loopback (unless allowLoopbackHTTP is true), RFC1918, cloud metadata
// 169.254.169.254, IPv6 ULA, link-local, multicast, and unspecified targets.
func NewSafeDropTransport(allowLoopbackHTTP bool) *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           newPinnedSafeDialContext(allowLoopbackHTTP, nil, nil),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
}

// NewSafeDropHTTPClient returns an *http.Client using NewSafeDropTransport with redirects disabled.
func NewSafeDropHTTPClient(allowLoopbackHTTP bool) *http.Client {
	return &http.Client{
		Transport: NewSafeDropTransport(allowLoopbackHTTP),
		Timeout:   60 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ReceiveAsyncDrop fetches an async blind-encrypted drop concurrently, decrypts every chunk
// with AES-256-GCM (verifying exact AAD and chunk length), checks whole-file SHA-256 via
// streaming read, and atomically moves the verified file into OutputDir (default ~/Downloads).
func ReceiveAsyncDrop(ctx context.Context, opts AsyncDropReceiveOptions) (*AsyncDropReceiveResult, error) {
	parsed, err := ParseDropURL(opts.URL)
	if err != nil {
		return nil, err
	}
	if parsed.Mode != "async" {
		return nil, fmt.Errorf("URL is a live %q room link (not an #async=... offline drop)", parsed.Mode)
	}
	if err := validateSafeRemoteURLWithOptions(parsed.BaseURL, opts.AllowLoopbackHTTP, opts.SkipLocalDNSCheck); err != nil {
		return nil, fmt.Errorf("unsafe drop server URL: %w", err)
	}
	trimmedPin := strings.TrimSpace(opts.PIN)
	if parsed.PinRequired && trimmedPin == "" {
		return nil, errors.New("pairing PIN is required to decrypt this async drop")
	}
	aesKey, err := DeriveAsyncDropKey(parsed.DropKey, parsed.DropID, trimmedPin)
	if err != nil {
		return nil, err
	}

	cli := opts.HTTPClient
	if cli == nil {
		cli = NewSafeDropHTTPClient(opts.AllowLoopbackHTTP)
	} else if cli.Transport == nil {
		cp := *cli
		cp.Transport = NewSafeDropTransport(opts.AllowLoopbackHTTP)
		if cp.CheckRedirect == nil {
			cp.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			}
		}
		cli = &cp
	}

	// 1. Fetch blind metadata manifest
	metaURL := fmt.Sprintf("%s/api/qveil/drop/async/%s/meta", parsed.BaseURL, url.PathEscape(parsed.DropID))
	metaReq, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, nil)
	if err != nil {
		return nil, err
	}
	metaResp, err := cli.Do(metaReq)
	if err != nil {
		return nil, fmt.Errorf("fetch drop metadata: %w", err)
	}
	metaBody, readErr := io.ReadAll(io.LimitReader(metaResp.Body, asyncDropMaxMetaRespBytes))
	_ = metaResp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read drop metadata: %w", readErr)
	}
	if metaResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("drop metadata HTTP %d: %s", metaResp.StatusCode, strings.TrimSpace(string(metaBody)))
	}
	var srvMeta asyncDropServerMeta
	if err := json.Unmarshal(metaBody, &srvMeta); err != nil {
		return nil, fmt.Errorf("parse drop metadata response: %w", err)
	}

	// 2. Decrypt & validate encrypted metadata (name, size, chunkSize, totalChunks, sha256)
	meta, err := DecryptAsyncDropMeta(aesKey, parsed.DropID, srvMeta.MetaCiphertextB64)
	if err != nil {
		return nil, err
	}
	if srvMeta.TotalChunks != meta.TotalChunks {
		return nil, fmt.Errorf("server totalChunks (%d) does not match encrypted metadata (%d)", srvMeta.TotalChunks, meta.TotalChunks)
	}

	// 3. Prepare output directory and atomic temporary file (0 MB RAM accumulation)
	outDir, err := ExpandDropOutputDir(opts.OutputDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("create output directory %s: %w", outDir, err)
	}
	safeName := SanitizeDropFilename(meta.Name)

	tmpFile, err := os.CreateTemp(outDir, ".qveil-drop-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp download file: %w", err)
	}
	tmpPath := tmpFile.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Truncate(meta.Size); err != nil {
		return nil, fmt.Errorf("pre-size temp download file: %w", err)
	}

	// 4. Fetch & decrypt chunks concurrently, writing directly at exact file offsets
	workers := opts.Concurrency
	if workers <= 0 {
		workers = asyncDropDefaultWorkers
	}
	if workers > asyncDropMaxWorkers {
		workers = asyncDropMaxWorkers
	}
	if workers > meta.TotalChunks {
		workers = meta.TotalChunks
	}

	dlCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var nextIdx atomic.Int64
	var doneChunks atomic.Int64
	var bytesDone atomic.Int64
	var firstErr error
	var errOnce sync.Once
	setErr := func(e error) {
		if e != nil {
			errOnce.Do(func() {
				firstErr = e
				cancel()
			})
		}
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				idx := int(nextIdx.Add(1) - 1)
				if idx >= meta.TotalChunks || dlCtx.Err() != nil {
					return
				}
				chunkURL := fmt.Sprintf("%s/api/qveil/drop/async/%s/chunk/%d", parsed.BaseURL, url.PathEscape(parsed.DropID), idx)
				req, reqErr := http.NewRequestWithContext(dlCtx, http.MethodGet, chunkURL, nil)
				if reqErr != nil {
					setErr(reqErr)
					return
				}
				resp, doErr := cli.Do(req)
				if doErr != nil {
					setErr(fmt.Errorf("fetch chunk #%d: %w", idx, doErr))
					return
				}
				cipherBuf, rErr := io.ReadAll(io.LimitReader(resp.Body, asyncDropMaxChunkBytes+1))
				_ = resp.Body.Close()
				if rErr != nil {
					setErr(fmt.Errorf("read chunk #%d: %w", idx, rErr))
					return
				}
				if resp.StatusCode != http.StatusOK {
					setErr(fmt.Errorf("chunk #%d HTTP %d", idx, resp.StatusCode))
					return
				}
				if len(cipherBuf) > asyncDropMaxChunkBytes {
					setErr(fmt.Errorf("chunk #%d exceeds max ciphertext bound", idx))
					return
				}
				plain, decErr := DecryptAsyncDropChunk(aesKey, parsed.DropID, idx, meta.TotalChunks, cipherBuf)
				if decErr != nil {
					setErr(decErr)
					return
				}
				offset := int64(idx) * int64(meta.ChunkSize)
				expectedLen := int64(meta.ChunkSize)
				if idx == meta.TotalChunks-1 {
					expectedLen = meta.Size - offset
				}
				if int64(len(plain)) != expectedLen {
					setErr(fmt.Errorf("chunk #%d length mismatch: got %d, want %d", idx, len(plain), expectedLen))
					return
				}
				if _, wErr := tmpFile.WriteAt(plain, offset); wErr != nil {
					setErr(fmt.Errorf("write chunk #%d to disk: %w", idx, wErr))
					return
				}
				dc := int(doneChunks.Add(1))
				bd := bytesDone.Add(int64(len(plain)))
				if opts.OnProgress != nil {
					opts.OnProgress(AsyncDropProgress{
						DropID:      parsed.DropID,
						Filename:    safeName,
						DoneChunks:  dc,
						TotalChunks: meta.TotalChunks,
						BytesDone:   bd,
						TotalBytes:  meta.Size,
					})
				}
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	// 5. Stream-verify whole-file SHA-256 directly from disk (0 MB RAM spike)
	if err := tmpFile.Sync(); err != nil {
		return nil, fmt.Errorf("sync temp download file: %w", err)
	}
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("rewind temp download file: %w", err)
	}
	h := sha256.New()
	copied, err := io.Copy(h, tmpFile)
	if err != nil {
		return nil, fmt.Errorf("hash downloaded file: %w", err)
	}
	if copied != meta.Size {
		return nil, fmt.Errorf("downloaded file size mismatch: got %d, want %d", copied, meta.Size)
	}
	gotHash := hex.EncodeToString(h.Sum(nil))
	if gotHash != meta.SHA256 {
		return nil, fmt.Errorf("SHA-256 verification failed: got %s, want %s", gotHash, meta.SHA256)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("close temp download file: %w", err)
	}
	_ = os.Chmod(tmpPath, 0o644)

	// 6. Atomically commit verified file to collision-free destination inside OutputDir
	finalPath, err := commitTempFileUnique(tmpPath, outDir, safeName)
	if err != nil {
		return nil, err
	}
	keepTmp = true

	// 7. Trigger burn-after-download consume if configured on the drop
	consumed := false
	if srvMeta.BurnAfterDownload && !opts.NoConsume {
		consumeURL := fmt.Sprintf("%s/api/qveil/drop/async/%s/consume", parsed.BaseURL, url.PathEscape(parsed.DropID))
		if cReq, cErr := http.NewRequestWithContext(ctx, http.MethodPost, consumeURL, nil); cErr == nil {
			if tok := strings.TrimSpace(meta.ConsumeToken); tok != "" {
				cReq.Header.Set("X-QVeil-Consume-Token", tok)
			}
			if cResp, doErr := cli.Do(cReq); doErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(cResp.Body, 4096))
				_ = cResp.Body.Close()
				consumed = cResp.StatusCode == http.StatusOK
			}
		}
	}

	return &AsyncDropReceiveResult{
		DropID:            parsed.DropID,
		Filename:          filepath.Base(finalPath),
		SavedPath:         finalPath,
		Size:              meta.Size,
		TotalChunks:       meta.TotalChunks,
		SHA256:            gotHash,
		BurnAfterDownload: srvMeta.BurnAfterDownload,
		Consumed:          consumed,
	}, nil
}
