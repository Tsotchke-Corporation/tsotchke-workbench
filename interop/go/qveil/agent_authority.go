package qveil

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// AgentApprovalCertPrefix is the wire prefix for signed machine-local agent approval certificates.
	AgentApprovalCertPrefix = "QVEIL-AGENT-CERT-V1:"

	// DefaultQRNGEndpoint is the optional api.tsotchke.net quantum RNG entropy endpoint.
	DefaultQRNGEndpoint = "https://api.tsotchke.net/v1/qrng"

	// Capability scopes granted by a MachineRootAuthority to approved local/remote agents.
	ScopeDropListen  = "drop:listen"
	ScopeWhisperRead = "whisper:read"
	ScopeWhisperSend = "whisper:send"
	ScopeMeshExpose  = "mesh:expose"
	ScopeSwarmSeed   = "swarm:seed"
	ScopeStreamView  = "stream:view"

	machineRootFileVersion   = "QVEIL-MACHINE-ROOT-V1"
	machineRootSaltLen       = 16
	machineRootArgonTime     = uint32(3)
	machineRootArgonMemKiB   = uint32(64 * 1024) // 64 MiB
	machineRootArgonThreads  = uint8(4)
	machineRootMinArgonTime  = uint32(1)
	machineRootMaxArgonTime  = uint32(16)
	machineRootMinArgonMem   = uint32(16 * 1024)
	machineRootMaxArgonMem   = uint32(512 * 1024)
	machineRootMinArgonThr   = uint8(1)
	machineRootMaxArgonThr   = uint8(16)
	maxQRNGResponseBytes     = 4096
	maxAgentCertTokenLen     = 65536
	maxMachineRootFileBytes  = 16 * 1024 * 1024 // 16 MiB
	agentCertNotBeforeLeeway = 30 * time.Second
)

var (
	// ErrAgentCertExpired is returned when now >= ExpiresAt.
	ErrAgentCertExpired = errors.New("agent approval certificate expired")

	// ErrAgentCertNotYetValid is returned when now < NotBefore.
	ErrAgentCertNotYetValid = errors.New("agent approval certificate not yet valid")

	// ErrAgentCertRevoked is returned when the cert's revocation epoch is below the machine's current epoch
	// or the agent has been explicitly revoked.
	ErrAgentCertRevoked = errors.New("agent approval certificate revoked")

	// ErrAgentCertScopeDenied is returned when the required capability scope is not granted by the cert.
	ErrAgentCertScopeDenied = errors.New("agent approval certificate missing required scope")

	// ErrAgentCertInvalidSig is returned when Triple-Family PQ signature verification fails.
	ErrAgentCertInvalidSig = errors.New("agent approval certificate signature invalid")

	// ErrAgentCertWrongMachine is returned when the cert was issued by a different MachineRootAuthority.
	ErrAgentCertWrongMachine = errors.New("agent approval certificate machine ID mismatch")
)

var scopeBitTable = map[string]uint64{
	ScopeDropListen:  1 << 0,
	ScopeWhisperRead: 1 << 1,
	ScopeWhisperSend: 1 << 2,
	ScopeMeshExpose:  1 << 3,
	ScopeSwarmSeed:   1 << 4,
	ScopeStreamView:  1 << 5,
}

// ValidAgentScope reports whether s is a recognized Q-Veil agent capability scope.
func ValidAgentScope(s string) bool {
	_, ok := scopeBitTable[s]
	return ok
}

// ScopeBitmask converts a list of capability scopes into the canonical bitmask
// matching eshkol/qveil_agent_auth.esk.
func ScopeBitmask(scopes []string) (uint64, error) {
	var mask uint64
	for _, raw := range scopes {
		s := strings.TrimSpace(raw)
		bit, ok := scopeBitTable[s]
		if !ok {
			return 0, fmt.Errorf("unknown agent scope %q", raw)
		}
		mask |= bit
	}
	if mask == 0 {
		return 0, errors.New("at least one agent scope is required")
	}
	return mask, nil
}

// AgentApprovalCert is a machine-root-signed capability certificate authorizing an agent
// to access specific Q-Veil surfaces (Drop listener, Whisper, Mesh, Swarm, Stream) within a bounded TTL.
type AgentApprovalCert struct {
	MachineID       string   `json:"machineId"`
	AgentID         string   `json:"agentId"`
	AgentName       string   `json:"agentName"`
	AgentPubKeyHex  string   `json:"agentPubKeyHex"`
	Scopes          []string `json:"scopes"`
	NotBefore       int64    `json:"notBefore"`
	ExpiresAt       int64    `json:"expiresAt"`
	RevocationEpoch uint64   `json:"revocationEpoch"`
	Serial          uint64   `json:"serial,omitempty"`
	SignatureHex    string   `json:"signatureHex"`
}

// MachineRootPublicBundle is the non-secret public key bundle exported for
// public-key-only certificate verification without unlocking the private root key.
type MachineRootPublicBundle struct {
	Version         string         `json:"version"`
	MachineID       string         `json:"machineId"`
	RevocationEpoch uint64         `json:"revocationEpoch"`
	PublicIdentity  PublicIdentity `json:"publicIdentity"`
}

// MachineRootAuthority holds the machine-local Triple-Family PQ root identity
// (Ed25519 + FIPS-205 SLH-DSA-SHA2-128f + FIPS-204 ML-DSA-87), an optional qRNG entropy pool,
// monotonic revocation epoch, and approved agent registry.
type MachineRootAuthority struct {
	mu              sync.RWMutex
	rootID          *ScopedIdentity
	revocationEpoch uint64
	nextCertSerial  uint64
	entropyPool     [32]byte
	approvedAgents  map[string]AgentApprovalCert
	revokedAgents   map[string]uint64
	closed          bool
}

type machineRootEncryptedEnvelope struct {
	Version        string `json:"version"`
	MachineID      string `json:"machineId"`
	Salt           []byte `json:"salt"`
	ArgonTime      uint32 `json:"argonTime"`
	ArgonMemoryKiB uint32 `json:"argonMemoryKiB"`
	ArgonThreads   uint8  `json:"argonThreads"`
	Nonce          []byte `json:"nonce"`
	Ciphertext     []byte `json:"ciphertext"`
}

type machineRootPersistedState struct {
	Version         string                       `json:"version"`
	Role            string                       `json:"role"`
	EdPriv          []byte                       `json:"edPriv"`
	SlhPriv         []byte                       `json:"slhPriv"`
	DsaPriv         []byte                       `json:"dsaPriv"`
	RevocationEpoch uint64                       `json:"revocationEpoch"`
	NextCertSerial  uint64                       `json:"nextCertSerial,omitempty"`
	EntropyPool     []byte                       `json:"entropyPool"`
	ApprovedAgents  map[string]AgentApprovalCert `json:"approvedAgents,omitempty"`
	RevokedAgents   map[string]uint64            `json:"revokedAgents,omitempty"`
}

// NewMachineRootAuthority generates a new machine-local Triple-Family PQ root identity
// using GenerateScopedIdentity("machine_root").
func NewMachineRootAuthority() (*MachineRootAuthority, error) {
	rootID, err := GenerateScopedIdentity("machine_root")
	if err != nil {
		return nil, fmt.Errorf("generate machine root identity: %w", err)
	}
	var pool [32]byte
	if _, err := io.ReadFull(rand.Reader, pool[:]); err != nil {
		return nil, fmt.Errorf("seed entropy pool: %w", err)
	}
	return &MachineRootAuthority{
		rootID:          rootID,
		revocationEpoch: 1,
		entropyPool:     pool,
		approvedAgents:  make(map[string]AgentApprovalCert),
		revokedAgents:   make(map[string]uint64),
	}, nil
}

// MachineID returns the 64-hex cryptographic fingerprint of the machine root identity.
func (m *MachineRootAuthority) MachineID() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.rootID == nil {
		return ""
	}
	return m.rootID.IDHex
}

// RevocationEpoch returns the current monotonic revocation epoch of this machine root.
func (m *MachineRootAuthority) RevocationEpoch() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.revocationEpoch
}

// PublicIdentity returns the Triple-Family PQ public identity bundle of the machine root.
func (m *MachineRootAuthority) PublicIdentity() PublicIdentity {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.rootID == nil {
		return PublicIdentity{}
	}
	return m.rootID.Public()
}

// ExportPublicBundle returns a non-secret public bundle suitable for offline or
// public-key-only verification of QVEIL-AGENT-CERT-V1 tokens.
func (m *MachineRootAuthority) ExportPublicBundle() (MachineRootPublicBundle, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed || m.rootID == nil {
		return MachineRootPublicBundle{}, errors.New("machine root authority is closed")
	}
	return MachineRootPublicBundle{
		Version:         machineRootFileVersion,
		MachineID:       m.rootID.IDHex,
		RevocationEpoch: m.revocationEpoch,
		PublicIdentity:  m.rootID.Public(),
	}, nil
}

// MixEntropy folds additional entropy (e.g., from api.tsotchke.net qRNG or local hardware TRNG)
// into the machine root's internal SHA3-256 entropy accumulator.
func (m *MachineRootAuthority) MixEntropy(extra []byte) {
	if len(extra) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	h := sha3.New256()
	h.Write([]byte("qveil-machine-root-entropy-mix-v1:"))
	h.Write(m.entropyPool[:])
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(extra)))
	h.Write(lenBuf[:])
	h.Write(extra)
	copy(m.entropyPool[:], h.Sum(nil))
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}

// FetchAndMixQRNG fetches optional quantum entropy from api.tsotchke.net (or a custom endpoint)
// and folds it into the machine root entropy pool via MixEntropy.
// Non-HTTPS endpoints are rejected except loopback hosts (127.0.0.1, localhost, ::1),
// and HTTP redirects are disabled.
func (m *MachineRootAuthority) FetchAndMixQRNG(ctx context.Context, endpoint string) error {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		endpoint = DefaultQRNGEndpoint
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("invalid qrng endpoint URL: %w", err)
	}
	if parsed.Host == "" {
		return errors.New("qrng endpoint URL missing host")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		// allowed
	case "http":
		if !isLoopbackHost(parsed.Hostname()) {
			return fmt.Errorf("qrng endpoint %q must use HTTPS (http allowed only for localhost/127.0.0.1/::1)", endpoint)
		}
	default:
		return fmt.Errorf("unsupported qrng endpoint scheme %q (https required)", parsed.Scheme)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("qrng endpoint %s returned HTTP %d", endpoint, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxQRNGResponseBytes))
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return errors.New("qrng endpoint returned empty body")
	}
	m.MixEntropy(body)
	return nil
}

// Close zeroes private key material and entropy pool in memory.
func (m *MachineRootAuthority) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rootID != nil {
		zeroBytes(m.rootID.EdPriv)
		m.rootID.SlhPriv = slhdsa.PrivateKey{}
		m.rootID.DsaPriv = nil
		m.rootID = nil
	}
	zeroBytes(m.entropyPool[:])
	m.closed = true
}

func machineRootEnvelopeAAD(env *machineRootEncryptedEnvelope) []byte {
	h := sha3.New256()
	h.Write([]byte("qveil-machine-root-aad-v1:"))
	syncWriteLenPrefixed(h, env.Version)
	syncWriteLenPrefixed(h, env.MachineID)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], uint32(len(env.Salt)))
	h.Write(u32[:])
	h.Write(env.Salt)
	binary.BigEndian.PutUint32(u32[:], env.ArgonTime)
	h.Write(u32[:])
	binary.BigEndian.PutUint32(u32[:], env.ArgonMemoryKiB)
	h.Write(u32[:])
	h.Write([]byte{env.ArgonThreads})
	return h.Sum(nil)
}

// SaveMachineRoot seals the MachineRootAuthority state on disk at path using
// Argon2id + XChaCha20-Poly1305 with strict 0600 file permissions.
func (m *MachineRootAuthority) SaveMachineRoot(path, passphrase string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("machine root path is required")
	}
	if strings.TrimSpace(passphrase) == "" {
		return errors.New("passphrase is required to seal machine root")
	}

	m.mu.RLock()
	if m.closed || m.rootID == nil {
		m.mu.RUnlock()
		return errors.New("machine root authority is closed")
	}
	slhBytes, err := m.rootID.SlhPriv.MarshalBinary()
	if err != nil {
		m.mu.RUnlock()
		return fmt.Errorf("marshal SLH-DSA private key: %w", err)
	}
	dsaBytes, err := m.rootID.DsaPriv.MarshalBinary()
	if err != nil {
		m.mu.RUnlock()
		return fmt.Errorf("marshal ML-DSA-87 private key: %w", err)
	}

	approvedCopy := make(map[string]AgentApprovalCert, len(m.approvedAgents))
	for k, v := range m.approvedAgents {
		cp := v
		cp.Scopes = append([]string(nil), v.Scopes...)
		approvedCopy[k] = cp
	}
	revokedCopy := make(map[string]uint64, len(m.revokedAgents))
	for k, v := range m.revokedAgents {
		revokedCopy[k] = v
	}
	state := machineRootPersistedState{
		Version:         machineRootFileVersion,
		Role:            m.rootID.Role,
		EdPriv:          append([]byte(nil), m.rootID.EdPriv...),
		SlhPriv:         slhBytes,
		DsaPriv:         dsaBytes,
		RevocationEpoch: m.revocationEpoch,
		NextCertSerial:  m.nextCertSerial,
		EntropyPool:     append([]byte(nil), m.entropyPool[:]...),
		ApprovedAgents:  approvedCopy,
		RevokedAgents:   revokedCopy,
	}
	machineID := m.rootID.IDHex
	m.mu.RUnlock()

	defer zeroBytes(state.EdPriv)
	defer zeroBytes(state.SlhPriv)
	defer zeroBytes(state.DsaPriv)
	defer zeroBytes(state.EntropyPool)

	plain, err := json.Marshal(state)
	if err != nil {
		return err
	}
	defer zeroBytes(plain)

	salt := make([]byte, machineRootSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}

	env := machineRootEncryptedEnvelope{
		Version:        machineRootFileVersion,
		MachineID:      machineID,
		Salt:           salt,
		ArgonTime:      machineRootArgonTime,
		ArgonMemoryKiB: machineRootArgonMemKiB,
		ArgonThreads:   machineRootArgonThreads,
		Nonce:          nonce,
	}
	aad := machineRootEnvelopeAAD(&env)

	key := argon2.IDKey([]byte(passphrase), salt, env.ArgonTime, env.ArgonMemoryKiB, env.ArgonThreads, chacha20poly1305.KeySize)
	defer zeroBytes(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return err
	}
	env.Ciphertext = aead.Seal(nil, nonce, plain, aad)

	encoded, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, ".machine-root-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmpFile.Chmod(0600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(encoded); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	if dirFile, err := os.Open(dir); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}
	return nil
}

// LoadMachineRoot decrypts and restores a sealed MachineRootAuthority from path.
// Wrong passphrases, corrupted envelopes, oversized files, or tampered ciphertexts fail closed.
func LoadMachineRoot(path, passphrase string) (*MachineRootAuthority, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("machine root path is required")
	}
	if strings.TrimSpace(passphrase) == "" {
		return nil, errors.New("passphrase is required to unlock machine root")
	}

	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("machine root path %q is a directory", path)
	}
	if info.Size() > maxMachineRootFileBytes {
		return nil, fmt.Errorf("machine root file exceeds maximum size (%d > %d bytes)", info.Size(), maxMachineRootFileBytes)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var env machineRootEncryptedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("parse machine root envelope: %w", err)
	}
	if env.Version != machineRootFileVersion {
		return nil, fmt.Errorf("unsupported machine root version %q", env.Version)
	}
	if len(env.Salt) != machineRootSaltLen {
		return nil, errors.New("invalid machine root salt length")
	}
	if len(env.Nonce) != chacha20poly1305.NonceSizeX {
		return nil, errors.New("invalid machine root nonce length")
	}
	if len(env.Ciphertext) < chacha20poly1305.Overhead {
		return nil, errors.New("machine root ciphertext truncated")
	}
	if env.ArgonTime < machineRootMinArgonTime || env.ArgonTime > machineRootMaxArgonTime ||
		env.ArgonMemoryKiB < machineRootMinArgonMem || env.ArgonMemoryKiB > machineRootMaxArgonMem ||
		env.ArgonThreads < machineRootMinArgonThr || env.ArgonThreads > machineRootMaxArgonThr {
		return nil, errors.New("invalid machine root Argon2id parameters")
	}

	aad := machineRootEnvelopeAAD(&env)
	key := argon2.IDKey([]byte(passphrase), env.Salt, env.ArgonTime, env.ArgonMemoryKiB, env.ArgonThreads, chacha20poly1305.KeySize)
	defer zeroBytes(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, env.Nonce, env.Ciphertext, aad)
	if err != nil {
		return nil, errors.New("wrong passphrase or tampered machine root file")
	}
	defer zeroBytes(plain)

	var state machineRootPersistedState
	if err := json.Unmarshal(plain, &state); err != nil {
		return nil, fmt.Errorf("corrupt machine root state: %w", err)
	}
	defer zeroBytes(state.EdPriv)
	defer zeroBytes(state.SlhPriv)
	defer zeroBytes(state.DsaPriv)
	defer zeroBytes(state.EntropyPool)

	if state.Version != machineRootFileVersion {
		return nil, fmt.Errorf("unexpected inner machine root version %q", state.Version)
	}
	if len(state.EdPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("corrupt Ed25519 private key in machine root")
	}
	edPriv := ed25519.PrivateKey(append([]byte(nil), state.EdPriv...))
	edPub := edPriv.Public().(ed25519.PublicKey)

	slhPriv := slhdsa.PrivateKey{ID: slhdsa.SHA2_128f}
	if err := slhPriv.UnmarshalBinary(state.SlhPriv); err != nil {
		zeroBytes(edPriv)
		return nil, fmt.Errorf("corrupt SLH-DSA private key in machine root: %w", err)
	}
	slhPub := slhPriv.PublicKey()
	slhPubBytes, err := slhPub.MarshalBinary()
	if err != nil {
		zeroBytes(edPriv)
		return nil, err
	}

	var dsaPriv mldsa87.PrivateKey
	if err := dsaPriv.UnmarshalBinary(state.DsaPriv); err != nil {
		zeroBytes(edPriv)
		return nil, fmt.Errorf("corrupt ML-DSA-87 private key in machine root: %w", err)
	}
	dsaPub := dsaPriv.Public().(*mldsa87.PublicKey)

	role := state.Role
	if role == "" {
		role = "machine_root"
	}
	h := sha3.New256()
	h.Write([]byte("qveil-id:" + role + ":"))
	h.Write(edPub)
	h.Write(slhPubBytes)
	h.Write(dsaPub.Bytes())
	idHex := fmt.Sprintf("%x", h.Sum(nil))
	if env.MachineID != "" && env.MachineID != idHex {
		zeroBytes(edPriv)
		return nil, errors.New("machine root envelope ID does not match decrypted private keys")
	}

	var pool [32]byte
	if len(state.EntropyPool) == 32 {
		copy(pool[:], state.EntropyPool)
	} else {
		_, _ = io.ReadFull(rand.Reader, pool[:])
	}

	approved := make(map[string]AgentApprovalCert, len(state.ApprovedAgents))
	for k, v := range state.ApprovedAgents {
		cp := v
		cp.Scopes = append([]string(nil), v.Scopes...)
		approved[k] = cp
	}
	revoked := make(map[string]uint64, len(state.RevokedAgents))
	for k, v := range state.RevokedAgents {
		revoked[k] = v
	}

	revEpoch := state.RevocationEpoch
	if revEpoch == 0 {
		revEpoch = 1
	}
	nextSerial := state.NextCertSerial
	for _, c := range approved {
		if c.Serial > nextSerial {
			nextSerial = c.Serial
		}
	}
	for _, s := range revoked {
		if s > nextSerial {
			nextSerial = s
		}
	}

	return &MachineRootAuthority{
		rootID: &ScopedIdentity{
			Role:    role,
			IDHex:   idHex,
			EdPub:   edPub,
			EdPriv:  edPriv,
			SlhPub:  slhPub,
			SlhPriv: slhPriv,
			DsaPub:  dsaPub,
			DsaPriv: &dsaPriv,
		},
		revocationEpoch: revEpoch,
		nextCertSerial:  nextSerial,
		entropyPool:     pool,
		approvedAgents:  approved,
		revokedAgents:   revoked,
	}, nil
}

func normalizeAgentScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, errors.New("at least one agent scope is required")
	}
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		s := strings.TrimSpace(raw)
		if !ValidAgentScope(s) {
			return nil, fmt.Errorf("unknown agent scope %q", raw)
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out, nil
}

func agentCertSignDigest(cert *AgentApprovalCert) []byte {
	h := sha3.New256()
	h.Write([]byte("qveil-agent-approval-cert-v1:"))
	syncWriteLenPrefixed(h, cert.MachineID)
	syncWriteLenPrefixed(h, cert.AgentID)
	syncWriteLenPrefixed(h, cert.AgentName)
	syncWriteLenPrefixed(h, cert.AgentPubKeyHex)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], uint32(len(cert.Scopes)))
	h.Write(u32[:])
	for _, s := range cert.Scopes {
		syncWriteLenPrefixed(h, s)
	}
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], uint64(cert.NotBefore))
	h.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], uint64(cert.ExpiresAt))
	h.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], cert.RevocationEpoch)
	h.Write(u64[:])
	if cert.Serial != 0 {
		binary.BigEndian.PutUint64(u64[:], cert.Serial)
		h.Write(u64[:])
	}
	return h.Sum(nil)
}

func encodeDualSigHex(sig DualSig) string {
	total := 12 + len(sig.EdSig) + len(sig.SlhSig) + len(sig.DsaSig)
	buf := make([]byte, 0, total)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], uint32(len(sig.EdSig)))
	buf = append(buf, u32[:]...)
	buf = append(buf, sig.EdSig...)
	binary.BigEndian.PutUint32(u32[:], uint32(len(sig.SlhSig)))
	buf = append(buf, u32[:]...)
	buf = append(buf, sig.SlhSig...)
	binary.BigEndian.PutUint32(u32[:], uint32(len(sig.DsaSig)))
	buf = append(buf, u32[:]...)
	buf = append(buf, sig.DsaSig...)
	return hex.EncodeToString(buf)
}

func decodeDualSigHex(sigHex string) (DualSig, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil {
		return DualSig{}, fmt.Errorf("invalid signature hex: %w", err)
	}
	readPart := func(b []byte) ([]byte, []byte, error) {
		if len(b) < 4 {
			return nil, nil, errors.New("truncated signature field length")
		}
		n := int(binary.BigEndian.Uint32(b[:4]))
		b = b[4:]
		if n < 0 || n > len(b) {
			return nil, nil, errors.New("truncated signature field bytes")
		}
		return b[:n], b[n:], nil
	}
	edSig, rest, err := readPart(raw)
	if err != nil {
		return DualSig{}, err
	}
	slhSig, rest, err := readPart(rest)
	if err != nil {
		return DualSig{}, err
	}
	dsaSig, rest, err := readPart(rest)
	if err != nil {
		return DualSig{}, err
	}
	if len(rest) != 0 {
		return DualSig{}, errors.New("trailing bytes in signature")
	}
	return DualSig{EdSig: edSig, SlhSig: slhSig, DsaSig: dsaSig}, nil
}

// ParseAgentApprovalCert decodes a "QVEIL-AGENT-CERT-V1:<base64url>" token without verifying its signature.
func ParseAgentApprovalCert(token string) (*AgentApprovalCert, error) {
	if len(token) > maxAgentCertTokenLen {
		return nil, fmt.Errorf("agent cert token exceeds maximum length (%d > %d)", len(token), maxAgentCertTokenLen)
	}
	token = strings.TrimSpace(token)
	if !strings.HasPrefix(token, AgentApprovalCertPrefix) {
		return nil, errors.New("invalid agent cert prefix (expected QVEIL-AGENT-CERT-V1:)")
	}
	rawB64 := strings.TrimPrefix(token, AgentApprovalCertPrefix)
	rawJSON, err := base64.RawURLEncoding.DecodeString(rawB64)
	if err != nil {
		return nil, fmt.Errorf("invalid agent cert base64url: %w", err)
	}
	if !utf8.Valid(rawJSON) {
		return nil, errors.New("invalid agent cert UTF-8")
	}
	trimmedJSON := bytes.TrimSpace(rawJSON)
	if len(trimmedJSON) == 0 || trimmedJSON[0] != '{' {
		return nil, errors.New("invalid agent cert JSON: expected object")
	}
	var cert AgentApprovalCert
	dec := json.NewDecoder(bytes.NewReader(trimmedJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cert); err != nil {
		return nil, fmt.Errorf("invalid agent cert JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("invalid agent cert JSON: trailing data")
	}
	return &cert, nil
}

// ApproveAgent mints and Triple-Family PQ signs an AgentApprovalCert encoded as
// "QVEIL-AGENT-CERT-V1:<base64url>" and records the approval in the machine root registry.
// Re-approving an existing agentID advances its per-agent serial floor so older broader-scope
// certificates for that agentID are rejected by VerifyAgentCert.
func (m *MachineRootAuthority) ApproveAgent(agentID, agentName, agentPubKeyHex string, scopes []string, ttl time.Duration) (string, *AgentApprovalCert, error) {
	agentID = strings.TrimSpace(agentID)
	agentName = strings.TrimSpace(agentName)
	agentPubKeyHex = strings.ToLower(strings.TrimSpace(agentPubKeyHex))

	if agentID == "" {
		return "", nil, errors.New("agentID is required")
	}
	if agentName == "" {
		agentName = agentID
	}
	pubBytes, err := hex.DecodeString(agentPubKeyHex)
	if err != nil || len(pubBytes) < 32 {
		return "", nil, errors.New("agentPubKeyHex must be valid hex of at least 32 bytes")
	}
	normScopes, err := normalizeAgentScopes(scopes)
	if err != nil {
		return "", nil, err
	}
	if ttl <= 0 {
		return "", nil, errors.New("ttl must be positive")
	}

	now := time.Now().UTC()
	notBefore := now.Unix()
	expiresAt := now.Add(ttl).Unix()
	if expiresAt <= notBefore {
		expiresAt = notBefore + 1
	}

	m.mu.Lock()
	if m.closed || m.rootID == nil {
		m.mu.Unlock()
		return "", nil, errors.New("machine root authority is closed")
	}
	m.nextCertSerial++
	cert := AgentApprovalCert{
		MachineID:       m.rootID.IDHex,
		AgentID:         agentID,
		AgentName:       agentName,
		AgentPubKeyHex:  agentPubKeyHex,
		Scopes:          normScopes,
		NotBefore:       notBefore,
		ExpiresAt:       expiresAt,
		RevocationEpoch: m.revocationEpoch,
		Serial:          m.nextCertSerial,
	}
	digest := agentCertSignDigest(&cert)
	dualSig := m.rootID.DualSign(digest)
	cert.SignatureHex = encodeDualSigHex(dualSig)

	stored := cert
	stored.Scopes = append([]string(nil), cert.Scopes...)
	m.approvedAgents[agentID] = stored
	delete(m.revokedAgents, agentID)
	m.mu.Unlock()

	rawJSON, err := json.Marshal(cert)
	if err != nil {
		return "", nil, err
	}
	token := AgentApprovalCertPrefix + base64.RawURLEncoding.EncodeToString(rawJSON)

	ret := cert
	ret.Scopes = append([]string(nil), cert.Scopes...)
	return token, &ret, nil
}

func verifyAgentCertCore(machineID string, rootPub PublicIdentity, minRevEpoch uint64, token, requiredScope string, now time.Time) (*AgentApprovalCert, error) {
	cert, err := ParseAgentApprovalCert(token)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cert.AgentID) == "" {
		return nil, errors.New("agent cert missing agentId")
	}
	if pubBytes, err := hex.DecodeString(strings.TrimSpace(cert.AgentPubKeyHex)); err != nil || len(pubBytes) < 32 {
		return nil, errors.New("agent cert has invalid agentPubKeyHex")
	}
	if len(cert.Scopes) == 0 {
		return nil, ErrAgentCertScopeDenied
	}
	for _, s := range cert.Scopes {
		if !ValidAgentScope(s) {
			return nil, fmt.Errorf("agent cert contains unknown scope %q", s)
		}
	}

	if cert.MachineID != machineID {
		return nil, ErrAgentCertWrongMachine
	}

	dualSig, err := decodeDualSigHex(cert.SignatureHex)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAgentCertInvalidSig, err)
	}
	digest := agentCertSignDigest(cert)
	if err := DualVerify(rootPub, digest, dualSig); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAgentCertInvalidSig, err)
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := now.UTC()
	notBeforeTime := time.Unix(cert.NotBefore, 0).UTC()
	if nowUTC.Add(agentCertNotBeforeLeeway).Before(notBeforeTime) {
		return nil, ErrAgentCertNotYetValid
	}
	if nowUTC.Unix() >= cert.ExpiresAt {
		return nil, ErrAgentCertExpired
	}

	if cert.RevocationEpoch < minRevEpoch {
		return nil, ErrAgentCertRevoked
	}

	requiredScope = strings.TrimSpace(requiredScope)
	if requiredScope != "" {
		if !ValidAgentScope(requiredScope) {
			return nil, fmt.Errorf("%w: unknown scope %q", ErrAgentCertScopeDenied, requiredScope)
		}
		granted := false
		for _, s := range cert.Scopes {
			if s == requiredScope {
				granted = true
				break
			}
		}
		if !granted {
			return nil, fmt.Errorf("%w: %s", ErrAgentCertScopeDenied, requiredScope)
		}
	}

	return cert, nil
}

// VerifyAgentCertWithPublicBundle verifies a "QVEIL-AGENT-CERT-V1:<base64url>" certificate using
// only the exported non-secret MachineRootPublicBundle (without unlocking the private root key).
func VerifyAgentCertWithPublicBundle(bundle MachineRootPublicBundle, token, requiredScope string, now time.Time) (*AgentApprovalCert, error) {
	if strings.TrimSpace(bundle.MachineID) == "" {
		return nil, errors.New("public bundle missing machineId")
	}
	if bundle.PublicIdentity.IDHex != "" && bundle.PublicIdentity.IDHex != bundle.MachineID {
		return nil, errors.New("public bundle machineId does not match publicIdentity.idHex")
	}
	return verifyAgentCertCore(bundle.MachineID, bundle.PublicIdentity, bundle.RevocationEpoch, token, requiredScope, now)
}

// VerifyAgentCert verifies a "QVEIL-AGENT-CERT-V1:<base64url>" certificate against this
// MachineRootAuthority's Triple-Family PQ public key, validity window (with 30s NotBefore leeway),
// global revocation epoch, per-agent revocation, per-agent re-approval generation,
// and optional requiredScope. Any mismatch fails closed.
func (m *MachineRootAuthority) VerifyAgentCert(token, requiredScope string, now time.Time) (*AgentApprovalCert, error) {
	cert, err := ParseAgentApprovalCert(token)
	if err != nil {
		return nil, err
	}

	m.mu.RLock()
	if m.closed || m.rootID == nil {
		m.mu.RUnlock()
		return nil, errors.New("machine root authority is closed")
	}
	machineID := m.rootID.IDHex
	rootPub := m.rootID.Public()
	machineRevEpoch := m.revocationEpoch
	revAgentSerial, wasRevoked := m.revokedAgents[cert.AgentID]
	approvedCert, hasApproved := m.approvedAgents[cert.AgentID]
	m.mu.RUnlock()

	verified, err := verifyAgentCertCore(machineID, rootPub, machineRevEpoch, token, requiredScope, now)
	if err != nil {
		return nil, err
	}

	if wasRevoked && verified.Serial <= revAgentSerial {
		return nil, ErrAgentCertRevoked
	}
	if hasApproved {
		if verified.Serial < approvedCert.Serial || verified.NotBefore < approvedCert.NotBefore {
			return nil, ErrAgentCertRevoked
		}
	}

	return verified, nil
}

// RevokeAgent revokes only agentID without incrementing the global RevocationEpoch,
// so all other approved agents remain valid. Returns the current global RevocationEpoch.
func (m *MachineRootAuthority) RevokeAgent(agentID string) uint64 {
	agentID = strings.TrimSpace(agentID)
	m.mu.Lock()
	defer m.mu.Unlock()
	if agentID != "" {
		m.nextCertSerial++
		revFloor := m.nextCertSerial
		if existing, ok := m.approvedAgents[agentID]; ok && existing.Serial > revFloor {
			revFloor = existing.Serial
		}
		m.revokedAgents[agentID] = revFloor
		delete(m.approvedAgents, agentID)
	}
	return m.revocationEpoch
}

// RevokeAllAgents performs a global emergency revocation by incrementing the machine's
// monotonic RevocationEpoch and clearing all currently approved agents, invalidating every
// previously issued certificate.
func (m *MachineRootAuthority) RevokeAllAgents() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revocationEpoch++
	m.approvedAgents = make(map[string]AgentApprovalCert)
	return m.revocationEpoch
}

// ListApprovedAgents returns a deterministic copy of currently active (non-revoked-epoch)
// approved agent certificates sorted by AgentID.
func (m *MachineRootAuthority) ListApprovedAgents() []AgentApprovalCert {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AgentApprovalCert, 0, len(m.approvedAgents))
	for _, cert := range m.approvedAgents {
		if cert.RevocationEpoch < m.revocationEpoch {
			continue
		}
		cp := cert
		cp.Scopes = append([]string(nil), cert.Scopes...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].AgentID < out[j].AgentID
	})
	return out
}
