package qveil

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// LinkBundlePrefix is the wire prefix for Q-Veil Whisper multi-device provisioning tokens.
	LinkBundlePrefix = "QVEIL-LINK-V1:"

	// DefaultLinkBundleTTL is the default validity window for a device link bundle.
	DefaultLinkBundleTTL = 10 * time.Minute

	// MaxLinkBundleTTL caps provisioning bundle lifetimes to limit exposure of pairing tokens.
	MaxLinkBundleTTL = 24 * time.Hour

	linkBundleVersion      = "QVEIL-LINK-V1"
	linkBundleSaltLen      = 16
	linkBundleMinPasscode  = 6
	linkBundleArgonTime    = uint32(3)
	linkBundleArgonMemKiB  = uint32(64 * 1024) // 64 MiB
	linkBundleArgonThreads = uint8(4)

	syncDeltaMagic      = "QVS1"
	syncDeltaHeaderLen  = len(syncDeltaMagic) + 8 // magic (4B) + syncEpoch (8B)
	syncStateVersion    = "QVEIL-WHISPER-SYNC-STATE-V1"
	maxSeenSyncDeltaIDs = 8192
)

// Supported WhisperSyncDelta kinds.
const (
	SyncDeltaMessageUpsert = "message_upsert"
	SyncDeltaMessageEdit   = "message_edit"
	SyncDeltaMessageDelete = "message_delete"
	SyncDeltaReaction      = "reaction"
	SyncDeltaContactUpsert = "contact_upsert"
	SyncDeltaGroupUpsert   = "group_upsert"
	SyncDeltaReadCursor    = "read_cursor"
	SyncDeltaDeviceAdd     = "device_add"
	SyncDeltaDeviceRevoke  = "device_revoke"
)

var (
	// ErrDuplicateSyncDelta is returned by OpenDelta when a delta's DeltaID has already been processed.
	ErrDuplicateSyncDelta = errors.New("duplicate sync delta")

	// ErrSyncEpochMismatch is returned by OpenDelta when a sealed delta belongs to a different sync epoch.
	ErrSyncEpochMismatch = errors.New("sync epoch mismatch")

	// ErrDeviceRevoked is returned when a revoked device attempts to sync or link.
	ErrDeviceRevoked = errors.New("origin device is revoked")

	// ErrLinkBundleExpired is returned when a QVEIL-LINK-V1 token has passed its TTL.
	ErrLinkBundleExpired = errors.New("device link bundle expired")
)

// LinkedDevice describes a device authorized to sync under a Whisper account.
// Its immutable identity fields are signed by the account's root identity key.
type LinkedDevice struct {
	DeviceID     string `json:"deviceId"`
	Name         string `json:"name"`
	Platform     string `json:"platform"` // "macos" | "linux" | "windows" | "android" | "ios"
	PublicKeyHex string `json:"publicKeyHex"`
	AddedAt      int64  `json:"addedAt"`
	LastSyncAt   int64  `json:"lastSyncAt"`
	Revoked      bool   `json:"revoked"`
	SignatureHex string `json:"signatureHex"`
}

// DeviceLinkBundle is the signed, Argon2id + XChaCha20-Poly1305 encrypted provisioning envelope
// encoded as "QVEIL-LINK-V1:<base64url>".
type DeviceLinkBundle struct {
	Version          string `json:"version"`
	AccountID        string `json:"accountId"`
	IssuerDeviceID   string `json:"issuerDeviceId"`
	SyncEpoch        uint64 `json:"syncEpoch"`
	IssuedAt         int64  `json:"issuedAt"`
	ExpiresAt        int64  `json:"expiresAt"`
	Salt             []byte `json:"salt"`
	ArgonTime        uint32 `json:"argonTime"`
	ArgonMemoryKiB   uint32 `json:"argonMemoryKiB"`
	ArgonThreads     uint8  `json:"argonThreads"`
	Nonce            []byte `json:"nonce"`
	Ciphertext       []byte `json:"ciphertext"`
	RootPublicKeyHex string `json:"rootPublicKeyHex"`
	SignatureHex     string `json:"signatureHex"`
}

type linkBundleInnerPayload struct {
	AccountID      string              `json:"accountId"`
	IssuerDeviceID string              `json:"issuerDeviceId"`
	SyncEpoch      uint64              `json:"syncEpoch"`
	IssuedAt       int64               `json:"issuedAt"`
	ExpiresAt      int64               `json:"expiresAt"`
	RootSyncSecret []byte              `json:"rootSyncSecret"`
	EpochSecret    []byte              `json:"epochSecret"`
	Devices        []LinkedDevice      `json:"devices"`
	Snapshot       WhisperSyncSnapshot `json:"snapshot"`
}

// WhisperSyncSnapshot captures a point-in-time encrypted export of Whisper account state
// transferred to a newly linked device.
type WhisperSyncSnapshot struct {
	AccountID    string          `json:"accountId"`
	SyncEpoch    uint64          `json:"syncEpoch"`
	CreatedAt    int64           `json:"createdAt"`
	Devices      []LinkedDevice  `json:"devices"`
	ContactsJSON json.RawMessage `json:"contactsJson,omitempty"`
	MessagesJSON json.RawMessage `json:"messagesJson,omitempty"`
	GroupsJSON   json.RawMessage `json:"groupsJson,omitempty"`
	SessionsJSON json.RawMessage `json:"sessionsJson,omitempty"`
}

// WhisperSyncDelta is an incremental, CRDT-friendly cross-device sync event.
type WhisperSyncDelta struct {
	DeltaID        string          `json:"deltaId"`
	AccountID      string          `json:"accountId"`
	OriginDeviceID string          `json:"originDeviceId"`
	SyncEpoch      uint64          `json:"syncEpoch"`
	Seq            uint64          `json:"seq"`
	Kind           string          `json:"kind"`
	Payload        json.RawMessage `json:"payload"`
	Timestamp      int64           `json:"timestamp"`
}

type whisperSyncPersistedState struct {
	Version        string                  `json:"version"`
	AccountID      string                  `json:"accountId"`
	DeviceID       string                  `json:"deviceId"`
	SyncEpoch      uint64                  `json:"syncEpoch"`
	NextSeq        uint64                  `json:"nextSeq"`
	RootSyncSecret []byte                  `json:"rootSyncSecret"`
	EpochSecret    []byte                  `json:"epochSecret"`
	DevicePrivKey  []byte                  `json:"devicePrivKey"`
	Devices        map[string]LinkedDevice `json:"devices"`
	SeenDeltaIDs   map[string]int64        `json:"seenDeltaIds,omitempty"`
}

// WhisperSyncEngine manages multi-device linking, epoch-ratcheted zero-knowledge delta encryption,
// deduplication, opaque dead-drop mailbox derivation, and forward-secret device revocation.
type WhisperSyncEngine struct {
	mu sync.Mutex

	accountID      string
	deviceID       string
	syncEpoch      uint64
	nextSeq        uint64
	rootSyncSecret []byte
	epochSecret    []byte
	syncKey        [chacha20poly1305.KeySize]byte
	rootPriv       ed25519.PrivateKey
	rootPub        ed25519.PublicKey
	devicePriv     ed25519.PrivateKey
	devicePub      ed25519.PublicKey
	devices        map[string]LinkedDevice
	seenDeltaIDs   map[string]int64
	closed         bool
}

func normalizePlatform(platform string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(platform))
	switch p {
	case "macos", "linux", "windows", "android", "ios":
		return p, nil
	default:
		return "", fmt.Errorf("unsupported device platform %q (must be macos, linux, windows, android, or ios)", platform)
	}
}

func isValidSyncDeltaKind(kind string) bool {
	switch kind {
	case SyncDeltaMessageUpsert,
		SyncDeltaMessageEdit,
		SyncDeltaMessageDelete,
		SyncDeltaReaction,
		SyncDeltaContactUpsert,
		SyncDeltaGroupUpsert,
		SyncDeltaReadCursor,
		SyncDeltaDeviceAdd,
		SyncDeltaDeviceRevoke:
		return true
	default:
		return false
	}
}

func syncWriteLenPrefixed(h hash.Hash, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	h.Write(lenBuf[:])
	h.Write([]byte(s))
}

func deriveRootIdentityKey(accountID string, rootSyncSecret []byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	salt := []byte("qveil-whisper-root-identity-v1:" + accountID)
	seed := hkdfSha3(rootSyncSecret, salt, "root-ed25519-seed", ed25519.SeedSize)
	defer zeroBytes(seed)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv
}

func deriveInitialEpochSecret(accountID string, rootSyncSecret []byte) []byte {
	salt := []byte("qveil-whisper-sync-epoch0-v1:" + accountID)
	return hkdfSha3(rootSyncSecret, salt, "epoch0-secret", 32)
}

func deriveAccountSyncKey(epochSecret []byte, accountID string, syncEpoch uint64) [chacha20poly1305.KeySize]byte {
	var salt []byte
	salt = append(salt, []byte("qveil-whisper-sync-key-v1:")...)
	salt = append(salt, []byte(accountID)...)
	var epochBuf [8]byte
	binary.BigEndian.PutUint64(epochBuf[:], syncEpoch)
	salt = append(salt, epochBuf[:]...)

	derived := hkdfSha3(epochSecret, salt, "account-sync-aead-key", chacha20poly1305.KeySize)
	defer zeroBytes(derived)
	var key [chacha20poly1305.KeySize]byte
	copy(key[:], derived)
	return key
}

func ratchetEpochSecret(prevEpochSecret, entropy []byte, accountID string, newEpoch uint64) []byte {
	ikm := make([]byte, 0, len(prevEpochSecret)+len(entropy))
	ikm = append(ikm, prevEpochSecret...)
	ikm = append(ikm, entropy...)
	defer zeroBytes(ikm)

	var salt []byte
	salt = append(salt, []byte("qveil-whisper-sync-ratchet-v1:")...)
	salt = append(salt, []byte(accountID)...)
	var epochBuf [8]byte
	binary.BigEndian.PutUint64(epochBuf[:], newEpoch)
	salt = append(salt, epochBuf[:]...)

	return hkdfSha3(ikm, salt, "ratchet-epoch-secret", 32)
}

func deviceCertDigest(accountID string, d LinkedDevice) []byte {
	h := sha3.New256()
	h.Write([]byte("qveil-whisper-device-cert-v1:"))
	syncWriteLenPrefixed(h, accountID)
	syncWriteLenPrefixed(h, d.DeviceID)
	syncWriteLenPrefixed(h, d.Name)
	syncWriteLenPrefixed(h, d.Platform)
	syncWriteLenPrefixed(h, d.PublicKeyHex)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(d.AddedAt))
	h.Write(ts[:])
	return h.Sum(nil)
}

func signDeviceCert(rootPriv ed25519.PrivateKey, accountID string, d LinkedDevice) string {
	digest := deviceCertDigest(accountID, d)
	sig := ed25519.Sign(rootPriv, digest)
	return hex.EncodeToString(sig)
}

func verifyDeviceCert(rootPub ed25519.PublicKey, accountID string, d LinkedDevice) error {
	if strings.TrimSpace(d.DeviceID) == "" {
		return errors.New("linked device missing deviceId")
	}
	if _, err := normalizePlatform(d.Platform); err != nil {
		return err
	}
	pubBytes, err := hex.DecodeString(d.PublicKeyHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return errors.New("linked device has invalid publicKeyHex")
	}
	sigBytes, err := hex.DecodeString(d.SignatureHex)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return errors.New("linked device has invalid signatureHex")
	}
	digest := deviceCertDigest(accountID, d)
	if !ed25519.Verify(rootPub, digest, sigBytes) {
		return errors.New("linked device certificate signature verification failed")
	}
	return nil
}

func buildDeltaAAD(accountID string, syncEpoch uint64) []byte {
	aad := make([]byte, 0, 32+len(accountID)+12)
	aad = append(aad, []byte("qveil-whisper-sync-delta-v1:")...)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(accountID)))
	aad = append(aad, lenBuf[:]...)
	aad = append(aad, []byte(accountID)...)
	var epochBuf [8]byte
	binary.BigEndian.PutUint64(epochBuf[:], syncEpoch)
	aad = append(aad, epochBuf[:]...)
	return aad
}

func buildLinkBundleAAD(b *DeviceLinkBundle) []byte {
	h := sha3.New256()
	h.Write([]byte("qveil-whisper-link-bundle-aad-v1:"))
	syncWriteLenPrefixed(h, b.Version)
	syncWriteLenPrefixed(h, b.AccountID)
	syncWriteLenPrefixed(h, b.IssuerDeviceID)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], b.SyncEpoch)
	h.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], uint64(b.IssuedAt))
	h.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], uint64(b.ExpiresAt))
	h.Write(u64[:])
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], uint32(len(b.Salt)))
	h.Write(u32[:])
	h.Write(b.Salt)
	binary.BigEndian.PutUint32(u32[:], b.ArgonTime)
	h.Write(u32[:])
	binary.BigEndian.PutUint32(u32[:], b.ArgonMemoryKiB)
	h.Write(u32[:])
	h.Write([]byte{b.ArgonThreads})
	syncWriteLenPrefixed(h, b.RootPublicKeyHex)
	return h.Sum(nil)
}

func linkBundleSignDigest(b *DeviceLinkBundle, aad []byte) []byte {
	h := sha3.New256()
	h.Write([]byte("qveil-whisper-link-bundle-sig-v1:"))
	h.Write(aad)
	h.Write(b.Nonce)
	h.Write(b.Ciphertext)
	return h.Sum(nil)
}

// NewWhisperSyncEngine initializes a new WhisperSyncEngine for the primary/root device of a Whisper account.
func NewWhisperSyncEngine(accountID, deviceID, deviceName, platform string, rootSyncSecret []byte) (*WhisperSyncEngine, error) {
	accountID = strings.TrimSpace(accountID)
	deviceID = strings.TrimSpace(deviceID)
	deviceName = strings.TrimSpace(deviceName)
	if accountID == "" {
		return nil, errors.New("accountID is required")
	}
	if deviceID == "" {
		return nil, errors.New("deviceID is required")
	}
	if deviceName == "" {
		deviceName = deviceID
	}
	normPlatform, err := normalizePlatform(platform)
	if err != nil {
		return nil, err
	}
	if len(rootSyncSecret) < 32 {
		return nil, errors.New("rootSyncSecret must be at least 32 bytes")
	}

	devPub, devPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	rootSecretCopy := append([]byte(nil), rootSyncSecret...)
	rootPub, rootPriv := deriveRootIdentityKey(accountID, rootSecretCopy)
	epochSecret := deriveInitialEpochSecret(accountID, rootSecretCopy)
	syncKey := deriveAccountSyncKey(epochSecret, accountID, 0)

	now := time.Now().UTC().Unix()
	selfDev := LinkedDevice{
		DeviceID:     deviceID,
		Name:         deviceName,
		Platform:     normPlatform,
		PublicKeyHex: hex.EncodeToString(devPub),
		AddedAt:      now,
		LastSyncAt:   now,
		Revoked:      false,
	}
	selfDev.SignatureHex = signDeviceCert(rootPriv, accountID, selfDev)

	return &WhisperSyncEngine{
		accountID:      accountID,
		deviceID:       deviceID,
		syncEpoch:      0,
		nextSeq:        1,
		rootSyncSecret: rootSecretCopy,
		epochSecret:    epochSecret,
		syncKey:        syncKey,
		rootPriv:       rootPriv,
		rootPub:        rootPub,
		devicePriv:     devPriv,
		devicePub:      devPub,
		devices:        map[string]LinkedDevice{deviceID: selfDev},
		seenDeltaIDs:   make(map[string]int64),
	}, nil
}

// AccountID returns the Whisper account identifier bound to this sync engine.
func (e *WhisperSyncEngine) AccountID() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.accountID
}

// DeviceID returns the local device identifier.
func (e *WhisperSyncEngine) DeviceID() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.deviceID
}

// SyncEpoch returns the current forward-secret sync epoch.
func (e *WhisperSyncEngine) SyncEpoch() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.syncEpoch
}

// RootPublicKeyHex returns the hex-encoded Ed25519 root identity public key used to sign LinkedDevice certificates.
func (e *WhisperSyncEngine) RootPublicKeyHex() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return hex.EncodeToString(e.rootPub)
}

// Close zeroes all secret key material held by the sync engine.
func (e *WhisperSyncEngine) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	zeroBytes(e.rootSyncSecret)
	zeroBytes(e.epochSecret)
	zeroBytes(e.syncKey[:])
	zeroBytes(e.rootPriv)
	zeroBytes(e.devicePriv)
	e.closed = true
}

func (e *WhisperSyncEngine) listDevicesLocked() []LinkedDevice {
	out := make([]LinkedDevice, 0, len(e.devices))
	for _, d := range e.devices {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AddedAt != out[j].AddedAt {
			return out[i].AddedAt < out[j].AddedAt
		}
		return out[i].DeviceID < out[j].DeviceID
	})
	return out
}

// ListDevices returns a deterministic copy of all linked (including revoked) devices for this account.
func (e *WhisperSyncEngine) ListDevices() []LinkedDevice {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.listDevicesLocked()
}

// VerifyDeviceCertificate verifies that a LinkedDevice certificate was signed by this account's root identity.
func (e *WhisperSyncEngine) VerifyDeviceCertificate(dev LinkedDevice) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return errors.New("sync engine is closed")
	}
	return verifyDeviceCert(e.rootPub, e.accountID, dev)
}

// RegisterDevice verifies and registers an already-signed LinkedDevice (e.g., received via a device_add delta).
func (e *WhisperSyncEngine) RegisterDevice(dev LinkedDevice) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return errors.New("sync engine is closed")
	}
	if err := verifyDeviceCert(e.rootPub, e.accountID, dev); err != nil {
		return err
	}
	normPlatform, err := normalizePlatform(dev.Platform)
	if err != nil {
		return err
	}
	dev.Platform = normPlatform
	if existing, ok := e.devices[dev.DeviceID]; ok && existing.Revoked {
		// Revocation is sticky: never un-revoke via a stale device_add.
		dev.Revoked = true
	}
	e.devices[dev.DeviceID] = dev
	return nil
}

// CreateLinkBundle generates a short-lived, signed, Argon2id + XChaCha20-Poly1305 encrypted
// "QVEIL-LINK-V1:<base64url>" provisioning bundle for linking a new device.
func (e *WhisperSyncEngine) CreateLinkBundle(passcode string, snapshot WhisperSyncSnapshot, ttl time.Duration) (string, error) {
	passcode = strings.TrimSpace(passcode)
	if len(passcode) < linkBundleMinPasscode {
		return "", fmt.Errorf("pairing passcode must be at least %d characters", linkBundleMinPasscode)
	}
	if ttl <= 0 {
		ttl = DefaultLinkBundleTTL
	}
	if ttl > MaxLinkBundleTTL {
		return "", fmt.Errorf("link bundle TTL exceeds maximum %s", MaxLinkBundleTTL)
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return "", errors.New("sync engine is closed")
	}
	if self, ok := e.devices[e.deviceID]; ok && self.Revoked {
		e.mu.Unlock()
		return "", ErrDeviceRevoked
	}

	now := time.Now().UTC()
	issuedAt := now.Unix()
	expiresAt := now.Add(ttl).Unix()
	if expiresAt <= issuedAt {
		expiresAt = issuedAt + 1
	}

	devices := e.listDevicesLocked()
	snapCopy := snapshot
	snapCopy.AccountID = e.accountID
	snapCopy.SyncEpoch = e.syncEpoch
	if snapCopy.CreatedAt == 0 {
		snapCopy.CreatedAt = issuedAt
	}
	snapCopy.Devices = devices

	inner := linkBundleInnerPayload{
		AccountID:      e.accountID,
		IssuerDeviceID: e.deviceID,
		SyncEpoch:      e.syncEpoch,
		IssuedAt:       issuedAt,
		ExpiresAt:      expiresAt,
		RootSyncSecret: append([]byte(nil), e.rootSyncSecret...),
		EpochSecret:    append([]byte(nil), e.epochSecret...),
		Devices:        devices,
		Snapshot:       snapCopy,
	}
	rootPriv := append(ed25519.PrivateKey(nil), e.rootPriv...)
	rootPubHex := hex.EncodeToString(e.rootPub)
	accountID := e.accountID
	issuerDeviceID := e.deviceID
	syncEpoch := e.syncEpoch
	e.mu.Unlock()

	defer zeroBytes(inner.RootSyncSecret)
	defer zeroBytes(inner.EpochSecret)
	defer zeroBytes(rootPriv)

	plain, err := json.Marshal(inner)
	if err != nil {
		return "", err
	}
	defer zeroBytes(plain)

	salt := make([]byte, linkBundleSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	bundle := DeviceLinkBundle{
		Version:          linkBundleVersion,
		AccountID:        accountID,
		IssuerDeviceID:   issuerDeviceID,
		SyncEpoch:        syncEpoch,
		IssuedAt:         issuedAt,
		ExpiresAt:        expiresAt,
		Salt:             salt,
		ArgonTime:        linkBundleArgonTime,
		ArgonMemoryKiB:   linkBundleArgonMemKiB,
		ArgonThreads:     linkBundleArgonThreads,
		Nonce:            nonce,
		RootPublicKeyHex: rootPubHex,
	}

	aad := buildLinkBundleAAD(&bundle)
	key := argon2.IDKey([]byte(passcode), salt, bundle.ArgonTime, bundle.ArgonMemoryKiB, bundle.ArgonThreads, chacha20poly1305.KeySize)
	defer zeroBytes(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", err
	}
	bundle.Ciphertext = aead.Seal(nil, nonce, plain, aad)

	sigDigest := linkBundleSignDigest(&bundle, aad)
	bundle.SignatureHex = hex.EncodeToString(ed25519.Sign(rootPriv, sigDigest))

	encoded, err := json.Marshal(bundle)
	if err != nil {
		return "", err
	}
	return LinkBundlePrefix + base64.RawURLEncoding.EncodeToString(encoded), nil
}

// ParseDeviceLinkBundle decodes and structurally validates a "QVEIL-LINK-V1:<base64url>" token
// without decrypting its inner payload.
func ParseDeviceLinkBundle(token string) (*DeviceLinkBundle, error) {
	token = strings.TrimSpace(token)
	if !strings.HasPrefix(token, LinkBundlePrefix) {
		return nil, errors.New("invalid link bundle prefix (expected QVEIL-LINK-V1:)")
	}
	rawB64 := strings.TrimPrefix(token, LinkBundlePrefix)
	rawJSON, err := base64.RawURLEncoding.DecodeString(rawB64)
	if err != nil {
		return nil, fmt.Errorf("invalid link bundle base64url: %w", err)
	}
	var bundle DeviceLinkBundle
	if err := json.Unmarshal(rawJSON, &bundle); err != nil {
		return nil, fmt.Errorf("invalid link bundle JSON: %w", err)
	}
	if bundle.Version != linkBundleVersion {
		return nil, fmt.Errorf("unsupported link bundle version %q", bundle.Version)
	}
	if strings.TrimSpace(bundle.AccountID) == "" || strings.TrimSpace(bundle.IssuerDeviceID) == "" {
		return nil, errors.New("link bundle missing accountId or issuerDeviceId")
	}
	if len(bundle.Salt) != linkBundleSaltLen {
		return nil, errors.New("invalid link bundle salt length")
	}
	if len(bundle.Nonce) != chacha20poly1305.NonceSizeX {
		return nil, errors.New("invalid link bundle nonce length")
	}
	if len(bundle.Ciphertext) < chacha20poly1305.Overhead {
		return nil, errors.New("link bundle ciphertext truncated")
	}
	if bundle.ArgonTime < whisperArgon2MinTime || bundle.ArgonTime > whisperArgon2MaxTime ||
		bundle.ArgonMemoryKiB < whisperArgon2MinMemoryKiB || bundle.ArgonMemoryKiB > whisperArgon2MaxMemoryKiB ||
		bundle.ArgonThreads < whisperArgon2MinThreads || bundle.ArgonThreads > whisperArgon2MaxThreads {
		return nil, errors.New("invalid link bundle Argon2id parameters")
	}
	return &bundle, nil
}

// RedeemLinkBundle verifies the TTL and root signature of a "QVEIL-LINK-V1:..." token,
// decrypts it using Argon2id + XChaCha20-Poly1305 with the one-time pairing passcode,
// registers and signs the new LinkedDevice certificate, and returns a ready-to-use
// WhisperSyncEngine alongside the restored WhisperSyncSnapshot.
func RedeemLinkBundle(token, passcode, newDeviceID, newDeviceName, newPlatform string) (*WhisperSyncEngine, *WhisperSyncSnapshot, error) {
	passcode = strings.TrimSpace(passcode)
	newDeviceID = strings.TrimSpace(newDeviceID)
	newDeviceName = strings.TrimSpace(newDeviceName)
	if len(passcode) < linkBundleMinPasscode {
		return nil, nil, fmt.Errorf("pairing passcode must be at least %d characters", linkBundleMinPasscode)
	}
	if newDeviceID == "" {
		return nil, nil, errors.New("newDeviceID is required")
	}
	if newDeviceName == "" {
		newDeviceName = newDeviceID
	}
	normPlatform, err := normalizePlatform(newPlatform)
	if err != nil {
		return nil, nil, err
	}

	bundle, err := ParseDeviceLinkBundle(token)
	if err != nil {
		return nil, nil, err
	}

	now := time.Now().UTC().Unix()
	if bundle.ExpiresAt <= now {
		return nil, nil, ErrLinkBundleExpired
	}

	rootPubBytes, err := hex.DecodeString(bundle.RootPublicKeyHex)
	if err != nil || len(rootPubBytes) != ed25519.PublicKeySize {
		return nil, nil, errors.New("invalid link bundle rootPublicKeyHex")
	}
	sigBytes, err := hex.DecodeString(bundle.SignatureHex)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, nil, errors.New("invalid link bundle signatureHex")
	}

	aad := buildLinkBundleAAD(bundle)
	sigDigest := linkBundleSignDigest(bundle, aad)
	if !ed25519.Verify(ed25519.PublicKey(rootPubBytes), sigDigest, sigBytes) {
		return nil, nil, errors.New("link bundle root signature verification failed")
	}

	key := argon2.IDKey([]byte(passcode), bundle.Salt, bundle.ArgonTime, bundle.ArgonMemoryKiB, bundle.ArgonThreads, chacha20poly1305.KeySize)
	defer zeroBytes(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, err
	}
	plain, err := aead.Open(nil, bundle.Nonce, bundle.Ciphertext, aad)
	if err != nil {
		return nil, nil, errors.New("wrong pairing passcode or tampered link bundle")
	}
	defer zeroBytes(plain)

	var inner linkBundleInnerPayload
	if err := json.Unmarshal(plain, &inner); err != nil {
		return nil, nil, fmt.Errorf("corrupt link bundle payload: %w", err)
	}
	defer zeroBytes(inner.RootSyncSecret)
	defer zeroBytes(inner.EpochSecret)

	// Cross-check authenticated inner header fields against outer envelope.
	if inner.AccountID != bundle.AccountID ||
		inner.IssuerDeviceID != bundle.IssuerDeviceID ||
		inner.SyncEpoch != bundle.SyncEpoch ||
		inner.ExpiresAt != bundle.ExpiresAt {
		return nil, nil, errors.New("link bundle envelope/payload mismatch")
	}
	if inner.ExpiresAt <= now {
		return nil, nil, ErrLinkBundleExpired
	}
	if len(inner.RootSyncSecret) < 32 || len(inner.EpochSecret) != 32 {
		return nil, nil, errors.New("link bundle contains invalid secret material")
	}

	rootPub, rootPriv := deriveRootIdentityKey(inner.AccountID, inner.RootSyncSecret)
	if !hmac.Equal(rootPub, rootPubBytes) {
		zeroBytes(rootPriv)
		return nil, nil, errors.New("link bundle root identity key mismatch")
	}

	// Verify all existing device certificates and ensure issuer is not revoked.
	devices := make(map[string]LinkedDevice, len(inner.Devices)+1)
	issuerFound := false
	for _, d := range inner.Devices {
		if err := verifyDeviceCert(rootPub, inner.AccountID, d); err != nil {
			zeroBytes(rootPriv)
			return nil, nil, fmt.Errorf("invalid linked device %q in bundle: %w", d.DeviceID, err)
		}
		if d.DeviceID == inner.IssuerDeviceID {
			issuerFound = true
			if d.Revoked {
				zeroBytes(rootPriv)
				return nil, nil, ErrDeviceRevoked
			}
		}
		devices[d.DeviceID] = d
	}
	if !issuerFound {
		zeroBytes(rootPriv)
		return nil, nil, errors.New("link bundle issuer device not present in device list")
	}

	// Generate new device keypair and issue its root-signed LinkedDevice certificate.
	devPub, devPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		zeroBytes(rootPriv)
		return nil, nil, err
	}
	newDev := LinkedDevice{
		DeviceID:     newDeviceID,
		Name:         newDeviceName,
		Platform:     normPlatform,
		PublicKeyHex: hex.EncodeToString(devPub),
		AddedAt:      now,
		LastSyncAt:   now,
		Revoked:      false,
	}
	newDev.SignatureHex = signDeviceCert(rootPriv, inner.AccountID, newDev)
	devices[newDeviceID] = newDev

	rootSecretCopy := append([]byte(nil), inner.RootSyncSecret...)
	epochSecretCopy := append([]byte(nil), inner.EpochSecret...)
	syncKey := deriveAccountSyncKey(epochSecretCopy, inner.AccountID, inner.SyncEpoch)

	engine := &WhisperSyncEngine{
		accountID:      inner.AccountID,
		deviceID:       newDeviceID,
		syncEpoch:      inner.SyncEpoch,
		nextSeq:        1,
		rootSyncSecret: rootSecretCopy,
		epochSecret:    epochSecretCopy,
		syncKey:        syncKey,
		rootPriv:       rootPriv,
		rootPub:        rootPub,
		devicePriv:     devPriv,
		devicePub:      devPub,
		devices:        devices,
		seenDeltaIDs:   make(map[string]int64),
	}

	snap := inner.Snapshot
	snap.AccountID = inner.AccountID
	snap.SyncEpoch = inner.SyncEpoch
	snap.Devices = engine.listDevicesLocked()

	return engine, &snap, nil
}

// SealDelta authenticates and encrypts a WhisperSyncDelta under the current epoch-derived
// XChaCha20-Poly1305 AccountSyncKey with AAD = accountID || syncEpoch.
func (e *WhisperSyncEngine) SealDelta(delta WhisperSyncDelta) ([]byte, error) {
	if !isValidSyncDeltaKind(delta.Kind) {
		return nil, fmt.Errorf("invalid sync delta kind %q", delta.Kind)
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, errors.New("sync engine is closed")
	}
	if self, ok := e.devices[e.deviceID]; ok && self.Revoked {
		e.mu.Unlock()
		return nil, ErrDeviceRevoked
	}
	if delta.AccountID == "" {
		delta.AccountID = e.accountID
	} else if delta.AccountID != e.accountID {
		e.mu.Unlock()
		return nil, errors.New("delta accountId mismatch")
	}
	if delta.OriginDeviceID == "" {
		delta.OriginDeviceID = e.deviceID
	}
	delta.SyncEpoch = e.syncEpoch
	if delta.Seq == 0 {
		delta.Seq = e.nextSeq
		e.nextSeq++
	} else if delta.Seq >= e.nextSeq {
		e.nextSeq = delta.Seq + 1
	}
	if delta.DeltaID == "" {
		var idBuf [16]byte
		if _, err := io.ReadFull(rand.Reader, idBuf[:]); err != nil {
			e.mu.Unlock()
			return nil, err
		}
		delta.DeltaID = hex.EncodeToString(idBuf[:])
	}
	if delta.Timestamp == 0 {
		delta.Timestamp = time.Now().UTC().Unix()
	}

	syncKey := e.syncKey
	accountID := e.accountID
	epoch := e.syncEpoch
	e.mu.Unlock()
	defer zeroBytes(syncKey[:])

	plain, err := json.Marshal(delta)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(plain)

	aead, err := chacha20poly1305.NewX(syncKey[:])
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	aad := buildDeltaAAD(accountID, epoch)
	ct := aead.Seal(nil, nonce, plain, aad)

	out := make([]byte, 0, syncDeltaHeaderLen+len(nonce)+len(ct))
	out = append(out, []byte(syncDeltaMagic)...)
	var epochBuf [8]byte
	binary.BigEndian.PutUint64(epochBuf[:], epoch)
	out = append(out, epochBuf[:]...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// OpenDelta authenticates, decrypts, and deduplicates a sealed WhisperSyncDelta.
// Returns ErrDuplicateSyncDelta if the delta's DeltaID was already processed,
// ErrSyncEpochMismatch if the delta belongs to another sync epoch, or ErrDeviceRevoked
// if the origin device has been revoked.
func (e *WhisperSyncEngine) OpenDelta(sealed []byte) (*WhisperSyncDelta, error) {
	minLen := syncDeltaHeaderLen + chacha20poly1305.NonceSizeX + chacha20poly1305.Overhead
	if len(sealed) < minLen || string(sealed[:len(syncDeltaMagic)]) != syncDeltaMagic {
		return nil, errors.New("invalid sealed sync delta header")
	}

	wireEpoch := binary.BigEndian.Uint64(sealed[len(syncDeltaMagic):syncDeltaHeaderLen])
	nonce := sealed[syncDeltaHeaderLen : syncDeltaHeaderLen+chacha20poly1305.NonceSizeX]
	ct := sealed[syncDeltaHeaderLen+chacha20poly1305.NonceSizeX:]

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, errors.New("sync engine is closed")
	}
	if wireEpoch != e.syncEpoch {
		e.mu.Unlock()
		return nil, fmt.Errorf("%w: wire epoch %d != local epoch %d", ErrSyncEpochMismatch, wireEpoch, e.syncEpoch)
	}
	syncKey := e.syncKey
	accountID := e.accountID
	e.mu.Unlock()
	defer zeroBytes(syncKey[:])

	aead, err := chacha20poly1305.NewX(syncKey[:])
	if err != nil {
		return nil, err
	}
	aad := buildDeltaAAD(accountID, wireEpoch)
	plain, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("sync delta authentication failed (wrong epoch key or tampered ciphertext)")
	}
	defer zeroBytes(plain)

	var delta WhisperSyncDelta
	if err := json.Unmarshal(plain, &delta); err != nil {
		return nil, fmt.Errorf("corrupt sync delta payload: %w", err)
	}
	if delta.AccountID != accountID || delta.SyncEpoch != wireEpoch {
		return nil, errors.New("sync delta account or epoch mismatch")
	}
	if strings.TrimSpace(delta.DeltaID) == "" {
		return nil, errors.New("sync delta missing deltaId")
	}
	if !isValidSyncDeltaKind(delta.Kind) {
		return nil, fmt.Errorf("invalid sync delta kind %q", delta.Kind)
	}

	now := time.Now().UTC().Unix()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, errors.New("sync engine is closed")
	}
	if dev, ok := e.devices[delta.OriginDeviceID]; ok && dev.Revoked {
		return nil, ErrDeviceRevoked
	}
	if _, seen := e.seenDeltaIDs[delta.DeltaID]; seen {
		return nil, ErrDuplicateSyncDelta
	}
	e.markDeltaSeenLocked(delta.DeltaID, now)

	if dev, ok := e.devices[delta.OriginDeviceID]; ok {
		dev.LastSyncAt = now
		e.devices[delta.OriginDeviceID] = dev
	}
	if self, ok := e.devices[e.deviceID]; ok {
		self.LastSyncAt = now
		e.devices[e.deviceID] = self
	}

	return &delta, nil
}

// HasSeenDelta reports whether a deltaID has already been accepted by OpenDelta.
func (e *WhisperSyncEngine) HasSeenDelta(deltaID string) bool {
	if deltaID == "" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.seenDeltaIDs[deltaID]
	return ok
}

func (e *WhisperSyncEngine) markDeltaSeenLocked(deltaID string, nowUnix int64) {
	if e.seenDeltaIDs == nil {
		e.seenDeltaIDs = make(map[string]int64)
	}
	e.seenDeltaIDs[deltaID] = nowUnix
	if len(e.seenDeltaIDs) <= maxSeenSyncDeltaIDs {
		return
	}
	type entry struct {
		id string
		ts int64
	}
	entries := make([]entry, 0, len(e.seenDeltaIDs))
	for id, ts := range e.seenDeltaIDs {
		entries = append(entries, entry{id: id, ts: ts})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ts < entries[j].ts })
	excess := len(entries) - maxSeenSyncDeltaIDs
	for i := 0; i < excess; i++ {
		delete(e.seenDeltaIDs, entries[i].id)
	}
}

// SyncMailboxID returns a deterministic, opaque 64-hex dead-drop mailbox identifier derived via
// HMAC-SHA256(syncKey, "whisper-sync-mailbox:" + epoch). Relays cannot correlate it with accountID.
func (e *WhisperSyncEngine) SyncMailboxID() string {
	e.mu.Lock()
	syncKey := e.syncKey
	epoch := e.syncEpoch
	e.mu.Unlock()
	defer zeroBytes(syncKey[:])

	mac := hmac.New(sha256.New, syncKey[:])
	mac.Write([]byte("whisper-sync-mailbox:" + strconv.FormatUint(epoch, 10)))
	return hex.EncodeToString(mac.Sum(nil))
}

// RevokeDevice marks deviceID as revoked, advances SyncEpoch, and ratchets the epoch secret
// with fresh CSPRNG entropy so the revoked device cannot derive or decrypt future sync deltas.
func (e *WhisperSyncEngine) RevokeDevice(deviceID string) (uint64, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return 0, errors.New("deviceID is required")
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return 0, errors.New("sync engine is closed")
	}
	if deviceID == e.deviceID {
		return 0, errors.New("cannot revoke the current local device")
	}
	dev, ok := e.devices[deviceID]
	if !ok {
		return 0, fmt.Errorf("linked device %q not found", deviceID)
	}

	var entropy [32]byte
	if _, err := io.ReadFull(rand.Reader, entropy[:]); err != nil {
		return 0, err
	}
	defer zeroBytes(entropy[:])

	dev.Revoked = true
	e.devices[deviceID] = dev

	newEpoch := e.syncEpoch + 1
	newEpochSecret := ratchetEpochSecret(e.epochSecret, entropy[:], e.accountID, newEpoch)
	newSyncKey := deriveAccountSyncKey(newEpochSecret, e.accountID, newEpoch)

	zeroBytes(e.epochSecret)
	zeroBytes(e.syncKey[:])
	e.epochSecret = newEpochSecret
	e.syncKey = newSyncKey
	e.syncEpoch = newEpoch

	return newEpoch, nil
}

// ExportSyncState serializes the WhisperSyncEngine state for encrypted persistence (e.g. inside WhisperStore).
func (e *WhisperSyncEngine) ExportSyncState() ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, errors.New("sync engine is closed")
	}

	devicesCopy := make(map[string]LinkedDevice, len(e.devices))
	for k, v := range e.devices {
		devicesCopy[k] = v
	}
	seenCopy := make(map[string]int64, len(e.seenDeltaIDs))
	for k, v := range e.seenDeltaIDs {
		seenCopy[k] = v
	}

	st := whisperSyncPersistedState{
		Version:        syncStateVersion,
		AccountID:      e.accountID,
		DeviceID:       e.deviceID,
		SyncEpoch:      e.syncEpoch,
		NextSeq:        e.nextSeq,
		RootSyncSecret: append([]byte(nil), e.rootSyncSecret...),
		EpochSecret:    append([]byte(nil), e.epochSecret...),
		DevicePrivKey:  append([]byte(nil), e.devicePriv...),
		Devices:        devicesCopy,
		SeenDeltaIDs:   seenCopy,
	}
	defer zeroBytes(st.RootSyncSecret)
	defer zeroBytes(st.EpochSecret)
	defer zeroBytes(st.DevicePrivKey)

	return json.Marshal(st)
}

// RestoreSyncState reconstructs a WhisperSyncEngine from bytes previously produced by ExportSyncState.
func RestoreSyncState(data []byte) (*WhisperSyncEngine, error) {
	var st whisperSyncPersistedState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("corrupt sync state: %w", err)
	}
	if st.Version != syncStateVersion {
		return nil, fmt.Errorf("unsupported sync state version %q", st.Version)
	}
	if strings.TrimSpace(st.AccountID) == "" || strings.TrimSpace(st.DeviceID) == "" {
		return nil, errors.New("sync state missing accountId or deviceId")
	}
	if len(st.RootSyncSecret) < 32 || len(st.EpochSecret) != 32 {
		return nil, errors.New("sync state has invalid secret lengths")
	}
	if len(st.DevicePrivKey) != ed25519.PrivateKeySize {
		return nil, errors.New("sync state has invalid device private key")
	}

	rootPub, rootPriv := deriveRootIdentityKey(st.AccountID, st.RootSyncSecret)
	devPriv := ed25519.PrivateKey(append([]byte(nil), st.DevicePrivKey...))
	devPub := devPriv.Public().(ed25519.PublicKey)

	devices := make(map[string]LinkedDevice, len(st.Devices))
	for id, d := range st.Devices {
		if err := verifyDeviceCert(rootPub, st.AccountID, d); err != nil {
			zeroBytes(rootPriv)
			zeroBytes(devPriv)
			return nil, fmt.Errorf("invalid device cert for %q in sync state: %w", id, err)
		}
		devices[id] = d
	}

	seen := make(map[string]int64, len(st.SeenDeltaIDs))
	for k, v := range st.SeenDeltaIDs {
		seen[k] = v
	}

	syncKey := deriveAccountSyncKey(st.EpochSecret, st.AccountID, st.SyncEpoch)
	nextSeq := st.NextSeq
	if nextSeq == 0 {
		nextSeq = 1
	}

	return &WhisperSyncEngine{
		accountID:      st.AccountID,
		deviceID:       st.DeviceID,
		syncEpoch:      st.SyncEpoch,
		nextSeq:        nextSeq,
		rootSyncSecret: append([]byte(nil), st.RootSyncSecret...),
		epochSecret:    append([]byte(nil), st.EpochSecret...),
		syncKey:        syncKey,
		rootPriv:       rootPriv,
		rootPub:        rootPub,
		devicePriv:     devPriv,
		devicePub:      devPub,
		devices:        devices,
		seenDeltaIDs:   seen,
	}, nil
}
