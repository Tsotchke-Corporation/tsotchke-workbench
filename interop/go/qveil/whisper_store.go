package qveil

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	whisperStoreMagic     = "QVEIL-WHISPER-STORE-V1:"
	whisperStoreSaltLen   = 16
	whisperStoreHeaderLen = len(whisperStoreMagic) + whisperStoreSaltLen + 4 + 4 + 1 // magic + salt + time + memoryKiB + threads
	whisperStoreVersion   = "QVEIL-WHISPER-STORE-V1"

	// Default Argon2id parameters (OWASP-recommended strong memory-hard KDF).
	whisperArgon2Time      uint32 = 3
	whisperArgon2MemoryKiB uint32 = 64 * 1024 // 64 MiB
	whisperArgon2Threads   uint8  = 4

	// Bounds enforced on decode to defeat crafted-header memory/CPU DoS.
	whisperArgon2MinTime      uint32 = 1
	whisperArgon2MaxTime      uint32 = 16
	whisperArgon2MinMemoryKiB uint32 = 8 * 1024
	whisperArgon2MaxMemoryKiB uint32 = 1024 * 1024
	whisperArgon2MinThreads   uint8  = 1
	whisperArgon2MaxThreads   uint8  = 16

	maxWhisperSeenDeadDropIDs = 4096
)

// WhisperAttachment represents an encrypted/verified file, image, or voice note attached to a message.
type WhisperAttachment struct {
	FileID        string `json:"fileId"`
	Name          string `json:"name"`
	MimeType      string `json:"mimeType,omitempty"`
	Size          int64  `json:"size"`
	MerkleRootHex string `json:"merkleRootHex,omitempty"`
	DataB64       string `json:"dataB64,omitempty"`
}

// WhisperContact represents a stored peer identity, verified PreKeyBundle, and human-verifiable safety number.
type WhisperContact struct {
	IDHex        string              `json:"idHex"`
	DisplayName  string              `json:"displayName"`
	P2PAddr      string              `json:"p2pAddr,omitempty"`
	Bundle       WhisperPreKeyBundle `json:"bundle"`
	SafetyNumber string              `json:"safetyNumber"`
	Verified     bool                `json:"verified"`
	AddedAtUnix  int64               `json:"addedAtUnix"`
}

// WhisperMessageRecord is a decrypted local chat message stored inside the encrypted WhisperStore.
type WhisperMessageRecord struct {
	ID                string              `json:"id"`
	PeerIDHex         string              `json:"peerIdHex"`
	SenderIDHex       string              `json:"senderIdHex,omitempty"`
	Direction         string              `json:"direction"` // "in" | "out"
	Body              string              `json:"body"`
	AttachmentRootHex string              `json:"attachmentRootHex,omitempty"`
	AttachmentName    string              `json:"attachmentName,omitempty"`
	Epoch             uint64              `json:"epoch"`
	MsgNum            uint64              `json:"msgNum"`
	TimestampUnix     int64               `json:"timestampUnix"`
	ExpiresAtUnix     int64               `json:"expiresAtUnix,omitempty"` // 0 means persistent; >0 auto-pruned at/after Unix timestamp
	ReplyToID         string              `json:"replyToId,omitempty"`
	Reactions         map[string][]string `json:"reactions,omitempty"`
	EditedAt          int64               `json:"editedAt,omitempty"`
	Deleted           bool                `json:"deleted,omitempty"`
	DeliveryState     string              `json:"deliveryState,omitempty"` // "sending" | "sent" | "delivered" | "read"
	Transport         string              `json:"transport,omitempty"`     // "p2p_direct" | "p2p_onion" | "relay"
	Attachment        *WhisperAttachment  `json:"attachment,omitempty"`
}

// WhisperStoredMessage is an alias for WhisperMessageRecord for v3 callers.
type WhisperStoredMessage = WhisperMessageRecord

// WhisperGroupRecord stores local metadata for a Whisper post-quantum group channel.
type WhisperGroupRecord struct {
	GroupID     string            `json:"groupId"`
	Name        string            `json:"name"`
	Members     []string          `json:"members"`
	CreatedAt   int64             `json:"createdAt,omitempty"`
	Epoch       uint64            `json:"epoch,omitempty"`
	GroupKeyHex string            `json:"groupKeyHex,omitempty"`
	MsgNum      uint64            `json:"msgNum,omitempty"`
	LastMsgNum  map[string]uint64 `json:"lastMsgNum,omitempty"`
}

// WhisperGroup is an alias for WhisperGroupRecord for v3 callers.
type WhisperGroup = WhisperGroupRecord

// WhisperOutboxItem stores one or more already-encrypted WhisperEnvelope payloads queued for
// reliable background retry whenever both direct P2P and the dead-drop relay were unreachable.
type WhisperOutboxItem struct {
	ID            string            `json:"id"`
	PeerIDHex     string            `json:"peerIdHex"`
	ThreadID      string            `json:"threadId,omitempty"`
	MsgID         string            `json:"msgId,omitempty"`
	Kind          string            `json:"kind"`
	RelayURL      string            `json:"relayUrl,omitempty"`
	Envelopes     []json.RawMessage `json:"envelopes"`
	SentCount     int               `json:"sentCount,omitempty"`
	CreatedAtUnix int64             `json:"createdAtUnix"`
	NextRetryUnix int64             `json:"nextRetryUnix"`
	Attempts      int               `json:"attempts"`
	LastError     string            `json:"lastError,omitempty"`
}

type persistedHybridKEMKeypair struct {
	X25519Priv []byte `json:"x25519Priv"`
	MLKEMSeed  []byte `json:"mlkemSeed"`
	HQCPub     []byte `json:"hqcPub"`
	HQCPriv    []byte `json:"hqcPriv"`
}

type persistedWhisperProfile struct {
	Role    string                    `json:"role"`
	IDHex   string                    `json:"idHex"`
	EdPub   []byte                    `json:"edPub"`
	EdPriv  []byte                    `json:"edPriv"`
	SlhPub  []byte                    `json:"slhPub"`
	SlhPriv []byte                    `json:"slhPriv"`
	DsaPub  []byte                    `json:"dsaPub"`
	DsaPriv []byte                    `json:"dsaPriv"`
	KEM     persistedHybridKEMKeypair `json:"kem"`
	Bundle  WhisperPreKeyBundle       `json:"bundle"`
}

type persistedWhisperRatchetSession struct {
	PeerIDHex    string                     `json:"peerIdHex"`
	PeerKEMPub   HybridKEMPublic            `json:"peerKemPub"`
	ActiveKEM    *persistedHybridKEMKeypair `json:"activeKem,omitempty"`
	RootKey      []byte                     `json:"rootKey"`
	SendChainKey []byte                     `json:"sendChainKey"`
	RecvChainKey []byte                     `json:"recvChainKey"`
	Epoch        uint64                     `json:"epoch"`
	SendMsgNum   uint64                     `json:"sendMsgNum"`
	RecvMsgNum   uint64                     `json:"recvMsgNum"`
	SeenRecv     []uint64                   `json:"seenRecv,omitempty"`
	SkippedKeys  map[string][]byte          `json:"skippedKeys,omitempty"`
	Initialized  bool                       `json:"initialized"`
}

type whisperStoreDiskState struct {
	Version         string                                    `json:"version"`
	DisplayName     string                                    `json:"displayName,omitempty"`
	Profile         *persistedWhisperProfile                  `json:"profile,omitempty"`
	RatchetSessions map[string]persistedWhisperRatchetSession `json:"ratchetSessions,omitempty"`
	Contacts        map[string]WhisperContact                 `json:"contacts"`
	Messages        map[string][]WhisperMessageRecord         `json:"messages"`
	Groups          map[string]WhisperGroupRecord             `json:"groups"`
	Media           map[string]WhisperAttachment              `json:"media,omitempty"`
	Outbox          []WhisperOutboxItem                       `json:"outbox,omitempty"`
	SyncCursors     map[string]int64                          `json:"syncCursors,omitempty"`
	SyncState       []byte                                    `json:"syncState,omitempty"`
	SeenDeadDropIDs map[string]int64                          `json:"seenDeadDropIds,omitempty"`
}

// WhisperStore persists Whisper contacts, decrypted threads, disappearing-message expiry timestamps,
// and group metadata encrypted on disk using Argon2id + XChaCha20-Poly1305 with atomic 0600 writes.
type WhisperStore struct {
	mu           sync.Mutex
	path         string
	inMemoryOnly bool

	salt      [whisperStoreSaltLen]byte
	argonTime uint32
	argonMem  uint32
	argonThr  uint8
	encKey    [chacha20poly1305.KeySize]byte
	closed    bool

	state whisperStoreDiskState
}

func newEmptyWhisperStoreState() whisperStoreDiskState {
	return whisperStoreDiskState{
		Version:         whisperStoreVersion,
		RatchetSessions: make(map[string]persistedWhisperRatchetSession),
		Contacts:        make(map[string]WhisperContact),
		Messages:        make(map[string][]WhisperMessageRecord),
		Groups:          make(map[string]WhisperGroupRecord),
		Media:           make(map[string]WhisperAttachment),
		SyncCursors:     make(map[string]int64),
		SeenDeadDropIDs: make(map[string]int64),
	}
}

func normalizeWhisperStoreState(st *whisperStoreDiskState) {
	if st.Version == "" {
		st.Version = whisperStoreVersion
	}
	if st.RatchetSessions == nil {
		st.RatchetSessions = make(map[string]persistedWhisperRatchetSession)
	}
	if st.Contacts == nil {
		st.Contacts = make(map[string]WhisperContact)
	}
	if st.Messages == nil {
		st.Messages = make(map[string][]WhisperMessageRecord)
	}
	if st.Groups == nil {
		st.Groups = make(map[string]WhisperGroupRecord)
	}
	if st.Media == nil {
		st.Media = make(map[string]WhisperAttachment)
	}
	if st.SyncCursors == nil {
		st.SyncCursors = make(map[string]int64)
	}
	if st.SeenDeadDropIDs == nil {
		st.SeenDeadDropIDs = make(map[string]int64)
	}
}

// NewInMemoryWhisperStore returns an ephemeral RAM-only WhisperStore (no disk writes).
func NewInMemoryWhisperStore() *WhisperStore {
	return &WhisperStore{
		inMemoryOnly: true,
		state:        newEmptyWhisperStoreState(),
	}
}

// NewWhisperStore creates a new encrypted on-disk WhisperStore at path and flushes the initial 0600 file.
func NewWhisperStore(path, passphrase string) (*WhisperStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("store path is required")
	}
	if len(passphrase) < 8 {
		return nil, errors.New("passphrase must be at least 8 characters")
	}
	var salt [whisperStoreSaltLen]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return nil, err
	}
	derived := argon2.IDKey([]byte(passphrase), salt[:], whisperArgon2Time, whisperArgon2MemoryKiB, whisperArgon2Threads, chacha20poly1305.KeySize)
	defer zeroBytes(derived)

	st := &WhisperStore{
		path:      path,
		salt:      salt,
		argonTime: whisperArgon2Time,
		argonMem:  whisperArgon2MemoryKiB,
		argonThr:  whisperArgon2Threads,
		state:     newEmptyWhisperStoreState(),
	}
	copy(st.encKey[:], derived)
	if err := st.Save(); err != nil {
		zeroBytes(st.encKey[:])
		return nil, err
	}
	return st, nil
}

// OpenWhisperStore reads, authenticates, and decrypts an existing encrypted WhisperStore from disk.
func OpenWhisperStore(path, passphrase string) (*WhisperStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("store path is required")
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	minLen := whisperStoreHeaderLen + chacha20poly1305.NonceSizeX + chacha20poly1305.Overhead
	if len(blob) < minLen || string(blob[:len(whisperStoreMagic)]) != whisperStoreMagic {
		return nil, errors.New("invalid WhisperStore header")
	}

	hdr := blob[:whisperStoreHeaderLen]
	off := len(whisperStoreMagic)
	var salt [whisperStoreSaltLen]byte
	copy(salt[:], hdr[off:off+whisperStoreSaltLen])
	off += whisperStoreSaltLen
	aTime := binary.BigEndian.Uint32(hdr[off : off+4])
	off += 4
	aMem := binary.BigEndian.Uint32(hdr[off : off+4])
	off += 4
	aThr := hdr[off]

	if aTime < whisperArgon2MinTime || aTime > whisperArgon2MaxTime ||
		aMem < whisperArgon2MinMemoryKiB || aMem > whisperArgon2MaxMemoryKiB ||
		aThr < whisperArgon2MinThreads || aThr > whisperArgon2MaxThreads {
		return nil, errors.New("invalid WhisperStore Argon2id parameters")
	}

	nonce := blob[whisperStoreHeaderLen : whisperStoreHeaderLen+chacha20poly1305.NonceSizeX]
	ct := blob[whisperStoreHeaderLen+chacha20poly1305.NonceSizeX:]

	derived := argon2.IDKey([]byte(passphrase), salt[:], aTime, aMem, aThr, chacha20poly1305.KeySize)
	defer zeroBytes(derived)

	aead, err := chacha20poly1305.NewX(derived)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, ct, hdr)
	if err != nil {
		return nil, errors.New("wrong passphrase or tampered WhisperStore")
	}
	defer zeroBytes(plain)

	var state whisperStoreDiskState
	if err := json.Unmarshal(plain, &state); err != nil {
		return nil, fmt.Errorf("corrupt WhisperStore payload: %w", err)
	}
	if state.Version != whisperStoreVersion {
		return nil, fmt.Errorf("unsupported WhisperStore version %q", state.Version)
	}
	normalizeWhisperStoreState(&state)

	st := &WhisperStore{
		path:      path,
		salt:      salt,
		argonTime: aTime,
		argonMem:  aMem,
		argonThr:  aThr,
		state:     state,
	}
	copy(st.encKey[:], derived)
	return st, nil
}

// OpenOrCreateWhisperStore opens an existing encrypted WhisperStore or creates a new one if absent.
func OpenOrCreateWhisperStore(path, passphrase string) (*WhisperStore, error) {
	_, err := os.Stat(path)
	if err == nil {
		return OpenWhisperStore(path, passphrase)
	}
	if errors.Is(err, os.ErrNotExist) {
		return NewWhisperStore(path, passphrase)
	}
	return nil, err
}

func (s *WhisperStore) encodeHeaderLocked() []byte {
	hdr := make([]byte, whisperStoreHeaderLen)
	off := copy(hdr, whisperStoreMagic)
	off += copy(hdr[off:], s.salt[:])
	binary.BigEndian.PutUint32(hdr[off:off+4], s.argonTime)
	off += 4
	binary.BigEndian.PutUint32(hdr[off:off+4], s.argonMem)
	off += 4
	hdr[off] = s.argonThr
	return hdr
}

// Save encrypts the store state with a fresh random 24-byte XChaCha20-Poly1305 nonce and persists it
// atomically (temp file + 0600 + fsync + rename). No-op for in-memory stores.
func (s *WhisperStore) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inMemoryOnly {
		return nil
	}
	if s.closed {
		return errors.New("WhisperStore is closed")
	}

	plain, err := json.Marshal(s.state)
	if err != nil {
		return err
	}
	defer zeroBytes(plain)

	hdr := s.encodeHeaderLocked()
	aead, err := chacha20poly1305.NewX(s.encKey[:])
	if err != nil {
		return err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	ct := aead.Seal(nil, nonce, plain, hdr)

	blob := make([]byte, 0, len(hdr)+len(nonce)+len(ct))
	blob = append(blob, hdr...)
	blob = append(blob, nonce...)
	blob = append(blob, ct...)
	return atomicWriteFile0600(s.path, blob)
}

// Close zeroes the in-memory encryption key and marks the store closed.
func (s *WhisperStore) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	zeroBytes(s.encKey[:])
	s.closed = true
}

func atomicWriteFile0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".whisper-store-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false

	// Best-effort directory fsync so the rename itself is durable across power loss.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// ComputeSafetyNumber computes a deterministic, symmetric 60-digit (12 groups of 5 digits)
// human-verifiable SHA3-256 safety number over sorted min(a,b) || max(a,b).
func ComputeSafetyNumber(localIDHex, peerIDHex string) string {
	a := strings.ToLower(strings.TrimSpace(localIDHex))
	b := strings.ToLower(strings.TrimSpace(peerIDHex))
	if a > b {
		a, b = b, a
	}

	const (
		groups     = 12
		modulus    = uint32(100000)
		rejectHigh = uint32(4294900000) // Largest multiple of 100000 <= 2^32 (zero modulo bias)
	)
	out := make([]string, 0, groups)
	for counter := uint32(0); len(out) < groups; counter++ {
		h := sha3.New256()
		h.Write([]byte("qveil-whisper-safety-v1:"))
		var cb [4]byte
		binary.BigEndian.PutUint32(cb[:], counter)
		h.Write(cb[:])
		var la, lb [4]byte
		binary.BigEndian.PutUint32(la[:], uint32(len(a)))
		binary.BigEndian.PutUint32(lb[:], uint32(len(b)))
		h.Write(la[:])
		h.Write([]byte(a))
		h.Write(lb[:])
		h.Write([]byte(b))
		digest := h.Sum(nil)
		for i := 0; i+4 <= len(digest) && len(out) < groups; i += 4 {
			v := binary.BigEndian.Uint32(digest[i : i+4])
			if v >= rejectHigh {
				continue
			}
			out = append(out, fmt.Sprintf("%05d", v%modulus))
		}
	}
	return strings.Join(out, " ")
}

func cloneWhisperContact(c WhisperContact) WhisperContact {
	c.Bundle.KEMPub.X25519Pub = append([]byte(nil), c.Bundle.KEMPub.X25519Pub...)
	c.Bundle.KEMPub.MLKEMPub = append([]byte(nil), c.Bundle.KEMPub.MLKEMPub...)
	c.Bundle.KEMPub.HQCPub = append([]byte(nil), c.Bundle.KEMPub.HQCPub...)
	return c
}

func cloneWhisperGroup(g WhisperGroupRecord) WhisperGroupRecord {
	g.Members = append([]string(nil), g.Members...)
	if len(g.LastMsgNum) > 0 {
		m := make(map[string]uint64, len(g.LastMsgNum))
		for k, v := range g.LastMsgNum {
			m[k] = v
		}
		g.LastMsgNum = m
	}
	return g
}

func cloneOutboxItem(it WhisperOutboxItem) WhisperOutboxItem {
	if len(it.Envelopes) > 0 {
		envs := make([]json.RawMessage, len(it.Envelopes))
		for i := range it.Envelopes {
			envs[i] = bytes.Clone(it.Envelopes[i])
		}
		it.Envelopes = envs
	}
	return it
}

func marshalHybridKEMKeypair(kp *HybridKEMKeypair) (*persistedHybridKEMKeypair, error) {
	if kp == nil || kp.xPriv == nil || kp.mlPriv == nil {
		return nil, errors.New("incomplete HybridKEMKeypair")
	}
	return &persistedHybridKEMKeypair{
		X25519Priv: bytes.Clone(kp.xPriv.Bytes()),
		MLKEMSeed:  bytes.Clone(kp.mlPriv.Bytes()),
		HQCPub:     bytes.Clone(kp.hqcPub),
		HQCPriv:    bytes.Clone(kp.hqcPriv),
	}, nil
}

func unmarshalHybridKEMKeypair(p *persistedHybridKEMKeypair) (*HybridKEMKeypair, error) {
	if p == nil {
		return nil, errors.New("nil persistedHybridKEMKeypair")
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(p.X25519Priv)
	if err != nil {
		return nil, fmt.Errorf("restore X25519 private key: %w", err)
	}
	mlPriv, err := mlkem.NewDecapsulationKey1024(p.MLKEMSeed)
	if err != nil {
		return nil, fmt.Errorf("restore ML-KEM-1024 decapsulation key: %w", err)
	}
	if len(p.HQCPub) == 0 || len(p.HQCPriv) == 0 {
		return nil, errors.New("restore HQC-256 keypair: missing key bytes")
	}
	return &HybridKEMKeypair{
		xPriv:   xPriv,
		mlPriv:  mlPriv,
		hqcPub:  bytes.Clone(p.HQCPub),
		hqcPriv: bytes.Clone(p.HQCPriv),
	}, nil
}

func marshalWhisperProfile(prof *WhisperProfile) (*persistedWhisperProfile, error) {
	if prof == nil || prof.Identity == nil || prof.KEM == nil {
		return nil, errors.New("incomplete WhisperProfile")
	}
	slhPubBytes, err := prof.Identity.SlhPub.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal SLH-DSA public key: %w", err)
	}
	slhPrivBytes, err := prof.Identity.SlhPriv.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal SLH-DSA private key: %w", err)
	}
	dsaPubBytes, err := prof.Identity.DsaPub.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal ML-DSA-87 public key: %w", err)
	}
	dsaPrivBytes, err := prof.Identity.DsaPriv.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal ML-DSA-87 private key: %w", err)
	}
	kemP, err := marshalHybridKEMKeypair(prof.KEM)
	if err != nil {
		return nil, err
	}
	bundleCopy := prof.Bundle
	bundleCopy.Identity.EdPub = bytes.Clone(prof.Bundle.Identity.EdPub)
	bundleCopy.Identity.SlhPub = bytes.Clone(prof.Bundle.Identity.SlhPub)
	bundleCopy.Identity.DsaPub = bytes.Clone(prof.Bundle.Identity.DsaPub)
	bundleCopy.KEMPub.X25519Pub = bytes.Clone(prof.Bundle.KEMPub.X25519Pub)
	bundleCopy.KEMPub.MLKEMPub = bytes.Clone(prof.Bundle.KEMPub.MLKEMPub)
	bundleCopy.KEMPub.HQCPub = bytes.Clone(prof.Bundle.KEMPub.HQCPub)
	bundleCopy.Sigs.EdSig = bytes.Clone(prof.Bundle.Sigs.EdSig)
	bundleCopy.Sigs.SlhSig = bytes.Clone(prof.Bundle.Sigs.SlhSig)
	bundleCopy.Sigs.DsaSig = bytes.Clone(prof.Bundle.Sigs.DsaSig)

	return &persistedWhisperProfile{
		Role:    prof.Identity.Role,
		IDHex:   prof.Identity.IDHex,
		EdPub:   bytes.Clone(prof.Identity.EdPub),
		EdPriv:  bytes.Clone(prof.Identity.EdPriv),
		SlhPub:  slhPubBytes,
		SlhPriv: slhPrivBytes,
		DsaPub:  dsaPubBytes,
		DsaPriv: dsaPrivBytes,
		KEM:     *kemP,
		Bundle:  bundleCopy,
	}, nil
}

func unmarshalWhisperProfile(p *persistedWhisperProfile) (*WhisperProfile, error) {
	if p == nil {
		return nil, errors.New("nil persistedWhisperProfile")
	}
	if len(p.EdPub) != ed25519.PublicKeySize || len(p.EdPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("restore Ed25519 keypair: invalid key length")
	}
	slhPub := slhdsa.PublicKey{ID: slhdsa.SHA2_128f}
	if err := slhPub.UnmarshalBinary(p.SlhPub); err != nil {
		return nil, fmt.Errorf("restore SLH-DSA public key: %w", err)
	}
	slhPriv := slhdsa.PrivateKey{ID: slhdsa.SHA2_128f}
	if err := slhPriv.UnmarshalBinary(p.SlhPriv); err != nil {
		return nil, fmt.Errorf("restore SLH-DSA private key: %w", err)
	}
	dsaPub := new(mldsa87.PublicKey)
	if err := dsaPub.UnmarshalBinary(p.DsaPub); err != nil {
		return nil, fmt.Errorf("restore ML-DSA-87 public key: %w", err)
	}
	dsaPriv := new(mldsa87.PrivateKey)
	if err := dsaPriv.UnmarshalBinary(p.DsaPriv); err != nil {
		return nil, fmt.Errorf("restore ML-DSA-87 private key: %w", err)
	}
	id := &ScopedIdentity{
		Role:    p.Role,
		IDHex:   p.IDHex,
		EdPub:   ed25519.PublicKey(bytes.Clone(p.EdPub)),
		EdPriv:  ed25519.PrivateKey(bytes.Clone(p.EdPriv)),
		SlhPub:  slhPub,
		SlhPriv: slhPriv,
		DsaPub:  dsaPub,
		DsaPriv: dsaPriv,
	}
	if err := id.Public().Validate(); err != nil {
		return nil, fmt.Errorf("restored ScopedIdentity failed validation: %w", err)
	}
	kem, err := unmarshalHybridKEMKeypair(&p.KEM)
	if err != nil {
		return nil, err
	}
	bundle := p.Bundle
	// Re-sign bundle using the exact same identity & KEM keys if missing or approaching 30-day expiry.
	if VerifyPreKeyBundle(bundle) != nil || time.Since(time.Unix(bundle.IssuedUnix, 0).UTC()) > 20*24*time.Hour {
		now := time.Now().UTC().Unix()
		pub := id.Public()
		kemPub := kem.Public()
		signMsg := whisperBundleSignBytes("QVEIL-WHISPER-V1", pub.IDHex, kemPub, now)
		sigs := id.DualSign(signMsg)
		bundle = WhisperPreKeyBundle{
			Version:    "QVEIL-WHISPER-V1",
			Identity:   pub,
			KEMPub:     kemPub,
			IssuedUnix: now,
			Sigs:       sigs,
		}
	}
	return &WhisperProfile{
		Identity: id,
		KEM:      kem,
		Bundle:   bundle,
	}, nil
}

func snapshotRatchetSession(sess *WhisperRatchetSession) (persistedWhisperRatchetSession, error) {
	if sess == nil {
		return persistedWhisperRatchetSession{}, errors.New("nil WhisperRatchetSession")
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()

	var activeP *persistedHybridKEMKeypair
	if sess.activeKEM != nil {
		var err error
		activeP, err = marshalHybridKEMKeypair(sess.activeKEM)
		if err != nil {
			return persistedWhisperRatchetSession{}, err
		}
	}
	seen := make([]uint64, 0, len(sess.seenRecv))
	for k := range sess.seenRecv {
		seen = append(seen, k)
	}
	sort.Slice(seen, func(i, j int) bool { return seen[i] < seen[j] })

	var skipped map[string][]byte
	if len(sess.skippedKeys) > 0 {
		skipped = make(map[string][]byte, len(sess.skippedKeys))
		for k, v := range sess.skippedKeys {
			skipped[strconv.FormatUint(k, 10)] = bytes.Clone(v)
		}
	}

	return persistedWhisperRatchetSession{
		PeerIDHex: strings.ToLower(strings.TrimSpace(sess.peerIDHex)),
		PeerKEMPub: HybridKEMPublic{
			X25519Pub: bytes.Clone(sess.peerKEMPub.X25519Pub),
			MLKEMPub:  bytes.Clone(sess.peerKEMPub.MLKEMPub),
			HQCPub:    bytes.Clone(sess.peerKEMPub.HQCPub),
		},
		ActiveKEM:    activeP,
		RootKey:      bytes.Clone(sess.rootKey[:]),
		SendChainKey: bytes.Clone(sess.sendChainKey[:]),
		RecvChainKey: bytes.Clone(sess.recvChainKey[:]),
		Epoch:        sess.epoch,
		SendMsgNum:   sess.sendMsgNum,
		RecvMsgNum:   sess.recvMsgNum,
		SeenRecv:     seen,
		SkippedKeys:  skipped,
		Initialized:  sess.initialized,
	}, nil
}

func restoreRatchetSession(local *WhisperProfile, p persistedWhisperRatchetSession) (*WhisperRatchetSession, error) {
	if local == nil {
		return nil, errors.New("local profile required to restore ratchet session")
	}
	peerID := strings.ToLower(strings.TrimSpace(p.PeerIDHex))
	if peerID == "" {
		return nil, errors.New("persisted ratchet session missing peerIdHex")
	}
	activeKEM := local.KEM
	if p.ActiveKEM != nil {
		restored, err := unmarshalHybridKEMKeypair(p.ActiveKEM)
		if err != nil {
			return nil, fmt.Errorf("restore session activeKEM for %s: %w", peerID, err)
		}
		activeKEM = restored
	}
	sess := &WhisperRatchetSession{
		local:     local,
		peerIDHex: peerID,
		peerKEMPub: HybridKEMPublic{
			X25519Pub: bytes.Clone(p.PeerKEMPub.X25519Pub),
			MLKEMPub:  bytes.Clone(p.PeerKEMPub.MLKEMPub),
			HQCPub:    bytes.Clone(p.PeerKEMPub.HQCPub),
		},
		activeKEM:   activeKEM,
		epoch:       p.Epoch,
		sendMsgNum:  p.SendMsgNum,
		recvMsgNum:  p.RecvMsgNum,
		seenRecv:    make(map[uint64]struct{}, len(p.SeenRecv)),
		skippedKeys: make(map[uint64][]byte, len(p.SkippedKeys)),
		initialized: p.Initialized,
	}
	if len(p.RootKey) == 32 {
		copy(sess.rootKey[:], p.RootKey)
	}
	if len(p.SendChainKey) == 32 {
		copy(sess.sendChainKey[:], p.SendChainKey)
	}
	if len(p.RecvChainKey) == 32 {
		copy(sess.recvChainKey[:], p.RecvChainKey)
	}
	for _, n := range p.SeenRecv {
		sess.seenRecv[n] = struct{}{}
	}
	for kStr, v := range p.SkippedKeys {
		n, err := strconv.ParseUint(kStr, 10, 64)
		if err == nil && len(v) == 32 {
			sess.skippedKeys[n] = bytes.Clone(v)
		}
	}
	return sess, nil
}

// SaveProfile serializes the complete WhisperProfile (including Ed25519, SLH-DSA, ML-DSA-87,
// X25519, ML-KEM-1024, and HQC-256 private keys) into the encrypted WhisperStore state.
func (s *WhisperStore) SaveProfile(prof *WhisperProfile) error {
	persisted, err := marshalWhisperProfile(prof)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.state.Profile = persisted
	s.mu.Unlock()
	return nil
}

// LoadProfile restores the persisted WhisperProfile from encrypted store state if present.
func (s *WhisperStore) LoadProfile() (*WhisperProfile, bool, error) {
	s.mu.Lock()
	p := s.state.Profile
	s.mu.Unlock()
	if p == nil {
		return nil, false, nil
	}
	prof, err := unmarshalWhisperProfile(p)
	if err != nil {
		return nil, true, err
	}
	return prof, true, nil
}

// PutRatchetSession snapshots and stores a peer's WhisperRatchetSession inside the encrypted store state.
func (s *WhisperStore) PutRatchetSession(peerIDHex string, sess *WhisperRatchetSession) error {
	peerID := strings.ToLower(strings.TrimSpace(peerIDHex))
	if peerID == "" {
		return errors.New("peerIDHex is required")
	}
	snap, err := snapshotRatchetSession(sess)
	if err != nil {
		return err
	}
	snap.PeerIDHex = peerID
	s.mu.Lock()
	if s.state.RatchetSessions == nil {
		s.state.RatchetSessions = make(map[string]persistedWhisperRatchetSession)
	}
	s.state.RatchetSessions[peerID] = snap
	s.mu.Unlock()
	return nil
}

// LoadRatchetSessions reconstructs all persisted WhisperRatchetSession instances bound to local.
func (s *WhisperStore) LoadRatchetSessions(local *WhisperProfile) (map[string]*WhisperRatchetSession, error) {
	s.mu.Lock()
	raw := make(map[string]persistedWhisperRatchetSession, len(s.state.RatchetSessions))
	for k, v := range s.state.RatchetSessions {
		raw[k] = v
	}
	s.mu.Unlock()

	out := make(map[string]*WhisperRatchetSession, len(raw))
	for k, v := range raw {
		sess, err := restoreRatchetSession(local, v)
		if err != nil {
			return out, err
		}
		out[strings.ToLower(strings.TrimSpace(k))] = sess
	}
	return out, nil
}

// EnqueueOutbox appends an encrypted offline-retry item to the persistent outbox.
func (s *WhisperStore) EnqueueOutbox(item WhisperOutboxItem) error {
	if strings.TrimSpace(item.PeerIDHex) == "" || len(item.Envelopes) == 0 {
		return errors.New("outbox item requires peerIdHex and at least one envelope")
	}
	item.PeerIDHex = strings.ToLower(strings.TrimSpace(item.PeerIDHex))
	if item.ID == "" {
		var b [16]byte
		if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
			return err
		}
		item.ID = fmt.Sprintf("%x", b[:])
	}
	now := time.Now().UTC().Unix()
	if item.CreatedAtUnix == 0 {
		item.CreatedAtUnix = now
	}
	if item.NextRetryUnix == 0 {
		item.NextRetryUnix = now + 5
	}
	s.mu.Lock()
	s.state.Outbox = append(s.state.Outbox, cloneOutboxItem(item))
	s.mu.Unlock()
	return nil
}

// ListOutbox returns a snapshot copy of all pending encrypted outbox items.
func (s *WhisperStore) ListOutbox() []WhisperOutboxItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]WhisperOutboxItem, len(s.state.Outbox))
	for i := range s.state.Outbox {
		out[i] = cloneOutboxItem(s.state.Outbox[i])
	}
	return out
}

// UpdateOutboxItem updates an existing outbox item by ID.
func (s *WhisperStore) UpdateOutboxItem(item WhisperOutboxItem) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Outbox {
		if s.state.Outbox[i].ID == item.ID {
			s.state.Outbox[i] = cloneOutboxItem(item)
			return true
		}
	}
	return false
}

// RemoveOutboxItem removes a delivered outbox item by ID.
func (s *WhisperStore) RemoveOutboxItem(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Outbox {
		if s.state.Outbox[i].ID == id {
			s.state.Outbox = append(s.state.Outbox[:i], s.state.Outbox[i+1:]...)
			return true
		}
	}
	return false
}

// SetSyncCursor persists the latest sync cursor/timestamp for a given opaque sync mailbox ID.
func (s *WhisperStore) SetSyncCursor(mailboxID string, cursor int64) {
	if strings.TrimSpace(mailboxID) == "" {
		return
	}
	s.mu.Lock()
	if s.state.SyncCursors == nil {
		s.state.SyncCursors = make(map[string]int64)
	}
	if cursor > s.state.SyncCursors[mailboxID] {
		s.state.SyncCursors[mailboxID] = cursor
	}
	s.mu.Unlock()
}

// GetSyncCursor returns the latest persisted sync cursor for mailboxID.
func (s *WhisperStore) GetSyncCursor(mailboxID string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.SyncCursors[mailboxID]
}

// UpdateGroupCounters persists monotonic group message counters so restarts never trigger replay rejections.
func (s *WhisperStore) UpdateGroupCounters(groupID string, msgNum uint64, lastMsgNum map[string]uint64) {
	id := strings.TrimSpace(groupID)
	if id == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.state.Groups[id]
	if !ok {
		return
	}
	g.MsgNum = msgNum
	if len(lastMsgNum) > 0 {
		m := make(map[string]uint64, len(lastMsgNum))
		for k, v := range lastMsgNum {
			m[k] = v
		}
		g.LastMsgNum = m
	}
	s.state.Groups[id] = g
}

func cloneWhisperMessage(m WhisperMessageRecord) WhisperMessageRecord {
	if len(m.Reactions) > 0 {
		rc := make(map[string][]string, len(m.Reactions))
		for emoji, senders := range m.Reactions {
			rc[emoji] = append([]string(nil), senders...)
		}
		m.Reactions = rc
	}
	if m.Attachment != nil {
		att := *m.Attachment
		m.Attachment = &att
	}
	return m
}

func (s *WhisperStore) DisplayName() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.DisplayName
}

func (s *WhisperStore) SetDisplayName(name string) {
	s.mu.Lock()
	s.state.DisplayName = strings.TrimSpace(name)
	s.mu.Unlock()
}

func (s *WhisperStore) UpsertContact(c WhisperContact) error {
	id := strings.ToLower(strings.TrimSpace(c.IDHex))
	if id == "" {
		return errors.New("contact idHex is required")
	}
	c.IDHex = id
	if c.AddedAtUnix == 0 {
		c.AddedAtUnix = time.Now().UTC().Unix()
	}
	s.mu.Lock()
	s.state.Contacts[id] = cloneWhisperContact(c)
	s.mu.Unlock()
	return nil
}

func (s *WhisperStore) GetContact(idHex string) (WhisperContact, bool) {
	id := strings.ToLower(strings.TrimSpace(idHex))
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.state.Contacts[id]
	if !ok {
		return WhisperContact{}, false
	}
	return cloneWhisperContact(c), true
}

func (s *WhisperStore) ListContacts() []WhisperContact {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]WhisperContact, 0, len(s.state.Contacts))
	for _, c := range s.state.Contacts {
		out = append(out, cloneWhisperContact(c))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AddedAtUnix != out[j].AddedAtUnix {
			return out[i].AddedAtUnix < out[j].AddedAtUnix
		}
		return out[i].IDHex < out[j].IDHex
	})
	return out
}

func (s *WhisperStore) SetContactVerified(idHex string, verified bool) (WhisperContact, error) {
	id := strings.ToLower(strings.TrimSpace(idHex))
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.state.Contacts[id]
	if !ok {
		return WhisperContact{}, errors.New("contact not found")
	}
	c.Verified = verified
	s.state.Contacts[id] = c
	return cloneWhisperContact(c), nil
}

func (s *WhisperStore) DeleteContact(idHex string) {
	id := strings.ToLower(strings.TrimSpace(idHex))
	s.mu.Lock()
	delete(s.state.Contacts, id)
	s.mu.Unlock()
}

func (s *WhisperStore) AppendMessage(msg WhisperMessageRecord) error {
	peer := strings.ToLower(strings.TrimSpace(msg.PeerIDHex))
	if peer == "" {
		return errors.New("message peerIdHex is required")
	}
	if msg.Direction != "in" && msg.Direction != "out" {
		return fmt.Errorf("invalid message direction %q", msg.Direction)
	}
	if msg.ID == "" {
		var idBuf [16]byte
		if _, err := io.ReadFull(rand.Reader, idBuf[:]); err != nil {
			return err
		}
		msg.ID = fmt.Sprintf("%x", idBuf[:])
	}
	if msg.TimestampUnix == 0 {
		msg.TimestampUnix = time.Now().UTC().Unix()
	}
	msg.PeerIDHex = peer

	s.mu.Lock()
	thread := s.state.Messages[peer]
	for _, existing := range thread {
		if existing.ID == msg.ID {
			s.mu.Unlock()
			return nil
		}
	}
	s.state.Messages[peer] = append(thread, cloneWhisperMessage(msg))
	s.mu.Unlock()
	return nil
}

// Messages returns a copy of all non-expired messages for peerIDHex and reports how many expired records were pruned.
func (s *WhisperStore) Messages(peerIDHex string, now time.Time) ([]WhisperMessageRecord, int) {
	peer := strings.ToLower(strings.TrimSpace(peerIDHex))
	nowUnix := now.UTC().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()

	pruned := s.pruneExpiredLocked(nowUnix)
	thread := s.state.Messages[peer]
	if len(thread) == 0 {
		return []WhisperMessageRecord{}, pruned
	}
	out := make([]WhisperMessageRecord, len(thread))
	for i := range thread {
		out[i] = cloneWhisperMessage(thread[i])
	}
	return out, pruned
}

// GetMessage returns a single message by thread key (peer or group ID) and message ID.
func (s *WhisperStore) GetMessage(peerOrGroupID, msgID string) (WhisperMessageRecord, bool) {
	peer := strings.ToLower(strings.TrimSpace(peerOrGroupID))
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.state.Messages[peer] {
		if m.ID == msgID {
			return cloneWhisperMessage(m), true
		}
	}
	return WhisperMessageRecord{}, false
}

// EditMessage updates a message's body and edited timestamp.
func (s *WhisperStore) EditMessage(peerOrGroupID, msgID, newBody string, editedAt int64) (WhisperMessageRecord, bool) {
	peer := strings.ToLower(strings.TrimSpace(peerOrGroupID))
	if editedAt == 0 {
		editedAt = time.Now().UTC().Unix()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	thread := s.state.Messages[peer]
	for i := range thread {
		if thread[i].ID == msgID {
			if thread[i].Deleted {
				return WhisperMessageRecord{}, false
			}
			thread[i].Body = newBody
			thread[i].EditedAt = editedAt
			return cloneWhisperMessage(thread[i]), true
		}
	}
	return WhisperMessageRecord{}, false
}

// DeleteMessage tombstones a message for everyone, scrubbing its body and attachment reference.
func (s *WhisperStore) DeleteMessage(peerOrGroupID, msgID string) (WhisperMessageRecord, bool) {
	peer := strings.ToLower(strings.TrimSpace(peerOrGroupID))
	s.mu.Lock()
	defer s.mu.Unlock()
	thread := s.state.Messages[peer]
	for i := range thread {
		if thread[i].ID == msgID {
			thread[i].Deleted = true
			thread[i].Body = ""
			thread[i].Attachment = nil
			thread[i].AttachmentName = ""
			thread[i].AttachmentRootHex = ""
			return cloneWhisperMessage(thread[i]), true
		}
	}
	return WhisperMessageRecord{}, false
}

// ToggleReaction adds or removes senderID under emoji on a message.
func (s *WhisperStore) ToggleReaction(peerOrGroupID, msgID, emoji, senderID string) (WhisperMessageRecord, bool) {
	peer := strings.ToLower(strings.TrimSpace(peerOrGroupID))
	emoji = strings.TrimSpace(emoji)
	sender := strings.ToLower(strings.TrimSpace(senderID))
	if emoji == "" || sender == "" {
		return WhisperMessageRecord{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	thread := s.state.Messages[peer]
	for i := range thread {
		if thread[i].ID == msgID {
			if thread[i].Reactions == nil {
				thread[i].Reactions = make(map[string][]string)
			}
			list := thread[i].Reactions[emoji]
			found := -1
			for idx, id := range list {
				if id == sender {
					found = idx
					break
				}
			}
			if found >= 0 {
				list = append(list[:found], list[found+1:]...)
				if len(list) == 0 {
					delete(thread[i].Reactions, emoji)
				} else {
					thread[i].Reactions[emoji] = list
				}
			} else {
				thread[i].Reactions[emoji] = append(list, sender)
			}
			return cloneWhisperMessage(thread[i]), true
		}
	}
	return WhisperMessageRecord{}, false
}

// SetDeliveryState updates the delivery/read state ("sending", "sent", "delivered", "read") of a message.
func (s *WhisperStore) SetDeliveryState(peerOrGroupID, msgID, state string) (WhisperMessageRecord, bool) {
	peer := strings.ToLower(strings.TrimSpace(peerOrGroupID))
	s.mu.Lock()
	defer s.mu.Unlock()
	thread := s.state.Messages[peer]
	for i := range thread {
		if thread[i].ID == msgID {
			// Do not downgrade "read" back to "delivered" or "sent".
			if thread[i].DeliveryState == "read" && state != "read" {
				return cloneWhisperMessage(thread[i]), true
			}
			thread[i].DeliveryState = state
			return cloneWhisperMessage(thread[i]), true
		}
	}
	return WhisperMessageRecord{}, false
}

// MarkThreadRead marks all outgoing or incoming messages in a thread up to msgID (or all if msgID is empty) as read.
func (s *WhisperStore) MarkThreadRead(peerOrGroupID, msgID string) int {
	peer := strings.ToLower(strings.TrimSpace(peerOrGroupID))
	s.mu.Lock()
	defer s.mu.Unlock()
	thread := s.state.Messages[peer]
	updated := 0
	for i := range thread {
		if msgID != "" && thread[i].ID == msgID {
			if thread[i].DeliveryState != "read" {
				thread[i].DeliveryState = "read"
				updated++
			}
			return updated
		}
		if msgID == "" && thread[i].DeliveryState != "read" {
			thread[i].DeliveryState = "read"
			updated++
		}
	}
	return updated
}

// SearchMessages performs case-insensitive local full-text search across all non-deleted, non-expired threads.
func (s *WhisperStore) SearchMessages(query string) []WhisperMessageRecord {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return []WhisperMessageRecord{}
	}
	nowUnix := time.Now().UTC().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()

	var matches []WhisperMessageRecord
	for _, thread := range s.state.Messages {
		for _, m := range thread {
			if m.Deleted || (m.ExpiresAtUnix > 0 && nowUnix >= m.ExpiresAtUnix) {
				continue
			}
			if strings.Contains(strings.ToLower(m.Body), q) ||
				strings.Contains(strings.ToLower(m.AttachmentName), q) ||
				(m.Attachment != nil && strings.Contains(strings.ToLower(m.Attachment.Name), q)) {
				matches = append(matches, cloneWhisperMessage(m))
			}
		}
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].TimestampUnix != matches[j].TimestampUnix {
			return matches[i].TimestampUnix > matches[j].TimestampUnix
		}
		return matches[i].ID < matches[j].ID
	})
	return matches
}

// SaveSyncState stores serialized WhisperSyncEngine state inside the encrypted WhisperStore.
func (s *WhisperStore) SaveSyncState(data []byte) {
	s.mu.Lock()
	s.state.SyncState = append([]byte(nil), data...)
	s.mu.Unlock()
}

// LoadSyncState returns a copy of the stored WhisperSyncEngine state bytes.
func (s *WhisperStore) LoadSyncState() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.state.SyncState) == 0 {
		return nil
	}
	return append([]byte(nil), s.state.SyncState...)
}

// PutMedia stores an encrypted attachment payload indexed by FileID inside the WhisperStore.
func (s *WhisperStore) PutMedia(att WhisperAttachment) {
	if strings.TrimSpace(att.FileID) == "" {
		return
	}
	s.mu.Lock()
	if s.state.Media == nil {
		s.state.Media = make(map[string]WhisperAttachment)
	}
	s.state.Media[att.FileID] = att
	s.mu.Unlock()
}

// GetMedia retrieves a stored attachment by FileID.
func (s *WhisperStore) GetMedia(fileID string) (WhisperAttachment, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	att, ok := s.state.Media[fileID]
	return att, ok
}

// ExportSnapshotJSON exports contacts, messages, and groups for a multi-device WhisperSyncSnapshot.
func (s *WhisperStore) ExportSnapshotJSON() (contactsJSON, messagesJSON, groupsJSON json.RawMessage, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	contactsJSON, err = json.Marshal(s.state.Contacts)
	if err != nil {
		return nil, nil, nil, err
	}
	messagesJSON, err = json.Marshal(s.state.Messages)
	if err != nil {
		return nil, nil, nil, err
	}
	groupsJSON, err = json.Marshal(s.state.Groups)
	if err != nil {
		return nil, nil, nil, err
	}
	return contactsJSON, messagesJSON, groupsJSON, nil
}

// ImportSnapshotJSON merges contacts, messages, and groups from a redeemed WhisperSyncSnapshot.
func (s *WhisperStore) ImportSnapshotJSON(contactsJSON, messagesJSON, groupsJSON json.RawMessage) (int, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	contactsAdded := 0
	if len(contactsJSON) > 0 {
		var contacts map[string]WhisperContact
		if err := json.Unmarshal(contactsJSON, &contacts); err != nil {
			return 0, 0, fmt.Errorf("import snapshot contacts: %w", err)
		}
		for k, c := range contacts {
			id := strings.ToLower(strings.TrimSpace(k))
			if id == "" {
				id = strings.ToLower(strings.TrimSpace(c.IDHex))
			}
			if id == "" {
				continue
			}
			c.IDHex = id
			s.state.Contacts[id] = cloneWhisperContact(c)
			contactsAdded++
		}
	}

	if len(messagesJSON) > 0 {
		var messages map[string][]WhisperMessageRecord
		if err := json.Unmarshal(messagesJSON, &messages); err != nil {
			return contactsAdded, 0, fmt.Errorf("import snapshot messages: %w", err)
		}
		for threadKey, thread := range messages {
			key := strings.ToLower(strings.TrimSpace(threadKey))
			if key == "" {
				continue
			}
			existing := s.state.Messages[key]
			seen := make(map[string]struct{}, len(existing))
			for _, m := range existing {
				seen[m.ID] = struct{}{}
			}
			for _, m := range thread {
				if _, dup := seen[m.ID]; dup {
					continue
				}
				seen[m.ID] = struct{}{}
				existing = append(existing, cloneWhisperMessage(m))
			}
			s.state.Messages[key] = existing
		}
	}

	groupsAdded := 0
	if len(groupsJSON) > 0 {
		var groups map[string]WhisperGroupRecord
		if err := json.Unmarshal(groupsJSON, &groups); err != nil {
			return contactsAdded, 0, fmt.Errorf("import snapshot groups: %w", err)
		}
		for k, g := range groups {
			id := strings.TrimSpace(k)
			if id == "" {
				id = strings.TrimSpace(g.GroupID)
			}
			if id == "" {
				continue
			}
			g.GroupID = id
			s.state.Groups[id] = cloneWhisperGroup(g)
			groupsAdded++
		}
	}

	return contactsAdded, groupsAdded, nil
}

// PruneExpired purges all disappearing messages whose ExpiresAtUnix is > 0 and <= now.Unix().
// Returns the number of deleted messages.
func (s *WhisperStore) PruneExpired(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pruneExpiredLocked(now.UTC().Unix())
}

func (s *WhisperStore) pruneExpiredLocked(nowUnix int64) int {
	total := 0
	for peer, thread := range s.state.Messages {
		if len(thread) == 0 {
			delete(s.state.Messages, peer)
			continue
		}
		kept := thread[:0]
		for _, m := range thread {
			if m.ExpiresAtUnix > 0 && nowUnix >= m.ExpiresAtUnix {
				total++
				continue
			}
			kept = append(kept, m)
		}
		if len(kept) == 0 {
			delete(s.state.Messages, peer)
		} else {
			// Clear trailing slots so dropped plaintext strings can be GC'd promptly.
			for i := len(kept); i < len(thread); i++ {
				thread[i] = WhisperMessageRecord{}
			}
			s.state.Messages[peer] = kept
		}
	}
	return total
}

func (s *WhisperStore) UpsertGroup(g WhisperGroupRecord) error {
	id := strings.TrimSpace(g.GroupID)
	if id == "" {
		return errors.New("groupId is required")
	}
	g.GroupID = id
	if g.CreatedAt == 0 {
		g.CreatedAt = time.Now().UTC().Unix()
	}
	s.mu.Lock()
	s.state.Groups[id] = cloneWhisperGroup(g)
	s.mu.Unlock()
	return nil
}

func (s *WhisperStore) GetGroup(groupID string) (WhisperGroupRecord, bool) {
	id := strings.TrimSpace(groupID)
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.state.Groups[id]
	if !ok {
		return WhisperGroupRecord{}, false
	}
	return cloneWhisperGroup(g), true
}

func (s *WhisperStore) ListGroups() []WhisperGroupRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]WhisperGroupRecord, 0, len(s.state.Groups))
	for _, g := range s.state.Groups {
		out = append(out, cloneWhisperGroup(g))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GroupID < out[j].GroupID })
	return out
}

func (s *WhisperStore) HasSeenDeadDropID(id string) bool {
	if id == "" {
		return false
	}
	s.mu.Lock()
	_, ok := s.state.SeenDeadDropIDs[id]
	s.mu.Unlock()
	return ok
}

func (s *WhisperStore) MarkDeadDropIDSeen(id string, now time.Time) {
	if id == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.SeenDeadDropIDs == nil {
		s.state.SeenDeadDropIDs = make(map[string]int64)
	}
	s.state.SeenDeadDropIDs[id] = now.UTC().Unix()
	if len(s.state.SeenDeadDropIDs) <= maxWhisperSeenDeadDropIDs {
		return
	}
	type entry struct {
		id string
		ts int64
	}
	entries := make([]entry, 0, len(s.state.SeenDeadDropIDs))
	for k, v := range s.state.SeenDeadDropIDs {
		entries = append(entries, entry{id: k, ts: v})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ts < entries[j].ts })
	excess := len(entries) - maxWhisperSeenDeadDropIDs
	for i := 0; i < excess; i++ {
		delete(s.state.SeenDeadDropIDs, entries[i].id)
	}
}
