package qveil

import (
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
	"strings"
	"sync"
	"time"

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

// WhisperContact represents a stored peer identity, verified PreKeyBundle, and human-verifiable safety number.
type WhisperContact struct {
	IDHex        string              `json:"idHex"`
	DisplayName  string              `json:"displayName"`
	Bundle       WhisperPreKeyBundle `json:"bundle"`
	SafetyNumber string              `json:"safetyNumber"`
	Verified     bool                `json:"verified"`
	AddedAtUnix  int64               `json:"addedAtUnix"`
}

// WhisperMessageRecord is a decrypted local chat message stored inside the encrypted WhisperStore.
type WhisperMessageRecord struct {
	ID                string `json:"id"`
	PeerIDHex         string `json:"peerIdHex"`
	Direction         string `json:"direction"` // "in" | "out"
	Body              string `json:"body"`
	AttachmentRootHex string `json:"attachmentRootHex,omitempty"`
	AttachmentName    string `json:"attachmentName,omitempty"`
	Epoch             uint64 `json:"epoch"`
	MsgNum            uint64 `json:"msgNum"`
	TimestampUnix     int64  `json:"timestampUnix"`
	ExpiresAtUnix     int64  `json:"expiresAtUnix,omitempty"` // 0 means persistent; >0 auto-pruned at/after Unix timestamp
}

// WhisperGroupRecord stores local metadata for a Whisper post-quantum group channel.
type WhisperGroupRecord struct {
	GroupID string   `json:"groupId"`
	Name    string   `json:"name"`
	Members []string `json:"members"`
}

type whisperStoreDiskState struct {
	Version         string                            `json:"version"`
	DisplayName     string                            `json:"displayName,omitempty"`
	Contacts        map[string]WhisperContact         `json:"contacts"`
	Messages        map[string][]WhisperMessageRecord `json:"messages"`
	Groups          map[string]WhisperGroupRecord     `json:"groups"`
	SeenDeadDropIDs map[string]int64                  `json:"seenDeadDropIds,omitempty"`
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
		Contacts:        make(map[string]WhisperContact),
		Messages:        make(map[string][]WhisperMessageRecord),
		Groups:          make(map[string]WhisperGroupRecord),
		SeenDeadDropIDs: make(map[string]int64),
	}
}

func normalizeWhisperStoreState(st *whisperStoreDiskState) {
	if st.Version == "" {
		st.Version = whisperStoreVersion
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
	return g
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
	s.state.Messages[peer] = append(thread, msg)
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
	copy(out, thread)
	return out, pruned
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
	s.mu.Lock()
	s.state.Groups[id] = cloneWhisperGroup(g)
	s.mu.Unlock()
	return nil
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
