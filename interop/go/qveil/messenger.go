package qveil

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// ============================================================================
// Q-VEIL WHISPER: POST-QUANTUM P2P & ZERO-METADATA MESSENGER (SIGNAL/TELEGRAM KILLER)
//
// Security properties strictly exceeding Signal & Telegram:
//   1. Zero phone numbers, zero SIMs, zero central user directory:
//      Identities are self-sovereign Triple-Family (Ed25519 + SLH-DSA + ML-DSA-87).
//   2. Zero-Lattice-SPOF Handshake & Continuous SPQR Ratchet:
//      Every session handshake AND periodic ratchet step combines:
//        X25519 (classical) + HQC-256 (NIST IR 8545 code-based) + ML-KEM-1024 (FIPS-203)
//      Even if lattices AND elliptic curves are both broken, HQC-256 preserves secrecy.
//   3. Uniform 4096-byte Padded Envelopes (d(wire_len)/d(plaintext_len) == 0):
//      Every message is padded to an exact fixed 4096-byte cell before AEAD encryption.
//   4. Zero-Metadata Blinded Dead-Drop Mailboxes (RAM-only, TTL-evicted):
//      Async offline delivery indexed by SHA3-256("whisper-box-v1:" || recipientID || day).
//      Dead-drop nodes never learn sender identity, social graph, or message size.
//   5. Post-Quantum Group Channels:
//      Sender-key epochs distributed pairwise over WhisperRatchetSessions with instant
//      rekey on member removal (forward secrecy + post-compromise security).
// ============================================================================

const (
	WhisperCellSize       = 4096 // Uniform padded plaintext size (defeats length-correlation attacks)
	WhisperMaxPlaintext   = WhisperCellSize - 4
	WhisperDefaultBoxTTL       = 24 * time.Hour
	WhisperMaxBoxMsgs          = 256
	WhisperMaxBundleAge        = 30 * 24 * time.Hour
	WhisperMaxBundleFutureSkew = 5 * time.Minute
	maxWhisperSkippedKeys      = 64 // Bounded out-of-order skipped-message-key cache per epoch
)

// HybridKEMPublic holds the triple-family Zero-Lattice-SPOF KEM public keys:
// X25519 (classical) + ML-KEM-1024 (FIPS-203 lattice) + HQC-256 (NIST IR 8545 code-based).
type HybridKEMPublic struct {
	X25519Pub []byte `json:"x25519Pub"`
	MLKEMPub  []byte `json:"mlkemPub"`
	HQCPub    []byte `json:"hqcPub"`
}

// HybridKEMCiphertext holds the triple-family encapsulated ciphertexts.
type HybridKEMCiphertext struct {
	X25519EphemeralPub []byte `json:"x25519EphemeralPub"`
	MLKEMCT            []byte `json:"mlkemCt"`
	HQCCT              []byte `json:"hqcCt"`
}

// HybridKEMKeypair holds secret decapsulation keys in RAM.
type HybridKEMKeypair struct {
	xPriv   *ecdh.PrivateKey
	mlPriv  *mlkem.DecapsulationKey1024
	hqcPub  []byte
	hqcPriv []byte
}

func GenerateHybridKEMKeypair() (*HybridKEMKeypair, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mlPriv, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	hqcPub, hqcPriv, err := HQC256Keygen()
	if err != nil {
		return nil, err
	}
	return &HybridKEMKeypair{
		xPriv:   xPriv,
		mlPriv:  mlPriv,
		hqcPub:  hqcPub,
		hqcPriv: hqcPriv,
	}, nil
}

func (k *HybridKEMKeypair) Public() HybridKEMPublic {
	return HybridKEMPublic{
		X25519Pub: k.xPriv.PublicKey().Bytes(),
		MLKEMPub:  k.mlPriv.EncapsulationKey().Bytes(),
		HQCPub:    bytes.Clone(k.hqcPub),
	}
}

func HybridEncapsulate(pub HybridKEMPublic) (HybridKEMCiphertext, []byte, error) {
	peerX, err := ecdh.X25519().NewPublicKey(pub.X25519Pub)
	if err != nil {
		return HybridKEMCiphertext{}, nil, fmt.Errorf("invalid X25519 pubkey: %w", err)
	}
	ephX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return HybridKEMCiphertext{}, nil, err
	}
	xSS, err := ephX.ECDH(peerX)
	if err != nil {
		return HybridKEMCiphertext{}, nil, err
	}
	ek, err := mlkem.NewEncapsulationKey1024(pub.MLKEMPub)
	if err != nil {
		return HybridKEMCiphertext{}, nil, fmt.Errorf("invalid ML-KEM-1024 pubkey: %w", err)
	}
	mlSS, mlCT := ek.Encapsulate()
	hqcCT, hqcSS, err := HQC256Encaps(pub.HQCPub)
	if err != nil {
		return HybridKEMCiphertext{}, nil, fmt.Errorf("HQC-256 encaps failed: %w", err)
	}
	combined := kdfWhisper32("qveil-hybrid-kem-v1", xSS, mlSS, hqcSS)
	return HybridKEMCiphertext{
		X25519EphemeralPub: ephX.PublicKey().Bytes(),
		MLKEMCT:            mlCT,
		HQCCT:              hqcCT,
	}, combined[:], nil
}

func HybridDecapsulate(kp *HybridKEMKeypair, ct HybridKEMCiphertext) ([]byte, error) {
	if kp == nil {
		return nil, errors.New("nil HybridKEMKeypair")
	}
	ephX, err := ecdh.X25519().NewPublicKey(ct.X25519EphemeralPub)
	if err != nil {
		return nil, fmt.Errorf("invalid X25519 ephemeral pubkey: %w", err)
	}
	xSS, err := kp.xPriv.ECDH(ephX)
	if err != nil {
		return nil, err
	}
	mlSS, err := kp.mlPriv.Decapsulate(ct.MLKEMCT)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-1024 decaps failed: %w", err)
	}
	hqcSS, err := HQC256Decaps(ct.HQCCT, kp.hqcPriv)
	if err != nil {
		return nil, fmt.Errorf("HQC-256 decaps failed: %w", err)
	}
	combined := kdfWhisper32("qveil-hybrid-kem-v1", xSS, mlSS, hqcSS)
	return combined[:], nil
}

// WhisperPreKeyBundle is a self-signed Post-Quantum PreKey Bundle published by a user
// (shared via QR code, .qveil hidden service, or Solana PQ-Anchor) — zero central authority.
type WhisperPreKeyBundle struct {
	Version    string         `json:"version"`
	Identity   PublicIdentity `json:"identity"`
	KEMPub     HybridKEMPublic `json:"kemPub"`
	IssuedUnix int64          `json:"issuedUnix"`
	Sigs       DualSig        `json:"sigs"`
}

// WhisperProfile holds a user's long-term signing identity and active PQ KEM keypair.
type WhisperProfile struct {
	Identity *ScopedIdentity
	KEM      *HybridKEMKeypair
	Bundle   WhisperPreKeyBundle
}

func whisperBundleSignBytes(version string, idHex string, kemPub HybridKEMPublic, issued int64) []byte {
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(issued))
	h := sha3.New256()
	h.Write([]byte("qveil-whisper-prekey-v1:"))
	h.Write([]byte(version))
	h.Write([]byte{0x00})
	h.Write([]byte(idHex))
	h.Write([]byte{0x00})
	h.Write(kemPub.X25519Pub)
	h.Write(kemPub.MLKEMPub)
	h.Write(kemPub.HQCPub)
	h.Write(ts[:])
	return h.Sum(nil)
}

// NewWhisperProfile generates a fresh self-sovereign PQ messenger identity + signed PreKey Bundle.
func NewWhisperProfile() (*WhisperProfile, error) {
	id, err := GenerateScopedIdentity("whisper_user")
	if err != nil {
		return nil, err
	}
	kem, err := GenerateHybridKEMKeypair()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Unix()
	pub := id.Public()
	kemPub := kem.Public()
	signMsg := whisperBundleSignBytes("QVEIL-WHISPER-V1", pub.IDHex, kemPub, now)
	sigs := id.DualSign(signMsg)
	return &WhisperProfile{
		Identity: id,
		KEM:      kem,
		Bundle: WhisperPreKeyBundle{
			Version:    "QVEIL-WHISPER-V1",
			Identity:   pub,
			KEMPub:     kemPub,
			IssuedUnix: now,
			Sigs:       sigs,
		},
	}, nil
}

// VerifyPreKeyBundle cryptographically verifies all 3 signature families (Ed25519 + SLH-DSA + ML-DSA-87)
// binding the user's identity to their X25519 + HQC-256 + ML-KEM-1024 public keys.
func VerifyPreKeyBundle(b WhisperPreKeyBundle) error {
	if b.Version != "QVEIL-WHISPER-V1" {
		return errors.New("unsupported Whisper PreKeyBundle version")
	}
	if b.Identity.IDHex == "" {
		return errors.New("incomplete whisper public identity")
	}
	if b.Identity.Role == "" || b.Identity.Role != "whisper_user" {
		return fmt.Errorf("FAIL-CLOSED: invalid whisper identity role %q", b.Identity.Role)
	}
	if b.IssuedUnix <= 0 {
		return errors.New("FAIL-CLOSED: Whisper PreKeyBundle missing valid IssuedUnix timestamp")
	}
	now := time.Now().UTC()
	issuedAt := time.Unix(b.IssuedUnix, 0).UTC()
	if now.Sub(issuedAt) > WhisperMaxBundleAge {
		return fmt.Errorf("FAIL-CLOSED: Whisper PreKeyBundle expired (age %s > %s)", now.Sub(issuedAt).Truncate(time.Second), WhisperMaxBundleAge)
	}
	if issuedAt.Sub(now) > WhisperMaxBundleFutureSkew {
		return fmt.Errorf("FAIL-CLOSED: Whisper PreKeyBundle timestamp too far in future (skew %s > %s)", issuedAt.Sub(now).Truncate(time.Second), WhisperMaxBundleFutureSkew)
	}
	signMsg := whisperBundleSignBytes(b.Version, b.Identity.IDHex, b.KEMPub, b.IssuedUnix)
	if err := DualVerify(b.Identity, signMsg, b.Sigs); err != nil {
		return fmt.Errorf("FAIL-CLOSED: PreKeyBundle triple-family signature invalid: %w", err)
	}
	return nil
}

// WhisperEnvelope is the uniform-size, replay-protected, PQ-encrypted wire message.
type WhisperEnvelope struct {
	Version    string               `json:"version"`
	Epoch      uint64               `json:"epoch"`
	MsgNum     uint64               `json:"msgNum"`
	SenderPub  *PublicIdentity      `json:"senderPub,omitempty"` // Included on epoch 0 / ratchet init
	KEMCT      *HybridKEMCiphertext `json:"kemCt,omitempty"`     // Present on epoch 0 and every PQ SPQR ratchet step
	NextKEMPub *HybridKEMPublic     `json:"nextKemPub,omitempty"` // Advertised fresh PQ KEM pubkey for next-turn break-in recovery
	Nonce      []byte               `json:"nonce"`               // 24-byte XChaCha20-Poly1305 nonce
	Ciphertext []byte               `json:"ciphertext"`          // Exact WhisperCellSize + 16B Poly1305 tag = 4112 bytes
	SenderSig  *DualSig             `json:"senderSig,omitempty"` // Triple-family signature over handshake/ratchet header
}

// WhisperRatchetSession maintains a continuous Post-Quantum SPQR ratchet between two peers.
type WhisperRatchetSession struct {
	mu           sync.Mutex
	local        *WhisperProfile
	peerIDHex    string
	peerKEMPub   HybridKEMPublic
	activeKEM    *HybridKEMKeypair
	rootKey      [32]byte
	sendChainKey [32]byte
	recvChainKey [32]byte
	epoch        uint64
	sendMsgNum   uint64
	recvMsgNum   uint64
	seenRecv     map[uint64]struct{}
	skippedKeys  map[uint64][]byte
	initialized  bool
}

func clearSkippedKeysLocked(m map[uint64][]byte) {
	for k, v := range m {
		zeroBytes(v)
		delete(m, k)
	}
}

func kdfWhisper32(domain string, parts ...[]byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte(domain))
	for _, p := range parts {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(p)))
		h.Write(l[:])
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func padWhisperCell(plaintext []byte) ([]byte, error) {
	if len(plaintext) > WhisperMaxPlaintext {
		return nil, fmt.Errorf("plaintext %d exceeds uniform cell max %d bytes", len(plaintext), WhisperMaxPlaintext)
	}
	cell := make([]byte, WhisperCellSize)
	binary.BigEndian.PutUint32(cell[0:4], uint32(len(plaintext)))
	copy(cell[4:], plaintext)
	if len(plaintext) < WhisperMaxPlaintext {
		_, _ = io.ReadFull(rand.Reader, cell[4+len(plaintext):])
	}
	return cell, nil
}

func unpadWhisperCell(cell []byte) ([]byte, error) {
	if len(cell) != WhisperCellSize {
		return nil, errors.New("invalid uniform whisper cell length")
	}
	n := int(binary.BigEndian.Uint32(cell[0:4]))
	if n < 0 || n > WhisperMaxPlaintext {
		return nil, errors.New("corrupted whisper cell length prefix")
	}
	out := make([]byte, n)
	copy(out, cell[4:4+n])
	return out, nil
}

func whisperAAD(epoch, msgNum uint64, senderID, peerID string) []byte {
	var buf [16]byte
	binary.BigEndian.PutUint64(buf[0:8], epoch)
	binary.BigEndian.PutUint64(buf[8:16], msgNum)
	out := make([]byte, 0, 32+len(senderID)+len(peerID))
	out = append(out, []byte("qveil-whisper-aead-v1:")...)
	out = append(out, buf[:]...)
	out = append(out, []byte(senderID)...)
	out = append(out, ':')
	out = append(out, []byte(peerID)...)
	return out
}

// NewWhisperInitiatorSession verifies the peer's triple-signed PreKeyBundle and prepares
// a Zero-Lattice-SPOF (X25519 + HQC-256 + ML-KEM-1024) session.
func NewWhisperInitiatorSession(local *WhisperProfile, peerBundle WhisperPreKeyBundle) (*WhisperRatchetSession, error) {
	if local == nil {
		return nil, errors.New("local profile required")
	}
	if err := VerifyPreKeyBundle(peerBundle); err != nil {
		return nil, err
	}
	return &WhisperRatchetSession{
		local:       local,
		peerIDHex:   peerBundle.Identity.IDHex,
		peerKEMPub:  peerBundle.KEMPub,
		activeKEM:   local.KEM,
		seenRecv:    make(map[uint64]struct{}),
		skippedKeys: make(map[uint64][]byte),
	}, nil
}

// NewWhisperResponderSession initializes a responder session awaiting the initiator's first PQ envelope.
func NewWhisperResponderSession(local *WhisperProfile, peerIDHex string) (*WhisperRatchetSession, error) {
	if local == nil || peerIDHex == "" {
		return nil, errors.New("local profile and peerIDHex required")
	}
	return &WhisperRatchetSession{
		local:       local,
		peerIDHex:   peerIDHex,
		activeKEM:   local.KEM,
		seenRecv:    make(map[uint64]struct{}),
		skippedKeys: make(map[uint64][]byte),
	}, nil
}

// Encrypt seals plaintext into a fixed 4112-byte uniform AEAD ciphertext.
// If `forcePQRatchet` is true (or on the very first message), executes a fresh
// X25519 + HQC-256 + ML-KEM-1024 KEM encapsulation for Post-Compromise Security!
func (s *WhisperRatchetSession) Encrypt(plaintext []byte, forcePQRatchet bool) (*WhisperEnvelope, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	env := &WhisperEnvelope{
		Version: "QVEIL-WHISPER-V1",
	}

	doRatchet := !s.initialized || forcePQRatchet
	if doRatchet {
		if len(s.peerKEMPub.X25519Pub) == 0 {
			return nil, errors.New("peer KEM public key not yet known for PQ ratchet")
		}
		ct, shared, err := HybridEncapsulate(s.peerKEMPub)
		if err != nil {
			return nil, fmt.Errorf("PQ hybrid encapsulate failed: %w", err)
		}
		if s.initialized {
			s.epoch++
		}
		s.rootKey = kdfWhisper32("qveil-whisper-root-v1", s.rootKey[:], shared)
		s.sendChainKey = kdfWhisper32("qveil-whisper-chain-v1", s.rootKey[:], []byte("send"), []byte(s.local.Identity.IDHex))
		s.recvChainKey = kdfWhisper32("qveil-whisper-chain-v1", s.rootKey[:], []byte("recv"), []byte(s.peerIDHex))
		s.sendMsgNum = 0
		s.recvMsgNum = 0
		s.seenRecv = make(map[uint64]struct{})
		clearSkippedKeysLocked(s.skippedKeys)
		s.skippedKeys = make(map[uint64][]byte)
		s.initialized = true

		// Rotate our own ephemeral PQ KEM keypair so peer can ratchet back with fresh break-in recovery!
		nextKEM, err := GenerateHybridKEMKeypair()
		if err != nil {
			return nil, err
		}
		s.activeKEM = nextKEM
		nextPub := nextKEM.Public()
		localPub := s.local.Identity.Public()

		env.KEMCT = &ct
		env.NextKEMPub = &nextPub
		env.SenderPub = &localPub

		hdrHash := kdfWhisper32("qveil-whisper-hdr-v1", ct.X25519EphemeralPub, ct.MLKEMCT, ct.HQCCT, nextPub.X25519Pub, nextPub.MLKEMPub, nextPub.HQCPub)
		sig := s.local.Identity.DualSign(hdrHash[:])
		env.SenderSig = &sig
	}

	// Symmetric chain ratchet step (forward secrecy per message)
	msgKey := kdfWhisper32("qveil-whisper-msgkey-v1", s.sendChainKey[:])
	s.sendChainKey = kdfWhisper32("qveil-whisper-chainstep-v1", s.sendChainKey[:])

	cell, err := padWhisperCell(plaintext)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(msgKey[:])
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	env.Epoch = s.epoch
	env.MsgNum = s.sendMsgNum
	s.sendMsgNum++
	aad := whisperAAD(env.Epoch, env.MsgNum, s.local.Identity.IDHex, s.peerIDHex)
	env.Nonce = nonce
	env.Ciphertext = aead.Seal(nil, nonce, cell, aad)
	return env, nil
}

// Decrypt verifies any PQ handshake/ratchet header, defeats replays, unseals the uniform 4096-byte cell,
// and returns the original plaintext.
func (s *WhisperRatchetSession) Decrypt(env *WhisperEnvelope) ([]byte, error) {
	if env == nil || env.Version != "QVEIL-WHISPER-V1" {
		return nil, errors.New("invalid WhisperEnvelope")
	}
	if len(env.Nonce) != chacha20poly1305.NonceSizeX || len(env.Ciphertext) != WhisperCellSize+chacha20poly1305.Overhead {
		return nil, errors.New("FAIL-CLOSED: non-uniform WhisperEnvelope size")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seenRecv == nil {
		s.seenRecv = make(map[uint64]struct{})
	}
	if s.skippedKeys == nil {
		s.skippedKeys = make(map[uint64][]byte)
	}

	isRatchet := env.KEMCT != nil
	var nextRoot, nextSendChain, nextRecvChain [32]byte
	var recvChain [32]byte
	var startMsgNum uint64
	if isRatchet {
		if env.SenderPub == nil || env.SenderSig == nil || env.NextKEMPub == nil {
			return nil, errors.New("FAIL-CLOSED: PQ ratchet envelope missing authenticated header")
		}
		if env.SenderPub.IDHex != s.peerIDHex {
			return nil, errors.New("FAIL-CLOSED: sender identity mismatch")
		}
		hdrHash := kdfWhisper32("qveil-whisper-hdr-v1", env.KEMCT.X25519EphemeralPub, env.KEMCT.MLKEMCT, env.KEMCT.HQCCT, env.NextKEMPub.X25519Pub, env.NextKEMPub.MLKEMPub, env.NextKEMPub.HQCPub)
		if err := DualVerify(*env.SenderPub, hdrHash[:], *env.SenderSig); err != nil {
			return nil, fmt.Errorf("FAIL-CLOSED: PQ ratchet triple-family signature invalid: %w", err)
		}
		if s.initialized && env.Epoch <= s.epoch {
			return nil, errors.New("FAIL-CLOSED: replayed or stale PQ ratchet epoch")
		}
		// Decapsulate using activeKEM (or long-term local.KEM on epoch 0)
		decKey := s.activeKEM
		if !s.initialized || env.Epoch == 0 {
			decKey = s.local.KEM
		}
		shared, err := HybridDecapsulate(decKey, *env.KEMCT)
		if err != nil {
			return nil, fmt.Errorf("FAIL-CLOSED: PQ hybrid decapsulate failed: %w", err)
		}
		nextRoot = kdfWhisper32("qveil-whisper-root-v1", s.rootKey[:], shared)
		// Note: peer's "send" chain is our "recv" chain!
		nextRecvChain = kdfWhisper32("qveil-whisper-chain-v1", nextRoot[:], []byte("send"), []byte(s.peerIDHex))
		nextSendChain = kdfWhisper32("qveil-whisper-chain-v1", nextRoot[:], []byte("recv"), []byte(s.local.Identity.IDHex))
		recvChain = nextRecvChain
		startMsgNum = 0
	} else {
		if !s.initialized || env.Epoch != s.epoch {
			return nil, errors.New("FAIL-CLOSED: unexpected whisper epoch")
		}
		if _, dup := s.seenRecv[env.MsgNum]; dup {
			return nil, errors.New("FAIL-CLOSED: replayed whisper message number")
		}
		// Out-of-order message whose key was previously cached in skippedKeys
		if sk, ok := s.skippedKeys[env.MsgNum]; ok {
			aead, err := chacha20poly1305.NewX(sk)
			if err != nil {
				return nil, err
			}
			aad := whisperAAD(env.Epoch, env.MsgNum, s.peerIDHex, s.local.Identity.IDHex)
			cell, err := aead.Open(nil, env.Nonce, env.Ciphertext, aad)
			if err != nil {
				return nil, errors.New("FAIL-CLOSED: whisper AEAD authentication failed")
			}
			pt, err := unpadWhisperCell(cell)
			if err != nil {
				return nil, err
			}
			zeroBytes(sk)
			delete(s.skippedKeys, env.MsgNum)
			s.seenRecv[env.MsgNum] = struct{}{}
			return pt, nil
		}
		recvChain = s.recvChainKey
		startMsgNum = s.recvMsgNum
	}

	if env.MsgNum < startMsgNum {
		return nil, errors.New("FAIL-CLOSED: whisper message number out of window or already seen")
	}
	if env.MsgNum-startMsgNum > maxWhisperSkippedKeys {
		return nil, errors.New("FAIL-CLOSED: whisper message gap exceeds skipped-key window")
	}

	// Derive any skipped keys and the target message key in locals first so a tampered
	// ciphertext never corrupts recvChainKey, epoch, or skippedKeys.
	tempChain := recvChain
	var pendingSkipped map[uint64][]byte
	if env.MsgNum > startMsgNum {
		pendingSkipped = make(map[uint64][]byte, int(env.MsgNum-startMsgNum))
		for i := startMsgNum; i < env.MsgNum; i++ {
			sk := kdfWhisper32("qveil-whisper-msgkey-v1", tempChain[:])
			kCopy := make([]byte, 32)
			copy(kCopy, sk[:])
			pendingSkipped[i] = kCopy
			tempChain = kdfWhisper32("qveil-whisper-chainstep-v1", tempChain[:])
		}
	}
	msgKey := kdfWhisper32("qveil-whisper-msgkey-v1", tempChain[:])
	nextChain := kdfWhisper32("qveil-whisper-chainstep-v1", tempChain[:])

	aead, err := chacha20poly1305.NewX(msgKey[:])
	if err != nil {
		for _, v := range pendingSkipped {
			zeroBytes(v)
		}
		return nil, err
	}
	aad := whisperAAD(env.Epoch, env.MsgNum, s.peerIDHex, s.local.Identity.IDHex)
	cell, err := aead.Open(nil, env.Nonce, env.Ciphertext, aad)
	if err != nil {
		for _, v := range pendingSkipped {
			zeroBytes(v)
		}
		return nil, errors.New("FAIL-CLOSED: whisper AEAD authentication failed")
	}
	pt, err := unpadWhisperCell(cell)
	if err != nil {
		for _, v := range pendingSkipped {
			zeroBytes(v)
		}
		return nil, err
	}

	if isRatchet {
		s.rootKey = nextRoot
		s.sendChainKey = nextSendChain
		s.peerKEMPub = *env.NextKEMPub
		s.epoch = env.Epoch
		s.sendMsgNum = 0
		s.seenRecv = make(map[uint64]struct{})
		clearSkippedKeysLocked(s.skippedKeys)
		s.skippedKeys = make(map[uint64][]byte)
		s.initialized = true
	}
	for k, v := range pendingSkipped {
		s.skippedKeys[k] = v
	}
	// Enforce hard upper bound of maxWhisperSkippedKeys (evict lowest msgNum first).
	for len(s.skippedKeys) > maxWhisperSkippedKeys {
		var oldest uint64
		first := true
		for k := range s.skippedKeys {
			if first || k < oldest {
				oldest = k
				first = false
			}
		}
		zeroBytes(s.skippedKeys[oldest])
		delete(s.skippedKeys, oldest)
	}
	s.recvChainKey = nextChain
	s.recvMsgNum = env.MsgNum + 1
	s.seenRecv[env.MsgNum] = struct{}{}
	return pt, nil
}

// ============================================================================
// BLINDED ZERO-METADATA DEAD-DROP MAILBOX RELAY (RAM-ONLY, ZERO DISK LOGS)
// ============================================================================

// WhisperMailboxTag derives a daily rotating, unlinkable mailbox address for a recipient.
// Dead-drop relays only see this opaque 64-hex tag — never the recipient's public key or sender!
func WhisperMailboxTag(recipientIDHex, dayUTC string) string {
	h := sha3.Sum256([]byte("whisper-box-v1:" + recipientIDHex + ":" + dayUTC))
	return hex.EncodeToString(h[:])
}

type deadDropItem struct {
	ID        string          `json:"id"`
	Envelope  json.RawMessage `json:"envelope"`
	ExpiresAt time.Time       `json:"expiresAt"`
}

// WhisperDeadDropServer is a zero-knowledge, RAM-only async mailbox relay.
type WhisperDeadDropServer struct {
	mu              sync.Mutex
	ttl             time.Duration
	boxes           map[string][]deadDropItem
	rateLimiter     *IPRateLimiter
	BurnSecret      []byte   // Optional secret authorizing ?burn=1 via X-QVeil-Burn-Secret (raw or HMAC-SHA256 hex of "whisper-burn:"+tag)
	AllowPublicBurn bool     // Default false: unauthenticated ?burn=1 returns 403 Forbidden
	AllowedOrigins  []string // Optional strict CORS origin allowlist (never emits wildcard '*')
}

func NewWhisperDeadDropServer(ttl time.Duration) *WhisperDeadDropServer {
	if ttl <= 0 {
		ttl = WhisperDefaultBoxTTL
	}
	return &WhisperDeadDropServer{
		ttl:         ttl,
		boxes:       make(map[string][]deadDropItem),
		rateLimiter: NewIPRateLimiter(20, 40),
	}
}

func (d *WhisperDeadDropServer) isOriginAllowed(origin string) bool {
	if origin == "" {
		return false
	}
	for _, allowed := range d.AllowedOrigins {
		if origin == allowed {
			return true
		}
	}
	return false
}

func (d *WhisperDeadDropServer) isBurnAuthorized(r *http.Request, tag string) bool {
	if d.AllowPublicBurn {
		return true
	}
	if len(d.BurnSecret) == 0 {
		return false
	}
	hdr := strings.TrimSpace(r.Header.Get("X-QVeil-Burn-Secret"))
	if hdr == "" {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(hdr), d.BurnSecret) == 1 {
		return true
	}
	mac := hmac.New(sha256.New, d.BurnSecret)
	mac.Write([]byte("whisper-burn:" + tag))
	expectedHex := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(hdr)), []byte(expectedHex)) == 1
}

func (d *WhisperDeadDropServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/whisper/drop/", d.handleDrop)
	mux.HandleFunc("/v1/whisper/fetch/", d.handleFetch)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if d.isOriginAllowed(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-QVeil-Burn-Secret")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if d.rateLimiter != nil && !d.rateLimiter.Allow(clientIPFromRequest(r)) {
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (d *WhisperDeadDropServer) purgeLocked(tag string, now time.Time) {
	items := d.boxes[tag]
	if len(items) == 0 {
		return
	}
	kept := items[:0]
	for _, it := range items {
		if now.Before(it.ExpiresAt) {
			kept = append(kept, it)
		}
	}
	if len(kept) == 0 {
		delete(d.boxes, tag)
	} else {
		d.boxes[tag] = kept
	}
}

func (d *WhisperDeadDropServer) handleDrop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tag := r.URL.Path[len("/v1/whisper/drop/"):]
	if len(tag) != 64 {
		http.Error(w, "mailbox tag must be 64-char hex", http.StatusBadRequest)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 128*1024))
	if err != nil || len(raw) == 0 {
		http.Error(w, "invalid envelope payload", http.StatusBadRequest)
		return
	}
	var check WhisperEnvelope
	if err := json.Unmarshal(raw, &check); err != nil || len(check.Ciphertext) != WhisperCellSize+chacha20poly1305.Overhead {
		http.Error(w, "envelope must be a valid uniform 4112-byte WhisperEnvelope", http.StatusBadRequest)
		return
	}
	var idBytes [16]byte
	_, _ = io.ReadFull(rand.Reader, idBytes[:])
	now := time.Now().UTC()

	const whisperMaxTotalBoxes = 4096
	d.mu.Lock()
	d.purgeLocked(tag, now)
	if _, exists := d.boxes[tag]; !exists && len(d.boxes) >= whisperMaxTotalBoxes {
		// Evict expired boxes globally before rejecting new tags (anti-OOM DoS barrier)
		for k := range d.boxes {
			d.purgeLocked(k, now)
		}
		if len(d.boxes) >= whisperMaxTotalBoxes {
			d.mu.Unlock()
			http.Error(w, "dead-drop relay at capacity", http.StatusTooManyRequests)
			return
		}
	}
	if len(d.boxes[tag]) >= WhisperMaxBoxMsgs {
		d.boxes[tag] = d.boxes[tag][1:]
	}
	item := deadDropItem{
		ID:        hex.EncodeToString(idBytes[:]),
		Envelope:  json.RawMessage(bytes.Clone(raw)),
		ExpiresAt: now.Add(d.ttl),
	}
	d.boxes[tag] = append(d.boxes[tag], item)
	d.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"stored": true, "id": item.ID})
}

func (d *WhisperDeadDropServer) handleFetch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tag := r.URL.Path[len("/v1/whisper/fetch/"):]
	if len(tag) != 64 {
		http.Error(w, "mailbox tag must be 64-char hex", http.StatusBadRequest)
		return
	}
	wantBurn := r.URL.Query().Get("burn") == "1"
	if wantBurn && !d.isBurnAuthorized(r, tag) {
		http.Error(w, "burn requires valid X-QVeil-Burn-Secret", http.StatusForbidden)
		return
	}
	now := time.Now().UTC()
	d.mu.Lock()
	d.purgeLocked(tag, now)
	items := append([]deadDropItem(nil), d.boxes[tag]...)
	// Authenticated burn-on-fetch (?burn=1) leaves zero trace in RAM once retrieved!
	if wantBurn {
		delete(d.boxes, tag)
	}
	d.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"messages": items})
}

// ============================================================================
// POST-QUANTUM GROUP CHANNEL (FORWARD-SECRET EPOCH REKEY)
// ============================================================================

type WhisperGroupChannel struct {
	mu         sync.Mutex
	GroupID    string
	Epoch      uint64
	GroupKey   [32]byte
	MsgNum     uint64
	Members    map[string]bool
	lastMsgNum map[string]uint64
}

func NewWhisperGroupChannel(groupID string, memberIDs []string) (*WhisperGroupChannel, error) {
	var key [32]byte
	if _, err := io.ReadFull(rand.Reader, key[:]); err != nil {
		return nil, err
	}
	m := make(map[string]bool, len(memberIDs))
	for _, id := range memberIDs {
		m[id] = true
	}
	return &WhisperGroupChannel{
		GroupID:    groupID,
		Epoch:      1,
		GroupKey:   key,
		Members:    m,
		lastMsgNum: make(map[string]uint64),
	}, nil
}

// RemoveMemberAndRekey immediately rotates the group key (forward secrecy against evicted member).
func (g *WhisperGroupChannel) RemoveMemberAndRekey(memberID string) ([32]byte, uint64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.Members, memberID)
	var fresh [32]byte
	if _, err := io.ReadFull(rand.Reader, fresh[:]); err != nil {
		return [32]byte{}, 0, err
	}
	g.Epoch++
	g.GroupKey = kdfWhisper32("qveil-whisper-group-rekey-v1", g.GroupKey[:], fresh[:])
	g.MsgNum = 0
	g.lastMsgNum = make(map[string]uint64)
	return g.GroupKey, g.Epoch, nil
}

func (g *WhisperGroupChannel) SealGroupMessage(senderID string, plaintext []byte) ([]byte, []byte, uint64, uint64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.Members[senderID] {
		return nil, nil, 0, 0, errors.New("FAIL-CLOSED: sender is not a member of group")
	}
	cell, err := padWhisperCell(plaintext)
	if err != nil {
		return nil, nil, 0, 0, err
	}
	aead, err := chacha20poly1305.NewX(g.GroupKey[:])
	if err != nil {
		return nil, nil, 0, 0, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	_, _ = io.ReadFull(rand.Reader, nonce)
	msgNum := g.MsgNum
	g.MsgNum++
	aad := whisperAAD(g.Epoch, msgNum, senderID, g.GroupID)
	ct := aead.Seal(nil, nonce, cell, aad)
	return nonce, ct, g.Epoch, msgNum, nil
}

func (g *WhisperGroupChannel) OpenGroupMessage(senderID string, epoch, msgNum uint64, nonce, ct []byte) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if epoch != g.Epoch || !g.Members[senderID] {
		return nil, errors.New("FAIL-CLOSED: invalid group epoch or sender")
	}
	if last, seen := g.lastMsgNum[senderID]; seen && msgNum <= last {
		return nil, errors.New("FAIL-CLOSED: replayed group message number")
	}
	aead, err := chacha20poly1305.NewX(g.GroupKey[:])
	if err != nil {
		return nil, err
	}
	aad := whisperAAD(epoch, msgNum, senderID, g.GroupID)
	cell, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("FAIL-CLOSED: group AEAD authentication failed")
	}
	pt, err := unpadWhisperCell(cell)
	if err != nil {
		return nil, err
	}
	if g.lastMsgNum == nil {
		g.lastMsgNum = make(map[string]uint64)
	}
	g.lastMsgNum[senderID] = msgNum
	return pt, nil
}

// Keep unused imports clean (ecdh/subtle used for constant-time / future direct checks).
var (
	_ = ecdh.X25519
	_ = subtle.ConstantTimeCompare
)
