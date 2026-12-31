package qveil

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

const (
	ProtocolID               = "QIP-01/QVEIL-GO-V1"
	ProtocolIDPureNonLattice = "QIP-01/PURE-NON-LATTICE-HQC256-SLHDSA-V1"
	MaxWireFrame             = 4 * 1024 * 1024
	MaxHandshakeFrame        = 128 * 1024 // Hard 128 KiB cap on pre-auth handshake JSON frames (anti-OOM DoS)
	CellSize                 = 4096       // Uniform padded cell payload size for Q-Veil traffic analysis defense

	// Internal transport-layer control frames (>= 0xF0, transparent to tunnel callers)
	MsgPadding   byte = 0xF0 // DAITA decoy cell
	MsgRekeyInit byte = 0xF1 // SPQR ephemeral X25519 + ML-KEM-1024 rekey init
	MsgRekeyResp byte = 0xF2 // SPQR ephemeral X25519 + ML-KEM-1024 rekey response
)

// ScopedIdentity holds a triple-family node identity:
// 1. Classical Ed25519
// 2. Pure Hash-Based NIST FIPS-205 SLH-DSA-SHA2-128f (ZERO lattice assumptions!)
// 3. Lattice Defense-in-Depth NIST FIPS-204 ML-DSA-87
type ScopedIdentity struct {
	Role    string
	IDHex   string
	EdPub   ed25519.PublicKey
	EdPriv  ed25519.PrivateKey
	SlhPub  slhdsa.PublicKey
	SlhPriv slhdsa.PrivateKey
	DsaPub  *mldsa87.PublicKey
	DsaPriv *mldsa87.PrivateKey
}

// PublicIdentity is the wire-serialized public identity bundle.
type PublicIdentity struct {
	Role   string `json:"role"`
	IDHex  string `json:"idHex"`
	EdPub  []byte `json:"edPub"`
	SlhPub []byte `json:"slhPub"`
	DsaPub []byte `json:"dsaPub"`
}

func GenerateScopedIdentity(role string) (*ScopedIdentity, error) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	slhPub, slhPriv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128f)
	if err != nil {
		return nil, err
	}
	slhPubBytes, err := slhPub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	var xi [mldsa87.SeedSize]byte
	if _, err := io.ReadFull(rand.Reader, xi[:]); err != nil {
		return nil, err
	}
	dsaPub, dsaPriv := mldsa87.NewKeyFromSeed(&xi)
	zeroBytes(xi[:])

	h := sha3.New256()
	h.Write([]byte("qveil-id:" + role + ":"))
	h.Write(edPub)
	h.Write(slhPubBytes)
	h.Write(dsaPub.Bytes())
	idHex := fmt.Sprintf("%x", h.Sum(nil))

	return &ScopedIdentity{
		Role:    role,
		IDHex:   idHex,
		EdPub:   edPub,
		EdPriv:  edPriv,
		SlhPub:  slhPub,
		SlhPriv: slhPriv,
		DsaPub:  dsaPub,
		DsaPriv: dsaPriv,
	}, nil
}

func (id *ScopedIdentity) Public() PublicIdentity {
	slhPubBytes, _ := id.SlhPub.MarshalBinary()
	return PublicIdentity{
		Role:   id.Role,
		IDHex:  id.IDHex,
		EdPub:  append([]byte(nil), id.EdPub...),
		SlhPub: slhPubBytes,
		DsaPub: id.DsaPub.Bytes(),
	}
}

type DualSig struct {
	EdSig  []byte `json:"edSig"`
	SlhSig []byte `json:"slhSig"` // FIPS-205 SLH-DSA-SHA2-128f pure hash-based signature (zero lattice assumptions)
	DsaSig []byte `json:"dsaSig"`
}

func (id *ScopedIdentity) DualSign(digest []byte) DualSig {
	edSig := ed25519.Sign(id.EdPriv, digest)
	slhSig, err := slhdsa.SignRandomized(&id.SlhPriv, rand.Reader, slhdsa.NewMessage(digest), nil)
	if err != nil {
		panic("FATAL: FIPS-205 SLH-DSA-SHA2-128f signing failed: " + err.Error())
	}
	dsaSig := make([]byte, mldsa87.SignatureSize)
	mldsa87.SignTo(id.DsaPriv, digest, nil, false, dsaSig)
	return DualSig{EdSig: edSig, SlhSig: slhSig, DsaSig: dsaSig}
}

// SLHSign signs digest exclusively with FIPS-205 SLH-DSA-SHA2-128f (zero lattice, zero ECC).
func (id *ScopedIdentity) SLHSign(digest []byte) DualSig {
	slhSig, err := slhdsa.SignRandomized(&id.SlhPriv, rand.Reader, slhdsa.NewMessage(digest), nil)
	if err != nil {
		panic("FATAL: FIPS-205 SLH-DSA-SHA2-128f signing failed: " + err.Error())
	}
	return DualSig{SlhSig: slhSig}
}

// Validate recomputes IDHex from (Role, EdPub, SlhPub, DsaPub) so a peer CANNOT
// forge a pinned IDHex by pairing an arbitrary keypair with a victim's IDHex string!
func (pub PublicIdentity) Validate() error {
	if pub.Role == "" || len(pub.IDHex) != 64 {
		return errors.New("FAIL-CLOSED: malformed PublicIdentity (missing role or 64-hex IDHex)")
	}
	h := sha3.New256()
	h.Write([]byte("qveil-id:" + pub.Role + ":"))
	h.Write(pub.EdPub)
	h.Write(pub.SlhPub)
	h.Write(pub.DsaPub)
	want := fmt.Sprintf("%x", h.Sum(nil))
	if pub.IDHex != want {
		return errors.New("FAIL-CLOSED: PublicIdentity IDHex does not match cryptographic public keys (forged pin rejected)")
	}
	return nil
}

// SLHVerify verifies a pure hash-based FIPS-205 SLH-DSA-SHA2-128f signature (zero lattice, zero ECC).
func SLHVerify(pub PublicIdentity, digest []byte, sig DualSig) error {
	if err := pub.Validate(); err != nil {
		return err
	}
	slhPk := slhdsa.PublicKey{ID: slhdsa.SHA2_128f}
	if err := slhPk.UnmarshalBinary(pub.SlhPub); err != nil {
		return fmt.Errorf("invalid SLH-DSA-SHA2-128f public key: %w", err)
	}
	if !slhdsa.Verify(&slhPk, slhdsa.NewMessage(digest), sig.SlhSig, nil) {
		return errors.New("invalid FIPS-205 SLH-DSA-SHA2-128f hash-based signature")
	}
	return nil
}

func DualVerify(pub PublicIdentity, digest []byte, sig DualSig) error {
	if err := pub.Validate(); err != nil {
		return err
	}
	if len(pub.EdPub) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(pub.EdPub), digest, sig.EdSig) {
		return errors.New("invalid Ed25519 signature")
	}
	slhPk := slhdsa.PublicKey{ID: slhdsa.SHA2_128f}
	if err := slhPk.UnmarshalBinary(pub.SlhPub); err != nil {
		return fmt.Errorf("invalid SLH-DSA-SHA2-128f public key: %w", err)
	}
	if !slhdsa.Verify(&slhPk, slhdsa.NewMessage(digest), sig.SlhSig, nil) {
		return errors.New("invalid FIPS-205 SLH-DSA-SHA2-128f hash-based signature")
	}
	var dsaPk mldsa87.PublicKey
	if err := dsaPk.UnmarshalBinary(pub.DsaPub); err != nil {
		return fmt.Errorf("invalid ML-DSA-87 public key: %w", err)
	}
	if len(sig.DsaSig) != mldsa87.SignatureSize || !mldsa87.Verify(&dsaPk, digest, nil, sig.DsaSig) {
		return errors.New("invalid FIPS-204 ML-DSA-87 signature")
	}
	return nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func newSha3Hash() hash.Hash {
	return sha3.New256()
}

func hkdfSha3(ikm, salt []byte, info string, length int) []byte {
	mac := hmac.New(newSha3Hash, salt)
	mac.Write(ikm)
	prk := mac.Sum(nil)

	var out, prev []byte
	for counter := byte(1); len(out) < length; counter++ {
		m := hmac.New(newSha3Hash, prk)
		m.Write(prev)
		m.Write([]byte(info))
		m.Write([]byte{counter})
		prev = m.Sum(nil)
		out = append(out, prev...)
	}
	zeroBytes(prk)
	return out[:length]
}

// Wire handshake messages for 3-message Mutual Ephemeral Triple-Hybrid PQ-Noise XX
// Key Exchange: X25519 (Classical) + HQC-256 (Code-Based, ZERO Lattice) + ML-KEM-1024 (Lattice Defense-in-Depth)
// Authentication: Ed25519 (Classical) + SLH-DSA-SHA2-128f (Hash-Based, ZERO Lattice) + ML-DSA-87 (Lattice Defense-in-Depth)
type hsMsg1 struct {
	Protocol  string `json:"protocol"`
	EphX25519 []byte `json:"ephX25519,omitempty"`
	EphMlKem  []byte `json:"ephMlKem,omitempty"`
	EphHqc256 []byte `json:"ephHqc256"`
	Nonce     []byte `json:"nonce"`
	Pad       []byte `json:"pad,omitempty"` // Equalizes Pure Non-Lattice & Triple-Hybrid handshake wire size
}

type hsMsg2Body struct {
	Protocol   string         `json:"protocol"`
	RespX25519 []byte         `json:"respX25519"`
	MlKemCt    []byte         `json:"mlKemCt"`
	Hqc256Ct   []byte         `json:"hqc256Ct"`
	Nonce      []byte         `json:"nonce"`
	RespID     PublicIdentity `json:"respId"`
}

type hsMsg2 struct {
	Body hsMsg2Body `json:"body"`
	Sigs DualSig    `json:"sigs"`
}

type hsMsg3Body struct {
	Protocol string         `json:"protocol"`
	InitID   PublicIdentity `json:"initId"`
}

type hsMsg3 struct {
	Body hsMsg3Body `json:"body"`
	Sigs DualSig    `json:"sigs"`
}

func writeJSONFrame(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > MaxHandshakeFrame {
		return errors.New("handshake frame too large")
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func readJSONFrame(r io.Reader, dst any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxHandshakeFrame {
		return fmt.Errorf("invalid handshake frame length: %d (max %d)", n, MaxHandshakeFrame)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return json.Unmarshal(buf, dst)
}

type spqrPending struct {
	ephX   *ecdh.PrivateKey
	ephKem *mlkem1024.PrivateKey
	ephHqc []byte
	nonce1 []byte
}

type spqrNextRx struct {
	epoch   uint32
	aead    cipher.AEAD
	prefix  [4]byte
	rootKey []byte
}

// Session is a persistent, goroutine-safe, AEAD-encrypted QIP-01 transport over an io.ReadWriteCloser.
type Session struct {
	conn           io.ReadWriteCloser
	role           string
	RemoteID       PublicIdentity
	Transcript     []byte
	padCells       bool
	cellSize       int // Optional padded cell size override (defaults to CellSize=4096; inner sessions use 4050 so 1 inner cell fits in 1 outer 4096B cell)
	PureNonLattice bool

	rkMu         sync.Mutex
	rootKey      []byte
	pendingRekey *spqrPending
	nextRx       *spqrNextRx

	rekeyCount   atomic.Uint64
	daitaTxCells atomic.Uint64
	daitaRxCells atomic.Uint64

	txMu       sync.Mutex
	txAEAD     cipher.AEAD
	txPrefix   [4]byte
	txEpoch    uint32
	txSeq      uint64
	txPtBuf    []byte // Reusable padded plaintext scratch buffer (guarded by txMu; zero alloc/frame!)
	txFrameBuf []byte // Reusable wire frame scratch buffer (guarded by txMu; zero alloc/frame!)

	rxMu      sync.Mutex
	rxReader  *bufio.Reader // 64 KiB buffered reader (cuts RecvFrame read syscalls by ~32x!)
	rxCtBuf   []byte        // Reusable ciphertext scratch buffer (guarded by rxMu)
	rxAEAD    cipher.AEAD
	rxPrefix  [4]byte
	rxEpoch      uint32
	rxHighest    int64 // Legacy mirror (clamped to math.MaxInt64) for existing white-box tests; replay check uses rxHighestU64/rxHighestSet.
	rxHighestU64 uint64
	rxHighestSet bool

	// RFC 9221 QUIC DATAGRAM & Raw-UDP L3 E2E PQ fast-path (lock-free atomic key swap,
	// previous-epoch grace key for zero-drop 5-min SPQR rekey, and 2048-pkt RFC 6479 replay window!)
	dgramTx     atomic.Pointer[dgramKeyState]
	dgramRx     atomic.Pointer[dgramKeyState]
	dgramPrevRx atomic.Pointer[dgramKeyState]
	dgramTxSeq  atomic.Uint64
	dgramRxMu   sync.Mutex
	dgramRxMax  uint64
	dgramRxWin  [32]uint64 // 32 * 64 = 2048-packet sliding replay window
}

type dgramKeyState struct {
	aead   cipher.AEAD
	prefix [4]byte
}

func (s *Session) publishDgramTx(aead cipher.AEAD, prefix [4]byte) {
	if aead != nil {
		s.dgramTx.Store(&dgramKeyState{aead: aead, prefix: prefix})
	}
}

func (s *Session) publishDgramRx(aead cipher.AEAD, prefix [4]byte) {
	if aead != nil {
		if prev := s.dgramRx.Load(); prev != nil {
			s.dgramPrevRx.Store(prev)
		}
		s.dgramRx.Store(&dgramKeyState{aead: aead, prefix: prefix})
	}
}

func newSessionFromIKM(conn io.ReadWriteCloser, role string, remoteID PublicIdentity, ikm, salt []byte, padCells, pureNonLattice bool) (*Session, error) {
	rootKey := hkdfSha3(ikm, salt, "qveil-go/epoch0/root", 32)
	i2rKey := hkdfSha3(ikm, salt, "qveil-go/epoch0/i2r/key", 32)
	r2iKey := hkdfSha3(ikm, salt, "qveil-go/epoch0/r2i/key", 32)
	i2rPref := hkdfSha3(ikm, salt, "qveil-go/epoch0/i2r/iv", 4)
	r2iPref := hkdfSha3(ikm, salt, "qveil-go/epoch0/r2i/iv", 4)
	defer zeroBytes(i2rKey)
	defer zeroBytes(r2iKey)

	txRaw, rxRaw := i2rKey, r2iKey
	txPref, rxPref := i2rPref, r2iPref
	if role == "responder" {
		txRaw, rxRaw = r2iKey, i2rKey
		txPref, rxPref = r2iPref, i2rPref
	}

	txBlk, err := aes.NewCipher(txRaw)
	if err != nil {
		return nil, err
	}
	txAEAD, err := cipher.NewGCM(txBlk)
	if err != nil {
		return nil, err
	}
	rxBlk, err := aes.NewCipher(rxRaw)
	if err != nil {
		return nil, err
	}
	rxAEAD, err := cipher.NewGCM(rxBlk)
	if err != nil {
		return nil, err
	}

	s := &Session{
		conn:           conn,
		rxReader:       bufio.NewReaderSize(conn, 64*1024),
		role:           role,
		RemoteID:       remoteID,
		Transcript:     append([]byte(nil), salt...),
		padCells:       padCells,
		PureNonLattice: pureNonLattice,
		rootKey:        rootKey,
		txAEAD:         txAEAD,
		rxAEAD:         rxAEAD,
		rxHighest:      -1,
	}
	copy(s.txPrefix[:], txPref)
	copy(s.rxPrefix[:], rxPref)
	s.publishDgramTx(txAEAD, s.txPrefix)
	s.publishDgramRx(rxAEAD, s.rxPrefix)
	return s, nil
}

// CipherSuite returns a human- and auditor-readable description of the active session handshake suite.
func (s *Session) CipherSuite() string {
	if s.PureNonLattice {
		return "HQC-256 (NIST IR 8545 Code-Based) + SLH-DSA-SHA2-128f (FIPS-205 Hash-Based) [Pure Non-Lattice]"
	}
	return "X25519 + HQC-256 + ML-KEM-1024 / Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87 [Zero-Lattice-SPOF Triple-Hybrid]"
}

func newSession(conn io.ReadWriteCloser, role string, remoteID PublicIdentity, xShared, kemShared, hqcShared, salt []byte, padCells bool) (*Session, error) {
	ikm, err := CombineTripleHybridSecrets(xShared, kemShared, hqcShared, salt)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(ikm)
	return newSessionFromIKM(conn, role, remoteID, ikm, salt, padCells, false)
}

func newPureNonLatticeSession(conn io.ReadWriteCloser, role string, remoteID PublicIdentity, hqcShared, salt []byte, padCells bool) (*Session, error) {
	ikm, err := CombinePureNonLatticeSecret(hqcShared, salt)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(ikm)
	return newSessionFromIKM(conn, role, remoteID, ikm, salt, padCells, true)
}

// HandshakeInitiator performs the 3-message mutual ephemeral X25519 + ML-KEM-1024 + Ed25519 + ML-DSA-87 handshake.
func HandshakeInitiator(conn io.ReadWriteCloser, localID *ScopedIdentity, padCells bool) (*Session, error) {
	ephX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	var kemSeed [mlkem1024.KeySeedSize]byte
	if _, err := io.ReadFull(rand.Reader, kemSeed[:]); err != nil {
		return nil, err
	}
	kemPk, kemSk := mlkem1024.NewKeyFromSeed(kemSeed[:])
	zeroBytes(kemSeed[:])
	kemPkBytes, _ := kemPk.MarshalBinary()

	hqcPk, hqcSk, err := HQC256Keygen()
	if err != nil {
		return nil, fmt.Errorf("HQC-256 keygen: %w", err)
	}
	defer zeroBytes(hqcSk)

	nonce1 := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, nonce1); err != nil {
		return nil, err
	}

	m1 := hsMsg1{
		Protocol:  ProtocolID,
		EphX25519: ephX.PublicKey().Bytes(),
		EphMlKem:  kemPkBytes,
		EphHqc256: hqcPk,
		Nonce:     nonce1,
	}
	if err := writeJSONFrame(conn, m1); err != nil {
		return nil, err
	}

	var m2 hsMsg2
	if err := readJSONFrame(conn, &m2); err != nil {
		return nil, err
	}
	if m2.Body.Protocol != ProtocolID {
		return nil, errors.New("protocol mismatch in hsMsg2")
	}

	t12 := hashPair(m1, m2.Body)
	if err := DualVerify(m2.Body.RespID, t12, m2.Sigs); err != nil {
		return nil, fmt.Errorf("responder auth failed: %w", err)
	}

	respXPub, err := ecdh.X25519().NewPublicKey(m2.Body.RespX25519)
	if err != nil {
		return nil, err
	}
	xShared, err := ephX.ECDH(respXPub)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(xShared)

	if len(m2.Body.MlKemCt) != mlkem1024.CiphertextSize {
		return nil, errors.New("invalid ML-KEM-1024 ciphertext size")
	}
	kemShared := make([]byte, mlkem1024.SharedKeySize)
	kemSk.DecapsulateTo(kemShared, m2.Body.MlKemCt)
	defer zeroBytes(kemShared)

	hqcShared, err := HQC256Decaps(m2.Body.Hqc256Ct, hqcSk)
	if err != nil {
		return nil, fmt.Errorf("HQC-256 decaps: %w", err)
	}
	defer zeroBytes(hqcShared)

	m3Body := hsMsg3Body{Protocol: ProtocolID, InitID: localID.Public()}
	t123 := hashPair(t12, m3Body)
	m3 := hsMsg3{Body: m3Body, Sigs: localID.DualSign(t123)}
	if err := writeJSONFrame(conn, m3); err != nil {
		return nil, err
	}

	return newSession(conn, "initiator", m2.Body.RespID, xShared, kemShared, hqcShared, t123, padCells)
}

// HandshakeInitiatorPureNonLattice performs a 100% lattice-free, ECC-free 3-message mutual ephemeral
// handshake using exclusively Code-Based HQC-256 KEM and Hash-Based FIPS-205 SLH-DSA-SHA2-128f signatures.
func HandshakeInitiatorPureNonLattice(conn io.ReadWriteCloser, localID *ScopedIdentity, padCells bool) (*Session, error) {
	hqcPk, hqcSk, err := HQC256Keygen()
	if err != nil {
		return nil, fmt.Errorf("HQC-256 keygen: %w", err)
	}
	defer zeroBytes(hqcSk)

	nonce1 := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, nonce1); err != nil {
		return nil, err
	}

	m1Pad := make([]byte, 32+mlkem1024.PublicKeySize)
	_, _ = io.ReadFull(rand.Reader, m1Pad)
	m1 := hsMsg1{
		Protocol:  ProtocolIDPureNonLattice,
		EphHqc256: hqcPk,
		Nonce:     nonce1,
		Pad:       m1Pad,
	}
	if err := writeJSONFrame(conn, m1); err != nil {
		return nil, err
	}

	var m2 hsMsg2
	if err := readJSONFrame(conn, &m2); err != nil {
		return nil, err
	}
	if m2.Body.Protocol != ProtocolIDPureNonLattice {
		return nil, errors.New("protocol mismatch in pure non-lattice hsMsg2")
	}

	t12 := hashPair(m1, m2.Body)
	if err := SLHVerify(m2.Body.RespID, t12, m2.Sigs); err != nil {
		return nil, fmt.Errorf("responder SLH-DSA auth failed: %w", err)
	}

	hqcShared, err := HQC256Decaps(m2.Body.Hqc256Ct, hqcSk)
	if err != nil {
		return nil, fmt.Errorf("HQC-256 decaps: %w", err)
	}
	defer zeroBytes(hqcShared)

	m3Body := hsMsg3Body{Protocol: ProtocolIDPureNonLattice, InitID: localID.Public()}
	t123 := hashPair(t12, m3Body)
	m3 := hsMsg3{Body: m3Body, Sigs: localID.SLHSign(t123)}
	if err := writeJSONFrame(conn, m3); err != nil {
		return nil, err
	}

	return newPureNonLatticeSession(conn, "initiator", m2.Body.RespID, hqcShared, t123, padCells)
}

// HandshakeResponder accepts a 3-message mutual ephemeral QIP-01 handshake over conn.
// Supports both default Zero-Lattice-SPOF Triple-Hybrid (ProtocolID) and opt-in Pure Non-Lattice (ProtocolIDPureNonLattice).
func HandshakeResponder(conn io.ReadWriteCloser, localID *ScopedIdentity, padCells bool) (*Session, error) {
	var m1 hsMsg1
	if err := readJSONFrame(conn, &m1); err != nil {
		return nil, err
	}
	if m1.Protocol == ProtocolIDPureNonLattice {
		hqcCt, hqcShared, err := HQC256Encaps(m1.EphHqc256)
		if err != nil {
			return nil, fmt.Errorf("HQC-256 encaps: %w", err)
		}
		defer zeroBytes(hqcShared)

		nonce2 := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, nonce2); err != nil {
			return nil, err
		}
		m2Body := hsMsg2Body{
			Protocol: ProtocolIDPureNonLattice,
			Hqc256Ct: hqcCt,
			Nonce:    nonce2,
			RespID:   localID.Public(),
		}
		t12 := hashPair(m1, m2Body)
		m2 := hsMsg2{Body: m2Body, Sigs: localID.SLHSign(t12)}
		if err := writeJSONFrame(conn, m2); err != nil {
			return nil, err
		}

		var m3 hsMsg3
		if err := readJSONFrame(conn, &m3); err != nil {
			return nil, err
		}
		if m3.Body.Protocol != ProtocolIDPureNonLattice {
			return nil, errors.New("protocol mismatch in pure non-lattice hsMsg3")
		}
		t123 := hashPair(t12, m3.Body)
		if err := SLHVerify(m3.Body.InitID, t123, m3.Sigs); err != nil {
			return nil, fmt.Errorf("initiator SLH-DSA auth failed: %w", err)
		}
		return newPureNonLatticeSession(conn, "responder", m3.Body.InitID, hqcShared, t123, padCells)
	}
	if m1.Protocol != ProtocolID {
		return nil, errors.New("protocol mismatch in hsMsg1")
	}

	initXPub, err := ecdh.X25519().NewPublicKey(m1.EphX25519)
	if err != nil {
		return nil, err
	}
	ephX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	xShared, err := ephX.ECDH(initXPub)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(xShared)

	var kemPk mlkem1024.PublicKey
	if err := kemPk.Unpack(m1.EphMlKem); err != nil {
		return nil, fmt.Errorf("invalid ML-KEM-1024 public key: %w", err)
	}
	var mSeed [mlkem1024.EncapsulationSeedSize]byte
	if _, err := io.ReadFull(rand.Reader, mSeed[:]); err != nil {
		return nil, err
	}
	ct := make([]byte, mlkem1024.CiphertextSize)
	kemShared := make([]byte, mlkem1024.SharedKeySize)
	kemPk.EncapsulateTo(ct, kemShared, mSeed[:])
	zeroBytes(mSeed[:])
	defer zeroBytes(kemShared)

	hqcCt, hqcShared, err := HQC256Encaps(m1.EphHqc256)
	if err != nil {
		return nil, fmt.Errorf("HQC-256 encaps: %w", err)
	}
	defer zeroBytes(hqcShared)

	nonce2 := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, nonce2); err != nil {
		return nil, err
	}

	m2Body := hsMsg2Body{
		Protocol:   ProtocolID,
		RespX25519: ephX.PublicKey().Bytes(),
		MlKemCt:    ct,
		Hqc256Ct:   hqcCt,
		Nonce:      nonce2,
		RespID:     localID.Public(),
	}
	t12 := hashPair(m1, m2Body)
	m2 := hsMsg2{Body: m2Body, Sigs: localID.DualSign(t12)}
	if err := writeJSONFrame(conn, m2); err != nil {
		return nil, err
	}

	var m3 hsMsg3
	if err := readJSONFrame(conn, &m3); err != nil {
		return nil, err
	}
	if m3.Body.Protocol != ProtocolID {
		return nil, errors.New("protocol mismatch in hsMsg3")
	}
	t123 := hashPair(t12, m3.Body)
	if err := DualVerify(m3.Body.InitID, t123, m3.Sigs); err != nil {
		return nil, fmt.Errorf("initiator auth failed: %w", err)
	}

	return newSession(conn, "responder", m3.Body.InitID, xShared, kemShared, hqcShared, t123, padCells)
}

func hashPair(a, b any) []byte {
	ba, errA := json.Marshal(a)
	if errA != nil {
		panic("FATAL: transcript marshal(a) failed: " + errA.Error())
	}
	bb, errB := json.Marshal(b)
	if errB != nil {
		panic("FATAL: transcript marshal(b) failed: " + errB.Error())
	}
	h := sha3.New256()
	h.Write(ba)
	h.Write(bb)
	return h.Sum(nil)
}

// Frame header: [Flags(1) | MsgType(1) | StreamID(4) | Epoch(4) | Seq(8) | CipherLen(4)] = 22 bytes
const binHeaderLen = 22

// SendFrame encrypts and writes a multiplexed frame. If padCells is true and payload fits inside
// CellSize-4, it pads plaintext to exactly CellSize bytes with random padding (uniform wire size!).
func (s *Session) SendFrame(msgType byte, streamID uint32, payload []byte) error {
	s.txMu.Lock()
	defer s.txMu.Unlock()
	return s.sendFrameLocked(msgType, streamID, payload)
}

func (s *Session) sendFrameLocked(msgType byte, streamID uint32, payload []byte) error {
	seq := s.txSeq
	s.txSeq++

	var flags byte
	pt := payload
	targetCell := s.cellSize
	if targetCell <= 0 {
		targetCell = CellSize
	}
	if s.padCells && len(payload)+4 <= targetCell {
		flags = 1
		// Reuse per-session txPtBuf (guarded by s.txMu) for ZERO heap allocations per frame.
		// Zero-fill only the trailing padding region; ChaCha/AES-GCM with unique 96-bit nonce
		// makes zero-padding IND-CPA indistinguishable from random padding (TLS 1.3 RFC 8446 §5.4).
		if cap(s.txPtBuf) < targetCell {
			s.txPtBuf = make([]byte, targetCell)
		}
		pt = s.txPtBuf[:targetCell]
		binary.BigEndian.PutUint32(pt[:4], uint32(len(payload)))
		copy(pt[4:], payload)
		if tail := pt[4+len(payload):]; len(tail) > 0 {
			clear(tail)
		}
	}

	var nonce [12]byte
	copy(nonce[:4], s.txPrefix[:])
	binary.BigEndian.PutUint64(nonce[4:], seq)

	// Coalesce header + ciphertext into ONE reusable buffer & ONE s.conn.Write call (zero alloc/frame!).
	needCap := binHeaderLen + len(pt) + s.txAEAD.Overhead()
	if cap(s.txFrameBuf) < needCap {
		s.txFrameBuf = make([]byte, binHeaderLen, needCap)
	}
	frame := s.txFrameBuf[:binHeaderLen]
	frame[0] = flags
	frame[1] = msgType
	binary.BigEndian.PutUint32(frame[2:6], streamID)
	binary.BigEndian.PutUint32(frame[6:10], s.txEpoch)
	binary.BigEndian.PutUint64(frame[10:18], seq)

	frame = s.txAEAD.Seal(frame, nonce[:], pt, frame[:18])
	ctLen := len(frame) - binHeaderLen
	binary.BigEndian.PutUint32(frame[18:22], uint32(ctLen))

	_, err := s.conn.Write(frame)
	return err
}

const (
	dgramWireVersion byte   = 0xD1
	dgramReplaySize  uint64 = 2048    // 32 * 64 bits (~42ms reordering tolerance at 500 Mbps)
	dgramMaxTxSeq    uint64 = 1 << 62 // Hard ceiling before uint64 wraparound; requires rekey
)

func (s *Session) loadDgramTx() *dgramKeyState {
	if ks := s.dgramTx.Load(); ks != nil {
		return ks
	}
	s.txMu.Lock()
	defer s.txMu.Unlock()
	if ks := s.dgramTx.Load(); ks != nil {
		return ks
	}
	if s.txAEAD == nil {
		return nil
	}
	ks := &dgramKeyState{aead: s.txAEAD, prefix: s.txPrefix}
	s.dgramTx.Store(ks)
	return ks
}

func (s *Session) loadDgramRx() (*dgramKeyState, *dgramKeyState) {
	cur := s.dgramRx.Load()
	if cur != nil {
		return cur, s.dgramPrevRx.Load()
	}
	s.rxMu.Lock()
	defer s.rxMu.Unlock()
	if cur = s.dgramRx.Load(); cur != nil {
		return cur, s.dgramPrevRx.Load()
	}
	if s.rxAEAD == nil {
		return nil, nil
	}
	cur = &dgramKeyState{aead: s.rxAEAD, prefix: s.rxPrefix}
	s.dgramRx.Store(cur)
	return cur, nil
}

func (s *Session) nextDgramTxSeq() (uint64, error) {
	for {
		cur := s.dgramTxSeq.Load()
		if cur >= dgramMaxTxSeq {
			return 0, errors.New("PQ datagram sequence limit reached: rekey required")
		}
		next := cur + 1
		if next >= dgramMaxTxSeq {
			return 0, errors.New("PQ datagram sequence limit reached: rekey required")
		}
		if s.dgramTxSeq.CompareAndSwap(cur, next) {
			return next, nil
		}
	}
}

// SealDatagram encrypts one L3 IP packet (or a 0-byte AEAD keepalive/roaming probe) with this
// session's Post-Quantum AEAD key via lock-free atomic key snapshot + atomic sequence counter.
func (s *Session) SealDatagram(pkt []byte) ([]byte, error) {
	ks := s.loadDgramTx()
	if ks == nil {
		return nil, errors.New("uninitialized session")
	}
	seq, err := s.nextDgramTxSeq()
	if err != nil {
		return nil, err
	}
	var nonce [12]byte
	nonce[0] = ks.prefix[0] ^ 0x80
	copy(nonce[1:4], ks.prefix[1:4])
	binary.BigEndian.PutUint64(nonce[4:], seq)

	out := make([]byte, 9, 9+len(pkt)+ks.aead.Overhead())
	out[0] = dgramWireVersion
	binary.BigEndian.PutUint64(out[1:9], seq)
	out = ks.aead.Seal(out, nonce[:], pkt, out[:9])
	return out, nil
}

func (s *Session) dgramReplayCheckLocked(seq uint64) bool {
	if seq > s.dgramRxMax {
		return true
	}
	diff := s.dgramRxMax - seq
	if diff >= dgramReplaySize {
		return false
	}
	word := diff / 64
	bit := diff % 64
	return (s.dgramRxWin[word] & (uint64(1) << bit)) == 0
}

func (s *Session) dgramReplayMarkLocked(seq uint64) {
	if seq > s.dgramRxMax {
		shift := seq - s.dgramRxMax
		if shift >= dgramReplaySize {
			s.dgramRxWin = [32]uint64{}
		} else {
			wordShift := shift / 64
			bitShift := shift % 64
			for i := 31; i >= 0; i-- {
				var v uint64
				src := int64(i) - int64(wordShift)
				if src >= 0 {
					v = s.dgramRxWin[src] << bitShift
					if bitShift > 0 && src-1 >= 0 {
						v |= s.dgramRxWin[src-1] >> (64 - bitShift)
					}
				}
				s.dgramRxWin[i] = v
			}
		}
		s.dgramRxWin[0] |= 1
		s.dgramRxMax = seq
		return
	}
	diff := s.dgramRxMax - seq
	if diff < dgramReplaySize {
		s.dgramRxWin[diff/64] |= uint64(1) << (diff % 64)
	}
}

// OpenDatagram authenticates and replay-checks (2048-packet RFC 6479 sliding window,
// zero-drop SPQR previous-epoch fallback) an E2E Post-Quantum encrypted L3 datagram.
func (s *Session) OpenDatagram(dgram []byte) ([]byte, error) {
	cur, prev := s.loadDgramRx()
	if len(dgram) < 9+16 || dgram[0] != dgramWireVersion || cur == nil {
		return nil, errors.New("malformed PQ datagram")
	}
	seq := binary.BigEndian.Uint64(dgram[1:9])
	if seq == 0 {
		return nil, errors.New("invalid zero datagram seq")
	}
	s.dgramRxMu.Lock()
	if !s.dgramReplayCheckLocked(seq) {
		s.dgramRxMu.Unlock()
		return nil, errors.New("replayed or too-old datagram")
	}
	s.dgramRxMu.Unlock()

	var nonce [12]byte
	nonce[0] = cur.prefix[0] ^ 0x80
	copy(nonce[1:4], cur.prefix[1:4])
	binary.BigEndian.PutUint64(nonce[4:], seq)

	pt, err := cur.aead.Open(nil, nonce[:], dgram[9:], dgram[:9])
	if err != nil && prev != nil {
		// In-flight UDP packet sealed under previous SPQR epoch during 5-min rekey!
		nonce[0] = prev.prefix[0] ^ 0x80
		copy(nonce[1:4], prev.prefix[1:4])
		pt, err = prev.aead.Open(nil, nonce[:], dgram[9:], dgram[:9])
	}
	if err != nil {
		return nil, err
	}

	s.dgramRxMu.Lock()
	if !s.dgramReplayCheckLocked(seq) {
		s.dgramRxMu.Unlock()
		return nil, errors.New("replayed datagram")
	}
	s.dgramReplayMarkLocked(seq)
	s.dgramRxMu.Unlock()
	return pt, nil
}

// RekeyCount returns the number of completed SPQR post-quantum epoch ratchets on this session.
func (s *Session) RekeyCount() uint64 { return s.rekeyCount.Load() }

// DAITACounts returns the number of transmitted and received DAITA decoy cover cells.
func (s *Session) DAITACounts() (tx, rx uint64) { return s.daitaTxCells.Load(), s.daitaRxCells.Load() }

// StartDAITA launches a background goroutine that injects uniform padded decoy cells on
// exponential Poisson inter-arrival intervals (memoryless, defeating fixed-window traffic analysis).
func (s *Session) StartDAITA(interval time.Duration, stopCh <-chan struct{}) {
	if interval <= 0 {
		return
	}
	meanMs := float64(interval.Milliseconds())
	if meanMs < 1 {
		meanMs = 1
	}
	go func() {
		decoy := make([]byte, 64)
		for {
			delayMs := SamplePoissonDelayMs(meanMs)
			if delayMs < 1 {
				delayMs = 1
			}
			wait := time.Duration(delayMs) * time.Millisecond
			select {
			case <-stopCh:
				return
			case <-time.After(wait):
				_, _ = io.ReadFull(rand.Reader, decoy)
				if err := s.SendFrame(MsgPadding, 0, decoy); err != nil {
					return
				}
				s.daitaTxCells.Add(1)
			}
		}
	}()
}

// InitiateRekey performs an in-band SPQR post-quantum epoch ratchet without dropping in-flight frames.
// Mode-aware: uses pure HQC-256 (zero lattice, zero ECC) on PureNonLattice sessions, and
// triple-hybrid (X25519 + HQC-256 + ML-KEM-1024) on default sessions.
func (s *Session) InitiateRekey() error {
	s.rkMu.Lock()
	if s.pendingRekey != nil {
		s.rkMu.Unlock()
		return errors.New("rekey already in flight")
	}
	hqcPk, hqcSk, err := HQC256Keygen()
	if err != nil {
		s.rkMu.Unlock()
		return err
	}
	nonce1 := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, nonce1); err != nil {
		zeroBytes(hqcSk)
		s.rkMu.Unlock()
		return err
	}
	if s.PureNonLattice {
		s.pendingRekey = &spqrPending{ephHqc: hqcSk, nonce1: nonce1}
		s.rkMu.Unlock()
		payload := make([]byte, 0, len(hqcPk)+32)
		payload = append(payload, hqcPk...)
		payload = append(payload, nonce1...)
		if err := s.SendFrame(MsgRekeyInit, 0, payload); err != nil {
			s.rkMu.Lock()
			if s.pendingRekey != nil {
				zeroBytes(s.pendingRekey.ephHqc)
				s.pendingRekey = nil
			}
			s.rkMu.Unlock()
			return err
		}
		return nil
	}

	ephX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		zeroBytes(hqcSk)
		s.rkMu.Unlock()
		return err
	}
	var seed64 [mlkem1024.KeySeedSize]byte
	if _, err := io.ReadFull(rand.Reader, seed64[:]); err != nil {
		zeroBytes(hqcSk)
		s.rkMu.Unlock()
		return err
	}
	ephKemPk, ephKemSk := mlkem1024.NewKeyFromSeed(seed64[:])
	zeroBytes(seed64[:])
	kemPkBytes, err := ephKemPk.MarshalBinary()
	if err != nil {
		zeroBytes(hqcSk)
		s.rkMu.Unlock()
		return err
	}

	s.pendingRekey = &spqrPending{ephX: ephX, ephKem: ephKemSk, ephHqc: hqcSk, nonce1: nonce1}
	s.rkMu.Unlock()

	payload := make([]byte, 0, 32+len(kemPkBytes)+len(hqcPk)+32)
	payload = append(payload, ephX.PublicKey().Bytes()...)
	payload = append(payload, kemPkBytes...)
	payload = append(payload, hqcPk...)
	payload = append(payload, nonce1...)
	if err := s.SendFrame(MsgRekeyInit, 0, payload); err != nil {
		s.rkMu.Lock()
		if s.pendingRekey != nil {
			zeroBytes(s.pendingRekey.ephHqc)
			s.pendingRekey = nil
		}
		s.rkMu.Unlock()
		return err
	}
	return nil
}

func deriveSpqrEpochPureNonLattice(rootKey, hqcShared, hqcCt, nonce1, nonce2 []byte, nextEpoch uint32) (nextRoot []byte, i2rAEAD, r2iAEAD cipher.AEAD, i2rPref, r2iPref [4]byte, err error) {
	th := sha3.New256()
	th.Write([]byte("qveil-spqr-pnl-transcript"))
	th.Write(hqcCt)
	th.Write(nonce1)
	th.Write(nonce2)
	salt := th.Sum(nil)
	pnlSecret, err := CombinePureNonLatticeSecret(hqcShared, salt)
	if err != nil {
		return nil, nil, nil, i2rPref, r2iPref, err
	}
	defer zeroBytes(pnlSecret)

	ikm := append(append([]byte(nil), rootKey...), pnlSecret...)
	defer zeroBytes(ikm)

	infoPrefix := fmt.Sprintf("qveil-go/spqr-pnl/epoch%d/", nextEpoch)
	nextRoot = hkdfSha3(ikm, salt, infoPrefix+"root", 32)
	i2rKey := hkdfSha3(ikm, salt, infoPrefix+"i2r/key", 32)
	r2iKey := hkdfSha3(ikm, salt, infoPrefix+"r2i/key", 32)
	i2rIv := hkdfSha3(ikm, salt, infoPrefix+"i2r/iv", 4)
	r2iIv := hkdfSha3(ikm, salt, infoPrefix+"r2i/iv", 4)
	defer zeroBytes(i2rKey)
	defer zeroBytes(r2iKey)

	blk1, err := aes.NewCipher(i2rKey)
	if err != nil {
		return nil, nil, nil, i2rPref, r2iPref, err
	}
	i2rAEAD, err = cipher.NewGCM(blk1)
	if err != nil {
		return nil, nil, nil, i2rPref, r2iPref, err
	}
	blk2, err := aes.NewCipher(r2iKey)
	if err != nil {
		return nil, nil, nil, i2rPref, r2iPref, err
	}
	r2iAEAD, err = cipher.NewGCM(blk2)
	if err != nil {
		return nil, nil, nil, i2rPref, r2iPref, err
	}
	copy(i2rPref[:], i2rIv)
	copy(r2iPref[:], r2iIv)
	return nextRoot, i2rAEAD, r2iAEAD, i2rPref, r2iPref, nil
}

func deriveSpqrEpoch(rootKey, xShared, kemShared, hqcShared, initXPub, respXPub, mlkemCt, hqcCt, nonce1, nonce2 []byte, nextEpoch uint32) (nextRoot []byte, i2rAEAD, r2iAEAD cipher.AEAD, i2rPref, r2iPref [4]byte, err error) {
	th := sha3.New256()
	th.Write([]byte("qveil-spqr-transcript"))
	th.Write(initXPub)
	th.Write(respXPub)
	th.Write(mlkemCt)
	th.Write(hqcCt)
	th.Write(nonce1)
	th.Write(nonce2)
	salt := th.Sum(nil)
	triSecret, err := CombineTripleHybridSecrets(xShared, kemShared, hqcShared, salt)
	if err != nil {
		return nil, nil, nil, i2rPref, r2iPref, err
	}
	defer zeroBytes(triSecret)

	ikm := append(append([]byte(nil), rootKey...), triSecret...)
	defer zeroBytes(ikm)

	infoPrefix := fmt.Sprintf("qveil-go/spqr/epoch%d/", nextEpoch)

	nextRoot = hkdfSha3(ikm, salt, infoPrefix+"root", 32)
	i2rKey := hkdfSha3(ikm, salt, infoPrefix+"i2r/key", 32)
	r2iKey := hkdfSha3(ikm, salt, infoPrefix+"r2i/key", 32)
	i2rIv := hkdfSha3(ikm, salt, infoPrefix+"i2r/iv", 4)
	r2iIv := hkdfSha3(ikm, salt, infoPrefix+"r2i/iv", 4)
	defer zeroBytes(i2rKey)
	defer zeroBytes(r2iKey)

	blk1, err := aes.NewCipher(i2rKey)
	if err != nil {
		return nil, nil, nil, i2rPref, r2iPref, err
	}
	i2rAEAD, err = cipher.NewGCM(blk1)
	if err != nil {
		return nil, nil, nil, i2rPref, r2iPref, err
	}
	blk2, err := aes.NewCipher(r2iKey)
	if err != nil {
		return nil, nil, nil, i2rPref, r2iPref, err
	}
	r2iAEAD, err = cipher.NewGCM(blk2)
	if err != nil {
		return nil, nil, nil, i2rPref, r2iPref, err
	}
	copy(i2rPref[:], i2rIv)
	copy(r2iPref[:], r2iIv)
	return nextRoot, i2rAEAD, r2iAEAD, i2rPref, r2iPref, nil
}

func (s *Session) handleRekeyInitLocked(pt []byte) error {
	if s.PureNonLattice {
		wantLen := HQC256PKBytes + 32
		if len(pt) != wantLen {
			return fmt.Errorf("invalid pure non-lattice SPQR rekey init length: %d", len(pt))
		}
		hqcPk := pt[:HQC256PKBytes]
		nonce1 := pt[HQC256PKBytes:]
		hqcCt, hqcShared, err := HQC256Encaps(hqcPk)
		if err != nil {
			return err
		}
		defer zeroBytes(hqcShared)
		nonce2 := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, nonce2); err != nil {
			return err
		}
		s.rkMu.Lock()
		nextEpoch := s.rxEpoch + 1
		nextRoot, i2rAEAD, r2iAEAD, i2rPref, r2iPref, err := deriveSpqrEpochPureNonLattice(s.rootKey, hqcShared, hqcCt, nonce1, nonce2, nextEpoch)
		if err != nil {
			s.rkMu.Unlock()
			return err
		}
		nextTxAEAD, nextRxAEAD := r2iAEAD, i2rAEAD
		nextTxPref, nextRxPref := r2iPref, i2rPref
		if s.role == "initiator" {
			nextTxAEAD, nextRxAEAD = i2rAEAD, r2iAEAD
			nextTxPref, nextRxPref = i2rPref, r2iPref
		}
		s.nextRx = &spqrNextRx{epoch: nextEpoch, aead: nextRxAEAD, prefix: nextRxPref, rootKey: nextRoot}
		s.publishDgramRx(nextRxAEAD, nextRxPref)
		s.rkMu.Unlock()

		respPayload := make([]byte, 0, len(hqcCt)+32)
		respPayload = append(respPayload, hqcCt...)
		respPayload = append(respPayload, nonce2...)
		s.txMu.Lock()
		err = s.sendFrameLocked(MsgRekeyResp, 0, respPayload)
		if err == nil {
			s.txEpoch = nextEpoch
			s.txSeq = 0
			s.txAEAD = nextTxAEAD
			s.txPrefix = nextTxPref
			s.publishDgramTx(nextTxAEAD, nextTxPref)
		}
		s.txMu.Unlock()
		return err
	}
	offKem := 32
	offHqc := offKem + mlkem1024.PublicKeySize
	offNonce := offHqc + HQC256PKBytes
	wantLen := offNonce + 32
	if len(pt) != wantLen {
		return fmt.Errorf("invalid SPQR rekey init length: %d", len(pt))
	}
	initXPub, err := ecdh.X25519().NewPublicKey(pt[:32])
	if err != nil {
		return err
	}
	var kemPk mlkem1024.PublicKey
	if err := kemPk.Unpack(pt[offKem:offHqc]); err != nil {
		return err
	}
	hqcPk := pt[offHqc:offNonce]
	nonce1 := pt[offNonce:]

	ephX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	xShared, err := ephX.ECDH(initXPub)
	if err != nil {
		return err
	}
	defer zeroBytes(xShared)

	var mSeed [mlkem1024.EncapsulationSeedSize]byte
	if _, err := io.ReadFull(rand.Reader, mSeed[:]); err != nil {
		return err
	}
	ct := make([]byte, mlkem1024.CiphertextSize)
	kemShared := make([]byte, mlkem1024.SharedKeySize)
	kemPk.EncapsulateTo(ct, kemShared, mSeed[:])
	zeroBytes(mSeed[:])
	defer zeroBytes(kemShared)

	hqcCt, hqcShared, err := HQC256Encaps(hqcPk)
	if err != nil {
		return err
	}
	defer zeroBytes(hqcShared)

	nonce2 := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, nonce2); err != nil {
		return err
	}

	s.rkMu.Lock()
	nextEpoch := s.rxEpoch + 1
	nextRoot, i2rAEAD, r2iAEAD, i2rPref, r2iPref, err := deriveSpqrEpoch(s.rootKey, xShared, kemShared, hqcShared, initXPub.Bytes(), ephX.PublicKey().Bytes(), ct, hqcCt, nonce1, nonce2, nextEpoch)
	if err != nil {
		s.rkMu.Unlock()
		return err
	}
	nextTxAEAD, nextRxAEAD := r2iAEAD, i2rAEAD
	nextTxPref, nextRxPref := r2iPref, i2rPref
	if s.role == "initiator" {
		nextTxAEAD, nextRxAEAD = i2rAEAD, r2iAEAD
		nextTxPref, nextRxPref = i2rPref, r2iPref
	}
	s.nextRx = &spqrNextRx{epoch: nextEpoch, aead: nextRxAEAD, prefix: nextRxPref, rootKey: nextRoot}
	s.publishDgramRx(nextRxAEAD, nextRxPref)
	s.rkMu.Unlock()

	respPayload := make([]byte, 0, 32+len(ct)+len(hqcCt)+32)
	respPayload = append(respPayload, ephX.PublicKey().Bytes()...)
	respPayload = append(respPayload, ct...)
	respPayload = append(respPayload, hqcCt...)
	respPayload = append(respPayload, nonce2...)

	// Atomically send MsgRekeyResp under old epoch and switch TX to nextEpoch!
	s.txMu.Lock()
	err = s.sendFrameLocked(MsgRekeyResp, 0, respPayload)
	if err == nil {
		s.txEpoch = nextEpoch
		s.txSeq = 0
		s.txAEAD = nextTxAEAD
		s.txPrefix = nextTxPref
		s.publishDgramTx(nextTxAEAD, nextTxPref)
	}
	s.txMu.Unlock()
	return err
}

func (s *Session) handleRekeyRespLocked(pt []byte) error {
	if s.PureNonLattice {
		wantLen := HQC256CTBytes + 32
		if len(pt) != wantLen {
			return fmt.Errorf("invalid pure non-lattice SPQR rekey resp length: %d", len(pt))
		}
		s.rkMu.Lock()
		pending := s.pendingRekey
		if pending == nil {
			s.rkMu.Unlock()
			return errors.New("unexpected SPQR rekey response")
		}
		ephHqcCopy := append([]byte(nil), pending.ephHqc...)
		rootCopy := append([]byte(nil), s.rootKey...)
		s.rkMu.Unlock()
		defer func() {
			zeroBytes(ephHqcCopy)
			s.rkMu.Lock()
			if s.pendingRekey == pending {
				zeroBytes(pending.ephHqc)
				s.pendingRekey = nil
			}
			s.rkMu.Unlock()
		}()
		hqcCt := pt[:HQC256CTBytes]
		nonce2 := pt[HQC256CTBytes:]
		hqcShared, err := HQC256Decaps(hqcCt, ephHqcCopy)
		if err != nil {
			zeroBytes(rootCopy)
			return err
		}
		defer zeroBytes(hqcShared)

		nextEpoch := s.rxEpoch + 1
		nextRoot, i2rAEAD, r2iAEAD, i2rPref, r2iPref, err := deriveSpqrEpochPureNonLattice(rootCopy, hqcShared, hqcCt, pending.nonce1, nonce2, nextEpoch)
		zeroBytes(rootCopy)
		if err != nil {
			return err
		}
		nextTxAEAD, nextRxAEAD := i2rAEAD, r2iAEAD
		nextTxPref, nextRxPref := i2rPref, r2iPref
		if s.role == "responder" {
			nextTxAEAD, nextRxAEAD = r2iAEAD, i2rAEAD
			nextTxPref, nextRxPref = r2iPref, i2rPref
		}
		s.rxEpoch = nextEpoch
		s.rxHighest = -1
		s.rxHighestU64 = 0
		s.rxHighestSet = false
		s.rxAEAD = nextRxAEAD
		s.rxPrefix = nextRxPref
		s.publishDgramRx(nextRxAEAD, nextRxPref)

		s.txMu.Lock()
		s.txEpoch = nextEpoch
		s.txSeq = 0
		s.txAEAD = nextTxAEAD
		s.txPrefix = nextTxPref
		s.publishDgramTx(nextTxAEAD, nextTxPref)
		// Immediately commit nextEpoch on the control stream so Responder promotes s.rxEpoch
		// and s.rootKey even when 100% of L3 data traffic travels over :8444/udp!
		_ = s.sendFrameLocked(MsgPadding, 0, nil)
		s.txMu.Unlock()

		s.rkMu.Lock()
		zeroBytes(s.rootKey)
		s.rootKey = nextRoot
		s.rekeyCount.Add(1)
		s.rkMu.Unlock()
		return nil
	}
	offKem := 32
	offHqc := offKem + mlkem1024.CiphertextSize
	offNonce := offHqc + HQC256CTBytes
	wantLen := offNonce + 32
	if len(pt) != wantLen {
		return fmt.Errorf("invalid SPQR rekey resp length: %d", len(pt))
	}
	s.rkMu.Lock()
	pending := s.pendingRekey
	if pending == nil {
		s.rkMu.Unlock()
		return errors.New("unexpected SPQR rekey response")
	}
	ephHqcCopy := append([]byte(nil), pending.ephHqc...)
	rootCopy := append([]byte(nil), s.rootKey...)
	s.rkMu.Unlock()
	defer func() {
		zeroBytes(ephHqcCopy)
		s.rkMu.Lock()
		if s.pendingRekey == pending {
			zeroBytes(pending.ephHqc)
			s.pendingRekey = nil
		}
		s.rkMu.Unlock()
	}()

	respXPub, err := ecdh.X25519().NewPublicKey(pt[:32])
	if err != nil {
		return err
	}
	xShared, err := pending.ephX.ECDH(respXPub)
	if err != nil {
		return err
	}
	defer zeroBytes(xShared)

	kemShared := make([]byte, mlkem1024.SharedKeySize)
	pending.ephKem.DecapsulateTo(kemShared, pt[offKem:offHqc])
	defer zeroBytes(kemShared)

	hqcShared, err := HQC256Decaps(pt[offHqc:offNonce], ephHqcCopy)
	if err != nil {
		return err
	}
	defer zeroBytes(hqcShared)
	nonce2 := pt[offNonce:]

	nextEpoch := s.rxEpoch + 1
	nextRoot, i2rAEAD, r2iAEAD, i2rPref, r2iPref, err := deriveSpqrEpoch(rootCopy, xShared, kemShared, hqcShared, pending.ephX.PublicKey().Bytes(), respXPub.Bytes(), pt[offKem:offHqc], pt[offHqc:offNonce], pending.nonce1, nonce2, nextEpoch)
	zeroBytes(rootCopy)
	if err != nil {
		return err
	}
	nextTxAEAD, nextRxAEAD := i2rAEAD, r2iAEAD
	nextTxPref, nextRxPref := i2rPref, r2iPref
	if s.role == "responder" {
		nextTxAEAD, nextRxAEAD = r2iAEAD, i2rAEAD
		nextTxPref, nextRxPref = r2iPref, i2rPref
	}

	// Responder switched its TX immediately after sending MsgRekeyResp, so switch RX now
	s.rxEpoch = nextEpoch
	s.rxHighest = -1
	s.rxHighestU64 = 0
	s.rxHighestSet = false
	s.rxAEAD = nextRxAEAD
	s.rxPrefix = nextRxPref
	s.publishDgramRx(nextRxAEAD, nextRxPref)

	// Switch Initiator TX immediately to nextEpoch and commit on control stream
	s.txMu.Lock()
	s.txEpoch = nextEpoch
	s.txSeq = 0
	s.txAEAD = nextTxAEAD
	s.txPrefix = nextTxPref
	s.publishDgramTx(nextTxAEAD, nextTxPref)
	_ = s.sendFrameLocked(MsgPadding, 0, nil)
	s.txMu.Unlock()

	s.rkMu.Lock()
	zeroBytes(s.rootKey)
	s.rootKey = nextRoot
	s.rkMu.Unlock()

	s.rekeyCount.Add(1)
	return nil
}

// RecvFrame reads, authenticates, replay-checks, and unpads a multiplexed frame.
// Transparently handles DAITA decoy padding frames and SPQR post-quantum epoch ratchets.
func (s *Session) RecvFrame() (msgType byte, streamID uint32, payload []byte, wireCipherLen int, err error) {
	s.rxMu.Lock()
	defer s.rxMu.Unlock()

	rxSrc := io.Reader(s.conn)
	if s.rxReader != nil {
		rxSrc = s.rxReader
	}
	for {
		var hdr [binHeaderLen]byte
		if _, err = io.ReadFull(rxSrc, hdr[:]); err != nil {
			return 0, 0, nil, 0, err
		}
		flags := hdr[0]
		msgType = hdr[1]
		streamID = binary.BigEndian.Uint32(hdr[2:6])
		epoch := binary.BigEndian.Uint32(hdr[6:10])
		seq := binary.BigEndian.Uint64(hdr[10:18])
		cLen := binary.BigEndian.Uint32(hdr[18:22])

		// Validate ciphertext length before allocation (tightly bounded for padded sessions)
		maxLen := uint32(MaxWireFrame)
		if s.padCells && flags == 1 {
			maxLen = uint32(CellSize + 64)
		}
		if cLen == 0 || cLen > maxLen {
			return 0, 0, nil, 0, fmt.Errorf("invalid cipher length: %d", cLen)
		}

		// Select candidate AEAD WITHOUT mutating session state until AEAD authentication succeeds!
		var useAEAD cipher.AEAD
		var usePrefix [4]byte
		promoting := false
		if epoch == s.rxEpoch {
			if s.rxHighestSet {
				if seq <= s.rxHighestU64 {
					return 0, 0, nil, 0, fmt.Errorf("replay rejected: seq=%d highest=%d", seq, s.rxHighestU64)
				}
			} else if s.rxHighest >= 0 && seq <= uint64(s.rxHighest) {
				return 0, 0, nil, 0, fmt.Errorf("replay rejected: seq=%d highest=%d", seq, uint64(s.rxHighest))
			}
			useAEAD = s.rxAEAD
			usePrefix = s.rxPrefix
		} else {
			s.rkMu.Lock()
			if s.nextRx != nil && epoch == s.nextRx.epoch {
				useAEAD = s.nextRx.aead
				usePrefix = s.nextRx.prefix
				promoting = true
				s.rkMu.Unlock()
			} else {
				s.rkMu.Unlock()
				return 0, 0, nil, 0, fmt.Errorf("epoch mismatch: got %d want %d", epoch, s.rxEpoch)
			}
		}

		if cap(s.rxCtBuf) < int(cLen) {
			s.rxCtBuf = make([]byte, cLen)
		}
		ct := s.rxCtBuf[:cLen]
		if _, err = io.ReadFull(rxSrc, ct); err != nil {
			return 0, 0, nil, 0, err
		}

		var nonce [12]byte
		copy(nonce[:4], usePrefix[:])
		binary.BigEndian.PutUint64(nonce[4:], seq)

		pt, err := useAEAD.Open(nil, nonce[:], ct, hdr[:18])
		if err != nil {
			return 0, 0, nil, 0, fmt.Errorf("AEAD authentication failed: %w", err)
		}
		// Only promote SPQR RX epoch AFTER AEAD authentication passes!
		if promoting {
			s.rkMu.Lock()
			if s.nextRx != nil && epoch == s.nextRx.epoch {
				s.rxEpoch = s.nextRx.epoch
				s.rxAEAD = s.nextRx.aead
				s.rxPrefix = s.nextRx.prefix
				s.publishDgramRx(s.nextRx.aead, s.nextRx.prefix)
				zeroBytes(s.rootKey)
				s.rootKey = s.nextRx.rootKey
				s.nextRx = nil
				s.rxHighest = -1
				s.rxHighestU64 = 0
				s.rxHighestSet = false
				s.rekeyCount.Add(1)
			}
			s.rkMu.Unlock()
		}
		s.rxHighestU64 = seq
		s.rxHighestSet = true
		if seq > math.MaxInt64 {
			s.rxHighest = math.MaxInt64
		} else {
			s.rxHighest = int64(seq)
		}

		if flags == 1 {
			if len(pt) < 4 {
				return 0, 0, nil, 0, errors.New("truncated padded cell")
			}
			realLen := binary.BigEndian.Uint32(pt[:4])
			if int(realLen)+4 > len(pt) {
				return 0, 0, nil, 0, errors.New("corrupt cell padding length")
			}
			pt = pt[4 : 4+realLen]
		}

		switch msgType {
		case MsgPadding:
			s.daitaRxCells.Add(1)
			continue
		case MsgRekeyInit:
			if err := s.handleRekeyInitLocked(pt); err != nil {
				return 0, 0, nil, 0, err
			}
			continue
		case MsgRekeyResp:
			if err := s.handleRekeyRespLocked(pt); err != nil {
				return 0, 0, nil, 0, err
			}
			continue
		default:
			return msgType, streamID, pt, int(cLen), nil
		}
	}
}

func (s *Session) Close() error {
	// Close underlying transport FIRST so any goroutine blocked in SendFrame/RecvFrame
	// unblocks and releases txMu before we zeroize session keys (prevents Close deadlock!).
	err := s.conn.Close()

	s.rkMu.Lock()
	zeroBytes(s.rootKey)
	s.rootKey = nil
	if s.pendingRekey != nil {
		zeroBytes(s.pendingRekey.ephHqc)
		s.pendingRekey = nil
	}
	if s.nextRx != nil {
		zeroBytes(s.nextRx.rootKey)
		s.nextRx = nil
	}
	s.rkMu.Unlock()

	s.txMu.Lock()
	zeroBytes(s.txPrefix[:])
	s.txMu.Unlock()

	return err
}
