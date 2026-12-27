package qveil

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"golang.org/x/crypto/chacha20poly1305"
)

// ============================================================================
// Q-VEIL ZERO-LATTICE-SPOF POST-QUANTUM SPHINX MIXNET (GPA DEFENSE)
//
// Defends against a Global Passive Adversary (GPA) monitoring ALL links simultaneously
// while preserving strict Zero-Lattice-SPOF post-quantum security at EVERY hop:
//
// 1. Triple-Family Hybrid PQ Encapsulation per Hop:
//    - Classical X25519 (32 B)
//    - Lattice FIPS-203 ML-KEM-1024 (1568 B)
//    - Code-Based NIST IR 8545 HQC-256 (14421 B, constant-time FO implicit rejection)
//    Even if BOTH ECC AND Lattices are broken, HQC-256 protects every hop!
// 2. Bitwise-Constant Wire Packet Size: Every on-the-wire mix packet is padded to
//    EXACTLY `PQMixWireSize` (65536 bytes / 64 KiB) at every hop.
// 3. Epoch-Bound O(1)-RAM Replay Barrier: Every packet binds a 30-minute MixEpoch
//    in its AEAD AAD; nodes reject expired epochs and maintain a 2-bucket rotating
//    SHA3-256 replay cache so RAM never grows unboundedly over months of uptime!
// 4. Cryptographically Random Poisson Per-Hop Mixing Delay: Exp(lambda) drawn from crypto/rand.
// ============================================================================

const (
	// PQMixWireSize is the exact constant wire size of every Zero-Lattice-SPOF PQ-Sphinx packet (64 KiB).
	// Fits 3 nested (X25519 + ML-KEM-1024 + HQC-256 + AEAD) layers (~48.5 KiB) + payload + CSPRNG padding!
	PQMixWireSize = 65536

	mixEpochSeconds = 1800 // 30-minute rotating replay epoch window
	mixFlagForward  = byte(0x01)
	mixFlagDeliver  = byte(0x02)
	mixHeaderBytes  = 8 + 32 + mlkem1024.CiphertextSize + HQC256CTBytes + 2 // epoch(8) + X25519(32) + MLKEM(1568) + HQC256(14421) + ctLen(2)
)

// CurrentMixEpoch returns the current 30-minute UTC Mixnet replay-window epoch.
func CurrentMixEpoch(now time.Time) uint64 {
	return uint64(now.UTC().Unix() / mixEpochSeconds)
}

// MixNodeKeys holds a Mixnet node's triple-family hybrid PQ encapsulation keypair (X25519 + ML-KEM-1024 + HQC-256).
type MixNodeKeys struct {
	NodeIDHex string
	X25519SK  *ecdh.PrivateKey
	X25519PK  *ecdh.PublicKey
	MLKEMSK   *mlkem1024.PrivateKey
	MLKEMPK   *mlkem1024.PublicKey
	HQCSK     []byte
	HQCPK     []byte
}

// MixNodePub describes a public Zero-Lattice-SPOF Mixnet hop for route construction.
type MixNodePub struct {
	Addr         string
	NodeIDHex    string
	X25519Pub    []byte
	MLKEM1024Pub []byte
	HQC256Pub    []byte
}

func GenerateMixNodeKeys() (*MixNodeKeys, error) {
	xSK, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mlPK, mlSK, err := mlkem1024.GenerateKeyPair(rand.Reader)
	if err != nil {
		return nil, err
	}
	hqcPK, hqcSK, err := HQC256Keygen()
	if err != nil {
		return nil, fmt.Errorf("mixnode HQC-256 keygen: %w", err)
	}
	mlPKBytes, _ := mlPK.MarshalBinary()
	h := sha3.New256()
	h.Write([]byte("qveil-mixnode-v2-zero-lattice-spof:"))
	h.Write(xSK.PublicKey().Bytes())
	h.Write(mlPKBytes)
	h.Write(hqcPK)
	return &MixNodeKeys{
		NodeIDHex: hex.EncodeToString(h.Sum(nil)),
		X25519SK:  xSK,
		X25519PK:  xSK.PublicKey(),
		MLKEMSK:   mlSK,
		MLKEMPK:   mlPK,
		HQCSK:     hqcSK,
		HQCPK:     hqcPK,
	}, nil
}

func (k *MixNodeKeys) Public(addr string) MixNodePub {
	mlBytes, _ := k.MLKEMPK.MarshalBinary()
	return MixNodePub{
		Addr:         addr,
		NodeIDHex:    k.NodeIDHex,
		X25519Pub:    append([]byte(nil), k.X25519PK.Bytes()...),
		MLKEM1024Pub: mlBytes,
		HQC256Pub:    append([]byte(nil), k.HQCPK...),
	}
}

// DeriveMixHopKeys derives deterministic AEAD key, nonce, and single-use replay tag from triple-family KEM secrets.
func DeriveMixHopKeys(epoch uint64, xSS, mlSS, hqcSS, xEphPub, mlCT, hqcCT []byte) (aeadKey [32]byte, nonce [12]byte, replayTag [32]byte) {
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], epoch)

	h := sha3.New256()
	h.Write([]byte("qveil-mix-key-v2:"))
	h.Write(epBuf[:])
	h.Write(xSS)
	h.Write(mlSS)
	h.Write(hqcSS)
	h.Write(xEphPub)
	h.Write(mlCT)
	h.Write(hqcCT)
	copy(aeadKey[:], h.Sum(nil))

	hn := sha3.New256()
	hn.Write([]byte("qveil-mix-nonce-v2:"))
	hn.Write(aeadKey[:])
	copy(nonce[:], hn.Sum(nil)[:12])

	hr := sha3.New256()
	hr.Write([]byte("qveil-mix-replay-v2:"))
	hr.Write(epBuf[:])
	hr.Write(xEphPub)
	hr.Write(mlCT)
	hr.Write(hqcCT)
	copy(replayTag[:], hr.Sum(nil))
	return aeadKey, nonce, replayTag
}

// MixHopSpec configures one hop in a multi-hop Zero-Lattice-SPOF PQ-Sphinx Mixnet route.
type MixHopSpec struct {
	Node    MixNodePub
	DelayMs uint16 // Per-hop Poisson mixing delay in milliseconds
}

func wrapMixLayer(epoch uint64, hop MixHopSpec, flag byte, nextAddr string, innerBody []byte) ([]byte, error) {
	peerXPK, err := ecdh.X25519().NewPublicKey(hop.Node.X25519Pub)
	if err != nil {
		return nil, fmt.Errorf("invalid hop X25519 pubkey: %w", err)
	}
	var peerMLPK mlkem1024.PublicKey
	if err := peerMLPK.Unpack(hop.Node.MLKEM1024Pub); err != nil {
		return nil, fmt.Errorf("invalid hop ML-KEM-1024 pubkey: %w", err)
	}
	if len(hop.Node.HQC256Pub) != HQC256PKBytes {
		return nil, fmt.Errorf("invalid hop HQC-256 pubkey length: %d", len(hop.Node.HQC256Pub))
	}

	ephXSK, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	xSS, err := ephXSK.ECDH(peerXPK)
	if err != nil {
		return nil, err
	}
	mlCT := make([]byte, mlkem1024.CiphertextSize)
	mlSS := make([]byte, mlkem1024.SharedKeySize)
	var mlSeed [32]byte
	if _, err := io.ReadFull(rand.Reader, mlSeed[:]); err != nil {
		return nil, err
	}
	peerMLPK.EncapsulateTo(mlCT, mlSS, mlSeed[:])

	hqcCT, hqcSS, err := HQC256Encaps(hop.Node.HQC256Pub)
	if err != nil {
		return nil, fmt.Errorf("hop HQC-256 encaps: %w", err)
	}
	defer zeroBytes(hqcSS)

	xEphPub := ephXSK.PublicKey().Bytes()
	aeadKey, nonce, _ := DeriveMixHopKeys(epoch, xSS, mlSS, hqcSS, xEphPub, mlCT, hqcCT)
	defer zeroBytes(aeadKey[:])
	aead, err := chacha20poly1305.New(aeadKey[:])
	if err != nil {
		return nil, err
	}

	addrBytes := []byte(nextAddr)
	if len(addrBytes) > 255 {
		return nil, errors.New("mix nextAddr exceeds 255 bytes")
	}
	pt := make([]byte, 1+2+1+len(addrBytes)+2+len(innerBody))
	pt[0] = flag
	binary.BigEndian.PutUint16(pt[1:3], hop.DelayMs)
	pt[3] = byte(len(addrBytes))
	copy(pt[4:4+len(addrBytes)], addrBytes)
	off := 4 + len(addrBytes)
	binary.BigEndian.PutUint16(pt[off:off+2], uint16(len(innerBody)))
	copy(pt[off+2:], innerBody)

	// Full header [0..mixHeaderBytes) including ctLen is authenticated as AEAD AAD
	// (binds epoch + all 3 KEM ciphertexts + exact ciphertext length to defeat truncation DoS!).
	ctLen := len(pt) + chacha20poly1305.Overhead
	if mixHeaderBytes+ctLen > PQMixWireSize {
		return nil, fmt.Errorf("PQ mix packet overflow (%d > %d): reduce payload or hop count", mixHeaderBytes+ctLen, PQMixWireSize)
	}
	hdr := make([]byte, mixHeaderBytes)
	binary.BigEndian.PutUint64(hdr[0:8], epoch)
	copy(hdr[8:40], xEphPub)
	copy(hdr[40:40+mlkem1024.CiphertextSize], mlCT)
	copy(hdr[40+mlkem1024.CiphertextSize:40+mlkem1024.CiphertextSize+HQC256CTBytes], hqcCT)
	binary.BigEndian.PutUint16(hdr[mixHeaderBytes-2:mixHeaderBytes], uint16(ctLen))

	ct := aead.Seal(nil, nonce[:], pt, hdr[:mixHeaderBytes])

	pkt := make([]byte, PQMixWireSize)
	copy(pkt[0:mixHeaderBytes], hdr)
	copy(pkt[mixHeaderBytes:mixHeaderBytes+len(ct)], ct)
	if _, err := io.ReadFull(rand.Reader, pkt[mixHeaderBytes+len(ct):]); err != nil {
		return nil, err
	}
	return pkt, nil
}

// SamplePoissonDelayMs draws a cryptographically random exponential delay Exp(meanMs) for Loopix-style mixing.
func SamplePoissonDelayMs(meanMs float64) uint16 {
	if meanMs <= 0 {
		return 0
	}
	var b [8]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	u := (float64(binary.BigEndian.Uint64(b[:])>>11) + 1.0) / float64(uint64(1)<<53)
	d := -meanMs * math.Log(u)
	if d > 30000 {
		d = 30000
	}
	if d < 1 {
		d = 1
	}
	return uint16(d)
}

// BuildPQMixPacket constructs a layered, fixed-size 65536-byte Zero-Lattice-SPOF PQ-Sphinx packet
// bound to the current 30-minute replay epoch.
func BuildPQMixPacket(hops []MixHopSpec, payload []byte) ([]byte, error) {
	return BuildPQMixPacketAtEpoch(CurrentMixEpoch(time.Now()), hops, payload)
}

// BuildPQMixPacketAtEpoch constructs a PQ-Sphinx packet bound to a specific MixEpoch (for tests & clock-skew checks).
func BuildPQMixPacketAtEpoch(epoch uint64, hops []MixHopSpec, payload []byte) ([]byte, error) {
	if len(hops) == 0 || len(hops) > 3 {
		return nil, errors.New("Zero-Lattice-SPOF PQ-Sphinx mixnet supports 1..3 hops inside 65536-byte constant packets")
	}
	if len(payload) == 0 || len(payload) > 4096 {
		return nil, errors.New("mixnet payload must be 1..4096 bytes")
	}

	inner := payload
	for i := len(hops) - 1; i >= 0; i-- {
		flag := mixFlagDeliver
		nextAddr := ""
		if i < len(hops)-1 {
			flag = mixFlagForward
			nextAddr = hops[i+1].Node.Addr
		}
		wrapped, err := wrapMixLayer(epoch, hops[i], flag, nextAddr, inner)
		if err != nil {
			return nil, fmt.Errorf("wrap mix hop %d: %w", i, err)
		}
		if i > 0 {
			ctLen := int(binary.BigEndian.Uint16(wrapped[mixHeaderBytes-2 : mixHeaderBytes]))
			inner = wrapped[:mixHeaderBytes+ctLen]
		} else {
			inner = wrapped
		}
	}
	return inner, nil
}

// MixNodeServer is a RAM-only Zero-Lattice-SPOF Mixnet relay with bounded-RAM epoch replay defense & Poisson mixing.
type MixNodeServer struct {
	Keys            *MixNodeKeys
	Listener        net.Listener
	DeliveryHandler func(payload []byte)

	mu             sync.Mutex
	activeEpoch    uint64
	currReplay     map[[32]byte]struct{}
	prevReplay     map[[32]byte]struct{}
	prevPrevReplay map[[32]byte]struct{}
	closed         atomic.Bool
	Forwarded      atomic.Uint64
	Delivered      atomic.Uint64
	ReplaysBlocked atomic.Uint64
	ExpiredBlocked atomic.Uint64
}

func StartMixNode(listenAddr string, deliveryHandler func(payload []byte)) (*MixNodeServer, error) {
	keys, err := GenerateMixNodeKeys()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	m := &MixNodeServer{
		Keys:            keys,
		Listener:        ln,
		DeliveryHandler: deliveryHandler,
		activeEpoch:     CurrentMixEpoch(time.Now()),
		currReplay:      make(map[[32]byte]struct{}),
		prevReplay:      make(map[[32]byte]struct{}),
		prevPrevReplay:  make(map[[32]byte]struct{}),
	}
	go m.acceptLoop()
	return m, nil
}

func (m *MixNodeServer) Public() MixNodePub {
	return m.Keys.Public(m.Listener.Addr().String())
}

func (m *MixNodeServer) Close() error {
	m.closed.Store(true)
	return m.Listener.Close()
}

func (m *MixNodeServer) acceptLoop() {
	for {
		c, err := m.Listener.Accept()
		if err != nil {
			return
		}
		go m.handlePacketConn(c)
	}
}

func (m *MixNodeServer) handlePacketConn(c net.Conn) {
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(8 * time.Second))
	pkt := make([]byte, PQMixWireSize)
	if _, err := io.ReadFull(c, pkt); err != nil {
		return
	}
	_ = m.ProcessPacket(pkt)
}

func (m *MixNodeServer) checkAndBurnReplay(pktEpoch uint64, tag [32]byte) error {
	nowEpoch := CurrentMixEpoch(time.Now())
	if pktEpoch+1 < nowEpoch || pktEpoch > nowEpoch+1 {
		m.ExpiredBlocked.Add(1)
		return fmt.Errorf("FAIL-CLOSED: mix packet epoch %d outside valid window [%d..%d]", pktEpoch, nowEpoch-1, nowEpoch+1)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if nowEpoch > m.activeEpoch {
		switch nowEpoch - m.activeEpoch {
		case 1:
			m.prevPrevReplay = m.prevReplay
			m.prevReplay = m.currReplay
		case 2:
			m.prevPrevReplay = m.currReplay
			m.prevReplay = make(map[[32]byte]struct{})
		default:
			m.prevPrevReplay = make(map[[32]byte]struct{})
			m.prevReplay = make(map[[32]byte]struct{})
		}
		m.currReplay = make(map[[32]byte]struct{})
		m.activeEpoch = nowEpoch
	}
	if _, ok := m.currReplay[tag]; ok {
		m.ReplaysBlocked.Add(1)
		return errors.New("FAIL-CLOSED: mix packet replay blocked (current epoch)")
	}
	if _, ok := m.prevReplay[tag]; ok {
		m.ReplaysBlocked.Add(1)
		return errors.New("FAIL-CLOSED: mix packet replay blocked (previous epoch)")
	}
	if _, ok := m.prevPrevReplay[tag]; ok {
		m.ReplaysBlocked.Add(1)
		return errors.New("FAIL-CLOSED: mix packet replay blocked (t-2 epoch)")
	}
	if pktEpoch < m.activeEpoch {
		m.prevReplay[tag] = struct{}{}
	} else {
		m.currReplay[tag] = struct{}{}
	}
	return nil
}

// ProcessPacket peels one triple-family (X25519 + ML-KEM-1024 + HQC-256) layer, enforces epoch-bound
// replay protection, applies Poisson delay, and forwards an exact 65536-byte packet (or delivers).
func (m *MixNodeServer) ProcessPacket(pkt []byte) error {
	if len(pkt) != PQMixWireSize {
		return fmt.Errorf("invalid mix packet length: got %d want %d", len(pkt), PQMixWireSize)
	}
	pktEpoch := binary.BigEndian.Uint64(pkt[0:8])
	nowEpoch := CurrentMixEpoch(time.Now())
	if pktEpoch+1 < nowEpoch || pktEpoch > nowEpoch+1 {
		m.ExpiredBlocked.Add(1)
		return fmt.Errorf("FAIL-CLOSED: mix packet epoch %d expired/future (now %d)", pktEpoch, nowEpoch)
	}

	xEphPubBytes := pkt[8:40]
	mlCT := pkt[40 : 40+mlkem1024.CiphertextSize]
	hqcCT := pkt[40+mlkem1024.CiphertextSize : 40+mlkem1024.CiphertextSize+HQC256CTBytes]
	ctLen := int(binary.BigEndian.Uint16(pkt[mixHeaderBytes-2 : mixHeaderBytes]))
	if ctLen < chacha20poly1305.Overhead+6 || mixHeaderBytes+ctLen > PQMixWireSize {
		return errors.New("malformed mix packet ciphertext length")
	}
	ct := pkt[mixHeaderBytes : mixHeaderBytes+ctLen]

	ephPK, err := ecdh.X25519().NewPublicKey(xEphPubBytes)
	if err != nil {
		return err
	}
	xSS, err := m.Keys.X25519SK.ECDH(ephPK)
	if err != nil {
		return err
	}
	mlSS := make([]byte, mlkem1024.SharedKeySize)
	m.Keys.MLKEMSK.DecapsulateTo(mlSS, mlCT)

	hqcSS, err := HQC256Decaps(hqcCT, m.Keys.HQCSK)
	if err != nil {
		return fmt.Errorf("mix HQC-256 decaps: %w", err)
	}
	defer zeroBytes(hqcSS)

	aeadKey, nonce, replayTag := DeriveMixHopKeys(pktEpoch, xSS, mlSS, hqcSS, xEphPubBytes, mlCT, hqcCT)
	defer zeroBytes(aeadKey[:])

	aead, err := chacha20poly1305.New(aeadKey[:])
	if err != nil {
		return err
	}
	pt, err := aead.Open(nil, nonce[:], ct, pkt[:mixHeaderBytes])
	if err != nil {
		return errors.New("mix layer AEAD authentication failed (tampered or wrong hop)")
	}

	if err := m.checkAndBurnReplay(pktEpoch, replayTag); err != nil {
		return err
	}

	if len(pt) < 6 {
		return errors.New("truncated mix plaintext")
	}
	flag := pt[0]
	delayMs := binary.BigEndian.Uint16(pt[1:3])
	addrLen := int(pt[3])
	if 4+addrLen+2 > len(pt) {
		return errors.New("truncated mix routing header")
	}
	nextAddr := string(pt[4 : 4+addrLen])
	bodyOff := 4 + addrLen
	bodyLen := int(binary.BigEndian.Uint16(pt[bodyOff : bodyOff+2]))
	if bodyOff+2+bodyLen > len(pt) {
		return errors.New("truncated mix body")
	}
	body := pt[bodyOff+2 : bodyOff+2+bodyLen]

	if delayMs > 0 {
		time.Sleep(time.Duration(delayMs) * time.Millisecond)
	}

	switch flag {
	case mixFlagForward:
		if len(body) > PQMixWireSize {
			return errors.New("forwarded mix body exceeds wire size")
		}
		outPkt := make([]byte, PQMixWireSize)
		copy(outPkt, body)
		if len(body) < PQMixWireSize {
			_, _ = io.ReadFull(rand.Reader, outPkt[len(body):])
		}
		// Anti-SSRF on mix forwarding: block private LANs & cloud metadata on public mixnodes
		mHost, mPortStr, sErr := net.SplitHostPort(nextAddr)
		if sErr != nil {
			return errors.New("invalid mix nextAddr")
		}
		mPort := 0
		for _, ch := range mPortStr {
			if ch < '0' || ch > '9' {
				return errors.New("invalid mix nextAddr port")
			}
			mPort = mPort*10 + int(ch-'0')
		}
		lHost, _, _ := net.SplitHostPort(m.Listener.Addr().String())
		isLocalMix := lHost == "127.0.0.1" || lHost == "::1" || lHost == "localhost"
		resolvedNextIP, vErr := ValidateExitTarget(mHost, mPort, ExitPolicy{AllowLoopback: isLocalMix, BlockSMTPPort25: true})
		if vErr != nil {
			return fmt.Errorf("mix forward blocked by egress policy: %w", vErr)
		}
		if err := SendPQMixPacket(net.JoinHostPort(resolvedNextIP, mPortStr), outPkt); err != nil {
			return err
		}
		m.Forwarded.Add(1)
		return nil

	case mixFlagDeliver:
		m.Delivered.Add(1)
		if m.DeliveryHandler != nil {
			m.DeliveryHandler(append([]byte(nil), body...))
		}
		return nil

	default:
		return errors.New("unknown mix routing flag")
	}
}

// SendPQMixPacket transmits an exact 65536-byte Zero-Lattice-SPOF PQ-Sphinx packet to the entry Mixnet node.
func SendPQMixPacket(entryAddr string, pkt []byte) error {
	if len(pkt) != PQMixWireSize {
		return fmt.Errorf("mix packet must be exact %d bytes", PQMixWireSize)
	}
	c, err := net.DialTimeout("tcp", entryAddr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetWriteDeadline(time.Now().Add(8 * time.Second))
	_, err = c.Write(pkt)
	return err
}
