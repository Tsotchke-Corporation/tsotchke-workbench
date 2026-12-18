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
// Q-VEIL POST-QUANTUM SPHINX-STYLE MIXNET (GLOBAL PASSIVE ADVERSARY DEFENSE)
//
// Defends against a Global Passive Adversary (GPA) monitoring ALL links simultaneously
// (ideal for anonymous messaging, whistleblowing, voting, and MEV-shielded Solana RPC):
//
// 1. Layered Hybrid PQ Encapsulation: Each hop has an independent ML-KEM-1024 + X25519
//    key encapsulation protecting a ChaCha20-Poly1305 AEAD routing header + nested body.
// 2. Bitwise-Constant Wire Packet Size: Every on-the-wire mix packet is padded to
//    EXACTLY `PQMixWireSize` (8192 bytes) at every hop — zero length correlation!
// 3. Per-Hop Single-Use Replay Barrier: SHA3-256 digest of each hop's KEM ciphertext is
//    burned atomically in RAM so replaying a captured packet is dropped fail-closed.
// 4. Cryptographically Random Poisson Per-Hop Mixing Delay: Each node holds packets
//    for an independent Exp(lambda) duration drawn from crypto/rand, destroying timing
//    correlation across hops.
// ============================================================================

const (
	// PQMixWireSize is the exact constant wire size of every PQ-Sphinx Mixnet packet (8 KiB).
	// Holds 3 nested ML-KEM-1024 (1568 B) + X25519 (32 B) + AEAD envelopes + payload with constant padding!
	PQMixWireSize = 8192

	mixFlagForward byte = 0x01
	mixFlagDeliver byte = 0x02
)

// MixNodeKeys holds a Mixnet node's hybrid post-quantum encapsulation keypair (ML-KEM-1024 + X25519).
type MixNodeKeys struct {
	NodeIDHex string
	X25519SK  *ecdh.PrivateKey
	X25519PK  *ecdh.PublicKey
	MLKEMSK   *mlkem1024.PrivateKey
	MLKEMPK   *mlkem1024.PublicKey
}

// MixNodePub describes a public Mixnet hop for route construction.
type MixNodePub struct {
	Addr          string
	NodeIDHex     string
	X25519Pub     []byte
	MLKEM1024Pub  []byte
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
	mlPKBytes, _ := mlPK.MarshalBinary()
	h := sha3.New256()
	h.Write([]byte("qveil-mixnode-v1:"))
	h.Write(xSK.PublicKey().Bytes())
	h.Write(mlPKBytes)
	return &MixNodeKeys{
		NodeIDHex: hex.EncodeToString(h.Sum(nil)),
		X25519SK:  xSK,
		X25519PK:  xSK.PublicKey(),
		MLKEMSK:   mlSK,
		MLKEMPK:   mlPK,
	}, nil
}

func (k *MixNodeKeys) Public(addr string) MixNodePub {
	mlBytes, _ := k.MLKEMPK.MarshalBinary()
	return MixNodePub{
		Addr:         addr,
		NodeIDHex:    k.NodeIDHex,
		X25519Pub:    append([]byte(nil), k.X25519PK.Bytes()...),
		MLKEM1024Pub: mlBytes,
	}
}

func deriveMixHopKey(xSS, mlSS, xEphemeralPub, mlCT []byte) (aeadKey [32]byte, nonce [12]byte, replayTag [32]byte) {
	h := sha3.New256()
	h.Write([]byte("qveil-mix-key-v1:"))
	h.Write(xSS)
	h.Write(mlSS)
	h.Write(xEphemeralPub)
	h.Write(mlCT)
	copy(aeadKey[:], h.Sum(nil))

	hn := sha3.New256()
	hn.Write([]byte("qveil-mix-nonce-v1:"))
	hn.Write(aeadKey[:])
	copy(nonce[:], hn.Sum(nil)[:12])

	hr := sha3.New256()
	hr.Write([]byte("qveil-mix-replay-v1:"))
	hr.Write(xEphemeralPub)
	hr.Write(mlCT)
	copy(replayTag[:], hr.Sum(nil))
	return aeadKey, nonce, replayTag
}

// MixHopSpec configures one hop in a multi-hop PQ-Sphinx Mixnet route.
type MixHopSpec struct {
	Node    MixNodePub
	DelayMs uint16 // Per-hop Poisson mixing delay in milliseconds
}

// wrapMixLayer encrypts one Sphinx layer for `hop` around `innerBody` and pads the result to exact `PQMixWireSize`.
// Wire format (8192 B):
//   [0..32)    X25519 ephemeral pubkey (32 B)
//   [32..1600) ML-KEM-1024 ciphertext (1568 B)
//   [1600..1602) uint16 ciphertext length
//   [1602..1602+ctLen) ChaCha20-Poly1305 AEAD(flag || delayMs || nextAddrLen || nextAddr || innerLen || innerBody)
//   [1602+ctLen..8192) CSPRNG random padding (indistinguishable from ciphertext)
func wrapMixLayer(hop MixHopSpec, flag byte, nextAddr string, innerBody []byte) ([]byte, error) {
	peerXPK, err := ecdh.X25519().NewPublicKey(hop.Node.X25519Pub)
	if err != nil {
		return nil, fmt.Errorf("invalid hop X25519 pubkey: %w", err)
	}
	var peerMLPK mlkem1024.PublicKey
	if err := peerMLPK.Unpack(hop.Node.MLKEM1024Pub); err != nil {
		return nil, fmt.Errorf("invalid hop ML-KEM-1024 pubkey: %w", err)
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

	aeadKey, nonce, _ := deriveMixHopKey(xSS, mlSS, ephXSK.PublicKey().Bytes(), mlCT)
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

	ct := aead.Seal(nil, nonce[:], pt, append(ephXSK.PublicKey().Bytes(), mlCT...))
	headerLen := 32 + mlkem1024.CiphertextSize + 2
	if headerLen+len(ct) > PQMixWireSize {
		return nil, fmt.Errorf("PQ mix packet overflow (%d > %d): reduce payload or hop count", headerLen+len(ct), PQMixWireSize)
	}

	pkt := make([]byte, PQMixWireSize)
	copy(pkt[0:32], ephXSK.PublicKey().Bytes())
	copy(pkt[32:32+mlkem1024.CiphertextSize], mlCT)
	binary.BigEndian.PutUint16(pkt[32+mlkem1024.CiphertextSize:headerLen], uint16(len(ct)))
	copy(pkt[headerLen:headerLen+len(ct)], ct)
	// Fill remaining bytes with CSPRNG noise so every hop emits exact 8192-byte high-entropy packets
	if _, err := io.ReadFull(rand.Reader, pkt[headerLen+len(ct):]); err != nil {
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
	// Map uint64 to (0, 1] uniformly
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

// BuildPQMixPacket constructs a layered, fixed-size 8192-byte Post-Quantum Sphinx packet
// traversing `hops[0] -> hops[1] -> ... -> hops[n-1] -> finalDelivery`.
func BuildPQMixPacket(hops []MixHopSpec, payload []byte) ([]byte, error) {
	if len(hops) == 0 || len(hops) > 3 {
		return nil, errors.New("PQ-Sphinx mixnet supports 1..3 hops inside 8192-byte constant packets")
	}
	if len(payload) == 0 || len(payload) > 2048 {
		return nil, errors.New("mixnet payload must be 1..2048 bytes")
	}

	// Build from innermost hop (exit/delivery) outward to entry hop!
	inner := payload
	for i := len(hops) - 1; i >= 0; i-- {
		flag := mixFlagDeliver
		nextAddr := ""
		if i < len(hops)-1 {
			flag = mixFlagForward
			nextAddr = hops[i+1].Node.Addr
		}
		wrapped, err := wrapMixLayer(hops[i], flag, nextAddr, inner)
		if err != nil {
			return nil, fmt.Errorf("wrap mix hop %d: %w", i, err)
		}
		// Only the outermost packet carries full 8192 B padding; inner nested envelopes carry their exact active bytes
		// so 3 nested ML-KEM-1024+X25519 layers fit cleanly inside 8192 B!
		if i > 0 {
			headerLen := 32 + mlkem1024.CiphertextSize + 2
			ctLen := int(binary.BigEndian.Uint16(wrapped[32+mlkem1024.CiphertextSize : headerLen]))
			inner = wrapped[:headerLen+ctLen]
		} else {
			inner = wrapped
		}
	}
	return inner, nil
}

// MixNodeServer is a RAM-only Post-Quantum Mixnet relay with atomic replay defense & Poisson mixing.
type MixNodeServer struct {
	Keys            *MixNodeKeys
	Listener        net.Listener
	DeliveryHandler func(payload []byte) // Invoked when this node is the final hop (mixFlagDeliver)

	mu            sync.Mutex
	seenReplay    map[[32]byte]struct{}
	closed        atomic.Bool
	Forwarded     atomic.Uint64
	Delivered     atomic.Uint64
	ReplaysBlocked atomic.Uint64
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
		seenReplay:      make(map[[32]byte]struct{}),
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
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	pkt := make([]byte, PQMixWireSize)
	if _, err := io.ReadFull(c, pkt); err != nil {
		return
	}
	_ = m.ProcessPacket(pkt)
}

// ProcessPacket peels one ML-KEM-1024 + X25519 layer, enforces single-use replay protection,
// applies the per-hop Poisson mixing delay, and forwards an exact 8192-byte packet (or delivers).
func (m *MixNodeServer) ProcessPacket(pkt []byte) error {
	if len(pkt) != PQMixWireSize {
		return errors.New("invalid mix packet length (must be exact 8192 bytes)")
	}
	xEphPubBytes := pkt[0:32]
	mlCT := pkt[32 : 32+mlkem1024.CiphertextSize]
	headerLen := 32 + mlkem1024.CiphertextSize + 2
	ctLen := int(binary.BigEndian.Uint16(pkt[32+mlkem1024.CiphertextSize : headerLen]))
	if ctLen < chacha20poly1305.Overhead+6 || headerLen+ctLen > PQMixWireSize {
		return errors.New("malformed mix packet ciphertext length")
	}
	ct := pkt[headerLen : headerLen+ctLen]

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

	aeadKey, nonce, replayTag := deriveMixHopKey(xSS, mlSS, xEphPubBytes, mlCT)

	// Authenticate BEFORE touching replay cache (prevents unauthenticated cache pollution)
	aead, err := chacha20poly1305.New(aeadKey[:])
	if err != nil {
		return err
	}
	pt, err := aead.Open(nil, nonce[:], ct, append(append([]byte(nil), xEphPubBytes...), mlCT...))
	if err != nil {
		return errors.New("mix layer AEAD authentication failed (tampered or wrong hop)")
	}

	// Atomic single-use replay check
	m.mu.Lock()
	if _, seen := m.seenReplay[replayTag]; seen {
		m.mu.Unlock()
		m.ReplaysBlocked.Add(1)
		return errors.New("FAIL-CLOSED: mix packet replay blocked")
	}
	m.seenReplay[replayTag] = struct{}{}
	m.mu.Unlock()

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
		// Re-pad forwarded inner packet to exact 8192 bytes with fresh CSPRNG noise!
		if len(body) > PQMixWireSize {
			return errors.New("forwarded mix body exceeds wire size")
		}
		outPkt := make([]byte, PQMixWireSize)
		copy(outPkt, body)
		if len(body) < PQMixWireSize {
			_, _ = io.ReadFull(rand.Reader, outPkt[len(body):])
		}
		if err := SendPQMixPacket(nextAddr, outPkt); err != nil {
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

// SendPQMixPacket transmits an exact 8192-byte PQ-Sphinx packet to the entry Mixnet node.
func SendPQMixPacket(entryAddr string, pkt []byte) error {
	if len(pkt) != PQMixWireSize {
		return errors.New("mix packet must be exact 8192 bytes")
	}
	c, err := net.DialTimeout("tcp", entryAddr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = c.Write(pkt)
	return err
}
