package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// WAVE 102A: Q-VEIL WHISPER DIRECT P2P MESH & VERIFIED FILE TRANSFER ENGINE
//
// Provides a race-free, direct peer-to-peer Post-Quantum transport layer for
// Q-Veil Whisper on top of Triple-Family PQ Sessions (X25519 + ML-KEM-1024 +
// HQC-256 + Ed25519 + SLH-DSA + ML-DSA-87), MeshFabric (.qveil direct/onion
// rendezvous), and 16 KiB BLAKE2b-256 Merkle DAG verified file streaming.
// ============================================================================

const (
	// WhisperP2PFrame types.
	WhisperFrameMsg       = "msg"
	WhisperFrameGroupMsg  = "group_msg"
	WhisperFrameTyping    = "typing"
	WhisperFrameReceipt   = "receipt"
	WhisperFrameReact     = "react"
	WhisperFrameEdit      = "edit"
	WhisperFrameDelete    = "delete"
	WhisperFrameFileOffer = "file_offer"
	WhisperFrameFileChunk = "file_chunk"
	WhisperFrameFileAck   = "file_ack"
	WhisperFramePing      = "ping"
	WhisperFramePong      = "pong"

	// PeerStatus return values.
	WhisperP2PStatusDirect = "p2p_direct"
	WhisperP2PStatusOnion  = "p2p_onion"
	WhisperP2PStatusRelay  = "relay"

	whisperP2PDefaultMaxFileBytes = 25 * 1024 * 1024 // 25 MiB
	whisperP2PDefaultDialTimeout  = 5 * time.Second
	whisperP2PDefaultWriteTimeout = 10 * time.Second
	whisperP2PMaxFrameBytes       = 256 * 1024 // 256 KiB per wire frame (easily fits 16 KiB chunk + Merkle proof + JSON)
	whisperP2PMaxIncomingFiles    = 64
	whisperP2PMaxIncomingConns    = 256
)

// ErrWhisperP2PFallback is wrapped by SendFrame / SendEncryptedFile whenever a peer
// is unreachable over direct P2P or MeshFabric so the caller can cleanly fall back
// to the zero-metadata dead-drop mailbox relay.
var ErrWhisperP2PFallback = errors.New("whisper p2p: peer unreachable, fallback to relay")

// WhisperP2PConfig configures a WhisperP2PNode.
type WhisperP2PConfig struct {
	// ListenAddr is the local TCP address to listen on for direct PQ P2P streams.
	// If empty, checks QVEIL_WHISPER_P2P_LISTEN, then defaults to "0.0.0.0:0"
	// (or "127.0.0.1:0" if LoopbackOnly is true or external bind fails).
	ListenAddr string

	// AdvertiseAddr optionally overrides the externally dialable host:port reported by Addr().
	// If empty, checks QVEIL_WHISPER_P2P_ADVERTISE, then derives a reachable local IP:port.
	AdvertiseAddr string

	// LoopbackOnly forces loopback-only P2P binding ("127.0.0.1:0") when ListenAddr is empty.
	LoopbackOnly bool

	// Identity is the node's Triple-Family PQ identity. If nil, a fresh
	// "whisper_user" ScopedIdentity is generated automatically.
	Identity *ScopedIdentity

	// MeshNode is an optional Q-Veil MeshFabric node for dialing `.qveil`
	// peer addresses over MeshModeDirectRendezvous or MeshModeOnionRendezvous.
	MeshNode *MeshNode

	// MeshListener is an optional net.Listener returned by MeshNode.Listen()
	// to accept incoming `.qveil` MeshFabric connections alongside direct P2P.
	MeshListener net.Listener

	// PadCells enables uniform 4096 B cell padding on direct PQ sessions.
	PadCells bool

	// MaxFileBytes bounds accepted and transmitted file sizes. Defaults to 25 MiB.
	MaxFileBytes int64

	// DialTimeout bounds outbound P2P dial + PQ handshake duration. Defaults to 5s.
	DialTimeout time.Duration

	// WriteTimeout bounds per-frame P2P writes. Defaults to 10s.
	WriteTimeout time.Duration
}

// WhisperP2PGroupMessage carries a PQ group ciphertext sealed by WhisperGroupChannel.
type WhisperP2PGroupMessage struct {
	GroupID    string `json:"groupId"`
	Epoch      uint64 `json:"epoch"`
	MsgNum     uint64 `json:"msgNum"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// WhisperP2PFileMeta describes a BLAKE2b-256 Merkle-DAG verified file transfer.
type WhisperP2PFileMeta struct {
	FileID                 string `json:"fileId"`
	MsgID                  string `json:"msgId,omitempty"`
	GroupID                string `json:"groupId,omitempty"`
	GroupEpoch             uint64 `json:"groupEpoch,omitempty"`
	GroupNonce             []byte `json:"groupNonce,omitempty"`
	Caption                string `json:"caption,omitempty"`
	ReplyToID              string `json:"replyToId,omitempty"`
	Name                   string `json:"name"`
	MimeType               string `json:"mimeType,omitempty"`
	Size                   int64  `json:"size"`
	PlaintextSize          int64  `json:"plaintextSize,omitempty"`
	MerkleRootHex          string `json:"merkleRootHex"`
	PlaintextMerkleRootHex string `json:"plaintextMerkleRootHex,omitempty"`
	ChunkCount             int    `json:"chunkCount"`
}

// WhisperP2PFrame is the wire frame exchanged over direct PQ P2P or MeshFabric streams.
type WhisperP2PFrame struct {
	Type        string                  `json:"type"`
	SenderID    string                  `json:"senderId,omitempty"`
	TargetID    string                  `json:"targetId,omitempty"`
	MsgID       string                  `json:"msgId,omitempty"`
	ReplyToID   string                  `json:"replyToId,omitempty"`
	ReceiptKind string                  `json:"receiptKind,omitempty"` // "delivered" | "read"
	Emoji       string                  `json:"emoji,omitempty"`
	Body        string                  `json:"body,omitempty"`
	Envelope    *WhisperEnvelope        `json:"envelope,omitempty"`
	GroupMsg    *WhisperP2PGroupMessage `json:"groupMsg,omitempty"`
	Timestamp   int64                   `json:"timestamp,omitempty"`
	FileMeta    *WhisperP2PFileMeta     `json:"fileMeta,omitempty"`
	ChunkIndex  int                     `json:"chunkIndex,omitempty"`
	ChunkData   []byte                  `json:"chunkData,omitempty"`
	ChunkProof  *ChunkProof             `json:"chunkProof,omitempty"`
	Accepted    bool                    `json:"accepted,omitempty"`
	Error       string                  `json:"error,omitempty"`
}

// p2pFrameStream abstracts framing over either a direct PQ Session or a MeshConn.
type p2pFrameStream interface {
	ReadFrame() ([]byte, error)
	WriteFrame(payload []byte) error
	SetWriteDeadline(t time.Time) error
	Close() error
}

type directPQStream struct {
	raw  net.Conn
	sess *Session
}

func (s *directPQStream) ReadFrame() ([]byte, error) {
	for {
		mt, _, payload, _, err := s.sess.RecvFrame()
		if err != nil {
			return nil, err
		}
		if mt == MsgStreamData {
			return payload, nil
		}
		if mt == MsgStreamClose {
			return nil, io.EOF
		}
	}
}

func (s *directPQStream) WriteFrame(payload []byte) error {
	return s.sess.SendFrame(MsgStreamData, 0, payload)
}

func (s *directPQStream) SetWriteDeadline(t time.Time) error {
	if s.raw != nil {
		return s.raw.SetWriteDeadline(t)
	}
	return nil
}

func (s *directPQStream) Close() error {
	return s.sess.Close()
}

type meshConnFrameStream struct {
	conn net.Conn
}

func (s *meshConnFrameStream) ReadFrame() ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(s.conn, lenBuf[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 || n > whisperP2PMaxFrameBytes {
		return nil, fmt.Errorf("whisper p2p: invalid mesh frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(s.conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (s *meshConnFrameStream) WriteFrame(payload []byte) error {
	if len(payload) == 0 || len(payload) > whisperP2PMaxFrameBytes {
		return fmt.Errorf("whisper p2p: invalid frame size %d", len(payload))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := s.conn.Write(hdr[:]); err != nil {
		return err
	}
	_, err := s.conn.Write(payload)
	return err
}

func (s *meshConnFrameStream) SetWriteDeadline(t time.Time) error {
	return s.conn.SetWriteDeadline(t)
}

func (s *meshConnFrameStream) Close() error {
	return s.conn.Close()
}

type p2pPeerConn struct {
	peerID    string
	mode      string // WhisperP2PStatusDirect | WhisperP2PStatusOnion
	stream    p2pFrameStream
	writeMu   sync.Mutex
	closeOnce sync.Once
	closed    atomic.Bool
}

func (pc *p2pPeerConn) writeJSONFrame(frame WhisperP2PFrame, deadline time.Time) error {
	if pc.closed.Load() {
		return net.ErrClosed
	}
	raw, err := json.Marshal(frame)
	if err != nil {
		return fmt.Errorf("whisper p2p: marshal frame: %w", err)
	}
	if len(raw) > whisperP2PMaxFrameBytes {
		return fmt.Errorf("whisper p2p: encoded frame %d exceeds max %d", len(raw), whisperP2PMaxFrameBytes)
	}
	pc.writeMu.Lock()
	defer pc.writeMu.Unlock()
	if pc.closed.Load() {
		return net.ErrClosed
	}
	if !deadline.IsZero() {
		_ = pc.stream.SetWriteDeadline(deadline)
		defer func() { _ = pc.stream.SetWriteDeadline(time.Time{}) }()
	}
	return pc.stream.WriteFrame(raw)
}

func (pc *p2pPeerConn) Close() error {
	var err error
	pc.closeOnce.Do(func() {
		pc.closed.Store(true)
		err = pc.stream.Close()
	})
	return err
}

type incomingFileTransfer struct {
	meta     WhisperP2PFileMeta
	chunks   [][]byte
	received int
}

type fileAckResult struct {
	accepted bool
	errMsg   string
}

// WhisperP2PNode is a direct Post-Quantum peer-to-peer transport node for Q-Veil Whisper.
type WhisperP2PNode struct {
	identity     *ScopedIdentity
	peerID       string
	meshNode     *MeshNode
	meshListener net.Listener
	padCells     bool
	maxFileBytes int64
	dialTimeout  time.Duration
	writeTimeout time.Duration

	ln   net.Listener
	addr string

	ctx    context.Context
	cancel context.CancelFunc
	closed atomic.Bool
	wg     sync.WaitGroup
	sem    chan struct{}

	mu       sync.RWMutex
	peers    map[string]string         // peerID -> dialable addr (host:port or <id>.qveil)
	conns    map[string]*p2pPeerConn   // peerID -> active pooled connection
	allConns map[*p2pPeerConn]struct{} // all live connections for clean Close()
	dialMu   map[string]*sync.Mutex    // per-peer dial serialization

	cbMu        sync.RWMutex
	frameCBs    []func(peerID string, f WhisperP2PFrame)
	fileRecvCBs []func(peerID string, meta WhisperP2PFileMeta, data []byte)

	fileMu         sync.Mutex
	incomingFiles  map[string]*incomingFileTransfer // "peerID:fileID" -> transfer state
	fileAckWaiters map[string]chan fileAckResult    // fileID -> waiter channel
}

func detectAdvertisableIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "127.0.0.1"
	}
	var fallback string
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 || (iface.Flags&net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsUnspecified() {
				continue
			}
			if ip4.IsPrivate() {
				return ip4.String()
			}
			if fallback == "" {
				fallback = ip4.String()
			}
		}
	}
	if fallback != "" {
		return fallback
	}
	return "127.0.0.1"
}

func resolveP2PAdvertiseAddr(boundAddr, explicit string) string {
	_, boundPort, err := net.SplitHostPort(boundAddr)
	if err != nil {
		return boundAddr
	}
	adv := strings.TrimSpace(explicit)
	if adv == "" {
		adv = strings.TrimSpace(os.Getenv("QVEIL_WHISPER_P2P_ADVERTISE"))
	}
	if adv != "" {
		if h, p, splitErr := net.SplitHostPort(adv); splitErr == nil {
			if p == "" || p == "0" {
				return net.JoinHostPort(h, boundPort)
			}
			return adv
		}
		return net.JoinHostPort(adv, boundPort)
	}
	boundHost, _, _ := net.SplitHostPort(boundAddr)
	ip := net.ParseIP(strings.Trim(boundHost, "[]"))
	if ip != nil && ip.IsUnspecified() {
		return net.JoinHostPort(detectAdvertisableIPv4(), boundPort)
	}
	return boundAddr
}

// NewWhisperP2PNode starts a direct PQ P2P listener and returns a ready WhisperP2PNode.
func NewWhisperP2PNode(cfg WhisperP2PConfig) (*WhisperP2PNode, error) {
	id := cfg.Identity
	if id == nil {
		if cfg.MeshNode != nil && cfg.MeshNode.Identity != nil {
			id = cfg.MeshNode.Identity
		} else {
			var err error
			id, err = GenerateScopedIdentity("whisper_user")
			if err != nil {
				return nil, fmt.Errorf("whisper p2p: generate identity: %w", err)
			}
		}
	}

	listenAddr := strings.TrimSpace(cfg.ListenAddr)
	if listenAddr == "" {
		listenAddr = strings.TrimSpace(os.Getenv("QVEIL_WHISPER_P2P_LISTEN"))
	}
	if listenAddr == "" {
		if cfg.LoopbackOnly {
			listenAddr = "127.0.0.1:0"
		} else {
			listenAddr = "0.0.0.0:0"
		}
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil && listenAddr != "127.0.0.1:0" {
		// Safe fallback to ephemeral loopback if external interface/port bind is unavailable.
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return nil, fmt.Errorf("whisper p2p: listen %s: %w", listenAddr, err)
	}

	maxFileBytes := cfg.MaxFileBytes
	if maxFileBytes <= 0 {
		maxFileBytes = whisperP2PDefaultMaxFileBytes
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = whisperP2PDefaultDialTimeout
	}
	writeTimeout := cfg.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = whisperP2PDefaultWriteTimeout
	}

	ctx, cancel := context.WithCancel(context.Background())
	node := &WhisperP2PNode{
		identity:       id,
		peerID:         strings.ToLower(strings.TrimSpace(id.IDHex)),
		meshNode:       cfg.MeshNode,
		meshListener:   cfg.MeshListener,
		padCells:       cfg.PadCells,
		maxFileBytes:   maxFileBytes,
		dialTimeout:    dialTimeout,
		writeTimeout:   writeTimeout,
		ln:             ln,
		addr:           resolveP2PAdvertiseAddr(ln.Addr().String(), cfg.AdvertiseAddr),
		ctx:            ctx,
		cancel:         cancel,
		sem:            make(chan struct{}, whisperP2PMaxIncomingConns),
		peers:          make(map[string]string),
		conns:          make(map[string]*p2pPeerConn),
		allConns:       make(map[*p2pPeerConn]struct{}),
		dialMu:         make(map[string]*sync.Mutex),
		incomingFiles:  make(map[string]*incomingFileTransfer),
		fileAckWaiters: make(map[string]chan fileAckResult),
	}

	node.wg.Add(1)
	go node.acceptDirectLoop()

	if node.meshListener != nil {
		node.wg.Add(1)
		go node.acceptMeshLoop()
	}

	return node, nil
}

// Addr returns the local direct P2P dialable/advertised address (host:port).
func (n *WhisperP2PNode) Addr() string { return n.addr }

// ListenAddr returns the raw local socket bind address (e.g. "0.0.0.0:54321" or "127.0.0.1:54321").
func (n *WhisperP2PNode) ListenAddr() string {
	if n.ln == nil {
		return ""
	}
	return n.ln.Addr().String()
}

// PeerID returns this node's normalized 64-hex Triple-Family PQ identity.
func (n *WhisperP2PNode) PeerID() string { return n.peerID }

// Identity returns this node's Triple-Family ScopedIdentity.
func (n *WhisperP2PNode) Identity() *ScopedIdentity { return n.identity }

// RegisterPeer registers or updates a remote peer's direct (host:port) or `.qveil` address.
func (n *WhisperP2PNode) RegisterPeer(peerID, addr string) {
	pid := strings.ToLower(strings.TrimSpace(peerID))
	addr = strings.TrimSpace(addr)
	if pid == "" || addr == "" {
		return
	}
	n.mu.Lock()
	n.peers[pid] = addr
	n.mu.Unlock()
}

// UnregisterPeer removes a peer's address and closes any active pooled connection to it.
func (n *WhisperP2PNode) UnregisterPeer(peerID string) {
	pid := strings.ToLower(strings.TrimSpace(peerID))
	if pid == "" {
		return
	}
	n.mu.Lock()
	delete(n.peers, pid)
	pc := n.conns[pid]
	delete(n.conns, pid)
	n.mu.Unlock()
	if pc != nil {
		_ = pc.Close()
	}
}

// PeerStatus returns "p2p_direct", "p2p_onion", or "relay" based on active P2P connectivity.
func (n *WhisperP2PNode) PeerStatus(peerID string) string {
	pid := strings.ToLower(strings.TrimSpace(peerID))
	if pid == "" {
		return WhisperP2PStatusRelay
	}
	n.mu.RLock()
	pc := n.conns[pid]
	n.mu.RUnlock()
	if pc != nil && !pc.closed.Load() {
		return pc.mode
	}
	return WhisperP2PStatusRelay
}

// OnFrame registers a callback invoked whenever a verified P2P frame arrives from a peer.
func (n *WhisperP2PNode) OnFrame(fn func(peerID string, f WhisperP2PFrame)) {
	if fn == nil {
		return
	}
	n.cbMu.Lock()
	n.frameCBs = append(n.frameCBs, fn)
	n.cbMu.Unlock()
}

// OnFileReceived registers a callback invoked when a file passes full BLAKE2b-256 Merkle verification.
func (n *WhisperP2PNode) OnFileReceived(fn func(peerID string, meta WhisperP2PFileMeta, data []byte)) {
	if fn == nil {
		return
	}
	n.cbMu.Lock()
	n.fileRecvCBs = append(n.fileRecvCBs, fn)
	n.cbMu.Unlock()
}

func (n *WhisperP2PNode) getPeerDialMutex(peerID string) *sync.Mutex {
	n.mu.Lock()
	defer n.mu.Unlock()
	m, ok := n.dialMu[peerID]
	if !ok {
		m = &sync.Mutex{}
		n.dialMu[peerID] = m
	}
	return m
}

func (n *WhisperP2PNode) registerConn(pc *p2pPeerConn) {
	n.mu.Lock()
	if n.closed.Load() {
		n.mu.Unlock()
		_ = pc.Close()
		return
	}
	n.conns[pc.peerID] = pc
	n.allConns[pc] = struct{}{}
	n.mu.Unlock()

	n.wg.Add(1)
	go n.readLoop(pc)
}

func (n *WhisperP2PNode) unregisterConn(pc *p2pPeerConn) {
	n.mu.Lock()
	delete(n.allConns, pc)
	if n.conns[pc.peerID] == pc {
		delete(n.conns, pc.peerID)
	}
	n.mu.Unlock()
	_ = pc.Close()
}

func (n *WhisperP2PNode) acceptDirectLoop() {
	defer n.wg.Done()
	for {
		raw, err := n.ln.Accept()
		if err != nil {
			if n.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case n.sem <- struct{}{}:
			n.wg.Add(1)
			go func(c net.Conn) {
				defer n.wg.Done()
				defer func() { <-n.sem }()
				n.handleDirectInbound(c)
			}(raw)
		default:
			_ = raw.Close()
		}
	}
}

func (n *WhisperP2PNode) handleDirectInbound(raw net.Conn) {
	hsCtx, cancel := context.WithTimeout(n.ctx, n.dialTimeout)
	defer cancel()
	stopCancel := bindDialContextCancel(hsCtx, raw)

	sess, err := HandshakeResponder(raw, n.identity, n.padCells)
	if err != nil {
		stopCancel()
		_ = raw.Close()
		return
	}
	if !stopCancel() {
		_ = sess.Close()
		return
	}
	_ = raw.SetDeadline(time.Time{})

	remoteID := strings.ToLower(strings.TrimSpace(sess.RemoteID.IDHex))
	if remoteID == "" {
		_ = sess.Close()
		return
	}
	pc := &p2pPeerConn{
		peerID: remoteID,
		mode:   WhisperP2PStatusDirect,
		stream: &directPQStream{raw: raw, sess: sess},
	}
	n.registerConn(pc)
}

func (n *WhisperP2PNode) acceptMeshLoop() {
	defer n.wg.Done()
	mode := WhisperP2PStatusDirect
	if n.meshNode != nil && n.meshNode.PrivacyMode() == MeshModeOnionRendezvous {
		mode = WhisperP2PStatusOnion
	}
	for {
		conn, err := n.meshListener.Accept()
		if err != nil {
			if n.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		mc, ok := conn.(*MeshConn)
		if !ok {
			_ = conn.Close()
			continue
		}
		remoteID := strings.ToLower(strings.TrimSpace(mc.RemotePeerID()))
		if remoteID == "" {
			_ = conn.Close()
			continue
		}
		pc := &p2pPeerConn{
			peerID: remoteID,
			mode:   mode,
			stream: &meshConnFrameStream{conn: mc},
		}
		n.registerConn(pc)
	}
}

func (n *WhisperP2PNode) dialPeer(ctx context.Context, peerID string) (*p2pPeerConn, error) {
	dm := n.getPeerDialMutex(peerID)
	dm.Lock()
	defer dm.Unlock()

	if n.closed.Load() {
		return nil, net.ErrClosed
	}
	n.mu.RLock()
	if existing := n.conns[peerID]; existing != nil && !existing.closed.Load() {
		n.mu.RUnlock()
		return existing, nil
	}
	addr := n.peers[peerID]
	n.mu.RUnlock()

	if addr == "" {
		return nil, fmt.Errorf("%w: peer %s has no registered P2P address", ErrWhisperP2PFallback, peerID)
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		dialCtx, cancel = context.WithTimeout(ctx, n.dialTimeout)
		defer cancel()
	}

	if strings.HasSuffix(strings.ToLower(addr), ".qveil") {
		if n.meshNode == nil {
			return nil, fmt.Errorf("%w: MeshNode not configured for .qveil peer %s", ErrWhisperP2PFallback, peerID)
		}
		conn, err := n.meshNode.Dial(dialCtx, addr)
		if err != nil {
			return nil, fmt.Errorf("%w: mesh dial %s: %v", ErrWhisperP2PFallback, addr, err)
		}
		mc, ok := conn.(*MeshConn)
		if !ok {
			_ = conn.Close()
			return nil, fmt.Errorf("%w: unexpected mesh conn type", ErrWhisperP2PFallback)
		}
		remoteID := strings.ToLower(strings.TrimSpace(mc.RemotePeerID()))
		if len(remoteID) != len(peerID) || subtle.ConstantTimeCompare([]byte(remoteID), []byte(peerID)) != 1 {
			_ = conn.Close()
			return nil, errors.New("FAIL-CLOSED: mesh peer PQ identity mismatch")
		}
		mode := WhisperP2PStatusDirect
		if n.meshNode.PrivacyMode() == MeshModeOnionRendezvous {
			mode = WhisperP2PStatusOnion
		}
		pc := &p2pPeerConn{
			peerID: peerID,
			mode:   mode,
			stream: &meshConnFrameStream{conn: mc},
		}
		n.registerConn(pc)
		return pc, nil
	}

	d := &net.Dialer{Timeout: n.dialTimeout}
	raw, err := d.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%w: direct dial %s: %v", ErrWhisperP2PFallback, addr, err)
	}
	stopCancel := bindDialContextCancel(dialCtx, raw)

	sess, err := HandshakeInitiator(raw, n.identity, n.padCells)
	if err != nil {
		stopCancel()
		_ = raw.Close()
		return nil, fmt.Errorf("%w: PQ handshake %s: %v", ErrWhisperP2PFallback, addr, err)
	}
	remoteID := strings.ToLower(strings.TrimSpace(sess.RemoteID.IDHex))
	if len(remoteID) != len(peerID) || subtle.ConstantTimeCompare([]byte(remoteID), []byte(peerID)) != 1 {
		stopCancel()
		_ = sess.Close()
		return nil, errors.New("FAIL-CLOSED: direct P2P peer PQ identity mismatch")
	}
	if !stopCancel() {
		_ = sess.Close()
		return nil, fmt.Errorf("%w: %v", ErrWhisperP2PFallback, dialCtx.Err())
	}
	_ = raw.SetDeadline(time.Time{})

	pc := &p2pPeerConn{
		peerID: peerID,
		mode:   WhisperP2PStatusDirect,
		stream: &directPQStream{raw: raw, sess: sess},
	}
	n.registerConn(pc)
	return pc, nil
}

func (n *WhisperP2PNode) writeDeadlineFor(ctx context.Context) time.Time {
	if ctx != nil {
		if dl, ok := ctx.Deadline(); ok {
			return dl
		}
	}
	return time.Now().Add(n.writeTimeout)
}

// SendFrame delivers frame over a pooled/reconnecting PQ P2P connection to peerID.
// If the peer is offline or unreachable, returns an error wrapping ErrWhisperP2PFallback
// so the caller can fall back to the dead-drop mailbox relay.
func (n *WhisperP2PNode) SendFrame(ctx context.Context, peerID string, frame WhisperP2PFrame) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if n.closed.Load() {
		return net.ErrClosed
	}
	pid := strings.ToLower(strings.TrimSpace(peerID))
	if pid == "" {
		return fmt.Errorf("%w: empty peerID", ErrWhisperP2PFallback)
	}
	if frame.SenderID == "" {
		frame.SenderID = n.peerID
	}
	if frame.Timestamp == 0 {
		frame.Timestamp = time.Now().UTC().UnixMilli()
	}

	deadline := n.writeDeadlineFor(ctx)

	// Fast path: reuse existing pooled connection.
	n.mu.RLock()
	pc := n.conns[pid]
	n.mu.RUnlock()
	if pc != nil && !pc.closed.Load() {
		if err := pc.writeJSONFrame(frame, deadline); err == nil {
			return nil
		}
		n.unregisterConn(pc)
	}

	// Reconnect / initial dial path.
	pc, err := n.dialPeer(ctx, pid)
	if err != nil {
		return err
	}
	if err := pc.writeJSONFrame(frame, deadline); err != nil {
		n.unregisterConn(pc)
		return fmt.Errorf("%w: write failed: %v", ErrWhisperP2PFallback, err)
	}
	return nil
}

// SendGroupFrame fans out a frame concurrently to all peerIDs (skipping self).
// Returns a map of failed peerID -> error (nil if all peers succeeded).
func (n *WhisperP2PNode) SendGroupFrame(ctx context.Context, peerIDs []string, frame WhisperP2PFrame) map[string]error {
	if ctx == nil {
		ctx = context.Background()
	}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs map[string]error
	)
	seen := make(map[string]struct{}, len(peerIDs))
	for _, rawPID := range peerIDs {
		pid := strings.ToLower(strings.TrimSpace(rawPID))
		if pid == "" || pid == n.peerID {
			continue
		}
		if _, dup := seen[pid]; dup {
			continue
		}
		seen[pid] = struct{}{}

		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			f := frame
			if err := n.SendFrame(ctx, target, f); err != nil {
				mu.Lock()
				if errs == nil {
					errs = make(map[string]error)
				}
				errs[target] = err
				mu.Unlock()
			}
		}(pid)
	}
	wg.Wait()
	return errs
}

// SendEncryptedFile chunks plaintext into 16 KiB leaves, builds a BLAKE2b-256 Merkle DAG
// using swarm_dag.go, streams the offer + chunks + proofs over the PQ-encrypted P2P stream,
// and waits for the receiver's Merkle-verified file_ack.
func (n *WhisperP2PNode) SendEncryptedFile(ctx context.Context, peerID, msgID, fileName, mimeType string, plaintext []byte) (*WhisperP2PFileMeta, error) {
	return n.SendEncryptedFileWithMeta(ctx, peerID, WhisperP2PFileMeta{
		MsgID:    msgID,
		Name:     fileName,
		MimeType: mimeType,
	}, plaintext)
}

// SendEncryptedFileWithMeta streams payload with caller-supplied file/group metadata,
// computing a BLAKE2b-256 Merkle DAG over payload and waiting for the receiver's file_ack.
func (n *WhisperP2PNode) SendEncryptedFileWithMeta(ctx context.Context, peerID string, baseMeta WhisperP2PFileMeta, payload []byte) (*WhisperP2PFileMeta, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if n.closed.Load() {
		return nil, net.ErrClosed
	}
	if len(payload) == 0 {
		return nil, errors.New("whisper p2p: file plaintext must be non-empty")
	}
	if int64(len(payload)) > n.maxFileBytes {
		return nil, fmt.Errorf("whisper p2p: file size %d exceeds max %d bytes", len(payload), n.maxFileBytes)
	}

	dag, err := BuildSwarmDAG(payload)
	if err != nil {
		return nil, fmt.Errorf("whisper p2p: build Merkle DAG: %w", err)
	}

	fileID := strings.TrimSpace(baseMeta.FileID)
	if fileID == "" {
		var idBytes [16]byte
		if _, err := io.ReadFull(rand.Reader, idBytes[:]); err != nil {
			return nil, fmt.Errorf("whisper p2p: generate fileID: %w", err)
		}
		fileID = hex.EncodeToString(idBytes[:])
	}
	meta := baseMeta
	meta.FileID = fileID
	meta.Size = int64(len(payload))
	meta.MerkleRootHex = dag.RootHex
	meta.ChunkCount = dag.ChunkCount
	msgID := meta.MsgID
	plaintext := payload

	ackCh := make(chan fileAckResult, 1)
	n.fileMu.Lock()
	n.fileAckWaiters[fileID] = ackCh
	n.fileMu.Unlock()
	defer func() {
		n.fileMu.Lock()
		delete(n.fileAckWaiters, fileID)
		n.fileMu.Unlock()
	}()

	offerMeta := meta
	if err := n.SendFrame(ctx, peerID, WhisperP2PFrame{
		Type:     WhisperFrameFileOffer,
		TargetID: strings.ToLower(strings.TrimSpace(peerID)),
		MsgID:    msgID,
		FileMeta: &offerMeta,
	}); err != nil {
		return nil, err
	}

	for i := 0; i < dag.ChunkCount; i++ {
		select {
		case res := <-ackCh:
			if !res.accepted {
				return nil, fmt.Errorf("whisper p2p: file rejected by peer: %s", res.errMsg)
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-n.ctx.Done():
			return nil, net.ErrClosed
		default:
		}

		proof, err := dag.ProveChunk(i)
		if err != nil {
			return nil, fmt.Errorf("whisper p2p: prove chunk %d: %w", i, err)
		}
		start := i * SwarmChunkSize
		end := start + SwarmChunkSize
		if end > len(plaintext) {
			end = len(plaintext)
		}
		if err := n.SendFrame(ctx, peerID, WhisperP2PFrame{
			Type:       WhisperFrameFileChunk,
			TargetID:   strings.ToLower(strings.TrimSpace(peerID)),
			MsgID:      msgID,
			FileMeta:   &WhisperP2PFileMeta{FileID: fileID},
			ChunkIndex: i,
			ChunkData:  bytes.Clone(plaintext[start:end]),
			ChunkProof: proof,
		}); err != nil {
			return nil, err
		}
	}

	select {
	case res := <-ackCh:
		if !res.accepted {
			return nil, fmt.Errorf("whisper p2p: file rejected by peer: %s", res.errMsg)
		}
		return &meta, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-n.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (n *WhisperP2PNode) readLoop(pc *p2pPeerConn) {
	defer n.wg.Done()
	defer n.unregisterConn(pc)

	for {
		raw, err := pc.stream.ReadFrame()
		if err != nil {
			return
		}
		var frame WhisperP2PFrame
		if err := json.Unmarshal(raw, &frame); err != nil {
			continue
		}
		// Authenticate SenderID to the cryptographically verified PQ peer identity.
		frame.SenderID = pc.peerID

		switch frame.Type {
		case WhisperFramePing:
			_ = pc.writeJSONFrame(WhisperP2PFrame{
				Type:      WhisperFramePong,
				SenderID:  n.peerID,
				TargetID:  pc.peerID,
				MsgID:     frame.MsgID,
				Timestamp: time.Now().UTC().UnixMilli(),
			}, time.Now().Add(n.writeTimeout))
		case WhisperFrameFileOffer:
			n.handleIncomingFileOffer(pc, frame)
		case WhisperFrameFileChunk:
			n.handleIncomingFileChunk(pc, frame)
		case WhisperFrameFileAck:
			n.handleIncomingFileAck(frame)
		}

		n.dispatchFrame(pc.peerID, frame)
	}
}

func (n *WhisperP2PNode) sendFileAck(pc *p2pPeerConn, fileID, msgID string, accepted bool, errMsg string) {
	_ = pc.writeJSONFrame(WhisperP2PFrame{
		Type:      WhisperFrameFileAck,
		SenderID:  n.peerID,
		TargetID:  pc.peerID,
		MsgID:     msgID,
		FileMeta:  &WhisperP2PFileMeta{FileID: fileID},
		Accepted:  accepted,
		Error:     errMsg,
		Timestamp: time.Now().UTC().UnixMilli(),
	}, time.Now().Add(n.writeTimeout))
}

func (n *WhisperP2PNode) handleIncomingFileOffer(pc *p2pPeerConn, frame WhisperP2PFrame) {
	if frame.FileMeta == nil {
		return
	}
	meta := *frame.FileMeta
	if meta.FileID == "" {
		return
	}
	if meta.Size <= 0 || meta.Size > n.maxFileBytes {
		n.sendFileAck(pc, meta.FileID, meta.MsgID, false, "file size out of allowed bounds")
		return
	}
	wantChunks, err := expectedChunkCount(meta.Size)
	if err != nil || meta.ChunkCount != wantChunks {
		n.sendFileAck(pc, meta.FileID, meta.MsgID, false, "invalid file chunk count")
		return
	}
	if _, err := decodeHex32(meta.MerkleRootHex); err != nil {
		n.sendFileAck(pc, meta.FileID, meta.MsgID, false, "invalid merkle root")
		return
	}

	key := pc.peerID + ":" + meta.FileID
	n.fileMu.Lock()
	if _, exists := n.incomingFiles[key]; !exists && len(n.incomingFiles) >= whisperP2PMaxIncomingFiles {
		n.fileMu.Unlock()
		n.sendFileAck(pc, meta.FileID, meta.MsgID, false, "too many concurrent incoming files")
		return
	}
	n.incomingFiles[key] = &incomingFileTransfer{
		meta:   meta,
		chunks: make([][]byte, meta.ChunkCount),
	}
	n.fileMu.Unlock()
}

func (n *WhisperP2PNode) handleIncomingFileChunk(pc *p2pPeerConn, frame WhisperP2PFrame) {
	if frame.FileMeta == nil || frame.FileMeta.FileID == "" {
		return
	}
	fileID := frame.FileMeta.FileID
	key := pc.peerID + ":" + fileID

	n.fileMu.Lock()
	tr, ok := n.incomingFiles[key]
	if !ok {
		n.fileMu.Unlock()
		n.sendFileAck(pc, fileID, frame.MsgID, false, "unknown or aborted file transfer")
		return
	}
	meta := tr.meta
	n.fileMu.Unlock()

	if frame.ChunkProof == nil ||
		frame.ChunkProof.ByteLength != meta.Size ||
		frame.ChunkProof.ChunkCount != meta.ChunkCount ||
		!VerifyChunk(meta.MerkleRootHex, frame.ChunkIndex, frame.ChunkData, frame.ChunkProof) {
		n.fileMu.Lock()
		delete(n.incomingFiles, key)
		n.fileMu.Unlock()
		n.sendFileAck(pc, fileID, meta.MsgID, false, fmt.Sprintf("FAIL-CLOSED: tampered or invalid Merkle proof for chunk %d", frame.ChunkIndex))
		return
	}

	var assembled []byte
	complete := false

	n.fileMu.Lock()
	tr, ok = n.incomingFiles[key]
	if ok && frame.ChunkIndex >= 0 && frame.ChunkIndex < len(tr.chunks) {
		if tr.chunks[frame.ChunkIndex] == nil {
			tr.chunks[frame.ChunkIndex] = bytes.Clone(frame.ChunkData)
			tr.received++
		}
		if tr.received == tr.meta.ChunkCount {
			delete(n.incomingFiles, key)
			assembled = make([]byte, 0, tr.meta.Size)
			for _, c := range tr.chunks {
				assembled = append(assembled, c...)
			}
			complete = true
		}
	}
	n.fileMu.Unlock()

	if complete {
		if int64(len(assembled)) != meta.Size {
			n.sendFileAck(pc, fileID, meta.MsgID, false, "assembled file length mismatch")
			return
		}
		dag, err := BuildSwarmDAG(assembled)
		if err != nil || subtle.ConstantTimeCompare([]byte(strings.ToLower(dag.RootHex)), []byte(strings.ToLower(meta.MerkleRootHex))) != 1 {
			n.sendFileAck(pc, fileID, meta.MsgID, false, "final Merkle root mismatch")
			return
		}
		n.sendFileAck(pc, fileID, meta.MsgID, true, "")
		n.dispatchFileReceived(pc.peerID, meta, assembled)
	}
}

func (n *WhisperP2PNode) handleIncomingFileAck(frame WhisperP2PFrame) {
	if frame.FileMeta == nil || frame.FileMeta.FileID == "" {
		return
	}
	n.fileMu.Lock()
	ch := n.fileAckWaiters[frame.FileMeta.FileID]
	n.fileMu.Unlock()
	if ch != nil {
		select {
		case ch <- fileAckResult{accepted: frame.Accepted, errMsg: frame.Error}:
		default:
		}
	}
}

func (n *WhisperP2PNode) dispatchFrame(peerID string, frame WhisperP2PFrame) {
	n.cbMu.RLock()
	cbs := make([]func(string, WhisperP2PFrame), len(n.frameCBs))
	copy(cbs, n.frameCBs)
	n.cbMu.RUnlock()
	for _, cb := range cbs {
		cb(peerID, frame)
	}
}

func (n *WhisperP2PNode) dispatchFileReceived(peerID string, meta WhisperP2PFileMeta, data []byte) {
	n.cbMu.RLock()
	cbs := make([]func(string, WhisperP2PFileMeta, []byte), len(n.fileRecvCBs))
	copy(cbs, n.fileRecvCBs)
	n.cbMu.RUnlock()
	for _, cb := range cbs {
		cb(peerID, meta, data)
	}
}

// Close shuts down the listener, closes all active P2P connections, and waits
// for all background goroutines to exit cleanly.
func (n *WhisperP2PNode) Close() error {
	if !n.closed.CompareAndSwap(false, true) {
		return nil
	}
	n.cancel()
	lnErr := n.ln.Close()
	if n.meshListener != nil {
		_ = n.meshListener.Close()
	}

	n.mu.Lock()
	conns := make([]*p2pPeerConn, 0, len(n.allConns))
	for pc := range n.allConns {
		conns = append(conns, pc)
	}
	n.conns = make(map[string]*p2pPeerConn)
	n.allConns = make(map[*p2pPeerConn]struct{})
	n.mu.Unlock()

	for _, pc := range conns {
		_ = pc.Close()
	}

	n.wg.Wait()
	return lnErr
}
