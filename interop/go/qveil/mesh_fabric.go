package qveil

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MeshPrivacyMode selects how a MeshNode reaches the rendezvous relay.
type MeshPrivacyMode int

const (
	// MeshModeDirectRendezvous dials the rendezvous relay directly over TCP.
	// The E2E payload and peer identity remain Triple-Family PQ encrypted and
	// pinned, while the rendezvous relay observes the direct peer IP.
	MeshModeDirectRendezvous MeshPrivacyMode = iota

	// MeshModeOnionRendezvous dials the rendezvous relay strictly through a
	// custom anonymized Dialer (e.g. a 2-hop/3-hop Q-Veil ClientVPN or local
	// SOCKS5 proxy) so neither the rendezvous relay nor the remote peer learns
	// the host's or client's real IP. Fail-closed if Dialer is nil.
	MeshModeOnionRendezvous
)

func (m MeshPrivacyMode) String() string {
	switch m {
	case MeshModeDirectRendezvous:
		return "direct-rendezvous"
	case MeshModeOnionRendezvous:
		return "onion-rendezvous"
	default:
		return fmt.Sprintf("unknown-mesh-privacy-mode(%d)", int(m))
	}
}

// MeshConfig configures a protocol-agnostic Q-Veil overlay MeshNode.
type MeshConfig struct {
	// Identity is the node's Triple-Family PQ identity (Ed25519 + SLH-DSA + ML-DSA-87).
	// If nil, a fresh identity is generated automatically.
	Identity *ScopedIdentity

	// MeshName is an optional human-readable mesh namespace (e.g. "alpha-research").
	MeshName string

	// RendezvousAddr is the host:port of the Q-Veil RendezvousServer.
	RendezvousAddr string

	// PrivacyMode selects direct vs onion-routed rendezvous dialing.
	// When set to MeshModeOnionRendezvous, Dialer must be non-nil (fail-closed).
	PrivacyMode MeshPrivacyMode

	// Dialer optionally overrides outbound rendezvous dialing (e.g.
	// NewClientVPNDialer(vpn) or NewSOCKS5Dialer("127.0.0.1:9050")).
	// Whenever non-nil, 100% of Listen() and Dial() rendezvous connections
	// route through Dialer with zero direct-TCP fallback.
	Dialer func(ctx context.Context, addr string) (net.Conn, error)

	// AllowedPeers is an optional private-mesh ACL whitelist of 64-hex IDHex
	// identities (or <64-hex>.qveil addresses). Empty means public .qveil service.
	AllowedPeers []string

	// PadCells enables uniform 4096 B Q-Veil cell padding.
	PadCells bool
}

// NewSOCKS5Dialer returns a MeshConfig.Dialer that routes rendezvous traffic
// through a local Q-Veil RFC 1928 SOCKS5 proxy.
func NewSOCKS5Dialer(socksAddr string) func(ctx context.Context, addr string) (net.Conn, error) {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		if strings.TrimSpace(socksAddr) == "" {
			return nil, errors.New("FAIL-CLOSED: empty SOCKS5 proxy address for onion rendezvous dialer")
		}
		return dialLocalSOCKS5(ctx, socksAddr, addr)
	}
}

// NewClientVPNDialer returns a MeshConfig.Dialer that routes rendezvous traffic
// through an active 2-hop/3-hop Q-Veil ClientVPN circuit.
func NewClientVPNDialer(vpn *ClientVPN) func(ctx context.Context, addr string) (net.Conn, error) {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		if vpn == nil {
			return nil, errors.New("FAIL-CLOSED: nil ClientVPN for onion rendezvous dialer")
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return vpn.Dial(addr)
	}
}

// qveilAddr implements net.Addr for `<64-hex>.qveil` mesh endpoints.
type qveilAddr string

func (a qveilAddr) Network() string { return "qveil" }
func (a qveilAddr) String() string  { return string(a) }

// MeshNode exposes a self-authenticating `<idHex>.qveil` overlay endpoint with
// standard Go net.Listener and Dial semantics over Q-Veil's RendezvousServer
// wire protocol (MsgRendezvousRegister / MsgRendezvousConnect / MsgRendezvousJoin)
// and E2E pinned Triple-Family PQ sessions.
type MeshNode struct {
	Identity *ScopedIdentity

	cfg          MeshConfig
	meshName     string
	privacyMode  MeshPrivacyMode
	address      string
	allowedPeers [][]byte // normalized lowercase 64-byte ASCII hex IDs

	mu       sync.Mutex
	listener *meshListener
	closed   atomic.Bool

	AcceptedPeers atomic.Uint64
	RejectedPeers atomic.Uint64
	DialedPeers   atomic.Uint64
}

// NewMeshNode validates cfg, initializes identity if nil, and constructs a MeshNode.
func NewMeshNode(cfg MeshConfig) (*MeshNode, error) {
	rdvAddr := strings.TrimSpace(cfg.RendezvousAddr)
	if rdvAddr == "" {
		return nil, errors.New("qveil mesh: RendezvousAddr is required")
	}
	if cfg.PrivacyMode != MeshModeDirectRendezvous && cfg.PrivacyMode != MeshModeOnionRendezvous {
		return nil, fmt.Errorf("qveil mesh: unsupported privacy mode: %s", cfg.PrivacyMode)
	}
	if cfg.PrivacyMode == MeshModeOnionRendezvous && cfg.Dialer == nil {
		return nil, errors.New("FAIL-CLOSED: MeshModeOnionRendezvous requires a non-nil Dialer")
	}

	allowed := make([][]byte, 0, len(cfg.AllowedPeers))
	for _, entry := range cfg.AllowedPeers {
		idHex, err := ParseQVeilAddress(entry)
		if err != nil {
			return nil, fmt.Errorf("qveil mesh: invalid AllowedPeers entry %q: %w", entry, err)
		}
		allowed = append(allowed, []byte(idHex))
	}

	meshName := strings.TrimSpace(cfg.MeshName)
	id := cfg.Identity
	if id == nil {
		role := "mesh_node"
		if meshName != "" {
			role = "mesh_node:" + meshName
		}
		var err error
		id, err = GenerateScopedIdentity(role)
		if err != nil {
			return nil, fmt.Errorf("qveil mesh: generate identity: %w", err)
		}
	} else if _, err := ParseQVeilAddress(id.IDHex); err != nil {
		return nil, fmt.Errorf("qveil mesh: invalid Identity IDHex: %w", err)
	}

	effectiveMode := cfg.PrivacyMode
	if cfg.Dialer != nil {
		effectiveMode = MeshModeOnionRendezvous
	}
	cfgCopy := cfg
	cfgCopy.RendezvousAddr = rdvAddr
	cfgCopy.MeshName = meshName
	cfgCopy.AllowedPeers = append([]string(nil), cfg.AllowedPeers...)

	return &MeshNode{
		Identity:     id,
		cfg:          cfgCopy,
		meshName:     meshName,
		privacyMode:  effectiveMode,
		address:      FormatQVeilAddress(id.IDHex),
		allowedPeers: allowed,
	}, nil
}

// Address returns the canonical self-authenticating `<64-hex>.qveil` address.
func (n *MeshNode) Address() string { return n.address }

// MeshName returns the optional human-readable mesh namespace.
func (n *MeshNode) MeshName() string { return n.meshName }

// PrivacyMode returns the effective rendezvous privacy mode.
func (n *MeshNode) PrivacyMode() MeshPrivacyMode { return n.privacyMode }

func (n *MeshNode) isPeerAllowed(idHex string) bool {
	if len(n.allowedPeers) == 0 {
		return true
	}
	candidate := []byte(strings.ToLower(strings.TrimSpace(idHex)))
	matched := 0
	for _, allowed := range n.allowedPeers {
		if len(candidate) == len(allowed) && subtle.ConstantTimeCompare(candidate, allowed) == 1 {
			matched = 1
		}
	}
	return matched == 1
}

func (n *MeshNode) dialRendezvous(ctx context.Context) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if n.cfg.Dialer != nil {
		return n.cfg.Dialer(ctx, n.cfg.RendezvousAddr)
	}
	if n.cfg.PrivacyMode == MeshModeOnionRendezvous {
		return nil, errors.New("FAIL-CLOSED: MeshModeOnionRendezvous forbids direct TCP rendezvous dialing")
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, "tcp", n.cfg.RendezvousAddr)
}

func bindDialContextCancel(ctx context.Context, conn net.Conn) (stop func() bool) {
	if ctx == nil {
		return func() bool { return true }
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	return context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
}

func parseMeshTargetID(targetAddr string) (string, error) {
	s := strings.TrimSpace(targetAddr)
	if host, portStr, err := net.SplitHostPort(s); err == nil {
		port, perr := strconv.Atoi(portStr)
		if perr != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("invalid .qveil target port in %q", targetAddr)
		}
		s = host
	}
	return ParseQVeilAddress(s)
}

const (
	meshAcceptBacklog     = 64
	meshMaxIncomingConns  = 256
	meshHandshakeTimeout  = 15 * time.Second
	meshCloseGraceTimeout = 250 * time.Millisecond
)

// Listen registers this node on RendezvousServer and returns a standard Go net.Listener
// yielding E2E Triple-Family PQ MeshConn streams. Every accepted peer passes
// AllowedPeers ACL verification before being returned by Accept.
func (n *MeshNode) Listen() (net.Listener, error) {
	return n.ListenContext(context.Background())
}

// ListenContext is like Listen but bounds the initial rendezvous registration with ctx.
func (n *MeshNode) ListenContext(ctx context.Context) (net.Listener, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if n.closed.Load() {
		return nil, net.ErrClosed
	}

	n.mu.Lock()
	if n.listener != nil {
		n.mu.Unlock()
		return nil, errors.New("qveil mesh: node already has an active listener")
	}
	n.mu.Unlock()

	regCtx, regCancel := context.WithTimeout(ctx, meshHandshakeTimeout)
	defer regCancel()

	raw, err := n.dialRendezvous(regCtx)
	if err != nil {
		return nil, fmt.Errorf("qveil mesh: dial rendezvous: %w", err)
	}
	stopCancel := bindDialContextCancel(regCtx, raw)
	ctrlSess, err := HandshakeInitiator(raw, n.Identity, n.cfg.PadCells)
	if err != nil {
		stopCancel()
		_ = raw.Close()
		return nil, fmt.Errorf("qveil mesh: rendezvous control handshake: %w", err)
	}
	if err := ctrlSess.SendFrame(MsgRendezvousRegister, 0, nil); err != nil {
		stopCancel()
		_ = ctrlSess.Close()
		return nil, fmt.Errorf("qveil mesh: rendezvous register send: %w", err)
	}
	mt, _, payload, _, err := ctrlSess.RecvFrame()
	if err != nil || mt != MsgRendezvousRegistered {
		stopCancel()
		_ = ctrlSess.Close()
		if err != nil {
			return nil, fmt.Errorf("qveil mesh: rendezvous register recv: %w", err)
		}
		return nil, fmt.Errorf("qveil mesh: rendezvous register rejected: %s", string(payload))
	}
	if !stopCancel() {
		_ = ctrlSess.Close()
		return nil, regCtx.Err()
	}
	_ = raw.SetDeadline(time.Time{})

	loopCtx, loopCancel := context.WithCancel(context.Background())
	ln := &meshListener{
		node:      n,
		ctrlSess:  ctrlSess,
		ctx:       loopCtx,
		cancel:    loopCancel,
		acceptCh:  make(chan net.Conn, meshAcceptBacklog),
		doneCh:    make(chan struct{}),
		handleSem: make(chan struct{}, meshMaxIncomingConns),
	}

	n.mu.Lock()
	if n.closed.Load() {
		n.mu.Unlock()
		_ = ln.Close()
		return nil, net.ErrClosed
	}
	if n.listener != nil {
		n.mu.Unlock()
		_ = ln.Close()
		return nil, errors.New("qveil mesh: node already has an active listener")
	}
	n.listener = ln
	n.mu.Unlock()

	go ln.controlLoop()
	return ln, nil
}

// Dial connects to `<64-hex>.qveil` (or raw 64-hex, or `<64-hex>.qveil:<port>`
// from http.Transport) via RendezvousServer, strictly pins the target's
// Triple-Family PQ identity, and returns a standard Go net.Conn.
func (n *MeshNode) Dial(ctx context.Context, targetAddr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if n.closed.Load() {
		return nil, net.ErrClosed
	}
	targetID, err := parseMeshTargetID(targetAddr)
	if err != nil {
		return nil, err
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		dialCtx, cancel = context.WithTimeout(ctx, meshHandshakeTimeout)
		defer cancel()
	}

	raw, err := n.dialRendezvous(dialCtx)
	if err != nil {
		return nil, fmt.Errorf("qveil mesh: dial rendezvous: %w", err)
	}
	stopCancel := bindDialContextCancel(dialCtx, raw)

	outerSess, err := HandshakeInitiator(raw, n.Identity, n.cfg.PadCells)
	if err != nil {
		stopCancel()
		_ = raw.Close()
		return nil, fmt.Errorf("qveil mesh: rendezvous outer handshake: %w", err)
	}

	var cookieBytes [32]byte
	if _, err := io.ReadFull(rand.Reader, cookieBytes[:]); err != nil {
		stopCancel()
		_ = outerSess.Close()
		return nil, fmt.Errorf("qveil mesh: generate cookie: %w", err)
	}
	cookieHex := hex.EncodeToString(cookieBytes[:])
	if err := outerSess.SendFrame(MsgRendezvousConnect, 0, []byte(targetID+":"+cookieHex)); err != nil {
		stopCancel()
		_ = outerSess.Close()
		return nil, fmt.Errorf("qveil mesh: rendezvous connect send: %w", err)
	}
	mt, _, payload, _, err := outerSess.RecvFrame()
	if err != nil || mt != MsgRendezvousReady {
		stopCancel()
		_ = outerSess.Close()
		if err != nil {
			return nil, fmt.Errorf("qveil mesh: rendezvous connect recv: %w", err)
		}
		return nil, fmt.Errorf("qveil mesh: rendezvous connect failed: %s", string(payload))
	}

	e2ePipe := &rendezvousPipe{sess: outerSess}
	e2eSess, err := HandshakeInitiator(e2ePipe, n.Identity, n.cfg.PadCells)
	if err != nil {
		stopCancel()
		_ = outerSess.Close()
		return nil, fmt.Errorf("qveil mesh: E2E PQ handshake: %w", err)
	}
	// STRICT SELF-AUTHENTICATING PINNING: remote identity MUST match target .qveil address.
	if len(e2eSess.RemoteID.IDHex) != len(targetID) || subtle.ConstantTimeCompare([]byte(e2eSess.RemoteID.IDHex), []byte(targetID)) != 1 {
		stopCancel()
		_ = e2eSess.Close()
		_ = outerSess.Close()
		return nil, errors.New("FAIL-CLOSED MITM DETECTED: remote identity does not match .qveil address")
	}

	if !stopCancel() {
		_ = e2eSess.Close()
		_ = outerSess.Close()
		return nil, dialCtx.Err()
	}
	_ = raw.SetDeadline(time.Time{})
	n.DialedPeers.Add(1)

	return &MeshConn{
		localAddr:    qveilAddr(n.address),
		remoteAddr:   qveilAddr(FormatQVeilAddress(targetID)),
		remotePeerID: targetID,
		raw:          raw,
		outerSess:    outerSess,
		e2eSess:      e2eSess,
	}, nil
}

// Close closes the node and any active listener.
func (n *MeshNode) Close() error {
	n.closed.Store(true)
	n.mu.Lock()
	ln := n.listener
	n.listener = nil
	n.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

type meshListener struct {
	node      *MeshNode
	ctrlSess  *Session
	ctx       context.Context
	cancel    context.CancelFunc
	acceptCh  chan net.Conn
	doneCh    chan struct{}
	closeOnce sync.Once
	handleSem chan struct{}
}

func (l *meshListener) controlLoop() {
	defer l.Close()
	for {
		select {
		case <-l.doneCh:
			return
		default:
		}
		mt, _, payload, _, err := l.ctrlSess.RecvFrame()
		if err != nil {
			return
		}
		if mt != MsgRendezvousIncoming {
			continue
		}
		cookie := strings.TrimSpace(string(payload))
		if len(cookie) != 64 {
			continue
		}
		if _, err := hex.DecodeString(cookie); err != nil {
			continue
		}
		select {
		case l.handleSem <- struct{}{}:
			go func(c string) {
				defer func() { <-l.handleSem }()
				l.handleIncoming(c)
			}(cookie)
		default:
			// Bounded concurrency cap reached; drop excess incoming rendezvous request.
		}
	}
}

func (l *meshListener) handleIncoming(cookie string) {
	hsCtx, hsCancel := context.WithTimeout(l.ctx, meshHandshakeTimeout)
	defer hsCancel()

	raw, err := l.node.dialRendezvous(hsCtx)
	if err != nil {
		return
	}
	stopCancel := bindDialContextCancel(hsCtx, raw)

	outerSess, err := HandshakeInitiator(raw, l.node.Identity, l.node.cfg.PadCells)
	if err != nil {
		stopCancel()
		_ = raw.Close()
		return
	}
	if err := outerSess.SendFrame(MsgRendezvousJoin, 0, []byte(cookie)); err != nil {
		stopCancel()
		_ = outerSess.Close()
		return
	}
	mt, _, _, _, err := outerSess.RecvFrame()
	if err != nil || mt != MsgRendezvousReady {
		stopCancel()
		_ = outerSess.Close()
		return
	}

	e2ePipe := &rendezvousPipe{sess: outerSess}
	e2eSess, err := HandshakeResponder(e2ePipe, l.node.Identity, l.node.cfg.PadCells)
	if err != nil {
		stopCancel()
		_ = outerSess.Close()
		return
	}

	// Enforce AllowedPeers private-mesh ACL BEFORE handing net.Conn to Accept().
	peerID := strings.ToLower(strings.TrimSpace(e2eSess.RemoteID.IDHex))
	if !l.node.isPeerAllowed(peerID) {
		stopCancel()
		l.node.RejectedPeers.Add(1)
		_ = e2eSess.Close()
		_ = outerSess.Close()
		return
	}

	if !stopCancel() {
		_ = e2eSess.Close()
		_ = outerSess.Close()
		return
	}
	_ = raw.SetDeadline(time.Time{})

	conn := &MeshConn{
		localAddr:    qveilAddr(l.node.address),
		remoteAddr:   qveilAddr(FormatQVeilAddress(peerID)),
		remotePeerID: peerID,
		raw:          raw,
		outerSess:    outerSess,
		e2eSess:      e2eSess,
	}

	select {
	case l.acceptCh <- conn:
		l.node.AcceptedPeers.Add(1)
	case <-l.doneCh:
		_ = conn.Close()
	}
}

func (l *meshListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.acceptCh:
		if conn == nil {
			return nil, net.ErrClosed
		}
		return conn, nil
	case <-l.doneCh:
		return nil, net.ErrClosed
	}
}

func (l *meshListener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.doneCh)
		l.cancel()
		err = l.ctrlSess.Close()
		l.node.mu.Lock()
		if l.node.listener == l {
			l.node.listener = nil
		}
		l.node.mu.Unlock()
		for {
			select {
			case conn := <-l.acceptCh:
				if conn != nil {
					_ = conn.Close()
				}
			default:
				return
			}
		}
	})
	return err
}

func (l *meshListener) Addr() net.Addr {
	return qveilAddr(l.node.address)
}

// MeshConn is a standard net.Conn backed by an E2E pinned Triple-Family PQ
// Q-Veil session over a blind RendezvousServer splice.
type MeshConn struct {
	localAddr    net.Addr
	remoteAddr   net.Addr
	remotePeerID string
	raw          net.Conn
	outerSess    *Session
	e2eSess      *Session

	readMu         sync.Mutex
	buf            []byte
	closeWriteOnce sync.Once
	closeOnce      sync.Once
	closed         atomic.Bool
}

// RemotePeerID returns the authenticated 64-hex Triple-Family PQ identity of the peer.
func (c *MeshConn) RemotePeerID() string { return c.remotePeerID }

func (c *MeshConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *MeshConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *MeshConn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.buf) > 0 {
		n := copy(b, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	for {
		mt, _, data, _, err := c.e2eSess.RecvFrame()
		if err != nil {
			return 0, err
		}
		if mt == MsgStreamData {
			if len(data) == 0 {
				continue
			}
			n := copy(b, data)
			if n < len(data) {
				c.buf = append(c.buf[:0], data[n:]...)
			}
			return n, nil
		}
		if mt == MsgStreamClose {
			return 0, io.EOF
		}
	}
}

func (c *MeshConn) Write(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		return 0, nil
	}
	const chunk = 3072
	written := 0
	for len(b) > 0 {
		n := len(b)
		if n > chunk {
			n = chunk
		}
		if err := c.e2eSess.SendFrame(MsgStreamData, 0, b[:n]); err != nil {
			return written, err
		}
		b = b[n:]
		written += n
	}
	return written, nil
}

// CloseWrite sends an E2E graceful half-close (MsgStreamClose) without tearing
// down the underlying transport so the peer can finish flushing its response.
func (c *MeshConn) CloseWrite() error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	var err error
	c.closeWriteOnce.Do(func() {
		err = c.e2eSess.SendFrame(MsgStreamClose, 0, nil)
	})
	return err
}

func (c *MeshConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if c.raw != nil {
			_ = c.raw.SetWriteDeadline(time.Now().Add(meshCloseGraceTimeout))
		}
		c.closeWriteOnce.Do(func() {
			_ = c.e2eSess.SendFrame(MsgStreamClose, 0, nil)
		})
		// e2eSess.Close() closes rendezvousPipe -> outerSess.Close() -> raw.Close().
		err = c.e2eSess.Close()
	})
	return err
}

func (c *MeshConn) SetDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	if c.raw != nil {
		return c.raw.SetDeadline(t)
	}
	return nil
}

func (c *MeshConn) SetReadDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	if c.raw != nil {
		return c.raw.SetReadDeadline(t)
	}
	return nil
}

func (c *MeshConn) SetWriteDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	if c.raw != nil {
		return c.raw.SetWriteDeadline(t)
	}
	return nil
}
