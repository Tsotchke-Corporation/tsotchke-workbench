package qveil

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// .QVEIL POST-QUANTUM HIDDEN SERVICES (ZERO-DNS, ZERO-CA, ZERO-IP-EXPOSURE)
//
// Lets any server (HTTP, Mothra AI inference, SSH, P2P app) host a self-authenticating
// `<serviceIdHex>.qveil` address behind NAT/firewalls with ZERO open inbound ports:
//
// 1. Service Host dials outbound to a RAM-only RendezvousServer over a Zero-Lattice-SPOF
//    Q-Veil PQ session and registers its cryptographic ServiceID (Ed25519+SLH-DSA+ML-DSA-87).
// 2. Client dials RendezvousServer and requests `<serviceIdHex>.qveil` with a fresh 32-byte cookie.
// 3. RendezvousServer notifies Service Host, which opens a fresh opaque data stream for that cookie.
// 4. RendezvousServer splices Client <-> Service Host blindly (zero plaintext visibility!).
// 5. Inside the spliced pipe, Client <-> Service Host run a direct E2E Zero-Lattice-SPOF
//    PQ handshake (`X25519 + HQC-256 + ML-KEM-1024 + Ed25519 + SLH-DSA + ML-DSA-87`) with
//    STRICT FAIL-CLOSED pinning of `serviceIdHex` — defeating any malicious Rendezvous MITM!
// ============================================================================

const (
	MsgRendezvousRegister   byte = 0x30 // Service Host -> Rendezvous: register ServiceID control channel
	MsgRendezvousRegistered byte = 0x31 // Rendezvous -> Service Host: registration ACK
	MsgRendezvousConnect    byte = 0x32 // Client -> Rendezvous: payload = "<64-hex-service-id>:<64-hex-cookie>"
	MsgRendezvousIncoming   byte = 0x33 // Rendezvous -> Service Host (control): payload = "<64-hex-cookie>"
	MsgRendezvousJoin       byte = 0x34 // Service Host (data conn) -> Rendezvous: payload = "<64-hex-cookie>"
	MsgRendezvousReady      byte = 0x35 // Rendezvous -> Client & Service Host: pipe spliced, begin E2E PQ!
	MsgRendezvousErr        byte = 0x36 // Rendezvous -> peer: error message
	MsgRendezvousRaw        byte = 0x37 // Opaque spliced bytes between Client and Service Host

	maxRegisteredServices = 4096
)

type pendingRendezvous struct {
	serviceID string
	ch        chan *Session
}

// FormatQVeilAddress returns the canonical self-authenticating `<id>.qveil` address for a service identity.
func FormatQVeilAddress(idHex string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(idHex), ".qveil")) + ".qveil"
}

// ParseQVeilAddress extracts and validates the 64-hex ServiceID from `<id>.qveil`.
func ParseQVeilAddress(addr string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(addr))
	s = strings.TrimSuffix(s, ".qveil")
	if len(s) != 64 {
		return "", fmt.Errorf("invalid .qveil address %q: expected 64-hex cryptographic service ID", addr)
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", fmt.Errorf("invalid .qveil address %q: non-hex characters", addr)
	}
	return s, nil
}

// RendezvousServer is a RAM-only zero-knowledge splice point for `.qveil` hidden services.
// It sees ONLY opaque encrypted Q-Veil frames; it can NEVER read or forge the E2E PQ session!
type RendezvousServer struct {
	Identity             *ScopedIdentity
	Listener             net.Listener
	PadCells             bool
	MaxConcurrentSplices int
	MaxPendingCookies    int

	mu          sync.Mutex
	maxServices int
	services    map[string]*Session             // serviceIDHex -> control session
	pending     map[string]*pendingRendezvous // cookieHex -> waiting client session & expected serviceID
	spliceSem   chan struct{}
	rateLimiter *IPRateLimiter
	closed      atomic.Bool
	Splices     atomic.Uint64
}

func (r *RendezvousServer) serviceLimit() int {
	if r.maxServices > 0 {
		return r.maxServices
	}
	return maxRegisteredServices
}

func StartRendezvousServer(listenAddr string, padCells bool) (*RendezvousServer, error) {
	id, err := GenerateScopedIdentity("rendezvous_relay")
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	const defaultMaxSplices = 1024
	srv := &RendezvousServer{
		Identity:             id,
		Listener:             ln,
		PadCells:             padCells,
		MaxConcurrentSplices: defaultMaxSplices,
		MaxPendingCookies:    512,
		services:             make(map[string]*Session),
		pending:              make(map[string]*pendingRendezvous),
		spliceSem:            make(chan struct{}, defaultMaxSplices),
		rateLimiter:          NewIPRateLimiter(25, 50),
	}
	go srv.acceptLoop()
	return srv, nil
}

func (r *RendezvousServer) Close() error {
	r.closed.Store(true)
	return r.Listener.Close()
}

func (r *RendezvousServer) acceptLoop() {
	for {
		conn, err := r.Listener.Accept()
		if err != nil {
			return
		}
		if r.rateLimiter != nil && conn.RemoteAddr() != nil && !r.rateLimiter.Allow(conn.RemoteAddr().String()) {
			_ = conn.Close()
			continue
		}
		go r.handleConn(conn)
	}
}

func (r *RendezvousServer) handleConn(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	sess, err := HandshakeResponder(conn, r.Identity, r.PadCells)
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})

	mt, _, payload, _, err := sess.RecvFrame()
	if err != nil {
		_ = sess.Close()
		return
	}

	switch mt {
	case MsgRendezvousRegister:
		// Service Host proves ownership of ServiceID via the PQ handshake itself (sess.RemoteID.IDHex)!
		serviceID := sess.RemoteID.IDHex
		r.mu.Lock()
		if _, exists := r.services[serviceID]; !exists && len(r.services) >= r.serviceLimit() {
			r.mu.Unlock()
			_ = sess.SendFrame(MsgRendezvousErr, 0, []byte("rendezvous server busy (service registration cap)"))
			_ = sess.Close()
			return
		}
		r.services[serviceID] = sess
		r.mu.Unlock()
		if err := sess.SendFrame(MsgRendezvousRegistered, 0, []byte(FormatQVeilAddress(serviceID))); err != nil {
			r.unregister(serviceID, sess)
			_ = sess.Close()
			return
		}
		// Keep control session alive until service disconnects
		for {
			if _, _, _, _, err := sess.RecvFrame(); err != nil {
				r.unregister(serviceID, sess)
				_ = sess.Close()
				return
			}
		}

	case MsgRendezvousConnect:
		parts := strings.SplitN(string(payload), ":", 2)
		if len(parts) != 2 || len(parts[0]) != 64 || len(parts[1]) != 64 {
			_ = sess.SendFrame(MsgRendezvousErr, 0, []byte("invalid rendezvous connect request"))
			_ = sess.Close()
			return
		}
		serviceID, cookie := parts[0], parts[1]

		r.mu.Lock()
		ctrl := r.services[serviceID]
		if ctrl == nil {
			r.mu.Unlock()
			_ = sess.SendFrame(MsgRendezvousErr, 0, []byte("hidden service offline"))
			_ = sess.Close()
			return
		}
		if len(r.pending) >= r.MaxPendingCookies {
			r.mu.Unlock()
			_ = sess.SendFrame(MsgRendezvousErr, 0, []byte("rendezvous server busy (pending cap)"))
			_ = sess.Close()
			return
		}
		if _, dup := r.pending[cookie]; dup {
			r.mu.Unlock()
			_ = sess.SendFrame(MsgRendezvousErr, 0, []byte("duplicate rendezvous cookie"))
			_ = sess.Close()
			return
		}
		waitCh := make(chan *Session, 1)
		r.pending[cookie] = &pendingRendezvous{serviceID: serviceID, ch: waitCh}
		r.mu.Unlock()

		// Notify hidden service host to open a fresh data channel for this cookie
		if err := ctrl.SendFrame(MsgRendezvousIncoming, 0, []byte(cookie)); err != nil {
			r.clearPending(cookie)
			_ = sess.SendFrame(MsgRendezvousErr, 0, []byte("hidden service unreachable"))
			_ = sess.Close()
			return
		}

		// Wait for service host to join with matching cookie
		var hostSess *Session
		select {
		case hostSess = <-waitCh:
		case <-time.After(10 * time.Second):
			r.clearPending(cookie)
			_ = sess.SendFrame(MsgRendezvousErr, 0, []byte("hidden service rendezvous timeout"))
			_ = sess.Close()
			return
		}

		// Enforce bounded concurrent splice cap (DoS defense) BEFORE announcing Ready!
		select {
		case r.spliceSem <- struct{}{}:
			defer func() { <-r.spliceSem }()
		default:
			_ = sess.SendFrame(MsgRendezvousErr, 0, []byte("rendezvous server busy (splice cap)"))
			_ = hostSess.SendFrame(MsgRendezvousErr, 0, []byte("rendezvous server busy (splice cap)"))
			_ = hostSess.Close()
			_ = sess.Close()
			return
		}

		// Both sides ready and splice slot reserved — splice blindly!
		if err := sess.SendFrame(MsgRendezvousReady, 0, nil); err != nil {
			_ = hostSess.Close()
			_ = sess.Close()
			return
		}
		if err := hostSess.SendFrame(MsgRendezvousReady, 0, nil); err != nil {
			_ = hostSess.Close()
			_ = sess.Close()
			return
		}
		r.Splices.Add(1)
		spliceRendezvousSessions(sess, hostSess)

	case MsgRendezvousJoin:
		cookie := string(payload)
		r.mu.Lock()
		entry := r.pending[cookie]
		if entry == nil {
			r.mu.Unlock()
			_ = sess.SendFrame(MsgRendezvousErr, 0, []byte("unknown or expired rendezvous cookie"))
			_ = sess.Close()
			return
		}
		if sess.RemoteID.IDHex != entry.serviceID {
			r.mu.Unlock()
			_ = sess.SendFrame(MsgRendezvousErr, 0, []byte("rendezvous join identity mismatch"))
			_ = sess.Close()
			return
		}
		delete(r.pending, cookie)
		r.mu.Unlock()
		entry.ch <- sess

	default:
		_ = sess.Close()
	}
}

func (r *RendezvousServer) unregister(serviceID string, sess *Session) {
	r.mu.Lock()
	if r.services[serviceID] == sess {
		delete(r.services, serviceID)
	}
	r.mu.Unlock()
}

func (r *RendezvousServer) clearPending(cookie string) {
	r.mu.Lock()
	delete(r.pending, cookie)
	r.mu.Unlock()
}

func spliceRendezvousSessions(a, b *Session) {
	defer a.Close()
	defer b.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(src, dst *Session) {
		defer wg.Done()
		defer dst.Close()
		for {
			mt, _, data, _, err := src.RecvFrame()
			if err != nil {
				return
			}
			if mt == MsgRendezvousRaw {
				if err := dst.SendFrame(MsgRendezvousRaw, 0, data); err != nil {
					return
				}
			}
		}
	}
	go pipe(a, b)
	go pipe(b, a)
	wg.Wait()
}

// rendezvousPipe adapts a spliced Rendezvous Session (MsgRendezvousRaw) into a standard net.Conn
// so Client and Hidden Service Host can run a direct E2E Zero-Lattice-SPOF PQ Handshake over it!
type rendezvousPipe struct {
	sess *Session
	buf  []byte
}

func (p *rendezvousPipe) Read(b []byte) (int, error) {
	if len(p.buf) > 0 {
		n := copy(b, p.buf)
		p.buf = p.buf[n:]
		return n, nil
	}
	for {
		mt, _, data, _, err := p.sess.RecvFrame()
		if err != nil {
			return 0, err
		}
		if mt == MsgRendezvousRaw {
			n := copy(b, data)
			if n < len(data) {
				p.buf = append(p.buf[:0], data[n:]...)
			}
			return n, nil
		}
	}
}

func (p *rendezvousPipe) Write(b []byte) (int, error) {
	const chunk = 3072
	written := 0
	for len(b) > 0 {
		n := len(b)
		if n > chunk {
			n = chunk
		}
		if err := p.sess.SendFrame(MsgRendezvousRaw, 0, b[:n]); err != nil {
			return written, err
		}
		b = b[n:]
		written += n
	}
	return written, nil
}

func (p *rendezvousPipe) Close() error                       { return p.sess.Close() }
func (p *rendezvousPipe) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (p *rendezvousPipe) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (p *rendezvousPipe) SetDeadline(t time.Time) error      { return nil }
func (p *rendezvousPipe) SetReadDeadline(t time.Time) error  { return nil }
func (p *rendezvousPipe) SetWriteDeadline(t time.Time) error { return nil }

// HiddenServiceHost publishes any local TCP service (HTTP, Mothra AI, SSH) at `<id>.qveil`
// via outbound-only PQ connections to a RendezvousServer (zero open inbound ports, zero IP leakage!).
type HiddenServiceHost struct {
	Identity       *ScopedIdentity
	Address        string // `<64-hex>.qveil`
	RendezvousAddr string
	BackendAddr    string
	PadCells       bool

	ctrlSess *Session
	closed   atomic.Bool
}

func PublishHiddenService(rendezvousAddr, backendAddr string, serviceID *ScopedIdentity, padCells bool) (*HiddenServiceHost, error) {
	if serviceID == nil {
		var err error
		serviceID, err = GenerateScopedIdentity("hidden_service")
		if err != nil {
			return nil, err
		}
	}
	raw, err := net.DialTimeout("tcp", rendezvousAddr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial rendezvous: %w", err)
	}
	ctrlSess, err := HandshakeInitiator(raw, serviceID, padCells)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("rendezvous control handshake: %w", err)
	}
	if err := ctrlSess.SendFrame(MsgRendezvousRegister, 0, nil); err != nil {
		_ = ctrlSess.Close()
		return nil, err
	}
	mt, _, payload, _, err := ctrlSess.RecvFrame()
	if err != nil || mt != MsgRendezvousRegistered {
		_ = ctrlSess.Close()
		return nil, fmt.Errorf("rendezvous register rejected: %s", string(payload))
	}
	h := &HiddenServiceHost{
		Identity:       serviceID,
		Address:        FormatQVeilAddress(serviceID.IDHex),
		RendezvousAddr: rendezvousAddr,
		BackendAddr:    backendAddr,
		PadCells:       padCells,
		ctrlSess:       ctrlSess,
	}
	go h.controlLoop()
	return h, nil
}

func (h *HiddenServiceHost) Close() error {
	h.closed.Store(true)
	return h.ctrlSess.Close()
}

func (h *HiddenServiceHost) controlLoop() {
	for !h.closed.Load() {
		mt, _, payload, _, err := h.ctrlSess.RecvFrame()
		if err != nil {
			return
		}
		if mt == MsgRendezvousIncoming {
			cookie := string(payload)
			go h.handleIncomingClient(cookie)
		}
	}
}

func (h *HiddenServiceHost) handleIncomingClient(cookie string) {
	raw, err := net.DialTimeout("tcp", h.RendezvousAddr, 10*time.Second)
	if err != nil {
		return
	}
	outerSess, err := HandshakeInitiator(raw, h.Identity, h.PadCells)
	if err != nil {
		_ = raw.Close()
		return
	}
	defer outerSess.Close()
	if err := outerSess.SendFrame(MsgRendezvousJoin, 0, []byte(cookie)); err != nil {
		return
	}
	mt, _, _, _, err := outerSess.RecvFrame()
	if err != nil || mt != MsgRendezvousReady {
		return
	}

	// Direct E2E Zero-Lattice-SPOF PQ Handshake with the Client inside the blind Rendezvous pipe!
	e2ePipe := &rendezvousPipe{sess: outerSess}
	e2eSess, err := HandshakeResponder(e2ePipe, h.Identity, h.PadCells)
	if err != nil {
		return
	}
	defer e2eSess.Close()

	// Forward E2E decrypted stream to local backend service
	backend, err := net.DialTimeout("tcp", h.BackendAddr, 5*time.Second)
	if err != nil {
		return
	}
	defer backend.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer backend.Close()
		for {
			mt, _, data, _, err := e2eSess.RecvFrame()
			if err != nil {
				return
			}
			if mt == MsgStreamData {
				if _, err := backend.Write(data); err != nil {
					return
				}
			} else if mt == MsgStreamClose {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer e2eSess.Close()
		buf := make([]byte, 3072)
		for {
			n, err := backend.Read(buf)
			if n > 0 {
				if sendErr := e2eSess.SendFrame(MsgStreamData, 0, buf[:n]); sendErr != nil {
					return
				}
			}
			if err != nil {
				_ = e2eSess.SendFrame(MsgStreamClose, 0, nil)
				return
			}
		}
	}()
	wg.Wait()
}

// HiddenServiceConn is an E2E Zero-Lattice-SPOF PQ-encrypted net.Conn to a `<id>.qveil` hidden service.
type HiddenServiceConn struct {
	ServiceAddress string
	OuterSess      *Session
	E2ESess        *Session
	buf            []byte
}

// DialHiddenService connects to a self-authenticating `<id>.qveil` hidden service through a RendezvousServer
// and STRICTLY pins the target cryptographic ServiceID (fail-closed against Rendezvous MITM!).
func DialHiddenService(rendezvousAddr, qveilAddr string, padCells bool) (*HiddenServiceConn, error) {
	targetID, err := ParseQVeilAddress(qveilAddr)
	if err != nil {
		return nil, err
	}
	clientID, err := GenerateScopedIdentity("hidden_service_client")
	if err != nil {
		return nil, err
	}
	raw, err := net.DialTimeout("tcp", rendezvousAddr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial rendezvous: %w", err)
	}
	outerSess, err := HandshakeInitiator(raw, clientID, padCells)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("rendezvous outer handshake: %w", err)
	}

	var cookieBytes [32]byte
	if _, err := io.ReadFull(rand.Reader, cookieBytes[:]); err != nil {
		_ = outerSess.Close()
		return nil, err
	}
	cookieHex := hex.EncodeToString(cookieBytes[:])
	if err := outerSess.SendFrame(MsgRendezvousConnect, 0, []byte(targetID+":"+cookieHex)); err != nil {
		_ = outerSess.Close()
		return nil, err
	}
	mt, _, payload, _, err := outerSess.RecvFrame()
	if err != nil || mt != MsgRendezvousReady {
		_ = outerSess.Close()
		return nil, fmt.Errorf("rendezvous connect failed: %s", string(payload))
	}

	// Direct E2E Zero-Lattice-SPOF PQ Handshake with the hidden service!
	e2ePipe := &rendezvousPipe{sess: outerSess}
	e2eSess, err := HandshakeInitiator(e2ePipe, clientID, padCells)
	if err != nil {
		_ = outerSess.Close()
		return nil, fmt.Errorf("hidden service E2E PQ handshake: %w", err)
	}
	// STRICT SELF-AUTHENTICATING PINNING: .qveil address MUST match the E2E remote cryptographic identity!
	if e2eSess.RemoteID.IDHex != targetID {
		_ = e2eSess.Close()
		_ = outerSess.Close()
		return nil, errors.New("FAIL-CLOSED MITM DETECTED: remote identity does not match .qveil address")
	}

	return &HiddenServiceConn{
		ServiceAddress: FormatQVeilAddress(targetID),
		OuterSess:      outerSess,
		E2ESess:        e2eSess,
	}, nil
}

func (c *HiddenServiceConn) Read(b []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(b, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	for {
		mt, _, data, _, err := c.E2ESess.RecvFrame()
		if err != nil {
			return 0, err
		}
		if mt == MsgStreamData {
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

func (c *HiddenServiceConn) Write(b []byte) (int, error) {
	const chunk = 3072
	written := 0
	for len(b) > 0 {
		n := len(b)
		if n > chunk {
			n = chunk
		}
		if err := c.E2ESess.SendFrame(MsgStreamData, 0, b[:n]); err != nil {
			return written, err
		}
		b = b[n:]
		written += n
	}
	return written, nil
}

func (c *HiddenServiceConn) Close() error {
	_ = c.E2ESess.SendFrame(MsgStreamClose, 0, nil)
	_ = c.E2ESess.Close()
	return c.OuterSess.Close()
}
