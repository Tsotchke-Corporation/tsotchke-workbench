package qveil

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// MULTI-HOP BLIND RENDEZVOUS FOR .QVEIL HIDDEN SERVICES
//
// Tunnels the Rendezvous TCP transport through a caller-supplied dialer (e.g. a
// Q-Veil Guard relay or Q-Veil 2/3-hop SOCKS5 circuit) so the Rendezvous server
// NEVER learns either the Hidden Service Host's IP OR the Client's IP, while
// Client <-> Service Host still run a direct E2E Zero-Lattice-SPOF PQ handshake
// with strict fail-closed pinning of `<64-hex>.qveil`.
// ============================================================================

type qveilNetAddr string

func (a qveilNetAddr) Network() string { return "qveil" }
func (a qveilNetAddr) String() string  { return string(a) }

// LocalAddr satisfies net.Conn for HiddenServiceConn.
func (c *HiddenServiceConn) LocalAddr() net.Addr {
	if c.OuterSess != nil {
		if nc, ok := c.OuterSess.conn.(net.Conn); ok && nc.LocalAddr() != nil {
			return nc.LocalAddr()
		}
	}
	return qveilNetAddr("qveil-local")
}

// RemoteAddr satisfies net.Conn for HiddenServiceConn, reporting the pinned `<64-hex>.qveil` address.
func (c *HiddenServiceConn) RemoteAddr() net.Addr {
	if c.ServiceAddress != "" {
		return qveilNetAddr(c.ServiceAddress)
	}
	return qveilNetAddr("qveil-remote")
}

// SetDeadline satisfies net.Conn for HiddenServiceConn.
func (c *HiddenServiceConn) SetDeadline(t time.Time) error {
	if c.OuterSess != nil {
		if nc, ok := c.OuterSess.conn.(net.Conn); ok {
			return nc.SetDeadline(t)
		}
	}
	return nil
}

// SetReadDeadline satisfies net.Conn for HiddenServiceConn.
func (c *HiddenServiceConn) SetReadDeadline(t time.Time) error {
	if c.OuterSess != nil {
		if nc, ok := c.OuterSess.conn.(net.Conn); ok {
			return nc.SetReadDeadline(t)
		}
	}
	return nil
}

// SetWriteDeadline satisfies net.Conn for HiddenServiceConn.
func (c *HiddenServiceConn) SetWriteDeadline(t time.Time) error {
	if c.OuterSess != nil {
		if nc, ok := c.OuterSess.conn.(net.Conn); ok {
			return nc.SetWriteDeadline(t)
		}
	}
	return nil
}

var _ net.Conn = (*HiddenServiceConn)(nil)

// guardConnAdapter wraps a Guard-tunneled sessionPipe as a full net.Conn so
// Rendezvous handshakes can traverse a Q-Veil Guard relay blindly.
type guardConnAdapter struct {
	pipe       *sessionPipe
	sess       *Session
	remoteAddr net.Addr
}

func (g *guardConnAdapter) Read(b []byte) (int, error)  { return g.pipe.Read(b) }
func (g *guardConnAdapter) Write(b []byte) (int, error) { return g.pipe.Write(b) }
func (g *guardConnAdapter) Close() error {
	g.pipe.closed.Store(true)
	return g.sess.Close()
}
func (g *guardConnAdapter) LocalAddr() net.Addr {
	if nc, ok := g.sess.conn.(net.Conn); ok && nc.LocalAddr() != nil {
		return nc.LocalAddr()
	}
	return qveilNetAddr("qveil-guard-local")
}
func (g *guardConnAdapter) RemoteAddr() net.Addr {
	if g.remoteAddr != nil {
		return g.remoteAddr
	}
	return qveilNetAddr("qveil-guard-remote")
}
func (g *guardConnAdapter) SetDeadline(t time.Time) error {
	if nc, ok := g.sess.conn.(net.Conn); ok {
		return nc.SetDeadline(t)
	}
	return nil
}
func (g *guardConnAdapter) SetReadDeadline(t time.Time) error {
	if nc, ok := g.sess.conn.(net.Conn); ok {
		return nc.SetReadDeadline(t)
	}
	return nil
}
func (g *guardConnAdapter) SetWriteDeadline(t time.Time) error {
	if nc, ok := g.sess.conn.(net.Conn); ok {
		return nc.SetWriteDeadline(t)
	}
	return nil
}

// ValidateLoopbackListenAddr enforces strict loopback-only binding (`127.0.0.1:<port>` or `[::1]:<port>`),
// rejecting empty hosts, wildcard `0.0.0.0` / `::`, LAN IPs, and hostnames fail-closed.
func ValidateLoopbackListenAddr(listenAddr string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return fmt.Errorf("FAIL-CLOSED: invalid listen address %q: %w", listenAddr, err)
	}
	if portStr == "" {
		return fmt.Errorf("FAIL-CLOSED: missing port in listen address %q", listenAddr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("FAIL-CLOSED: invalid port %q in listen address %q", portStr, listenAddr)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("FAIL-CLOSED: listen address must bind strictly to loopback (127.0.0.1 or ::1), got %q", listenAddr)
	}
	return nil
}

// DialSOCKS5RemoteDNS opens an RFC 1928 SOCKS5 CONNECT stream through socksAddr to target
// using ATYP=0x03 (domain name / remote resolution) so ZERO local DNS lookups ever leak.
func DialSOCKS5RemoteDNS(ctx context.Context, socksAddr, target string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil {
		return nil, fmt.Errorf("invalid SOCKS5 target %q: %w", target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid SOCKS5 target port %q", portStr)
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("invalid SOCKS5 target host length (%d)", len(host))
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, fmt.Errorf("dial SOCKS5 proxy %s: %w", socksAddr, err)
	}

	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	// 1. Greeting: VER=5, NMETHODS=1, METHOD=0 (NO AUTH)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 greeting write: %w", err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 greeting read: %w", err)
	}
	if greet[0] != 0x05 || greet[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 auth rejected (ver=%d method=%d)", greet[0], greet[1])
	}

	// 2. CONNECT with ATYP=0x03 (remote hostname resolution — ZERO local DNS leaks!)
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect write: %w", err)
	}

	// 3. Parse variable-length RFC 1928 reply header: [VER | REP | RSV | ATYP]
	var repHdr [4]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 reply read: %w", err)
	}
	if repHdr[0] != 0x05 || repHdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect failed (ver=%d rep=0x%02x)", repHdr[0], repHdr[1])
	}
	var discardLen int
	switch repHdr[3] {
	case 0x01: // IPv4 + port
		discardLen = 4 + 2
	case 0x03: // 1-byte domain len + domain + port
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("SOCKS5 reply domain len read: %w", err)
		}
		discardLen = int(lb[0]) + 2
	case 0x04: // IPv6 + port
		discardLen = 16 + 2
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 reply unsupported ATYP 0x%02x", repHdr[3])
	}
	if discardLen > 0 {
		buf := make([]byte, discardLen)
		if _, err := io.ReadFull(conn, buf); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("SOCKS5 reply addr read: %w", err)
		}
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// SOCKS5Dialer returns a blind Rendezvous dialer that routes connections to targetAddr
// through a Q-Veil SOCKS5 circuit using ATYP=0x03 remote DNS resolution.
func SOCKS5Dialer(socksAddr, targetAddr string) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		return DialSOCKS5RemoteDNS(ctx, socksAddr, targetAddr)
	}
}

// DialGuardTunnel opens a Zero-Lattice-SPOF PQ session to a Q-Veil Guard relay and instructs it
// to splice an opaque raw TCP stream to nextHopAddr (e.g. a RendezvousServer), hiding the caller's
// IP address from nextHopAddr completely.
func DialGuardTunnel(ctx context.Context, guardAddr, nextHopAddr string, padCells bool, voucher *AccessVoucher, pinnedGuardIDHex string) (net.Conn, error) {
	if strings.TrimSpace(guardAddr) == "" || strings.TrimSpace(nextHopAddr) == "" {
		return nil, errors.New("guardAddr and nextHopAddr are required")
	}
	clientID, err := GenerateScopedIdentity("hs_guard_circuit")
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	rawGuard, err := dialer.DialContext(ctx, "tcp", guardAddr)
	if err != nil {
		return nil, fmt.Errorf("dial guard %s: %w", guardAddr, err)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = rawGuard.SetDeadline(time.Now())
		_ = rawGuard.Close()
	})
	defer stopCancel()

	guardSess, err := HandshakeInitiator(rawGuard, clientID, padCells)
	if err != nil {
		_ = rawGuard.Close()
		return nil, fmt.Errorf("guard PQ handshake: %w", err)
	}
	if pinnedGuardIDHex != "" && guardSess.RemoteID.IDHex != strings.ToLower(strings.TrimSpace(pinnedGuardIDHex)) {
		_ = guardSess.Close()
		return nil, errors.New("FAIL-CLOSED MITM DETECTED: guard identity does not match pinned ID")
	}

	if voucher != nil {
		rawV, mErr := json.Marshal(voucher)
		if mErr != nil {
			_ = guardSess.Close()
			return nil, mErr
		}
		if err := guardSess.SendFrame(MsgVoucherPresent, 0, rawV); err != nil {
			_ = guardSess.Close()
			return nil, err
		}
		vmt, _, vPayload, _, err := guardSess.RecvFrame()
		if err != nil || vmt != MsgVoucherAccepted {
			_ = guardSess.Close()
			return nil, fmt.Errorf("guard rejected voucher: %s", string(vPayload))
		}
	}

	if err := guardSess.SendFrame(MsgGuardDialExit, 0, []byte(nextHopAddr)); err != nil {
		_ = guardSess.Close()
		return nil, fmt.Errorf("guard dial next-hop send: %w", err)
	}
	mt, _, payload, _, err := guardSess.RecvFrame()
	if err != nil || mt != MsgGuardExitReady {
		_ = guardSess.Close()
		return nil, fmt.Errorf("guard failed to dial %s: %s", nextHopAddr, string(payload))
	}

	return &guardConnAdapter{
		pipe:       &sessionPipe{sess: guardSess},
		sess:       guardSess,
		remoteAddr: qveilNetAddr("guard->" + nextHopAddr),
	}, nil
}

// GuardDialer returns a blind Rendezvous dialer tunneling through a Q-Veil Guard relay.
func GuardDialer(guardAddr, rendezvousAddr string, padCells bool, voucher *AccessVoucher, pinnedGuardIDHex string) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		return DialGuardTunnel(ctx, guardAddr, rendezvousAddr, padCells, voucher, pinnedGuardIDHex)
	}
}

// PublishHiddenServiceViaDialer publishes a local TCP backend at `<id>.qveil` using a custom
// blind Rendezvous dialer (such as a Q-Veil Guard or multi-hop SOCKS5 circuit), ensuring the
// Rendezvous server NEVER learns the Hidden Service Host's real IP address.
func PublishHiddenServiceViaDialer(dialRendezvous func(context.Context) (net.Conn, error), backendAddr string, serviceID *ScopedIdentity, padCells bool) (*HiddenServiceHost, error) {
	if dialRendezvous == nil {
		return nil, errors.New("FAIL-CLOSED: dialRendezvous cannot be nil")
	}
	if strings.TrimSpace(backendAddr) == "" {
		return nil, errors.New("FAIL-CLOSED: backendAddr cannot be empty")
	}
	if serviceID == nil {
		var err error
		serviceID, err = GenerateScopedIdentity("hidden_service")
		if err != nil {
			return nil, err
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	raw, err := dialRendezvous(ctx)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("dial blind rendezvous (control): %w", err)
	}
	if raw == nil {
		return nil, errors.New("dial blind rendezvous returned nil connection")
	}

	ctrlSess, err := HandshakeInitiator(raw, serviceID, padCells)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("blind rendezvous control handshake: %w", err)
	}
	if err := ctrlSess.SendFrame(MsgRendezvousRegister, 0, nil); err != nil {
		_ = ctrlSess.Close()
		return nil, err
	}
	mt, _, payload, _, err := ctrlSess.RecvFrame()
	if err != nil || mt != MsgRendezvousRegistered {
		_ = ctrlSess.Close()
		return nil, fmt.Errorf("blind rendezvous register rejected: %s", string(payload))
	}

	rdvLabel := "blind-dialer"
	if ra := raw.RemoteAddr(); ra != nil && ra.String() != "" {
		rdvLabel = ra.String()
	}

	h := &HiddenServiceHost{
		Identity:       serviceID,
		Address:        FormatQVeilAddress(serviceID.IDHex),
		RendezvousAddr: rdvLabel,
		BackendAddr:    backendAddr,
		PadCells:       padCells,
		ctrlSess:       ctrlSess,
	}
	go h.controlLoopWithDialer(dialRendezvous)
	return h, nil
}

func (h *HiddenServiceHost) controlLoopWithDialer(dialRendezvous func(context.Context) (net.Conn, error)) {
	for !h.closed.Load() {
		mt, _, payload, _, err := h.ctrlSess.RecvFrame()
		if err != nil {
			return
		}
		if mt == MsgRendezvousIncoming {
			cookie := string(payload)
			go h.handleIncomingClientWithDialer(cookie, dialRendezvous)
		}
	}
}

func (h *HiddenServiceHost) handleIncomingClientWithDialer(cookie string, dialRendezvous func(context.Context) (net.Conn, error)) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	raw, err := dialRendezvous(ctx)
	cancel()
	if err != nil || raw == nil {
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

	// Direct E2E Zero-Lattice-SPOF PQ Handshake with the Client inside the blind Rendezvous pipe.
	e2ePipe := &rendezvousPipe{sess: outerSess}
	e2eSess, err := HandshakeResponder(e2ePipe, h.Identity, h.PadCells)
	if err != nil {
		return
	}
	defer e2eSess.Close()

	// Forward E2E decrypted stream to local backend service.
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

// DialHiddenServiceViaDialer connects to a self-authenticating `<64-hex>.qveil` hidden service
// over a caller-supplied blind Rendezvous dialer (e.g. Guard or SOCKS5 circuit) and STRICTLY
// pins the target cryptographic ServiceID (fail-closed against Rendezvous MITM!).
func DialHiddenServiceViaDialer(dialRendezvous func(context.Context) (net.Conn, error), qveilAddr string, padCells bool) (*HiddenServiceConn, error) {
	if dialRendezvous == nil {
		return nil, errors.New("FAIL-CLOSED: dialRendezvous cannot be nil")
	}
	targetID, err := ParseQVeilAddress(qveilAddr)
	if err != nil {
		return nil, err
	}
	clientID, err := GenerateScopedIdentity("hidden_service_client")
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	raw, err := dialRendezvous(ctx)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("dial blind rendezvous: %w", err)
	}
	if raw == nil {
		return nil, errors.New("dial blind rendezvous returned nil connection")
	}

	outerSess, err := HandshakeInitiator(raw, clientID, padCells)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("blind rendezvous outer handshake: %w", err)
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
		return nil, fmt.Errorf("blind rendezvous connect failed: %s", string(payload))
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

// PublishHiddenServiceViaGuard publishes a `.qveil` hidden service through a Q-Veil Guard relay
// so the Rendezvous server never observes the Service Host's IP address.
func PublishHiddenServiceViaGuard(guardAddr, rendezvousAddr, backendAddr string, serviceID *ScopedIdentity, padCells bool, voucher *AccessVoucher, pinnedGuardIDHex string) (*HiddenServiceHost, error) {
	return PublishHiddenServiceViaDialer(
		GuardDialer(guardAddr, rendezvousAddr, padCells, voucher, pinnedGuardIDHex),
		backendAddr,
		serviceID,
		padCells,
	)
}

// DialHiddenServiceViaGuard dials a `.qveil` hidden service through a Q-Veil Guard relay
// so the Rendezvous server never observes the Client's IP address.
func DialHiddenServiceViaGuard(guardAddr, rendezvousAddr, qveilAddr string, padCells bool, voucher *AccessVoucher, pinnedGuardIDHex string) (*HiddenServiceConn, error) {
	return DialHiddenServiceViaDialer(
		GuardDialer(guardAddr, rendezvousAddr, padCells, voucher, pinnedGuardIDHex),
		qveilAddr,
		padCells,
	)
}

// PublishHiddenServiceViaSOCKS5 publishes a `.qveil` hidden service over a local Q-Veil SOCKS5 circuit.
func PublishHiddenServiceViaSOCKS5(socksAddr, rendezvousAddr, backendAddr string, serviceID *ScopedIdentity, padCells bool) (*HiddenServiceHost, error) {
	return PublishHiddenServiceViaDialer(
		SOCKS5Dialer(socksAddr, rendezvousAddr),
		backendAddr,
		serviceID,
		padCells,
	)
}

// DialHiddenServiceViaSOCKS5 dials a `.qveil` hidden service over a local Q-Veil SOCKS5 circuit.
func DialHiddenServiceViaSOCKS5(socksAddr, rendezvousAddr, qveilAddr string, padCells bool) (*HiddenServiceConn, error) {
	return DialHiddenServiceViaDialer(
		SOCKS5Dialer(socksAddr, rendezvousAddr),
		qveilAddr,
		padCells,
	)
}
