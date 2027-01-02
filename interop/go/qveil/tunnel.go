package qveil

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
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

// Multiplexed frame message types
const (
	MsgGuardDialExit   byte = 0x01 // Client -> Guard: payload = "exitHost:exitPort"
	MsgGuardExitReady  byte = 0x02 // Guard -> Client: exit connected
	MsgGuardTunnelRaw  byte = 0x03 // Bidirectional opaque inner Q-Veil bytes between Client and Exit
	MsgVoucherPresent  byte = 0x05 // Client -> Guard: JSON-encoded RFC 9474 AccessVoucher
	MsgVoucherAccepted byte = 0x06 // Guard -> Client: blind voucher verified (optional JSON {"resumeTicket": ...})
	MsgVoucherRejected byte = 0x07 // Guard -> Client: blind voucher rejected (error payload)
	MsgVoucherResume   byte = 0x08 // Client -> Guard: RAM-only 24h AEAD session resumption ticket (zero extra pass burned!)

	MsgStreamOpen   byte = 0x10 // Client -> Exit: payload = "targetHost:targetPort"
	MsgStreamOpenOK byte = 0x11 // Exit -> Client: stream established
	MsgStreamOpenEr byte = 0x12 // Exit -> Client: payload = error string
	MsgStreamData   byte = 0x13 // Bidirectional stream data
	MsgStreamClose  byte = 0x14 // Graceful half-close (FIN / CloseWrite)
	MsgStreamWindow byte = 0x15 // Per-stream byte credit window update (uint32 BE)
	MsgStreamReset  byte = 0x16 // Hard stream abort (RST / full bidirectional teardown)

	maxStreamsPerSession = 256 // Hard cap per circuit to prevent exit-relay FD/goroutine exhaustion
)

// sessionPipe adapts a Guard outer Session's MsgGuardTunnelRaw frames into an io.ReadWriteCloser
// so the Client can run a FULL second inner QIP-01 handshake directly with the Exit node!
type sessionPipe struct {
	sess         *Session
	rBuf         bytes.Buffer
	rMu          sync.Mutex
	closed       atomic.Bool
	onL3UDPReady atomic.Pointer[func([]byte)]
}

func (p *sessionPipe) Read(b []byte) (int, error) {
	p.rMu.Lock()
	defer p.rMu.Unlock()
	for p.rBuf.Len() == 0 {
		mt, _, payload, _, err := p.sess.RecvFrame()
		if err != nil {
			return 0, err
		}
		if mt == MsgL3UDPReady {
			if fn := p.onL3UDPReady.Load(); fn != nil && *fn != nil {
				(*fn)(append([]byte(nil), payload...))
			}
			continue
		}
		if mt != MsgGuardTunnelRaw {
			return 0, fmt.Errorf("unexpected guard frame type %d", mt)
		}
		p.rBuf.Write(payload)
	}
	return p.rBuf.Read(b)
}

func (p *sessionPipe) Write(b []byte) (int, error) {
	if p.closed.Load() {
		return 0, net.ErrClosed
	}
	// Exact maximum payload that fits inside ONE parent padded cell (parentCellSize - 4 length prefix).
	// Supports 2-hop (4096 -> 4050) AND 3-hop (4096 -> 4050 -> 4008) in 1 single outer 4096 B cell!
	parentCell := p.sess.cellSize
	if parentCell <= 0 {
		parentCell = CellSize
	}
	maxChunk := parentCell - 4
	written := 0
	for written < len(b) {
		end := written + maxChunk
		if end > len(b) {
			end = len(b)
		}
		if err := p.sess.SendFrame(MsgGuardTunnelRaw, 0, b[written:end]); err != nil {
			return written, err
		}
		written = end
	}
	return written, nil
}

type swState uint8

const (
	swAccepting swState = iota
	swDraining
	swAborted
)

// MsgPing / MsgPong provide lightweight liveness probes after OS sleep/SIGSTOP wakeups.
const (
	MsgPing byte = 0x24
	MsgPong byte = 0x25
)

// asyncStreamWriter decouples multiplexed RecvFrame() dispatch from per-stream TCP socket writes
// with a byte-bounded coalescing buffer (matching byte-counted SENDME flow control so thousands
// of tiny frames within the byte window NEVER overflow a fixed frame-count channel!).
type asyncStreamWriter struct {
	conn           net.Conn
	buf            []byte
	maxBytes       int
	done           chan struct{}
	mu             sync.Mutex
	cond           *sync.Cond
	state          swState
	started        bool
	halfCloseWrite bool
	onConsumed     func(n uint32)
	onAbort        func()
}

func newAsyncStreamWriter(conn net.Conn) *asyncStreamWriter {
	w := newAsyncStreamWriterPaused(conn)
	w.Start()
	return w
}

// newAsyncStreamWriterPaused buffers early MsgStreamData until Start() is called after
// the local proxy success reply (SOCKS5 / HTTP 200) is written, preventing banner-first races (SSH/SMTP).
func newAsyncStreamWriterPaused(conn net.Conn) *asyncStreamWriter {
	w := &asyncStreamWriter{
		conn: conn,
		// 6 MiB byte cap strictly exceeds the 4 MiB expanded byte window (512 KiB + 3.5 MiB)
		// regardless of frame size (zero spurious overflow during high-BDP 4K/HLS bursts!).
		maxBytes: 6 * 1024 * 1024,
		done:     make(chan struct{}),
	}
	w.cond = sync.NewCond(&w.mu)
	return w
}

func (w *asyncStreamWriter) Start() {
	w.mu.Lock()
	if w.started {
		w.mu.Unlock()
		return
	}
	w.started = true
	w.mu.Unlock()
	go w.loop()
}

func (w *asyncStreamWriter) loop() {
	defer close(w.done)
	chunk := make([]byte, 0, 64*1024)
	for {
		w.mu.Lock()
		for len(w.buf) == 0 && w.state == swAccepting {
			w.cond.Wait()
		}
		if w.state == swAborted {
			w.buf = nil
			w.mu.Unlock()
			return
		}
		if len(w.buf) == 0 && w.state == swDraining {
			hc := w.halfCloseWrite
			w.mu.Unlock()
			if hc {
				if cw, ok := w.conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
					return
				}
			}
			_ = w.conn.Close()
			return
		}
		take := len(w.buf)
		if take > 64*1024 {
			take = 64 * 1024
		}
		chunk = append(chunk[:0], w.buf[:take]...)
		if take == len(w.buf) {
			w.buf = w.buf[:0]
		} else {
			copy(w.buf, w.buf[take:])
			w.buf = w.buf[:len(w.buf)-take]
		}
		w.mu.Unlock()

		if _, err := w.conn.Write(chunk); err != nil {
			w.abortReset()
			if w.onAbort != nil {
				w.onAbort()
			}
			return
		}
		if w.onConsumed != nil {
			w.onConsumed(uint32(len(chunk)))
		}
	}
}

func (w *asyncStreamWriter) abortReset() {
	w.mu.Lock()
	w.state = swAborted
	w.buf = nil
	w.cond.Broadcast()
	w.mu.Unlock()
	if tc, ok := w.conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0) // Send TCP RST so local client NEVER sees clean EOF on truncation
	}
	_ = w.conn.Close()
}

// TryPush atomically enqueues payload if accepting and byte buffer has capacity.
// Never blocks the session receive loop; returns false if closed or saturated.
func (w *asyncStreamWriter) TryPush(payload []byte) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state != swAccepting {
		return false
	}
	if len(w.buf)+len(payload) > w.maxBytes {
		return false
	}
	w.buf = append(w.buf, payload...)
	w.cond.Signal()
	return true
}

// Enqueue is a compatibility alias for TryPush.
func (w *asyncStreamWriter) Enqueue(payload []byte) bool {
	return w.TryPush(payload)
}

// CloseGraceful stops accepting new frames and lets loop() drain ALL queued bytes
// cleanly before closing conn. Never touches conn if Start() hasn't run yet!
func (w *asyncStreamWriter) CloseGraceful() {
	w.mu.Lock()
	if w.state == swAccepting {
		w.state = swDraining
		w.cond.Broadcast()
	}
	w.mu.Unlock()
}

// CloseWriteGraceful drains all queued bytes and then performs TCP half-close
// (CloseWrite) so the peer's response can still be read on the same connection.
func (w *asyncStreamWriter) CloseWriteGraceful() {
	w.mu.Lock()
	if w.state == swAccepting {
		w.state = swDraining
		w.halfCloseWrite = true
		w.cond.Broadcast()
	}
	w.mu.Unlock()
}

// Abort immediately tears down conn with TCP RST (SetLinger(0)).
func (w *asyncStreamWriter) Abort() {
	w.abortReset()
}

// Close immediately closes conn and wakes loop() safely under mu.
func (w *asyncStreamWriter) Close() {
	w.mu.Lock()
	w.state = swAborted
	w.buf = nil
	w.cond.Broadcast()
	w.mu.Unlock()
	_ = w.conn.Close()
}

func (p *sessionPipe) Close() error {
	p.closed.Store(true)
	return p.sess.Close()
}

// GuardServer is a RAM-only Q-Veil Hop-1 Guard Relay.
// It sees ONLY (Client IP, Exit Address) and opaque encrypted bytes—never destination or plaintext.
type GuardServer struct {
	Identity             *ScopedIdentity
	Listener             net.Listener
	PadCells             bool
	VoucherVerifier      *VoucherVerifier             // Optional: if non-nil, requires valid RFC 9474 blind voucher before dialing Exit
	MultiEpochVerifier   *MultiEpochVoucherVerifier   // Optional: accepts tier-tagged (<epoch>:free|pro|sovereign|team) & rolling epochs
	TierPolicyOverride   func(tier string) TierPolicy // Optional override for per-tier Guard rate/cap enforcement (used in tests/ops)
	Resumption           *ResumptionTicketIssuer      // RAM-only 24h AEAD session resumption tickets (disabled for TierFree)
	MiddleRelayAddrs     map[string]bool              // Optional: middle relay addrs (host:port) rejected server-side for TierFree regardless of client flags
	AllowedFreeExitAddrs map[string]bool              // Optional: if non-empty, TierFree may ONLY dial listed exit addrs
	RelayRoleByAddr      map[string]string            // Optional: addr -> role ("guard"|"middle"|"exit"); any non-"exit" role is rejected server-side for TierFree
	policyMu             sync.RWMutex
	rateLimiter          atomic.Pointer[IPRateLimiter]
	handshakeTimeoutNs   atomic.Int64
	maxConcurrentConns   atomic.Int64
	activeConns          atomic.Int64
	rejectedConns        atomic.Uint64
	connMu               sync.Mutex
	conns                map[net.Conn]struct{}
}

func normalizeGuardRelayAddr(addr string) string {
	return strings.ToLower(strings.TrimSpace(addr))
}

// SetMiddleRelayAddrs atomically replaces the server-side set of middle relay addresses blocked for TierFree.
func (g *GuardServer) SetMiddleRelayAddrs(addrs []string) {
	m := make(map[string]bool, len(addrs))
	for _, a := range addrs {
		if norm := normalizeGuardRelayAddr(a); norm != "" {
			m[norm] = true
		}
	}
	g.policyMu.Lock()
	g.MiddleRelayAddrs = m
	g.policyMu.Unlock()
}

// SetAllowedFreeExitAddrs atomically replaces the server-side allowlist of exit addresses permitted for TierFree.
func (g *GuardServer) SetAllowedFreeExitAddrs(addrs []string) {
	m := make(map[string]bool, len(addrs))
	for _, a := range addrs {
		if norm := normalizeGuardRelayAddr(a); norm != "" {
			m[norm] = true
		}
	}
	g.policyMu.Lock()
	g.AllowedFreeExitAddrs = m
	g.policyMu.Unlock()
}

// SetRelayRoleByAddr atomically replaces the server-side addr -> role ("guard"|"middle"|"exit") map.
func (g *GuardServer) SetRelayRoleByAddr(roles map[string]string) {
	m := make(map[string]string, len(roles))
	for a, r := range roles {
		if norm := normalizeGuardRelayAddr(a); norm != "" {
			m[norm] = strings.ToLower(strings.TrimSpace(r))
		}
	}
	g.policyMu.Lock()
	g.RelayRoleByAddr = m
	g.policyMu.Unlock()
}

// checkFreeTierTargetAllowed enforces server-side 3-hop/middle-relay blocking for tiers where
// AllowMultiHop3 is false, checking both raw requested host:port and DNS-resolved ip:port
// so a client cannot bypass free-tier 2-hop enforcement by omitting "|hops=3" or via DNS aliases.
func (g *GuardServer) checkFreeTierTargetAllowed(rawAddr, resolvedAddr string) error {
	cands := []string{normalizeGuardRelayAddr(rawAddr)}
	if normRes := normalizeGuardRelayAddr(resolvedAddr); normRes != "" && normRes != cands[0] {
		cands = append(cands, normRes)
	}
	g.policyMu.RLock()
	defer g.policyMu.RUnlock()

	for _, c := range cands {
		if c == "" {
			continue
		}
		if g.MiddleRelayAddrs != nil && (g.MiddleRelayAddrs[c] || g.MiddleRelayAddrs[rawAddr] || g.MiddleRelayAddrs[resolvedAddr]) {
			return ErrTierMultiHopNotAllowed
		}
		if g.RelayRoleByAddr != nil {
			role := ""
			if r, ok := g.RelayRoleByAddr[c]; ok {
				role = r
			} else if r, ok := g.RelayRoleByAddr[rawAddr]; ok {
				role = r
			} else if r, ok := g.RelayRoleByAddr[resolvedAddr]; ok {
				role = r
			}
			if role != "" && strings.ToLower(strings.TrimSpace(role)) != "exit" {
				return ErrTierMultiHopNotAllowed
			}
		}
	}
	if len(g.AllowedFreeExitAddrs) > 0 {
		allowed := false
		for _, c := range cands {
			if g.AllowedFreeExitAddrs[c] {
				allowed = true
				break
			}
		}
		if !allowed && !g.AllowedFreeExitAddrs[rawAddr] && !g.AllowedFreeExitAddrs[resolvedAddr] {
			return ErrTierMultiHopNotAllowed
		}
	}
	return nil
}

func StartGuard(listenAddr string, padCells bool) (*GuardServer, error) {
	return StartGuardWithVoucherVerifier(listenAddr, padCells, nil)
}

func StartGuardWithVoucherVerifier(listenAddr string, padCells bool, vv *VoucherVerifier) (*GuardServer, error) {
	id, err := GenerateScopedIdentity("guard_relay")
	if err != nil {
		return nil, err
	}
	return StartGuardWithIdentity(listenAddr, padCells, vv, id)
}

// StartGuardWithIdentity boots a GuardServer using a pre-loaded (persistent) ScopedIdentity
// so restarting a relay preserves its pinned IDHex in the signed directory!
func StartGuardWithIdentity(listenAddr string, padCells bool, vv *VoucherVerifier, id *ScopedIdentity) (*GuardServer, error) {
	if id == nil {
		var err error
		id, err = GenerateScopedIdentity("guard_relay")
		if err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	g := &GuardServer{
		Identity:        id,
		Listener:        ln,
		PadCells:        padCells,
		VoucherVerifier: vv,
		Resumption:      NewResumptionTicketIssuer(DefaultResumptionTicketTTL),
	}
	g.rateLimiter.Store(NewIPRateLimiter(20, 40))
	g.handshakeTimeoutNs.Store(int64(10 * time.Second))
	g.maxConcurrentConns.Store(4096)
	go g.serve()
	return g, nil
}

// SetRateLimiter safely hot-swaps the per-IP DoS rate limiter while GuardServer is running.
func (g *GuardServer) SetRateLimiter(rl *IPRateLimiter) {
	g.rateLimiter.Store(rl)
}

// SetDoSLimits configures handshake timeout and maximum concurrent connections atomically.
func (g *GuardServer) SetDoSLimits(handshakeTimeout time.Duration, maxConns int64) {
	if handshakeTimeout > 0 {
		g.handshakeTimeoutNs.Store(int64(handshakeTimeout))
	}
	if maxConns > 0 {
		g.maxConcurrentConns.Store(maxConns)
	}
}

// RejectedConns returns the number of connections dropped by rate-limit or MaxConcurrentConns DoS guards.
func (g *GuardServer) RejectedConns() uint64 { return g.rejectedConns.Load() }

func (g *GuardServer) Close() error {
	err := g.Listener.Close()
	g.connMu.Lock()
	for c := range g.conns {
		_ = c.Close()
		delete(g.conns, c)
	}
	g.connMu.Unlock()
	return err
}

func (g *GuardServer) trackConn(c net.Conn) {
	g.connMu.Lock()
	if g.conns == nil {
		g.conns = make(map[net.Conn]struct{})
	}
	g.conns[c] = struct{}{}
	g.connMu.Unlock()
}

func (g *GuardServer) untrackConn(c net.Conn) {
	g.connMu.Lock()
	delete(g.conns, c)
	g.connMu.Unlock()
}

func (g *GuardServer) serve() {
	for {
		conn, err := g.Listener.Accept()
		if err != nil {
			return
		}
		if rl := g.rateLimiter.Load(); rl != nil && !rl.Allow(conn.RemoteAddr().String()) {
			g.rejectedConns.Add(1)
			_ = conn.Close()
			continue
		}
		maxC := g.maxConcurrentConns.Load()
		if maxC > 0 && g.activeConns.Add(1) > maxC {
			g.activeConns.Add(-1)
			g.rejectedConns.Add(1)
			_ = conn.Close()
			continue
		}
		g.trackConn(conn)
		go func(c net.Conn) {
			defer g.untrackConn(c)
			defer g.activeConns.Add(-1)
			g.handleClient(c)
		}(conn)
	}
}

func (g *GuardServer) handleClient(conn net.Conn) {
	defer conn.Close()
	hsTimeout := time.Duration(g.handshakeTimeoutNs.Load())
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(hsTimeout))
	sess, err := HandshakeResponder(conn, g.Identity, g.PadCells)
	if err != nil {
		return
	}
	if g.PadCells && g.VoucherVerifier == nil && g.MultiEpochVerifier == nil {
		sess.cellSize = 4050 // 1 Middle cell (4088B wire) fits 1:1 inside 1 Guard 4096B cell
	}
	_ = conn.SetDeadline(time.Time{})
	defer sess.Close()

	// If commercial RFC 9474 blind voucher admission is enabled, enforce it strictly before dialing Exit.
	// Also accepts RAM-only 24h AEAD Session Resumption Tickets (MsgVoucherResume) so Wi-Fi blinks,
	// 5G handoffs, and laptop sleeps reconnect with ZERO extra passes burned from the user's wallet.
	// Tier-tagged epochs ("2027-01:free"|"pro"|"sovereign"|"team") enforce bandwidth & hop policies;
	// legacy bare epochs ("2026-12") map to "pro" (unlimited) for 100% backward compatibility.
	sessionTier := TierPro
	requireVoucher := g.VoucherVerifier != nil || g.MultiEpochVerifier != nil
	if requireVoucher {
		mt, _, payload, _, err := sess.RecvFrame()
		if err != nil {
			return
		}
		switch mt {
		case MsgVoucherResume:
			if g.Resumption == nil {
				_ = sess.SendFrame(MsgVoucherRejected, 0, []byte("resumption ticket invalid or expired"))
				return
			}
			var claims *ResumptionClaims
			if g.MultiEpochVerifier != nil {
				var vErr error
				claims, vErr = g.Resumption.VerifyForEpochs(string(payload), "", "")
				if vErr != nil || (!g.MultiEpochVerifier.HasEpoch(claims.Epoch) && g.VoucherVerifier == nil) {
					_ = sess.SendFrame(MsgVoucherRejected, 0, []byte("resumption ticket invalid or expired"))
					return
				}
				if !g.MultiEpochVerifier.HasEpoch(claims.Epoch) && g.VoucherVerifier != nil {
					g.VoucherVerifier.mu.Lock()
					activeEpoch := g.VoucherVerifier.Epoch
					graceEpoch := g.VoucherVerifier.graceEpoch
					g.VoucherVerifier.mu.Unlock()
					if _, vErr2 := g.Resumption.VerifyForEpochs(string(payload), activeEpoch, graceEpoch); vErr2 != nil {
						_ = sess.SendFrame(MsgVoucherRejected, 0, []byte("resumption ticket invalid or expired"))
						return
					}
				}
			} else {
				g.VoucherVerifier.mu.Lock()
				activeEpoch := g.VoucherVerifier.Epoch
				graceEpoch := g.VoucherVerifier.graceEpoch
				g.VoucherVerifier.mu.Unlock()
				var vErr error
				claims, vErr = g.Resumption.VerifyForEpochs(string(payload), activeEpoch, graceEpoch)
				if vErr != nil {
					_ = sess.SendFrame(MsgVoucherRejected, 0, []byte("resumption ticket invalid or expired"))
					return
				}
			}
			sessionTier = ParseVoucherTier(claims.Epoch)
			if !PolicyForTier(sessionTier).AllowResumption {
				_ = sess.SendFrame(MsgVoucherRejected, 0, []byte("session resumption is disabled on the free tier"))
				return
			}
			if err := sess.SendFrame(MsgVoucherAccepted, 0, encodeVoucherAccepted(string(payload))); err != nil {
				return
			}
		case MsgVoucherPresent:
			var voucher AccessVoucher
			if err := json.Unmarshal(payload, &voucher); err != nil {
				_ = sess.SendFrame(MsgVoucherRejected, 0, []byte("malformed access voucher"))
				return
			}
			var redeemErr error
			if g.MultiEpochVerifier != nil && (g.MultiEpochVerifier.HasEpoch(voucher.Epoch) || g.VoucherVerifier == nil) {
				redeemErr = g.MultiEpochVerifier.Redeem(&voucher)
			} else if g.VoucherVerifier != nil {
				redeemErr = g.VoucherVerifier.Redeem(&voucher)
			}
			if redeemErr != nil {
				_ = sess.SendFrame(MsgVoucherRejected, 0, []byte(redeemErr.Error()))
				return
			}
			sessionTier = ParseVoucherTier(voucher.Epoch)
			ticket := ""
			if g.Resumption != nil && PolicyForTier(sessionTier).AllowResumption {
				ticket, _ = g.Resumption.Mint(voucher.Epoch)
			}
			if err := sess.SendFrame(MsgVoucherAccepted, 0, encodeVoucherAccepted(ticket)); err != nil {
				return
			}
		default:
			_ = sess.SendFrame(MsgVoucherRejected, 0, []byte("RFC 9474 blind voucher required"))
			return
		}
	}

	// Next frame: either optional MsgVoucherPresent/MsgVoucherResume (when guard is open-access) or MsgGuardDialExit
	mt, _, payload, _, err := sess.RecvFrame()
	if err != nil {
		return
	}
	if (mt == MsgVoucherPresent || mt == MsgVoucherResume) && !requireVoucher {
		if err := sess.SendFrame(MsgVoucherAccepted, 0, nil); err != nil {
			return
		}
		mt, _, payload, _, err = sess.RecvFrame()
		if err != nil {
			return
		}
	}
	if mt != MsgGuardDialExit {
		return
	}
	exitAddr, requestedHops := ParseDialExitTarget(payload)
	var limiter *TierBandwidthLimiter
	if g.TierPolicyOverride != nil {
		limiter = NewTierBandwidthLimiterWithPolicy(g.TierPolicyOverride(sessionTier))
	} else {
		limiter = NewTierBandwidthLimiter(sessionTier)
	}
	if err := limiter.CheckHopPolicy(requestedHops); err != nil {
		_ = sess.SendFrame(MsgVoucherRejected, 0, []byte(err.Error()))
		return
	}
	eHost, ePortStr, err := net.SplitHostPort(exitAddr)
	if err != nil {
		return
	}
	ePort, err := strconv.Atoi(ePortStr)
	if err != nil || ePort < 1 || ePort > 65535 {
		return
	}
	// Anti-SSRF on Guard: block cloud metadata (169.254.169.254) and private LANs on public guards
	lHost, _, _ := net.SplitHostPort(g.Listener.Addr().String())
	isLocalGuard := lHost == "127.0.0.1" || lHost == "::1" || lHost == "localhost"
	resolvedExitIP, err := ValidateExitTarget(eHost, ePort, ExitPolicy{AllowLoopback: isLocalGuard, BlockSMTPPort25: true})
	if err != nil {
		return
	}
	resolvedExitAddr := net.JoinHostPort(resolvedExitIP, ePortStr)
	if !limiter.Policy().AllowMultiHop3 {
		if err := g.checkFreeTierTargetAllowed(exitAddr, resolvedExitAddr); err != nil {
			_ = sess.SendFrame(MsgVoucherRejected, 0, []byte(err.Error()))
			return
		}
	}
	exitConn, err := net.DialTimeout("tcp", resolvedExitAddr, 10*time.Second)
	if err != nil {
		return
	}
	defer exitConn.Close()

	if err := sess.SendFrame(MsgGuardExitReady, 0, nil); err != nil {
		return
	}

	// Bidirectional opaque relay: Client <-> Guard(QIP-01 outer) <-> Exit(raw TCP carrying QIP-01 inner)
	relayCtx, relayCancel := context.WithCancel(context.Background())
	defer relayCancel()
	var wg sync.WaitGroup
	wg.Add(2)

	// Guard -> Exit
	go func() {
		defer wg.Done()
		defer relayCancel()
		defer exitConn.Close()
		for {
			mType, _, data, _, err := sess.RecvFrame()
			if err != nil || mType != MsgGuardTunnelRaw {
				return
			}
			if err := limiter.WaitAndAccount(relayCtx, len(data)); err != nil {
				return
			}
			if _, err := exitConn.Write(data); err != nil {
				return
			}
		}
	}()

	// Exit -> Guard -> Client
	go func() {
		defer wg.Done()
		defer relayCancel()
		defer sess.Close()
		readCap := CellSize - 4
		if sess.cellSize > 4 && sess.cellSize-4 < readCap {
			readCap = sess.cellSize - 4
		}
		buf := make([]byte, readCap)
		for {
			n, err := exitConn.Read(buf)
			if n > 0 {
				if limErr := limiter.WaitAndAccount(relayCtx, n); limErr != nil {
					return
				}
				if wErr := sess.SendFrame(MsgGuardTunnelRaw, 0, buf[:n]); wErr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	wg.Wait()
}

// ExitPolicy controls abuse prevention on a Q-Veil Exit node.
type ExitPolicy struct {
	BlockSMTPPort25 bool // Default true: blocks spam abuse on port 25
	AllowLoopback   bool // False in production clearnet exits; true for mesh/testing
}

// ExitServer is a RAM-only Q-Veil Hop-2 Exit Node that terminates the inner E2E QIP-01 session
// and multiplexes outbound TCP streams.
type ExitServer struct {
	Identity           *ScopedIdentity
	Listener           net.Listener
	Policy             ExitPolicy
	PadCells           bool
	rateLimiter        atomic.Pointer[IPRateLimiter]
	handshakeTimeoutNs atomic.Int64
	maxConcurrentConns atomic.Int64
	activeConns        atomic.Int64
	packetHandler      atomic.Pointer[func(sess *Session, ipPkt []byte)]
}

// SetRateLimiter safely hot-swaps the per-IP DoS rate limiter on ExitServer.
func (e *ExitServer) SetRateLimiter(rl *IPRateLimiter) {
	e.rateLimiter.Store(rl)
}

// SetPacketHandler registers a unified L3 IPv4/IPv6 packet handler dispatched directly
// from ExitServer's single RecvFrame() loop (eliminates dual-reader competition with L3NATRouter).
func (e *ExitServer) SetPacketHandler(fn func(sess *Session, ipPkt []byte)) {
	if fn == nil {
		e.packetHandler.Store(nil)
		return
	}
	e.packetHandler.Store(&fn)
}

func StartExit(listenAddr string, policy ExitPolicy, padCells bool) (*ExitServer, error) {
	id, err := GenerateScopedIdentity("exit_node")
	if err != nil {
		return nil, err
	}
	return StartExitWithIdentity(listenAddr, policy, padCells, id)
}

// StartExitWithIdentity boots an ExitServer using a pre-loaded (persistent) ScopedIdentity
// so restarting an exit relay preserves its pinned IDHex in the signed directory!
func StartExitWithIdentity(listenAddr string, policy ExitPolicy, padCells bool, id *ScopedIdentity) (*ExitServer, error) {
	if id == nil {
		var err error
		id, err = GenerateScopedIdentity("exit_node")
		if err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	e := &ExitServer{Identity: id, Listener: ln, Policy: policy, PadCells: padCells}
	e.rateLimiter.Store(NewIPRateLimiter(40, 80))
	e.handshakeTimeoutNs.Store(int64(10 * time.Second))
	e.maxConcurrentConns.Store(4096)
	go e.serve()
	return e, nil
}

func (e *ExitServer) Close() error { return e.Listener.Close() }

func (e *ExitServer) serve() {
	for {
		conn, err := e.Listener.Accept()
		if err != nil {
			return
		}
		if rl := e.rateLimiter.Load(); rl != nil && !rl.Allow(conn.RemoteAddr().String()) {
			_ = conn.Close()
			continue
		}
		maxC := e.maxConcurrentConns.Load()
		if maxC > 0 && e.activeConns.Add(1) > maxC {
			e.activeConns.Add(-1)
			_ = conn.Close()
			continue
		}
		go func(c net.Conn) {
			defer e.activeConns.Add(-1)
			e.handleSession(c)
		}(conn)
	}
}

func (e *ExitServer) resolveAllowedTarget(targetAddr string) (string, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return "", errors.New("invalid target host:port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", errors.New("invalid target port")
	}
	resolvedIP, err := ValidateExitTarget(host, port, e.Policy)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(resolvedIP, portStr), nil
}

func (e *ExitServer) checkTargetAllowed(targetAddr string) error {
	_, err := e.resolveAllowedTarget(targetAddr)
	return err
}

func (e *ExitServer) handleSession(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	sess, err := HandshakeResponder(conn, e.Identity, e.PadCells)
	if err != nil {
		return
	}
	if e.PadCells {
		sess.cellSize = 4008 // 22B hdr + 4008B pt + 16B tag = 4046B <= 4046B (1 Middle 4050B cell -> 1 Guard 4096B cell!)
	}
	_ = conn.SetDeadline(time.Time{})
	defer sess.Close()

	var mu sync.Mutex
	var inFlightStreams atomic.Int32
	streams := make(map[uint32]*asyncStreamWriter)
	windows := make(map[uint32]*StreamCreditWindow)
	aborts := make(map[uint32]func())
	drr := NewDRRScheduler(DefaultDRRQuantum, DefaultDRRCircuitBudget)
	sessStop := make(chan struct{})
	go func() {
		for {
			sid, mt, payload, ok := drr.DequeueFrame(sessStop)
			if !ok {
				return
			}
			if err := sess.SendFrame(mt, sid, payload); err != nil {
				drr.Close()
				return
			}
		}
	}()
	var nat *L3NATRouter
	closeAll := func() {
		if nat != nil {
			nat.CloseFlows()
		}
		close(sessStop)
		drr.Close()
		mu.Lock()
		for id, ab := range aborts {
			ab()
			delete(aborts, id)
		}
		for id, sw := range streams {
			sw.Close()
			delete(streams, id)
		}
		for id, win := range windows {
			win.Close()
			delete(windows, id)
		}
		mu.Unlock()
	}
	defer closeAll()

	for {
		mt, sid, payload, _, err := sess.RecvFrame()
		if err != nil {
			return
		}
		switch mt {
		case MsgStreamWindow:
			if delta, ok := DecodeStreamWindow(payload); ok {
				mu.Lock()
				win := windows[sid]
				mu.Unlock()
				if win != nil {
					win.AddCredit(delta)
				}
			}

		case MsgIPPacket:
			if h := e.packetHandler.Load(); h != nil && *h != nil {
				(*h)(sess, append([]byte(nil), payload...))
			} else {
				if nat == nil {
					nat = NewL3NATRouterInline(sess, "10.77.0.1", e.Policy)
				}
				nat.HandlePacket(payload)
			}

		case MsgIPPacketBatch:
			if h := e.packetHandler.Load(); h != nil && *h != nil {
				cb := *h
				ForEachBatchedIPPacket(payload, func(pkt []byte) {
					cb(sess, append([]byte(nil), pkt...))
				})
			} else {
				if nat == nil {
					nat = NewL3NATRouterInline(sess, "10.77.0.1", e.Policy)
				}
				ForEachBatchedIPPacket(payload, nat.HandlePacket)
			}

		case MsgPing:
			_ = sess.SendFrame(MsgPong, sid, nil)

		case MsgStreamOpen:
			if inFlightStreams.Add(1) > int32(maxStreamsPerSession) {
				inFlightStreams.Add(-1)
				_ = sess.SendFrame(MsgStreamOpenEr, sid, []byte("per-session stream limit exceeded"))
				continue
			}
			target := string(payload)
			go func(streamID uint32, rawTarget string) {
				defer inFlightStreams.Add(-1)
				dest, err := e.resolveAllowedTarget(rawTarget)
				if err != nil {
					_ = sess.SendFrame(MsgStreamOpenEr, streamID, []byte(err.Error()))
					return
				}
				targetConn, err := net.DialTimeout("tcp", dest, 10*time.Second)
				if err != nil {
					_ = sess.SendFrame(MsgStreamOpenEr, streamID, []byte(err.Error()))
					return
				}
				sw := newAsyncStreamWriter(targetConn)
				sw.onConsumed = NewWindowReplenisher(sess, streamID, DefaultWindowReplenishThreshold)
				win := NewStreamCreditWindow(DefaultStreamInitialWindow)
				streamAbortCh := make(chan struct{})
				var abortOnce sync.Once
				abortStream := func() {
					abortOnce.Do(func() {
						close(streamAbortCh)
						win.Close()
						sw.Abort()
					})
				}
				mu.Lock()
				if _, dup := aborts[streamID]; dup {
					mu.Unlock()
					abortStream()
					_ = sess.SendFrame(MsgStreamOpenEr, streamID, []byte("duplicate stream id"))
					return
				}
				if len(streams) >= maxStreamsPerSession {
					mu.Unlock()
					abortStream()
					_ = sess.SendFrame(MsgStreamOpenEr, streamID, []byte("per-session stream limit exceeded"))
					return
				}
				streams[streamID] = sw
				windows[streamID] = win
				aborts[streamID] = abortStream
				mu.Unlock()
				if err := sess.SendFrame(MsgStreamOpenOK, streamID, nil); err != nil {
					mu.Lock()
					if streams[streamID] == sw {
						delete(streams, streamID)
						delete(windows, streamID)
						delete(aborts, streamID)
					}
					mu.Unlock()
					abortStream()
					return
				}
				chunkCap := 3968 // 3968 + 4 = 3972 <= 4008 inner cell -> 1:1:1 padded cell
				if !e.PadCells {
					chunkCap = 32768 // 32 KiB jumbo streaming frames in Fast Mode (8x fewer frames!)
				}
				buf := make([]byte, chunkCap)
				var rErr error
				for {
					var n int
					n, rErr = targetConn.Read(buf)
					if n > 0 {
						// Protocol v2 per-stream byte-credit backpressure: use streamAbortCh (NOT sw.done!)
						// so a client TCP half-close (CloseWrite) NEVER cuts off large (>512 KiB) server replies,
						// while MsgStreamReset (client quit) aborts immediately!
						if !win.WaitConsume(uint32(n), streamAbortCh) {
							break
						}
						if !drr.EnqueueFrameWait(streamID, MsgStreamData, buf[:n], streamAbortCh) {
							break
						}
					}
					if rErr != nil {
						break
					}
				}
				if rErr == io.EOF {
					// Server cleanly closed its write side (FIN): notify client and wait for
					// client's upload side (sw.done) or hard reset (streamAbortCh) before
					// tearing down targetConn, so client-to-server uploads still finish intact!
					drr.EnqueueFrameWait(streamID, MsgStreamClose, nil, sessStop)
					select {
					case <-sw.done:
					case <-streamAbortCh:
					case <-sessStop:
					}
				} else {
					// Server crashed / TCP RST / read error: send MsgStreamReset (NOT MsgStreamClose!)
					// so the local app receives an explicit TCP RST error instead of a false clean EOF!
					drr.EnqueueFrameWait(streamID, MsgStreamReset, nil, sessStop)
				}
				closeOrderly := func() {
					abortOnce.Do(func() {
						close(streamAbortCh)
						win.Close()
						sw.Close()
					})
				}
				mu.Lock()
				if streams[streamID] == sw {
					delete(streams, streamID)
				}
				if windows[streamID] == win {
					delete(windows, streamID)
				}
				delete(aborts, streamID)
				mu.Unlock()
				if rErr == io.EOF {
					closeOrderly()
				} else {
					abortStream()
				}
			}(sid, target)

		case MsgStreamData:
			mu.Lock()
			sw := streams[sid]
			ab := aborts[sid]
			mu.Unlock()
			if sw != nil && !sw.TryPush(payload) {
				// NEVER silently drop reliable TCP stream bytes: explicitly abort saturated stream!
				mu.Lock()
				if streams[sid] == sw {
					delete(streams, sid)
					delete(windows, sid)
					delete(aborts, sid)
				}
				mu.Unlock()
				if ab != nil {
					ab()
				} else {
					sw.Close()
				}
				_ = sess.SendFrame(MsgStreamReset, sid, nil)
			}

		case MsgStreamClose:
			// Client TCP half-close (FIN): close target write side gracefully while keeping
			// windows[sid] and aborts[sid] alive so the server can finish sending large replies!
			mu.Lock()
			sw := streams[sid]
			delete(streams, sid)
			mu.Unlock()
			if sw != nil {
				sw.CloseWriteGraceful()
			}

		case MsgStreamReset:
			// Client hard abort / app quit (RST): tear down target socket & download loop immediately!
			mu.Lock()
			sw := streams[sid]
			ab := aborts[sid]
			delete(streams, sid)
			delete(windows, sid)
			delete(aborts, sid)
			mu.Unlock()
			if ab != nil {
				ab()
			} else if sw != nil {
				sw.Close()
			}
		}
	}
}

// ClientVPN maintains a persistent 2-hop Q-Veil circuit (Client -> Guard -> Exit)
// and exposes an RFC 1928 SOCKS5 proxy with a strict fail-closed kill switch.
type ClientVPN struct {
	Identity     *ScopedIdentity
	SOCKSAddr    string
	Listener     net.Listener
	ResumeTicket string // Optional 24h RAM-only AEAD ticket from Guard for zero-extra-pass auto-reconnect
	innerSess    *Session
	outerSess    *Session
	mobileQuic   *QuicMobileSession
	daitaMachine *DAITACoverMachine
	nextStreamID     atomic.Uint32
	alive            atomic.Bool
	lastRxUnixNano   atomic.Int64
	peerSupportsPong atomic.Bool

	mu            sync.Mutex
	openWait      map[uint32]chan error
	streams       map[uint32]*asyncStreamWriter
	sendWins      map[uint32]*StreamCreditWindow
	packetHandler atomic.Pointer[func(ipPkt []byte)]
	udpFastPath   atomic.Pointer[ClientUDPFastPath]
	drrMu         sync.Mutex
	drrClosed     bool
	drr           *DRRScheduler
	drrStop       chan struct{}
}

func (c *ClientVPN) registerSendWindowLocked(sid uint32) *StreamCreditWindow {
	if c.sendWins == nil {
		c.sendWins = make(map[uint32]*StreamCreditWindow)
	}
	win := NewStreamCreditWindow(DefaultStreamInitialWindow)
	c.sendWins[sid] = win
	return win
}

func (c *ClientVPN) closeSendWindowLocked(sid uint32) {
	if c.sendWins == nil {
		return
	}
	if win, ok := c.sendWins[sid]; ok {
		win.Close()
		delete(c.sendWins, sid)
	}
}

func (c *ClientVPN) ensureDRR() (*DRRScheduler, <-chan struct{}) {
	c.drrMu.Lock()
	defer c.drrMu.Unlock()
	if c.drrClosed {
		return nil, nil
	}
	if c.drr == nil {
		drr := NewDRRScheduler(DefaultDRRQuantum, DefaultDRRCircuitBudget)
		stop := make(chan struct{})
		c.drr = drr
		c.drrStop = stop
		go func() {
			for {
				sid, mt, payload, ok := drr.DequeueFrame(stop)
				if !ok {
					return
				}
				if err := c.innerSess.SendFrame(mt, sid, payload); err != nil {
					c.stopDRR()
					return
				}
			}
		}()
	}
	return c.drr, c.drrStop
}

func (c *ClientVPN) stopDRR() {
	c.drrMu.Lock()
	if !c.drrClosed {
		c.drrClosed = true
		if c.drrStop != nil {
			close(c.drrStop)
		}
		if c.drr != nil {
			c.drr.Close()
		}
	}
	c.drrMu.Unlock()
}

func (c *ClientVPN) sendStreamFrame(sid uint32, mt byte, payload []byte) bool {
	drr, stop := c.ensureDRR()
	if drr == nil {
		return false
	}
	return drr.EnqueueFrameWait(sid, mt, payload, stop)
}

// SetPacketHandler registers a unified L3 IPv4/IPv6 packet callback dispatched directly
// from ClientVPN's single rxLoop() or QUIC DATAGRAM loop (eliminates dual-reader contention).
func (c *ClientVPN) SetPacketHandler(fn func(ipPkt []byte)) {
	if fn == nil {
		c.packetHandler.Store(nil)
		return
	}
	c.packetHandler.Store(&fn)
}

func (c *ClientVPN) HasUDPFastPath() bool {
	return c.udpFastPath.Load() != nil
}

// SendIPPacket sends one raw L3 IPv4 packet over the optimal E2E PQ channel:
// - When the 2-hop raw-UDP L3 fast-path (:8444) is active, ALL IPv4 packets (TCP/UDP/ICMP)
//   travel over 8 MiB-buffered raw UDP (zero TCP-over-TCP, zero HoL, zero 32-dgram cap!).
// - Otherwise UDP/ICMP use RFC 9221 QUIC DATAGRAM and TCP uses zero-drop MsgIPPacket/Batch.
func (c *ClientVPN) SendIPPacket(pkt []byte) error {
	if len(pkt) < 20 {
		return nil
	}
	if fp := c.udpFastPath.Load(); fp != nil && len(pkt) <= 1450 {
		if err := fp.SendIPPacket(pkt); err == nil {
			return nil
		}
	}
	proto := pkt[9]
	if c.mobileQuic != nil && len(pkt) <= 1320 && proto != 6 {
		if dg, err := c.innerSess.SealDatagram(pkt); err == nil {
			if dErr := c.mobileQuic.SendDatagram(dg); dErr == nil {
				return nil
			}
		}
	}
	return c.innerSess.SendFrame(MsgIPPacket, 0, pkt)
}

// SendIPPacketBatch sends a packed MsgIPPacketBatch payload ([uint16 BE len | IPv4 pkt]...)
// up to 4004 bytes in a single 4008B padded cell (packs up to 3x 1280B MTU segments or 90x 40B ACKs).
func (c *ClientVPN) SendIPPacketBatch(batchPayload []byte) error {
	if len(batchPayload) == 0 {
		return nil
	}
	return c.innerSess.SendFrame(MsgIPPacketBatch, 0, batchPayload)
}

// rxDatagramLoop receives RFC 9221 E2E PQ-encrypted L3 datagrams on QUIC circuits with zero HoL blocking.
func (c *ClientVPN) rxDatagramLoop() {
	if c.mobileQuic == nil {
		return
	}
	for c.alive.Load() {
		dg, err := c.mobileQuic.ReceiveDatagram(context.Background())
		if err != nil {
			return
		}
		pkt, oErr := c.innerSess.OpenDatagram(dg)
		if oErr != nil {
			continue
		}
		if h := c.packetHandler.Load(); h != nil && *h != nil {
			(*h)(pkt)
		}
	}
}

// ClientCircuitOptions configures cryptographic relay pinning and commercial voucher admission.
type ClientCircuitOptions struct {
	PadCells         bool
	PureNonLattice   bool // When true, uses exclusively HQC-256 KEM + SLH-DSA-SHA2-128f signatures (zero lattice, zero ECC)
	Voucher          *AccessVoucher
	ResumeTicket     string // Optional 24h RAM-only AEAD ticket from Guard (avoids burning another pass on auto-reconnect)
	PinnedGuardIDHex string // If non-empty, fails closed on active-MITM Guard key mismatch
	PinnedExitIDHex  string // If non-empty, fails closed on active-MITM Exit key mismatch
}

func StartClientSOCKS5(socksListen, guardAddr, exitAddr string, padCells bool) (*ClientVPN, error) {
	return StartClientSOCKS5WithOptionsContext(context.Background(), socksListen, guardAddr, exitAddr, ClientCircuitOptions{PadCells: padCells})
}

func StartClientSOCKS5Context(ctx context.Context, socksListen, guardAddr, exitAddr string, padCells bool) (*ClientVPN, error) {
	return StartClientSOCKS5WithOptionsContext(ctx, socksListen, guardAddr, exitAddr, ClientCircuitOptions{PadCells: padCells})
}

func StartClientSOCKS5WithVoucher(socksListen, guardAddr, exitAddr string, padCells bool, voucher *AccessVoucher) (*ClientVPN, error) {
	return StartClientSOCKS5WithOptionsContext(context.Background(), socksListen, guardAddr, exitAddr, ClientCircuitOptions{PadCells: padCells, Voucher: voucher})
}

func StartClientSOCKS5WithOptions(socksListen, guardAddr, exitAddr string, opts ClientCircuitOptions) (*ClientVPN, error) {
	return StartClientSOCKS5WithOptionsContext(context.Background(), socksListen, guardAddr, exitAddr, opts)
}

func StartClientSOCKS5WithOptionsContext(ctx context.Context, socksListen, guardAddr, exitAddr string, opts ClientCircuitOptions) (*ClientVPN, error) {
	if guardAddr == "" || exitAddr == "" || guardAddr == exitAddr {
		return nil, errors.New("FAIL-CLOSED: Q-Veil 2-hop VPN requires distinct guardAddr and exitAddr")
	}
	id, err := GenerateScopedIdentity("vpn_client")
	if err != nil {
		return nil, err
	}

	// Hop 1: Persistent QIP-01 outer session to Guard (cancellable on ctx so Disconnect aborts silent TCP immediately!)
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	rawGuard, err := dialer.DialContext(ctx, "tcp", guardAddr)
	if err != nil {
		return nil, fmt.Errorf("dial guard: %w", err)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = rawGuard.SetDeadline(time.Now())
		_ = rawGuard.Close()
	})
	defer stopCancel()
	if tc, ok := rawGuard.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
		_ = tc.SetNoDelay(true)
	}
	var outerSess *Session
	if opts.PureNonLattice {
		outerSess, err = HandshakeInitiatorPureNonLattice(rawGuard, id, opts.PadCells)
	} else {
		outerSess, err = HandshakeInitiator(rawGuard, id, opts.PadCells)
	}
	if err != nil {
		_ = rawGuard.Close()
		return nil, fmt.Errorf("guard handshake: %w", err)
	}
	if opts.PinnedGuardIDHex != "" && outerSess.RemoteID.IDHex != opts.PinnedGuardIDHex {
		_ = outerSess.Close()
		return nil, fmt.Errorf("FAIL-CLOSED MITM DETECTED: guard IDHex %s != pinned %s", outerSess.RemoteID.IDHex, opts.PinnedGuardIDHex)
	}
	var grantedTicket string
	if opts.ResumeTicket != "" {
		if err := outerSess.SendFrame(MsgVoucherResume, 0, []byte(opts.ResumeTicket)); err != nil {
			_ = outerSess.Close()
			return nil, err
		}
		vmt, _, vPayload, _, err := outerSess.RecvFrame()
		if err != nil {
			_ = outerSess.Close()
			return nil, fmt.Errorf("guard resume handshake failed: %w", err)
		}
		if vmt != MsgVoucherAccepted {
			_ = outerSess.Close()
			return nil, fmt.Errorf("guard rejected resumption ticket: %s", string(vPayload))
		}
		if tk := decodeVoucherAcceptedTicket(vPayload); tk != "" {
			grantedTicket = tk
		} else {
			grantedTicket = opts.ResumeTicket
		}
	} else if opts.Voucher != nil {
		rawV, err := json.Marshal(opts.Voucher)
		if err != nil {
			_ = outerSess.Close()
			return nil, err
		}
		if err := outerSess.SendFrame(MsgVoucherPresent, 0, rawV); err != nil {
			_ = outerSess.Close()
			return nil, err
		}
		vmt, _, vPayload, _, err := outerSess.RecvFrame()
		if err != nil {
			_ = outerSess.Close()
			return nil, fmt.Errorf("guard voucher handshake failed: %w", err)
		}
		if vmt != MsgVoucherAccepted {
			_ = outerSess.Close()
			return nil, fmt.Errorf("guard rejected blind voucher: %s", string(vPayload))
		}
		grantedTicket = decodeVoucherAcceptedTicket(vPayload)
	}
	if err := outerSess.SendFrame(MsgGuardDialExit, 0, []byte(exitAddr)); err != nil {
		_ = outerSess.Close()
		return nil, err
	}
	mt, _, payload, _, err := outerSess.RecvFrame()
	if err != nil || mt != MsgGuardExitReady {
		_ = outerSess.Close()
		if mt == MsgVoucherRejected {
			return nil, fmt.Errorf("guard rejected access: %s", string(payload))
		}
		return nil, errors.New("guard failed to connect to exit")
	}

	// Hop 2: Full E2E QIP-01 inner session to Exit tunneled INSIDE Guard's encrypted session!
	// Use a fresh unlinkable ephemeral identity per hop so Guard and Exit can NEVER correlate initId.
	exitClientID, err := GenerateScopedIdentity("vpn_client")
	if err != nil {
		_ = outerSess.Close()
		return nil, err
	}
	pipe := &sessionPipe{sess: outerSess}
	var innerSess *Session
	if opts.PureNonLattice {
		innerSess, err = HandshakeInitiatorPureNonLattice(pipe, exitClientID, opts.PadCells)
	} else {
		innerSess, err = HandshakeInitiator(pipe, exitClientID, opts.PadCells)
	}
	if err != nil {
		_ = outerSess.Close()
		return nil, fmt.Errorf("exit E2E handshake: %w", err)
	}
	if opts.PadCells {
		innerSess.cellSize = 4050 // 22B hdr + 4050B pt + 16B tag = 4088B <= 4092B (1 outer cell!)
	}
	if opts.PinnedExitIDHex != "" && innerSess.RemoteID.IDHex != opts.PinnedExitIDHex {
		_ = innerSess.Close()
		_ = outerSess.Close()
		return nil, fmt.Errorf("FAIL-CLOSED MITM DETECTED: exit IDHex %s != pinned %s", innerSess.RemoteID.IDHex, opts.PinnedExitIDHex)
	}

	ln, err := net.Listen("tcp", socksListen)
	if err != nil {
		_ = innerSess.Close()
		return nil, err
	}

	c := &ClientVPN{
		Identity:     id,
		SOCKSAddr:    ln.Addr().String(),
		Listener:     ln,
		ResumeTicket: grantedTicket,
		innerSess:    innerSess,
		outerSess:    outerSess,
		openWait:  make(map[uint32]chan error),
		streams:   make(map[uint32]*asyncStreamWriter),
	}
	c.alive.Store(true)
	go c.rxLoop()
	go c.acceptSOCKS()
	c.startTCPKeepalive(20 * time.Second)
	return c, nil
}

// startTCPKeepalive sends lightweight MsgPadding frames on idle TCP circuits so hotel/cellular
// NAT pinholes stay open and silent blackholes are detected promptly instead of hanging for hours.
func (c *ClientVPN) startTCPKeepalive(interval time.Duration) {
	if interval <= 0 {
		return
	}
	go func() {
		tk := time.NewTicker(interval)
		defer tk.Stop()
		for range tk.C {
			if !c.alive.Load() {
				return
			}
			if err := c.innerSess.SendFrame(MsgPadding, 0, nil); err != nil {
				return
			}
		}
	}()
}

// startSleepWakeWatchdog detects OS laptop sleep, Android Doze, or SIGSTOP pauses (>= 6s wall
// or monotonic jump) and immediately probes the relay with MsgPing instead of waiting for QUIC's
// 35-second idle timer to count down from zero after waking. If the relay does not reply within
// 2.5s, the stale circuit is closed immediately so the reconnect supervisor recovers in ~4s!
func (c *ClientVPN) startSleepWakeWatchdog() {
	const wakeJumpThreshold = 6 * time.Second
	const probeTimeout = 2500 * time.Millisecond
	tk := time.NewTicker(500 * time.Millisecond)
	defer tk.Stop()
	lastMono := time.Now()
	lastWall := lastMono.Round(0)
	for range tk.C {
		if !c.alive.Load() {
			return
		}
		now := time.Now()
		nowWall := now.Round(0)
		monoJump := now.Sub(lastMono)
		wallJump := nowWall.Sub(lastWall)
		lastMono = now
		lastWall = nowWall

		if monoJump < wakeJumpThreshold && wallJump < wakeJumpThreshold {
			continue
		}
		jump := monoJump
		if wallJump > jump {
			jump = wallJump
		}
		// Woke up from OS sleep / SIGSTOP pause! Probe liveness immediately.
		rxBefore := c.lastRxUnixNano.Load()
		if err := c.innerSess.SendFrame(MsgPing, 0, nil); err != nil {
			_ = c.Close()
			return
		}
		// Backward-compatibility guard: older v1.5.8/v1.5.9 relays ignore MsgPing and do not
		// echo MsgPong. Never falsely kill a live <25s paused circuit against an older relay;
		// only enforce the 2.5s pong deadline when the peer supports MsgPong OR jump >= 25s.
		if !c.peerSupportsPong.Load() && jump < 25*time.Second {
			continue
		}
		deadline := time.Now().Add(probeTimeout)
		aliveAfterWake := false
		for time.Now().Before(deadline) {
			if !c.alive.Load() {
				return
			}
			if c.lastRxUnixNano.Load() != rxBefore {
				aliveAfterWake = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !aliveAfterWake {
			_ = c.Close()
			return
		}
	}
}

func (c *ClientVPN) MigrateNetwork(ctx context.Context) (string, error) {
	if c.mobileQuic == nil {
		return "", errors.New("active circuit is not using mobile QUIC transport")
	}
	newAddr, err := c.mobileQuic.MigrateLocalSocket(ctx, "")
	if err != nil {
		return "", err
	}
	// Re-dial the raw-UDP L3 fast-path onto the new active interface (Wi-Fi <-> 5G)
	// and send an AEAD-authenticated roaming probe so Guard updates clientAddr immediately!
	if fp := c.udpFastPath.Load(); fp != nil {
		_ = fp.Rebind()
	}
	return newAddr.String(), nil
}

func (c *ClientVPN) Close() error {
	c.alive.Store(false)
	c.stopDRR()
	if c.daitaMachine != nil {
		c.daitaMachine.Stop()
	}
	if fp := c.udpFastPath.Swap(nil); fp != nil {
		_ = fp.Close()
	}
	_ = c.Listener.Close()
	_ = c.innerSess.Close()
	if c.mobileQuic != nil {
		return c.mobileQuic.Close()
	}
	return c.outerSess.Close()
}

func (c *ClientVPN) rxLoop() {
	defer func() {
		c.alive.Store(false)
		c.stopDRR()
		c.mu.Lock()
		for sid, ch := range c.openWait {
			ch <- errors.New("Q-Veil circuit dropped (fail-closed kill switch)")
			delete(c.openWait, sid)
		}
		for sid, sw := range c.streams {
			// VPN circuit dropped mid-stream: send TCP RST (SetLinger(0)) so local apps
			// NEVER see a false clean EOF on half-downloaded files!
			sw.Abort()
			delete(c.streams, sid)
		}
		for sid, win := range c.sendWins {
			win.Close()
			delete(c.sendWins, sid)
		}
		c.mu.Unlock()
	}()

	c.lastRxUnixNano.Store(time.Now().UnixNano())
	// Probe peer MsgPong capability asynchronously (0-RTT, ignored safely by older v1.5.8/v1.5.9 relays)
	go func() { _ = c.innerSess.SendFrame(MsgPing, 0, nil) }()
	go c.startSleepWakeWatchdog()
	for {
		mt, sid, payload, _, err := c.innerSess.RecvFrame()
		if err != nil {
			return
		}
		c.lastRxUnixNano.Store(time.Now().UnixNano())
		switch mt {
		case MsgPong:
			c.peerSupportsPong.Store(true)
		case MsgL3UDPReady:
			// Exit advertised its raw-UDP L3 fast-path (exitUDPPort, exitRouteID);
			// forward MsgL3UDPSetup (with Wave 91 Guard-Client HMAC-SHA256 roaming MAC flag)
			// to Guard over outerSess so Guard opens a cryptographically authenticated 2-hop UDP route!
			if c.outerSess != nil && len(payload) >= 6 {
				p := make([]byte, 7)
				copy(p[:6], payload[:6])
				p[6] = udpSetupFlagMAC
				go func(buf []byte) {
					_ = c.outerSess.SendFrame(MsgL3UDPSetup, 0, buf)
				}(p)
			}
		case MsgIPPacket:
			if h := c.packetHandler.Load(); h != nil && *h != nil {
				(*h)(append([]byte(nil), payload...))
			}
		case MsgIPPacketBatch:
			if h := c.packetHandler.Load(); h != nil && *h != nil {
				cb := *h
				ForEachBatchedIPPacket(payload, func(pkt []byte) {
					cb(append([]byte(nil), pkt...))
				})
			}
		case MsgStreamOpenOK:
			c.mu.Lock()
			if ch, ok := c.openWait[sid]; ok {
				ch <- nil
				delete(c.openWait, sid)
			}
			c.mu.Unlock()
		case MsgStreamOpenEr:
			c.mu.Lock()
			if ch, ok := c.openWait[sid]; ok {
				ch <- errors.New(string(payload))
				delete(c.openWait, sid)
			}
			c.mu.Unlock()
		case MsgStreamWindow:
			if credit, ok := DecodeStreamWindow(payload); ok {
				c.mu.Lock()
				win := c.sendWins[sid]
				c.mu.Unlock()
				if win != nil {
					win.AddCredit(credit)
				}
			}
		case MsgStreamData:
			c.mu.Lock()
			sw := c.streams[sid]
			c.mu.Unlock()
			if sw == nil {
				// Local app already closed/quit: notify Exit immediately so server connection closes!
				_ = c.innerSess.SendFrame(MsgStreamReset, sid, nil)
			} else if !sw.TryPush(payload) {
				// NEVER silently drop reliable TCP stream bytes: explicitly abort saturated stream!
				c.mu.Lock()
				if c.streams[sid] == sw {
					delete(c.streams, sid)
				}
				c.closeSendWindowLocked(sid)
				c.mu.Unlock()
				sw.Abort()
				_ = c.innerSess.SendFrame(MsgStreamReset, sid, nil)
			}
		case MsgStreamClose:
			// Server half-closed its write side (FIN): deliver clean EOF to local app's
			// read side while keeping uploadWin alive so client uploads can finish!
			c.mu.Lock()
			sw := c.streams[sid]
			delete(c.streams, sid)
			c.mu.Unlock()
			if sw != nil {
				sw.CloseWriteGraceful()
			}
		case MsgStreamReset:
			// Server crashed / Exit reset: deliver TCP RST (SetLinger(0)) to local app!
			c.mu.Lock()
			sw := c.streams[sid]
			delete(c.streams, sid)
			c.closeSendWindowLocked(sid)
			c.mu.Unlock()
			if sw != nil {
				sw.Abort()
			}
		}
	}
}

func (c *ClientVPN) acceptSOCKS() {
	for {
		conn, err := c.Listener.Accept()
		if err != nil {
			return
		}
		go c.handleSOCKS5(conn)
	}
}

// RFC 1928 SOCKS5 + HTTP CONNECT dual-protocol local proxy with fail-closed kill switch.
// Auto-detects SOCKS5 (first byte 0x05) or HTTP CONNECT (for Android VpnService.Builder.setHttpProxy & desktop HTTP clients).
func (c *ClientVPN) handleSOCKS5(conn net.Conn) {
	defer conn.Close()
	if !c.alive.Load() {
		return // Fail-closed kill switch: never allow traffic when Q-Veil circuit is down
	}

	first := make([]byte, 1)
	if _, err := io.ReadFull(conn, first); err != nil {
		return
	}

	if first[0] != 5 {
		c.handleHTTPConnect(conn, first[0])
		return
	}

	// 1. SOCKS5 Greeting: [NMETHODS | METHODS...] (VER=5 already read)
	nm := make([]byte, 1)
	if _, err := io.ReadFull(conn, nm); err != nil {
		return
	}
	methods := make([]byte, nm[0])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil { // NO AUTH
		return
	}

	// 2. Request: [VER=5 | CMD=1(CONNECT) | RSV=0 | ATYP | DST.ADDR | DST.PORT]
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[0] != 5 || req[1] != 1 {
		_, _ = conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 1: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 3: // Domain
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return
		}
		dom := make([]byte, lb[0])
		if _, err := io.ReadFull(conn, dom); err != nil {
			return
		}
		host = string(dom)
	case 4: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		_, _ = conn.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	// 3. Open multiplexed stream inside the live 2-hop Q-Veil circuit
	sid := c.nextStreamID.Add(1)
	ch := make(chan error, 1)
	sw := newAsyncStreamWriterPaused(conn)
	sw.onConsumed = NewWindowReplenisher(c.innerSess, sid, DefaultWindowReplenishThreshold)
	sw.onAbort = func() { _ = c.innerSess.SendFrame(MsgStreamReset, sid, nil) }
	c.mu.Lock()
	c.openWait[sid] = ch
	c.streams[sid] = sw
	uploadWin := c.registerSendWindowLocked(sid)
	c.mu.Unlock()

	if err := c.innerSess.SendFrame(MsgStreamOpen, sid, []byte(target)); err != nil {
		c.mu.Lock()
		delete(c.openWait, sid)
		delete(c.streams, sid)
		c.closeSendWindowLocked(sid)
		c.mu.Unlock()
		_, _ = conn.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		sw.Close()
		return
	}

	if err := <-ch; err != nil {
		c.mu.Lock()
		delete(c.streams, sid)
		c.closeSendWindowLocked(sid)
		c.mu.Unlock()
		_, _ = conn.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}) // Connection not allowed / failed
		sw.Close()
		return
	}

	// SOCKS5 success reply MUST hit the socket before sw.Start() drains any early server banner (SSH/SMTP).
	if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		c.mu.Lock()
		if c.streams[sid] == sw {
			delete(c.streams, sid)
		}
		c.closeSendWindowLocked(sid)
		c.mu.Unlock()
		sw.Close()
		_ = c.innerSess.SendFrame(MsgStreamClose, sid, nil)
		return
	}
	sw.Start()
	// Expand receive window from backward-compatible 512 KiB start -> 2 MiB active window in 0 RTT!
	_ = c.innerSess.SendFrame(MsgStreamWindow, sid, EncodeStreamWindow(ExpandedStreamWindowBoost))

	// Pump local app bytes -> SENDME flow-controlled, DRR-scheduled encrypted Q-Veil stream
	buf := make([]byte, 3968)
	var readErr error
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if !uploadWin.WaitConsume(uint32(n), nil) {
				break
			}
			if !c.sendStreamFrame(sid, MsgStreamData, buf[:n]) {
				break
			}
		}
		if err != nil {
			readErr = err
			break
		}
	}
	c.mu.Lock()
	c.closeSendWindowLocked(sid)
	c.mu.Unlock()
	if readErr == io.EOF {
		// Client performed clean TCP half-close (CloseWrite): send FIN and keep download
		// stream alive until the Exit finishes delivering the server's reply!
		c.sendStreamFrame(sid, MsgStreamClose, nil)
		<-sw.done
		c.mu.Lock()
		stillOpen := c.streams[sid] == sw
		if stillOpen {
			delete(c.streams, sid)
		}
		c.mu.Unlock()
		if stillOpen {
			// Local app died/closed before Exit finished streaming: propagate RST immediately!
			c.sendStreamFrame(sid, MsgStreamReset, nil)
		}
	} else {
		// Client crashed / TCP RST / read error: propagate MsgStreamReset so the server
		// sees an explicit TCP RST instead of a false clean EOF on a truncated upload!
		c.sendStreamFrame(sid, MsgStreamReset, nil)
		c.mu.Lock()
		if c.streams[sid] == sw {
			delete(c.streams, sid)
		}
		c.mu.Unlock()
	}
	sw.Close()
}

// handleHTTPConnect handles HTTP/1.1 CONNECT tunneling on the same local proxy port so Android
// VpnService.Builder.setHttpProxy and desktop HTTP proxy clients route transparently over Q-Veil.
func (c *ClientVPN) handleHTTPConnect(conn net.Conn, firstByte byte) {
	br := bufio.NewReaderSize(io.MultiReader(bytes.NewReader([]byte{firstByte}), conn), 8192)
	reqLine, err := br.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.Fields(strings.TrimSpace(reqLine))
	if len(parts) < 2 || !strings.EqualFold(parts[0], "CONNECT") {
		_, _ = conn.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n"))
		return
	}
	target := parts[1]
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}
	// Drain request headers up to empty line (max 64 headers)
	for i := 0; i < 64; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}

	sid := c.nextStreamID.Add(1)
	ch := make(chan error, 1)
	sw := newAsyncStreamWriterPaused(conn)
	sw.onConsumed = NewWindowReplenisher(c.innerSess, sid, DefaultWindowReplenishThreshold)
	sw.onAbort = func() { _ = c.innerSess.SendFrame(MsgStreamReset, sid, nil) }
	c.mu.Lock()
	c.openWait[sid] = ch
	c.streams[sid] = sw
	uploadWin := c.registerSendWindowLocked(sid)
	c.mu.Unlock()

	if err := c.innerSess.SendFrame(MsgStreamOpen, sid, []byte(target)); err != nil {
		c.mu.Lock()
		delete(c.openWait, sid)
		delete(c.streams, sid)
		c.closeSendWindowLocked(sid)
		c.mu.Unlock()
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
		sw.Close()
		return
	}
	if err := <-ch; err != nil {
		c.mu.Lock()
		delete(c.streams, sid)
		c.closeSendWindowLocked(sid)
		c.mu.Unlock()
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
		sw.Close()
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		c.mu.Lock()
		if c.streams[sid] == sw {
			delete(c.streams, sid)
		}
		c.closeSendWindowLocked(sid)
		c.mu.Unlock()
		sw.Close()
		_ = c.innerSess.SendFrame(MsgStreamClose, sid, nil)
		return
	}
	sw.Start()
	// Expand receive window from backward-compatible 512 KiB start -> 2 MiB active window in 0 RTT!
	_ = c.innerSess.SendFrame(MsgStreamWindow, sid, EncodeStreamWindow(ExpandedStreamWindowBoost))

	buf := make([]byte, 3968)
	var readErr error
	for {
		n, err := br.Read(buf)
		if n > 0 {
			if !uploadWin.WaitConsume(uint32(n), nil) {
				break
			}
			if !c.sendStreamFrame(sid, MsgStreamData, buf[:n]) {
				break
			}
		}
		if err != nil {
			readErr = err
			break
		}
	}
	c.mu.Lock()
	c.closeSendWindowLocked(sid)
	c.mu.Unlock()
	if readErr == io.EOF {
		c.sendStreamFrame(sid, MsgStreamClose, nil)
		<-sw.done
		c.mu.Lock()
		stillOpen := c.streams[sid] == sw
		if stillOpen {
			delete(c.streams, sid)
		}
		c.mu.Unlock()
		if stillOpen {
			c.sendStreamFrame(sid, MsgStreamReset, nil)
		}
	} else {
		c.sendStreamFrame(sid, MsgStreamReset, nil)
		c.mu.Lock()
		if c.streams[sid] == sw {
			delete(c.streams, sid)
		}
		c.mu.Unlock()
	}
	sw.Close()
}

// InnerSession returns the end-to-end encrypted Client <-> Exit QIP-01 session.
func (c *ClientVPN) InnerSession() *Session { return c.innerSess }

// OuterSession returns the outer Client <-> Guard QIP-01 session.
func (c *ClientVPN) OuterSession() *Session { return c.outerSess }

// TriggerRekey initiates an in-band SPQR post-quantum epoch ratchet on the inner E2E Exit session.
func (c *ClientVPN) TriggerRekey() error {
	if !c.alive.Load() {
		return errors.New("Q-Veil circuit is closed")
	}
	return c.innerSess.InitiateRekey()
}

// Dial opens a multiplexed TCP stream to target through the 2-hop Q-Veil circuit and returns a standard net.Conn.
func (c *ClientVPN) Dial(target string) (net.Conn, error) {
	if !c.alive.Load() {
		return nil, errors.New("FAIL-CLOSED: Q-Veil circuit is down")
	}
	clientSide, tunnelSide := net.Pipe()
	sid := c.nextStreamID.Add(1)
	ch := make(chan error, 1)
	sw := newAsyncStreamWriter(tunnelSide)
	sw.onConsumed = NewWindowReplenisher(c.innerSess, sid, DefaultWindowReplenishThreshold)
	sw.onAbort = func() { _ = c.innerSess.SendFrame(MsgStreamReset, sid, nil) }

	c.mu.Lock()
	c.openWait[sid] = ch
	c.streams[sid] = sw
	uploadWin := c.registerSendWindowLocked(sid)
	c.mu.Unlock()

	if err := c.innerSess.SendFrame(MsgStreamOpen, sid, []byte(target)); err != nil {
		c.mu.Lock()
		delete(c.openWait, sid)
		delete(c.streams, sid)
		c.closeSendWindowLocked(sid)
		c.mu.Unlock()
		sw.Close()
		_ = clientSide.Close()
		return nil, err
	}
	if err := <-ch; err != nil {
		c.mu.Lock()
		delete(c.streams, sid)
		c.closeSendWindowLocked(sid)
		c.mu.Unlock()
		sw.Close()
		_ = clientSide.Close()
		return nil, err
	}

	go func() {
		defer func() {
			c.mu.Lock()
			delete(c.streams, sid)
			c.closeSendWindowLocked(sid)
			c.mu.Unlock()
			sw.Close()
			c.sendStreamFrame(sid, MsgStreamClose, nil)
		}()
		buf := make([]byte, 3968)
		for {
			n, err := tunnelSide.Read(buf)
			if n > 0 {
				if !uploadWin.WaitConsume(uint32(n), sw.done) {
					return
				}
				if !c.sendStreamFrame(sid, MsgStreamData, buf[:n]) {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	return clientSide, nil
}
