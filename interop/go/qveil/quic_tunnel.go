package qveil

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// QuicGuardServer is a RAM-only Hop-1 Guard Relay over QUIC/UDP (ALPN=h3-qveil),
// avoiding TCP-over-TCP meltdown and obfuscating VPN traffic as standard HTTP/3 QUIC.
type QuicGuardServer struct {
	Identity        *ScopedIdentity
	Addr            string
	PadCells        bool
	VoucherVerifier *VoucherVerifier
	Resumption      *ResumptionTicketIssuer
	RateLimiter     *IPRateLimiter
	UDPFastPath     *GuardUDPFastPath
	ql              *QuicListener
	cancel          context.CancelFunc
}

func StartGuardQuic(listenUDPAddr string, padCells bool, vv *VoucherVerifier) (*QuicGuardServer, error) {
	return StartGuardQuicWithIdentity(listenUDPAddr, padCells, vv, nil)
}

func StartGuardQuicWithIdentity(listenUDPAddr string, padCells bool, vv *VoucherVerifier, id *ScopedIdentity) (*QuicGuardServer, error) {
	if id == nil {
		var err error
		id, err = GenerateScopedIdentity("guard_relay")
		if err != nil {
			return nil, err
		}
	}
	ql, err := ListenQuic(listenUDPAddr, id, padCells)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	g := &QuicGuardServer{
		Identity:        id,
		Addr:            ql.Addr,
		PadCells:        padCells,
		VoucherVerifier: vv,
		Resumption:      NewResumptionTicketIssuer(DefaultResumptionTicketTTL),
		RateLimiter:     NewIPRateLimiter(20, 40),
		ql:              ql,
		cancel:          cancel,
	}
	go g.serve(ctx)
	return g, nil
}

func (g *QuicGuardServer) Close() error {
	g.cancel()
	return g.ql.Close()
}

func (g *QuicGuardServer) serve(ctx context.Context) {
	for {
		conn, err := g.ql.ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if g.RateLimiter != nil && !g.RateLimiter.Allow(conn.RemoteAddr().String()) {
			_ = conn.CloseWithError(0x100, "")
			continue
		}
		go func(c *quic.Conn) {
			stream, err := c.AcceptStream(ctx)
			if err != nil {
				_ = c.CloseWithError(0x100, "")
				return
			}
			rwc := &quicStreamConn{stream: stream, conn: c}
			sess, err := HandshakeResponder(rwc, g.Identity, g.PadCells)
			if err != nil {
				_ = rwc.Close()
				return
			}
			// When acting as a Middle relay (no VoucherVerifier), size cells to 4050B
			// so 1 Middle cell (4088B wire) fits 1:1 inside 1 Guard 4096B cell.
			if g.PadCells && g.VoucherVerifier == nil {
				sess.cellSize = 4050
			}
			g.handleSession(ctx, sess, c)
		}(conn)
	}
}

func (g *QuicGuardServer) handleSession(ctx context.Context, sess *Session, clientConn *quic.Conn) {
	defer sess.Close()

	if g.VoucherVerifier != nil {
		mt, _, payload, _, err := sess.RecvFrame()
		if err != nil {
			return
		}
		switch mt {
		case MsgVoucherResume:
			g.VoucherVerifier.mu.Lock()
			activeEpoch := g.VoucherVerifier.Epoch
			graceEpoch := g.VoucherVerifier.graceEpoch
			g.VoucherVerifier.mu.Unlock()
			if g.Resumption == nil {
				_ = sess.SendFrame(MsgVoucherRejected, 0, []byte("resumption ticket invalid or expired"))
				return
			}
			if _, err := g.Resumption.VerifyForEpochs(string(payload), activeEpoch, graceEpoch); err != nil {
				_ = sess.SendFrame(MsgVoucherRejected, 0, []byte("resumption ticket invalid or expired"))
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
			if err := g.VoucherVerifier.Redeem(&voucher); err != nil {
				_ = sess.SendFrame(MsgVoucherRejected, 0, []byte(err.Error()))
				return
			}
			ticket := ""
			if g.Resumption != nil {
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

	mt, _, payload, _, err := sess.RecvFrame()
	if err != nil {
		return
	}
	if (mt == MsgVoucherPresent || mt == MsgVoucherResume) && g.VoucherVerifier == nil {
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
	exitAddr := string(payload)
	eHost, ePortStr, err := net.SplitHostPort(exitAddr)
	if err != nil {
		return
	}
	ePort, err := strconv.Atoi(ePortStr)
	if err != nil || ePort < 1 || ePort > 65535 {
		return
	}
	lHost, _, _ := net.SplitHostPort(g.Addr)
	isLocalGuard := lHost == "127.0.0.1" || lHost == "::1" || lHost == "localhost"
	resolvedExitIP, err := ValidateExitTarget(eHost, ePort, ExitPolicy{AllowLoopback: isLocalGuard, BlockSMTPPort25: true})
	if err != nil {
		return
	}

	// Dial Hop-2 Exit over QUIC/UDP (raw bidirectional stream carrying Client's inner E2E QIP-01 session)
	tlsCfg := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{QuicALPN}, MinVersion: tls.VersionTLS13}
	qCfg := defaultQuicConfig()
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	qConn, err := quic.DialAddr(dialCtx, net.JoinHostPort(resolvedExitIP, ePortStr), tlsCfg, qCfg)
	cancel()
	if err != nil {
		return
	}
	exitStream, err := qConn.OpenStreamSync(ctx)
	if err != nil {
		_ = qConn.CloseWithError(0x100, "")
		return
	}
	exitRWC := &quicStreamConn{stream: exitStream, conn: qConn}
	defer exitRWC.Close()

	if err := sess.SendFrame(MsgGuardExitReady, 0, nil); err != nil {
		return
	}

	// RFC 9221 QUIC DATAGRAM fast-path: forward opaque E2E PQ-encrypted L3 datagrams
	// directly between Client and Exit with ZERO decryption, ZERO txMu lock, and ZERO HoL blocking!
	dgCtx, dgCancel := context.WithCancel(ctx)
	defer dgCancel()
	if clientConn != nil && qConn != nil {
		go func() {
			for {
				dg, dErr := clientConn.ReceiveDatagram(dgCtx)
				if dErr != nil {
					return
				}
				_ = qConn.SendDatagram(dg)
			}
		}()
		go func() {
			for {
				dg, dErr := qConn.ReceiveDatagram(dgCtx)
				if dErr != nil {
					return
				}
				_ = clientConn.SendDatagram(dg)
			}
		}()
	}

	var registeredClientRID uint32
	defer func() {
		if registeredClientRID != 0 && g.UDPFastPath != nil {
			g.UDPFastPath.UnregisterRoute(registeredClientRID)
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer exitRWC.Close()
		for {
			mType, _, data, _, err := sess.RecvFrame()
			if err != nil {
				return
			}
			if mType == MsgL3UDPSetup && g.UDPFastPath != nil {
				// UDP-1 fail-closed: require udpSetupFlagMAC and a 32-byte Guard-Client roamingKey.
				if exitUDPPort, exitRID, ok := decodeL3UDPInfo(data); ok && exitUDPPort > 0 && exitRID != 0 && len(data) >= 7 && (data[6]&udpSetupFlagMAC) != 0 {
					exitUDPEndpoint := net.JoinHostPort(resolvedExitIP, strconv.Itoa(int(exitUDPPort)))
					roamingKey := make([]byte, 32)
					if _, randErr := rand.Read(roamingKey); randErr == nil && len(roamingKey) == 32 {
						// UDP-2: unregister any prior route in this session BEFORE registering the new one
						// so same-session re-registration never collides on byExitID.LoadOrStore.
						if registeredClientRID != 0 {
							g.UDPFastPath.UnregisterRoute(registeredClientRID)
							registeredClientRID = 0
						}
						if cid, rErr := g.UDPFastPath.RegisterRouteWithKey(exitUDPEndpoint, exitRID, roamingKey); rErr == nil {
							registeredClientRID = cid
							readyBuf := encodeL3UDPInfoWithKey(g.UDPFastPath.UDPPort(), cid, roamingKey)
							_ = sess.SendFrame(MsgL3UDPReady, 0, readyBuf)
							clear(readyBuf)
						}
					}
					clear(roamingKey)
				}
				continue
			}
			if mType != MsgGuardTunnelRaw {
				return
			}
			if _, err := exitRWC.Write(data); err != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer sess.Close()
		// Align padded readCap with Exit's exact padded wire cell size (22B hdr + 4008B pt + 16B tag = 4046B)
		// so every Exit cell maps 1:1 into an outer Guard cell with ZERO 1ms SetReadDeadline stalls and
		// ZERO 46-byte cross-cell boundary splits on production Guards (where VoucherVerifier != nil).
		// In non-padded Fast Mode, read up to 32 KiB jumbo frames cleanly.
		const exitPaddedWireCell = binHeaderLen + 4008 + 16 // 4046 bytes
		readCap := 32768
		if sess.padCells {
			readCap = exitPaddedWireCell
			if sess.cellSize > 4 && sess.cellSize-4 < readCap {
				readCap = sess.cellSize - 4
			}
		}
		buf := make([]byte, readCap)
		for {
			n, err := exitRWC.Read(buf)
			// In padded mode, coalesce fragmented QUIC stream packets into a full aligned inner
			// cell (up to readCap) so a 4046B/4088B inner cell is not sliced into 2+ outer cells.
			// A short deadline guarantees handshake tails and small control frames flush promptly;
			// non-padded mode bypasses coalescing completely.
			if sess.padCells && err == nil && n > 0 && n < readCap {
				_ = exitRWC.stream.SetReadDeadline(time.Now().Add(time.Millisecond))
				for n < readCap {
					m, rErr := exitRWC.Read(buf[n:])
					n += m
					if rErr != nil {
						if ne, ok := rErr.(net.Error); ok && ne.Timeout() {
							break
						}
						err = rErr
						break
					}
				}
				if err == nil {
					_ = exitRWC.stream.SetReadDeadline(time.Time{})
				}
			}
			if n > 0 {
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

// QuicExitServer is a RAM-only Hop-2 Exit Node accepting inner E2E QIP-01 sessions over QUIC/UDP.
type QuicExitServer struct {
	Identity     *ScopedIdentity
	Addr         string
	Policy       ExitPolicy
	PadCells     bool
	RateLimiter  *IPRateLimiter
	KernelRouter *ExitKernelTUNRouter // Optional Linux kernel qveil0 TUN + nftables MASQUERADE router!
	UDPFastPath  *ExitUDPFastPath     // Optional raw-UDP L3 fast-path (zero HoL, zero 32-dgram cap!)
	connSem      chan struct{}
	ql           *QuicListener
	cancel       context.CancelFunc
}

func StartExitQuic(listenUDPAddr string, policy ExitPolicy, padCells bool) (*QuicExitServer, error) {
	return StartExitQuicWithIdentity(listenUDPAddr, policy, padCells, nil)
}

func StartExitQuicWithIdentity(listenUDPAddr string, policy ExitPolicy, padCells bool, id *ScopedIdentity) (*QuicExitServer, error) {
	if id == nil {
		var err error
		id, err = GenerateScopedIdentity("exit_node")
		if err != nil {
			return nil, err
		}
	}
	ql, err := ListenQuic(listenUDPAddr, id, padCells)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &QuicExitServer{
		Identity:    id,
		Addr:        ql.Addr,
		Policy:      policy,
		PadCells:    padCells,
		RateLimiter: NewIPRateLimiter(30, 60),
		connSem:     make(chan struct{}, 4096),
		ql:          ql,
		cancel:      cancel,
	}
	go e.serve(ctx)
	return e, nil
}

func (e *QuicExitServer) Close() error {
	e.cancel()
	return e.ql.Close()
}

func (e *QuicExitServer) serve(ctx context.Context) {
	for {
		conn, err := e.ql.ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if e.RateLimiter != nil && !e.RateLimiter.Allow(conn.RemoteAddr().String()) {
			_ = conn.CloseWithError(0x100, "")
			continue
		}
		if e.connSem != nil {
			select {
			case e.connSem <- struct{}{}:
			default:
				_ = conn.CloseWithError(0x100, "")
				continue
			}
		}
		go func(c *quic.Conn) {
			if e.connSem != nil {
				defer func() { <-e.connSem }()
			}
			stream, err := c.AcceptStream(ctx)
			if err != nil {
				_ = c.CloseWithError(0x100, "")
				return
			}
			rwc := &quicStreamConn{stream: stream, conn: c}
			sess, err := HandshakeResponder(rwc, e.Identity, e.PadCells)
			if err != nil {
				_ = rwc.Close()
				return
			}
			if e.PadCells {
				sess.cellSize = 4008 // 22+4008+16=4046 <= 4046 (1 Middle 4050B cell -> 1 Guard 4096B cell, 1:1:1!)
			}
			e.handleSession(ctx, sess, c)
		}(conn)
	}
}

func (e *QuicExitServer) handleSession(ctx context.Context, sess *Session, clientConn *quic.Conn) {
	defer sess.Close()
	helper := &ExitServer{Policy: e.Policy}

	var mu sync.Mutex
	var inFlightStreams atomic.Int32
	streams := make(map[uint32]*asyncStreamWriter)
	windows := make(map[uint32]*StreamCreditWindow)
	aborts := make(map[uint32]func())
	drr := NewDRRScheduler(DefaultDRRQuantum, DefaultDRRCircuitBudget)
	sessStop := make(chan struct{})
	dgCtx, dgCancel := context.WithCancel(ctx)
	var natMu sync.Mutex
	var nat *L3NATRouter

	// If real Linux kernel qveil0 TUN + nftables MASQUERADE is attached, register this session
	// for native Linux kernel TCP/UDP/ICMP/QUIC/WebRTC routing (0% quic-go 32-dgram queue drops!).
	// If ExitUDPFastPath is also attached, advertise it via MsgL3UDPReady for wire-speed raw-UDP L3!
	var kernelSess *ExitKernelSession
	var unregUDP func()
	if e.KernelRouter != nil {
		replyFn := func(ipPkt []byte) error {
			return sess.SendFrame(MsgIPPacket, 0, ipPkt)
		}
		if ks, kErr := e.KernelRouter.RegisterSession(replyFn); kErr == nil {
			ks.SetBatchReplyFn(func(batchPayload []byte) error {
				return sess.SendFrame(MsgIPPacketBatch, 0, batchPayload)
			})
			kernelSess = ks
			if e.UDPFastPath != nil && e.UDPFastPath.UDPPort() > 0 {
				exitRID, udpReady, udpReply, unreg := e.UDPFastPath.RegisterSession(sess, func(ipPkt []byte) {
					_ = ks.InjectFromClient(ipPkt)
				})
				unregUDP = unreg
				ks.SetDirectReplyFn(udpReady, udpReply)
				_ = sess.SendFrame(MsgL3UDPReady, 0, encodeL3UDPInfo(e.UDPFastPath.UDPPort(), exitRID))
			}
		}
	}

	dispatchL3 := func(pkt []byte) {
		if kernelSess != nil {
			_ = kernelSess.InjectFromClient(pkt)
			return
		}
		natMu.Lock()
		if nat == nil {
			nat = NewL3NATRouterInline(sess, "10.77.0.1", e.Policy)
		}
		nRef := nat
		natMu.Unlock()
		nRef.HandlePacket(pkt)
	}

	// RFC 9221 QUIC DATAGRAM receive loop: E2E PQ-authenticated L3 packets with ZERO HoL blocking!
	if clientConn != nil {
		go func() {
			for {
				dg, dErr := clientConn.ReceiveDatagram(dgCtx)
				if dErr != nil {
					return
				}
				pkt, oErr := sess.OpenDatagram(dg)
				if oErr != nil {
					continue
				}
				dispatchL3(pkt)
			}
		}()
	}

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
	defer func() {
		dgCancel()
		if unregUDP != nil {
			unregUDP()
		}
		if kernelSess != nil {
			kernelSess.Close()
		}
		natMu.Lock()
		if nat != nil {
			nat.CloseFlows()
		}
		natMu.Unlock()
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
	}()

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
			dispatchL3(payload)

		case MsgIPPacketBatch:
			ForEachBatchedIPPacket(payload, dispatchL3)

		case MsgPing:
			_ = sess.SendFrame(MsgPong, sid, nil)

		case MsgStreamOpen:
			if inFlightStreams.Add(1) > int32(maxStreamsPerSession) {
				inFlightStreams.Add(-1)
				_ = sess.SendFrame(MsgStreamOpenEr, sid, []byte("per-session stream limit exceeded"))
				continue
			}
			targetAddr := string(payload)
			go func(streamID uint32, rawTarget string) {
				defer inFlightStreams.Add(-1)
				dest, err := helper.resolveAllowedTarget(rawTarget)
				if err != nil {
					_ = sess.SendFrame(MsgStreamOpenEr, streamID, []byte(err.Error()))
					return
				}
				target, err := net.DialTimeout("tcp", dest, 10*time.Second)
				if err != nil {
					_ = sess.SendFrame(MsgStreamOpenEr, streamID, []byte(err.Error()))
					return
				}
				sw := newAsyncStreamWriter(target)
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
				chunkCap := 3968
				if !e.PadCells {
					chunkCap = 32768 // 32 KiB jumbo streaming frames in Fast Mode (8x fewer frames!)
				}
				buf := make([]byte, chunkCap)
				var rErr error
				for {
					var n int
					n, rErr = target.Read(buf)
					if n > 0 {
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
					drr.EnqueueFrameWait(streamID, MsgStreamClose, nil, sessStop)
					select {
					case <-sw.done:
					case <-streamAbortCh:
					case <-sessStop:
					}
				} else {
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
			}(sid, targetAddr)

		case MsgStreamData:
			mu.Lock()
			sw := streams[sid]
			ab := aborts[sid]
			mu.Unlock()
			if sw != nil && !sw.TryPush(payload) {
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
			mu.Lock()
			sw := streams[sid]
			delete(streams, sid)
			mu.Unlock()
			if sw != nil {
				sw.CloseWriteGraceful()
			}

		case MsgStreamReset:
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

// StartClientSOCKS5Quic opens a 2-hop Client --QUIC--> Guard --QUIC--> Exit VPN circuit with strict relay pinning.
func StartClientSOCKS5Quic(ctx context.Context, socksListen, guardUDPAddr, exitUDPAddr string, opts ClientCircuitOptions) (*ClientVPN, error) {
	if guardUDPAddr == "" || exitUDPAddr == "" || guardUDPAddr == exitUDPAddr {
		return nil, errors.New("FAIL-CLOSED: Q-Veil 2-hop QUIC VPN requires distinct guardUDPAddr and exitUDPAddr")
	}
	// Distinct ephemeral identity per hop so colluding Guard and Exit cannot correlate client InitID.
	guardID, err := GenerateScopedIdentity("client_guard")
	if err != nil {
		return nil, err
	}
	exitID, err := GenerateScopedIdentity("client_exit")
	if err != nil {
		return nil, err
	}

	mob, err := DialQuicMobileSession(ctx, guardUDPAddr, guardID, opts.PadCells)
	if err != nil {
		return nil, fmt.Errorf("quic dial guard: %w", err)
	}
	outerSess := mob.Session
	if opts.PinnedGuardIDHex != "" && outerSess.RemoteID.IDHex != opts.PinnedGuardIDHex {
		_ = mob.Close()
		return nil, fmt.Errorf("FAIL-CLOSED MITM DETECTED: guard IDHex %s != pinned %s", outerSess.RemoteID.IDHex, opts.PinnedGuardIDHex)
	}
	var grantedTicket string
	if opts.ResumeTicket != "" {
		if err := outerSess.SendFrame(MsgVoucherResume, 0, []byte(opts.ResumeTicket)); err != nil {
			_ = mob.Close()
			return nil, err
		}
		vmt, _, vPayload, _, err := outerSess.RecvFrame()
		if err != nil || vmt != MsgVoucherAccepted {
			_ = mob.Close()
			return nil, fmt.Errorf("quic guard rejected resumption ticket: %s", string(vPayload))
		}
		if tk := decodeVoucherAcceptedTicket(vPayload); tk != "" {
			grantedTicket = tk
		} else {
			grantedTicket = opts.ResumeTicket
		}
	} else if opts.Voucher != nil {
		rawV, err := json.Marshal(opts.Voucher)
		if err != nil {
			_ = mob.Close()
			return nil, err
		}
		if err := outerSess.SendFrame(MsgVoucherPresent, 0, rawV); err != nil {
			_ = mob.Close()
			return nil, err
		}
		vmt, _, vPayload, _, err := outerSess.RecvFrame()
		if err != nil || vmt != MsgVoucherAccepted {
			_ = mob.Close()
			return nil, fmt.Errorf("quic guard rejected blind voucher: %s", string(vPayload))
		}
		grantedTicket = decodeVoucherAcceptedTicket(vPayload)
	}
	if err := outerSess.SendFrame(MsgGuardDialExit, 0, []byte(exitUDPAddr)); err != nil {
		_ = mob.Close()
		return nil, err
	}
	mt, _, payload, _, err := outerSess.RecvFrame()
	if err != nil || mt != MsgGuardExitReady {
		_ = mob.Close()
		return nil, fmt.Errorf("quic guard failed to connect exit: %s", string(payload))
	}

	pipe := &sessionPipe{sess: outerSess}
	var innerSess *Session
	if opts.PureNonLattice {
		innerSess, err = HandshakeInitiatorPureNonLattice(pipe, exitID, opts.PadCells)
	} else {
		innerSess, err = HandshakeInitiator(pipe, exitID, opts.PadCells)
	}
	if err != nil {
		_ = mob.Close()
		return nil, fmt.Errorf("quic exit E2E handshake: %w", err)
	}
	if opts.PadCells {
		innerSess.cellSize = 4008 // Fix 2.0x uplink cell-splitting on open-access Guard (4046 <= 4046)!
	}
	if opts.PinnedExitIDHex != "" && innerSess.RemoteID.IDHex != opts.PinnedExitIDHex {
		_ = innerSess.Close()
		_ = mob.Close()
		return nil, fmt.Errorf("FAIL-CLOSED MITM DETECTED: exit IDHex %s != pinned %s", innerSess.RemoteID.IDHex, opts.PinnedExitIDHex)
	}

	ln, err := net.Listen("tcp", socksListen)
	if err != nil {
		_ = innerSess.Close()
		_ = mob.Close()
		return nil, err
	}
	c := &ClientVPN{
		Identity:     exitID,
		SOCKSAddr:    ln.Addr().String(),
		Listener:     ln,
		ResumeTicket: grantedTicket,
		innerSess:    innerSess,
		outerSess:    outerSess,
		mobileQuic:   mob,
		openWait:     make(map[uint32]chan error),
		streams:      make(map[uint32]*asyncStreamWriter),
	}
	if gHost, _, hErr := net.SplitHostPort(guardUDPAddr); hErr == nil && gHost != "" {
		onGuardUDP := func(p []byte) {
			gPort, clientRID, roamingKey, ok := decodeL3UDPInfoWithKey(p)
			if !ok || gPort == 0 || clientRID == 0 {
				return
			}
			fpAddr := net.JoinHostPort(gHost, strconv.Itoa(int(gPort)))
			fp, dErr := DialClientUDPFastPathWithKey(fpAddr, clientRID, roamingKey, innerSess, func(ipPkt []byte) {
				if h := c.packetHandler.Load(); h != nil && *h != nil {
					(*h)(append([]byte(nil), ipPkt...))
				}
			})
			if dErr == nil {
				if old := c.udpFastPath.Swap(fp); old != nil {
					_ = old.Close()
				}
			}
		}
		pipe.onL3UDPReady.Store(&onGuardUDP)
	}
	c.alive.Store(true)
	go c.rxLoop()
	go c.rxDatagramLoop()
	go c.acceptSOCKS()
	return c, nil
}

var _ io.Closer = (*QuicGuardServer)(nil)
