package qveil

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestWave98MultiHopUnlinkabilityQuic2Hop(t *testing.T) {
	guardID, err := GenerateScopedIdentity("guard_relay")
	if err != nil {
		t.Fatal(err)
	}
	exitID, err := GenerateScopedIdentity("exit_node")
	if err != nil {
		t.Fatal(err)
	}

	guardQL, err := ListenQuic("127.0.0.1:0", guardID, true)
	if err != nil {
		t.Fatal(err)
	}
	defer guardQL.Close()

	exitQL, err := ListenQuic("127.0.0.1:0", exitID, true)
	if err != nil {
		t.Fatal(err)
	}
	defer exitQL.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	guardSeen := make(chan PublicIdentity, 1)
	exitSeen := make(chan PublicIdentity, 1)

	go func() {
		sess, err := exitQL.AcceptSession(ctx)
		if err != nil {
			return
		}
		defer sess.Close()
		exitSeen <- sess.RemoteID
		<-ctx.Done()
	}()

	go func() {
		sess, err := guardQL.AcceptSession(ctx)
		if err != nil {
			return
		}
		defer sess.Close()
		guardSeen <- sess.RemoteID

		mt, _, payload, _, err := sess.RecvFrame()
		if err != nil || mt != MsgGuardDialExit {
			return
		}
		tlsCfg := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{QuicALPN}, MinVersion: tls.VersionTLS13}
		qConn, err := quic.DialAddr(ctx, string(payload), tlsCfg, defaultQuicConfig())
		if err != nil {
			return
		}
		stream, err := qConn.OpenStreamSync(ctx)
		if err != nil {
			_ = qConn.CloseWithError(0x100, "")
			return
		}
		exitRWC := &quicStreamConn{stream: stream, conn: qConn}
		defer exitRWC.Close()

		if err := sess.SendFrame(MsgGuardExitReady, 0, nil); err != nil {
			return
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				mType, _, data, _, rErr := sess.RecvFrame()
				if rErr != nil || mType != MsgGuardTunnelRaw {
					return
				}
				if _, wErr := exitRWC.Write(data); wErr != nil {
					return
				}
			}
		}()
		buf := make([]byte, CellSize-4)
		for {
			n, rErr := exitRWC.Read(buf)
			if n > 0 {
				if wErr := sess.SendFrame(MsgGuardTunnelRaw, 0, buf[:n]); wErr != nil {
					return
				}
			}
			if rErr != nil {
				<-done
				return
			}
		}
	}()

	vpn, err := StartClientSOCKS5Quic(ctx, "127.0.0.1:0", guardQL.Addr, exitQL.Addr, ClientCircuitOptions{
		PadCells:         true,
		PinnedGuardIDHex: guardID.IDHex,
		PinnedExitIDHex:  exitID.IDHex,
	})
	if err != nil {
		t.Fatalf("StartClientSOCKS5Quic failed: %v", err)
	}
	defer vpn.Close()

	var gPub, ePub PublicIdentity
	select {
	case gPub = <-guardSeen:
	case <-ctx.Done():
		t.Fatal("timed out waiting for guard RemoteID")
	}
	select {
	case ePub = <-exitSeen:
	case <-ctx.Done():
		t.Fatal("timed out waiting for exit RemoteID")
	}

	if gPub.IDHex == ePub.IDHex {
		t.Fatalf("unlinkability failure: QUIC Guard and Exit saw identical InitID %s", gPub.IDHex)
	}
	if bytes.Equal(gPub.EdPub, ePub.EdPub) || bytes.Equal(gPub.SlhPub, ePub.SlhPub) || bytes.Equal(gPub.DsaPub, ePub.DsaPub) {
		t.Fatal("unlinkability failure: QUIC Guard and Exit saw reused public key material")
	}
	if gPub.Role != "client_guard" || ePub.Role != "client_exit" {
		t.Fatalf("unexpected hop roles: guard=%q exit=%q", gPub.Role, ePub.Role)
	}
}

func TestWave98MultiHopUnlinkabilityReality2Hop(t *testing.T) {
	secret := []byte("wave98-reality-bridge-secret-32b")
	guardID, err := GenerateScopedIdentity("guard_reality")
	if err != nil {
		t.Fatal(err)
	}
	exitID, err := GenerateScopedIdentity("exit_node")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := generateStealthSelfSignedCert("cdn.tsotchke.net")
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}

	guardLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer guardLn.Close()

	exitLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer exitLn.Close()

	guardSeen := make(chan PublicIdentity, 1)
	exitSeen := make(chan PublicIdentity, 1)
	stop := make(chan struct{})
	defer close(stop)

	go func() {
		rawConn, err := exitLn.Accept()
		if err != nil {
			return
		}
		defer rawConn.Close()
		sess, err := HandshakeResponder(rawConn, exitID, true)
		if err != nil {
			return
		}
		defer sess.Close()
		exitSeen <- sess.RemoteID
		<-stop
	}()

	go func() {
		rawConn, err := guardLn.Accept()
		if err != nil {
			return
		}
		defer rawConn.Close()
		rawRecord, err := readClientHelloRecord(rawConn)
		if err != nil {
			return
		}
		cRand, sid, ok := parseClientHelloRandomAndSessionID(rawRecord)
		if !ok || !VerifyRealitySessionID(secret, cRand, sid, time.Now()) {
			return
		}
		tlsConn := tls.Server(&prependConn{Conn: rawConn, prefix: rawRecord}, tlsCfg)
		defer tlsConn.Close()
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		sess, err := HandshakeResponder(&jitteredConn{Conn: tlsConn}, guardID, true)
		if err != nil {
			return
		}
		defer sess.Close()
		guardSeen <- sess.RemoteID

		mt, _, payload, _, err := sess.RecvFrame()
		if err != nil || mt != MsgGuardDialExit {
			return
		}
		exitConn, err := net.DialTimeout("tcp", string(payload), 5*time.Second)
		if err != nil {
			return
		}
		defer exitConn.Close()
		if err := sess.SendFrame(MsgGuardExitReady, 0, nil); err != nil {
			return
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				mType, _, data, _, rErr := sess.RecvFrame()
				if rErr != nil || mType != MsgGuardTunnelRaw {
					return
				}
				if _, wErr := exitConn.Write(data); wErr != nil {
					return
				}
			}
		}()
		buf := make([]byte, CellSize-4)
		for {
			n, rErr := exitConn.Read(buf)
			if n > 0 {
				if wErr := sess.SendFrame(MsgGuardTunnelRaw, 0, buf[:n]); wErr != nil {
					return
				}
			}
			if rErr != nil {
				<-done
				return
			}
		}
	}()

	vpn, err := StartClientSOCKS5Reality("127.0.0.1:0", guardLn.Addr().String(), "cdn.tsotchke.net", exitLn.Addr().String(), secret, ClientCircuitOptions{
		PadCells:         true,
		PinnedGuardIDHex: guardID.IDHex,
		PinnedExitIDHex:  exitID.IDHex,
	})
	if err != nil {
		t.Fatalf("StartClientSOCKS5Reality failed: %v", err)
	}
	defer vpn.Close()

	var gPub, ePub PublicIdentity
	select {
	case gPub = <-guardSeen:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for REALITY guard RemoteID")
	}
	select {
	case ePub = <-exitSeen:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for REALITY exit RemoteID")
	}

	if gPub.IDHex == ePub.IDHex {
		t.Fatalf("unlinkability failure: REALITY Guard and Exit saw identical InitID %s", gPub.IDHex)
	}
	if bytes.Equal(gPub.EdPub, ePub.EdPub) || bytes.Equal(gPub.SlhPub, ePub.SlhPub) || bytes.Equal(gPub.DsaPub, ePub.DsaPub) {
		t.Fatal("unlinkability failure: REALITY Guard and Exit saw reused public key material")
	}
	if gPub.Role != "client_guard" || ePub.Role != "client_exit" {
		t.Fatalf("unexpected REALITY hop roles: guard=%q exit=%q", gPub.Role, ePub.Role)
	}
}

func TestWave98ResumptionTicketEpochEnforcement(t *testing.T) {
	issuer := NewResumptionTicketIssuer(time.Hour)
	ticket, err := issuer.Mint("2026-12")
	if err != nil {
		t.Fatal(err)
	}

	if err := issuer.Verify(ticket); err != nil {
		t.Fatalf("backward-compatible Verify failed: %v", err)
	}
	claims, err := issuer.VerifyForEpochs(ticket, "2026-12", "")
	if err != nil || claims.Epoch != "2026-12" {
		t.Fatalf("expected active epoch acceptance, got claims=%+v err=%v", claims, err)
	}
	claims, err = issuer.VerifyForEpochs(ticket, "2027-01", "2026-12")
	if err != nil || claims.Epoch != "2026-12" {
		t.Fatalf("expected grace epoch acceptance, got claims=%+v err=%v", claims, err)
	}
	if _, err := issuer.VerifyForEpochs(ticket, "2027-01", ""); err == nil {
		t.Fatal("expected mismatch error when active epoch differs and grace epoch is empty")
	}
	if _, err := issuer.VerifyForEpochs(ticket, "2027-02", "2027-01"); err == nil {
		t.Fatal("expected stale epoch ticket to be rejected")
	}
	if _, err := issuer.VerifyForEpochs(ticket, "", "2027-01"); err == nil {
		t.Fatal("expected non-matching grace-only epoch to be rejected")
	}

	// End-to-end check on QuicGuardServer across epoch rollovers.
	vIssuer1, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	vIssuer2, err := NewVoucherIssuer("2027-01", 2048)
	if err != nil {
		t.Fatal(err)
	}
	vIssuer3, err := NewVoucherIssuer("2027-02", 2048)
	if err != nil {
		t.Fatal(err)
	}
	vv, err := NewVoucherVerifier("2026-12", vIssuer1.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	guard, err := StartGuardQuic("127.0.0.1:0", true, vv)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	exit, err := StartExitQuic("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()

	blinded, pending, err := NewBlindedVoucherRequest("2026-12", vIssuer1.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	blindSig, err := vIssuer1.BlindSign(blinded)
	if err != nil {
		t.Fatal(err)
	}
	voucher, err := pending.Finalize(blindSig)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c1, err := StartClientSOCKS5Quic(ctx, "127.0.0.1:0", guard.Addr, exit.Addr, ClientCircuitOptions{
		PadCells: true,
		Voucher:  voucher,
	})
	if err != nil {
		t.Fatalf("initial QUIC voucher connect failed: %v", err)
	}
	tk := c1.ResumeTicket
	_ = c1.Close()
	if tk == "" {
		t.Fatal("expected QuicGuardServer to issue a resumption ticket")
	}

	// Roll over with 2026-12 in grace epoch: ticket MUST still resume.
	if err := vv.SetActiveAndGraceEpochs("2027-01", vIssuer2.PublicKey(), "2026-12", vIssuer1.PublicKey()); err != nil {
		t.Fatal(err)
	}
	c2, err := StartClientSOCKS5Quic(ctx, "127.0.0.1:0", guard.Addr, exit.Addr, ClientCircuitOptions{
		PadCells:     true,
		ResumeTicket: tk,
	})
	if err != nil {
		t.Fatalf("expected grace-epoch resumption to succeed: %v", err)
	}
	_ = c2.Close()

	// Roll over again so 2026-12 leaves grace window: ticket MUST be rejected.
	if err := vv.SetActiveAndGraceEpochs("2027-02", vIssuer3.PublicKey(), "2027-01", vIssuer2.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if c3, err := StartClientSOCKS5Quic(ctx, "127.0.0.1:0", guard.Addr, exit.Addr, ClientCircuitOptions{
		PadCells:     true,
		ResumeTicket: tk,
	}); err == nil {
		_ = c3.Close()
		t.Fatal("FAIL-OPEN: QuicGuardServer accepted a stale-epoch resumption ticket")
	}
}

func TestWave98QuicExitServerDoSGuards(t *testing.T) {
	exit, err := StartExitQuic("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()

	if exit.RateLimiter == nil {
		t.Fatal("expected QuicExitServer.RateLimiter to be initialized")
	}
	if exit.connSem == nil || cap(exit.connSem) != 4096 {
		t.Fatalf("expected QuicExitServer.connSem with cap 4096, got %v (cap=%d)", exit.connSem, cap(exit.connSem))
	}
	if exit.ql == nil || exit.ql.pc == nil {
		t.Fatal("expected QuicListener to hold explicit *net.UDPConn from net.ListenUDP")
	}

	// Fill connSem to verify excess connections are cleanly rejected with 0x100.
	for i := 0; i < cap(exit.connSem); i++ {
		exit.connSem <- struct{}{}
	}
	clientID, err := GenerateScopedIdentity("client_exit")
	if err != nil {
		t.Fatal(err)
	}
	ctxReject, cancelReject := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelReject()
	if sess, err := DialQuicSession(ctxReject, exit.Addr, clientID, true); err == nil {
		_ = sess.Close()
		t.Fatal("expected QuicExitServer to reject connection when connSem is exhausted")
	} else {
		var appErr *quic.ApplicationError
		if errors.As(err, &appErr) && appErr.ErrorCode != 0x100 {
			t.Fatalf("unexpected QUIC close error code: got 0x%x want 0x100", appErr.ErrorCode)
		}
	}

	// Drain connSem and verify normal sessions succeed again.
	for i := 0; i < cap(exit.connSem); i++ {
		<-exit.connSem
	}
	ctxOK, cancelOK := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelOK()
	sess, err := DialQuicSession(ctxOK, exit.Addr, clientID, true)
	if err != nil {
		t.Fatalf("expected QuicExitServer to accept session after draining connSem: %v", err)
	}
	_ = sess.Close()
}

func newPipeSessionPair(t *testing.T) (client, server *Session) {
	t.Helper()
	cConn, sConn := net.Pipe()
	initID, err := GenerateScopedIdentity("client_exit")
	if err != nil {
		t.Fatal(err)
	}
	respID, err := GenerateScopedIdentity("exit_node")
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 1)
	go func() {
		var hErr error
		server, hErr = HandshakeResponder(sConn, respID, false)
		errCh <- hErr
	}()
	client, err = HandshakeInitiator(cConn, initID, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		_ = client.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client, server
}

func TestWave98CryptoRxHighestUint64NoWrap(t *testing.T) {
	// Pipe 1: accept seq=0 on fresh session, then reject replayed seq=0.
	c1, s1 := newPipeSessionPair(t)
	done := make(chan error, 1)
	go func() {
		_, _, _, _, rErr := s1.RecvFrame()
		done <- rErr
	}()
	if err := c1.SendFrame(MsgPing, 1, nil); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("seq=0 should be accepted on fresh session: %v", err)
	}

	c1.txMu.Lock()
	c1.txSeq = 0
	c1.txMu.Unlock()
	go func() {
		_, _, _, _, rErr := s1.RecvFrame()
		done <- rErr
	}()
	if err := c1.SendFrame(MsgPing, 1, nil); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("replay of seq=0 was accepted")
	}

	// Pipe 2: advance past 2^63 to verify unsigned uint64 comparison never wraps negative.
	c2, s2 := newPipeSessionPair(t)
	const highSeq uint64 = 1 << 63
	c2.txMu.Lock()
	c2.txSeq = highSeq
	c2.txMu.Unlock()
	go func() {
		_, _, _, _, rErr := s2.RecvFrame()
		done <- rErr
	}()
	if err := c2.SendFrame(MsgPing, 2, nil); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("high uint64 seq=2^63 should be accepted: %v", err)
	}
	s2.rxMu.Lock()
	gotU64, gotSet := s2.rxHighestU64, s2.rxHighestSet
	s2.rxMu.Unlock()
	if !gotSet || gotU64 != highSeq {
		t.Fatalf("expected rxHighestU64=%d rxHighestSet=true, got %d %v", highSeq, gotU64, gotSet)
	}

	c2.txMu.Lock()
	c2.txSeq = highSeq - 1
	c2.txMu.Unlock()
	go func() {
		_, _, _, _, rErr := s2.RecvFrame()
		done <- rErr
	}()
	if err := c2.SendFrame(MsgPing, 2, nil); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("replay of seq=2^63-1 after 2^63 was accepted (signed wrap regression)")
	}
}
