package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWave99P1_SecurityValidateExitTargetAndIPs(t *testing.T) {
	blockedIPs := []string{
		"240.0.0.1",
		"245.10.20.30",
		"255.255.255.255",
		"::ffff:240.0.0.1",
		"::ffff:255.255.255.255",
	}
	for _, s := range blockedIPs {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("failed to parse IP %q", s)
		}
		if !IsPrivateOrMetadataIP(ip) {
			t.Fatalf("IsPrivateOrMetadataIP(%s) = false, want true", s)
		}
		if _, err := ValidateExitTarget(s, 443, ExitPolicy{AllowLoopback: false, BlockSMTPPort25: true}); err == nil {
			t.Fatalf("ValidateExitTarget(%s, 443) succeeded, want error", s)
		}
	}

	if IsPrivateOrMetadataIP(net.ParseIP("1.1.1.1")) {
		t.Fatalf("IsPrivateOrMetadataIP(1.1.1.1) = true, want false")
	}

	for _, badPort := range []int{-10, -1, 0, 65536, 100000} {
		for _, host := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
			if _, err := ValidateExitTarget(host, badPort, ExitPolicy{AllowLoopback: true}); err == nil {
				t.Fatalf("ValidateExitTarget(%s, %d) succeeded, want invalid port error", host, badPort)
			}
		}
	}

	if got, err := ValidateExitTarget("1.1.1.1", 443, ExitPolicy{AllowLoopback: false, BlockSMTPPort25: true}); err != nil || got != "1.1.1.1" {
		t.Fatalf("ValidateExitTarget(1.1.1.1, 443) = (%q, %v), want (1.1.1.1, nil)", got, err)
	}
}

func TestWave99P1_StealthGuardReadDeadlineStopsSlowloris(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	sg, err := StartStealthGuard(StealthGuardConfig{
		ListenAddr:   "127.0.0.1:0",
		BridgeSecret: secret,
		ServerName:   "cdn.tsotchke.net",
		PadCells:     false,
	})
	if err != nil {
		t.Fatalf("StartStealthGuard: %v", err)
	}
	defer sg.Close()
	sg.handshakeTimeoutNs.Store(int64(150 * time.Millisecond))

	raw, err := net.DialTimeout("tcp", sg.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial slowloris: %v", err)
	}
	defer raw.Close()

	// Send truncated TLS ClientHello bytes and stall.
	if _, err := raw.Write([]byte{0x16, 0x03, 0x01}); err != nil {
		t.Fatalf("write partial hello: %v", err)
	}
	_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	start := time.Now()
	_, readErr := raw.Read(buf)
	elapsed := time.Since(start)
	if readErr == nil {
		t.Fatalf("expected stalled slowloris connection to be closed")
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("slowloris connection lived too long: %v", elapsed)
	}

	deadline := time.Now().Add(1 * time.Second)
	for sg.activeConns.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := sg.activeConns.Load(); got != 0 {
		t.Fatalf("activeConns = %d after slowloris drop, want 0", got)
	}

	// Verify legitimate upgraded connection succeeds and deadline is cleared after upgrade.
	sg.handshakeTimeoutNs.Store(int64(800 * time.Millisecond))
	conn, err := DialStealthGuard(sg.Listener.Addr().String(), "cdn.tsotchke.net", secret, true)
	if err != nil {
		t.Fatalf("DialStealthGuard: %v", err)
	}
	clientID, err := GenerateScopedIdentity("client_guard")
	if err != nil {
		_ = conn.Close()
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}
	sess, err := HandshakeInitiator(conn, clientID, false)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("HandshakeInitiator: %v", err)
	}
	defer sess.Close()
	time.Sleep(1 * time.Second)
	if sg.activeConns.Load() != 1 {
		t.Fatalf("expected upgraded stealth session to stay alive past handshake timeout (activeConns=%d)", sg.activeConns.Load())
	}
}

func TestWave99P1_TCPGuardResumeEpochCheck(t *testing.T) {
	issDec, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer 2026-12: %v", err)
	}
	issJan, err := NewVoucherIssuer("2027-01", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer 2027-01: %v", err)
	}
	vv, err := NewVoucherVerifier("2026-12", issDec.PublicKey())
	if err != nil {
		t.Fatalf("NewVoucherVerifier: %v", err)
	}
	guard, err := StartGuardWithVoucherVerifier("127.0.0.1:0", false, vv)
	if err != nil {
		t.Fatalf("StartGuardWithVoucherVerifier: %v", err)
	}
	defer guard.Close()

	ticketDec, err := guard.Resumption.Mint("2026-12")
	if err != nil {
		t.Fatalf("Mint 2026-12: %v", err)
	}
	ticketOld, err := guard.Resumption.Mint("2025-01")
	if err != nil {
		t.Fatalf("Mint 2025-01: %v", err)
	}

	tryResume := func(ticket string) byte {
		t.Helper()
		raw, err := net.DialTimeout("tcp", guard.Listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial guard: %v", err)
		}
		defer raw.Close()
		cid, err := GenerateScopedIdentity("client_guard")
		if err != nil {
			t.Fatalf("GenerateScopedIdentity: %v", err)
		}
		sess, err := HandshakeInitiator(raw, cid, false)
		if err != nil {
			t.Fatalf("HandshakeInitiator: %v", err)
		}
		defer sess.Close()
		if err := sess.SendFrame(MsgVoucherResume, 0, []byte(ticket)); err != nil {
			t.Fatalf("SendFrame MsgVoucherResume: %v", err)
		}
		mt, _, _, _, err := sess.RecvFrame()
		if err != nil {
			t.Fatalf("RecvFrame: %v", err)
		}
		return mt
	}

	if mt := tryResume(ticketDec); mt != MsgVoucherAccepted {
		t.Fatalf("active epoch ticket got frame %d, want MsgVoucherAccepted", mt)
	}
	if mt := tryResume(ticketOld); mt != MsgVoucherRejected {
		t.Fatalf("wrong epoch ticket got frame %d, want MsgVoucherRejected", mt)
	}

	// Roll over to 2027-01 with 2026-12 grace epoch.
	if err := vv.SetActiveAndGraceEpochs("2027-01", issJan.PublicKey(), "2026-12", issDec.PublicKey()); err != nil {
		t.Fatalf("SetActiveAndGraceEpochs grace: %v", err)
	}
	if mt := tryResume(ticketDec); mt != MsgVoucherAccepted {
		t.Fatalf("grace epoch ticket got frame %d, want MsgVoucherAccepted", mt)
	}

	// End grace window -> 2026-12 ticket must now be rejected.
	if err := vv.SetActiveAndGraceEpochs("2027-01", issJan.PublicKey(), "", nil); err != nil {
		t.Fatalf("SetActiveAndGraceEpochs post-grace: %v", err)
	}
	if mt := tryResume(ticketDec); mt != MsgVoucherRejected {
		t.Fatalf("expired grace ticket got frame %d, want MsgVoucherRejected", mt)
	}
}

func TestWave99P1_HQC256PoolReuseAndConcurrency(t *testing.T) {
	beforeInst := hqcPoolInstantiations.Load()
	beforeReuses := hqcPoolReuses.Load()

	const workers = 4
	const iters = 3
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	pkSet := make(map[string]struct{})
	var pkMu sync.Mutex

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				pk, sk, err := HQC256Keygen()
				if err != nil {
					errCh <- err
					return
				}
				pkMu.Lock()
				pkHex := hex.EncodeToString(pk[:32])
				if _, dup := pkSet[pkHex]; dup {
					pkMu.Unlock()
					errCh <- io.ErrUnexpectedEOF
					return
				}
				pkSet[pkHex] = struct{}{}
				pkMu.Unlock()

				ct, ss1, err := HQC256Encaps(pk)
				if err != nil {
					errCh <- err
					return
				}
				// Invalid sk length must fail without breaking pool reuse.
				if _, err := HQC256Decaps(ct, []byte("short")); err == nil {
					errCh <- os.ErrInvalid
					return
				}
				ss2, err := HQC256Decaps(ct, sk)
				if err != nil {
					errCh <- err
					return
				}
				if !bytes.Equal(ss1, ss2) {
					errCh <- os.ErrInvalid
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent HQC-256 pooled call failed: %v", err)
	}

	deltaInst := hqcPoolInstantiations.Load() - beforeInst
	deltaReuses := hqcPoolReuses.Load() - beforeReuses
	totalOps := uint64(workers * iters * 4) // keygen + encaps + bad-len decaps + decaps
	if deltaReuses == 0 || deltaInst >= totalOps {
		t.Fatalf("expected pooled HQC-256 reuse: instantiations=%d reuses=%d totalOps=%d", deltaInst, deltaReuses, totalOps)
	}
}

func TestWave99P1_DirectoryCacheRollbackRejected(t *testing.T) {
	cacheFile := filepath.Join(t.TempDir(), "directory-cache.json")
	t.Setenv("QVEIL_DIRECTORY_CACHE", cacheFile)

	iss, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer: %v", err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}
	rsaDER, err := EncodeRSAPublicKeyDER(iss.PublicKey())
	if err != nil {
		t.Fatalf("EncodeRSAPublicKeyDER: %v", err)
	}

	now := time.Now().UTC()
	olderSD, err := SignDirectory(DirectoryPayload{
		Version:         "QVEIL-DIR-V1",
		Epoch:           "2026-12",
		IssuedAtUnix:    now.Add(-10 * time.Minute).Unix(),
		ExpiresAtUnix:   now.Add(1 * time.Hour).Unix(),
		IssuerRSAPubDER: rsaDER,
	}, auth)
	if err != nil {
		t.Fatalf("SignDirectory older: %v", err)
	}
	newerSD, err := SignDirectory(DirectoryPayload{
		Version:         "QVEIL-DIR-V1",
		Epoch:           "2026-12",
		IssuedAtUnix:    now.Unix(),
		ExpiresAtUnix:   now.Add(2 * time.Hour).Unix(),
		IssuerRSAPubDER: rsaDER,
	}, auth)
	if err != nil {
		t.Fatalf("SignDirectory newer: %v", err)
	}

	issuerURL := "https://issuer-wave99.invalid"
	putMemCachedDirectory(issuerURL, auth.IDHex, newerSD, iss.PublicKey())

	// Persist older signed directory to disk cache and verify rollback is rejected.
	saveCachedSignedDirectory(olderSD)
	if _, _, err := loadCachedSignedDirectoryForIssuer(issuerURL, auth.IDHex); err == nil {
		t.Fatalf("expected rollback rejection from loadCachedSignedDirectoryForIssuer")
	}
	if _, _, err := loadCachedSignedDirectory(auth.IDHex); err == nil {
		t.Fatalf("expected rollback rejection from loadCachedSignedDirectory")
	}

	// Expire the in-memory cache entry and point FetchVerifiedDirectoryCached at a failing issuer.
	memDirCacheMu.Lock()
	delete(memDirCache, issuerURL+"|"+auth.IDHex)
	memDirCacheMu.Unlock()
	downSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer downSrv.Close()
	putMemCachedDirectory(downSrv.URL, auth.IDHex, newerSD, iss.PublicKey())
	memDirCacheMu.Lock()
	delete(memDirCache, downSrv.URL+"|"+auth.IDHex)
	memDirCacheMu.Unlock()
	if _, _, err := FetchVerifiedDirectoryCached(context.Background(), downSrv.Client(), downSrv.URL, auth.IDHex); err == nil {
		t.Fatalf("expected FetchVerifiedDirectoryCached to reject rolled-back cache during outage")
	}

	// Saving the newer directory back must succeed.
	saveCachedSignedDirectory(newerSD)
	got, _, err := loadCachedSignedDirectoryForIssuer(issuerURL, auth.IDHex)
	if err != nil || got.Payload.IssuedAtUnix != newerSD.Payload.IssuedAtUnix {
		t.Fatalf("expected newer cached directory to load cleanly, got err=%v", err)
	}
}

func mintTestVoucher(t *testing.T, iss *VoucherIssuer) *AccessVoucher {
	t.Helper()
	blinded, pending, err := NewBlindedVoucherRequest(iss.Epoch, iss.PublicKey())
	if err != nil {
		t.Fatalf("NewBlindedVoucherRequest: %v", err)
	}
	sig, err := iss.BlindSign(blinded)
	if err != nil {
		t.Fatalf("BlindSign: %v", err)
	}
	v, err := pending.Finalize(sig)
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	return v
}

func TestWave99P1_OverlayGossipMultiEpochVerifier(t *testing.T) {
	issDec, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer Dec: %v", err)
	}
	issJan, err := NewVoucherIssuer("2027-01", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer Jan: %v", err)
	}
	issOld, err := NewVoucherIssuer("2025-11", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer Old: %v", err)
	}

	singleVV, err := NewVoucherVerifier("2026-12", issDec.PublicKey())
	if err != nil {
		t.Fatalf("NewVoucherVerifier: %v", err)
	}
	table := NewOverlayPeerTable(singleVV)

	mv := NewMultiEpochVoucherVerifier()
	if err := mv.AddEpoch("2026-12", issDec.PublicKey()); err != nil {
		t.Fatalf("AddEpoch 2026-12: %v", err)
	}
	if err := mv.AddEpoch("2027-01", issJan.PublicKey()); err != nil {
		t.Fatalf("AddEpoch 2027-01: %v", err)
	}
	table.SetMultiEpochVerifier(mv)

	id1, _ := GenerateScopedIdentity("overlay_peer_1")
	id2, _ := GenerateScopedIdentity("overlay_peer_2")
	id3, _ := GenerateScopedIdentity("overlay_peer_3")
	vDec := mintTestVoucher(t, issDec)
	vJan := mintTestVoucher(t, issJan)
	vOld := mintTestVoucher(t, issOld)

	ann1, err := SignOverlayPeerAnnouncement(id1, "198.51.100.1:9101", "CH", 64512, vDec)
	if err != nil {
		t.Fatalf("SignOverlayPeerAnnouncement 1: %v", err)
	}
	ann2, err := SignOverlayPeerAnnouncement(id2, "203.0.113.1:9101", "IS", 64513, vJan)
	if err != nil {
		t.Fatalf("SignOverlayPeerAnnouncement 2: %v", err)
	}
	ann3, err := SignOverlayPeerAnnouncement(id3, "192.0.2.1:9101", "SE", 64514, vOld)
	if err != nil {
		t.Fatalf("SignOverlayPeerAnnouncement 3: %v", err)
	}

	now := time.Now().UTC()
	if err := table.Admit(ann1, now); err != nil {
		t.Fatalf("Admit 2026-12 failed: %v", err)
	}
	if err := table.Admit(ann2, now); err != nil {
		t.Fatalf("Admit 2027-01 failed: %v", err)
	}
	if err := table.Admit(ann3, now); err == nil {
		t.Fatalf("expected unsupported 2025-11 epoch announcement to be rejected")
	}
	if got := table.Count(); got != 2 {
		t.Fatalf("peer count = %d, want 2", got)
	}

	// Ensure voucher was NOT burned by overlay admission.
	if err := mv.Redeem(vDec); err != nil {
		t.Fatalf("voucher should remain unspent after overlay admission: %v", err)
	}

	// Dropping 2026-12 rejects new 2026-12 peers while 2027-01 keeps working.
	mv.RemoveEpoch("2026-12")
	id4, _ := GenerateScopedIdentity("overlay_peer_4")
	ann4, _ := SignOverlayPeerAnnouncement(id4, "198.51.100.2:9101", "CH", 64515, vDec)
	if err := table.Admit(ann4, now); err == nil {
		t.Fatalf("expected removed 2026-12 epoch to be rejected")
	}
}

func TestWave99P1_HiddenServiceHardening(t *testing.T) {
	srv, err := StartRendezvousServer("127.0.0.1:0", false)
	if err != nil {
		t.Fatalf("StartRendezvousServer: %v", err)
	}
	defer srv.Close()
	srv.maxServices = 2

	dialRdv := func(id *ScopedIdentity) *Session {
		t.Helper()
		raw, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial rendezvous: %v", err)
		}
		sess, err := HandshakeInitiator(raw, id, false)
		if err != nil {
			_ = raw.Close()
			t.Fatalf("handshake rendezvous: %v", err)
		}
		return sess
	}

	// (a) Registration cap: 2 distinct services admitted, 3rd rejected, re-registering existing allowed.
	hostA, _ := GenerateScopedIdentity("hs_host_a")
	hostB, _ := GenerateScopedIdentity("hs_host_b")
	hostC, _ := GenerateScopedIdentity("hs_host_c")

	ctrlA1 := dialRdv(hostA)
	defer ctrlA1.Close()
	if err := ctrlA1.SendFrame(MsgRendezvousRegister, 0, nil); err != nil {
		t.Fatalf("reg A1: %v", err)
	}
	if mt, _, _, _, err := ctrlA1.RecvFrame(); err != nil || mt != MsgRendezvousRegistered {
		t.Fatalf("reg A1 got mt=%d err=%v", mt, err)
	}

	ctrlB := dialRdv(hostB)
	defer ctrlB.Close()
	if err := ctrlB.SendFrame(MsgRendezvousRegister, 0, nil); err != nil {
		t.Fatalf("reg B: %v", err)
	}
	if mt, _, _, _, err := ctrlB.RecvFrame(); err != nil || mt != MsgRendezvousRegistered {
		t.Fatalf("reg B got mt=%d err=%v", mt, err)
	}

	ctrlC := dialRdv(hostC)
	defer ctrlC.Close()
	if err := ctrlC.SendFrame(MsgRendezvousRegister, 0, nil); err != nil {
		t.Fatalf("reg C: %v", err)
	}
	if mt, _, _, _, err := ctrlC.RecvFrame(); err != nil || mt != MsgRendezvousErr {
		t.Fatalf("reg C beyond cap got mt=%d err=%v, want MsgRendezvousErr", mt, err)
	}

	// Re-registering existing hostA succeeds even at cap.
	ctrlA2 := dialRdv(hostA)
	defer ctrlA2.Close()
	if err := ctrlA2.SendFrame(MsgRendezvousRegister, 0, nil); err != nil {
		t.Fatalf("reg A2: %v", err)
	}
	if mt, _, _, _, err := ctrlA2.RecvFrame(); err != nil || mt != MsgRendezvousRegistered {
		t.Fatalf("re-reg A2 got mt=%d err=%v, want MsgRendezvousRegistered", mt, err)
	}

	// (b) Join identity mismatch: rogue hostB cannot hijack hostA's pending cookie.
	var cookie1Bytes [32]byte
	_, _ = io.ReadFull(rand.Reader, cookie1Bytes[:])
	cookie1 := hex.EncodeToString(cookie1Bytes[:])

	clientID, _ := GenerateScopedIdentity("hs_client")
	clientSess1 := dialRdv(clientID)
	defer clientSess1.Close()
	if err := clientSess1.SendFrame(MsgRendezvousConnect, 0, []byte(hostA.IDHex+":"+cookie1)); err != nil {
		t.Fatalf("connect 1: %v", err)
	}
	if mt, _, gotCookie, _, err := ctrlA2.RecvFrame(); err != nil || mt != MsgRendezvousIncoming || string(gotCookie) != cookie1 {
		t.Fatalf("incoming 1 got mt=%d cookie=%q err=%v", mt, string(gotCookie), err)
	}

	rogueJoin := dialRdv(hostB)
	defer rogueJoin.Close()
	if err := rogueJoin.SendFrame(MsgRendezvousJoin, 0, []byte(cookie1)); err != nil {
		t.Fatalf("rogue join: %v", err)
	}
	if mt, _, _, _, err := rogueJoin.RecvFrame(); err != nil || mt != MsgRendezvousErr {
		t.Fatalf("rogue join got mt=%d err=%v, want MsgRendezvousErr", mt, err)
	}

	// Legitimate hostA can still join using the un-consumed cookie1 and splice succeeds.
	legitJoin := dialRdv(hostA)
	defer legitJoin.Close()
	if err := legitJoin.SendFrame(MsgRendezvousJoin, 0, []byte(cookie1)); err != nil {
		t.Fatalf("legit join: %v", err)
	}
	if mt, _, _, _, err := legitJoin.RecvFrame(); err != nil || mt != MsgRendezvousReady {
		t.Fatalf("legit join got mt=%d err=%v, want MsgRendezvousReady", mt, err)
	}
	if mt, _, _, _, err := clientSess1.RecvFrame(); err != nil || mt != MsgRendezvousReady {
		t.Fatalf("client 1 got mt=%d err=%v, want MsgRendezvousReady", mt, err)
	}
	_ = legitJoin.Close()
	_ = clientSess1.Close()

	// Wait for the previous splice goroutine to release its semaphore slot before filling spliceSem.
	drainDeadline := time.Now().Add(2 * time.Second)
	for len(srv.spliceSem) != 0 && time.Now().Before(drainDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(srv.spliceSem) != 0 {
		t.Fatalf("previous splice did not release semaphore slot")
	}

	// (c) spliceSem checked BEFORE sending MsgRendezvousReady.
	for i := 0; i < cap(srv.spliceSem); i++ {
		srv.spliceSem <- struct{}{}
	}
	defer func() {
		for len(srv.spliceSem) > 0 {
			<-srv.spliceSem
		}
	}()
	beforeSplices := srv.Splices.Load()

	var cookie2Bytes [32]byte
	_, _ = io.ReadFull(rand.Reader, cookie2Bytes[:])
	cookie2 := hex.EncodeToString(cookie2Bytes[:])

	clientSess2 := dialRdv(clientID)
	defer clientSess2.Close()
	if err := clientSess2.SendFrame(MsgRendezvousConnect, 0, []byte(hostA.IDHex+":"+cookie2)); err != nil {
		t.Fatalf("connect 2: %v", err)
	}
	if mt, _, gotCookie, _, err := ctrlA2.RecvFrame(); err != nil || mt != MsgRendezvousIncoming || string(gotCookie) != cookie2 {
		t.Fatalf("incoming 2 got mt=%d cookie=%q err=%v", mt, string(gotCookie), err)
	}

	hostJoin2 := dialRdv(hostA)
	defer hostJoin2.Close()
	if err := hostJoin2.SendFrame(MsgRendezvousJoin, 0, []byte(cookie2)); err != nil {
		t.Fatalf("host join 2: %v", err)
	}
	if mt, _, _, _, err := clientSess2.RecvFrame(); err != nil || mt != MsgRendezvousErr {
		t.Fatalf("client 2 under full spliceSem got mt=%d err=%v, want MsgRendezvousErr", mt, err)
	}
	if mt, _, _, _, err := hostJoin2.RecvFrame(); err != nil || mt != MsgRendezvousErr {
		t.Fatalf("host 2 under full spliceSem got mt=%d err=%v, want MsgRendezvousErr", mt, err)
	}
	if srv.Splices.Load() != beforeSplices {
		t.Fatalf("Splices incremented despite full spliceSem")
	}
}

func TestWave99P1_ProvisionRelayScriptHardening(t *testing.T) {
	scriptPath := filepath.Join("..", "..", "..", "deploy", "provision-relay.sh")
	if err := exec.Command("bash", "-n", scriptPath).Run(); err != nil {
		t.Fatalf("bash -n %s failed: %v", scriptPath, err)
	}
	raw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read %s: %v", scriptPath, err)
	}
	s := string(raw)
	for _, want := range []string{
		"LimitCORE=0",
		"EnvironmentFile=/etc/qveil/relay.env",
		"chmod 0600 /etc/qveil/relay.env",
		"QVEIL_STEALTH_SECRET=",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("provision-relay.sh missing %q", want)
		}
	}
	if strings.Contains(s, "EXEC_ARGS=\"-mode guard -listen ${LISTEN} -stealth -stealth-sni ${DOMAIN} -stealth-secret") ||
		strings.Contains(s, "-stealth-secret ${SECRET}") {
		t.Fatalf("provision-relay.sh must not pass -stealth-secret on ExecStart argv")
	}
}
