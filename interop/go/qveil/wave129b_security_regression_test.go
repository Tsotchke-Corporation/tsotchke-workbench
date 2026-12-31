package qveil

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ============================================================================
// WAVE 129B REGRESSION SUITE:
//   UDP-1, UDP-2, UDP-3, DROP-1, DROP-2, DROP-3, OG-1 (+ Z3 16/16), PUC-3
// ============================================================================

func TestWave129B_UDP1_And_UDP2_QuicGuardFailClosedMACAndReregistrationAndSweeper(t *testing.T) {
	g, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatalf("StartGuardQuic: %v", err)
	}
	defer g.Close()
	gFP, err := StartGuardUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartGuardUDPFastPath: %v", err)
	}
	defer gFP.Close()
	g.UDPFastPath = gFP

	x, err := StartExitQuic("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, true)
	if err != nil {
		t.Fatalf("StartExitQuic: %v", err)
	}
	defer x.Close()
	xFP, err := StartExitUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartExitUDPFastPath: %v", err)
	}
	defer xFP.Close()

	clientID, err := GenerateScopedIdentity("client_guard")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	mob, err := DialQuicMobileSession(ctx, g.Addr, clientID, true)
	if err != nil {
		t.Fatalf("DialQuicMobileSession: %v", err)
	}
	defer mob.Close()
	outerSess := mob.Session

	if err := outerSess.SendFrame(MsgGuardDialExit, 0, []byte(x.Addr)); err != nil {
		t.Fatalf("SendFrame(MsgGuardDialExit): %v", err)
	}
	mt, _, _, _, err := outerSess.RecvFrame()
	if err != nil || mt != MsgGuardExitReady {
		t.Fatalf("expected MsgGuardExitReady, got mt=%#x err=%v", mt, err)
	}

	exitPort := xFP.UDPPort()

	// 1. UDP-1: Legacy 6-byte setup (no MAC flag) and 7-byte setup with flags=0x00 MUST fail closed!
	legacy6 := encodeL3UDPInfo(exitPort, 0xAABB0001)
	if err := outerSess.SendFrame(MsgL3UDPSetup, 0, legacy6); err != nil {
		t.Fatalf("SendFrame(legacy6): %v", err)
	}
	legacy7ZeroFlag := make([]byte, 7)
	copy(legacy7ZeroFlag[:6], encodeL3UDPInfo(exitPort, 0xAABB0002))
	legacy7ZeroFlag[6] = 0x00
	if err := outerSess.SendFrame(MsgL3UDPSetup, 0, legacy7ZeroFlag); err != nil {
		t.Fatalf("SendFrame(legacy7ZeroFlag): %v", err)
	}

	// 2. Valid authenticated setup (with udpSetupFlagMAC) MUST succeed with a 32-byte roamingKey.
	const sharedExitRID uint32 = 0xAABB0003
	validSetup := make([]byte, 7)
	copy(validSetup[:6], encodeL3UDPInfo(exitPort, sharedExitRID))
	validSetup[6] = udpSetupFlagMAC
	if err := outerSess.SendFrame(MsgL3UDPSetup, 0, validSetup); err != nil {
		t.Fatalf("SendFrame(validSetup #1): %v", err)
	}

	mt, _, payload, _, err := outerSess.RecvFrame()
	if err != nil {
		t.Fatalf("RecvFrame(MsgL3UDPReady #1): %v", err)
	}
	if mt != MsgL3UDPReady {
		t.Fatalf("expected MsgL3UDPReady, got %#x", mt)
	}
	guardPort, cid1, rk1, ok := decodeL3UDPInfoWithKey(payload)
	if !ok || guardPort != gFP.UDPPort() || cid1 == 0 || len(rk1) != 32 {
		t.Fatalf("invalid MsgL3UDPReady #1: ok=%v port=%d cid=%#x keyLen=%d", ok, guardPort, cid1, len(rk1))
	}
	if gFP.RouteCount() != 1 {
		t.Fatalf("UDP-1 violated: expected exactly 1 active route after 2 legacy rejects + 1 valid setup, got %d", gFP.RouteCount())
	}

	// Verify neither rejected legacy exitRID was registered.
	exitAP := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), exitPort)
	for _, rejectedRID := range []uint32{0xAABB0001, 0xAABB0002} {
		if _, found := gFP.byExitID.Load(exitRouteKey{exitAddr: exitAP, exitRouteID: rejectedRID}); found {
			t.Fatalf("UDP-1 violated: unauthenticated exitRID %#x was registered on GuardUDPFastPath", rejectedRID)
		}
	}

	// 3. UDP-2: Same-session re-registration for the EXACT same (exitAddr, exitRID) MUST unregister
	//    the prior route FIRST and succeed without colliding on byExitID.LoadOrStore!
	if err := outerSess.SendFrame(MsgL3UDPSetup, 0, validSetup); err != nil {
		t.Fatalf("SendFrame(validSetup #2): %v", err)
	}
	mt, _, payload2, _, err := outerSess.RecvFrame()
	if err != nil || mt != MsgL3UDPReady {
		t.Fatalf("same-session MsgL3UDPSetup re-registration failed: mt=%#x err=%v", mt, err)
	}
	_, cid2, rk2, ok := decodeL3UDPInfoWithKey(payload2)
	if !ok || cid2 == 0 || len(rk2) != 32 {
		t.Fatalf("invalid MsgL3UDPReady #2: ok=%v cid=%#x keyLen=%d", ok, cid2, len(rk2))
	}
	if gFP.RouteCount() != 1 {
		t.Fatalf("UDP-2 violated: expected RouteCount=1 after re-registration, got %d", gFP.RouteCount())
	}
	if cid1 != cid2 {
		if _, oldFound := gFP.byClientID.Load(cid1); oldFound {
			t.Fatalf("UDP-2 violated: old clientRouteID %#x still present after re-registration", cid1)
		}
	}

	// 4. UDP-1 direct GuardUDPFastPath safety checks:
	//    - RegisterRouteWithKey rejects malformed (non-0, non-32) key length.
	if _, err := gFP.RegisterRouteWithKey(xFP.Addr, 0xCCDD0001, make([]byte, 16)); err == nil {
		t.Fatalf("expected RegisterRouteWithKey to reject 16-byte roamingKey")
	}
	//    - Legacy RegisterRoute rejects seq == 0 or all-zero AEAD tag even on cur == nil!
	legacyCID, err := gFP.RegisterRoute(xFP.Addr, 0xCCDD0002)
	if err != nil {
		t.Fatalf("RegisterRoute(legacy): %v", err)
	}
	defer gFP.UnregisterRoute(legacyCID)
	gAddr, _ := net.ResolveUDPAddr("udp", gFP.Addr)
	atk, err := net.DialUDP("udp", nil, gAddr)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer atk.Close()
	zeroSeqPkt := make([]byte, 4+9+16)
	binary.BigEndian.PutUint32(zeroSeqPkt[:4], legacyCID)
	zeroSeqPkt[4] = dgramWireVersion
	// seq == 0, non-zero tag
	for i := 13; i < len(zeroSeqPkt); i++ {
		zeroSeqPkt[i] = 0xAA
	}
	_, _ = atk.Write(zeroSeqPkt)
	zeroTagPkt := make([]byte, 4+9+16)
	binary.BigEndian.PutUint32(zeroTagPkt[:4], legacyCID)
	zeroTagPkt[4] = dgramWireVersion
	binary.BigEndian.PutUint64(zeroTagPkt[5:13], 1) // seq == 1, all-zero tag
	_, _ = atk.Write(zeroTagPkt)
	time.Sleep(60 * time.Millisecond)
	if v, ok := gFP.byClientID.Load(legacyCID); ok {
		rt := v.(*guardUDPRoute)
		if rt.clientAddr.Load() != nil {
			t.Fatalf("UDP-1 violated: legacy route bound clientAddr on seq==0 or all-zero tag when cur==nil")
		}
	}

	// 5. UDP-2: maxRoutes cap + periodic idle-route sweeper + clean shutdown on Close().
	gBound, err := StartGuardUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartGuardUDPFastPath(bound): %v", err)
	}
	gBound.maxRoutes.Store(2)
	k1 := bytes.Repeat([]byte{0x11}, 32)
	k2 := bytes.Repeat([]byte{0x22}, 32)
	k3 := bytes.Repeat([]byte{0x33}, 32)

	r1, err := gBound.RegisterRouteWithKey(xFP.Addr, 1001, k1)
	if err != nil {
		t.Fatalf("RegisterRoute #1: %v", err)
	}
	r2, err := gBound.RegisterRouteWithKey(xFP.Addr, 1002, k2)
	if err != nil {
		t.Fatalf("RegisterRoute #2: %v", err)
	}
	if _, err := gBound.RegisterRouteWithKey(xFP.Addr, 1003, k3); err == nil {
		t.Fatalf("expected maxRoutes=2 to reject 3rd route")
	}

	// Keep pointer to r1 route to verify idle sweep zeroes roamingKey and frees capacity.
	v1, _ := gBound.byClientID.Load(r1)
	rt1 := v1.(*guardUDPRoute)
	now := time.Now()
	rt1.lastClientNano.Store(now.Add(-16 * time.Minute).UnixNano())
	v2, _ := gBound.byClientID.Load(r2)
	rt2 := v2.(*guardUDPRoute)
	rt2.lastClientNano.Store(now.Add(-1 * time.Minute).UnixNano())

	evicted := gBound.sweepIdleRoutes(now.UnixNano())
	if evicted != 1 {
		t.Fatalf("expected 1 idle route evicted, got %d", evicted)
	}
	if gBound.RouteCount() != 1 {
		t.Fatalf("expected RouteCount=1 after idle eviction, got %d", gBound.RouteCount())
	}
	rt1.keyMu.RLock()
	zeroed := isAllZeroBytes(rt1.roamingKey)
	rt1.keyMu.RUnlock()
	if !zeroed {
		t.Fatalf("expected idle-evicted route roamingKey to be zeroed")
	}

	// Freed slot allows 3rd route to register cleanly.
	r3, err := gBound.RegisterRouteWithKey(xFP.Addr, 1003, k3)
	if err != nil {
		t.Fatalf("expected registration after idle eviction to succeed, got: %v", err)
	}
	_ = r3

	// Close() stops sweepLoop immediately.
	if err := gBound.Close(); err != nil {
		t.Fatalf("gBound.Close: %v", err)
	}
	select {
	case <-gBound.sweepDone:
	case <-time.After(1 * time.Second):
		t.Fatalf("GuardUDPFastPath sweepLoop did not stop promptly on Close()")
	}
}

func TestWave129B_UDP3_RebindCloseRaceKeepaliveZeroizeCASAndSeqCeiling(t *testing.T) {
	// 1. Rebind() concurrent with Close() + immediate keepaliveLoop shutdown under -race.
	guardFP, err := StartGuardUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartGuardUDPFastPath: %v", err)
	}
	defer guardFP.Close()

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()
	cID, _ := GenerateScopedIdentity("client")
	eID, _ := GenerateScopedIdentity("exit_node")
	var srvSess *Session
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		srvSess, _ = HandshakeResponder(sConn, eID, false)
	}()
	cliSess, err := HandshakeInitiator(cConn, cID, false)
	wg.Wait()
	if err != nil || srvSess == nil {
		t.Fatalf("handshake failed: %v", err)
	}
	defer cliSess.Close()
	defer srvSess.Close()

	rk := bytes.Repeat([]byte{0x5A}, 32)
	cid, err := guardFP.RegisterRouteWithKey("127.0.0.1:59999", 0x12345678, rk)
	if err != nil {
		t.Fatalf("RegisterRouteWithKey: %v", err)
	}

	for iter := 0; iter < 25; iter++ {
		cFP, err := DialClientUDPFastPathWithKey(guardFP.Addr, cid, rk, cliSess, nil)
		if err != nil {
			t.Fatalf("DialClientUDPFastPathWithKey iter %d: %v", iter, err)
		}
		var rwg sync.WaitGroup
		rwg.Add(2)
		go func() {
			defer rwg.Done()
			_ = cFP.Rebind()
		}()
		go func() {
			defer rwg.Done()
			_ = cFP.Close()
		}()
		rwg.Wait()

		if cFP.conn.Load() != nil {
			t.Fatalf("UDP-3 violated on iter %d: ClientUDPFastPath.conn non-nil after concurrent Rebind+Close (socket leak!)", iter)
		}
		select {
		case <-cFP.keepaliveDone:
		case <-time.After(1 * time.Second):
			t.Fatalf("UDP-3 violated on iter %d: keepaliveLoop did not exit immediately on Close()", iter)
		}
	}

	// 2. UnregisterRoute clears rt.roamingKey in place.
	vRt, ok := guardFP.byClientID.Load(cid)
	if !ok {
		t.Fatalf("expected route %#x present", cid)
	}
	rt := vRt.(*guardUDPRoute)
	guardFP.UnregisterRoute(cid)
	rt.keyMu.RLock()
	cleared := isAllZeroBytes(rt.roamingKey) && rt.keyCleared
	rt.keyMu.RUnlock()
	if !cleared {
		t.Fatalf("UDP-3 violated: UnregisterRoute did not clear rt.roamingKey")
	}

	// 3. computeUDPRoamingMAC matches RFC 2104 HMAC-SHA256 AND zeroes udpMACScratch inner/outer key pads!
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0xA0 + i)
	}
	msg := []byte("qveil-udp-roaming-mac-zeroization-test-payload")
	gotTag := computeUDPRoamingMAC(key, msg)
	refMac := hmac.New(sha256.New, key)
	refMac.Write(msg)
	wantTag := refMac.Sum(nil)[:udpRoamingMACLen]
	if !bytes.Equal(gotTag[:], wantTag) {
		t.Fatalf("computeUDPRoamingMAC mismatch: got %x want %x", gotTag, wantTag)
	}
	// Verify any pooled scratch retrieved immediately has zeroed inner/outer key blocks.
	ms := udpMACScratchPool.Get().(*udpMACScratch)
	defer udpMACScratchPool.Put(ms)
	if !isAllZeroBytes(ms.inner[:sha256.BlockSize]) || !isAllZeroBytes(ms.outer[:]) {
		t.Fatalf("UDP-3 violated: udpMACScratchPool retained non-zero HMAC key pad bytes")
	}

	// 4. CAS advanceMaxSeq converges monotonically under heavy concurrency.
	var seqCounter atomic.Uint64
	var cwg sync.WaitGroup
	for g := 0; g < 8; g++ {
		cwg.Add(1)
		go func(base uint64) {
			defer cwg.Done()
			for i := uint64(1); i <= 500; i++ {
				advanceMaxSeq(&seqCounter, base*1000+i)
			}
		}(uint64(g))
	}
	cwg.Wait()
	if got := seqCounter.Load(); got != 7500 {
		t.Fatalf("advanceMaxSeq expected 7500, got %d", got)
	}
	if advanceMaxSeq(&seqCounter, 7500) || advanceMaxSeq(&seqCounter, 100) {
		t.Fatalf("advanceMaxSeq returned true for non-increasing seq")
	}

	// 5. crypto.go SealDatagram uint64 wraparound guard (>= 1<<62 requires rekey).
	cliSess.dgramTxSeq.Store(dgramMaxTxSeq - 2)
	dgOK, err := cliSess.SealDatagram([]byte("last-valid-seq"))
	if err != nil {
		t.Fatalf("expected seq (1<<62)-1 to succeed, got: %v", err)
	}
	if gotSeq := binary.BigEndian.Uint64(dgOK[1:9]); gotSeq != dgramMaxTxSeq-1 {
		t.Fatalf("expected seq %d, got %d", dgramMaxTxSeq-1, gotSeq)
	}
	if _, err := cliSess.SealDatagram([]byte("must-require-rekey")); err == nil {
		t.Fatalf("UDP-3 violated: SealDatagram allowed seq >= 1<<62 instead of requiring rekey")
	}
	cliSess.dgramTxSeq.Store(math.MaxUint64)
	if _, err := cliSess.SealDatagram([]byte("must-not-wrap-to-zero")); err == nil {
		t.Fatalf("UDP-3 violated: SealDatagram wrapped around at MaxUint64")
	}
}

func TestWave129B_DROP1_IPv6TransitionAndSpecialUseSSRFBlocking(t *testing.T) {
	blockedIPs := []string{
		"64:ff9b::169.254.169.254",                 // NAT64 Well-Known Prefix -> AWS/GCP metadata
		"64:ff9b::127.0.0.1",                       // NAT64 Well-Known Prefix -> loopback
		"64:ff9b:1::1",                             // NAT64 Local-Use
		"::ffff:0:169.254.169.254",                 // IPv4-translated RFC 2765
		"::169.254.169.254",                        // deprecated IPv4-compatible
		"::127.0.0.1",                              // deprecated IPv4-compatible loopback
		"2002:a9fe:a9fe::1",                        // 6to4 encoding 169.254.169.254
		"2002::1",                                  // 6to4
		"2001:0000:4136:e378:8000:63bf:3fff:fdd2",  // Teredo
		"fec0::1",                                  // deprecated IPv6 site-local
		"198.18.0.1",                               // RFC 2544 benchmarking / VPN fake-IP
		"198.19.255.254",                           // RFC 2544 benchmarking upper end
		"192.0.0.1",                                // IETF protocol assignments
		"192.0.2.1",                                // TEST-NET-1
		"198.51.100.1",                             // TEST-NET-2
		"203.0.113.1",                              // TEST-NET-3
		"100.64.0.1",                               // CGNAT
		"::1",                                      // IPv6 loopback
		"127.0.0.1",                                // IPv4 loopback
		"::ffff:169.254.169.254",                   // 4-in-6 metadata
	}
	dialStrict := newPinnedSafeDialContext(false, nil, &net.Dialer{Timeout: 100 * time.Millisecond})
	for _, s := range blockedIPs {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("net.ParseIP(%q) returned nil", s)
		}
		if !IsPrivateOrMetadataIP(ip) {
			t.Fatalf("DROP-1 violated: IsPrivateOrMetadataIP(%s) = false, want true", s)
		}
		if _, err := ValidateExitTarget(s, 443, ExitPolicy{AllowLoopback: false}); err == nil {
			t.Fatalf("DROP-1 violated: ValidateExitTarget(%s, 443) succeeded, want error", s)
		}
		addr := net.JoinHostPort(s, "443")
		if conn, err := dialStrict(context.Background(), "tcp", addr); err == nil {
			_ = conn.Close()
			t.Fatalf("DROP-1 violated: newPinnedSafeDialContext allowed %s", addr)
		}
	}

	allowedPublicIPs := []string{
		"1.1.1.1",
		"2606:4700:4700::1111",
		"209.151.149.249",
		"2001:4860:4860::8888",
	}
	for _, s := range allowedPublicIPs {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("net.ParseIP(%q) returned nil", s)
		}
		if IsPrivateOrMetadataIP(ip) {
			t.Fatalf("DROP-1 regression: legitimate public IP %s was wrongly blocked", s)
		}
		if _, err := ValidateExitTarget(s, 443, ExitPolicy{AllowLoopback: false}); err != nil {
			t.Fatalf("DROP-1 regression: ValidateExitTarget(%s, 443) failed: %v", s, err)
		}
	}
}

func startTestSOCKS5DomainForwarder(t *testing.T, targetTCPAddr string) (proxyAddr string, seenTargets chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock SOCKS5: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	seenTargets = make(chan string, 32)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})

				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
					return
				}
				var host string
				switch reqHdr[3] {
				case 0x03:
					var l [1]byte
					if _, err := io.ReadFull(conn, l[:]); err != nil {
						return
					}
					db := make([]byte, l[0])
					if _, err := io.ReadFull(conn, db); err != nil {
						return
					}
					host = string(db)
				case 0x01:
					var b [4]byte
					if _, err := io.ReadFull(conn, b[:]); err != nil {
						return
					}
					host = net.IP(b[:]).String()
				case 0x04:
					var b [16]byte
					if _, err := io.ReadFull(conn, b[:]); err != nil {
						return
					}
					host = net.IP(b[:]).String()
				default:
					return
				}
				var portBuf [2]byte
				if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
					return
				}
				port := binary.BigEndian.Uint16(portBuf[:])
				select {
				case seenTargets <- fmt.Sprintf("%s:%d", host, port):
				default:
				}

				up, err := net.DialTimeout("tcp", targetTCPAddr, 3*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})

				var cpWG sync.WaitGroup
				cpWG.Add(2)
				go func() {
					defer cpWG.Done()
					_, _ = io.Copy(up, conn)
				}()
				go func() {
					defer cpWG.Done()
					_, _ = io.Copy(conn, up)
				}()
				cpWG.Wait()
			}(c)
		}
	}()
	return ln.Addr().String(), seenTargets
}

func TestWave129B_DROP2_ProxySkipsLocalDNSNoClearnetLeak(t *testing.T) {
	// RFC 2606 .invalid TLD guarantees local clearnet DNS lookup will ALWAYS fail!
	const tunnelOnlyHost = "drop-hidden.qveil.invalid"

	// 1. validateSafeRemoteURLWithOptions: skipLocalDNS=true skips net.LookupIP, while still blocking
	//    non-HTTPS, loopback, private, metadata, and IPv6 transition literal IPs locally.
	if err := validateSafeRemoteURLWithOptions("https://"+tunnelOnlyHost, false, true); err != nil {
		t.Fatalf("DROP-2 violated: skipLocalDNS=true should allow valid HTTPS hostname without local DNS: %v", err)
	}
	if err := validateSafeRemoteURLWithOptions("https://"+tunnelOnlyHost, false, false); err == nil {
		t.Fatalf("direct mode (skipLocalDNS=false) must fail on unresolvable .invalid domain")
	}
	for _, unsafeURL := range []string{
		"http://" + tunnelOnlyHost,
		"https://127.0.0.1",
		"https://localhost",
		"https://foo.localhost",
		"https://169.254.169.254",
		"https://[64:ff9b::169.254.169.254]",
		"https://[::169.254.169.254]",
		"https://198.18.0.1",
		"https://" + tunnelOnlyHost + ":25",
	} {
		if err := validateSafeRemoteURLWithOptions(unsafeURL, false, true); err == nil {
			t.Fatalf("DROP-2 violated: skipLocalDNS=true MUST still reject unsafe URL %q", unsafeURL)
		}
	}

	// 2. Stand up an encrypted HTTPS async drop server behind a mock SOCKS5 proxy.
	const dropID = "qd-99887766554433221100aabb"
	payload := bytes.Repeat([]byte("QVEIL-PROXY-NO-DNS-LEAK!"), 2048)
	dropKey := make([]byte, 32)
	_, _ = rand.Read(dropKey)
	sum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(sum[:])
	ct0, err := EncryptAsyncDropChunk(dropKey, dropID, 0, 1, payload)
	if err != nil {
		t.Fatal(err)
	}
	metaB64, err := EncryptAsyncDropMeta(dropKey, dropID, AsyncDropMeta{
		Name:        "proxied_drop.bin",
		Size:        int64(len(payload)),
		Mime:        "application/octet-stream",
		TotalChunks: 1,
		ChunkSize:   len(payload),
		SHA256:      wantHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/meta"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(asyncDropServerMeta{
				DropID:            dropID,
				TotalChunks:       1,
				TotalCipherBytes:  int64(len(ct0)),
				MetaCiphertextB64: metaB64,
				ExpiresAt:         time.Now().Add(time.Hour).UnixMilli(),
			})
		case strings.HasSuffix(r.URL.Path, "/chunk/0"):
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(ct0)
		default:
			http.NotFound(w, r)
		}
	}))
	defer tlsSrv.Close()

	socksAddr, seenTargets := startTestSOCKS5DomainForwarder(t, tlsSrv.Listener.Addr().String())
	ak := base64.RawURLEncoding.EncodeToString(dropKey)
	dropURL := fmt.Sprintf("https://%s/drop#async=%s&ak=%s", tunnelOnlyHost, dropID, ak)

	// 3. ReceiveAsyncDrop with SkipLocalDNSCheck=true downloads cleanly over SOCKS5 without local DNS.
	proxyClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return dialWhisperSOCKS5(ctx, socksAddr, addr)
			},
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 10 * time.Second,
	}
	outDir := t.TempDir()
	res, err := ReceiveAsyncDrop(context.Background(), AsyncDropReceiveOptions{
		URL:               dropURL,
		OutputDir:         outDir,
		HTTPClient:        proxyClient,
		SkipLocalDNSCheck: true,
	})
	if err != nil {
		t.Fatalf("ReceiveAsyncDrop over SOCKS5 with SkipLocalDNSCheck=true failed: %v", err)
	}
	if res.SHA256 != wantHash || res.Filename != "proxied_drop.bin" {
		t.Fatalf("unexpected proxied drop result: %+v", res)
	}
	select {
	case target := <-seenTargets:
		if target != tunnelOnlyHost+":443" {
			t.Fatalf("expected SOCKS5 domain target %s:443, got %q", tunnelOnlyHost, target)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("mock SOCKS5 did not receive CONNECT for %s:443", tunnelOnlyHost)
	}

	// 4. WhisperAppService.handleDropReceive:
	//    - With UpstreamSOCKS5 set, accepts .invalid HTTPS URL (202) and forwards domain to SOCKS5 without local DNS!
	//    - Without proxy (direct mode), rejects .invalid HTTPS URL (400) because local DNS check runs!
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)

	proxiedSvc, err := NewWhisperAppService(WhisperServiceConfig{
		DisplayName:    "DropProxyTest",
		AuthToken:      "drop-proxy-token-0123456789abcdef",
		UpstreamSOCKS5: socksAddr,
		DisableP2P:     true,
	})
	if err != nil {
		t.Fatalf("NewWhisperAppService(proxied): %v", err)
	}
	defer proxiedSvc.Close()

	// Drain any earlier targets from step 3.
	for len(seenTargets) > 0 {
		<-seenTargets
	}

	body, _ := json.Marshal(map[string]string{"url": dropURL})
	reqProxy := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/whisper/drop/receive", bytes.NewReader(body))
	reqProxy.Header.Set("Content-Type", "application/json")
	reqProxy.Header.Set("X-QVeil-Token", proxiedSvc.AuthToken())
	recProxy := httptest.NewRecorder()
	proxiedSvc.Handler().ServeHTTP(recProxy, reqProxy)
	if recProxy.Code != http.StatusAccepted {
		t.Fatalf("DROP-2 violated: proxied Whisper handleDropReceive returned %d (%s), expected 202 without local DNS", recProxy.Code, recProxy.Body.String())
	}
	select {
	case target := <-seenTargets:
		if target != tunnelOnlyHost+":443" {
			t.Fatalf("expected Whisper proxied drop to connect SOCKS5 target %s:443, got %q", tunnelOnlyHost, target)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Whisper proxied drop did not connect via SOCKS5")
	}

	directSvc, err := NewWhisperAppService(WhisperServiceConfig{
		DisplayName: "DropDirectTest",
		AuthToken:   "drop-direct-token-0123456789abcdef",
		DisableP2P:  true,
	})
	if err != nil {
		t.Fatalf("NewWhisperAppService(direct): %v", err)
	}
	defer directSvc.Close()

	reqDirect := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/whisper/drop/receive", bytes.NewReader(body))
	reqDirect.Header.Set("Content-Type", "application/json")
	reqDirect.Header.Set("X-QVeil-Token", directSvc.AuthToken())
	recDirect := httptest.NewRecorder()
	directSvc.Handler().ServeHTTP(recDirect, reqDirect)
	if recDirect.Code != http.StatusBadRequest {
		t.Fatalf("direct mode Whisper handleDropReceive must reject unresolvable .invalid domain with 400, got %d", recDirect.Code)
	}
}

func TestWave129B_DROP3_AtomicCommitConcurrentSameFilenameZeroClobberAndSymlinkSafe(t *testing.T) {
	dir := t.TempDir()

	// Pre-plant a dangling symlink at the primary target filename; commitTempFileUnique MUST NEVER
	// overwrite or follow it!
	dangling := filepath.Join(dir, "concurrent_archive.zip")
	if err := os.Symlink("/nonexistent/drop3/must-not-touch", dangling); err != nil {
		t.Fatalf("create dangling symlink: %v", err)
	}

	const workers = 24
	startGate := make(chan struct{})
	savedPaths := make([]string, workers)
	errs := make([]error, workers)
	expectedContents := make(map[string]bool, workers)
	for i := 0; i < workers; i++ {
		expectedContents[fmt.Sprintf("unique-drop-payload-%03d", i)] = true
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			f, err := os.CreateTemp(dir, ".qveil-drop-race-*.tmp")
			if err != nil {
				errs[idx] = err
				return
			}
			tmpPath := f.Name()
			if _, err := f.WriteString(fmt.Sprintf("unique-drop-payload-%03d", idx)); err != nil {
				_ = f.Close()
				errs[idx] = err
				return
			}
			if err := f.Close(); err != nil {
				errs[idx] = err
				return
			}

			<-startGate
			finalPath, cErr := commitTempFileUnique(tmpPath, dir, "concurrent_archive.zip")
			if cErr != nil {
				errs[idx] = cErr
				return
			}
			savedPaths[idx] = finalPath
		}(i)
	}
	close(startGate)
	wg.Wait()

	seenPaths := make(map[string]struct{}, workers)
	seenContents := make(map[string]bool, workers)
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d failed: %v", i, errs[i])
		}
		p := savedPaths[i]
		if p == dangling {
			t.Fatalf("DROP-3 violated: overwrote dangling symlink %s", dangling)
		}
		if _, dup := seenPaths[p]; dup {
			t.Fatalf("DROP-3 violated: duplicate committed path %s (clobber race!)", p)
		}
		seenPaths[p] = struct{}{}
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read committed file %s: %v", p, err)
		}
		seenContents[string(raw)] = true
	}

	if len(seenContents) != workers {
		t.Fatalf("DROP-3 violated: expected %d distinct file contents preserved, got %d", workers, len(seenContents))
	}
	for want := range expectedContents {
		if !seenContents[want] {
			t.Fatalf("DROP-3 violated: lost payload %q due to clobber", want)
		}
	}

	// Verify dangling symlink remained untouched and no .tmp files remain.
	fi, err := os.Lstat(dangling)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("dangling symlink was altered or removed: fi=%v err=%v", fi, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file after commitTempFileUnique: %s", e.Name())
		}
	}
}

func TestWave129B_OG1_StatusPageSafeDOMDepinXSSRejectionAndZ316Text(t *testing.T) {
	// 1. status_page.go MUST NOT use innerHTML anywhere and MUST build DOM via createElement + textContent.
	if strings.Contains(statusPageHTML, ".innerHTML") {
		t.Fatalf("OG-1 violated: statusPageHTML still contains .innerHTML assignment")
	}
	if !strings.Contains(statusPageHTML, "document.createElement") || !strings.Contains(statusPageHTML, ".textContent") {
		t.Fatalf("OG-1 violated: statusPageHTML missing safe document.createElement + textContent DOM construction")
	}

	// 2. issuer_portal.go MUST show Z3 16/16 UNSAT (never stale Z3 5/5 UNSAT).
	if strings.Contains(issuerPortalHTML, "Z3 5/5 UNSAT") {
		t.Fatalf("stale 'Z3 5/5 UNSAT' text still present in issuerPortalHTML")
	}
	if !strings.Contains(issuerPortalHTML, "Z3 16/16 UNSAT") {
		t.Fatalf("expected 'Z3 16/16 UNSAT' text in issuerPortalHTML")
	}

	// 3. pq_depin_http.go handleRelayRegister MUST reject XSS/HTML/control-char payloads on
	//    Jurisdiction, Region, Role, and Transport with HTTP 400.
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, pqDepinTestVerifier{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	opPub, opPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const progID = "3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP"
	const pda = "RelayBondPDA2222222222222222222222222222222"
	acctBuf := make([]byte, 59)
	copy(acctBuf[0:8], []byte{65, 128, 49, 36, 94, 194, 225, 151})
	copy(acctBuf[8:40], opPub)
	binary.LittleEndian.PutUint64(acctBuf[40:48], 10_000_000_000)
	binary.LittleEndian.PutUint64(acctBuf[48:56], uint64(time.Now().UTC().Add(30*24*time.Hour).Unix()))
	acctBuf[56] = 1
	acctB64 := base64.StdEncoding.EncodeToString(acctBuf)

	rpcMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": 1,
			"result": map[string]any{
				"value": map[string]any{"owner": progID, "data": []string{acctB64, "base64"}},
			},
		})
	}))
	defer rpcMock.Close()
	srv.RelayBondVerifier = &SolanaRelayBondVerifier{
		RPCURL:       rpcMock.URL,
		ProgramID:    progID,
		Epoch:        "2026-12",
		MinBondUnits: 10_000_000_000,
	}

	relayID, err := GenerateScopedIdentity("exit_relay")
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(opPriv, []byte("qveil-compute-stake-v1:2026-12:"+pda))
	bondReceipt := "stake:2026-12:" + hex.EncodeToString(opPub) + ":" + pda + ":" + hex.EncodeToString(sig)

	h := srv.Handler()
	postRegister := func(body map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/v1/relays/register", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	badCases := []struct {
		name  string
		relay map[string]any
		extra map[string]any
	}{
		{
			name: "xss-jurisdiction",
			relay: map[string]any{
				"role": "exit", "addr": "209.151.149.249:8443",
				"jurisdiction": "<img src=x onerror=alert(1)>", "region": "us-east",
				"asn": 64512, "identity": relayID.Public(),
			},
		},
		{
			name: "xss-region-quotes",
			relay: map[string]any{
				"role": "exit", "addr": "209.151.149.249:8443",
				"jurisdiction": "US", "region": `us-east"><script>alert(1)</script>`,
				"asn": 64512, "identity": relayID.Public(),
			},
		},
		{
			name: "xss-role-backtick",
			relay: map[string]any{
				"role": "exit`alert(1)`", "addr": "209.151.149.249:8443",
				"jurisdiction": "US", "region": "us-east",
				"asn": 64512, "identity": relayID.Public(),
			},
		},
		{
			name: "unknown-role",
			relay: map[string]any{
				"role": "superuser", "addr": "209.151.149.249:8443",
				"jurisdiction": "US", "region": "us-east",
				"asn": 64512, "identity": relayID.Public(),
			},
		},
		{
			name: "xss-nested-transport",
			relay: map[string]any{
				"role": "exit", "addr": "209.151.149.249:8443",
				"jurisdiction": "US", "region": "us-east", "transport": "<svg/onload=alert(1)>",
				"asn": 64512, "identity": relayID.Public(),
			},
		},
		{
			name: "xss-top-level-transport",
			relay: map[string]any{
				"role": "exit", "addr": "209.151.149.249:8443",
				"jurisdiction": "US", "region": "us-east",
				"asn": 64512, "identity": relayID.Public(),
			},
			extra: map[string]any{"transport": "quic' onclick='alert(1)"},
		},
		{
			name: "control-char-region",
			relay: map[string]any{
				"role": "exit", "addr": "209.151.149.249:8443",
				"jurisdiction": "US", "region": "us\x00east",
				"asn": 64512, "identity": relayID.Public(),
			},
		},
		{
			name: "oversized-jurisdiction",
			relay: map[string]any{
				"role": "exit", "addr": "209.151.149.249:8443",
				"jurisdiction": strings.Repeat("A", 64), "region": "us-east",
				"asn": 64512, "identity": relayID.Public(),
			},
		},
	}

	for _, tc := range badCases {
		payload := map[string]any{
			"bondReceipt": bondReceipt,
			"relay":       tc.relay,
		}
		for k, v := range tc.extra {
			payload[k] = v
		}
		rec := postRegister(payload)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("OG-1 violated for case %q: expected HTTP 400, got %d (%s)", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Valid registration with clean allowlisted metadata succeeds (HTTP 200).
	recOK := postRegister(map[string]any{
		"bondReceipt": bondReceipt,
		"relay": map[string]any{
			"role": "exit", "addr": "209.151.149.249:8443",
			"jurisdiction": "US-CA", "region": "us-san-jose", "transport": "quic",
			"asn": 64512, "identity": relayID.Public(),
		},
	})
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected valid allowlisted relay registration to succeed (200), got %d: %s", recOK.Code, recOK.Body.String())
	}
}

func TestWave129B_PUC3_ValidateSolanaPQAnchorAccountsAndWritability(t *testing.T) {
	r := goldenTestReceipt()
	payer := makeRandomSolanaPubkeyB58(t)
	anchorPDA := makeRandomSolanaPubkeyB58(t)
	configPDA := makeRandomSolanaPubkeyB58(t)
	subATA := makeRandomSolanaPubkeyB58(t)
	treasuryATA := makeRandomSolanaPubkeyB58(t)
	referrerATA := makeRandomSolanaPubkeyB58(t)

	cloneIx := func(src *SolanaPQAnchorInstruction) *SolanaPQAnchorInstruction {
		cp := *src
		cp.Accounts = append([]SolanaAccountMeta(nil), src.Accounts...)
		cp.Data = append([]byte(nil), src.Data...)
		return &cp
	}

	baseIx, err := ToSolanaPQAnchorInstruction(
		r,
		SolanaTSOTCHKEPQCProgramID,
		payer,
		anchorPDA,
		WithSolanaTSASequence(42),
		WithSolanaAccounts(configPDA, SolanaTSOTCHKEMint, subATA, treasuryATA, referrerATA),
	)
	if err != nil {
		t.Fatalf("ToSolanaPQAnchorInstruction: %v", err)
	}
	if err := ValidateSolanaPQAnchorInstruction(baseIx); err != nil {
		t.Fatalf("baseIx ValidateSolanaPQAnchorInstruction failed: %v", err)
	}

	// 1. Malformed base58 pubkey on required [0, 2, 3] and non-empty [1, 4, 5, 6] MUST fail with ErrInvalidSolanaPubkey!
	for _, idx := range []int{0, 1, 2, 3, 4, 5, 6} {
		bad := cloneIx(baseIx)
		bad.Accounts[idx].Pubkey = "not-a-valid-32-byte-base58-key!!!"
		if err := ValidateSolanaPQAnchorInstruction(bad); !errors.Is(err, ErrInvalidSolanaPubkey) {
			t.Fatalf("PUC-3 violated: account[%d] (%s) bad base58 pubkey got err=%v, want ErrInvalidSolanaPubkey",
				idx, bad.Accounts[idx].Name, err)
		}
	}
	// Empty pubkey on required accounts [0, 2, 3] MUST fail with ErrInvalidSolanaPubkey!
	for _, idx := range []int{0, 2, 3} {
		bad := cloneIx(baseIx)
		bad.Accounts[idx].Pubkey = ""
		if err := ValidateSolanaPQAnchorInstruction(bad); !errors.Is(err, ErrInvalidSolanaPubkey) {
			t.Fatalf("PUC-3 violated: empty required account[%d] (%s) got err=%v, want ErrInvalidSolanaPubkey",
				idx, bad.Accounts[idx].Name, err)
		}
	}

	// 2. IsWritable == false on config [1], anchor [2], tsotchke_mint [3], submitter_token_account [4],
	//    treasury_token_account [5], and non-placeholder referrer_token_account [6] MUST fail!
	for _, idx := range []int{1, 2, 3, 4, 5, 6} {
		bad := cloneIx(baseIx)
		bad.Accounts[idx].IsWritable = false
		if err := ValidateSolanaPQAnchorInstruction(bad); !errors.Is(err, ErrInvalidAnchorInstructionData) {
			t.Fatalf("PUC-3 violated: account[%d] (%s) IsWritable=false got err=%v, want ErrInvalidAnchorInstructionData",
				idx, bad.Accounts[idx].Name, err)
		}
	}

	// 3. Omitted referrer_token_account placeholder (Pubkey == ProgramID) MUST be read-only (valid when false, rejected when true).
	noRefIx, err := ToSolanaPQAnchorInstruction(
		r,
		SolanaTSOTCHKEPQCProgramID,
		payer,
		anchorPDA,
		WithSolanaTSASequence(42),
		WithSolanaAccounts(configPDA, SolanaTSOTCHKEMint, subATA, treasuryATA, ""),
	)
	if err != nil {
		t.Fatalf("ToSolanaPQAnchorInstruction(noRef): %v", err)
	}
	if err := ValidateSolanaPQAnchorInstruction(noRefIx); err != nil {
		t.Fatalf("noRefIx should be valid: %v", err)
	}
	badNoRef := cloneIx(noRefIx)
	badNoRef.Accounts[6].IsWritable = true
	if err := ValidateSolanaPQAnchorInstruction(badNoRef); !errors.Is(err, ErrInvalidAnchorInstructionData) {
		t.Fatalf("PUC-3 violated: omitted referrer placeholder with IsWritable=true got err=%v, want ErrInvalidAnchorInstructionData", err)
	}
}
