package qveil

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Wave 91 Bombproof Hardening Tests:
// 1. Cryptographic Guard-Client HMAC-SHA256 Roaming MAC defeats sequence-guessing hijackers
//    while preserving 0ms legitimate NAT roaming (Rebind).
// 2. macOS multi-interface DNS enumeration includes Ethernet/USB-C/iPhone USB and excludes disabled/Bluetooth.
// 3. EntitlementLedger 24h RAM pruning frees cached RSA sigs while preserving Minted/TotalQuota invariants.

func TestWave91_UDPFastPath_CryptographicRoamingMAC(t *testing.T) {
	guardUDP, err := StartGuardUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartGuardUDPFastPath: %v", err)
	}
	defer guardUDP.Close()

	exitUDP, err := StartExitUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartExitUDPFastPath: %v", err)
	}
	defer exitUDP.Close()

	cConn, sConn := net.Pipe()
	id, err := GenerateScopedIdentity("exit_node")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}
	cliID, err := GenerateScopedIdentity("client")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(client): %v", err)
	}
	var srvSess *Session
	var srvErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		srvSess, srvErr = HandshakeResponder(sConn, id, false)
	}()
	cliSess, err := HandshakeInitiator(cConn, cliID, false)
	wg.Wait()
	if err != nil || srvErr != nil {
		t.Fatalf("handshake failed: cli=%v srv=%v", err, srvErr)
	}
	defer cliSess.Close()
	defer srvSess.Close()

	roamingKey := make([]byte, 32)
	_, _ = rand.Read(roamingKey)

	var exitGot atomic.Int32
	exitRID, _, exitReply, unregExit := exitUDP.RegisterSession(srvSess, func(ipPkt []byte) {
		exitGot.Add(1)
	})
	defer unregExit()
	clientRID, err := guardUDP.RegisterRouteWithKey(exitUDP.Addr, exitRID, roamingKey)
	if err != nil {
		t.Fatalf("RegisterRouteWithKey: %v", err)
	}
	defer guardUDP.UnregisterRoute(clientRID)

	var clientGot atomic.Int32
	clientUDP, err := DialClientUDPFastPathWithKey(guardUDP.Addr, clientRID, roamingKey, cliSess, func(ipPkt []byte) {
		clientGot.Add(1)
	})
	if err != nil {
		t.Fatalf("DialClientUDPFastPathWithKey: %v", err)
	}
	defer clientUDP.Close()
	time.Sleep(60 * time.Millisecond)

	// Attacker knows clientRID, guesses huge future seq=999999999, AND puts non-zero random AEAD + MAC bytes!
	gAddr, _ := net.ResolveUDPAddr("udp", guardUDP.Addr)
	attackerConn, err := net.DialUDP("udp", nil, gAddr)
	if err != nil {
		t.Fatalf("attacker DialUDP: %v", err)
	}
	defer attackerConn.Close()

	spoof := make([]byte, 4+9+16+udpRoamingMACLen)
	binary.BigEndian.PutUint32(spoof[:4], clientRID)
	spoof[4] = dgramWireVersion
	binary.BigEndian.PutUint64(spoof[5:13], 999_999_999)
	_, _ = rand.Read(spoof[13:]) // non-zero random tag + forged MAC
	_, _ = attackerConn.Write(spoof)
	time.Sleep(50 * time.Millisecond)

	// Exit sends downlink -> MUST go to real client, NEVER to attacker!
	downPkt := BuildIPv4UDPPacket(net.IPv4(1, 1, 1, 1), net.IPv4(10, 77, 0, 2), 53, 55555, []byte("authenticated-downlink"))
	if err := exitReply(downPkt); err != nil {
		t.Fatalf("exitReply: %v", err)
	}
	_ = attackerConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	buf := make([]byte, 2048)
	if n, err := attackerConn.Read(buf); err == nil && n > 0 {
		t.Fatalf("forged MAC packet hijacked clientAddr and redirected %d bytes to attacker!", n)
	}
	if clientGot.Load() < 1 {
		t.Fatalf("real client did not receive downlink packet after blocked hijack attempt")
	}

	// Legitimate client roams via Rebind() -> MUST succeed in 0ms!
	if err := clientUDP.Rebind(); err != nil {
		t.Fatalf("Rebind: %v", err)
	}
	upPkt := BuildIPv4UDPPacket(net.IPv4(10, 77, 0, 2), net.IPv4(1, 1, 1, 1), 55555, 53, []byte("roamed-uplink"))
	if err := clientUDP.SendIPPacket(upPkt); err != nil {
		t.Fatalf("SendIPPacket after Rebind: %v", err)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for exitGot.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if exitGot.Load() == 0 {
		t.Fatalf("Exit did not receive authenticated packet after legitimate Rebind()")
	}
}

func TestWave91_ParseDarwinNetworkServices_MultiInterface(t *testing.T) {
	sample := `An asterisk (*) denotes that a network service is disabled.
Wi-Fi
USB 10/100/1000 LAN
Thunderbolt Bridge
iPhone USB
*Disabled VPN
Bluetooth PAN
FireWire
`
	svcs := ParseDarwinNetworkServices(sample)
	want := map[string]bool{
		"Wi-Fi":              true,
		"USB 10/100/1000 LAN": true,
		"Thunderbolt Bridge": true,
		"iPhone USB":         true,
	}
	if len(svcs) != len(want) {
		t.Fatalf("expected %d active services, got %d: %v", len(want), len(svcs), svcs)
	}
	for _, s := range svcs {
		if !want[s] {
			t.Errorf("unexpected service included: %q", s)
		}
	}
}

func TestWave91_EntitlementLedger_24hRAMPruningPreservesQuota(t *testing.T) {
	l := NewEntitlementLedger()

	// 1. Free PoW receipt should NOT cache Idempotent sigs in RAM
	if _, _, err := l.Reserve("pow:abc123", 1, 1, "idem-pow"); err != nil {
		t.Fatalf("Reserve pow: %v", err)
	}
	l.Commit("pow:abc123", "idem-pow", []string{"sig-pow-1"})
	if _, ok := l.LookupIdempotent("pow:abc123", "idem-pow"); ok {
		t.Fatalf("expected pow: receipt not to cache Idempotent sigs in RAM")
	}
	if rem := l.RemainingQuota("pow:abc123", 1); rem != 0 {
		t.Fatalf("expected pow: remaining quota 0, got %d", rem)
	}

	// 2. Paid receipt caches Idempotent sigs, then PruneIdempotentCache evicts stale sigs while keeping Minted=5
	if _, _, err := l.Reserve("stripe:cs_paid_001", 5, 5, "idem-paid"); err != nil {
		t.Fatalf("Reserve paid: %v", err)
	}
	l.Commit("stripe:cs_paid_001", "idem-paid", []string{"s1", "s2", "s3", "s4", "s5"})
	if sigs, ok := l.LookupIdempotent("stripe:cs_paid_001", "idem-paid"); !ok || len(sigs) != 5 {
		t.Fatalf("expected 5 cached sigs before pruning, got ok=%v len=%d", ok, len(sigs))
	}

	// Backdate UpdatedAt to 25h ago and prune with 24h TTL
	l.mu.Lock()
	l.entries["stripe:cs_paid_001"].UpdatedAt = time.Now().UTC().Add(-25 * time.Hour)
	l.mu.Unlock()

	evicted := l.PruneIdempotentCache(24 * time.Hour)
	if evicted != 1 {
		t.Fatalf("expected 1 evicted idempotency entry, got %d", evicted)
	}
	if _, ok := l.LookupIdempotent("stripe:cs_paid_001", "idem-paid"); ok {
		t.Fatalf("expected cached sigs evicted after 24h")
	}
	// Quota MUST STILL BE 0 (never re-mintable!)
	if rem := l.RemainingQuota("stripe:cs_paid_001", 5); rem != 0 {
		t.Fatalf("quota invariant violated after pruning: remaining=%d, want 0", rem)
	}
}

// Wave 126A Regression Test 1 (HIGH):
// Replaying an eavesdropped authentic seq=1 packet (with valid static HMAC-SHA256 roamingKey tag!)
// from a different UDP socket MUST NOT hijack clientAddr once the session has advanced to seq=5.
// Same-IP out-of-order packets remain accepted, and a genuine client roam at seq=6 succeeds immediately.
func TestWave126UDPRoamingReplayHijackBlocked(t *testing.T) {
	guardUDP, err := StartGuardUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartGuardUDPFastPath: %v", err)
	}
	defer guardUDP.Close()

	exitUDP, err := StartExitUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartExitUDPFastPath: %v", err)
	}
	defer exitUDP.Close()

	cConn, sConn := net.Pipe()
	id, err := GenerateScopedIdentity("exit_node")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}
	cliID, err := GenerateScopedIdentity("client")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(client): %v", err)
	}
	var srvSess *Session
	var srvErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		srvSess, srvErr = HandshakeResponder(sConn, id, false)
	}()
	cliSess, err := HandshakeInitiator(cConn, cliID, false)
	wg.Wait()
	if err != nil || srvErr != nil {
		t.Fatalf("handshake failed: cli=%v srv=%v", err, srvErr)
	}
	defer cliSess.Close()
	defer srvSess.Close()

	roamingKey := make([]byte, 32)
	_, _ = rand.Read(roamingKey)

	var exitGot atomic.Int32
	exitRID, _, exitReply, unregExit := exitUDP.RegisterSession(srvSess, func(ipPkt []byte) {
		exitGot.Add(1)
	})
	defer unregExit()

	clientRID, err := guardUDP.RegisterRouteWithKey(exitUDP.Addr, exitRID, roamingKey)
	if err != nil {
		t.Fatalf("RegisterRouteWithKey: %v", err)
	}
	defer guardUDP.UnregisterRoute(clientRID)

	buildAuthWire := func(payload string) ([]byte, uint64) {
		t.Helper()
		pkt := BuildIPv4UDPPacket(net.IPv4(10, 77, 0, 2), net.IPv4(1, 1, 1, 1), 55555, 53, []byte(payload))
		dg, err := cliSess.SealDatagram(pkt)
		if err != nil {
			t.Fatalf("SealDatagram(%s): %v", payload, err)
		}
		seq := binary.BigEndian.Uint64(dg[1:9])
		wire := make([]byte, 4+len(dg)+udpRoamingMACLen)
		binary.BigEndian.PutUint32(wire[:4], clientRID)
		copy(wire[4:4+len(dg)], dg)
		tag := computeUDPRoamingMAC(roamingKey, wire[:4+len(dg)])
		copy(wire[4+len(dg):], tag[:])
		return wire, seq
	}

	gAddr, err := net.ResolveUDPAddr("udp", guardUDP.Addr)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	clientConn1, err := net.DialUDP("udp", nil, gAddr)
	if err != nil {
		t.Fatalf("clientConn1 DialUDP: %v", err)
	}
	defer clientConn1.Close()

	// 1. Client sends uplink seq=1 (eavesdropper captures exact authenticated bytes + valid HMAC!)
	capturedSeq1, seq1 := buildAuthWire("uplink-seq-1")
	if seq1 != 1 {
		t.Fatalf("expected seq=1, got %d", seq1)
	}
	if _, err := clientConn1.Write(capturedSeq1); err != nil {
		t.Fatalf("send seq=1: %v", err)
	}

	// 2. Advance session to seq=5 (delivering seq=4 after seq=5 from same IP:port to verify
	//    normal same-IP out-of-order packets still pass the addrPortEqual branch cleanly!).
	wire2, seq2 := buildAuthWire("uplink-seq-2")
	wire3, seq3 := buildAuthWire("uplink-seq-3")
	wire4, seq4 := buildAuthWire("uplink-seq-4")
	wire5, seq5 := buildAuthWire("uplink-seq-5")
	if seq2 != 2 || seq3 != 3 || seq4 != 4 || seq5 != 5 {
		t.Fatalf("unexpected seqs: %d,%d,%d,%d", seq2, seq3, seq4, seq5)
	}
	for _, w := range [][]byte{wire2, wire3, wire5, wire4} {
		if _, err := clientConn1.Write(w); err != nil {
			t.Fatalf("send uplink: %v", err)
		}
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for exitGot.Load() < 5 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := exitGot.Load(); got != 5 {
		t.Fatalf("expected Exit to receive all 5 packets (including same-IP out-of-order seq=4), got %d", got)
	}

	// Verify normal downlink works at seq=5.
	down1 := BuildIPv4UDPPacket(net.IPv4(1, 1, 1, 1), net.IPv4(10, 77, 0, 2), 53, 55555, []byte("downlink-before-replay"))
	if err := exitReply(down1); err != nil {
		t.Fatalf("exitReply(down1): %v", err)
	}
	buf := make([]byte, 2048)
	_ = clientConn1.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	n, err := clientConn1.Read(buf)
	if err != nil || n < 4+9+16 {
		t.Fatalf("clientConn1 failed to receive baseline downlink: n=%d err=%v", n, err)
	}
	if gotRID := binary.BigEndian.Uint32(buf[:4]); gotRID != clientRID {
		t.Fatalf("baseline downlink routeID mismatch: got %#x want %#x", gotRID, clientRID)
	}
	if _, err := cliSess.OpenDatagram(buf[4:n]); err != nil {
		t.Fatalf("baseline downlink OpenDatagram failed: %v", err)
	}

	// 3. Attacker replays EXACT captured seq=1 wire packet (valid HMAC!) from a different UDP socket.
	attackerConn, err := net.DialUDP("udp", nil, gAddr)
	if err != nil {
		t.Fatalf("attackerConn DialUDP: %v", err)
	}
	defer attackerConn.Close()
	if _, err := attackerConn.Write(capturedSeq1); err != nil {
		t.Fatalf("attacker replay write: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	// 4. Subsequent Exit -> Client downlink MUST still reach legitimate clientConn1 and NEVER attackerConn!
	down2 := BuildIPv4UDPPacket(net.IPv4(1, 1, 1, 1), net.IPv4(10, 77, 0, 2), 53, 55555, []byte("downlink-after-replay"))
	if err := exitReply(down2); err != nil {
		t.Fatalf("exitReply(down2): %v", err)
	}
	_ = attackerConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if an, aErr := attackerConn.Read(buf); aErr == nil && an > 0 {
		t.Fatalf("replayed seq=1 packet hijacked clientAddr and redirected %d downlink bytes to attacker!", an)
	}
	_ = clientConn1.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	n, err = clientConn1.Read(buf)
	if err != nil || n < 4+9+16 {
		t.Fatalf("legitimate clientConn1 did not receive downlink after blocked seq=1 replay: n=%d err=%v", n, err)
	}
	if _, err := cliSess.OpenDatagram(buf[4:n]); err != nil {
		t.Fatalf("post-replay downlink OpenDatagram failed: %v", err)
	}

	// 5. Genuine client roam with seq=6 from a brand-new UDP socket MUST succeed immediately!
	clientConn2, err := net.DialUDP("udp", nil, gAddr)
	if err != nil {
		t.Fatalf("clientConn2 DialUDP: %v", err)
	}
	defer clientConn2.Close()

	wire6, seq6 := buildAuthWire("uplink-roam-seq-6")
	if seq6 != 6 {
		t.Fatalf("expected seq=6, got %d", seq6)
	}
	if _, err := clientConn2.Write(wire6); err != nil {
		t.Fatalf("send roam seq=6: %v", err)
	}
	deadline = time.Now().Add(500 * time.Millisecond)
	for exitGot.Load() < 6 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if exitGot.Load() != 6 {
		t.Fatalf("Exit did not receive genuine roamed seq=6 packet: exitGot=%d", exitGot.Load())
	}

	down3 := BuildIPv4UDPPacket(net.IPv4(1, 1, 1, 1), net.IPv4(10, 77, 0, 2), 53, 55555, []byte("downlink-after-roam"))
	if err := exitReply(down3); err != nil {
		t.Fatalf("exitReply(down3): %v", err)
	}
	_ = clientConn2.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	n, err = clientConn2.Read(buf)
	if err != nil || n < 4+9+16 {
		t.Fatalf("roamed clientConn2 did not receive downlink after seq=6 rebind: n=%d err=%v", n, err)
	}
	if _, err := cliSess.OpenDatagram(buf[4:n]); err != nil {
		t.Fatalf("post-roam downlink OpenDatagram failed: %v", err)
	}
}

// Wave 126A Regression Test 2 (MEDIUM):
// GuardUDPFastPath.byExitID MUST be scoped by composite (exitAddr, exitRouteID) and reject
// colliding registrations for the same exit endpoint without overwriting the victim's active route,
// while allowing the same exitRouteID on a different exit endpoint.
func TestWave126UDPByExitIDCollisionBlocked(t *testing.T) {
	guardUDP, err := StartGuardUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartGuardUDPFastPath: %v", err)
	}
	defer guardUDP.Close()

	// Spin up two distinct Exit UDP endpoints (distinct exitAddr ports).
	exitAddrA, _ := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	exitSockA, err := net.ListenUDP("udp", exitAddrA)
	if err != nil {
		t.Fatalf("ListenUDP(exitA): %v", err)
	}
	defer exitSockA.Close()

	exitAddrC, _ := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	exitSockC, err := net.ListenUDP("udp", exitAddrC)
	if err != nil {
		t.Fatalf("ListenUDP(exitC): %v", err)
	}
	defer exitSockC.Close()

	mkSessionPair := func() (*Session, *Session) {
		t.Helper()
		cConn, sConn := net.Pipe()
		eID, err := GenerateScopedIdentity("exit_node")
		if err != nil {
			t.Fatalf("GenerateScopedIdentity(exit): %v", err)
		}
		cID, err := GenerateScopedIdentity("client")
		if err != nil {
			t.Fatalf("GenerateScopedIdentity(client): %v", err)
		}
		var sSess *Session
		var sErr error
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			sSess, sErr = HandshakeResponder(sConn, eID, false)
		}()
		cSess, err := HandshakeInitiator(cConn, cID, false)
		wg.Wait()
		if err != nil || sErr != nil {
			t.Fatalf("handshake failed: cli=%v srv=%v", err, sErr)
		}
		return cSess, sSess
	}

	cliSessA, srvSessA := mkSessionPair()
	defer cliSessA.Close()
	defer srvSessA.Close()
	cliSessC, srvSessC := mkSessionPair()
	defer cliSessC.Close()
	defer srvSessC.Close()

	const sharedExitRID uint32 = 0x11223344
	rkA := make([]byte, 32)
	rkB := make([]byte, 32)
	rkC := make([]byte, 32)
	_, _ = rand.Read(rkA)
	_, _ = rand.Read(rkB)
	_, _ = rand.Read(rkC)

	// 1. Client A registers (exitA, 0x11223344) -> succeeds.
	cidA, err := guardUDP.RegisterRouteWithKey(exitSockA.LocalAddr().String(), sharedExitRID, rkA)
	if err != nil {
		t.Fatalf("Client A RegisterRouteWithKey: %v", err)
	}
	defer guardUDP.UnregisterRoute(cidA)

	// Establish Client A's clientAddr at Guard by sending an authenticated uplink packet.
	var clientAGot atomic.Int32
	clientA, err := DialClientUDPFastPathWithKey(guardUDP.Addr, cidA, rkA, cliSessA, func(ipPkt []byte) {
		clientAGot.Add(1)
	})
	if err != nil {
		t.Fatalf("DialClientUDPFastPathWithKey(A): %v", err)
	}
	defer clientA.Close()

	// Exit A receives Client A's keepalive from Guard and learns Guard's UDP address.
	rxBuf := make([]byte, 2048)
	_ = exitSockA.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	n, guardSrcA, err := exitSockA.ReadFromUDP(rxBuf)
	if err != nil || n < 4+9+16 {
		t.Fatalf("exitSockA did not receive Client A keepalive: n=%d err=%v", n, err)
	}
	if got := binary.BigEndian.Uint32(rxBuf[:4]); got != sharedExitRID {
		t.Fatalf("exitSockA routeID mismatch: got %#x want %#x", got, sharedExitRID)
	}

	// 2. Client B attempts to register colliding (exitA, 0x11223344) -> MUST be rejected!
	if cidB, err := guardUDP.RegisterRouteWithKey(exitSockA.LocalAddr().String(), sharedExitRID, rkB); err == nil {
		guardUDP.UnregisterRoute(cidB)
		t.Fatalf("expected colliding (exitA, 0x11223344) registration by Client B to fail, but got cidB=%#x", cidB)
	}
	if cidB2, err := guardUDP.RegisterRoute(exitSockA.LocalAddr().String(), sharedExitRID); err == nil {
		guardUDP.UnregisterRoute(cidB2)
		t.Fatalf("expected colliding legacy RegisterRoute(exitA, 0x11223344) to fail, but got cidB2=%#x", cidB2)
	}

	// Verify Client A's downlink remains completely intact after Client B's rejected hijack attempt.
	sendExitDownlink := func(sock *net.UDPConn, dst *net.UDPAddr, sSess *Session, exitRID uint32, msg string) {
		t.Helper()
		pkt := BuildIPv4UDPPacket(net.IPv4(1, 1, 1, 1), net.IPv4(10, 77, 0, 2), 53, 55555, []byte(msg))
		dg, err := sSess.SealDatagram(pkt)
		if err != nil {
			t.Fatalf("SealDatagram(%s): %v", msg, err)
		}
		wire := make([]byte, 4+len(dg))
		binary.BigEndian.PutUint32(wire[:4], exitRID)
		copy(wire[4:], dg)
		if _, err := sock.WriteToUDP(wire, dst); err != nil {
			t.Fatalf("WriteToUDP(%s): %v", msg, err)
		}
	}

	sendExitDownlink(exitSockA, guardSrcA, srvSessA, sharedExitRID, "client-A-downlink-1")
	deadline := time.Now().Add(500 * time.Millisecond)
	for clientAGot.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if clientAGot.Load() != 1 {
		t.Fatalf("Client A downlink broken after rejected Client B collision: got=%d", clientAGot.Load())
	}

	// 3. Client C registers the SAME exitRouteID=0x11223344 against a DIFFERENT exitAddr (exitC) -> MUST succeed!
	cidC, err := guardUDP.RegisterRouteWithKey(exitSockC.LocalAddr().String(), sharedExitRID, rkC)
	if err != nil {
		t.Fatalf("Client C RegisterRouteWithKey on distinct exitC failed: %v", err)
	}
	defer guardUDP.UnregisterRoute(cidC)
	if cidC == cidA {
		t.Fatalf("Client C collided on clientRouteID with Client A (%#x)", cidA)
	}

	var clientCGot atomic.Int32
	clientC, err := DialClientUDPFastPathWithKey(guardUDP.Addr, cidC, rkC, cliSessC, func(ipPkt []byte) {
		clientCGot.Add(1)
	})
	if err != nil {
		t.Fatalf("DialClientUDPFastPathWithKey(C): %v", err)
	}
	defer clientC.Close()

	_ = exitSockC.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	n, guardSrcC, err := exitSockC.ReadFromUDP(rxBuf)
	if err != nil || n < 4+9+16 {
		t.Fatalf("exitSockC did not receive Client C keepalive: n=%d err=%v", n, err)
	}

	// Both exits independently deliver downlink on the same exitRouteID=0x11223344 without cross-talk!
	sendExitDownlink(exitSockC, guardSrcC, srvSessC, sharedExitRID, "client-C-downlink-1")
	sendExitDownlink(exitSockA, guardSrcA, srvSessA, sharedExitRID, "client-A-downlink-2")
	deadline = time.Now().Add(500 * time.Millisecond)
	for (clientCGot.Load() < 1 || clientAGot.Load() < 2) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if clientCGot.Load() != 1 || clientAGot.Load() != 2 {
		t.Fatalf("composite byExitID isolation failed: clientA=%d (want 2), clientC=%d (want 1)", clientAGot.Load(), clientCGot.Load())
	}

	// Unregistering Client A frees (exitA, 0x11223344) without disturbing Client C's (exitC, 0x11223344).
	guardUDP.UnregisterRoute(cidA)
	sendExitDownlink(exitSockC, guardSrcC, srvSessC, sharedExitRID, "client-C-downlink-2")
	deadline = time.Now().Add(500 * time.Millisecond)
	for clientCGot.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if clientCGot.Load() != 2 {
		t.Fatalf("UnregisterRoute(A) disturbed Client C downlink: got=%d want 2", clientCGot.Load())
	}
	cidA2, err := guardUDP.RegisterRouteWithKey(exitSockA.LocalAddr().String(), sharedExitRID, rkB)
	if err != nil {
		t.Fatalf("re-registering (exitA, 0x11223344) after Client A unregister failed: %v", err)
	}
	guardUDP.UnregisterRoute(cidA2)
}
