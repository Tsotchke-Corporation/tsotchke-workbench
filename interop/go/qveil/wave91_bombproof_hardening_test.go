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
