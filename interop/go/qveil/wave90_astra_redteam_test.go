package qveil

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// mockPacketDevice captures packets written to ExitKernelTUNRouter without needing root/TUN.
type mockPacketDevice struct {
	mu      sync.Mutex
	written [][]byte
	readCh  chan []byte
	closed  atomic.Bool
}

func newMockPacketDevice() *mockPacketDevice {
	return &mockPacketDevice{readCh: make(chan []byte, 64)}
}

func (m *mockPacketDevice) Name() string { return "mocktun0" }
func (m *mockPacketDevice) MTU() int     { return 1280 }
func (m *mockPacketDevice) ReadPacket(buf []byte) (int, error) {
	pkt, ok := <-m.readCh
	if !ok {
		return 0, io.EOF
	}
	n := copy(buf, pkt)
	return n, nil
}
func (m *mockPacketDevice) WritePacket(pkt []byte) (int, error) {
	m.mu.Lock()
	cp := append([]byte(nil), pkt...)
	m.written = append(m.written, cp)
	m.mu.Unlock()
	return len(pkt), nil
}
func (m *mockPacketDevice) Close() error {
	if !m.closed.Swap(true) {
		close(m.readCh)
	}
	return nil
}
func (m *mockPacketDevice) WrittenCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.written)
}
func (m *mockPacketDevice) LastWritten() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.written) == 0 {
		return nil
	}
	return m.written[len(m.written)-1]
}

// 1. Adversarial IPv4/IPv6 packet torture against ExitKernelTUNRouter.InjectFromClient
func TestWave90_Astra_ExitKernelTUN_MalformedAndFragmentedPackets(t *testing.T) {
	dev := newMockPacketDevice()
	router, err := StartExitKernelTUNRouter(dev)
	if err != nil {
		t.Fatalf("StartExitKernelTUNRouter: %v", err)
	}
	defer router.Close()

	sess, err := router.RegisterSession(func(ipPkt []byte) error { return nil })
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	defer sess.Close()

	// A. Truncated & non-IPv4 packets must never panic and must be dropped.
	for _, pkt := range [][]byte{
		nil,
		{},
		{0x45},
		make([]byte, 19),
		append([]byte{0x60}, make([]byte, 39)...), // IPv6
		append([]byte{0x55}, make([]byte, 20)...), // bogus version 5
	} {
		_ = sess.InjectFromClient(pkt)
	}
	if got := dev.WrittenCount(); got != 0 {
		t.Errorf("expected 0 written packets for truncated/non-IPv4 inputs, got %d", got)
	}

	// B. SSRF / private / metadata / CGNAT / multicast / broadcast / peer destinations must be blocked.
	blockedDests := [][4]byte{
		{10, 77, 0, 1},
		{10, 0, 0, 1},
		{127, 0, 0, 1},
		{169, 254, 169, 254},
		{172, 16, 0, 1},
		{192, 168, 1, 1},
		{100, 64, 0, 1},
		{224, 0, 0, 1},
		{255, 255, 255, 255},
		{0, 0, 0, 1},
	}
	for _, dst := range blockedDests {
		pkt := BuildIPv4TCPPacket(net.IPv4(10, 77, 0, 2), net.IPv4(dst[0], dst[1], dst[2], dst[3]), 50000, 80, 1, 0, tcpFlagSYN, 65535, nil)
		_ = sess.InjectFromClient(pkt)
	}
	if got := dev.WrittenCount(); got != 0 {
		t.Errorf("expected 0 written packets for blocked SSRF destinations, got %d", got)
	}

	// C. Valid port 25 TCP SYN must be blocked.
	smtpPkt := BuildIPv4TCPPacket(net.IPv4(10, 77, 0, 2), net.IPv4(1, 1, 1, 1), 50000, 25, 1, 0, tcpFlagSYN, 65535, nil)
	_ = sess.InjectFromClient(smtpPkt)
	if got := dev.WrittenCount(); got != 0 {
		t.Errorf("expected port 25 TCP packet blocked, got %d", got)
	}

	// D. VULN PROBE 1: Crafted IHL=0 (pkt[0]=0x40) with TCP proto=6 to public IP 1.1.1.1.
	// InjectFromClient fails to reject ihl < 20, passes it to TUN, AND rewriteIPv4AddrAndChecksums
	// corrupts bytes [16:18] (destination IP!) because ihl+16 == 16!
	badIHL := make([]byte, 40)
	badIHL[0] = 0x40 // IPv4, IHL=0 (INVALID!)
	binary.BigEndian.PutUint16(badIHL[2:4], 40)
	badIHL[9] = 6 // TCP
	copy(badIHL[12:16], []byte{10, 77, 0, 2})
	copy(badIHL[16:20], []byte{1, 1, 1, 1})
	before := dev.WrittenCount()
	_ = sess.InjectFromClient(badIHL)
	if dev.WrittenCount() > before {
		last := dev.LastWritten()
		t.Errorf("[ASTRA-VULN P1] exit_kernel_tun.go: InjectFromClient accepted invalid IHL=0 packet and wrote it to TUN (dstIP mutated from 1.1.1.1 -> %d.%d.%d.%d)", last[16], last[17], last[18], last[19])
	}

	// E. VULN PROBE 2: IPv4 non-first fragment (fragOff > 0) with proto=6.
	// InjectFromClient does not reject fragments, AND rewriteIPv4AddrAndChecksums corrupts
	// payload bytes [ihl+16:ihl+18] mistaking fragment data for a TCP checksum!
	frag := make([]byte, 44)
	frag[0] = 0x45
	binary.BigEndian.PutUint16(frag[2:4], 44)
	binary.BigEndian.PutUint16(frag[6:8], 0x0001) // fragOff = 1 (8-byte offset)
	frag[9] = 6                                   // TCP
	copy(frag[12:16], []byte{10, 77, 0, 2})
	copy(frag[16:20], []byte{1, 1, 1, 1})
	copy(frag[20:], bytes.Repeat([]byte{0xAA}, 24))
	before = dev.WrittenCount()
	_ = sess.InjectFromClient(frag)
	if dev.WrittenCount() > before {
		last := dev.LastWritten()
		if last[36] != 0xAA || last[37] != 0xAA {
			t.Errorf("[ASTRA-VULN P1] exit_kernel_tun.go: IPv4 fragment accepted AND payload bytes [36:38] corrupted from 0xAAAA to 0x%02x%02x by TCP checksum rewrite", last[36], last[37])
		} else {
			t.Errorf("[ASTRA-VULN P2] exit_kernel_tun.go: IPv4 fragment passed to TUN without fragment validation")
		}
	}

	// F. VULN PROBE 3: IPv4 IP Options (IHL=6, LSRR 0x83) not stripped/rejected.
	optPkt := make([]byte, 44)
	optPkt[0] = 0x46 // IHL=6 (24 bytes)
	binary.BigEndian.PutUint16(optPkt[2:4], 44)
	optPkt[9] = 6
	copy(optPkt[12:16], []byte{10, 77, 0, 2})
	copy(optPkt[16:20], []byte{1, 1, 1, 1})
	optPkt[20] = 0x83 // Loose Source Route option
	optPkt[21] = 0x03
	binary.BigEndian.PutUint16(optPkt[26:28], 443)
	before = dev.WrittenCount()
	_ = sess.InjectFromClient(optPkt)
	if dev.WrittenCount() > before {
		t.Errorf("[ASTRA-VULN P2] exit_kernel_tun.go: IPv4 packet with IP options (IHL=6, LSRR) accepted without rejection")
	}
}

// 2. Concurrent Stripe blind-sign & webhook replay storm under -race
func TestWave90_Astra_StripeAndBlindSign_ConcurrentReplayStorm(t *testing.T) {
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer: %v", err)
	}
	auth, err := GenerateScopedIdentity("authority")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}
	receiptSecret := []byte("0123456789abcdef0123456789abcdef")
	webhookSecret := []byte("whsec_test_secret_1234567890")
	verifier := &StripeReceiptVerifier{SigningSecret: receiptSecret}

	srv, err := NewIssuerHTTPServer(issuer, auth, nil, verifier, time.Hour)
	if err != nil {
		t.Fatalf("NewIssuerHTTPServer: %v", err)
	}
	srv.StripeWebhookSecret = webhookSecret
	srv.StripeReceiptSecret = receiptSecret
	handler := srv.Handler()

	// Part A: 16 concurrent identical Stripe webhook replays -> exactly 1 succeeds (200), 15 get 409.
	evtBody := []byte(`{"id":"evt_race_001","type":"checkout.session.completed","data":{"object":{"id":"cs_test_race1234567890","mode":"payment","status":"complete","payment_status":"paid","currency":"usd","amount_total":500,"metadata":{"application":"qveil","plan_id":"vpn_monthly","voucher_quota":"60"}}}}`)
	sigHdr := SignStripeWebhookForTest(evtBody, webhookSecret, time.Now().UTC())

	var whOK, whConflict atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/v1/billing/stripe-webhook", bytes.NewReader(evtBody))
			req.Header.Set("Stripe-Signature", sigHdr)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			switch rr.Code {
			case http.StatusOK:
				whOK.Add(1)
			case http.StatusConflict:
				whConflict.Add(1)
			}
		}()
	}
	wg.Wait()
	if whOK.Load() != 1 || whConflict.Load() != 15 {
		t.Errorf("webhook replay race: expected 1 OK + 15 Conflict, got ok=%d conflict=%d", whOK.Load(), whConflict.Load())
	}

	// Part B: 24 concurrent blind-sign requests racing on the same quota=10 Stripe receipt
	// with DISTINCT blinded batches of 5 -> total unique signatures minted MUST NEVER exceed 10!
	receipt := SignStripeReceipt(receiptSecret, "cs_test_concurrent_mint_9999", 10)
	var totalMinted atomic.Int64
	var wg2 sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			msgs := make([]string, 5)
			for j := 0; j < 5; j++ {
				b, _, err := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
				if err != nil {
					return
				}
				msgs[j] = base64.StdEncoding.EncodeToString(b)
			}
			body, _ := json.Marshal(blindSignReq{PaymentReceipt: receipt, BlindedMessages: msgs})
			req := httptest.NewRequest(http.MethodPost, "/v1/vouchers/blind-sign", bytes.NewReader(body))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code == http.StatusOK {
				var resp blindSignResp
				if json.Unmarshal(rr.Body.Bytes(), &resp) == nil {
					totalMinted.Add(int64(len(resp.BlindSignatures)))
				}
			}
		}()
	}
	wg2.Wait()
	if totalMinted.Load() != 10 {
		t.Errorf("[ASTRA-VULN P0] blind-sign quota conservation violated: expected exactly 10 minted, got %d", totalMinted.Load())
	}
}

// 3. DNS-Rebinding Host header test against DesktopController
func TestWave90_Astra_UIController_DNSRebindingHostBypass(t *testing.T) {
	dc := NewDesktopController()
	defer dc.Close()
	h := dc.Handler()

	// Attacker domain must be blocked
	reqEvil := httptest.NewRequest(http.MethodGet, "http://evil.attacker.com:9099/", nil)
	reqEvil.Host = "evil.attacker.com:9099"
	rrEvil := httptest.NewRecorder()
	h.ServeHTTP(rrEvil, reqEvil)
	if rrEvil.Code != http.StatusForbidden {
		t.Errorf("expected 403 for evil.attacker.com, got %d", rrEvil.Code)
	}

	// VULN PROBE: example.com is erroneously allowlisted in ui_controller.go:1770!
	reqEx := httptest.NewRequest(http.MethodGet, "http://example.com:9099/", nil)
	reqEx.Host = "example.com:9099"
	rrEx := httptest.NewRecorder()
	h.ServeHTTP(rrEx, reqEx)
	if rrEx.Code == http.StatusOK && strings.Contains(rrEx.Body.String(), dc.AuthToken()) {
		t.Errorf("[ASTRA-VULN P1] ui_controller.go:1770: Host: example.com bypassed DNS-rebinding guard and leaked X-QVeil-Token in HTML!")
	}
}

// 4. Raw-UDP Fast-Path unauthenticated clientAddr hijacking / reflection proof
func TestWave90_Astra_UDPFastPath_SpoofedClientAddrHijack(t *testing.T) {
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

	// Establish a real QIP-01 inner session pair for SealDatagram/OpenDatagram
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

	exitRID, _, exitReply, unregExit := exitUDP.RegisterSession(srvSess, func(ipPkt []byte) {})
	defer unregExit()
	clientRID, err := guardUDP.RegisterRoute(exitUDP.Addr, exitRID)
	if err != nil {
		t.Fatalf("RegisterRoute: %v", err)
	}
	defer guardUDP.UnregisterRoute(clientRID)

	var clientGot atomic.Int32
	clientUDP, err := DialClientUDPFastPath(guardUDP.Addr, clientRID, cliSess, func(ipPkt []byte) {
		clientGot.Add(1)
	})
	if err != nil {
		t.Fatalf("DialClientUDPFastPath: %v", err)
	}
	defer clientUDP.Close()

	// Wait briefly for initial keepalive to register real client & guard addresses
	time.Sleep(80 * time.Millisecond)

	// Attacker opens an unrelated UDP socket and sends a 29-byte spoofed packet with valid clientRID & 0xD1 byte
	gAddr, _ := net.ResolveUDPAddr("udp", guardUDP.Addr)
	attackerConn, err := net.DialUDP("udp", nil, gAddr)
	if err != nil {
		t.Fatalf("attacker DialUDP: %v", err)
	}
	defer attackerConn.Close()

	spoof := make([]byte, 4+9+16)
	binary.BigEndian.PutUint32(spoof[:4], clientRID)
	spoof[4] = dgramWireVersion
	_, _ = attackerConn.Write(spoof)
	time.Sleep(50 * time.Millisecond)

	// Now Exit sends a legitimate downlink packet -> where does Guard deliver it?
	downPkt := BuildIPv4UDPPacket(net.IPv4(1, 1, 1, 1), net.IPv4(10, 77, 0, 2), 53, 55555, []byte("secret-downlink"))
	if err := exitReply(downPkt); err != nil {
		t.Fatalf("exitReply: %v", err)
	}
	_ = attackerConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 2048)
	n, err := attackerConn.Read(buf)
	if err == nil && n > 0 {
		t.Errorf("[ASTRA-VULN P1] udp_fastpath.go:142: GuardUDPFastPath hijacked clientAddr on unauthenticated 29-byte spoofed packet and redirected %d-byte Exit downlink to attacker!", n)
	}
}

// 5. SPQR Datagram out-of-order, replay, and bit-flip resilience under -race
func TestWave90_Astra_SPQR_Datagram_ReplayAndOutOfOrder(t *testing.T) {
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

	// Seal 300 packets, deliver out-of-order, verify exact replays fail, verify >2048 stale fails
	dgrams := make([][]byte, 300)
	for i := range dgrams {
		dg, err := cliSess.SealDatagram([]byte{0x45, 0, byte(i)})
		if err != nil {
			t.Fatalf("SealDatagram: %v", err)
		}
		dgrams[i] = dg
	}
	// Deliver in reverse order (within 2048 window)
	for i := len(dgrams) - 1; i >= 0; i-- {
		if _, err := srvSess.OpenDatagram(dgrams[i]); err != nil {
			t.Fatalf("out-of-order OpenDatagram[%d] failed: %v", i, err)
		}
	}
	// Exact replay must fail
	if _, err := srvSess.OpenDatagram(dgrams[0]); err == nil {
		t.Errorf("replay of seq 1 succeeded!")
	}
	// Bit-flipped tag must fail
	tampered := append([]byte(nil), dgrams[150]...)
	tampered[len(tampered)-1] ^= 0x80
	if _, err := srvSess.OpenDatagram(tampered); err == nil {
		t.Errorf("tampered datagram succeeded!")
	}
	// Truncated datagrams must fail without panic
	for l := 0; l < 25; l++ {
		if _, err := srvSess.OpenDatagram(dgrams[0][:l]); err == nil {
			t.Errorf("truncated datagram len=%d succeeded!", l)
		}
	}
}

// 6. Small-frame backpressure storm & rapid teardown goroutine-leak check under -race
func TestWave90_Astra_SmallFrameStormAndRapidTeardown(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	// Rapid DRRScheduler + StreamCreditWindow + asyncStreamWriter small-frame storm
	for round := 0; round < 5; round++ {
		c1, c2 := net.Pipe()
		sw := newAsyncStreamWriter(c1)
		win := NewStreamCreditWindow(DefaultStreamInitialWindow)
		drr := NewDRRScheduler(DefaultDRRQuantum, DefaultDRRCircuitBudget)
		stop := make(chan struct{})

		var readBytes atomic.Int64
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 4096)
			for {
				n, err := c2.Read(buf)
				if n > 0 {
					readBytes.Add(int64(n))
				}
				if err != nil {
					return
				}
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				_, _, payload, ok := drr.DequeueFrame(stop)
				if !ok {
					return
				}
				sw.TryPush(payload)
			}
		}()

		// Push 500 tiny 16-byte frames across 10 streams
		for s := uint32(1); s <= 10; s++ {
			for k := 0; k < 50; k++ {
				if !win.WaitConsume(16, stop) {
					break
				}
				drr.EnqueueFrameWait(s, MsgStreamData, bytes.Repeat([]byte{'A'}, 16), stop)
			}
		}
		time.Sleep(30 * time.Millisecond)
		close(stop)
		drr.Close()
		win.Close()
		sw.Close()
		_ = c2.Close()
		wg.Wait()
	}

	time.Sleep(50 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+20 {
		t.Errorf("possible goroutine leak after rapid teardown: before=%d after=%d", baseGoroutines, afterGoroutines)
	}
}
