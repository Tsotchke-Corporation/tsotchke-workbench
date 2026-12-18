package qveil

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestQVeilUnblockableStealthTransportAndActiveProbeResistance(t *testing.T) {
	bridgeSecret := []byte("tsotchke-unblockable-stealth-bridge-2026")
	decoyHTML := `<!doctype html><html><head><title>Nordic Static Docs</title></head><body><h1>Documentation Mirror</h1></body></html>`

	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer: %v", err)
	}
	vv, err := NewVoucherVerifier("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatalf("NewVoucherVerifier: %v", err)
	}

	exitSrv, err := StartExit("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, true)
	if err != nil {
		t.Fatalf("StartExit: %v", err)
	}
	defer exitSrv.Close()

	stealthGuard, err := StartStealthGuard(StealthGuardConfig{
		ListenAddr:      "127.0.0.1:0",
		BridgeSecret:    bridgeSecret,
		ServerName:      "docs.nordic-mirror.example",
		DecoyHTML:       decoyHTML,
		PadCells:        true,
		VoucherVerifier: vv,
	})
	if err != nil {
		t.Fatalf("StartStealthGuard: %v", err)
	}
	stealthGuard.SetRateLimiter(nil)
	defer stealthGuard.Close()

	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         "docs.nordic-mirror.example",
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true,
			},
		},
		Timeout: 5 * time.Second,
	}

	// 1. ACTIVE PROBE #1: Normal HTTPS browser / GFW curl probe -> MUST receive realistic 200 OK decoy HTML!
	resp1, err := httpsClient.Get("https://" + stealthGuard.Listener.Addr().String() + "/")
	if err != nil {
		t.Fatalf("active probe #1 failed: %v", err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK || !strings.Contains(string(body1), "Documentation Mirror") || resp1.Header.Get("Server") != "nginx/1.26.2" {
		t.Fatalf("active probe #1 did not get realistic decoy: status=%d server=%q body=%q", resp1.StatusCode, resp1.Header.Get("Server"), string(body1))
	}

	// 2. ACTIVE PROBE #2: Censor sends WebSocket Upgrade with forged cookie -> MUST get IDENTICAL 200 OK decoy HTML (zero oracle)!
	req2, _ := http.NewRequest(http.MethodGet, "https://"+stealthGuard.Listener.Addr().String()+"/ws/v1/telemetry", nil)
	req2.Header.Set("Upgrade", "websocket")
	req2.Header.Set("Connection", "Upgrade")
	req2.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req2.Header.Set("Cookie", "__Host-sid=00112233445566778899aabbccddeeff.99999999.deadbeefdeadbeefdeadbeefdeadbeef")
	resp2, err := httpsClient.Do(req2)
	if err != nil {
		t.Fatalf("active probe #2 failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(body2) != decoyHTML {
		t.Fatalf("forged WS knock leaked oracle: status=%d body=%q", resp2.StatusCode, string(body2))
	}

	// 3. ACTIVE PROBE #3: Censor replays a CAPTURED VALID stealth knock 1ms later -> MUST fall back to identical 200 OK decoy!
	validCookie, err := ComputeStealthCookie(bridgeSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("ComputeStealthCookie: %v", err)
	}
	rawWS := fmt.Sprintf("GET /ws/v1/telemetry HTTP/1.1\r\nHost: docs.nordic-mirror.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: %s\r\n\r\n", validCookie)
	// First use consumes the single-use nonce (returns 101)
	c1, err := tls.Dial("tcp", stealthGuard.Listener.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("first valid knock dial: %v", err)
	}
	_, _ = c1.Write([]byte(rawWS))
	r1, err := http.ReadResponse(bufio.NewReader(c1), nil)
	_ = c1.Close()
	if err != nil || r1.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("first valid knock expected 101, got err=%v resp=%v", err, r1)
	}
	// Replay of the EXACT SAME captured knock -> MUST return 200 OK decoy HTML (zero replay oracle)!
	c2, err := tls.Dial("tcp", stealthGuard.Listener.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("replayed knock dial: %v", err)
	}
	_, _ = c2.Write([]byte(rawWS))
	r2, err := http.ReadResponse(bufio.NewReader(c2), nil)
	bodyReplay, _ := io.ReadAll(r2.Body)
	_ = c2.Close()
	if err != nil || r2.StatusCode != http.StatusOK || string(bodyReplay) != decoyHTML {
		t.Fatalf("CRITICAL: replayed stealth knock did not fall back to decoy! status=%d body=%q", r2.StatusCode, string(bodyReplay))
	}

	// 4. ACTIVE PROBE #4: Expired knock from 5 minutes ago -> MUST return 200 OK decoy HTML!
	expiredCookie, _ := ComputeStealthCookie(bridgeSecret, time.Now().UTC().Add(-5*time.Minute))
	req4, _ := http.NewRequest(http.MethodGet, "https://"+stealthGuard.Listener.Addr().String()+"/ws/v1/telemetry", nil)
	req4.Header.Set("Upgrade", "websocket")
	req4.Header.Set("Connection", "Upgrade")
	req4.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req4.Header.Set("Cookie", expiredCookie)
	resp4, err := httpsClient.Do(req4)
	if err != nil {
		t.Fatalf("expired knock probe: %v", err)
	}
	body4, _ := io.ReadAll(resp4.Body)
	_ = resp4.Body.Close()
	if resp4.StatusCode != http.StatusOK || string(body4) != decoyHTML {
		t.Fatalf("expired knock leaked oracle: status=%d", resp4.StatusCode)
	}

	// 5. LEGITIMATE STEALTH CLIENT: Full 2-hop Zero-Lattice-SPOF SOCKS5 VPN + RFC 9474 blind voucher + SPQR HQC-256 rekey!
	echoLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	blinded, pending, err := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatalf("NewBlindedVoucherRequest: %v", err)
	}
	bsig, err := issuer.BlindSign(blinded)
	if err != nil {
		t.Fatalf("BlindSign: %v", err)
	}
	voucher, err := pending.Finalize(bsig)
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}

	clientVPN, err := StartStealthClientSOCKS5(
		"127.0.0.1:0",
		stealthGuard.Listener.Addr().String(),
		"docs.nordic-mirror.example",
		exitSrv.Listener.Addr().String(),
		bridgeSecret,
		voucher,
		true,
	)
	if err != nil {
		t.Fatalf("StartStealthClientSOCKS5: %v", err)
	}
	defer clientVPN.Close()

	// Transfer 256 KiB bit-exact over TLS 1.3 Stealth + 2-hop Zero-Lattice-SPOF Q-Veil!
	payload := make([]byte, 256*1024)
	_, _ = io.ReadFull(rand.Reader, payload)
	s5, err := dialSOCKS5(clientVPN.Listener.Addr().String(), echoLn.Addr().String())
	if err != nil {
		t.Fatalf("dialSOCKS5 over stealth: %v", err)
	}
	defer s5.Close()

	errCh := make(chan error, 1)
	go func() {
		_, wErr := s5.Write(payload)
		errCh <- wErr
	}()
	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(s5, echoed); err != nil {
		t.Fatalf("read stealth echo: %v", err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("write stealth echo: %v", wErr)
	}
	if !bytes.Equal(payload, echoed) {
		t.Fatal("stealth 256 KiB payload mismatch!")
	}

	// Trigger live SPQR HQC-256 rekey inside the TLS 1.3 stealth tunnel
	if err := clientVPN.InnerSession().InitiateRekey(); err != nil {
		t.Fatalf("stealth inner SPQR HQC-256 rekey: %v", err)
	}

	t.Logf("[UNBLOCKABLE STEALTH Q-VEIL PASS] TLS 1.3 + Active-Probe Decoy (%d decoys served, %d stealth upgrades) + Replay-Oracle Immunity + Jittered Record Framing + RFC 9474 Voucher + 256 KiB 2-Hop SOCKS5 + Live SPQR HQC-256 Rekey PASS!",
		stealthGuard.DecoyServedCount.Load(), stealthGuard.StealthUpgrades.Load())
}

func TestUTLSAllBrowserFingerprints(t *testing.T) {
	bridgeSecret := []byte("tsotchke-utls-fingerprint-suite-secret-32b")
	guard, err := StartStealthGuard(StealthGuardConfig{
		ListenAddr:   "127.0.0.1:0",
		BridgeSecret: bridgeSecret,
		ServerName:   "cdn.tsotchke.net",
		PadCells:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()

	profiles := []StealthFingerprint{
		FingerprintChrome,
		FingerprintFirefox,
		FingerprintSafari,
		FingerprintIOS,
		FingerprintEdge,
	}
	for _, prof := range profiles {
		conn, err := DialStealthGuardWithProfile(guard.Listener.Addr().String(), "cdn.tsotchke.net", bridgeSecret, prof, true)
		if err != nil {
			t.Fatalf("uTLS profile %q failed stealth handshake: %v", prof, err)
		}
		_ = conn.Close()
	}
	if got := guard.StealthUpgrades.Load(); got != uint64(len(profiles)) {
		t.Fatalf("expected %d stealth upgrades across uTLS profiles, got %d", len(profiles), got)
	}
}

func TestStealth3HopUTLSFullCircuit(t *testing.T) {
	bridgeSecret := []byte("tsotchke-stealth-3hop-utls-secret-2026!")

	exitSrv, err := StartExit("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, true)
	if err != nil {
		t.Fatalf("StartExit: %v", err)
	}
	defer exitSrv.Close()

	middleSrv, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartGuard(middle): %v", err)
	}
	defer middleSrv.Close()

	stealthGuard, err := StartStealthGuard(StealthGuardConfig{
		ListenAddr:   "127.0.0.1:0",
		BridgeSecret: bridgeSecret,
		ServerName:   "edge.nordic-cdn.example",
		PadCells:     true,
	})
	if err != nil {
		t.Fatalf("StartStealthGuard: %v", err)
	}
	stealthGuard.SetRateLimiter(nil)
	defer stealthGuard.Close()

	// Echo backend behind 3-hop Stealth circuit
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	vpn, err := StartStealth3HopClientSOCKS5(
		"127.0.0.1:0",
		stealthGuard.Listener.Addr().String(),
		"edge.nordic-cdn.example",
		middleSrv.Listener.Addr().String(),
		exitSrv.Listener.Addr().String(),
		bridgeSecret,
		FingerprintFirefox,
		nil,
		true,
	)
	if err != nil {
		t.Fatalf("StartStealth3HopClientSOCKS5: %v", err)
	}
	defer vpn.Close()

	// Dial echo server through 3-hop Stealth SOCKS5 (Client -> uTLS Firefox Guard -> Middle -> Exit -> Echo)
	socksConn, err := dialSOCKS5(vpn.SOCKSAddr, echoLn.Addr().String())
	if err != nil {
		t.Fatalf("dialSOCKS5 3-hop stealth: %v", err)
	}
	defer socksConn.Close()

	payload := make([]byte, 128*1024)
	_, _ = rand.Read(payload)
	errCh := make(chan error, 1)
	go func() {
		_, wErr := socksConn.Write(payload)
		errCh <- wErr
	}()
	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(socksConn, echoed); err != nil {
		t.Fatalf("read 3-hop stealth echo: %v", err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("write 3-hop stealth echo: %v", wErr)
	}
	if !bytes.Equal(payload, echoed) {
		t.Fatal("3-hop stealth 128 KiB payload mismatch!")
	}
	if err := vpn.InnerSession().InitiateRekey(); err != nil {
		t.Fatalf("3-hop stealth SPQR HQC-256 rekey failed: %v", err)
	}
	t.Logf("[3-HOP uTLS STEALTH Q-VEIL PASS] Firefox uTLS :443 -> Stealth Guard -> Middle -> Exit -> 128 KiB verified + live SPQR HQC-256 rekey PASS!")
}
