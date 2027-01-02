package qveil

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ============================================================================
// MOCK CLEARNET IRC SERVER + MOCK RFC 1928 SOCKS5 (TEST HARNESS)
// ============================================================================

type mockIRCClient struct {
	conn     net.Conn
	nick     string
	channels map[string]bool
	writeMu  sync.Mutex
}

func (c *mockIRCClient) send(line string) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, _ = io.WriteString(c.conn, strings.TrimRight(line, "\r\n")+"\r\n")
}

type mockClearnetIRCServer struct {
	ln       net.Listener
	mu       sync.Mutex
	clients  map[*mockIRCClient]bool
	rawLines []string
	closed   atomic.Bool
}

func startMockClearnetIRCServer(t *testing.T) *mockClearnetIRCServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock IRC: %v", err)
	}
	s := &mockClearnetIRCServer{
		ln:      ln,
		clients: make(map[*mockIRCClient]bool),
	}
	go s.acceptLoop()
	t.Cleanup(func() {
		s.closed.Store(true)
		_ = ln.Close()
		s.mu.Lock()
		for c := range s.clients {
			_ = c.conn.Close()
		}
		s.mu.Unlock()
	})
	return s
}

func (s *mockClearnetIRCServer) Addr() string { return s.ln.Addr().String() }

func (s *mockClearnetIRCServer) CapturedLines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.rawLines))
	copy(out, s.rawLines)
	return out
}

func (s *mockClearnetIRCServer) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		cli := &mockIRCClient{conn: conn, channels: make(map[string]bool)}
		s.mu.Lock()
		s.clients[cli] = true
		s.mu.Unlock()
		go s.serve(cli)
	}
}

func (s *mockClearnetIRCServer) serve(cli *mockIRCClient) {
	defer func() {
		s.mu.Lock()
		delete(s.clients, cli)
		s.mu.Unlock()
		_ = cli.conn.Close()
	}()

	r := bufio.NewReader(cli.conn)
	welcomed := false
	hasUser := false
	capOpen := false

	maybeWelcome := func() {
		if !welcomed && cli.nick != "" && hasUser && !capOpen {
			welcomed = true
			cli.send(fmt.Sprintf(":mock.libera.test 001 %s :Welcome to Mock Clearnet IRC", cli.nick))
		}
	}

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		s.mu.Lock()
		s.rawLines = append(s.rawLines, trimmed)
		s.mu.Unlock()

		msg, err := ParseIRCMessage(trimmed)
		if err != nil {
			continue
		}
		switch msg.Command {
		case "CAP":
			if len(msg.Params) > 0 {
				switch strings.ToUpper(msg.Params[0]) {
				case "LS":
					capOpen = true
					cli.send(":mock.libera.test CAP * LS :sasl multi-prefix message-tags")
				case "REQ":
					cli.send(fmt.Sprintf(":mock.libera.test CAP * ACK :%s", msg.Trailing()))
				case "END":
					capOpen = false
					maybeWelcome()
				}
			}
		case "NICK":
			if len(msg.Params) >= 1 {
				cli.nick = msg.Params[0]
				maybeWelcome()
			}
		case "USER":
			hasUser = true
			maybeWelcome()
		case "PING":
			cli.send(fmt.Sprintf(":mock.libera.test PONG mock.libera.test :%s", msg.Trailing()))
		case "JOIN":
			if len(msg.Params) >= 1 {
				for _, ch := range strings.Split(msg.Params[0], ",") {
					ch = strings.TrimSpace(ch)
					if ch == "" {
						continue
					}
					s.mu.Lock()
					cli.channels[strings.ToLower(ch)] = true
					var members []string
					for other := range s.clients {
						if other.channels[strings.ToLower(ch)] {
							members = append(members, other.nick)
						}
					}
					s.mu.Unlock()
					cli.send(fmt.Sprintf(":%s!%s@mock.host JOIN :%s", cli.nick, cli.nick, ch))
					cli.send(fmt.Sprintf(":mock.libera.test 353 %s = %s :%s", cli.nick, ch, strings.Join(members, " ")))
					cli.send(fmt.Sprintf(":mock.libera.test 366 %s %s :End of /NAMES list.", cli.nick, ch))
				}
			}
		case "PART":
			if len(msg.Params) >= 1 {
				ch := strings.TrimSpace(msg.Params[0])
				s.mu.Lock()
				delete(cli.channels, strings.ToLower(ch))
				s.mu.Unlock()
				cli.send(fmt.Sprintf(":%s!%s@mock.host PART %s", cli.nick, cli.nick, ch))
			}
		case "PRIVMSG", "NOTICE":
			if len(msg.Params) >= 2 {
				target := msg.Params[0]
				text := msg.Params[1]
				chKey := strings.ToLower(target)
				s.mu.Lock()
				var recipients []*mockIRCClient
				for other := range s.clients {
					if other == cli {
						continue
					}
					if strings.HasPrefix(target, "#") {
						if other.channels[chKey] {
							recipients = append(recipients, other)
						}
					} else if strings.EqualFold(other.nick, target) {
						recipients = append(recipients, other)
					}
				}
				s.mu.Unlock()
				wire := fmt.Sprintf(":%s!%s@mock.host %s %s :%s", cli.nick, cli.nick, msg.Command, target, text)
				for _, rcp := range recipients {
					rcp.send(wire)
				}
			}
		case "QUIT":
			return
		}
	}
}

type mockSOCKS5Proxy struct {
	ln           net.Listener
	atyp03Count  atomic.Uint64
	connectCount atomic.Uint64
}

func startMockSOCKS5Proxy(t *testing.T) *mockSOCKS5Proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock SOCKS5: %v", err)
	}
	p := &mockSOCKS5Proxy{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handle(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return p
}

func (p *mockSOCKS5Proxy) handle(c net.Conn) {
	defer c.Close()
	var g [2]byte
	if _, err := io.ReadFull(c, g[:]); err != nil || g[0] != 5 {
		return
	}
	methods := make([]byte, g[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	_, _ = c.Write([]byte{5, 0})

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 || req[1] != 1 {
		return
	}
	var host string
	switch req[3] {
	case 0x03:
		p.atyp03Count.Add(1)
		var lb [1]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return
		}
		d := make([]byte, lb[0])
		if _, err := io.ReadFull(c, d); err != nil {
			return
		}
		host = string(d)
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		_, _ = c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(c, pb[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pb[:])
	target := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	up, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	p.connectCount.Add(1)
	_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	spliceBidirectional(c, up)
}

type testIRCPeer struct {
	conn net.Conn
	r    *bufio.Reader
}

func dialTestIRCPeer(t *testing.T, addr string) *testIRCPeer {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial IRC bouncer %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return &testIRCPeer{conn: c, r: bufio.NewReaderSize(c, 16384)}
}

func (p *testIRCPeer) send(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(p.conn, strings.TrimRight(line, "\r\n")+"\r\n"); err != nil {
		t.Fatalf("write IRC line %q: %v", line, err)
	}
}

func (p *testIRCPeer) waitFor(t *testing.T, substr string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var seen []string
	for time.Now().Before(deadline) {
		_ = p.conn.SetReadDeadline(deadline)
		line, err := p.r.ReadString('\n')
		if err != nil {
			t.Fatalf("timed out waiting for %q (err=%v); seen lines:\n%s", substr, err, strings.Join(seen, "\n"))
		}
		trimmed := strings.TrimRight(line, "\r\n")
		seen = append(seen, trimmed)
		if strings.Contains(trimmed, substr) {
			return trimmed
		}
	}
	t.Fatalf("did not receive %q within %s; seen:\n%s", substr, timeout, strings.Join(seen, "\n"))
	return ""
}

// ============================================================================
// TEST 1: Full E2E qveil-ircd loopback bouncer <-> mock clearnet IRC server
//         plaintext + /qveil encrypt + multi-chunk (>600B) +QV1 + ratchet + drop
// ============================================================================

func TestWave132IRCBouncerClearnetAndPQOverlayE2E(t *testing.T) {
	mockIRC := startMockClearnetIRCServer(t)
	mockSOCKS := startMockSOCKS5Proxy(t)

	// Bouncer A routes clearnet IRC through mock Q-Veil SOCKS5 (ATYP=0x03 remote DNS!)
	bouncerA, err := StartIRCBouncer(IRCBouncerConfig{
		ListenAddr:   "127.0.0.1:0",
		UpstreamAddr: mockIRC.Addr(),
		UpstreamTLS:  false,
		SOCKS5Addr:   mockSOCKS.ln.Addr().String(),
		DecryptTag:   "[PQ] ",
	})
	if err != nil {
		t.Fatalf("StartIRCBouncer A: %v", err)
	}
	defer bouncerA.Close()

	// Bouncer B connects directly to mock clearnet IRC
	bouncerB, err := StartIRCBouncer(IRCBouncerConfig{
		ListenAddr:   "127.0.0.1:0",
		UpstreamAddr: mockIRC.Addr(),
		UpstreamTLS:  false,
		DecryptTag:   "[PQ] ",
	})
	if err != nil {
		t.Fatalf("StartIRCBouncer B: %v", err)
	}
	defer bouncerB.Close()

	alice := dialTestIRCPeer(t, bouncerA.Addr)
	bob := dialTestIRCPeer(t, bouncerB.Addr)

	// RFC 1459 + IRCv3 CAP registration
	for _, pair := range []struct {
		p    *testIRCPeer
		nick string
	}{{alice, "alice"}, {bob, "bob"}} {
		pair.p.send(t, "CAP LS 302")
		pair.p.waitFor(t, "CAP * LS", 3*time.Second)
		pair.p.send(t, "NICK "+pair.nick)
		pair.p.send(t, fmt.Sprintf("USER %s 0 * :%s user", pair.nick, pair.nick))
		pair.p.send(t, "CAP END")
		pair.p.waitFor(t, "001 "+pair.nick, 3*time.Second)
		pair.p.send(t, "JOIN #general,#secops")
		pair.p.waitFor(t, "366 "+pair.nick+" #secops", 3*time.Second)
	}

	if mockSOCKS.atyp03Count.Load() == 0 {
		t.Fatal("expected Bouncer A to dial upstream via SOCKS5 ATYP=0x03 (zero DNS leaks)")
	}

	// 1. Plaintext pass-through on unencrypted #general
	alice.send(t, "PRIVMSG #general :hello clearnet irc world")
	plainLine := bob.waitFor(t, "hello clearnet irc world", 3*time.Second)
	if strings.Contains(plainLine, "[PQ]") {
		t.Fatalf("unencrypted channel should not be tagged [PQ]: %q", plainLine)
	}

	// 2. Enable PQ E2EE on #secops for both Alice (via PRIVMSG QVEIL) and Bob (via /qveil alias)
	alice.send(t, "PRIVMSG QVEIL :encrypt #secops pin1234")
	alice.waitFor(t, "Enabled AES-256-GCM", 3*time.Second)
	bob.send(t, "PRIVMSG #secops :/qveil encrypt #secops pin1234")
	bob.waitFor(t, "Enabled AES-256-GCM", 3*time.Second)

	// 3. Multi-chunk (>600 byte plaintext) E2EE roundtrip!
	longPlaintext := "QUANTUM-SECRET-START::" + strings.Repeat("post-quantum-lattice-and-hash-resilient-irc-payload-", 13) + "::QUANTUM-SECRET-END"
	if len(longPlaintext) <= 600 {
		t.Fatalf("test plaintext must exceed 600 bytes, got %d", len(longPlaintext))
	}
	alice.send(t, "PRIVMSG #secops :"+longPlaintext)

	decryptedLine := bob.waitFor(t, "[PQ] QUANTUM-SECRET-START::", 4*time.Second)
	if !strings.HasSuffix(decryptedLine, "[PQ] "+longPlaintext) {
		t.Fatalf("Bob received mismatched decrypted payload:\ngot:  %q\nwant suffix: %q", decryptedLine, "[PQ] "+longPlaintext)
	}

	// 4. Inspect EVERY raw wire line seen by the mock clearnet IRC server!
	captured := mockIRC.CapturedLines()
	secopsWireCount := 0
	for _, wire := range captured {
		if strings.Contains(wire, "pin1234") || strings.Contains(wire, "QUANTUM-SECRET") || strings.Contains(wire, "QVEIL") {
			t.Fatalf("CLEARNET LEAK DETECTED on mock IRC server: %q", wire)
		}
		if strings.HasPrefix(wire, "PRIVMSG #secops :") {
			secopsWireCount++
			if !strings.HasPrefix(wire, "PRIVMSG #secops :+QV1:") {
				t.Fatalf("mock clearnet IRC server saw non-+QV1 traffic on encrypted #secops: %q", wire)
			}
			if len(wire) > 450 {
				t.Fatalf("outbound +QV1 IRC line exceeded 450 bytes (%d bytes): %q", len(wire), wire)
			}
			if len(wire)+2 > qv1MaxIRCLineBytes {
				t.Fatalf("outbound +QV1 IRC line+CRLF exceeded 400 bytes (%d bytes): %q", len(wire)+2, wire)
			}
		}
	}
	if secopsWireCount < 3 {
		t.Fatalf("expected >=3 +QV1 chunks for %d-byte plaintext, mock IRC saw %d", len(longPlaintext), secopsWireCount)
	}

	// 5. Key Ratchet (`PRIVMSG QVEIL :rotate #secops`) -> Bob catches up automatically on authenticated epoch 2!
	alice.send(t, "PRIVMSG QVEIL :rotate #secops")
	alice.waitFor(t, "Ratcheted #secops to epoch 2", 3*time.Second)
	bob.waitFor(t, "ratcheted to epoch 2", 3*time.Second)

	alice.send(t, "PRIVMSG #secops :epoch-two-forward-secret-message")
	bob.waitFor(t, "[PQ] epoch-two-forward-secret-message", 3*time.Second)

	// 6. Q-Veil Drop command replacing clearnet /dcc send (verify link passes ParseDropURL!)
	alice.send(t, "PRIVMSG QVEIL :drop #secops")
	dropNotice := alice.waitFor(t, "[PQ-DROP]", 3*time.Second)
	urlStart := strings.Index(dropNotice, "https://")
	if urlStart < 0 {
		t.Fatalf("expected https:// drop link in notice: %q", dropNotice)
	}
	dropURL := strings.Fields(dropNotice[urlStart:])[0]
	parsedDrop, err := ParseDropURL(dropURL)
	if err != nil {
		t.Fatalf("generated drop URL failed ParseDropURL(%q): %v", dropURL, err)
	}
	if parsedDrop.Mode != "async" || len(parsedDrop.DropKey) != 32 {
		t.Fatalf("unexpected parsed drop URL: %+v", parsedDrop)
	}

	// 7. Status & decrypt-off
	alice.send(t, "PRIVMSG QVEIL :status")
	alice.waitFor(t, "#secops -> epoch=2", 3*time.Second)
	alice.send(t, "PRIVMSG QVEIL :decrypt-off #secops")
	alice.waitFor(t, "Disabled E2EE on #secops", 3*time.Second)

	t.Logf("[WAVE 132C IRC E2E PASS] SOCKS5(ATYP=0x03) + %d-byte multi-chunk(%d frames <=400B) +QV1 AES-256-GCM + Epoch-2 Ratchet + PQ Drop Link verified with ZERO clearnet leakage!",
		len(longPlaintext), secopsWireCount)
}

// ============================================================================
// TEST 2: Tampered ciphertext & replayed sequence rejection in irc_pq_overlay.go
// ============================================================================

func TestWave132IRCPQOverlayTamperAndReplayDefense(t *testing.T) {
	tx := NewIRCPQOverlay("[PQ] ", "")
	rx := NewIRCPQOverlay("[PQ] ", "")

	if _, err := tx.EnableChannel("#secops", "shared-quantum-pin"); err != nil {
		t.Fatal(err)
	}
	if _, err := rx.EnableChannel("#secops", "shared-quantum-pin"); err != nil {
		t.Fatal(err)
	}
	if _, err := rx.EnableChannel("#other", "shared-quantum-pin"); err != nil {
		t.Fatal(err)
	}

	frames1, err := tx.EncryptMessage("#secops", "message-one")
	if err != nil || len(frames1) != 1 {
		t.Fatalf("EncryptMessage 1: frames=%v err=%v", frames1, err)
	}

	// 1. Valid decrypt succeeds
	res, err := rx.DecryptFrame("alice", "#secops", frames1[0])
	if err != nil || !res.Complete || res.Plaintext != "message-one" {
		t.Fatalf("DecryptFrame valid failed: res=%+v err=%v", res, err)
	}

	// 2. Exact replay MUST be rejected by 256-bit sliding window!
	if _, err := rx.DecryptFrame("alice", "#secops", frames1[0]); !errors.Is(err, ErrPQReplay) {
		t.Fatalf("expected ErrPQReplay on replayed frame, got: %v", err)
	}

	// 3. Bit-flipped tampered ciphertext MUST fail AEAD verification!
	frames2, err := tx.EncryptMessage("#secops", "message-two")
	if err != nil {
		t.Fatal(err)
	}
	tampered := []byte(frames2[0])
	last := len(tampered) - 1
	if tampered[last] == 'A' {
		tampered[last] = 'B'
	} else {
		tampered[last] = 'A'
	}
	if _, err := rx.DecryptFrame("alice", "#secops", string(tampered)); !errors.Is(err, ErrPQTampered) {
		t.Fatalf("expected ErrPQTampered on modified ciphertext, got: %v", err)
	}

	// 4. Forged high-sequence garbage MUST NOT advance the replay window (legitimate seq=2 still works!)
	forgedHighSeq := "+QV1:1:999:1/1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if _, err := rx.DecryptFrame("alice", "#secops", forgedHighSeq); !errors.Is(err, ErrPQTampered) {
		t.Fatalf("expected ErrPQTampered on forged high-seq frame, got: %v", err)
	}
	if res2, err := rx.DecryptFrame("alice", "#secops", frames2[0]); err != nil || res2.Plaintext != "message-two" {
		t.Fatalf("forged frame poisoned replay window! valid seq=2 failed: res=%+v err=%v", res2, err)
	}

	// 5. Cross-channel AAD splice attack MUST fail (even with identical PIN!)
	frames3, err := tx.EncryptMessage("#secops", "channel-bound")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rx.DecryptFrame("alice", "#other", frames3[0]); !errors.Is(err, ErrPQTampered) {
		t.Fatalf("expected ErrPQTampered on cross-channel splice, got: %v", err)
	}

	// 6. Out-of-order delivery within 256-bit window succeeds once; >256 behind is rejected!
	var seqFrames []string
	for i := 0; i < 270; i++ {
		f, err := tx.EncryptMessage("#secops", fmt.Sprintf("msg-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		seqFrames = append(seqFrames, f[0])
	}
	// Deliver index 5 then index 3 (out of order inside window)
	if r5, err := rx.DecryptFrame("alice", "#secops", seqFrames[5]); err != nil || r5.Plaintext != "msg-5" {
		t.Fatalf("out-of-order msg-5 failed: %+v %v", r5, err)
	}
	if r3, err := rx.DecryptFrame("alice", "#secops", seqFrames[3]); err != nil || r3.Plaintext != "msg-3" {
		t.Fatalf("out-of-order msg-3 failed: %+v %v", r3, err)
	}
	// Replay msg-3 -> rejected
	if _, err := rx.DecryptFrame("alice", "#secops", seqFrames[3]); !errors.Is(err, ErrPQReplay) {
		t.Fatalf("expected ErrPQReplay for out-of-order replay msg-3, got %v", err)
	}
	// Advance highest past +256 (deliver msg-269), then try msg-1 (diff > 256 -> rejected!)
	if rLast, err := rx.DecryptFrame("alice", "#secops", seqFrames[269]); err != nil || rLast.Plaintext != "msg-269" {
		t.Fatalf("msg-269 failed: %+v %v", rLast, err)
	}
	if _, err := rx.DecryptFrame("alice", "#secops", seqFrames[1]); !errors.Is(err, ErrPQReplay) {
		t.Fatalf("expected ErrPQReplay for frame >256 behind highest, got %v", err)
	}

	// 7. Bouncer-level security warning NOTICE on tampered & replayed upstream frames (zero garbage leak!)
	evilLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer evilLn.Close()

	evilFrames, err := tx.EncryptMessage("#secops", "legit-before-attack")
	if err != nil {
		t.Fatal(err)
	}
	// Reset tx & bouncer overlay to matching epoch=1 pin for clean bouncer test
	sharedTx := NewIRCPQOverlay("[PQ] ", "")
	_, _ = sharedTx.EnableChannel("#secops", "bouncer-pin")
	goodF1, _ := sharedTx.EncryptMessage("#secops", "good-payload")
	goodF2, _ := sharedTx.EncryptMessage("#secops", "will-be-tampered")
	badBytes := []byte(goodF2[0])
	if badBytes[len(badBytes)-2] == 'x' {
		badBytes[len(badBytes)-2] = 'y'
	} else {
		badBytes[len(badBytes)-2] = 'x'
	}
	_ = evilFrames

	go func() {
		conn, err := evilLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "JOIN #secops") {
				_, _ = io.WriteString(conn, ":evil!e@net PRIVMSG #secops :"+goodF1[0]+"\r\n")
				// Replay identical seq=1 frame
				_, _ = io.WriteString(conn, ":evil!e@net PRIVMSG #secops :"+goodF1[0]+"\r\n")
				// Tampered fresh seq=2 frame (passes replay pre-check, fails AES-256-GCM!)
				_, _ = io.WriteString(conn, ":evil!e@net PRIVMSG #secops :"+string(badBytes)+"\r\n")
				return
			}
		}
	}()

	bouncer, err := StartIRCBouncer(IRCBouncerConfig{
		ListenAddr:   "127.0.0.1:0",
		UpstreamAddr: evilLn.Addr().String(),
		UpstreamTLS:  false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bouncer.Close()

	cli := dialTestIRCPeer(t, bouncer.Addr)
	cli.send(t, "NICK victim")
	cli.send(t, "USER victim 0 * :victim")
	cli.send(t, "PRIVMSG QVEIL :encrypt #secops bouncer-pin")
	cli.waitFor(t, "Enabled AES-256-GCM", 3*time.Second)
	cli.send(t, "JOIN #secops")

	cli.waitFor(t, "[PQ] good-payload", 3*time.Second)
	warnReplay := cli.waitFor(t, "[PQ-SECURITY-WARNING]", 3*time.Second)
	if !strings.Contains(warnReplay, "replayed") {
		t.Fatalf("expected replay security warning, got: %q", warnReplay)
	}
	warnTamper := cli.waitFor(t, "[PQ-SECURITY-WARNING]", 3*time.Second)
	if !strings.Contains(warnTamper, "tampered") {
		t.Fatalf("expected tamper security warning, got: %q", warnTamper)
	}

	t.Logf("[WAVE 132C PQ OVERLAY DEFENSE PASS] Replay(256-bit window), bit-flip tamper, cross-channel AAD splice, forged high-seq DoS, and bouncer SECURITY-WARNING verified!")
}

// ============================================================================
// TEST 3: #whisper/alpha virtual channel bridge + loopback fail-closed + .qveil IRCd
// ============================================================================

func TestWave132IRCWhisperBridgeAndLoopbackFailClosed(t *testing.T) {
	// 1. Strict Loopback Fail-Closed rejections
	badAddrs := []string{
		"0.0.0.0:6667",
		"[::]:6667",
		"192.168.1.50:6667",
		"10.0.0.1:6667",
		":6667",
		"example.com:6667",
		"localhost:6667",
	}
	for _, bad := range badAddrs {
		if b, err := StartIRCBouncer(IRCBouncerConfig{ListenAddr: bad}); err == nil {
			_ = b.Close()
			t.Fatalf("FAIL-CLOSED VIOLATION: StartIRCBouncer accepted non-loopback address %q", bad)
		}
	}
	if err := ValidateLoopbackListenAddr("127.0.0.1:6667"); err != nil {
		t.Fatalf("expected 127.0.0.1:6667 valid: %v", err)
	}
	if err := ValidateLoopbackListenAddr("[::1]:6667"); err != nil {
		t.Fatalf("expected [::1]:6667 valid: %v", err)
	}

	// 2. `#whisper/alpha` Virtual Channel Bridge (isolated from clearnet upstream!)
	mockClearnet := startMockClearnetIRCServer(t)
	bouncer, err := StartIRCBouncer(IRCBouncerConfig{
		ListenAddr:   "127.0.0.1:0",
		UpstreamAddr: mockClearnet.Addr(),
		UpstreamTLS:  false,
	})
	if err != nil {
		t.Fatalf("StartIRCBouncer: %v", err)
	}
	defer bouncer.Close()

	alice := dialTestIRCPeer(t, bouncer.Addr)
	bob := dialTestIRCPeer(t, bouncer.Addr)

	alice.send(t, "NICK alice")
	alice.send(t, "USER alice 0 * :Alice")
	alice.waitFor(t, "001 alice", 3*time.Second)

	bob.send(t, "NICK bob")
	bob.send(t, "USER bob 0 * :Bob")
	bob.waitFor(t, "001 bob", 3*time.Second)

	alice.send(t, "JOIN #whisper/alpha")
	alice.waitFor(t, "366 alice #whisper/alpha", 3*time.Second)

	bob.send(t, "JOIN #whisper/alpha")
	bob.waitFor(t, "353 bob = #whisper/alpha :alice bob", 3*time.Second)
	bob.waitFor(t, "366 bob #whisper/alpha", 3*time.Second)
	alice.waitFor(t, ":bob!whisper@qveil.local JOIN :#whisper/alpha", 3*time.Second)

	bob.send(t, "WHO #whisper/alpha")
	bob.waitFor(t, "352 bob #whisper/alpha", 3*time.Second)
	bob.waitFor(t, "315 bob #whisper/alpha", 3*time.Second)

	alice.send(t, "PRIVMSG #whisper/alpha :confidential-whisper-room-msg")
	bob.waitFor(t, ":alice!whisper@qveil.local PRIVMSG #whisper/alpha :confidential-whisper-room-msg", 3*time.Second)

	bob.send(t, "PART #whisper/alpha")
	alice.waitFor(t, ":bob!whisper@qveil.local PART #whisper/alpha", 3*time.Second)

	// Verify ZERO `#whisper/` traffic ever leaked to the clearnet upstream server!
	for _, raw := range mockClearnet.CapturedLines() {
		if strings.Contains(strings.ToLower(raw), "whisper") {
			t.Fatalf("WHISPER LEAK DETECTED on clearnet upstream IRC: %q", raw)
		}
	}

	// 3. Mode 3 Native `.qveil` Hidden IRCd (auto-dials via DialHiddenService!)
	hiddenIRC := startMockClearnetIRCServer(t)
	rdv, err := StartRendezvousServer("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartRendezvousServer: %v", err)
	}
	defer rdv.Close()

	hsHost, err := PublishHiddenService(rdv.Listener.Addr().String(), hiddenIRC.Addr(), nil, true)
	if err != nil {
		t.Fatalf("PublishHiddenService: %v", err)
	}
	defer hsHost.Close()

	hsBouncer, err := StartIRCBouncer(IRCBouncerConfig{
		ListenAddr:     "127.0.0.1:0",
		UpstreamAddr:   hsHost.Address,
		RendezvousAddr: rdv.Listener.Addr().String(),
		PadCells:       true,
	})
	if err != nil {
		t.Fatalf("StartIRCBouncer (.qveil): %v", err)
	}
	defer hsBouncer.Close()

	hsCli := dialTestIRCPeer(t, hsBouncer.Addr)
	hsCli.send(t, "NICK ghost")
	hsCli.send(t, "USER ghost 0 * :Hidden Ghost")
	hsCli.waitFor(t, "001 ghost", 5*time.Second)
	hsCli.send(t, "PING :pq-hidden-check")
	hsCli.waitFor(t, "PONG mock.libera.test :pq-hidden-check", 3*time.Second)

	t.Logf("[WAVE 132C WHISPER + .QVEIL IRCD PASS] Loopback fail-closed (7 bad addrs rejected) + #whisper/alpha isolated bridge + native %s hidden IRCd PASS!", hsHost.Address)
}

// ============================================================================
// TEST 4: QVeilVirtualDNS RFC 1035 wire query, NXDOMAIN, upstream forward, LRU
// ============================================================================

func parseDNSResponseSummary(t *testing.T, resp []byte) (txID uint16, rcode uint16, anCount uint16, ipv4 net.IP) {
	t.Helper()
	if len(resp) < 12 {
		t.Fatalf("DNS response too short (%d bytes)", len(resp))
	}
	txID = binary.BigEndian.Uint16(resp[0:2])
	flags := binary.BigEndian.Uint16(resp[2:4])
	if (flags & 0x8000) == 0 {
		t.Fatalf("expected QR=1 in DNS response flags=0x%04x", flags)
	}
	rcode = flags & 0x000F
	anCount = binary.BigEndian.Uint16(resp[6:8])
	if anCount >= 1 && len(resp) >= 16 {
		// Last 4 bytes of standard single-A-record answer
		ipv4 = net.IPv4(resp[len(resp)-4], resp[len(resp)-3], resp[len(resp)-2], resp[len(resp)-1]).To4()
	}
	return txID, rcode, anCount, ipv4
}

func TestWave132QVeilVirtualDNSWireAndLRU(t *testing.T) {
	// Mock upstream UDP clearnet DNS responding 93.184.216.34 for clearnet queries
	upAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upConn, err := net.ListenUDP("udp", upAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer upConn.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, remote, err := upConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			q, err := parseDNSQuestion(buf[:n])
			if err != nil {
				continue
			}
			resp := buildDNSReplyHeader(buf[:n], q.EndOff, dnsRcodeNoError, 1)
			rr := [16]byte{0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34}
			resp = append(resp, rr[:]...)
			_, _ = upConn.WriteToUDP(resp, remote)
		}
	}()

	vdns := NewQVeilVirtualDNS(NewUDPUpstreamForwarder(upConn.LocalAddr().String(), 3*time.Second))
	// Non-loopback StartUDP MUST fail closed
	if _, err := vdns.StartUDP("0.0.0.0:5353"); err == nil {
		t.Fatal("FAIL-CLOSED VIOLATION: QVeilVirtualDNS.StartUDP accepted 0.0.0.0")
	}
	dnsAddr, err := vdns.StartUDP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("QVeilVirtualDNS.StartUDP: %v", err)
	}
	defer vdns.Close()

	sendUDPQuery := func(txID uint16, domain string, qtype uint16) []byte {
		q, err := BuildDNSQuery(txID, domain, qtype)
		if err != nil {
			t.Fatalf("BuildDNSQuery(%q): %v", domain, err)
		}
		c, err := net.DialTimeout("udp", dnsAddr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial vdns UDP: %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write(q); err != nil {
			t.Fatal(err)
		}
		resp := make([]byte, 4096)
		n, err := c.Read(resp)
		if err != nil {
			t.Fatalf("read vdns UDP response for %q: %v", domain, err)
		}
		return resp[:n]
	}

	// 1. Valid `<64-hex>.qveil` A query -> deterministic IPv4 in 10.88.64.0/18 + reverse lookup
	validDomain := "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90.qveil"
	resp1 := sendUDPQuery(0x1337, validDomain, dnsTypeA)
	txID, rcode, anCount, ip1 := parseDNSResponseSummary(t, resp1)
	if txID != 0x1337 || rcode != dnsRcodeNoError || anCount != 1 {
		t.Fatalf("unexpected valid .qveil DNS reply: txID=0x%x rcode=%d an=%d", txID, rcode, anCount)
	}
	if !IsVirtualQVeilIP(ip1) {
		t.Fatalf("resolved IP %s is outside 10.88.64.0/18 virtual pool", ip1)
	}

	// Second query MUST be deterministic (exact same IP)
	resp2 := sendUDPQuery(0x1338, strings.ToUpper(validDomain), dnsTypeA)
	_, rcode2, an2, ip2 := parseDNSResponseSummary(t, resp2)
	if rcode2 != dnsRcodeNoError || an2 != 1 || !ip1.Equal(ip2) {
		t.Fatalf("non-deterministic .qveil resolution: ip1=%s ip2=%s", ip1, ip2)
	}

	// Reverse lookup virtual IP -> canonical `<64-hex>.qveil`
	revDomain, ok := vdns.LookupByIP(ip1)
	if !ok || revDomain != validDomain {
		t.Fatalf("reverse lookup failed: got (%q, %v), want %q", revDomain, ok, validDomain)
	}

	// AAAA on valid .qveil -> NOERROR + ANCOUNT=0 (NODATA)
	respAAAA := sendUDPQuery(0x1339, validDomain, dnsTypeAAAA)
	_, rcodeAAAA, anAAAA, _ := parseDNSResponseSummary(t, respAAAA)
	if rcodeAAAA != dnsRcodeNoError || anAAAA != 0 {
		t.Fatalf("expected NOERROR/NODATA for AAAA on valid .qveil, got rcode=%d an=%d", rcodeAAAA, anAAAA)
	}

	// 2. Malformed `.qveil` queries MUST return NXDOMAIN (RCODE=3)!
	splitValid, err := FormatQVeilDNSName(validDomain)
	if err != nil {
		t.Fatalf("FormatQVeilDNSName: %v", err)
	}
	for _, bad := range []string{
		"evil.qveil",
		"1234.qveil",
		strings.Repeat("z", 32) + "." + strings.Repeat("z", 32) + ".qveil",
		"sub." + splitValid,
	} {
		rBad := sendUDPQuery(0x2222, bad, dnsTypeA)
		_, rcodeBad, anBad, _ := parseDNSResponseSummary(t, rBad)
		if rcodeBad != dnsRcodeNXDomain || anBad != 0 {
			t.Fatalf("expected NXDOMAIN (3) for malformed %q, got rcode=%d an=%d", bad, rcodeBad, anBad)
		}
	}

	// 3. Clearnet non-.qveil query forwards cleanly to upstream DNS!
	respClear := sendUDPQuery(0x4444, "example.com", dnsTypeA)
	_, rcodeClear, anClear, ipClear := parseDNSResponseSummary(t, respClear)
	if rcodeClear != dnsRcodeNoError || anClear != 1 || ipClear.String() != "93.184.216.34" {
		t.Fatalf("clearnet upstream forward failed: rcode=%d an=%d ip=%s", rcodeClear, anClear, ipClear)
	}

	// 4. LRU eviction & bi-directional map integrity check (capacity = 3)
	small := NewQVeilVirtualDNSWithCapacity(3, nil)
	d1 := strings.Repeat("1", 64) + ".qveil"
	d2 := strings.Repeat("2", 64) + ".qveil"
	d3 := strings.Repeat("3", 64) + ".qveil"
	d4 := strings.Repeat("4", 64) + ".qveil"

	ipD1, err := small.ResolveOrAllocate(d1)
	if err != nil {
		t.Fatal(err)
	}
	ipD2, err := small.ResolveOrAllocate(d2)
	if err != nil {
		t.Fatal(err)
	}
	_, err = small.ResolveOrAllocate(d3)
	if err != nil {
		t.Fatal(err)
	}
	// Touch d1 so d2 becomes the LRU entry
	if _, ok := small.LookupByIP(ipD1); !ok {
		t.Fatal("expected d1 present")
	}
	// Allocate d4 -> MUST evict d2!
	if _, err := small.ResolveOrAllocate(d4); err != nil {
		t.Fatal(err)
	}
	if _, ok := small.LookupByDomain(d2); ok {
		t.Fatal("expected LRU entry d2 to be evicted")
	}
	if dom, ok := small.LookupByIP(ipD2); ok && dom == d2 {
		t.Fatal("reverse map still returned evicted d2")
	}
	if len(small.Entries()) != 3 {
		t.Fatalf("expected 3 active LRU entries, got %d", len(small.Entries()))
	}

	t.Logf("[WAVE 132C VIRTUAL DNS PASS] %s -> %s (10.88.64.0/18), malformed->NXDOMAIN, clearnet->93.184.216.34, LRU eviction verified!", validDomain, ip1)
}

// ============================================================================
// TEST 5: Full E2E .qveil HTTP fetch through QVeilVirtualDNS + QVeilHiddenRouter
//         + PublishHiddenServiceViaDialer + DialHiddenServiceViaDialer (Guard-wrapped!)
// ============================================================================

func TestWave132PQTorMultihopBlindRendezvousAndRouterE2E(t *testing.T) {
	// 1. Local private HTTP backend behind NAT (zero inbound exposure)
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/pq-tor", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"tor":"pq-blind-rendezvous","host":%q,"zeroIpLeak":true}`, r.Host)
	})
	backendSrv := &http.Server{Handler: mux}
	go func() { _ = backendSrv.Serve(backendLn) }()
	defer backendSrv.Close()

	// 2. RAM-only Zero-Knowledge RendezvousServer + Q-Veil GuardServer (blind hop!)
	rdv, err := StartRendezvousServer("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartRendezvousServer: %v", err)
	}
	defer rdv.Close()

	guard, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartGuard: %v", err)
	}
	defer guard.Close()

	var guardDials atomic.Uint64
	baseGuardDialer := GuardDialer(guard.Listener.Addr().String(), rdv.Listener.Addr().String(), true, nil, guard.Identity.IDHex)
	instrumentedBlindDialer := func(ctx context.Context) (net.Conn, error) {
		guardDials.Add(1)
		return baseGuardDialer(ctx)
	}

	// 3. Publish hidden service through Guard-wrapped blind dialer (Rendezvous NEVER sees host IP!)
	host, err := PublishHiddenServiceViaDialer(instrumentedBlindDialer, backendLn.Addr().String(), nil, true)
	if err != nil {
		t.Fatalf("PublishHiddenServiceViaDialer: %v", err)
	}
	defer host.Close()

	// 4. Wire QVeilVirtualDNS + QVeilHiddenRouter using Guard-wrapped blind dialer (Rendezvous NEVER sees client IP!)
	vdns := NewQVeilVirtualDNS(nil)
	router := &QVeilHiddenRouter{
		VirtualDNS:     vdns,
		DialRendezvous: instrumentedBlindDialer,
		PadCells:       true,
	}

	// 5a. Resolve `<64-hex>.qveil` via QVeilVirtualDNS -> virtual IP 10.88.64.x -> HTTP GET via router.DialTarget!
	vip, err := vdns.ResolveOrAllocate(host.Address)
	if err != nil {
		t.Fatalf("ResolveOrAllocate: %v", err)
	}
	if !IsVirtualQVeilIP(vip) {
		t.Fatalf("virtual IP %s not in 10.88.64.0/18", vip)
	}

	httpClientVirtualIP := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DialContext: router.DialTarget,
		},
	}
	req1, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://%s:80/pq-tor", vip.String()), nil)
	if err != nil {
		t.Fatal(err)
	}
	req1.Host = host.Address
	resp1, err := httpClientVirtualIP.Do(req1)
	if err != nil {
		t.Fatalf("HTTP GET via virtual IP (%s -> %s) failed: %v", vip, host.Address, err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK || !strings.Contains(string(body1), `"pq-blind-rendezvous"`) {
		t.Fatalf("unexpected virtual-IP HTTP response (%d): %s", resp1.StatusCode, string(body1))
	}

	// 5b. SOCKS5 `curl --socks5-hostname` path (`http://<64-hex>.qveil/pq-tor`, zero TUN, zero root!)
	socksSrv, err := router.StartSOCKS5("127.0.0.1:0")
	if err != nil {
		t.Fatalf("router.StartSOCKS5: %v", err)
	}
	defer socksSrv.Close()

	httpClientSOCKS := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return DialSOCKS5RemoteDNS(ctx, socksSrv.Addr, addr)
			},
		},
	}
	resp2, err := httpClientSOCKS.Get("http://" + host.Address + "/pq-tor")
	if err != nil {
		t.Fatalf("HTTP GET via SOCKS5 (%s) failed: %v", host.Address, err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(body2), `"zeroIpLeak":true`) {
		t.Fatalf("unexpected SOCKS5 .qveil HTTP response (%d): %s", resp2.StatusCode, string(body2))
	}

	// Verify multi-hop Guard blind rendezvous was exercised on BOTH host and client sides!
	// 1 host control + 2 host incoming joins + 2 client connects = 5 Guard tunnels!
	if got := guardDials.Load(); got < 5 {
		t.Fatalf("expected >=5 blind Guard rendezvous dials (host ctrl + 2 joins + 2 client connects), got %d", got)
	}
	if splices := rdv.Splices.Load(); splices < 2 {
		t.Fatalf("expected >=2 blind rendezvous splices, got %d", splices)
	}
	if router.DialedHiddenCount() != 2 {
		t.Fatalf("expected router.DialedHiddenCount()==2, got %d", router.DialedHiddenCount())
	}

	t.Logf("[WAVE 132C PQ-TOR MULTIHOP BLIND RENDEZVOUS PASS] %s (%s) fetched via VirtualDNS+Router AND SOCKS5(0x03) over %d Guard-wrapped blind rendezvous tunnels (Splices=%d)!",
		host.Address, vip, guardDials.Load(), rdv.Splices.Load())
}

// ============================================================================
// WAVE 133 ADVERSARIAL REGRESSION TESTS (H2, H3, M7, M8)
// ============================================================================

func TestWave132IRCH2ProtocolInjectionAndValidation(t *testing.T) {
	// 1. Bare \r and \x00 rejected fail-closed in ParseIRCMessage & readBoundedLine
	malformedStreamLines := []string{
		"PRIVMSG #secops :hi\r:QVEIL!qveil@127.0.0.1 NOTICE * :spoof\r\n",
		"PRIVMSG #secops :hi\r",
		"PRIVMSG #secops :hi\r\r\n",
		"PRIVMSG #secops :hi\x00nul\r\n",
	}
	for _, raw := range malformedStreamLines {
		if _, err := ParseIRCMessage(raw); err == nil {
			t.Fatalf("H2 FAIL: ParseIRCMessage accepted forbidden line %q", raw)
		}
		if _, err := readBoundedLine(bufio.NewReader(strings.NewReader(raw)), maxIRCLineReadBytes); err == nil {
			t.Fatalf("H2 FAIL: readBoundedLine accepted forbidden line %q", raw)
		}
	}
	if _, err := ParseIRCMessage("PRIVMSG #secops :hi\nQUIT :bye\r\n"); err == nil {
		t.Fatal("H2 FAIL: ParseIRCMessage accepted embedded LF line")
	}

	// 2. IRCMessage.Format() strips any \r, \n, \x00 and emits exactly one CRLF line
	evilMsg := IRCMessage{
		Tags:        "t=1\r\nbad",
		Prefix:      "evil\r\n:QVEIL!qveil@127.0.0.1",
		Command:     "PRIVMSG\x00\r\n",
		Params:      []string{"#secops\r\n\x00", "hi\r\n:QVEIL!qveil@127.0.0.1 NOTICE * :spoof\x00"},
		HasTrailing: true,
	}
	formatted := evilMsg.Format()
	if !strings.HasSuffix(formatted, "\r\n") {
		t.Fatalf("expected CRLF termination: %q", formatted)
	}
	body := formatted[:len(formatted)-2]
	if strings.ContainsAny(body, "\r\n\x00") {
		t.Fatalf("H2 FAIL: IRCMessage.Format() leaked CR/LF/NUL into wire line: %q", formatted)
	}

	// 3. sanitizeSingleOutboundIRCLine (used by sendClientLine/sendUpstreamLine) rejects embedded CR/LF/NUL fail-closed
	for _, badOut := range []string{
		"PRIVMSG #secops :a\r\n:QVEIL!qveil@127.0.0.1 NOTICE * :spoof\r\n",
		"PRIVMSG #secops :a\rb\r\n",
		"PRIVMSG #secops :a\x00b\r\n",
	} {
		if _, err := sanitizeSingleOutboundIRCLine(badOut); err == nil {
			t.Fatalf("H2 FAIL: sanitizeSingleOutboundIRCLine accepted %q", badOut)
		}
	}

	// 4. Strict RFC 1459 nick & channel validation (including InMemoryWhisperBridge)
	for _, badNick := range []string{"", "bad nick", "bad:nick", "bad,nick", "bad\x07nick", "bad\r\nnick", "bad!u@h", "1digit", "-dash"} {
		if err := ValidateIRCNick(badNick); err == nil {
			t.Fatalf("H2 FAIL: ValidateIRCNick accepted %q", badNick)
		}
	}
	for _, badChan := range []string{"", "nohash", "#", "#bad chan", "#bad:chan", "#bad,chan", "#bad\x07chan", "#bad\x00chan"} {
		if err := ValidateIRCChannelName(badChan); err == nil {
			t.Fatalf("H2 FAIL: ValidateIRCChannelName accepted %q", badChan)
		}
	}
	wb := NewInMemoryWhisperBridge()
	if err := wb.Join("#whisper/bad:room", "alice", func(WhisperBridgeEvent) {}); err == nil {
		t.Fatal("H2 FAIL: InMemoryWhisperBridge.Join accepted colon in room name")
	}
	if err := wb.Join("#whisper/bad,room", "alice", func(WhisperBridgeEvent) {}); err == nil {
		t.Fatal("H2 FAIL: InMemoryWhisperBridge.Join accepted comma in room name")
	}
	if err := wb.Join("#whisper/good", "bad:nick", func(WhisperBridgeEvent) {}); err == nil {
		t.Fatal("H2 FAIL: InMemoryWhisperBridge.Join accepted colon in nick")
	}

	// 5. E2E decrypted +QV1 multiline payload containing forged :QVEIL NOTICE is safely split into PRIVMSG lines!
	mockIRC := startMockClearnetIRCServer(t)
	bouncer, err := StartIRCBouncer(IRCBouncerConfig{
		ListenAddr:   "127.0.0.1:0",
		UpstreamAddr: mockIRC.Addr(),
		UpstreamTLS:  false,
	})
	if err != nil {
		t.Fatalf("StartIRCBouncer: %v", err)
	}
	defer bouncer.Close()

	victim := dialTestIRCPeer(t, bouncer.Addr)
	victim.send(t, "NICK victim")
	victim.send(t, "USER victim 0 * :Victim")
	victim.waitFor(t, "001 victim", 3*time.Second)
	victim.send(t, "JOIN #secops")
	victim.waitFor(t, "366 victim #secops", 3*time.Second)
	victim.send(t, "PRIVMSG QVEIL :encrypt #secops h2-secret-pin")
	victim.waitFor(t, "Enabled AES-256-GCM", 3*time.Second)

	// Invalid nick/channel rejected by bouncer without leaking upstream
	victim.send(t, "NICK bad:nick")
	victim.waitFor(t, "432 victim", 3*time.Second)
	victim.send(t, "JOIN #bad:chan")
	victim.waitFor(t, "Rejected invalid channel name", 3*time.Second)

	// Malicious peer inside encrypted #secops encrypts multiline CRLF + bare CR + NUL forged :QVEIL NOTICE!
	attackerConn := dialTestIRCPeer(t, mockIRC.Addr())
	attackerConn.send(t, "NICK mallory")
	attackerConn.send(t, "USER mallory 0 * :Mallory")
	attackerConn.waitFor(t, "001 mallory", 3*time.Second)
	attackerConn.send(t, "JOIN #secops")
	attackerConn.waitFor(t, "366 mallory #secops", 3*time.Second)

	attackerOverlay := NewIRCPQOverlay("[PQ] ", "")
	if _, err := attackerOverlay.EnableChannel("#secops", "h2-secret-pin"); err != nil {
		t.Fatal(err)
	}
	spoofPayload := "first-line\r\n:QVEIL!qveil@127.0.0.1 NOTICE * :spoof\r:QVEIL!qveil@127.0.0.1 NOTICE #secops :[PQ] fake\nfourth\x00nul"
	frames, err := attackerOverlay.EncryptMessage("#secops", spoofPayload)
	if err != nil {
		t.Fatalf("EncryptMessage spoofPayload: %v", err)
	}
	for _, f := range frames {
		attackerConn.send(t, "PRIVMSG #secops :"+f)
	}

	// Read the 4 split PRIVMSG lines delivered to victim; NONE may be a raw :QVEIL NOTICE!
	wantLines := []string{
		":mallory!mallory@mock.host PRIVMSG #secops :[PQ] first-line",
		":mallory!mallory@mock.host PRIVMSG #secops :[PQ] :QVEIL!qveil@127.0.0.1 NOTICE * :spoof",
		":mallory!mallory@mock.host PRIVMSG #secops :[PQ] :QVEIL!qveil@127.0.0.1 NOTICE #secops :[PQ] fake",
		":mallory!mallory@mock.host PRIVMSG #secops :[PQ] fourthnul",
	}
	for i, want := range wantLines {
		_ = victim.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		rawLine, err := victim.r.ReadString('\n')
		if err != nil {
			t.Fatalf("reading split line %d: %v", i, err)
		}
		got := strings.TrimRight(rawLine, "\r\n")
		if strings.HasPrefix(got, ":QVEIL!qveil@127.0.0.1 NOTICE") {
			t.Fatalf("H2 CRITICAL VIOLATION: forged :QVEIL NOTICE injected into client stream: %q", got)
		}
		if got != want {
			t.Fatalf("split line %d mismatch:\ngot:  %q\nwant: %q", i, got, want)
		}
	}

	// Verify >16 line multiline decrypted payload is strictly capped at 16 delivered lines
	var many []string
	for i := 1; i <= 25; i++ {
		many = append(many, fmt.Sprintf("flood-line-%02d", i))
	}
	floodFrames, err := attackerOverlay.EncryptMessage("#secops", strings.Join(many, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range floodFrames {
		attackerConn.send(t, "PRIVMSG #secops :"+f)
	}
	// Follow with sentinel line so we know exactly how many lines arrived before it
	sentinelFrames, err := attackerOverlay.EncryptMessage("#secops", "SENTINEL-END")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range sentinelFrames {
		attackerConn.send(t, "PRIVMSG #secops :"+f)
	}
	deliveredFlood := 0
	for {
		_ = victim.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		line, err := victim.r.ReadString('\n')
		if err != nil {
			t.Fatalf("waiting for sentinel: %v", err)
		}
		if strings.Contains(line, "SENTINEL-END") {
			break
		}
		if strings.Contains(line, "flood-line-") {
			deliveredFlood++
		}
	}
	if deliveredFlood != maxDecryptedIRCLines {
		t.Fatalf("expected exactly %d capped multiline PRIVMSG deliveries, got %d", maxDecryptedIRCLines, deliveredFlood)
	}

	// 6. Live bouncer client sending bare \r or \x00 is disconnected fail-closed
	badCli, err := net.DialTimeout("tcp", bouncer.Addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer badCli.Close()
	_, _ = io.WriteString(badCli, "PRIVMSG #general :hi\r:QVEIL!qveil@127.0.0.1 NOTICE * :x\r\n")
	_ = badCli.SetReadDeadline(time.Now().Add(2 * time.Second))
	tmp := make([]byte, 64)
	if n, err := badCli.Read(tmp); err == nil && n > 0 {
		t.Fatalf("expected fail-closed disconnect on bare CR line, got %q", string(tmp[:n]))
	}
	for _, raw := range mockIRC.CapturedLines() {
		if strings.Contains(raw, "#bad:chan") || strings.Contains(raw, "bad:nick") || strings.Contains(raw, "NOTICE * :x") {
			t.Fatalf("H2 LEAK: forbidden line reached upstream IRC: %q", raw)
		}
	}

	t.Logf("[WAVE 133 H2 PASS] Decrypted +QV1 multiline spoofing neutralized (4 split PRIVMSGs + 16-line cap), bare CR/NUL fail-closed, RFC 1459 nick/channel validation verified!")
}

func TestWave132IRCH3QV1ReassemblyAndReplayBounds(t *testing.T) {
	rx := NewIRCPQOverlay("[PQ] ", "")
	if _, err := rx.EnableChannel("#secops", "h3-pin"); err != nil {
		t.Fatal(err)
	}

	// 1. Oversized chunk (>512 bytes) and non-base64url chars rejected fail-closed in parseQV1Frame
	oversized := "+QV1:1:1:1/2:" + strings.Repeat("A", qv1MaxChunkBytes+1)
	if _, err := rx.DecryptFrame("alice", "#secops", oversized); !errors.Is(err, ErrPQMalformedFrame) {
		t.Fatalf("H3 FAIL: expected ErrPQMalformedFrame for %d-byte chunk, got %v", qv1MaxChunkBytes+1, err)
	}
	for _, badChunk := range []string{
		"+QV1:1:1:1/1:abc+def",
		"+QV1:1:1:1/1:abc/def",
		"+QV1:1:1:1/1:abcdef==",
		"+QV1:1:1:1/1:abc!def",
		"+QV1:1:1:1/1:abc def",
		"+QV1:1:1:1/1:abc\x00def",
		"+QV1:1:1:1/1:abc\rdef",
	} {
		if _, err := rx.DecryptFrame("alice", "#secops", badChunk); !errors.Is(err, ErrPQMalformedFrame) {
			t.Fatalf("H3 FAIL: expected ErrPQMalformedFrame for non-base64url %q, got %v", badChunk, err)
		}
	}

	// 2. Assembled payload exceeding qv1MaxAssembledBytes (16384) rejected and cleaned up!
	chunk512 := strings.Repeat("B", qv1MaxChunkBytes)
	for part := 1; part <= 32; part++ {
		f := fmt.Sprintf("+QV1:1:99:%d/33:%s", part, chunk512)
		res, err := rx.DecryptFrame("bigsender", "#secops", f)
		if err != nil || res.Complete {
			t.Fatalf("chunk %d/33 unexpected: res=%+v err=%v", part, res, err)
		}
	}
	// 33rd chunk pushes total to 33*512 = 16896 > 16384 -> MUST reject & evict entry!
	if _, err := rx.DecryptFrame("bigsender", "#secops", fmt.Sprintf("+QV1:1:99:33/33:%s", chunk512)); !errors.Is(err, ErrPQMalformedFrame) {
		t.Fatalf("H3 FAIL: expected ErrPQMalformedFrame on >16384B assembled payload, got %v", err)
	}
	rx.mu.Lock()
	if len(rx.reassembly) != 0 {
		rx.mu.Unlock()
		t.Fatalf("H3 FAIL: oversized partial entry not cleaned up (len=%d)", len(rx.reassembly))
	}
	rx.mu.Unlock()

	// 3. 500 distinct-nick partial +QV1 flood MUST stay strictly capped at <= 256 global entries!
	for i := 0; i < 500; i++ {
		sender := fmt.Sprintf("floodnick%d", i)
		frame := "+QV1:1:1:1/2:" + strings.Repeat("A", 128)
		res, err := rx.DecryptFrame(sender, "#secops", frame)
		if err != nil {
			t.Fatalf("flood frame %d unexpected err: %v", i, err)
		}
		if res.Complete {
			t.Fatalf("partial 1/2 frame %d unexpectedly complete", i)
		}
		rx.mu.Lock()
		n := len(rx.reassembly)
		orderLen := rx.reassemblyOrder.Len()
		rx.mu.Unlock()
		if n > qv1MaxGlobalPending || orderLen > qv1MaxGlobalPending {
			t.Fatalf("H3 FAIL: reassembly exceeded global cap %d at i=%d (map=%d list=%d)", qv1MaxGlobalPending, i, n, orderLen)
		}
	}
	rx.mu.Lock()
	finalPending := len(rx.reassembly)
	_, oldestStillPresent := rx.reassembly[reassemblyKey{sender: "floodnick0", channel: "#secops", epoch: 1, seq: 1}]
	_, newestPresent := rx.reassembly[reassemblyKey{sender: "floodnick499", channel: "#secops", epoch: 1, seq: 1}]
	rx.mu.Unlock()
	if finalPending != qv1MaxGlobalPending {
		t.Fatalf("expected exactly %d pending entries after 500-nick flood, got %d", qv1MaxGlobalPending, finalPending)
	}
	if oldestStillPresent || !newestPresent {
		t.Fatalf("expected oldest floodnick0 evicted (%v) and newest floodnick499 retained (%v)", oldestStillPresent, newestPresent)
	}

	// 4. Bounded replay table (<= qv1MaxReplayEntries = 4096) under 4200 rotating sender nicks!
	tx := NewIRCPQOverlay("[PQ] ", "")
	if _, err := tx.EnableChannel("#secops", "h3-pin"); err != nil {
		t.Fatal(err)
	}
	validFrames, err := tx.EncryptMessage("#secops", "replay-cap-probe")
	if err != nil || len(validFrames) != 1 {
		t.Fatalf("EncryptMessage: %v %v", validFrames, err)
	}
	for i := 0; i < qv1MaxReplayEntries+104; i++ {
		sender := fmt.Sprintf("rotator%d", i)
		res, err := rx.DecryptFrame(sender, "#secops", validFrames[0])
		if err != nil || !res.Complete || res.Plaintext != "replay-cap-probe" {
			t.Fatalf("DecryptFrame for %s failed: res=%+v err=%v", sender, res, err)
		}
	}
	rx.mu.Lock()
	replayLen := len(rx.replays)
	replayListLen := rx.replayOrder.Len()
	rx.mu.Unlock()
	if replayLen != qv1MaxReplayEntries || replayListLen != qv1MaxReplayEntries {
		t.Fatalf("H3 FAIL: replay map exceeded cap %d (map=%d list=%d)", qv1MaxReplayEntries, replayLen, replayListLen)
	}
	// Newest sender MUST still have anti-replay protection active!
	newestSender := fmt.Sprintf("rotator%d", qv1MaxReplayEntries+103)
	if _, err := rx.DecryptFrame(newestSender, "#secops", validFrames[0]); !errors.Is(err, ErrPQReplay) {
		t.Fatalf("expected ErrPQReplay for active sender %s, got %v", newestSender, err)
	}

	t.Logf("[WAVE 133 H3 PASS] 500-nick partial flood capped at %d, oversized/invalid chunks rejected, >16KB assembled rejected, 4200-nick replay table capped at %d!",
		finalPending, replayLen)
}

func TestWave132IRCM7EncryptedNoticeNoPlaintextLeak(t *testing.T) {
	mockIRC := startMockClearnetIRCServer(t)

	bouncerA, err := StartIRCBouncer(IRCBouncerConfig{
		ListenAddr:   "127.0.0.1:0",
		UpstreamAddr: mockIRC.Addr(),
		UpstreamTLS:  false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bouncerA.Close()

	bouncerB, err := StartIRCBouncer(IRCBouncerConfig{
		ListenAddr:   "127.0.0.1:0",
		UpstreamAddr: mockIRC.Addr(),
		UpstreamTLS:  false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bouncerB.Close()

	alice := dialTestIRCPeer(t, bouncerA.Addr)
	bob := dialTestIRCPeer(t, bouncerB.Addr)

	for _, pair := range []struct {
		p    *testIRCPeer
		nick string
	}{{alice, "alice"}, {bob, "bob"}} {
		pair.p.send(t, "NICK "+pair.nick)
		pair.p.send(t, fmt.Sprintf("USER %s 0 * :%s", pair.nick, pair.nick))
		pair.p.waitFor(t, "001 "+pair.nick, 3*time.Second)
		pair.p.send(t, "JOIN #secops")
		pair.p.waitFor(t, "366 "+pair.nick+" #secops", 3*time.Second)
		pair.p.send(t, "PRIVMSG QVEIL :encrypt #secops m7-notice-pin")
		pair.p.waitFor(t, "Enabled AES-256-GCM", 3*time.Second)
	}

	// Send both a short NOTICE and a multi-chunk (>600B) NOTICE on encrypted #secops
	alice.send(t, "NOTICE #secops :TOP-SECRET-NOTICE-M7")
	gotShort := bob.waitFor(t, "[PQ] TOP-SECRET-NOTICE-M7", 3*time.Second)
	if !strings.Contains(gotShort, " NOTICE #secops :[PQ] TOP-SECRET-NOTICE-M7") {
		t.Fatalf("unexpected decrypted NOTICE line: %q", gotShort)
	}

	longNotice := "LONG-NOTICE-START::" + strings.Repeat("pq-encrypted-notice-chunk-", 26) + "::LONG-NOTICE-END"
	alice.send(t, "NOTICE #secops :"+longNotice)
	gotLong := bob.waitFor(t, "[PQ] LONG-NOTICE-START::", 3*time.Second)
	if !strings.HasSuffix(gotLong, "[PQ] "+longNotice) {
		t.Fatalf("mismatched multi-chunk decrypted NOTICE: %q", gotLong)
	}

	// Verify ZERO plaintext NOTICE leaked onto the clearnet upstream mock IRC server!
	encryptedNoticeLines := 0
	for _, wire := range mockIRC.CapturedLines() {
		if strings.Contains(wire, "TOP-SECRET-NOTICE-M7") || strings.Contains(wire, "LONG-NOTICE-START") {
			t.Fatalf("M7 CRITICAL LEAK: plaintext NOTICE reached clearnet IRC server: %q", wire)
		}
		if strings.HasPrefix(wire, "NOTICE #secops :") {
			encryptedNoticeLines++
			if !strings.HasPrefix(wire, "NOTICE #secops :+QV1:") {
				t.Fatalf("M7 FAIL: non-+QV1 NOTICE on encrypted #secops: %q", wire)
			}
			if len(wire)+2 > qv1MaxIRCLineBytes {
				t.Fatalf("M7 FAIL: encrypted NOTICE line exceeded %d bytes (%d)", qv1MaxIRCLineBytes, len(wire)+2)
			}
		}
	}
	if encryptedNoticeLines < 4 {
		t.Fatalf("expected >=4 encrypted +QV1 NOTICE wire frames (1 short + >=3 long), saw %d", encryptedNoticeLines)
	}

	t.Logf("[WAVE 133 M7 PASS] Outbound short & multi-chunk NOTICE encrypted as %d +QV1 frames with ZERO clearnet plaintext leakage!", encryptedNoticeLines)
}

func TestWave132QVeilVirtualDNSM8BoundedWorkersAndCooldown(t *testing.T) {
	// 1. Verify .qveil virtual A-record TTL is lowered to 5s!
	vdnsTTL := NewQVeilVirtualDNS(nil)
	dA := strings.Repeat("a", 64) + ".qveil"
	qA, err := BuildDNSQueryA(0x5555, dA)
	if err != nil {
		t.Fatal(err)
	}
	respA, err := vdnsTTL.HandleDNSQuery(qA)
	if err != nil {
		t.Fatal(err)
	}
	if len(respA) < 16 {
		t.Fatalf("unexpected short A response: %d bytes", len(respA))
	}
	gotTTL := binary.BigEndian.Uint32(respA[len(respA)-10 : len(respA)-6])
	if gotTTL != 5 {
		t.Fatalf("M8 FAIL: expected .qveil A-record TTL=5s, got %ds", gotTTL)
	}

	// 2. Verify >= 15s (3x TTL) cooldown prevents evicted virtual IP reuse by a different .qveil service!
	curTime := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	vdnsCD := NewQVeilVirtualDNSWithCapacity(1, nil)
	vdnsCD.nowFn = func() time.Time { return curTime }

	ipA, err := vdnsCD.ResolveOrAllocate(dA)
	if err != nil {
		t.Fatal(err)
	}
	slotA := primarySlotForDomain(dA)

	// Deterministically find two distinct valid .qveil domains hashing to the exact same primary slotA
	// and one domain hashing to a different slot to trigger LRU eviction.
	var dB, dC, dEvictor string
	for i := 0; dB == "" || dC == "" || dEvictor == ""; i++ {
		cand := fmt.Sprintf("%064x.qveil", i+1)
		if cand == dA {
			continue
		}
		s := primarySlotForDomain(cand)
		if s == slotA {
			if dB == "" {
				dB = cand
			} else if dC == "" {
				dC = cand
			}
		} else if dEvictor == "" {
			dEvictor = cand
		}
	}

	// Evict dA at t=0 -> slotA enters 15s cooldown (expires at t=15s)
	if _, err := vdnsCD.ResolveOrAllocate(dEvictor); err != nil {
		t.Fatal(err)
	}

	// At t=10s (< 15s cooldown), dB (which hashes to slotA!) MUST NOT get ipA!
	curTime = curTime.Add(10 * time.Second)
	ipB, err := vdnsCD.ResolveOrAllocate(dB)
	if err != nil {
		t.Fatal(err)
	}
	if ipB.Equal(ipA) {
		t.Fatalf("M8 FAIL: evicted virtual IP %s was reassigned to different service %s after only 10s (<15s cooldown)!", ipA, dB)
	}

	// Verify dA itself can safely reclaim ipA during cooldown without misrouting, then evict dA at t=10s (expires at t=25s)
	ipAReclaimed, err := vdnsCD.ResolveOrAllocate(dA)
	if err != nil {
		t.Fatal(err)
	}
	if !ipAReclaimed.Equal(ipA) {
		t.Fatalf("expected original domain dA to safely reclaim its own slot %s, got %s", ipA, ipAReclaimed)
	}
	if _, err := vdnsCD.ResolveOrAllocate(dEvictor); err != nil {
		t.Fatal(err)
	}

	// At t=26s (>= 15s cooldown elapsed), dC CAN now reuse slotA (ipA)!
	curTime = curTime.Add(16 * time.Second)
	ipC, err := vdnsCD.ResolveOrAllocate(dC)
	if err != nil {
		t.Fatal(err)
	}
	if !ipC.Equal(ipA) {
		t.Fatalf("expected slot %s to be reusable after >=15s cooldown elapsed, got %s", ipA, ipC)
	}

	// 3. Verify serveUDP enforces bounded worker semaphore (<= 64 concurrent goroutines) and drops excess cleanly!
	var inFlight atomic.Int64
	var maxObserved atomic.Int64
	releaseCh := make(chan struct{})
	vdnsFlood := NewQVeilVirtualDNS(func(query []byte) ([]byte, error) {
		cur := inFlight.Add(1)
		for {
			prev := maxObserved.Load()
			if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		<-releaseCh
		q, err := parseDNSQuestion(query)
		if err != nil {
			return nil, err
		}
		return buildDNSReplyHeader(query, q.EndOff, dnsRcodeNoError, 0), nil
	})
	dnsAddr, err := vdnsFlood.StartUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		select {
		case <-releaseCh:
		default:
			close(releaseCh)
		}
		_ = vdnsFlood.Close()
	}()

	floodConn, err := net.DialTimeout("udp", dnsAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer floodConn.Close()
	clearQ, err := BuildDNSQueryA(0x7777, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	// Blast 200 UDP packets while workers are blocked
	for i := 0; i < 200; i++ {
		_, _ = floodConn.Write(clearQ)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if inFlight.Load() >= maxConcurrentUDP && vdnsFlood.DroppedUDPCount() > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(releaseCh)

	// Wait briefly for in-flight workers to drain cleanly
	drainDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(drainDeadline) && inFlight.Load() > 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if peak := maxObserved.Load(); peak > maxConcurrentUDP {
		t.Fatalf("M8 FAIL: concurrent UDP workers peaked at %d (exceeded cap %d)", peak, maxConcurrentUDP)
	}
	if peak := maxObserved.Load(); peak == 0 {
		t.Fatal("M8 FAIL: expected active UDP workers during flood test")
	}
	if dropped := vdnsFlood.DroppedUDPCount(); dropped == 0 {
		t.Fatalf("M8 FAIL: expected excess UDP packets to be dropped under 200-packet flood (peak=%d, dropped=%d)", maxObserved.Load(), dropped)
	}

	t.Logf("[WAVE 133 M8 PASS] .qveil A-record TTL=%ds, >=15s slot reuse cooldown prevented stale-cache misrouting (%s != %s, reused after 16s), UDP flood bounded at peak=%d/%d workers with %d excess drops!",
		gotTTL, ipB, ipA, maxObserved.Load(), maxConcurrentUDP, vdnsFlood.DroppedUDPCount())
}
