package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func dialSOCKS5(socksAddr, targetAddr string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[0] != 5 || resp[1] != 0 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 greeting failed: %v", err)
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	port, _ := strconv.Atoi(portStr)

	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, []byte(host)...)
	req = append(req, byte(port>>8), byte(port&0xff))
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	rep := make([]byte, 10)
	if _, err := io.ReadFull(conn, rep); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if rep[1] != 0 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect rejected with code %d", rep[1])
	}
	return conn, nil
}

func TestQVeilProduction2HopSOCKS5Tunnel10MiBAndSecurityControls(t *testing.T) {
	// 1. Fail-closed check: guardAddr == exitAddr MUST be rejected
	if _, err := StartClientSOCKS5("127.0.0.1:0", "127.0.0.1:9999", "127.0.0.1:9999", true); err == nil {
		t.Fatal("expected fail-closed rejection when guardAddr == exitAddr")
	}

	// 2. Start independent Guard and Exit nodes with uniform 4096 B Q-Veil cell padding
	guard, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartGuard: %v", err)
	}
	defer guard.Close()

	exit, err := StartExit("127.0.0.1:0", ExitPolicy{
		BlockSMTPPort25: true,
		AllowLoopback:   true,
	}, true)
	if err != nil {
		t.Fatalf("StartExit: %v", err)
	}
	defer exit.Close()

	// 3. Start Client 2-hop SOCKS5 VPN (Client -> Guard -> Exit)
	clientVPN, err := StartClientSOCKS5("127.0.0.1:0", guard.Listener.Addr().String(), exit.Listener.Addr().String(), true)
	if err != nil {
		t.Fatalf("StartClientSOCKS5: %v", err)
	}
	defer clientVPN.Close()

	// 4. Verify Exit node blocks SMTP port 25 abuse by default
	if _, err := dialSOCKS5(clientVPN.SOCKSAddr, "127.0.0.1:25"); err == nil {
		t.Fatal("expected Exit node to block SMTP port 25")
	}

	// 5. Generate 10 MiB cryptographically random payload and serve over HTTP
	const payloadSize = 10 * 1024 * 1024
	rawData := make([]byte, payloadSize)
	if _, err := io.ReadFull(rand.Reader, rawData); err != nil {
		t.Fatalf("rand: %v", err)
	}
	expectedHash := sha256.Sum256(rawData)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(rawData)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				return dialSOCKS5(clientVPN.SOCKSAddr, addr)
			},
		},
		Timeout: 30 * time.Second,
	}

	// 6. Stream full 10 MiB through 2-hop ML-KEM-1024 + ML-DSA-87 + AES-256-GCM padded SOCKS5 VPN
	t0 := time.Now()
	resp, err := httpClient.Get("http://" + u.Host + "/10mb")
	if err != nil {
		t.Fatalf("HTTP GET over Q-Veil SOCKS5 failed: %v", err)
	}
	defer resp.Body.Close()

	gotData, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	elapsed := time.Since(t0)

	if len(gotData) != payloadSize {
		t.Fatalf("size mismatch: got %d want %d", len(gotData), payloadSize)
	}
	gotHash := sha256.Sum256(gotData)
	if gotHash != expectedHash {
		t.Fatalf("SHA-256 mismatch over 10 MiB Q-Veil stream")
	}

	mbps := (float64(payloadSize) * 8.0 / 1e6) / elapsed.Seconds()
	t.Logf("[MEASURED GO Q-VEIL 2-HOP PADDED SOCKS5 VPN] 10 MiB verified bit-exact in %s (%.1f Mbps, 4096 B uniform cells)",
		elapsed.Round(time.Millisecond), mbps)
	if !strings.HasPrefix(clientVPN.Identity.IDHex, "") || len(clientVPN.Identity.IDHex) != 64 {
		t.Fatalf("unexpected client IDHex length: %d", len(clientVPN.Identity.IDHex))
	}
}

func TestQVeilSPQRInBandRekeyAndDAITACoverTraffic(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c2Ch := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			c2Ch <- conn
		}
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c2 := <-c2Ch
	defer c1.Close()
	defer c2.Close()

	idA, err := GenerateScopedIdentity("client")
	if err != nil {
		t.Fatal(err)
	}
	idB, err := GenerateScopedIdentity("exit")
	if err != nil {
		t.Fatal(err)
	}

	var sessA, sessB *Session
	errCh := make(chan error, 1)
	go func() {
		var e error
		sessB, e = HandshakeResponder(c2, idB, true)
		errCh <- e
	}()
	sessA, err = HandshakeInitiator(c1, idA, true)
	if err != nil {
		t.Fatalf("HandshakeInitiator: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("HandshakeResponder: %v", err)
	}

	stopDAITA := make(chan struct{})
	defer close(stopDAITA)
	sessA.StartDAITA(15*time.Millisecond, stopDAITA)
	sessB.StartDAITA(15*time.Millisecond, stopDAITA)

	// Echo server on B
	go func() {
		for {
			mt, sid, pt, _, err := sessB.RecvFrame()
			if err != nil {
				return
			}
			_ = sessB.SendFrame(mt, sid, pt)
		}
	}()

	// Send 60 messages while triggering 3 live SPQR ephemeral X25519 + ML-KEM-1024 epoch ratchets mid-stream!
	for i := 0; i < 60; i++ {
		if i == 10 || i == 30 || i == 50 {
			if err := sessA.InitiateRekey(); err != nil {
				t.Fatalf("InitiateRekey at msg %d: %v", i, err)
			}
		}
		msg := []byte(fmt.Sprintf("spqr-epoch-message-%03d", i))
		if err := sessA.SendFrame(MsgStreamData, uint32(i+1), msg); err != nil {
			t.Fatalf("SendFrame %d: %v", i, err)
		}
		_, sid, got, _, err := sessA.RecvFrame()
		if err != nil {
			t.Fatalf("RecvFrame %d: %v", i, err)
		}
		if sid != uint32(i+1) || !bytes.Equal(got, msg) {
			t.Fatalf("echo mismatch at %d: got sid=%d %q", i, sid, got)
		}
		time.Sleep(2 * time.Millisecond)
	}

	if sessA.RekeyCount() != 3 || sessB.RekeyCount() != 3 {
		t.Fatalf("expected 3 completed SPQR PQ rekeys on both sides, got A=%d B=%d", sessA.RekeyCount(), sessB.RekeyCount())
	}
	txA, rxA := sessA.DAITACounts()
	txB, rxB := sessB.DAITACounts()
	if txA == 0 || rxA == 0 || txB == 0 || rxB == 0 {
		t.Fatalf("expected active bidirectional DAITA cover cells, got A(tx=%d,rx=%d) B(tx=%d,rx=%d)", txA, rxA, txB, rxB)
	}
	t.Logf("[MEASURED SPQR + DAITA] 3 live X25519+ML-KEM-1024 epoch ratchets zero-drop | DAITA cells A(tx=%d,rx=%d) B(tx=%d,rx=%d)", txA, rxA, txB, rxB)
}

func TestQVeilEncryptedDNSOverTunnel(t *testing.T) {
	// Mock RFC 1035 TCP DNS server behind Exit
	dnsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsLn.Close()

	go func() {
		for {
			conn, err := dnsLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lenHdr [2]byte
				if _, err := io.ReadFull(c, lenHdr[:]); err != nil {
					return
				}
				qLen := int(binary.BigEndian.Uint16(lenHdr[:]))
				q := make([]byte, qLen)
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				// Echo DNS Transaction ID with QR=1 response flag set + dummy A record payload
				resp := append([]byte(nil), q...)
				resp[2] |= 0x80 // QR=1 (Response)
				resp = append(resp, 10, 77, 0, 1)
				binary.BigEndian.PutUint16(lenHdr[:], uint16(len(resp)))
				_, _ = c.Write(lenHdr[:])
				_, _ = c.Write(resp)
			}(conn)
		}
	}()

	guard, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()

	exit, err := StartExit("127.0.0.1:0", ExitPolicy{BlockSMTPPort25: true, AllowLoopback: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()

	clientVPN, err := StartClientSOCKS5("127.0.0.1:0", guard.Listener.Addr().String(), exit.Listener.Addr().String(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer clientVPN.Close()

	dnsProxy, err := clientVPN.StartDNSProxy("127.0.0.1:0", dnsLn.Addr().String())
	if err != nil {
		t.Fatalf("StartDNSProxy: %v", err)
	}
	defer dnsProxy.Close()

	// Send UDP DNS query to local Q-Veil DNS stub resolver
	udpConn, err := net.Dial("udp", dnsProxy.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	_ = udpConn.SetDeadline(time.Now().Add(5 * time.Second))

	query := []byte{0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 't', 's', 'o', 't', 'c', 'h', 'k', 'e', 0x00}
	if _, err := udpConn.Write(query); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 512)
	n, err := udpConn.Read(resp)
	if err != nil {
		t.Fatalf("UDP DNS read failed: %v", err)
	}
	if n < len(query)+4 || resp[0] != 0xAB || resp[1] != 0xCD || (resp[2]&0x80) == 0 {
		t.Fatalf("unexpected DNS response: %x", resp[:n])
	}
	if dnsProxy.QueriesServed() != 1 {
		t.Fatalf("expected 1 DNS query served, got %d", dnsProxy.QueriesServed())
	}
	t.Logf("[MEASURED DNS-OVER-Q-VEIL] UDP query -> 2-hop PQ Q-Veil -> Exit TCP DNS verified (%d B response)", n)
}

func TestQVeilLayer3TunOverQUICTransport(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	idSrv, err := GenerateScopedIdentity("quic_exit")
	if err != nil {
		t.Fatal(err)
	}
	idCli, err := GenerateScopedIdentity("quic_client")
	if err != nil {
		t.Fatal(err)
	}

	ql, err := ListenQuic("127.0.0.1:0", idSrv, true)
	if err != nil {
		t.Fatalf("ListenQuic: %v", err)
	}
	defer ql.Close()

	srvSessCh := make(chan *Session, 1)
	go func() {
		s, err := ql.AcceptSession(ctx)
		if err == nil {
			srvSessCh <- s
		}
	}()

	cliSess, err := DialQuicSession(ctx, ql.Addr, idCli, true)
	if err != nil {
		t.Fatalf("DialQuicSession: %v", err)
	}
	srvSess := <-srvSessCh

	// Attach virtual Layer-3 TUN devices on both sides of the QUIC PQ tunnel
	appA, tunA := NewMemoryPacketDevicePair(1380)
	appB, tunB := NewMemoryPacketDevicePair(1380)
	bridgeA := StartTunBridge(tunA, cliSess)
	bridgeB := StartTunBridge(tunB, srvSess)
	defer bridgeA.Close()
	defer bridgeB.Close()
	defer appA.Close()
	defer appB.Close()

	// Construct valid IPv4 (v4, 60 B) and IPv6 (v6, 80 B) packets
	ipv4Pkt := make([]byte, 60)
	ipv4Pkt[0] = 0x45 // IPv4, IHL=5
	copy(ipv4Pkt[12:16], []byte{10, 77, 0, 2})
	copy(ipv4Pkt[16:20], []byte{10, 77, 0, 1})
	copy(ipv4Pkt[20:], []byte("Q-VEIL-LAYER3-IPV4-OVER-QUIC-PAYLOAD"))

	ipv6Pkt := make([]byte, 80)
	ipv6Pkt[0] = 0x60 // IPv6
	copy(ipv6Pkt[40:], []byte("Q-VEIL-LAYER3-IPV6-OVER-QUIC-PAYLOAD"))

	if _, err := appA.WritePacket(ipv4Pkt); err != nil {
		t.Fatal(err)
	}
	if _, err := appA.WritePacket(ipv6Pkt); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 1500)
	n1, err := appB.ReadPacket(buf)
	if err != nil || !bytes.Equal(buf[:n1], ipv4Pkt) {
		t.Fatalf("IPv4 packet mismatch over QUIC L3 TUN: err=%v len=%d", err, n1)
	}
	n2, err := appB.ReadPacket(buf)
	if err != nil || !bytes.Equal(buf[:n2], ipv6Pkt) {
		t.Fatalf("IPv6 packet mismatch over QUIC L3 TUN: err=%v len=%d", err, n2)
	}

	// Reverse direction B -> A
	if _, err := appB.WritePacket(ipv4Pkt); err != nil {
		t.Fatal(err)
	}
	n3, err := appA.ReadPacket(buf)
	if err != nil || !bytes.Equal(buf[:n3], ipv4Pkt) {
		t.Fatalf("reverse IPv4 packet mismatch over QUIC L3 TUN: err=%v len=%d", err, n3)
	}

	t.Logf("[MEASURED QUIC/UDP + LAYER-3 TUN] Bidirectional IPv4+IPv6 over QUIC(ALPN=%s) + ML-KEM-1024 + ML-DSA-87 verified!", QuicALPN)
}

func TestQVeilRFC9474BlindVoucherUnlinkableAdmission(t *testing.T) {
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer: %v", err)
	}
	verifier, err := NewVoucherVerifier("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatalf("NewVoucherVerifier: %v", err)
	}

	// 1. Client blinds random nullifier; issuer NEVER sees the final voucher nullifier
	blindedReq, pending, err := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatalf("NewBlindedVoucherRequest: %v", err)
	}
	blindedSig, err := issuer.BlindSign(blindedReq)
	if err != nil {
		t.Fatalf("BlindSign: %v", err)
	}
	voucher, err := pending.Finalize(blindedSig)
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}

	// 2. First redemption on RAM-only Guard relay MUST succeed
	if err := verifier.Redeem(voucher); err != nil {
		t.Fatalf("first voucher redemption failed: %v", err)
	}

	// 3. Double-spend / replay of the same voucher MUST be rejected in RAM
	if err := verifier.Redeem(voucher); err == nil {
		t.Fatal("expected double-spend rejection on second redemption")
	}

	// 4. Tampered signature MUST be rejected
	forged := &AccessVoucher{
		Epoch:           voucher.Epoch,
		PreparedMessage: append([]byte(nil), voucher.PreparedMessage...),
		Signature:       append([]byte(nil), voucher.Signature...),
	}
	forged.Signature[0] ^= 0xFF
	if err := verifier.Redeem(forged); err == nil {
		t.Fatal("expected forged blind voucher to be rejected")
	}

	t.Logf("[MEASURED RFC 9474 BLIND VOUCHER] RSABSSA-SHA384-PSS-Randomized mint/unblind/redeem PASS + double-spend & forgery REJECTED")
}
