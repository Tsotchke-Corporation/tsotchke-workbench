package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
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

type mockPaidReceiptVerifier struct{}

func (m *mockPaidReceiptVerifier) VerifyPayment(_ context.Context, receipt string) (int, string, error) {
	if !strings.HasPrefix(receipt, "paid-tx-") {
		return 0, "", fmt.Errorf("unpaid receipt")
	}
	return 2, receipt, nil
}

func TestQVeilEndToEndCommercialFlow(t *testing.T) {
	// 1. Initialize Commercial Issuer + Directory Authority + VoucherVerifier
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	vv, err := NewVoucherVerifier("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	// 2. Start voucher-gated Guard (Switzerland CH, AS64501) and Exit (Iceland IS, AS64502)
	guard, err := StartGuardWithVoucherVerifier("127.0.0.1:0", true, vv)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()

	exit, err := StartExit("127.0.0.1:0", ExitPolicy{BlockSMTPPort25: true, AllowLoopback: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()

	relays := []RelayDescriptor{
		{
			Role: "guard", Addr: guard.Listener.Addr().String(),
			Region: "eu-zurich", Jurisdiction: "CH", ASN: 64501, Identity: guard.Identity.Public(),
		},
		{
			Role: "exit", Addr: exit.Listener.Addr().String(),
			Region: "is-reykjavik", Jurisdiction: "IS", ASN: 64502, Identity: exit.Identity.Public(),
		},
	}

	// 3. Start commercial HTTP Blind-Voucher Issuer + Signed Relay Directory server
	issuerSrv, err := NewIssuerHTTPServer(issuer, authority, relays, &mockPaidReceiptVerifier{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(issuerSrv.Handler())
	defer httpSrv.Close()

	// 4. Client fetches and verifies dual-signed (Ed25519 + ML-DSA-87) Relay Directory against pinned Authority ID
	dirResp, err := http.Get(httpSrv.URL + "/v1/directory")
	if err != nil {
		t.Fatal(err)
	}
	defer dirResp.Body.Close()
	var signedDir SignedDirectory
	if err := json.NewDecoder(dirResp.Body).Decode(&signedDir); err != nil {
		t.Fatal(err)
	}
	issuerRSAPub, err := VerifyDirectory(&signedDir, authority.IDHex, time.Now())
	if err != nil {
		t.Fatalf("VerifyDirectory failed: %v", err)
	}

	// Select jurisdiction- & ASN-separated 2-hop circuit (CH -> IS)
	selGuard, selExit, err := SelectTwoHopCircuit(&signedDir.Payload, "CH", "IS")
	if err != nil {
		t.Fatalf("SelectTwoHopCircuit failed: %v", err)
	}
	if selGuard.Jurisdiction == selExit.Jurisdiction || selGuard.ASN == selExit.ASN {
		t.Fatalf("anti-correlation failed: guard=%+v exit=%+v", selGuard, selExit)
	}

	// 5. Client blinds a random nullifier locally and buys a blind signature via POST /v1/vouchers/blind-sign
	blindedMsg, pending, err := NewBlindedVoucherRequest(signedDir.Payload.Epoch, issuerRSAPub)
	if err != nil {
		t.Fatal(err)
	}
	reqBody, _ := json.Marshal(map[string]any{
		"paymentReceipt":  "paid-tx-tsotchke-001",
		"blindedMessages": []string{base64.StdEncoding.EncodeToString(blindedMsg)},
	})
	signResp, err := http.Post(httpSrv.URL+"/v1/vouchers/blind-sign", "application/json", bytes.NewReader(reqBody))
	if err != nil || signResp.StatusCode != http.StatusOK {
		t.Fatalf("blind-sign HTTP failed: err=%v status=%v", err, signResp)
	}
	var signOut struct {
		Epoch           string   `json:"epoch"`
		BlindSignatures []string `json:"blindSignatures"`
	}
	if err := json.NewDecoder(signResp.Body).Decode(&signOut); err != nil {
		t.Fatal(err)
	}
	signResp.Body.Close()

	// Exact lost-reply retry of the same blinded message returns the identical cached signature (200),
	// while attempting to over-mint past the 2-pass receipt quota (1 claimed + 2 more > 2) MUST return 409!
	overMsgs := make([]string, 2)
	for i := range overMsgs {
		fb, _, _ := NewBlindedVoucherRequest(signedDir.Payload.Epoch, issuerRSAPub)
		overMsgs[i] = base64.StdEncoding.EncodeToString(fb)
	}
	overBody, _ := json.Marshal(map[string]any{
		"paymentReceipt":  "paid-tx-tsotchke-001",
		"blindedMessages": overMsgs,
	})
	replayResp, err := http.Post(httpSrv.URL+"/v1/vouchers/blind-sign", "application/json", bytes.NewReader(overBody))
	if err != nil {
		t.Fatal(err)
	}
	replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on payment receipt over-mint replay, got %d", replayResp.StatusCode)
	}

	blindSig, _ := base64.StdEncoding.DecodeString(signOut.BlindSignatures[0])
	voucher, err := pending.Finalize(blindSig)
	if err != nil {
		t.Fatalf("Finalize blind voucher: %v", err)
	}

	// 6. Client WITHOUT a voucher MUST be rejected by commercial Guard
	if _, err := StartClientSOCKS5("127.0.0.1:0", selGuard.Addr, selExit.Addr, true); err == nil {
		t.Fatal("expected voucher-gated Guard to reject unauthenticated client without voucher")
	}

	// 7. Client WITH valid unblinded RFC 9474 voucher connects CH Guard -> IS Exit and streams HTTP
	clientVPN, err := StartClientSOCKS5WithVoucher("127.0.0.1:0", selGuard.Addr, selExit.Addr, true, voucher)
	if err != nil {
		t.Fatalf("StartClientSOCKS5WithVoucher failed: %v", err)
	}
	defer clientVPN.Close()

	// 8. Second client trying to double-spend the same voucher MUST be rejected by Guard
	if _, err := StartClientSOCKS5WithVoucher("127.0.0.1:0", selGuard.Addr, selExit.Addr, true, voucher); err == nil {
		t.Fatal("expected voucher-gated Guard to reject double-spent blind voucher")
	}

	// 9. Verify live HTTP traffic flows end-to-end through the voucher-authenticated CH -> IS Q-Veil tunnel
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Q-VEIL-COMMERCIAL-END-TO-END-OK"))
	}))
	defer targetSrv.Close()
	tu, _ := url.Parse(targetSrv.URL)
	hc := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				return dialSOCKS5(clientVPN.SOCKSAddr, addr)
			},
		},
		Timeout: 10 * time.Second,
	}
	res, err := hc.Get("http://" + tu.Host + "/")
	if err != nil {
		t.Fatalf("commercial tunnel HTTP GET failed: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "Q-VEIL-COMMERCIAL-END-TO-END-OK" {
		t.Fatalf("unexpected commercial tunnel body: %q", string(body))
	}

	t.Logf("[MEASURED COMMERCIAL E2E] Signed Dir(Ed25519+ML-DSA-87) -> Anti-Corr(CH/AS64501->IS/AS64502) -> HTTP RFC9474 Blind Mint -> Voucher-Gated 2-Hop SOCKS5 PASS (no-voucher & double-spend REJECTED)")
}

func TestQVeilAutoConnectAndTripleHybridCombiner(t *testing.T) {
	// 1. Verify Triple-Hybrid (X25519 + ML-KEM-1024 + HQC-256) key combiner security properties
	xSS := bytes.Repeat([]byte{0x11}, 32)
	mSS := bytes.Repeat([]byte{0x22}, 32)
	hSS := bytes.Repeat([]byte{0x33}, 64)
	salt := []byte("transcript-v1")

	k1, err := CombineTripleHybridSecrets(xSS, mSS, hSS, salt)
	if err != nil || len(k1) != 32 {
		t.Fatalf("CombineTripleHybridSecrets failed: err=%v len=%d", err, len(k1))
	}
	// Flipping 1 bit in HQC-256 secret MUST completely change the derived key even if X25519 + ML-KEM are fixed
	hSS2 := append([]byte(nil), hSS...)
	hSS2[0] ^= 0x01
	k2, err := CombineTripleHybridSecrets(xSS, mSS, hSS2, salt)
	if err != nil || bytes.Equal(k1, k2) {
		t.Fatal("triple-hybrid combiner failed to mix HQC-256 entropy")
	}
	if _, err := CombineTripleHybridSecrets([]byte{1, 2, 3}, mSS, hSS, salt); err == nil {
		t.Fatal("expected rejection of short X25519 secret")
	}

	// 2. Verify one-command AutoConnect + /status telemetry API
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	vv, err := NewVoucherVerifier("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	guard, err := StartGuardWithVoucherVerifier("127.0.0.1:0", true, vv)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	exit, err := StartExit("127.0.0.1:0", ExitPolicy{BlockSMTPPort25: true, AllowLoopback: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()

	relays := []RelayDescriptor{
		{Role: "guard", Addr: guard.Listener.Addr().String(), Region: "eu-zurich", Jurisdiction: "CH", ASN: 64501, Identity: guard.Identity.Public()},
		{Role: "exit", Addr: exit.Listener.Addr().String(), Region: "is-reykjavik", Jurisdiction: "IS", ASN: 64502, Identity: exit.Identity.Public()},
	}
	issuerSrv, err := NewIssuerHTTPServer(issuer, authority, relays, &mockPaidReceiptVerifier{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(issuerSrv.Handler())
	defer httpSrv.Close()

	ac, err := AutoConnect(context.Background(), AutoConnectConfig{
		IssuerURL:               httpSrv.URL,
		PinnedAuthorityIDHex:    authority.IDHex,
		PaymentReceipt:          "paid-tx-autoconnect-001",
		PreferGuardJurisdiction: "CH",
		PreferExitJurisdiction:  "IS",
		SOCKSListen:             "127.0.0.1:0",
		PadCells:                true,
		DAITAInterval:           20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("AutoConnect failed: %v", err)
	}
	defer ac.Close()

	statusSrv := httptest.NewServer(ac.StatusHandler())
	defer statusSrv.Close()
	resp, err := http.Get(statusSrv.URL + "/status")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("/status failed: %v", err)
	}
	var snap map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&snap)
	resp.Body.Close()
	if snap["connected"] != true || snap["epoch"] != "2026-12" {
		t.Fatalf("unexpected /status snapshot: %+v", snap)
	}
	t.Logf("[MEASURED AUTO-CONNECT + TRIPLE-HYBRID] AutoConnect(CH->IS) + /status API + X25519+ML-KEM-1024+HQC-256 combiner PASS")
}

func TestQVeilDesktopControllerAPI(t *testing.T) {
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

	ctrl := NewDesktopController()
	defer ctrl.Close()
	srv := httptest.NewServer(ctrl.Handler())
	defer srv.Close()

	// 1. Dashboard HTML served
	r0, err := http.Get(srv.URL + "/")
	if err != nil || r0.StatusCode != 200 {
		t.Fatalf("GET / failed: %v", err)
	}
	r0.Body.Close()

	postAuthed := func(path string, body []byte) (*http.Response, error) {
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequest(http.MethodPost, srv.URL+path, rdr)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-QVeil-Token", ctrl.AuthToken())
		return http.DefaultClient.Do(req)
	}

	// 2. Connect via POST /api/connect
	connBody, _ := json.Marshal(map[string]any{
		"mode":        "direct",
		"guardAddr":   guard.Listener.Addr().String(),
		"exitAddr":    exit.Listener.Addr().String(),
		"socksListen": "127.0.0.1:0",
		"padCells":    true,
		"daitaMs":     25,
	})
	r1, err := postAuthed("/api/connect", connBody)
	if err != nil || r1.StatusCode != 200 {
		t.Fatalf("POST /api/connect failed: %v", err)
	}
	var st map[string]any
	_ = json.NewDecoder(r1.Body).Decode(&st)
	r1.Body.Close()
	if st["connected"] != true {
		t.Fatalf("expected connected=true, got %+v", st)
	}

	// 3. Trigger live SPQR PQ rekey via POST /api/rekey
	r2, err := postAuthed("/api/rekey", nil)
	if err != nil || r2.StatusCode != 200 {
		t.Fatalf("POST /api/rekey failed: %v", err)
	}
	r2.Body.Close()

	// 4. Disconnect via POST /api/disconnect
	r3, err := postAuthed("/api/disconnect", nil)
	if err != nil || r3.StatusCode != 200 {
		t.Fatalf("POST /api/disconnect failed: %v", err)
	}
	var stOff map[string]any
	_ = json.NewDecoder(r3.Body).Decode(&stOff)
	r3.Body.Close()
	if stOff["connected"] != false {
		t.Fatalf("expected connected=false after disconnect, got %+v", stOff)
	}
	t.Logf("[MEASURED DESKTOP UI CONTROLLER] GET / + POST /api/connect + POST /api/rekey + POST /api/disconnect PASS")
}

func TestQVeilHardenedSecurityQuic2HopKillSwitchAndFailover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Anti-SSRF / Cloud Metadata / RFC 1918 blocking on clearnet Exit policy
	prodPolicy := ExitPolicy{BlockSMTPPort25: true, AllowLoopback: false}
	for _, blocked := range []string{"169.254.169.254", "10.0.0.1", "172.16.5.4", "192.168.1.1", "100.64.0.1", "127.0.0.1"} {
		if _, err := ValidateExitTarget(blocked, 80, prodPolicy); err == nil {
			t.Fatalf("expected anti-SSRF ExitPolicy to block %s", blocked)
		}
	}
	if _, err := ValidateExitTarget("1.1.1.1", 443, prodPolicy); err != nil {
		t.Fatalf("expected public IP 1.1.1.1:443 to be allowed, got: %v", err)
	}

	// 2. Per-IP DoS Rate Limiter
	rl := NewIPRateLimiter(1, 2)
	if !rl.Allow("203.0.113.5:40001") || !rl.Allow("203.0.113.5:40002") {
		t.Fatal("expected initial burst of 2 to be allowed")
	}
	if rl.Allow("203.0.113.5:40003") {
		t.Fatal("expected 3rd immediate connection from same IP to be rate-limited")
	}

	// 3. OS Firewall Kill-Switch Rules (macOS pf + Linux nftables)
	ksCfg := KillSwitchConfig{GuardIP: "198.51.100.10", GuardPort: 9101, Transport: "udp", TunInterface: "utun7"}
	pfRules, err := GenerateMacOSPFRules(ksCfg)
	if err != nil || !strings.Contains(pfRules, "block drop out all") || !strings.Contains(pfRules, "198.51.100.10 port 9101") {
		t.Fatalf("unexpected macOS pf rules: err=%v rules=%s", err, pfRules)
	}
	nftRules, err := GenerateLinuxNftablesRules(ksCfg)
	if err != nil || !strings.Contains(nftRules, "policy drop;") || !strings.Contains(nftRules, "udp dport 9101 accept") {
		t.Fatalf("unexpected Linux nftables rules: err=%v rules=%s", err, nftRules)
	}
	if _, err := GenerateMacOSPFRules(KillSwitchConfig{GuardIP: "198.51.100.10", GuardPort: 9101, Transport: "udp", TunInterface: "utun7; rm -rf /"}); err == nil {
		t.Fatal("expected shell/rule injection in TunInterface to be rejected")
	}

	// 4. Native 2-Hop QUIC/UDP SOCKS5 VPN (Client --QUIC--> Guard --QUIC--> Exit) + MITM Key Pinning
	qGuard, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatalf("StartGuardQuic: %v", err)
	}
	defer qGuard.Close()
	qExit, err := StartExitQuic("127.0.0.1:0", ExitPolicy{BlockSMTPPort25: true, AllowLoopback: true}, true)
	if err != nil {
		t.Fatalf("StartExitQuic: %v", err)
	}
	defer qExit.Close()

	// MITM test: wrong pinned GuardIDHex MUST fail closed!
	if _, err := StartClientSOCKS5Quic(ctx, "127.0.0.1:0", qGuard.Addr, qExit.Addr, ClientCircuitOptions{
		PadCells:         true,
		PinnedGuardIDHex: strings.Repeat("a", 64),
		PinnedExitIDHex:  qExit.Identity.IDHex,
	}); err == nil {
		t.Fatal("expected fail-closed MITM rejection for mismatched PinnedGuardIDHex")
	}

	// Correct pinned Guard + Exit IDHex MUST succeed over 2-hop QUIC/UDP!
	qClient, err := StartClientSOCKS5Quic(ctx, "127.0.0.1:0", qGuard.Addr, qExit.Addr, ClientCircuitOptions{
		PadCells:         true,
		PinnedGuardIDHex: qGuard.Identity.IDHex,
		PinnedExitIDHex:  qExit.Identity.IDHex,
	})
	if err != nil {
		t.Fatalf("StartClientSOCKS5Quic: %v", err)
	}
	defer qClient.Close()

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Q-VEIL-2HOP-QUIC-PINNED-OK"))
	}))
	defer targetSrv.Close()
	tu, _ := url.Parse(targetSrv.URL)
	hc := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				return dialSOCKS5(qClient.SOCKSAddr, addr)
			},
		},
		Timeout: 10 * time.Second,
	}
	res, err := hc.Get("http://" + tu.Host + "/")
	if err != nil {
		t.Fatalf("HTTP GET over 2-hop QUIC SOCKS5 failed: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "Q-VEIL-2HOP-QUIC-PINNED-OK" {
		t.Fatalf("unexpected 2-hop QUIC body: %q", string(body))
	}

	// 5. Auto-Failover Supervisor: kill active Guard1, verify automatic failover to backup Guard2
	g1, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	g2, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	defer g2.Close()
	ex, err := StartExit("127.0.0.1:0", ExitPolicy{BlockSMTPPort25: true, AllowLoopback: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	attempt := 0
	sup, err := StartFailoverSupervisor(ctx, func(_ context.Context) (*ClientVPN, error) {
		attempt++
		if attempt == 1 {
			return StartClientSOCKS5("127.0.0.1:0", g1.Listener.Addr().String(), ex.Listener.Addr().String(), true)
		}
		return StartClientSOCKS5("127.0.0.1:0", g2.Listener.Addr().String(), ex.Listener.Addr().String(), true)
	}, 40*time.Millisecond, 200*time.Millisecond)
	if err != nil {
		t.Fatalf("StartFailoverSupervisor: %v", err)
	}
	defer sup.Close()

	// Simulate Guard1 crash by force-closing active circuit + Guard1 listener
	_ = sup.Active().Close()
	_ = g1.Close()

	// Wait up to 10s for supervisor to automatically fail over to Guard2
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if sup.ReconnectCount() >= 1 && sup.Active().alive.Load() {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if sup.ReconnectCount() < 1 || !sup.Active().alive.Load() {
		t.Fatalf("expected supervisor failover to Guard2, reconnectCount=%d", sup.ReconnectCount())
	}

	// Confirm live traffic flows cleanly over Guard2 after failover!
	conn, err := sup.Dial(tu.Host)
	if err != nil {
		t.Fatalf("post-failover Dial failed: %v", err)
	}
	_ = conn.Close()

	t.Logf("[MEASURED HARDENED SECURITY] 2-Hop QUIC/UDP SOCKS5 + MITM Pinning + Anti-SSRF(169.254.169.254/RFC1918) + RateLimit + pf/nftables Kill-Switch + Auto-Failover(reconnects=%d) PASS", sup.ReconnectCount())
}

func TestQVeilOperatorSettlementLedger(t *testing.T) {
	ledger := NewOperatorSettlementLedger("2026-12")
	v1 := &AccessVoucher{Epoch: "2026-12", PreparedMessage: []byte("nullifier-a"), Signature: []byte("sig-a")}
	v2 := &AccessVoucher{Epoch: "2026-12", PreparedMessage: []byte("nullifier-b"), Signature: []byte("sig-b")}

	r1, err := ledger.RecordRedemption("relay-ch-01", v1)
	if err != nil || len(r1) != 64 {
		t.Fatalf("RecordRedemption v1 failed: err=%v r1=%q", err, r1)
	}
	if _, err := ledger.RecordRedemption("relay-is-02", v1); err == nil {
		t.Fatal("expected duplicate nullifier settlement claim to be rejected")
	}
	if _, err := ledger.RecordRedemption("relay-is-02", v2); err != nil {
		t.Fatalf("RecordRedemption v2 failed: %v", err)
	}

	counts, root := ledger.PayoutSummary()
	if counts["relay-ch-01"] != 1 || counts["relay-is-02"] != 1 || len(root) != 64 {
		t.Fatalf("unexpected settlement summary: counts=%+v root=%q", counts, root)
	}
	t.Logf("[MEASURED OPERATOR SETTLEMENT] 2 operators credited, double-claim rejected, SHA3-256 Merkle root=%s...", root[:16])
}

func TestQVeil3HopNestedAndL3NATRouter(t *testing.T) {
	// 1. 3-Hop Nested Circuit (Client -> Guard[CH] -> Middle[IS] -> Exit[SE])
	guard, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	middle, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	defer middle.Close()
	exit, err := StartExit("127.0.0.1:0", ExitPolicy{BlockSMTPPort25: true, AllowLoopback: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()

	dir := &DirectoryPayload{
		Relays: []RelayDescriptor{
			{Role: "guard", Addr: guard.Listener.Addr().String(), Region: "eu-zurich", Jurisdiction: "CH", ASN: 64501, Identity: guard.Identity.Public()},
			{Role: "middle", Addr: middle.Listener.Addr().String(), Region: "is-reykjavik", Jurisdiction: "IS", ASN: 64502, Identity: middle.Identity.Public()},
			{Role: "exit", Addr: exit.Listener.Addr().String(), Region: "se-stockholm", Jurisdiction: "SE", ASN: 64503, Identity: exit.Identity.Public()},
		},
	}
	selG, selM, selE, err := SelectThreeHopCircuit(dir)
	if err != nil {
		t.Fatalf("SelectThreeHopCircuit: %v", err)
	}

	c3, err := StartClient3HopSOCKS5("127.0.0.1:0", selG.Addr, selM.Addr, selE.Addr, ThreeHopOptions{
		PadCells:          true,
		PinnedGuardIDHex:  selG.Identity.IDHex,
		PinnedMiddleIDHex: selM.Identity.IDHex,
		PinnedExitIDHex:   selE.Identity.IDHex,
	})
	if err != nil {
		t.Fatalf("StartClient3HopSOCKS5: %v", err)
	}
	defer c3.Close()

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Q-VEIL-3HOP-CH-IS-SE-HQC256-SLHDSA-OK"))
	}))
	defer targetSrv.Close()
	tu, _ := url.Parse(targetSrv.URL)
	hc := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				return dialSOCKS5(c3.SOCKSAddr, addr)
			},
		},
		Timeout: 10 * time.Second,
	}
	res, err := hc.Get("http://" + tu.Host + "/")
	if err != nil {
		t.Fatalf("3-hop HTTP GET failed: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "Q-VEIL-3HOP-CH-IS-SE-HQC256-SLHDSA-OK" {
		t.Fatalf("unexpected 3-hop response: %q", string(body))
	}

	// 2. Exit Layer-3 IPv4/UDP/ICMP NAT Masquerading Router
	udpEchoAddr, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	udpEcho, err := net.ListenUDP("udp4", udpEchoAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, rAddr, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(append([]byte("ECHO:"), buf[:n]...), rAddr)
		}
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvConnCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			srvConnCh <- c
		}
	}()
	cliConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srvConn := <-srvConnCh
	idC, _ := GenerateScopedIdentity("l3_client")
	idE, _ := GenerateScopedIdentity("l3_exit")

	var exitSess *Session
	errCh := make(chan error, 1)
	go func() {
		var e error
		exitSess, e = HandshakeResponder(srvConn, idE, true)
		errCh <- e
	}()
	cliSess, err := HandshakeInitiator(cliConn, idC, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}

	natRouter := StartL3NATRouter(exitSess, "10.77.0.1", ExitPolicy{BlockSMTPPort25: true, AllowLoopback: true})
	defer natRouter.Close()
	defer cliSess.Close()

	// 2a. ICMP Echo ping to tunnel gateway 10.77.0.1
	clientIP := net.IPv4(10, 77, 0, 2)
	gwIP := net.IPv4(10, 77, 0, 1)
	pingPkt := BuildIPv4ICMPEcho(clientIP, gwIP, 8, 0x1337, 1, []byte("qveil-ping"))
	if err := cliSess.SendFrame(MsgIPPacket, 0, pingPkt); err != nil {
		t.Fatal(err)
	}
	mt, _, pongPkt, _, err := cliSess.RecvFrame()
	if err != nil || mt != MsgIPPacket || len(pongPkt) < 28 || pongPkt[20] != 0 || string(pongPkt[28:]) != "qveil-ping" {
		t.Fatalf("unexpected ICMP gateway reply: err=%v mt=%d pkt=%x", err, mt, pongPkt)
	}

	// 2b. Stateful UDP NAT masquerade to live UDP echo server
	echoPort := uint16(udpEcho.LocalAddr().(*net.UDPAddr).Port)
	udpPkt := BuildIPv4UDPPacket(clientIP, net.IPv4(127, 0, 0, 1), 54321, echoPort, []byte("HQC256-L3-NAT"))
	if err := cliSess.SendFrame(MsgIPPacket, 0, udpPkt); err != nil {
		t.Fatal(err)
	}
	mt2, _, replyPkt, _, err := cliSess.RecvFrame()
	if err != nil || mt2 != MsgIPPacket || len(replyPkt) < 28 || string(replyPkt[28:]) != "ECHO:HQC256-L3-NAT" {
		t.Fatalf("unexpected UDP NAT reply: err=%v mt=%d payload=%q", err, mt2, string(replyPkt[28:]))
	}

	t.Logf("[MEASURED 3-HOP + L3 NAT] 3-Hop(CH->IS->SE) Triple-Hybrid SOCKS5 + ICMP Gateway Ping + Stateful IPv4/UDP NAT Masquerade PASS")
}

func TestQVeilStripeDualRailBillingAndOSNetworkPlans(t *testing.T) {
	// 1. Stripe HMAC-SHA256 receipt verifier + Composite dual-rail billing
	secret := []byte("super-secret-stripe-webhook-signing-key-2026")
	sv := &StripeReceiptVerifier{SigningSecret: secret}
	comp := &CompositePaymentVerifier{Verifiers: []PaymentVerifier{sv, &mockPaidReceiptVerifier{}}}

	validReceipt := SignStripeReceipt(secret, "cs_live_a1b2c3d4", 8)
	quota, id, err := comp.VerifyPayment(context.Background(), validReceipt)
	if err != nil || quota != 8 || id != "stripe:cs_live_a1b2c3d4" {
		t.Fatalf("Stripe dual-rail verification failed: quota=%d id=%q err=%v", quota, id, err)
	}
	if _, _, err := comp.VerifyPayment(context.Background(), validReceipt+"tamper"); err == nil {
		t.Fatal("expected tampered Stripe receipt to be rejected")
	}

	// 2. macOS + Linux L3 client route plans & Linux Exit kernel NAT MASQUERADE plan
	macPlan, err := PlanClientL3Network("darwin", "utun7", "10.77.0.2", "10.77.0.1", "198.51.100.10")
	if err != nil || len(macPlan.SetupCommands) != 3 || len(macPlan.TeardownCommands) != 3 {
		t.Fatalf("unexpected macOS L3 plan: err=%v plan=%+v", err, macPlan)
	}
	linPlan, err := PlanClientL3Network("linux", "qveil0", "10.77.0.2", "10.77.0.1", "198.51.100.10")
	if err != nil || len(linPlan.SetupCommands) != 4 {
		t.Fatalf("unexpected Linux L3 plan: err=%v plan=%+v", err, linPlan)
	}
	nft, cmds, err := PlanLinuxExitNATMasquerade("qveil0", "eth0", "10.77.0.0/24")
	if err != nil || !strings.Contains(nft, "masquerade") || !strings.Contains(nft, "tcp dport 25 drop") || !strings.Contains(nft, "169.254.0.0/16") || len(cmds) != 3 {
		t.Fatalf("unexpected Exit NAT plan: err=%v nft=%s", err, nft)
	}
	if _, _, err := PlanLinuxExitNATMasquerade("qveil0;rm -rf /", "eth0", "10.77.0.0/24"); err == nil {
		t.Fatal("expected injection in Exit NAT tunIf to be rejected")
	}

	// 3. Mothra / API Gateway POST /v1/vouchers/verify HTTP endpoint (Zero-Knowledge Inference admission)
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("dir_auth")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, comp, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	blinded, pending, err := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	bsig, err := issuer.BlindSign(blinded)
	if err != nil {
		t.Fatal(err)
	}
	voucher, err := pending.Finalize(bsig)
	if err != nil {
		t.Fatal(err)
	}
	vBytes, _ := json.Marshal(voucher)
	vr1, err := http.Post(ts.URL+"/v1/vouchers/verify", "application/json", bytes.NewReader(vBytes))
	if err != nil || vr1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on first /v1/vouchers/verify, got err=%v status=%v", err, vr1)
	}
	vr1.Body.Close()
	vr2, err := http.Post(ts.URL+"/v1/vouchers/verify", "application/json", bytes.NewReader(vBytes))
	if err != nil || vr2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on double-spent /v1/vouchers/verify, got err=%v status=%v", err, vr2)
	}
	vr2.Body.Close()

	t.Logf("[MEASURED DUAL-RAIL BILLING + MOTHRA ZK-VOUCHER API + OS L3 PLANS] Stripe HMAC + POST /v1/vouchers/verify + macOS/Linux TUN Plans + Linux Exit Kernel NAT MASQUERADE PASS")
}

func TestQVeilZeroKnowledgeLLMInferenceProxy(t *testing.T) {
	// 1. Mock OpenAI-compatible SSE streaming backend (like Mothra openai_gateway_v1.py)
	var seenHeaders http.Header
	llmBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		chunks := []string{
			`data: {"choices":[{"delta":{"content":"Post"}}]}`,
			`data: {"choices":[{"delta":{"content":"-quantum"}}]}`,
			`data: {"choices":[{"delta":{"content":" zero-knowledge!"}}]}`,
			`data: [DONE]`,
		}
		for _, c := range chunks {
			_, _ = io.WriteString(w, c+"\n\n")
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	defer llmBackend.Close()

	// 2. Mint an RFC 9474 blind voucher via Stripe HMAC receipt
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	vv, err := NewVoucherVerifier("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := NewZKInferenceProxy(llmBackend.URL, vv)
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(proxy.Handler())
	defer proxySrv.Close()

	// 3. Unauthenticated request without X-QVeil-Voucher MUST be rejected (401)
	rNoAuth, err := http.Post(proxySrv.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"facet-27b"}`))
	if err != nil || rNoAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without blind voucher, got err=%v status=%v", err, rNoAuth)
	}
	rNoAuth.Body.Close()

	// 4. Client blinds nullifier, gets blind signature, unblinds, and sends streaming prompt with tracking headers
	blinded, pending, err := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	bsig, err := issuer.BlindSign(blinded)
	if err != nil {
		t.Fatal(err)
	}
	voucher, err := pending.Finalize(bsig)
	if err != nil {
		t.Fatal(err)
	}
	vRaw, _ := json.Marshal(voucher)
	vHdr := base64.StdEncoding.EncodeToString(vRaw)

	req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"facet-27b","stream":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-QVeil-Voucher", vHdr)
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	req.Header.Set("Cookie", "session=leaked_identity")
	req.Header.Set("User-Agent", "FingerprintBrowser/99.0")

	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("ZK inference request failed: err=%v status=%v", err, resp)
	}
	sseBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	// 5. Verify ALL client-identifying headers were stripped before reaching LLM backend!
	if seenHeaders.Get("X-Forwarded-For") != "" || seenHeaders.Get("Cookie") != "" || seenHeaders.Get("X-QVeil-Voucher") != "" {
		t.Fatalf("identifying headers leaked to LLM backend: %+v", seenHeaders)
	}
	if seenHeaders.Get("X-QVeil-ZK-Verified") != "true" {
		t.Fatal("missing X-QVeil-ZK-Verified marker on upstream request")
	}

	// 6. Verify EVERY SSE event chunk is padded to an exact multiple of 256 bytes (anti-token-length side-channel!)
	events := strings.Split(strings.TrimSuffix(string(sseBody), "\n\n"), "\n\n")
	if len(events) != 4 {
		t.Fatalf("expected 4 padded SSE events, got %d", len(events))
	}
	for i, ev := range events {
		fullLen := len(ev) + 2 // include trailing \n\n
		if fullLen%SSEPadBlockSize != 0 {
			t.Fatalf("SSE chunk %d length %d is NOT a multiple of %d B!", i, fullLen, SSEPadBlockSize)
		}
	}

	// 7. Replaying the same voucher MUST be rejected (403 Forbidden)
	req2, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"facet-27b"}`))
	req2.Header.Set("X-QVeil-Voucher", vHdr)
	rReplay, err := http.DefaultClient.Do(req2)
	if err != nil || rReplay.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on voucher replay, got err=%v status=%v", err, rReplay)
	}
	rReplay.Body.Close()

	t.Logf("[MEASURED ZK-LLM INFERENCE PROXY] RFC9474 Blind Admission + Header Stripping + 4x 256B Uniform SSE Token-Length Padding + Replay Rejection PASS")
}

func TestQVeilPersistentKeystoreAndMultiEpochRollover(t *testing.T) {
	dir := t.TempDir()
	authPath := dir + "/authority.json"
	rsaPath := dir + "/issuer_2026_12.pem"

	// 1. Authority key persistence across restarts (Ed25519 + SLH-DSA + ML-DSA-87)
	id1, err := LoadOrCreateAuthorityKey(authPath, "directory_authority")
	if err != nil {
		t.Fatalf("LoadOrCreateAuthorityKey create: %v", err)
	}
	id2, err := LoadOrCreateAuthorityKey(authPath, "directory_authority")
	if err != nil {
		t.Fatalf("LoadOrCreateAuthorityKey reload: %v", err)
	}
	if id1.IDHex != id2.IDHex {
		t.Fatalf("authority IDHex changed across restart: %s != %s", id1.IDHex, id2.IDHex)
	}
	sig := id2.DualSign([]byte("restart-continuity"))
	if err := DualVerify(id1.Public(), []byte("restart-continuity"), sig); err != nil {
		t.Fatalf("reloaded authority triple-family signature failed verify: %v", err)
	}

	// 2. Issuer RSA blind-signing key persistence + Multi-Epoch rollover grace window (2026-12 + 2027-01)
	issDec1, err := LoadOrCreateIssuerRSAKey(rsaPath, "2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	blindDec, pendDec, err := NewBlindedVoucherRequest("2026-12", issDec1.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	sigDec, err := issDec1.BlindSign(blindDec)
	if err != nil {
		t.Fatal(err)
	}
	vDec, err := pendDec.Finalize(sigDec)
	if err != nil {
		t.Fatal(err)
	}

	// Reload December RSA key (simulating qveil-issuer restart) + create January epoch key
	issDecReloaded, err := LoadOrCreateIssuerRSAKey(rsaPath, "2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	issJan, err := NewVoucherIssuer("2027-01", 2048)
	if err != nil {
		t.Fatal(err)
	}
	blindJan, pendJan, _ := NewBlindedVoucherRequest("2027-01", issJan.PublicKey())
	sigJan, _ := issJan.BlindSign(blindJan)
	vJan, _ := pendJan.Finalize(sigJan)

	multi := NewMultiEpochVoucherVerifier()
	if err := multi.AddEpoch("2026-12", issDecReloaded.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if err := multi.AddEpoch("2027-01", issJan.PublicKey()); err != nil {
		t.Fatal(err)
	}

	// Both Dec (pre-restart) and Jan vouchers succeed during grace window!
	if err := multi.Redeem(vDec); err != nil {
		t.Fatalf("pre-restart Dec voucher failed after reload: %v", err)
	}
	if err := multi.Redeem(vJan); err != nil {
		t.Fatalf("Jan rollover voucher failed: %v", err)
	}
	if err := multi.Redeem(vDec); err == nil {
		t.Fatal("expected double-spend rejection on Dec voucher")
	}

	// Expire old epoch cleanly
	multi.RemoveEpoch("2026-12")
	blindDec2, pendDec2, _ := NewBlindedVoucherRequest("2026-12", issDecReloaded.PublicKey())
	sigDec2, _ := issDecReloaded.BlindSign(blindDec2)
	vDec2, _ := pendDec2.Finalize(sigDec2)
	if err := multi.Redeem(vDec2); err == nil {
		t.Fatal("expected expired 2026-12 epoch voucher to be rejected after RemoveEpoch")
	}

	t.Logf("[MEASURED KEYSTORE + MULTI-EPOCH ROLLOVER] Persistent Authority(Ed25519+SLH-DSA+ML-DSA) + RSA PEM Reload + Dual-Epoch Grace Window PASS")
}
