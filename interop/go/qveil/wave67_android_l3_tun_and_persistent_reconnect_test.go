package qveil

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// TestWave67AndroidL3TunStreamAndPersistentReconnect verifies the exact Android L3 path:
//   1. /api/tun/stream runs concurrently alongside SOCKS5 with ZERO RecvFrame() race under -race.
//   2. ExitServer's automatic per-session L3NATRouter answers ICMP Echo + UDP packets over /api/tun/stream!
//   3. Closing the underlying session triggers DesktopController's persistent auto-reconnect supervisor.
//   4. Explicit Close() (/api/disconnect) stops auto-reconnect and sets userDisconnected=true.
func TestWave67AndroidL3TunStreamAndPersistentReconnect(t *testing.T) {
	pol := ExitPolicy{AllowLoopback: true}
	g, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	x, err := StartExit("127.0.0.1:0", pol, true)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()

	// Local UDP echo server to prove real L3 UDP NAT masquerade through ExitServer!
	udpSrv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpSrv.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := udpSrv.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpSrv.WriteTo(append([]byte("PONG:"), buf[:n]...), addr)
		}
	}()

	const secret = "test-android-tun-secret-wave67"
	t.Setenv("QVEIL_TUN_SECRET", secret)
	defer os.Unsetenv("QVEIL_TUN_SECRET")

	ctrl := NewDesktopController()
	defer ctrl.Close()

	err = ctrl.Connect(context.Background(), uiConnectReq{
		Mode:        "direct",
		GuardAddr:   g.Listener.Addr().String(),
		ExitAddr:    x.Listener.Addr().String(),
		SOCKSListen: "127.0.0.1:0",
		PadCells:    true,
	})
	if err != nil {
		t.Fatalf("ctrl.Connect: %v", err)
	}

	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	// 1. Open /api/tun/stream exactly like Android QVeilVpnService.kt
	rawConn, err := net.DialTimeout("tcp", strings.TrimPrefix(ts.URL, "http://"), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))
	reqStr := "GET /api/tun/stream HTTP/1.1\r\nHost: 127.0.0.1\r\nX-QVeil-Tun-Secret: " + secret + "\r\nConnection: Upgrade\r\nUpgrade: qveil-l3-tun\r\n\r\n"
	if _, err := rawConn.Write([]byte(reqStr)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(rawConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(statusLine, "HTTP/1.1 101") {
		t.Fatalf("expected 101 Switching Protocols, got %q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	pktConn := NewLengthPrefixedPacketConn(&wave67BufferedConn{r: br, Conn: rawConn})

	// 2. Send an ICMP Echo Request to 10.77.0.1 -> ExitServer's inline L3NATRouter MUST reply!
	ping := BuildIPv4ICMPEcho(net.IPv4(10, 77, 0, 2), net.IPv4(10, 77, 0, 1), 8, 42, 1, []byte("android-l3-ok"))
	if _, err := pktConn.Write(ping); err != nil {
		t.Fatal(err)
	}
	replyBuf := make([]byte, 2048)
	n, err := pktConn.Read(replyBuf)
	if err != nil || n < 28 || replyBuf[20] != 0 || string(replyBuf[28:n]) != "android-l3-ok" {
		t.Fatalf("expected ICMP Echo Reply over /api/tun/stream, got n=%d err=%v", n, err)
	}

	// 3. Send a real UDP packet to udpSrv -> ExitServer's inline L3NATRouter MUST masquerade and return PONG!
	udpAddr := udpSrv.LocalAddr().(*net.UDPAddr)
	udpPkt := BuildIPv4UDPPacket(net.IPv4(10, 77, 0, 2), net.IPv4(127, 0, 0, 1), 54321, uint16(udpAddr.Port), []byte("dns-ok"))
	if _, err := pktConn.Write(udpPkt); err != nil {
		t.Fatal(err)
	}
	n2, err := pktConn.Read(replyBuf)
	if err != nil || n2 < 28 || string(replyBuf[28:n2]) != "PONG:dns-ok" {
		t.Fatalf("expected UDP NAT reply over /api/tun/stream, got n=%d body=%q err=%v", n2, string(replyBuf[28:n2]), err)
	}

	// 4. Verify persistent auto-reconnect: forcibly kill the inner session; supervisor MUST reconnect!
	ctrl.mu.Lock()
	oldVPN := ctrl.manual
	ctrl.mu.Unlock()
	_ = oldVPN.InnerSession().Close()

	reconnected := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st := ctrl.Status()
		if ok, _ := st["connected"].(bool); ok {
			ctrl.mu.Lock()
			newVPN := ctrl.manual
			ctrl.mu.Unlock()
			if newVPN != nil && newVPN != oldVPN {
				reconnected = true
				break
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !reconnected {
		t.Fatalf("persistent auto-reconnect supervisor did not reconnect after session drop; status=%+v", ctrl.Status())
	}

	// 5. Explicit Close() MUST stop supervisor and report userDisconnected=true
	_ = ctrl.Close()
	st := ctrl.Status()
	if ud, _ := st["userDisconnected"].(bool); !ud {
		t.Fatalf("expected userDisconnected=true after explicit Close(), got %+v", st)
	}
	_ = http.StatusOK
}

type wave67BufferedConn struct {
	r *bufio.Reader
	net.Conn
}

func (b *wave67BufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
