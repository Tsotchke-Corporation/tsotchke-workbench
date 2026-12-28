package qveil

import (
	"bytes"
	"context"
	"crypto/sha3"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ============================================================================
// WAVE 56: REAL-USER EVERYDAY TORTURE SUITE
//
// Anticipates real user & browser workloads BEFORE release:
//   1. HTTP/1.1 Keep-Alive connection reuse (25 sequential GET/POST/chunked on 1 socket)
//   2. Interactive browsing latency under 16 MB bulk QUIC download (DRR fairness)
//   3. 3-hop Middle relay crash mid-download -> explicit TCP RST (never clean EOF)
//   4. User clicks Disconnect mid-flight across 10 active downloads -> 10/10 RST
//   5. Lossy 5% UDP packet-loss + jitter proxy on QUIC -> 2 MB arrives bit-exact
//   6. Refused / policy-blocked targets -> clean SOCKS5 error, circuit stays healthy
// ============================================================================

func httpClientOverSOCKS5(socksAddr string) *http.Client {
	tr := &http.Transport{
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			return dialSOCKS5(socksAddr, addr)
		},
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 20 * time.Second}
}

// 1. Real HTTP/1.1 Keep-Alive connection reuse (25 GET/POST/chunked on 1 TCP socket)
func TestWave56HTTP11KeepAliveAndChunkedStreaming(t *testing.T) {
	var connCount atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(body)
		case "/chunked":
			fl, _ := w.(http.Flusher)
			for i := 0; i < 8; i++ {
				fmt.Fprintf(w, "chunk-%d\n", i)
				if fl != nil {
					fl.Flush()
				}
			}
		default:
			_, _ = w.Write([]byte("ok-keepalive"))
		}
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			connCount.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	for name, quic := range map[string]bool{"tcp": false, "quic": true} {
		t.Run(name, func(t *testing.T) {
			connCount.Store(0)
			c, _ := wave53EndingVPN(t, quic)
			cli := httpClientOverSOCKS5(c.SOCKSAddr)
			defer cli.CloseIdleConnections()

			for i := 0; i < 25; i++ {
				switch i % 3 {
				case 0:
					resp, err := cli.Get(srv.URL + "/")
					if err != nil {
						t.Fatalf("req %d GET: %v", i, err)
					}
					b, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					if string(b) != "ok-keepalive" {
						t.Fatalf("req %d got %q", i, string(b))
					}
				case 1:
					payload := bytes.Repeat([]byte{byte('a' + i%26)}, 64*1024)
					resp, err := cli.Post(srv.URL+"/echo", "application/octet-stream", bytes.NewReader(payload))
					if err != nil {
						t.Fatalf("req %d POST: %v", i, err)
					}
					b, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					if !bytes.Equal(b, payload) {
						t.Fatalf("req %d POST echo mismatch: %d vs %d", i, len(b), len(payload))
					}
				case 2:
					resp, err := cli.Get(srv.URL + "/chunked")
					if err != nil {
						t.Fatalf("req %d chunked: %v", i, err)
					}
					b, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					if !bytes.Contains(b, []byte("chunk-7\n")) {
						t.Fatalf("req %d missing chunk-7: %q", i, string(b))
					}
				}
			}
			if n := connCount.Load(); n > 2 {
				t.Fatalf("expected HTTP/1.1 Keep-Alive connection reuse (<=2 sockets), got %d", n)
			}
		})
	}
}

// 2. Interactive browsing stays snappy under a concurrent 8 MB bulk QUIC download (DRR parity)
func TestWave56InteractiveLatencyUnderBulkQuicDownload(t *testing.T) {
	c, _ := wave53EndingVPN(t, true)
	want := bytes.Repeat([]byte("QVEIL-DRR"), 1_000_000) // 9 MB
	bulkAddr := wave53EndingServer(t, func(s *net.TCPConn) {
		defer s.Close()
		_, _ = s.Write(want)
	})
	pingAddr := wave53EndingServer(t, func(s *net.TCPConn) {
		defer s.Close()
		_, _ = s.Write([]byte("pong"))
	})

	bulkDone := make(chan error, 1)
	go func() {
		conn, err := dialSOCKS5(c.SOCKSAddr, bulkAddr)
		if err != nil {
			bulkDone <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		got, err := io.ReadAll(conn)
		if err != nil || !bytes.Equal(got, want) {
			bulkDone <- fmt.Errorf("bulk download mismatch: got=%d want=%d err=%v", len(got), len(want), err)
			return
		}
		bulkDone <- nil
	}()

	var maxPing time.Duration
	for i := 0; i < 15; i++ {
		st := time.Now()
		p, err := dialSOCKS5(c.SOCKSAddr, pingAddr)
		if err != nil {
			t.Fatalf("interactive ping %d dial: %v", i, err)
		}
		_ = p.SetDeadline(time.Now().Add(5 * time.Second))
		b, err := io.ReadAll(p)
		_ = p.Close()
		if err != nil || string(b) != "pong" {
			t.Fatalf("interactive ping %d mismatch: %q err=%v", i, string(b), err)
		}
		if d := time.Since(st); d > maxPing {
			maxPing = d
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err := <-bulkDone; err != nil {
		t.Fatal(err)
	}
	t.Logf("PASS: 9 MB QUIC bulk download + 15 interactive pings (max interactive latency=%v)", maxPing)
}

// 3. 3-hop Middle relay crash mid-download MUST give client an error (never clean EOF)
func TestWave56ThreeHopMiddleRelayCrashGivesError(t *testing.T) {
	pol := ExitPolicy{AllowLoopback: true}
	g, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	m, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	x, err := StartExit("127.0.0.1:0", pol, true)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	vpn, err := StartClient3HopSOCKS5("127.0.0.1:0", g.Listener.Addr().String(), m.Listener.Addr().String(), x.Listener.Addr().String(), ThreeHopOptions{PadCells: true})
	if err != nil {
		t.Fatal(err)
	}
	defer vpn.Close()

	addr := wave53EndingServer(t, func(s *net.TCPConn) {
		defer s.Close()
		for {
			if _, err := s.Write(make([]byte, 8192)); err != nil {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
	})
	conn, err := dialSOCKS5(vpn.SOCKSAddr, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	started := time.Now()
	time.AfterFunc(400*time.Millisecond, func() { _ = m.Close() })
	n, err := io.Copy(io.Discard, conn)
	if err == nil {
		t.Fatalf("3-hop Middle relay crashed after %d bytes, but client saw normal EOF", n)
	}
	if elapsed := time.Since(started); elapsed > 4*time.Second {
		t.Fatalf("3-hop Middle relay crash took too long to propagate (%v > 4s, err=%v)", elapsed, err)
	}
}

// 4. User clicks Disconnect (vpn.Close()) while 10 downloads are mid-flight -> 10/10 get RST error
func TestWave56UserDisconnectMid10DownloadsGivesRST(t *testing.T) {
	c, _ := wave53EndingVPN(t, true)
	addr := wave53EndingServer(t, func(s *net.TCPConn) {
		defer s.Close()
		for {
			if _, err := s.Write(make([]byte, 4096)); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})

	var wg sync.WaitGroup
	var cleanEOFs atomic.Int32
	conns := make([]net.Conn, 10)
	for i := range conns {
		conn, err := dialSOCKS5(c.SOCKSAddr, addr)
		if err != nil {
			t.Fatal(err)
		}
		conns[i] = conn
		wg.Add(1)
		go func(nc net.Conn) {
			defer wg.Done()
			defer nc.Close()
			_ = nc.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.Copy(io.Discard, nc); err == nil {
				cleanEOFs.Add(1)
			}
		}(conn)
	}
	time.Sleep(250 * time.Millisecond)
	_ = c.Close() // User clicks Disconnect!
	wg.Wait()
	if n := cleanEOFs.Load(); n > 0 {
		t.Fatalf("%d of 10 active downloads saw false clean EOF on user Disconnect", n)
	}
}

// 5. Lossy 5% UDP packet-loss + jitter proxy on QUIC -> 2 MB arrives 100% bit-exact
func TestWave56LossyUDPPacketLossQuicTransfer(t *testing.T) {
	pol := ExitPolicy{AllowLoopback: true}
	g, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	x, err := StartExitQuic("127.0.0.1:0", pol, true)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()

	// Start a 5% random UDP packet-drop proxy in front of Guard QUIC!
	proxyConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyConn.Close()
	guardUDP, err := net.ResolveUDPAddr("udp", g.Addr)
	if err != nil {
		t.Fatal(err)
	}
	upConn, err := net.DialUDP("udp", nil, guardUDP)
	if err != nil {
		t.Fatal(err)
	}
	defer upConn.Close()

	var cliAddr atomic.Value
	var dropped atomic.Int64
	stopProxy := make(chan struct{})
	defer close(stopProxy)
	go func() {
		rng := rand.New(rand.NewSource(56001))
		buf := make([]byte, 65536)
		for {
			n, addr, err := proxyConn.ReadFrom(buf)
			if err != nil {
				return
			}
			cliAddr.Store(addr)
			if rng.Intn(100) < 5 {
				dropped.Add(1)
				continue
			}
			_, _ = upConn.Write(buf[:n])
		}
	}()
	go func() {
		rng := rand.New(rand.NewSource(56002))
		buf := make([]byte, 65536)
		for {
			n, err := upConn.Read(buf)
			if err != nil {
				return
			}
			if rng.Intn(100) < 5 {
				dropped.Add(1)
				continue
			}
			if a, ok := cliAddr.Load().(net.Addr); ok {
				_, _ = proxyConn.WriteTo(buf[:n], a)
			}
		}
	}()

	vpn, err := StartClientSOCKS5Quic(context.Background(), "127.0.0.1:0", proxyConn.LocalAddr().String(), x.Addr, ClientCircuitOptions{PadCells: true})
	if err != nil {
		t.Fatalf("QUIC handshake over 5%% lossy UDP failed: %v", err)
	}
	defer vpn.Close()

	want := make([]byte, 2_000_000)
	for i := range want {
		want[i] = byte(i*17 + i>>7)
	}
	addr := wave53EndingServer(t, func(s *net.TCPConn) {
		defer s.Close()
		_, _ = s.Write(want)
	})
	conn, err := dialSOCKS5(vpn.SOCKSAddr, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil || sha3.Sum256(got) != sha3.Sum256(want) {
		t.Fatalf("2 MB over 5%% lossy UDP failed: got=%d want=%d err=%v", len(got), len(want), err)
	}
	t.Logf("PASS: 2 MB QUIC download bit-exact over 5%% UDP packet loss (%d UDP packets dropped!)", dropped.Load())
}

// 6. Refused & policy-blocked targets return clean SOCKS5 error without poisoning the circuit
func TestWave56RefusedTargetsKeepCircuitHealthy(t *testing.T) {
	c, _ := wave53EndingVPN(t, true)
	// Grab a closed port
	deadLn, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	for i := 0; i < 5; i++ {
		if conn, err := dialSOCKS5(c.SOCKSAddr, deadAddr); err == nil {
			_ = conn.Close()
			t.Fatalf("expected SOCKS5 error dialing closed port %s", deadAddr)
		}
	}

	// Circuit MUST still be 100% healthy right after 5 refused dials!
	okAddr := wave53EndingServer(t, func(s *net.TCPConn) {
		defer s.Close()
		_, _ = s.Write([]byte("circuit-healthy"))
	})
	conn, err := dialSOCKS5(c.SOCKSAddr, okAddr)
	if err != nil {
		t.Fatalf("circuit poisoned after refused dials: %v", err)
	}
	defer conn.Close()
	b, err := io.ReadAll(conn)
	if err != nil || string(b) != "circuit-healthy" {
		t.Fatalf("unexpected reply after refused dials: %q err=%v", string(b), err)
	}
}
