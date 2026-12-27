package qveil

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func wave53EndingVPN(t *testing.T, quic bool) (c *ClientVPN, cut func()) {
	t.Helper()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	pol := ExitPolicy{AllowLoopback: true}
	if quic {
		g, err := StartGuardQuic("127.0.0.1:0", true, nil)
		must(err)
		t.Cleanup(func() { _ = g.Close() })
		x, err := StartExitQuic("127.0.0.1:0", pol, true)
		must(err)
		t.Cleanup(func() { _ = x.Close() })
		c, err = StartClientSOCKS5Quic(context.Background(), "127.0.0.1:0", g.Addr, x.Addr, ClientCircuitOptions{PadCells: true})
		must(err)
		t.Cleanup(func() { _ = c.Close() })
		return c, nil
	}
	g, err := StartGuard("127.0.0.1:0", true)
	must(err)
	t.Cleanup(func() { _ = g.Close() })
	x, err := StartExit("127.0.0.1:0", pol, true)
	must(err)
	t.Cleanup(func() { _ = x.Close() })
	p, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	t.Cleanup(func() { _ = p.Close() })
	var mu sync.Mutex
	var links []net.Conn
	go func() {
		for {
			a, err := p.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp", g.Listener.Addr().String())
			if err != nil {
				_ = a.Close()
				return
			}
			mu.Lock()
			links = append(links, a, b)
			mu.Unlock()
			go func() { _, _ = io.Copy(a, b); _ = a.Close() }()
			go func() { _, _ = io.Copy(b, a); _ = b.Close() }()
		}
	}()
	c, err = StartClientSOCKS5("127.0.0.1:0", p.Addr().String(), x.Listener.Addr().String(), true)
	must(err)
	t.Cleanup(func() { _ = c.Close() })
	return c, func() {
		mu.Lock()
		defer mu.Unlock()
		for _, l := range links {
			_ = l.Close()
		}
	}
}

func wave53EndingServer(t *testing.T, serve func(*net.TCPConn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(s.(*net.TCPConn))
		}
	}()
	return ln.Addr().String()
}

// 1. Server crashes (TCP RST) mid-download: app MUST receive an error, NEVER clean EOF.
func TestWave53ServerCrashMidDownloadGivesError(t *testing.T) {
	for name, quic := range map[string]bool{"tcp": false, "quic": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, _ := wave53EndingVPN(t, quic)
			addr := wave53EndingServer(t, func(s *net.TCPConn) {
				_, _ = s.Write(make([]byte, 1_000_000))
				time.Sleep(700 * time.Millisecond)
				_ = s.SetLinger(0)
				_ = s.Close()
			})
			a, err := dialSOCKS5(c.SOCKSAddr, addr)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			_ = a.SetDeadline(time.Now().Add(15 * time.Second))
			if n, err := io.Copy(io.Discard, a); err == nil {
				t.Fatalf("server crashed after %d bytes, but app saw a normal EOF", n)
			}
		})
	}
}

// 2. VPN link drops mid-download: app MUST receive an error (TCP RST), NEVER clean EOF.
func TestWave53VPNLinkDropMidDownloadGivesError(t *testing.T) {
	c, cut := wave53EndingVPN(t, false)
	addr := wave53EndingServer(t, func(s *net.TCPConn) {
		for {
			if _, err := s.Write(make([]byte, 10_000)); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	a, err := dialSOCKS5(c.SOCKSAddr, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	_ = a.SetDeadline(time.Now().Add(15 * time.Second))
	time.AfterFunc(1*time.Second, cut)
	if n, err := io.Copy(io.Discard, a); err == nil {
		t.Fatalf("VPN link dropped after %d bytes, but app saw a normal EOF", n)
	}
}

// 3. Fast server speaks first and hangs up immediately: 200/200 MUST succeed on TCP & QUIC.
func TestWave53FastServerSpeaksFirstAndCloses200x(t *testing.T) {
	for name, quic := range map[string]bool{"tcp": false, "quic": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, _ := wave53EndingVPN(t, quic)
			addr := wave53EndingServer(t, func(s *net.TCPConn) {
				_, _ = s.Write([]byte("hello"))
				_ = s.Close()
			})
			refused, empty := 0, 0
			for range 200 {
				a, err := dialSOCKS5(c.SOCKSAddr, addr)
				if err != nil {
					refused++
					continue
				}
				_ = a.SetDeadline(time.Now().Add(5 * time.Second))
				if b, _ := io.ReadAll(a); string(b) != "hello" {
					empty++
				}
				_ = a.Close()
			}
			if refused+empty > 0 {
				t.Fatalf("of 200 tries, %d could not connect and %d got no answer", refused, empty)
			}
		})
	}
}

// 4. Client half-closes (CloseWrite), server writes 500 KB then crashes (RST):
// app MUST get an error, NEVER a false clean EOF!
func TestWave53HalfCloseThenServerCrashGivesError(t *testing.T) {
	for name, quic := range map[string]bool{"tcp": false, "quic": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, _ := wave53EndingVPN(t, quic)
			addr := wave53EndingServer(t, func(s *net.TCPConn) {
				_, _ = io.Copy(io.Discard, s)
				_, _ = s.Write(bytes.Repeat([]byte("x"), 500_000))
				time.Sleep(400 * time.Millisecond)
				_ = s.SetLinger(0)
				_ = s.Close()
			})
			a, err := dialSOCKS5(c.SOCKSAddr, addr)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			_ = a.SetDeadline(time.Now().Add(15 * time.Second))
			_, _ = a.Write([]byte("req"))
			_ = a.(*net.TCPConn).CloseWrite()
			if n, err := io.Copy(io.Discard, a); err == nil {
				t.Fatalf("server crashed after %d bytes post-half-close, but app saw normal EOF", n)
			}
		})
	}
}

// 5. Anticipated edge case: client app crashes (TCP RST) mid-upload;
// server MUST receive an error (TCP RST), NEVER a false clean EOF!
func TestWave53ClientCrashMidUploadGivesServerError(t *testing.T) {
	for name, quic := range map[string]bool{"tcp": false, "quic": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, _ := wave53EndingVPN(t, quic)
			srvErrCh := make(chan error, 1)
			addr := wave53EndingServer(t, func(s *net.TCPConn) {
				defer s.Close()
				_, err := io.Copy(io.Discard, s)
				srvErrCh <- err
			})
			a, err := dialSOCKS5(c.SOCKSAddr, addr)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = a.Write(make([]byte, 200_000))
			time.Sleep(250 * time.Millisecond)
			_ = a.(*net.TCPConn).SetLinger(0)
			_ = a.Close()

			select {
			case err := <-srvErrCh:
				if err == nil {
					t.Fatal("client crashed (RST) mid-upload, but server saw a normal EOF")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("server timed out waiting for client crash RST")
			}
		})
	}
}
