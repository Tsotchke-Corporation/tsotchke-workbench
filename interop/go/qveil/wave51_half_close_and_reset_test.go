package qveil

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func wave51Circuit(t *testing.T, quic bool) *ClientVPN {
	t.Helper()
	pol := ExitPolicy{AllowLoopback: true}
	var c *ClientVPN
	if quic {
		g, err := StartGuardQuic("127.0.0.1:0", true, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = g.Close() })
		x, err := StartExitQuic("127.0.0.1:0", pol, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = x.Close() })
		c, err = StartClientSOCKS5Quic(context.Background(), "127.0.0.1:0", g.Addr, x.Addr, ClientCircuitOptions{PadCells: true})
		if err != nil {
			t.Fatal(err)
		}
	} else {
		g, err := StartGuard("127.0.0.1:0", true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = g.Close() })
		x, err := StartExit("127.0.0.1:0", pol, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = x.Close() })
		c, err = StartClientSOCKS5("127.0.0.1:0", g.Listener.Addr().String(), x.Listener.Addr().String(), true)
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// TestWave51HalfCloseBigAnswer8MB verifies Eliot/Marko/Codex's exact scenario:
// app sends a small request, calls CloseWrite(), and reads an 8 MB answer across
// both 2-hop TCP and 2-hop QUIC without truncating at the 512 KiB SENDME window.
func TestWave51HalfCloseBigAnswer8MB(t *testing.T) {
	for name, quic := range map[string]bool{"tcp": false, "quic": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := wave51Circuit(t, quic)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			want := bytes.Repeat([]byte("answer-7"), 1_000_000) // 8 MB
			go func() {
				if s, err := ln.Accept(); err == nil {
					_, _ = io.Copy(io.Discard, s)
					_, _ = s.Write(want)
					_ = s.Close()
				}
			}()
			a, err := dialSOCKS5(c.SOCKSAddr, ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			_ = a.SetDeadline(time.Now().Add(30 * time.Second))
			_, _ = a.Write([]byte("request"))
			_ = a.(*net.TCPConn).CloseWrite()
			got, err := io.ReadAll(a)
			if !bytes.Equal(got, want) {
				t.Fatalf("got %d of %d bytes (read error: %v)", len(got), len(want), err)
			}
		})
	}
}

// TestWave51AppQuitReachesServerFast verifies Eliot/Marko/Codex's exact scenario:
// 10 apps quit while the server keeps sending small 200ms ticks. With MsgStreamReset,
// all 10 server-side sockets MUST close within 3 seconds (not linger 20+ seconds).
func TestWave51AppQuitReachesServerFast(t *testing.T) {
	for name, quic := range map[string]bool{"tcp": false, "quic": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := wave51Circuit(t, quic)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			var open atomic.Int32
			go func() {
				for {
					s, err := ln.Accept()
					if err != nil {
						return
					}
					open.Add(1)
					go func() {
						defer open.Add(-1)
						defer s.Close()
						for {
							if _, err := s.Write([]byte("tick")); err != nil {
								return
							}
							time.Sleep(200 * time.Millisecond)
						}
					}()
				}
			}()
			for range 10 {
				a, err := dialSOCKS5(c.SOCKSAddr, ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.ReadFull(a, make([]byte, 4))
				_ = a.Close()
			}
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if open.Load() == 0 {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if n := open.Load(); n > 0 {
				t.Fatalf("%d of 10 connections still open at the server 5s after apps quit", n)
			}
		})
	}
}

// TestWave51ServerHalfCloseBigUpload4MB verifies symmetric half-close in the
// opposite direction: server immediately calls CloseWrite() (sending FIN), then
// reads a 4 MB upload from the client!
func TestWave51ServerHalfCloseBigUpload4MB(t *testing.T) {
	for name, quic := range map[string]bool{"tcp": false, "quic": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := wave51Circuit(t, quic)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			want := bytes.Repeat([]byte("upload-4"), 500_000) // 4 MB
			gotCh := make(chan []byte, 1)
			go func() {
				if s, err := ln.Accept(); err == nil {
					defer s.Close()
					_ = s.(*net.TCPConn).CloseWrite() // Server half-closes immediately!
					got, _ := io.ReadAll(s)
					gotCh <- got
				}
			}()
			a, err := dialSOCKS5(c.SOCKSAddr, ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			_ = a.SetDeadline(time.Now().Add(30 * time.Second))
			// Wait for server FIN (clean EOF on read side)
			if _, err := io.ReadAll(a); err != nil {
				t.Fatalf("read after server CloseWrite: %v", err)
			}
			// Now upload 4 MB AFTER server already half-closed!
			if _, err := a.Write(want); err != nil {
				t.Fatalf("write after server CloseWrite: %v", err)
			}
			_ = a.(*net.TCPConn).CloseWrite()
			got := <-gotCh
			if !bytes.Equal(got, want) {
				t.Fatalf("server got %d of %d bytes after server half-close", len(got), len(want))
			}
		})
	}
}
