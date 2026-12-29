package qveil

import (
	"bytes"
	"context"
	"io"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"
)

// TestWave82DeepAdversarialChaosAndLeakAudit stress-tests:
// 1. Silent UDP blackhole + /api/disconnect aborts QUIC 3-hop dial in <1.5s.
// 2. 50-stream multiplex storm (1 completely stalled reader + 49 active fast streams): zero HoL blocking.
// 3. Goroutine leak audit: NumGoroutine returns near baseline after 50 streams + vpn.Close().
func TestWave82DeepAdversarialChaosAndLeakAudit(t *testing.T) {
	// 1. Silent UDP blackhole (drops all packets) -> DesktopController.Close() aborts in <1.5s
	udpBlackhole, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpBlackhole.Close()

	dc := NewDesktopController()
	connDone := make(chan error, 1)
	go func() {
		connDone <- dc.Connect(context.Background(), uiConnectReq{
			Mode:        "quic3hop",
			GuardAddr:   udpBlackhole.LocalAddr().String(),
			MiddleAddr:  "127.0.0.1:19998",
			ExitAddr:    "127.0.0.1:19999",
			SOCKSListen: "127.0.0.1:0",
			PadCells:    true,
		})
	}()
	time.Sleep(300 * time.Millisecond)
	t0 := time.Now()
	_ = dc.Close()
	if elapsed := time.Since(t0); elapsed > 1500*time.Millisecond {
		t.Fatalf("QUIC 3-hop Disconnect on silent UDP took %v, want <1.5s", elapsed)
	}
	select {
	case <-connDone:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("in-flight QUIC 3-hop Connect did not abort after Close()")
	}

	// 2. 50-stream multiplex storm: 1 stalled stream + 49 fast streams (zero HoL blocking) + goroutine leak audit
	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	g, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	x, err := StartExit("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, true)
	if err != nil {
		g.Close()
		t.Fatal(err)
	}
	vpn, err := StartClientSOCKS5("127.0.0.1:0", g.Listener.Addr().String(), x.Listener.Addr().String(), true)
	if err != nil {
		g.Close()
		x.Close()
		t.Fatal(err)
	}

	// Target server: sends 2 MiB on "stalled" request or 64 KiB on "fast" request
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fastPayload := bytes.Repeat([]byte("F"), 64*1024)
	stallPayload := bytes.Repeat([]byte("S"), 2*1024*1024)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var mode [1]byte
				if _, err := io.ReadFull(conn, mode[:]); err != nil {
					return
				}
				if mode[0] == 'S' {
					_, _ = conn.Write(stallPayload)
				} else {
					_, _ = conn.Write(fastPayload)
				}
			}(c)
		}
	}()

	// Open 1 stalled stream that NEVER reads
	stalledConn, err := dialSOCKS5(vpn.SOCKSAddr, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = stalledConn.Write([]byte{'S'})
	time.Sleep(150 * time.Millisecond)

	// Open 49 concurrent fast streams — ALL 49 MUST complete rapidly with zero HoL blocking!
	var wg sync.WaitGroup
	errCh := make(chan error, 49)
	for i := 0; i < 49; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := dialSOCKS5(vpn.SOCKSAddr, ln.Addr().String())
			if err != nil {
				errCh <- err
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			if _, err := c.Write([]byte{'F'}); err != nil {
				errCh <- err
				return
			}
			got, err := io.ReadAll(c)
			if err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, fastPayload) {
				errCh <- io.ErrUnexpectedEOF
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("fast stream failed while stalled stream active (HoL bug): %v", e)
	}

	_ = stalledConn.Close()
	_ = ln.Close()
	_ = vpn.Close()
	_ = g.Close()
	_ = x.Close()

	// Wait for watchdogs (500ms tick) + goroutine cleanup and assert no leak
	time.Sleep(900 * time.Millisecond)
	runtime.GC()
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+12 {
		t.Fatalf("goroutine leak detected: before=%d after=%d (delta=%d)", baseGoroutines, afterGoroutines, afterGoroutines-baseGoroutines)
	}
}
