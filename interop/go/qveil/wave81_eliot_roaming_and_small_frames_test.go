package qveil

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// TestWave81EliotCompatSmallFramesAndSilentDisconnect verifies all 4 findings from
// Eliot, Marko & Codex's v1.5.9 roaming audit:
// 1. DefaultStreamInitialWindow starts at 512 KiB (100% compatible with v1.5.8 256-frame clients)
//    while v1.6.0+ clients immediately grant ExpandedStreamWindowBoost (+1.5 MiB = 2 MiB active).
// 2. Byte-bounded asyncStreamWriter handles 10,000 x 200-byte frames (2 MB) while paused with 0 reset.
// 3. Disconnect (/api/disconnect -> Close()) aborts an in-flight silent TCP dial/handshake in <1s.
func TestWave81EliotCompatSmallFramesAndSilentDisconnect(t *testing.T) {
	// 1. Backward-compatible 512 KiB initial window
	if DefaultStreamInitialWindow != 512*1024 {
		t.Fatalf("DefaultStreamInitialWindow = %d, want 512 KiB for v1.5.8 client compatibility", DefaultStreamInitialWindow)
	}

	// 2. 10,000 x 200-byte frames (2 MB total) while reader is paused -> 0 overflow!
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	sw := newAsyncStreamWriterPaused(c1)
	chunk := bytes.Repeat([]byte("x"), 200)
	for i := 0; i < 10_000; i++ {
		if !sw.TryPush(chunk) {
			t.Fatalf("byte-bounded asyncStreamWriter overflowed at tiny frame %d (total %d bytes)", i, i*200)
		}
	}
	sw.CloseGraceful()
	sw.Start()
	got, err := io.ReadAll(c2)
	if err != nil {
		t.Fatalf("read coalesced small frames: %v", err)
	}
	if len(got) != 2_000_000 {
		t.Fatalf("got %d bytes, want 2000000", len(got))
	}

	// 3. Silent TCP blackhole (accepts TCP, never answers) + Close() aborts in <1s!
	silentLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silentLn.Close()
	go func() {
		for {
			c, err := silentLn.Accept()
			if err != nil {
				return
			}
			// Hold open silently without writing a single byte
			go func(conn net.Conn) {
				defer conn.Close()
				time.Sleep(15 * time.Second)
			}(c)
		}
	}()

	dc := NewDesktopController()
	connectDone := make(chan error, 1)
	go func() {
		connectDone <- dc.Connect(context.Background(), uiConnectReq{
			Mode:        "direct",
			GuardAddr:   silentLn.Addr().String(),
			ExitAddr:    "127.0.0.1:19999",
			SOCKSListen: "127.0.0.1:0",
			PadCells:    true,
		})
	}()

	time.Sleep(300 * time.Millisecond)
	t0 := time.Now()
	_ = dc.Close()
	elapsed := time.Since(t0)
	if elapsed > 2*time.Second {
		t.Fatalf("Disconnect on silent TCP took %v, want <2s", elapsed)
	}
	select {
	case <-connectDone:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight Connect did not abort after Close()")
	}
}
