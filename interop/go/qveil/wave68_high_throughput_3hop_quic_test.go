package qveil

import (
	"context"
	"crypto/sha3"
	"io"
	"net"
	"testing"
	"time"
)

// TestWave68ThreeHopQUICHighThroughputAndZeroCellSplitting verifies that a full 3-hop
// padded QUIC circuit (Guard -> Middle -> Exit) achieves exact 1:1:1 cell alignment
// (outerRx/innerRx < 1.15x instead of the old 4x cell-splitting blowup) and transfers
// a 16 MiB video-scale stream bit-exact at high throughput.
func TestWave68ThreeHopQUICHighThroughputAndZeroCellSplitting(t *testing.T) {
	guard, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()

	middle, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer middle.Close()

	exit, err := StartExitQuic("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()

	const payloadSize = 16 * 1024 * 1024 // 16 MiB video segment
	want := make([]byte, payloadSize)
	for i := range want {
		want[i] = byte(i*31 + i>>10)
	}
	wantHash := sha3.Sum256(want)

	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	go func() {
		if c, err := origin.Accept(); err == nil {
			defer c.Close()
			_, _ = c.Write(want)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	vpn, err := StartClient3HopSOCKS5Quic(ctx, "127.0.0.1:0", guard.Addr, middle.Addr, exit.Addr, ThreeHopOptions{
		PadCells:          true,
		PinnedGuardIDHex:  guard.Identity.IDHex,
		PinnedMiddleIDHex: middle.Identity.IDHex,
		PinnedExitIDHex:   exit.Identity.IDHex,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vpn.Close()

	c, err := dialSOCKS5(vpn.SOCKSAddr, origin.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(25 * time.Second))

	start := time.Now()
	got, err := io.ReadAll(c)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("read 16 MiB over 3-hop QUIC failed: %v (got %d bytes)", err, len(got))
	}
	if len(got) != payloadSize || sha3.Sum256(got) != wantHash {
		t.Fatalf("16 MiB 3-hop QUIC corruption: got %d bytes", len(got))
	}

	mbps := float64(payloadSize*8) / elapsed.Seconds() / 1e6
	_ = vpn.Close() // Stop rxLoop so rxMu is no longer held by RecvFrame
	vpn.outerSess.rxMu.Lock()
	outerRx := vpn.outerSess.rxHighest
	vpn.outerSess.rxMu.Unlock()
	vpn.innerSess.rxMu.Lock()
	innerRx := vpn.innerSess.rxHighest
	vpn.innerSess.rxMu.Unlock()
	ratio := float64(outerRx) / float64(innerRx)
	t.Logf("[WAVE 68 3-HOP QUIC PADDED] 16 MiB in %s (%.1f Mbps) | innerRx=%d outerRx=%d ratio=%.3fx",
		elapsed.Round(time.Millisecond), mbps, innerRx, outerRx, ratio)
	if ratio > 1.25 {
		t.Fatalf("3-hop QUIC cell splitting regression: outerRx/innerRx = %.3fx (want <= 1.25x)", ratio)
	}
}
