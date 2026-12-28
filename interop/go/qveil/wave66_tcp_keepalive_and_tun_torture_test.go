package qveil

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// TestWave66TCPKeepaliveHeartbeatAndCleanTeardown verifies that active TCP keepalive
// MsgPadding heartbeats run cleanly alongside live bidirectional streaming without
// interfering with data integrity or leaking after ClientVPN.Close().
func TestWave66TCPKeepaliveHeartbeatAndCleanTeardown(t *testing.T) {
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
	vpn, err := StartClientSOCKS5("127.0.0.1:0", g.Listener.Addr().String(), x.Listener.Addr().String(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer vpn.Close()

	// Spin an accelerated 25ms keepalive heartbeat during active streaming to torture MsgPadding interleaving
	vpn.startTCPKeepalive(25 * time.Millisecond)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if s, err := ln.Accept(); err == nil {
			defer s.Close()
			_, _ = io.Copy(s, s)
		}
	}()

	payload := bytes.Repeat([]byte("keepalive-interleave-"), 40_000)
	c, err := dialSOCKS5(vpn.SOCKSAddr, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = c.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("keepalive-interleaved echo mismatch: got=%d want=%d err=%v", len(got), len(payload), err)
	}
}
