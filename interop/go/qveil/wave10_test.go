package qveil

import (
	"bytes"
	"net"
	"testing"
)

func TestLengthPrefixedPacketConnAndTUNPumpEndToEnd(t *testing.T) {
	// Pair 1: simulated Android VpnService <-> libqveil_engine.so loopback L3 stream
	androidSide, engineSide := net.Pipe()
	defer androidSide.Close()
	defer engineSide.Close()

	androidPkt := NewLengthPrefixedPacketConn(androidSide)
	enginePkt := NewLengthPrefixedPacketConn(engineSide)

	// Pair 2: real QIP-01 session between Client TUNPump and Exit L3NATRouter
	initID, _ := GenerateScopedIdentity("vpn_client")
	exitID, _ := GenerateScopedIdentity("exit_relay")
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var exitSess *Session
	done := make(chan error, 1)
	go func() {
		var hErr error
		exitSess, hErr = HandshakeResponder(c2, exitID, true)
		done <- hErr
	}()
	clientSess, err := HandshakeInitiator(c1, initID, true)
	if err != nil {
		t.Fatalf("HandshakeInitiator: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("HandshakeResponder: %v", err)
	}

	router := StartL3NATRouter(exitSess, "10.77.0.1", ExitPolicy{AllowLoopback: true})
	defer router.Close()

	pump, err := StartTUNPump(enginePkt, clientSess)
	if err != nil {
		t.Fatalf("StartTUNPump: %v", err)
	}
	defer pump.Close()

	// 1. IPv6 packet from Android TUN must be dropped fail-closed before hitting the wire
	ipv6Pkt := make([]byte, 40)
	ipv6Pkt[0] = 0x60
	if _, err := androidPkt.Write(ipv6Pkt); err != nil {
		t.Fatalf("write ipv6: %v", err)
	}

	// 2. IPv4 ICMP Echo Request to 10.77.0.1 must traverse LengthPrefixedPacketConn -> QIP-01 -> Exit L3NATRouter -> reply!
	ping := BuildIPv4ICMPEcho(net.IPv4(10, 77, 0, 2), net.IPv4(10, 77, 0, 1), 8, 99, 1, []byte("QVEIL-ANDROID-L3"))
	if _, err := androidPkt.Write(ping); err != nil {
		t.Fatalf("write icmp: %v", err)
	}
	buf := make([]byte, 2048)
	n, err := androidPkt.Read(buf)
	if err != nil {
		t.Fatalf("read icmp reply: %v", err)
	}
	if n < 28 || buf[9] != 1 || buf[20] != 0 || !bytes.Contains(buf[:n], []byte("QVEIL-ANDROID-L3")) {
		t.Fatalf("unexpected ICMP reply: len=%d proto=%d type=%d", n, buf[9], buf[20])
	}
	if pump.IPv6Dropped.Load() != 1 || pump.TxPackets.Load() < 1 || pump.RxPackets.Load() < 1 {
		t.Fatalf("unexpected TUN pump counters: ipv6=%d tx=%d rx=%d", pump.IPv6Dropped.Load(), pump.TxPackets.Load(), pump.RxPackets.Load())
	}
}
