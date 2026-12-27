package qveil

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

func TestL3TCPStackAndIPv6FailClosed(t *testing.T) {
	// 1. Start local TCP echo server to test real Layer-3 IPv4/TCP NAT inside Q-Veil
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer echoLn.Close()
	echoPort := uint16(echoLn.Addr().(*net.TCPAddr).Port)
	go func() {
		c, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 256)
		n, err := c.Read(buf)
		if err == nil && n > 0 {
			_, _ = c.Write(append([]byte("ECHO:"), buf[:n]...))
		}
	}()

	// 2. Establish QIP-01 session between client and exit L3NATRouter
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

	clientIP := net.IPv4(10, 77, 0, 2)
	targetIP := net.IPv4(127, 0, 0, 1)
	clientPort := uint16(45123)

	// 3. Send an IPv6 packet -> must be fail-closed dropped & counted (zero IPv6 leak)
	ipv6Pkt := make([]byte, 40)
	ipv6Pkt[0] = 0x60 // IPv6 version 6
	if err := clientSess.SendFrame(MsgIPPacket, 0, ipv6Pkt); err != nil {
		t.Fatalf("send ipv6: %v", err)
	}

	// 4. Send TCP SYN -> expect SYN-ACK
	syn := BuildIPv4TCPPacket(clientIP, targetIP, clientPort, echoPort, 1000, 0, tcpFlagSYN, 65535, nil)
	if err := clientSess.SendFrame(MsgIPPacket, 0, syn); err != nil {
		t.Fatalf("send SYN: %v", err)
	}
	mt, _, pkt, _, err := clientSess.RecvFrame()
	if err != nil || mt != MsgIPPacket || len(pkt) < 40 {
		t.Fatalf("expected SYN-ACK, got mt=%d len=%d err=%v", mt, len(pkt), err)
	}
	if pkt[9] != 6 || pkt[33] != (tcpFlagSYN|tcpFlagACK) {
		t.Fatalf("expected TCP SYN-ACK, got proto=%d flags=0x%x", pkt[9], pkt[33])
	}
	srvSeq := binary.BigEndian.Uint32(pkt[24:28])
	ackNum := binary.BigEndian.Uint32(pkt[28:32])
	if ackNum != 1001 {
		t.Fatalf("expected ack=1001, got %d", ackNum)
	}

	// 5. Send TCP PSH+ACK payload -> expect ACK + echoed PSH+ACK data
	msg := []byte("QVEIL-L3-TCP-OK")
	psh := BuildIPv4TCPPacket(clientIP, targetIP, clientPort, echoPort, 1001, srvSeq+1, tcpFlagPSH|tcpFlagACK, 65535, msg)
	if err := clientSess.SendFrame(MsgIPPacket, 0, psh); err != nil {
		t.Fatalf("send PSH: %v", err)
	}
	var gotData []byte
	for i := 0; i < 4 && len(gotData) == 0; i++ {
		_, _, rp, _, rErr := clientSess.RecvFrame()
		if rErr != nil {
			t.Fatalf("recv reply: %v", rErr)
		}
		if len(rp) > 40 {
			gotData = append(gotData, rp[40:]...)
		}
	}
	if !bytes.Equal(gotData, []byte("ECHO:QVEIL-L3-TCP-OK")) {
		t.Fatalf("unexpected L3 TCP echo: %q", string(gotData))
	}
	if router.IPv6Blocked.Load() != 1 {
		t.Fatalf("expected IPv6Blocked == 1, got %d", router.IPv6Blocked.Load())
	}
}
