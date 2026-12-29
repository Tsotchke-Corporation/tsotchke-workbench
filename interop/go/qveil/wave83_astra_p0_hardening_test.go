package qveil

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// TestWave83AstraP0Hardening verifies:
// 1. Unauthenticated 4-byte UDP probes to Guard/Exit are rejected (zero route hijack/reflection).
// 2. 2048-packet RFC 6479 sliding replay window accepts 500-pkt out-of-order UDP and rejects replays.
// 3. ClientUDPFastPath.Rebind() seamlessly migrates UDP fast-path after Wi-Fi<->5G roaming.
func TestWave83AstraP0Hardening(t *testing.T) {
	// Establish a real QIP-01 session pair
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	idA, err := GenerateScopedIdentity("client")
	if err != nil {
		t.Fatal(err)
	}
	idB, err := GenerateScopedIdentity("exit")
	if err != nil {
		t.Fatal(err)
	}

	var sessA, sessB *Session
	errCh := make(chan error, 1)
	go func() {
		var rErr error
		sessB, rErr = HandshakeResponder(c2, idB, true)
		errCh <- rErr
	}()
	sessA, err = HandshakeInitiator(c1, idA, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	defer sessA.Close()
	defer sessB.Close()

	// 1. 2048-packet RFC 6479 out-of-order acceptance + replay rejection
	dgrams := make([][]byte, 600)
	for i := range dgrams {
		dg, err := sessA.SealDatagram([]byte{0x45, 0, 0, 20, byte(i), byte(i >> 8)})
		if err != nil {
			t.Fatal(err)
		}
		dgrams[i] = dg
	}
	// Deliver packet #599 first, then packet #100 (diff = 499, way beyond old 64-pkt window!)
	if _, err := sessB.OpenDatagram(dgrams[599]); err != nil {
		t.Fatalf("open seq 600: %v", err)
	}
	pt100, err := sessB.OpenDatagram(dgrams[100])
	if err != nil {
		t.Fatalf("open out-of-order seq 101 inside 2048-pkt window failed: %v", err)
	}
	if pt100[4] != 100 {
		t.Fatalf("unexpected payload byte %d", pt100[4])
	}
	// Exact replay of seq 101 MUST be rejected
	if _, err := sessB.OpenDatagram(dgrams[100]); err == nil {
		t.Fatal("replay of seq 101 was not rejected")
	}

	// 2. Unauthenticated 4-byte UDP spoofed probes to Guard & Exit are rejected (zero hijack!)
	exitFP, err := StartExitUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer exitFP.Close()
	guardFP, err := StartGuardUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer guardFP.Close()

	gotExit := make(chan []byte, 4)
	exitRID, isReady, _, unregExit := exitFP.RegisterSession(sessB, func(p []byte) {
		gotExit <- append([]byte(nil), p...)
	})
	defer unregExit()

	clientRID, err := guardFP.RegisterRoute(exitFP.Addr, exitRID)
	if err != nil {
		t.Fatal(err)
	}
	defer guardFP.UnregisterRoute(clientRID)

	// Attacker sends unauthenticated 4-byte probe directly to Guard & Exit
	atk, err := net.Dial("udp", guardFP.Addr)
	if err != nil {
		t.Fatal(err)
	}
	var spoof4 [4]byte
	binary.BigEndian.PutUint32(spoof4[:], clientRID)
	_, _ = atk.Write(spoof4[:])
	_ = atk.Close()

	atkExit, err := net.Dial("udp", exitFP.Addr)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(spoof4[:], exitRID)
	_, _ = atkExit.Write(spoof4[:])
	_ = atkExit.Close()

	time.Sleep(80 * time.Millisecond)
	if guardFP.FwdUpPkts.Load() != 0 {
		t.Fatalf("Guard forwarded unauthenticated 4-byte spoofed probe! FwdUpPkts=%d", guardFP.FwdUpPkts.Load())
	}
	if isReady() {
		t.Fatal("Exit learned guardAddr from unauthenticated 4-byte spoofed probe!")
	}

	// 3. Authenticated ClientUDPFastPath + Rebind() works seamlessly!
	clientFP, err := DialClientUDPFastPath(guardFP.Addr, clientRID, sessA, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clientFP.Close()

	deadline := time.Now().Add(2 * time.Second)
	for !isReady() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !isReady() {
		t.Fatal("Exit did not authenticate 0-byte AEAD keepalive probe")
	}

	// Simulate Wi-Fi -> 5G socket migration via Rebind()
	if err := clientFP.Rebind(); err != nil {
		t.Fatalf("ClientUDPFastPath.Rebind failed: %v", err)
	}
	wantPkt := bytes.Repeat([]byte{0x45, 0x00, 0xAB, 0xCD}, 32)
	if err := clientFP.SendIPPacket(wantPkt); err != nil {
		t.Fatalf("SendIPPacket after Rebind: %v", err)
	}
	select {
	case got := <-gotExit:
		if !bytes.Equal(got, wantPkt) {
			t.Fatal("payload mismatch after Rebind")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Exit did not receive L3 packet after ClientUDPFastPath.Rebind()")
	}
}
