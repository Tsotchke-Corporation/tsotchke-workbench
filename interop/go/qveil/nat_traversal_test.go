package qveil

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestSTUNReflexiveDiscoveryAndUDPHolePunch(t *testing.T) {
	// 1. Mock RFC 5389 STUN server returning XOR-MAPPED-ADDRESS
	stunLn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock STUN: %v", err)
	}
	defer stunLn.Close()

	go func() {
		buf := make([]byte, 256)
		n, clientAddr, err := stunLn.ReadFromUDP(buf)
		if err != nil || n < 20 {
			return
		}
		// Build RFC 5389 Binding Success Response with XOR-MAPPED-ADDRESS (12 bytes attr)
		resp := make([]byte, 20+12)
		binary.BigEndian.PutUint16(resp[0:2], stunBindingSuccessResp)
		binary.BigEndian.PutUint16(resp[2:4], 12)
		binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
		copy(resp[8:20], buf[8:20])
		binary.BigEndian.PutUint16(resp[20:22], stunAttrXorMappedAddr)
		binary.BigEndian.PutUint16(resp[22:24], 8)
		resp[25] = 0x01 // IPv4
		xPort := uint16(clientAddr.Port) ^ uint16(stunMagicCookie>>16)
		binary.BigEndian.PutUint16(resp[26:28], xPort)
		ip4 := clientAddr.IP.To4()
		var cookie [4]byte
		binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)
		for i := 0; i < 4; i++ {
			resp[28+i] = ip4[i] ^ cookie[i]
		}
		_, _ = stunLn.WriteToUDP(resp, clientAddr)
	}()

	peerA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen peerA: %v", err)
	}
	defer peerA.Close()

	refl, err := DiscoverReflexiveAddr(context.Background(), peerA, stunLn.LocalAddr().String())
	if err != nil {
		t.Fatalf("DiscoverReflexiveAddr failed: %v", err)
	}
	wantA := peerA.LocalAddr().(*net.UDPAddr)
	if !refl.IP.Equal(wantA.IP) || refl.Port != wantA.Port {
		t.Fatalf("reflexive mismatch: got %v want %v", refl, wantA)
	}

	// 2. Simultaneous bidirectional UDP hole punch between peerA and peerB
	peerB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen peerB: %v", err)
	}
	defer peerB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- PunchUDPHole(ctx, peerB, peerA.LocalAddr().(*net.UDPAddr), "session-token-9474")
	}()
	if err := PunchUDPHole(ctx, peerA, peerB.LocalAddr().(*net.UDPAddr), "session-token-9474"); err != nil {
		t.Fatalf("peerA PunchUDPHole failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("peerB PunchUDPHole failed: %v", err)
	}
}
