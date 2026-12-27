package qveil

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// RFC 5389 STUN constants for zero-dependency NAT reflexive endpoint discovery
// (enables residential/desktop OverlayNode peers to punch through NAT for P2P mesh routing).
const (
	stunMagicCookie         uint32 = 0x2112A442
	stunBindingRequest      uint16 = 0x0001
	stunBindingSuccessResp  uint16 = 0x0101
	stunAttrMappedAddress   uint16 = 0x0001
	stunAttrXorMappedAddr   uint16 = 0x0020
)

// BuildSTUNBindingRequest constructs a minimal 20-byte RFC 5389 STUN Binding Request
// with a cryptographically random 96-bit transaction ID.
func BuildSTUNBindingRequest() (pkt []byte, txID [12]byte, err error) {
	if _, err = rand.Read(txID[:]); err != nil {
		return nil, txID, err
	}
	pkt = make([]byte, 20)
	binary.BigEndian.PutUint16(pkt[0:2], stunBindingRequest)
	binary.BigEndian.PutUint16(pkt[2:4], 0) // Message length = 0
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	return pkt, txID, nil
}

// ParseSTUNBindingResponse verifies the RFC 5389 magic cookie + transaction ID and extracts
// the peer's public reflexive (IP, Port) from XOR-MAPPED-ADDRESS (or MAPPED-ADDRESS fallback).
func ParseSTUNBindingResponse(pkt []byte, expectedTxID [12]byte) (*net.UDPAddr, error) {
	if len(pkt) < 20 {
		return nil, errors.New("truncated STUN response")
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != stunBindingSuccessResp {
		return nil, errors.New("not a STUN Binding Success Response")
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != stunMagicCookie {
		return nil, errors.New("invalid STUN magic cookie")
	}
	for i := 0; i < 12; i++ {
		if pkt[8+i] != expectedTxID[i] {
			return nil, errors.New("STUN transaction ID mismatch")
		}
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if 20+msgLen > len(pkt) {
		return nil, errors.New("truncated STUN attributes")
	}

	var fallback *net.UDPAddr
	off := 20
	end := 20 + msgLen
	for off+4 <= end {
		attrType := binary.BigEndian.Uint16(pkt[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		off += 4
		if off+attrLen > end {
			break
		}
		val := pkt[off : off+attrLen]
		// Attributes are padded to 4-byte boundaries
		pad := (4 - (attrLen % 4)) % 4
		off += attrLen + pad

		switch attrType {
		case stunAttrXorMappedAddr:
			if len(val) >= 8 && val[1] == 0x01 { // IPv4
				xPort := binary.BigEndian.Uint16(val[2:4]) ^ uint16(stunMagicCookie>>16)
				var ip [4]byte
				var cookie [4]byte
				binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)
				for i := 0; i < 4; i++ {
					ip[i] = val[4+i] ^ cookie[i]
				}
				return &net.UDPAddr{IP: net.IP(ip[:]), Port: int(xPort)}, nil
			}
		case stunAttrMappedAddress:
			if len(val) >= 8 && val[1] == 0x01 {
				port := binary.BigEndian.Uint16(val[2:4])
				ip := append([]byte(nil), val[4:8]...)
				fallback = &net.UDPAddr{IP: net.IP(ip), Port: int(port)}
			}
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	return nil, errors.New("STUN response missing XOR-MAPPED-ADDRESS")
}

// DiscoverReflexiveAddr probes an RFC 5389 STUN server over an existing UDP socket so the same
// local port mapping can be reused for simultaneous UDP hole-punching in P2P OverlayNode mode.
func DiscoverReflexiveAddr(ctx context.Context, conn *net.UDPConn, stunServer string) (*net.UDPAddr, error) {
	if conn == nil {
		return nil, errors.New("nil UDPConn")
	}
	if stunServer == "" {
		stunServer = "stun.cloudflare.com:3478"
	}
	raddr, err := net.ResolveUDPAddr("udp4", stunServer)
	if err != nil {
		return nil, fmt.Errorf("resolve STUN server: %w", err)
	}
	req, txID, err := BuildSTUNBindingRequest()
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(3 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	if _, err := conn.WriteToUDP(req, raddr); err != nil {
		return nil, err
	}
	buf := make([]byte, 512)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return nil, err
	}
	return ParseSTUNBindingResponse(buf[:n], txID)
}

const punchProbeMagic = "QVEIL-PUNCH-V1:"

// PunchUDPHole performs simultaneous bidirectional UDP hole-punching between two NATted peers
// exchanging authenticated ephemeral tokens until both sides observe a live return path.
func PunchUDPHole(ctx context.Context, conn *net.UDPConn, peerAddr *net.UDPAddr, token string) error {
	if conn == nil || peerAddr == nil || token == "" {
		return errors.New("conn, peerAddr, and token are required")
	}
	probe := []byte(punchProbeMagic + token)
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	gotCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 256)
		for time.Now().Before(deadline) {
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, from, err := conn.ReadFromUDP(buf)
			if err == nil && n > 0 && from.IP.Equal(peerAddr.IP) && from.Port == peerAddr.Port && string(buf[:n]) == string(probe) {
				// Echo once more so peer also completes promptly
				_, _ = conn.WriteToUDP(probe, peerAddr)
				gotCh <- nil
				return
			}
		}
		gotCh <- errors.New("UDP hole-punch timed out (peer likely behind symmetric CGNAT — fall back to .qveil rendezvous)")
	}()

	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()
	_, _ = conn.WriteToUDP(probe, peerAddr)
	for {
		select {
		case err := <-gotCh:
			_ = conn.SetReadDeadline(time.Time{})
			return err
		case <-ctx.Done():
			_ = conn.SetReadDeadline(time.Time{})
			return ctx.Err()
		case <-ticker.C:
			_, _ = conn.WriteToUDP(probe, peerAddr)
		}
	}
}
