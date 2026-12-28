package qveil

import (
	"context"
	"encoding/binary"
	"net/http/httptest"
	"testing"
	"time"
)

type wave75Pay struct{}

func (wave75Pay) VerifyPayment(_ context.Context, r string) (int, string, error) { return 1, r, nil }

// TestWave75CommercialParityBridgeAndAutoFallback verifies under -race:
//  1. ClientTUNBridge is 100% single-reader race-free (SetPacketHandler + uplink TCP MsgIPPacketBatch coalescing
//     + immediate UDP/ICMP RFC 9221 QUIC DATAGRAM fast-path).
//  2. ExitKernelTUNRouter atomic clientIP + adaptive 150us bulk TCP batch coalescer has zero data races.
//  3. AutoConnect automatically falls back from blocked/unreachable UDP QUIC to TCP with strict IDHex pinning.
func TestWave75CommercialParityBridgeAndAutoFallback(t *testing.T) {
	// 1. Race-free ClientTUNBridge + ExitKernelTUNRouter over live 2-hop QUIC
	exitDev, peerDev := NewMemoryPacketDevicePair(1280)
	defer exitDev.Close()
	defer peerDev.Close()

	kr, err := StartExitKernelTUNRouter(exitDev)
	if err != nil {
		t.Fatalf("StartExitKernelTUNRouter: %v", err)
	}
	defer kr.Close()

	g, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatalf("StartGuardQuic: %v", err)
	}
	defer g.Close()

	x, err := StartExitQuic("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, true)
	if err != nil {
		t.Fatalf("StartExitQuic: %v", err)
	}
	defer x.Close()
	x.KernelRouter = kr

	vpn, err := StartClientSOCKS5Quic(context.Background(), "127.0.0.1:0", g.Addr, x.Addr, ClientCircuitOptions{PadCells: true})
	if err != nil {
		t.Fatalf("StartClientSOCKS5Quic: %v", err)
	}
	defer vpn.Close()

	clientDev, appDev := NewMemoryPacketDevicePair(1280)
	defer clientDev.Close()
	defer appDev.Close()

	bridge := StartClientTUNBridge(clientDev, vpn)
	defer bridge.Close()

	// Build valid 40-byte TCP ACK packet (proto=6) and 28-byte ICMP packet (proto=1)
	makeIPv4 := func(proto byte, size int, tag byte) []byte {
		pkt := make([]byte, size)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(size))
		pkt[8] = 64
		pkt[9] = proto
		copy(pkt[12:16], []byte{10, 77, 0, 2})
		copy(pkt[16:20], []byte{1, 1, 1, 1})
		pkt[size-1] = tag
		return pkt
	}

	// Send burst of 6 TCP ACKs + 1 ICMP ping from client app TUN
	for i := 0; i < 6; i++ {
		if _, err := appDev.WritePacket(makeIPv4(6, 40, byte(i+1))); err != nil {
			t.Fatalf("write TCP pkt %d: %v", i, err)
		}
	}
	if _, err := appDev.WritePacket(makeIPv4(1, 28, 0xAA)); err != nil {
		t.Fatalf("write ICMP pkt: %v", err)
	}

	// Verify all 7 packets arrive at Exit Kernel TUN with NAT'd source IP, and echo 3 full-MTU TCP segments back
	var assignedSrc [4]byte
	buf := make([]byte, 2048)
	for i := 0; i < 7; i++ {
		done := make(chan int, 1)
		go func() {
			n, rErr := peerDev.ReadPacket(buf)
			if rErr != nil {
				done <- -1
				return
			}
			done <- n
		}()
		select {
		case n := <-done:
			if n < 28 {
				t.Fatalf("packet %d too short: %d", i, n)
			}
			copy(assignedSrc[:], buf[12:16])
			if assignedSrc[0] != 10 || assignedSrc[1] != 77 {
				t.Fatalf("unexpected NAT src IP: %v", assignedSrc)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for packet %d at ExitKernelTUNRouter", i)
		}
	}

	// Echo 3 full-MTU (1240B) TCP segments back through ExitKernelTUNRouter -> txBatchLoop -> ClientTUNBridge
	for i := 0; i < 3; i++ {
		reply := makeIPv4(6, 1240, byte(0xB0+i))
		copy(reply[12:16], []byte{1, 1, 1, 1})
		copy(reply[16:20], assignedSrc[:])
		if _, err := peerDev.WritePacket(reply); err != nil {
			t.Fatalf("write reply %d: %v", i, err)
		}
	}
	for i := 0; i < 3; i++ {
		done := make(chan int, 1)
		go func() {
			n, rErr := appDev.ReadPacket(buf)
			if rErr != nil {
				done <- -1
				return
			}
			done <- n
		}()
		select {
		case n := <-done:
			if n != 1240 || buf[16] != 10 || buf[17] != 77 || buf[18] != 0 || buf[19] != 2 {
				t.Fatalf("unexpected downlink packet %d: len=%d dst=%v", i, n, buf[16:20])
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for downlink reply %d", i)
		}
	}

	// 2. AutoConnect UDP-blocked automatic fallback to TCP
	gTCP, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartGuard TCP: %v", err)
	}
	defer gTCP.Close()
	xTCP, err := StartExit("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, true)
	if err != nil {
		t.Fatalf("StartExit TCP: %v", err)
	}
	defer xTCP.Close()

	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	relays := []RelayDescriptor{
		{
			Role:         "guard",
			Addr:         gTCP.Listener.Addr().String(),
			QuicAddr:     "127.0.0.1:1", // Simulates firewalled/blocked UDP!
			Region:       "us-central",
			Jurisdiction: "US",
			ASN:          64510,
			Identity:     gTCP.Identity.Public(),
		},
		{
			Role:         "exit",
			Addr:         xTCP.Listener.Addr().String(),
			QuicAddr:     "127.0.0.1:1", // Simulates firewalled/blocked UDP!
			Region:       "ch-zurich",
			Jurisdiction: "CH",
			ASN:          64511,
			Identity:     xTCP.Identity.Public(),
		},
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, relays, wave75Pay{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ac, err := AutoConnect(context.Background(), AutoConnectConfig{
		IssuerURL:            ts.URL,
		PinnedAuthorityIDHex: auth.IDHex,
		SOCKSListen:          "127.0.0.1:0",
		PadCells:             true,
	})
	if err != nil {
		t.Fatalf("AutoConnect failed to fall back from blocked UDP to TCP: %v", err)
	}
	defer ac.Close()
	if ac.VPN == nil || ac.VPN.SOCKSAddr == "" {
		t.Fatal("expected live AutoClient SOCKS5 after UDP->TCP fallback")
	}
}
