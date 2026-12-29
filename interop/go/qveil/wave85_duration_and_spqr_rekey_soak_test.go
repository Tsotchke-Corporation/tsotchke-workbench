package qveil

import (
	"context"
	"encoding/binary"
	"testing"
	"time"
)

// TestWave85MultiRekeyUDPFastPathZeroDrop proves that 5 consecutive SPQR post-quantum
// rekeys (equivalent to 25 minutes of continuous live mobile operation) NEVER blackhole
// or drop packets on the 2-hop :8444/udp L3 fast-path, even when ZERO TCP streams run.
func TestWave85MultiRekeyUDPFastPathZeroDrop(t *testing.T) {
	pol := ExitPolicy{AllowLoopback: true}
	g, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	gFP, err := StartGuardUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer gFP.Close()
	g.UDPFastPath = gFP

	x, err := StartExitQuic("127.0.0.1:0", pol, true)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()

	tunDev, peerDev := NewMemoryPacketDevicePair(1280)
	defer tunDev.Close()
	defer peerDev.Close()
	kr, err := StartExitKernelTUNRouter(tunDev)
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Close()
	xFP, err := StartExitUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer xFP.Close()
	x.KernelRouter = kr
	x.UDPFastPath = xFP

	vpn, err := StartClientSOCKS5Quic(context.Background(), "127.0.0.1:0", g.Addr, x.Addr, ClientCircuitOptions{PadCells: true})
	if err != nil {
		t.Fatal(err)
	}
	defer vpn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !vpn.HasUDPFastPath() {
		time.Sleep(10 * time.Millisecond)
	}
	if !vpn.HasUDPFastPath() {
		t.Fatal("ClientVPN did not auto-negotiate raw-UDP fast-path")
	}

	// Echo loop on Exit's virtual kernel TUN
	go func() {
		buf := make([]byte, 2048)
		for {
			n, rErr := peerDev.ReadPacket(buf)
			if rErr != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			var src, dst [4]byte
			copy(src[:], pkt[12:16])
			copy(dst[:], pkt[16:20])
			rewriteIPv4AddrAndChecksums(pkt, 12, dst)
			rewriteIPv4AddrAndChecksums(pkt, 16, src)
			if _, wErr := peerDev.WritePacket(pkt); wErr != nil {
				return
			}
		}
	}()

	rxCh := make(chan []byte, 256)
	vpn.SetPacketHandler(func(ipPkt []byte) {
		rxCh <- append([]byte(nil), ipPkt...)
	})

	pkt := make([]byte, 1280)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 1280)
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], []byte{10, 77, 0, 2})
	copy(pkt[16:20], []byte{1, 1, 1, 1})

	// Run 5 consecutive SPQR rekeys (simulating 25+ minutes of live operation) with zero TCP streams!
	for epoch := 1; epoch <= 5; epoch++ {
		if err := vpn.TriggerRekey(); err != nil {
			t.Fatalf("SPQR rekey #%d failed: %v", epoch, err)
		}
		rkDeadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(rkDeadline) && vpn.InnerSession().RekeyCount() < uint64(epoch) {
			time.Sleep(20 * time.Millisecond)
		}
		if vpn.InnerSession().RekeyCount() < uint64(epoch) {
			t.Fatalf("SPQR rekey #%d did not complete within 4s (rekeyCount=%d)", epoch, vpn.InnerSession().RekeyCount())
		}
		for i := 0; i < 16; i++ {
			if err := vpn.SendIPPacket(pkt); err != nil {
				t.Fatalf("epoch %d SendIPPacket %d: %v", epoch, i, err)
			}
		}
		for i := 0; i < 16; i++ {
			select {
			case got := <-rxCh:
				if len(got) != 1280 {
					t.Fatalf("epoch %d unexpected len %d", epoch, len(got))
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("BLACKHOLE after SPQR rekey #%d on packet %d/16!", epoch, i)
			}
		}
	}
	t.Logf("[WAVE 85 MULTI-REKEY SOAK] 5/5 consecutive SPQR rekeys + 80/80 L3 UDP packets (0%% loss!)")
}
