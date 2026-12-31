package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// simulatedGSOTunDevice models Linux wireguard/tun IFF_VNET_HDR + GSO offload:
// if the caller supplies fewer buffers than the GSO burst length, Read() returns
// (0, ErrTooManySegments) — reproducing the exact 150x L3 TUN downlink collapse
// when OSTunDevice previously passed len(bufs) == 1.
type simulatedGSOTunDevice struct {
	batchSize int
	bursts    chan [][]byte
	events    chan tun.Event
	closeOnce sync.Once
	closed    chan struct{}
}

func newSimulatedGSOTunDevice(batchSize int) *simulatedGSOTunDevice {
	return &simulatedGSOTunDevice{
		batchSize: batchSize,
		bursts:    make(chan [][]byte, 8),
		events:    make(chan tun.Event, 1),
		closed:    make(chan struct{}),
	}
}

func (m *simulatedGSOTunDevice) File() *os.File          { return nil }
func (m *simulatedGSOTunDevice) MTU() (int, error)       { return 1280, nil }
func (m *simulatedGSOTunDevice) Name() (string, error)   { return "simqveil0", nil }
func (m *simulatedGSOTunDevice) Events() <-chan tun.Event { return m.events }
func (m *simulatedGSOTunDevice) BatchSize() int          { return m.batchSize }

func (m *simulatedGSOTunDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-m.closed:
		return 0, io.EOF
	case burst := <-m.bursts:
		if len(bufs) < len(burst) {
			return 0, tun.ErrTooManySegments
		}
		for i, pkt := range burst {
			copy(bufs[i][offset:], pkt)
			sizes[i] = len(pkt)
		}
		return len(burst), nil
	}
}

func (m *simulatedGSOTunDevice) Write(bufs [][]byte, offset int) (int, error) {
	return len(bufs), nil
}

func (m *simulatedGSOTunDevice) Close() error {
	m.closeOnce.Do(func() {
		close(m.closed)
		close(m.events)
	})
	return nil
}

func buildTestIPv4TCPPacket(srcIP, dstIP [4]byte, seq uint32, payloadLen int) []byte {
	totalLen := 40 + payloadLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45 // IPv4, IHL=5 (20B)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], uint16(seq))
	pkt[8] = 64 // TTL
	pkt[9] = 6  // TCP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	// TCP header
	binary.BigEndian.PutUint16(pkt[20:22], 443)
	binary.BigEndian.PutUint16(pkt[22:24], 54321)
	binary.BigEndian.PutUint32(pkt[24:28], seq)
	pkt[32] = 0x50 // Data offset = 5 (20B)
	pkt[33] = 0x10 // ACK
	return pkt
}

func TestWave130_OSTunDevice_GSOBatchZeroDrop(t *testing.T) {
	const burstLen = 45

	// 1. Verify ExitKernelTUNRouter receives all 45/45 packets via BatchPacketDevice.ReadPacketsBatch.
	simDev := newSimulatedGSOTunDevice(128)
	osDev := newOSTunDevice(simDev, "simqveil0", 1280)
	defer osDev.Close()

	router, err := StartExitKernelTUNRouter(osDev)
	if err != nil {
		t.Fatalf("StartExitKernelTUNRouter: %v", err)
	}
	defer router.Close()

	var received atomic.Int32
	doneCh := make(chan struct{})
	sess, err := router.RegisterSession(func(ipPkt []byte) error {
		if received.Add(1) == burstLen {
			close(doneCh)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	defer sess.Close()

	assigned := sess.AssignedIP().To4()
	var dstIP [4]byte
	copy(dstIP[:], assigned)
	burst := make([][]byte, burstLen)
	for i := 0; i < burstLen; i++ {
		burst[i] = buildTestIPv4TCPPacket([4]byte{1, 1, 1, 1}, dstIP, uint32(1000+i), 1200)
	}
	simDev.bursts <- burst

	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("GSO burst dropped: got %d / %d packets", received.Load(), burstLen)
	}

	// 2. Verify legacy single-packet ReadPacket() also drains a full 45-packet GSO burst with 0 drops.
	simDev2 := newSimulatedGSOTunDevice(128)
	osDev2 := newOSTunDevice(simDev2, "simqveil1", 1280)
	defer osDev2.Close()

	simDev2.bursts <- burst
	dstBuf := make([]byte, 2048)
	for i := 0; i < burstLen; i++ {
		n, rErr := osDev2.ReadPacket(dstBuf)
		if rErr != nil {
			t.Fatalf("ReadPacket(%d) failed: %v", i, rErr)
		}
		if n != len(burst[i]) {
			t.Fatalf("ReadPacket(%d) len = %d, want %d", i, n, len(burst[i]))
		}
		gotSeq := binary.BigEndian.Uint32(dstBuf[24:28])
		if gotSeq != uint32(1000+i) {
			t.Fatalf("ReadPacket(%d) seq = %d, want %d", i, gotSeq, 1000+i)
		}
	}
}

func TestWave130_QuicGuard_PaddedCell1To1AndAsyncStreamOpen(t *testing.T) {
	// Echo/bulk TCP server on loopback
	bulkPayload := make([]byte, 2*1024*1024) // 2 MiB (~520 padded Exit cells)
	if _, err := rand.Read(bulkPayload); err != nil {
		t.Fatal(err)
	}
	bulkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bulkLn.Close()
	go func() {
		for {
			c, aErr := bulkLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write(bulkPayload)
			}(c)
		}
	}()

	// Production-like VoucherVerifier != nil on Guard (sets Guard sess.cellSize == 4096 while Exit == 4008!)
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	vv, err := NewVoucherVerifier("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	blinded, pending, err := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	blindSig, err := issuer.BlindSign(blinded)
	if err != nil {
		t.Fatal(err)
	}
	voucher, err := pending.Finalize(blindSig)
	if err != nil {
		t.Fatal(err)
	}

	exitSrv, err := StartExitQuic("127.0.0.1:0", ExitPolicy{AllowLoopback: true, BlockSMTPPort25: true}, true)
	if err != nil {
		t.Fatalf("StartExitQuic: %v", err)
	}
	defer exitSrv.Close()

	guardSrv, err := StartGuardQuic("127.0.0.1:0", true, vv)
	if err != nil {
		t.Fatalf("StartGuardQuic: %v", err)
	}
	defer guardSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	vpn, err := StartClientSOCKS5Quic(ctx, "127.0.0.1:0", guardSrv.Addr, exitSrv.Addr, ClientCircuitOptions{
		PadCells:         true,
		Voucher:          voucher,
		PinnedGuardIDHex: guardSrv.Identity.IDHex,
		PinnedExitIDHex:  exitSrv.Identity.IDHex,
	})
	if err != nil {
		t.Fatalf("StartClientSOCKS5Quic: %v", err)
	}
	defer vpn.Close()

	// Fire 6 failing/NXDOMAIN stream opens concurrently alongside 2 MiB bulk download
	// to verify resolveAllowedTarget never freezes the Exit RecvFrame() loop!
	var badWG sync.WaitGroup
	for i := 0; i < 6; i++ {
		badWG.Add(1)
		go func() {
			defer badWG.Done()
			c, dErr := vpn.Dial("nonexistent-wave130-test.invalid:443")
			if dErr == nil {
				_ = c.Close()
			}
		}()
	}

	start := time.Now()
	c, err := vpn.Dial(bulkLn.Addr().String())
	if err != nil {
		t.Fatalf("vpn.Dial bulk: %v", err)
	}
	got, err := io.ReadAll(c)
	_ = c.Close()
	elapsed := time.Since(start)
	badWG.Wait()
	if err != nil {
		t.Fatalf("ReadAll bulk: %v", err)
	}
	if !bytes.Equal(got, bulkPayload) {
		t.Fatalf("bulk payload mismatch: got %d bytes, want %d", len(got), len(bulkPayload))
	}
	// With old 4092 vs 4046 bug, 520 cells x 1ms deadline stall + 2x cell splitting added >520ms pure sleep!
	t.Logf("2 MiB padded 2-hop QUIC (VoucherVerifier!=nil, concurrent NXDOMAIN opens) finished in %v (%.1f MB/s)",
		elapsed, float64(len(got))/(1024*1024)/elapsed.Seconds())
	if elapsed > 5*time.Second {
		t.Fatalf("2 MiB padded transfer too slow: %v", elapsed)
	}
}

func TestWave130_ClientTUNBridge_TCPUsesRawUDPFastPath(t *testing.T) {
	exitDev, peerDev := NewMemoryPacketDevicePair(1280)
	defer exitDev.Close()
	defer peerDev.Close()

	router, err := StartExitKernelTUNRouter(exitDev)
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()

	exitUDP, err := StartExitUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer exitUDP.Close()

	guardUDP, err := StartGuardUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer guardUDP.Close()

	exitSrv, err := StartExitQuic("127.0.0.1:0", ExitPolicy{AllowLoopback: true, BlockSMTPPort25: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	exitSrv.KernelRouter = router
	exitSrv.UDPFastPath = exitUDP
	defer exitSrv.Close()

	guardSrv, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	guardSrv.UDPFastPath = guardUDP
	defer guardSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	vpn, err := StartClientSOCKS5Quic(ctx, "127.0.0.1:0", guardSrv.Addr, exitSrv.Addr, ClientCircuitOptions{
		PadCells:         true,
		PinnedGuardIDHex: guardSrv.Identity.IDHex,
		PinnedExitIDHex:  exitSrv.Identity.IDHex,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vpn.Close()

	// Wait for raw-UDP fast-path handshake to activate
	deadline := time.Now().Add(3 * time.Second)
	for !vpn.HasUDPFastPath() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !vpn.HasUDPFastPath() {
		t.Fatalf("expected ClientVPN.HasUDPFastPath() == true")
	}

	clientSide, clientTun := NewMemoryPacketDevicePair(1280)
	defer clientSide.Close()
	defer clientTun.Close()

	bridge := StartClientTUNBridge(clientTun, vpn)
	defer bridge.Close()

	// Send 16 raw IPv4 TCP packets from Desktop ClientTUNBridge and verify they traverse raw UDP!
	const pktCount = 16
	for i := 0; i < pktCount; i++ {
		pkt := buildTestIPv4TCPPacket([4]byte{10, 77, 0, 2}, [4]byte{1, 1, 1, 1}, uint32(i+1), 1000)
		if _, wErr := clientSide.WritePacket(pkt); wErr != nil {
			t.Fatalf("clientSide.WritePacket(%d): %v", i, wErr)
		}
	}

	// Drain arriving packets on Exit peerDev
	rxBuf := make([]byte, 2048)
	for i := 0; i < pktCount; i++ {
		done := make(chan error, 1)
		go func() {
			_, rErr := peerDev.ReadPacket(rxBuf)
			done <- rErr
		}()
		select {
		case rErr := <-done:
			if rErr != nil {
				t.Fatalf("peerDev.ReadPacket(%d): %v", i, rErr)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for TCP packet %d on Exit TUN (exitUDP.RxPkts=%d)", i, exitUDP.RxPkts.Load())
		}
	}

	if got := exitUDP.RxPkts.Load(); got < pktCount {
		t.Fatalf("ClientTUNBridge TCP bypassed raw-UDP fast-path! exitUDP.RxPkts=%d, want >= %d", got, pktCount)
	}
	if got := guardUDP.FwdUpPkts.Load(); got < pktCount {
		t.Fatalf("GuardUDPFastPath.FwdUpPkts=%d, want >= %d", got, pktCount)
	}
}

var _ error = errors.New("ok")
