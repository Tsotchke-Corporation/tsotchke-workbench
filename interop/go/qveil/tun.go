package qveil

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/tun"
)

// MsgIPPacket carries a raw Layer-3 IPv4 or IPv6 packet across a Q-Veil tunnel.
const (
	MsgIPPacket      byte = 0x20
	MsgIPPacketBatch byte = 0x21 // Packed [uint16 len | IPv4 pkt]... (packs 3x 1280B MSS into 1 4008B padded cell!)
)

// PacketDevice abstracts an OS Layer-3 TUN device (utun/IFF_TUN/Wintun) or an in-memory test device.
type PacketDevice interface {
	Name() string
	MTU() int
	ReadPacket(dst []byte) (int, error)
	WritePacket(pkt []byte) (int, error)
	Close() error
}

// BatchPacketDevice is an optional high-throughput extension for OS TUN devices (e.g. Linux
// IFF_VNET_HDR + GSO/TSO/USO via wireguard/tun) that deliver up to BatchSize() coalesced
// segments per Read() syscall. Passing len(bufs) >= BatchSize() eliminates ErrTooManySegments
// drops on multi-segment TCP/UDP video bursts!
type BatchPacketDevice interface {
	PacketDevice
	ReadPacketsBatch(fn func(pkt []byte)) error
}

// OSTunDevice wraps golang.zx2c4.com/wireguard/tun for macOS utun, Linux IFF_TUN, and Windows Wintun.
type OSTunDevice struct {
	dev          tun.Device
	name         string
	mtu          int
	offset       int
	batchSize    int
	bufCap       int
	rmu          sync.Mutex
	wmu          sync.Mutex
	readBufs     [][]byte
	readSizes    []int
	pendingIdx   int
	pendingCount int
	writeBuf     []byte
}

// OpenOSTunDevice opens a real OS Layer-3 TUN interface (requires root / CAP_NET_ADMIN).
// On macOS pass "utun" (auto-assigns utunN); on Linux pass "qveil0" or "".
func OpenOSTunDevice(name string, mtu int) (*OSTunDevice, error) {
	if mtu <= 0 {
		mtu = 1380 // Safe MTU accounting for Q-Veil outer headers + QUIC/UDP overhead
	}
	dev, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("create OS TUN device %q: %w", name, err)
	}
	actualName, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	return newOSTunDevice(dev, actualName, mtu), nil
}

func newOSTunDevice(dev tun.Device, actualName string, mtu int) *OSTunDevice {
	const offset = 32 // >= 16B for macOS/BSD utun header AND >= 10B for Linux virtioNetHdrLen
	batchSize := dev.BatchSize()
	if batchSize < 1 {
		batchSize = 1
	}
	if batchSize > 256 {
		batchSize = 256
	}
	bufCap := mtu + 256
	if bufCap < 4096 {
		bufCap = 4096
	}
	readBufs := make([][]byte, batchSize)
	backing := make([]byte, batchSize*(offset+bufCap))
	for i := 0; i < batchSize; i++ {
		start := i * (offset + bufCap)
		readBufs[i] = backing[start : start+offset+bufCap]
	}
	return &OSTunDevice{
		dev:       dev,
		name:      actualName,
		mtu:       mtu,
		offset:    offset,
		batchSize: batchSize,
		bufCap:    bufCap,
		readBufs:  readBufs,
		readSizes: make([]int, batchSize),
	}
}

func (d *OSTunDevice) Name() string { return d.name }
func (d *OSTunDevice) MTU() int     { return d.mtu }
func (d *OSTunDevice) Close() error { return d.dev.Close() }

// ReadPacketsBatch reads a full GSO/GRO-split batch (up to dev.BatchSize(), 128 on Linux)
// in one syscall and invokes fn for every non-empty packet without dropping coalesced bursts.
func (d *OSTunDevice) ReadPacketsBatch(fn func(pkt []byte)) error {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	if d.pendingIdx < d.pendingCount {
		for i := d.pendingIdx; i < d.pendingCount; i++ {
			if sz := d.readSizes[i]; sz > 0 {
				fn(d.readBufs[i][d.offset : d.offset+sz])
			}
		}
		d.pendingIdx = 0
		d.pendingCount = 0
		return nil
	}
	n, err := d.dev.Read(d.readBufs, d.readSizes, d.offset)
	for i := 0; i < n; i++ {
		if sz := d.readSizes[i]; sz > 0 {
			fn(d.readBufs[i][d.offset : d.offset+sz])
		}
	}
	return err
}

func (d *OSTunDevice) ReadPacket(dst []byte) (int, error) {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	for {
		if d.pendingIdx < d.pendingCount {
			sz := d.readSizes[d.pendingIdx]
			idx := d.pendingIdx
			d.pendingIdx++
			if d.pendingIdx >= d.pendingCount {
				d.pendingIdx = 0
				d.pendingCount = 0
			}
			if sz <= 0 {
				continue
			}
			return copy(dst, d.readBufs[idx][d.offset:d.offset+sz]), nil
		}
		n, err := d.dev.Read(d.readBufs, d.readSizes, d.offset)
		if n > 0 {
			d.pendingIdx = 0
			d.pendingCount = n
			// Drain valid packets first even if a partial batch error occurred.
			continue
		}
		if err != nil {
			return 0, err
		}
		return 0, nil
	}
}

func (d *OSTunDevice) WritePacket(pkt []byte) (int, error) {
	if len(pkt) == 0 {
		return 0, nil
	}
	d.wmu.Lock()
	defer d.wmu.Unlock()
	need := d.offset + len(pkt)
	if len(d.writeBuf) < need {
		d.writeBuf = make([]byte, need)
	}
	copy(d.writeBuf[d.offset:need], pkt)
	_, err := d.dev.Write([][]byte{d.writeBuf[:need]}, d.offset)
	if err != nil {
		return 0, err
	}
	return len(pkt), nil
}

// MemoryPacketDevice is an in-memory Layer-3 packet device for unprivileged CI and unit testing.
type MemoryPacketDevice struct {
	name     string
	mtu      int
	rx       chan []byte
	tx       chan []byte
	done     chan struct{}
	peerDone chan struct{}
	closed   atomic.Bool
	once     sync.Once
}

// NewMemoryPacketDevicePair returns two interconnected in-memory Layer-3 packet devices (A <-> B).
func NewMemoryPacketDevicePair(mtu int) (*MemoryPacketDevice, *MemoryPacketDevice) {
	if mtu <= 0 {
		mtu = 1380
	}
	chA2B := make(chan []byte, 256)
	chB2A := make(chan []byte, 256)
	doneA := make(chan struct{})
	doneB := make(chan struct{})
	a := &MemoryPacketDevice{name: "memtun0", mtu: mtu, rx: chB2A, tx: chA2B, done: doneA, peerDone: doneB}
	b := &MemoryPacketDevice{name: "memtun1", mtu: mtu, rx: chA2B, tx: chB2A, done: doneB, peerDone: doneA}
	return a, b
}

func (m *MemoryPacketDevice) Name() string { return m.name }
func (m *MemoryPacketDevice) MTU() int     { return m.mtu }

func (m *MemoryPacketDevice) ReadPacket(dst []byte) (int, error) {
	select {
	case <-m.done:
		return 0, io.EOF
	case <-m.peerDone:
		return 0, io.EOF
	case pkt := <-m.rx:
		return copy(dst, pkt), nil
	}
}

func (m *MemoryPacketDevice) WritePacket(pkt []byte) (int, error) {
	if m.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	cp := append([]byte(nil), pkt...)
	select {
	case <-m.done:
		return 0, io.ErrClosedPipe
	case <-m.peerDone:
		return 0, io.ErrClosedPipe
	case m.tx <- cp:
		return len(pkt), nil
	default:
		return 0, errors.New("memory packet device tx queue full")
	}
}

func (m *MemoryPacketDevice) Close() error {
	m.once.Do(func() {
		m.closed.Store(true)
		if m.done != nil {
			close(m.done)
		}
	})
	return nil
}

// ValidateIPPacket checks that pkt is a structurally valid IPv4 (v=4, len>=20) or IPv6 (v=6, len>=40) packet.
func ValidateIPPacket(pkt []byte) (version byte, err error) {
	if len(pkt) < 20 {
		return 0, fmt.Errorf("packet too short: %d bytes", len(pkt))
	}
	ver := pkt[0] >> 4
	switch ver {
	case 4:
		return 4, nil
	case 6:
		if len(pkt) < 40 {
			return 0, fmt.Errorf("IPv6 packet too short: %d bytes", len(pkt))
		}
		return 6, nil
	default:
		return 0, fmt.Errorf("unsupported IP version: %d", ver)
	}
}

// TunBridge bidirectionally forwards validated Layer-3 IP packets between a PacketDevice and a Q-Veil Session.
type TunBridge struct {
	Dev      PacketDevice
	Sess     *Session
	TxPkts   atomic.Uint64
	RxPkts   atomic.Uint64
	TxBytes  atomic.Uint64
	RxBytes  atomic.Uint64
	stopOnce sync.Once
	stopCh   chan struct{}
}

// StartTunBridge launches the bidirectional L3 IP <-> Q-Veil encrypted cell bridge.
func StartTunBridge(dev PacketDevice, sess *Session) *TunBridge {
	b := &TunBridge{
		Dev:    dev,
		Sess:   sess,
		stopCh: make(chan struct{}),
	}
	go b.txLoop()
	go b.rxLoop()
	return b
}

func (b *TunBridge) Close() error {
	b.stopOnce.Do(func() {
		close(b.stopCh)
	})
	_ = b.Dev.Close()
	return b.Sess.Close()
}

func (b *TunBridge) txLoop() {
	buf := make([]byte, b.Dev.MTU()+64)
	for {
		n, err := b.Dev.ReadPacket(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		pkt := buf[:n]
		if _, err := ValidateIPPacket(pkt); err != nil {
			continue
		}
		if err := b.Sess.SendFrame(MsgIPPacket, 0, pkt); err != nil {
			return
		}
		b.TxPkts.Add(1)
		b.TxBytes.Add(uint64(n))
	}
}

func (b *TunBridge) rxLoop() {
	for {
		mt, _, payload, _, err := b.Sess.RecvFrame()
		if err != nil {
			return
		}
		if mt != MsgIPPacket {
			continue
		}
		if _, err := ValidateIPPacket(payload); err != nil {
			continue
		}
		if _, err := b.Dev.WritePacket(payload); err != nil {
			return
		}
		b.RxPkts.Add(1)
		b.RxBytes.Add(uint64(len(payload)))
	}
}

// ClientTUNBridge safely bridges a PacketDevice (macOS utun, Linux TUN, Windows Wintun, or Android fd)
// to a ClientVPN WITHOUT spawning a competing RecvFrame() reader!
// Downlink packets arrive via ClientVPN.SetPacketHandler into a bounded non-blocking rxCh;
// uplink packets are coalesced into MsgIPPacketBatch (up to 4004B per cell) to eliminate
// 102x TCP ACK padding amplification.
type ClientTUNBridge struct {
	Dev      PacketDevice
	VPN      *ClientVPN
	TxPkts   atomic.Uint64
	RxPkts   atomic.Uint64
	TxBytes  atomic.Uint64
	RxBytes  atomic.Uint64
	rxCh     chan []byte
	txCh     chan []byte
	stopOnce sync.Once
	stopCh   chan struct{}
}

// StartClientTUNBridge attaches dev to vpn using the single-reader SetPacketHandler path.
func StartClientTUNBridge(dev PacketDevice, vpn *ClientVPN) *ClientTUNBridge {
	b := &ClientTUNBridge{
		Dev:    dev,
		VPN:    vpn,
		rxCh:   make(chan []byte, 4096),
		txCh:   make(chan []byte, 4096),
		stopCh: make(chan struct{}),
	}
	vpn.SetPacketHandler(func(ipPkt []byte) {
		if len(ipPkt) < 20 || (ipPkt[0]>>4) != 4 {
			return
		}
		select {
		case b.rxCh <- ipPkt:
		default: // Drop tail on saturated TUN queue — never stall ClientVPN.rxLoop!
		}
	})
	go b.rxWriteLoop()
	go b.txReadLoop()
	go b.txBatchLoop()
	return b
}

// fdPacketDevice wraps a raw OS TUN file descriptor (e.g. Android VpnService.detachFd()) as a PacketDevice.
type fdPacketDevice struct {
	f   *os.File
	mtu int
}

func (d *fdPacketDevice) Name() string               { return d.f.Name() }
func (d *fdPacketDevice) MTU() int                   { return d.mtu }
func (d *fdPacketDevice) ReadPacket(dst []byte) (int, error) { return d.f.Read(dst) }
func (d *fdPacketDevice) WritePacket(pkt []byte) (int, error) { return d.f.Write(pkt) }
func (d *fdPacketDevice) Close() error               { return d.f.Close() }

// StartClientTUNBridgeFromFD attaches a raw OS TUN fd to vpn without competing RecvFrame() loops.
func StartClientTUNBridgeFromFD(fd int, vpn *ClientVPN) (*ClientTUNBridge, error) {
	if fd < 0 {
		return nil, errors.New("invalid TUN file descriptor")
	}
	if vpn == nil {
		return nil, errors.New("nil ClientVPN")
	}
	f := os.NewFile(uintptr(fd), "qveil-tun-fd")
	if f == nil {
		return nil, errors.New("os.NewFile failed for TUN fd")
	}
	return StartClientTUNBridge(&fdPacketDevice{f: f, mtu: 1280}, vpn), nil
}

func (b *ClientTUNBridge) Close() error {
	b.stopOnce.Do(func() {
		b.VPN.SetPacketHandler(nil)
		close(b.stopCh)
		_ = b.Dev.Close()
	})
	return nil
}

func (b *ClientTUNBridge) rxWriteLoop() {
	for {
		select {
		case <-b.stopCh:
			return
		case pkt := <-b.rxCh:
			if _, err := b.Dev.WritePacket(pkt); err != nil {
				_ = b.Close()
				return
			}
			b.RxPkts.Add(1)
			b.RxBytes.Add(uint64(len(pkt)))
		}
	}
}

func (b *ClientTUNBridge) txReadLoop() {
	defer close(b.txCh)
	buf := make([]byte, b.Dev.MTU()+128)
	for {
		n, err := b.Dev.ReadPacket(buf)
		if err != nil {
			_ = b.Close()
			return
		}
		if n < 20 || (buf[0]>>4) != 4 {
			continue
		}
		cp := make([]byte, n)
		copy(cp, buf[:n])
		select {
		case b.txCh <- cp:
			b.TxPkts.Add(1)
			b.TxBytes.Add(uint64(n))
		case <-b.stopCh:
			return
		default: // Drop tail on saturated uplink queue
		}
	}
}

func (b *ClientTUNBridge) txBatchLoop() {
	batch := make([]byte, 0, 4004)
	var hdr [2]byte
	for pkt := range b.txCh {
		select {
		case <-b.stopCh:
			return
		default:
		}
		// When the raw-UDP L3 fast-path (:8444) is active, route ALL IPv4 packets (including TCP!)
		// straight over 8 MiB-buffered raw UDP (zero TCP-over-TCP, zero cell-batching delay!).
		// Otherwise interactive UDP/ICMP packets bypass batching to hit RFC 9221 QUIC DATAGRAM immediately.
		if b.VPN.HasUDPFastPath() || pkt[9] != 6 {
			if err := b.VPN.SendIPPacket(pkt); err != nil {
				_ = b.Close()
				return
			}
			continue
		}
		batch = batch[:0]
		binary.BigEndian.PutUint16(hdr[:], uint16(len(pkt)))
		batch = append(batch, hdr[:]...)
		batch = append(batch, pkt...)
		count := 1
		first := pkt
		for len(batch) < 4004 {
			select {
			case next, ok := <-b.txCh:
				if !ok {
					goto flush
				}
				if b.VPN.HasUDPFastPath() || next[9] != 6 {
					// Flush pending TCP batch then send UDP/ICMP immediately
					if count == 1 {
						_ = b.VPN.SendIPPacket(first)
					} else {
						_ = b.VPN.SendIPPacketBatch(batch)
					}
					if err := b.VPN.SendIPPacket(next); err != nil {
						_ = b.Close()
						return
					}
					count = 0
					goto nextIter
				}
				if len(batch)+2+len(next) > 4004 {
					if count == 1 {
						_ = b.VPN.SendIPPacket(first)
					} else {
						_ = b.VPN.SendIPPacketBatch(batch)
					}
					batch = batch[:0]
					binary.BigEndian.PutUint16(hdr[:], uint16(len(next)))
					batch = append(batch, hdr[:]...)
					batch = append(batch, next...)
					count = 1
					first = next
				} else {
					binary.BigEndian.PutUint16(hdr[:], uint16(len(next)))
					batch = append(batch, hdr[:]...)
					batch = append(batch, next...)
					count++
				}
			default:
				goto flush
			}
		}
	flush:
		if count == 1 {
			if err := b.VPN.SendIPPacket(first); err != nil {
				_ = b.Close()
				return
			}
		} else if count > 1 {
			if err := b.VPN.SendIPPacketBatch(batch); err != nil {
				_ = b.Close()
				return
			}
		}
	nextIter:
	}
}
