package qveil

import (
	"errors"
	"fmt"
	"io"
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

// OSTunDevice wraps golang.zx2c4.com/wireguard/tun for macOS utun, Linux IFF_TUN, and Windows Wintun.
type OSTunDevice struct {
	dev      tun.Device
	name     string
	mtu      int
	offset   int
	rmu      sync.Mutex
	wmu      sync.Mutex
	readBuf  []byte
	writeBuf []byte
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
	return &OSTunDevice{
		dev:    dev,
		name:   actualName,
		mtu:    mtu,
		offset: 16, // wireguard/tun requires >= 4 bytes leading headroom on macOS/BSD
	}, nil
}

func (d *OSTunDevice) Name() string { return d.name }
func (d *OSTunDevice) MTU() int     { return d.mtu }
func (d *OSTunDevice) Close() error { return d.dev.Close() }

func (d *OSTunDevice) ReadPacket(dst []byte) (int, error) {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	need := d.offset + len(dst)
	if len(d.readBuf) < need {
		d.readBuf = make([]byte, need)
	}
	bufs := [][]byte{d.readBuf[:need]}
	sizes := []int{0}
	n, err := d.dev.Read(bufs, sizes, d.offset)
	if err != nil {
		return 0, err
	}
	if n == 0 || sizes[0] <= 0 {
		return 0, nil
	}
	copied := copy(dst, d.readBuf[d.offset:d.offset+sizes[0]])
	return copied, nil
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
	name   string
	mtu    int
	rx     chan []byte
	tx     chan []byte
	closed atomic.Bool
	once   sync.Once
}

// NewMemoryPacketDevicePair returns two interconnected in-memory Layer-3 packet devices (A <-> B).
func NewMemoryPacketDevicePair(mtu int) (*MemoryPacketDevice, *MemoryPacketDevice) {
	if mtu <= 0 {
		mtu = 1380
	}
	chA2B := make(chan []byte, 256)
	chB2A := make(chan []byte, 256)
	a := &MemoryPacketDevice{name: "memtun0", mtu: mtu, rx: chB2A, tx: chA2B}
	b := &MemoryPacketDevice{name: "memtun1", mtu: mtu, rx: chA2B, tx: chB2A}
	return a, b
}

func (m *MemoryPacketDevice) Name() string { return m.name }
func (m *MemoryPacketDevice) MTU() int     { return m.mtu }

func (m *MemoryPacketDevice) ReadPacket(dst []byte) (int, error) {
	pkt, ok := <-m.rx
	if !ok {
		return 0, io.EOF
	}
	return copy(dst, pkt), nil
}

func (m *MemoryPacketDevice) WritePacket(pkt []byte) (int, error) {
	if m.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	cp := append([]byte(nil), pkt...)
	select {
	case m.tx <- cp:
		return len(pkt), nil
	default:
		return 0, errors.New("memory packet device tx queue full")
	}
}

func (m *MemoryPacketDevice) Close() error {
	m.once.Do(func() {
		m.closed.Store(true)
		close(m.tx)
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
