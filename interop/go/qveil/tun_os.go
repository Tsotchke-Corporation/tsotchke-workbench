//go:build !js && !wasm

package qveil

import (
	"fmt"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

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
