package qveil

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
)

// TUNPump bridges a raw Layer-3 OS TUN device (Android VpnService fd, macOS utun, or Linux /dev/net/tun)
// bidirectionally to an encrypted QIP-01 Session (which terminates at Exit's L3NATRouter).
// Strictly drops IPv6 packets fail-closed on the client side before they ever hit the wire.
type TUNPump struct {
	rw   io.ReadWriteCloser
	sess *Session

	closeOnce   sync.Once
	closed      atomic.Bool
	TxPackets   atomic.Uint64
	RxPackets   atomic.Uint64
	IPv6Dropped atomic.Uint64
	done        chan struct{}
}

// StartTUNPump starts bidirectional IPv4 packet pumping between a raw L3 TUN ReadWriteCloser and sess.
func StartTUNPump(tunRW io.ReadWriteCloser, sess *Session) (*TUNPump, error) {
	if tunRW == nil || sess == nil {
		return nil, errors.New("tunRW and sess are required")
	}
	p := &TUNPump{
		rw:   tunRW,
		sess: sess,
		done: make(chan struct{}),
	}
	go p.run()
	return p, nil
}

// StartTUNPumpFromFD wraps a raw OS TUN file descriptor (e.g. Android VpnService.Builder.establish().detachFd())
// into a zero-CGO *os.File and starts bidirectional encrypted QIP-01 L3 packet pumping.
func StartTUNPumpFromFD(fd int, sess *Session) (*TUNPump, error) {
	if fd < 0 {
		return nil, errors.New("invalid TUN file descriptor")
	}
	f := os.NewFile(uintptr(fd), "qveil-tun")
	if f == nil {
		return nil, errors.New("os.NewFile failed for TUN fd")
	}
	return StartTUNPump(f, sess)
}

func (p *TUNPump) run() {
	defer close(p.done)
	var wg sync.WaitGroup
	wg.Add(2)

	// TUN -> Q-Veil Session
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for !p.closed.Load() {
			n, err := p.rw.Read(buf)
			if n > 0 {
				pkt := buf[:n]
				ver := pkt[0] >> 4
				if ver == 6 {
					p.IPv6Dropped.Add(1)
					continue // Fail-closed IPv6 leak barrier
				}
				if ver != 4 || n < 20 {
					continue
				}
				p.TxPackets.Add(1)
				if wErr := p.sess.SendFrame(MsgIPPacket, 0, append([]byte(nil), pkt...)); wErr != nil {
					p.Close()
					return
				}
			}
			if err != nil {
				p.Close()
				return
			}
		}
	}()

	// Q-Veil Session -> TUN
	go func() {
		defer wg.Done()
		for !p.closed.Load() {
			mt, _, pkt, _, err := p.sess.RecvFrame()
			if err != nil {
				p.Close()
				return
			}
			if mt != MsgIPPacket || len(pkt) < 20 || (pkt[0]>>4) != 4 {
				continue
			}
			p.RxPackets.Add(1)
			if _, wErr := p.rw.Write(pkt); wErr != nil {
				p.Close()
				return
			}
		}
	}()

	wg.Wait()
}

func (p *TUNPump) Close() error {
	var err error
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		err = p.rw.Close()
		_ = p.sess.Close()
	})
	return err
}

func (p *TUNPump) Wait() {
	<-p.done
}

// LengthPrefixedPacketConn adapts a byte stream (such as a loopback TCP/Unix socket between
// Android VpnService and libqveil_engine.so) into packet-framed io.ReadWriteCloser using a
// 2-byte big-endian length prefix per raw L3 IP packet.
type LengthPrefixedPacketConn struct {
	rw  io.ReadWriteCloser
	rmu sync.Mutex
	wmu sync.Mutex
}

func NewLengthPrefixedPacketConn(rw io.ReadWriteCloser) *LengthPrefixedPacketConn {
	return &LengthPrefixedPacketConn{rw: rw}
}

func (c *LengthPrefixedPacketConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	var hdr [2]byte
	if _, err := io.ReadFull(c.rw, hdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 || n > len(p) {
		return 0, errors.New("invalid length-prefixed IP packet size")
	}
	if _, err := io.ReadFull(c.rw, p[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

func (c *LengthPrefixedPacketConn) Write(p []byte) (int, error) {
	if len(p) == 0 || len(p) > 65535 {
		return 0, errors.New("IP packet length out of uint16 range")
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(p)))
	if _, err := c.rw.Write(hdr[:]); err != nil {
		return 0, err
	}
	if _, err := c.rw.Write(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *LengthPrefixedPacketConn) Close() error {
	return c.rw.Close()
}
