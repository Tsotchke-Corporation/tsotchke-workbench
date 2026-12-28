package qveil

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"
)

const (
	tcpFlagFIN byte = 0x01
	tcpFlagSYN byte = 0x02
	tcpFlagRST byte = 0x04
	tcpFlagPSH byte = 0x08
	tcpFlagACK byte = 0x10

	l3TCPMSS         = 1280  // 3x (20+20+1280+2) = 3966B <= 4004B -> 3 full TCP segments per 1 4008B padded cell (99.1% fill!)
	l3MaxTCPFlows    = 256   // Hard per-session cap to prevent exit-relay FD exhaustion / SYN-flood DoS
	l3MaxOOOBufBytes = 65536 // Hard per-flow out-of-order reassembly buffer cap (64 KiB DoS barrier)
	l3MaxOOOSegments = 48    // Hard per-flow out-of-order segment count cap
)

// BuildIPv4TCPPacketWithOptions constructs a valid RFC 791 + RFC 793 IPv4/TCP packet with optional
// 4-byte-aligned TCP options (such as MSS clamping on SYN-ACK) and exact IPv4 + TCP checksums.
func BuildIPv4TCPPacketWithOptions(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, ack uint32, flags byte, window uint16, opts, payload []byte) []byte {
	s4 := srcIP.To4()
	d4 := dstIP.To4()
	// Pad TCP options to 4-byte boundary with NOP/EOL
	paddedOptsLen := ((len(opts) + 3) / 4) * 4
	tcpHdrLen := 20 + paddedOptsLen
	tcpLen := tcpHdrLen + len(payload)
	totalLen := 20 + tcpLen
	pkt := make([]byte, totalLen)

	// IPv4 header (20 bytes)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[6] = 0x40 // DF
	pkt[8] = 64   // TTL
	pkt[9] = 6    // TCP
	copy(pkt[12:16], s4)
	copy(pkt[16:20], d4)
	binary.BigEndian.PutUint16(pkt[10:12], IPv4Checksum(pkt[:20]))

	// TCP header (20 + paddedOptsLen bytes)
	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = byte(tcpHdrLen/4) << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], window)
	copy(tcp[20:], opts)
	copy(tcp[tcpHdrLen:], payload)

	// TCP checksum over IPv4 pseudo-header + TCP segment (stack-allocated for normal MTU)
	var pseudoStack [1600]byte
	var pseudo []byte
	if 12+tcpLen <= len(pseudoStack) {
		pseudo = pseudoStack[:12+tcpLen]
		for i := range pseudo[:12] {
			pseudo[i] = 0
		}
	} else {
		pseudo = make([]byte, 12+tcpLen)
	}
	copy(pseudo[0:4], s4)
	copy(pseudo[4:8], d4)
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(tcpLen))
	copy(pseudo[12:], tcp)
	binary.BigEndian.PutUint16(tcp[16:18], IPv4Checksum(pseudo))
	return pkt
}

// BuildIPv4TCPPacket constructs a valid RFC 791 + RFC 793 IPv4/TCP packet with exact
// IPv4 header checksum and TCP pseudo-header checksum.
func BuildIPv4TCPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, ack uint32, flags byte, window uint16, payload []byte) []byte {
	return BuildIPv4TCPPacketWithOptions(srcIP, dstIP, srcPort, dstPort, seq, ack, flags, window, nil, payload)
}

type l3TCPFlow struct {
	mu            sync.Mutex
	flowKey       string
	clientIP      net.IP
	clientPort    uint16
	targetIP      net.IP
	targetPort    uint16
	upstream      net.Conn
	serverSeq     uint32
	clientNextSeq uint32
	oooBuf        map[uint32][]byte // RFC 793 bounded out-of-order segment reassembly queue
	oooBytes      int
	closed        bool
}

// seqBefore returns true if TCP sequence number a is strictly before b (mod 2^32 wrap-safe).
func seqBefore(a, b uint32) bool {
	return int32(a-b) < 0
}

// insertAndDrainOOO inserts an incoming TCP segment into the flow's bounded reassembly queue,
// trims any already-acknowledged overlap, and returns contiguous in-order bytes ready for upstream.
// Caller must hold flow.mu.
func (f *l3TCPFlow) insertAndDrainOOO(seq uint32, payload []byte) []byte {
	if len(payload) == 0 {
		return nil
	}
	// Trim any prefix already delivered (handles partial-overlap retransmits cleanly)
	if seqBefore(seq, f.clientNextSeq) {
		overlap := int(f.clientNextSeq - seq)
		if overlap >= len(payload) {
			return nil // Pure duplicate retransmit
		}
		payload = payload[overlap:]
		seq = f.clientNextSeq
	}
	var ready []byte
	if seq == f.clientNextSeq {
		ready = append(ready, payload...)
		f.clientNextSeq += uint32(len(payload))
	} else {
		// Out-of-order future segment: buffer if within hard memory & segment DoS caps
		if f.oooBuf == nil {
			f.oooBuf = make(map[uint32][]byte)
		}
		if _, dup := f.oooBuf[seq]; !dup && len(f.oooBuf) < l3MaxOOOSegments && f.oooBytes+len(payload) <= l3MaxOOOBufBytes {
			cp := append([]byte(nil), payload...)
			f.oooBuf[seq] = cp
			f.oooBytes += len(cp)
		}
		return nil
	}
	// Drain any buffered segments that are now contiguous (or partially overlapping) with clientNextSeq
	for len(f.oooBuf) > 0 {
		progressed := false
		for segSeq, segData := range f.oooBuf {
			if segSeq == f.clientNextSeq {
				delete(f.oooBuf, segSeq)
				f.oooBytes -= len(segData)
				ready = append(ready, segData...)
				f.clientNextSeq += uint32(len(segData))
				progressed = true
				break
			}
			if seqBefore(segSeq, f.clientNextSeq) {
				delete(f.oooBuf, segSeq)
				f.oooBytes -= len(segData)
				overlap := int(f.clientNextSeq - segSeq)
				if overlap < len(segData) {
					tail := segData[overlap:]
					ready = append(ready, tail...)
					f.clientNextSeq += uint32(len(tail))
				}
				progressed = true
				break
			}
		}
		if !progressed {
			break
		}
	}
	return ready
}

// advertisedWindow computes the RFC 793 receive window reflecting remaining OOO buffer headroom.
func (f *l3TCPFlow) advertisedWindow() uint16 {
	rem := l3MaxOOOBufBytes - f.oooBytes
	if rem < 0 {
		return 0
	}
	if rem > 65535 {
		return 65535
	}
	return uint16(rem)
}

func randomISN() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

func (r *L3NATRouter) handleTCP(srcIP, dstIP net.IP, tcpSeg []byte) {
	if len(tcpSeg) < 20 {
		return
	}
	srcPort := binary.BigEndian.Uint16(tcpSeg[0:2])
	dstPort := binary.BigEndian.Uint16(tcpSeg[2:4])
	seq := binary.BigEndian.Uint32(tcpSeg[4:8])
	dataOff := int(tcpSeg[12]>>4) * 4
	if dataOff < 20 || dataOff > len(tcpSeg) {
		return
	}
	flags := tcpSeg[13]
	payload := tcpSeg[dataOff:]
	flowKey := fmt.Sprintf("%s:%d->%s:%d", srcIP.String(), srcPort, dstIP.String(), dstPort)

	// RST tears down flow immediately
	if flags&tcpFlagRST != 0 {
		r.closeTCPFlow(flowKey)
		return
	}

	// SYN (without ACK) initiates a new L3 TCP NAT flow asynchronously (never blocks rxLoop!)
	if flags&tcpFlagSYN != 0 && flags&tcpFlagACK == 0 {
		if _, err := ValidateExitTarget(dstIP.String(), int(dstPort), r.Policy); err != nil {
			rst := BuildIPv4TCPPacket(dstIP, srcIP, dstPort, srcPort, 0, seq+1, tcpFlagRST|tcpFlagACK, 0, nil)
			_ = r.Sess.SendFrame(MsgIPPacket, 0, rst)
			return
		}
		r.mu.Lock()
		if existing, exists := r.tcpFlows[flowKey]; exists {
			// Duplicate SYN retransmit for an already-established flow: re-ACK without killing upstream
			existing.mu.Lock()
			srvSeq := existing.serverSeq
			ackNum := existing.clientNextSeq
			existing.mu.Unlock()
			r.mu.Unlock()
			ackPkt := BuildIPv4TCPPacket(dstIP, srcIP, dstPort, srcPort, srvSeq, ackNum, tcpFlagACK, 65535, nil)
			_ = r.Sess.SendFrame(MsgIPPacket, 0, ackPkt)
			return
		}
		if len(r.tcpFlows) >= l3MaxTCPFlows {
			r.mu.Unlock()
			rst := BuildIPv4TCPPacket(dstIP, srcIP, dstPort, srcPort, 0, seq+1, tcpFlagRST|tcpFlagACK, 0, nil)
			_ = r.Sess.SendFrame(MsgIPPacket, 0, rst)
			return
		}
		r.mu.Unlock()

		// Dial upstream asynchronously so a slow/blackholed SYN never stalls other flows in rxLoop
		sIP := append(net.IP(nil), srcIP...)
		dIP := append(net.IP(nil), dstIP...)
		go func() {
			targetAddr := net.JoinHostPort(dIP.String(), fmt.Sprintf("%d", dstPort))
			upConn, err := net.DialTimeout("tcp4", targetAddr, 8*time.Second)
			if err != nil {
				rst := BuildIPv4TCPPacket(dIP, sIP, dstPort, srcPort, 0, seq+1, tcpFlagRST|tcpFlagACK, 0, nil)
				_ = r.Sess.SendFrame(MsgIPPacket, 0, rst)
				return
			}
			isn := randomISN()
			flow := &l3TCPFlow{
				flowKey:       flowKey,
				clientIP:      sIP,
				clientPort:    srcPort,
				targetIP:      dIP,
				targetPort:    dstPort,
				upstream:      upConn,
				serverSeq:     isn + 1,
				clientNextSeq: seq + 1,
			}
			r.mu.Lock()
			if r.closed.Load() || len(r.tcpFlows) >= l3MaxTCPFlows {
				r.mu.Unlock()
				_ = upConn.Close()
				return
			}
			if _, exists := r.tcpFlows[flowKey]; exists {
				r.mu.Unlock()
				_ = upConn.Close()
				return
			}
			r.tcpFlows[flowKey] = flow
			r.mu.Unlock()

			// Advertise MSS=1340 + RFC 7323 Window Scale (shift=4 -> 1 MiB window) for high-BDP video
			synOpts := []byte{
				0x02, 0x04, byte(l3TCPMSS >> 8), byte(l3TCPMSS & 0xff), // MSS
				0x01,             // NOP
				0x03, 0x03, 0x04, // Window Scale = 4 (16x)
			}
			synAck := BuildIPv4TCPPacketWithOptions(dIP, sIP, dstPort, srcPort, isn, seq+1, tcpFlagSYN|tcpFlagACK, 65535, synOpts, nil)
			if err := r.Sess.SendFrame(MsgIPPacket, 0, synAck); err != nil {
				r.closeTCPFlow(flowKey)
				return
			}
			r.TCPPackets.Add(1)
			go r.readTCPReply(flow)
		}()
		return
	}

	r.mu.Lock()
	flow := r.tcpFlows[flowKey]
	r.mu.Unlock()
	if flow == nil {
		return
	}

	// Forward in-order + reassembled out-of-order client payload to upstream TCP socket
	if len(payload) > 0 {
		flow.mu.Lock()
		ready := flow.insertAndDrainOOO(seq, payload)
		ackNum := flow.clientNextSeq
		srvSeq := flow.serverSeq
		win := flow.advertisedWindow()
		up := flow.upstream
		flow.mu.Unlock()

		if len(ready) > 0 {
			_ = up.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if _, err := up.Write(ready); err != nil {
				r.closeTCPFlow(flowKey)
				return
			}
			r.TCPPackets.Add(1)
		}
		ackPkt := BuildIPv4TCPPacket(dstIP, srcIP, dstPort, srcPort, srvSeq, ackNum, tcpFlagACK, win, nil)
		_ = r.Sess.SendFrame(MsgIPPacket, 0, ackPkt)
	}

	// Client FIN closes upstream and replies with FIN-ACK
	if flags&tcpFlagFIN != 0 {
		flow.mu.Lock()
		flow.clientNextSeq++
		ackNum := flow.clientNextSeq
		srvSeq := flow.serverSeq
		flow.serverSeq++
		flow.mu.Unlock()
		finAck := BuildIPv4TCPPacket(dstIP, srcIP, dstPort, srcPort, srvSeq, ackNum, tcpFlagFIN|tcpFlagACK, 65535, nil)
		_ = r.Sess.SendFrame(MsgIPPacket, 0, finAck)
		r.closeTCPFlow(flowKey)
	}
}

func (r *L3NATRouter) readTCPReply(flow *l3TCPFlow) {
	defer r.closeTCPFlow(flow.flowKey)
	// Batch up to 18 MSS segments (6 full 3-segment padded cells) per upstream Read().
	// Packing 3x 1280B MSS segments into one MsgIPPacketBatch (3966B <= 4004B) achieves
	// 99.1% cell fill efficiency (3.0x L3 video throughput) with full uniform cell padding!
	buf := make([]byte, l3TCPMSS*18)
	batch := make([]byte, 0, 4004)
	for {
		_ = flow.upstream.SetReadDeadline(time.Now().Add(60 * time.Second))
		n, err := flow.upstream.Read(buf)
		if n > 0 {
			flow.mu.Lock()
			baseSeq := flow.serverSeq
			ackNum := flow.clientNextSeq
			flow.serverSeq += uint32(n)
			flow.mu.Unlock()

			batch = batch[:0]
			batchCount := 0
			var singlePkt []byte
			flushBatch := func() error {
				if batchCount == 0 {
					return nil
				}
				var wErr error
				if batchCount == 1 {
					wErr = r.Sess.SendFrame(MsgIPPacket, 0, singlePkt)
				} else {
					wErr = r.Sess.SendFrame(MsgIPPacketBatch, 0, batch)
				}
				batch = batch[:0]
				batchCount = 0
				singlePkt = nil
				return wErr
			}

			for off := 0; off < n; off += l3TCPMSS {
				end := off + l3TCPMSS
				if end > n {
					end = n
				}
				flags := tcpFlagACK
				if end == n {
					flags |= tcpFlagPSH
				}
				pkt := BuildIPv4TCPPacket(flow.targetIP, flow.clientIP, flow.targetPort, flow.clientPort, baseSeq+uint32(off), ackNum, flags, 65535, buf[off:end])
				if len(batch)+2+len(pkt) > 4004 {
					if wErr := flushBatch(); wErr != nil {
						return
					}
				}
				var hdr [2]byte
				binary.BigEndian.PutUint16(hdr[:], uint16(len(pkt)))
				batch = append(batch, hdr[:]...)
				batch = append(batch, pkt...)
				batchCount++
				if batchCount == 1 {
					singlePkt = pkt
				}
				r.TCPPackets.Add(1)
			}
			if wErr := flushBatch(); wErr != nil {
				return
			}
		}
		if err != nil {
			flow.mu.Lock()
			if !flow.closed {
				srvSeq := flow.serverSeq
				ackNum := flow.clientNextSeq
				flow.serverSeq++
				flow.mu.Unlock()
				fin := BuildIPv4TCPPacket(flow.targetIP, flow.clientIP, flow.targetPort, flow.clientPort, srvSeq, ackNum, tcpFlagFIN|tcpFlagACK, 65535, nil)
				_ = r.Sess.SendFrame(MsgIPPacket, 0, fin)
			} else {
				flow.mu.Unlock()
			}
			return
		}
	}
}

func (r *L3NATRouter) closeTCPFlow(flowKey string) {
	r.mu.Lock()
	flow, ok := r.tcpFlows[flowKey]
	if ok {
		delete(r.tcpFlows, flowKey)
	}
	r.mu.Unlock()
	if ok && flow != nil {
		flow.mu.Lock()
		flow.closed = true
		flow.mu.Unlock()
		_ = flow.upstream.Close()
	}
}
