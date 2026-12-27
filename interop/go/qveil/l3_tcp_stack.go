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

	l3TCPMSS = 1360 // Fits cleanly inside 1400-byte TUN MTU (20B IPv4 + 20B TCP + 1360B payload)
)

// BuildIPv4TCPPacket constructs a valid RFC 791 + RFC 793 IPv4/TCP packet with exact
// IPv4 header checksum and TCP pseudo-header checksum.
func BuildIPv4TCPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, ack uint32, flags byte, window uint16, payload []byte) []byte {
	s4 := srcIP.To4()
	d4 := dstIP.To4()
	tcpLen := 20 + len(payload)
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

	// TCP header (20 bytes)
	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 5 << 4 // Data offset = 5 (20 bytes)
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], window)
	copy(tcp[20:], payload)

	// TCP checksum over IPv4 pseudo-header + TCP segment
	pseudo := make([]byte, 12+tcpLen)
	copy(pseudo[0:4], s4)
	copy(pseudo[4:8], d4)
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(tcpLen))
	copy(pseudo[12:], tcp)
	binary.BigEndian.PutUint16(tcp[16:18], IPv4Checksum(pseudo))
	return pkt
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
	closed        bool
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

	// SYN (without ACK) initiates a new L3 TCP NAT flow after strict ExitPolicy anti-SSRF check
	if flags&tcpFlagSYN != 0 && flags&tcpFlagACK == 0 {
		if _, err := ValidateExitTarget(dstIP.String(), int(dstPort), r.Policy); err != nil {
			rst := BuildIPv4TCPPacket(dstIP, srcIP, dstPort, srcPort, 0, seq+1, tcpFlagRST|tcpFlagACK, 0, nil)
			_ = r.Sess.SendFrame(MsgIPPacket, 0, rst)
			return
		}
		targetAddr := net.JoinHostPort(dstIP.String(), fmt.Sprintf("%d", dstPort))
		upConn, err := net.DialTimeout("tcp4", targetAddr, 8*time.Second)
		if err != nil {
			rst := BuildIPv4TCPPacket(dstIP, srcIP, dstPort, srcPort, 0, seq+1, tcpFlagRST|tcpFlagACK, 0, nil)
			_ = r.Sess.SendFrame(MsgIPPacket, 0, rst)
			return
		}
		isn := randomISN()
		flow := &l3TCPFlow{
			flowKey:       flowKey,
			clientIP:      srcIP,
			clientPort:    srcPort,
			targetIP:      dstIP,
			targetPort:    dstPort,
			upstream:      upConn,
			serverSeq:     isn,
			clientNextSeq: seq + 1,
		}
		r.mu.Lock()
		if old, exists := r.tcpFlows[flowKey]; exists {
			_ = old.upstream.Close()
		}
		r.tcpFlows[flowKey] = flow
		r.mu.Unlock()

		synAck := BuildIPv4TCPPacket(dstIP, srcIP, dstPort, srcPort, isn, seq+1, tcpFlagSYN|tcpFlagACK, 65535, nil)
		flow.mu.Lock()
		flow.serverSeq++
		flow.mu.Unlock()
		if err := r.Sess.SendFrame(MsgIPPacket, 0, synAck); err != nil {
			r.closeTCPFlow(flowKey)
			return
		}
		r.TCPPackets.Add(1)
		go r.readTCPReply(flow)
		return
	}

	r.mu.Lock()
	flow := r.tcpFlows[flowKey]
	r.mu.Unlock()
	if flow == nil {
		return
	}

	// Forward in-order client payload to upstream TCP socket
	if len(payload) > 0 {
		flow.mu.Lock()
		expected := flow.clientNextSeq
		if seq == expected {
			flow.clientNextSeq = seq + uint32(len(payload))
		}
		ackNum := flow.clientNextSeq
		srvSeq := flow.serverSeq
		up := flow.upstream
		flow.mu.Unlock()

		if seq == expected {
			_ = up.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if _, err := up.Write(payload); err != nil {
				r.closeTCPFlow(flowKey)
				return
			}
			r.TCPPackets.Add(1)
		}
		ackPkt := BuildIPv4TCPPacket(dstIP, srcIP, dstPort, srcPort, srvSeq, ackNum, tcpFlagACK, 65535, nil)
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
	buf := make([]byte, l3TCPMSS)
	for {
		_ = flow.upstream.SetReadDeadline(time.Now().Add(60 * time.Second))
		n, err := flow.upstream.Read(buf)
		if n > 0 {
			flow.mu.Lock()
			srvSeq := flow.serverSeq
			ackNum := flow.clientNextSeq
			flow.serverSeq += uint32(n)
			flow.mu.Unlock()

			pkt := BuildIPv4TCPPacket(flow.targetIP, flow.clientIP, flow.targetPort, flow.clientPort, srvSeq, ackNum, tcpFlagPSH|tcpFlagACK, 65535, buf[:n])
			if wErr := r.Sess.SendFrame(MsgIPPacket, 0, pkt); wErr != nil {
				return
			}
			r.TCPPackets.Add(1)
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
