package qveil

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// IPv4Checksum computes the RFC 1071 16-bit one's-complement Internet checksum.
func IPv4Checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// BuildIPv4UDPPacket constructs a valid RFC 791 + RFC 768 IPv4/UDP packet with exact header & UDP checksums.
func BuildIPv4UDPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	s4 := srcIP.To4()
	d4 := dstIP.To4()
	totalLen := 20 + 8 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45 // IPv4, IHL=5 (20 bytes)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64 // TTL
	pkt[9] = 17 // Protocol UDP
	copy(pkt[12:16], s4)
	copy(pkt[16:20], d4)
	binary.BigEndian.PutUint16(pkt[10:12], IPv4Checksum(pkt[:20]))

	// UDP header
	udpLen := uint16(8 + len(payload))
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], udpLen)
	copy(pkt[28:], payload)

	// UDP checksum over IPv4 pseudo-header + UDP header + payload
	pseudo := make([]byte, 12+int(udpLen))
	copy(pseudo[0:4], s4)
	copy(pseudo[4:8], d4)
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], udpLen)
	copy(pseudo[12:], pkt[20:])
	csum := IPv4Checksum(pseudo)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(pkt[26:28], csum)
	return pkt
}

// BuildIPv4ICMPEcho constructs an RFC 792 IPv4 ICMP Echo Request (type=8) or Reply (type=0).
func BuildIPv4ICMPEcho(srcIP, dstIP net.IP, icmpType byte, id, seq uint16, data []byte) []byte {
	s4 := srcIP.To4()
	d4 := dstIP.To4()
	totalLen := 20 + 8 + len(data)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = 1 // ICMP
	copy(pkt[12:16], s4)
	copy(pkt[16:20], d4)
	binary.BigEndian.PutUint16(pkt[10:12], IPv4Checksum(pkt[:20]))

	pkt[20] = icmpType
	pkt[21] = 0
	binary.BigEndian.PutUint16(pkt[24:26], id)
	binary.BigEndian.PutUint16(pkt[26:28], seq)
	copy(pkt[28:], data)
	binary.BigEndian.PutUint16(pkt[22:24], IPv4Checksum(pkt[20:]))
	return pkt
}

// L3NATRouter runs on a Q-Veil Exit node to route raw Layer-3 IPv4 packets received from a client TUN
// session out to UDP targets (enforcing ExitPolicy anti-SSRF) and respond to tunnel-gateway ICMP pings.
type L3NATRouter struct {
	GatewayIP net.IP
	Policy    ExitPolicy
	Sess      *Session

	mu          sync.Mutex
	udpFlows    map[string]*net.UDPConn
	tcpFlows    map[string]*l3TCPFlow
	closed      atomic.Bool
	NATPackets  atomic.Uint64
	TCPPackets  atomic.Uint64
	ICMPReplied atomic.Uint64
	IPv6Blocked atomic.Uint64
}

// NewL3NATRouterInline creates a per-session L3NATRouter without spawning a competing RecvFrame loop,
// allowing ExitServer / QuicExitServer to dispatch MsgIPPacket frames inline via HandlePacket().
func NewL3NATRouterInline(sess *Session, gatewayIP string, policy ExitPolicy) *L3NATRouter {
	gw := net.ParseIP(gatewayIP)
	if gw == nil {
		gw = net.IPv4(10, 77, 0, 1)
	}
	return &L3NATRouter{
		GatewayIP: gw.To4(),
		Policy:    policy,
		Sess:      sess,
		udpFlows:  make(map[string]*net.UDPConn),
		tcpFlows:  make(map[string]*l3TCPFlow),
	}
}

func StartL3NATRouter(sess *Session, gatewayIP string, policy ExitPolicy) *L3NATRouter {
	r := NewL3NATRouterInline(sess, gatewayIP, policy)
	go r.rxLoop()
	return r
}

// CloseFlows closes all active UDP/TCP NAT flows without closing the underlying Q-Veil Session.
func (r *L3NATRouter) CloseFlows() {
	r.closed.Store(true)
	r.mu.Lock()
	for k, c := range r.udpFlows {
		_ = c.Close()
		delete(r.udpFlows, k)
	}
	for k, f := range r.tcpFlows {
		_ = f.upstream.Close()
		delete(r.tcpFlows, k)
	}
	r.mu.Unlock()
}

func (r *L3NATRouter) Close() error {
	r.CloseFlows()
	return r.Sess.Close()
}

// ForEachBatchedIPPacket unpacks a MsgIPPacketBatch payload ([uint16 BE len | pkt]...)
// and invokes fn on each complete IPv4/IPv6 packet slice.
func ForEachBatchedIPPacket(payload []byte, fn func([]byte)) {
	for off := 0; off+2 <= len(payload); {
		n := int(binary.BigEndian.Uint16(payload[off : off+2]))
		off += 2
		if n == 0 || off+n > len(payload) {
			return
		}
		fn(payload[off : off+n])
		off += n
	}
}

func (r *L3NATRouter) rxLoop() {
	for {
		mt, _, pkt, _, err := r.Sess.RecvFrame()
		if err != nil {
			return
		}
		switch mt {
		case MsgIPPacket:
			r.HandlePacket(pkt)
		case MsgIPPacketBatch:
			ForEachBatchedIPPacket(pkt, r.HandlePacket)
		}
	}
}

// HandlePacket processes one raw IPv4/IPv6 packet received inside a MsgIPPacket frame.
func (r *L3NATRouter) HandlePacket(pkt []byte) {
	if len(pkt) < 20 || r.closed.Load() {
		return
	}
	ver := pkt[0] >> 4
	if ver == 6 {
		// Fail-closed IPv6 leak barrier: drop IPv6 packets cleanly & record telemetry
		r.IPv6Blocked.Add(1)
		return
	}
	if ver != 4 {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return
	}
	proto := pkt[9]
	srcIP := net.IP(append([]byte(nil), pkt[12:16]...))
	dstIP := net.IP(append([]byte(nil), pkt[16:20]...))
	body := pkt[ihl:]

	switch proto {
	case 1: // ICMP Echo Request to tunnel gateway (10.77.0.1)
		if len(body) >= 8 && body[0] == 8 && dstIP.Equal(r.GatewayIP) {
			id := binary.BigEndian.Uint16(body[4:6])
			seq := binary.BigEndian.Uint16(body[6:8])
			reply := BuildIPv4ICMPEcho(r.GatewayIP, srcIP, 0, id, seq, body[8:])
			if err := r.Sess.SendFrame(MsgIPPacket, 0, reply); err == nil {
				r.ICMPReplied.Add(1)
			}
		}

	case 6: // Full RFC 793 IPv4/TCP NAT over TUN (fixes silent TCP drop in L3 TUN mode)
		r.handleTCP(srcIP, dstIP, body)

	case 17: // UDP NAT masquerade
		if len(body) < 8 {
			return
		}
		srcPort := binary.BigEndian.Uint16(body[0:2])
		dstPort := binary.BigEndian.Uint16(body[2:4])
		udpLen := int(binary.BigEndian.Uint16(body[4:6]))
		if udpLen < 8 || udpLen > len(body) {
			return
		}
		udpPayload := body[8:udpLen]
		if _, err := ValidateExitTarget(dstIP.String(), int(dstPort), r.Policy); err != nil {
			return // Strictly enforce anti-SSRF + port 25 block on L3 NAT!
		}
		r.forwardUDP(srcIP, srcPort, dstIP, dstPort, udpPayload)
	}
}

const l3MaxUDPFlows = 256 // Hard per-session UDP socket cap to prevent FD-exhaustion DoS

func (r *L3NATRouter) forwardUDP(clientIP net.IP, clientPort uint16, targetIP net.IP, targetPort uint16, payload []byte) {
	flowKey := fmt.Sprintf("%s:%d->%s:%d", clientIP.String(), clientPort, targetIP.String(), targetPort)
	r.mu.Lock()
	if r.closed.Load() {
		r.mu.Unlock()
		return
	}
	uc, exists := r.udpFlows[flowKey]
	if !exists {
		if len(r.udpFlows) >= l3MaxUDPFlows {
			r.mu.Unlock()
			return
		}
		dstAddr := &net.UDPAddr{IP: targetIP, Port: int(targetPort)}
		conn, err := net.DialUDP("udp4", nil, dstAddr)
		if err != nil {
			r.mu.Unlock()
			return
		}
		uc = conn
		r.udpFlows[flowKey] = uc
		go r.readUDPReply(flowKey, uc, targetIP, targetPort, clientIP, clientPort)
	}
	r.mu.Unlock()

	_ = uc.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := uc.Write(payload); err == nil {
		r.NATPackets.Add(1)
	}
}

func (r *L3NATRouter) readUDPReply(flowKey string, uc *net.UDPConn, targetIP net.IP, targetPort uint16, clientIP net.IP, clientPort uint16) {
	defer func() {
		r.mu.Lock()
		delete(r.udpFlows, flowKey)
		r.mu.Unlock()
		_ = uc.Close()
	}()
	buf := make([]byte, 2048)
	for {
		n, err := uc.Read(buf)
		if err != nil {
			return
		}
		replyPkt := BuildIPv4UDPPacket(targetIP, clientIP, targetPort, clientPort, buf[:n])
		if err := r.Sess.SendFrame(MsgIPPacket, 0, replyPkt); err != nil {
			return
		}
		r.NATPackets.Add(1)
	}
}
