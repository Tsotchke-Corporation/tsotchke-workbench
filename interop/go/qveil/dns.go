package qveil

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"
)

// DNSProxy is a local UDP DNS stub resolver that tunnels every RFC 1035 DNS query
// as DNS-over-TCP inside the 2-hop post-quantum Q-Veil circuit, eliminating ISP DNS leaks.
type DNSProxy struct {
	Addr           string
	UpstreamTCPDNS string
	conn           *net.UDPConn
	client         *ClientVPN
	queriesServed  atomic.Uint64
	closed         atomic.Bool
}

// StartDNSProxy binds a local UDP stub resolver (e.g. "127.0.0.1:5353") and forwards all
// DNS queries through the ClientVPN's 2-hop encrypted Q-Veil tunnel to upstreamTCPDNS (e.g. "1.1.1.1:53").
func (c *ClientVPN) StartDNSProxy(listenUDPAddr, upstreamTCPDNS string) (*DNSProxy, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", listenUDPAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve dns listen addr: %w", err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen udp dns: %w", err)
	}
	p := &DNSProxy{
		Addr:           conn.LocalAddr().String(),
		UpstreamTCPDNS: upstreamTCPDNS,
		conn:           conn,
		client:         c,
	}
	go p.serveLoop()
	return p, nil
}

func (p *DNSProxy) Close() error {
	p.closed.Store(true)
	return p.conn.Close()
}

func (p *DNSProxy) QueriesServed() uint64 {
	return p.queriesServed.Load()
}

func (p *DNSProxy) serveLoop() {
	buf := make([]byte, 4096)
	for {
		n, remote, err := p.conn.ReadFromUDP(buf)
		if err != nil {
			if p.closed.Load() {
				return
			}
			continue
		}
		if n < 12 {
			continue // Too short to be a valid RFC 1035 DNS header
		}
		query := make([]byte, n)
		copy(query, buf[:n])
		go p.handleQuery(remote, query)
	}
}

func (p *DNSProxy) handleQuery(remote *net.UDPAddr, query []byte) {
	stream, err := p.client.Dial(p.UpstreamTCPDNS)
	if err != nil {
		return
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(8 * time.Second))

	// RFC 1035 §4.2.2 TCP framing: 2-byte big-endian length prefix + DNS message
	var lenHdr [2]byte
	binary.BigEndian.PutUint16(lenHdr[:], uint16(len(query)))
	if _, err := stream.Write(lenHdr[:]); err != nil {
		return
	}
	if _, err := stream.Write(query); err != nil {
		return
	}

	if _, err := io.ReadFull(stream, lenHdr[:]); err != nil {
		return
	}
	respLen := int(binary.BigEndian.Uint16(lenHdr[:]))
	if respLen == 0 || respLen > 65535 {
		return
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(stream, resp); err != nil {
		return
	}

	p.queriesServed.Add(1)
	_, _ = p.conn.WriteToUDP(resp, remote)
}
