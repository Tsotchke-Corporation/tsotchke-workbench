package qveil

import (
	"container/list"
	"context"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// CLEARNET POST-QUANTUM TOR: .QVEIL VIRTUAL DNS + TRANSPARENT HIDDEN ROUTER
//
// - QVeilVirtualDNS intercepts RFC 1035 DNS queries for `<64-hex>.qveil`,
//   validating them strictly via ParseQVeilAddress (rejecting malformed `.qveil`
//   domains with NXDOMAIN) and deterministically mapping valid services into
//   10.88.64.0/18 (10.88.64.1 - 10.88.127.254, 16,382 slots) with collision
//   probing, thread-safe bi-directional maps, and LRU eviction.
// - Non-.qveil clearnet queries forward cleanly to a configured upstream DNS.
// - QVeilHiddenRouter resolves `(virtualIP, port)` or `<64-hex>.qveil` targets
//   into E2E Zero-Lattice-SPOF PQ HiddenServiceConn streams (direct or Guard-
//   wrapped blind rendezvous) and exposes both a `DialTarget` hook and a
//   loopback-only RFC 1928 SOCKS5 proxy so `curl --socks5-hostname` reaches
//   `.qveil` services natively without root TUN!
// ============================================================================

const (
	// Virtual IPv4 pool: 10.88.64.0/18 -> usable 10.88.64.1 .. 10.88.127.254 (16,382 slots).
	qveilVirtualNetBase  uint32 = (10 << 24) | (88 << 16) | (64 << 8)
	qveilVirtualNetMask  uint32 = 0xFFFFC000
	qveilVirtualMaxSlots uint32 = 16382

	// M8: Bound concurrent UDP handler goroutines and enforce 3x TTL cooldown before virtual IP reuse.
	maxConcurrentUDP                 = 64
	qveilVirtualDNSTTLSeconds uint32 = 5
	qveilSlotReuseCooldown           = 15 * time.Second

	dnsTypeA    uint16 = 1
	dnsTypeAAAA uint16 = 28
	dnsTypeANY  uint16 = 255
	dnsClassIN  uint16 = 1

	dnsRcodeNoError  uint16 = 0
	dnsRcodeFormErr  uint16 = 1
	dnsRcodeServFail uint16 = 2
	dnsRcodeNXDomain uint16 = 3
)

// VirtualDNSEntry is a point-in-time snapshot of a `.qveil` <-> `10.88.64.0/18` mapping.
type VirtualDNSEntry struct {
	Domain    string    `json:"domain"`
	VirtualIP string    `json:"virtualIp"`
	LastUsed  time.Time `json:"lastUsed"`
}

type vdnsRecord struct {
	domain   string
	slot     uint32
	ip       net.IP
	lastUsed time.Time
	lruElem  *list.Element
}

type vdnsSlotCooldown struct {
	prevDomain string
	expiresAt  time.Time
}

// QVeilVirtualDNS intercepts `.qveil` RFC 1035 DNS queries and deterministically maps valid
// `<64-hex>.qveil` service addresses into 10.88.64.0/18 with collision probing & LRU eviction.
type QVeilVirtualDNS struct {
	mu            sync.Mutex
	maxCapacity   int
	byDomain      map[string]*vdnsRecord
	bySlot        map[uint32]*vdnsRecord
	cooldown      map[uint32]vdnsSlotCooldown
	lru           *list.List // front = MRU, back = LRU
	reuseCooldown time.Duration
	nowFn         func() time.Time

	upstreamMu sync.RWMutex
	upstream   func(query []byte) ([]byte, error)

	udpMu  sync.Mutex
	udpCon *net.UDPConn
	closed atomic.Bool

	qveilQueries      atomic.Uint64
	nxdomainQueries   atomic.Uint64
	forwardedQueries  atomic.Uint64
	droppedUDPQueries atomic.Uint64
}

// NewQVeilVirtualDNS creates a `.qveil` virtual DNS interceptor with optional upstream forwarder
// for non-`.qveil` clearnet queries.
func NewQVeilVirtualDNS(upstreamForwarder func(query []byte) ([]byte, error)) *QVeilVirtualDNS {
	return NewQVeilVirtualDNSWithCapacity(int(qveilVirtualMaxSlots), upstreamForwarder)
}

// NewQVeilVirtualDNSWithCapacity creates a QVeilVirtualDNS with a bounded slot cache capacity
// (clamped to [1, 16382]). Useful for testing deterministic LRU eviction.
func NewQVeilVirtualDNSWithCapacity(capacity int, upstreamForwarder func(query []byte) ([]byte, error)) *QVeilVirtualDNS {
	if capacity <= 0 || capacity > int(qveilVirtualMaxSlots) {
		capacity = int(qveilVirtualMaxSlots)
	}
	return &QVeilVirtualDNS{
		maxCapacity:   capacity,
		byDomain:      make(map[string]*vdnsRecord),
		bySlot:        make(map[uint32]*vdnsRecord),
		cooldown:      make(map[uint32]vdnsSlotCooldown),
		lru:           list.New(),
		reuseCooldown: qveilSlotReuseCooldown,
		nowFn:         time.Now,
		upstream:      upstreamForwarder,
	}
}

func (v *QVeilVirtualDNS) now() time.Time {
	if v.nowFn != nil {
		return v.nowFn().UTC()
	}
	return time.Now().UTC()
}

// DroppedUDPCount returns the count of excess UDP packets dropped due to bounded concurrency.
func (v *QVeilVirtualDNS) DroppedUDPCount() uint64 {
	return v.droppedUDPQueries.Load()
}

// NewUDPUpstreamForwarder returns an upstream DNS forwarder talking UDP to upstreamAddr (e.g. local DNSProxy).
func NewUDPUpstreamForwarder(upstreamAddr string, timeout time.Duration) func([]byte) ([]byte, error) {
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	return func(query []byte) ([]byte, error) {
		conn, err := net.DialTimeout("udp", upstreamAddr, timeout)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		resp := make([]byte, 4096)
		n, err := conn.Read(resp)
		if err != nil {
			return nil, err
		}
		return resp[:n], nil
	}
}

// SetUpstream replaces the upstream clearnet DNS forwarder.
func (v *QVeilVirtualDNS) SetUpstream(fn func(query []byte) ([]byte, error)) {
	v.upstreamMu.Lock()
	v.upstream = fn
	v.upstreamMu.Unlock()
}

func slotToIPv4(slot uint32) net.IP {
	addr := qveilVirtualNetBase + slot
	return net.IPv4(byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)).To4()
}

func ipv4ToSlot(ip net.IP) (uint32, bool) {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0, false
	}
	val := binary.BigEndian.Uint32(ip4)
	if (val & qveilVirtualNetMask) != qveilVirtualNetBase {
		return 0, false
	}
	slot := val - qveilVirtualNetBase
	if slot < 1 || slot > qveilVirtualMaxSlots {
		return 0, false
	}
	return slot, true
}

// IsVirtualQVeilIP reports whether ip falls inside the usable 10.88.64.1-10.88.127.254 virtual pool.
func IsVirtualQVeilIP(ip net.IP) bool {
	_, ok := ipv4ToSlot(ip)
	return ok
}

func primarySlotForDomain(canonicalDomain string) uint32 {
	sum := sha3.Sum256([]byte("qveil-vdns-v1:" + canonicalDomain))
	h := binary.BigEndian.Uint32(sum[:4])
	return (h % qveilVirtualMaxSlots) + 1
}

// FormatQVeilDNSName converts a canonical `<64-hex>.qveil` address into the RFC 1035-compliant
// split-label DNS form `<32-hex>.<32-hex>.qveil` (two 32-octet labels, strictly <= 63 octets/label).
func FormatQVeilDNSName(qveilAddr string) (string, error) {
	idHex, err := ParseQVeilAddress(qveilAddr)
	if err != nil {
		return "", err
	}
	return idHex[:32] + "." + idHex[32:] + ".qveil", nil
}

// canonicalizeQVeilDNSName validates either `<64-hex>.qveil` OR the RFC 1035 split-label form
// `<32-hex>.<32-hex>.qveil` strictly via ParseQVeilAddress, rejecting all other `.qveil` names.
func canonicalizeQVeilDNSName(raw string) (string, error) {
	trimmed := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if !strings.HasSuffix(trimmed, ".qveil") {
		return "", fmt.Errorf("not a .qveil domain: %q", raw)
	}
	prefix := strings.TrimSuffix(trimmed, ".qveil")
	if strings.ContainsRune(prefix, '.') {
		parts := strings.Split(prefix, ".")
		if len(parts) != 2 || len(parts[0]) != 32 || len(parts[1]) != 32 {
			return "", fmt.Errorf("invalid .qveil DNS name %q: expected <64-hex>.qveil or <32-hex>.<32-hex>.qveil", raw)
		}
		prefix = parts[0] + parts[1]
	}
	idHex, err := ParseQVeilAddress(prefix + ".qveil")
	if err != nil {
		return "", err
	}
	return FormatQVeilAddress(idHex), nil
}

// ResolveOrAllocate strictly validates qveilDomain via ParseQVeilAddress (supporting both
// `<64-hex>.qveil` and RFC 1035 `<32-hex>.<32-hex>.qveil`) and returns its deterministic IPv4
// address in 10.88.64.0/18 (collision-checked, LRU-tracked).
func (v *QVeilVirtualDNS) ResolveOrAllocate(qveilDomain string) (net.IP, error) {
	canonical, err := canonicalizeQVeilDNSName(qveilDomain)
	if err != nil {
		return nil, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	now := v.now()
	if rec, ok := v.byDomain[canonical]; ok {
		rec.lastUsed = now
		v.lru.MoveToFront(rec.lruElem)
		return append(net.IP(nil), rec.ip...), nil
	}

	// Evict least-recently-used entry if cache reached capacity, placing its slot in
	// >= 15s cooldown (3x the 5s DNS TTL) to prevent stale-cache misrouting to another service.
	if len(v.byDomain) >= v.maxCapacity {
		if oldest := v.lru.Back(); oldest != nil {
			evicted := oldest.Value.(*vdnsRecord)
			v.lru.Remove(oldest)
			delete(v.byDomain, evicted.domain)
			delete(v.bySlot, evicted.slot)
			cdDur := v.reuseCooldown
			if cdDur < qveilSlotReuseCooldown {
				cdDur = qveilSlotReuseCooldown
			}
			v.cooldown[evicted.slot] = vdnsSlotCooldown{
				prevDomain: evicted.domain,
				expiresAt:  now.Add(cdDur),
			}
		}
	}

	// Deterministic primary slot with linear probing on collision or active cooldown.
	startSlot := primarySlotForDomain(canonical)
	chosenSlot := uint32(0)
	for probe := uint32(0); probe < qveilVirtualMaxSlots; probe++ {
		candidate := ((startSlot - 1 + probe) % qveilVirtualMaxSlots) + 1
		if _, occupied := v.bySlot[candidate]; occupied {
			continue
		}
		if cd, cooling := v.cooldown[candidate]; cooling {
			if now.Before(cd.expiresAt) {
				if cd.prevDomain != canonical {
					continue
				}
			}
			delete(v.cooldown, candidate)
		}
		chosenSlot = candidate
		break
	}
	if chosenSlot == 0 {
		return nil, errors.New("virtual DNS IPv4 pool exhausted (remaining slots in reuse cooldown)")
	}

	ip := slotToIPv4(chosenSlot)
	rec := &vdnsRecord{
		domain:   canonical,
		slot:     chosenSlot,
		ip:       ip,
		lastUsed: now,
	}
	rec.lruElem = v.lru.PushFront(rec)
	v.byDomain[canonical] = rec
	v.bySlot[chosenSlot] = rec
	return append(net.IP(nil), ip...), nil
}

// LookupByIP resolves a virtual IPv4 in 10.88.64.0/18 back to its `<64-hex>.qveil` address.
func (v *QVeilVirtualDNS) LookupByIP(ip net.IP) (string, bool) {
	slot, ok := ipv4ToSlot(ip)
	if !ok {
		return "", false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	rec, exists := v.bySlot[slot]
	if !exists {
		return "", false
	}
	rec.lastUsed = v.now()
	v.lru.MoveToFront(rec.lruElem)
	return rec.domain, true
}

// LookupByIPString parses ipStr and performs a reverse lookup in the virtual DNS table.
func (v *QVeilVirtualDNS) LookupByIPString(ipStr string) (string, bool) {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return "", false
	}
	return v.LookupByIP(ip)
}

// LookupByDomain returns the currently mapped virtual IP for qveilDomain without allocating.
func (v *QVeilVirtualDNS) LookupByDomain(qveilDomain string) (net.IP, bool) {
	canonical, err := canonicalizeQVeilDNSName(qveilDomain)
	if err != nil {
		return nil, false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	rec, ok := v.byDomain[canonical]
	if !ok {
		return nil, false
	}
	rec.lastUsed = v.now()
	v.lru.MoveToFront(rec.lruElem)
	return append(net.IP(nil), rec.ip...), true
}

// Entries returns a snapshot of all active virtual DNS mappings ordered from MRU to LRU.
func (v *QVeilVirtualDNS) Entries() []VirtualDNSEntry {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]VirtualDNSEntry, 0, v.lru.Len())
	for e := v.lru.Front(); e != nil; e = e.Next() {
		rec := e.Value.(*vdnsRecord)
		out = append(out, VirtualDNSEntry{
			Domain:    rec.domain,
			VirtualIP: rec.ip.String(),
			LastUsed:  rec.lastUsed,
		})
	}
	return out
}

// Stats returns counts of valid .qveil queries, NXDOMAIN rejections, and forwarded clearnet queries.
func (v *QVeilVirtualDNS) Stats() (qveilHits, nxdomains, forwarded uint64) {
	return v.qveilQueries.Load(), v.nxdomainQueries.Load(), v.forwardedQueries.Load()
}

type dnsQuestion struct {
	Name   string
	QType  uint16
	QClass uint16
	EndOff int
}

// parseDNSQuestion extracts the first RFC 1035 question from a raw DNS wire packet with strict
// bounds and compression-pointer loop checks.
func parseDNSQuestion(pkt []byte) (dnsQuestion, error) {
	if len(pkt) < 12 {
		return dnsQuestion{}, errors.New("DNS packet shorter than 12-byte header")
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return dnsQuestion{}, errors.New("DNS packet has zero questions")
	}

	var labels []string
	off := 12
	endOff := -1
	jumps := 0
	const maxJumps = 16
	totalLen := 0

	for {
		if off >= len(pkt) {
			return dnsQuestion{}, errors.New("truncated DNS QNAME")
		}
		l := int(pkt[off])
		if l == 0 {
			if endOff < 0 {
				endOff = off + 1
			}
			break
		}
		if (l & 0xC0) == 0xC0 {
			if off+1 >= len(pkt) {
				return dnsQuestion{}, errors.New("truncated DNS compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(pkt[off:off+2]) & 0x3FFF)
			if ptr >= len(pkt) {
				return dnsQuestion{}, errors.New("out-of-bounds DNS compression pointer")
			}
			if endOff < 0 {
				endOff = off + 2
			}
			off = ptr
			jumps++
			if jumps > maxJumps {
				return dnsQuestion{}, errors.New("DNS compression pointer loop detected")
			}
			continue
		}
		if (l & 0xC0) != 0 {
			return dnsQuestion{}, errors.New("invalid DNS label type bits")
		}
		off++
		if off+l > len(pkt) {
			return dnsQuestion{}, errors.New("truncated DNS label")
		}
		totalLen += l + 1
		if totalLen > 255 {
			return dnsQuestion{}, errors.New("DNS QNAME exceeds 255 octets")
		}
		labels = append(labels, string(pkt[off:off+l]))
		off += l
	}

	if endOff+4 > len(pkt) {
		return dnsQuestion{}, errors.New("truncated DNS QTYPE/QCLASS")
	}
	qType := binary.BigEndian.Uint16(pkt[endOff : endOff+2])
	qClass := binary.BigEndian.Uint16(pkt[endOff+2 : endOff+4])
	return dnsQuestion{
		Name:   strings.ToLower(strings.Join(labels, ".")),
		QType:  qType,
		QClass: qClass,
		EndOff: endOff + 4,
	}, nil
}

// BuildDNSQueryA constructs a minimal RFC 1035 wire query for an A record (useful for clients and tests).
func BuildDNSQueryA(txID uint16, domain string) ([]byte, error) {
	return BuildDNSQuery(txID, domain, dnsTypeA)
}

// BuildDNSQuery constructs a minimal RFC 1035 wire query for domain and qtype.
// If domain is a canonical `<64-hex>.qveil` address, it is automatically encoded in the
// RFC 1035-compliant `<32-hex>.<32-hex>.qveil` two-label form (32 <= 63 octets per label).
func BuildDNSQuery(txID uint16, domain string, qtype uint16) ([]byte, error) {
	trimmed := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if trimmed == "" {
		return nil, errors.New("empty domain name")
	}
	if strings.HasSuffix(strings.ToLower(trimmed), ".qveil") {
		if splitName, err := FormatQVeilDNSName(trimmed); err == nil {
			trimmed = splitName
		}
	}
	labels := strings.Split(trimmed, ".")
	buf := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(buf[0:2], txID)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // Standard query, RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, fmt.Errorf("invalid DNS label %q", lbl)
		}
		buf = append(buf, byte(len(lbl)))
		buf = append(buf, lbl...)
	}
	buf = append(buf, 0x00) // root terminator
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], dnsClassIN)
	buf = append(buf, tail[:]...)
	return buf, nil
}

func buildDNSReplyHeader(query []byte, qEnd int, rcode uint16, anCount uint16) []byte {
	reqFlags := binary.BigEndian.Uint16(query[2:4])
	rd := reqFlags & 0x0100
	// QR=1 (0x8000), AA=1 (0x0400), RA=1 (0x0080), preserve RD, set RCODE
	respFlags := uint16(0x8480) | rd | (rcode & 0x000F)

	out := make([]byte, 12, qEnd+16)
	copy(out[0:2], query[0:2]) // TXID
	binary.BigEndian.PutUint16(out[2:4], respFlags)
	binary.BigEndian.PutUint16(out[4:6], 1) // QDCOUNT=1
	binary.BigEndian.PutUint16(out[6:8], anCount)
	binary.BigEndian.PutUint16(out[8:10], 0)  // NSCOUNT
	binary.BigEndian.PutUint16(out[10:12], 0) // ARCOUNT
	out = append(out, query[12:qEnd]...)
	return out
}

// HandleDNSQuery processes a single raw RFC 1035 DNS packet:
//   - Any `*.qveil` name is validated strictly via ParseQVeilAddress:
//     - Valid `<64-hex>.qveil` A/ANY query -> deterministic `10.88.64.0/18` A record (NOERROR).
//     - Valid `<64-hex>.qveil` non-A (e.g. AAAA) query -> NODATA (NOERROR, ANCOUNT=0).
//     - Malformed `.qveil` domain -> NXDOMAIN (RCODE=3).
//   - Non-`.qveil` queries forward cleanly to the configured upstream DNS forwarder.
func (v *QVeilVirtualDNS) HandleDNSQuery(query []byte) ([]byte, error) {
	q, err := parseDNSQuestion(query)
	if err != nil {
		if len(query) >= 12 {
			// Return FORMERR for malformed packets with a valid 12-byte header.
			resp := make([]byte, 12)
			copy(resp[0:2], query[0:2])
			binary.BigEndian.PutUint16(resp[2:4], 0x8080|dnsRcodeFormErr)
			return resp, nil
		}
		return nil, err
	}

	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	if name == "qveil" || strings.HasSuffix(name, ".qveil") {
		ip, allocErr := v.ResolveOrAllocate(name)
		if allocErr != nil {
			v.nxdomainQueries.Add(1)
			return buildDNSReplyHeader(query, q.EndOff, dnsRcodeNXDomain, 0), nil
		}
		v.qveilQueries.Add(1)
		if q.QType != dnsTypeA && q.QType != dnsTypeANY {
			// Valid .qveil queried for AAAA/TXT/etc.: return NOERROR/NODATA so dual-stack
			// resolvers immediately use the IPv4 A record without negative-caching NXDOMAIN.
			return buildDNSReplyHeader(query, q.EndOff, dnsRcodeNoError, 0), nil
		}
		resp := buildDNSReplyHeader(query, q.EndOff, dnsRcodeNoError, 1)
		// Answer RR: pointer 0xC00C (QNAME at offset 12), TYPE=A(1), CLASS=IN(1), TTL=5s, RDLENGTH=4, RDATA=IPv4
		var rr [16]byte
		rr[0] = 0xC0
		rr[1] = 0x0C
		binary.BigEndian.PutUint16(rr[2:4], dnsTypeA)
		binary.BigEndian.PutUint16(rr[4:6], dnsClassIN)
		binary.BigEndian.PutUint32(rr[6:10], qveilVirtualDNSTTLSeconds)
		binary.BigEndian.PutUint16(rr[10:12], 4)
		copy(rr[12:16], ip.To4())
		resp = append(resp, rr[:]...)
		return resp, nil
	}

	// Non-.qveil clearnet query -> forward cleanly to upstream DNS!
	v.upstreamMu.RLock()
	up := v.upstream
	v.upstreamMu.RUnlock()
	if up == nil {
		return buildDNSReplyHeader(query, q.EndOff, dnsRcodeServFail, 0), nil
	}
	v.forwardedQueries.Add(1)
	resp, err := up(query)
	if err != nil {
		return buildDNSReplyHeader(query, q.EndOff, dnsRcodeServFail, 0), nil
	}
	return resp, nil
}

// StartUDP binds a strictly loopback-only UDP DNS listener (e.g. "127.0.0.1:5353" or "127.0.0.1:0")
// serving RFC 1035 `.qveil` virtual DNS + upstream clearnet forwarding.
func (v *QVeilVirtualDNS) StartUDP(listenAddr string) (string, error) {
	if err := ValidateLoopbackListenAddr(listenAddr); err != nil {
		return "", err
	}
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return "", fmt.Errorf("resolve virtual DNS listen addr: %w", err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return "", fmt.Errorf("listen virtual DNS UDP: %w", err)
	}
	v.udpMu.Lock()
	if v.udpCon != nil {
		_ = v.udpCon.Close()
	}
	v.udpCon = conn
	v.closed.Store(false)
	v.udpMu.Unlock()

	go v.serveUDP(conn)
	return conn.LocalAddr().String(), nil
}

func (v *QVeilVirtualDNS) serveUDP(conn *net.UDPConn) {
	sem := make(chan struct{}, maxConcurrentUDP)
	buf := make([]byte, 4096)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			if v.closed.Load() {
				return
			}
			continue
		}
		if n < 12 {
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			v.droppedUDPQueries.Add(1)
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go func(r *net.UDPAddr, q []byte) {
			defer func() { <-sem }()
			resp, hErr := v.HandleDNSQuery(q)
			if hErr == nil && len(resp) > 0 {
				_, _ = conn.WriteToUDP(resp, r)
			}
		}(remote, pkt)
	}
}

// Close shuts down the UDP listener if started.
func (v *QVeilVirtualDNS) Close() error {
	v.closed.Store(true)
	v.udpMu.Lock()
	c := v.udpCon
	v.udpCon = nil
	v.udpMu.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}

// ============================================================================
// QVeilHiddenRouter: Transparent Virtual-IP + SOCKS5 Router for `.qveil`
// ============================================================================

// QVeilHiddenRouter resolves `10.88.64.0/18` virtual IPs and `<64-hex>.qveil` hostnames
// into E2E Zero-Lattice-SPOF PQ HiddenServiceConn pipes (using multi-hop Guard/blind
// rendezvous when configured, or direct Rendezvous otherwise).
type QVeilHiddenRouter struct {
	VirtualDNS          *QVeilVirtualDNS
	RendezvousAddr      string
	DialRendezvous      func(context.Context) (net.Conn, error) // Optional blind Rendezvous dialer (e.g. Guard/SOCKS5)
	GuardAddr           string                                  // Optional Guard relay address for blind multi-hop Rendezvous
	Voucher             *AccessVoucher
	PinnedGuardIDHex    string
	PadCells            bool
	FallbackDialContext func(ctx context.Context, network, addr string) (net.Conn, error)

	dialedHidden atomic.Uint64
}

// DialedHiddenCount returns the total number of `.qveil` hidden service connections opened.
func (r *QVeilHiddenRouter) DialedHiddenCount() uint64 {
	return r.dialedHidden.Load()
}

func (r *QVeilHiddenRouter) dialHidden(qveilAddr string) (*HiddenServiceConn, error) {
	var (
		conn *HiddenServiceConn
		err  error
	)
	switch {
	case r.DialRendezvous != nil:
		conn, err = DialHiddenServiceViaDialer(r.DialRendezvous, qveilAddr, r.PadCells)
	case strings.TrimSpace(r.GuardAddr) != "":
		if strings.TrimSpace(r.RendezvousAddr) == "" {
			return nil, errors.New("FAIL-CLOSED: RendezvousAddr is required when GuardAddr is set")
		}
		conn, err = DialHiddenServiceViaGuard(r.GuardAddr, r.RendezvousAddr, qveilAddr, r.PadCells, r.Voucher, r.PinnedGuardIDHex)
	case strings.TrimSpace(r.RendezvousAddr) != "":
		conn, err = DialHiddenService(r.RendezvousAddr, qveilAddr, r.PadCells)
	default:
		return nil, errors.New("FAIL-CLOSED: QVeilHiddenRouter requires DialRendezvous or RendezvousAddr")
	}
	if err != nil {
		return nil, err
	}
	r.dialedHidden.Add(1)
	return conn, nil
}

// DialVirtualIP looks up `<64-hex>.qveil` for virtualIP in QVeilVirtualDNS and opens a PQ HiddenServiceConn.
func (r *QVeilHiddenRouter) DialVirtualIP(ctx context.Context, virtualIP net.IP, port int) (net.Conn, error) {
	if r.VirtualDNS == nil {
		return nil, errors.New("FAIL-CLOSED: VirtualDNS is not configured on QVeilHiddenRouter")
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %d", port)
	}
	domain, ok := r.VirtualDNS.LookupByIP(virtualIP)
	if !ok {
		return nil, fmt.Errorf("FAIL-CLOSED: no .qveil mapping for virtual IP %s", virtualIP.String())
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	return r.dialHidden(domain)
}

// DialTarget is a standard net.Dialer.DialContext / SOCKS5 / http.Transport.DialContext hook.
// It transparently routes:
//   - `<64-hex>.qveil:<port>` -> E2E PQ HiddenServiceConn (zero root TUN required!)
//   - `10.88.64.x:<port>` -> reverse-lookup via QVeilVirtualDNS -> E2E PQ HiddenServiceConn
//   - clearnet `host:port` -> FallbackDialContext (or fail-closed error if nil)
func (r *QVeilHiddenRouter) DialTarget(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}

	lowerHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if strings.HasSuffix(lowerHost, ".qveil") {
		canonical, pErr := canonicalizeQVeilDNSName(lowerHost)
		if pErr != nil {
			return nil, fmt.Errorf("FAIL-CLOSED: %w", pErr)
		}
		if r.VirtualDNS != nil {
			_, _ = r.VirtualDNS.ResolveOrAllocate(canonical)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		return r.dialHidden(canonical)
	}

	if ip := net.ParseIP(host); ip != nil && IsVirtualQVeilIP(ip) {
		return r.DialVirtualIP(ctx, ip, port)
	}

	if r.FallbackDialContext != nil {
		return r.FallbackDialContext(ctx, network, addr)
	}
	return nil, fmt.Errorf("FAIL-CLOSED: target %q is not a .qveil service and no fallback dialer is configured", addr)
}

// SpliceVirtualTarget connects localConn bidirectionally to the `.qveil` hidden service mapped
// to `(virtualIP, port)` (suitable for transparent TCP listeners or userspace L3/TCP stacks).
func (r *QVeilHiddenRouter) SpliceVirtualTarget(ctx context.Context, localConn net.Conn, virtualIP net.IP, port int) error {
	remote, err := r.DialVirtualIP(ctx, virtualIP, port)
	if err != nil {
		return err
	}
	defer remote.Close()
	spliceBidirectional(localConn, remote)
	return nil
}

// QVeilHiddenSOCKS5 is a strictly loopback-only RFC 1928 SOCKS5 listener backed by QVeilHiddenRouter,
// enabling `curl --socks5-hostname 127.0.0.1:<port> http://<64-hex>.qveil/` without TUN or root.
type QVeilHiddenSOCKS5 struct {
	Addr     string
	listener net.Listener
	router   *QVeilHiddenRouter
	closed   atomic.Bool
}

// StartSOCKS5 starts a loopback-only RFC 1928 SOCKS5 server routing `.qveil` and `10.88.64.0/18`
// targets through QVeilHiddenRouter.DialTarget.
func (r *QVeilHiddenRouter) StartSOCKS5(listenAddr string) (*QVeilHiddenSOCKS5, error) {
	if err := ValidateLoopbackListenAddr(listenAddr); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen hidden router SOCKS5: %w", err)
	}
	s := &QVeilHiddenSOCKS5{
		Addr:     ln.Addr().String(),
		listener: ln,
		router:   r,
	}
	go s.acceptLoop()
	return s, nil
}

// Close shuts down the SOCKS5 listener.
func (s *QVeilHiddenSOCKS5) Close() error {
	s.closed.Store(true)
	return s.listener.Close()
}

func (s *QVeilHiddenSOCKS5) acceptLoop() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if s.closed.Load() {
				return
			}
			continue
		}
		go s.handleSOCKS5Conn(conn)
	}
}

func (s *QVeilHiddenSOCKS5) handleSOCKS5Conn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	// 1. Greeting: [VER=5 | NMETHODS | METHODS...]
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// 2. Request: [VER=5 | CMD=1(CONNECT) | RSV=0 | ATYP | DST.ADDR | DST.PORT]
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case 0x01: // IPv4
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03: // Domain
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return
		}
		dom := make([]byte, lb[0])
		if _, err := io.ReadFull(conn, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04: // IPv6
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	remote, err := s.router.DialTarget(ctx, "tcp", target)
	cancel()
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	_ = conn.SetDeadline(time.Time{})
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	spliceBidirectional(conn, remote)
}

func spliceBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = b.Close()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = a.Close()
		}
	}()
	wg.Wait()
}
