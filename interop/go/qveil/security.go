package qveil

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

var (
	ssrfBlockedPrefixes = []netip.Prefix{
		// IPv4 special-use / metadata / CGNAT / benchmarking / TEST-NET / Class E
		netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
		netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT / Tailscale
		netip.MustParsePrefix("169.254.0.0/16"),  // RFC 3927 link-local / cloud metadata
		netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
		netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking / VPN fake-IP
		netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
		netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 Class E reserved + 255.255.255.255
		// IPv6 transition, NAT64, deprecated site-local & IPv4-embedded prefixes
		netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 NAT64 Well-Known Prefix
		netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 NAT64 Local-Use
		netip.MustParsePrefix("::ffff:0:0:0/96"), // RFC 2765 IPv4-translated
		netip.MustParsePrefix("::/96"),           // RFC 4291 deprecated IPv4-compatible
		netip.MustParsePrefix("100::/64"),        // RFC 6666 Discard-Only
		netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4
		netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo
		netip.MustParsePrefix("fec0::/10"),       // RFC 3879 deprecated IPv6 site-local
	}
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
)

// isTrustedProxyIP returns true only for local/private reverse-proxy sources
// (loopback, RFC 1918/ULA private, link-local unicast, and CGNAT/Tailscale).
func isTrustedProxyIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || cgnatPrefix.Contains(addr)
}

// IsPrivateOrMetadataIP returns true if ip is loopback, RFC 1918/ULA private LAN, link-local
// (including cloud metadata 169.254.169.254), CGNAT (100.64.0.0/10), IPv6 transition/NAT64/
// 6to4/Teredo/IPv4-compatible/IPv4-translated prefixes, benchmarking/TEST-NET, multicast, or unspecified.
// Commercial Exit nodes and Drop receivers MUST block these by default to prevent SSRF.
func IsPrivateOrMetadataIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok || !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range ssrfBlockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ValidateExitTarget enforces ExitPolicy against both literal IPs and DNS-resolved IPs (anti-DNS-rebinding SSRF).
func ValidateExitTarget(host string, port int, policy ExitPolicy) (string, error) {
	if port < 1 || port > 65535 {
		return "", errors.New("exit policy: invalid port")
	}
	if policy.BlockSMTPPort25 && port == 25 {
		return "", errors.New("exit policy: SMTP port 25 blocked")
	}
	if ip := net.ParseIP(host); ip != nil {
		if !policy.AllowLoopback && IsPrivateOrMetadataIP(ip) {
			return "", errors.New("exit policy: private/loopback/cloud-metadata IP blocked (anti-SSRF)")
		}
		return ip.String(), nil
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return "", errors.New("exit policy: DNS resolution failed")
	}
	for _, ip := range ips {
		if !policy.AllowLoopback && IsPrivateOrMetadataIP(ip) {
			return "", errors.New("exit policy: resolved private/cloud-metadata IP blocked (anti-DNS-rebinding SSRF)")
		}
	}
	return ips[0].String(), nil
}

// IPRateLimiter is a RAM-only per-IP token bucket for DoS protection on public Guard/Exit relays.
// Stores ONLY HMAC-SHA256 hashed buckets (with an ephemeral boot-time random key) in RAM.
type IPRateLimiter struct {
	mu       sync.Mutex
	key      [32]byte
	ratePerS float64
	burst    float64
	buckets  map[string]*tokenBucket
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func NewIPRateLimiter(ratePerSec, burst float64) *IPRateLimiter {
	l := &IPRateLimiter{
		ratePerS: ratePerSec,
		burst:    burst,
		buckets:  make(map[string]*tokenBucket),
	}
	_, _ = rand.Read(l.key[:])
	return l
}

func (l *IPRateLimiter) hashHost(host string) string {
	mac := hmac.New(sha256.New, l.key[:])
	mac.Write([]byte(host))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func (l *IPRateLimiter) Allow(remoteAddr string) bool {
	if l == nil {
		return true
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	// Bucket IPv6 clients by /64 subnet so rotating lower 64 interface bits cannot bypass rate limits!
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		if ip16 := ip.To16(); ip16 != nil {
			host = hex.EncodeToString(ip16[:8]) + "::/64"
		}
	}
	key := l.hashHost(host)
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.buckets) > 10000 {
		// Evict stale entries to keep RAM strictly bounded
		for k, b := range l.buckets {
			if now.Sub(b.last) > 2*time.Minute {
				delete(l.buckets, k)
			}
		}
		// Hard cap: if still over 10000 under distributed flood, deterministically evict oldest half (LRU)
		if len(l.buckets) > 10000 {
			type kv struct {
				k    string
				last time.Time
			}
			all := make([]kv, 0, len(l.buckets))
			for k, b := range l.buckets {
				all = append(all, kv{k: k, last: b.last})
			}
			sort.Slice(all, func(i, j int) bool { return all[i].last.Before(all[j].last) })
			toEvict := len(all) - 5000
			for i := 0; i < toEvict; i++ {
				delete(l.buckets, all[i].k)
			}
		}
	}
	b, ok := l.buckets[key]
	if !ok {
		l.buckets[key] = &tokenBucket{tokens: l.burst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	b.tokens += elapsed * l.ratePerS
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
