package qveil

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"sort"
	"sync"
	"time"
)

// IsPrivateOrMetadataIP returns true if ip is loopback, RFC 1918 private LAN, link-local
// (including cloud metadata 169.254.169.254), CGNAT (100.64.0.0/10), multicast, or unspecified.
// Commercial Exit nodes MUST block these by default to prevent SSRF against relay infrastructure.
func IsPrivateOrMetadataIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 100.64.0.0/10 (RFC 6598 CGNAT / Tailscale)
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
		// 169.254.0.0/16 (AWS/GCP/Azure metadata endpoint 169.254.169.254)
		if ip4[0] == 169 && ip4[1] == 254 {
			return true
		}
		// 0.0.0.0/8
		if ip4[0] == 0 {
			return true
		}
		// 240.0.0.0/4 (Class E reserved) & 255.255.255.255 (limited broadcast)
		if ip4[0] >= 240 || ip4.Equal(net.IPv4bcast) {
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
