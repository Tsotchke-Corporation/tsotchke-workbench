package qveil

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// RelayHealthStatus records the last live reachability check for a single Q-Veil relay.
type RelayHealthStatus struct {
	Addr         string `json:"addr"`
	Role         string `json:"role"`
	Region       string `json:"region"`
	Jurisdiction string `json:"jurisdiction"`
	ASN          uint32 `json:"asn"`
	Transport    string `json:"transport,omitempty"` // "quic" or "tcp"
	Alive        bool   `json:"alive"`
	LatencyMs    int64  `json:"latencyMs"`
	CheckedAt    int64  `json:"checkedAtUnix"`
}

// DirectoryHealthProber periodically checks TCP reachability of all configured relays
// and automatically re-signs the IssuerHTTPServer's Ed25519 + SLH-DSA + ML-DSA-87 directory
// whenever a relay goes down, recovers, or approaches directory TTL expiry.
type DirectoryHealthProber struct {
	server    *IssuerHTTPServer
	allRelays []RelayDescriptor
	interval  time.Duration
	timeout   time.Duration
	dialFn    func(ctx context.Context, addr string) error
	quicDial  func(ctx context.Context, addr string) error

	mu            sync.RWMutex
	statuses      []RelayHealthStatus
	lastLiveSet   string
	lastResignAt  time.Time
	resignCount   uint64
}

// NewDirectoryHealthProber creates a background relay health prober for an IssuerHTTPServer.
func NewDirectoryHealthProber(srv *IssuerHTTPServer, relays []RelayDescriptor, interval, timeout time.Duration) *DirectoryHealthProber {
	if interval <= 0 {
		interval = 60 * time.Second
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	copied := append([]RelayDescriptor(nil), relays...)
	return &DirectoryHealthProber{
		server:    srv,
		allRelays: copied,
		interval:  interval,
		timeout:   timeout,
		dialFn: func(ctx context.Context, addr string) error {
			var d net.Dialer
			c, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return err
			}
			_ = c.Close()
			return nil
		},
		quicDial: func(ctx context.Context, addr string) error {
			tlsCfg := &tls.Config{
				InsecureSkipVerify: true, // Reachability probe only; data-plane pins Ed25519+SLH-DSA+ML-DSA-87!
				NextProtos:         []string{QuicALPN},
			}
			qCfg := &quic.Config{HandshakeIdleTimeout: 3 * time.Second}
			conn, err := quic.DialAddr(ctx, addr, tlsCfg, qCfg)
			if err != nil {
				return err
			}
			_ = conn.CloseWithError(0, "health-probe")
			return nil
		},
	}
}

// ProbeOnce probes all configured relays concurrently and updates the signed directory if needed.
func (p *DirectoryHealthProber) ProbeOnce(ctx context.Context) []RelayHealthStatus {
	p.mu.RLock()
	relaysSnap := append([]RelayDescriptor(nil), p.allRelays...)
	p.mu.RUnlock()

	n := len(relaysSnap)
	statuses := make([]RelayHealthStatus, n)
	var wg sync.WaitGroup
	wg.Add(n)

	for i, r := range relaysSnap {
		go func(idx int, desc RelayDescriptor) {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(ctx, p.timeout)
			defer cancel()
			start := time.Now()
			transport := "tcp"
			var err error
			if desc.QuicAddr != "" && p.quicDial != nil {
				transport = "quic"
				err = p.quicDial(pCtx, desc.QuicAddr)
			} else {
				err = p.dialFn(pCtx, desc.Addr)
			}
			lat := time.Since(start).Milliseconds()
			statuses[idx] = RelayHealthStatus{
				Addr:         desc.Addr,
				Role:         desc.Role,
				Region:       desc.Region,
				Jurisdiction: desc.Jurisdiction,
				ASN:          desc.ASN,
				Transport:    transport,
				Alive:        err == nil,
				LatencyMs:    lat,
				CheckedAt:    time.Now().UTC().Unix(),
			}
		}(i, r)
	}
	wg.Wait()

	p.mu.Lock()
	var live []RelayDescriptor
	sigKey := ""
	for i, st := range statuses {
		if st.Alive && i < len(p.allRelays) {
			live = append(live, p.allRelays[i])
			sigKey += st.Addr + "|"
		}
	}

	p.statuses = statuses
	needResign := sigKey != p.lastLiveSet || (p.server != nil && time.Since(p.lastResignAt) >= p.server.dirTTL/2)
	if needResign && p.server != nil {
		if err := p.server.UpdateLiveRelays(live); err == nil {
			p.lastLiveSet = sigKey
			p.lastResignAt = time.Now().UTC()
			p.resignCount++
		}
	}
	p.mu.Unlock()
	return statuses
}

func samePinnedRelayIdentity(a, b PublicIdentity) bool {
	return a.IDHex != "" &&
		subtle.ConstantTimeCompare([]byte(a.IDHex), []byte(b.IDHex)) == 1 &&
		len(a.EdPub) > 0 && subtle.ConstantTimeCompare(a.EdPub, b.EdPub) == 1 &&
		len(a.SlhPub) > 0 && subtle.ConstantTimeCompare(a.SlhPub, b.SlhPub) == 1 &&
		len(a.DsaPub) > 0 && subtle.ConstantTimeCompare(a.DsaPub, b.DsaPub) == 1
}

func verifyUFTHostMatchesRelay(relayAddr, uftAddr string) error {
	if uftAddr == "" {
		return nil
	}
	rh, _, err := net.SplitHostPort(relayAddr)
	if err != nil {
		return fmt.Errorf("invalid pinned relay addr %q: %w", relayAddr, err)
	}
	uh, _, err := net.SplitHostPort(uftAddr)
	if err != nil {
		return fmt.Errorf("invalid UFT addr %q: %w", uftAddr, err)
	}
	if rh != uh {
		return fmt.Errorf("UFT host %q does not match pinned relay host %q", uh, rh)
	}
	return nil
}

// UpdateRelayUFTMetadata verifies a Triple-Family PQ self-signed RelayDescriptor from an already-pinned
// relay in p.allRelays, updates its rotating UFT v2 WebTransport/QUIC metadata & cert hashes atomically,
// and immediately re-signs the live SignedDirectory so GET /v1/uft/relays serves fresh hashes with zero downtime.
func (p *DirectoryHealthProber) UpdateRelayUFTMetadata(desc RelayDescriptor) error {
	if desc.DescriptorSig == nil {
		return errors.New("missing PQ descriptorSig")
	}
	if err := VerifyRelayDescriptor(&desc); err != nil {
		return fmt.Errorf("invalid relay descriptor PQ signature: %w", err)
	}
	if err := ValidateRelayUFTFields(desc); err != nil {
		return fmt.Errorf("invalid UFT fields: %w", err)
	}
	if desc.UFTWebTransportAddr == "" || len(desc.UFTWebTransportCertHashes) == 0 {
		return errors.New("uftWebTransportAddr and non-empty uftWebTransportCertHashes are required")
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	matchedIdx := -1
	for i := range p.allRelays {
		if samePinnedRelayIdentity(p.allRelays[i].Identity, desc.Identity) {
			matchedIdx = i
			break
		}
	}
	if matchedIdx < 0 {
		return errors.New("relay identity not found in pinned directory")
	}

	pinned := p.allRelays[matchedIdx]
	if err := verifyUFTHostMatchesRelay(pinned.Addr, desc.UFTWebTransportAddr); err != nil {
		return err
	}
	if err := verifyUFTHostMatchesRelay(pinned.Addr, desc.UFTQUICAddr); err != nil {
		return err
	}

	updated := pinned
	updated.UFTWebTransportAddr = desc.UFTWebTransportAddr
	updated.UFTQUICAddr = desc.UFTQUICAddr
	updated.UFTWebTransportCertHashes = append([]string(nil), desc.UFTWebTransportCertHashes...)
	// Clear self-signature if pinned Addr/Role/QuicAddr differed from self-signed descriptor so
	// VerifyDirectory (authority-signed) stays authoritative without self-sig field mismatch.
	if pinned.Addr == desc.Addr && pinned.QuicAddr == desc.QuicAddr &&
		pinned.Role == desc.Role && pinned.Jurisdiction == desc.Jurisdiction && pinned.ASN == desc.ASN {
		sigCopy := *desc.DescriptorSig
		updated.DescriptorSig = &sigCopy
	} else {
		updated.DescriptorSig = nil
	}
	p.allRelays[matchedIdx] = updated

	if p.server != nil {
		var live []RelayDescriptor
		if len(p.statuses) == len(p.allRelays) {
			for i, st := range p.statuses {
				if st.Alive {
					live = append(live, p.allRelays[i])
				}
			}
		} else {
			live = append([]RelayDescriptor(nil), p.allRelays...)
		}
		if err := p.server.UpdateLiveRelays(live); err != nil {
			return err
		}
		p.lastResignAt = time.Now().UTC()
		p.resignCount++
	}
	return nil
}

// Start runs the periodic probe loop until ctx is canceled.
func (p *DirectoryHealthProber) Start(ctx context.Context) {
	p.ProbeOnce(ctx)
	ticker := time.NewTicker(p.interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				p.ProbeOnce(ctx)
			}
		}
	}()
}

// Snapshot returns the latest relay health telemetry (zero user data).
func (p *DirectoryHealthProber) Snapshot() map[string]any {
	p.mu.RLock()
	defer p.mu.RUnlock()
	aliveCount := 0
	for _, s := range p.statuses {
		if s.Alive {
			aliveCount++
		}
	}
	copied := append([]RelayHealthStatus(nil), p.statuses...)
	return map[string]any{
		"totalRelays":  len(p.allRelays),
		"aliveRelays":  aliveCount,
		"resignCount":  p.resignCount,
		"lastResignAt": p.lastResignAt.UTC().Format(time.RFC3339),
		"relays":       copied,
	}
}
