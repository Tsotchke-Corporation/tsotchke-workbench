package qveil

import (
	"context"
	"crypto/tls"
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
	n := len(p.allRelays)
	statuses := make([]RelayHealthStatus, n)
	var wg sync.WaitGroup
	wg.Add(n)

	for i, r := range p.allRelays {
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

	var live []RelayDescriptor
	sigKey := ""
	for i, st := range statuses {
		if st.Alive {
			live = append(live, p.allRelays[i])
			sigKey += st.Addr + "|"
		}
	}

	p.mu.Lock()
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
