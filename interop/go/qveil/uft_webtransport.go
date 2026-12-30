package qveil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

const (
	// UFTWebTransportPath is the HTTP/3 Extended CONNECT (:protocol=webtransport) endpoint for QVEIL-UFT v2.
	UFTWebTransportPath = "/qveil/uft/v2"
	// UFTWebTransportAltPath is the short room-scoped WebTransport endpoint (/uft/v2/<roomID>).
	UFTWebTransportAltPath = "/uft/v2"
	// UFTWebTransportCertHashPath is the HTTP/3 GET endpoint advertising the short-lived TLS leaf SHA-256 hash.
	UFTWebTransportCertHashPath = "/qveil/uft/v2/cert-hash"
	// UFTWebTransportAltCertHashPath is the short alias for the cert-hash manifest endpoint.
	UFTWebTransportAltCertHashPath = "/uft/v2/cert-hash"

	// UFTWebTransportMaxCertValidity is the strict W3C WebTransport serverCertificateHashes lifetime ceiling (<= 14 days).
	UFTWebTransportMaxCertValidity = 14 * 24 * time.Hour

	// UFTWebTransportCertLifetime is the generated leaf certificate lifetime (13 days, safely <= 14-day W3C ceiling).
	UFTWebTransportCertLifetime = 13 * 24 * time.Hour

	// DefaultWebTransportCertRotationInterval rotates 13-day certs every 7 days so active certs
	// always have >= 6 days remaining and overlap hashes allow zero-downtime client reconnects.
	DefaultWebTransportCertRotationInterval = 7 * 24 * time.Hour

	// UFTWebTransportRoleDuplex identifies a WebTransport session that both publishes and subscribes.
	UFTWebTransportRoleDuplex = "duplex"

	// WebTransportUniStreamType is draft-ietf-webtrans-http3 unidirectional stream type (0x54).
	WebTransportUniStreamType uint64 = 0x54

	// SettingEnableConnectProtocol is RFC 9220 SETTINGS_ENABLE_CONNECT_PROTOCOL (0x08).
	// quic-go/http3 emits this automatically on Server; it must not be duplicated in AdditionalSettings.
	SettingEnableConnectProtocol uint64 = 0x08
	// SettingH3Datagram is RFC 9297 SETTINGS_H3_DATAGRAM (0x33).
	// quic-go/http3 emits this automatically when Server.EnableDatagrams is true; it must not be duplicated in AdditionalSettings.
	SettingH3Datagram uint64 = 0x33
	// SettingWebTransportMaxSessions is draft-ietf-webtrans-http3 SETTINGS_ENABLE_WEBTRANSPORT /
	// SETTINGS_WEBTRANSPORT_MAX_SESSIONS (0x2b603742). Value 1 satisfies draft-02 (Chromium) and draft-03..06.
	SettingWebTransportMaxSessions uint64 = 0x2b603742
	// SettingWebTransportMaxSessionsDraft07 is draft-ietf-webtrans-http3-07+ SETTINGS_WEBTRANSPORT_MAX_SESSIONS (0xc671706a).
	SettingWebTransportMaxSessionsDraft07 uint64 = 0xc671706a
)

// UFTWebTransportCertHashResponse is the JSON payload returned by GET /qveil/uft/v2/cert-hash
// so browsers can pin the short-lived ECDSA P-256 certificate(s) via WebTransport serverCertificateHashes.
type UFTWebTransportCertHashResponse struct {
	CertSHA256Base64   string   `json:"certSha256Base64"`
	CertSHA256Hex      string   `json:"certSha256Hex"`
	ActiveHashesBase64 []string `json:"activeHashesBase64,omitempty"`
	ActiveHashesHex    []string `json:"activeHashesHex,omitempty"`
	DNSNames           []string `json:"dnsNames,omitempty"`
	IPAddresses        []string `json:"ipAddresses,omitempty"`
	NotBeforeUnix      int64    `json:"notBeforeUnix,omitempty"`
	NotAfterUnix       int64    `json:"notAfterUnix,omitempty"`
	RotationCount      uint64   `json:"rotationCount"`
	ALPN               string   `json:"alpn"`
	Protocol           string   `json:"protocol"`
	ZeroKnowledge      bool     `json:"zeroKnowledge"`
}

// WebTransportCertConfig configures SANs, lifetime (<= 14 days), and rotation cadence
// for WebTransportCertManager.
type WebTransportCertConfig struct {
	DNSNames         []string
	IPAddresses      []net.IP
	ListenAddr       string
	CertLifetime     time.Duration
	RotationInterval time.Duration
	// OnRotate is invoked safely outside internal locks after every certificate rotation
	// with the updated active (current + overlapping previous) lowercase 64-hex SHA-256 hashes.
	OnRotate func(activeHashes []string)
}

type webTransportCertEntry struct {
	cert      tls.Certificate
	leaf      *x509.Certificate
	sha256    [32]byte
	notBefore time.Time
	notAfter  time.Time
}

// WebTransportCertManager automatically mints and rotates W3C-compliant (ECDSA P-256, <= 14-day)
// self-signed TLS 1.3 certificates with public IP and DNS SANs, retaining current + previous
// overlap SHA-256 hashes for seamless zero-downtime browser pinning.
type WebTransportCertManager struct {
	dnsNames         []string
	ipAddresses      []net.IP
	certLifetime     time.Duration
	rotationInterval time.Duration

	mu            sync.RWMutex
	current       *webTransportCertEntry
	previous      *webTransportCertEntry
	rotationCount uint64
	onRotate      func(activeHashes []string)
	closed        bool

	stopCh chan struct{}
	doneCh chan struct{}
}

func resolveWebTransportSANs(cfg WebTransportCertConfig) (dnsNames []string, ipAddresses []net.IP) {
	seenDNS := make(map[string]struct{})
	seenIP := make(map[string]struct{})

	addDNS := func(name string) {
		name = strings.TrimSpace(strings.ToLower(name))
		if name == "" {
			return
		}
		if ip := net.ParseIP(name); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				ip = ip4
			}
			key := ip.String()
			if _, ok := seenIP[key]; !ok {
				seenIP[key] = struct{}{}
				ipAddresses = append(ipAddresses, ip)
			}
			return
		}
		if _, ok := seenDNS[name]; !ok {
			seenDNS[name] = struct{}{}
			dnsNames = append(dnsNames, name)
		}
	}
	addIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		if ip.IsUnspecified() {
			return
		}
		key := ip.String()
		if _, ok := seenIP[key]; !ok {
			seenIP[key] = struct{}{}
			ipAddresses = append(ipAddresses, ip)
		}
	}

	for _, d := range cfg.DNSNames {
		addDNS(d)
	}
	for _, ip := range cfg.IPAddresses {
		addIP(ip)
	}
	if envSNI := strings.TrimSpace(os.Getenv("QVEIL_QUIC_SNI")); envSNI != "" {
		addDNS(envSNI)
	}

	includeLocal := cfg.ListenAddr == ""
	if cfg.ListenAddr != "" {
		host := cfg.ListenAddr
		if h, _, err := net.SplitHostPort(cfg.ListenAddr); err == nil {
			host = h
		}
		host = strings.TrimSpace(host)
		if host == "" {
			includeLocal = true
		} else if ip := net.ParseIP(host); ip != nil {
			if ip.IsUnspecified() || ip.IsLoopback() {
				includeLocal = true
			}
			if !ip.IsUnspecified() {
				addIP(ip)
			}
		} else {
			addDNS(host)
			if strings.EqualFold(host, "localhost") {
				includeLocal = true
			}
		}
	}

	if includeLocal || (len(dnsNames) == 0 && len(ipAddresses) == 0) {
		addDNS("localhost")
		addIP(net.ParseIP("127.0.0.1"))
		addIP(net.IPv6loopback)
	}

	return dnsNames, ipAddresses
}

func mintWebTransportCertEntry(dnsNames []string, ipAddresses []net.IP, lifetime time.Duration) (*webTransportCertEntry, error) {
	if lifetime <= 0 {
		lifetime = UFTWebTransportCertLifetime
	}
	if lifetime > UFTWebTransportMaxCertValidity {
		return nil, fmt.Errorf("uft-webtransport: cert lifetime %v exceeds 14-day W3C maximum", lifetime)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("uft-webtransport: generate p256 key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("uft-webtransport: generate serial: %w", err)
	}
	if serial.Sign() <= 0 {
		serial = big.NewInt(1)
	}

	cn := "localhost"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	} else if len(ipAddresses) > 0 {
		cn = ipAddresses[0].String()
	}

	now := time.Now().UTC()
	notBefore := now.Add(-1 * time.Minute)
	notAfter := notBefore.Add(lifetime)

	dnsCopy := append([]string(nil), dnsNames...)
	ipCopy := make([]net.IP, len(ipAddresses))
	for i, ip := range ipAddresses {
		ipCopy[i] = append(net.IP(nil), ip...)
	}

	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsCopy,
		IPAddresses:           ipCopy,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("uft-webtransport: create self-signed cert: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("uft-webtransport: parse leaf cert: %w", err)
	}
	if leaf.NotAfter.Sub(leaf.NotBefore) > UFTWebTransportMaxCertValidity {
		return nil, errors.New("uft-webtransport: generated cert exceeds 14-day W3C limit")
	}

	certHash := sha256.Sum256(der)
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
	return &webTransportCertEntry{
		cert:      tlsCert,
		leaf:      leaf,
		sha256:    certHash,
		notBefore: leaf.NotBefore,
		notAfter:  leaf.NotAfter,
	}, nil
}

// NewWebTransportCertManager creates a thread-safe auto-rotating W3C WebTransport cert manager.
func NewWebTransportCertManager(cfg WebTransportCertConfig) (*WebTransportCertManager, error) {
	lifetime := cfg.CertLifetime
	if lifetime <= 0 {
		lifetime = UFTWebTransportCertLifetime
	}
	if lifetime > UFTWebTransportMaxCertValidity {
		return nil, fmt.Errorf("uft-webtransport: cert lifetime %v exceeds 14-day W3C maximum", lifetime)
	}
	rotInterval := cfg.RotationInterval
	if rotInterval <= 0 {
		rotInterval = DefaultWebTransportCertRotationInterval
	}

	dnsNames, ipAddrs := resolveWebTransportSANs(cfg)
	initial, err := mintWebTransportCertEntry(dnsNames, ipAddrs, lifetime)
	if err != nil {
		return nil, err
	}

	m := &WebTransportCertManager{
		dnsNames:         dnsNames,
		ipAddresses:      ipAddrs,
		certLifetime:     lifetime,
		rotationInterval: rotInterval,
		current:          initial,
		onRotate:         cfg.OnRotate,
		stopCh:           make(chan struct{}),
		doneCh:           make(chan struct{}),
	}

	go m.rotateLoop()
	return m, nil
}

func (m *WebTransportCertManager) rotateLoop() {
	defer close(m.doneCh)
	ticker := time.NewTicker(m.rotationInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			_, _ = m.RotateNow()
		}
	}
}

// SetOnRotate registers or replaces the rotation callback invoked safely outside internal locks
// after every automatic or manual certificate rotation.
func (m *WebTransportCertManager) SetOnRotate(fn func(activeHashes []string)) {
	m.mu.Lock()
	m.onRotate = fn
	m.mu.Unlock()
}

// RotateNow mints a fresh 13-day ECDSA P-256 certificate and promotes it to active while
// retaining the previous certificate hash in ActiveCertHashes() for zero-downtime overlap.
func (m *WebTransportCertManager) RotateNow() ([32]byte, error) {
	entry, err := mintWebTransportCertEntry(m.dnsNames, m.ipAddresses, m.certLifetime)
	if err != nil {
		return [32]byte{}, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return [32]byte{}, errors.New("uft-webtransport: cert manager closed")
	}
	m.previous = m.current
	m.current = entry
	m.rotationCount++
	cb := m.onRotate
	var activeHex []string
	if cb != nil {
		activeHex = m.activeCertHashesHexLocked()
	}
	m.mu.Unlock()
	if cb != nil {
		cb(activeHex)
	}
	return entry.sha256, nil
}

// GetCertificate implements tls.Config.GetCertificate for lock-free/RLock zero-downtime rotation.
func (m *WebTransportCertManager) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	entry := m.current
	m.mu.RUnlock()
	if entry == nil {
		return nil, errors.New("uft-webtransport: no active certificate")
	}
	return &entry.cert, nil
}

// TLSConfig returns a TLS 1.3 HTTP/3 tls.Config wired to this manager via GetCertificate.
func (m *WebTransportCertManager) TLSConfig() *tls.Config {
	return &tls.Config{
		GetCertificate: m.GetCertificate,
		NextProtos:     []string{http3.NextProtoH3},
		MinVersion:     tls.VersionTLS13,
	}
}

// CurrentCertificate returns the currently active parsed X.509 leaf certificate.
func (m *WebTransportCertManager) CurrentCertificate() *x509.Certificate {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current == nil {
		return nil
	}
	return m.current.leaf
}

// CurrentCertHash returns the SHA-256 DER digest of the currently active leaf certificate.
func (m *WebTransportCertManager) CurrentCertHash() [32]byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current == nil {
		return [32]byte{}
	}
	return m.current.sha256
}

// ActiveCertHashes returns the current leaf certificate SHA-256 hash plus the previous
// overlapping certificate hash (if rotated and still within its validity window).
func (m *WebTransportCertManager) ActiveCertHashes() [][32]byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current == nil {
		return nil
	}
	out := make([][32]byte, 0, 2)
	out = append(out, m.current.sha256)
	if m.previous != nil && m.previous.sha256 != m.current.sha256 && time.Now().UTC().Before(m.previous.notAfter) {
		out = append(out, m.previous.sha256)
	}
	return out
}

func (m *WebTransportCertManager) activeCertHashesHexLocked() []string {
	if m.current == nil {
		return nil
	}
	out := make([]string, 0, 2)
	out = append(out, hex.EncodeToString(m.current.sha256[:]))
	if m.previous != nil && m.previous.sha256 != m.current.sha256 && time.Now().UTC().Before(m.previous.notAfter) {
		out = append(out, hex.EncodeToString(m.previous.sha256[:]))
	}
	return out
}

// ActiveCertHashesHex returns lowercase 64-hex SHA-256 fingerprints for the current leaf
// certificate plus any overlapping previous certificate still within its validity window.
func (m *WebTransportCertManager) ActiveCertHashesHex() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.activeCertHashesHexLocked()
}

// RotationCount returns the number of completed certificate rotations since startup.
func (m *WebTransportCertManager) RotationCount() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.rotationCount
}

// CertHashManifest builds the JSON-serializable manifest advertising current + overlap hashes.
func (m *WebTransportCertManager) CertHashManifest() UFTWebTransportCertHashResponse {
	m.mu.RLock()
	cur := m.current
	prev := m.previous
	rotCount := m.rotationCount
	m.mu.RUnlock()

	var curHash [32]byte
	var notBefore, notAfter int64
	if cur != nil {
		curHash = cur.sha256
		notBefore = cur.notBefore.Unix()
		notAfter = cur.notAfter.Unix()
	}

	hashes := make([][32]byte, 0, 2)
	if cur != nil {
		hashes = append(hashes, cur.sha256)
	}
	if prev != nil && prev.sha256 != curHash && time.Now().UTC().Before(prev.notAfter) {
		hashes = append(hashes, prev.sha256)
	}

	activeB64 := make([]string, len(hashes))
	activeHex := make([]string, len(hashes))
	for i, h := range hashes {
		activeB64[i] = base64.StdEncoding.EncodeToString(h[:])
		activeHex[i] = hex.EncodeToString(h[:])
	}

	ipStrs := make([]string, len(m.ipAddresses))
	for i, ip := range m.ipAddresses {
		ipStrs[i] = ip.String()
	}

	return UFTWebTransportCertHashResponse{
		CertSHA256Base64:   base64.StdEncoding.EncodeToString(curHash[:]),
		CertSHA256Hex:      hex.EncodeToString(curHash[:]),
		ActiveHashesBase64: activeB64,
		ActiveHashesHex:    activeHex,
		DNSNames:           append([]string(nil), m.dnsNames...),
		IPAddresses:        ipStrs,
		NotBeforeUnix:      notBefore,
		NotAfterUnix:       notAfter,
		RotationCount:      rotCount,
		ALPN:               http3.NextProtoH3,
		Protocol:           UFTv2QuicALPN,
		ZeroKnowledge:      true,
	}
}

// CertHashManifestJSON marshals CertHashManifest() into JSON bytes for HTTP/3 or HTTP status endpoints.
func (m *WebTransportCertManager) CertHashManifestJSON() ([]byte, error) {
	return json.Marshal(m.CertHashManifest())
}

// Close stops the background certificate rotation goroutine cleanly and waits for it to exit.
func (m *WebTransportCertManager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	close(m.stopCh)
	m.mu.Unlock()
	<-m.doneCh
	return nil
}

type wtConnStateKey struct{}

type wtActiveSession struct {
	sessionID  uint64
	roomID     string
	canPublish bool
	limiter    *datagramTokenBucket
	ctx        context.Context
}

type wtConnState struct {
	qConn *quic.Conn

	mu       sync.RWMutex
	sessions map[uint64]*wtActiveSession
	notifyCh chan struct{}
}

func newWTConnState(qConn *quic.Conn) *wtConnState {
	return &wtConnState{
		qConn:    qConn,
		sessions: make(map[uint64]*wtActiveSession),
		notifyCh: make(chan struct{}),
	}
}

func (st *wtConnState) registerSession(sess *wtActiveSession) {
	st.mu.Lock()
	st.sessions[sess.sessionID] = sess
	close(st.notifyCh)
	st.notifyCh = make(chan struct{})
	st.mu.Unlock()
}

func (st *wtConnState) unregisterSession(sessionID uint64) {
	st.mu.Lock()
	delete(st.sessions, sessionID)
	st.mu.Unlock()
}

func (st *wtConnState) lookupOrWaitSession(ctx context.Context, sessionID uint64, maxWait time.Duration) *wtActiveSession {
	deadline := time.NewTimer(maxWait)
	defer deadline.Stop()
	for {
		st.mu.RLock()
		sess := st.sessions[sessionID]
		ch := st.notifyCh
		st.mu.RUnlock()
		if sess != nil {
			return sess
		}
		select {
		case <-ch:
		case <-deadline.C:
			return nil
		case <-ctx.Done():
			return nil
		}
	}
}

// UFTWebTransportServer serves QVEIL-UFT v2 over HTTP/3 (ALPN "h3") WebTransport sessions
// supporting BOTH RFC 9297 H3 Datagrams (for small low-latency frames) AND draft-ietf-webtrans-http3
// unidirectional streams (type 0x54 + sessionID + length-prefixed UFT v2 frames for > 1200 B keyframes
// and 16 KiB AI weight leaves), routed directly into a room-scoped zero-knowledge BlindMeshRelay.
type UFTWebTransportServer struct {
	*BlindMeshRelay

	cfg         UFTQUICServerConfig
	udpConn     *net.UDPConn
	qTr         *quic.Transport
	quicLn      *quic.EarlyListener
	h3Server    *http3.Server
	certMgr     *WebTransportCertManager
	ownsCertMgr bool

	ctx    context.Context
	cancel context.CancelFunc

	mu         sync.Mutex
	conns      map[*quic.Conn]*wtConnState
	closed     bool
	wtSessions int64

	wg               sync.WaitGroup
	nextID           atomic.Uint64
	activeSessions   atomic.Int64
	received         atomic.Uint64
	fwd              atomic.Uint64
	receivedStream   atomic.Uint64
	fwdStream        atomic.Uint64
	pruned           atomic.Uint64
	malform          atomic.Uint64
	oversize         atomic.Uint64
	ratelim          atomic.Uint64
	rejectedSessions atomic.Uint64
	sendErr          atomic.Uint64
}

// ListenUFTWebTransportServer starts an HTTP/3 WebTransport server for QVEIL-UFT v2 on addr
// with a fresh room-scoped zero-knowledge BlindMeshRelay and an auto-rotating 13-day ECDSA P-256 cert.
func ListenUFTWebTransportServer(addr string, cfg ...UFTQUICServerConfig) (*UFTWebTransportServer, error) {
	return ListenUFTWebTransportServerWithRelay(addr, nil, cfg...)
}

// ListenUFTWebTransportServerWithRelay starts an HTTP/3 WebTransport server backed by an existing
// BlindMeshRelay (e.g. shared with UFTQUICServer) so native QUIC and browser WebTransport clients
// exchange UFTv2 frames (datagrams and streams) seamlessly through the same zero-knowledge router.
func ListenUFTWebTransportServerWithRelay(addr string, relay *BlindMeshRelay, cfg ...UFTQUICServerConfig) (*UFTWebTransportServer, error) {
	var rawCfg UFTQUICServerConfig
	if len(cfg) > 0 {
		rawCfg = cfg[0]
	}
	resolved := rawCfg.withDefaults()

	if relay == nil {
		relay = NewBlindMeshRelayWithConfig(BlindMeshRelayConfig{
			MaxRooms:          resolved.MaxRooms,
			MaxViewersPerRoom: resolved.MaxViewersPerRoom,
			MaxFrameBytes:     resolved.MaxFrameBytes,
		})
	} else if rawCfg.MaxRooms > 0 || rawCfg.MaxViewersPerRoom > 0 || rawCfg.MaxFrameBytes > 0 {
		relay.ConfigureLimits(BlindMeshRelayConfig{
			MaxRooms:          rawCfg.MaxRooms,
			MaxViewersPerRoom: rawCfg.MaxViewersPerRoom,
			MaxFrameBytes:     rawCfg.MaxFrameBytes,
		})
	}

	certMgr := resolved.CertManager
	ownsCertMgr := false
	if certMgr == nil {
		var err error
		certMgr, err = NewWebTransportCertManager(WebTransportCertConfig{
			DNSNames:         resolved.CertDNSNames,
			IPAddresses:      resolved.CertIPAddresses,
			ListenAddr:       addr,
			CertLifetime:     resolved.CertLifetime,
			RotationInterval: resolved.CertRotationInterval,
		})
		if err != nil {
			return nil, err
		}
		ownsCertMgr = true
	}

	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		if ownsCertMgr {
			_ = certMgr.Close()
		}
		return nil, fmt.Errorf("uft-webtransport: resolve %s: %w", addr, err)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		if ownsCertMgr {
			_ = certMgr.Close()
		}
		return nil, fmt.Errorf("uft-webtransport: listen udp %s: %w", addr, err)
	}
	_ = udpConn.SetReadBuffer(8 << 20)
	_ = udpConn.SetWriteBuffer(8 << 20)

	qTr := &quic.Transport{Conn: udpConn}
	qCfg := uftQUICTransportConfigWithIdle(resolved.SessionIdleTimeout)
	qCfg.Allow0RTT = false

	h3TLS := http3.ConfigureTLSConfig(certMgr.TLSConfig())
	quicLn, err := qTr.ListenEarly(h3TLS, qCfg)
	if err != nil {
		_ = qTr.Close()
		_ = udpConn.Close()
		if ownsCertMgr {
			_ = certMgr.Close()
		}
		return nil, fmt.Errorf("uft-webtransport: listen quic %s: %w", addr, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &UFTWebTransportServer{
		BlindMeshRelay: relay,
		cfg:            resolved,
		udpConn:        udpConn,
		qTr:            qTr,
		quicLn:         quicLn,
		certMgr:        certMgr,
		ownsCertMgr:    ownsCertMgr,
		ctx:            ctx,
		cancel:         cancel,
		conns:          make(map[*quic.Conn]*wtConnState),
	}

	mux := http.NewServeMux()
	mux.HandleFunc(UFTWebTransportCertHashPath, s.handleCertHash)
	mux.HandleFunc(UFTWebTransportAltCertHashPath, s.handleCertHash)
	mux.HandleFunc(UFTWebTransportPath, s.handleWebTransport)
	mux.HandleFunc(UFTWebTransportPath+"/", s.handleWebTransport)
	mux.HandleFunc(UFTWebTransportAltPath, s.handleWebTransport)
	mux.HandleFunc(UFTWebTransportAltPath+"/", s.handleWebTransport)

	// Note: quic-go/http3 v0.66.0 automatically emits SETTINGS_ENABLE_CONNECT_PROTOCOL (0x08)
	// and SETTINGS_H3_DATAGRAM (0x33) when EnableDatagrams is true; AdditionalSettings carries
	// the WebTransport extension settings without duplicating RFC 9114/9297 settings.
	s.h3Server = &http3.Server{
		Handler:           mux,
		EnableDatagrams:   true,
		ReadHeaderTimeout: uftControlTimeout,
		ConnContext:       s.attachConnState,
		AdditionalSettings: map[uint64]uint64{
			SettingWebTransportMaxSessions:        1,
			SettingWebTransportMaxSessionsDraft07: 64,
		},
	}

	s.wg.Add(1)
	go s.acceptLoop()

	return s, nil
}

func (s *UFTWebTransportServer) attachConnState(ctx context.Context, conn *quic.Conn) context.Context {
	s.mu.Lock()
	state := s.conns[conn]
	s.mu.Unlock()
	if state == nil {
		return ctx
	}
	return context.WithValue(ctx, wtConnStateKey{}, state)
}

func (s *UFTWebTransportServer) trackConn(conn *quic.Conn) (state *wtConnState, admitted bool, closing bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, false, true
	}
	if len(s.conns) >= s.cfg.MaxConcurrentSessions {
		s.rejectedSessions.Add(1)
		return nil, false, false
	}
	state = newWTConnState(conn)
	s.conns[conn] = state
	return state, true, false
}

func (s *UFTWebTransportServer) untrackConn(conn *quic.Conn) {
	s.mu.Lock()
	delete(s.conns, conn)
	s.mu.Unlock()
}

func (s *UFTWebTransportServer) acquireSession() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || int(s.wtSessions) >= s.cfg.MaxConcurrentSessions {
		s.rejectedSessions.Add(1)
		return false
	}
	s.wtSessions++
	s.activeSessions.Store(s.wtSessions)
	return true
}

func (s *UFTWebTransportServer) releaseSession() {
	s.mu.Lock()
	if s.wtSessions > 0 {
		s.wtSessions--
	}
	s.activeSessions.Store(s.wtSessions)
	s.mu.Unlock()
}

func (s *UFTWebTransportServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.quicLn.Accept(s.ctx)
		if err != nil {
			return
		}
		state, admitted, closing := s.trackConn(conn)
		if closing {
			_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "server closing")
			return
		}
		if !admitted {
			_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad), ErrSessionLimitExceeded.Error())
			continue
		}
		s.wg.Add(1)
		go s.serveQUICConn(conn, state)
	}
}

func (s *UFTWebTransportServer) serveQUICConn(conn *quic.Conn, state *wtConnState) {
	defer s.wg.Done()
	defer s.untrackConn(conn)
	defer func() {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "session ended")
	}()

	hconn, err := s.h3Server.NewRawServerConn(conn)
	if err != nil {
		return
	}

	connCtx, connCancel := context.WithCancel(conn.Context())
	stopServerCancel := context.AfterFunc(s.ctx, func() {
		connCancel()
		_ = hconn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "server closing")
	})
	defer stopServerCancel()
	defer connCancel()

	var connWG sync.WaitGroup

	// Unidirectional stream multiplexer: routes HTTP/3 control/QPACK streams to http3.RawServerConn
	// and routes draft-ietf-webtrans-http3 uni streams (0x54) to their active WebTransport session.
	connWG.Add(1)
	go func() {
		defer connWG.Done()
		for {
			uni, err := conn.AcceptUniStream(connCtx)
			if err != nil {
				return
			}
			connWG.Add(1)
			go func(u *quic.ReceiveStream) {
				defer connWG.Done()
				s.handleIncomingUniStream(connCtx, hconn, state, u)
			}(uni)
		}
	}()

	// Bidirectional HTTP/3 request stream loop (Extended CONNECT + GET /cert-hash).
	for {
		str, err := conn.AcceptStream(connCtx)
		if err != nil {
			break
		}
		connWG.Add(1)
		go func(st *quic.Stream) {
			defer connWG.Done()
			hconn.HandleRequestStream(st)
		}(str)
	}

	connCancel()
	_ = hconn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "conn closed")
	connWG.Wait()
}

func (s *UFTWebTransportServer) handleIncomingUniStream(
	connCtx context.Context,
	hconn *http3.RawServerConn,
	state *wtConnState,
	uni *quic.ReceiveStream,
) {
	_ = uni.SetReadDeadline(time.Now().Add(s.cfg.StreamIODeadline))
	streamType, err := quicvarint.Peek(uni)
	if err != nil {
		uni.CancelRead(0)
		return
	}
	if streamType != WebTransportUniStreamType {
		// Clear deadline for long-lived HTTP/3 control/QPACK streams and delegate untouched.
		_ = uni.SetReadDeadline(time.Time{})
		hconn.HandleUnidirectionalStream(uni)
		return
	}

	uni.ReleaseStreamCredit()
	qr := quicvarint.NewReader(uni)
	if _, err := quicvarint.Read(qr); err != nil {
		uni.CancelRead(quic.StreamErrorCode(http3.ErrCodeFrameError))
		return
	}
	sessionID, err := quicvarint.Read(qr)
	if err != nil {
		uni.CancelRead(quic.StreamErrorCode(http3.ErrCodeFrameError))
		return
	}

	sess := state.lookupOrWaitSession(connCtx, sessionID, 500*time.Millisecond)
	if sess == nil || !sess.canPublish {
		uni.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestRejected))
		return
	}

	for {
		if sess.ctx.Err() != nil || connCtx.Err() != nil {
			uni.CancelRead(0)
			return
		}
		_ = uni.SetReadDeadline(time.Now().Add(s.cfg.StreamIODeadline))
		raw, err := readUFTLengthPrefixedFrame(uni, s.cfg.MaxFrameBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			if errors.Is(err, ErrFrameTooLarge) {
				s.oversize.Add(1)
				uni.CancelRead(quic.StreamErrorCode(http3.ErrCodeExcessiveLoad))
				return
			}
			if sess.ctx.Err() == nil && connCtx.Err() == nil {
				s.malform.Add(1)
			}
			uni.CancelRead(quic.StreamErrorCode(http3.ErrCodeFrameError))
			return
		}
		s.ingestStreamFrame(sess.roomID, raw, sess.limiter)
	}
}

// Addr returns the bound UDP listen address (useful when listening on 127.0.0.1:0).
func (s *UFTWebTransportServer) Addr() net.Addr {
	return s.quicLn.Addr()
}

// CertManager returns the server's auto-rotating WebTransportCertManager.
func (s *UFTWebTransportServer) CertManager() *WebTransportCertManager {
	return s.certMgr
}

// CertSHA256 returns the raw 32-byte SHA-256 hash of the server's current leaf DER certificate
// for W3C WebTransport serverCertificateHashes pinning.
func (s *UFTWebTransportServer) CertSHA256() [32]byte {
	return s.certMgr.CurrentCertHash()
}

// ActiveCertHashes returns the current plus previous overlap SHA-256 hashes for seamless rotation.
func (s *UFTWebTransportServer) ActiveCertHashes() [][32]byte {
	return s.certMgr.ActiveCertHashes()
}

// CertHashManifestJSON returns the JSON manifest for the active + overlapping WebTransport certificates.
func (s *UFTWebTransportServer) CertHashManifestJSON() ([]byte, error) {
	return s.certMgr.CertHashManifestJSON()
}

// CertHashBase64 returns the standard base64-encoded SHA-256 hash of the server's active leaf certificate.
func (s *UFTWebTransportServer) CertHashBase64() string {
	h := s.certMgr.CurrentCertHash()
	return base64.StdEncoding.EncodeToString(h[:])
}

// CertHashHex returns the lowercase hex-encoded SHA-256 hash of the server's active leaf certificate.
func (s *UFTWebTransportServer) CertHashHex() string {
	h := s.certMgr.CurrentCertHash()
	return hex.EncodeToString(h[:])
}

// Certificate returns the parsed active leaf X.509 certificate presented by this server.
func (s *UFTWebTransportServer) Certificate() *x509.Certificate {
	return s.certMgr.CurrentCertificate()
}

// ActiveSessions returns the current number of active WebTransport sessions.
func (s *UFTWebTransportServer) ActiveSessions() int {
	return int(s.activeSessions.Load())
}

// Stats returns a lock-free snapshot of server datagram and stream counters.
func (s *UFTWebTransportServer) Stats() UFTQUICServerStats {
	return UFTQUICServerStats{
		ReceivedDatagrams:     s.received.Load(),
		ForwardedDatagrams:    s.fwd.Load(),
		ReceivedStreamFrames:  s.receivedStream.Load(),
		ForwardedStreamFrames: s.fwdStream.Load(),
		PrunedDatagrams:       s.pruned.Load(),
		DroppedMalformed:      s.malform.Load(),
		DroppedOversized:      s.oversize.Load(),
		DroppedRateLimited:    s.ratelim.Load(),
		RejectedSessions:      s.rejectedSessions.Load(),
		SendErrors:            s.sendErr.Load(),
		ActiveSessions:        s.activeSessions.Load(),
	}
}

func (s *UFTWebTransportServer) handleCertHash(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Cache-Control", "no-store")

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := s.certMgr.CertHashManifestJSON()
	if err != nil {
		http.Error(w, "marshal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

type wtSessionParams struct {
	role        string
	roomID      string
	maxSpatial  uint8
	maxTemporal uint8
}

func parseWebTransportRoomID(r *http.Request) (string, error) {
	p := r.URL.Path
	var pathRoom string
	switch {
	case strings.HasPrefix(p, UFTWebTransportPath+"/"):
		pathRoom = strings.TrimPrefix(p, UFTWebTransportPath+"/")
	case strings.HasPrefix(p, UFTWebTransportAltPath+"/"):
		pathRoom = strings.TrimPrefix(p, UFTWebTransportAltPath+"/")
	}
	pathRoom = strings.TrimSuffix(strings.TrimSpace(pathRoom), "/")
	if pathRoom != "" && strings.Contains(pathRoom, "/") {
		return "", fmt.Errorf("%w: nested room path %q", ErrInvalidRoomID, pathRoom)
	}

	qRoom := strings.TrimSpace(r.URL.Query().Get("room"))
	hRoom := strings.TrimSpace(r.Header.Get("X-QVeil-Room"))

	if pathRoom != "" && qRoom != "" && pathRoom != qRoom {
		return "", fmt.Errorf("%w: conflicting room in path (%q) and query (%q)", ErrInvalidRoomID, pathRoom, qRoom)
	}

	rawRoom := pathRoom
	if rawRoom == "" {
		rawRoom = qRoom
	}
	if rawRoom == "" {
		rawRoom = hRoom
	}
	return NormalizeRoomID(rawRoom)
}

func parseWebTransportSessionParams(r *http.Request) (wtSessionParams, error) {
	q := r.URL.Query()
	role := strings.TrimSpace(strings.ToLower(q.Get("role")))
	if role == "" {
		role = strings.TrimSpace(strings.ToLower(r.Header.Get("X-QVeil-Role")))
	}
	if role == "" {
		role = UFTWebTransportRoleDuplex
	}
	switch role {
	case UFTQUICRolePublisher, UFTQUICRoleSubscriber, UFTWebTransportRoleDuplex:
	default:
		return wtSessionParams{}, fmt.Errorf("unsupported role %q", role)
	}

	roomID, err := parseWebTransportRoomID(r)
	if err != nil {
		return wtSessionParams{}, err
	}

	parseLayer := func(queryKey, headerKey string, defaultVal uint8) (uint8, error) {
		raw := strings.TrimSpace(q.Get(queryKey))
		if raw == "" {
			raw = strings.TrimSpace(r.Header.Get(headerKey))
		}
		if raw == "" {
			return defaultVal, nil
		}
		v, err := strconv.ParseUint(raw, 10, 8)
		if err != nil {
			return 0, fmt.Errorf("invalid %s %q: %w", queryKey, raw, err)
		}
		return uint8(v), nil
	}

	defaultLayer := uint8(0)
	if role == UFTWebTransportRoleDuplex {
		defaultLayer = 2
	}
	maxSpatial, err := parseLayer("maxSpatial", "X-QVeil-Max-Spatial", defaultLayer)
	if err != nil {
		return wtSessionParams{}, err
	}
	maxTemporal, err := parseLayer("maxTemporal", "X-QVeil-Max-Temporal", defaultLayer)
	if err != nil {
		return wtSessionParams{}, err
	}

	return wtSessionParams{
		role:        role,
		roomID:      roomID,
		maxSpatial:  maxSpatial,
		maxTemporal: maxTemporal,
	}, nil
}

func (s *UFTWebTransportServer) handleWebTransport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "WebTransport requires Extended CONNECT", http.StatusMethodNotAllowed)
		return
	}
	if !strings.EqualFold(r.Proto, "webtransport") {
		http.Error(w, "Extended CONNECT requires :protocol=webtransport", http.StatusBadRequest)
		return
	}

	// Ensure peer HTTP/3 SETTINGS were received and RFC 9297 H3 Datagrams are enabled
	// before accepting the session so datagram receive loops are guaranteed active.
	if settingser, ok := w.(http3.Settingser); ok {
		waitCtx, waitCancel := context.WithTimeout(r.Context(), uftControlTimeout)
		select {
		case <-settingser.ReceivedSettings():
			waitCancel()
		case <-s.ctx.Done():
			waitCancel()
			return
		case <-waitCtx.Done():
			waitCancel()
			http.Error(w, "timed out waiting for HTTP/3 SETTINGS", http.StatusRequestTimeout)
			return
		}
		if settings := settingser.Settings(); settings == nil || !settings.EnableDatagrams {
			http.Error(w, "HTTP/3 datagrams (RFC 9297) must be enabled", http.StatusBadRequest)
			return
		}
	}

	params, err := parseWebTransportSessionParams(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if !s.acquireSession() {
		http.Error(w, ErrSessionLimitExceeded.Error(), http.StatusTooManyRequests)
		return
	}
	defer s.releaseSession()

	streamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		http.Error(w, "HTTP/3 stream takeover unsupported", http.StatusHTTPVersionNotSupported)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "HTTP/3 flusher unsupported", http.StatusInternalServerError)
		return
	}

	connState, _ := r.Context().Value(wtConnStateKey{}).(*wtConnState)

	var viewerID string
	var subCh <-chan []byte
	if params.role == UFTQUICRoleSubscriber || params.role == UFTWebTransportRoleDuplex {
		viewerID = fmt.Sprintf("wt-sub-%d", s.nextID.Add(1))
		// Subscribe BEFORE flushing 200 OK so no frames are missed after handshake completion.
		subCh, err = s.BlindMeshRelay.SubscribeRoom(params.roomID, viewerID, params.maxTemporal, params.maxSpatial, s.cfg.SubscriberBufSize)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, ErrViewerLimitExceeded) || errors.Is(err, ErrRoomLimitExceeded) {
				status = http.StatusTooManyRequests
			}
			http.Error(w, err.Error(), status)
			return
		}
		defer s.BlindMeshRelay.UnsubscribeRoom(params.roomID, viewerID)
		w.Header().Set("X-QVeil-Viewer-Id", viewerID)
	}

	if r.Header.Get("Sec-Webtransport-Http3-Draft02") == "1" {
		w.Header().Set("Sec-Webtransport-Http3-Draft", "draft02")
	}
	w.Header().Set("X-QVeil-Protocol", UFTv2QuicALPN)
	w.Header().Set("X-QVeil-Room", params.roomID)
	w.Header().Set("X-QVeil-Zero-Knowledge", "true")

	sessCtx, sessCancel := context.WithCancel(r.Context())
	stopServerCancel := context.AfterFunc(s.ctx, sessCancel)
	defer stopServerCancel()
	defer sessCancel()

	// Take over stream and register active session BEFORE flushing 200 OK so incoming
	// WebTransport unidirectional streams (0x54) find this session with zero race window.
	w.WriteHeader(http.StatusOK)
	hstr := streamer.HTTPStream()
	defer func() {
		_ = hstr.Close()
	}()

	sessionID := uint64(hstr.StreamID())
	canPublish := params.role == UFTQUICRolePublisher || params.role == UFTWebTransportRoleDuplex
	limiter := newDatagramTokenBucket(s.cfg.RateLimitPerSec, s.cfg.RateBurst)
	if connState != nil {
		connState.registerSession(&wtActiveSession{
			sessionID:  sessionID,
			roomID:     params.roomID,
			canPublish: canPublish,
			limiter:    limiter,
			ctx:        sessCtx,
		})
		defer connState.unregisterSession(sessionID)
	}

	flusher.Flush()

	// Watch the CONNECT stream for clean peer FIN / session close capsules.
	var sessWG sync.WaitGroup
	sessWG.Add(1)
	go func() {
		defer sessWG.Done()
		defer sessCancel()
		var discard [256]byte
		for {
			if _, readErr := hstr.Read(discard[:]); readErr != nil {
				return
			}
		}
	}()

	var qConn *quic.Conn
	if connState != nil {
		qConn = connState.qConn
	}

	switch params.role {
	case UFTQUICRolePublisher:
		s.servePublisherStream(sessCtx, params.roomID, hstr, limiter)
	case UFTQUICRoleSubscriber:
		s.serveSubscriberStream(sessCtx, hstr, qConn, sessionID, subCh)
	case UFTWebTransportRoleDuplex:
		sessWG.Add(1)
		go func() {
			defer sessWG.Done()
			s.serveSubscriberStream(sessCtx, hstr, qConn, sessionID, subCh)
		}()
		s.servePublisherStream(sessCtx, params.roomID, hstr, limiter)
		sessCancel()
	}

	// Ensure stream send side is closed so peer sees session termination, then wait for session goroutines.
	_ = hstr.Close()
	sessWG.Wait()
}

func (s *UFTWebTransportServer) servePublisherStream(ctx context.Context, roomID string, hstr *http3.Stream, limiter *datagramTokenBucket) {
	for {
		raw, err := hstr.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		s.ingestDatagram(roomID, raw, limiter)
	}
}

func (s *UFTWebTransportServer) ingestDatagram(roomID string, raw []byte, limiter *datagramTokenBucket) {
	s.received.Add(1)

	if len(raw) > s.cfg.MaxDatagramSize || len(raw) > s.cfg.MaxFrameBytes {
		s.oversize.Add(1)
		return
	}
	if !limiter.allow() {
		s.ratelim.Add(1)
		return
	}

	// Validate the 25-byte UFTv2 routing header before blind room-scoped fan-out.
	if _, _, err := UnmarshalUFTv2Frame(raw); err != nil {
		s.malform.Add(1)
		return
	}

	_, pruned, err := s.BlindMeshRelay.FanOutRoom(roomID, raw)
	if err != nil {
		if errors.Is(err, ErrFrameTooLarge) {
			s.oversize.Add(1)
		} else {
			s.malform.Add(1)
		}
		return
	}
	if pruned > 0 {
		s.pruned.Add(uint64(pruned))
	}
}

func (s *UFTWebTransportServer) ingestStreamFrame(roomID string, raw []byte, limiter *datagramTokenBucket) {
	s.receivedStream.Add(1)

	if len(raw) > s.cfg.MaxFrameBytes {
		s.oversize.Add(1)
		return
	}
	if !limiter.allow() {
		s.ratelim.Add(1)
		return
	}

	if _, _, err := UnmarshalUFTv2Frame(raw); err != nil {
		s.malform.Add(1)
		return
	}

	_, pruned, err := s.BlindMeshRelay.FanOutRoom(roomID, raw)
	if err != nil {
		if errors.Is(err, ErrFrameTooLarge) {
			s.oversize.Add(1)
		} else {
			s.malform.Add(1)
		}
		return
	}
	if pruned > 0 {
		s.pruned.Add(uint64(pruned))
	}
}

func writeWebTransportUniStreamFrame(ctx context.Context, qConn *quic.Conn, sessionID uint64, raw []byte, maxFrameBytes int, ioDeadline time.Duration) error {
	if qConn == nil {
		return errors.New("uft-webtransport: missing QUIC connection for unidirectional stream")
	}
	if maxFrameBytes <= 0 {
		maxFrameBytes = DefaultMaxFrameBytes
	}
	if len(raw) == 0 {
		return errors.New("uft-webtransport: cannot send empty stream frame")
	}
	if len(raw) > maxFrameBytes {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(raw), maxFrameBytes)
	}
	if ioDeadline <= 0 {
		ioDeadline = DefaultUFTStreamIODeadline
	}

	openCtx, cancel := context.WithTimeout(ctx, ioDeadline)
	uni, err := qConn.OpenUniStreamSync(openCtx)
	cancel()
	if err != nil {
		return err
	}
	_ = uni.SetWriteDeadline(time.Now().Add(ioDeadline))

	buf := make([]byte, 0, 16+4+len(raw))
	buf = quicvarint.Append(buf, WebTransportUniStreamType)
	buf = quicvarint.Append(buf, sessionID)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(raw)))
	buf = append(buf, raw...)

	if _, err := uni.Write(buf); err != nil {
		uni.CancelWrite(quic.StreamErrorCode(http3.ErrCodeInternalError))
		return err
	}
	return uni.Close()
}

func (s *UFTWebTransportServer) serveSubscriberStream(ctx context.Context, hstr *http3.Stream, qConn *quic.Conn, sessionID uint64, ch <-chan []byte) {
	for {
		select {
		case <-ctx.Done():
			return
		case frame, ok := <-ch:
			if !ok {
				return
			}
			if len(frame) <= s.cfg.MaxDatagramBytes {
				err := hstr.SendDatagram(frame)
				if err == nil {
					s.fwd.Add(1)
					continue
				}
				var tooLarge *quic.DatagramTooLargeError
				if !errors.As(err, &tooLarge) {
					if ctx.Err() != nil {
						return
					}
					s.sendErr.Add(1)
					continue
				}
				// Path MTU below MaxDatagramBytes: fall through to unidirectional stream.
			}
			if err := writeWebTransportUniStreamFrame(ctx, qConn, sessionID, frame, s.cfg.MaxFrameBytes, s.cfg.StreamIODeadline); err != nil {
				if ctx.Err() != nil {
					return
				}
				s.sendErr.Add(1)
				continue
			}
			s.fwd.Add(1)
			s.fwdStream.Add(1)
		}
	}
}

// Close tears down the HTTP/3 WebTransport server, all active sessions, the QUIC listener/transport,
// the UDP socket, and the auto-rotating certificate manager (if owned), waiting for all goroutines to exit.
func (s *UFTWebTransportServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	active := make([]*quic.Conn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.mu.Unlock()

	s.cancel()
	lnErr := s.quicLn.Close()
	for _, c := range active {
		_ = c.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "server closing")
	}
	h3Err := s.h3Server.Close()
	s.wg.Wait()
	trErr := s.qTr.Close()
	udpErr := s.udpConn.Close()

	var certErr error
	if s.ownsCertMgr && s.certMgr != nil {
		certErr = s.certMgr.Close()
	}

	return errors.Join(lnErr, h3Err, trErr, udpErr, certErr)
}

// UFTWebTransportClientConfig configures fail-closed TLS verification, optional certificate hash
// pinning, path selection, and datagram/stream thresholds for UFTWebTransportClient.
type UFTWebTransportClientConfig struct {
	// PinCertSHA256 pins the expected SHA-256 hash of the server's DER leaf certificate
	// (W3C WebTransport serverCertificateHashes semantics: ECDSA P-256 + <= 14 days validity).
	// When PinCertSHA256 and PinCertHashes are both empty, standard CA-verified TLS is strictly
	// enforced (fail-closed; untrusted self-signed certs are rejected).
	PinCertSHA256 *[32]byte
	// PinCertHashes optionally pins multiple valid SHA-256 hashes (e.g. current + previous during rotation).
	PinCertHashes [][32]byte
	// RootCAs optionally overrides system root CAs for unpinned CA-verified TLS connections.
	RootCAs *x509.CertPool
	// ServerName optionally overrides the TLS ServerName / verification hostname.
	ServerName string
	// Path optionally overrides the Extended CONNECT URL path (e.g. "/uft/v2/roomA").
	Path string
	// MaxDatagramBytes overrides the datagram-vs-stream auto-routing threshold (default 1150 B).
	MaxDatagramBytes int
	// MaxFrameBytes overrides the maximum accepted stream frame length (default 4 MiB).
	MaxFrameBytes int
	// StreamIODeadline overrides per-stream read/write timeout (default 10s).
	StreamIODeadline time.Duration
}

func (c UFTWebTransportClientConfig) withDefaults() UFTWebTransportClientConfig {
	if c.MaxDatagramBytes <= 0 {
		c.MaxDatagramBytes = DefaultUFTMaxDatagramBytes
	}
	if c.MaxFrameBytes <= 0 {
		c.MaxFrameBytes = DefaultMaxFrameBytes
	}
	if c.StreamIODeadline <= 0 {
		c.StreamIODeadline = DefaultUFTStreamIODeadline
	}
	return c
}

// UFTWebTransportClient represents an active HTTP/3 Extended CONNECT (:protocol=webtransport)
// session exchanging raw QVEIL-UFT v2 frames via both RFC 9297 H3 Datagrams and
// draft-ietf-webtrans-http3 unidirectional streams (0x54).
type UFTWebTransportClient struct {
	udpConn  *net.UDPConn
	qTr      *quic.Transport
	qConn    *quic.Conn
	cc       *http3.RawClientConn
	rstr     *http3.RequestStream
	role     string
	roomID   string
	viewerID string
	cfg      UFTWebTransportClientConfig

	sessionID atomic.Uint64
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	recvCh    chan []byte

	mu     sync.Mutex
	closed bool
}

// verifyWebTransportCertPin enforces W3C WebTransport serverCertificateHashes rules:
// ECDSA P-256 leaf cert, validity <= 14 days, currently valid, and constant-time SHA-256 pin match.
func verifyWebTransportCertPin(rawCerts [][]byte, expected [32]byte) error {
	return verifyWebTransportCertPins(rawCerts, [][32]byte{expected})
}

func verifyWebTransportCertPins(rawCerts [][]byte, expected [][32]byte) error {
	if len(expected) == 0 {
		return errors.New("uft-webtransport: empty certificate pin list")
	}
	if len(rawCerts) == 0 {
		return errors.New("uft-webtransport: server presented no TLS certificate")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("uft-webtransport: parse peer cert: %w", err)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return errors.New("uft-webtransport: serverCertificateHashes requires ECDSA P-256 leaf certificate")
	}
	validity := leaf.NotAfter.Sub(leaf.NotBefore)
	if validity <= 0 || validity > UFTWebTransportMaxCertValidity {
		return fmt.Errorf("uft-webtransport: leaf cert validity %v exceeds W3C 14-day maximum", validity)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return errors.New("uft-webtransport: leaf cert is outside its validity window")
	}
	got := sha256.Sum256(rawCerts[0])
	for _, pin := range expected {
		if subtle.ConstantTimeCompare(got[:], pin[:]) == 1 {
			return nil
		}
	}
	return errors.New("uft-webtransport: certificate SHA-256 pin mismatch")
}

// DialUFTWebTransportClient dials a UFTWebTransportServer over real UDP/HTTP/3, verifies
// TLS fail-closed (via exact W3C SHA-256 cert pinning when PinCertSHA256/PinCertHashes is provided,
// OR strict CA + SAN verification when unpinned — NEVER setting InsecureSkipVerify without a pin!),
// verifies HTTP/3 SETTINGS, opens an Extended CONNECT (:protocol=webtransport) session,
// and returns a client ready for both RFC 9297 H3 Datagrams and WebTransport unidirectional streams.
func DialUFTWebTransportClient(ctx context.Context, addr string, req UFTQUICControlRequest, cfg ...UFTWebTransportClientConfig) (*UFTWebTransportClient, error) {
	switch req.Role {
	case UFTQUICRolePublisher, UFTQUICRoleSubscriber, UFTWebTransportRoleDuplex:
	default:
		return nil, fmt.Errorf("uft-webtransport: invalid role %q", req.Role)
	}

	var resolvedCfg UFTWebTransportClientConfig
	if len(cfg) > 0 {
		resolvedCfg = cfg[0]
	}
	resolvedCfg = resolvedCfg.withDefaults()

	normRoom := ""
	if req.RoomID != "" {
		var err error
		normRoom, err = NormalizeRoomID(req.RoomID)
		if err != nil {
			return nil, fmt.Errorf("uft-webtransport: %w", err)
		}
	}

	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("uft-webtransport: resolve %s: %w", addr, err)
	}
	udpConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, fmt.Errorf("uft-webtransport: listen udp: %w", err)
	}
	qTr := &quic.Transport{Conn: udpConn}

	serverName := strings.TrimSpace(resolvedCfg.ServerName)
	if serverName == "" {
		if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil && host != "" {
			serverName = host
		} else {
			serverName = quicClientSNI(addr)
		}
	}

	var pins [][32]byte
	if resolvedCfg.PinCertSHA256 != nil {
		pins = append(pins, *resolvedCfg.PinCertSHA256)
	}
	if len(resolvedCfg.PinCertHashes) > 0 {
		pins = append(pins, resolvedCfg.PinCertHashes...)
	}

	tlsCfg := &tls.Config{
		ServerName: serverName,
		NextProtos: []string{http3.NextProtoH3},
		MinVersion: tls.VersionTLS13,
	}
	if len(pins) > 0 {
		pinnedCopy := append([][32]byte(nil), pins...)
		// Self-signed W3C WebTransport certs bypass CA chain lookup ONLY when bound to a
		// mandatory VerifyPeerCertificate SHA-256 + ECDSA P-256 + <= 14-day verifier.
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyWebTransportCertPins(rawCerts, pinnedCopy)
		}
	} else {
		// FAIL-CLOSED: When no SHA-256 pin is supplied, NEVER set InsecureSkipVerify: true.
		// Enforce standard CA chain + SAN verification against ServerName and RootCAs.
		tlsCfg.InsecureSkipVerify = false
		tlsCfg.RootCAs = resolvedCfg.RootCAs
	}

	qCfg := uftQUICTransportConfig()
	qConn, err := qTr.Dial(ctx, raddr, tlsCfg, qCfg)
	if err != nil {
		_ = qTr.Close()
		_ = udpConn.Close()
		return nil, fmt.Errorf("uft-webtransport: quic dial %s: %w", addr, err)
	}

	h3Tr := &http3.Transport{
		EnableDatagrams: true,
		AdditionalSettings: map[uint64]uint64{
			SettingWebTransportMaxSessions:        1,
			SettingWebTransportMaxSessionsDraft07: 64,
		},
	}
	rawCC := h3Tr.NewRawClientConn(qConn)

	clientCtx, clientCancel := context.WithCancel(context.Background())
	wantRecv := req.Role == UFTQUICRoleSubscriber || req.Role == UFTWebTransportRoleDuplex
	c := &UFTWebTransportClient{
		udpConn: udpConn,
		qTr:     qTr,
		qConn:   qConn,
		cc:      rawCC,
		role:    req.Role,
		roomID:  DefaultBlindMeshRoom,
		cfg:     resolvedCfg,
		ctx:     clientCtx,
		cancel:  clientCancel,
	}
	if normRoom != "" {
		c.roomID = normRoom
	}
	if wantRecv {
		c.recvCh = make(chan []byte, DefaultUFTQUICSubscriberBufSize)
	}

	var pumpWG sync.WaitGroup
	if wantRecv {
		pumpWG.Add(1)
	}
	// Start uni-stream demux loop immediately so server HTTP/3 control stream (SETTINGS)
	// and subsequent WebTransport uni streams (0x54) are handled seamlessly.
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		if wantRecv {
			defer pumpWG.Done()
		}
		var streamWG sync.WaitGroup
		defer streamWG.Wait()
		for {
			uni, uErr := qConn.AcceptUniStream(clientCtx)
			if uErr != nil {
				return
			}
			streamWG.Add(1)
			go func(u *quic.ReceiveStream) {
				defer streamWG.Done()
				c.handleIncomingUniStream(u)
			}(uni)
		}
	}()

	cleanup := func() {
		clientCancel()
		_ = rawCC.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "dial aborted")
		c.wg.Wait()
		_ = qTr.Close()
		_ = udpConn.Close()
	}

	select {
	case <-rawCC.ReceivedSettings():
	case <-ctx.Done():
		cleanup()
		return nil, fmt.Errorf("uft-webtransport: wait for server settings: %w", ctx.Err())
	case <-qConn.Context().Done():
		cleanup()
		return nil, fmt.Errorf("uft-webtransport: connection closed before settings: %w", context.Cause(qConn.Context()))
	}

	settings := rawCC.Settings()
	if settings == nil || !settings.EnableExtendedConnect || !settings.EnableDatagrams {
		cleanup()
		return nil, errors.New("uft-webtransport: server missing Extended CONNECT or H3 Datagram support")
	}

	rstr, err := rawCC.OpenRequestStream(ctx)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("uft-webtransport: open connect stream: %w", err)
	}
	c.rstr = rstr
	c.sessionID.Store(uint64(rstr.StreamID()))

	reqPath := strings.TrimSpace(resolvedCfg.Path)
	if reqPath == "" {
		if normRoom != "" {
			reqPath = UFTWebTransportPath + "/" + url.PathEscape(normRoom)
		} else {
			reqPath = UFTWebTransportPath
		}
	}
	u := &url.URL{
		Scheme: "https",
		Host:   addr,
		Path:   reqPath,
	}
	q := u.Query()
	q.Set("role", req.Role)
	if req.Role == UFTQUICRoleSubscriber || req.Role == UFTWebTransportRoleDuplex {
		q.Set("maxSpatial", strconv.Itoa(int(req.MaxSpatial)))
		q.Set("maxTemporal", strconv.Itoa(int(req.MaxTemporal)))
	}
	u.RawQuery = q.Encode()

	connectReq := &http.Request{
		Method: http.MethodConnect,
		URL:    u,
		Host:   addr,
		Proto:  "webtransport",
		Header: http.Header{
			"Sec-Webtransport-Http3-Draft02": []string{"1"},
		},
	}
	if err := rstr.SendRequestHeader(connectReq); err != nil {
		_ = rstr.Close()
		cleanup()
		return nil, fmt.Errorf("uft-webtransport: send CONNECT headers: %w", err)
	}

	resp, err := rstr.ReadResponse()
	if err != nil {
		_ = rstr.Close()
		cleanup()
		return nil, fmt.Errorf("uft-webtransport: read CONNECT response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		_ = rstr.Close()
		cleanup()
		return nil, fmt.Errorf("uft-webtransport: CONNECT rejected with status %d: %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
	}

	c.viewerID = resp.Header.Get("X-QVeil-Viewer-Id")
	if roomHdr := strings.TrimSpace(resp.Header.Get("X-QVeil-Room")); roomHdr != "" {
		c.roomID = roomHdr
	}

	if wantRecv {
		pumpWG.Add(1)
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			defer pumpWG.Done()
			for {
				raw, dErr := rstr.ReceiveDatagram(clientCtx)
				if dErr != nil {
					clientCancel()
					return
				}
				select {
				case c.recvCh <- raw:
				case <-clientCtx.Done():
					return
				}
			}
		}()

		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			pumpWG.Wait()
			close(c.recvCh)
		}()
	}

	return c, nil
}

func (c *UFTWebTransportClient) handleIncomingUniStream(uni *quic.ReceiveStream) {
	_ = uni.SetReadDeadline(time.Now().Add(c.cfg.StreamIODeadline))
	streamType, err := quicvarint.Peek(uni)
	if err != nil {
		uni.CancelRead(0)
		return
	}
	if streamType != WebTransportUniStreamType {
		_ = uni.SetReadDeadline(time.Time{})
		c.cc.HandleUnidirectionalStream(uni)
		return
	}

	uni.ReleaseStreamCredit()
	qr := quicvarint.NewReader(uni)
	if _, err := quicvarint.Read(qr); err != nil {
		uni.CancelRead(quic.StreamErrorCode(http3.ErrCodeFrameError))
		return
	}
	sessID, err := quicvarint.Read(qr)
	if err != nil {
		uni.CancelRead(quic.StreamErrorCode(http3.ErrCodeFrameError))
		return
	}
	if c.recvCh == nil || sessID != c.sessionID.Load() {
		uni.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestRejected))
		return
	}

	for {
		if c.ctx.Err() != nil {
			uni.CancelRead(0)
			return
		}
		_ = uni.SetReadDeadline(time.Now().Add(c.cfg.StreamIODeadline))
		raw, err := readUFTLengthPrefixedFrame(uni, c.cfg.MaxFrameBytes)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				uni.CancelRead(quic.StreamErrorCode(http3.ErrCodeFrameError))
			}
			return
		}
		select {
		case c.recvCh <- raw:
		case <-c.ctx.Done():
			uni.CancelRead(0)
			return
		}
	}
}

// ViewerID returns the server-assigned viewer ID for subscriber/duplex WebTransport sessions.
func (c *UFTWebTransportClient) ViewerID() string {
	return c.viewerID
}

// RoomID returns the room ID this WebTransport session is bound to.
func (c *UFTWebTransportClient) RoomID() string {
	return c.roomID
}

// ServerSettings returns the HTTP/3 SETTINGS received from the server on this connection.
func (c *UFTWebTransportClient) ServerSettings() *http3.Settings {
	return c.cc.Settings()
}

// SendUFTFrame transmits one raw QVEIL-UFT v2 frame: small frames (<= MaxDatagramBytes) are sent
// as RFC 9297 HTTP/3 Datagrams (falling back to a WebTransport uni-stream if MTU rejects it),
// while large frames (> MaxDatagramBytes, e.g. 16 KiB AI weight leaves or 64 KiB video keyframes)
// are automatically transmitted over a length-prefixed WebTransport unidirectional stream.
func (c *UFTWebTransportClient) SendUFTFrame(raw []byte) error {
	c.mu.Lock()
	closed := c.closed
	rstr := c.rstr
	c.mu.Unlock()
	if closed || rstr == nil {
		return errors.New("uft-webtransport: client closed")
	}
	if len(raw) <= c.cfg.MaxDatagramBytes {
		err := rstr.SendDatagram(raw)
		if err == nil {
			return nil
		}
		var tooLarge *quic.DatagramTooLargeError
		if !errors.As(err, &tooLarge) {
			return err
		}
	}
	return c.SendUFTStreamFrame(c.ctx, raw)
}

// SendUFTDatagram transmits one raw QVEIL-UFT v2 frame strictly as an unreliable RFC 9297 HTTP/3 Datagram.
func (c *UFTWebTransportClient) SendUFTDatagram(raw []byte) error {
	c.mu.Lock()
	closed := c.closed
	rstr := c.rstr
	c.mu.Unlock()
	if closed || rstr == nil {
		return errors.New("uft-webtransport: client closed")
	}
	return rstr.SendDatagram(raw)
}

// SendUFTStreamFrame transmits one raw QVEIL-UFT v2 frame reliably over a length-prefixed
// draft-ietf-webtrans-http3 unidirectional stream (stream type 0x54 + sessionID).
func (c *UFTWebTransportClient) SendUFTStreamFrame(ctx context.Context, raw []byte) error {
	c.mu.Lock()
	closed := c.closed
	qConn := c.qConn
	c.mu.Unlock()
	if closed || qConn == nil {
		return errors.New("uft-webtransport: client closed")
	}
	if ctx == nil {
		ctx = c.ctx
	}
	return writeWebTransportUniStreamFrame(ctx, qConn, c.sessionID.Load(), raw, c.cfg.MaxFrameBytes, c.cfg.StreamIODeadline)
}

// SendUFTFrameReliable is an alias for SendUFTStreamFrame for reliable delivery regardless of frame size.
func (c *UFTWebTransportClient) SendUFTFrameReliable(ctx context.Context, raw []byte) error {
	return c.SendUFTStreamFrame(ctx, raw)
}

// ReceiveUFTFrame blocks until the next UFT v2 frame arrives (via either RFC 9297 HTTP/3 Datagram
// or WebTransport unidirectional stream) or ctx expires.
func (c *UFTWebTransportClient) ReceiveUFTFrame(ctx context.Context) ([]byte, error) {
	if c.recvCh == nil {
		return nil, errors.New("uft-webtransport: client is not subscribed")
	}
	select {
	case frame, ok := <-c.recvCh:
		if !ok {
			if err := context.Cause(c.qConn.Context()); err != nil {
				return nil, err
			}
			return nil, errors.New("uft-webtransport: client closed")
		}
		return frame, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Close tears down the WebTransport session, HTTP/3 connection, QUIC transport, and UDP socket cleanly.
func (c *UFTWebTransportClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	rstr := c.rstr
	cc := c.cc
	qTr := c.qTr
	udpConn := c.udpConn
	c.mu.Unlock()

	if c.cancel != nil {
		c.cancel()
	}

	var errs []error
	if rstr != nil {
		_ = rstr.Close()
	}
	if cc != nil {
		if err := cc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "client closing"); err != nil {
			errs = append(errs, err)
		}
	}
	c.wg.Wait()
	if qTr != nil {
		if err := qTr.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if udpConn != nil {
		if err := udpConn.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
