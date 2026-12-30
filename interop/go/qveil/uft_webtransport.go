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
)

const (
	// UFTWebTransportPath is the HTTP/3 Extended CONNECT (:protocol=webtransport) endpoint for QVEIL-UFT v2.
	UFTWebTransportPath = "/qveil/uft/v2"
	// UFTWebTransportCertHashPath is the HTTP/3 GET endpoint advertising the short-lived TLS leaf SHA-256 hash.
	UFTWebTransportCertHashPath = "/qveil/uft/v2/cert-hash"

	// UFTWebTransportMaxCertValidity is the strict W3C WebTransport serverCertificateHashes lifetime ceiling (<= 14 days).
	UFTWebTransportMaxCertValidity = 14 * 24 * time.Hour

	// UFTWebTransportCertLifetime is the generated leaf certificate lifetime (13 days, safely <= 14-day W3C ceiling).
	UFTWebTransportCertLifetime = 13 * 24 * time.Hour

	// UFTWebTransportRoleDuplex identifies a WebTransport session that both publishes and subscribes.
	UFTWebTransportRoleDuplex = "duplex"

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
// so browsers can pin the short-lived ECDSA P-256 certificate via WebTransport serverCertificateHashes.
type UFTWebTransportCertHashResponse struct {
	CertSHA256Base64 string `json:"certSha256Base64"`
	CertSHA256Hex    string `json:"certSha256Hex"`
	ALPN             string `json:"alpn"`
	Protocol         string `json:"protocol"`
	ZeroKnowledge    bool   `json:"zeroKnowledge"`
}

// generateWebTransportTLS creates a W3C WebTransport-compliant self-signed ECDSA P-256 TLS 1.3
// certificate with NotAfter - NotBefore <= 14 days and returns the tls.Config, parsed leaf cert,
// and raw DER SHA-256 digest.
func generateWebTransportTLS() (*tls.Config, *x509.Certificate, [32]byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, [32]byte{}, fmt.Errorf("uft-webtransport: generate p256 key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, [32]byte{}, fmt.Errorf("uft-webtransport: generate serial: %w", err)
	}
	if serial.Sign() <= 0 {
		serial = big.NewInt(1)
	}

	cn := os.Getenv("QVEIL_QUIC_SNI")
	if cn == "" {
		cn = "localhost"
	}
	dnsNames := []string{"localhost"}
	if cn != "localhost" && net.ParseIP(cn) == nil {
		dnsNames = append(dnsNames, cn)
	}

	now := time.Now().UTC()
	notBefore := now.Add(-1 * time.Minute)
	notAfter := notBefore.Add(UFTWebTransportCertLifetime)

	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, [32]byte{}, fmt.Errorf("uft-webtransport: create self-signed cert: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, [32]byte{}, fmt.Errorf("uft-webtransport: parse leaf cert: %w", err)
	}
	if leaf.NotAfter.Sub(leaf.NotBefore) > UFTWebTransportMaxCertValidity {
		return nil, nil, [32]byte{}, errors.New("uft-webtransport: generated cert exceeds 14-day W3C limit")
	}

	certHash := sha256.Sum256(der)
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		NextProtos:   []string{http3.NextProtoH3},
		MinVersion:   tls.VersionTLS13,
	}
	return tlsCfg, leaf, certHash, nil
}

// UFTWebTransportServer serves QVEIL-UFT v2 over HTTP/3 (ALPN "h3") WebTransport sessions
// with RFC 9297 H3 Datagrams routed directly into a zero-knowledge BlindMeshRelay.
// It holds ZERO decryption keys and shares BlindMeshRelay, UFTv2 header validation,
// rate limiting, and config/stats types with UFTQUICServer.
type UFTWebTransportServer struct {
	*BlindMeshRelay

	cfg        UFTQUICServerConfig
	udpConn    *net.UDPConn
	qTr        *quic.Transport
	quicLn     *quic.EarlyListener
	h3Server   *http3.Server
	leafCert   *x509.Certificate
	certSHA256 [32]byte

	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	closed bool

	wg       sync.WaitGroup
	nextID   atomic.Uint64
	received atomic.Uint64
	fwd      atomic.Uint64
	pruned   atomic.Uint64
	malform  atomic.Uint64
	oversize atomic.Uint64
	ratelim  atomic.Uint64
	sendErr  atomic.Uint64
}

// ListenUFTWebTransportServer starts an HTTP/3 WebTransport server for QVEIL-UFT v2 on addr
// with a fresh zero-knowledge BlindMeshRelay and a W3C-compliant short-lived ECDSA P-256 certificate.
func ListenUFTWebTransportServer(addr string, cfg ...UFTQUICServerConfig) (*UFTWebTransportServer, error) {
	return ListenUFTWebTransportServerWithRelay(addr, nil, cfg...)
}

// ListenUFTWebTransportServerWithRelay starts an HTTP/3 WebTransport server backed by an existing
// BlindMeshRelay (e.g. shared with UFTQUICServer) so native QUIC and browser WebTransport clients
// exchange UFTv2 frames seamlessly through the same zero-knowledge SVC router.
func ListenUFTWebTransportServerWithRelay(addr string, relay *BlindMeshRelay, cfg ...UFTQUICServerConfig) (*UFTWebTransportServer, error) {
	var resolved UFTQUICServerConfig
	if len(cfg) > 0 {
		resolved = cfg[0]
	}
	resolved = resolved.withDefaults()

	if relay == nil {
		relay = NewBlindMeshRelay()
	}

	tlsCfg, leaf, certHash, err := generateWebTransportTLS()
	if err != nil {
		return nil, err
	}

	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("uft-webtransport: resolve %s: %w", addr, err)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("uft-webtransport: listen udp %s: %w", addr, err)
	}
	_ = udpConn.SetReadBuffer(8 << 20)
	_ = udpConn.SetWriteBuffer(8 << 20)

	qTr := &quic.Transport{Conn: udpConn}
	qCfg := uftQUICTransportConfig()
	qCfg.Allow0RTT = false

	h3TLS := http3.ConfigureTLSConfig(tlsCfg)
	quicLn, err := qTr.ListenEarly(h3TLS, qCfg)
	if err != nil {
		_ = qTr.Close()
		_ = udpConn.Close()
		return nil, fmt.Errorf("uft-webtransport: listen quic %s: %w", addr, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &UFTWebTransportServer{
		BlindMeshRelay: relay,
		cfg:            resolved,
		udpConn:        udpConn,
		qTr:            qTr,
		quicLn:         quicLn,
		leafCert:       leaf,
		certSHA256:     certHash,
		ctx:            ctx,
		cancel:         cancel,
	}

	mux := http.NewServeMux()
	mux.HandleFunc(UFTWebTransportCertHashPath, s.handleCertHash)
	mux.HandleFunc(UFTWebTransportPath, s.handleWebTransport)

	// Note: quic-go/http3 v0.66.0 automatically emits SETTINGS_ENABLE_CONNECT_PROTOCOL (0x08)
	// and SETTINGS_H3_DATAGRAM (0x33) when EnableDatagrams is true; AdditionalSettings carries
	// the WebTransport extension settings without duplicating RFC 9114/9297 settings.
	s.h3Server = &http3.Server{
		Handler:         mux,
		EnableDatagrams: true,
		AdditionalSettings: map[uint64]uint64{
			SettingWebTransportMaxSessions:        1,
			SettingWebTransportMaxSessionsDraft07: 64,
		},
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		_ = s.h3Server.ServeListener(quicLn)
	}()

	return s, nil
}

// Addr returns the bound UDP listen address (useful when listening on 127.0.0.1:0).
func (s *UFTWebTransportServer) Addr() net.Addr {
	return s.quicLn.Addr()
}

// CertSHA256 returns the raw 32-byte SHA-256 hash of the server's leaf DER certificate
// for W3C WebTransport serverCertificateHashes pinning.
func (s *UFTWebTransportServer) CertSHA256() [32]byte {
	return s.certSHA256
}

// CertHashBase64 returns the standard base64-encoded SHA-256 hash of the server's leaf certificate.
func (s *UFTWebTransportServer) CertHashBase64() string {
	return base64.StdEncoding.EncodeToString(s.certSHA256[:])
}

// CertHashHex returns the lowercase hex-encoded SHA-256 hash of the server's leaf certificate.
func (s *UFTWebTransportServer) CertHashHex() string {
	return hex.EncodeToString(s.certSHA256[:])
}

// Certificate returns the parsed leaf X.509 certificate presented by this server.
func (s *UFTWebTransportServer) Certificate() *x509.Certificate {
	return s.leafCert
}

// Stats returns a lock-free snapshot of server datagram counters.
func (s *UFTWebTransportServer) Stats() UFTQUICServerStats {
	return UFTQUICServerStats{
		ReceivedDatagrams:  s.received.Load(),
		ForwardedDatagrams: s.fwd.Load(),
		PrunedDatagrams:    s.pruned.Load(),
		DroppedMalformed:   s.malform.Load(),
		DroppedOversized:   s.oversize.Load(),
		DroppedRateLimited: s.ratelim.Load(),
		SendErrors:         s.sendErr.Load(),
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

	payload := UFTWebTransportCertHashResponse{
		CertSHA256Base64: s.CertHashBase64(),
		CertSHA256Hex:    s.CertHashHex(),
		ALPN:             http3.NextProtoH3,
		Protocol:         UFTv2QuicALPN,
		ZeroKnowledge:    true,
	}
	body, err := json.Marshal(payload)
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
	maxSpatial  uint8
	maxTemporal uint8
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

	var viewerID string
	var subCh <-chan []byte
	if params.role == UFTQUICRoleSubscriber || params.role == UFTWebTransportRoleDuplex {
		viewerID = fmt.Sprintf("wt-sub-%d", s.nextID.Add(1))
		// Subscribe BEFORE flushing 200 OK so no frames are missed after the client sees handshake completion.
		subCh, err = s.BlindMeshRelay.Subscribe(viewerID, params.maxTemporal, params.maxSpatial, s.cfg.SubscriberBufSize)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer s.BlindMeshRelay.Unsubscribe(viewerID)
		w.Header().Set("X-QVeil-Viewer-Id", viewerID)
	}

	if r.Header.Get("Sec-Webtransport-Http3-Draft02") == "1" {
		w.Header().Set("Sec-Webtransport-Http3-Draft", "draft02")
	}
	w.Header().Set("X-QVeil-Protocol", UFTv2QuicALPN)
	w.Header().Set("X-QVeil-Zero-Knowledge", "true")

	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	hstr := streamer.HTTPStream()
	defer func() {
		_ = hstr.Close()
	}()

	sessCtx, sessCancel := context.WithCancel(r.Context())
	stopServerCancel := context.AfterFunc(s.ctx, sessCancel)
	defer stopServerCancel()
	defer sessCancel()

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

	switch params.role {
	case UFTQUICRolePublisher:
		s.servePublisherStream(sessCtx, hstr)
	case UFTQUICRoleSubscriber:
		s.serveSubscriberStream(sessCtx, hstr, subCh)
	case UFTWebTransportRoleDuplex:
		sessWG.Add(1)
		go func() {
			defer sessWG.Done()
			s.serveSubscriberStream(sessCtx, hstr, subCh)
		}()
		s.servePublisherStream(sessCtx, hstr)
		sessCancel()
	}

	// Ensure stream send side is closed so peer sees session termination, then wait for session goroutines.
	_ = hstr.Close()
	sessWG.Wait()
}

func (s *UFTWebTransportServer) servePublisherStream(ctx context.Context, hstr *http3.Stream) {
	limiter := newDatagramTokenBucket(s.cfg.RateLimitPerSec, s.cfg.RateBurst)
	for {
		raw, err := hstr.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		s.ingestDatagram(raw, limiter)
	}
}

func (s *UFTWebTransportServer) ingestDatagram(raw []byte, limiter *datagramTokenBucket) {
	s.received.Add(1)

	if len(raw) > s.cfg.MaxDatagramSize {
		s.oversize.Add(1)
		return
	}
	if !limiter.allow() {
		s.ratelim.Add(1)
		return
	}

	// Validate the 25-byte UFTv2 routing header before blind fan-out.
	if _, _, err := UnmarshalUFTv2Frame(raw); err != nil {
		s.malform.Add(1)
		return
	}

	_, pruned, err := s.BlindMeshRelay.FanOut(raw)
	if err != nil {
		s.malform.Add(1)
		return
	}
	if pruned > 0 {
		s.pruned.Add(uint64(pruned))
	}
}

func (s *UFTWebTransportServer) serveSubscriberStream(ctx context.Context, hstr *http3.Stream, ch <-chan []byte) {
	for {
		select {
		case <-ctx.Done():
			return
		case frame, ok := <-ch:
			if !ok {
				return
			}
			if err := hstr.SendDatagram(frame); err != nil {
				if ctx.Err() != nil {
					return
				}
				s.sendErr.Add(1)
				continue
			}
			s.fwd.Add(1)
		}
	}
}

// Close tears down the HTTP/3 WebTransport server, all active sessions, the QUIC listener/transport,
// and the underlying UDP socket, waiting for all goroutines to exit cleanly.
func (s *UFTWebTransportServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	s.cancel()
	lnErr := s.quicLn.Close()
	h3Err := s.h3Server.Close()
	s.wg.Wait()
	trErr := s.qTr.Close()
	udpErr := s.udpConn.Close()

	return errors.Join(lnErr, h3Err, trErr, udpErr)
}

// UFTWebTransportClientConfig configures optional certificate hash pinning for UFTWebTransportClient.
type UFTWebTransportClientConfig struct {
	// PinCertSHA256 pins the expected SHA-256 hash of the server's DER leaf certificate
	// (W3C WebTransport serverCertificateHashes semantics: ECDSA P-256 + <= 14 days validity).
	PinCertSHA256 *[32]byte
}

// UFTWebTransportClient represents an active HTTP/3 Extended CONNECT (:protocol=webtransport)
// session exchanging raw QVEIL-UFT v2 frames as RFC 9297 H3 Datagrams.
type UFTWebTransportClient struct {
	udpConn  *net.UDPConn
	qTr      *quic.Transport
	qConn    *quic.Conn
	cc       *http3.ClientConn
	rstr     *http3.RequestStream
	role     string
	viewerID string

	mu     sync.Mutex
	closed bool
}

// verifyWebTransportCertPin enforces W3C WebTransport serverCertificateHashes rules:
// ECDSA P-256 leaf cert, validity <= 14 days, currently valid, and constant-time SHA-256 pin match.
func verifyWebTransportCertPin(rawCerts [][]byte, expected [32]byte) error {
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
	if subtle.ConstantTimeCompare(got[:], expected[:]) != 1 {
		return errors.New("uft-webtransport: certificate SHA-256 pin mismatch")
	}
	return nil
}

// DialUFTWebTransportClient dials a UFTWebTransportServer over real UDP/HTTP/3, verifies
// HTTP/3 SETTINGS (Extended CONNECT + H3 Datagrams + WebTransport), opens an Extended CONNECT
// (:protocol=webtransport) session on /qveil/uft/v2, and returns a client ready for RFC 9297 H3 Datagrams.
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

	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("uft-webtransport: resolve %s: %w", addr, err)
	}
	udpConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, fmt.Errorf("uft-webtransport: listen udp: %w", err)
	}
	qTr := &quic.Transport{Conn: udpConn}

	tlsCfg := &tls.Config{
		ServerName:         quicClientSNI(addr),
		InsecureSkipVerify: true, // Outer self-signed cert verified via PinCertSHA256 when provided; E2E is PQ-MLS SFrame.
		NextProtos:         []string{http3.NextProtoH3},
		MinVersion:         tls.VersionTLS13,
	}
	if resolvedCfg.PinCertSHA256 != nil {
		pinned := *resolvedCfg.PinCertSHA256
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyWebTransportCertPin(rawCerts, pinned)
		}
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
	cc := h3Tr.NewClientConn(qConn)

	cleanup := func() {
		_ = cc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "dial aborted")
		_ = qTr.Close()
		_ = udpConn.Close()
	}

	select {
	case <-cc.ReceivedSettings():
	case <-ctx.Done():
		cleanup()
		return nil, fmt.Errorf("uft-webtransport: wait for server settings: %w", ctx.Err())
	case <-qConn.Context().Done():
		cleanup()
		return nil, fmt.Errorf("uft-webtransport: connection closed before settings: %w", context.Cause(qConn.Context()))
	}

	settings := cc.Settings()
	if settings == nil || !settings.EnableExtendedConnect || !settings.EnableDatagrams {
		cleanup()
		return nil, errors.New("uft-webtransport: server missing Extended CONNECT or H3 Datagram support")
	}

	rstr, err := cc.OpenRequestStream(ctx)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("uft-webtransport: open connect stream: %w", err)
	}

	u := &url.URL{
		Scheme: "https",
		Host:   addr,
		Path:   UFTWebTransportPath,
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

	return &UFTWebTransportClient{
		udpConn:  udpConn,
		qTr:      qTr,
		qConn:    qConn,
		cc:       cc,
		rstr:     rstr,
		role:     req.Role,
		viewerID: resp.Header.Get("X-QVeil-Viewer-Id"),
	}, nil
}

// ViewerID returns the server-assigned viewer ID for subscriber/duplex WebTransport sessions.
func (c *UFTWebTransportClient) ViewerID() string {
	return c.viewerID
}

// ServerSettings returns the HTTP/3 SETTINGS received from the server on this connection.
func (c *UFTWebTransportClient) ServerSettings() *http3.Settings {
	return c.cc.Settings()
}

// SendUFTFrame transmits one raw QVEIL-UFT v2 frame as an RFC 9297 HTTP/3 Datagram on this WebTransport session.
func (c *UFTWebTransportClient) SendUFTFrame(raw []byte) error {
	c.mu.Lock()
	closed := c.closed
	rstr := c.rstr
	c.mu.Unlock()
	if closed || rstr == nil {
		return errors.New("uft-webtransport: client closed")
	}
	return rstr.SendDatagram(raw)
}

// ReceiveUFTFrame blocks until the next RFC 9297 HTTP/3 Datagram arrives on this WebTransport session or ctx expires.
func (c *UFTWebTransportClient) ReceiveUFTFrame(ctx context.Context) ([]byte, error) {
	c.mu.Lock()
	closed := c.closed
	rstr := c.rstr
	c.mu.Unlock()
	if closed || rstr == nil {
		return nil, errors.New("uft-webtransport: client closed")
	}
	return rstr.ReceiveDatagram(ctx)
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

	var errs []error
	if rstr != nil {
		_ = rstr.Close()
	}
	if cc != nil {
		if err := cc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "client closing"); err != nil {
			errs = append(errs, err)
		}
	}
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
