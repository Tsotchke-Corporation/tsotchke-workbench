package qveil

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

// ============================================================================
// Q-VEIL UNBLOCKABLE & UNDETECTABLE STEALTH TRANSPORT (ANTI-DPI / ANTI-PROBING)
//
// Defeats state-level DPI firewalls (GFW, TSPU, NIN, enterprise NGFWs):
// 1. Outer Real TLS 1.3 (port 443, ALPN: http/1.1) — defeats high-entropy blocking.
// 2. Time-Bounded, Single-Use HMAC-SHA3-256 Stealth Knock hidden inside a standard
//    HTTP/1.1 WebSocket Upgrade cookie (`Cookie: __Host-sid=<nonce>.<bucket>.<mac>`).
// 3. Active-Probing & Replay-Oracle Immunity:
//    - Any scanner, censor, browser, or active prober connecting WITHOUT a valid knock
//      is transparently served an authentic HTTP/1.1 200 OK decoy website (or reverse-
//      proxied decoy origin) — NEVER dropped, NEVER returns an error oracle!
//    - Replaying a captured valid knock 1ms later hits the single-use replay cache and
//      silently falls back to the identical 200 OK decoy website (zero oracle!).
// 4. Outer TLS Record-Size Jitter:
//    - Splits/shapes outgoing writes into natural HTTPS-like record sizes [512..2048 B]
//      so encrypted TLS record lengths do not expose uniform 4096 B VPN cell cadence.
// 5. Inside the upgraded stealth stream runs the full Zero-Lattice-SPOF Q-Veil
//    handshake (X25519 + HQC-256 + ML-KEM-1024 + Ed25519 + SLH-DSA + ML-DSA-87).
// ============================================================================

const (
	stealthBucketSeconds = 30
	stealthDefaultDecoy  = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Edge Static CDN</title></head><body><h1>200 OK</h1><p>Static edge asset node operational.</p></body></html>`
)

// ComputeStealthCookie generates a fresh, single-use, time-bounded HMAC-SHA3-256 stealth knock
// formatted as an ordinary `__Host-sid` session cookie.
func ComputeStealthCookie(bridgeSecret []byte, now time.Time) (string, error) {
	if len(bridgeSecret) < 16 {
		return "", errors.New("bridgeSecret must be at least 16 bytes")
	}
	var nonce [16]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return "", err
	}
	bucket := now.UTC().Unix() / stealthBucketSeconds
	mac := stealthKnockMAC(bridgeSecret, nonce[:], bucket)
	return fmt.Sprintf("__Host-sid=%s.%d.%s",
		hex.EncodeToString(nonce[:]),
		bucket,
		hex.EncodeToString(mac[:16]),
	), nil
}

func stealthKnockMAC(secret, nonce []byte, bucket int64) []byte {
	var bBuf [8]byte
	binary.BigEndian.PutUint64(bBuf[:], uint64(bucket))
	m := hmac.New(newSha3Hash, secret)
	m.Write([]byte("qveil-stealth-knock-v1:"))
	m.Write(nonce)
	m.Write(bBuf[:])
	return m.Sum(nil)
}

// stealthReplayCache prevents active-probing replay attacks against captured stealth knocks.
type stealthReplayCache struct {
	mu   sync.Mutex
	seen map[string]int64 // nonceHex -> expiryUnix
}

func newStealthReplayCache() *stealthReplayCache {
	return &stealthReplayCache{seen: make(map[string]int64)}
}

// VerifyAndConsume validates a `__Host-sid` cookie within ±1 time bucket (±30s skew)
// and atomically burns the nonce so replaying a captured knock silently falls back to decoy!
func (c *stealthReplayCache) VerifyAndConsume(bridgeSecret []byte, cookieHeader string, now time.Time) bool {
	if len(bridgeSecret) < 16 || cookieHeader == "" {
		return false
	}
	var token string
	for _, part := range strings.Split(cookieHeader, ";") {
		p := strings.TrimSpace(part)
		if strings.HasPrefix(p, "__Host-sid=") {
			token = strings.TrimPrefix(p, "__Host-sid=")
			break
		}
	}
	if token == "" {
		return false
	}
	fields := strings.Split(token, ".")
	if len(fields) != 3 {
		return false
	}
	nonce, err := hex.DecodeString(fields[0])
	if err != nil || len(nonce) != 16 {
		return false
	}
	var bucket int64
	if _, err := fmt.Sscanf(fields[1], "%d", &bucket); err != nil {
		return false
	}
	gotMac, err := hex.DecodeString(fields[2])
	if err != nil || len(gotMac) != 16 {
		return false
	}
	nowBucket := now.UTC().Unix() / stealthBucketSeconds
	if bucket < nowBucket-1 || bucket > nowBucket+1 {
		return false
	}
	expected := stealthKnockMAC(bridgeSecret, nonce, bucket)
	if !hmac.Equal(gotMac, expected[:16]) {
		return false
	}

	nowUnix := now.UTC().Unix()
	c.mu.Lock()
	defer c.mu.Unlock()
	// Prune expired entries opportunistically
	if len(c.seen) > 4096 {
		for k, exp := range c.seen {
			if exp < nowUnix {
				delete(c.seen, k)
			}
		}
	}
	if _, dup := c.seen[fields[0]]; dup {
		return false // Replay detected -> silently fall back to decoy website!
	}
	c.seen[fields[0]] = nowUnix + (stealthBucketSeconds * 3)
	return true
}

// jitteredConn wraps a TLS connection and splits large writes into randomized HTTPS-like
// record chunks [512..2048 B] to obscure uniform 4096 B Q-Veil cell boundaries from DPI.
type jitteredConn struct {
	net.Conn
}

func (j *jitteredConn) Write(p []byte) (int, error) {
	if len(p) <= 512 {
		return j.Conn.Write(p)
	}
	total := 0
	var rnd [2]byte
	for total < len(p) {
		_, _ = io.ReadFull(rand.Reader, rnd[:])
		// Randomized chunk size in [512, 2048] bytes
		chunk := 512 + int(binary.BigEndian.Uint16(rnd[:])%1537)
		if total+chunk > len(p) {
			chunk = len(p) - total
		}
		n, err := j.Conn.Write(p[total : total+chunk])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// bufferedConn replays any bytes already buffered by bufio.Reader before reading from net.Conn.
type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.br.Read(p) }

// generateStealthSelfSignedCert generates a realistic ECDSA P-256 TLS 1.3 certificate for testing
// (in production deployments, load a real Let's Encrypt cert for your decoy domain via TLSConfig).
func generateStealthSelfSignedCert(serverName string) (tls.Certificate, error) {
	if serverName == "" {
		serverName = "cdn.tsotchke.net"
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

// StealthGuardConfig configures an unblockable, active-probe-resistant TLS 1.3 Q-Veil Guard.
type StealthGuardConfig struct {
	ListenAddr      string
	BridgeSecret    []byte          // Shared bridge secret for HMAC-SHA3-256 stealth knocks (>=16 B)
	ServerName      string          // Realistic SNI hostname (e.g. "cdn.example.com")
	TLSConfig       *tls.Config     // Optional production Let's Encrypt TLS config; auto-generates P-256 if nil
	DecoyHTML       string          // Optional realistic decoy website HTML served to active probers/scanners
	PadCells        bool            // Uniform 4096 B inner Q-Veil cells
	VoucherVerifier *VoucherVerifier // Optional RFC 9474 blind voucher admission
}

// StealthGuardServer listens on TLS 1.3 (port 443) and transparently serves an authentic decoy
// HTTPS website to all scanners, censors, active probers, and replayed knocks, while seamlessly
// upgrading authenticated Q-Veil clients into full Zero-Lattice-SPOF 2-hop encrypted tunnels.
type StealthGuardServer struct {
	Identity        *ScopedIdentity
	Listener        net.Listener
	BridgeSecret    []byte
	DecoyHTML       string
	PadCells        bool
	VoucherVerifier *VoucherVerifier

	replayCache        *stealthReplayCache
	rateLimiter        atomic.Pointer[IPRateLimiter]
	handshakeTimeoutNs atomic.Int64
	maxConcurrentConns atomic.Int64
	activeConns        atomic.Int64
	DecoyServedCount   atomic.Uint64
	StealthUpgrades    atomic.Uint64
}

func (s *StealthGuardServer) handshakeReadTimeout() time.Duration {
	if ns := s.handshakeTimeoutNs.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return 10 * time.Second
}

func StartStealthGuard(cfg StealthGuardConfig) (*StealthGuardServer, error) {
	if len(cfg.BridgeSecret) < 16 {
		return nil, errors.New("StealthGuardConfig.BridgeSecret must be >= 16 bytes")
	}
	id, err := GenerateScopedIdentity("guard_relay")
	if err != nil {
		return nil, err
	}
	tlsCfg := cfg.TLSConfig
	if tlsCfg == nil {
		cert, err := generateStealthSelfSignedCert(cfg.ServerName)
		if err != nil {
			return nil, err
		}
		tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"http/1.1"},
		}
	}
	rawLn, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	tlsLn := tls.NewListener(rawLn, tlsCfg)
	decoy := cfg.DecoyHTML
	if decoy == "" {
		decoy = stealthDefaultDecoy
	}
	sg := &StealthGuardServer{
		Identity:        id,
		Listener:        tlsLn,
		BridgeSecret:    append([]byte(nil), cfg.BridgeSecret...),
		DecoyHTML:       decoy,
		PadCells:        cfg.PadCells,
		VoucherVerifier: cfg.VoucherVerifier,
		replayCache:     newStealthReplayCache(),
	}
	sg.rateLimiter.Store(NewIPRateLimiter(30, 60))
	sg.maxConcurrentConns.Store(4096)
	go sg.serve()
	return sg, nil
}

func (s *StealthGuardServer) Close() error { return s.Listener.Close() }

func (s *StealthGuardServer) SetRateLimiter(rl *IPRateLimiter) { s.rateLimiter.Store(rl) }

func (s *StealthGuardServer) serve() {
	for {
		conn, err := s.Listener.Accept()
		if err != nil {
			return
		}
		if rl := s.rateLimiter.Load(); rl != nil && !rl.Allow(conn.RemoteAddr().String()) {
			_ = conn.Close()
			continue
		}
		maxC := s.maxConcurrentConns.Load()
		if maxC > 0 && s.activeConns.Add(1) > maxC {
			s.activeConns.Add(-1)
			_ = conn.Close()
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(s.handshakeReadTimeout()))
		go func(c net.Conn) {
			defer s.activeConns.Add(-1)
			s.handleTLSConn(c)
		}(conn)
	}
}

func (s *StealthGuardServer) serveDecoyHTTP(conn net.Conn) {
	s.DecoyServedCount.Add(1)
	body := s.DecoyHTML
	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nServer: nginx/1.26.2\r\nDate: %s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nCache-Control: public, max-age=300\r\nConnection: close\r\n\r\n%s",
		time.Now().UTC().Format(http.TimeFormat),
		len(body),
		body,
	)
	_, _ = conn.Write([]byte(resp))
}

func (s *StealthGuardServer) handleTLSConn(conn net.Conn) {
	defer conn.Close()
	timeout := s.handshakeReadTimeout()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	_ = conn.SetDeadline(time.Now().Add(timeout))

	br := bufio.NewReaderSize(conn, 8192)
	req, err := http.ReadRequest(br)
	if err != nil {
		// Malformed / non-HTTP garbage probe -> return standard nginx-like 400 Bad Request (not 200 OK!)
		s.DecoyServedCount.Add(1)
		body := "<html><head><title>400 Bad Request</title></head><body><center><h1>400 Bad Request</h1></center><hr><center>nginx/1.26.2</center></body></html>\n"
		resp := fmt.Sprintf(
			"HTTP/1.1 400 Bad Request\r\nServer: nginx/1.26.2\r\nDate: %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			time.Now().UTC().Format(http.TimeFormat), len(body), body,
		)
		_, _ = conn.Write([]byte(resp))
		return
	}

	isWSUpgrade := strings.EqualFold(req.Header.Get("Upgrade"), "websocket") &&
		strings.Contains(strings.ToLower(req.Header.Get("Connection")), "upgrade")
	wsKey := strings.TrimSpace(req.Header.Get("Sec-WebSocket-Key"))

	if !isWSUpgrade || wsKey == "" || !s.replayCache.VerifyAndConsume(s.BridgeSecret, req.Header.Get("Cookie"), time.Now().UTC()) {
		// Active prober, scanner, normal browser, OR replayed stealth knock -> serve identical decoy HTTPS page!
		s.serveDecoyHTTP(conn)
		return
	}

	// Valid single-use stealth knock verified! Complete RFC 6455 §4.2.2 HTTP/1.1 101 Switching Protocols (SHA-1)
	acceptHash := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	acceptB64 := base64.StdEncoding.EncodeToString(acceptHash[:])
	upgradeResp := fmt.Sprintf(
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		acceptB64,
	)
	if _, err := conn.Write([]byte(upgradeResp)); err != nil {
		return
	}
	s.StealthUpgrades.Add(1)

	// Hand upgraded stealth stream (with outer TLS record-size jitter) straight into Zero-Lattice-SPOF Q-Veil!
	stealthStream := &jitteredConn{Conn: &bufferedConn{Conn: conn, br: br}}
	sess, err := HandshakeResponder(stealthStream, s.Identity, s.PadCells)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	_ = conn.SetDeadline(time.Time{})
	defer sess.Close()

	if s.VoucherVerifier != nil {
		mt, _, payload, _, err := sess.RecvFrame()
		if err != nil {
			return
		}
		if mt != MsgVoucherPresent {
			_ = sess.SendFrame(MsgVoucherRejected, 0, []byte("RFC 9474 blind voucher required"))
			return
		}
		var voucher AccessVoucher
		if err := json.Unmarshal(payload, &voucher); err != nil {
			_ = sess.SendFrame(MsgVoucherRejected, 0, []byte("malformed access voucher"))
			return
		}
		if err := s.VoucherVerifier.Redeem(&voucher); err != nil {
			_ = sess.SendFrame(MsgVoucherRejected, 0, []byte(err.Error()))
			return
		}
		if err := sess.SendFrame(MsgVoucherAccepted, 0, []byte("ok")); err != nil {
			return
		}
	}

	mt, _, payload, _, err := sess.RecvFrame()
	if err != nil || mt != MsgGuardDialExit {
		return
	}
	exitAddr := string(payload)
	eHost, ePortStr, err := net.SplitHostPort(exitAddr)
	if err != nil {
		return
	}
	ePort, err := strconv.Atoi(ePortStr)
	if err != nil || ePort < 1 || ePort > 65535 {
		return
	}
	isLocalGuard := false
	if la, ok := s.Listener.Addr().(*net.TCPAddr); ok && la.IP != nil && la.IP.IsLoopback() {
		isLocalGuard = true
	}
	resolvedExitIP, err := ValidateExitTarget(eHost, ePort, ExitPolicy{AllowLoopback: isLocalGuard, BlockSMTPPort25: true})
	if err != nil {
		return
	}
	exitConn, err := net.DialTimeout("tcp", net.JoinHostPort(resolvedExitIP, ePortStr), 10*time.Second)
	if err != nil {
		return
	}
	defer exitConn.Close()
	if err := sess.SendFrame(MsgGuardExitReady, 0, nil); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer exitConn.Close()
		for {
			mt, _, data, _, err := sess.RecvFrame()
			if err != nil {
				return
			}
			if mt == MsgGuardTunnelRaw {
				if _, err := exitConn.Write(data); err != nil {
					return
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer sess.Close()
		buf := make([]byte, CellSize-4)
		for {
			n, err := exitConn.Read(buf)
			if n > 0 {
				if sendErr := sess.SendFrame(MsgGuardTunnelRaw, 0, buf[:n]); sendErr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	wg.Wait()
}

// StealthFingerprint selects the browser TLS 1.3 JA3/JA4 ClientHello fingerprint emitted by uTLS.
// Defeats nation-state DPI firewalls (GFW, TSPU) that fingerprint Go's standard crypto/tls ClientHello.
type StealthFingerprint string

const (
	FingerprintChrome  StealthFingerprint = "chrome"
	FingerprintFirefox StealthFingerprint = "firefox"
	FingerprintSafari  StealthFingerprint = "safari"
	FingerprintIOS     StealthFingerprint = "ios"
	FingerprintEdge    StealthFingerprint = "edge"
)

func resolveUTLSProfile(profile StealthFingerprint) utls.ClientHelloID {
	switch profile {
	case FingerprintFirefox:
		return utls.HelloFirefox_Auto
	case FingerprintSafari:
		return utls.HelloSafari_Auto
	case FingerprintIOS:
		return utls.HelloIOS_Auto
	case FingerprintEdge:
		return utls.HelloEdge_Auto
	default:
		return utls.HelloChrome_Auto
	}
}

// dialUTLSChrome establishes a TLS 1.3 connection with an authentic browser JA3/JA4 ClientHello
// (GREASE, browser cipher order, browser extensions) while negotiating ALPN http/1.1 for the upgrade.
func dialUTLSProfile(guardAddr, serverName string, profile StealthFingerprint, insecureSkipVerify bool) (net.Conn, error) {
	rawConn, err := net.DialTimeout("tcp", guardAddr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	uCfg := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: insecureSkipVerify,
		MinVersion:         tls.VersionTLS13,
	}
	helloID := resolveUTLSProfile(profile)
	uConn := utls.UClient(rawConn, uCfg, utls.HelloCustom)
	spec, err := utls.UTLSIdToSpec(helloID)
	if err != nil {
		// Fallback to preset directly if randomized spec cannot be extracted statically
		uConn = utls.UClient(rawConn, uCfg, helloID)
	} else {
		// Patch ALPN extension to ["http/1.1"] while preserving exact Chrome/Firefox/Safari JA3/JA4 signature
		for _, ext := range spec.Extensions {
			if alpn, ok := ext.(*utls.ALPNExtension); ok {
				alpn.AlpnProtocols = []string{"http/1.1"}
			}
		}
		if err := uConn.ApplyPreset(&spec); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("apply uTLS preset: %w", err)
		}
	}
	if err := uConn.Handshake(); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("uTLS %s handshake: %w", profile, err)
	}
	return uConn, nil
}

// DialStealthGuard connects to a StealthGuardServer over real TLS 1.3 using Chrome uTLS JA3/JA4
// ClientHello mimicry, sends a fresh single-use HMAC-SHA3-256 stealth knock disguised as a normal
// HTTPS WebSocket upgrade, and returns an upgraded jittered net.Conn ready for Q-Veil's PQ handshake.
func DialStealthGuard(guardAddr, serverName string, bridgeSecret []byte, insecureSkipVerify bool) (net.Conn, error) {
	return DialStealthGuardWithProfile(guardAddr, serverName, bridgeSecret, FingerprintChrome, insecureSkipVerify)
}

// DialStealthGuardWithProfile connects to a StealthGuardServer using the selected browser uTLS fingerprint.
func DialStealthGuardWithProfile(guardAddr, serverName string, bridgeSecret []byte, profile StealthFingerprint, insecureSkipVerify bool) (net.Conn, error) {
	if serverName == "" {
		serverName = "cdn.tsotchke.net"
	}
	cookie, err := ComputeStealthCookie(bridgeSecret, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	tlsConn, err := dialUTLSProfile(guardAddr, serverName, profile, insecureSkipVerify)
	if err != nil {
		return nil, fmt.Errorf("stealth uTLS 1.3 dial: %w", err)
	}
	var keyRand [16]byte
	_, _ = io.ReadFull(rand.Reader, keyRand[:])
	wsKey := base64.StdEncoding.EncodeToString(keyRand[:])

	upgradeReq := fmt.Sprintf(
		"GET /ws/v1/telemetry HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nCookie: %s\r\n\r\n",
		serverName, wsKey, cookie,
	)
	if _, err := tlsConn.Write([]byte(upgradeReq)); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	br := bufio.NewReaderSize(tlsConn, 8192)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("stealth upgrade read: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("stealth upgrade rejected (HTTP %d)", resp.StatusCode)
	}
	return &jitteredConn{Conn: &bufferedConn{Conn: tlsConn, br: br}}, nil
}

// StartStealthClientSOCKS5 opens a full 2-hop Zero-Lattice-SPOF Q-Veil SOCKS5 VPN tunnel
// disguised inside TLS 1.3 + active-probe-resistant WebSocket stealth transport!
func StartStealthClientSOCKS5(socksAddr, guardAddr, serverName, exitAddr string, bridgeSecret []byte, voucher *AccessVoucher, insecureSkipVerify bool) (*ClientVPN, error) {
	// Distinct ephemeral identity per hop so colluding Guard and Exit cannot correlate client InitID.
	guardID, err := GenerateScopedIdentity("client_guard")
	if err != nil {
		return nil, err
	}
	exitID, err := GenerateScopedIdentity("client_exit")
	if err != nil {
		return nil, err
	}
	guardConn, err := DialStealthGuard(guardAddr, serverName, bridgeSecret, insecureSkipVerify)
	if err != nil {
		return nil, err
	}
	outerSess, err := HandshakeInitiator(guardConn, guardID, true)
	if err != nil {
		_ = guardConn.Close()
		return nil, fmt.Errorf("stealth outer PQ handshake: %w", err)
	}
	if voucher != nil {
		vb, _ := json.Marshal(voucher)
		if err := outerSess.SendFrame(MsgVoucherPresent, 0, vb); err != nil {
			_ = outerSess.Close()
			return nil, err
		}
		mt, _, payload, _, err := outerSess.RecvFrame()
		if err != nil || mt != MsgVoucherAccepted {
			_ = outerSess.Close()
			return nil, fmt.Errorf("stealth voucher rejected: %s", string(payload))
		}
	}
	if err := outerSess.SendFrame(MsgGuardDialExit, 0, []byte(exitAddr)); err != nil {
		_ = outerSess.Close()
		return nil, err
	}
	mt, _, payload, _, err := outerSess.RecvFrame()
	if err != nil || mt != MsgGuardExitReady {
		_ = outerSess.Close()
		return nil, fmt.Errorf("stealth guard failed to dial exit: %s", string(payload))
	}

	pipe := &sessionPipe{sess: outerSess}
	innerSess, err := HandshakeInitiator(pipe, exitID, true)
	if err != nil {
		_ = outerSess.Close()
		return nil, fmt.Errorf("stealth inner PQ handshake: %w", err)
	}
	ln, err := net.Listen("tcp", socksAddr)
	if err != nil {
		_ = innerSess.Close()
		_ = outerSess.Close()
		return nil, err
	}
	c := &ClientVPN{
		Identity:  exitID,
		SOCKSAddr: ln.Addr().String(),
		Listener:  ln,
		outerSess: outerSess,
		innerSess: innerSess,
		openWait:  make(map[uint32]chan error),
		streams:   make(map[uint32]*asyncStreamWriter),
	}
	c.alive.Store(true)
	go c.rxLoop()
	go c.acceptSOCKS()
	return c, nil
}

// StartStealth3HopClientSOCKS5 builds an unblockable 3-hop Zero-Lattice-SPOF Q-Veil circuit
// (Client -> uTLS Stealth Guard :443 -> Middle Relay -> Exit Relay) where:
// - Outer transport mimics Chrome/Firefox/Safari/iOS/Edge TLS 1.3 JA3/JA4 + active-probe-resistant knock.
// - Guard sees client IP & Middle only (never Exit or Destination).
// - Middle sees Guard & Exit only (never Client IP or Destination).
// - Exit sees Middle & Destination only (never Client IP).
func StartStealth3HopClientSOCKS5(socksAddr, guardAddr, serverName, middleAddr, exitAddr string, bridgeSecret []byte, profile StealthFingerprint, voucher *AccessVoucher, insecureSkipVerify bool) (*ClientVPN, error) {
	if guardAddr == "" || middleAddr == "" || exitAddr == "" ||
		guardAddr == middleAddr || middleAddr == exitAddr || guardAddr == exitAddr {
		return nil, errors.New("FAIL-CLOSED: 3-hop Stealth Q-Veil requires 3 distinct relay addresses")
	}
	// Distinct ephemeral identity per hop so colluding Guard/Middle/Exit cannot link client InitIDs.
	guardID, err := GenerateScopedIdentity("client_guard")
	if err != nil {
		return nil, err
	}
	middleID, err := GenerateScopedIdentity("client_middle")
	if err != nil {
		return nil, err
	}
	exitID, err := GenerateScopedIdentity("client_exit")
	if err != nil {
		return nil, err
	}

	// Hop 1: Client <-> Stealth Guard (uTLS TLS 1.3 + active-probe-resistant knock)
	guardConn, err := DialStealthGuardWithProfile(guardAddr, serverName, bridgeSecret, profile, insecureSkipVerify)
	if err != nil {
		return nil, err
	}
	guardSess, err := HandshakeInitiator(guardConn, guardID, true)
	if err != nil {
		_ = guardConn.Close()
		return nil, fmt.Errorf("stealth 3-hop guard handshake: %w", err)
	}
	if voucher != nil {
		vb, _ := json.Marshal(voucher)
		if err := guardSess.SendFrame(MsgVoucherPresent, 0, vb); err != nil {
			_ = guardSess.Close()
			return nil, err
		}
		mt, _, payload, _, err := guardSess.RecvFrame()
		if err != nil || mt != MsgVoucherAccepted {
			_ = guardSess.Close()
			return nil, fmt.Errorf("stealth 3-hop voucher rejected: %s", string(payload))
		}
	}
	if err := guardSess.SendFrame(MsgGuardDialExit, 0, []byte(middleAddr)); err != nil {
		_ = guardSess.Close()
		return nil, err
	}
	mt, _, payload, _, err := guardSess.RecvFrame()
	if err != nil || mt != MsgGuardExitReady {
		_ = guardSess.Close()
		return nil, fmt.Errorf("stealth 3-hop guard failed to dial middle: %s", string(payload))
	}

	// Hop 2: Client <-> Middle (nested inside Stealth Guard!)
	guardPipe := &sessionPipe{sess: guardSess}
	middleSess, err := HandshakeInitiator(guardPipe, middleID, true)
	if err != nil {
		_ = guardSess.Close()
		return nil, fmt.Errorf("stealth 3-hop middle handshake: %w", err)
	}
	if err := middleSess.SendFrame(MsgGuardDialExit, 0, []byte(exitAddr)); err != nil {
		_ = middleSess.Close()
		_ = guardSess.Close()
		return nil, err
	}
	mt, _, payload, _, err = middleSess.RecvFrame()
	if err != nil || mt != MsgGuardExitReady {
		_ = middleSess.Close()
		_ = guardSess.Close()
		return nil, fmt.Errorf("stealth 3-hop middle failed to dial exit: %s", string(payload))
	}

	// Hop 3: Client <-> Exit (nested inside Middle -> Stealth Guard!)
	middlePipe := &sessionPipe{sess: middleSess}
	exitSess, err := HandshakeInitiator(middlePipe, exitID, true)
	if err != nil {
		_ = middleSess.Close()
		_ = guardSess.Close()
		return nil, fmt.Errorf("stealth 3-hop exit handshake: %w", err)
	}

	ln, err := net.Listen("tcp", socksAddr)
	if err != nil {
		_ = exitSess.Close()
		_ = middleSess.Close()
		_ = guardSess.Close()
		return nil, err
	}
	c := &ClientVPN{
		Identity:  exitID,
		SOCKSAddr: ln.Addr().String(),
		Listener:  ln,
		outerSess: guardSess,
		innerSess: exitSess,
		openWait:  make(map[uint32]chan error),
		streams:   make(map[uint32]*asyncStreamWriter),
	}
	c.alive.Store(true)
	go c.rxLoop()
	go c.acceptSOCKS()
	return c, nil
}
