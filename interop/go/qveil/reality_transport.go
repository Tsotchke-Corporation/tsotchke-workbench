package qveil

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

// ============================================================================
// Q-VEIL v1.4.0 REALITY-STYLE UPSTREAM TLS PROXY (ZERO ACTIVE-PROBE FINGERPRINT)
//
// Defeats nation-state active probers (GFW, TSPU, Censys, Shodan):
//   - Authenticated Q-Veil clients embed a 32-byte masked HMAC-SHA3-256 token inside
//     TLS 1.3 ClientHello.legacy_session_id (bound to ClientHello.Random + 30s epoch).
//     Because the payload is XOR-masked with SHA3-256(secret || clientRandom), it is
//     cryptographically indistinguishable from 32 uniform random bytes.
//   - ANY unauthenticated probe, replayed ClientHello, or non-TLS probe is transparently
//     TCP-spliced to a real high-reputation upstream TLS 1.3 server (e.g. cloudflare.com:443),
//     so active probers receive the genuine CA-signed certificate, JA4S, and HTTP response!
// ============================================================================

const realityWindowSecs = 30

// MakeRealitySessionID creates a 32-byte TLS 1.3 legacy_session_id that is indistinguishable from
// CSPRNG output while cryptographically authenticating the client to the REALITY Guard.
// Layout before masking: [tsBucket(4) | nonce(12)] XOR mask(16) || HMAC-SHA3-256(16).
func MakeRealitySessionID(bridgeSecret, clientRandom []byte, now time.Time) ([]byte, error) {
	if len(bridgeSecret) < 16 {
		return nil, errors.New("REALITY bridge secret must be >= 16 bytes")
	}
	if len(clientRandom) != 32 {
		return nil, errors.New("TLS ClientHello.Random must be 32 bytes")
	}
	var plain [16]byte
	bucket := uint32(now.UTC().Unix() / realityWindowSecs)
	binary.BigEndian.PutUint32(plain[:4], bucket)
	if _, err := io.ReadFull(rand.Reader, plain[4:]); err != nil {
		return nil, err
	}

	// Derive 16-byte stream mask from bridgeSecret + clientRandom
	mh := sha3.New256()
	mh.Write([]byte("qveil-reality-mask-v1"))
	mh.Write(bridgeSecret)
	mh.Write(clientRandom)
	mask := mh.Sum(nil)

	// Authenticate (clientRandom || tsBucket || nonce)
	mac := hmac.New(func() hash.Hash { return sha3.New256() }, bridgeSecret)
	mac.Write([]byte("qveil-reality-auth-v1"))
	mac.Write(clientRandom)
	mac.Write(plain[:])
	tag := mac.Sum(nil)[:16]

	out := make([]byte, 32)
	for i := 0; i < 16; i++ {
		out[i] = plain[i] ^ mask[i]
	}
	copy(out[16:], tag)
	return out, nil
}

// VerifyRealitySessionID verifies a 32-byte TLS 1.3 legacy_session_id within ±1 time bucket (±30s).
func VerifyRealitySessionID(bridgeSecret, clientRandom, sessionID []byte, now time.Time) bool {
	if len(bridgeSecret) < 16 || len(clientRandom) != 32 || len(sessionID) != 32 {
		return false
	}
	mh := sha3.New256()
	mh.Write([]byte("qveil-reality-mask-v1"))
	mh.Write(bridgeSecret)
	mh.Write(clientRandom)
	mask := mh.Sum(nil)

	var plain [16]byte
	for i := 0; i < 16; i++ {
		plain[i] = sessionID[i] ^ mask[i]
	}

	mac := hmac.New(func() hash.Hash { return sha3.New256() }, bridgeSecret)
	mac.Write([]byte("qveil-reality-auth-v1"))
	mac.Write(clientRandom)
	mac.Write(plain[:])
	expectedTag := mac.Sum(nil)[:16]
	if subtle.ConstantTimeCompare(sessionID[16:], expectedTag) != 1 {
		return false
	}

	tsBucket := int64(binary.BigEndian.Uint32(plain[:4]))
	curBucket := now.UTC().Unix() / realityWindowSecs
	diff := curBucket - tsBucket
	return diff >= -1 && diff <= 1
}

// readClientHelloRecord reads one raw TLS record (up to 16 KiB) from conn.
func readClientHelloRecord(conn net.Conn) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	// TLS Handshake record type = 0x16, major version = 0x03
	if hdr[0] != 0x16 || hdr[1] != 0x03 {
		return hdr[:], errors.New("not a TLS handshake record")
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 42 || recLen > 16384 {
		return hdr[:], errors.New("invalid TLS record length")
	}
	raw := make([]byte, 5+recLen)
	copy(raw[:5], hdr[:])
	if _, err := io.ReadFull(conn, raw[5:]); err != nil {
		return raw[:5], err
	}
	return raw, nil
}

// parseClientHelloRandomAndSessionID extracts the 32-byte Random and legacy_session_id from a raw TLS record.
func parseClientHelloRandomAndSessionID(raw []byte) (clientRandom, sessionID []byte, ok bool) {
	// Record header: 5 bytes; Handshake header: type(1)=0x01 + len(3); ClientVersion(2)
	// Random: bytes [11:43], SessionIDLen: byte [43]
	if len(raw) < 44 || raw[0] != 0x16 || raw[5] != 0x01 {
		return nil, nil, false
	}
	clientRandom = raw[11:43]
	sidLen := int(raw[43])
	if sidLen != 32 || len(raw) < 44+sidLen {
		return nil, nil, false
	}
	sessionID = raw[44 : 44+sidLen]
	return clientRandom, sessionID, true
}

// prependConn replays an already-read prefix before reading from the underlying net.Conn.
type prependConn struct {
	net.Conn
	prefix []byte
	off    int
}

func (p *prependConn) Read(b []byte) (int, error) {
	if p.off < len(p.prefix) {
		n := copy(b, p.prefix[p.off:])
		p.off += n
		return n, nil
	}
	return p.Conn.Read(b)
}

// RealityGuardConfig configures a Q-Veil v1.4.0 REALITY Stealth Guard Relay.
type RealityGuardConfig struct {
	ListenAddr            string
	BridgeSecret          []byte
	ServerName            string
	UpstreamAddr          string // Real TLS 1.3 origin to transparently proxy unauthenticated probes to (e.g. "cloudflare.com:443")
	TLSConfig             *tls.Config
	Identity              *ScopedIdentity // Optional persistent guard identity (shares pinned IDHex with QUIC/TCP)
	PadCells              bool
	VoucherVerifier       *VoucherVerifier
	AllowLoopbackUpstream bool // For local unit testing only; MUST be false in production
}

// RealityGuardServer is a RAM-only Q-Veil Guard with REALITY-style transparent upstream TLS proxying.
type RealityGuardServer struct {
	Identity        *ScopedIdentity
	Listener        net.Listener
	BridgeSecret    []byte
	UpstreamAddr    string
	AllowLoopback   bool
	TLSConfig       *tls.Config
	PadCells        bool
	VoucherVerifier *VoucherVerifier
	RateLimiter     *IPRateLimiter

	StealthUpgrades atomic.Uint64
	UpstreamProxied atomic.Uint64

	seenMu     sync.Mutex
	seenTokens map[string]time.Time
}

// StartRealityGuard launches a REALITY-style Q-Veil Guard on :443.
func StartRealityGuard(cfg RealityGuardConfig) (*RealityGuardServer, error) {
	if len(cfg.BridgeSecret) < 16 {
		return nil, errors.New("REALITY Guard requires BridgeSecret >= 16 bytes")
	}
	if cfg.UpstreamAddr == "" {
		return nil, errors.New("REALITY Guard requires UpstreamAddr (e.g. cloudflare.com:443)")
	}
	uHost, uPortStr, err := net.SplitHostPort(cfg.UpstreamAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid UpstreamAddr %q: %w", cfg.UpstreamAddr, err)
	}
	uPort, err := strconv.Atoi(uPortStr)
	if err != nil || uPort < 1 || uPort > 65535 {
		return nil, fmt.Errorf("invalid UpstreamAddr port %q", uPortStr)
	}
	if _, err := ValidateExitTarget(uHost, uPort, ExitPolicy{AllowLoopback: cfg.AllowLoopbackUpstream, BlockSMTPPort25: true}); err != nil {
		return nil, fmt.Errorf("UpstreamAddr blocked by anti-SSRF policy: %w", err)
	}

	id := cfg.Identity
	if id == nil {
		id, err = GenerateScopedIdentity("guard_reality")
		if err != nil {
			return nil, err
		}
	}
	tlsCfg := cfg.TLSConfig
	if tlsCfg == nil {
		sni := cfg.ServerName
		if sni == "" {
			sni = uHost
		}
		cert, err := generateStealthSelfSignedCert(sni)
		if err != nil {
			return nil, err
		}
		tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h2", "http/1.1"},
		}
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	srv := &RealityGuardServer{
		Identity:        id,
		Listener:        ln,
		BridgeSecret:    append([]byte(nil), cfg.BridgeSecret...),
		UpstreamAddr:    cfg.UpstreamAddr,
		AllowLoopback:   cfg.AllowLoopbackUpstream,
		TLSConfig:       tlsCfg,
		PadCells:        cfg.PadCells,
		VoucherVerifier: cfg.VoucherVerifier,
		RateLimiter:     NewIPRateLimiter(30, 60),
		seenTokens:      make(map[string]time.Time),
	}
	go srv.serve()
	return srv, nil
}

func (s *RealityGuardServer) Close() error {
	return s.Listener.Close()
}

func (s *RealityGuardServer) claimReplayToken(sessionID []byte) bool {
	h := sha3.Sum256(sessionID)
	key := hex.EncodeToString(h[:])
	now := time.Now().UTC()
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	if len(s.seenTokens) > 4096 {
		for k, exp := range s.seenTokens {
			if now.After(exp) {
				delete(s.seenTokens, k)
			}
		}
	}
	if exp, exists := s.seenTokens[key]; exists && now.Before(exp) {
		return false
	}
	s.seenTokens[key] = now.Add(120 * time.Second)
	return true
}

func (s *RealityGuardServer) serve() {
	for {
		conn, err := s.Listener.Accept()
		if err != nil {
			return
		}
		if !s.RateLimiter.Allow(conn.RemoteAddr().String()) {
			_ = conn.Close()
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *RealityGuardServer) proxyToUpstream(clientConn net.Conn, initialBytes []byte) {
	defer clientConn.Close()
	s.UpstreamProxied.Add(1)
	_ = clientConn.SetDeadline(time.Time{})

	uHost, uPortStr, err := net.SplitHostPort(s.UpstreamAddr)
	if err != nil {
		return
	}
	uPort, _ := strconv.Atoi(uPortStr)
	resolvedIP, err := ValidateExitTarget(uHost, uPort, ExitPolicy{AllowLoopback: s.AllowLoopback, BlockSMTPPort25: true})
	if err != nil {
		return
	}
	upConn, err := net.DialTimeout("tcp", net.JoinHostPort(resolvedIP, uPortStr), 8*time.Second)
	if err != nil {
		return
	}
	defer upConn.Close()

	if len(initialBytes) > 0 {
		if _, err := upConn.Write(initialBytes); err != nil {
			return
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, clientConn)
		if tc, ok := upConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (s *RealityGuardServer) handleConn(rawConn net.Conn) {
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	rawRecord, err := readClientHelloRecord(rawConn)
	if err != nil {
		// Non-TLS or malformed probe: transparently forward to real upstream server
		s.proxyToUpstream(rawConn, rawRecord)
		return
	}
	clientRandom, sessionID, ok := parseClientHelloRandomAndSessionID(rawRecord)
	if !ok || !VerifyRealitySessionID(s.BridgeSecret, clientRandom, sessionID, time.Now()) || !s.claimReplayToken(sessionID) {
		// Active prober or replayed ClientHello: transparently splice to genuine upstream TLS 1.3 origin!
		s.proxyToUpstream(rawConn, rawRecord)
		return
	}

	// Authenticated REALITY Q-Veil client! Complete TLS 1.3 handshake locally and enter QIP-01 tunnel.
	pConn := &prependConn{Conn: rawConn, prefix: rawRecord}
	tlsConn := tls.Server(pConn, s.TLSConfig)
	defer tlsConn.Close()
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	s.StealthUpgrades.Add(1)

	stealthStream := &jitteredConn{Conn: tlsConn}
	sess, err := HandshakeResponder(stealthStream, s.Identity, s.PadCells)
	if err != nil {
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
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

// DialRealityStealth connects to a REALITY Guard using a genuine uTLS Chrome/Firefox/Safari TLS 1.3
// ClientHello carrying the masked 32-byte REALITY authentication token in legacy_session_id.
func DialRealityStealth(guardAddr, sni, exitAddr string, bridgeSecret []byte, fp StealthFingerprint, voucher *AccessVoucher, insecureSkipVerify bool) (outerSess, innerSess *Session, err error) {
	if len(bridgeSecret) < 16 {
		return nil, nil, errors.New("REALITY bridge secret must be >= 16 bytes")
	}
	rawConn, err := net.DialTimeout("tcp", guardAddr, 10*time.Second)
	if err != nil {
		return nil, nil, fmt.Errorf("dial REALITY guard: %w", err)
	}
	uCfg := &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: insecureSkipVerify,
		MinVersion:         tls.VersionTLS13,
	}
	uConn := utls.UClient(rawConn, uCfg, resolveUTLSProfile(fp))
	if err := uConn.BuildHandshakeState(); err != nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("uTLS build handshake state: %w", err)
	}
	tok, err := MakeRealitySessionID(bridgeSecret, uConn.HandshakeState.Hello.Random, time.Now())
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}
	uConn.HandshakeState.Hello.SessionId = tok
	if err := uConn.MarshalClientHello(); err != nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("uTLS marshal ClientHello: %w", err)
	}
	if err := uConn.Handshake(); err != nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("uTLS REALITY handshake: %w", err)
	}

	// Distinct ephemeral identity per hop so colluding Guard and Exit cannot correlate client InitID.
	guardID, err := GenerateScopedIdentity("client_guard")
	if err != nil {
		_ = uConn.Close()
		return nil, nil, err
	}
	exitID, err := GenerateScopedIdentity("client_exit")
	if err != nil {
		_ = uConn.Close()
		return nil, nil, err
	}
	outerSess, err = HandshakeInitiator(&jitteredConn{Conn: uConn}, guardID, true)
	if err != nil {
		_ = uConn.Close()
		return nil, nil, fmt.Errorf("QIP-01 outer handshake over REALITY: %w", err)
	}

	if voucher != nil {
		rawV, _ := json.Marshal(voucher)
		if err := outerSess.SendFrame(MsgVoucherPresent, 0, rawV); err != nil {
			_ = outerSess.Close()
			return nil, nil, err
		}
		mt, _, payload, _, err := outerSess.RecvFrame()
		if err != nil || mt != MsgVoucherAccepted {
			_ = outerSess.Close()
			return nil, nil, fmt.Errorf("REALITY guard rejected voucher: %s", string(payload))
		}
	}

	if err := outerSess.SendFrame(MsgGuardDialExit, 0, []byte(exitAddr)); err != nil {
		_ = outerSess.Close()
		return nil, nil, err
	}
	mt, _, _, _, err := outerSess.RecvFrame()
	if err != nil || mt != MsgGuardExitReady {
		_ = outerSess.Close()
		return nil, nil, errors.New("REALITY guard failed to dial exit")
	}

	innerSess, err = HandshakeInitiator(&sessionPipe{sess: outerSess}, exitID, true)
	if err != nil {
		_ = outerSess.Close()
		return nil, nil, fmt.Errorf("QIP-01 inner handshake over REALITY: %w", err)
	}
	return outerSess, innerSess, nil
}

// StartClientSOCKS5Reality opens a full 2-hop ClientVPN over Chrome uTLS 1.3 REALITY
// with strict Guard & Exit IDHex pinning (used as automatic UDP-blocked fallback in AutoConnect).
func StartClientSOCKS5Reality(socksListen, guardAddr, sni, exitAddr string, bridgeSecret []byte, opts ClientCircuitOptions) (*ClientVPN, error) {
	if sni == "" {
		sni = "vpn.tsotchke.net"
	}
	outerSess, innerSess, err := DialRealityStealth(guardAddr, sni, exitAddr, bridgeSecret, FingerprintChrome, opts.Voucher, true)
	if err != nil {
		return nil, err
	}
	if opts.PinnedGuardIDHex != "" && outerSess.RemoteID.IDHex != opts.PinnedGuardIDHex {
		_ = innerSess.Close()
		_ = outerSess.Close()
		return nil, fmt.Errorf("FAIL-CLOSED MITM DETECTED: REALITY guard IDHex %s != pinned %s", outerSess.RemoteID.IDHex, opts.PinnedGuardIDHex)
	}
	if opts.PinnedExitIDHex != "" && innerSess.RemoteID.IDHex != opts.PinnedExitIDHex {
		_ = innerSess.Close()
		_ = outerSess.Close()
		return nil, fmt.Errorf("FAIL-CLOSED MITM DETECTED: REALITY exit IDHex %s != pinned %s", innerSess.RemoteID.IDHex, opts.PinnedExitIDHex)
	}
	ln, err := net.Listen("tcp", socksListen)
	if err != nil {
		_ = innerSess.Close()
		_ = outerSess.Close()
		return nil, err
	}
	id, err := GenerateScopedIdentity("client_exit")
	if err != nil {
		_ = ln.Close()
		_ = innerSess.Close()
		_ = outerSess.Close()
		return nil, err
	}
	c := &ClientVPN{
		Identity:  id,
		SOCKSAddr: ln.Addr().String(),
		Listener:  ln,
		innerSess: innerSess,
		outerSess: outerSess,
		openWait:  make(map[uint32]chan error),
		streams:   make(map[uint32]*asyncStreamWriter),
	}
	c.alive.Store(true)
	go c.rxLoop()
	go c.acceptSOCKS()
	return c, nil
}
