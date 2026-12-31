package qveil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// QuicALPN uses standard HTTP/3 ALPN ("h3") so passive observers cannot fingerprint Q-Veil QUIC Initials.
const QuicALPN = "h3"

// generateEphemeralQuicTLS creates an in-memory self-signed TLS 1.3 cert for QUIC transport obfuscation.
// Cryptographic peer identity is NEVER trusted from this cert; mutual authentication is strictly
// enforced inside the QIP-01 ML-KEM-1024 + ML-DSA-87 + Ed25519 + X25519 handshake running over the stream.
func generateEphemeralQuicTLS() (*tls.Config, error) {
	if certFile, keyFile := os.Getenv("QVEIL_TLS_CERT"), os.Getenv("QVEIL_TLS_KEY"); certFile != "" && keyFile != "" {
		if cert, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
			return &tls.Config{
				Certificates: []tls.Certificate{cert},
				NextProtos:   []string{QuicALPN},
				MinVersion:   tls.VersionTLS13,
			}, nil
		}
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	cn := os.Getenv("QVEIL_QUIC_SNI")
	if cn == "" {
		cn = "vpn.tsotchke.net"
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{QuicALPN},
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// quicStreamConn wraps a QUIC bidirectional stream + parent connection as an io.ReadWriteCloser.
type quicStreamConn struct {
	stream *quic.Stream
	conn   *quic.Conn
}

func (q *quicStreamConn) Read(p []byte) (int, error)  { return q.stream.Read(p) }
func (q *quicStreamConn) Write(p []byte) (int, error) { return q.stream.Write(p) }
func (q *quicStreamConn) Close() error {
	// Cancel both directions & expire deadlines FIRST so any goroutine blocked inside
	// quic.SendStream.Write or Read unblocks immediately and releases Session.txMu!
	q.stream.CancelWrite(0)
	q.stream.CancelRead(0)
	_ = q.stream.SetDeadline(time.Unix(1, 0))
	_ = q.stream.Close()
	return q.conn.CloseWithError(0x100, "")
}

// QuicListener accepts incoming QUIC/UDP connections and performs the QIP-01 post-quantum handshake over each stream.
type QuicListener struct {
	Addr     string
	Identity *ScopedIdentity
	pc       *net.UDPConn
	ln       *quic.Listener
	padCells bool
}

// defaultQuicConfig returns high-BDP QUIC transport parameters tuned for multi-hop
// 4K/HLS video & bulk streaming (8-32 MiB stream, 16-64 MiB conn windows)
// with fast dead-peer detection (35s idle, 10s keepalive).
func defaultQuicConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:                 35 * time.Second,
		KeepAlivePeriod:                10 * time.Second,
		EnableDatagrams:                true, // RFC 9221 unreliable datagrams for zero-HoL L3 VPN!
		InitialStreamReceiveWindow:     8 * 1024 * 1024,
		MaxStreamReceiveWindow:         32 * 1024 * 1024,
		InitialConnectionReceiveWindow: 16 * 1024 * 1024,
		MaxConnectionReceiveWindow:     64 * 1024 * 1024,
	}
}

// ListenQuic starts a QUIC/UDP listener (HTTP/3-like ALPN) for firewall traversal and zero TCP-over-TCP meltdown.
func ListenQuic(listenUDPAddr string, id *ScopedIdentity, padCells bool) (*QuicListener, error) {
	tlsCfg, err := generateEphemeralQuicTLS()
	if err != nil {
		return nil, err
	}
	udpAddr, err := net.ResolveUDPAddr("udp", listenUDPAddr)
	if err != nil {
		return nil, fmt.Errorf("quic resolve %s: %w", listenUDPAddr, err)
	}
	pc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("quic listen udp %s: %w", listenUDPAddr, err)
	}
	_ = pc.SetReadBuffer(8 << 20)
	_ = pc.SetWriteBuffer(8 << 20)
	qCfg := defaultQuicConfig()
	ln, err := quic.Listen(pc, tlsCfg, qCfg)
	if err != nil {
		_ = pc.Close()
		return nil, fmt.Errorf("quic listen %s: %w", listenUDPAddr, err)
	}
	return &QuicListener{
		Addr:     ln.Addr().String(),
		Identity: id,
		pc:       pc,
		ln:       ln,
		padCells: padCells,
	}, nil
}

// AcceptSession accepts one QUIC connection + primary stream and completes the QIP-01 responder handshake.
func (q *QuicListener) AcceptSession(ctx context.Context) (*Session, error) {
	conn, err := q.ln.Accept(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		_ = conn.CloseWithError(0x100, "")
		return nil, err
	}
	rwc := &quicStreamConn{stream: stream, conn: conn}
	sess, err := HandshakeResponder(rwc, q.Identity, q.padCells)
	if err != nil {
		_ = rwc.Close()
		return nil, err
	}
	return sess, nil
}

func (q *QuicListener) Close() error {
	lnErr := q.ln.Close()
	var pcErr error
	if q.pc != nil {
		pcErr = q.pc.Close()
	}
	if lnErr != nil {
		return lnErr
	}
	return pcErr
}

func quicClientSNI(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil && host != "" && net.ParseIP(host) == nil {
		return host
	}
	if envSNI := os.Getenv("QVEIL_QUIC_SNI"); envSNI != "" {
		return envSNI
	}
	return "vpn.tsotchke.net"
}

// DialQuicSession dials a Q-Veil relay over QUIC/UDP and completes the QIP-01 initiator handshake.
func DialQuicSession(ctx context.Context, addr string, localID *ScopedIdentity, padCells bool) (*Session, error) {
	tlsCfg := &tls.Config{
		ServerName:         quicClientSNI(addr),
		InsecureSkipVerify: true, // Outer TLS is transport obfuscation only; inner QIP-01 ML-DSA-87+Ed25519 authenticates peer
		NextProtos:         []string{QuicALPN},
		MinVersion:         tls.VersionTLS13,
	}
	qCfg := defaultQuicConfig()
	conn, err := quic.DialAddr(ctx, addr, tlsCfg, qCfg)
	if err != nil {
		return nil, fmt.Errorf("quic dial %s: %w", addr, err)
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(0x100, "")
		return nil, err
	}
	rwc := &quicStreamConn{stream: stream, conn: conn}
	sess, err := HandshakeInitiator(rwc, localID, padCells)
	if err != nil {
		_ = rwc.Close()
		return nil, err
	}
	return sess, nil
}

// QuicMobileSession wraps a QIP-01 Session over an explicit quic.Transport + UDP socket
// so mobile clients (Android/iOS Wi-Fi <-> 5G handoffs) can probe & switch to a fresh
// local UDP path via MigrateLocalSocket without dropping in-flight streams!
type QuicMobileSession struct {
	mu         sync.Mutex
	Session    *Session
	conn       *quic.Conn
	transports []*quic.Transport
	udpConns   []net.PacketConn
	closed     bool
}

// DialQuicMobileSession opens a migration-capable QUIC/UDP session with KeepAlivePeriod enabled.
func DialQuicMobileSession(ctx context.Context, addr string, localID *ScopedIdentity, padCells bool) (*QuicMobileSession, error) {
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		// Fall back to wildcard UDP bind for non-loopback targets
		udpConn, err = net.ListenPacket("udp", ":0")
		if err != nil {
			return nil, fmt.Errorf("quic mobile udp bind: %w", err)
		}
	}
	// If remote target is non-loopback, rebind on :0 so OS routing reaches the remote IP.
	if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			_ = udpConn.Close()
			udpConn, err = net.ListenPacket("udp", ":0")
			if err != nil {
				return nil, fmt.Errorf("quic mobile udp bind :0: %w", err)
			}
		}
	}
	if uc, ok := udpConn.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(8 * 1024 * 1024)
		_ = uc.SetWriteBuffer(8 * 1024 * 1024)
	}
	tr := &quic.Transport{Conn: udpConn}
	tlsCfg := &tls.Config{
		ServerName:         quicClientSNI(addr),
		InsecureSkipVerify: true,
		NextProtos:         []string{QuicALPN},
		MinVersion:         tls.VersionTLS13,
	}
	qCfg := defaultQuicConfig()
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		_ = tr.Close()
		_ = udpConn.Close()
		return nil, fmt.Errorf("resolve quic remote %s: %w", addr, err)
	}
	conn, err := tr.Dial(ctx, raddr, tlsCfg, qCfg)
	if err != nil {
		_ = tr.Close()
		_ = udpConn.Close()
		return nil, fmt.Errorf("quic mobile dial %s: %w", addr, err)
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(0x100, "")
		_ = tr.Close()
		_ = udpConn.Close()
		return nil, err
	}
	rwc := &quicStreamConn{stream: stream, conn: conn}
	sess, err := HandshakeInitiator(rwc, localID, padCells)
	if err != nil {
		_ = rwc.Close()
		_ = tr.Close()
		_ = udpConn.Close()
		return nil, err
	}
	return &QuicMobileSession{
		Session:    sess,
		conn:       conn,
		transports: []*quic.Transport{tr},
		udpConns:   []net.PacketConn{udpConn},
	}, nil
}

// LocalAddr returns the active local UDP address of the QUIC connection.
func (m *QuicMobileSession) LocalAddr() net.Addr {
	return m.conn.LocalAddr()
}

// MigrateLocalSocket binds a fresh local UDP socket (`localBind`, e.g. "127.0.0.1:0" or ":0"),
// probes the new path using RFC 9000 QUIC Connection Migration (`conn.AddPath` -> `Probe` -> `Switch`),
// and seamlessly migrates all active streams onto the new socket with zero dropped frames.
func (m *QuicMobileSession) MigrateLocalSocket(ctx context.Context, localBind string) (net.Addr, error) {
	if localBind == "" {
		localBind = ":0"
		if raddr := m.conn.RemoteAddr(); raddr != nil {
			if host, _, err := net.SplitHostPort(raddr.String()); err == nil {
				if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
					localBind = "127.0.0.1:0"
				}
			}
		}
	}
	newUDP, err := net.ListenPacket("udp", localBind)
	if err != nil {
		return nil, fmt.Errorf("quic migrate bind %s: %w", localBind, err)
	}
	newTr := &quic.Transport{Conn: newUDP}
	path, err := m.conn.AddPath(newTr)
	if err != nil {
		_ = newTr.Close()
		_ = newUDP.Close()
		return nil, fmt.Errorf("quic add path: %w", err)
	}
	if err := path.Probe(ctx); err != nil {
		_ = path.Close()
		_ = newTr.Close()
		_ = newUDP.Close()
		return nil, fmt.Errorf("quic path probe: %w", err)
	}
	if err := path.Switch(); err != nil {
		_ = path.Close()
		_ = newTr.Close()
		_ = newUDP.Close()
		return nil, fmt.Errorf("quic path switch: %w", err)
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = path.Close()
		_ = newTr.Close()
		_ = newUDP.Close()
		return nil, fmt.Errorf("quic mobile session closed during migration")
	}
	// Cap retained previous transports to prevent FD exhaustion across many Wi-Fi <-> 5G handoffs.
	for len(m.transports) >= 2 {
		oldTr := m.transports[0]
		oldUDP := m.udpConns[0]
		m.transports = m.transports[1:]
		m.udpConns = m.udpConns[1:]
		_ = oldTr.Close()
		_ = oldUDP.Close()
	}
	m.transports = append(m.transports, newTr)
	m.udpConns = append(m.udpConns, newUDP)
	m.mu.Unlock()
	return newUDP.LocalAddr(), nil
}

// SendDatagram sends one RFC 9221 QUIC DATAGRAM over the currently active mobile UDP connection.
func (m *QuicMobileSession) SendDatagram(p []byte) error {
	m.mu.Lock()
	c := m.conn
	m.mu.Unlock()
	if c == nil {
		return errors.New("quic mobile session closed")
	}
	return c.SendDatagram(p)
}

// ReceiveDatagram blocks until an RFC 9221 QUIC DATAGRAM arrives on the active mobile connection.
func (m *QuicMobileSession) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	m.mu.Lock()
	c := m.conn
	m.mu.Unlock()
	if c == nil {
		return nil, errors.New("quic mobile session closed")
	}
	return c.ReceiveDatagram(ctx)
}

func (m *QuicMobileSession) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	trs := m.transports
	udps := m.udpConns
	m.transports = nil
	m.udpConns = nil
	m.mu.Unlock()

	var firstErr error
	if m.Session != nil {
		if err := m.Session.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, tr := range trs {
		_ = tr.Close()
	}
	for _, c := range udps {
		_ = c.Close()
	}
	return firstErr
}

var _ io.ReadWriteCloser = (*quicStreamConn)(nil)
var _ net.Addr = (*net.UDPAddr)(nil)
