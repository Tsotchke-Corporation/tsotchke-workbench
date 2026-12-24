package qveil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"time"

	"github.com/quic-go/quic-go"
)

// QuicALPN uses standard HTTP/3 ALPN ("h3") so passive observers cannot fingerprint Q-Veil QUIC Initials.
const QuicALPN = "h3"

// generateEphemeralQuicTLS creates an in-memory self-signed TLS 1.3 cert for QUIC transport obfuscation.
// Cryptographic peer identity is NEVER trusted from this cert; mutual authentication is strictly
// enforced inside the QIP-01 ML-KEM-1024 + ML-DSA-87 + Ed25519 + X25519 handshake running over the stream.
func generateEphemeralQuicTLS() (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "edge-node.internal"},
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
	_ = q.stream.Close()
	return q.conn.CloseWithError(0, "qveil-close")
}

// QuicListener accepts incoming QUIC/UDP connections and performs the QIP-01 post-quantum handshake over each stream.
type QuicListener struct {
	Addr     string
	Identity *ScopedIdentity
	ln       *quic.Listener
	padCells bool
}

// ListenQuic starts a QUIC/UDP listener (HTTP/3-like ALPN) for firewall traversal and zero TCP-over-TCP meltdown.
func ListenQuic(listenUDPAddr string, id *ScopedIdentity, padCells bool) (*QuicListener, error) {
	tlsCfg, err := generateEphemeralQuicTLS()
	if err != nil {
		return nil, err
	}
	qCfg := &quic.Config{
		MaxIdleTimeout: 60 * time.Second,
	}
	ln, err := quic.ListenAddr(listenUDPAddr, tlsCfg, qCfg)
	if err != nil {
		return nil, fmt.Errorf("quic listen %s: %w", listenUDPAddr, err)
	}
	return &QuicListener{
		Addr:     ln.Addr().String(),
		Identity: id,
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
		_ = conn.CloseWithError(1, "accept-stream-failed")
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
	return q.ln.Close()
}

// DialQuicSession dials a Q-Veil relay over QUIC/UDP and completes the QIP-01 initiator handshake.
func DialQuicSession(ctx context.Context, addr string, localID *ScopedIdentity, padCells bool) (*Session, error) {
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true, // Outer TLS is transport obfuscation only; inner QIP-01 ML-DSA-87+Ed25519 authenticates peer
		NextProtos:         []string{QuicALPN},
		MinVersion:         tls.VersionTLS13,
	}
	qCfg := &quic.Config{
		MaxIdleTimeout: 60 * time.Second,
	}
	conn, err := quic.DialAddr(ctx, addr, tlsCfg, qCfg)
	if err != nil {
		return nil, fmt.Errorf("quic dial %s: %w", addr, err)
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(1, "open-stream-failed")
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

var _ io.ReadWriteCloser = (*quicStreamConn)(nil)
var _ net.Addr = (*net.UDPAddr)(nil)
