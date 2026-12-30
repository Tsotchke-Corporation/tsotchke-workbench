package qveil

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	// UFTv2QuicALPN is the QUIC ALPN protocol identifier for live QVEIL-UFT v2 datagram transport.
	UFTv2QuicALPN = "qveil-uft-v2"

	// UFTQUICRolePublisher identifies a client that sends UFTv2 datagrams into the blind relay.
	UFTQUICRolePublisher = "publisher"
	// UFTQUICRoleSubscriber identifies a client that receives SVC-pruned UFTv2 datagrams from the blind relay.
	UFTQUICRoleSubscriber = "subscriber"

	// DefaultUFTQUICMaxDatagramSize bounds incoming QUIC datagrams to prevent memory-exhaustion floods.
	DefaultUFTQUICMaxDatagramSize = 4096
	// DefaultUFTQUICRateLimitPerSec bounds per-publisher datagram ingress rate.
	DefaultUFTQUICRateLimitPerSec = 5000.0
	// DefaultUFTQUICRateBurst bounds per-publisher burst tolerance.
	DefaultUFTQUICRateBurst = 512
	// DefaultUFTQUICSubscriberBufSize is the per-subscriber relay queue depth.
	DefaultUFTQUICSubscriberBufSize = 256

	uftControlMaxBytes = 4096
	uftControlTimeout  = 5 * time.Second
)

// UFTQUICControlRequest is the initial JSON control message sent by a client over its QUIC control stream.
type UFTQUICControlRequest struct {
	Role        string `json:"role"`
	MaxSpatial  uint8  `json:"maxSpatial"`
	MaxTemporal uint8  `json:"maxTemporal"`
}

// UFTQUICControlResponse is the server's acknowledgment on the QUIC control stream.
type UFTQUICControlResponse struct {
	OK       bool   `json:"ok"`
	ViewerID string `json:"viewerId,omitempty"`
	Error    string `json:"error,omitempty"`
}

// UFTQUICServerConfig tunes datagram limits and rate-limiting for UFTQUICServer.
type UFTQUICServerConfig struct {
	MaxDatagramSize   int
	RateLimitPerSec   float64
	RateBurst         float64
	SubscriberBufSize int
}

func (c UFTQUICServerConfig) withDefaults() UFTQUICServerConfig {
	if c.MaxDatagramSize <= 0 {
		c.MaxDatagramSize = DefaultUFTQUICMaxDatagramSize
	}
	if c.RateLimitPerSec <= 0 {
		c.RateLimitPerSec = DefaultUFTQUICRateLimitPerSec
	}
	if c.RateBurst <= 0 {
		c.RateBurst = DefaultUFTQUICRateBurst
	}
	if c.SubscriberBufSize <= 0 {
		c.SubscriberBufSize = DefaultUFTQUICSubscriberBufSize
	}
	return c
}

// UFTQUICServerStats exposes lock-free telemetry counters for observability and testing.
type UFTQUICServerStats struct {
	ReceivedDatagrams  uint64
	ForwardedDatagrams uint64
	PrunedDatagrams    uint64
	DroppedMalformed   uint64
	DroppedOversized   uint64
	DroppedRateLimited uint64
	SendErrors         uint64
}

// UFTQUICServer is a live RFC 9221 QUIC Datagram server for QVEIL-UFT v2 backed by BlindMeshRelay.
// It holds ZERO decryption keys and performs blind SVC layer pruning solely from the 25-byte UFTv2 header.
type UFTQUICServer struct {
	*BlindMeshRelay

	cfg    UFTQUICServerConfig
	ln     *quic.Listener
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	conns  map[*quic.Conn]struct{}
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

func uftQUICServerTLS() (*tls.Config, error) {
	tlsCfg, err := generateEphemeralQuicTLS()
	if err != nil {
		return nil, err
	}
	cloned := tlsCfg.Clone()
	cloned.NextProtos = []string{UFTv2QuicALPN}
	cloned.MinVersion = tls.VersionTLS13
	return cloned, nil
}

func uftQUICTransportConfig() *quic.Config {
	qCfg := defaultQuicConfig()
	qCfg.EnableDatagrams = true
	return qCfg
}

// ListenUFTQUICServer starts a live RFC 9221 QUIC Datagram UFTv2 relay server on listenAddr.
func ListenUFTQUICServer(listenAddr string, cfg ...UFTQUICServerConfig) (*UFTQUICServer, error) {
	var resolved UFTQUICServerConfig
	if len(cfg) > 0 {
		resolved = cfg[0]
	}
	resolved = resolved.withDefaults()

	tlsCfg, err := uftQUICServerTLS()
	if err != nil {
		return nil, fmt.Errorf("uft-quic: tls init: %w", err)
	}
	ln, err := quic.ListenAddr(listenAddr, tlsCfg, uftQUICTransportConfig())
	if err != nil {
		return nil, fmt.Errorf("uft-quic: listen %s: %w", listenAddr, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &UFTQUICServer{
		BlindMeshRelay: NewBlindMeshRelay(),
		cfg:            resolved,
		ln:             ln,
		ctx:            ctx,
		cancel:         cancel,
		conns:          make(map[*quic.Conn]struct{}),
	}

	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// Addr returns the bound UDP listen address (useful when listening on 127.0.0.1:0).
func (s *UFTQUICServer) Addr() net.Addr {
	return s.ln.Addr()
}

// Stats returns a snapshot of server datagram counters.
func (s *UFTQUICServer) Stats() UFTQUICServerStats {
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

func (s *UFTQUICServer) trackConn(conn *quic.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[conn] = struct{}{}
	return true
}

func (s *UFTQUICServer) untrackConn(conn *quic.Conn) {
	s.mu.Lock()
	delete(s.conns, conn)
	s.mu.Unlock()
}

func (s *UFTQUICServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept(s.ctx)
		if err != nil {
			return
		}
		if !s.trackConn(conn) {
			_ = conn.CloseWithError(0, "server closing")
			return
		}
		s.wg.Add(1)
		go s.handleConn(conn)
	}
}

func (s *UFTQUICServer) handleConn(conn *quic.Conn) {
	defer s.wg.Done()
	defer s.untrackConn(conn)
	defer func() {
		_ = conn.CloseWithError(0, "session ended")
	}()

	hsCtx, hsCancel := context.WithTimeout(s.ctx, uftControlTimeout)
	stream, err := conn.AcceptStream(hsCtx)
	hsCancel()
	if err != nil {
		return
	}

	_ = stream.SetDeadline(time.Now().Add(uftControlTimeout))
	req, err := readUFTControlRequest(stream)
	if err != nil {
		_ = writeUFTControlResponse(stream, UFTQUICControlResponse{OK: false, Error: err.Error()})
		_ = stream.Close()
		return
	}

	switch req.Role {
	case UFTQUICRolePublisher:
		if err := writeUFTControlResponse(stream, UFTQUICControlResponse{OK: true}); err != nil {
			_ = stream.Close()
			return
		}
		_ = stream.Close()
		s.servePublisher(conn)

	case UFTQUICRoleSubscriber:
		viewerID := fmt.Sprintf("sub-%d", s.nextID.Add(1))
		// Note: BlindMeshRelay.Subscribe takes (viewerID, maxTemporalLayer, maxSpatialLayer, bufSize).
		ch, err := s.BlindMeshRelay.Subscribe(viewerID, req.MaxTemporal, req.MaxSpatial, s.cfg.SubscriberBufSize)
		if err != nil {
			_ = writeUFTControlResponse(stream, UFTQUICControlResponse{OK: false, Error: err.Error()})
			_ = stream.Close()
			return
		}
		defer s.BlindMeshRelay.Unsubscribe(viewerID)

		if err := writeUFTControlResponse(stream, UFTQUICControlResponse{OK: true, ViewerID: viewerID}); err != nil {
			_ = stream.Close()
			return
		}
		_ = stream.Close()
		s.serveSubscriber(conn, ch)

	default:
		_ = writeUFTControlResponse(stream, UFTQUICControlResponse{
			OK:    false,
			Error: fmt.Sprintf("unsupported role %q", req.Role),
		})
		_ = stream.Close()
	}
}

func (s *UFTQUICServer) servePublisher(conn *quic.Conn) {
	limiter := newDatagramTokenBucket(s.cfg.RateLimitPerSec, s.cfg.RateBurst)
	for {
		raw, err := conn.ReceiveDatagram(s.ctx)
		if err != nil {
			return
		}
		s.received.Add(1)

		if len(raw) > s.cfg.MaxDatagramSize {
			s.oversize.Add(1)
			continue
		}
		if !limiter.allow() {
			s.ratelim.Add(1)
			continue
		}

		// Validate the 25-byte UFTv2 routing header before blind fan-out.
		if _, _, err := UnmarshalUFTv2Frame(raw); err != nil {
			s.malform.Add(1)
			continue
		}

		_, pruned, err := s.BlindMeshRelay.FanOut(raw)
		if err != nil {
			s.malform.Add(1)
			continue
		}
		if pruned > 0 {
			s.pruned.Add(uint64(pruned))
		}
	}
}

func (s *UFTQUICServer) serveSubscriber(conn *quic.Conn, ch <-chan []byte) {
	connCtx := conn.Context()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-connCtx.Done():
			return
		case frame, ok := <-ch:
			if !ok {
				return
			}
			if err := conn.SendDatagram(frame); err != nil {
				if connCtx.Err() != nil || s.ctx.Err() != nil {
					return
				}
				s.sendErr.Add(1)
				continue
			}
			s.fwd.Add(1)
		}
	}
}

// Close tears down the listener and all active QUIC sessions and waits for all goroutines to exit.
func (s *UFTQUICServer) Close() error {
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
	lnErr := s.ln.Close()
	for _, c := range active {
		_ = c.CloseWithError(0, "server closing")
	}
	s.wg.Wait()
	return lnErr
}

// UFTQUICClient connects to a UFTQUICServer over real UDP/QUIC with RFC 9221 datagrams enabled.
type UFTQUICClient struct {
	conn     *quic.Conn
	role     string
	viewerID string

	mu     sync.Mutex
	closed bool
}

// DialUFTQUICClient dials a UFTQUICServer over UDP/QUIC, registers its publisher or subscriber role
// on the control stream, and returns a ready client for RFC 9221 UFTv2 datagram I/O.
func DialUFTQUICClient(ctx context.Context, addr string, req UFTQUICControlRequest) (*UFTQUICClient, error) {
	if req.Role != UFTQUICRolePublisher && req.Role != UFTQUICRoleSubscriber {
		return nil, fmt.Errorf("uft-quic: invalid client role %q", req.Role)
	}
	tlsCfg := &tls.Config{
		ServerName:         quicClientSNI(addr),
		InsecureSkipVerify: true, // Outer TLS is transport obfuscation; E2E confidentiality is PQ-MLS SFrame.
		NextProtos:         []string{UFTv2QuicALPN},
		MinVersion:         tls.VersionTLS13,
	}
	conn, err := quic.DialAddr(ctx, addr, tlsCfg, uftQUICTransportConfig())
	if err != nil {
		return nil, fmt.Errorf("uft-quic: dial %s: %w", addr, err)
	}

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(0x100, "control stream open failed")
		return nil, fmt.Errorf("uft-quic: open control stream: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	} else {
		_ = stream.SetDeadline(time.Now().Add(uftControlTimeout))
	}

	if err := writeUFTControlRequest(stream, req); err != nil {
		_ = stream.Close()
		_ = conn.CloseWithError(0x100, "control write failed")
		return nil, fmt.Errorf("uft-quic: send control request: %w", err)
	}
	resp, err := readUFTControlResponse(stream)
	_ = stream.Close()
	if err != nil {
		_ = conn.CloseWithError(0x100, "control ack failed")
		return nil, fmt.Errorf("uft-quic: read control response: %w", err)
	}
	if !resp.OK {
		_ = conn.CloseWithError(0x100, "control rejected")
		return nil, fmt.Errorf("uft-quic: server rejected control request: %s", resp.Error)
	}

	return &UFTQUICClient{
		conn:     conn,
		role:     req.Role,
		viewerID: resp.ViewerID,
	}, nil
}

// ViewerID returns the server-assigned viewer ID for subscriber clients.
func (c *UFTQUICClient) ViewerID() string {
	return c.viewerID
}

// SendUFTFrame transmits one raw QVEIL-UFT v2 frame as an RFC 9221 QUIC datagram.
func (c *UFTQUICClient) SendUFTFrame(raw []byte) error {
	c.mu.Lock()
	closed := c.closed
	conn := c.conn
	c.mu.Unlock()
	if closed || conn == nil {
		return errors.New("uft-quic: client closed")
	}
	return conn.SendDatagram(raw)
}

// ReceiveUFTFrame blocks until the next RFC 9221 QUIC datagram arrives or ctx expires.
func (c *UFTQUICClient) ReceiveUFTFrame(ctx context.Context) ([]byte, error) {
	c.mu.Lock()
	closed := c.closed
	conn := c.conn
	c.mu.Unlock()
	if closed || conn == nil {
		return nil, errors.New("uft-quic: client closed")
	}
	return conn.ReceiveDatagram(ctx)
}

// Close tears down the underlying QUIC connection.
func (c *UFTQUICClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.CloseWithError(0, "client closing")
}

func writeUFTControlRequest(w io.Writer, req UFTQUICControlRequest) error {
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

func readUFTControlRequest(r io.Reader) (UFTQUICControlRequest, error) {
	br := bufio.NewReader(io.LimitReader(r, uftControlMaxBytes))
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return UFTQUICControlRequest{}, err
	}
	if len(line) == 0 {
		return UFTQUICControlRequest{}, errors.New("empty control request")
	}
	var req UFTQUICControlRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return UFTQUICControlRequest{}, fmt.Errorf("invalid control json: %w", err)
	}
	return req, nil
}

func writeUFTControlResponse(w io.Writer, resp UFTQUICControlResponse) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

func readUFTControlResponse(r io.Reader) (UFTQUICControlResponse, error) {
	br := bufio.NewReader(io.LimitReader(r, uftControlMaxBytes))
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return UFTQUICControlResponse{}, err
	}
	if len(line) == 0 {
		return UFTQUICControlResponse{}, errors.New("empty control response")
	}
	var resp UFTQUICControlResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return UFTQUICControlResponse{}, fmt.Errorf("invalid control response json: %w", err)
	}
	return resp, nil
}

// datagramTokenBucket implements a simple per-connection token bucket rate limiter.
type datagramTokenBucket struct {
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newDatagramTokenBucket(ratePerSec, burst float64) *datagramTokenBucket {
	return &datagramTokenBucket{
		rate:   ratePerSec,
		burst:  burst,
		tokens: burst,
		last:   time.Now(),
	}
}

func (b *datagramTokenBucket) allow() bool {
	now := time.Now()
	elapsed := now.Sub(b.last).Seconds()
	b.last = now
	if elapsed > 0 {
		b.tokens += elapsed * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}
