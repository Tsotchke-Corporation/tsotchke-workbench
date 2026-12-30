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
	// UFTv2QuicALPN is the QUIC ALPN protocol identifier for live QVEIL-UFT v2 datagram+stream transport.
	UFTv2QuicALPN = "qveil-uft-v2"

	// UFTQUICRolePublisher identifies a client that sends UFTv2 frames into the blind relay.
	UFTQUICRolePublisher = "publisher"
	// UFTQUICRoleSubscriber identifies a client that receives SVC-pruned UFTv2 frames from the blind relay.
	UFTQUICRoleSubscriber = "subscriber"

	// DefaultUFTQUICMaxDatagramSize bounds incoming QUIC datagrams to prevent memory-exhaustion floods.
	DefaultUFTQUICMaxDatagramSize = 4096
	// DefaultUFTQUICRateLimitPerSec bounds per-publisher frame ingress rate.
	DefaultUFTQUICRateLimitPerSec = 5000.0
	// DefaultUFTQUICRateBurst bounds per-publisher burst tolerance.
	DefaultUFTQUICRateBurst = 512
	// DefaultUFTQUICSubscriberBufSize is the per-subscriber relay queue depth.
	DefaultUFTQUICSubscriberBufSize = 256
	// DefaultUFTStreamIODeadline bounds per-stream frame read/write operations against slowloris stalls.
	DefaultUFTStreamIODeadline = 10 * time.Second
	// DefaultUFTSessionIdleTimeout bounds idle QUIC/WebTransport sessions for automatic eviction.
	DefaultUFTSessionIdleTimeout = 35 * time.Second

	uftControlMaxBytes = 4096
	uftControlTimeout  = 5 * time.Second
)

// UFTQUICControlRequest is the initial JSON control message sent by a client over its QUIC control stream.
type UFTQUICControlRequest struct {
	Role        string `json:"role"`
	RoomID      string `json:"roomId,omitempty"`
	MaxSpatial  uint8  `json:"maxSpatial"`
	MaxTemporal uint8  `json:"maxTemporal"`
}

// UFTQUICControlResponse is the server's acknowledgment on the QUIC control stream.
type UFTQUICControlResponse struct {
	OK       bool   `json:"ok"`
	ViewerID string `json:"viewerId,omitempty"`
	RoomID   string `json:"roomId,omitempty"`
	Error    string `json:"error,omitempty"`
}

// UFTQUICServerConfig tunes datagram/stream limits, DoS caps, rate-limiting, and
// optional WebTransport certificate rotation for UFTQUICServer and UFTWebTransportServer.
type UFTQUICServerConfig struct {
	MaxDatagramSize       int
	MaxDatagramBytes      int
	MaxFrameBytes         int
	MaxConcurrentSessions int
	MaxRooms              int
	MaxViewersPerRoom     int
	RateLimitPerSec       float64
	RateBurst             float64
	SubscriberBufSize     int
	StreamIODeadline      time.Duration
	SessionIdleTimeout    time.Duration

	// WebTransport auto-rotating certificate options (used by UFTWebTransportServer).
	CertManager          *WebTransportCertManager
	CertDNSNames         []string
	CertIPAddresses      []net.IP
	CertRotationInterval time.Duration
	CertLifetime         time.Duration
}

func (c UFTQUICServerConfig) withDefaults() UFTQUICServerConfig {
	if c.MaxDatagramSize <= 0 {
		c.MaxDatagramSize = DefaultUFTQUICMaxDatagramSize
	}
	if c.MaxDatagramBytes <= 0 {
		c.MaxDatagramBytes = DefaultUFTMaxDatagramBytes
	}
	if c.MaxFrameBytes <= 0 {
		c.MaxFrameBytes = DefaultMaxFrameBytes
	}
	if c.MaxConcurrentSessions <= 0 {
		c.MaxConcurrentSessions = DefaultMaxConcurrentSessions
	}
	if c.MaxRooms <= 0 {
		c.MaxRooms = DefaultMaxRooms
	}
	if c.MaxViewersPerRoom <= 0 {
		c.MaxViewersPerRoom = DefaultMaxViewersPerRoom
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
	if c.StreamIODeadline <= 0 {
		c.StreamIODeadline = DefaultUFTStreamIODeadline
	}
	if c.SessionIdleTimeout <= 0 {
		c.SessionIdleTimeout = DefaultUFTSessionIdleTimeout
	}
	return c
}

// UFTQUICServerStats exposes lock-free telemetry counters for observability and testing.
type UFTQUICServerStats struct {
	ReceivedDatagrams     uint64
	ForwardedDatagrams    uint64
	ReceivedStreamFrames  uint64
	ForwardedStreamFrames uint64
	PrunedDatagrams       uint64
	DroppedMalformed      uint64
	DroppedOversized      uint64
	DroppedRateLimited    uint64
	RejectedSessions      uint64
	SendErrors            uint64
	ActiveSessions        int64
}

// UFTQUICServer is a live RFC 9221 QUIC Datagram + length-prefixed Unidirectional Stream server
// for QVEIL-UFT v2 backed by a room-scoped BlindMeshRelay.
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
	return uftQUICTransportConfigWithIdle(DefaultUFTSessionIdleTimeout)
}

func uftQUICTransportConfigWithIdle(idleTimeout time.Duration) *quic.Config {
	qCfg := defaultQuicConfig()
	qCfg.EnableDatagrams = true
	qCfg.HandshakeIdleTimeout = 10 * time.Second
	if idleTimeout > 0 {
		qCfg.MaxIdleTimeout = idleTimeout
		keepAlive := idleTimeout / 3
		if keepAlive > 10*time.Second {
			keepAlive = 10 * time.Second
		}
		if keepAlive < 50*time.Millisecond {
			keepAlive = 50 * time.Millisecond
		}
		qCfg.KeepAlivePeriod = keepAlive
	}
	qCfg.MaxIncomingUniStreams = 256
	qCfg.MaxIncomingStreams = 128
	return qCfg
}

// ListenUFTQUICServer starts a live RFC 9221 QUIC Datagram + UniStream UFTv2 relay server on listenAddr.
func ListenUFTQUICServer(listenAddr string, cfg ...UFTQUICServerConfig) (*UFTQUICServer, error) {
	return ListenUFTQUICServerWithRelay(listenAddr, nil, cfg...)
}

// ListenUFTQUICServerWithRelay starts a live UFTQUICServer backed by an existing BlindMeshRelay
// (e.g. shared with UFTWebTransportServer).
func ListenUFTQUICServerWithRelay(listenAddr string, relay *BlindMeshRelay, cfg ...UFTQUICServerConfig) (*UFTQUICServer, error) {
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

	tlsCfg, err := uftQUICServerTLS()
	if err != nil {
		return nil, fmt.Errorf("uft-quic: tls init: %w", err)
	}
	ln, err := quic.ListenAddr(listenAddr, tlsCfg, uftQUICTransportConfigWithIdle(resolved.SessionIdleTimeout))
	if err != nil {
		return nil, fmt.Errorf("uft-quic: listen %s: %w", listenAddr, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &UFTQUICServer{
		BlindMeshRelay: relay,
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

// ActiveSessions returns the current number of active QUIC sessions tracked by this server.
func (s *UFTQUICServer) ActiveSessions() int {
	return int(s.activeSessions.Load())
}

// Stats returns a snapshot of server datagram and stream counters.
func (s *UFTQUICServer) Stats() UFTQUICServerStats {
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

func (s *UFTQUICServer) trackConn(conn *quic.Conn) (admitted bool, closing bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, true
	}
	if len(s.conns) >= s.cfg.MaxConcurrentSessions {
		s.rejectedSessions.Add(1)
		return false, false
	}
	s.conns[conn] = struct{}{}
	s.activeSessions.Store(int64(len(s.conns)))
	return true, false
}

func (s *UFTQUICServer) untrackConn(conn *quic.Conn) {
	s.mu.Lock()
	delete(s.conns, conn)
	s.activeSessions.Store(int64(len(s.conns)))
	s.mu.Unlock()
}

func (s *UFTQUICServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept(s.ctx)
		if err != nil {
			return
		}
		admitted, closing := s.trackConn(conn)
		if closing {
			_ = conn.CloseWithError(0, "server closing")
			return
		}
		if !admitted {
			_ = conn.CloseWithError(0x107, ErrSessionLimitExceeded.Error())
			continue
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

	roomID, err := NormalizeRoomID(req.RoomID)
	if err != nil {
		_ = writeUFTControlResponse(stream, UFTQUICControlResponse{OK: false, Error: err.Error()})
		_ = stream.Close()
		return
	}

	switch req.Role {
	case UFTQUICRolePublisher:
		if err := writeUFTControlResponse(stream, UFTQUICControlResponse{OK: true, RoomID: roomID}); err != nil {
			_ = stream.Close()
			return
		}
		_ = stream.Close()
		s.servePublisher(conn, roomID)

	case UFTQUICRoleSubscriber:
		viewerID := fmt.Sprintf("sub-%d", s.nextID.Add(1))
		// SubscribeRoom enforces MaxRooms and MaxViewersPerRoom strictly scoped to roomID.
		ch, err := s.BlindMeshRelay.SubscribeRoom(roomID, viewerID, req.MaxTemporal, req.MaxSpatial, s.cfg.SubscriberBufSize)
		if err != nil {
			_ = writeUFTControlResponse(stream, UFTQUICControlResponse{OK: false, Error: err.Error()})
			_ = stream.Close()
			return
		}
		defer s.BlindMeshRelay.UnsubscribeRoom(roomID, viewerID)

		if err := writeUFTControlResponse(stream, UFTQUICControlResponse{OK: true, ViewerID: viewerID, RoomID: roomID}); err != nil {
			_ = stream.Close()
			return
		}
		_ = stream.Close()
		s.serveSubscriber(conn, ch)

	case UFTWebTransportRoleDuplex:
		viewerID := fmt.Sprintf("dup-%d", s.nextID.Add(1))
		ch, err := s.BlindMeshRelay.SubscribeRoom(roomID, viewerID, req.MaxTemporal, req.MaxSpatial, s.cfg.SubscriberBufSize)
		if err != nil {
			_ = writeUFTControlResponse(stream, UFTQUICControlResponse{OK: false, Error: err.Error()})
			_ = stream.Close()
			return
		}
		defer s.BlindMeshRelay.UnsubscribeRoom(roomID, viewerID)

		if err := writeUFTControlResponse(stream, UFTQUICControlResponse{OK: true, ViewerID: viewerID, RoomID: roomID}); err != nil {
			_ = stream.Close()
			return
		}
		_ = stream.Close()

		var dupWG sync.WaitGroup
		dupWG.Add(1)
		go func() {
			defer dupWG.Done()
			s.serveSubscriber(conn, ch)
		}()
		s.servePublisher(conn, roomID)
		dupWG.Wait()

	default:
		_ = writeUFTControlResponse(stream, UFTQUICControlResponse{
			OK:    false,
			Error: fmt.Sprintf("unsupported role %q", req.Role),
		})
		_ = stream.Close()
	}
}

func (s *UFTQUICServer) servePublisher(conn *quic.Conn, roomID string) {
	limiter := newDatagramTokenBucket(s.cfg.RateLimitPerSec, s.cfg.RateBurst)
	sessCtx, sessCancel := context.WithCancel(conn.Context())
	stopServerCancel := context.AfterFunc(s.ctx, sessCancel)
	defer stopServerCancel()
	defer sessCancel()

	var pubWG sync.WaitGroup

	// Unidirectional stream ingest loop for large (> MaxDatagramBytes) keyframes and 16 KiB AI weight leaves.
	pubWG.Add(1)
	go func() {
		defer pubWG.Done()
		var streamWG sync.WaitGroup
		defer streamWG.Wait()
		for {
			uni, err := conn.AcceptUniStream(sessCtx)
			if err != nil {
				return
			}
			streamWG.Add(1)
			go func(u *quic.ReceiveStream) {
				defer streamWG.Done()
				s.handlePublisherUniStream(sessCtx, roomID, u, limiter)
			}(uni)
		}
	}()

	// Datagram ingest loop for low-latency small frames.
	for {
		raw, err := conn.ReceiveDatagram(sessCtx)
		if err != nil {
			break
		}
		s.ingestQUICDatagram(roomID, raw, limiter)
	}

	sessCancel()
	pubWG.Wait()
}

func (s *UFTQUICServer) handlePublisherUniStream(ctx context.Context, roomID string, uni *quic.ReceiveStream, limiter *datagramTokenBucket) {
	uni.ReleaseStreamCredit()
	for {
		if ctx.Err() != nil {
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
				uni.CancelRead(0x107)
				return
			}
			if ctx.Err() == nil {
				s.malform.Add(1)
			}
			uni.CancelRead(0x105)
			return
		}
		s.ingestQUICStreamFrame(roomID, raw, limiter)
	}
}

func (s *UFTQUICServer) ingestQUICDatagram(roomID string, raw []byte, limiter *datagramTokenBucket) {
	s.received.Add(1)

	if len(raw) > s.cfg.MaxDatagramSize || len(raw) > s.cfg.MaxFrameBytes {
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

func (s *UFTQUICServer) ingestQUICStreamFrame(roomID string, raw []byte, limiter *datagramTokenBucket) {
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

func (s *UFTQUICServer) sendQUICUniStreamFrame(ctx context.Context, conn *quic.Conn, frame []byte) error {
	openCtx, cancel := context.WithTimeout(ctx, s.cfg.StreamIODeadline)
	uni, err := conn.OpenUniStreamSync(openCtx)
	cancel()
	if err != nil {
		return err
	}
	_ = uni.SetWriteDeadline(time.Now().Add(s.cfg.StreamIODeadline))
	if err := writeUFTLengthPrefixedFrame(uni, frame, s.cfg.MaxFrameBytes); err != nil {
		uni.CancelWrite(0x105)
		return err
	}
	if err := uni.Close(); err != nil {
		return err
	}
	return nil
}

func (s *UFTQUICServer) serveSubscriber(conn *quic.Conn, ch <-chan []byte) {
	connCtx, cancel := context.WithCancel(conn.Context())
	stopServerCancel := context.AfterFunc(s.ctx, cancel)
	defer stopServerCancel()
	defer cancel()

	for {
		select {
		case <-connCtx.Done():
			return
		case frame, ok := <-ch:
			if !ok {
				return
			}
			if len(frame) <= s.cfg.MaxDatagramBytes {
				err := conn.SendDatagram(frame)
				if err == nil {
					s.fwd.Add(1)
					continue
				}
				var tooLarge *quic.DatagramTooLargeError
				if !errors.As(err, &tooLarge) {
					if connCtx.Err() != nil {
						return
					}
					s.sendErr.Add(1)
					continue
				}
				// Path MTU below MaxDatagramBytes: transparently fall through to unidirectional stream.
			}
			if err := s.sendQUICUniStreamFrame(connCtx, conn, frame); err != nil {
				if connCtx.Err() != nil {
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

// UFTQUICClientConfig configures optional datagram/stream thresholds for UFTQUICClient.
type UFTQUICClientConfig struct {
	MaxDatagramBytes int
	MaxFrameBytes    int
	StreamIODeadline time.Duration
}

func (c UFTQUICClientConfig) withDefaults() UFTQUICClientConfig {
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

// UFTQUICClient connects to a UFTQUICServer over real UDP/QUIC with both RFC 9221 datagrams
// and length-prefixed unidirectional streams enabled.
type UFTQUICClient struct {
	conn     *quic.Conn
	role     string
	roomID   string
	viewerID string
	cfg      UFTQUICClientConfig

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	recvCh chan []byte

	mu     sync.Mutex
	closed bool
}

// DialUFTQUICClient dials a UFTQUICServer over UDP/QUIC, registers its publisher, subscriber, or duplex
// role (and optional RoomID) on the control stream, and returns a ready client for datagram + stream UFTv2 I/O.
func DialUFTQUICClient(ctx context.Context, addr string, req UFTQUICControlRequest, cfg ...UFTQUICClientConfig) (*UFTQUICClient, error) {
	switch req.Role {
	case UFTQUICRolePublisher, UFTQUICRoleSubscriber, UFTWebTransportRoleDuplex:
	default:
		return nil, fmt.Errorf("uft-quic: invalid client role %q", req.Role)
	}
	normRoom, err := NormalizeRoomID(req.RoomID)
	if err != nil {
		return nil, fmt.Errorf("uft-quic: %w", err)
	}
	req.RoomID = normRoom

	var resolvedCfg UFTQUICClientConfig
	if len(cfg) > 0 {
		resolvedCfg = cfg[0]
	}
	resolvedCfg = resolvedCfg.withDefaults()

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

	clientCtx, clientCancel := context.WithCancel(context.Background())
	c := &UFTQUICClient{
		conn:     conn,
		role:     req.Role,
		roomID:   normRoom,
		viewerID: resp.ViewerID,
		cfg:      resolvedCfg,
		ctx:      clientCtx,
		cancel:   clientCancel,
	}
	if resp.RoomID != "" {
		c.roomID = resp.RoomID
	}

	if req.Role == UFTQUICRoleSubscriber || req.Role == UFTWebTransportRoleDuplex {
		c.recvCh = make(chan []byte, DefaultUFTQUICSubscriberBufSize)
		c.startReceivePumps()
	}

	return c, nil
}

func (c *UFTQUICClient) startReceivePumps() {
	var pumpWG sync.WaitGroup
	pumpWG.Add(2)

	// Pump 1: RFC 9221 unreliable QUIC datagrams.
	go func() {
		defer pumpWG.Done()
		for {
			raw, err := c.conn.ReceiveDatagram(c.ctx)
			if err != nil {
				return
			}
			select {
			case c.recvCh <- raw:
			case <-c.ctx.Done():
				return
			}
		}
	}()

	// Pump 2: length-prefixed QUIC unidirectional streams for > MaxDatagramBytes keyframes & AI weights.
	go func() {
		defer pumpWG.Done()
		var streamWG sync.WaitGroup
		defer streamWG.Wait()
		for {
			uni, err := c.conn.AcceptUniStream(c.ctx)
			if err != nil {
				return
			}
			streamWG.Add(1)
			go func(u *quic.ReceiveStream) {
				defer streamWG.Done()
				u.ReleaseStreamCredit()
				for {
					if c.ctx.Err() != nil {
						u.CancelRead(0)
						return
					}
					_ = u.SetReadDeadline(time.Now().Add(c.cfg.StreamIODeadline))
					raw, err := readUFTLengthPrefixedFrame(u, c.cfg.MaxFrameBytes)
					if err != nil {
						if !errors.Is(err, io.EOF) {
							u.CancelRead(0x105)
						}
						return
					}
					select {
					case c.recvCh <- raw:
					case <-c.ctx.Done():
						u.CancelRead(0)
						return
					}
				}
			}(uni)
		}
	}()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		pumpWG.Wait()
		close(c.recvCh)
	}()
}

// ViewerID returns the server-assigned viewer ID for subscriber/duplex clients.
func (c *UFTQUICClient) ViewerID() string {
	return c.viewerID
}

// RoomID returns the room ID this client is bound to.
func (c *UFTQUICClient) RoomID() string {
	return c.roomID
}

// SendUFTFrame transmits one raw QVEIL-UFT v2 frame: small frames (<= MaxDatagramBytes) are sent
// as RFC 9221 QUIC datagrams (falling back to a unidirectional stream if the path MTU rejects it),
// while large frames (> MaxDatagramBytes, e.g. 16 KiB AI weight leaves or 64 KiB keyframes) are
// automatically sent over a length-prefixed unidirectional stream.
func (c *UFTQUICClient) SendUFTFrame(raw []byte) error {
	c.mu.Lock()
	closed := c.closed
	conn := c.conn
	c.mu.Unlock()
	if closed || conn == nil {
		return errors.New("uft-quic: client closed")
	}
	if len(raw) <= c.cfg.MaxDatagramBytes {
		err := conn.SendDatagram(raw)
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

// SendUFTDatagram transmits one raw QVEIL-UFT v2 frame strictly as an unreliable RFC 9221 QUIC datagram.
func (c *UFTQUICClient) SendUFTDatagram(raw []byte) error {
	c.mu.Lock()
	closed := c.closed
	conn := c.conn
	c.mu.Unlock()
	if closed || conn == nil {
		return errors.New("uft-quic: client closed")
	}
	return conn.SendDatagram(raw)
}

// SendUFTStreamFrame transmits one raw QVEIL-UFT v2 frame reliably over a length-prefixed QUIC unidirectional stream.
func (c *UFTQUICClient) SendUFTStreamFrame(ctx context.Context, raw []byte) error {
	c.mu.Lock()
	closed := c.closed
	conn := c.conn
	c.mu.Unlock()
	if closed || conn == nil {
		return errors.New("uft-quic: client closed")
	}
	if ctx == nil {
		ctx = c.ctx
	}
	openCtx, cancel := context.WithTimeout(ctx, c.cfg.StreamIODeadline)
	uni, err := conn.OpenUniStreamSync(openCtx)
	cancel()
	if err != nil {
		return err
	}
	_ = uni.SetWriteDeadline(time.Now().Add(c.cfg.StreamIODeadline))
	if err := writeUFTLengthPrefixedFrame(uni, raw, c.cfg.MaxFrameBytes); err != nil {
		uni.CancelWrite(0x105)
		return err
	}
	return uni.Close()
}

// SendUFTFrameReliable is an alias for SendUFTStreamFrame for reliable delivery regardless of frame size.
func (c *UFTQUICClient) SendUFTFrameReliable(ctx context.Context, raw []byte) error {
	return c.SendUFTStreamFrame(ctx, raw)
}

// ReceiveUFTFrame blocks until the next UFT v2 frame arrives (via either QUIC datagram or unidirectional stream)
// or ctx expires.
func (c *UFTQUICClient) ReceiveUFTFrame(ctx context.Context) ([]byte, error) {
	if c.recvCh == nil {
		return nil, errors.New("uft-quic: client is not subscribed")
	}
	select {
	case frame, ok := <-c.recvCh:
		if !ok {
			if err := context.Cause(c.conn.Context()); err != nil {
				return nil, err
			}
			return nil, errors.New("uft-quic: client closed")
		}
		return frame, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Close tears down the underlying QUIC connection and waits for all client goroutines to exit cleanly.
func (c *UFTQUICClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	conn := c.conn
	c.mu.Unlock()

	if c.cancel != nil {
		c.cancel()
	}
	var err error
	if conn != nil {
		err = conn.CloseWithError(0, "client closing")
	}
	c.wg.Wait()
	return err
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

// datagramTokenBucket implements a thread-safe per-session token bucket rate limiter.
type datagramTokenBucket struct {
	mu     sync.Mutex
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
	b.mu.Lock()
	defer b.mu.Unlock()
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
