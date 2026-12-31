package qveil

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Phase 2B: Wire-Speed 2-Hop Raw-UDP L3 Fast-Path
//
// Eliminates BOTH TCP-over-TCP and quic-go's 32-datagram burst queue cap by carrying
// E2E Post-Quantum ChaCha20-Poly1305 L3 datagrams directly over 8 MiB-buffered raw UDP
// sockets while strictly preserving 2-hop anonymity:
//   - Guard sees ONLY [4B clientRouteID | opaque E2E PQ ciphertext] (zero decryption!)
//   - Exit sees ONLY Guard's UDP source IP + decrypted L3 packet (zero client IP!)
//   - Automatic WireGuard-style Wi-Fi <-> 5G roaming: Guard updates clientUDPAddr on
//     any valid packet for clientRouteID.
//
// Wire format: [4-byte big-endian routeID | SealDatagram(ipPkt)] (or 4-byte [routeID]
// alone as a 0-payload NAT keepalive / roaming register packet).

const (
	udpFastPathBufSize        = 8 * 1024 * 1024 // 8 MiB kernel socket buffers
	udpFastPathScratchSize    = 2048            // Pooled wire/read scratch buffer size
	udpRoamingMACLen          = 8               // 64-bit truncated HMAC-SHA256 Guard-Client roaming MAC
	udpSetupFlagMAC      byte = 0x01            // Client advertises Guard-Client roaming MAC support
	MsgL3UDPSetup        byte = 0x22            // Client -> Guard (outerSess): [2B exitUDPPort | 4B exitRouteID | optional 1B flags]
	MsgL3UDPReady        byte = 0x23            // Exit -> Client (innerSess) / Guard -> Client (outerSess): [2B udpPort | 4B routeID | optional 32B roamingKey]
	defaultGuardMaxUDPRoutes  = 65536           // Hard cap on concurrent GuardUDPFastPath routes (anti-OOM)
	defaultGuardIdleRouteTTL  = 15 * time.Minute
	defaultGuardSweepInterval = 1 * time.Minute
)

type udpWireBuf struct {
	b [udpFastPathScratchSize]byte
}

type udpMACScratch struct {
	inner [sha256.BlockSize + udpFastPathScratchSize]byte
	outer [sha256.BlockSize + sha256.Size]byte
}

var (
	udpWireBufPool = sync.Pool{
		New: func() any { return new(udpWireBuf) },
	}
	udpMACScratchPool = sync.Pool{
		New: func() any { return new(udpMACScratch) },
	}
)

func addrPortEqual(a, b netip.AddrPort) bool {
	return a.Port() == b.Port() && a.Addr().Unmap() == b.Addr().Unmap()
}

func normalizeAddrPort(ap netip.AddrPort) netip.AddrPort {
	if ap.IsValid() && ap.Addr().Is4In6() {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return ap
}

func exitAddrMatches(src, pinned netip.AddrPort) bool {
	if src.Port() != pinned.Port() {
		return false
	}
	sa, pa := src.Addr().Unmap(), pinned.Addr().Unmap()
	return sa == pa || (sa.IsLoopback() && pa.IsLoopback())
}

func encodeL3UDPInfo(port uint16, routeID uint32) []byte {
	b := make([]byte, 6)
	binary.BigEndian.PutUint16(b[0:2], port)
	binary.BigEndian.PutUint32(b[2:6], routeID)
	return b
}

func encodeL3UDPInfoWithKey(port uint16, routeID uint32, roamingKey []byte) []byte {
	if len(roamingKey) != 32 {
		return encodeL3UDPInfo(port, routeID)
	}
	b := make([]byte, 38)
	binary.BigEndian.PutUint16(b[0:2], port)
	binary.BigEndian.PutUint32(b[2:6], routeID)
	copy(b[6:38], roamingKey)
	return b
}

func decodeL3UDPInfo(b []byte) (uint16, uint32, bool) {
	if len(b) < 6 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(b[0:2]), binary.BigEndian.Uint32(b[2:6]), true
}

func decodeL3UDPInfoWithKey(b []byte) (uint16, uint32, []byte, bool) {
	port, rid, ok := decodeL3UDPInfo(b)
	if !ok {
		return 0, 0, nil, false
	}
	if len(b) >= 38 {
		key := append([]byte(nil), b[6:38]...)
		return port, rid, key, true
	}
	return port, rid, nil, true
}

func computeUDPRoamingMAC(key, payload []byte) [udpRoamingMACLen]byte {
	// Zero-alloc RFC 2104 HMAC-SHA256 fast path for standard 32-byte roaming keys.
	if len(key) == 32 && len(payload) <= udpFastPathScratchSize {
		ms := udpMACScratchPool.Get().(*udpMACScratch)
		for i := 0; i < 32; i++ {
			ms.inner[i] = key[i] ^ 0x36
			ms.outer[i] = key[i] ^ 0x5c
		}
		for i := 32; i < sha256.BlockSize; i++ {
			ms.inner[i] = 0x36
			ms.outer[i] = 0x5c
		}
		copy(ms.inner[sha256.BlockSize:], payload)
		innerSum := sha256.Sum256(ms.inner[:sha256.BlockSize+len(payload)])
		copy(ms.outer[sha256.BlockSize:], innerSum[:])
		outerSum := sha256.Sum256(ms.outer[:])
		clear(ms.inner[:sha256.BlockSize])
		clear(ms.outer[:sha256.BlockSize])
		clear(ms.outer[sha256.BlockSize:])
		udpMACScratchPool.Put(ms)
		var out [udpRoamingMACLen]byte
		copy(out[:], outerSum[:udpRoamingMACLen])
		return out
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)
	sum := mac.Sum(nil)
	var out [udpRoamingMACLen]byte
	copy(out[:], sum[:udpRoamingMACLen])
	return out
}

func randomRouteID() uint32 {
	var b [4]byte
	for {
		_, _ = rand.Read(b[:])
		id := binary.BigEndian.Uint32(b[:])
		if id != 0 {
			return id
		}
	}
}

// advanceMaxSeq atomically raises *dst to seq iff seq > *dst, returning true when updated.
func advanceMaxSeq(dst *atomic.Uint64, seq uint64) bool {
	for {
		cur := dst.Load()
		if seq <= cur {
			return false
		}
		if dst.CompareAndSwap(cur, seq) {
			return true
		}
	}
}

func isAllZeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

type exitRouteKey struct {
	exitAddr    netip.AddrPort
	exitRouteID uint32
}

type guardUDPRoute struct {
	clientRouteID  uint32
	exitRouteID    uint32
	exitAddr       *net.UDPAddr
	exitAddrPort   netip.AddrPort
	hasKey         bool // immutable: true iff route enforces 32-byte Guard-Client roamingKey HMAC
	keyMu          sync.RWMutex
	roamingKey     []byte // Optional 32-byte Guard-Client HMAC-SHA256 roaming auth key
	keyCleared     bool
	clientAddr     atomic.Pointer[netip.AddrPort]
	lastClientNano atomic.Int64
	lastSeq        atomic.Uint64
}

func (rt *guardUDPRoute) clearRoamingKey() {
	rt.keyMu.Lock()
	clear(rt.roamingKey)
	rt.keyCleared = true
	rt.keyMu.Unlock()
}

// GuardUDPFastPath is a zero-decrypt, lock-free 2-hop UDP L3 forwarder on the Guard relay.
type GuardUDPFastPath struct {
	conn            *net.UDPConn
	Addr            string
	byClientID      sync.Map // uint32 -> *guardUDPRoute
	byExitID        sync.Map // exitRouteKey -> *guardUDPRoute
	routeCount      atomic.Int64
	maxRoutes       atomic.Int64
	idleTimeoutNano atomic.Int64
	sweepInterval   time.Duration
	stopCh          chan struct{}
	sweepDone       chan struct{}
	closeOnce       sync.Once
	closed          atomic.Bool
	FwdUpPkts       atomic.Uint64
	FwdDownPkts     atomic.Uint64
}

func StartGuardUDPFastPath(listenAddr string) (*GuardUDPFastPath, error) {
	uAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", uAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(udpFastPathBufSize)
	_ = conn.SetWriteBuffer(udpFastPathBufSize)

	g := &GuardUDPFastPath{
		conn:          conn,
		Addr:          conn.LocalAddr().String(),
		sweepInterval: defaultGuardSweepInterval,
		stopCh:        make(chan struct{}),
		sweepDone:     make(chan struct{}),
	}
	g.maxRoutes.Store(defaultGuardMaxUDPRoutes)
	g.idleTimeoutNano.Store(int64(defaultGuardIdleRouteTTL))
	go g.serveLoop()
	go g.sweepLoop()
	return g, nil
}

// RouteCount returns the number of currently active Guard UDP fast-path routes.
func (g *GuardUDPFastPath) RouteCount() int64 {
	return g.routeCount.Load()
}

// sweepIdleRoutes evicts routes whose lastClientNano is older than the configured idle TTL.
func (g *GuardUDPFastPath) sweepIdleRoutes(nowNano int64) int {
	ttlNano := g.idleTimeoutNano.Load()
	if ttlNano <= 0 {
		ttlNano = int64(defaultGuardIdleRouteTTL)
	}
	cutoff := nowNano - ttlNano
	evicted := 0
	g.byClientID.Range(func(k, v any) bool {
		rt := v.(*guardUDPRoute)
		last := rt.lastClientNano.Load()
		if last > 0 && last < cutoff {
			if g.byClientID.CompareAndDelete(k, rt) {
				g.byExitID.CompareAndDelete(exitRouteKey{exitAddr: rt.exitAddrPort, exitRouteID: rt.exitRouteID}, rt)
				g.routeCount.Add(-1)
				rt.clearRoamingKey()
				evicted++
			}
		}
		return true
	})
	return evicted
}

func (g *GuardUDPFastPath) sweepLoop() {
	defer close(g.sweepDone)
	interval := g.sweepInterval
	if interval <= 0 {
		interval = defaultGuardSweepInterval
	}
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		select {
		case <-g.stopCh:
			return
		case now := <-tk.C:
			if g.closed.Load() {
				return
			}
			g.sweepIdleRoutes(now.UnixNano())
		}
	}
}

// RegisterRoute binds a new ephemeral clientRouteID to an Exit UDP endpoint + exitRouteID.
func (g *GuardUDPFastPath) RegisterRoute(exitUDPAddr string, exitRouteID uint32) (uint32, error) {
	return g.RegisterRouteWithKey(exitUDPAddr, exitRouteID, nil)
}

// RegisterRouteWithKey binds a new ephemeral clientRouteID with an optional 32-byte Guard-Client
// HMAC-SHA256 roamingKey that cryptographically authenticates every uplink packet & NAT rebind.
func (g *GuardUDPFastPath) RegisterRouteWithKey(exitUDPAddr string, exitRouteID uint32, roamingKey []byte) (uint32, error) {
	if g.closed.Load() {
		return 0, errors.New("guard UDP fast-path closed")
	}
	if len(roamingKey) != 0 && len(roamingKey) != 32 {
		return 0, errors.New("guard UDP fast-path: roamingKey must be 32 bytes")
	}
	eAddr, err := net.ResolveUDPAddr("udp", exitUDPAddr)
	if err != nil {
		return 0, err
	}
	var rk []byte
	if len(roamingKey) == 32 {
		rk = append([]byte(nil), roamingKey...)
	}
	exitAP := normalizeAddrPort(eAddr.AddrPort())
	if !exitAP.IsValid() {
		return 0, errors.New("guard UDP fast-path: invalid exit UDP address")
	}

	maxR := g.maxRoutes.Load()
	if maxR <= 0 {
		maxR = defaultGuardMaxUDPRoutes
	}
	for {
		cur := g.routeCount.Load()
		if cur >= maxR {
			return 0, errors.New("guard UDP fast-path: max routes limit reached")
		}
		if g.routeCount.CompareAndSwap(cur, cur+1) {
			break
		}
	}
	committed := false
	defer func() {
		if !committed {
			g.routeCount.Add(-1)
		}
	}()

	nowNano := time.Now().UnixNano()
	var cid uint32
	var rt *guardUDPRoute
	for attempt := 0; attempt < 64; attempt++ {
		cand := randomRouteID()
		candRT := &guardUDPRoute{
			clientRouteID: cand,
			exitRouteID:   exitRouteID,
			exitAddr:      eAddr,
			exitAddrPort:  exitAP,
			hasKey:        len(rk) == 32,
			roamingKey:    rk,
		}
		candRT.lastClientNano.Store(nowNano)
		if _, loaded := g.byClientID.LoadOrStore(cand, candRT); !loaded {
			cid = cand
			rt = candRT
			break
		}
	}
	if rt == nil {
		return 0, errors.New("guard UDP fast-path: failed to allocate unique clientRouteID")
	}
	exitKey := exitRouteKey{exitAddr: exitAP, exitRouteID: exitRouteID}
	if _, loaded := g.byExitID.LoadOrStore(exitKey, rt); loaded {
		g.byClientID.CompareAndDelete(cid, rt)
		return 0, errors.New("guard UDP fast-path: exit route ID already registered for exit endpoint")
	}
	committed = true
	return cid, nil
}

func (g *GuardUDPFastPath) UnregisterRoute(clientRouteID uint32) {
	if v, ok := g.byClientID.LoadAndDelete(clientRouteID); ok {
		rt := v.(*guardUDPRoute)
		g.byExitID.CompareAndDelete(exitRouteKey{exitAddr: rt.exitAddrPort, exitRouteID: rt.exitRouteID}, rt)
		g.routeCount.Add(-1)
		rt.clearRoamingKey()
	}
}

func (g *GuardUDPFastPath) UDPPort() uint16 {
	if ua, ok := g.conn.LocalAddr().(*net.UDPAddr); ok {
		return uint16(ua.Port)
	}
	return 0
}

func (g *GuardUDPFastPath) Close() error {
	g.closed.Store(true)
	g.closeOnce.Do(func() {
		if g.stopCh != nil {
			close(g.stopCh)
		}
	})
	err := g.conn.Close()
	g.byClientID.Range(func(k, v any) bool {
		if g.byClientID.CompareAndDelete(k, v) {
			rt := v.(*guardUDPRoute)
			g.byExitID.CompareAndDelete(exitRouteKey{exitAddr: rt.exitAddrPort, exitRouteID: rt.exitRouteID}, rt)
			g.routeCount.Add(-1)
			rt.clearRoamingKey()
		}
		return true
	})
	return err
}

func (g *GuardUDPFastPath) serveLoop() {
	wb := udpWireBufPool.Get().(*udpWireBuf)
	defer udpWireBufPool.Put(wb)
	buf := wb.b[:]
	for !g.closed.Load() {
		n, src, err := g.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if g.closed.Load() {
				return
			}
			continue
		}
		if n < 4 {
			continue
		}
		rid := binary.BigEndian.Uint32(buf[:4])

		// 1. Check Client -> Exit direction (matches clientRouteID)
		// Require minimum AEAD datagram size (4B routeID + 9B dgram hdr + 16B GCM tag = 29B)
		// AND valid dgramWireVersion (0xD1) so unauthenticated 4-byte spoofed probes are dropped!
		if v, ok := g.byClientID.Load(rid); ok {
			rt := v.(*guardUDPRoute)
			fwdLen := n
			if rt.hasKey {
				// Wave 91: Strict cryptographic Guard-Client HMAC-SHA256 authentication.
				// Defeats clientAddr hijacking and UDP reflection even against sequence-guessing attackers.
				if n < 4+9+16+udpRoamingMACLen || buf[4] != dgramWireVersion {
					continue
				}
				payloadLen := n - udpRoamingMACLen
				rt.keyMu.RLock()
				if rt.keyCleared || len(rt.roamingKey) != 32 {
					rt.keyMu.RUnlock()
					continue
				}
				wantMAC := computeUDPRoamingMAC(rt.roamingKey, buf[:payloadLen])
				rt.keyMu.RUnlock()
				if !hmac.Equal(buf[payloadLen:n], wantMAC[:]) {
					continue
				}
				fwdLen = payloadLen
			} else if n < 4+9+16 || buf[4] != dgramWireVersion {
				continue
			}
			seq := binary.BigEndian.Uint64(buf[5:13])
			nowNano := time.Now().UnixNano()
			cur := rt.clientAddr.Load()
			if cur == nil {
				if seq == 0 {
					continue
				}
				if !rt.hasKey && isAllZeroBytes(buf[fwdLen-16:fwdLen]) {
					continue
				}
				cpAddr := src
				rt.clientAddr.Store(&cpAddr)
				rt.lastClientNano.Store(nowNano)
				advanceMaxSeq(&rt.lastSeq, seq)
			} else if addrPortEqual(*cur, src) {
				rt.lastClientNano.Store(nowNano)
				advanceMaxSeq(&rt.lastSeq, seq)
			} else if rt.hasKey {
				// Cryptographically authenticated roaming via HMAC-SHA256 roamingKey -> instant 0ms Rebind!
				// Enforce strict monotonic seq > lastSeq on IP:port change to block replay-triggered
				// clientAddr hijack / downlink UDP reflection (matches Z3 Theorem 11).
				if seq == 0 || !advanceMaxSeq(&rt.lastSeq, seq) {
					continue
				}
				cpAddr := src
				rt.clientAddr.Store(&cpAddr)
				rt.lastClientNano.Store(nowNano)
			} else {
				// Legacy client fallback (no roamingKey): reject zero/stale seq or zero AEAD tag.
				if seq == 0 || isAllZeroBytes(buf[fwdLen-16:fwdLen]) || !advanceMaxSeq(&rt.lastSeq, seq) {
					continue
				}
				cpAddr := src
				rt.clientAddr.Store(&cpAddr)
				rt.lastClientNano.Store(nowNano)
			}
			binary.BigEndian.PutUint32(buf[:4], rt.exitRouteID)
			if rt.exitAddrPort.IsValid() {
				_, _ = g.conn.WriteToUDPAddrPort(buf[:fwdLen], rt.exitAddrPort)
			} else {
				_, _ = g.conn.WriteToUDP(buf[:fwdLen], rt.exitAddr)
			}
			g.FwdUpPkts.Add(1)
			continue
		}

		// 2. Check Exit -> Client direction (matches composite (exitAddr, exitRouteID)!)
		srcNorm := normalizeAddrPort(src)
		v, ok := g.byExitID.Load(exitRouteKey{exitAddr: srcNorm, exitRouteID: rid})
		if !ok && srcNorm.Addr().IsLoopback() {
			var altLoopback netip.Addr
			if srcNorm.Addr().Is4() {
				altLoopback = netip.IPv6Loopback()
			} else {
				altLoopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})
			}
			v, ok = g.byExitID.Load(exitRouteKey{
				exitAddr:    netip.AddrPortFrom(altLoopback, srcNorm.Port()),
				exitRouteID: rid,
			})
		}
		if ok {
			rt := v.(*guardUDPRoute)
			if !exitAddrMatches(srcNorm, rt.exitAddrPort) {
				continue // Reject spoofed non-Exit injection/amplification
			}
			if cAddr := rt.clientAddr.Load(); cAddr != nil {
				binary.BigEndian.PutUint32(buf[:4], rt.clientRouteID)
				_, _ = g.conn.WriteToUDPAddrPort(buf[:n], *cAddr)
				g.FwdDownPkts.Add(1)
			}
		}
	}
}

type exitUDPSession struct {
	routeID   uint32
	sess      *Session
	onPacket  func(ipPkt []byte)
	guardAddr atomic.Pointer[netip.AddrPort]
}

// ExitUDPFastPath terminates E2E PQ ChaCha20-Poly1305 L3 UDP datagrams on the Exit relay
// and injects decrypted IPv4 packets directly into ExitKernelTUNRouter (or callback).
type ExitUDPFastPath struct {
	conn     *net.UDPConn
	Addr     string
	sessions sync.Map // uint32 -> *exitUDPSession
	closed   atomic.Bool
	RxPkts   atomic.Uint64
	TxPkts   atomic.Uint64
}

func StartExitUDPFastPath(listenAddr string) (*ExitUDPFastPath, error) {
	uAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", uAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(udpFastPathBufSize)
	_ = conn.SetWriteBuffer(udpFastPathBufSize)

	e := &ExitUDPFastPath{
		conn: conn,
		Addr: conn.LocalAddr().String(),
	}
	go e.serveLoop()
	return e, nil
}

// RegisterSession allocates an ephemeral exitRouteID bound to `sess` and returns
// `(exitRouteID, isReadyFn, replyFn, unregisterFn)`. Calling `replyFn(ipPkt)` seals and sends the
// downlink L3 packet straight back over raw UDP (zero HoL, zero 32-datagram cap!).
func (e *ExitUDPFastPath) RegisterSession(sess *Session, onPacket func(ipPkt []byte)) (uint32, func() bool, func([]byte) error, func()) {
	var rid uint32
	var es *exitUDPSession
	for {
		cand := randomRouteID()
		candES := &exitUDPSession{
			routeID:  cand,
			sess:     sess,
			onPacket: onPacket,
		}
		if _, loaded := e.sessions.LoadOrStore(cand, candES); !loaded {
			rid = cand
			es = candES
			break
		}
	}

	isReady := func() bool {
		return es.guardAddr.Load() != nil
	}
	replyFn := func(ipPkt []byte) error {
		gAddr := es.guardAddr.Load()
		if gAddr == nil {
			return errors.New("exit UDP fast-path: guard address not yet learned")
		}
		dg, err := sess.SealDatagram(ipPkt)
		if err != nil {
			return err
		}
		total := 4 + len(dg)
		var wire []byte
		if total <= udpFastPathScratchSize {
			wb := udpWireBufPool.Get().(*udpWireBuf)
			defer udpWireBufPool.Put(wb)
			wire = wb.b[:total]
		} else {
			wire = make([]byte, total)
		}
		binary.BigEndian.PutUint32(wire[:4], rid)
		copy(wire[4:], dg)
		_, err = e.conn.WriteToUDPAddrPort(wire, *gAddr)
		if err == nil {
			e.TxPkts.Add(1)
		}
		return err
	}
	unregister := func() {
		e.sessions.CompareAndDelete(rid, es)
	}
	return rid, isReady, replyFn, unregister
}

func (e *ExitUDPFastPath) UDPPort() uint16 {
	if ua, ok := e.conn.LocalAddr().(*net.UDPAddr); ok {
		return uint16(ua.Port)
	}
	return 0
}

func (e *ExitUDPFastPath) Close() error {
	e.closed.Store(true)
	return e.conn.Close()
}

func (e *ExitUDPFastPath) serveLoop() {
	wb := udpWireBufPool.Get().(*udpWireBuf)
	defer udpWireBufPool.Put(wb)
	buf := wb.b[:]
	for !e.closed.Load() {
		n, src, err := e.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if e.closed.Load() {
				return
			}
			continue
		}
		if n < 4 {
			continue
		}
		rid := binary.BigEndian.Uint32(buf[:4])
		v, ok := e.sessions.Load(rid)
		if !ok {
			continue
		}
		es := v.(*exitUDPSession)
		// STRICT AUTHENTICATION: Reject all unauthenticated probes (including 4-byte spoofed packets).
		// Only AEAD-authenticated datagrams (including 0-byte AEAD keepalive/roaming probes!) may
		// update es.guardAddr, completely defeating UDP route hijacking and reflection/amplification.
		if n < 4+9+16 {
			continue
		}
		pkt, oErr := es.sess.OpenDatagram(buf[4:n])
		if oErr != nil {
			continue // Drop tampered/replayed packets BEFORE updating guardAddr!
		}
		if cur := es.guardAddr.Load(); cur == nil || !addrPortEqual(*cur, src) {
			cpAddr := src
			es.guardAddr.Store(&cpAddr)
		}
		if len(pkt) == 0 {
			continue // Authenticated 0-byte keepalive/roaming probe succeeded!
		}
		e.RxPkts.Add(1)
		if es.onPacket != nil {
			es.onPacket(pkt)
		}
	}
}

// ClientUDPFastPath is the client-side raw-UDP L3 dataplane talking to GuardUDPFastPath.
type ClientUDPFastPath struct {
	conn          atomic.Pointer[net.UDPConn]
	remote        *net.UDPAddr
	routeID       uint32
	roamingKey    []byte // Optional 32-byte Guard-Client HMAC-SHA256 roaming auth key
	sess          *Session
	onPacket      func(ipPkt []byte)
	stopCh        chan struct{}
	keepaliveDone chan struct{}
	closeOnce     sync.Once
	closed        atomic.Bool
	TxPkts        atomic.Uint64
	RxPkts        atomic.Uint64
}

func DialClientUDPFastPath(guardUDPAddr string, clientRouteID uint32, innerSess *Session, onPacket func(ipPkt []byte)) (*ClientUDPFastPath, error) {
	return DialClientUDPFastPathWithKey(guardUDPAddr, clientRouteID, nil, innerSess, onPacket)
}

func DialClientUDPFastPathWithKey(guardUDPAddr string, clientRouteID uint32, roamingKey []byte, innerSess *Session, onPacket func(ipPkt []byte)) (*ClientUDPFastPath, error) {
	rAddr, err := net.ResolveUDPAddr("udp", guardUDPAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, rAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(udpFastPathBufSize)
	_ = conn.SetWriteBuffer(udpFastPathBufSize)

	var rk []byte
	if len(roamingKey) == 32 {
		rk = append([]byte(nil), roamingKey...)
	}
	c := &ClientUDPFastPath{
		remote:        rAddr,
		routeID:       clientRouteID,
		roamingKey:    rk,
		sess:          innerSess,
		onPacket:      onPacket,
		stopCh:        make(chan struct{}),
		keepaliveDone: make(chan struct{}),
	}
	c.conn.Store(conn)
	// Send AEAD-authenticated 0-byte registration probe + 20s periodic NAT-pinhole keepalive!
	_ = c.SendKeepalive()
	go c.rxLoopConn(conn)
	go c.keepaliveLoop()
	return c, nil
}

// keepaliveLoop sends a 29-byte AEAD-authenticated 0-byte probe every 20 seconds so home
// Wi-Fi routers and 5G carrier NATs NEVER expire the :8444/udp pinhole while the phone is idle.
func (c *ClientUDPFastPath) keepaliveLoop() {
	defer close(c.keepaliveDone)
	tk := time.NewTicker(20 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-tk.C:
			if c.closed.Load() {
				return
			}
			_ = c.SendKeepalive()
		}
	}
}

// SendKeepalive sends an AEAD-authenticated 0-byte datagram so Guard and Exit authenticate
// and learn the client's current UDP address (initial registration & Wi-Fi<->5G roaming).
func (c *ClientUDPFastPath) SendKeepalive() error {
	if c.closed.Load() {
		return errors.New("client UDP fast-path closed")
	}
	conn := c.conn.Load()
	if conn == nil {
		return errors.New("client UDP fast-path disconnected")
	}
	dg, err := c.sess.SealDatagram(nil)
	if err != nil {
		return err
	}
	return c.writeSealedDatagram(conn, dg)
}

func (c *ClientUDPFastPath) writeSealedDatagram(conn *net.UDPConn, dg []byte) error {
	extra := 0
	hasKey := len(c.roamingKey) == 32
	if hasKey {
		extra = udpRoamingMACLen
	}
	total := 4 + len(dg) + extra
	var wire []byte
	if total <= udpFastPathScratchSize {
		wb := udpWireBufPool.Get().(*udpWireBuf)
		defer udpWireBufPool.Put(wb)
		wire = wb.b[:total]
	} else {
		wire = make([]byte, total)
	}
	binary.BigEndian.PutUint32(wire[:4], c.routeID)
	copy(wire[4:4+len(dg)], dg)
	if hasKey {
		tag := computeUDPRoamingMAC(c.roamingKey, wire[:4+len(dg)])
		copy(wire[4+len(dg):], tag[:])
	}
	_, err := conn.Write(wire)
	return err
}

// Rebind re-dials the underlying UDP socket onto the OS's new active interface (Wi-Fi <-> 5G)
// and sends an AEAD-authenticated roaming probe so Guard immediately updates clientAddr.
func (c *ClientUDPFastPath) Rebind() error {
	if c.closed.Load() || c.remote == nil {
		return errors.New("client UDP fast-path closed")
	}
	newConn, err := net.DialUDP("udp", nil, c.remote)
	if err != nil {
		return err
	}
	_ = newConn.SetReadBuffer(udpFastPathBufSize)
	_ = newConn.SetWriteBuffer(udpFastPathBufSize)
	oldConn := c.conn.Swap(newConn)
	if oldConn != nil {
		_ = oldConn.Close()
	}
	if c.closed.Load() {
		if swapped := c.conn.Swap(nil); swapped != nil {
			_ = swapped.Close()
		}
		_ = newConn.Close()
		return errors.New("client UDP fast-path closed")
	}
	go c.rxLoopConn(newConn)
	return c.SendKeepalive()
}

func (c *ClientUDPFastPath) SendIPPacket(ipPkt []byte) error {
	if c.closed.Load() {
		return errors.New("client UDP fast-path closed")
	}
	conn := c.conn.Load()
	if conn == nil {
		return errors.New("client UDP fast-path disconnected")
	}
	dg, err := c.sess.SealDatagram(ipPkt)
	if err != nil {
		return err
	}
	err = c.writeSealedDatagram(conn, dg)
	if err == nil {
		c.TxPkts.Add(1)
	}
	return err
}

func (c *ClientUDPFastPath) Close() error {
	c.closed.Store(true)
	c.closeOnce.Do(func() {
		if c.stopCh != nil {
			close(c.stopCh)
		}
	})
	if conn := c.conn.Swap(nil); conn != nil {
		return conn.Close()
	}
	return nil
}

func (c *ClientUDPFastPath) rxLoopConn(conn *net.UDPConn) {
	wb := udpWireBufPool.Get().(*udpWireBuf)
	defer udpWireBufPool.Put(wb)
	buf := wb.b[:]
	for !c.closed.Load() && c.conn.Load() == conn {
		n, err := conn.Read(buf)
		if err != nil {
			if c.closed.Load() || c.conn.Load() != conn {
				return
			}
			continue
		}
		if n < 4+9+16 {
			continue
		}
		if binary.BigEndian.Uint32(buf[:4]) != c.routeID {
			continue
		}
		pkt, oErr := c.sess.OpenDatagram(buf[4:n])
		if oErr != nil || len(pkt) == 0 {
			continue
		}
		c.RxPkts.Add(1)
		if c.onPacket != nil {
			c.onPacket(pkt)
		}
	}
}
