package qveil

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ErrClearnetExitForbidden is returned whenever a peer asks an opt-in client OverlayNode
// to dial an unverified or clearnet destination. Home/client nodes NEVER act as clearnet exits!
var ErrClearnetExitForbidden = errors.New("FAIL-CLOSED: overlay-only client node refuses clearnet exit targets (only signed overlay relays permitted)")

// OverlayNodeConfig configures an opt-in client-as-overlay-node P2P middle relay.
// It combines Sybil-resistant zero-identity RFC 9474 blind-pass membership with strict
// overlay-only forwarding (zero clearnet exit liability for residential/desktop operators).
type OverlayNodeConfig struct {
	ListenAddr      string
	PadCells        bool
	MaxCircuits     int
	VoucherVerifier *VoucherVerifier           // Optional active-epoch RFC 9474 blind-pass gate
	MultiEpoch      *MultiEpochVoucherVerifier // Optional rolling 12-month blind-pass gate
	AllowedNextHops map[string]struct{}        // Explicit allowlist of signed directory relay addrs (host:port)
}

// OverlayNode is an opt-in RAM-only encrypted P2P middle relay that forwards opaque QIP-01
// frames strictly between signed overlay relays (never clearnet internet exits).
type OverlayNode struct {
	Identity *ScopedIdentity
	Listener net.Listener
	cfg      OverlayNodeConfig

	mu          sync.RWMutex
	allowedHops map[string]struct{}
	rateLimiter *IPRateLimiter
	circuitSem  chan struct{}
	closed      atomic.Bool

	CircuitsRelayed   atomic.Uint64
	ClearnetBlocked   atomic.Uint64
	UnauthorizedBlock atomic.Uint64
}

// StartOverlayNode launches an opt-in encrypted overlay-only middle relay.
func StartOverlayNode(cfg OverlayNodeConfig) (*OverlayNode, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if cfg.MaxCircuits <= 0 {
		cfg.MaxCircuits = 64
	}
	id, err := GenerateScopedIdentity("overlay_middle_node")
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	allowed := make(map[string]struct{}, len(cfg.AllowedNextHops))
	for k := range cfg.AllowedNextHops {
		allowed[k] = struct{}{}
	}
	n := &OverlayNode{
		Identity:    id,
		Listener:    ln,
		cfg:         cfg,
		allowedHops: allowed,
		rateLimiter: NewIPRateLimiter(20, 40),
		circuitSem:  make(chan struct{}, cfg.MaxCircuits),
	}
	go n.acceptLoop()
	return n, nil
}

// UpdateAllowedNextHops atomically refreshes the set of signed directory relay addresses
// this overlay node is permitted to forward opaque QIP-01 tunnels to.
func (n *OverlayNode) UpdateAllowedNextHops(addrs []string) {
	next := make(map[string]struct{}, len(addrs))
	for _, a := range addrs {
		if a != "" {
			next[a] = struct{}{}
		}
	}
	n.mu.Lock()
	n.allowedHops = next
	n.mu.Unlock()
}

func (n *OverlayNode) isAllowedNextHop(addr string) bool {
	n.mu.RLock()
	_, ok := n.allowedHops[addr]
	n.mu.RUnlock()
	return ok
}

func (n *OverlayNode) Close() error {
	n.closed.Store(true)
	return n.Listener.Close()
}

func (n *OverlayNode) acceptLoop() {
	for {
		conn, err := n.Listener.Accept()
		if err != nil {
			return
		}
		if n.rateLimiter != nil && conn.RemoteAddr() != nil && !n.rateLimiter.Allow(conn.RemoteAddr().String()) {
			_ = conn.Close()
			continue
		}
		select {
		case n.circuitSem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-n.circuitSem }()
				n.handlePeer(c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (n *OverlayNode) verifyAdmission(rawVoucher []byte) error {
	if n.cfg.MultiEpoch == nil && n.cfg.VoucherVerifier == nil {
		return nil // Open testnet overlay mode
	}
	var v AccessVoucher
	if err := json.Unmarshal(rawVoucher, &v); err != nil {
		return fmt.Errorf("malformed blind pass: %w", err)
	}
	// Privacy-preserving membership check: verifies issuer's RFC 9474 blind signature
	// without burning the user's pass (so one pass grants session-long P2P mesh membership).
	if n.cfg.MultiEpoch != nil {
		n.cfg.MultiEpoch.mu.RLock()
		vv := n.cfg.MultiEpoch.verifiers[v.Epoch]
		n.cfg.MultiEpoch.mu.RUnlock()
		if vv == nil {
			return fmt.Errorf("unsupported blind pass epoch %q", v.Epoch)
		}
		_, err := vv.VerifySignatureOnly(&v)
		return err
	}
	_, err := n.cfg.VoucherVerifier.VerifySignatureOnly(&v)
	return err
}

func (n *OverlayNode) handlePeer(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	sess, err := HandshakeResponder(conn, n.Identity, n.cfg.PadCells)
	if err != nil {
		return
	}
	defer sess.Close()
	_ = conn.SetDeadline(time.Time{})

	needPass := n.cfg.MultiEpoch != nil || n.cfg.VoucherVerifier != nil
	var nextHopAddr string

	for {
		mt, _, payload, _, err := sess.RecvFrame()
		if err != nil {
			return
		}
		switch mt {
		case MsgVoucherPresent:
			if err := n.verifyAdmission(payload); err != nil {
				n.UnauthorizedBlock.Add(1)
				_ = sess.SendFrame(MsgVoucherRejected, 0, []byte(err.Error()))
				return
			}
			needPass = false
			if err := sess.SendFrame(MsgVoucherAccepted, 0, []byte("overlay-membership-ok")); err != nil {
				return
			}
		case MsgGuardDialExit:
			if needPass {
				n.UnauthorizedBlock.Add(1)
				_ = sess.SendFrame(MsgVoucherRejected, 0, []byte("blind membership pass required"))
				return
			}
			nextHopAddr = string(payload)
			if !n.isAllowedNextHop(nextHopAddr) {
				n.ClearnetBlocked.Add(1)
				_ = sess.SendFrame(MsgVoucherRejected, 0, []byte(ErrClearnetExitForbidden.Error()))
				return
			}
			goto dialNextHop
		default:
			return
		}
	}

dialNextHop:
	nextConn, err := net.DialTimeout("tcp", nextHopAddr, 10*time.Second)
	if err != nil {
		_ = sess.SendFrame(MsgVoucherRejected, 0, []byte("next overlay hop unreachable"))
		return
	}
	defer nextConn.Close()
	if err := sess.SendFrame(MsgGuardExitReady, 0, nil); err != nil {
		return
	}
	n.CircuitsRelayed.Add(1)

	// Blind bidirectional splice of opaque encrypted inner QIP-01 bytes
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 3072)
		for {
			rn, rErr := nextConn.Read(buf)
			if rn > 0 {
				if wErr := sess.SendFrame(MsgGuardTunnelRaw, 0, buf[:rn]); wErr != nil {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			mt, _, payload, _, rErr := sess.RecvFrame()
			if rErr != nil {
				return
			}
			if mt == MsgGuardTunnelRaw && len(payload) > 0 {
				if _, wErr := nextConn.Write(payload); wErr != nil {
					return
				}
			}
		}
	}()
	<-done
	_ = io.Closer(nextConn).Close()
}
