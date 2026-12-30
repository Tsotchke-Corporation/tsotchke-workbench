package qveil

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"
)

// StartClient3HopSOCKS5Quic builds a 3-hop nested Post-Quantum Q-Veil circuit over native QUIC/UDP
// (ALPN="h3-qveil", TLS 1.3 outer obfuscation + nested X25519+HQC-256+ML-KEM-1024 E2E layers).
// Eliminates TCP-over-TCP head-of-line blocking on lossy 5G/Wi-Fi and traverses UDP/443-like firewalls.
func StartClient3HopSOCKS5Quic(ctx context.Context, socksListen, guardAddr, middleAddr, exitAddr string, opts ThreeHopOptions) (*ClientVPN, error) {
	if guardAddr == "" || middleAddr == "" || exitAddr == "" ||
		guardAddr == middleAddr || middleAddr == exitAddr || guardAddr == exitAddr {
		return nil, errors.New("FAIL-CLOSED: 3-hop QUIC Q-Veil requires 3 distinct relay addresses")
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

	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	// Hop 1: Client <-> Guard over migration-capable native QUIC/UDP (ALPN=h3)
	mob, err := DialQuicMobileSession(dialCtx, guardAddr, guardID, opts.PadCells)
	if err != nil {
		return nil, fmt.Errorf("3-hop QUIC dial guard: %w", err)
	}
	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = mob.Close()
	})
	defer stopCancel()
	guardSess := mob.Session
	if opts.PinnedGuardIDHex != "" && guardSess.RemoteID.IDHex != opts.PinnedGuardIDHex {
		_ = guardSess.Close()
		return nil, errors.New("FAIL-CLOSED MITM DETECTED on 3-hop QUIC Guard")
	}
	if opts.Voucher != nil {
		rawV, _ := json.Marshal(opts.Voucher)
		if err := guardSess.SendFrame(MsgVoucherPresent, 0, rawV); err != nil {
			_ = guardSess.Close()
			return nil, err
		}
		vmt, _, vPayload, _, err := guardSess.RecvFrame()
		if err != nil || vmt != MsgVoucherAccepted {
			_ = guardSess.Close()
			return nil, fmt.Errorf("3-hop QUIC guard rejected voucher: %s", string(vPayload))
		}
	}
	if err := guardSess.SendFrame(MsgGuardDialExit, 0, []byte(middleAddr)); err != nil {
		_ = guardSess.Close()
		return nil, err
	}
	mt, _, _, _, err := guardSess.RecvFrame()
	if err != nil || mt != MsgGuardExitReady {
		_ = guardSess.Close()
		return nil, errors.New("3-hop QUIC guard failed to dial middle relay")
	}

	// Hop 2: Client <-> Middle (nested inside QUIC Guard)
	guardPipe := &sessionPipe{sess: guardSess}
	middleSess, err := HandshakeInitiator(guardPipe, middleID, opts.PadCells)
	if err != nil {
		_ = guardSess.Close()
		return nil, fmt.Errorf("3-hop QUIC middle handshake: %w", err)
	}
	if opts.PadCells {
		middleSess.cellSize = 4050 // 22+4050+16=4088 <= 4092 (1 outer 4096B Guard cell)
	}
	if opts.PinnedMiddleIDHex != "" && middleSess.RemoteID.IDHex != opts.PinnedMiddleIDHex {
		_ = middleSess.Close()
		_ = guardSess.Close()
		return nil, errors.New("FAIL-CLOSED MITM DETECTED on 3-hop QUIC Middle")
	}
	if err := middleSess.SendFrame(MsgGuardDialExit, 0, []byte(exitAddr)); err != nil {
		_ = middleSess.Close()
		_ = guardSess.Close()
		return nil, err
	}
	mt, _, _, _, err = middleSess.RecvFrame()
	if err != nil || mt != MsgGuardExitReady {
		_ = middleSess.Close()
		_ = guardSess.Close()
		return nil, errors.New("3-hop QUIC middle failed to dial exit")
	}

	// Hop 3: Client <-> Exit (nested inside Middle -> QUIC Guard)
	middlePipe := &sessionPipe{sess: middleSess}
	exitSess, err := HandshakeInitiator(middlePipe, exitID, opts.PadCells)
	if err != nil {
		_ = middleSess.Close()
		_ = guardSess.Close()
		return nil, fmt.Errorf("3-hop QUIC exit E2E handshake: %w", err)
	}
	if opts.PadCells {
		exitSess.cellSize = 4008 // 22+4008+16=4046 <= 4046 (1 Middle 4050B cell -> 1 Guard 4096B cell, 1:1:1!)
	}
	if opts.PinnedExitIDHex != "" && exitSess.RemoteID.IDHex != opts.PinnedExitIDHex {
		_ = exitSess.Close()
		_ = middleSess.Close()
		_ = guardSess.Close()
		return nil, errors.New("FAIL-CLOSED MITM DETECTED on 3-hop QUIC Exit")
	}

	ln, err := net.Listen("tcp", socksListen)
	if err != nil {
		_ = exitSess.Close()
		_ = middleSess.Close()
		_ = guardSess.Close()
		return nil, err
	}
	c := &ClientVPN{
		Identity:   exitID,
		SOCKSAddr:  ln.Addr().String(),
		Listener:   ln,
		innerSess:  exitSess,
		outerSess:  guardSess,
		mobileQuic: mob,
		openWait:   make(map[uint32]chan error),
		streams:    make(map[uint32]*asyncStreamWriter),
	}
	c.alive.Store(true)
	// rxLoop() starts the sleep/wake MsgPing watchdog (matching 2-hop quic_tunnel.go).
	go c.rxLoop()
	go c.acceptSOCKS()
	return c, nil
}
