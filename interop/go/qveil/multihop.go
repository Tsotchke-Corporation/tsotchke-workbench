package qveil

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"
)

// SelectThreeHopCircuit picks a cryptographically random (Guard, Middle, Exit) triple from a verified
// SignedDirectory while strictly enforcing 3 mutually distinct Jurisdictions, 3 distinct ASNs, and 3 distinct NodeIDs.
func SelectThreeHopCircuit(dir *DirectoryPayload) (guard, middle, exit RelayDescriptor, err error) {
	if dir == nil {
		return guard, middle, exit, errors.New("nil directory payload")
	}
	var guards, exits []RelayDescriptor
	for _, r := range dir.Relays {
		switch r.Role {
		case "guard", "middle":
			guards = append(guards, r)
		case "exit":
			exits = append(exits, r)
		}
	}
	// Exact O(1)-RAM cryptographic reservoir sampling over all valid (guard, middle, exit) triples
	// (avoids O(N^3) slice materialization / OOM on large P2P relay directories).
	var chosenG, chosenM, chosenE RelayDescriptor
	var validCount int64
	for _, g := range guards {
		if g.Jurisdiction == "" || g.ASN == 0 {
			continue
		}
		for _, m := range guards {
			if g.Addr == m.Addr || g.Identity.IDHex == m.Identity.IDHex ||
				m.Jurisdiction == "" || g.Jurisdiction == m.Jurisdiction ||
				m.ASN == 0 || g.ASN == m.ASN {
				continue
			}
			for _, e := range exits {
				if e.Addr == g.Addr || e.Addr == m.Addr ||
					e.Identity.IDHex == g.Identity.IDHex || e.Identity.IDHex == m.Identity.IDHex ||
					e.Jurisdiction == "" || e.Jurisdiction == g.Jurisdiction || e.Jurisdiction == m.Jurisdiction ||
					e.ASN == 0 || e.ASN == g.ASN || e.ASN == m.ASN {
					continue
				}
				validCount++
				r, rErr := rand.Int(rand.Reader, big.NewInt(validCount))
				if rErr != nil {
					return guard, middle, exit, rErr
				}
				if r.Int64() == 0 {
					chosenG, chosenM, chosenE = g, m, e
				}
			}
		}
	}
	if validCount == 0 {
		return guard, middle, exit, errors.New("FAIL-CLOSED: no 3-hop circuit satisfies 3 distinct Jurisdictions + 3 distinct ASNs + 3 distinct NodeIDs")
	}
	return chosenG, chosenM, chosenE, nil
}

// ThreeHopOptions configures cryptographic relay pinning for all 3 hops (Guard -> Middle -> Exit).
type ThreeHopOptions struct {
	PadCells          bool
	Voucher           *AccessVoucher
	PinnedGuardIDHex  string
	PinnedMiddleIDHex string
	PinnedExitIDHex   string
}

// StartClient3HopSOCKS5 builds a 3-hop nested Q-Veil circuit (Client -> Guard -> Middle -> Exit):
// - Layer 1 (outer):  Client <-> Guard  (X25519 + HQC-256 + ML-KEM-1024 + SLH-DSA + ML-DSA-87 + Ed25519)
// - Layer 2 (middle): Client <-> Middle (nested INSIDE Layer 1; Guard never sees Exit!)
// - Layer 3 (inner):  Client <-> Exit   (nested INSIDE Layer 2; Middle never sees Client IP or Destination!)
func StartClient3HopSOCKS5(socksListen, guardAddr, middleAddr, exitAddr string, opts ThreeHopOptions) (*ClientVPN, error) {
	return StartClient3HopSOCKS5Context(context.Background(), socksListen, guardAddr, middleAddr, exitAddr, opts)
}

func StartClient3HopSOCKS5Context(ctx context.Context, socksListen, guardAddr, middleAddr, exitAddr string, opts ThreeHopOptions) (*ClientVPN, error) {
	if guardAddr == "" || middleAddr == "" || exitAddr == "" ||
		guardAddr == middleAddr || middleAddr == exitAddr || guardAddr == exitAddr {
		return nil, errors.New("FAIL-CLOSED: 3-hop Q-Veil requires 3 distinct relay addresses")
	}
	id, err := GenerateScopedIdentity("vpn_client_3hop")
	if err != nil {
		return nil, err
	}

	// Hop 1: Client <-> Guard (cancellable on ctx so Disconnect aborts silent TCP immediately)
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	rawGuard, err := dialer.DialContext(ctx, "tcp", guardAddr)
	if err != nil {
		return nil, fmt.Errorf("3-hop dial guard: %w", err)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = rawGuard.SetDeadline(time.Now())
		_ = rawGuard.Close()
	})
	defer stopCancel()
	guardSess, err := HandshakeInitiator(rawGuard, id, opts.PadCells)
	if err != nil {
		_ = rawGuard.Close()
		return nil, fmt.Errorf("3-hop guard handshake: %w", err)
	}
	if opts.PinnedGuardIDHex != "" && guardSess.RemoteID.IDHex != opts.PinnedGuardIDHex {
		_ = guardSess.Close()
		return nil, errors.New("FAIL-CLOSED MITM DETECTED on 3-hop Guard")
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
			return nil, fmt.Errorf("3-hop guard rejected voucher: %s", string(vPayload))
		}
	}
	if err := guardSess.SendFrame(MsgGuardDialExit, 0, []byte(middleAddr)); err != nil {
		_ = guardSess.Close()
		return nil, err
	}
	mt, _, _, _, err := guardSess.RecvFrame()
	if err != nil || mt != MsgGuardExitReady {
		_ = guardSess.Close()
		return nil, errors.New("3-hop guard failed to dial middle relay")
	}

	// Hop 2: Client <-> Middle (tunneled inside Guard!) with a fresh unlinkable ephemeral identity
	midClientID, err := GenerateScopedIdentity("vpn_client")
	if err != nil {
		_ = guardSess.Close()
		return nil, err
	}
	guardPipe := &sessionPipe{sess: guardSess}
	middleSess, err := HandshakeInitiator(guardPipe, midClientID, opts.PadCells)
	if err != nil {
		_ = guardSess.Close()
		return nil, fmt.Errorf("3-hop middle handshake: %w", err)
	}
	if opts.PadCells {
		middleSess.cellSize = 4050 // 22+4050+16 = 4088 <= 4092 (1 outer 4096 B cell)
	}
	if opts.PinnedMiddleIDHex != "" && middleSess.RemoteID.IDHex != opts.PinnedMiddleIDHex {
		_ = middleSess.Close()
		_ = guardSess.Close()
		return nil, errors.New("FAIL-CLOSED MITM DETECTED on 3-hop Middle")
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
		return nil, errors.New("3-hop middle failed to dial exit")
	}

	// Hop 3: Client <-> Exit (tunneled inside Middle -> Guard!) with a fresh unlinkable ephemeral identity
	exitClientID, err := GenerateScopedIdentity("vpn_client")
	if err != nil {
		_ = middleSess.Close()
		_ = guardSess.Close()
		return nil, err
	}
	middlePipe := &sessionPipe{sess: middleSess}
	exitSess, err := HandshakeInitiator(middlePipe, exitClientID, opts.PadCells)
	if err != nil {
		_ = middleSess.Close()
		_ = guardSess.Close()
		return nil, fmt.Errorf("3-hop exit E2E handshake: %w", err)
	}
	if opts.PadCells {
		exitSess.cellSize = 4008 // 22+4008+16 = 4046 <= 4046 (1 middle 4050 B cell -> 1 outer 4096 B cell!)
	}
	if opts.PinnedExitIDHex != "" && exitSess.RemoteID.IDHex != opts.PinnedExitIDHex {
		_ = exitSess.Close()
		_ = middleSess.Close()
		_ = guardSess.Close()
		return nil, errors.New("FAIL-CLOSED MITM DETECTED on 3-hop Exit")
	}

	ln, err := net.Listen("tcp", socksListen)
	if err != nil {
		_ = exitSess.Close()
		_ = middleSess.Close()
		_ = guardSess.Close()
		return nil, err
	}

	c := &ClientVPN{
		Identity:  id,
		SOCKSAddr: ln.Addr().String(),
		Listener:  ln,
		innerSess: exitSess,
		outerSess: guardSess,
		openWait:  make(map[uint32]chan error),
		streams:   make(map[uint32]*asyncStreamWriter),
	}
	c.alive.Store(true)
	go c.rxLoop()
	go c.acceptSOCKS()
	return c, nil
}
