// Package mobile provides a gomobile-bind compatible API (primitive types only)
// for embedding the full Q-Veil Post-Quantum VPN engine inside iOS (NEPacketTunnelProvider)
// and Android (VpnService) native mobile apps with zero CGO.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

var (
	mu     sync.Mutex
	active *qveil.AutoClient
	manual *qveil.ClientVPN
)

// StartAutoVPN connects a 2-hop or 3-hop commercial Q-Veil circuit using the signed directory + RFC 9474 blind voucher.
func StartAutoVPN(issuerURL, pinnedAuthorityIDHex, paymentReceipt, socksListen string, hops int, daitaMs int) (string, error) {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()

	ac, err := qveil.AutoConnect(context.Background(), qveil.AutoConnectConfig{
		IssuerURL:            issuerURL,
		PinnedAuthorityIDHex: pinnedAuthorityIDHex,
		PaymentReceipt:       paymentReceipt,
		Hops:                 hops,
		SOCKSListen:          socksListen,
		PadCells:             true,
		DAITAInterval:        time.Duration(daitaMs) * time.Millisecond,
		RekeyInterval:        5 * time.Minute,
	})
	if err != nil {
		return "", err
	}
	active = ac
	b, _ := json.Marshal(ac.StatusSnapshot())
	return string(b), nil
}

// StartDirectVPN connects a direct 2-hop Q-Veil circuit on mobile (returns bound SOCKS5 host:port).
func StartDirectVPN(socksListen, guardAddr, exitAddr string, padCells bool) (string, error) {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()

	c, err := qveil.StartClientSOCKS5(socksListen, guardAddr, exitAddr, padCells)
	if err != nil {
		return "", err
	}
	manual = c
	return c.SOCKSAddr, nil
}

// TriggerRekey performs an immediate SPQR Code-Based HQC-256 + ML-KEM-1024 + X25519 epoch ratchet.
func TriggerRekey() error {
	mu.Lock()
	defer mu.Unlock()
	if active != nil {
		return active.VPN.TriggerRekey()
	}
	if manual != nil {
		return manual.TriggerRekey()
	}
	return errors.New("Q-Veil mobile VPN is not connected")
}

// StatusJSON returns live non-identifying JSON telemetry for iOS/Android UI binding.
func StatusJSON() string {
	mu.Lock()
	defer mu.Unlock()
	if active != nil {
		b, _ := json.Marshal(active.StatusSnapshot())
		return string(b)
	}
	if manual != nil {
		b, _ := json.Marshal(map[string]any{
			"connected":  true,
			"socks5":     manual.SOCKSAddr,
			"spqrRekeys": manual.InnerSession().RekeyCount(),
		})
		return string(b)
	}
	return `{"connected":false,"killSwitch":"ARMED"}`
}

// StopVPN cleanly tears down the active mobile circuit (fail-closed).
func StopVPN() {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()
}

func stopLocked() {
	if active != nil {
		_ = active.Close()
		active = nil
	}
	if manual != nil {
		_ = manual.Close()
		manual = nil
	}
}
