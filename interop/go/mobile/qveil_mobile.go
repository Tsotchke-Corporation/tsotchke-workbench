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
	mu        sync.Mutex
	active    *qveil.AutoClient
	manual    *qveil.ClientVPN
	activeTUN *qveil.ClientTUNBridge
	rxQueue   chan []byte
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

// StartStealthVPN connects an unblockable Anti-DPI TLS 1.3 + active-probe-resistant 2-hop Q-Veil circuit
// on iOS/Android (returns bound local SOCKS5 host:port for NEPacketTunnelProvider / Android VpnService).
func StartStealthVPN(socksListen, guardAddr, serverName, exitAddr, bridgeSecret, voucherJSON string, insecureSkipVerify bool) (string, error) {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()

	var voucher *qveil.AccessVoucher
	if voucherJSON != "" {
		var v qveil.AccessVoucher
		if err := json.Unmarshal([]byte(voucherJSON), &v); err != nil {
			return "", errors.New("invalid voucher JSON: " + err.Error())
		}
		voucher = &v
	}
	c, err := qveil.StartStealthClientSOCKS5(socksListen, guardAddr, serverName, exitAddr, []byte(bridgeSecret), voucher, insecureSkipVerify)
	if err != nil {
		return "", err
	}
	manual = c
	return c.SOCKSAddr, nil
}

// StartStealth3HopVPN connects an unblockable 3-hop uTLS Anti-DPI Stealth Q-Veil circuit on iOS/Android
// (Client -> uTLS Stealth Guard :443 -> Middle -> Exit).
func StartStealth3HopVPN(socksListen, guardAddr, serverName, middleAddr, exitAddr, bridgeSecret, profile, voucherJSON string, insecureSkipVerify bool) (string, error) {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()

	var voucher *qveil.AccessVoucher
	if voucherJSON != "" {
		var v qveil.AccessVoucher
		if err := json.Unmarshal([]byte(voucherJSON), &v); err != nil {
			return "", errors.New("invalid voucher JSON: " + err.Error())
		}
		voucher = &v
	}
	c, err := qveil.StartStealth3HopClientSOCKS5(socksListen, guardAddr, serverName, middleAddr, exitAddr, []byte(bridgeSecret), qveil.StealthFingerprint(profile), voucher, insecureSkipVerify)
	if err != nil {
		return "", err
	}
	manual = c
	return c.SOCKSAddr, nil
}

// StartTUNFromFD attaches an Android VpnService.Builder.establish().detachFd() or iOS utun fd
// directly to the active Q-Veil inner Session via zero-CGO L3 TUNPump (with fail-closed IPv6 drop).
func StartTUNFromFD(fd int) error {
	mu.Lock()
	defer mu.Unlock()
	var vpn *qveil.ClientVPN
	if active != nil && active.VPN != nil {
		vpn = active.VPN
	} else if manual != nil {
		vpn = manual
	}
	if vpn == nil {
		return errors.New("Q-Veil mobile VPN is not connected")
	}
	if activeTUN != nil {
		_ = activeTUN.Close()
		activeTUN = nil
	}
	bridge, err := qveil.StartClientTUNBridgeFromFD(fd, vpn)
	if err != nil {
		return err
	}
	activeTUN = bridge
	return nil
}

// SendIPPacket injects a raw Layer-3 IPv4/IPv6 packet from iOS NEPacketTunnelProvider or Android VpnService
// directly into the active encrypted Q-Veil inner session via the single-reader ClientVPN fast-path.
func SendIPPacket(pkt []byte) error {
	mu.Lock()
	var vpn *qveil.ClientVPN
	if active != nil && active.VPN != nil {
		vpn = active.VPN
	} else if manual != nil {
		vpn = manual
	}
	mu.Unlock()
	if vpn == nil {
		return errors.New("Q-Veil mobile VPN is not connected")
	}
	if len(pkt) < 20 || len(pkt) > 65535 {
		return errors.New("invalid L3 IP packet length")
	}
	return vpn.SendIPPacket(pkt)
}

// RecvIPPacket blocks until the next decrypted Layer-3 IPv4 packet arrives from the active
// Q-Veil ClientVPN via SetPacketHandler (ZERO competing RecvFrame() race!). Non-IPv4 packets
// are dropped fail-closed.
func RecvIPPacket() ([]byte, error) {
	mu.Lock()
	var vpn *qveil.ClientVPN
	if active != nil && active.VPN != nil {
		vpn = active.VPN
	} else if manual != nil {
		vpn = manual
	}
	if vpn == nil {
		mu.Unlock()
		return nil, errors.New("Q-Veil mobile VPN is not connected")
	}
	if rxQueue == nil {
		q := make(chan []byte, 512)
		rxQueue = q
		vpn.SetPacketHandler(func(ipPkt []byte) {
			if len(ipPkt) < 20 || (ipPkt[0]>>4) != 4 {
				return
			}
			select {
			case q <- ipPkt:
			default:
			}
		})
	}
	q := rxQueue
	mu.Unlock()
	pkt, ok := <-q
	if !ok {
		return nil, errors.New("Q-Veil mobile VPN disconnected")
	}
	return pkt, nil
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
			"pqcSuite":   "X25519+HQC-256+ML-KEM-1024 / Ed25519+SLH-DSA+ML-DSA-87",
		})
		return string(b)
	}
	return `{"connected":false,"killSwitch":"ARMED","pqcSuite":"X25519+HQC-256+ML-KEM-1024 / Ed25519+SLH-DSA+ML-DSA-87"}`
}

// StopVPN cleanly tears down the active mobile circuit (fail-closed).
func StopVPN() {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()
}

func stopLocked() {
	if activeTUN != nil {
		_ = activeTUN.Close()
		activeTUN = nil
	}
	if rxQueue != nil {
		if active != nil && active.VPN != nil {
			active.VPN.SetPacketHandler(nil)
		}
		if manual != nil {
			manual.SetPacketHandler(nil)
		}
		close(rxQueue)
		rxQueue = nil
	}
	if active != nil {
		_ = active.Close()
		active = nil
	}
	if manual != nil {
		_ = manual.Close()
		manual = nil
	}
}
