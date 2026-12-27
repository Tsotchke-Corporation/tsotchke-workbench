package qveil

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTUNPumpEndToEndAndIPv6Drop(t *testing.T) {
	// Mock TUN device backed by net.Pipe (appSide <-> tunSide)
	appSide, tunSide := net.Pipe()
	defer appSide.Close()

	// Real QIP-01 session (client <-> exit L3NATRouter)
	initID, _ := GenerateScopedIdentity("vpn_client")
	exitID, _ := GenerateScopedIdentity("exit_relay")
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var exitSess *Session
	done := make(chan error, 1)
	go func() {
		var hErr error
		exitSess, hErr = HandshakeResponder(c2, exitID, true)
		done <- hErr
	}()
	clientSess, err := HandshakeInitiator(c1, initID, true)
	if err != nil {
		t.Fatalf("HandshakeInitiator: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("HandshakeResponder: %v", err)
	}

	router := StartL3NATRouter(exitSess, "10.77.0.1", ExitPolicy{AllowLoopback: true})
	defer router.Close()

	pump, err := StartTUNPump(tunSide, clientSess)
	if err != nil {
		t.Fatalf("StartTUNPump: %v", err)
	}
	defer pump.Close()

	// 1. Send IPv6 packet into TUN -> dropped locally before hitting Q-Veil wire
	v6 := make([]byte, 40)
	v6[0] = 0x60
	if _, err := appSide.Write(v6); err != nil {
		t.Fatalf("write ipv6 to tun: %v", err)
	}

	// 2. Send ICMP Echo Request to tunnel gateway 10.77.0.1 -> receive ICMP Echo Reply via TUN!
	ping := BuildIPv4ICMPEcho(net.IPv4(10, 77, 0, 2), net.IPv4(10, 77, 0, 1), 8, 7, 1, []byte("QVEIL-TUN-PING"))
	if _, err := appSide.Write(ping); err != nil {
		t.Fatalf("write icmp to tun: %v", err)
	}
	buf := make([]byte, 2048)
	n, err := appSide.Read(buf)
	if err != nil {
		t.Fatalf("read icmp reply from tun: %v", err)
	}
	if n < 28 || buf[9] != 1 || buf[20] != 0 || !bytes.Contains(buf[:n], []byte("QVEIL-TUN-PING")) {
		t.Fatalf("unexpected ICMP reply from TUN: len=%d proto=%d type=%d", n, buf[9], buf[20])
	}
	if pump.IPv6Dropped.Load() != 1 || pump.TxPackets.Load() < 1 || pump.RxPackets.Load() < 1 {
		t.Fatalf("unexpected TUN counters: ipv6=%d tx=%d rx=%d", pump.IPv6Dropped.Load(), pump.TxPackets.Load(), pump.RxPackets.Load())
	}
}

func TestCaptivePortalDetector(t *testing.T) {
	openSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer openSrv.Close()

	resOpen := DetectCaptivePortal(context.Background(), openSrv.URL)
	if resOpen.Detected {
		t.Fatalf("expected open internet, got captive: %+v", resOpen)
	}

	hotelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://wifi.hotel.example/login", http.StatusFound)
	}))
	defer hotelSrv.Close()

	resCaptive := DetectCaptivePortal(context.Background(), hotelSrv.URL)
	if !resCaptive.Detected || resCaptive.LoginURL != "https://wifi.hotel.example/login" {
		t.Fatalf("expected captive portal redirect, got: %+v", resCaptive)
	}
}

func TestEncryptedVoucherVaultBackup(t *testing.T) {
	vouchers := []*AccessVoucher{
		{Epoch: "2026-12", PreparedMessage: []byte("msg1"), Signature: []byte("sig1")},
		{Epoch: "2027-01", PreparedMessage: []byte("msg2"), Signature: []byte("sig2")},
	}
	blob, err := SealVoucherVault(vouchers, "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("SealVoucherVault: %v", err)
	}
	if bytes.Contains(blob, []byte("2026-12")) {
		t.Fatalf("sealed vault leaked plaintext epoch!")
	}
	if _, err := OpenVoucherVault(blob, "wrong-passphrase-123"); err == nil {
		t.Fatalf("expected wrong passphrase to fail")
	}
	got, err := OpenVoucherVault(blob, "correct-horse-battery-staple")
	if err != nil || len(got) != 2 || got[0].Epoch != "2026-12" || got[1].Epoch != "2027-01" {
		t.Fatalf("OpenVoucherVault mismatch: got=%+v err=%v", got, err)
	}
}
