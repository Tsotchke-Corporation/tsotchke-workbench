package qveil

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestThreeHopQUICPostQuantumVPNEndToEnd(t *testing.T) {
	// Target HTTP server on loopback
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("QVEIL-3HOP-QUIC-OK"))
	}))
	defer target.Close()

	// Hop 1: QUIC/UDP Guard
	guard, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatalf("StartGuardQuic: %v", err)
	}
	defer guard.Close()

	// Hop 2: QUIC/UDP Middle Relay (zero TCP anywhere in the mesh!)
	middle, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatalf("StartGuardQuic middle: %v", err)
	}
	defer middle.Close()

	// Hop 3: QUIC/UDP Exit Node (allowing loopback for local test server)
	exitNode, err := StartExitQuic("127.0.0.1:0", ExitPolicy{AllowLoopback: true, BlockSMTPPort25: true}, true)
	if err != nil {
		t.Fatalf("StartExitQuic: %v", err)
	}
	defer exitNode.Close()

	// Client builds 3-hop pure-QUIC/UDP circuit with pinned identities on all 3 hops!
	vpn, err := StartClient3HopSOCKS5Quic(
		context.Background(),
		"127.0.0.1:0",
		guard.Addr,
		middle.Addr,
		exitNode.Addr,
		ThreeHopOptions{
			PadCells:          true,
			PinnedGuardIDHex:  guard.Identity.IDHex,
			PinnedMiddleIDHex: middle.Identity.IDHex,
			PinnedExitIDHex:   exitNode.Identity.IDHex,
		},
	)
	if err != nil {
		t.Fatalf("StartClient3HopSOCKS5Quic: %v", err)
	}
	defer vpn.Close()

	proxyURL, _ := url.Parse("socks5h://" + vpn.Listener.Addr().String())
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   10 * time.Second,
	}
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("3-hop QUIC HTTP request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "QVEIL-3HOP-QUIC-OK" {
		t.Fatalf("unexpected 3-hop QUIC response: %q", string(body))
	}

	// Adversarial: mismatched Middle pin MUST fail closed!
	if _, err := StartClient3HopSOCKS5Quic(
		context.Background(),
		"127.0.0.1:0",
		guard.Addr,
		middle.Addr,
		exitNode.Addr,
		ThreeHopOptions{
			PadCells:          true,
			PinnedMiddleIDHex: "0000000000000000000000000000000000000000000000000000000000000000",
		},
	); err == nil {
		t.Fatal("SECURITY FAILURE: 3-hop QUIC accepted mismatched Middle identity pin!")
	}
}
