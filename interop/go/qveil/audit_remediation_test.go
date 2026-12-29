package qveil

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAuditRemediation_DesktopControllerCSRFAndSSRF(t *testing.T) {
	ctrl := NewDesktopController()
	defer ctrl.Close()
	h := ctrl.Handler()

	// 1. Honest kill-switch status (not claiming ARMED when OS rules are manual)
	st := ctrl.Status()
	if ks, _ := st["killSwitch"].(string); strings.Contains(ks, "ARMED (fail-closed)") {
		t.Fatalf("expected honest manual kill-switch status, got %q", ks)
	}

	// 2. Reject unauthenticated POST /api/disconnect (CSRF defense)
	req := httptest.NewRequest(http.MethodPost, "/api/disconnect", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing X-QVeil-Token, got %d", rec.Code)
	}

	// 3. Reject cross-origin POST even with token
	req2 := httptest.NewRequest(http.MethodPost, "/api/disconnect", nil)
	req2.Header.Set("Origin", "https://evil.example")
	req2.Header.Set("X-QVeil-Token", ctrl.AuthToken())
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", rec2.Code)
	}

	// 4. Accept loopback POST with valid per-launch token
	req3 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9099/api/disconnect", nil)
	req3.Host = "127.0.0.1:9099"
	req3.Header.Set("Origin", "http://127.0.0.1:9099")
	req3.Header.Set("X-QVeil-Token", ctrl.AuthToken())
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid CSRF token, got %d: %s", rec3.Code, rec3.Body.String())
	}

	// 5. Block Whisper RelayURL SSRF targeting cloud metadata IP
	ssrfBody := `{"message":"hi","relayUrl":"http://169.254.169.254/latest/meta-data"}`
	req4 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9099/api/whisper/send", bytes.NewBufferString(ssrfBody))
	req4.Host = "127.0.0.1:9099"
	req4.Header.Set("Content-Type", "application/json")
	req4.Header.Set("X-QVeil-Token", ctrl.AuthToken())
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for metadata SSRF relayUrl, got %d: %s", rec4.Code, rec4.Body.String())
	}
}

func TestAuditRemediation_StealthAndRateLimiterAndKillSwitch(t *testing.T) {
	// 1. QUIC ALPN must be standard HTTP/3 "h3" (no cleartext "h3-qveil" fingerprint)
	if QuicALPN != "h3" {
		t.Fatalf("expected QuicALPN == 'h3', got %q", QuicALPN)
	}

	// 2. IPRateLimiter must never store raw IP strings in RAM
	rl := NewIPRateLimiter(10, 10)
	if !rl.Allow("203.0.113.42:54321") {
		t.Fatal("expected first request allowed")
	}
	rl.mu.Lock()
	for k := range rl.buckets {
		if strings.Contains(k, "203.0.113.42") {
			rl.mu.Unlock()
			t.Fatalf("raw client IP leaked in rate limiter map key: %q", k)
		}
	}
	rl.mu.Unlock()

	// 3. KillSwitch Linux nftables has input chain + Windows uses valid PowerShell New-NetFirewallRule
	cfg := KillSwitchConfig{GuardIP: "198.51.100.10", GuardPort: 443, Transport: "tcp", TunInterface: "qveil0"}
	nft, err := GenerateLinuxNftablesRules(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(nft, "chain input") || !strings.Contains(nft, "ct state established,related accept") {
		t.Fatalf("expected nftables input chain, got:\n%s", nft)
	}
	win, err := GenerateWindowsFirewallRules(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(win, `interface="`) || !strings.Contains(win, "New-NetFirewallRule") {
		t.Fatalf("expected valid PowerShell New-NetFirewallRule for Windows TUN, got:\n%s", win)
	}
}
