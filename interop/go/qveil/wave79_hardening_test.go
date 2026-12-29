package qveil

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestWave79GracefulRelayDrainingAndKillSwitchAndAuthToken(t *testing.T) {
	// 1. Verify Draining relays are skipped by both SelectTwoHopCircuit and SelectFastestTwoHopCircuit.
	g1, err := GenerateScopedIdentity("guard-1")
	if err != nil {
		t.Fatal(err)
	}
	g2, err := GenerateScopedIdentity("guard-2")
	if err != nil {
		t.Fatal(err)
	}
	x1, err := GenerateScopedIdentity("exit-1")
	if err != nil {
		t.Fatal(err)
	}
	dir := &DirectoryPayload{
		Relays: []RelayDescriptor{
			{Role: "guard", Addr: "10.0.0.1:8443", Jurisdiction: "US", ASN: 100, Draining: true, Identity: g1.Public()},
			{Role: "guard", Addr: "10.0.0.2:8443", Jurisdiction: "DE", ASN: 200, Draining: false, Identity: g2.Public()},
			{Role: "exit", Addr: "10.0.0.3:8443", Jurisdiction: "CH", ASN: 300, Draining: false, Identity: x1.Public()},
		},
	}
	g, x, err := SelectTwoHopCircuit(dir, "US", "CH")
	if err != nil {
		t.Fatalf("SelectTwoHopCircuit failed: %v", err)
	}
	if g.Addr != "10.0.0.2:8443" || x.Addr != "10.0.0.3:8443" {
		t.Fatalf("expected non-draining DE->CH pair, got %s -> %s", g.Addr, x.Addr)
	}

	gFast, xFast, err := selectFastestTwoHopWithProber(context.Background(), dir, "US", "CH", func(_ context.Context, addr string) (time.Duration, bool) {
		return 10 * time.Millisecond, true
	})
	if err != nil {
		t.Fatalf("selectFastestTwoHopWithProber failed: %v", err)
	}
	if gFast.Addr != "10.0.0.2:8443" || xFast.Addr != "10.0.0.3:8443" {
		t.Fatalf("fastest selector picked draining relay: %s -> %s", gFast.Addr, xFast.Addr)
	}

	// If all guards are draining, selection MUST fail closed.
	dir.Relays[1].Draining = true
	if _, _, err := SelectTwoHopCircuit(dir, "", ""); err == nil {
		t.Fatal("expected fail-closed error when all guards are draining")
	}

	// 2. Verify upgraded Mullvad-grade kill-switch rules allow 443 + 8444 raw-UDP fast-path.
	for _, tc := range []struct {
		goos string
		want []string
	}{
		{"darwin", []string{"port 8443", "port { 443, 8444 }", "224.0.0.251 port 5353", "block drop out inet6 all"}},
		{"linux", []string{"tcp dport { 8443, 443 }", "udp dport { 8443, 443, 8444 }", "oifname \"qveil0\" accept"}},
		{"windows", []string{"8443,443,8444"}},
	} {
		plan, err := BuildKillSwitchPlan(tc.goos, "35.232.96.100", 8443)
		if err != nil {
			t.Fatalf("BuildKillSwitchPlan(%s): %v", tc.goos, err)
		}
		for _, sub := range tc.want {
			if !strings.Contains(plan.Rules, sub) {
				t.Fatalf("%s kill-switch rules missing %q:\n%s", tc.goos, sub, plan.Rules)
			}
		}
		if tc.goos == "linux" && strings.Contains(plan.Rules, "ct state established") {
			t.Fatalf("linux kill-switch must not leak pre-VPN ct state established")
		}
	}

	// 3. Verify QVEIL_AUTH_TOKEN inheritance for native Android/macOS/Windows parent apps.
	const wantTok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	t.Setenv("QVEIL_AUTH_TOKEN", wantTok)
	dc := NewDesktopController()
	if dc.AuthToken() != wantTok {
		t.Fatalf("AuthToken() = %q, want %q", dc.AuthToken(), wantTok)
	}
}
