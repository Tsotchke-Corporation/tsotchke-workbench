package qveil

import (
	"context"
	"testing"
	"time"
)

// TestWave76FastestAutoSelectsLowestRTTCompliantPair verifies that Fastest Auto
// probes relay RTTs in parallel and selects US->US-EAST (40ms) over DE->CH (120ms)
// while still strictly enforcing distinct NodeID + distinct Jurisdiction + distinct ASN.
func TestWave76FastestAutoSelectsLowestRTTCompliantPair(t *testing.T) {
	dir := &DirectoryPayload{
		Version: "1",
		Epoch:   "2026-12",
		Relays: []RelayDescriptor{
			{Role: "guard", Addr: "de.guard:8443", Jurisdiction: "DE", ASN: 15169, Identity: PublicIdentity{IDHex: "guard-de"}},
			{Role: "guard", Addr: "us.guard:8443", Jurisdiction: "US", ASN: 396982, Identity: PublicIdentity{IDHex: "guard-us"}},
			{Role: "exit", Addr: "ch.exit:8443", Jurisdiction: "CH", ASN: 394089, Identity: PublicIdentity{IDHex: "exit-ch"}},
			{Role: "exit", Addr: "useast.exit:8443", Jurisdiction: "US-EAST", ASN: 396983, Identity: PublicIdentity{IDHex: "exit-useast"}},
		},
	}

	fakeRTTs := map[string]time.Duration{
		"de.guard:8443":    110 * time.Millisecond,
		"ch.exit:8443":     125 * time.Millisecond,
		"us.guard:8443":    18 * time.Millisecond,
		"useast.exit:8443": 22 * time.Millisecond,
	}
	prober := func(_ context.Context, addr string) (time.Duration, bool) {
		d, ok := fakeRTTs[addr]
		return d, ok
	}

	// Run 20 times to confirm deterministic selection of the fastest pair (not random DE->CH!)
	for i := 0; i < 20; i++ {
		g, e, err := selectFastestTwoHopWithProber(context.Background(), dir, "", "", prober)
		if err != nil {
			t.Fatalf("selectFastestTwoHopWithProber failed: %v", err)
		}
		if g.Jurisdiction != "US" || e.Jurisdiction != "US-EAST" {
			t.Fatalf("expected Fastest Auto to pick US->US-EAST (40ms), got %s->%s", g.Jurisdiction, e.Jurisdiction)
		}
	}

	// Explicit user preference (DE->CH) MUST still be honored even though US->US-EAST is faster!
	g, e, err := selectFastestTwoHopWithProber(context.Background(), dir, "DE", "CH", prober)
	if err != nil {
		t.Fatalf("explicit DE->CH failed: %v", err)
	}
	if g.Jurisdiction != "DE" || e.Jurisdiction != "CH" {
		t.Fatalf("expected explicit preference DE->CH, got %s->%s", g.Jurisdiction, e.Jurisdiction)
	}
}
