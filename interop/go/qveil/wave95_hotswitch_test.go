package qveil

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestWave95DirectoryMemCacheAvoidsSecondRoundTrip(t *testing.T) {
	auth, err := GenerateScopedIdentity("test-authority")
	if err != nil {
		t.Fatalf("NewScopedIdentity: %v", err)
	}
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&rsaPriv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	now := time.Now().UTC()
	payload := DirectoryPayload{
		Version:         "1",
		Epoch:           now.Format("2006-01"),
		IssuedAtUnix:    now.Unix(),
		ExpiresAtUnix:   now.Add(2 * time.Hour).Unix(),
		IssuerRSAPubDER: base64.StdEncoding.EncodeToString(pubDER),
	}
	signed, err := SignDirectory(payload, auth)
	if err != nil {
		t.Fatalf("SignDirectory: %v", err)
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(signed)
	}))
	defer srv.Close()

	// First call fetches over HTTP and populates RAM cache.
	sd1, pub1, err := FetchVerifiedDirectoryCached(context.Background(), srv.Client(), srv.URL, auth.Public().IDHex)
	if err != nil || sd1 == nil || pub1 == nil {
		t.Fatalf("first FetchVerifiedDirectoryCached failed: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 HTTP hit, got %d", hits.Load())
	}

	// Second call must hit RAM cache with 0 additional HTTP round-trips.
	sd2, pub2, err := FetchVerifiedDirectoryCached(context.Background(), srv.Client(), srv.URL, auth.Public().IDHex)
	if err != nil || sd2 == nil || pub2 == nil {
		t.Fatalf("second FetchVerifiedDirectoryCached failed: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected RAM cache hit (1 total HTTP hit), got %d", hits.Load())
	}
}

func TestWave95PrefetchedVoucherPopSemantics(t *testing.T) {
	dc := NewDesktopController()
	nowEpoch := time.Now().UTC().Format("2006-01")
	v := &AccessVoucher{Epoch: nowEpoch}
	dc.prefetchMu.Lock()
	dc.prefetchedVoucher = v
	dc.prefetchIssuer = "https://vpn.tsotchke.net"
	dc.prefetchMu.Unlock()

	if got := dc.popPrefetchedVoucher("https://other.example"); got != nil {
		t.Fatalf("expected nil for mismatched issuer, got %+v", got)
	}
	if got := dc.popPrefetchedVoucher("https://vpn.tsotchke.net"); got != v {
		t.Fatalf("expected prefetched voucher on matching issuer, got %+v", got)
	}
	if got := dc.popPrefetchedVoucher("https://vpn.tsotchke.net"); got != nil {
		t.Fatalf("expected nil on second pop, got %+v", got)
	}

	// Stale epoch must be rejected.
	dc.prefetchMu.Lock()
	dc.prefetchedVoucher = &AccessVoucher{Epoch: "1999-01"}
	dc.prefetchIssuer = "https://vpn.tsotchke.net"
	dc.prefetchMu.Unlock()
	if got := dc.popPrefetchedVoucher("https://vpn.tsotchke.net"); got != nil {
		t.Fatalf("expected nil for stale epoch voucher, got %+v", got)
	}
}

func TestWave95CancelGenIsolation(t *testing.T) {
	dc := NewDesktopController()
	_, c1 := context.WithCancel(context.Background())
	_, c2 := context.WithCancel(context.Background())
	g1 := dc.setActiveCancel(c1)
	g2 := dc.setActiveCancel(c2)
	// Clearing older generation g1 must NOT wipe out newer generation g2.
	dc.clearActiveCancel(g1)
	dc.cancelMu.Lock()
	stillSet := dc.activeCancel != nil && dc.activeCancelGen == g2
	dc.cancelMu.Unlock()
	if !stillSet {
		t.Fatalf("clearing older cancel gen %d clobbered newer gen %d", g1, g2)
	}
	dc.clearActiveCancel(g2)
}
