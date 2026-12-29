package qveil

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTSOTCHKEPriceOracleDiscountAndSanityBounds(t *testing.T) {
	// Mock DexScreener with two pools: thin manipulated pool ($0.0001, liq $10) + real pool ($0.05, liq $500k)
	mockDS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"pairs":[
			{"priceUsd":"0.0001","liquidity":{"usd":10}},
			{"priceUsd":"0.05","liquidity":{"usd":500000}}
		]}`))
	}))
	defer mockDS.Close()

	oracle := NewTSOTCHKEPriceOracle("4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump")
	oracle.EndpointURL = mockDS.URL

	// $9.00 pack with 25% coin discount = $6.75; at $0.05/token -> 135 $TSOTCHKE = 135_000_000 base units
	units, tokens, price, err := oracle.QuoteDiscountedUnits(context.Background(), 900, 25)
	if err != nil {
		t.Fatalf("QuoteDiscountedUnits failed: %v", err)
	}
	if price != 0.05 || tokens != 135 || units != 135_000_000 {
		t.Fatalf("unexpected quote: price=%v tokens=%v units=%d", price, tokens, units)
	}

	// Flash-crash outlier below sanity floor must fail closed (never give away passes for pennies)
	badDS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"pairs":[{"priceUsd":"0.00000001","liquidity":{"usd":999999}}]}`))
	}))
	defer badDS.Close()
	oracleBad := NewTSOTCHKEPriceOracle("test")
	oracleBad.EndpointURL = badDS.URL
	oracleBad.FallbackUnits = 0
	if _, err := oracleBad.PriceUSD(context.Background()); err == nil {
		t.Fatalf("expected sanity floor rejection for flash-crash price")
	}
}

func TestBuildKillSwitchPlanValidationAndInjectionDefense(t *testing.T) {
	if _, err := BuildKillSwitchPlan("darwin", "1.2.3.4; rm -rf /", 443); err == nil {
		t.Fatalf("expected invalid/injected guard IP to be rejected")
	}
	planMac, err := BuildKillSwitchPlan("darwin", "34.40.123.203", 8443)
	if err != nil || !strings.Contains(planMac.Rules, "block drop out inet6 all") || !strings.Contains(planMac.Rules, "34.40.123.203 port 8443") {
		t.Fatalf("unexpected macOS kill-switch plan: %+v err=%v", planMac, err)
	}
	planLinux, err := BuildKillSwitchPlan("linux", "34.40.123.203", 8443)
	if err != nil || !strings.Contains(planLinux.Rules, "table inet qveil_killswitch") {
		t.Fatalf("unexpected Linux kill-switch plan: %+v err=%v", planLinux, err)
	}
}

func TestVaultExportImportHTTPAndPricingEndpoint(t *testing.T) {
	// 1. Test /api/vault/export & /api/vault/import round-trip with CSRF token
	dc := NewDesktopController()
	defer dc.Close()
	h := dc.Handler()

	vouchers := []*AccessVoucher{{Epoch: "2026-12", PreparedMessage: []byte("m1"), Signature: []byte("s1")}}
	expBody, _ := json.Marshal(map[string]any{"vouchers": vouchers, "passphrase": "correct-horse-battery-staple"})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9099/api/vault/export", bytes.NewReader(expBody))
	req.Host = "127.0.0.1:9099"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-QVeil-Token", dc.AuthToken())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("vault export HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var expResp struct {
		Count int    `json:"count"`
		Blob  string `json:"blob"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &expResp); err != nil || expResp.Count != 1 || expResp.Blob == "" {
		t.Fatalf("unexpected export response: %s", rec.Body.String())
	}

	impBody, _ := json.Marshal(map[string]any{"blob": expResp.Blob, "passphrase": "correct-horse-battery-staple"})
	req2 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9099/api/vault/import", bytes.NewReader(impBody))
	req2.Host = "127.0.0.1:9099"
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-QVeil-Token", dc.AuthToken())
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("vault import HTTP %d: %s", rec2.Code, rec2.Body.String())
	}
	var impResp struct {
		Count    int              `json:"count"`
		Vouchers []*AccessVoucher `json:"vouchers"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &impResp); err != nil || impResp.Count != 1 || impResp.Vouchers[0].Epoch != "2026-12" {
		t.Fatalf("unexpected import response: %s", rec2.Body.String())
	}

	// 2. Test GET /v1/pricing/tsotchke against mock DexScreener
	mockDS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"pairs":[{"priceUsd":"0.05","liquidity":{"usd":500000}}]}`))
	}))
	defer mockDS.Close()

	iss, _ := NewVoucherIssuer("2026-12", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, err := NewIssuerHTTPServer(iss, auth, nil, &PoWTrialVerifier{Epoch: "2026-12", DifficultyBits: 12}, time.Hour)
	if err != nil {
		t.Fatalf("NewIssuerHTTPServer: %v", err)
	}
	oracle := NewTSOTCHKEPriceOracle("4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump")
	oracle.EndpointURL = mockDS.URL
	srv.PriceOracle = oracle

	req3 := httptest.NewRequest(http.MethodGet, "/v1/pricing/tsotchke", nil)
	rec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("pricing HTTP %d: %s", rec3.Code, rec3.Body.String())
	}
	var pr struct {
		DiscountPct int     `json:"discountPct"`
		SpotUSD     float64 `json:"spotUsd"`
		Packs       []struct {
			ID     string  `json:"id"`
			Tokens float64 `json:"tokens"`
		} `json:"packs"`
	}
	if err := json.Unmarshal(rec3.Body.Bytes(), &pr); err != nil || pr.DiscountPct != 25 || pr.SpotUSD != 0.05 || len(pr.Packs) != 4 || pr.Packs[0].Tokens != 135 {
		t.Fatalf("unexpected pricing response: %s", rec3.Body.String())
	}
}
