package qveil

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWave134StripeBillingPortalAndDiscoveryEndpoints(t *testing.T) {
	mockStripe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/subscriptions/sub_portal_test_12345":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"sub_portal_test_12345","customer":"cus_portal_999999"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/billing_portal/sessions":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			if r.FormValue("customer") != "cus_portal_999999" {
				http.Error(w, "unexpected customer", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"bps_test_1","url":"https://billing.stripe.com/p/session/test_live_portal"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockStripe.Close()

	epoch := "2027-01"
	iss, err := NewVoucherIssuer(epoch, 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer: %v", err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}
	pow := &PoWTrialVerifier{Epoch: epoch, DifficultyBits: 10, TrialQuota: 3, ChallengeSecret: []byte("test-pow-secret-32bytes-minimum!")}
	srv, err := NewIssuerHTTPServer(iss, auth, nil, pow, time.Hour)
	if err != nil {
		t.Fatalf("NewIssuerHTTPServer: %v", err)
	}
	srv.StripeAPIKey = "sk_test_portal_secret"
	srv.StripeAPIBase = mockStripe.URL
	srv.PublicURL = "https://vpn.tsotchke.net"

	rawKey, err := GenerateAccessKey()
	if err != nil {
		t.Fatalf("GenerateAccessKey: %v", err)
	}
	now := time.Now().UTC()
	if err := srv.Subscriptions.Upsert(SubscriptionRecord{
		KeyHash:     HashAccessKey(rawKey),
		StripeSubID: "sub_portal_test_12345",
		PlanID:      "pro_monthly",
		Tier:        TierPro,
		Status:      SubStatusActive,
		ActiveUntil: now.Add(30 * 24 * time.Hour),
		Epoch:       epoch,
		MonthlyCap:  300,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Valid Access Key opens Stripe Billing Portal session
	body, _ := json.Marshal(map[string]string{"accessKey": rawKey})
	resp, err := http.Post(ts.URL+"/v1/billing/portal-session", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /v1/billing/portal-session: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var portalOut struct {
		URL    string `json:"url"`
		Tier   string `json:"tier"`
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&portalOut); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !strings.HasPrefix(portalOut.URL, "https://billing.stripe.com/") || portalOut.Tier != TierPro {
		t.Fatalf("unexpected portal response: %+v", portalOut)
	}

	// 2. Invalid/unknown Access Key rejected fail-closed
	badBody, _ := json.Marshal(map[string]string{"accessKey": "QV-AAAA-BBBB-CCCC-DDDD"})
	badResp, err := http.Post(ts.URL+"/v1/billing/portal-session", "application/json", bytes.NewReader(badBody))
	if err != nil {
		t.Fatalf("bad key request: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown key, got %d", badResp.StatusCode)
	}

	// 3. Discovery & self-service endpoints (/billing, /llms.txt, /robots.txt, /sitemap.xml)
	for _, tc := range []struct {
		path    string
		wantSub string
	}{
		{"/billing", `type="password"`},
		{"/llms.txt", "Q-Veil Suite by Tsotchke Corporation"},
		{"/robots.txt", "Sitemap: https://vpn.tsotchke.net/sitemap.xml"},
		{"/sitemap.xml", "https://vpn.tsotchke.net/billing"},
	} {
		r, err := http.Get(ts.URL + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d", tc.path, r.StatusCode)
		}
		if !strings.Contains(buf.String(), tc.wantSub) {
			t.Fatalf("GET %s missing %q", tc.path, tc.wantSub)
		}
	}
}
