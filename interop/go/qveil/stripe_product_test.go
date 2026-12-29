package qveil

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// The account also receives Selene checkouts. Both fulfillment routes must
// agree on the product and the grant, including when a webhook is delayed.
func TestStripeCheckoutProductBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(map[string]any, map[string]string)
		want   int
	}{
		{"monthly", nil, 30},
		{"yearly", func(o map[string]any, m map[string]string) {
			m["plan_id"], m["voucher_quota"], o["amount_total"] = "vpn_yearly", "365", 7900
		}, 365},
		{"paid Selene credits", func(o map[string]any, m map[string]string) {
			o["metadata"] = map[string]string{"application": "selene", "userId": "user-1", "type": "credit_purchase", "packageId": "starter", "credits": "10"}
			o["amount_total"] = 1000
		}, 0},
		{"wrong app with matching plan", func(_ map[string]any, m map[string]string) { m["application"] = "selene" }, 0},
		{"untagged", func(_ map[string]any, m map[string]string) { delete(m, "application") }, 0},
		{"missing metadata", func(o map[string]any, _ map[string]string) { delete(o, "metadata") }, 0},
		{"unknown plan", func(_ map[string]any, m map[string]string) { m["plan_id"] = "other" }, 0},
		{"wrong quota", func(_ map[string]any, m map[string]string) { m["voucher_quota"] = "365" }, 0},
		{"missing quota", func(_ map[string]any, m map[string]string) { delete(m, "voucher_quota") }, 0},
		{"wrong amount", func(o map[string]any, _ map[string]string) { o["amount_total"] = 899 }, 0},
		{"wrong currency", func(o map[string]any, _ map[string]string) { o["currency"] = "cad" }, 0},
		{"open", func(o map[string]any, _ map[string]string) { o["status"] = "open" }, 0},
		{"unpaid", func(o map[string]any, _ map[string]string) { o["payment_status"] = "unpaid" }, 0},
		{"recurring", func(o map[string]any, _ map[string]string) { o["mode"] = "subscription" }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const id = "cs_test_local_qveil_grant"
			meta := map[string]string{"application": "qveil", "plan_id": "vpn_monthly", "voucher_quota": "30"}
			object := map[string]any{"id": id, "object": "checkout.session", "status": "complete", "mode": "payment", "payment_status": "paid", "currency": "usd", "amount_total": 900, "metadata": meta}
			if tc.change != nil {
				tc.change(object, meta)
			}
			stripe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/checkout/sessions/"+id {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(object)
			}))
			defer stripe.Close()
			s := &IssuerHTTPServer{StripeAPIBase: stripe.URL, StripeAPIKey: "sk_test_local", StripeWebhookSecret: []byte("whsec_local_webhook"), StripeReceiptSecret: []byte("local-receipt-fixture-only"), webhookEvents: make(map[string]struct{})}
			body, err := json.Marshal(map[string]any{"id": "evt_local", "type": "checkout.session.completed", "data": map[string]any{"object": object}})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/v1/billing/stripe-webhook", bytes.NewReader(body))
			req.Header.Set("Stripe-Signature", SignStripeWebhookForTest(body, s.StripeWebhookSecret, time.Now().UTC()))
			hook := httptest.NewRecorder()
			s.handleStripeWebhook(hook, req)
			direct := httptest.NewRecorder()
			s.handleStripeSessionVerify(direct, httptest.NewRequest(http.MethodGet, "/v1/billing/stripe-session?session_id="+id, nil))
			if hook.Code != 200 {
				t.Fatalf("webhook status %d", hook.Code)
			}
			if tc.want == 0 {
				var ignored struct {
					Ignored        bool
					PaymentReceipt string
				}
				if err := json.Unmarshal(hook.Body.Bytes(), &ignored); err != nil || !ignored.Ignored || ignored.PaymentReceipt != "" || len(s.webhookEvents) != 0 {
					t.Error("unowned or invalid checkout was not ignored by webhook")
				}
				if direct.Code < 400 || direct.Code >= 500 || bytes.Contains(direct.Body.Bytes(), []byte("paymentReceipt")) {
					t.Error("unowned or invalid checkout was accepted by session lookup")
				}
				return
			}
			for route, out := range map[string]*httptest.ResponseRecorder{"webhook": hook, "lookup": direct} {
				var res struct {
					PaymentReceipt string
					VoucherQuota   int
				}
				if err := json.Unmarshal(out.Body.Bytes(), &res); err != nil || out.Code != 200 || res.VoucherQuota != tc.want || res.PaymentReceipt != SignStripeReceipt(s.StripeReceiptSecret, id, tc.want) {
					t.Errorf("%s did not issue the expected %s-pass receipt", route, strconv.Itoa(tc.want))
				}
			}
		})
	}
}
