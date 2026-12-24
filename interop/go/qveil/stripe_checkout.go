package qveil

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// StripePlan defines a commercial Q-Veil / Zero-Knowledge Inference SKU for Stripe Checkout.
type StripePlan struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	AmountCents  int64  `json:"amountCents"`
	Currency     string `json:"currency"`
	VoucherQuota int    `json:"voucherQuota"`
}

// DefaultStripePlans are the official commercial Q-Veil VPN & Zero-Knowledge Inference SKUs.
var DefaultStripePlans = map[string]StripePlan{
	"vpn_monthly": {
		ID:           "vpn_monthly",
		Name:         "Q-Veil VPN — 1 Month (5 Devices)",
		Description:  "Unblockable uTLS 3-Hop Stealth + Zero-Lattice-SPOF PQC (HQC-256 + SLH-DSA + ML-KEM-1024 + ML-DSA-87) + 10 RFC 9474 Blind Vouchers",
		AmountCents:  900,
		Currency:     "usd",
		VoucherQuota: 10,
	},
	"vpn_yearly": {
		ID:           "vpn_yearly",
		Name:         "Q-Veil VPN — 1 Year (5 Devices)",
		Description:  "Full year of Q-Veil VPN across macOS, Linux, Windows, iOS & Android + 32 RFC 9474 Blind Vouchers",
		AmountCents:  9000,
		Currency:     "usd",
		VoucherQuota: 32,
	},
	"zk_pack_10": {
		ID:           "zk_pack_10",
		Name:         "Zero-Knowledge LLM Inference Pack ($10)",
		Description:  "10 unlinkable RFC 9474 Blind Vouchers for api.tsotchke.ai/v1 with 256-byte uniform SSE padding",
		AmountCents:  1000,
		Currency:     "usd",
		VoucherQuota: 10,
	},
	"zk_pack_50": {
		ID:           "zk_pack_50",
		Name:         "Zero-Knowledge LLM Inference Pro Pack ($50)",
		Description:  "32 unlinkable RFC 9474 Blind Vouchers for api.tsotchke.ai/v1 + Q-Veil VPN access",
		AmountCents:  5000,
		Currency:     "usd",
		VoucherQuota: 32,
	},
}

var stripeSessionIDPattern = regexp.MustCompile(`^cs_(live|test)_[a-zA-Z0-9_]{8,128}$`)

func (s *IssuerHTTPServer) stripeBaseURL() string {
	if s.StripeAPIBase != "" {
		return strings.TrimRight(s.StripeAPIBase, "/")
	}
	return "https://api.stripe.com"
}

func (s *IssuerHTTPServer) publicOrigin(r *http.Request) string {
	if s.PublicURL != "" {
		return strings.TrimRight(s.PublicURL, "/")
	}
	scheme := "https"
	if r.TLS == nil && (strings.HasPrefix(r.Host, "127.0.0.1") || strings.HasPrefix(r.Host, "localhost")) {
		scheme = "http"
	}
	if xf := r.Header.Get("X-Forwarded-Proto"); xf == "https" || xf == "http" {
		scheme = xf
	}
	return scheme + "://" + r.Host
}

// handleStripeCheckout creates a real Stripe Checkout Session via Stripe REST API
// (zero third-party SDK needed) and returns the hosted checkout URL.
func (s *IssuerHTTPServer) handleStripeCheckout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.StripeAPIKey == "" || len(s.StripeReceiptSecret) < 16 {
		http.Error(w, "Stripe Checkout is not configured yet (set STRIPE_SECRET_KEY and QVEIL_STRIPE_SECRET)", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		PlanID string `json:"planId"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	plan, ok := DefaultStripePlans[req.PlanID]
	if !ok {
		http.Error(w, "unknown planId (valid: vpn_monthly, vpn_yearly, zk_pack_10, zk_pack_50)", http.StatusBadRequest)
		return
	}

	origin := s.publicOrigin(r)
	form := url.Values{}
	form.Set("mode", "payment")
	form.Set("success_url", origin+"/checkout/success?session_id={CHECKOUT_SESSION_ID}")
	form.Set("cancel_url", origin+"/?checkout=canceled")
	form.Set("line_items[0][quantity]", "1")
	form.Set("line_items[0][price_data][currency]", plan.Currency)
	form.Set("line_items[0][price_data][unit_amount]", strconv.FormatInt(plan.AmountCents, 10))
	form.Set("line_items[0][price_data][product_data][name]", plan.Name)
	form.Set("line_items[0][price_data][product_data][description]", plan.Description)
	form.Set("line_items[0][price_data][product_data][tax_code]", "txcd_10103001")
	form.Set("metadata[plan_id]", plan.ID)
	form.Set("metadata[voucher_quota]", strconv.Itoa(plan.VoucherQuota))

	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.stripeBaseURL()+"/v1/checkout/sessions", strings.NewReader(form.Encode()))
	if err != nil {
		http.Error(w, "build stripe request failed", http.StatusInternalServerError)
		return
	}
	httpReq.Header.Set("Authorization", "Bearer "+s.StripeAPIKey)
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		http.Error(w, "stripe API unreachable: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		http.Error(w, fmt.Sprintf("stripe API error (%d): %s", resp.StatusCode, string(raw)), http.StatusBadGateway)
		return
	}
	var session struct {
		ID  string `json:"id"`
		URL string `json:"url"`
	}
	if err := json.Unmarshal(raw, &session); err != nil || session.URL == "" {
		http.Error(w, "stripe returned invalid checkout session", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":           true,
		"sessionId":    session.ID,
		"url":          session.URL,
		"planId":       plan.ID,
		"voucherQuota": plan.VoucherQuota,
	})
}

// handleStripeSessionVerify verifies a completed Stripe Checkout session directly with Stripe's API
// and issues the signed HMAC payment receipt so /checkout/success can auto-mint blind vouchers in-browser.
func (s *IssuerHTTPServer) handleStripeSessionVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.StripeAPIKey == "" || len(s.StripeReceiptSecret) < 16 {
		http.Error(w, "Stripe not configured", http.StatusServiceUnavailable)
		return
	}
	sessionID := strings.TrimSpace(r.URL.Query().Get("session_id"))
	if !stripeSessionIDPattern.MatchString(sessionID) {
		http.Error(w, "invalid Stripe checkout session_id", http.StatusBadRequest)
		return
	}

	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, s.stripeBaseURL()+"/v1/checkout/sessions/"+url.PathEscape(sessionID), nil)
	if err != nil {
		http.Error(w, "build stripe request failed", http.StatusInternalServerError)
		return
	}
	httpReq.Header.Set("Authorization", "Bearer "+s.StripeAPIKey)

	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		http.Error(w, "stripe API unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode != http.StatusOK {
		http.Error(w, "stripe session lookup failed", http.StatusBadGateway)
		return
	}
	var session struct {
		ID            string            `json:"id"`
		Status        string            `json:"status"`
		PaymentStatus string            `json:"payment_status"`
		Metadata      map[string]string `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &session); err != nil || session.ID != sessionID {
		http.Error(w, "invalid stripe session payload", http.StatusBadGateway)
		return
	}
	if session.PaymentStatus != "paid" {
		http.Error(w, "checkout session is not paid yet", http.StatusPaymentRequired)
		return
	}
	quota := s.DefaultStripeQuota
	if quota < 1 || quota > 32 {
		quota = 10
	}
	if q, err := strconv.Atoi(session.Metadata["voucher_quota"]); err == nil && q >= 1 && q <= 32 {
		quota = q
	}
	signedReceipt := SignStripeReceipt(s.StripeReceiptSecret, session.ID, quota)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":             true,
		"sessionId":      session.ID,
		"voucherQuota":   quota,
		"paymentReceipt": signedReceipt,
	})
}

func (s *IssuerHTTPServer) handleCheckoutSuccess(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_, _ = w.Write([]byte(checkoutSuccessHTML))
}

const checkoutSuccessHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Payment Confirmed — Minting Your Unlinkable Q-Veil Vouchers</title>
<style>
  body { font-family:ui-sans-serif,system-ui,sans-serif; background:#0a0d14; color:#e6edf7; max-width:760px; margin:2.5rem auto; padding:0 1.2rem; line-height:1.65; }
  .card { background:#111624; border:1px solid #1f2a44; border-radius:14px; padding:1.5rem; margin:1rem 0; }
  button { cursor:pointer; border:0; border-radius:8px; padding:.75rem 1.25rem; font-weight:600; font-size:.95rem; background:#22d3ee; color:#042f2e; }
  code { background:#0c111d; padding:.15rem .45rem; border-radius:6px; color:#7dd3fc; }
  a { color:#38bdf8; }
</style>
</head>
<body>
  <div class="card">
    <h1>Payment Confirmed</h1>
    <p id="status" style="color:#94a3b8;">Verifying Stripe Checkout session and blinding your unlinkable RFC 9474 vouchers locally in your browser...</p>
    <div id="actions" style="display:none;margin-top:1rem;">
      <button onclick="downloadNow()">Download qveil-vouchers.json</button>
      <p style="font-size:.85rem;color:#94a3b8;margin-top:.75rem;">Save this file securely. Because RFC 9474 vouchers are cryptographically unlinkable, Tsotchke cannot recover lost vouchers.</p>
    </div>
    <p style="margin-top:1.25rem;"><a href="/">&larr; Return to Q-Veil Issuer</a></p>
  </div>
<script>` + BrowserRFC9474JS + `
let vouchers = [];
function downloadNow() {
  const blob = new Blob([JSON.stringify(vouchers, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'qveil-vouchers.json';
  a.click();
}
(async () => {
  const st = document.getElementById('status');
  const params = new URLSearchParams(location.search);
  const sid = params.get('session_id');
  if (!sid) { st.style.color='#f87171'; st.textContent = 'Missing Stripe session_id.'; return; }
  try {
    st.textContent = '1/4 Verifying paid Stripe Checkout session...';
    const vr = await fetch('/v1/billing/stripe-session?session_id=' + encodeURIComponent(sid));
    if (!vr.ok) throw new Error(await vr.text());
    const verified = await vr.json();

    st.textContent = '2/4 Fetching signed directory & issuer RSA public key...';
    const dir = await fetch('/v1/directory').then(r => r.json());
    const pubDer = dir.payload.issuerRsaPubDer;

    st.textContent = '3/4 Blinding ' + verified.voucherQuota + ' vouchers locally in your browser (RFC 9474)...';
    const pending = [];
    for (let i = 0; i < verified.voucherQuota; i++) pending.push(await QVeilRFC9474.blindVoucher(pubDer));

    st.textContent = '4/4 Blind-signing and locally unblinding...';
    const bs = await fetch('/v1/vouchers/blind-sign', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ paymentReceipt: verified.paymentReceipt, blindedMessages: pending.map(p => p.blindedMessageB64) })
    });
    if (!bs.ok) throw new Error(await bs.text());
    const signed = await bs.json();
    vouchers = signed.blindSignatures.map((sig, i) => QVeilRFC9474.finalizeVoucher(signed.epoch, pending[i], sig));

    st.style.color = '#34d399';
    st.textContent = 'SUCCESS! ' + vouchers.length + ' unlinkable RFC 9474 vouchers minted and verified locally (epoch ' + signed.epoch + ').';
    document.getElementById('actions').style.display = 'block';
  } catch (err) {
    st.style.color = '#f87171';
    st.textContent = 'Auto-mint failed: ' + err.message;
  }
})();
</script>
</body>
</html>`
