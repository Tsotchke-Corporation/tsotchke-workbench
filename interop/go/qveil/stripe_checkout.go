package qveil

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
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
// 1 Blind Pass = 1 unlinkable VPN session or 1 Zero-Knowledge AI inference request.
var DefaultStripePlans = map[string]StripePlan{
	"vpn_monthly": {
		ID:           "vpn_monthly",
		Name:         "Q-Veil VPN Monthly (60 Blind Passes + ZK-AI Starter)",
		Description:  "60 unlinkable RFC 9474 Blind Passes (1 pass = 1 unlinkable VPN session or 1 private AI request at api.tsotchke.ai/v1). Zero-Lattice-SPOF PQC (HQC-256 + SLH-DSA + ML-KEM-1024 + ML-DSA-87).",
		AmountCents:  500,
		Currency:     "usd",
		VoucherQuota: 60,
	},
	"vpn_yearly": {
		ID:           "vpn_yearly",
		Name:         "Q-Veil VPN Yearly (365 Blind Passes + ZK-AI Starter)",
		Description:  "365 unlinkable RFC 9474 Blind Passes (save 18% vs monthly) across macOS, Android, Linux & Windows + api.tsotchke.ai/v1 ZK-AI.",
		AmountCents:  4900,
		Currency:     "usd",
		VoucherQuota: 365,
	},
	"zk_pack_10": {
		ID:           "zk_pack_10",
		Name:         "Zero-Knowledge AI Starter Pack ($10 · 20 Passes)",
		Description:  "20 unlinkable RFC 9474 Blind Passes for api.tsotchke.ai/v1 (256-byte uniform SSE padding) + Q-Veil VPN",
		AmountCents:  1000,
		Currency:     "usd",
		VoucherQuota: 20,
	},
	"zk_pack_50": {
		ID:           "zk_pack_50",
		Name:         "Zero-Knowledge AI Pro Pack ($50 · 125 Passes)",
		Description:  "125 unlinkable RFC 9474 Blind Passes (25% bonus) for api.tsotchke.ai/v1 + Q-Veil VPN",
		AmountCents:  5000,
		Currency:     "usd",
		VoucherQuota: 125,
	},
}

var stripeSessionIDPattern = regexp.MustCompile(`^cs_(live|test)_[a-zA-Z0-9_]{8,128}$`)

const stripeCheckoutApplication = "qveil"

type stripeCheckoutSession struct {
	ID            string            `json:"id"`
	Mode          string            `json:"mode"`
	Status        string            `json:"status"`
	PaymentStatus string            `json:"payment_status"`
	Currency      string            `json:"currency"`
	AmountTotal   int64             `json:"amount_total"`
	Metadata      map[string]string `json:"metadata"`
}

// Both the browser return and the webhook use this exact catalog check. A
// Stripe account can also contain paid sessions for unrelated products.
func (s stripeCheckoutSession) grantQuota() (int, bool) {
	if !stripeSessionIDPattern.MatchString(s.ID) || s.Mode != "payment" ||
		s.Status != "complete" || s.PaymentStatus != "paid" ||
		s.Metadata["application"] != stripeCheckoutApplication {
		return 0, false
	}
	plan, ok := DefaultStripePlans[s.Metadata["plan_id"]]
	if !ok || s.AmountTotal != plan.AmountCents || s.Currency != plan.Currency ||
		s.Metadata["voucher_quota"] != strconv.Itoa(plan.VoucherQuota) {
		return 0, false
	}
	return plan.VoucherQuota, true
}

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
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	hostLower := strings.Trim(strings.ToLower(host), "[]")
	if hostLower == "127.0.0.1" || hostLower == "localhost" || hostLower == "::1" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		return scheme + "://" + r.Host
	}
	return "https://vpn.tsotchke.net"
}

// handleStripeCheckout creates a real Stripe Checkout Session via Stripe REST API
// (zero third-party SDK needed) and returns the hosted checkout URL.
func (s *IssuerHTTPServer) handleStripeCheckout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.bridgeRateLimiter != nil && !s.bridgeRateLimiter.Allow(r.RemoteAddr) {
		http.Error(w, "too many checkout requests — please wait a moment", http.StatusTooManyRequests)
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
	form.Set("metadata[application]", stripeCheckoutApplication)
	form.Set("payment_intent_data[metadata][application]", stripeCheckoutApplication)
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
	if s.Analytics != nil {
		s.Analytics.RecordStripeStarted()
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
	if s.billingRateLimiter != nil && !s.billingRateLimiter.Allow(r.RemoteAddr) {
		http.Error(w, "too many verification requests — please wait a moment", http.StatusTooManyRequests)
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
	var session stripeCheckoutSession
	if err := json.Unmarshal(raw, &session); err != nil || session.ID != sessionID {
		http.Error(w, "invalid stripe session payload", http.StatusBadGateway)
		return
	}
	if session.PaymentStatus != "paid" {
		http.Error(w, "checkout session is not paid yet", http.StatusPaymentRequired)
		return
	}
	quota, eligible := session.grantQuota()
	if !eligible {
		http.Error(w, "checkout does not match a Q-Veil plan", http.StatusForbidden)
		return
	}
	if s.Analytics != nil {
		s.Analytics.RecordStripeCompletedOnce(session.ID)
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
<title>Payment Confirmed — Save Your Q-Veil Access Passes</title>
<style>
  :root { --bg:#080c14; --card:#111827; --border:#1f2a44; --fg:#f1f5f9; --muted:#94a3b8; --accent:#22d3ee; --ok:#34d399; --warn:#fbbf24; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:radial-gradient(900px 400px at 50% -100px, rgba(52,211,153,.10), transparent 65%), var(--bg); color:var(--fg); line-height:1.65; }
  header.nav { background:rgba(8,12,20,.88); border-bottom:1px solid var(--border); }
  .nav-inner { max-width:860px; margin:0 auto; padding:.85rem 1.25rem; display:flex; align-items:center; justify-content:space-between; }
  .brand { display:flex; align-items:center; gap:.55rem; font-weight:800; color:var(--fg); text-decoration:none; }
  .brand-dot { width:11px; height:11px; border-radius:999px; background:linear-gradient(135deg, var(--accent), var(--ok)); }
  main { max-width:760px; margin:2.5rem auto; padding:0 1.25rem; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:1.6rem; margin:1rem 0; }
  .row { display:flex; gap:.75rem; flex-wrap:wrap; align-items:center; margin-top:1rem; }
  button, a.btn { cursor:pointer; border:1px solid transparent; border-radius:10px; padding:.75rem 1.25rem; font-weight:700; font-size:.94rem; text-decoration:none; display:inline-flex; align-items:center; }
  button.primary, a.primary { background:var(--accent); color:#042f2e; }
  button.ghost, a.ghost { background:#162033; color:var(--fg); border-color:var(--border); }
  code { background:#0a101d; border:1px solid #1a253b; padding:.15rem .45rem; border-radius:6px; color:#7dd3fc; }
  a { color:#38bdf8; }
</style>
</head>
<body>
<header class="nav">
  <div class="nav-inner">
    <a class="brand" href="/"><span class="brand-dot" aria-hidden="true"></span><span>Q-Veil VPN</span></a>
    <a href="/" style="font-size:.9rem;text-decoration:none;">&larr; Back to Q-Veil VPN</a>
  </div>
</header>
<main>
  <div class="card">
    <h1 style="margin-top:0;">Payment Confirmed</h1>
    <p id="status" aria-live="polite" style="color:var(--muted);">Verifying your Stripe Checkout session...</p>
    <div id="confirm-box" style="display:none;margin-top:1rem;">
      <p style="font-size:.92rem;color:var(--warn);margin-bottom:.75rem;"><strong>One-time mint:</strong> Your receipt can only be minted once so your passes stay cryptographically unlinkable. Make sure you can save a file before clicking below.</p>
      <button class="primary" id="mint-btn" onclick="mintPaidVouchers()">Blind &amp; Save My Access Passes</button>
    </div>
    <div id="actions" style="display:none;margin-top:1rem;">
      <div class="row">
        <button class="primary" onclick="downloadNow()">Download qveil-vouchers.json</button>
        <button class="ghost" onclick="copyJson(this)">Copy JSON to Clipboard</button>
        <a class="btn ghost" href="/#quickstart">3-Step Setup Guide &rarr;</a>
      </div>
      <p style="font-size:.86rem;color:var(--muted);margin-top:.85rem;">Keep <code>qveil-vouchers.json</code> safe. Open <code>qveil-ui</code>, select this file in the Voucher Wallet picker, and press <strong>CONNECT</strong>. Because passes are unlinkable, Tsotchke cannot recover lost files.</p>
    </div>
  </div>
</main>
<script>` + BrowserRFC9474JS + `
let vouchers = [];
let verifiedSession = null;
const sid = new URLSearchParams(location.search).get('session_id') || '';
const cacheKey = sid ? ('qveil_paid_vouchers_' + sid) : '';

function downloadNow() {
  const blob = new Blob([JSON.stringify(vouchers, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'qveil-vouchers.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

async function copyJson(btn) {
  try {
    await navigator.clipboard.writeText(JSON.stringify(vouchers, null, 2));
    const prev = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = prev; }, 1400);
  } catch (_) {}
}

async function mintPaidVouchers() {
  const st = document.getElementById('status');
  const btn = document.getElementById('mint-btn');
  if (!verifiedSession) return;
  btn.disabled = true;
  try {
    st.style.color = '#94a3b8';
    st.textContent = 'Blinding ' + verifiedSession.voucherQuota + ' unlinkable passes locally in your browser (RFC 9474)...';
    const dir = await fetch('/v1/directory').then(r => r.json());
    const pending = [];
    for (let i = 0; i < verifiedSession.voucherQuota; i++) {
      pending.push(await QVeilRFC9474.blindVoucher(dir.payload.issuerRsaPubDer));
    }
    const bs = await fetch('/v1/vouchers/blind-sign', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ paymentReceipt: verifiedSession.paymentReceipt, blindedMessages: pending.map(p => p.blindedMessageB64) })
    });
    if (!bs.ok) throw new Error(await bs.text());
    const signed = await bs.json();
    vouchers = signed.blindSignatures.map((sig, i) => QVeilRFC9474.finalizeVoucher(signed.epoch, pending[i], sig));
    if (cacheKey) { try { sessionStorage.setItem(cacheKey, JSON.stringify(vouchers)); } catch (_) {} }
    document.getElementById('confirm-box').style.display = 'none';
    st.style.color = '#34d399';
    st.textContent = 'Success! ' + vouchers.length + ' unlinkable RFC 9474 passes minted and verified locally (epoch ' + signed.epoch + ').';
    document.getElementById('actions').style.display = 'block';
    downloadNow();
  } catch (err) {
    btn.disabled = false;
    st.style.color = '#f87171';
    st.textContent = 'Could not mint passes: ' + err.message;
  }
}

(async () => {
  const st = document.getElementById('status');
  if (!sid) { st.style.color = '#f87171'; st.textContent = 'Missing Stripe session_id.'; return; }
  if (cacheKey) {
    try {
      const cached = sessionStorage.getItem(cacheKey);
      if (cached) {
        vouchers = JSON.parse(cached);
        if (Array.isArray(vouchers) && vouchers.length > 0) {
          st.style.color = '#34d399';
          st.textContent = 'Restored your ' + vouchers.length + ' access passes from this browser session. Download qveil-vouchers.json below.';
          document.getElementById('actions').style.display = 'block';
          return;
        }
      }
    } catch (_) {}
  }
  try {
    const vr = await fetch('/v1/billing/stripe-session?session_id=' + encodeURIComponent(sid));
    if (!vr.ok) throw new Error(await vr.text());
    verifiedSession = await vr.json();
    st.style.color = '#34d399';
    st.textContent = 'Stripe payment verified! Ready to mint ' + verifiedSession.voucherQuota + ' unlinkable Q-Veil access passes locally in your browser.';
    document.getElementById('confirm-box').style.display = 'block';
  } catch (err) {
    st.style.color = '#f87171';
    st.textContent = 'Payment verification failed: ' + err.message;
  }
})();
</script>
</body>
</html>`
