package qveil

import (
	"encoding/json"
	"io"
	"log"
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
	Subscription  string            `json:"subscription,omitempty"`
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
	if s.bridgeRateLimiter != nil && !s.bridgeRateLimiter.Allow(clientIPFromRequest(r)) {
		http.Error(w, "too many checkout requests — please wait a moment", http.StatusTooManyRequests)
		return
	}
	if s.StripeAPIKey == "" || len(s.StripeReceiptSecret) < 16 {
		http.Error(w, "Stripe Checkout is not configured yet (set STRIPE_SECRET_KEY and QVEIL_STRIPE_SECRET)", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		PlanID   string `json:"planId"`
		Ref      string `json:"ref"`
		Quantity int    `json:"quantity"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	refCode := SanitizeRefCode(req.Ref)
	if refCode == "" {
		refCode = SanitizeRefCode(r.URL.Query().Get("ref"))
	}

	origin := s.publicOrigin(r)
	form := url.Values{}
	form.Set("success_url", origin+"/checkout/success?session_id={CHECKOUT_SESSION_ID}")
	form.Set("cancel_url", origin+"/?checkout=canceled")

	subPlan, isRecurring := RecurringSubscriptionPlans[req.PlanID]
	var legacyPlan StripePlan
	if isRecurring {
		qty := 1
		if subPlan.ID == "team_seat" && req.Quantity >= 1 && req.Quantity <= 100 {
			qty = req.Quantity
		}
		form.Set("mode", "subscription")
		form.Set("line_items[0][quantity]", strconv.Itoa(qty))
		form.Set("line_items[0][price_data][currency]", subPlan.Currency)
		form.Set("line_items[0][price_data][unit_amount]", strconv.FormatInt(subPlan.AmountCents, 10))
		form.Set("line_items[0][price_data][recurring][interval]", subPlan.Interval)
		form.Set("line_items[0][price_data][product_data][name]", subPlan.Name)
		form.Set("line_items[0][price_data][product_data][description]", subPlan.Description)
		form.Set("line_items[0][price_data][product_data][tax_code]", "txcd_10103001")
		form.Set("metadata[application]", stripeCheckoutApplication)
		form.Set("metadata[plan_id]", subPlan.ID)
		form.Set("metadata[tier]", subPlan.Tier)
		form.Set("metadata[monthly_cap]", strconv.Itoa(subPlan.MonthlyCap))
		form.Set("subscription_data[metadata][application]", stripeCheckoutApplication)
		form.Set("subscription_data[metadata][plan_id]", subPlan.ID)
		form.Set("subscription_data[metadata][tier]", subPlan.Tier)
		form.Set("subscription_data[metadata][monthly_cap]", strconv.Itoa(subPlan.MonthlyCap))
		if refCode != "" {
			form.Set("metadata[ref_code]", refCode)
			form.Set("subscription_data[metadata][ref_code]", refCode)
		}
	} else {
		var ok bool
		legacyPlan, ok = DefaultStripePlans[req.PlanID]
		if !ok {
			http.Error(w, "unknown planId (valid: pro_monthly, pro_yearly, sovereign_monthly, sovereign_yearly, team_seat, vpn_monthly, vpn_yearly, zk_pack_10, zk_pack_50)", http.StatusBadRequest)
			return
		}
		form.Set("mode", "payment")
		form.Set("line_items[0][quantity]", "1")
		form.Set("line_items[0][price_data][currency]", legacyPlan.Currency)
		form.Set("line_items[0][price_data][unit_amount]", strconv.FormatInt(legacyPlan.AmountCents, 10))
		form.Set("line_items[0][price_data][product_data][name]", legacyPlan.Name)
		form.Set("line_items[0][price_data][product_data][description]", legacyPlan.Description)
		form.Set("line_items[0][price_data][product_data][tax_code]", "txcd_10103001")
		form.Set("metadata[application]", stripeCheckoutApplication)
		form.Set("payment_intent_data[metadata][application]", stripeCheckoutApplication)
		form.Set("metadata[plan_id]", legacyPlan.ID)
		form.Set("metadata[voucher_quota]", strconv.Itoa(legacyPlan.VoucherQuota))
		if refCode != "" {
			form.Set("metadata[ref_code]", refCode)
		}
	}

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
		log.Printf("qveil stripe-checkout upstream transport error")
		http.Error(w, "payment provider temporarily unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("qveil stripe-checkout upstream error: status=%d", resp.StatusCode)
		http.Error(w, "payment provider temporarily unavailable", http.StatusBadGateway)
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
		if refCode != "" {
			s.Analytics.RecordReferralCheckout(refCode)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if isRecurring {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":         true,
			"mode":       "subscription",
			"sessionId":  session.ID,
			"url":        session.URL,
			"planId":     subPlan.ID,
			"tier":       subPlan.Tier,
			"monthlyCap": subPlan.MonthlyCap,
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":           true,
		"sessionId":    session.ID,
		"url":          session.URL,
		"planId":       legacyPlan.ID,
		"voucherQuota": legacyPlan.VoucherQuota,
	})
}

// handleStripeSessionVerify verifies a completed Stripe Checkout session directly with Stripe's API
// and issues the signed HMAC payment receipt so /checkout/success can auto-mint blind vouchers in-browser.
func (s *IssuerHTTPServer) handleStripeSessionVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.billingRateLimiter != nil && !s.billingRateLimiter.Allow(clientIPFromRequest(r)) {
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
		log.Printf("qveil stripe-session upstream transport error")
		http.Error(w, "payment provider temporarily unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode != http.StatusOK {
		log.Printf("qveil stripe-session upstream error: status=%d", resp.StatusCode)
		http.Error(w, "payment provider temporarily unavailable", http.StatusBadGateway)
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
	if session.Mode == "subscription" {
		subPlan, eligible := session.grantSubscriptionPlan()
		if !eligible {
			http.Error(w, "checkout does not match a Q-Veil plan", http.StatusForbidden)
			return
		}
		entry, err := s.claimProvisionedSubscriptionForSession(session, subPlan)
		if err != nil {
			http.Error(w, "subscription provisioning failed", http.StatusInternalServerError)
			return
		}
		if s.Analytics != nil {
			s.Analytics.RecordStripeCompletedOnce(session.ID)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"mode":        "subscription",
			"sessionId":   session.ID,
			"planId":      subPlan.ID,
			"tier":        entry.Tier,
			"monthlyCap":  entry.MonthlyCap,
			"activeUntil": entry.ActiveUntil.UTC().Format(time.RFC3339),
			"accessKey":   entry.AccessKey,
			"keyExpired":  entry.AccessKey == "",
		})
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
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":             true,
		"sessionId":      session.ID,
		"voucherQuota":   quota,
		"paymentReceipt": signedReceipt,
	})
}

func (s *IssuerHTTPServer) handleCheckoutSuccess(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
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
  button, a.btn { cursor:pointer; border:1px solid transparent; border-radius:10px; padding:.75rem 1.25rem; font-weight:700; font-size:.94rem; text-decoration:none; display:inline-flex; align-items:center; justify-content:center; }
  button.primary, a.primary { background:var(--accent); color:#042f2e; }
  button.ghost, a.ghost { background:#162033; color:var(--fg); border-color:var(--border); }
  .key-box { background:#0a101d; border:1px solid rgba(34,211,238,.45); border-radius:12px; padding:1rem 1.15rem; margin:1rem 0; display:flex; align-items:center; justify-content:space-between; gap:.75rem; flex-wrap:wrap; }
  .key-code { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:1.25rem; font-weight:800; letter-spacing:.06em; color:#7dd3fc; word-break:break-all; }
  .qr-wrap { display:flex; gap:1.2rem; align-items:center; flex-wrap:wrap; margin-top:1.1rem; padding-top:1rem; border-top:1px solid var(--border); }
  .qr-box { background:#ffffff; padding:10px; border-radius:10px; line-height:0; flex-shrink:0; }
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
    <div id="sub-box" style="display:none;margin-top:1rem;">
      <p id="sub-meta" style="font-size:.94rem;color:var(--muted);margin:.25rem 0 .85rem;"></p>
      <div class="row" style="margin-top:.5rem;">
        <a class="btn primary" id="sub-activate-btn" href="#" style="font-size:1.02rem;padding:.9rem 1.5rem;">Open in Q-Veil App</a>
        <button class="ghost" id="sub-copy-btn" onclick="copyAccessKey(this)">Copy Access Key</button>
        <button class="ghost" onclick="downloadAccessKey()">Save Backup (.txt)</button>
      </div>
      <div class="key-box">
        <span class="key-code" id="sub-key-display">—</span>
        <span id="sub-tier-pill" style="font-size:.78rem;font-weight:700;text-transform:uppercase;color:var(--ok);border:1px solid rgba(52,211,153,.35);background:rgba(52,211,153,.1);padding:.22rem .65rem;border-radius:999px;">PRO</span>
      </div>
      <p style="font-size:.9rem;color:var(--warn);margin:.6rem 0;"><strong>Save this Access Key now — zero account recovery by design:</strong> Q-Veil stores only a one-way SHA3-256 hash of your key and never records your email or identity. Your app uses this key to silently auto-mint cryptographically unlinkable RFC 9474 passes every month.</p>
      <div class="qr-wrap">
        <div class="qr-box" id="sub-qr-box" aria-label="Mobile activation QR code"></div>
        <div style="flex:1;min-width:220px;">
          <strong style="display:block;font-size:.94rem;margin-bottom:.3rem;">Activate on Mobile or Another Device</strong>
          <p style="font-size:.86rem;color:var(--muted);margin:0 0 .55rem;">Scan the QR code with Q-Veil on Android/iOS, or copy the activation deep link below:</p>
          <div style="display:flex;gap:.5rem;align-items:center;flex-wrap:wrap;">
            <code id="sub-deeplink" style="font-size:.82rem;word-break:break-all;">—</code>
            <button class="ghost" style="padding:.4rem .75rem;font-size:.82rem;" onclick="copyDeepLink(this)">Copy Link</button>
          </div>
        </div>
      </div>
    </div>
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
let activeAccessKey = '';
let activeDeepLink = '';
const sid = new URLSearchParams(location.search).get('session_id') || '';
const cacheKey = sid ? ('qveil_paid_vouchers_' + sid) : '';

// Minimal ISO/IEC 18004 QR Version 3-L (29x29, 53-byte UTF-8 capacity) SVG encoder for mobile deep links.
function buildQRv3SVG(text) {
  const bytes = new TextEncoder().encode(text);
  if (bytes.length > 53) return '';
  const size = 29, dataCap = 55, ecLen = 15;
  const bits = [];
  const pushBits = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  pushBits(0x4, 4); // Byte mode
  pushBits(bytes.length, 8);
  for (const b of bytes) pushBits(b, 8);
  pushBits(0, Math.min(4, dataCap * 8 - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0; for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
    data.push(v);
  }
  const padBytes = [0xec, 0x11];
  for (let i = 0; data.length < dataCap; i++) data.push(padBytes[i & 1]);
  const gfMul = (a, b) => {
    let r = 0;
    for (let i = 0; i < 8; i++) {
      if (b & 1) r ^= a;
      const hi = a & 0x80;
      a = (a << 1) & 0xff;
      if (hi) a ^= 0x1d;
      b >>>= 1;
    }
    return r;
  };
  let gen = [1];
  let root = 1;
  for (let i = 0; i < ecLen; i++) {
    const next = new Array(gen.length + 1).fill(0);
    for (let j = 0; j < gen.length; j++) {
      next[j] ^= gen[j];
      next[j + 1] ^= gfMul(gen[j], root);
    }
    gen = next;
    root = gfMul(root, 2);
  }
  const ec = new Array(ecLen).fill(0);
  for (const b of data) {
    const f = b ^ ec.shift();
    ec.push(0);
    for (let j = 0; j < ecLen; j++) ec[j] ^= gfMul(gen[j + 1], f);
  }
  const cw = data.concat(ec);
  const m = Array.from({ length: size }, () => new Array(size).fill(-1));
  const fn = Array.from({ length: size }, () => new Array(size).fill(false));
  const setFn = (r, c, v) => { if (r >= 0 && r < size && c >= 0 && c < size) { m[r][c] = v ? 1 : 0; fn[r][c] = true; } };
  const placeFinder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr++) for (let dc = -1; dc <= 7; dc++) {
      const inBox = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const dark = inBox && (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
      setFn(r0 + dr, c0 + dc, dark);
    }
  };
  placeFinder(0, 0); placeFinder(0, size - 7); placeFinder(size - 7, 0);
  for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) {
    const d = Math.max(Math.abs(dr), Math.abs(dc));
    setFn(22 + dr, 22 + dc, d === 0 || d === 2);
  }
  for (let i = 8; i < size - 8; i++) { setFn(6, i, (i & 1) === 0); setFn(i, 6, (i & 1) === 0); }
  setFn(size - 8, 8, true);
  // Reserve format info cells (mask 0, EC level L -> 15-bit BCH format = 0x77c4)
  const fmt = 0x77c4;
  const fCoords1 = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
  const fCoords2 = [[size-1,8],[size-2,8],[size-3,8],[size-4,8],[size-5,8],[size-6,8],[size-7,8],[8,size-8],[8,size-7],[8,size-6],[8,size-5],[8,size-4],[8,size-3],[8,size-2],[8,size-1]];
  for (let i = 0; i < 15; i++) {
    const bit = ((fmt >>> (14 - i)) & 1) === 1;
    setFn(fCoords1[i][0], fCoords1[i][1], bit);
    setFn(fCoords2[i][0], fCoords2[i][1], bit);
  }
  let bitIdx = 0;
  let up = true;
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col--;
    for (let step = 0; step < size; step++) {
      const row = up ? (size - 1 - step) : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        if (fn[row][c]) continue;
        const b = bitIdx < cw.length * 8 ? ((cw[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) : 0;
        bitIdx++;
        m[row][c] = b ^ (((row + c) & 1) === 0 ? 1 : 0); // Mask 0
      }
    }
    up = !up;
  }
  let rects = '';
  for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) {
    if (m[r][c] === 1) rects += '<rect x="' + (c + 2) + '" y="' + (r + 2) + '" width="1" height="1"/>';
  }
  const vb = size + 4;
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + vb + ' ' + vb + '" width="144" height="144" role="img" aria-label="Q-Veil activation QR"><rect width="' + vb + '" height="' + vb + '" fill="#fff"/><g fill="#080c14">' + rects + '</g></svg>';
}

function showSubscriptionCard(sub) {
  const st = document.getElementById('status');
  const box = document.getElementById('sub-box');
  if (!sub.accessKey) {
    st.style.color = '#fbbf24';
    st.textContent = 'Subscription active (' + String(sub.tier || 'pro').toUpperCase() + '), but the one-time Access Key has already been viewed or expired (15-minute window). Zero raw keys are kept on disk.';
    return;
  }
  activeAccessKey = sub.accessKey;
  activeDeepLink = 'qveil://activate?k=' + encodeURIComponent(activeAccessKey);
  st.style.color = '#34d399';
  st.textContent = 'Subscription active! Save your zero-account Q-Veil Access Key below or open it directly in the Q-Veil app.';
  document.getElementById('sub-key-display').textContent = activeAccessKey;
  document.getElementById('sub-tier-pill').textContent = String(sub.tier || 'pro').toUpperCase();
  document.getElementById('sub-activate-btn').setAttribute('href', activeDeepLink);
  document.getElementById('sub-deeplink').textContent = activeDeepLink;
  const untilStr = sub.activeUntil ? new Date(sub.activeUntil).toLocaleDateString() : '';
  document.getElementById('sub-meta').textContent = 'Plan: ' + (sub.planId || sub.tier) + ' · Allowance: ' + (sub.monthlyCap || 300) + ' unlinkable blind passes/month' + (untilStr ? (' · Active through ' + untilStr) : '');
  const qrBox = document.getElementById('sub-qr-box');
  const svg = buildQRv3SVG(activeDeepLink);
  if (svg) {
    qrBox.innerHTML = svg;
    qrBox.style.display = 'block';
  } else {
    qrBox.style.display = 'none';
  }
  box.style.display = 'block';
}

async function copyAccessKey(btn) {
  if (!activeAccessKey) return;
  try {
    await navigator.clipboard.writeText(activeAccessKey);
    const prev = btn.textContent;
    btn.textContent = 'Copied Key';
    setTimeout(() => { btn.textContent = prev; }, 1400);
  } catch (_) {}
}

async function copyDeepLink(btn) {
  if (!activeDeepLink) return;
  try {
    await navigator.clipboard.writeText(activeDeepLink);
    const prev = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = prev; }, 1400);
  } catch (_) {}
}

function downloadAccessKey() {
  if (!activeAccessKey) return;
  const content = 'Q-Veil Zero-Account Access Key\n' +
    'Key: ' + activeAccessKey + '\n' +
    'Activation Link: ' + activeDeepLink + '\n' +
    'Keep this file offline and private. Tsotchke cannot recover lost keys.\n';
  const blob = new Blob([content], { type: 'text/plain' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'qveil-access-key.txt';
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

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
    if (verifiedSession.mode === 'subscription') {
      // Keep raw accessKey strictly in tab memory (NEVER persist to sessionStorage/localStorage).
      showSubscriptionCard(verifiedSession);
      return;
    }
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
