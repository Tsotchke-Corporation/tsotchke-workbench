package qveil

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var stripeSubIDRe = regexp.MustCompile(`^sub_[a-zA-Z0-9_]{8,128}$`)
var stripeCustIDRe = regexp.MustCompile(`^cus_[a-zA-Z0-9_]{6,128}$`)

// handleStripeBillingPortal implements POST /v1/billing/portal-session.
// Lets any zero-account subscriber enter their QV-... Access Key to open Stripe's hosted
// Customer Billing Portal (change card, upgrade/downgrade, download invoices, or cancel)
// with zero human support intervention and zero PII stored on Tsotchke servers.
func (s *IssuerHTTPServer) handleStripeBillingPortal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	clientIP := clientIPFromRequest(r)
	if s.billingRateLimiter != nil && !s.billingRateLimiter.Allow(clientIP) {
		http.Error(w, "too many billing portal requests — please wait a moment", http.StatusTooManyRequests)
		return
	}
	if s.StripeAPIKey == "" {
		http.Error(w, "Stripe billing portal is not configured", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		AccessKey string `json:"accessKey"`
		ReturnURL string `json:"returnUrl,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if !IsValidAccessKeyFormat(req.AccessKey) {
		http.Error(w, "invalid accessKey format (expected QV-XXXX-XXXX-XXXX-XXXX)", http.StatusBadRequest)
		return
	}
	store := s.Subscriptions
	if store == nil {
		http.Error(w, "subscription store unavailable", http.StatusServiceUnavailable)
		return
	}
	rec, err := store.Verify(req.AccessKey, time.Now().UTC())
	// Allow past_due and recently-canceled subscribers to still open the portal to update card or download invoices!
	if err != nil && rec == nil {
		if s.subVerifyAuthLimiter != nil && !s.subVerifyAuthLimiter.Allow(clientIP) {
			http.Error(w, "too many invalid key attempts — please wait", http.StatusTooManyRequests)
			return
		}
		http.Error(w, "access key not found", http.StatusNotFound)
		return
	}
	if rec == nil || !stripeSubIDRe.MatchString(rec.StripeSubID) {
		http.Error(w, "billing portal unavailable for this pass type", http.StatusBadRequest)
		return
	}

	httpClient := &http.Client{Timeout: 12 * time.Second}
	// 1. Fetch customer ID from Stripe subscription (never persisted locally -> zero PII at rest!)
	subURL := s.stripeBaseURL() + "/v1/subscriptions/" + url.PathEscape(rec.StripeSubID)
	subReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, subURL, nil)
	if err != nil {
		http.Error(w, "billing provider temporarily unavailable", http.StatusBadGateway)
		return
	}
	subReq.Header.Set("Authorization", "Bearer "+s.StripeAPIKey)
	subResp, err := httpClient.Do(subReq)
	if err != nil {
		log.Printf("[qveil-billing-portal] stripe subscription fetch error: %v", err)
		http.Error(w, "billing provider temporarily unavailable", http.StatusBadGateway)
		return
	}
	subRaw, _ := io.ReadAll(io.LimitReader(subResp.Body, 256*1024))
	_ = subResp.Body.Close()
	if subResp.StatusCode < 200 || subResp.StatusCode >= 300 {
		log.Printf("[qveil-billing-portal] stripe subscription status=%d", subResp.StatusCode)
		http.Error(w, "billing provider temporarily unavailable", http.StatusBadGateway)
		return
	}
	var subObj struct {
		Customer string `json:"customer"`
	}
	if err := json.Unmarshal(subRaw, &subObj); err != nil || !stripeCustIDRe.MatchString(subObj.Customer) {
		http.Error(w, "billing account lookup failed", http.StatusBadGateway)
		return
	}

	// 2. Create short-lived Stripe Billing Portal session
	returnURL := s.publicOrigin(r) + "/billing"
	form := url.Values{}
	form.Set("customer", subObj.Customer)
	form.Set("return_url", returnURL)
	portalReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.stripeBaseURL()+"/v1/billing_portal/sessions", strings.NewReader(form.Encode()))
	if err != nil {
		http.Error(w, "billing provider temporarily unavailable", http.StatusBadGateway)
		return
	}
	portalReq.Header.Set("Authorization", "Bearer "+s.StripeAPIKey)
	portalReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	portalResp, err := httpClient.Do(portalReq)
	if err != nil {
		log.Printf("[qveil-billing-portal] stripe portal create error: %v", err)
		http.Error(w, "billing provider temporarily unavailable", http.StatusBadGateway)
		return
	}
	portalRaw, _ := io.ReadAll(io.LimitReader(portalResp.Body, 256*1024))
	_ = portalResp.Body.Close()
	if portalResp.StatusCode < 200 || portalResp.StatusCode >= 300 {
		log.Printf("[qveil-billing-portal] stripe portal status=%d", portalResp.StatusCode)
		http.Error(w, "billing provider temporarily unavailable", http.StatusBadGateway)
		return
	}
	var portalObj struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(portalRaw, &portalObj); err != nil || !strings.HasPrefix(portalObj.URL, "https://") {
		http.Error(w, "invalid billing portal response", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"url":    portalObj.URL,
		"tier":   rec.Tier,
		"status": rec.Status,
	})
}

// handleBillingPage serves GET /billing — zero-account self-service Stripe Billing Portal launcher.
func (s *IssuerHTTPServer) handleBillingPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_, _ = io.WriteString(w, billingSelfServiceHTML)
}

// handleIssuerLlmsTxt serves GET /llms.txt for AI/LLM discovery of the Q-Veil Suite.
func (s *IssuerHTTPServer) handleIssuerLlmsTxt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	origin := s.publicOrigin(r)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = fmt.Fprintf(w, `# Q-Veil Suite by Tsotchke Corporation

> Zero-account post-quantum VPN, encrypted messenger, 50 GB browser file drop, sovereign creator streaming, encrypted IRC bouncer, and .qveil hidden services backed by RFC 9474 blind access passes.

## Core Products
- Q-Veil VPN (%s): Multi-hop post-quantum VPN (X25519 + HQC-256 + ML-KEM-1024, Ed25519 + SLH-DSA + ML-DSA-87) across 7 bare-metal cities in 6 countries with 2-hop Fast and 3-hop PQ-Onion routing, Layer-3 TUN, and Kill Switch.
- Q-Veil Whisper (https://whisper.tsotchke.net): Zero-account post-quantum end-to-end encrypted messenger with multi-hop VPN shield, 60-digit safety numbers, and BYO dead-drop federation.
- Q-Veil Drop (https://workbench.tsotchke.net/drop): Zero-install 50 GB post-quantum browser file transfer using OPFS zero-RAM streaming and a RAM-only blind relay.
- Q-Veil Cast (https://workbench.tsotchke.net/cast): Creator-sovereign 1:N encrypted livestreaming with 95%% creator payout via blind credits, Ed25519 provenance signatures, and on-device curved-geometry feed lenses.
- Q-Veil IRC & ExoTui (qveil-ircd + qveil-tui): Local RFC 1459/IRCv3 bouncer adding transparent +QV1 AES-256-GCM post-quantum encryption to standard IRC channels over clean multi-hop exits.
- Q-Veil BYO Node (qveil-node): One-command Docker self-hosted personal exit, Whisper dead-drop, and .qveil hidden service node.

## Plans & Self-Service
- Free ($0): 1-hop free VPN (15 Mbps / 2 GiB cap), unlimited 1:1 Whisper, local IRC bouncer.
- Q-Veil Pro ($7/month or $59/year): Unlimited multi-hop VPN (5 devices), Whisper Pro, 2 GB offline Async Drops, IRC Pro, and 250 private zero-log AI prompts/month.
- Q-Veil Sovereign ($19/month or $179/year): Everything in Pro (10 devices), high-quota private zero-log AI at api.tsotchke.ai/v1, .qveil hidden service hosting, and priority exits.
- Self-Service Billing Portal: %s/billing
- Partner Program (30%% recurring rev-share, zero tracking cookies): https://workbench.tsotchke.net/partners
- 24/7 Support Concierge: https://workbench.tsotchke.net/support
- Formal Verification & Live Fleet Status: %s/status (Z3 16/16 UNSAT + ProVerif)
`, origin, origin, origin)
}

// handleIssuerRobotsTxt serves GET /robots.txt.
func (s *IssuerHTTPServer) handleIssuerRobotsTxt(w http.ResponseWriter, r *http.Request) {
	origin := s.publicOrigin(r)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = fmt.Fprintf(w, "User-agent: *\nAllow: /\nDisallow: /checkout/success\nDisallow: /analytics\nSitemap: %s/sitemap.xml\n", origin)
}

// handleIssuerSitemapXml serves GET /sitemap.xml.
func (s *IssuerHTTPServer) handleIssuerSitemapXml(w http.ResponseWriter, r *http.Request) {
	origin := s.publicOrigin(r)
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>%s/</loc><priority>1.0</priority></url>
  <url><loc>%s/whisper</loc><priority>0.9</priority></url>
  <url><loc>%s/status</loc><priority>0.8</priority></url>
  <url><loc>%s/billing</loc><priority>0.7</priority></url>
  <url><loc>%s/llms.txt</loc><priority>0.7</priority></url>
  <url><loc>%s/privacy</loc><priority>0.6</priority></url>
  <url><loc>%s/terms</loc><priority>0.6</priority></url>
  <url><loc>%s/refunds</loc><priority>0.6</priority></url>
</urlset>
`, origin, origin, origin, origin, origin, origin, origin, origin)
}

const billingSelfServiceHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Manage Q-Veil Subscription — Self-Service Billing Portal</title>
<style>
  :root { --bg:#080c14; --card:#111827; --border:#1f2a44; --fg:#f1f5f9; --muted:#94a3b8; --accent:#22d3ee; --ok:#34d399; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:radial-gradient(900px 420px at 50% -100px, rgba(34,211,238,.1), transparent 65%), var(--bg); color:var(--fg); line-height:1.6; }
  header.nav { position:sticky; top:0; background:rgba(8,12,20,.9); backdrop-filter:blur(12px); border-bottom:1px solid var(--border); }
  .nav-inner { max-width:920px; margin:0 auto; padding:.85rem 1.25rem; display:flex; align-items:center; justify-content:space-between; gap:1rem; flex-wrap:wrap; }
  .brand { font-weight:800; color:var(--fg); text-decoration:none; }
  .nav-links { display:flex; gap:1rem; flex-wrap:wrap; font-size:.9rem; }
  .nav-links a { color:var(--muted); text-decoration:none; font-weight:500; }
  .nav-links a:hover { color:var(--fg); }
  main { max-width:640px; margin:2.5rem auto; padding:0 1.25rem; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:1.6rem; }
  h1 { margin:.2rem 0 .6rem; font-size:1.65rem; }
  p { color:#cbd5e1; font-size:.95rem; }
  label { display:block; font-size:.85rem; color:var(--muted); margin:1rem 0 .35rem; font-weight:600; }
  input { width:100%; padding:.75rem .9rem; border-radius:10px; border:1px solid var(--border); background:#0a101d; color:var(--fg); font-family:ui-monospace,monospace; font-size:.95rem; }
  button { margin-top:1rem; width:100%; padding:.8rem 1rem; border-radius:10px; border:0; background:linear-gradient(135deg, var(--accent), var(--ok)); color:#041016; font-weight:800; font-size:.98rem; cursor:pointer; }
  button:disabled { opacity:.55; cursor:wait; }
  #portal-status { margin-top:.9rem; font-size:.9rem; min-height:1.4rem; }
  .links { margin-top:1.25rem; font-size:.88rem; color:var(--muted); display:flex; gap:1.1rem; flex-wrap:wrap; }
  .links a { color:#38bdf8; text-decoration:none; }
</style>
</head>
<body>
<header class="nav">
  <div class="nav-inner">
    <a class="brand" href="/">Q-Veil Suite</a>
    <nav class="nav-links" aria-label="Primary">
      <a href="/">VPN</a>
      <a href="https://whisper.tsotchke.net">Whisper</a>
      <a href="https://workbench.tsotchke.net/drop">Drop</a>
      <a href="https://workbench.tsotchke.net/cast">Cast</a>
      <a href="https://workbench.tsotchke.net/partners">Partners</a>
      <a href="https://workbench.tsotchke.net/support">Support</a>
    </nav>
  </div>
</header>
<main>
  <div class="card">
    <h1>Self-Service Subscription Portal</h1>
    <p>Update your payment method, switch between Q-Veil Pro ($7/mo) and Sovereign ($19/mo), download tax invoices, or cancel anytime. Zero accounts required: paste your <code>QV-...</code> Access Key below to open Stripe's hosted billing portal.</p>
    <form id="portal-form">
      <label for="ak-input">Q-Veil Subscription Access Key</label>
      <input id="ak-input" type="password" autocomplete="off" spellcheck="false" placeholder="QV-XXXX-XXXX-XXXX-XXXX" required>
      <button id="portal-btn" type="submit">Open Stripe Billing Portal</button>
    </form>
    <div id="portal-status" role="status" aria-live="polite"></div>
    <div class="links">
      <a href="/#pricing">View Plans</a>
      <a href="/refunds">30-Day Refund Policy</a>
      <a href="https://workbench.tsotchke.net/support">24/7 Support Concierge</a>
    </div>
  </div>
</main>
<script>
document.getElementById('portal-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const input = document.getElementById('ak-input');
  const btn = document.getElementById('portal-btn');
  const status = document.getElementById('portal-status');
  const accessKey = input.value.trim();
  if (!accessKey) return;
  btn.disabled = true;
  status.style.color = '#94a3b8';
  status.textContent = 'Opening secure Stripe billing portal...';
  try {
    const res = await fetch('/v1/billing/portal-session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ accessKey })
    });
    if (!res.ok) throw new Error(await res.text());
    const data = await res.json();
    input.value = '';
    status.style.color = '#34d399';
    status.textContent = 'Redirecting to Stripe Billing Portal...';
    window.location.href = data.url;
  } catch (err) {
    status.style.color = '#f87171';
    status.textContent = String(err && err.message || err);
    btn.disabled = false;
  }
});
</script>
</body>
</html>`
