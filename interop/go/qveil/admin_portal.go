package qveil

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const adminSessionCookieName = "qveil_admin_sess"

func (s *IssuerHTTPServer) adminCookieKey() []byte {
	h := sha256.New()
	h.Write([]byte("qveil-admin-cookie-key-v2:"))
	h.Write(s.AnalyticsToken)
	return h.Sum(nil)
}

func (s *IssuerHTTPServer) adminCookieToken(expUnix int64) string {
	mac := hmac.New(sha256.New, s.adminCookieKey())
	mac.Write([]byte("qveil-admin-session-v2:"))
	mac.Write([]byte(strconv.FormatInt(expUnix, 10)))
	return strconv.FormatInt(expUnix, 10) + "." + hex.EncodeToString(mac.Sum(nil))
}

func (s *IssuerHTTPServer) verifyAdminCookie(r *http.Request) bool {
	if len(s.AnalyticsToken) < 16 {
		return false
	}
	c, err := r.Cookie(adminSessionCookieName)
	if err != nil {
		// Also accept non-__Host- cookie when running over local HTTP in tests
		c, err = r.Cookie("qveil_admin_sess")
		if err != nil {
			return false
		}
	}
	parts := strings.SplitN(c.Value, ".", 2)
	if len(parts) != 2 {
		return false
	}
	expUnix, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Now().UTC().Unix() > expUnix {
		return false
	}
	expected := s.adminCookieToken(expUnix)
	return len(c.Value) == len(expected) && subtle.ConstantTimeCompare([]byte(c.Value), []byte(expected)) == 1
}

func (s *IssuerHTTPServer) isAdminAuthed(r *http.Request) bool {
	return s.checkAnalyticsAuth(r) || s.verifyAdminCookie(r)
}

// handleSecretAdmin dispatches the stealth owner-only admin portal mounted at s.AdminPath.
// Returns 404 Not Found on any path mismatch or if AdminPath / AnalyticsToken are not configured.
func (s *IssuerHTTPServer) handleSecretAdmin(w http.ResponseWriter, r *http.Request) {
	if s.AdminPath == "" || len(s.AnalyticsToken) < 16 {
		http.NotFound(w, r)
		return
	}
	base := "/" + strings.Trim(s.AdminPath, "/")
	if r.URL.Path != base && !strings.HasPrefix(r.URL.Path, base+"/") {
		http.NotFound(w, r)
		return
	}
	sub := strings.TrimPrefix(r.URL.Path, base)

	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")

	switch sub {
	case "", "/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if s.isAdminAuthed(r) {
			_, _ = io.WriteString(w, strings.ReplaceAll(adminDashboardHTML, "__ADMIN_BASE__", base))
			return
		}
		_, _ = io.WriteString(w, strings.ReplaceAll(adminLoginHTML, "__ADMIN_BASE__", base))

	case "/login":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if s.bridgeRateLimiter != nil && !s.bridgeRateLimiter.Allow(r.RemoteAddr) {
			http.Error(w, "too many attempts", http.StatusTooManyRequests)
			return
		}
		var req struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		tok := strings.TrimSpace(req.Token)
		if len(tok) != len(s.AnalyticsToken) || subtle.ConstantTimeCompare([]byte(tok), s.AnalyticsToken) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		exp := time.Now().UTC().Add(12 * time.Hour)
		val := s.adminCookieToken(exp.Unix())
		secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
		http.SetCookie(w, &http.Cookie{
			Name:     adminSessionCookieName,
			Value:    val,
			Path:     base,
			Expires:  exp,
			MaxAge:   12 * 3600,
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteStrictMode,
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)

	case "/logout":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
		http.SetCookie(w, &http.Cookie{
			Name:     adminSessionCookieName,
			Value:    "",
			Path:     base,
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteStrictMode,
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)

	case "/api/overview":
		if !s.isAdminAuthed(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		s.mu.RLock()
		epoch := s.Issuer.Epoch
		relays := append([]RelayDescriptor(nil), s.relays...)
		prober := s.prober
		hasPG := s.receiptStore != nil
		hasThreshold := s.thresholdDir != nil
		s.mu.RUnlock()

		var relaySnap any
		if prober != nil {
			relaySnap = prober.Snapshot()
		}
		var anSnap any
		if s.Analytics != nil {
			anSnap = s.Analytics.Snapshot()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"epoch":       epoch,
			"authorityId": s.Authority.IDHex,
			"analytics":   anSnap,
			"relayHealth": relaySnap,
			"relays":      relays,
			"billing": map[string]bool{
				"stripeCheckoutConfigured": s.StripeAPIKey != "",
				"stripeWebhookConfigured":  len(s.StripeWebhookSecret) >= 8,
				"stripeReceiptConfigured":  len(s.StripeReceiptSecret) >= 16,
				"nullifierStoreAttached":   hasPG,
				"thresholdDirAttached":     hasThreshold,
				"bridgeDistributorActive":  s.BridgeDistributor != nil,
			},
		})

	default:
		http.NotFound(w, r)
	}
}

const adminLoginHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Q-Veil Ops</title>
<style>
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:#080c14; color:#f1f5f9; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:1.25rem; }
  .box { width:100%; max-width:400px; background:#111827; border:1px solid #1f2a44; border-radius:16px; padding:1.75rem; }
  h1 { font-size:1.2rem; margin:0 0 .4rem; }
  p { font-size:.86rem; color:#94a3b8; margin:0 0 1rem; }
  input { width:100%; box-sizing:border-box; background:#0a101d; border:1px solid #1f2a44; color:#f1f5f9; padding:.75rem .9rem; border-radius:10px; font-size:.92rem; margin-bottom:.85rem; }
  button { width:100%; cursor:pointer; border:0; border-radius:10px; padding:.75rem; font-weight:700; font-size:.94rem; background:#22d3ee; color:#042f2e; }
  #err { color:#f87171; font-size:.85rem; margin-top:.75rem; min-height:1.2em; }
</style>
</head>
<body>
<div class="box">
  <h1>Q-Veil Private Admin Console</h1>
  <p>Owner access only. Enter your 256-bit admin token to unlock.</p>
  <form onsubmit="doLogin(event)">
    <input id="tok" type="password" autocomplete="off" placeholder="QVEIL_ANALYTICS_TOKEN" required />
    <button type="submit">Unlock Console</button>
  </form>
  <div id="err"></div>
</div>
<script>
async function doLogin(ev) {
  ev.preventDefault();
  const err = document.getElementById('err');
  err.textContent = '';
  const token = document.getElementById('tok').value.trim();
  const res = await fetch('__ADMIN_BASE__/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token })
  });
  if (res.ok) { location.reload(); return; }
  err.textContent = 'Invalid admin token.';
}
</script>
</body>
</html>`

const adminDashboardHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Q-Veil Private Admin Console</title>
<style>
  :root { --bg:#080c14; --card:#111827; --border:#1f2a44; --fg:#f1f5f9; --muted:#94a3b8; --accent:#22d3ee; --ok:#34d399; --warn:#fbbf24; --err:#f87171; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:radial-gradient(900px 400px at 50% -100px, rgba(34,211,238,.09), transparent 65%), var(--bg); color:var(--fg); line-height:1.6; }
  header { position:sticky; top:0; background:rgba(8,12,20,.9); backdrop-filter:blur(12px); border-bottom:1px solid var(--border); }
  .nav { max-width:1080px; margin:0 auto; padding:.85rem 1.25rem; display:flex; align-items:center; justify-content:space-between; gap:1rem; }
  .brand { font-weight:800; display:flex; align-items:center; gap:.55rem; }
  .dot { width:10px; height:10px; border-radius:999px; background:var(--ok); box-shadow:0 0 10px rgba(52,211,153,.7); }
  button { cursor:pointer; border:1px solid var(--border); background:#162033; color:var(--fg); padding:.48rem .9rem; border-radius:8px; font-weight:600; font-size:.85rem; }
  main { max-width:1080px; margin:1.75rem auto 4rem; padding:0 1.25rem; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(175px, 1fr)); gap:.85rem; margin:1.1rem 0; }
  .kpi { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:1rem 1.15rem; }
  .kpi .lbl { font-size:.76rem; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; }
  .kpi .val { font-size:1.85rem; font-weight:800; margin-top:.2rem; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:1.25rem 1.4rem; margin-top:1rem; overflow-x:auto; }
  h2 { font-size:1.05rem; margin:0 0 .6rem; }
  table { width:100%; border-collapse:collapse; font-size:.88rem; }
  th, td { text-align:left; padding:.6rem .7rem; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-size:.78rem; text-transform:uppercase; }
  .pill { display:inline-block; padding:.18rem .58rem; border-radius:999px; font-size:.76rem; font-weight:700; margin:.2rem .4rem .2rem 0; }
  .ok { background:rgba(52,211,153,.14); color:var(--ok); }
  .off { background:rgba(248,113,113,.14); color:var(--err); }
  code { background:#0a101d; padding:.12rem .38rem; border-radius:5px; color:#7dd3fc; font-size:.82rem; }
</style>
</head>
<body>
<header>
  <div class="nav">
    <div class="brand"><span class="dot"></span><span>Q-Veil Private Admin Console</span></div>
    <div style="display:flex;gap:.6rem;align-items:center;">
      <button onclick="refresh()">Refresh</button>
      <button onclick="doLogout()">Lock &amp; Sign Out</button>
    </div>
  </div>
</header>
<main>
  <p id="meta" style="color:var(--muted);font-size:.88rem;margin:0;">Loading live telemetry...</p>
  <div class="grid" id="kpis"></div>

  <div class="card">
    <h2>System &amp; Billing Controls</h2>
    <div id="flags"></div>
  </div>

  <div class="card">
    <h2>Downloads by Platform (v1.4.0)</h2>
    <div id="platforms" style="color:var(--muted);font-size:.9rem;"></div>
  </div>

  <div class="card">
    <h2>Live Relay Fleet (Private Telemetry)</h2>
    <table>
      <thead><tr><th>Role</th><th>Country</th><th>Address</th><th>ASN</th><th>Node ID</th></tr></thead>
      <tbody id="relays-body"></tbody>
    </table>
  </div>

  <div class="card">
    <h2>Daily Aggregate Breakdown (UTC)</h2>
    <table>
      <thead><tr><th>Date</th><th>Page Views</th><th>Downloads</th><th>PoW Trials</th><th>Stripe Started</th><th>Stripe Paid</th><th>Solana Mints</th></tr></thead>
      <tbody id="daily-body"></tbody>
    </table>
  </div>
</main>
<script>
async function doLogout() {
  await fetch('__ADMIN_BASE__/logout', { method: 'POST' });
  location.reload();
}
async function refresh() {
  try {
    const res = await fetch('__ADMIN_BASE__/api/overview');
    if (res.status === 401) { location.reload(); return; }
    const d = await res.json();
    const an = d.analytics || {};
    const t = an.totals || {};
    document.getElementById('meta').textContent = 'Epoch ' + d.epoch + ' · Authority ' + (d.authorityId || '').slice(0,16) + '… · Uptime ' + Math.floor((an.uptimeSeconds||0)/60) + 'm · Auto-refreshes every 10s';

    const cards = [
      ['Page Views', t.pageViewsTotal || 0],
      ['App Downloads', t.downloadsTotal || 0],
      ['Free PoW Trials', t.powTrialsMinted || 0],
      ['Stripe Started', t.stripeCheckoutsStarted || 0],
      ['Stripe Paid', t.stripeCheckoutsComplete || 0],
      ['Solana Mints', t.solanaPaymentsMinted || 0],
      ['Passes Minted', t.vouchersMintedTotal || 0],
      ['Dir Fetches', t.directoryFetches || 0],
    ];
    document.getElementById('kpis').innerHTML = cards.map(([k,v]) =>
      '<div class="kpi"><div class="lbl">' + k + '</div><div class="val">' + Number(v).toLocaleString() + '</div></div>'
    ).join('');

    const b = d.billing || {};
    document.getElementById('flags').innerHTML = Object.entries(b).map(([k,v]) =>
      '<span class="pill ' + (v ? 'ok' : 'off') + '">' + k + ': ' + (v ? 'ON' : 'OFF') + '</span>'
    ).join('');

    const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
    const dl = an.downloadsByPlatform || {};
    const entries = Object.entries(dl).sort((a,b) => b[1]-a[1]);
    document.getElementById('platforms').innerHTML = entries.length
      ? entries.map(([p,c]) => '<span style="display:inline-block;margin:.2rem .55rem .2rem 0;padding:.3rem .65rem;background:#0a101d;border:1px solid #1f2a44;border-radius:8px;color:#e2e8f0;"><strong>' + esc(p) + '</strong>: ' + Number(c) + '</span>').join('')
      : 'No downloads recorded since last restart.';

    const relays = d.relays || [];
    document.getElementById('relays-body').innerHTML = relays.map(r =>
      '<tr><td><strong>' + esc(r.role) + '</strong></td><td>' + esc(r.jurisdiction) + '</td><td><code>' + esc(r.addr) + '</code></td><td>AS' + Number(r.asn || 0) + '</td><td><code>' + esc(((r.identity && r.identity.idHex) || '').slice(0,16)) + '…</code></td></tr>'
    ).join('');

    const days = an.daily || [];
    document.getElementById('daily-body').innerHTML = days.length
      ? days.map(r => '<tr><td>' + r.date + '</td><td>' + r.pageViews + '</td><td>' + r.downloads + '</td><td>' + r.powTrials + '</td><td>' + r.stripeStarted + '</td><td>' + r.stripeCompleted + '</td><td>' + r.solanaMinted + '</td></tr>').join('')
      : '<tr><td colspan="7" style="color:#94a3b8;">No daily events yet since last restart.</td></tr>';
  } catch (e) {
    document.getElementById('meta').textContent = 'Error: ' + e.message;
  }
}
refresh();
setInterval(refresh, 10000);
</script>
</body>
</html>`
