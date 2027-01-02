package qveil

import (
	"crypto/sha3"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// PrivacyAnalytics tracks strictly aggregate, zero-PII operational counters in RAM:
// ZERO IP addresses, ZERO cookies, ZERO User-Agents, ZERO session IDs, ZERO third-party trackers.
type PrivacyAnalytics struct {
	started time.Time

	PageHome    atomic.Uint64
	PageStatus  atomic.Uint64
	PageTerms   atomic.Uint64
	PagePrivacy atomic.Uint64
	PageRefunds atomic.Uint64

	DirectoryFetches atomic.Uint64
	PoWTrialsMinted  atomic.Uint64
	StripeStarted    atomic.Uint64
	StripeCompleted  atomic.Uint64
	SolanaMinted     atomic.Uint64
	VouchersMinted   atomic.Uint64
	VouchersVerified atomic.Uint64

	mu                      sync.RWMutex
	downloads               map[string]uint64
	referrals               map[string]uint64
	daily                   map[string]*dailyCounters
	completedStripeSessions map[[32]byte]struct{}
}

type dailyCounters struct {
	Date            string `json:"date"`
	PageViews       uint64 `json:"pageViews"`
	Downloads       uint64 `json:"downloads"`
	PoWTrials       uint64 `json:"powTrials"`
	StripeStarted   uint64 `json:"stripeStarted"`
	StripeCompleted uint64 `json:"stripeCompleted"`
	SolanaMinted    uint64 `json:"solanaMinted"`
}

func NewPrivacyAnalytics() *PrivacyAnalytics {
	return &PrivacyAnalytics{
		started:   time.Now().UTC(),
		downloads: make(map[string]uint64),
		referrals: make(map[string]uint64),
		daily:     make(map[string]*dailyCounters),
	}
}

func (a *PrivacyAnalytics) todayLocked() *dailyCounters {
	day := time.Now().UTC().Format("2006-01-02")
	d, ok := a.daily[day]
	if !ok {
		// Retain at most 30 rolling days in RAM
		if len(a.daily) >= 30 {
			var oldest string
			for k := range a.daily {
				if oldest == "" || k < oldest {
					oldest = k
				}
			}
			delete(a.daily, oldest)
		}
		d = &dailyCounters{Date: day}
		a.daily[day] = d
	}
	return d
}

func (a *PrivacyAnalytics) RecordPageView(page string) {
	switch page {
	case "home":
		a.PageHome.Add(1)
	case "status":
		a.PageStatus.Add(1)
	case "terms":
		a.PageTerms.Add(1)
	case "privacy":
		a.PagePrivacy.Add(1)
	case "refunds":
		a.PageRefunds.Add(1)
	}
	a.mu.Lock()
	a.todayLocked().PageViews++
	a.mu.Unlock()
}

func (a *PrivacyAnalytics) RecordDownload(platform string) {
	a.mu.Lock()
	a.downloads[platform]++
	a.todayLocked().Downloads++
	a.mu.Unlock()
}

func (a *PrivacyAnalytics) RecordStripeStarted() {
	a.StripeStarted.Add(1)
	a.mu.Lock()
	a.todayLocked().StripeStarted++
	a.mu.Unlock()
}

// RecordReferralCheckout increments a privacy-preserving aggregate counter for a sanitized
// creator promo/referral code (zero cookies, zero IPs, zero PII; bounded to 1024 unique codes).
func (a *PrivacyAnalytics) RecordReferralCheckout(refCode string) {
	code := SanitizeRefCode(refCode)
	if code == "" {
		return
	}
	a.mu.Lock()
	if a.referrals == nil {
		a.referrals = make(map[string]uint64)
	}
	if _, exists := a.referrals[code]; exists || len(a.referrals) < 1024 {
		a.referrals[code]++
	}
	a.mu.Unlock()
}

func (a *PrivacyAnalytics) RecordStripeCompleted() {
	a.StripeCompleted.Add(1)
	a.mu.Lock()
	a.todayLocked().StripeCompleted++
	a.mu.Unlock()
}

// RecordStripeCompletedOnce records a confirmed Stripe checkout completion at most once
// per checkout session ID using an irreversible SHA3-256 hash (zero raw session IDs in RAM).
func (a *PrivacyAnalytics) RecordStripeCompletedOnce(sessionID string) bool {
	if sessionID == "" {
		a.RecordStripeCompleted()
		return true
	}
	h := sha3.Sum256([]byte("qveil-stripe-completed-v1:" + sessionID))
	a.mu.Lock()
	if a.completedStripeSessions == nil {
		a.completedStripeSessions = make(map[[32]byte]struct{})
	}
	if _, seen := a.completedStripeSessions[h]; seen {
		a.mu.Unlock()
		return false
	}
	if len(a.completedStripeSessions) >= 10000 {
		clear(a.completedStripeSessions)
	}
	a.completedStripeSessions[h] = struct{}{}
	a.StripeCompleted.Add(1)
	a.todayLocked().StripeCompleted++
	a.mu.Unlock()
	return true
}

func (a *PrivacyAnalytics) RecordBlindMint(receiptID string, count int) {
	if count <= 0 {
		count = 1
	}
	a.VouchersMinted.Add(uint64(count))
	a.mu.Lock()
	d := a.todayLocked()
	switch {
	case strings.HasPrefix(receiptID, "pow:"):
		a.PoWTrialsMinted.Add(1)
		d.PoWTrials++
	case strings.HasPrefix(receiptID, "solana:"):
		a.SolanaMinted.Add(1)
		d.SolanaMinted++
	}
	a.mu.Unlock()
}

func (a *PrivacyAnalytics) Snapshot() map[string]any {
	a.mu.RLock()
	dlCopy := make(map[string]uint64, len(a.downloads))
	var totalDL uint64
	for k, v := range a.downloads {
		dlCopy[k] = v
		totalDL += v
	}
	refCopy := make(map[string]uint64, len(a.referrals))
	for k, v := range a.referrals {
		refCopy[k] = v
	}
	days := make([]dailyCounters, 0, len(a.daily))
	for _, d := range a.daily {
		days = append(days, *d)
	}
	a.mu.RUnlock()

	sort.Slice(days, func(i, j int) bool { return days[i].Date > days[j].Date })

	totalPages := a.PageHome.Load() + a.PageStatus.Load() + a.PageTerms.Load() + a.PagePrivacy.Load() + a.PageRefunds.Load()
	return map[string]any{
		"ok":               true,
		"privacyGuarantee": "zero-ip-zero-cookie-zero-pii-aggregate-counters-only",
		"startedAt":        a.started.Format(time.RFC3339),
		"uptimeSeconds":    int64(time.Since(a.started).Seconds()),
		"totals": map[string]uint64{
			"pageViewsTotal":          totalPages,
			"pageViewsHome":           a.PageHome.Load(),
			"pageViewsStatus":         a.PageStatus.Load(),
			"pageViewsLegal":          a.PageTerms.Load() + a.PagePrivacy.Load() + a.PageRefunds.Load(),
			"downloadsTotal":          totalDL,
			"directoryFetches":        a.DirectoryFetches.Load(),
			"powTrialsMinted":         a.PoWTrialsMinted.Load(),
			"stripeCheckoutsStarted":  a.StripeStarted.Load(),
			"stripeCheckoutsComplete": a.StripeCompleted.Load(),
			"solanaPaymentsMinted":    a.SolanaMinted.Load(),
			"vouchersMintedTotal":     a.VouchersMinted.Load(),
			"vouchersVerifiedTotal":   a.VouchersVerified.Load(),
		},
		"downloadsByPlatform": dlCopy,
		"referralsByCode":     refCopy,
		"daily":               days,
	}
}

var downloadReleaseTargets = map[string]string{
	"macos-arm64":           "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/Q-Veil-v1.7.0-macos-arm64.app.zip",
	"darwin-arm64":          "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/Q-Veil-v1.7.0-macos-arm64.app.zip",
	"darwin-amd64":          "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/qveil-ui-darwin-amd64",
	"android-arm64":         "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/Q-Veil-v1.7.0-android-arm64.apk",
	"android":               "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/Q-Veil-v1.7.0-android-arm64.apk",
	"windows-amd64":         "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/Q-Veil-v1.7.0-windows-amd64-setup.exe",
	"linux-amd64":           "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/qveil-vpn_1.7.0_amd64.deb",
	"linux-arm64":           "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/qveil-vpn_1.7.0_arm64.deb",
	"whisper-macos-arm64":   "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/Q-Veil-Whisper-v1.7.0-macos-arm64.app.zip",
	"whisper-macos-amd64":   "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/qveil-whisper-darwin-amd64",
	"whisper-android-arm64": "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/Q-Veil-Whisper-v1.7.0-android-arm64.apk",
	"whisper-android":       "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/Q-Veil-Whisper-v1.7.0-android-arm64.apk",
	"whisper-windows-amd64": "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/Q-Veil-v1.7.0-windows-amd64-setup.exe",
	"whisper-linux-amd64":   "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/qveil-whisper_1.7.0_amd64.deb",
	"whisper-linux-arm64":   "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/qveil-whisper_1.7.0_arm64.deb",
}

func (s *IssuerHTTPServer) handleDownloadRedirect(w http.ResponseWriter, r *http.Request) {
	platform := strings.TrimPrefix(r.URL.Path, "/download/")
	target, ok := downloadReleaseTargets[platform]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if s.Analytics != nil {
		s.Analytics.RecordDownload(platform)
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *IssuerHTTPServer) checkAnalyticsAuth(r *http.Request) bool {
	if len(s.AnalyticsToken) < 16 {
		return false // Fail-closed: never expose analytics without a configured secret token
	}
	// Accept Authorization: Bearer <token> or HTTP Basic Auth password
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		tok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		if len(tok) == len(s.AnalyticsToken) && subtle.ConstantTimeCompare([]byte(tok), s.AnalyticsToken) == 1 {
			return true
		}
	}
	if _, pass, ok := r.BasicAuth(); ok {
		if len(pass) == len(s.AnalyticsToken) && subtle.ConstantTimeCompare([]byte(pass), s.AnalyticsToken) == 1 {
			return true
		}
	}
	return false
}

func (s *IssuerHTTPServer) handleAnalyticsJSON(w http.ResponseWriter, r *http.Request) {
	if !s.checkAnalyticsAuth(r) {
		http.NotFound(w, r) // Return 404 on clearnet so endpoint isn't even enumerable
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if s.Analytics == nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false})
		return
	}
	_ = json.NewEncoder(w).Encode(s.Analytics.Snapshot())
}

func (s *IssuerHTTPServer) handleAnalyticsPage(w http.ResponseWriter, r *http.Request) {
	if !s.checkAnalyticsAuth(r) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(analyticsPageHTML))
}

const analyticsPageHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Q-Veil VPN — Zero-PII Public Analytics</title>
<style>
  :root { --bg:#080c14; --card:#111827; --border:#1f2a44; --fg:#f1f5f9; --muted:#94a3b8; --accent:#22d3ee; --ok:#34d399; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:radial-gradient(900px 400px at 50% -100px, rgba(34,211,238,.09), transparent 65%), var(--bg); color:var(--fg); line-height:1.6; }
  header.nav { position:sticky; top:0; background:rgba(8,12,20,.88); backdrop-filter:blur(12px); border-bottom:1px solid var(--border); }
  .nav-inner { max-width:980px; margin:0 auto; padding:.85rem 1.25rem; display:flex; align-items:center; justify-content:space-between; }
  .brand { display:flex; align-items:center; gap:.55rem; font-weight:800; color:var(--fg); text-decoration:none; }
  .brand-dot { width:11px; height:11px; border-radius:999px; background:linear-gradient(135deg, var(--accent), var(--ok)); }
  main { max-width:980px; margin:2rem auto 4rem; padding:0 1.25rem; }
  .pill { display:inline-block; background:rgba(52,211,153,.12); color:var(--ok); border:1px solid rgba(52,211,153,.32); padding:.2rem .65rem; border-radius:999px; font-size:.78rem; font-weight:700; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(190px, 1fr)); gap:.9rem; margin:1.25rem 0; }
  .kpi { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:1.1rem 1.2rem; }
  .kpi .lbl { font-size:.8rem; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; }
  .kpi .val { font-size:1.95rem; font-weight:800; color:var(--fg); margin-top:.25rem; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:1.35rem; margin-top:1rem; }
  table { width:100%; border-collapse:collapse; font-size:.9rem; margin-top:.5rem; }
  th, td { text-align:left; padding:.65rem .75rem; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-size:.8rem; text-transform:uppercase; }
  a { color:#38bdf8; text-decoration:none; }
</style>
</head>
<body>
<header class="nav">
  <div class="nav-inner">
    <a class="brand" href="/"><span class="brand-dot"></span><span>Q-Veil VPN Analytics</span></a>
    <a href="/">&larr; Back to Q-Veil VPN</a>
  </div>
</header>
<main>
  <span class="pill">Zero-IP · Zero-Cookie · Zero-PII Aggregate Counters Only</span>
  <h1 style="margin:.6rem 0 .25rem;">Live Privacy-Preserving Telemetry</h1>
  <p id="meta" style="color:var(--muted);margin:0;">Loading live counters...</p>

  <div class="grid" id="kpis"></div>

  <div class="card">
    <h2 style="margin:0 0 .4rem;font-size:1.1rem;">Downloads by Platform (v1.7.0)</h2>
    <div id="platforms" style="color:var(--muted);font-size:.92rem;">Loading...</div>
  </div>

  <div class="card">
    <h2 style="margin:0 0 .4rem;font-size:1.1rem;">Daily Aggregate Breakdown (UTC)</h2>
    <table>
      <thead><tr><th>Date</th><th>Page Views</th><th>Downloads</th><th>Free PoW Trials</th><th>Stripe Started</th><th>Stripe Paid</th><th>Solana Mints</th></tr></thead>
      <tbody id="daily-body"></tbody>
    </table>
  </div>
</main>
<script>
async function refresh() {
  try {
    const d = await fetch('/v1/analytics').then(r => r.json());
    const t = d.totals || {};
    document.getElementById('meta').textContent = 'Since ' + d.startedAt + ' · Uptime ' + Math.floor((d.uptimeSeconds || 0)/60) + 'm · Auto-refreshes every 10s';
    const cards = [
      ['Page Views', t.pageViewsTotal || 0],
      ['App Downloads', t.downloadsTotal || 0],
      ['Free PoW Trials', t.powTrialsMinted || 0],
      ['Stripe Checkouts', t.stripeCheckoutsStarted || 0],
      ['Stripe Paid', t.stripeCheckoutsComplete || 0],
      ['Solana Mints', t.solanaPaymentsMinted || 0],
      ['Passes Minted', t.vouchersMintedTotal || 0],
      ['Directory Fetches', t.directoryFetches || 0],
    ];
    document.getElementById('kpis').innerHTML = cards.map(([k,v]) =>
      '<div class="kpi"><div class="lbl">' + k + '</div><div class="val">' + Number(v).toLocaleString() + '</div></div>'
    ).join('');

    const dl = d.downloadsByPlatform || {};
    const entries = Object.entries(dl).sort((a,b) => b[1]-a[1]);
    document.getElementById('platforms').innerHTML = entries.length
      ? entries.map(([p,c]) => '<span style="display:inline-block;margin:.25rem .6rem .25rem 0;padding:.3rem .7rem;background:#0a101d;border:1px solid #1f2a44;border-radius:8px;color:#e2e8f0;"><strong>' + p + '</strong>: ' + c + '</span>').join('')
      : 'No download redirects recorded yet since last restart.';

    const rows = d.daily || [];
    document.getElementById('daily-body').innerHTML = rows.length
      ? rows.map(r => '<tr><td>' + r.date + '</td><td>' + r.pageViews + '</td><td>' + r.downloads + '</td><td>' + r.powTrials + '</td><td>' + r.stripeStarted + '</td><td>' + r.stripeCompleted + '</td><td>' + r.solanaMinted + '</td></tr>').join('')
      : '<tr><td colspan="7" style="color:#94a3b8;">Waiting for traffic...</td></tr>';
  } catch (e) {
    document.getElementById('meta').textContent = 'Error loading analytics: ' + e.message;
  }
}
refresh();
setInterval(refresh, 10000);
</script>
</body>
</html>`
