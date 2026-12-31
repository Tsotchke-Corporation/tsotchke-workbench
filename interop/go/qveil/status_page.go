package qveil

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"
)

type serviceProbeTarget struct {
	Name string
	URL  string
}

type serviceProbeResult struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	OK        bool   `json:"ok"`
	Status    int    `json:"httpStatus"`
	LatencyMs int64  `json:"latencyMs"`
}

var (
	statusCacheMu sync.Mutex
	statusCacheAt time.Time
	statusCached  []serviceProbeResult
)

var ecosystemProbeTargets = []serviceProbeTarget{
	{Name: "Workbench Verifier (5 Eshkol WASM + Moonlab PQC)", URL: "https://workbench.tsotchke.net/api/describe"},
	{Name: "PQ-AEGIS Solana Mainnet Control Plane", URL: "https://pq.tsotchke.net/api/health"},
	{Name: "Moonlab FIPS-203/204/205 PQC API", URL: "https://api.tsotchke.net/v1/pqc/status"},
}

func probeEcosystemServices(ctx context.Context) []serviceProbeResult {
	statusCacheMu.Lock()
	if time.Since(statusCacheAt) < 30*time.Second && len(statusCached) > 0 {
		out := append([]serviceProbeResult(nil), statusCached...)
		statusCacheMu.Unlock()
		return out
	}
	statusCacheMu.Unlock()

	results := make([]serviceProbeResult, len(ecosystemProbeTargets))
	var wg sync.WaitGroup
	wg.Add(len(ecosystemProbeTargets))
	client := &http.Client{Timeout: 4 * time.Second}

	for i, t := range ecosystemProbeTargets {
		go func(idx int, target serviceProbeTarget) {
			defer wg.Done()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL, nil)
			if err != nil {
				results[idx] = serviceProbeResult{Name: target.Name, URL: target.URL, OK: false}
				return
			}
			start := time.Now()
			resp, err := client.Do(req)
			lat := time.Since(start).Milliseconds()
			if err != nil {
				results[idx] = serviceProbeResult{Name: target.Name, URL: target.URL, OK: false, LatencyMs: lat}
				return
			}
			_ = resp.Body.Close()
			results[idx] = serviceProbeResult{
				Name:      target.Name,
				URL:       target.URL,
				OK:        resp.StatusCode >= 200 && resp.StatusCode < 300,
				Status:    resp.StatusCode,
				LatencyMs: lat,
			}
		}(i, t)
	}
	wg.Wait()

	statusCacheMu.Lock()
	statusCached = append([]serviceProbeResult(nil), results...)
	statusCacheAt = time.Now()
	statusCacheMu.Unlock()
	return results
}

func (s *IssuerHTTPServer) handleStatusJSON(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	epoch := s.Issuer.Epoch
	p := s.prober
	relaysCount := len(s.relays)
	s.mu.RUnlock()

	var relayHealth any
	if p != nil {
		relayHealth = p.Snapshot()
	} else {
		relayHealth = map[string]any{"totalRelays": relaysCount, "aliveRelays": relaysCount}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":          true,
		"service":     "qveil-issuer",
		"epoch":       epoch,
		"authorityId": s.Authority.IDHex,
		"pqcSuite":    "X25519 + HQC-256 (NIST IR 8545) + ML-KEM-1024 (FIPS-203) / Ed25519 + SLH-DSA (FIPS-205) + ML-DSA-87 (FIPS-204)",
		"blindScheme": "RFC9474-RSABSSA-SHA384-PSS-Randomized",
		"stealthUTLS": []string{"chrome", "firefox", "safari", "ios", "edge"},
		"verification": map[string]string{
			"proverif":   "formal/qip01_qveil.pv (ProVerif 2.05)",
			"z3":         "formal/qip01_qveil_z3_proof.smt2 (16/16 UNSAT, Theorems 1-12)",
			"eshkolWasm": "5 compiled Eshkol LLVM->WASM engines",
			"release":    "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/tag/v1.6.9",
		},
		"relays":   relayHealth,
		"services": probeEcosystemServices(r.Context()),
	})
}

func (s *IssuerHTTPServer) handleStatusPage(w http.ResponseWriter, _ *http.Request) {
	if s.Analytics != nil {
		s.Analytics.RecordPageView("status")
	}
	s.mu.RLock()
	epoch := s.Issuer.Epoch
	s.mu.RUnlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	html := strings.ReplaceAll(statusPageHTML, "__EPOCH__", epoch)
	html = strings.ReplaceAll(html, "__AUTHORITY_ID__", s.Authority.IDHex)
	_, _ = w.Write([]byte(html))
}

const statusPageHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Q-Veil VPN — Live Network Status &amp; Formal Proofs</title>
<meta name="description" content="Live status, bare-metal relay health, and machine-checked ProVerif &amp; Z3 formal security proofs for Q-Veil VPN.">
<meta property="og:title" content="Q-Veil VPN — Live Network Status &amp; Formal Proofs">
<meta property="og:description" content="Live status, 7-city bare-metal relay health, and machine-checked ProVerif &amp; Z3 formal security proofs for Q-Veil VPN.">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Tsotchke Corporation">
<meta property="og:url" content="https://vpn.tsotchke.net/status">
<meta property="og:image" content="https://vpn.tsotchke.net/og-vpn.jpg?v=20261230s">
<meta property="og:image:secure_url" content="https://vpn.tsotchke.net/og-vpn.jpg?v=20261230s">
<meta property="og:image:type" content="image/jpeg">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:image" content="https://vpn.tsotchke.net/og-vpn.jpg?v=20261230s">
<style>
  :root { --bg:#080c14; --card:#111827; --border:#1f2a44; --fg:#f1f5f9; --muted:#94a3b8; --accent:#22d3ee; --ok:#34d399; --err:#f87171; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:radial-gradient(900px 400px at 50% -100px, rgba(34,211,238,.09), transparent 65%), var(--bg); color:var(--fg); line-height:1.65; }
  header.nav { position:sticky; top:0; z-index:40; background:rgba(8,12,20,.88); backdrop-filter:blur(12px); border-bottom:1px solid var(--border); }
  .nav-inner { max-width:920px; margin:0 auto; padding:.85rem 1.25rem; display:flex; align-items:center; justify-content:space-between; gap:1rem; flex-wrap:wrap; }
  .brand { display:flex; align-items:center; gap:.55rem; font-weight:800; color:var(--fg); text-decoration:none; }
  .brand-dot { width:11px; height:11px; border-radius:999px; background:linear-gradient(135deg, var(--accent), var(--ok)); }
  .nav-links { display:flex; gap:1.1rem; flex-wrap:wrap; font-size:.9rem; }
  .nav-links a { color:var(--muted); text-decoration:none; font-weight:500; }
  .nav-links a:hover { color:var(--fg); }
  main { max-width:860px; margin:2.25rem auto 3.5rem; padding:0 1.25rem; }
  h1 { font-size:clamp(1.7rem, 3.5vw, 2.3rem); margin:.35rem 0 .5rem; line-height:1.18; }
  h2 { font-size:1.15rem; margin:0 0 .65rem; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:1.35rem 1.5rem; margin:1rem 0; }
  .badge { display:inline-block; padding:.22rem .65rem; border-radius:999px; font-size:.78rem; font-weight:700; margin-right:.35rem; }
  .ok { background:rgba(52,211,153,.14); color:var(--ok); border:1px solid rgba(52,211,153,.32); }
  .err { background:rgba(248,113,113,.14); color:var(--err); border:1px solid rgba(248,113,113,.32); }
  code { background:#0a101d; border:1px solid #1a253b; padding:.14rem .42rem; border-radius:6px; color:#7dd3fc; font-size:.85rem; }
  a { color:#38bdf8; }
  .row { display:flex; justify-content:space-between; align-items:center; gap:.75rem; flex-wrap:wrap; padding:.6rem 0; border-bottom:1px solid #1a2236; }
  .row:last-child { border-bottom:0; }
  footer { max-width:860px; margin:0 auto; padding:1.5rem 1.25rem 3rem; border-top:1px solid var(--border); font-size:.86rem; color:var(--muted); display:flex; justify-content:space-between; gap:1rem; flex-wrap:wrap; }
  footer a { color:#38bdf8; text-decoration:none; margin-right:1rem; }
</style>
</head>
<body>
<header class="nav">
  <div class="nav-inner">
    <a class="brand" href="/"><span class="brand-dot" aria-hidden="true"></span><span>Q-Veil VPN</span></a>
    <nav class="nav-links" aria-label="Primary">
      <a href="/#quickstart">Quickstart</a>
      <a href="/#pricing">Pricing</a>
      <a href="/status">Status &amp; Proofs</a>
      <a href="/terms">Terms</a>
      <a href="/privacy">Privacy</a>
      <a href="/refunds">Refunds</a>
    </nav>
  </div>
</header>
<main>
  <p style="margin:0 0 .5rem;"><a href="/">&larr; Back to Q-Veil VPN</a></p>
  <h1>Live Trust, Network Status &amp; Formal Proofs</h1>
  <p><span class="badge ok">v1.6.9 · 7 Global Cities</span> <span class="badge ok">Zero-Lattice-SPOF PQC</span> <span class="badge ok">Epoch __EPOCH__</span> <span class="badge ok">RAM-Only Relays</span></p>

  <div class="card">
    <h2>Live Independent Bare-Metal Relay Fleet</h2>
    <div id="relays"><p style="color:#94a3b8;">Probing live QUIC/HTTP3 relays...</p></div>
  </div>

  <div class="card">
    <h2>Live Infrastructure</h2>
    <div id="services"><p style="color:#94a3b8;">Probing live Tsotchke services...</p></div>
  </div>

  <div class="card">
    <h2>Cryptographic &amp; Formal Verification Proofs</h2>
    <ul>
      <li><strong>Zero-Lattice-SPOF Hybrid PQC:</strong> <code>X25519 + HQC-256 (Code-Based) + ML-KEM-1024</code> &amp; <code>Ed25519 + SLH-DSA (Hash-Based) + ML-DSA-87</code></li>
      <li><strong>Unblockable Anti-DPI Stealth:</strong> 3-Hop uTLS (Chrome/Firefox/Safari/iOS/Edge) TLS 1.3 + active-probe decoy + 4096 B uniform cells + DAITA</li>
      <li><strong>Formal Proofs:</strong> ProVerif 2.05 (<code>formal/qip01_qveil.pv</code>) + Z3 16/16 UNSAT (<code>formal/qip01_qveil_z3_proof.smt2</code>) + 5 compiled Eshkol LLVM&rarr;WASM engines</li>
      <li><strong>Reproducible Releases:</strong> <a href="https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/tag/v1.6.9" target="_blank" rel="noopener">GitHub Release v1.6.9 + SLSA L3 &amp; SHA256SUMS.txt &nearr;</a></li>
    </ul>
    <p style="font-size:.85rem;color:#94a3b8;">Pinned Directory Authority ID: <code>__AUTHORITY_ID__</code></p>
  </div>
</main>
<footer>
  <div><strong>Q-Veil VPN</strong> · Tsotchke Corporation</div>
  <div><a href="/">Home</a><a href="/status">Status</a><a href="/terms">Terms</a><a href="/privacy">Privacy</a><a href="/refunds">Refunds</a></div>
</footer>
<script>
function buildStatusRow(titleText, subText, ok, badgeText) {
  const row = document.createElement('div');
  row.className = 'row';

  const left = document.createElement('div');
  const strong = document.createElement('strong');
  strong.textContent = titleText;
  const br = document.createElement('br');
  const small = document.createElement('small');
  small.style.color = '#94a3b8';
  small.textContent = subText;
  left.appendChild(strong);
  left.appendChild(br);
  left.appendChild(small);

  const right = document.createElement('div');
  const badge = document.createElement('span');
  badge.className = 'badge ' + (ok ? 'ok' : 'err');
  badge.textContent = badgeText;
  right.appendChild(badge);

  row.appendChild(left);
  row.appendChild(right);
  return row;
}

fetch('/v1/status').then(r => r.json()).then(d => {
  const rWrap = document.getElementById('relays');
  const rList = (d.relays && Array.isArray(d.relays.relays)) ? d.relays.relays : [];
  if (rWrap) {
    rWrap.replaceChildren();
    if (rList.length) {
      for (const r of rList) {
        const title = String(r.jurisdiction || r.region || r.addr || '') + ' (' + String(r.role || '') + ')';
        const sub = String(r.region || '') + ' · AS' + String(r.asn ?? '') + ' · ' + String(r.transport || 'quic').toUpperCase();
        const badgeText = r.alive ? ('ONLINE (' + String(r.latencyMs ?? 0) + 'ms)') : 'OFFLINE';
        rWrap.appendChild(buildStatusRow(title, sub, Boolean(r.alive), badgeText));
      }
    } else {
      const p = document.createElement('p');
      p.style.color = '#94a3b8';
      p.textContent = 'Probing live relays...';
      rWrap.appendChild(p);
    }
  }
  const wrap = document.getElementById('services');
  if (wrap) {
    wrap.replaceChildren();
    const sList = Array.isArray(d.services) ? d.services : [];
    for (const s of sList) {
      const badgeText = s.ok ? ('OPERATIONAL (' + String(s.latencyMs ?? 0) + 'ms)') : 'DEGRADED';
      wrap.appendChild(buildStatusRow(String(s.name || ''), String(s.url || ''), Boolean(s.ok), badgeText));
    }
  }
}).catch(e => {
  const wrap = document.getElementById('services');
  if (wrap) wrap.textContent = 'Status load error: ' + e.message;
});
</script>
</body>
</html>`
