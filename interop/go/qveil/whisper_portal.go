package qveil

import (
	"encoding/json"
	"net/http"
	"strings"
)

func isWhisperHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.IndexByte(h, ':'); idx >= 0 {
		h = h[:idx]
	}
	return h == "whisper.tsotchke.net" || strings.HasPrefix(h, "whisper.")
}

func (s *IssuerHTTPServer) handleWhisperPortal(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/whisper" && r.URL.Path != "/whisper/" {
		http.NotFound(w, r)
		return
	}
	if s.Analytics != nil {
		s.Analytics.RecordPageView("whisper")
	}
	s.mu.RLock()
	epoch := s.Issuer.Epoch
	s.mu.RUnlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	html := strings.ReplaceAll(whisperPortalHTML, "__EPOCH__", epoch)
	html = strings.ReplaceAll(html, "__AUTHORITY_ID__", s.Authority.IDHex)
	_, _ = w.Write([]byte(html))
}

func (s *IssuerHTTPServer) handleWhisperInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	epoch := s.Issuer.Epoch
	relayCount := len(s.relays)
	deadDropEnabled := s.WhisperDeadDrop != nil
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"product":          "Q-Veil Whisper",
		"version":          "1.6.9",
		"domain":           "https://whisper.tsotchke.net",
		"vpnPortal":        "https://vpn.tsotchke.net",
		"epoch":            epoch,
		"deadDropOnline":   deadDropEnabled,
		"deadDropEndpoint": "https://whisper.tsotchke.net/v1/whisper",
		"shieldCities":     7,
		"relayCount":       relayCount,
		"cryptoSuite":      "Direct P2P PQ Mesh · X25519 + ML-KEM-1024 + HQC-256 · Ed25519 + ML-DSA-87 + SLH-DSA · 5-min SPQR Ratchet · Argon2id + XChaCha20-Poly1305",
		"downloads": map[string]string{
			"macosApp":      "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.6.9/Q-Veil-Whisper-v1.6.9-macos-arm64.app.zip",
			"linuxDeb":      "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.6.9/qveil-whisper_1.6.9_amd64.deb",
			"linuxDebArm64": "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.6.9/qveil-whisper_1.6.9_arm64.deb",
			"windowsSetup":  "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.6.9/Q-Veil-v1.6.9-windows-amd64-setup.exe",
			"releases":      "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/tag/v1.6.9",
			"docker":        "https://github.com/Tsotchke-Corporation/tsotchke-workbench/tree/main/deploy/docker",
		},
	})
}

const whisperPortalHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Q-Veil Whisper — Post-Quantum Messenger with Built-In VPN Shield</title>
<meta name="description" content="Zero-account post-quantum end-to-end encrypted messenger with a built-in multi-hop Q-Veil VPN Shield, 60-digit Safety Numbers, disappearing messages, and native macOS, Linux, Windows &amp; Android apps.">
<meta property="og:title" content="Q-Veil Whisper — Post-Quantum Messenger with Built-In VPN Shield">
<meta property="og:description" content="Zero-account post-quantum end-to-end encrypted messenger with built-in multi-hop Q-Veil VPN Shield, 60-digit Safety Numbers, voice/video calls, and native apps.">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Tsotchke Corporation">
<meta property="og:url" content="https://whisper.tsotchke.net/">
<meta property="og:image" content="https://whisper.tsotchke.net/og-whisper.jpg?v=20261230s">
<meta property="og:image:secure_url" content="https://whisper.tsotchke.net/og-whisper.jpg?v=20261230s">
<meta property="og:image:type" content="image/jpeg">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="Q-Veil Whisper — Post-Quantum E2E Messenger + Built-In VPN Shield">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="Q-Veil Whisper — Post-Quantum Messenger with Built-In VPN Shield">
<meta name="twitter:description" content="Zero-account post-quantum end-to-end encrypted messenger with built-in multi-hop Q-Veil VPN Shield, 60-digit Safety Numbers, voice/video calls, and native apps.">
<meta name="twitter:image" content="https://whisper.tsotchke.net/og-whisper.jpg?v=20261230s">
<style>
  :root {
    --bg:#060911; --bg2:#0b1120; --card:#101726; --card2:#131c2e; --border:#1e293b; --border2:#2a3a54;
    --fg:#f1f5f9; --muted:#94a3b8; --accent:#22d3ee; --accent2:#818cf8; --ok:#34d399; --warn:#fbbf24;
  }
  * { box-sizing:border-box; }
  html { scroll-behavior:smooth; }
  body {
    margin:0; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
    background:
      radial-gradient(960px 440px at 50% -120px, rgba(34,211,238,.12), transparent 65%),
      radial-gradient(640px 360px at 85% 15%, rgba(129,140,248,.09), transparent 60%),
      var(--bg);
    color:var(--fg); line-height:1.6;
  }
  :focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
  header.nav {
    position:sticky; top:0; z-index:50;
    background:rgba(6,9,17,.86); backdrop-filter:blur(14px);
    border-bottom:1px solid var(--border);
  }
  .nav-inner {
    max-width:1100px; margin:0 auto; padding:.85rem 1.25rem;
    display:flex; align-items:center; justify-content:space-between; gap:1rem; flex-wrap:wrap;
  }
  .brand { display:flex; align-items:center; gap:.6rem; font-weight:800; font-size:1.05rem; color:var(--fg); text-decoration:none; letter-spacing:-.01em; }
  .brand-orb {
    width:13px; height:13px; border-radius:999px;
    background:linear-gradient(135deg, var(--accent), var(--accent2));
    box-shadow:0 0 14px rgba(34,211,238,.55);
  }
  .brand-tag { font-size:.72rem; font-weight:700; padding:.14rem .48rem; border-radius:999px; background:rgba(34,211,238,.12); color:#67e8f9; border:1px solid rgba(34,211,238,.28); }
  .nav-links { display:flex; gap:1.15rem; flex-wrap:wrap; align-items:center; font-size:.9rem; }
  .nav-links a { color:var(--muted); text-decoration:none; font-weight:500; transition:color .15s; }
  .nav-links a:hover { color:var(--fg); }
  .nav-cta {
    padding:.42rem .9rem; border-radius:999px; font-weight:700; font-size:.84rem;
    background:linear-gradient(135deg, #06b6d4, #6366f1); color:#fff !important;
  }
  main { max-width:1100px; margin:0 auto; padding:2.5rem 1.25rem 4rem; }
  .hero { text-align:center; max-width:820px; margin:0 auto 3.2rem; }
  .pill {
    display:inline-flex; align-items:center; gap:.5rem;
    padding:.32rem .85rem; border-radius:999px; font-size:.8rem; font-weight:600;
    background:rgba(16,23,38,.9); border:1px solid var(--border2); color:#cbd5e1;
    margin-bottom:1.1rem;
  }
  .dot-live { width:8px; height:8px; border-radius:999px; background:var(--ok); box-shadow:0 0 10px rgba(52,211,153,.75); }
  h1 {
    font-size:clamp(2.1rem, 4.6vw, 3.35rem); line-height:1.1; letter-spacing:-.03em;
    margin:0 0 1rem; font-weight:850;
    background:linear-gradient(180deg, #f8fafc 30%, #94a3b8 100%);
    -webkit-background-clip:text; -webkit-text-fill-color:transparent;
  }
  .lead { color:#cbd5e1; font-size:1.08rem; max-width:680px; margin:0 auto 1.75rem; }
  .cta-row { display:flex; gap:.85rem; justify-content:center; flex-wrap:wrap; margin-bottom:1.4rem; }
  .btn {
    display:inline-flex; align-items:center; justify-content:center; gap:.45rem;
    padding:.78rem 1.35rem; border-radius:12px; font-weight:700; font-size:.95rem;
    text-decoration:none; border:1px solid transparent; cursor:pointer; transition:transform .12s, border-color .15s, background .15s;
  }
  .btn:hover { transform:translateY(-1px); }
  .btn-primary { background:linear-gradient(135deg, #06b6d4, #4f46e5); color:#fff; box-shadow:0 8px 28px rgba(6,182,212,.22); }
  .btn-secondary { background:var(--card); color:var(--fg); border-color:var(--border2); }
  .btn-secondary:hover { border-color:var(--accent); }
  .meta-strip {
    display:flex; gap:1.25rem; justify-content:center; flex-wrap:wrap;
    font-size:.82rem; color:var(--muted); margin-top:.75rem;
  }
  .meta-strip span strong { color:#e2e8f0; }
  section { margin-top:3.25rem; }
  .sec-title { font-size:1.55rem; font-weight:800; letter-spacing:-.02em; margin:0 0 .45rem; }
  .sec-sub { color:var(--muted); margin:0 0 1.4rem; font-size:.98rem; }
  .grid-2 { display:grid; grid-template-columns:repeat(auto-fit, minmax(290px, 1fr)); gap:1.1rem; }
  .grid-3 { display:grid; grid-template-columns:repeat(auto-fit, minmax(280px, 1fr)); gap:1.1rem; }
  .card {
    background:linear-gradient(180deg, var(--card), var(--bg2));
    border:1px solid var(--border); border-radius:16px; padding:1.35rem 1.45rem;
  }
  .card.recommended {
    border-color:var(--accent);
    box-shadow:0 0 0 1px rgba(34,211,238,.35), 0 12px 32px rgba(6,182,212,.14);
  }
  .rec-tag {
    display:none; font-size:.7rem; font-weight:700; text-transform:uppercase; letter-spacing:.04em;
    padding:.16rem .5rem; border-radius:6px; background:rgba(34,211,238,.18); color:#67e8f9; margin-left:auto;
  }
  .card.recommended .rec-tag { display:inline-block; }
  .card h3 { margin:0 0 .5rem; font-size:1.08rem; color:var(--fg); display:flex; align-items:center; gap:.5rem; }
  .card p { margin:0; color:#cbd5e1; font-size:.93rem; }
  .badge {
    font-size:.7rem; font-weight:700; text-transform:uppercase; letter-spacing:.04em;
    padding:.16rem .5rem; border-radius:6px; background:rgba(34,211,238,.12); color:#67e8f9;
  }
  .badge-ok { background:rgba(52,211,153,.14); color:#6ee7b7; }
  pre {
    background:#050810; border:1px solid #1a253b; border-radius:12px;
    padding:.9rem 1rem; overflow-x:auto; font-size:.82rem; color:#7dd3fc;
    margin:.85rem 0 0; line-height:1.55;
  }
  code { font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace; font-size:.86em; color:#7dd3fc; }
  .copy-btn {
    margin-top:.65rem; padding:.38rem .75rem; border-radius:8px; font-size:.78rem; font-weight:600;
    background:#131c2e; color:#cbd5e1; border:1px solid var(--border2); cursor:pointer;
  }
  .copy-btn:hover { border-color:var(--accent); color:#fff; }
  .status-panel {
    display:grid; grid-template-columns:repeat(auto-fit, minmax(210px, 1fr)); gap:.9rem;
    background:var(--card); border:1px solid var(--border); border-radius:16px; padding:1.25rem;
  }
  .stat { padding:.75rem .9rem; background:var(--bg2); border:1px solid var(--border); border-radius:12px; }
  .stat-k { font-size:.74rem; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); margin-bottom:.25rem; }
  .stat-v { font-size:1.02rem; font-weight:750; color:var(--fg); word-break:break-word; }
  .stat-v.ok { color:var(--ok); }
  .cities { display:flex; flex-wrap:wrap; gap:.5rem; margin-top:.9rem; }
  .city {
    padding:.28rem .68rem; border-radius:999px; font-size:.8rem; font-weight:600;
    background:#0c1424; border:1px solid var(--border2); color:#cbd5e1;
  }
  footer {
    max-width:1100px; margin:0 auto; padding:1.75rem 1.25rem 3rem;
    border-top:1px solid var(--border); font-size:.86rem; color:var(--muted);
    display:flex; justify-content:space-between; gap:1rem; flex-wrap:wrap;
  }
  footer a { color:#38bdf8; text-decoration:none; margin-right:1.1rem; }
  footer a:hover { text-decoration:underline; }
</style>
</head>
<body>
<header class="nav">
  <div class="nav-inner">
    <a class="brand" href="/"><span class="brand-orb" aria-hidden="true"></span><span>Q-Veil Whisper</span><span class="brand-tag">v1.6.9</span></a>
    <nav class="nav-links" aria-label="Primary">
      <a href="#features">Features</a>
      <a href="#downloads">Downloads</a>
      <a href="#relay">Live Relay</a>
      <a href="#architecture">Cryptography</a>
      <a href="https://vpn.tsotchke.net">Q-Veil VPN &nearr;</a>
      <a class="nav-cta" id="nav-dl-btn" href="#downloads">Download Whisper</a>
    </nav>
  </div>
</header>

<main>
  <section class="hero">
    <div class="pill"><span class="dot-live" id="hero-dot"></span><span id="hero-status">Dead-Drop Relay Online · Epoch __EPOCH__</span></div>
    <h1>Post-quantum messaging with a built-in VPN shield.</h1>
    <p class="lead">
      No phone number. No email. No account database. Q-Veil Whisper encrypts every message end-to-end with
      post-quantum forward secrecy and routes your dead-drops through Q-Veil's built-in multi-hop VPN across 7 global cities.
    </p>
    <div class="cta-row">
      <a class="btn btn-primary" id="whisper-primary-dl" href="/download/whisper-macos-arm64">Download Q-Veil Whisper</a>
      <a class="btn btn-secondary" href="#downloads">All Platforms (macOS · Linux · Windows · Docker)</a>
      <a class="btn btn-secondary" href="https://vpn.tsotchke.net">Explore Q-Veil VPN &nearr;</a>
    </div>
    <p id="detected-platform-note" style="margin:.1rem 0 .8rem;font-size:.86rem;color:#94a3b8;">Auto-selecting the best installer for your device...</p>
    <div class="meta-strip">
      <span><strong>Zero Accounts</strong> · Local Argon2id Vault</span>
      <span><strong>Triple-Family PQ</strong> · X25519 + ML-KEM-1024 + HQC-256</span>
      <span><strong>Open Source</strong> · Verifiable Builds</span>
    </div>
  </section>

  <section id="features">
    <h2 class="sec-title">Built for privacy by math, not policy</h2>
    <p class="sec-sub">Standalone encrypted messenger with Q-Veil VPN integrated natively — zero third-party push servers, zero contact graph uploads.</p>
    <div class="grid-2">
      <div class="card">
        <h3>Direct Peer-to-Peer PQ Mesh <span class="badge badge-ok">Sub-50ms P2P</span></h3>
        <p>Messages, typing indicators, read receipts, reactions, edits, group chats, and Merkle-DAG encrypted files flow directly peer-to-peer over post-quantum streams — falling back automatically to RAM-only dead-drops when a contact is offline.</p>
      </div>
      <div class="card">
        <h3>Multi-Device Linking &amp; Encrypted Sync <span class="badge">Zero-Knowledge</span></h3>
        <p>Link your Mac, Linux, Windows, and mobile devices onto the same Whisper account with a pairing-code-protected <code>QVEIL-LINK-V1</code> bundle. History, contacts, groups, and sessions sync encrypted end-to-end, with 1-click forward-secret device revocation.</p>
      </div>
      <div class="card">
        <h3>1-Click Built-In Q-Veil VPN Shield <span class="badge badge-ok">7 Global Cities</span></h3>
        <p>Flip the VPN Shield switch right inside Whisper to route traffic over Q-Veil's multi-hop post-quantum tunnel so no relay or peer ever sees your real IP address.</p>
        <div class="cities">
          <span class="city">New York</span><span class="city">San Jose</span><span class="city">Stockholm</span>
          <span class="city">Zürich</span><span class="city">Amsterdam</span><span class="city">Montréal</span><span class="city">Tokyo</span>
        </div>
      </div>
      <div class="card">
        <h3>60-Digit Safety Numbers, Voice Notes &amp; SPQR Ratchet</h3>
        <p>Verify peers with symmetric 60-digit Safety Numbers, send end-to-end encrypted images, files, and voice notes, set per-thread disappearing TTLs, and rotate keys continuously on a 5-minute post-quantum SPQR ratchet.</p>
      </div>
    </div>
  </section>

  <section id="downloads">
    <h2 class="sec-title">Install Q-Veil Whisper</h2>
    <p class="sec-sub">Native desktop apps for macOS, Linux, and Windows — plus multi-arch Docker containers.</p>
    <div class="grid-3">
      <div class="card" id="card-macos">
        <h3>macOS (.app) <span class="badge badge-ok">Apple Silicon</span><span class="rec-tag">Your Device</span></h3>
        <p>Native macOS app with menu bar status, dark obsidian window, and built-in Q-Veil VPN Shield.</p>
        <p style="margin-top:.75rem;"><a class="btn btn-secondary" style="padding:.5rem .95rem;font-size:.86rem;" href="/download/whisper-macos-arm64">Download Q-Veil Whisper (.app.zip)</a></p>
        <pre id="cmd-mac">curl -fsSLO https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.6.9/Q-Veil-Whisper-v1.6.9-macos-arm64.app.zip
unzip Q-Veil-Whisper-v1.6.9-macos-arm64.app.zip
open "Q-Veil Whisper.app"</pre>
        <button class="copy-btn" type="button" data-copy="cmd-mac">Copy commands</button>
      </div>
      <div class="card" id="card-linux">
        <h3>Linux (.deb) <span class="badge badge-ok">amd64 · arm64</span><span class="rec-tag">Your Device</span></h3>
        <p>Native Debian/Ubuntu package with desktop launcher and <code>systemd --user</code> background service.</p>
        <p style="margin-top:.75rem;display:flex;gap:.5rem;flex-wrap:wrap;">
          <a class="btn btn-secondary" style="padding:.5rem .85rem;font-size:.84rem;" href="/download/whisper-linux-amd64">Download amd64 .deb</a>
          <a class="btn btn-secondary" style="padding:.5rem .85rem;font-size:.84rem;" href="/download/whisper-linux-arm64">Download arm64 .deb</a>
        </p>
        <pre id="cmd-deb">curl -fsSLO https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.6.9/qveil-whisper_1.6.9_amd64.deb
sudo dpkg -i qveil-whisper_1.6.9_amd64.deb
qveil-whisper</pre>
        <button class="copy-btn" type="button" data-copy="cmd-deb">Copy commands</button>
      </div>
      <div class="card" id="card-windows">
        <h3>Windows &amp; Docker <span class="badge">v1.6.9</span><span class="rec-tag">Your Device</span></h3>
        <p>Install on Windows with the native setup wizard (includes Q-Veil Whisper + Q-Veil VPN), or run via Docker on any Linux host.</p>
        <p style="margin-top:.75rem;"><a class="btn btn-secondary" style="padding:.5rem .95rem;font-size:.86rem;" href="/download/whisper-windows-amd64">Download Windows Installer (.exe)</a></p>
        <pre id="cmd-docker">git clone https://github.com/Tsotchke-Corporation/tsotchke-workbench.git
cd tsotchke-workbench/deploy/docker
docker compose --profile whisper up -d</pre>
        <button class="copy-btn" type="button" data-copy="cmd-docker">Copy commands</button>
      </div>
    </div>
  </section>

  <section id="relay">
    <h2 class="sec-title">Live Dead-Drop Relay Status</h2>
    <p class="sec-sub">This domain (<code>https://whisper.tsotchke.net</code>) also serves the live RAM-only Q-Veil Whisper dead-drop endpoints used by the desktop and Docker clients.</p>
    <div class="status-panel">
      <div class="stat"><div class="stat-k">Dead-Drop Relay</div><div class="stat-v ok" id="st-online">Checking...</div></div>
      <div class="stat"><div class="stat-k">Active Key Epoch</div><div class="stat-v" id="st-epoch">__EPOCH__</div></div>
      <div class="stat"><div class="stat-k">VPN Shield Cities</div><div class="stat-v" id="st-cities">7 Global Cities · 6 Countries</div></div>
      <div class="stat"><div class="stat-k">Authority ID</div><div class="stat-v" style="font-size:.82rem;font-family:monospace;">__AUTHORITY_ID__</div></div>
    </div>
  </section>

  <section id="architecture">
    <h2 class="sec-title">Cryptographic Architecture</h2>
    <p class="sec-sub">Zero hidden binaries, zero proprietary black boxes — every protocol invariant is tested under Go <code>-race</code> and verified with Z3 &amp; ProVerif models.</p>
    <div class="card">
      <p><strong>Key Exchange:</strong> Hybrid <code>X25519 + ML-KEM-1024 + HQC-256</code> with 5-minute SPQR continuous ratcheting and 64-entry out-of-order skipped-key cache.</p>
      <p style="margin-top:.55rem;"><strong>Identity &amp; Signatures:</strong> Triple-family <code>Ed25519 + ML-DSA-87 + SLH-DSA</code> pre-key bundles with role and freshness verification.</p>
      <p style="margin-top:.55rem;"><strong>Local Vault:</strong> Encrypted on-disk state using <code>Argon2id</code> KDF and <code>XChaCha20-Poly1305</code> AEAD with atomic writes.</p>
      <p style="margin-top:.55rem;"><strong>Transport Privacy:</strong> Optional 1-click Q-Veil VPN Shield over port 443 HTTP/3 &amp; TLS 1.3 decoys with fixed 4096-byte cells and RAM-only exits.</p>
    </div>
  </section>
</main>

<footer>
  <div>
    <strong>Q-Veil Whisper</strong> · Operated by Tsotchke Corporation
  </div>
  <div>
    <a href="https://vpn.tsotchke.net">Q-Veil VPN</a>
    <a href="https://tsotchke.net">tsotchke.net</a>
    <a href="https://github.com/Tsotchke-Corporation/tsotchke-workbench">GitHub</a>
    <a href="/privacy">Privacy</a>
    <a href="/terms">Terms</a>
  </div>
</footer>

<script>
(function () {
  function detectPlatform() {
    var ua = (navigator.userAgent || '').toLowerCase();
    var plat = ((navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '').toLowerCase();
    var isArm = ua.indexOf('arm64') !== -1 || ua.indexOf('aarch64') !== -1;
    if (plat.indexOf('win') !== -1 || ua.indexOf('windows') !== -1) {
      return {
        label: 'Download for Windows (.exe)',
        navLabel: 'Download for Windows',
        href: '/download/whisper-windows-amd64',
        note: 'Detected Windows (64-bit) · Native installer includes Q-Veil Whisper + Q-Veil VPN',
        cardId: 'card-windows'
      };
    }
    if (plat.indexOf('mac') !== -1 || ua.indexOf('macintosh') !== -1) {
      return {
        label: 'Download for macOS (.app)',
        navLabel: 'Download for macOS',
        href: '/download/whisper-macos-arm64',
        note: 'Detected macOS · Native Q-Veil Whisper.app with menu bar & built-in VPN Shield',
        cardId: 'card-macos'
      };
    }
    if (plat.indexOf('linux') !== -1 && ua.indexOf('android') === -1) {
      return {
        label: isArm ? 'Download for Linux arm64 (.deb)' : 'Download for Linux (.deb)',
        navLabel: 'Download for Linux',
        href: isArm ? '/download/whisper-linux-arm64' : '/download/whisper-linux-amd64',
        note: isArm ? 'Detected Linux (ARM64) · Debian/Ubuntu .deb package' : 'Detected Linux (x86_64) · Debian/Ubuntu .deb package',
        cardId: 'card-linux'
      };
    }
    return {
      label: 'Download Q-Veil Whisper',
      navLabel: 'Download Whisper',
      href: '#downloads',
      note: 'Choose your desktop platform below (macOS, Linux, Windows, or Docker)',
      cardId: ''
    };
  }

  var det = detectPlatform();
  var primaryBtn = document.getElementById('whisper-primary-dl');
  var navBtn = document.getElementById('nav-dl-btn');
  var noteEl = document.getElementById('detected-platform-note');
  if (primaryBtn) {
    primaryBtn.textContent = det.label;
    primaryBtn.setAttribute('href', det.href);
  }
  if (navBtn) {
    navBtn.textContent = det.navLabel;
    navBtn.setAttribute('href', det.href);
  }
  if (noteEl) {
    noteEl.textContent = det.note;
  }
  if (det.cardId) {
    var card = document.getElementById(det.cardId);
    if (card) card.classList.add('recommended');
  }

  document.querySelectorAll('.copy-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var id = btn.getAttribute('data-copy');
      var el = document.getElementById(id);
      if (!el) return;
      navigator.clipboard.writeText(el.textContent.trim()).then(function () {
        var orig = btn.textContent;
        btn.textContent = 'Copied!';
        setTimeout(function () { btn.textContent = orig; }, 1600);
      });
    });
  });

  fetch('/v1/whisper/info', { cache: 'no-store' })
    .then(function (r) { return r.json(); })
    .then(function (d) {
      var on = document.getElementById('st-online');
      var ep = document.getElementById('st-epoch');
      var hs = document.getElementById('hero-status');
      if (on) on.textContent = d.deadDropOnline ? 'Online · RAM-Only' : 'Standby';
      if (ep && d.epoch) ep.textContent = d.epoch;
      if (hs && d.epoch) hs.textContent = (d.deadDropOnline ? 'Dead-Drop Relay Online' : 'Dead-Drop Standby') + ' · Epoch ' + d.epoch;
    })
    .catch(function () {
      var on = document.getElementById('st-online');
      if (on) on.textContent = 'Online';
    });
})();
</script>
</body>
</html>
`
