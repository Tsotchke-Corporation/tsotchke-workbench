package qveil

const desktopDashboardHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Q-Veil — Post-Quantum Privacy &amp; Communications Dashboard</title>
<style>
  :root {
    --bg:#070b13;
    --card:#0f1727;
    --well:#0a101d;
    --border:#1e2b45;
    --fg:#f3f4f6;
    --muted:#94a3b8;
    --accent:#22d3ee;
    --violet:#a78bfa;
    --ok:#10b981;
    --warn:#fbbf24;
    --err:#ef4444;
  }
  * { box-sizing:border-box; }
  body {
    margin:0;
    font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;
    background:radial-gradient(circle at top center, #0e1a30 0%, var(--bg) 52%);
    color:var(--fg);
    display:flex;
    justify-content:center;
    padding:20px 16px 36px;
    min-height:100vh;
  }
  .wrap { width:100%; max-width:720px; }
  .card {
    background:var(--card);
    border:1px solid var(--border);
    border-radius:18px;
    padding:20px 22px;
    margin-bottom:14px;
    box-shadow:0 12px 32px rgba(0,0,0,.28);
  }
  .topbar { padding:16px 18px; }
  .topbar-head {
    display:flex;
    justify-content:space-between;
    align-items:center;
    gap:12px;
    flex-wrap:wrap;
    margin-bottom:12px;
  }
  .brand { display:flex; align-items:baseline; gap:10px; flex-wrap:wrap; }
  .brand-name { font-weight:800; font-size:18px; letter-spacing:-.02em; color:#fff; }
  .brand-sub { font-size:11px; color:var(--muted); }
  .status-pills { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
  .eco-nav {
    display:flex;
    gap:6px;
    flex-wrap:wrap;
    padding:6px;
    border-radius:12px;
    background:var(--well);
    border:1px solid var(--border);
  }
  .eco-item {
    appearance:none;
    border:1px solid transparent;
    background:transparent;
    color:var(--muted);
    text-decoration:none;
    padding:7px 11px;
    border-radius:9px;
    font-size:12px;
    font-weight:600;
    cursor:pointer;
    transition:all .15s;
    display:inline-flex;
    align-items:center;
    gap:5px;
  }
  .eco-item:hover { color:var(--fg); background:#142038; }
  .eco-item.active { background:#0e2536; border-color:var(--accent); color:#fff; }
  .hero { text-align:center; padding:26px 22px; }
  .badge {
    display:inline-block;
    font-size:11px;
    padding:4px 11px;
    border-radius:999px;
    font-weight:700;
    background:#1a2438;
    color:var(--muted);
    border:1px solid transparent;
  }
  .badge.on { background:rgba(16,185,129,.16); color:var(--ok); border-color:rgba(16,185,129,.45); }
  .badge.warn { background:rgba(245,158,11,.16); color:var(--warn); border-color:rgba(245,158,11,.45); }
  .badge.tier-free { background:#1a2438; color:var(--muted); border-color:var(--border); }
  .badge.tier-pro { background:rgba(34,211,238,.14); color:var(--accent); border-color:rgba(34,211,238,.45); }
  .badge.tier-sovereign { background:rgba(167,139,250,.16); color:var(--violet); border-color:rgba(167,139,250,.48); }
  .badge.tier-team { background:rgba(16,185,129,.16); color:var(--ok); border-color:rgba(16,185,129,.48); }
  .power-btn {
    width:152px;
    height:152px;
    border-radius:999px;
    border:3px solid var(--accent);
    background:radial-gradient(circle at 35% 30%, #164e63, #082f49);
    color:#fff;
    font-size:17px;
    font-weight:700;
    cursor:pointer;
    box-shadow:0 0 42px rgba(34,211,238,.28);
    transition:transform .15s, box-shadow .15s;
    display:inline-flex;
    flex-direction:column;
    align-items:center;
    justify-content:center;
    gap:5px;
  }
  .power-btn:hover { transform:scale(1.03); box-shadow:0 0 52px rgba(34,211,238,.42); }
  .power-btn.on {
    border-color:var(--ok);
    background:radial-gradient(circle at 35% 30%, #065f46, #022c22);
    box-shadow:0 0 44px rgba(16,185,129,.38);
  }
  .net-modes {
    display:grid;
    grid-template-columns:repeat(2,1fr);
    gap:8px;
    margin-top:16px;
    background:var(--well);
    padding:6px;
    border-radius:14px;
    border:1px solid var(--border);
  }
  .net-mode-btn {
    background:transparent;
    border:1px solid transparent;
    color:var(--muted);
    padding:10px 10px;
    border-radius:10px;
    font-size:12px;
    font-weight:700;
    cursor:pointer;
    transition:all .15s;
    text-align:left;
  }
  .net-mode-btn small {
    display:block;
    font-size:10px;
    font-weight:500;
    color:var(--muted);
    margin-top:3px;
    line-height:1.35;
  }
  .net-mode-btn.active {
    background:#0e2536;
    border-color:var(--accent);
    color:var(--fg);
  }
  .net-mode-btn.active.onion {
    background:#1b1636;
    border-color:var(--violet);
  }
  .net-mode-btn.active small { color:#cbd5e1; }
  .net-mode-desc {
    font-size:11px;
    color:var(--muted);
    margin-top:8px;
    min-height:16px;
  }
  .l3-toggle {
    display:flex;
    align-items:center;
    justify-content:center;
    gap:8px;
    margin-top:12px;
    padding:9px 12px;
    border-radius:10px;
    background:var(--well);
    border:1px solid var(--border);
    font-size:12px;
    color:var(--fg);
    cursor:pointer;
  }
  .l3-toggle input { width:auto; margin:0; accent-color:var(--accent); }
  .profiles {
    display:grid;
    grid-template-columns:repeat(2,1fr);
    gap:8px;
    margin-top:14px;
    background:var(--well);
    padding:6px;
    border-radius:14px;
    border:1px solid var(--border);
  }
  .prof-btn {
    background:transparent;
    border:1px solid transparent;
    color:var(--muted);
    padding:10px 6px;
    border-radius:10px;
    font-size:12px;
    font-weight:700;
    cursor:pointer;
    transition:all .15s;
    text-align:center;
  }
  .prof-btn small { display:block; font-size:10px; font-weight:500; opacity:.75; margin-top:2px; }
  .prof-btn.active { background:#0e2536; border-color:var(--accent); color:var(--fg); }
  .stats-bar { display:grid; grid-template-columns:repeat(3,1fr); gap:8px; margin-top:14px; }
  .stat-tile {
    background:var(--well);
    border:1px solid var(--border);
    border-radius:12px;
    padding:10px 8px;
    text-align:center;
  }
  .stat-tile .k { font-size:10px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; }
  .stat-tile .v { font-size:12px; font-weight:700; color:var(--fg); margin-top:3px; word-break:break-word; }
  .countries { display:flex; gap:8px; justify-content:center; flex-wrap:wrap; margin-top:14px; }
  .pill-btn {
    background:var(--well);
    border:1px solid var(--border);
    color:var(--muted);
    padding:7px 13px;
    border-radius:999px;
    font-size:12px;
    font-weight:600;
    cursor:pointer;
  }
  .pill-btn.active { border-color:var(--accent); color:var(--fg); background:#0e2536; }
  .section-head {
    display:flex;
    justify-content:space-between;
    align-items:center;
    gap:10px;
    flex-wrap:wrap;
    margin-bottom:12px;
  }
  .section-title { font-size:14px; font-weight:700; color:#fff; margin:0; }
  .section-sub { font-size:12px; color:var(--muted); margin:0 0 12px; line-height:1.45; }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-top:12px; }
  label { display:block; font-size:11px; color:var(--muted); margin-bottom:4px; }
  input, select {
    width:100%;
    background:var(--well);
    border:1px solid var(--border);
    color:var(--fg);
    padding:9px 11px;
    border-radius:9px;
    font-size:12px;
  }
  input:focus, select:focus { outline:none; border-color:var(--accent); }
  .row { display:flex; gap:8px; margin-top:12px; flex-wrap:wrap; justify-content:center; }
  .row-left { display:flex; gap:8px; margin-top:10px; flex-wrap:wrap; align-items:center; justify-content:space-between; }
  .inline-form { display:flex; gap:8px; align-items:stretch; }
  .inline-form input { flex:1; min-width:0; }
  button.sm, a.sm {
    cursor:pointer;
    border:1px solid transparent;
    border-radius:9px;
    padding:8px 13px;
    font-weight:600;
    font-size:12px;
    text-decoration:none;
    display:inline-flex;
    align-items:center;
    justify-content:center;
    gap:5px;
    white-space:nowrap;
  }
  .ghost { background:#1a2438; color:var(--fg); }
  .ghost:hover { background:#23314d; }
  .primary { background:#0e3346; border-color:var(--accent); color:#e0f2fe; }
  .primary:hover { background:#13435c; }
  .danger { background:rgba(239,68,68,.12); border-color:rgba(239,68,68,.4); color:#fca5a5; }
  .danger:hover { background:rgba(239,68,68,.22); }
  .upgrade-link {
    font-size:12px;
    font-weight:700;
    color:var(--accent);
    text-decoration:none;
  }
  .upgrade-link:hover { text-decoration:underline; }
  .status-line { font-size:12px; margin-top:8px; min-height:17px; color:var(--muted); word-break:break-word; }
  .server-list { display:flex; flex-direction:column; gap:8px; margin-top:12px; }
  .server-empty {
    background:var(--well);
    border:1px dashed var(--border);
    border-radius:12px;
    padding:14px;
    font-size:12px;
    color:var(--muted);
    line-height:1.5;
  }
  .server-item {
    background:var(--well);
    border:1px solid var(--border);
    border-radius:12px;
    padding:12px 14px;
    display:flex;
    justify-content:space-between;
    align-items:flex-start;
    gap:12px;
  }
  .server-meta { min-width:0; flex:1; }
  .server-title-row { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
  .server-label { font-size:13px; font-weight:700; color:#fff; }
  .server-addr { font-size:12px; color:#cbd5e1; margin-top:4px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; word-break:break-all; }
  .server-id { font-size:11px; color:var(--muted); margin-top:4px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; word-break:break-all; }
  .role-chips { display:flex; gap:6px; flex-wrap:wrap; margin-top:7px; }
  .role-chip {
    font-size:10px;
    font-weight:700;
    text-transform:uppercase;
    letter-spacing:.04em;
    padding:3px 8px;
    border-radius:999px;
    background:#14223a;
    color:#7dd3fc;
    border:1px solid #22385e;
  }
  .mono-box {
    background:var(--well);
    border:1px solid var(--border);
    border-radius:10px;
    padding:10px 12px;
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
    font-size:11px;
    color:#7dd3fc;
    word-break:break-all;
  }
  code {
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
    font-size:11px;
    background:var(--well);
    border:1px solid var(--border);
    padding:2px 6px;
    border-radius:6px;
    color:#7dd3fc;
  }
  .view-panel.hidden { display:none; }
  details {
    border:1px solid var(--border);
    border-radius:14px;
    padding:12px 16px;
    background:var(--card);
    margin-bottom:12px;
  }
  summary { cursor:pointer; font-size:13px; font-weight:600; color:var(--muted); }
  pre {
    background:#080c14;
    border:1px solid var(--border);
    border-radius:10px;
    padding:12px;
    font-size:11px;
    overflow:auto;
    color:#7dd3fc;
    margin:10px 0 0;
    max-height:220px;
  }
  @media (max-width: 560px) {
    .net-modes, .stats-bar, .grid { grid-template-columns:1fr; }
    .inline-form { flex-direction:column; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header class="card topbar">
    <div class="topbar-head">
      <div class="brand">
        <span class="brand-name">Q-Veil</span>
        <span class="brand-sub">Post-Quantum Privacy &amp; Communications</span>
      </div>
      <div class="status-pills">
        <span id="header-tier-badge" class="badge tier-free">Free</span>
        <div id="state-badge" class="badge">UNPROTECTED</div>
      </div>
    </div>
    <nav class="eco-nav" aria-label="Q-Veil Ecosystem Launcher">
      <button type="button" id="nav-vpn" class="eco-item active" onclick="switchView('vpn')">VPN</button>
      <button type="button" id="nav-whisper" class="eco-item" onclick="switchView('whisper')">Whisper</button>
      <a class="eco-item" href="https://workbench.tsotchke.net/drop" target="_blank" rel="noopener noreferrer">Drop ↗</a>
      <a class="eco-item" href="https://workbench.tsotchke.net/cast" target="_blank" rel="noopener noreferrer">Cast ↗</a>
      <button type="button" id="nav-irc" class="eco-item" onclick="switchView('irc')" title="Local PQ IRC bouncer 127.0.0.1:6667 &amp; qveil-tui">IRC</button>
      <a class="eco-item" href="https://workbench.tsotchke.net/partners" target="_blank" rel="noopener noreferrer">Partners ↗</a>
      <a class="eco-item" href="https://workbench.tsotchke.net/support" target="_blank" rel="noopener noreferrer">24/7 Support ↗</a>
    </nav>
  </header>

  <main id="view-vpn" class="view-panel">
    <section class="card hero">
      <button id="power-btn" class="power-btn" onclick="toggleConnect()">
        <span id="power-label">CONNECT</span>
        <small id="power-sub" style="font-size:11px;opacity:.85;">Tap for 1-Click Protection</small>
      </button>
      <div id="connect-msg" style="font-size:12px;margin-top:12px;min-height:18px;color:#38bdf8;">Post-Quantum Multi-Hop · Blind Passes · Zero Logs</div>
      <div style="margin-top:8px;">
        <span id="tunnel-mode-badge" class="badge">Tunnel Mode: Standby</span>
      </div>

      <div class="net-modes" id="network-mode-selector" role="radiogroup" aria-label="Network Mode Selector">
        <button type="button" id="mode-2hop" class="net-mode-btn active" role="radio" aria-checked="true" onclick="pickNetworkMode(false)">
          2-Hop Fast (~44 ms)
          <small>Guard → Exit · Low-latency daily browsing, video, and downloads</small>
        </button>
        <button type="button" id="mode-3hop" class="net-mode-btn onion" role="radio" aria-checked="false" onclick="pickNetworkMode(true)">
          3-Hop PQ-Onion (.qveil Tor)
          <small>Guard → Middle → Exit · 3-layer post-quantum onion routing &amp; .qveil services</small>
        </button>
      </div>
      <div id="network-mode-desc" class="net-mode-desc">Selected: 2-Hop Fast (~44 ms) — independent Guard and Exit jurisdictions with triple-hybrid PQ handshakes.</div>

      <label class="l3-toggle" for="fullL3Tun">
        <input id="fullL3Tun" type="checkbox" onchange="refresh()" />
        <span>Full System Tunnel (L3 TUN — Wintun / utun / qveil0; requires Admin/root)</span>
      </label>

      <div class="countries" id="country-pills">
        <button type="button" class="pill-btn active" onclick="pickRoute('', '', this)">Fastest Auto</button>
        <button type="button" class="pill-btn" onclick="pickRoute('CA', 'US-NY', this)">New York</button>
        <button type="button" class="pill-btn" onclick="pickRoute('CA', 'US-WEST', this)">San Jose</button>
        <button type="button" class="pill-btn" onclick="pickRoute('US-NY', 'SE', this)">Stockholm</button>
        <button type="button" class="pill-btn" onclick="pickRoute('SE', 'CH', this)">Zurich</button>
        <button type="button" class="pill-btn" onclick="pickRoute('US-NY', 'NL', this)">Amsterdam</button>
        <button type="button" class="pill-btn" onclick="pickRoute('US-NY', 'CA', this)">Montreal</button>
        <button type="button" class="pill-btn" onclick="pickRoute('US-WEST', 'JP', this)">Tokyo</button>
      </div>

      <div class="stats-bar">
        <div class="stat-tile"><div class="k">Route</div><div class="v" id="stat-route">Auto (QUIC)</div></div>
        <div class="stat-tile"><div class="k">Shield</div><div class="v" id="stat-shield">2-Hop PQ Fast</div></div>
        <div class="stat-tile"><div class="k">Session</div><div class="v" id="stat-uptime">Standby</div></div>
      </div>

      <div class="row" style="margin-top:14px;">
        <a class="sm ghost" href="https://vpn.tsotchke.net/#pricing" target="_blank" rel="noopener noreferrer">Get Passes ↗</a>
        <button type="button" class="sm ghost" onclick="doRekey()">Rotate Keys</button>
        <button type="button" class="sm ghost" id="ks-toggle-btn" onclick="toggleKillSwitch()">Kill-Switch</button>
      </div>
    </section>

    <section class="card" id="pass-panel">
      <div class="section-head">
        <h2 class="section-title">Q-Veil Pass Activation &amp; Status</h2>
        <span id="sub-tier-badge" class="badge tier-free">Free</span>
      </div>
      <div class="stats-bar" style="margin-top:0;">
        <div class="stat-tile">
          <div class="k">Current Tier</div>
          <div class="v" id="sub-tier-text">Free</div>
        </div>
        <div class="stat-tile">
          <div class="k">Active Until</div>
          <div class="v" id="sub-active-until">PoW Trial</div>
        </div>
        <div class="stat-tile">
          <div class="k">Blind-Pass Wallet</div>
          <div class="v" id="sub-wallet-balance">0 passes</div>
        </div>
      </div>
      <form id="activate-form" autocomplete="off" onsubmit="activatePass(event)" style="margin-top:14px;">
        <label for="activateKeyInput">Access Key or Deep Link (<code>QV-...</code> or <code>qveil://activate?k=...</code>)</label>
        <div class="inline-form">
          <input id="activateKeyInput" type="password" autocomplete="off" spellcheck="false" placeholder="Paste QV-XXXX-XXXX-XXXX-XXXX or qveil://activate?k=..." />
          <button type="submit" id="activate-btn" class="sm primary">Activate Pass</button>
        </div>
      </form>
      <div id="activate-msg" class="status-line">Enter a Q-Veil Access Key to locally mint unlinkable RFC 9474 blind passes.</div>
      <div class="row-left">
        <a class="upgrade-link" href="https://vpn.tsotchke.net/#pricing" target="_blank" rel="noopener noreferrer">Upgrade to Pro ($7/mo) or Sovereign ($19/mo) ↗</a>
        <span id="sub-quota-note" style="font-size:11px;color:var(--muted);">Zero-account blind minting</span>
      </div>
    </section>

    <section class="card" id="byo-panel">
      <div class="section-head">
        <h2 class="section-title">Custom BYO Servers</h2>
        <span id="byo-count" class="badge">0 custom</span>
      </div>
      <p class="section-sub">Import personal Guard, Exit, or Whisper dead-drop relays created with <code>qveil-node init --personal</code>. Every entry pins a 64-hex post-quantum identity.</p>
      <form id="byo-form" autocomplete="off" onsubmit="addCustomServer(event)">
        <label for="byoUriInput">Node Invite URI (<code>qveil-node://...</code>)</label>
        <div class="inline-form">
          <input id="byoUriInput" type="text" autocomplete="off" spellcheck="false" placeholder="qveil-node://host:9102?id=&lt;64-hex-pq-id&gt;&amp;roles=exit,whisper&amp;label=HomeNode" />
          <button type="submit" id="byo-add-btn" class="sm primary">Add Server</button>
        </div>
      </form>
      <div id="byo-msg" class="status-line"></div>
      <div id="byo-server-list" class="server-list">
        <div class="server-empty">No custom BYO servers added yet. Run <code>qveil-node init --personal</code> on your own server and paste the <code>qveil-node://...</code> URI above.</div>
      </div>
    </section>

    <details>
      <summary>Pass Wallet &amp; Encrypted Vault (<span id="wallet-count">0 passes</span>)</summary>
      <div class="row" style="margin-top:10px;justify-content:stretch;">
        <input id="voucherFile" type="file" accept=".json,application/json" onchange="loadVoucherFile(event)" style="flex:1;" />
        <input id="receipt" placeholder="Or paste payment receipt" style="flex:1.5;" />
      </div>
      <div class="row" style="margin-top:8px;">
        <button type="button" class="sm ghost" onclick="exportEncryptedVault()">Export Encrypted Vault</button>
        <button type="button" class="sm ghost" onclick="importEncryptedVault()">Restore Vault</button>
      </div>
      <input id="voucherJson" type="hidden" />
    </details>

    <details>
      <summary>Private Selene AI Chat (<span id="credit-balance">Credits: $0.00</span>)</summary>
      <div class="grid" style="margin-top:8px;">
        <div><label>ZK-Proxy Endpoint</label><input id="zkProxyUrl" value="http://127.0.0.1:8090" /></div>
        <div><label>Model</label><input id="zkModel" value="selene-1" /></div>
      </div>
      <div class="row" style="margin-top:8px;justify-content:stretch;">
        <input id="zkPrompt" placeholder="Ask Private Selene anything (zero login, blind credits)..." style="flex:1;" />
        <button type="button" class="sm ghost" style="border:1px solid var(--accent);color:var(--accent);" onclick="sendPrivateSelene()">Send</button>
      </div>
      <pre id="zkReply" style="min-height:48px;color:#e2e8f0;white-space:pre-wrap;">Ready — zero login, zero IP/token linkage, automatic RFC 9474 blind-change return.</pre>
    </details>

    <details id="advanced-details">
      <summary>Advanced: 3-Hop uTLS Stealth, Custom Relays &amp; Live Telemetry</summary>
      <div class="grid">
        <div><label>Mode</label><select id="mode"><option value="auto">Commercial Auto-Connect</option><option value="stealth3hop">3-Hop uTLS Stealth (:443)</option><option value="stealth">2-Hop uTLS Stealth (:443)</option><option value="direct3hop">Direct 3-Hop</option><option value="direct">Direct 2-Hop</option></select></div>
        <div><label>uTLS Fingerprint</label><select id="stealthProfile"><option value="chrome">Chrome TLS 1.3</option><option value="firefox">Firefox TLS 1.3</option><option value="safari">Safari TLS 1.3</option><option value="ios">iOS Safari</option><option value="edge">Edge TLS 1.3</option></select></div>
        <div><label>Handshake Suite</label><select id="pureNonLattice"><option value="false">Triple-Hybrid (X25519 + HQC-256 + ML-KEM-1024)</option><option value="true">Pure Non-Lattice (HQC-256 + SLH-DSA only)</option></select></div>
        <div><label>Local SOCKS5 Bind</label><input id="socksListen" value="127.0.0.1:1080" /></div>
        <div><label>DAITA Cover (ms)</label><input id="daitaMs" type="number" value="500" /></div>
        <div><label>Guard Address</label><input id="guardAddr" value="127.0.0.1:9101" /></div>
        <div><label>Middle Relay (3-Hop)</label><input id="middleAddr" placeholder="Optional 3-hop middle" /></div>
        <div><label>Exit Address</label><input id="exitAddr" value="127.0.0.1:9102" /></div>
        <div><label>Stealth SNI</label><input id="stealthSni" placeholder="cdn-us1.example.com" /></div>
        <div><label>Stealth Secret</label><input id="stealthSecret" type="password" placeholder="Bridge secret" /></div>
        <div><label>Preferred Guard</label><select id="preferGuard"><option value="">Auto (US / DE)</option><option value="US">United States (US)</option><option value="US-NY">US East (US-NY)</option><option value="US-WEST">US West (US-WEST)</option><option value="CA">Canada (CA)</option><option value="DE">Germany (DE)</option><option value="SE">Sweden (SE)</option><option value="CH">Switzerland (CH)</option><option value="NL">Netherlands (NL)</option><option value="JP">Japan (JP)</option></select></div>
        <div><label>Issuer URL</label><input id="issuerUrl" value="https://vpn.tsotchke.net" /></div>
        <div><label>Pinned Authority ID</label><input id="authorityId" value="c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c" /></div>
      </div>
      <pre id="telemetry">Loading...</pre>
    </details>
  </main>

  <section id="view-whisper" class="view-panel hidden">
    <div class="card">
      <div class="section-head">
        <h2 class="section-title">Q-Veil Whisper — Post-Quantum Messenger</h2>
        <span class="badge on">PQ E2EE</span>
      </div>
      <p class="section-sub">Peer-to-peer post-quantum messaging with double-ratchet key rotation, rotating dead-drop mailboxes, and zero phone numbers or emails. Launch the desktop app (<code>qveil-whisper</code>) or open the web portal below.</p>
      <div class="row-left" style="margin-bottom:14px;">
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <a class="sm primary" href="https://whisper.tsotchke.net" target="_blank" rel="noopener noreferrer">Open Whisper Portal ↗</a>
          <button type="button" class="sm ghost" onclick="loadWhisperBundle()">Refresh Local PQ Identity</button>
        </div>
        <button type="button" class="sm ghost" onclick="switchView('vpn')">Back to VPN</button>
      </div>
      <div style="margin-bottom:10px;">
        <label>Local Whisper PQ Identity Fingerprint</label>
        <div id="whisper-id-hex" class="mono-box">Click Refresh Local PQ Identity to inspect this controller's ephemeral Whisper key.</div>
      </div>
      <div>
        <label>Today's Rotating Dead-Drop Mailbox Tag</label>
        <div id="whisper-mailbox-tag" class="mono-box">—</div>
      </div>
      <div class="row-left" style="margin-top:10px;">
        <button type="button" class="sm ghost" onclick="copyElementText('whisper-id-hex', 'whisper-copy-msg')">Copy PQ Identity</button>
        <span id="whisper-copy-msg" class="status-line" style="margin:0;"></span>
      </div>
    </div>
  </section>

  <section id="view-irc" class="view-panel hidden">
    <div class="card">
      <div class="section-head">
        <h2 class="section-title">Q-Veil PQ IRC Bridge &amp; TUI</h2>
        <span class="badge tier-pro">127.0.0.1:6667</span>
      </div>
      <p class="section-sub">Connect any standard IRC client (WeeChat, Irssi, HexChat) or the native terminal client <code>qveil-tui</code> to the strictly loopback-only post-quantum IRC bouncer (<code>qveil-ircd</code>).</p>
      <div class="stats-bar" style="margin-top:0;margin-bottom:14px;">
        <div class="stat-tile"><div class="k">Loopback IRC Bouncer</div><div class="v">127.0.0.1:6667</div></div>
        <div class="stat-tile"><div class="k">Terminal Client</div><div class="v">qveil-tui</div></div>
        <div class="stat-tile"><div class="k">Tunnel Proxy</div><div class="v" id="irc-socks-addr">127.0.0.1:1080</div></div>
      </div>
      <div style="margin-bottom:10px;">
        <label>Start Loopback PQ IRC Bouncer Over Q-Veil SOCKS5</label>
        <div id="irc-cmd-socks" class="mono-box">qveil-ircd -listen 127.0.0.1:6667 -socks 127.0.0.1:1080 -upstream irc.libera.chat:6697</div>
      </div>
      <div style="margin-bottom:10px;">
        <label>Start Local #whisper/ Virtual Channel &amp; .qveil Hidden IRCd Mode</label>
        <div id="irc-cmd-tui" class="mono-box">qveil-tui --irc 127.0.0.1:6667</div>
      </div>
      <div class="row-left">
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button type="button" class="sm primary" onclick="copyElementText('irc-cmd-socks', 'irc-copy-msg')">Copy qveil-ircd Command</button>
          <button type="button" class="sm ghost" onclick="copyElementText('irc-cmd-tui', 'irc-copy-msg')">Copy qveil-tui Command</button>
        </div>
        <button type="button" class="sm ghost" onclick="switchView('vpn')">Back to VPN</button>
      </div>
      <div id="irc-copy-msg" class="status-line"></div>
    </div>
  </section>
</div>
<script>
const QVEIL_TOKEN = '__QVEIL_CSRF_TOKEN__';
let selectedExit = '';
let selectedGuard = '';
let selectedProfile = 'privacy';
let selectedOnion3Hop = false;
let isConnected = false;
let ksArmed = false;
let lastGuardAddr = '';
let voucherWallet = [];
let subWalletBalance = 0;

function switchView(name) {
  const views = ['vpn', 'whisper', 'irc'];
  views.forEach(v => {
    const panel = document.getElementById('view-' + v);
    const nav = document.getElementById('nav-' + v);
    const active = v === name;
    if (panel) panel.classList.toggle('hidden', !active);
    if (nav) nav.classList.toggle('active', active);
  });
  if (name === 'whisper') {
    loadWhisperBundle();
  }
}

function pickNetworkMode(useOnion3Hop) {
  selectedOnion3Hop = !!useOnion3Hop;
  const b2 = document.getElementById('mode-2hop');
  const b3 = document.getElementById('mode-3hop');
  const desc = document.getElementById('network-mode-desc');
  const shield = document.getElementById('stat-shield');
  if (b2) {
    b2.classList.toggle('active', !selectedOnion3Hop);
    b2.setAttribute('aria-checked', selectedOnion3Hop ? 'false' : 'true');
  }
  if (b3) {
    b3.classList.toggle('active', selectedOnion3Hop);
    b3.setAttribute('aria-checked', selectedOnion3Hop ? 'true' : 'false');
  }
  if (desc) {
    desc.textContent = selectedOnion3Hop
      ? 'Selected: 3-Hop PQ-Onion (.qveil Tor) — Guard -> Middle -> Exit onion circuit with .qveil hidden-service routing.'
      : 'Selected: 2-Hop Fast (~44 ms) — independent Guard and Exit jurisdictions with triple-hybrid PQ handshakes.';
  }
  if (shield) {
    shield.textContent = selectedOnion3Hop ? '3-Hop PQ-Onion' : '2-Hop PQ Fast';
  }
}

function normalizeTier(rawTier, configured) {
  const t = String(rawTier || '').trim().toLowerCase();
  if (t === 'team') return { label: 'Team', cls: 'tier-team' };
  if (t === 'sovereign') return { label: 'Sovereign', cls: 'tier-sovereign' };
  if (t === 'pro') return { label: 'Pro', cls: 'tier-pro' };
  if (t === 'free') return { label: 'Free', cls: 'tier-free' };
  if (t) return { label: t.charAt(0).toUpperCase() + t.slice(1), cls: 'tier-pro' };
  return { label: configured ? 'Active' : 'Free', cls: configured ? 'tier-pro' : 'tier-free' };
}

function formatActiveUntil(raw, configured, epoch) {
  const s = String(raw || '').trim();
  if (s) {
    const dt = new Date(s);
    if (!isNaN(dt.getTime())) {
      return dt.toISOString().slice(0, 10) + ' UTC';
    }
    return s;
  }
  if (configured) {
    return epoch ? ('Epoch ' + epoch) : 'Active';
  }
  return 'PoW Trial';
}

function renderPassBalance() {
  const count = Math.max(subWalletBalance || 0, voucherWallet.length || 0);
  const label = count + (count === 1 ? ' pass' : ' passes');
  const subBal = document.getElementById('sub-wallet-balance');
  if (subBal) subBal.textContent = label;
}

function updateWalletBadge() {
  const el = document.getElementById('wallet-count');
  if (el) {
    el.textContent = voucherWallet.length + (voucherWallet.length === 1 ? ' pass' : ' passes');
  }
  const vj = document.getElementById('voucherJson');
  if (vj) {
    vj.value = voucherWallet.length > 0 ? JSON.stringify(voucherWallet[0]) : '';
  }
  renderPassBalance();
}

function renderSubscriptionStatus(st) {
  const configured = !!(st && st.configured);
  const tierInfo = normalizeTier(st && st.tier, configured);
  const headerBadge = document.getElementById('header-tier-badge');
  const panelBadge = document.getElementById('sub-tier-badge');
  const tierText = document.getElementById('sub-tier-text');
  const activeUntilEl = document.getElementById('sub-active-until');
  const quotaNote = document.getElementById('sub-quota-note');

  if (headerBadge) {
    headerBadge.textContent = tierInfo.label;
    headerBadge.className = 'badge ' + tierInfo.cls;
  }
  if (panelBadge) {
    panelBadge.textContent = tierInfo.label;
    panelBadge.className = 'badge ' + tierInfo.cls;
  }
  if (tierText) {
    tierText.textContent = tierInfo.label;
  }
  if (activeUntilEl) {
    activeUntilEl.textContent = formatActiveUntil(st && st.activeUntil, configured, st && st.epoch);
  }
  if (st && typeof st.walletBalance === 'number') {
    subWalletBalance = st.walletBalance;
  }
  renderPassBalance();
  if (quotaNote) {
    if (configured && typeof st.remainingPasses === 'number' && st.remainingPasses > 0) {
      quotaNote.textContent = 'Epoch quota remaining: ' + st.remainingPasses + ' passes';
    } else if (configured) {
      quotaNote.textContent = 'Auto-mint active (RFC 9474 blind passes)';
    } else {
      quotaNote.textContent = 'Zero-account blind minting';
    }
  }
}

async function hydrateSubscription() {
  try {
    const r = await fetch('/api/subscription', {
      method: 'GET',
      headers: { 'X-QVeil-Token': QVEIL_TOKEN }
    });
    if (!r.ok) return;
    const d = await r.json();
    renderSubscriptionStatus(d);
  } catch (_) {}
}

async function activatePass(ev) {
  if (ev && ev.preventDefault) ev.preventDefault();
  const input = document.getElementById('activateKeyInput');
  const msg = document.getElementById('activate-msg');
  const btn = document.getElementById('activate-btn');
  const raw = (input && input.value || '').trim();
  if (input) input.value = '';
  if (!raw) {
    if (msg) {
      msg.style.color = '#fbbf24';
      msg.textContent = 'Paste a QV-... Access Key or qveil://activate?k=... URI.';
    }
    return;
  }
  const payload = /^qveil:\/\//i.test(raw)
    ? { uri: raw }
    : {
        accessKey: raw,
        issuerUrl: (document.getElementById('issuerUrl') && document.getElementById('issuerUrl').value.trim()) || ''
      };
  if (btn) btn.disabled = true;
  if (msg) {
    msg.style.color = '#38bdf8';
    msg.textContent = 'Activating pass and minting blind vouchers locally...';
  }
  try {
    const r = await fetch('/api/activate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Token': QVEIL_TOKEN },
      body: JSON.stringify(payload)
    });
    if (!r.ok) {
      const errText = (await r.text()).trim();
      if (msg) {
        msg.style.color = '#f87171';
        msg.textContent = 'Activation failed: ' + (errText || ('HTTP ' + r.status));
      }
      return;
    }
    const d = await r.json();
    renderSubscriptionStatus(d);
    const tierInfo = normalizeTier(d.tier, true);
    const minted = typeof d.minted === 'number' ? d.minted : 0;
    if (msg) {
      msg.style.color = '#10b981';
      msg.textContent = 'Pass activated (' + tierInfo.label + ' tier) — ' + minted + ' blind pass(es) minted into local wallet.';
    }
    await hydrateWallet();
    await hydrateSubscription();
  } catch (e) {
    if (msg) {
      msg.style.color = '#f87171';
      msg.textContent = 'Activation error: ' + e.message;
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

function renderCustomServers(servers) {
  const listEl = document.getElementById('byo-server-list');
  const countEl = document.getElementById('byo-count');
  const items = Array.isArray(servers) ? servers : [];
  if (countEl) {
    countEl.textContent = items.length + ' custom';
    countEl.className = 'badge' + (items.length > 0 ? ' on' : '');
  }
  if (!listEl) return;
  listEl.replaceChildren();
  if (items.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'server-empty';
    empty.appendChild(document.createTextNode('No custom BYO servers added yet. Run '));
    const code1 = document.createElement('code');
    code1.textContent = 'qveil-node init --personal';
    empty.appendChild(code1);
    empty.appendChild(document.createTextNode(' on your own server and paste the '));
    const code2 = document.createElement('code');
    code2.textContent = 'qveil-node://...';
    empty.appendChild(code2);
    empty.appendChild(document.createTextNode(' URI above.'));
    listEl.appendChild(empty);
    return;
  }

  items.forEach(srv => {
    const row = document.createElement('div');
    row.className = 'server-item';

    const meta = document.createElement('div');
    meta.className = 'server-meta';

    const titleRow = document.createElement('div');
    titleRow.className = 'server-title-row';

    const lbl = document.createElement('span');
    lbl.className = 'server-label';
    lbl.textContent = srv.label || srv.host || 'Custom Node';
    titleRow.appendChild(lbl);

    const statusBadge = document.createElement('span');
    const isEnabled = srv.enabled !== false;
    statusBadge.className = 'badge' + (isEnabled ? ' on' : ' warn');
    statusBadge.textContent = isEnabled ? 'Active' : 'Disabled';
    titleRow.appendChild(statusBadge);

    if (srv.pinned) {
      const pinBadge = document.createElement('span');
      pinBadge.className = 'badge tier-pro';
      pinBadge.textContent = 'Pinned PQ';
      titleRow.appendChild(pinBadge);
    }
    meta.appendChild(titleRow);

    const addr = document.createElement('div');
    addr.className = 'server-addr';
    let addrText = String(srv.host || '') + ':' + String(srv.port || '');
    if (srv.whisperPort) {
      addrText += ' · Whisper :' + String(srv.whisperPort);
    }
    addr.textContent = addrText;
    meta.appendChild(addr);

    const pqId = document.createElement('div');
    pqId.className = 'server-id';
    const fullHex = String(srv.identityIdHex || '');
    pqId.textContent = 'PQ ID: ' + fullHex;
    meta.appendChild(pqId);

    if (srv.tlsFingerprintSha256) {
      const tlsEl = document.createElement('div');
      tlsEl.className = 'server-id';
      tlsEl.textContent = 'TLS Pin: ' + String(srv.tlsFingerprintSha256);
      meta.appendChild(tlsEl);
    }

    const rolesWrap = document.createElement('div');
    rolesWrap.className = 'role-chips';
    const roles = Array.isArray(srv.roles) ? srv.roles : [];
    roles.forEach(role => {
      const chip = document.createElement('span');
      chip.className = 'role-chip';
      chip.textContent = String(role);
      rolesWrap.appendChild(chip);
    });
    meta.appendChild(rolesWrap);

    const rmBtn = document.createElement('button');
    rmBtn.type = 'button';
    rmBtn.className = 'sm danger';
    rmBtn.textContent = 'Remove';
    rmBtn.addEventListener('click', () => removeCustomServer(srv.id));

    row.appendChild(meta);
    row.appendChild(rmBtn);
    listEl.appendChild(row);
  });
}

async function hydrateCustomServers() {
  try {
    const r = await fetch('/api/custom-servers', {
      method: 'GET',
      headers: { 'X-QVeil-Token': QVEIL_TOKEN }
    });
    if (!r.ok) return;
    const d = await r.json();
    renderCustomServers(d.servers || []);
  } catch (_) {}
}

async function addCustomServer(ev) {
  if (ev && ev.preventDefault) ev.preventDefault();
  const input = document.getElementById('byoUriInput');
  const msg = document.getElementById('byo-msg');
  const btn = document.getElementById('byo-add-btn');
  const uri = (input && input.value || '').trim();
  if (!uri) {
    if (msg) {
      msg.style.color = '#fbbf24';
      msg.textContent = 'Paste a qveil-node://... URI from qveil-node init --personal.';
    }
    return;
  }
  if (btn) btn.disabled = true;
  if (msg) {
    msg.style.color = '#38bdf8';
    msg.textContent = 'Validating PQ identity pin and adding custom server...';
  }
  try {
    const r = await fetch('/api/custom-servers', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Token': QVEIL_TOKEN },
      body: JSON.stringify({ uri: uri })
    });
    if (!r.ok) {
      const errText = (await r.text()).trim();
      if (msg) {
        msg.style.color = '#f87171';
        msg.textContent = 'Rejected: ' + (errText || ('HTTP ' + r.status));
      }
      return;
    }
    const d = await r.json();
    if (input) input.value = '';
    renderCustomServers(d.servers || []);
    const addedName = (d.server && (d.server.label || d.server.host)) || 'custom server';
    if (msg) {
      msg.style.color = '#10b981';
      msg.textContent = 'Added pinned BYO server: ' + addedName;
    }
  } catch (e) {
    if (msg) {
      msg.style.color = '#f87171';
      msg.textContent = 'Add server error: ' + e.message;
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function removeCustomServer(id) {
  const msg = document.getElementById('byo-msg');
  if (!id) return;
  try {
    const r = await fetch('/api/custom-servers', {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Token': QVEIL_TOKEN },
      body: JSON.stringify({ id: String(id) })
    });
    if (!r.ok) {
      const errText = (await r.text()).trim();
      if (msg) {
        msg.style.color = '#f87171';
        msg.textContent = 'Remove failed: ' + (errText || ('HTTP ' + r.status));
      }
      return;
    }
    const d = await r.json();
    renderCustomServers(d.servers || []);
    if (msg) {
      msg.style.color = '#10b981';
      msg.textContent = d.removed ? 'Removed custom server.' : 'Custom server not found.';
    }
  } catch (e) {
    if (msg) {
      msg.style.color = '#f87171';
      msg.textContent = 'Remove error: ' + e.message;
    }
  }
}

async function loadWhisperBundle() {
  const idEl = document.getElementById('whisper-id-hex');
  const tagEl = document.getElementById('whisper-mailbox-tag');
  try {
    const r = await fetch('/api/whisper/bundle');
    if (!r.ok) return;
    const d = await r.json();
    if (idEl) idEl.textContent = d.idHex || 'Unavailable';
    if (tagEl) tagEl.textContent = d.mailboxTag || '—';
  } catch (_) {}
}

async function copyElementText(elId, msgId) {
  const el = document.getElementById(elId);
  const msg = document.getElementById(msgId);
  const text = (el && el.textContent || '').trim();
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    if (msg) { msg.style.color = '#10b981'; msg.textContent = 'Copied to clipboard.'; }
  } catch (_) {
    if (msg) { msg.style.color = '#fbbf24'; msg.textContent = 'Clipboard permission unavailable; select and copy manually.'; }
  }
}

function pickProfile(prof, btn) {
  selectedProfile = prof;
  document.querySelectorAll('#profile-pills .prof-btn').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  document.getElementById('daitaMs').value = prof === 'stealth' ? '250' : '0';
}

function pickRoute(guard, exit, btn) {
  selectedGuard = guard;
  selectedExit = exit;
  document.getElementById('preferGuard').value = guard;
  document.querySelectorAll('#country-pills .pill-btn').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
}

function pickExit(code, btn) { pickRoute('', code, btn); }

function loadVoucherFile(ev) {
  const f = ev.target.files && ev.target.files[0];
  if (!f) return;
  const rd = new FileReader();
  rd.onload = async () => {
    try {
      const parsed = JSON.parse(String(rd.result || ''));
      const list = Array.isArray(parsed) ? parsed : [parsed];
      voucherWallet = list.filter(v => v && typeof v === 'object');
      updateWalletBadge();
      await fetch('/api/wallet/import', {
        method: 'POST',
        headers: {'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN},
        body: JSON.stringify({ vouchers: voucherWallet })
      }).catch(() => {});
      await hydrateSubscription();
      const msg = document.getElementById('connect-msg');
      if (msg) { msg.style.color = '#10b981'; msg.textContent = 'Loaded & saved ' + voucherWallet.length + ' blind voucher(s) into encrypted wallet.'; }
    } catch (e) { alert('Invalid voucher JSON: ' + e.message); }
  };
  rd.readAsText(f);
}

async function hydrateWallet() {
  try {
    const r = await fetch('/api/wallet/vouchers');
    if (!r.ok) return;
    const d = await r.json();
    if (Array.isArray(d.vouchers)) {
      voucherWallet = d.vouchers;
      updateWalletBadge();
    }
  } catch (_) {}
}

async function refresh() {
  try {
    const r = await fetch('/api/status');
    const s = await r.json();
    isConnected = !!s.connected;
    const resolvedGuardAddr = (s.guard && (s.guard.address || s.guard.addr)) || '';
    lastGuardAddr = isConnected ? resolvedGuardAddr : '';
    const b = document.getElementById('state-badge');
    const p = document.getElementById('power-btn');
    const lbl = document.getElementById('power-label');
    const sub = document.getElementById('power-sub');
    const stRoute = document.getElementById('stat-route');
    const stUp = document.getElementById('stat-uptime');
    const tunBadge = document.getElementById('tunnel-mode-badge');
    const ircSocks = document.getElementById('irc-socks-addr');
    b.textContent = isConnected ? 'PROTECTED' : (s.reconnecting ? 'RECONNECTING...' : 'UNPROTECTED');
    b.className = 'badge' + (isConnected ? ' on' : '');
    p.className = 'power-btn' + (isConnected ? ' on' : '');
    lbl.textContent = isConnected ? 'DISCONNECT' : 'CONNECT';
    if (sub) sub.textContent = isConnected ? 'Post-Quantum Shield Active' : 'Tap for 1-Click Protection';
    if (ircSocks) ircSocks.textContent = s.socks5 || document.getElementById('socksListen').value || '127.0.0.1:1080';
    if (tunBadge) {
      if (isConnected) {
        if (s.l3TunActive || s.l3TunDevice) {
          const devSuffix = s.l3TunDevice ? ' · ' + s.l3TunDevice : '';
          tunBadge.textContent = 'Full System Tunnel (L3 TUN Active)' + devSuffix;
          tunBadge.className = 'badge on';
        } else {
          const socksLabel = s.socks5 || '127.0.0.1:1080';
          tunBadge.textContent = 'SOCKS5 Only (' + socksLabel + ')';
          tunBadge.className = 'badge warn';
        }
      } else {
        const l3Box = document.getElementById('fullL3Tun');
        tunBadge.textContent = (l3Box && l3Box.checked) ? 'Ready: Full System Tunnel (L3 TUN)' : 'Ready: SOCKS5 Only (127.0.0.1:1080)';
        tunBadge.className = 'badge';
      }
    }
    if (stRoute) {
      if (isConnected && s.guard && s.exit) {
        stRoute.textContent = (s.guard.jurisdiction || 'Guard') + ' → ' + (s.exit.jurisdiction || 'Exit');
      } else {
        stRoute.textContent = selectedOnion3Hop ? 'Auto (3-Hop Onion)' : 'Auto (QUIC)';
      }
    }
    if (stUp) {
      if (isConnected && typeof s.uptimeSeconds === 'number') {
        const m = Math.floor(s.uptimeSeconds / 60), sec = s.uptimeSeconds % 60;
        stUp.textContent = String(m).padStart(2,'0') + ':' + String(sec).padStart(2,'0') + ' · Live';
      } else {
        stUp.textContent = s.reconnecting ? 'Auto-Recovering' : 'Standby';
      }
    }
    document.getElementById('telemetry').textContent = JSON.stringify(s, null, 2);
  } catch (_) {}
}

async function toggleConnect() {
  if (isConnected) return doDisconnect();
  return doConnect();
}

async function doConnect() {
  const msg = document.getElementById('connect-msg');
  const lbl = document.getElementById('power-label');
  if (msg) {
    msg.style.color = '#38bdf8';
    msg.textContent = selectedOnion3Hop
      ? 'Connecting (PoW + 3-Hop PQ-Onion Handshake)...'
      : 'Connecting (PoW + Post-Quantum 2-Hop Handshake)...';
  }
  if (lbl) lbl.textContent = 'CONNECTING...';
  const body = {
    mode: document.getElementById('mode').value,
    socksListen: document.getElementById('socksListen').value,
    guardAddr: document.getElementById('guardAddr').value,
    middleAddr: document.getElementById('middleAddr').value,
    exitAddr: document.getElementById('exitAddr').value,
    stealthSni: document.getElementById('stealthSni').value,
    stealthSecret: document.getElementById('stealthSecret').value,
    stealthProfile: document.getElementById('stealthProfile').value,
    issuerUrl: document.getElementById('issuerUrl').value,
    authorityId: document.getElementById('authorityId').value,
    preferGuard: selectedGuard || document.getElementById('preferGuard').value,
    preferExit: selectedExit,
    receipt: document.getElementById('receipt').value,
    voucherJson: document.getElementById('voucherJson').value,
    padCells: true,
    pureNonLattice: document.getElementById('pureNonLattice').value === 'true',
    daitaMs: parseInt(document.getElementById('daitaMs').value || '0', 10),
    fullL3Tun: !!(document.getElementById('fullL3Tun') && document.getElementById('fullL3Tun').checked),
    onion3Hop: !!selectedOnion3Hop
  };
  try {
    const r = await fetch('/api/connect', {
      method: 'POST',
      headers: {'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN},
      body: JSON.stringify(body)
    });
    if (!r.ok) {
      const errText = await r.text();
      if (msg) { msg.style.color = '#f87171'; msg.textContent = 'Connect failed: ' + errText; }
    } else {
      const statusObj = await r.json().catch(() => ({}));
      if (body.voucherJson && voucherWallet.length > 0) {
        const used = voucherWallet.shift();
        updateWalletBadge();
        fetch('/api/wallet/consume', {
          method: 'POST',
          headers: {'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN},
          body: JSON.stringify({ voucher: used })
        }).catch(() => {});
      }
      const modeLabel = body.onion3Hop ? '3-Hop PQ-Onion Circuit Active' : 'Post-Quantum 2-Hop Circuit Active';
      if (msg) {
        if (body.fullL3Tun && statusObj.l3Error) {
          msg.style.color = '#fbbf24';
          msg.textContent = 'Connected in SOCKS5 mode (L3 TUN unavailable: ' + statusObj.l3Error + ')';
        } else if (statusObj.l3TunActive) {
          msg.style.color = '#10b981';
          msg.textContent = 'Connected — Full System Tunnel (L3 TUN Active)! (' + voucherWallet.length + ' passes remaining)';
        } else {
          msg.style.color = '#10b981';
          msg.textContent = 'Connected — ' + modeLabel + '! (' + voucherWallet.length + ' passes remaining)';
        }
      }
      await hydrateSubscription();
      await hydrateWallet();
    }
  } catch (e) {
    if (msg) { msg.style.color = '#f87171'; msg.textContent = 'Connect error: ' + e.message; }
  }
  await refresh();
}

async function doDisconnect() {
  await fetch('/api/disconnect', { method:'POST', headers:{'X-QVeil-Token': QVEIL_TOKEN} });
  await refresh();
}

async function doRekey() {
  const r = await fetch('/api/rekey', { method:'POST', headers:{'X-QVeil-Token': QVEIL_TOKEN} });
  if (!r.ok) alert('Rekey failed: ' + await r.text());
  await refresh();
}

async function showKillSwitch() {
  const r = await fetch('/api/killswitch-rules');
  const rules = await r.json();
  document.getElementById('telemetry').textContent = rules.macosPf + '\n' + rules.linuxNftables + '\n' + rules.windowsFirewall;
  const adv = document.getElementById('advanced-details') || document.querySelector('details');
  if (adv) adv.open = true;
}

async function toggleKillSwitch() {
  const msg = document.getElementById('connect-msg');
  const btn = document.getElementById('ks-toggle-btn');
  if (ksArmed) {
    const r = await fetch('/api/killswitch/release', { method: 'POST', headers: {'X-QVeil-Token': QVEIL_TOKEN} });
    if (!r.ok) {
      const errText = await r.text();
      if (msg) { msg.style.color = '#f87171'; msg.textContent = 'Kill-Switch disarm failed: ' + errText; }
      return;
    }
    const d = await r.json();
    const disarmed = !!(d.released || d.removed);
    ksArmed = !disarmed;
    if (btn) btn.textContent = ksArmed ? 'Disarm OS Kill-Switch' : 'Arm OS Kill-Switch';
    if (msg) { msg.style.color = disarmed ? '#10b981' : '#f87171'; msg.textContent = disarmed ? 'OS Kill-Switch disarmed.' : ('Disarm requires qveil-killswitch daemon or root: ' + (d.error || '')); }
    return;
  }
  const modeVal = document.getElementById('mode').value;
  const manualAddr = modeVal !== 'auto' ? (document.getElementById('guardAddr').value || '').trim() : '';
  const rawAddr = lastGuardAddr || manualAddr;
  const parts = rawAddr.split(':');
  const guardIp = (parts[0] || '').trim();
  const guardPort = parseInt(parts[1] || '8443', 10);
  if (!guardIp || guardIp === '127.0.0.1' || guardIp === 'localhost' || guardIp === '::1') {
    if (msg) {
      msg.style.color = '#f87171';
      msg.textContent = 'Connect to a live non-loopback Q-Veil Guard relay first before arming the OS Kill-Switch.';
    }
    return;
  }
  const r = await fetch('/api/killswitch/apply', {
    method: 'POST',
    headers: {'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN},
    body: JSON.stringify({ guardIp, guardPort })
  });
  if (!r.ok) {
    const errText = await r.text();
    if (msg) { msg.style.color = '#f87171'; msg.textContent = 'Kill-Switch rejected: ' + errText; }
    return;
  }
  const d = await r.json();
  ksArmed = !!d.applied;
  if (btn) btn.textContent = ksArmed ? 'Disarm OS Kill-Switch' : 'Arm OS Kill-Switch';
  if (msg) {
    msg.style.color = d.applied ? '#10b981' : '#fbbf24';
    msg.textContent = d.applied ? ('OS Kill-Switch ARMED (only ' + guardIp + ':' + guardPort + ' allowed)') : ('Install qveil-killswitch helper daemon or run as root: ' + (d.error || ''));
  }
}

async function exportEncryptedVault() {
  if (!voucherWallet.length) { alert('Load a qveil-vouchers.json file first.'); return; }
  const pass = prompt('Choose a backup passphrase (min 8 chars, AES-256-GCM local encryption for all ' + voucherWallet.length + ' passes):');
  if (!pass) return;
  const r = await fetch('/api/vault/export', {
    method: 'POST',
    headers: {'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN},
    body: JSON.stringify({ vouchers: voucherWallet, passphrase: pass })
  });
  if (!r.ok) { alert('Export failed: ' + await r.text()); return; }
  const d = await r.json();
  const blob = new Blob([d.blob], { type: 'text/plain' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'qveil-vault-' + d.count + 'passes.enc.txt';
  a.click();
  const msg = document.getElementById('connect-msg');
  if (msg) { msg.style.color = '#10b981'; msg.textContent = 'Exported all ' + d.count + ' blind voucher(s) into AES-256-GCM vault!'; }
}

async function importEncryptedVault() {
  const blob = prompt('Paste your encrypted Q-Veil vault string (from qveil-vault-*.enc.txt):');
  if (!blob) return;
  const pass = prompt('Enter vault passphrase:');
  if (!pass) return;
  const r = await fetch('/api/vault/import', {
    method: 'POST',
    headers: {'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN},
    body: JSON.stringify({ blob: blob.trim(), passphrase: pass })
  });
  if (!r.ok) { alert('Restore failed: ' + await r.text()); return; }
  const d = await r.json();
  if (d.vouchers && d.vouchers.length) {
    voucherWallet = d.vouchers;
    updateWalletBadge();
    await fetch('/api/wallet/import', {
      method: 'POST',
      headers: {'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN},
      body: JSON.stringify({ vouchers: voucherWallet })
    }).catch(() => {});
    await hydrateSubscription();
    const msg = document.getElementById('connect-msg');
    if (msg) { msg.style.color = '#10b981'; msg.textContent = 'Restored & saved all ' + d.count + ' blind voucher(s) from encrypted vault!'; }
  }
}

async function hydrateCredits() {
  try {
    const r = await fetch('/api/credits/status');
    if (!r.ok) return;
    const d = await r.json();
    const el = document.getElementById('credit-balance');
    if (el) {
      const usd = ((d.balanceMicrocredits || 0) / 1000000).toFixed(4);
      el.textContent = 'Credits: $' + usd + ' (' + (d.noteCount || 0) + ' notes)';
      el.className = 'badge' + ((d.balanceMicrocredits || 0) > 0 ? ' on' : '');
    }
  } catch (_) {}
}

async function sendPrivateSelene() {
  const promptEl = document.getElementById('zkPrompt');
  const replyEl = document.getElementById('zkReply');
  const prompt = (promptEl && promptEl.value || '').trim();
  if (!prompt) return;
  replyEl.textContent = 'Reserving blind credit & streaming Private Selene...';
  try {
    const r = await fetch('/api/credits/zk-chat', {
      method: 'POST',
      headers: {'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN},
      body: JSON.stringify({
        proxyUrl: document.getElementById('zkProxyUrl').value.trim(),
        model: document.getElementById('zkModel').value.trim(),
        minMicrocredits: 100000,
        body: {
          model: document.getElementById('zkModel').value.trim() || 'selene-1',
          stream: true,
          messages: [{ role: 'user', content: prompt }]
        }
      })
    });
    if (!r.ok) {
      replyEl.textContent = 'ZK-Chat error (' + r.status + '): ' + await r.text();
      return;
    }
    const d = await r.json();
    let text = '';
    for (const raw of (d.chunks || [])) {
      try {
        const j = JSON.parse(raw);
        const delta = j.choices && j.choices[0] && j.choices[0].delta && j.choices[0].delta.content;
        if (delta) text += delta;
      } catch (_) {}
    }
    const s = d.settlement || {};
    const footer = '\n\n[Settled: debited ' + (s.actualDebitMicrocredits || 0) + ' uC, blind change returned ' + (d.creditedChangeMicrocredits || 0) + ' uC, new balance $' + (((d.balanceMicrocredits || 0) / 1000000).toFixed(4)) + ']';
    replyEl.textContent = (text || '(empty stream)') + footer;
    hydrateCredits();
  } catch (e) {
    replyEl.textContent = 'ZK-Chat exception: ' + e.message;
  }
}

setInterval(refresh, 2000);
hydrateWallet();
hydrateCredits();
hydrateSubscription();
hydrateCustomServers();
refresh();
</script>
</body>
</html>`
