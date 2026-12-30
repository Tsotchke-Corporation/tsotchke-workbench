package qveil

const desktopDashboardHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Q-Veil VPN — Zero-Lattice-SPOF Post-Quantum Privacy</title>
<style>
  :root { --bg:#080c14; --card:#101726; --border:#1f2a44; --fg:#f3f4f6; --muted:#94a3b8; --accent:#22d3ee; --ok:#10b981; --err:#ef4444; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); display:flex; justify-content:center; padding:24px 16px; }
  .wrap { width:100%; max-width:560px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:18px; padding:22px; margin-bottom:14px; }
  .hero { text-align:center; padding:28px 22px; }
  .badge { display:inline-block; font-size:12px; padding:5px 12px; border-radius:999px; font-weight:700; background:#1a2438; color:var(--muted); margin-bottom:14px; }
  .badge.on { background:rgba(16,185,129,.16); color:var(--ok); border:1px solid rgba(16,185,129,.45); }
  .badge.warn { background:rgba(245,158,11,.16); color:#fbbf24; border:1px solid rgba(245,158,11,.45); }
  .l3-toggle { display:flex; align-items:center; justify-content:center; gap:8px; margin-top:12px; padding:9px 12px; border-radius:10px; background:#0b1120; border:1px solid var(--border); font-size:12px; color:var(--fg); cursor:pointer; }
  .l3-toggle input { width:auto; margin:0; accent-color:var(--accent); }
  .power-btn { width:156px; height:156px; border-radius:999px; border:3px solid var(--accent); background:radial-gradient(circle at 35% 30%, #164e63, #082f49); color:#fff; font-size:17px; font-weight:700; cursor:pointer; box-shadow:0 0 42px rgba(34,211,238,.28); transition:transform .15s, box-shadow .15s; display:inline-flex; flex-direction:column; align-items:center; justify-content:center; gap:5px; }
  .power-btn:hover { transform:scale(1.03); box-shadow:0 0 52px rgba(34,211,238,.42); }
  .power-btn.on { border-color:var(--ok); background:radial-gradient(circle at 35% 30%, #065f46, #022c22); box-shadow:0 0 44px rgba(16,185,129,.38); }
  .profiles { display:grid; grid-template-columns:repeat(2,1fr); gap:8px; margin-top:18px; background:#0b1120; padding:6px; border-radius:14px; border:1px solid var(--border); }
  .prof-btn { background:transparent; border:1px solid transparent; color:var(--muted); padding:10px 6px; border-radius:10px; font-size:12px; font-weight:700; cursor:pointer; transition:all .15s; text-align:center; }
  .prof-btn small { display:block; font-size:10px; font-weight:500; opacity:.75; margin-top:2px; }
  .prof-btn.active { background:#0e2536; border-color:var(--accent); color:var(--fg); }
  .stats-bar { display:grid; grid-template-columns:repeat(3,1fr); gap:8px; margin-top:16px; }
  .stat-tile { background:#0b1120; border:1px solid var(--border); border-radius:12px; padding:10px 8px; text-align:center; }
  .stat-tile .k { font-size:10px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; }
  .stat-tile .v { font-size:12px; font-weight:700; color:var(--fg); margin-top:3px; }
  .countries { display:flex; gap:8px; justify-content:center; flex-wrap:wrap; margin-top:14px; }
  .pill-btn { background:#0b1120; border:1px solid var(--border); color:var(--muted); padding:7px 13px; border-radius:999px; font-size:12px; font-weight:600; cursor:pointer; }
  .pill-btn.active { border-color:var(--accent); color:var(--fg); background:#0e2536; }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-top:12px; }
  label { display:block; font-size:11px; color:var(--muted); margin-bottom:4px; }
  input, select { width:100%; background:#0a101d; border:1px solid var(--border); color:var(--fg); padding:8px 10px; border-radius:8px; font-size:12px; }
  .row { display:flex; gap:8px; margin-top:12px; flex-wrap:wrap; justify-content:center; }
  button.sm { cursor:pointer; border:0; border-radius:8px; padding:8px 13px; font-weight:600; font-size:12px; }
  .ghost { background:#1a2438; color:var(--fg); }
  details { border:1px solid var(--border); border-radius:12px; padding:12px 14px; background:#0b1120; }
  summary { cursor:pointer; font-size:13px; font-weight:600; color:var(--muted); }
  pre { background:#080c14; border:1px solid var(--border); border-radius:10px; padding:12px; font-size:11px; overflow:auto; color:#7dd3fc; margin:10px 0 0; max-height:220px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card hero">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;">
      <span style="font-weight:800;font-size:16px;letter-spacing:-.02em;">Q-Veil</span>
      <div id="state-badge" class="badge" style="margin:0;">UNPROTECTED</div>
    </div>
    <button id="power-btn" class="power-btn" onclick="toggleConnect()">
      <span id="power-label">CONNECT</span>
      <small id="power-sub" style="font-size:11px;opacity:.8;">Tap for 1-Click Protection</small>
    </button>
    <div id="connect-msg" style="font-size:12px;margin-top:12px;min-height:18px;color:#38bdf8;">Post-Quantum · Undetectable · Zero Logs</div>
    <div style="margin-top:8px;">
      <span id="tunnel-mode-badge" class="badge" style="margin:0;">Tunnel Mode: Standby</span>
    </div>

    <label class="l3-toggle" for="fullL3Tun">
      <input id="fullL3Tun" type="checkbox" />
      <span>Full System Tunnel (L3 TUN — Wintun / utun / qveil0; requires Admin/root)</span>
    </label>

    <div class="countries" id="country-pills">
      <button class="pill-btn active" onclick="pickRoute('', '', this)">🌍 Fastest Auto</button>
      <button class="pill-btn" onclick="pickRoute('SE', 'US-NY', this)">🇺🇸 New York</button>
      <button class="pill-btn" onclick="pickRoute('SE', 'US-WEST', this)">🇺🇸 San Jose</button>
      <button class="pill-btn" onclick="pickRoute('US-WEST', 'SE', this)">🇸🇪 Stockholm</button>
      <button class="pill-btn" onclick="pickRoute('SE', 'CH', this)">🇨🇭 Zurich</button>
      <button class="pill-btn" onclick="pickRoute('US-WEST', 'NL', this)">🇳🇱 Amsterdam</button>
      <button class="pill-btn" onclick="pickRoute('US-WEST', 'CA', this)">🇨🇦 Montreal</button>
      <button class="pill-btn" onclick="pickRoute('US-WEST', 'JP', this)">🇯🇵 Tokyo</button>
    </div>

    <div class="stats-bar">
      <div class="stat-tile"><div class="k">Route</div><div class="v" id="stat-route">Auto (QUIC)</div></div>
      <div class="stat-tile"><div class="k">Shield</div><div class="v">PQ + Stealth</div></div>
      <div class="stat-tile"><div class="k">Session</div><div class="v" id="stat-uptime">Standby</div></div>
    </div>

    <div class="row" style="margin-top:14px;">
      <a class="sm ghost" href="https://vpn.tsotchke.net/" target="_blank" rel="noopener" style="text-decoration:none;">Get Passes ↗</a>
      <button class="sm ghost" onclick="doRekey()">Rotate Keys</button>
      <button class="sm ghost" id="ks-toggle-btn" onclick="toggleKillSwitch()">Kill-Switch</button>
    </div>
  </div>

  <details style="margin-bottom:12px;">
    <summary>Pass Wallet &amp; Encrypted Vault (<span id="wallet-count">0 passes</span>)</summary>
    <div class="row" style="margin-top:10px;justify-content:stretch;">
      <input id="voucherFile" type="file" accept=".json,application/json" onchange="loadVoucherFile(event)" style="flex:1;" />
      <input id="receipt" placeholder="Or paste payment receipt" style="flex:1.5;" />
    </div>
    <div class="row" style="margin-top:8px;">
      <button class="sm ghost" onclick="exportEncryptedVault()">Export Encrypted Vault</button>
      <button class="sm ghost" onclick="importEncryptedVault()">Restore Vault</button>
    </div>
    <input id="voucherJson" type="hidden" />
  </details>

  <details style="margin-bottom:12px;">
    <summary>Private Selene AI Chat (<span id="credit-balance">Credits: $0.00</span>)</summary>
    <div class="grid" style="margin-top:8px;">
      <div><label>ZK-Proxy Endpoint</label><input id="zkProxyUrl" value="http://127.0.0.1:8090" /></div>
      <div><label>Model</label><input id="zkModel" value="mothra-selene" /></div>
    </div>
    <div class="row" style="margin-top:8px;justify-content:stretch;">
      <input id="zkPrompt" placeholder="Ask Private Selene anything (zero login, blind credits)..." style="flex:1;" />
      <button class="sm ghost" style="border:1px solid var(--accent);color:var(--accent);" onclick="sendPrivateSelene()">Send</button>
    </div>
    <pre id="zkReply" style="min-height:48px;color:#e2e8f0;white-space:pre-wrap;">Ready — zero login, zero IP/token linkage, automatic RFC 9474 blind-change return.</pre>
  </details>

  <details>
    <summary>Advanced: 3-Hop uTLS Stealth, Custom Relays &amp; Live Telemetry</summary>
    <div class="grid">
      <div><label>Mode</label><select id="mode"><option value="auto">Commercial Auto-Connect</option><option value="stealth3hop">3-Hop uTLS Stealth (:443)</option><option value="stealth">2-Hop uTLS Stealth (:443)</option><option value="direct">Direct 2-Hop</option></select></div>
      <div><label>uTLS Fingerprint</label><select id="stealthProfile"><option value="chrome">Chrome TLS 1.3</option><option value="firefox">Firefox TLS 1.3</option><option value="safari">Safari TLS 1.3</option><option value="ios">iOS Safari</option><option value="edge">Edge TLS 1.3</option></select></div>
      <div><label>Handshake Suite</label><select id="pureNonLattice"><option value="false">Triple-Hybrid (X25519 + HQC-256 + ML-KEM-1024)</option><option value="true">Pure Non-Lattice (HQC-256 + SLH-DSA only)</option></select></div>
      <div><label>Local SOCKS5 Bind</label><input id="socksListen" value="127.0.0.1:1080" /></div>
      <div><label>DAITA Cover (ms)</label><input id="daitaMs" type="number" value="500" /></div>
      <div><label>Guard Address</label><input id="guardAddr" value="127.0.0.1:9101" /></div>
      <div><label>Middle Relay (3-Hop)</label><input id="middleAddr" placeholder="Optional 3-hop middle" /></div>
      <div><label>Exit Address</label><input id="exitAddr" value="127.0.0.1:9102" /></div>
      <div><label>Stealth SNI</label><input id="stealthSni" placeholder="cdn-us1.example.com" /></div>
      <div><label>Stealth Secret</label><input id="stealthSecret" type="password" placeholder="Bridge secret" /></div>
      <div><label>Preferred Guard</label><select id="preferGuard"><option value="">Auto (US / DE)</option><option value="US">United States (US)</option><option value="DE">Germany (DE)</option></select></div>
      <div><label>Issuer URL</label><input id="issuerUrl" value="https://vpn.tsotchke.net" /></div>
      <div><label>Pinned Authority ID</label><input id="authorityId" value="c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c" /></div>
    </div>
    <pre id="telemetry">Loading...</pre>
  </details>
</div>
<script>
const QVEIL_TOKEN = '__QVEIL_CSRF_TOKEN__';
let selectedExit = '';
let selectedGuard = '';
let selectedProfile = 'privacy';
let isConnected = false;
let ksArmed = false;
let lastGuardAddr = '';
let voucherWallet = [];
function updateWalletBadge() {
  const el = document.getElementById('wallet-count');
  if (el) {
    el.textContent = voucherWallet.length + (voucherWallet.length === 1 ? ' pass' : ' passes');
  }
  document.getElementById('voucherJson').value = voucherWallet.length > 0 ? JSON.stringify(voucherWallet[0]) : '';
}
function pickProfile(prof, btn) {
  selectedProfile = prof;
  document.querySelectorAll('#profile-pills .prof-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('daitaMs').value = prof === 'stealth' ? '250' : '0';
}
function pickRoute(guard, exit, btn) {
  selectedGuard = guard;
  selectedExit = exit;
  document.getElementById('preferGuard').value = guard;
  document.querySelectorAll('#country-pills .pill-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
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
    if (Array.isArray(d.vouchers) && d.vouchers.length > 0) {
      voucherWallet = d.vouchers;
      updateWalletBadge();
    }
  } catch (_) {}
}
async function refresh() {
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
  b.textContent = isConnected ? 'PROTECTED' : (s.reconnecting ? 'RECONNECTING...' : 'UNPROTECTED');
  b.className = 'badge' + (isConnected ? ' on' : '');
  p.className = 'power-btn' + (isConnected ? ' on' : '');
  lbl.textContent = isConnected ? 'DISCONNECT' : 'CONNECT';
  if (sub) sub.textContent = isConnected ? 'Post-Quantum Shield Active' : 'Tap for 1-Click Protection';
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
      stRoute.textContent = 'Auto (QUIC)';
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
}
async function toggleConnect() {
  if (isConnected) return doDisconnect();
  return doConnect();
}
async function doConnect() {
  const msg = document.getElementById('connect-msg');
  const lbl = document.getElementById('power-label');
  if (msg) { msg.style.color = '#38bdf8'; msg.textContent = 'Connecting (PoW + Post-Quantum 2-Hop Handshake)...'; }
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
    fullL3Tun: !!(document.getElementById('fullL3Tun') && document.getElementById('fullL3Tun').checked)
  };
  try {
    const r = await fetch('/api/connect', { method:'POST', headers:{'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN}, body:JSON.stringify(body) });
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
      if (msg) {
        if (body.fullL3Tun && statusObj.l3Error) {
          msg.style.color = '#fbbf24';
          msg.textContent = 'Connected in SOCKS5 mode (L3 TUN unavailable: ' + statusObj.l3Error + ')';
        } else if (statusObj.l3TunActive) {
          msg.style.color = '#10b981';
          msg.textContent = 'Connected — Full System Tunnel (L3 TUN Active)! (' + voucherWallet.length + ' passes remaining)';
        } else {
          msg.style.color = '#10b981';
          msg.textContent = 'Connected — Post-Quantum 2-Hop Circuit Active! (' + voucherWallet.length + ' passes remaining)';
        }
      }
    }
  } catch (e) {
    if (msg) { msg.style.color = '#f87171'; msg.textContent = 'Connect error: ' + e.message; }
  }
  await refresh();
}
async function doDisconnect() { await fetch('/api/disconnect', { method:'POST', headers:{'X-QVeil-Token': QVEIL_TOKEN} }); await refresh(); }
async function doRekey() {
  const r = await fetch('/api/rekey', { method:'POST', headers:{'X-QVeil-Token': QVEIL_TOKEN} });
  if (!r.ok) alert('Rekey failed: ' + await r.text());
  await refresh();
}
async function showKillSwitch() {
  const r = await fetch('/api/killswitch-rules');
  const rules = await r.json();
  document.getElementById('telemetry').textContent = rules.macosPf + '\n' + rules.linuxNftables + '\n' + rules.windowsFirewall;
  document.querySelector('details').open = true;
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
          model: document.getElementById('zkModel').value.trim() || 'mothra-selene',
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
refresh();
</script>
</body>
</html>`
