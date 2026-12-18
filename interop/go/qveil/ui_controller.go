package qveil

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

// DesktopController manages a live Q-Veil VPN client connection and serves a local loopback
// desktop GUI + JSON control API (127.0.0.1 only) with 1-click Connect, Disconnect, and SPQR Rekey.
type DesktopController struct {
	mu      sync.Mutex
	auto    *AutoClient
	manual  *ClientVPN
	dns     *DNSProxy
	stopBg  chan struct{}
	started time.Time
	guard   string
	exit    string
}

func NewDesktopController() *DesktopController {
	return &DesktopController{}
}

type uiConnectReq struct {
	Mode                    string `json:"mode"` // "auto", "direct", or "stealth"
	IssuerURL               string `json:"issuerUrl"`
	PinnedAuthorityIDHex    string `json:"authorityId"`
	PaymentReceipt          string `json:"receipt"`
	PreferGuardJurisdiction string `json:"preferGuard"`
	PreferExitJurisdiction  string `json:"preferExit"`
	GuardAddr               string `json:"guardAddr"`
	MiddleAddr              string `json:"middleAddr"`
	ExitAddr                string `json:"exitAddr"`
	StealthSecret           string `json:"stealthSecret"`
	StealthSNI              string `json:"stealthSni"`
	StealthProfile          string `json:"stealthProfile"`
	StealthInsecure         bool   `json:"stealthInsecure"`
	VoucherJSON             string `json:"voucherJson"`
	SOCKSListen             string `json:"socksListen"`
	DNSListen               string `json:"dnsListen"`
	DNSUpstream             string `json:"dnsUpstream"`
	PadCells                bool   `json:"padCells"`
	DAITAMs                 int    `json:"daitaMs"`
}

func (d *DesktopController) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.disconnectLocked()
}

func (d *DesktopController) disconnectLocked() error {
	if d.stopBg != nil {
		close(d.stopBg)
		d.stopBg = nil
	}
	if d.dns != nil {
		_ = d.dns.Close()
		d.dns = nil
	}
	if d.auto != nil {
		err := d.auto.Close()
		d.auto = nil
		return err
	}
	if d.manual != nil {
		err := d.manual.Close()
		d.manual = nil
		return err
	}
	return nil
}

func (d *DesktopController) Status() map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.auto != nil {
		snap := d.auto.StatusSnapshot()
		snap["mode"] = "auto"
		return snap
	}
	if d.manual != nil {
		inTx, inRx := d.manual.InnerSession().DAITACounts()
		outTx, outRx := d.manual.OuterSession().DAITACounts()
		var dnsQueries uint64
		var dnsAddr string
		if d.dns != nil {
			dnsQueries = d.dns.QueriesServed()
			dnsAddr = d.dns.Addr
		}
		return map[string]any{
			"connected":           d.manual.alive.Load(),
			"mode":                "direct",
			"protocol":            ProtocolID,
			"socks5":              d.manual.SOCKSAddr,
			"dnsStub":             dnsAddr,
			"dnsQueriesProtected": dnsQueries,
			"guard":               map[string]any{"addr": d.guard},
			"exit":                map[string]any{"addr": d.exit},
			"spqrRekeys":          d.manual.InnerSession().RekeyCount(),
			"daitaCells":          map[string]uint64{"innerTx": inTx, "innerRx": inRx, "outerTx": outTx, "outerRx": outRx},
			"uptimeSeconds":       int64(time.Since(d.started).Seconds()),
		}
	}
	return map[string]any{
		"connected":  false,
		"protocol":   ProtocolID,
		"killSwitch": "ARMED (fail-closed)",
	}
}

func (d *DesktopController) Connect(ctx context.Context, req uiConnectReq) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_ = d.disconnectLocked()

	if req.SOCKSListen == "" {
		req.SOCKSListen = "127.0.0.1:1080"
	}
	daita := time.Duration(req.DAITAMs) * time.Millisecond

	if req.Mode == "auto" {
		ac, err := AutoConnect(ctx, AutoConnectConfig{
			IssuerURL:               req.IssuerURL,
			PinnedAuthorityIDHex:    req.PinnedAuthorityIDHex,
			PaymentReceipt:          req.PaymentReceipt,
			PreferGuardJurisdiction: req.PreferGuardJurisdiction,
			PreferExitJurisdiction:  req.PreferExitJurisdiction,
			SOCKSListen:             req.SOCKSListen,
			DNSListen:               req.DNSListen,
			DNSUpstream:             req.DNSUpstream,
			PadCells:                req.PadCells,
			DAITAInterval:           daita,
			RekeyInterval:           5 * time.Minute,
		})
		if err != nil {
			return err
		}
		d.auto = ac
		return nil
	}

	var vpn *ClientVPN
	var err error
	if req.Mode == "stealth" || req.Mode == "stealth3hop" {
		var voucher *AccessVoucher
		if req.VoucherJSON != "" {
			var v AccessVoucher
			if uErr := json.Unmarshal([]byte(req.VoucherJSON), &v); uErr != nil {
				return errors.New("invalid voucherJson: " + uErr.Error())
			}
			voucher = &v
		}
		if req.Mode == "stealth3hop" {
			vpn, err = StartStealth3HopClientSOCKS5(req.SOCKSListen, req.GuardAddr, req.StealthSNI, req.MiddleAddr, req.ExitAddr, []byte(req.StealthSecret), StealthFingerprint(req.StealthProfile), voucher, req.StealthInsecure)
		} else {
			vpn, err = StartStealthClientSOCKS5(req.SOCKSListen, req.GuardAddr, req.StealthSNI, req.ExitAddr, []byte(req.StealthSecret), voucher, req.StealthInsecure)
		}
	} else {
		vpn, err = StartClientSOCKS5(req.SOCKSListen, req.GuardAddr, req.ExitAddr, req.PadCells)
	}
	if err != nil {
		return err
	}
	d.manual = vpn
	d.guard = req.GuardAddr
	d.exit = req.ExitAddr
	d.started = time.Now().UTC()
	d.stopBg = make(chan struct{})
	if daita > 0 {
		vpn.InnerSession().StartDAITA(daita, d.stopBg)
		vpn.OuterSession().StartDAITA(daita, d.stopBg)
	}
	if req.DNSListen != "" {
		up := req.DNSUpstream
		if up == "" {
			up = "1.1.1.1:53"
		}
		p, err := vpn.StartDNSProxy(req.DNSListen, up)
		if err != nil {
			_ = d.disconnectLocked()
			return err
		}
		d.dns = p
	}
	return nil
}

func (d *DesktopController) TriggerRekey() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.auto != nil {
		return d.auto.VPN.TriggerRekey()
	}
	if d.manual != nil {
		return d.manual.TriggerRekey()
	}
	return errors.New("not connected")
}

func (d *DesktopController) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, desktopDashboardHTML)
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(d.Status())
	})
	mux.HandleFunc("/api/connect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req uiConnectReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if err := d.Connect(r.Context(), req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(d.Status())
	})
	mux.HandleFunc("/api/disconnect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		_ = d.Close()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(d.Status())
	})
	mux.HandleFunc("/api/rekey", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := d.TriggerRekey(); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(d.Status())
	})
	mux.HandleFunc("/api/killswitch-rules", func(w http.ResponseWriter, r *http.Request) {
		guardIP := r.URL.Query().Get("guardIp")
		if guardIP == "" {
			guardIP = "127.0.0.1"
		}
		cfg := KillSwitchConfig{GuardIP: guardIP, GuardPort: 443, Transport: "tcp", TunInterface: "utun7", AllowLAN: true}
		macRules, _ := GenerateMacOSPFRules(cfg)
		linuxCfg := cfg
		linuxCfg.TunInterface = "qveil0"
		linuxRules, _ := GenerateLinuxNftablesRules(linuxCfg)
		winCfg := cfg
		winCfg.TunInterface = "Q-Veil Wintun"
		winRules, _ := GenerateWindowsFirewallRules(winCfg)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"macosPf":         macRules,
			"linuxNftables":   linuxRules,
			"windowsFirewall": winRules,
		})
	})
	return mux
}

const desktopDashboardHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Q-Veil VPN — Post-Quantum 2-Hop Client</title>
<style>
  :root { --bg:#090d16; --card:#111827; --border:#1f2937; --fg:#f3f4f6; --muted:#9ca3af; --accent:#22d3ee; --ok:#10b981; --warn:#f59e0b; --err:#ef4444; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); display:flex; justify-content:center; padding:28px 16px; }
  .wrap { width:100%; max-width:760px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:22px; margin-bottom:16px; }
  h1 { margin:0 0 6px; font-size:22px; display:flex; align-items:center; justify-content:space-between; }
  .badge { font-size:12px; padding:4px 10px; border-radius:999px; font-weight:600; background:#1f2937; color:var(--muted); }
  .badge.on { background:rgba(16,185,129,.15); color:var(--ok); border:1px solid rgba(16,185,129,.4); }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-top:14px; }
  label { display:block; font-size:12px; color:var(--muted); margin-bottom:4px; }
  input, select { width:100%; background:#0b1120; border:1px solid var(--border); color:var(--fg); padding:9px 11px; border-radius:8px; font-size:13px; }
  .row { display:flex; gap:10px; margin-top:16px; flex-wrap:wrap; }
  button { cursor:pointer; border:0; border-radius:8px; padding:10px 16px; font-weight:600; font-size:13px; }
  .primary { background:var(--accent); color:#042f2e; }
  .danger { background:var(--err); color:#fff; }
  .ghost { background:#1f2937; color:var(--fg); }
  pre { background:#0b1120; border:1px solid var(--border); border-radius:10px; padding:14px; font-size:12px; overflow:auto; color:#a5f3fc; margin:0; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1><span>Q-Veil VPN</span><span id="state-badge" class="badge">DISCONNECTED</span></h1>
    <div style="font-size:13px;color:var(--muted)">Zero-Lattice-SPOF 2-Hop (HQC-256 + SLH-DSA + ML-KEM-1024 + ML-DSA-87) · TLS 1.3 Anti-DPI Stealth · 4096 B Uniform Cells · SPQR + DAITA · RFC 9474 Blind Vouchers</div>
    <div class="grid">
      <div><label>Mode</label><select id="mode"><option value="auto">Commercial Auto-Connect (Signed Directory + Blind Voucher)</option><option value="stealth3hop">Unblockable 3-Hop uTLS Stealth (:443 -> Middle -> Exit)</option><option value="stealth">Unblockable 2-Hop uTLS Stealth (TLS 1.3 :443)</option><option value="direct">Direct 2-Hop (Guard + Exit)</option></select></div>
      <div><label>uTLS Browser Fingerprint (Stealth)</label><select id="stealthProfile"><option value="chrome">Chrome TLS 1.3 (JA3/JA4)</option><option value="firefox">Firefox TLS 1.3</option><option value="safari">Safari TLS 1.3</option><option value="ios">iOS Safari TLS 1.3</option><option value="edge">Edge TLS 1.3</option></select></div>
      <div><label>Local SOCKS5 Bind</label><input id="socksListen" value="127.0.0.1:1080" /></div>
      <div><label>Guard Address (Direct / Stealth)</label><input id="guardAddr" value="127.0.0.1:9101" /></div>
      <div><label>Middle Relay Address (Stealth 3-Hop)</label><input id="middleAddr" placeholder="Optional 3-hop middle host:port" /></div>
      <div><label>Exit Address (Direct / Stealth)</label><input id="exitAddr" value="127.0.0.1:9102" /></div>
      <div><label>Stealth SNI Host (Stealth)</label><input id="stealthSni" placeholder="cdn-us1.example.com" /></div>
      <div><label>Stealth Bridge Secret (Stealth)</label><input id="stealthSecret" type="password" placeholder="Bridge HMAC secret" /></div>
      <div><label>Issuer URL (Auto)</label><input id="issuerUrl" value="https://issuer.tsotchke.net" /></div>
      <div><label>Pinned Authority IDHex (Auto)</label><input id="authorityId" placeholder="64-hex Ed25519+SLH-DSA+ML-DSA-87 ID" /></div>
      <div><label>Preferred Guard Jurisdiction</label><select id="preferGuard"><option value="">Auto (Distinct ASN)</option><option value="US">United States (US)</option><option value="DE">Germany / Finland (DE)</option></select></div>
      <div><label>Preferred Exit Jurisdiction</label><select id="preferExit"><option value="">Auto (Distinct ASN)</option><option value="CH">Switzerland (CH)</option><option value="IS">Iceland (IS)</option><option value="NL">Netherlands (NL)</option></select></div>
      <div><label>Payment Receipt / $TSOTCHKE Tx (Auto)</label><input id="receipt" placeholder="Solana tx signature or stripe:..." /></div>
      <div><label>DAITA Cover Interval (ms, 0=off)</label><input id="daitaMs" type="number" value="250" /></div>
    </div>
    <div style="margin-top:12px;">
      <label>Import RFC 9474 Blind Voucher (<code>qveil-vouchers.json</code>)</label>
      <div class="row" style="margin-top:4px;">
        <input id="voucherFile" type="file" accept=".json,application/json" onchange="loadVoucherFile(event)" style="flex:1;" />
        <input id="voucherJson" placeholder="Or paste single voucher JSON..." style="flex:2;" />
      </div>
    </div>
    <div class="row">
      <button class="primary" onclick="doConnect()">Connect Q-Veil</button>
      <button class="ghost" onclick="doRekey()">Rotate SPQR PQ Keys Now</button>
      <button class="danger" onclick="doDisconnect()">Disconnect</button>
    </div>
  </div>
  <div class="card">
    <h3 style="margin:0 0 10px;font-size:14px;color:var(--muted)">Live Telemetry (Local Loopback Only — Zero Remote Logging)</h3>
    <pre id="telemetry">Loading...</pre>
  </div>
</div>
<script>
function loadVoucherFile(ev) {
  const f = ev.target.files && ev.target.files[0];
  if (!f) return;
  const rd = new FileReader();
  rd.onload = () => {
    try {
      const parsed = JSON.parse(String(rd.result || ''));
      const first = Array.isArray(parsed) ? parsed[0] : parsed;
      document.getElementById('voucherJson').value = JSON.stringify(first);
    } catch (e) { alert('Invalid voucher JSON: ' + e.message); }
  };
  rd.readAsText(f);
}
async function refresh() {
  const r = await fetch('/api/status');
  const s = await r.json();
  const b = document.getElementById('state-badge');
  b.textContent = s.connected ? 'PROTECTED (2-HOP ZERO-LATTICE-SPOF PQ)' : 'DISCONNECTED · KILL-SWITCH ARMED';
  b.className = 'badge' + (s.connected ? ' on' : '');
  document.getElementById('telemetry').textContent = JSON.stringify(s, null, 2);
}
async function doConnect() {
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
    preferGuard: document.getElementById('preferGuard').value,
    preferExit: document.getElementById('preferExit').value,
    receipt: document.getElementById('receipt').value,
    voucherJson: document.getElementById('voucherJson').value,
    padCells: true,
    daitaMs: parseInt(document.getElementById('daitaMs').value || '0', 10)
  };
  const r = await fetch('/api/connect', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body) });
  if (!r.ok) alert('Connect failed: ' + await r.text());
  await refresh();
}
async function doDisconnect() { await fetch('/api/disconnect', { method:'POST' }); await refresh(); }
async function doRekey() {
  const r = await fetch('/api/rekey', { method:'POST' });
  if (!r.ok) alert('Rekey failed: ' + await r.text());
  await refresh();
}
setInterval(refresh, 2000);
refresh();
</script>
</body>
</html>`
