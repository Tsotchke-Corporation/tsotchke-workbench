package qveil

import (
	"fmt"
	"net/http"
	"strings"
)

func (s *IssuerHTTPServer) handlePortal(w http.ResponseWriter, r *http.Request) {
	if isWhisperHost(r.Host) {
		s.handleWhisperPortal(w, r)
		return
	}
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if s.Analytics != nil {
		s.Analytics.RecordPageView("home")
	}
	s.mu.RLock()
	epoch := s.Issuer.Epoch
	s.mu.RUnlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	html := strings.ReplaceAll(issuerPortalHTML, "__EPOCH__", epoch)
	html = strings.ReplaceAll(html, "__AUTHORITY_ID__", s.Authority.IDHex)
	_, _ = w.Write([]byte(html))
}

func (s *IssuerHTTPServer) handleLegalTerms(w http.ResponseWriter, _ *http.Request) {
	if s.Analytics != nil {
		s.Analytics.RecordPageView("terms")
	}
	writeLegalPage(w, "Terms of Service — Q-Veil VPN", "Terms of Service", "Effective December 24, 2026 · Operated by Tsotchke Corporation", `
<div class="card">
  <h2>1. Service Scope (v1.7.0)</h2>
  <p>Q-Veil VPN provides post-quantum encrypted multi-hop routing (<code>X25519 + HQC-256 + ML-KEM-1024</code> key exchange and <code>Ed25519 + SLH-DSA + ML-DSA-87</code> signatures) alongside zero-knowledge blind-voucher LLM inference (<code>api.tsotchke.ai/v1</code>).</p>
  <p>Q-Veil operates 7 global cities across 6 countries (New York, San Jose, Stockholm, Zürich, Amsterdam, Montréal, and Tokyo across 3 independent networks) with RAM-only exits, full Layer-3 TUN support on Android, Linux, macOS, and Windows, plus local <code>SOCKS5</code> routing.</p>
</div>
<div class="card">
  <h2>2. Zero Accounts &amp; Bearer Access Passes</h2>
  <p>Q-Veil does not create user accounts. Paid and trial access is issued as <strong>RFC 9474 blind access passes</strong> (<code>qveil-vouchers.json</code>). One pass authorizes one anonymous VPN session or ZK inference credit.</p>
  <p><strong>Important:</strong> Because blind passes are cryptographically unlinkable to your payment, Tsotchke Corporation cannot look up, reset, or recover lost voucher files after minting. Keep a backup of your downloaded file.</p>
</div>
<div class="card">
  <h2>3. Acceptable Use</h2>
  <p>You may not use Q-Veil relays for outbound SMTP spam (TCP port 25 is blocked at the exit policy layer), DDoS attacks, unauthorized system intrusion, malware distribution, or illegal exploitation. Abuse reports may be sent to <code>abuse@tsotchke.net</code>.</p>
</div>
<div class="card">
  <h2>4. Security &amp; Threat-Model Honesty</h2>
  <p>No VPN can guarantee absolute anonymity against every conceivable adversary. Browser cookies, logged-in accounts, and applications that bypass your configured <code>SOCKS5</code> proxy can still identify you. Review our <a href="/privacy">No-Logs Privacy Policy</a> and <a href="/status">Formal Verification Status</a> for exact technical boundaries.</p>
</div>
`)
}

func (s *IssuerHTTPServer) handleLegalPrivacy(w http.ResponseWriter, _ *http.Request) {
	if s.Analytics != nil {
		s.Analytics.RecordPageView("privacy")
	}
	writeLegalPage(w, "No-Logs Privacy Policy — Q-Veil VPN", "No-Logs Privacy Policy", "Verified by architecture and cryptography, not just promises.", `
<div class="card">
  <h2>1. What We Never Collect</h2>
  <ul>
    <li><strong>No user accounts:</strong> No email address, username, password, or account ID is ever created.</li>
    <li><strong>No browsing logs:</strong> We never log destination websites, DNS queries, traffic payloads, session timestamps, or bandwidth usage.</li>
    <li><strong>No raw client IPs in relay memory:</strong> Relay rate limiters hash client IPs with an ephemeral boot-time 32-byte <code>HMAC-SHA256</code> key and cap entries in RAM.</li>
  </ul>
</div>
<div class="card">
  <h2>2. RAM-Only, Multi-Hop Infrastructure</h2>
  <p>Q-Veil Guard and Exit relays run with swap disabled, volatile journald logging, and ephemeral RAM-only state. Multi-hop routing enforces distinct countries and distinct Autonomous System Numbers (ASNs) so the Entry relay sees your IP without your destination, and the Exit relay sees the destination without your IP.</p>
</div>
<div class="card">
  <h2>3. Cryptographic Unlinkability (RFC 9474)</h2>
  <p>When you purchase access passes via Stripe or Solana <code>$TSOTCHKE</code>, your browser or CLI blinds each token locally using <code>RSABSSA-SHA384-PSS-Randomized</code> before submitting it to <code>vpn.tsotchke.net</code>. Our server signs the blinded token without ever seeing the final pass or nullifier.</p>
  <p><strong>Anti-double-spend storage:</strong> To prevent replay attacks across restarts, the issuer stores only opaque 32-byte <code>SHA3-256</code> nullifier digests of spent passes and payment receipts — zero PII, zero IPs, zero prompts.</p>
</div>
<div class="card">
  <h2>4. Payment Processors &amp; Third Parties</h2>
  <p>If you pay by card or Apple Pay, <strong>Stripe</strong> processes your payment according to Stripe's privacy policy. Because your access passes are blindly signed, Stripe's billing record cannot be linked to your VPN sessions. If you prefer zero fiat payment trail, use the free Proof-of-Work trial or Solana <code>$TSOTCHKE</code>.</p>
</div>
`)
}

func (s *IssuerHTTPServer) handleLegalRefunds(w http.ResponseWriter, _ *http.Request) {
	if s.Analytics != nil {
		s.Analytics.RecordPageView("refunds")
	}
	writeLegalPage(w, "30-Day Refund Policy — Q-Veil VPN", "30-Day Refund Policy", "Simple, no-questions-asked refunds on all card and Apple Pay purchases.", `
<div class="card">
  <h2>Stripe Card &amp; Apple Pay Purchases</h2>
  <p>Every Stripe card and Apple Pay purchase is backed by a <strong>30-day no-questions-asked refund policy</strong>.</p>
  <p>To request a full refund, email <code>billing@tsotchke.net</code> with your Stripe checkout session ID (<code>cs_live_...</code>) or receipt email. Refunds are issued back to your original payment method within <strong>2 business days</strong>.</p>
</div>
<div class="card">
  <h2>Solana <code>$TSOTCHKE</code> On-Chain Purchases</h2>
  <p>SPL token transfers to the Squads Treasury are final on Solana Mainnet-Beta and cannot be reversed on-chain. If you encounter any minting issue before redeeming your transaction signature, email <code>billing@tsotchke.net</code> with your transaction hash and we will help resolve it.</p>
</div>
<div class="card">
  <h2>Free Proof-of-Work Trial</h2>
  <p>Try Q-Veil free before paying — zero card required. Click <strong>Mint 3 Free Passes Now</strong> on the <a href="/#pricing">homepage</a> or launch <code>qveil-ui</code> and click <strong>CONNECT</strong>.</p>
</div>
`)
}

func writeLegalPage(w http.ResponseWriter, title, heading, subtitle, bodyHTML string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title>
<style>
  :root { --bg:#080c14; --card:#111827; --border:#1f2a44; --fg:#f1f5f9; --muted:#94a3b8; --accent:#22d3ee; --ok:#34d399; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:radial-gradient(900px 400px at 50%% -100px, rgba(34,211,238,.09), transparent 65%%), var(--bg); color:var(--fg); line-height:1.65; }
  :focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
  header.nav { position:sticky; top:0; z-index:40; background:rgba(8,12,20,.88); backdrop-filter:blur(12px); border-bottom:1px solid var(--border); }
  .nav-inner { max-width:920px; margin:0 auto; padding:.85rem 1.25rem; display:flex; align-items:center; justify-content:space-between; gap:1rem; flex-wrap:wrap; }
  .brand { display:flex; align-items:center; gap:.55rem; font-weight:800; color:var(--fg); text-decoration:none; }
  .brand-dot { width:11px; height:11px; border-radius:999px; background:linear-gradient(135deg, var(--accent), var(--ok)); }
  .nav-links { display:flex; gap:1.1rem; flex-wrap:wrap; font-size:.9rem; }
  .nav-links a { color:var(--muted); text-decoration:none; font-weight:500; }
  .nav-links a:hover { color:var(--fg); }
  main { max-width:860px; margin:2.25rem auto 3.5rem; padding:0 1.25rem; }
  h1 { font-size:clamp(1.7rem, 3.5vw, 2.3rem); margin:.35rem 0 .4rem; line-height:1.18; }
  h2 { font-size:1.15rem; margin:0 0 .5rem; color:var(--fg); }
  .subtitle { color:var(--muted); margin:0 0 1.5rem; font-size:1rem; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:1.35rem 1.5rem; margin:1rem 0; }
  .card p, .card li { color:#cbd5e1; font-size:.95rem; }
  .card ul { padding-left:1.25rem; margin:.4rem 0 0; }
  code { background:#0a101d; border:1px solid #1a253b; padding:.14rem .42rem; border-radius:6px; color:#7dd3fc; font-size:.86rem; }
  a { color:#38bdf8; }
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
      <a href="https://whisper.tsotchke.net">Whisper &nearr;</a>
      <a href="/status">Status &amp; Proofs</a>
      <a href="/terms">Terms</a>
      <a href="/privacy">Privacy</a>
      <a href="/refunds">Refunds</a>
    </nav>
  </div>
</header>
<main>
  <p style="margin:0 0 .5rem;"><a href="/">&larr; Back to Q-Veil VPN</a></p>
  <h1>%s</h1>
  <p class="subtitle">%s</p>
  %s
</main>
<footer>
  <div><strong>Q-Veil VPN</strong> · Tsotchke Corporation</div>
  <div><a href="/">Home</a><a href="/status">Status</a><a href="/terms">Terms</a><a href="/privacy">Privacy</a><a href="/refunds">Refunds</a></div>
</footer>
</body>
</html>`, title, heading, subtitle, bodyHTML)
}

// BrowserRFC9474JS is exported so unit tests can execute the exact browser-native
// RFC 9474 RSABSSA-SHA384-PSS-Randomized blinding/unblinding engine against a live Go IssuerHTTPServer.
const BrowserRFC9474JS = `
const QVeilRFC9474 = (() => {
  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bytesToB64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function bytesToBigInt(bytes) {
    let hex = '';
    for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, '0');
    return BigInt('0x' + (hex || '0'));
  }
  function bigIntToBytes(n, len) {
    let hex = n.toString(16);
    if (hex.length % 2) hex = '0' + hex;
    const raw = new Uint8Array(hex.length / 2);
    for (let i = 0; i < raw.length; i++) raw[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (raw.length > len) throw new Error('integer exceeds modulus size');
    const out = new Uint8Array(len);
    out.set(raw, len - raw.length);
    return out;
  }
  function modPow(base, exp, mod) {
    let res = 1n, b = ((base % mod) + mod) % mod, e = exp;
    while (e > 0n) {
      if (e & 1n) res = (res * b) % mod;
      e >>= 1n;
      b = (b * b) % mod;
    }
    return res;
  }
  function egcd(a, b) {
    let old_r = a, r = b, old_s = 1n, s = 0n;
    while (r !== 0n) {
      const q = old_r / r;
      [old_r, r] = [r, old_r - q * r];
      [old_s, s] = [s, old_s - q * s];
    }
    return { g: old_r, x: old_s };
  }
  function modInv(a, m) {
    const { g, x } = egcd(((a % m) + m) % m, m);
    if (g !== 1n) return null;
    return ((x % m) + m) % m;
  }
  // Minimal ASN.1 DER parser for PKIX SubjectPublicKeyInfo RSA (n, e)
  function parseSPKIRSA(der) {
    let pos = 0;
    function readLen() {
      let b = der[pos++];
      if ((b & 0x80) === 0) return b;
      const n = b & 0x7f;
      let len = 0;
      for (let i = 0; i < n; i++) len = (len << 8) | der[pos++];
      return len;
    }
    function expect(tag) {
      if (der[pos++] !== tag) throw new Error('ASN.1 tag mismatch');
      return readLen();
    }
    expect(0x30); // outer SEQUENCE
    const algLen = expect(0x30); // AlgorithmIdentifier
    pos += algLen;
    expect(0x03); // BIT STRING
    pos += 1;     // unused bits byte (0x00)
    expect(0x30); // RSAPublicKey SEQUENCE
    const nLen = expect(0x02);
    const nBytes = der.slice(pos, pos + nLen); pos += nLen;
    const eLen = expect(0x02);
    const eBytes = der.slice(pos, pos + eLen); pos += eLen;
    const n = bytesToBigInt(nBytes);
    const e = bytesToBigInt(eBytes);
    const modBits = n.toString(2).length;
    const k = Math.ceil(modBits / 8);
    return { n, e, modBits, k };
  }
  async function sha384(data) {
    return new Uint8Array(await crypto.subtle.digest('SHA-384', data));
  }
  async function mgf1Sha384(seed, maskLen) {
    const out = new Uint8Array(maskLen);
    let offset = 0, counter = 0;
    while (offset < maskLen) {
      const buf = new Uint8Array(seed.length + 4);
      buf.set(seed, 0);
      buf[seed.length] = (counter >>> 24) & 0xff;
      buf[seed.length + 1] = (counter >>> 16) & 0xff;
      buf[seed.length + 2] = (counter >>> 8) & 0xff;
      buf[seed.length + 3] = counter & 0xff;
      const h = await sha384(buf);
      const take = Math.min(h.length, maskLen - offset);
      out.set(h.subarray(0, take), offset);
      offset += take;
      counter++;
    }
    return out;
  }
  async function emsaPssEncode(preparedMsg, emBits) {
    const hLen = 48, sLen = 48;
    const emLen = Math.ceil(emBits / 8);
    const mHash = await sha384(preparedMsg);
    const salt = new Uint8Array(sLen);
    crypto.getRandomValues(salt);
    const mPrime = new Uint8Array(8 + hLen + sLen);
    mPrime.set(mHash, 8);
    mPrime.set(salt, 8 + hLen);
    const H = await sha384(mPrime);
    const psLen = emLen - sLen - hLen - 2;
    const db = new Uint8Array(emLen - hLen - 1);
    db[psLen] = 0x01;
    db.set(salt, psLen + 1);
    const dbMask = await mgf1Sha384(H, db.length);
    const maskedDB = new Uint8Array(db.length);
    for (let i = 0; i < db.length; i++) maskedDB[i] = db[i] ^ dbMask[i];
    const zeroBits = 8 * emLen - emBits;
    if (zeroBits > 0) maskedDB[0] &= (0xff >>> zeroBits);
    const em = new Uint8Array(emLen);
    em.set(maskedDB, 0);
    em.set(H, maskedDB.length);
    em[emLen - 1] = 0xbc;
    return em;
  }
  async function blindVoucher(pubDerB64) {
    const { n, e, modBits, k } = parseSPKIRSA(b64ToBytes(pubDerB64));
    // RFC 9474 RSABSSA-SHA384-PSS-Randomized: Prepare(msg) = 32-byte random prefix || 32-byte nullifier
    const preparedMessage = new Uint8Array(64);
    crypto.getRandomValues(preparedMessage);
    const em = await emsaPssEncode(preparedMessage, modBits - 1);
    const m = bytesToBigInt(em);
    let r, inv;
    while (true) {
      const rBytes = new Uint8Array(k);
      crypto.getRandomValues(rBytes);
      r = bytesToBigInt(rBytes) % n;
      if (r <= 1n) continue;
      inv = modInv(r, n);
      if (inv !== null) break;
    }
    const blindedInt = (m * modPow(r, e, n)) % n;
    return {
      preparedMessageB64: bytesToB64(preparedMessage),
      blindedMessageB64: bytesToB64(bigIntToBytes(blindedInt, k)),
      inv, n, e, k, emInt: m,
    };
  }
  function finalizeVoucher(epoch, pending, blindSigB64) {
    const z = bytesToBigInt(b64ToBytes(blindSigB64));
    const s = (z * pending.inv) % pending.n;
    if (modPow(s, pending.e, pending.n) !== pending.emInt) {
      throw new Error('RFC 9474 local unblind verification failed');
    }
    return {
      epoch,
      preparedMessage: pending.preparedMessageB64,
      signature: bytesToB64(bigIntToBytes(s, pending.k)),
    };
  }
  return { blindVoucher, finalizeVoucher };
})();
`

const issuerPortalHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Q-Veil VPN — Post-Quantum Privacy. Zero Accounts. Zero Logs.</title>
<meta name="description" content="A post-quantum multi-hop VPN with no accounts, no emails, and no logs. Try free in seconds with browser proof-of-work or pay privately with Stripe or Solana $TSOTCHKE.">
<meta property="og:title" content="Q-Veil VPN — Post-Quantum Privacy Without Accounts">
<meta property="og:description" content="Zero-account post-quantum multi-hop VPN with RFC 9474 blind access passes. 7 independent bare-metal cities across 6 countries. v1.7.0 for macOS, Android, Windows, and Linux.">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Tsotchke Corporation">
<meta property="og:url" content="https://vpn.tsotchke.net/">
<meta property="og:image" content="https://vpn.tsotchke.net/og-vpn.jpg?v=20261230s">
<meta property="og:image:secure_url" content="https://vpn.tsotchke.net/og-vpn.jpg?v=20261230s">
<meta property="og:image:type" content="image/jpeg">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="Q-Veil VPN — Post-Quantum Privacy Without Accounts">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="Q-Veil VPN — Post-Quantum Privacy Without Accounts">
<meta name="twitter:description" content="Zero-account post-quantum multi-hop VPN with RFC 9474 blind access passes across 7 bare-metal cities. macOS, Android, Windows, and Linux.">
<meta name="twitter:image" content="https://vpn.tsotchke.net/og-vpn.jpg?v=20261230s">
<style>
  :root {
    --bg: #080c14;
    --bg2: #0d1320;
    --card: #111827;
    --card-hi: #151f33;
    --border: #1f2a44;
    --fg: #f1f5f9;
    --muted: #94a3b8;
    --accent: #22d3ee;
    --accent-dark: #042f2e;
    --ok: #34d399;
    --warn: #fbbf24;
    --err: #f87171;
  }
  * { box-sizing: border-box; }
  html { scroll-behavior: smooth; }
  body {
    margin: 0;
    font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: radial-gradient(1200px 520px at 50% -120px, rgba(34,211,238,0.11), transparent 65%), var(--bg);
    color: var(--fg);
    line-height: 1.6;
  }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  a { color: #38bdf8; }
  code, pre {
    background: #0a101d;
    border: 1px solid #1a253b;
    padding: .15rem .45rem;
    border-radius: 6px;
    color: #7dd3fc;
    font-size: .86rem;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }
  pre { padding: .95rem 1.1rem; overflow-x: auto; }
  .skip-link { position: absolute; left: -999px; top: 0; background: var(--accent); color: var(--accent-dark); padding: .5rem 1rem; font-weight: 700; z-index: 100; }
  .skip-link:focus { left: 1rem; top: 1rem; }

  /* Header */
  header.nav {
    position: sticky; top: 0; z-index: 40;
    background: rgba(8, 12, 20, 0.88);
    backdrop-filter: blur(12px);
    border-bottom: 1px solid var(--border);
  }
  .nav-inner {
    max-width: 1080px; margin: 0 auto; padding: .85rem 1.25rem;
    display: flex; align-items: center; justify-content: space-between; gap: 1rem; flex-wrap: wrap;
  }
  .brand {
    display: flex; align-items: center; gap: .6rem;
    font-weight: 800; font-size: 1.05rem; letter-spacing: .02em; color: var(--fg); text-decoration: none;
  }
  .brand-dot {
    width: 12px; height: 12px; border-radius: 999px;
    background: linear-gradient(135deg, var(--accent), var(--ok));
    box-shadow: 0 0 12px rgba(34,211,238,.6);
  }
  .nav-links { display: flex; align-items: center; gap: 1.15rem; flex-wrap: wrap; font-size: .9rem; }
  .nav-links a { color: var(--muted); text-decoration: none; font-weight: 500; }
  .nav-links a:hover { color: var(--fg); }

  main { max-width: 1080px; margin: 0 auto; padding: 0 1.25rem 4rem; }
  section { margin-top: 3.25rem; }
  h1 { font-size: clamp(2rem, 4.4vw, 3.1rem); line-height: 1.12; letter-spacing: -.025em; margin: .7rem 0 1rem; }
  h2 { font-size: clamp(1.4rem, 2.6vw, 1.9rem); line-height: 1.2; letter-spacing: -.015em; margin: 0 0 .5rem; }
  h3 { font-size: 1.08rem; margin: 0 0 .4rem; color: var(--fg); }
  .lead { font-size: 1.1rem; color: var(--muted); max-width: 62ch; margin: 0 0 1.5rem; }
  .muted { color: var(--muted); }
  .small { font-size: .86rem; }

  /* Badges & Buttons */
  .pill {
    display: inline-flex; align-items: center; gap: .45rem;
    background: rgba(52,211,153,.12); color: var(--ok);
    border: 1px solid rgba(52,211,153,.32);
    padding: .25rem .75rem; border-radius: 999px;
    font-size: .78rem; font-weight: 700; letter-spacing: .03em; text-transform: uppercase;
  }
  .pill.beta { background: rgba(34,211,238,.12); color: var(--accent); border-color: rgba(34,211,238,.32); }
  .pill.warn { background: rgba(251,191,36,.12); color: var(--warn); border-color: rgba(251,191,36,.32); }

  .btn, button {
    cursor: pointer; border: 1px solid transparent; border-radius: 10px;
    padding: .72rem 1.2rem; font-weight: 700; font-size: .92rem;
    text-decoration: none; display: inline-flex; align-items: center; justify-content: center; gap: .45rem;
    transition: transform .12s ease, background .15s ease, border-color .15s ease;
    font-family: inherit;
  }
  .btn:hover, button:hover { transform: translateY(-1px); }
  .btn-primary, button.primary { background: var(--accent); color: var(--accent-dark); }
  .btn-primary:hover, button.primary:hover { background: #38e1fa; }
  .btn-ghost, button.ghost { background: #162033; color: var(--fg); border-color: var(--border); }
  .btn-ghost:hover, button.ghost:hover { background: #1d2a42; border-color: #33466b; }
  .btn-sm { padding: .45rem .8rem; font-size: .82rem; border-radius: 8px; }

  /* Hero */
  .hero { padding: 3.2rem 0 1.4rem; display: grid; grid-template-columns: 1.25fr .95fr; gap: 2rem; align-items: center; }
  @media (max-width: 860px) { .hero { grid-template-columns: 1fr; padding-top: 2rem; } }
  .hero-ctas { display: flex; gap: .75rem; flex-wrap: wrap; align-items: center; margin-bottom: .9rem; }
  .hero-meta { font-size: .86rem; color: var(--muted); display: flex; gap: .9rem; flex-wrap: wrap; }

  /* Visual Route Card */
  .route-card {
    background: linear-gradient(160deg, var(--card-hi), var(--card));
    border: 1px solid var(--border); border-radius: 18px; padding: 1.4rem;
    box-shadow: 0 24px 60px rgba(0,0,0,.35);
  }
  .hop-flow { display: flex; flex-direction: column; gap: .65rem; margin-top: .85rem; }
  .hop-node {
    display: flex; align-items: center; justify-content: space-between; gap: .75rem;
    background: #0a101d; border: 1px solid var(--border); border-radius: 12px; padding: .75rem .95rem;
  }
  .hop-node strong { display: block; font-size: .92rem; }
  .hop-node span { font-size: .8rem; color: var(--muted); }
  .hop-arrow { text-align: center; color: var(--accent); font-size: .82rem; font-weight: 700; letter-spacing: .04em; }

  /* Live Status Bar */
  .status-bar {
    background: var(--card); border: 1px solid var(--border); border-radius: 14px;
    padding: 1rem 1.25rem; margin-top: 1.25rem;
  }
  .status-top { display: flex; align-items: center; justify-content: space-between; gap: 1rem; flex-wrap: wrap; }
  .status-dot { width: 10px; height: 10px; border-radius: 999px; display: inline-block; background: var(--muted); }
  .status-dot.ok { background: var(--ok); box-shadow: 0 0 10px rgba(52,211,153,.7); }
  .status-dot.warn { background: var(--warn); }
  .relay-chips { display: flex; gap: .5rem; flex-wrap: wrap; margin-top: .75rem; }
  .relay-chip {
    background: #0b1120; border: 1px solid var(--border); border-radius: 8px;
    padding: .3rem .65rem; font-size: .82rem; color: var(--fg);
  }

  /* Grids & Cards */
  .grid-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; }
  .grid-2 { display: grid; grid-template-columns: repeat(2, 1fr); gap: 1rem; }
  @media (max-width: 860px) { .grid-3, .grid-2 { grid-template-columns: 1fr; } }

  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: 16px; padding: 1.35rem;
  }
  .card.featured { border-color: rgba(34,211,238,.55); background: linear-gradient(180deg, rgba(34,211,238,.07), var(--card)); }
  .step-num {
    width: 30px; height: 30px; border-radius: 999px; display: inline-flex; align-items: center; justify-content: center;
    background: rgba(34,211,238,.16); color: var(--accent); font-weight: 800; font-size: .9rem; margin-bottom: .75rem;
  }

  /* Tabs */
  .tabs { display: flex; gap: .45rem; flex-wrap: wrap; margin: 1rem 0 .85rem; }
  .tab-btn {
    background: #0b1120; color: var(--muted); border: 1px solid var(--border);
    padding: .48rem .9rem; border-radius: 8px; font-size: .85rem; font-weight: 600;
  }
  .tab-btn.active { background: rgba(34,211,238,.14); color: var(--fg); border-color: var(--accent); }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }

  /* Form controls */
  .row { display: flex; gap: .65rem; flex-wrap: wrap; align-items: center; margin-top: .75rem; }
  input, select {
    background: #0a101d; border: 1px solid var(--border); color: var(--fg);
    padding: .68rem .85rem; border-radius: 9px; font-size: .92rem; min-width: 180px; flex: 1;
  }
  .copy-box {
    display: flex; align-items: center; justify-content: space-between; gap: .6rem;
    background: #0a101d; border: 1px solid var(--border); border-radius: 10px; padding: .55rem .8rem; margin-top: .5rem;
  }
  .copy-box code { border: 0; background: transparent; padding: 0; overflow-x: auto; }

  /* Tables & Details */
  table { width: 100%; border-collapse: collapse; margin-top: .75rem; font-size: .9rem; }
  th, td { text-align: left; padding: .75rem .85rem; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: .82rem; text-transform: uppercase; letter-spacing: .04em; }
  details {
    background: #0b1120; border: 1px solid var(--border); border-radius: 12px; padding: .85rem 1rem; margin-top: .7rem;
  }
  summary { cursor: pointer; font-weight: 600; color: var(--fg); font-size: .93rem; }
  details p, details ul { margin: .65rem 0 0; color: var(--muted); font-size: .9rem; }

  .price { font-size: 1.9rem; font-weight: 800; margin: .4rem 0 .15rem; }
  .price span { font-size: .9rem; font-weight: 500; color: var(--muted); }
  .status-msg { margin-top: .75rem; font-size: .9rem; min-height: 1.4em; }

  footer {
    max-width: 1080px; margin: 3rem auto 0; padding: 1.75rem 1.25rem 3rem;
    border-top: 1px solid var(--border); font-size: .86rem; color: var(--muted);
    display: flex; justify-content: space-between; gap: 1rem; flex-wrap: wrap;
  }
  footer a { color: #38bdf8; text-decoration: none; margin-right: 1rem; }
  footer a:hover { text-decoration: underline; }
</style>
</head>
<body>
<a class="skip-link" href="#main">Skip to main content</a>

<header class="nav">
  <div class="nav-inner">
    <a class="brand" href="/">
      <span class="brand-dot" aria-hidden="true"></span>
      <span>Q-Veil VPN</span>
      <span class="pill beta" style="font-size:.68rem;padding:.12rem .5rem;">v1.7.0</span>
    </a>
    <nav class="nav-links" aria-label="Primary">
      <a href="#quickstart">Quickstart</a>
      <a href="#pricing">Pricing</a>
      <a href="https://whisper.tsotchke.net">Whisper</a>
      <a href="https://workbench.tsotchke.net/drop">Drop</a>
      <a href="https://workbench.tsotchke.net/cast">Cast</a>
      <a href="/billing">Billing</a>
      <a href="https://workbench.tsotchke.net/partners">Partners</a>
      <a href="https://workbench.tsotchke.net/support">Support</a>
      <a class="btn btn-primary btn-sm" id="nav-dl-btn" href="#quickstart">Download Free</a>
    </nav>
  </div>
</header>

<main id="main">
  <!-- 1. HERO -->
  <section class="hero" style="margin-top:0;">
    <div>
      <span class="pill beta">7 Global Cities · 6 Countries · v1.7.0</span>
      <h1>A post-quantum VPN that doesn't know who you are.</h1>
      <p class="lead">
        No account. No email. No activity logs. Q-Veil routes your traffic through separate post-quantum encrypted relays using cryptographically unlinkable access passes. Try it free in seconds — no credit card required.
      </p>
      <div class="hero-ctas">
        <a class="btn btn-primary" id="hero-dl-btn" href="https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/tag/v1.7.0">Download Q-Veil v1.7.0 — Free</a>
        <a class="btn btn-ghost" href="#quickstart">3-Step Setup ↓</a>
        <button class="ghost" onclick="scrollToFreeTrial()">Try Free in Browser</button>
      </div>
      <div class="hero-meta">
        <span id="hero-os-note">Android · macOS · Windows · Linux</span>
        <span>· No email or account</span>
        <span>· Verified <a href="https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/SHA256SUMS.txt" target="_blank" rel="noopener">SHA-256 &amp; SLSA L3</a></span>
      </div>
    </div>

    <div class="route-card" aria-label="How multi-hop routing separates identity from destination">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <strong style="font-size:.95rem;">How Your Traffic Moves</strong>
        <span class="pill" style="font-size:.7rem;">2-Hop Default</span>
      </div>
      <div class="hop-flow">
        <div class="hop-node">
          <div><strong>1. Your Device</strong><span>Encrypts traffic inside 2 nested post-quantum layers</span></div>
          <code>127.0.0.1:1080</code>
        </div>
        <div class="hop-arrow">↓ Outer PQ Tunnel (REALITY / QUIC)</div>
        <div class="hop-node">
          <div><strong>2. Entry Guard (Stockholm or San Jose)</strong><span>Sees your IP — <em>never</em> sees which websites you visit</span></div>
          <span>🇸🇪 / 🇺🇸</span>
        </div>
        <div class="hop-arrow">↓ Inner PQ Tunnel (SPQR 5-min Ratchet)</div>
        <div class="hop-node">
          <div><strong>3. Exit Relay (7 Global Cities)</strong><span>Reaches the website — <em>never</em> sees your real IP</span></div>
          <span>🇺🇸 🇨🇭 🇸🇪 🇳🇱 🇨🇦 🇯🇵</span>
        </div>
      </div>
    </div>
  </section>

  <!-- LIVE NETWORK STATUS & HONEST BETA DISCLOSURE -->
  <div class="status-bar" id="network">
    <div class="status-top">
      <div style="display:flex;align-items:center;gap:.6rem;">
        <span class="status-dot" id="net-dot" aria-hidden="true"></span>
        <strong id="net-headline">Checking live relay network...</strong>
        <span class="muted small" id="net-sub"></span>
      </div>
      <div class="small muted">
        <strong>7 global cities across 6 countries</strong> (New York, San Jose, Stockholm, Zürich, Amsterdam, Montréal, Tokyo) · 3 independent networks · RAM-only exits.
      </div>
    </div>
    <div class="relay-chips" id="relay-chips" aria-live="polite"></div>
    <details>
      <summary>Verify this yourself (Security Engineers &amp; Cryptographers)</summary>
      <p>
        <strong>Pinned Directory Authority ID:</strong> <code>__AUTHORITY_ID__</code><br>
        <strong>Active Epoch:</strong> <code>__EPOCH__</code> · <strong>Directory Signatures:</strong> <code>Ed25519 + SLH-DSA-SHAKE-128f + ML-DSA-87</code><br>
        <strong>Pin in CLI:</strong> <code>qveild -mode auto -issuer https://vpn.tsotchke.net -authority __AUTHORITY_ID__</code><br>
        <strong>Public Artifacts:</strong>
        <a href="/v1/directory" target="_blank">Signed Directory JSON</a> ·
        <a href="/v1/health/relays" target="_blank">Relay Health JSON</a> ·
        <a href="/status" target="_blank">Formal Proofs (ProVerif &amp; Z3 16/16 UNSAT)</a> ·
        <a href="https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v1.7.0/SHA256SUMS.txt" target="_blank" rel="noopener">v1.7.0 SHA256SUMS.txt</a>
      </p>
    </details>
  </div>

  <!-- 2. 3-STEP QUICKSTART -->
  <section id="quickstart">
    <h2>Connect in 3 simple steps</h2>
    <p class="lead">No signup form, no password, and no credit card needed to test. Under 60 seconds from launch to a Swiss post-quantum IP.</p>

    <div class="grid-3">
      <!-- STEP 1 -->
      <div class="card">
        <div class="step-num">1</div>
        <h3>Download Q-Veil v1.7.0</h3>
        <p class="muted small">Download the native app or standalone controller for your operating system. SLSA Level 3 attested releases.</p>
        <div class="row" style="margin-top:.9rem;">
          <a class="btn btn-primary" id="step1-dl-btn" style="width:100%;" href="https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/tag/v1.7.0">Download for your OS</a>
        </div>
        <div style="margin-top:.85rem;" class="small">
          <label for="os-picker" class="muted" style="display:block;margin-bottom:.3rem;">Or choose another platform:</label>
          <select id="os-picker" style="width:100%;" onchange="applyOSSelection(this.value)">
            <option value="darwin-arm64">macOS — Apple Silicon Native App (.app.zip)</option>
            <option value="android-arm64">Android — Native App (.apk, arm64)</option>
            <option value="darwin-amd64">macOS — Intel (x64)</option>
            <option value="windows-amd64">Windows — 64-bit (.exe)</option>
            <option value="linux-amd64">Linux — 64-bit (x86_64)</option>
            <option value="linux-arm64">Linux — ARM64</option>
          </select>
        </div>
        <div class="copy-box" style="margin-top:.75rem;">
          <code id="launch-cmd">chmod +x qveil-ui-darwin-arm64 &amp;&amp; ./qveil-ui-darwin-arm64</code>
          <button class="ghost btn-sm" onclick="copyText(document.getElementById('launch-cmd').textContent, this)">Copy</button>
        </div>
      </div>

      <!-- STEP 2 -->
      <div class="card">
        <div class="step-num">2</div>
        <h3>Open &amp; Click CONNECT</h3>
        <p class="muted small">
          Launching <code>qveil-ui</code> opens your local control panel at <code>http://127.0.0.1:9099</code>.
        </p>
        <p class="muted small">
          <strong>Want to try free right now?</strong> Leave the voucher field blank and press <strong>CONNECT</strong>. Your computer solves a ~2-second anti-abuse proof automatically — no email or payment needed.
        </p>
        <p class="muted small">
          <strong>Have paid access passes?</strong> Load your <code>qveil-vouchers.json</code> file into the voucher picker, then press <strong>CONNECT</strong>.
        </p>
      </div>

      <!-- STEP 3 -->
      <div class="card">
        <div class="step-num">3</div>
        <h3>Point Your Browser</h3>
        <p class="muted small">
          Public Beta exposes a local encrypted <strong>SOCKS5 proxy</strong>. Configure your browser (Firefox recommended) or OS proxy to:
        </p>
        <div class="copy-box">
          <code>SOCKS5 Host: 127.0.0.1</code>
          <button class="ghost btn-sm" onclick="copyText('127.0.0.1', this)">Copy</button>
        </div>
        <div class="copy-box">
          <code>SOCKS5 Port: 1080</code>
          <button class="ghost btn-sm" onclick="copyText('1080', this)">Copy</button>
        </div>
        <p class="muted small" style="margin-top:.75rem;">
          Then visit <a href="https://ifconfig.me/ip" target="_blank" rel="noopener">ifconfig.me</a> — you should see our <strong>Switzerland (CH)</strong> exit IP.
        </p>
      </div>
    </div>

    <!-- BROWSER & OS SETUP GUIDE TABS -->
    <div class="card" style="margin-top:1rem;">
      <h3>Browser &amp; OS Proxy Setup Guide</h3>
      <div class="tabs" role="tablist" aria-label="Browser and OS setup instructions">
        <button class="tab-btn active" role="tab" onclick="switchSetupTab('firefox', this)">Firefox (Recommended)</button>
        <button class="tab-btn" role="tab" onclick="switchSetupTab('macos', this)">macOS / Safari</button>
        <button class="tab-btn" role="tab" onclick="switchSetupTab('chrome', this)">Chrome / Edge</button>
        <button class="tab-btn" role="tab" onclick="switchSetupTab('windows', this)">Windows</button>
        <button class="tab-btn" role="tab" onclick="switchSetupTab('linux', this)">Linux</button>
        <button class="tab-btn" role="tab" onclick="switchSetupTab('disconnect', this)">Disconnect / Troubleshooting</button>
      </div>

      <div id="setup-firefox" class="tab-panel active small muted">
        <strong>Best privacy &amp; DNS leak protection:</strong>
        <ol>
          <li>Open <strong>Settings → General → Network Settings → Settings…</strong></li>
          <li>Select <strong>Manual proxy configuration</strong>.</li>
          <li>Enter <strong>SOCKS Host:</strong> <code>127.0.0.1</code> and <strong>Port:</strong> <code>1080</code>.</li>
          <li>Select <strong>SOCKS v5</strong> and check <strong>Proxy DNS when using SOCKS v5</strong>.</li>
          <li>Click <strong>OK</strong> and verify your IP at <a href="https://ifconfig.me/ip" target="_blank" rel="noopener">ifconfig.me</a>.</li>
        </ol>
      </div>
      <div id="setup-macos" class="tab-panel small muted">
        <strong>System-wide (Safari, apps, terminal):</strong>
        <ol>
          <li>Open <strong>System Settings → Network → Wi-Fi (or Ethernet) → Details → Proxies</strong>.</li>
          <li>Enable <strong>SOCKS proxy</strong>, set Server <code>127.0.0.1</code> and Port <code>1080</code>, click <strong>OK</strong>.</li>
          <li>Or via Terminal: <code>networksetup -setsocksfirewallproxy Wi-Fi 127.0.0.1 1080</code> (disable with <code>-setsocksfirewallproxystate Wi-Fi off</code>).</li>
        </ol>
      </div>
      <div id="setup-chrome" class="tab-panel small muted">
        Launch Chrome/Brave/Edge directly through Q-Veil without touching system settings:
        <div class="copy-box">
          <code>open -a "Google Chrome" --args --proxy-server="socks5://127.0.0.1:1080" --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"</code>
          <button class="ghost btn-sm" onclick="copyText('open -a \"Google Chrome\" --args --proxy-server=\"socks5://127.0.0.1:1080\" --host-resolver-rules=\"MAP * ~NOTFOUND , EXCLUDE 127.0.0.1\"', this)">Copy</button>
        </div>
        <p style="margin-top:.5rem;">The <code>--host-resolver-rules</code> flag prevents local DNS leaks.</p>
      </div>
      <div id="setup-windows" class="tab-panel small muted">
        <strong>Recommended on Windows:</strong> Use <strong>Firefox</strong> (see the Firefox tab) so both traffic and DNS stay inside Q-Veil's SOCKS5 tunnel. Windows' built-in system proxy UI primarily targets HTTP proxies; for Chrome/Edge on Windows, launch with <code>--proxy-server="socks5://127.0.0.1:1080"</code>.
      </div>
      <div id="setup-linux" class="tab-panel small muted">
        <strong>GNOME / Ubuntu:</strong> Settings → Network → Network Proxy → Manual → Socks Host <code>127.0.0.1</code>, Port <code>1080</code>.<br>
        <strong>CLI / curl test:</strong> <code>curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me/ip</code>
      </div>
      <div id="setup-disconnect" class="tab-panel small muted">
        <strong>Internet stopped working after closing Q-Veil?</strong> When you close <code>qveil-ui</code>, remember to switch your browser/OS proxy back to <strong>No proxy / Automatic</strong> so normal browsing resumes. Note: applications that ignore proxy settings connect directly; OS-level firewall kill-switch rules are available inside the app under <strong>OS Kill-Switch</strong> (manual apply).
      </div>
    </div>
  </section>

  <!-- 3. PRICING & ACCESS PASSES -->
  <section id="pricing">
    <h2>Simple, zero-account pricing.</h2>
    <p class="lead">
      Start free with local Proof-of-Work, or subscribe for a zero-account <code>QV-</code> Access Key that silently auto-mints unlinkable RFC 9474 blind passes inside Q-Veil — no email, no user account, and zero session linkage.
    </p>

    <div class="tabs" role="tablist" aria-label="Product category">
      <button class="tab-btn active" role="tab" onclick="switchProductTab('vpn', this)">Q-Veil VPN Plans</button>
      <button class="tab-btn" role="tab" onclick="switchProductTab('ai', this)">Zero-Knowledge AI Inference (api.tsotchke.ai)</button>
    </div>

    <div id="prod-vpn" class="tab-panel active">
      <div class="grid-3">
        <!-- FREE -->
        <div class="card" id="free-trial-card">
          <span class="pill">No Card · No Email</span>
          <h3 style="margin-top:.7rem;">Free</h3>
          <div class="price">$0 <span>/ 3 PoW passes</span></div>
          <p class="muted small">Solve a ~2-second SHA-256 anti-abuse proof locally to mint 3 unlinkable passes. 2-hop post-quantum routing across 7 cities, up to <strong>15 Mbps</strong> and <strong>2 GiB</strong> per session.</p>
          <button class="ghost" id="pow-btn" style="width:100%;margin-top:.6rem;" onclick="runFreePoWTrial()">Mint 3 Free Passes Now</button>
          <p class="muted small" style="margin-top:.6rem;">Also built directly into <code>qveil-ui</code> when you click Connect.</p>
        </div>

        <!-- PRO -->
        <div class="card featured">
          <span class="pill beta">Most Popular · Unlimited Speed</span>
          <h3 style="margin-top:.7rem;">Q-Veil Pro</h3>
          <div class="price">$7 <span>/ mo · or $59/yr</span></div>
          <p class="muted small">Full unlimited bandwidth across all 7 bare-metal cities, 2-hop &amp; 3-hop post-quantum circuits, and <strong>300 unlinkable blind passes/month</strong> auto-minted via a zero-account <code>QV-</code> Access Key. Cancel anytime.</p>
          <button class="primary" style="width:100%;margin-top:.6rem;" onclick="startStripeCheckout('pro_monthly')">Subscribe Pro Monthly — $7/mo</button>
          <button class="ghost btn-sm" style="width:100%;margin-top:.5rem;" onclick="startStripeCheckout('pro_yearly')">Subscribe Pro Yearly — $59/yr (Save 30%)</button>
        </div>

        <!-- SOVEREIGN -->
        <div class="card">
          <span class="pill">VPN + ZK-AI + Workbench</span>
          <h3 style="margin-top:.7rem;">Q-Veil Sovereign</h3>
          <div class="price">$19 <span>/ mo · or $179/yr</span></div>
          <p class="muted small">Everything in Pro plus <strong>1,000 unlinkable passes/month</strong>, priority zero-knowledge LLM inference on <code>api.tsotchke.ai/v1</code>, and full Tsotchke Workbench + Whisper priority access.</p>
          <button class="primary" style="width:100%;margin-top:.6rem;" onclick="startStripeCheckout('sovereign_monthly')">Subscribe Sovereign Monthly — $19/mo</button>
          <button class="ghost btn-sm" style="width:100%;margin-top:.5rem;" onclick="startStripeCheckout('sovereign_yearly')">Subscribe Sovereign Yearly — $179/yr (Save 21%)</button>
        </div>
      </div>

      <div class="grid-2" style="margin-top:1rem;">
        <!-- SOLANA -->
        <div class="card">
          <span class="pill">25% Coin Discount · On-Chain</span>
          <h3 style="margin-top:.7rem;">Solana <code>$TSOTCHKE</code></h3>
          <div class="price">25% OFF <span>with $TSOTCHKE</span></div>
          <p class="muted small" id="tsotchke-live-quote">Fetching live 25%-off DexScreener quote for Monthly ($3.75) &amp; Yearly ($36.75) unified VPN + ZK-AI packs…</p>
          <a id="solana-pay-link" class="btn btn-ghost" style="width:100%;margin-top:.6rem;" href="solana:3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc?amount=10&spl-token=4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump&label=Q-Veil%20VPN&message=Q-Veil%20Blind%20Vouchers">Open Solana Pay Wallet ↗</a>
          <div class="row" style="margin-top:.55rem;gap:.4rem;">
            <button class="primary btn-sm" style="flex:1;" onclick="createStealthInvoice('30day')" title="Generates a brand-new one-time Solana address so Solscan cannot link your wallet to Q-Veil">Stealth 30-Day Address</button>
            <button class="ghost btn-sm" style="flex:1;" onclick="createStealthInvoice('1year')" title="Generates a brand-new one-time Solana address for the 1-Year pack">Stealth 1-Year</button>
          </div>
          <div id="stealth-box" style="display:none;margin-top:.55rem;padding:.55rem;border:1px solid rgba(52,211,153,.4);border-radius:10px;background:rgba(16,185,129,.08);">
            <div class="small" style="color:#34d399;font-weight:700;">One-Time Private Stealth Address (Zero Solscan Link · 30m Locked Quote)</div>
            <div class="copy-box" style="margin-top:.35rem;">
              <code id="stealth-addr">—</code>
              <button class="ghost btn-sm" onclick="copyText(document.getElementById('stealth-addr').textContent, this)">Copy</button>
            </div>
            <div id="stealth-meta" class="muted small" style="margin-top:.35rem;"></div>
          </div>
          <div class="copy-box" style="margin-top:.55rem;">
            <code title="Squads Treasury (direct)">3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc</code>
            <button class="ghost btn-sm" onclick="copyText('3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc', this)">Copy</button>
          </div>
          <p class="muted small" style="margin-top:.45rem;">Mint: <code>4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump</code> · On-chain transfers are final.</p>
        </div>

        <!-- ONE-TIME PACKS & TEAMS -->
        <div class="card">
          <span class="pill beta">No Auto-Renewal · Teams</span>
          <h3 style="margin-top:.7rem;">One-Time Pass Packs &amp; Teams</h3>
          <p class="muted small">Prefer a single non-recurring card payment, or provisioning zero-account seats for a team? Choose below — every pass uses the same RFC 9474 blind verification.</p>
          <div class="row" style="margin-top:.8rem;">
            <button class="ghost btn-sm" style="flex:1;" onclick="startStripeCheckout('vpn_monthly')">One-Time 60 Passes — $5</button>
            <button class="ghost btn-sm" style="flex:1;" onclick="startStripeCheckout('vpn_yearly')">One-Time 365 Passes — $49</button>
          </div>
          <div class="row" style="margin-top:.55rem;">
            <button class="ghost btn-sm" style="width:100%;" onclick="startStripeCheckout('team_seat')">Q-Veil Team Seat — $15/seat/mo (1,000 passes/mo)</button>
          </div>
          <p class="muted small" style="margin-top:.75rem;">
            30-day no-questions-asked <a href="/refunds">refund policy</a> ·
            <a href="/billing">Manage or cancel subscription</a> ·
            <a href="https://workbench.tsotchke.net/partners">Earn 30% recurring (Partners)</a> ·
            <a href="https://workbench.tsotchke.net/support">24/7 Support</a>
          </p>
        </div>
      </div>

      <!-- ECOSYSTEM SUITE STRIP -->
      <div class="card" style="margin-top:1rem;">
        <span class="pill beta">One Zero-Account Pass · Six Privacy Utilities</span>
        <h3 style="margin-top:.65rem;">Included Across the Q-Veil Communications &amp; Multimedia Suite</h3>
        <div class="grid-3" style="margin-top:.75rem;">
          <div>
            <strong>Multi-Hop VPN &amp; <code>.qveil</code> Onion</strong>
            <p class="muted small">2-hop Fast (~44 ms) or 3-hop PQ-Onion circuits, local <code>.qveil</code> hidden services, and BYO Docker <code>qveil-node</code> exits.</p>
          </div>
          <div>
            <strong><a href="https://whisper.tsotchke.net">Whisper</a> &amp; <a href="https://workbench.tsotchke.net/drop">50 GB Drop</a></strong>
            <p class="muted small">Post-quantum E2EE chat with 60-digit safety numbers, zero-install 50 GB browser file transfers, and 2 GB offline Async Drops.</p>
          </div>
          <div>
            <strong><a href="https://workbench.tsotchke.net/cast">Q-Veil Cast</a> &amp; IRC / ExoTui</strong>
            <p class="muted small">1:N encrypted creator streams (95% creator PPV payout, local curved-geometry feed lenses) plus <code>qveil-ircd</code> encrypted IRC.</p>
          </div>
        </div>
      </div>
    </div>

    <div id="prod-ai" class="tab-panel">
      <div class="card">
        <h3>Zero-Knowledge LLM Inference (<code>api.tsotchke.ai/v1</code>)</h3>
        <p class="muted small">The exact same unlinkable RFC 9474 passes also unlock prompt-private AI inference with 256-byte uniform SSE padding.</p>
        <div class="row">
          <button class="primary" onclick="startStripeCheckout('zk_pack_10')">ZK AI Starter — $10 (20 Passes)</button>
          <button class="ghost" onclick="startStripeCheckout('zk_pack_50')">ZK AI Pro — $50 (125 Passes · 25% Bonus)</button>
        </div>
      </div>
    </div>

    <div id="stripe-status" class="status-msg muted" aria-live="polite"></div>

    <!-- BROWSER BLIND PASS MINTER -->
    <div class="card" style="margin-top:1.1rem;" id="minter-card">
      <h3>Save Your Private Access Passes (In-Browser RFC 9474 Blinding)</h3>
      <p class="muted small">
        Already have a Stripe receipt (<code>stripe:cs_...</code>), Solana transaction signature, or free PoW proof? Paste it below. Your browser mathematically blinds every pass locally before our server signs it — we can never link your payment to your VPN sessions.
      </p>
      <div class="row">
        <input id="receipt" aria-label="Payment receipt or Solana transaction signature" placeholder="Paste solclaim:<tx>:<sig>, Stripe receipt, or Solana tx signature" />
        <select id="count" aria-label="Number of passes to mint" style="max-width:190px;">
          <option value="3">3 Passes (Free Trial)</option>
          <option value="10" selected>10 Passes (Starter)</option>
          <option value="60">60 Passes (Monthly)</option>
          <option value="365">365 Passes (Yearly)</option>
        </select>
        <button class="ghost" onclick="signSolanaClaim()" title="Prove wallet ownership to prevent on-chain front-running">Sign Solana Claim</button>
        <button class="primary" onclick="mintInBrowser()">Get My Access Passes</button>
      </div>
      <div id="mint-status" class="status-msg muted" aria-live="polite"></div>
      <div class="row" id="download-row" style="display:none;">
        <button class="primary" onclick="downloadVouchers()">Download qveil-vouchers.json</button>
        <button class="ghost" onclick="copyVouchers(this)">Copy JSON to Clipboard</button>
        <span class="small warn" style="color:var(--warn);">Keep this file safe — because passes are unlinkable, lost files cannot be recovered.</span>
      </div>
    </div>
  </section>

  <!-- 4. HOW IT WORKS (PLAIN ENGLISH + EXPANDABLE CRYPTOGRAPHER PROOF) -->
  <section id="how-it-works">
    <h2>How Q-Veil protects you</h2>
    <p class="lead">Plain English first. Click any technical panel to inspect the exact algorithms, RFCs, and formal proofs.</p>

    <div class="grid-2">
      <div class="card">
        <h3>1. No Single Math to Break (Post-Quantum)</h3>
        <p class="muted small">
          Most "quantum-safe" VPNs rely on a single new math problem. Q-Veil stacks <strong>three independent cryptographic families</strong> — so even if a future quantum computer or mathematical breakthrough breaks one, the other two still protect your traffic.
        </p>
        <details>
          <summary>Technical details: Zero-Lattice-SPOF PQC Suite</summary>
          <p>
            <strong>Key Exchange:</strong> <code>X25519</code> (elliptic curve) + <code>HQC-256</code> (NIST IR 8545 code-based, SHA-256 pinned WASM) + <code>ML-KEM-1024</code> (FIPS-203 lattice).<br>
            <strong>Signatures:</strong> <code>Ed25519</code> + <code>SLH-DSA-SHAKE-128f</code> (FIPS-205 pure hash-based) + <code>ML-DSA-87</code> (FIPS-204 lattice).<br>
            <strong>Ratchet:</strong> SPQR triple-hybrid re-keying every 5 minutes, transcript-bound to ephemeral keys and ciphertexts.
          </p>
        </details>
      </div>

      <div class="card">
        <h3>2. Blind Access Passes (Zero Accounts)</h3>
        <p class="muted small">
          Instead of creating an account, your device scrambles a digital pass before sending it to be signed. When you connect later, our relay verifies the signature without knowing which purchase created it — even under subpoena.
        </p>
        <details>
          <summary>Technical details: RFC 9474 Blind Signatures &amp; Honest Threat Model</summary>
          <p>
            Uses <code>RSABSSA-SHA384-PSS-Randomized</code> (RFC 9474). The issuer stores only opaque 32-byte <code>SHA3-256</code> nullifier digests in an append-only WAL to prevent double-spending — zero IPs, zero emails, zero PII.<br>
            <strong>Honest disclosure:</strong> Browser-side minting trusts this web origin's TLS &amp; JS. For an adversary model that does not trust the web server, use the Go client (<code>qveil-ui</code> / <code>qveild</code>) which verifies directory signatures against a pinned Authority ID.
          </p>
        </details>
      </div>

      <div class="card">
        <h3>3. Multi-Hop Separation (RAM-Only Relays)</h3>
        <p class="muted small">
          Your traffic always traverses at least two independent servers in different countries on different networks. The entry relay sees your IP but not your destination; the exit relay sees the website but not your IP. All relays run strictly in RAM with swap disabled.
        </p>
        <details>
          <summary>Technical details: Circuit Enforcement &amp; Cover Traffic</summary>
          <p>
            <code>SelectTwoHopCircuit</code> &amp; <code>SelectThreeHopCircuit</code> fail closed unless every hop has a distinct <code>NodeID</code>, distinct <code>Jurisdiction</code>, and distinct <code>ASN</code>, using <code>crypto/rand</code> selection. Rate limiters HMAC-SHA256 hash IPs with an ephemeral boot-time key (zero raw IPs in RAM). Optional uniform 4096-byte cells and Poisson DAITA cover traffic.
          </p>
        </details>
      </div>

      <div class="card">
        <h3>4. REALITY Stealth (Active-Probe Defense)</h3>
        <p class="muted small">
          On restrictive networks that probe servers to block VPNs, Q-Veil v1.4.0 embeds an invisible authentication token inside a normal TLS 1.3 handshake. Anyone probing our server without a valid key is transparently forwarded to a real major website.
        </p>
        <details>
          <summary>Technical details: v1.4.0 REALITY, Bridges &amp; Threshold Authority</summary>
          <p>
            Clients embed a 32-byte XOR-masked <code>HMAC-SHA3-256</code> token inside <code>ClientHello.legacy_session_id</code> (indistinguishable from CSPRNG, single-use replay-protected). Unauthenticated probes are TCP-spliced to a genuine TLS 1.3 origin (e.g. <code>cloudflare.com:443</code>). Includes voucher-gated HRW bridge distribution (<code>POST /v1/bridges/claim</code>) and <code>k</code>-of-<code>n</code> threshold directory verification (<code>GET /v1/directory/threshold</code>).
          </p>
        </details>
      </div>
    </div>
  </section>

  <!-- 5. HONEST COMPARISON -->
  <section>
    <h2>How Q-Veil compares</h2>
    <div class="card" style="overflow-x:auto;">
      <table>
        <thead>
          <tr>
            <th>Capability</th>
            <th>Typical Consumer VPN</th>
            <th>Q-Veil VPN (v1.7.0)</th>
          </tr>
        </thead>
        <tbody>
          <tr><td>Account / Email</td><td class="muted">Usually required</td><td><strong>None — ever</strong> (RFC 9474 blind passes)</td></tr>
          <tr><td>Encryption</td><td class="muted">Classical (X25519 / AES) or lattice-only</td><td><strong>3 independent families</strong> (ECDH + Code-Based HQC-256 + Lattice ML-KEM-1024)</td></tr>
          <tr><td>Routing</td><td class="muted">Single server sees both IP &amp; destination</td><td><strong>2-hop / 3-hop</strong> with distinct country &amp; ASN enforcement (100% independent bare-metal)</td></tr>
          <tr><td>Device Tunnel</td><td class="muted">Closed-source app</td><td><strong>Open-source L3 TUN</strong> (Android, macOS utun, Linux, Windows Wintun) + SOCKS5</td></tr>
          <tr><td>Locations</td><td class="muted">Virtual/cloud IPs</td><td><strong>7 global cities across 6 countries</strong> (New York, San Jose, Stockholm, Zürich, Amsterdam, Montréal, Tokyo)</td></tr>
        </tbody>
      </table>
    </div>
  </section>

  <!-- 6. FAQ -->
  <section id="faq">
    <h2>Frequently asked questions</h2>
    <details>
      <summary>Do I need an account or email address?</summary>
      <p>No. You never create an account. You either use the built-in free Proof-of-Work trial or hold a local <code>qveil-vouchers.json</code> file of blind access passes.</p>
    </details>
    <details>
      <summary>What happens if I lose my <code>qveil-vouchers.json</code> file?</summary>
      <p>Lost passes cannot be recovered. Because blind signatures mathematically prevent us from linking your payment to your passes, we have no way to look them up or reissue them. Keep a backup copy of the file.</p>
    </details>
    <details>
      <summary>Where are the Q-Veil servers located?</summary>
      <p>We operate dedicated RAM-only servers across 7 cities in 6 countries — New York, San Jose, Stockholm, Zürich, Amsterdam, Montréal, and Tokyo — split across 3 independent networks. Every exit runs in memory with no disk logs, and every listed city is a real physical location.</p>
    </details>
    <details>
      <summary>Is the 2-hop connection slower than a normal VPN?</summary>
      <p>Routing through two separate countries with post-quantum encryption adds measurable latency compared to a single-hop VPN. You are trading a bit of speed for cryptographic separation so no single server sees both who you are and where you go.</p>
    </details>
    <details>
      <summary>What is the refund policy?</summary>
      <p>All Stripe card and Apple Pay purchases include a <strong>30-day no-questions-asked refund policy</strong> (email <code>billing@tsotchke.net</code>). Solana <code>$TSOTCHKE</code> transactions are final on-chain.</p>
    </details>
    <details>
      <summary>How can I verify the software isn't backdoored?</summary>
      <p>Every release binary is published on GitHub alongside <code>SHA256SUMS.txt</code>, and our protocol has published ProVerif and Z3 formal verification artifacts on <a href="/status">/status</a>. You can also build <code>qveil-ui</code> and <code>qveild</code> directly from source.</p>
    </details>
  </section>
</main>

<footer>
  <div>
    <strong>Q-Veil VPN</strong> · Operated by Tsotchke Corporation · Epoch <code>__EPOCH__</code>
  </div>
  <div>
    <a href="/status">Status &amp; Formal Proofs</a>
    <a href="/terms">Terms</a>
    <a href="/privacy">No-Logs Privacy</a>
    <a href="/refunds">30-Day Refunds</a>
    <a href="https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/tag/v1.7.0" target="_blank" rel="noopener">GitHub v1.7.0</a>
  </div>
</footer>

<script>` + BrowserRFC9474JS + `
const RELEASE_BASE = '/download/';
const OS_ASSETS = {
  'darwin-arm64':  { label: 'macOS Native App (Apple Silicon)', file: 'macos-arm64',   cmd: 'Unzip Q-Veil-v1.7.0-macos-arm64.app.zip and open Q-Veil VPN.app' },
  'android-arm64': { label: 'Android Native App (.apk)',        file: 'android-arm64', cmd: 'Install Q-Veil-v1.7.0-android-arm64.apk on Android' },
  'darwin-amd64':  { label: 'macOS (Intel)',                    file: 'darwin-amd64',  cmd: 'chmod +x qveil-ui-darwin-amd64 && ./qveil-ui-darwin-amd64' },
  'windows-amd64': { label: 'Windows (64-bit)',                 file: 'windows-amd64', cmd: 'Run Q-Veil-v1.7.0-windows-amd64-setup.exe' },
  'linux-amd64':   { label: 'Linux (x86_64 .deb)',              file: 'linux-amd64',   cmd: 'sudo dpkg -i qveil-vpn_1.7.0_amd64.deb' },
  'linux-arm64':   { label: 'Linux (ARM64 .deb)',               file: 'linux-arm64',   cmd: 'sudo dpkg -i qveil-vpn_1.7.0_arm64.deb' }
};

function detectOSKey() {
  const ua = (navigator.userAgent || '').toLowerCase();
  const plat = ((navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '').toLowerCase();
  if (ua.includes('android')) return 'android-arm64';
  if (plat.includes('win') || ua.includes('windows')) return 'windows-amd64';
  if (plat.includes('mac') || ua.includes('mac os')) return 'darwin-arm64';
  if (plat.includes('linux') || ua.includes('linux')) {
    return (ua.includes('aarch64') || ua.includes('arm64')) ? 'linux-arm64' : 'linux-amd64';
  }
  return 'darwin-arm64';
}

function applyOSSelection(key) {
  const asset = OS_ASSETS[key] || OS_ASSETS['darwin-arm64'];
  const url = RELEASE_BASE + asset.file;
  const heroBtn = document.getElementById('hero-dl-btn');
  const step1Btn = document.getElementById('step1-dl-btn');
  const navBtn = document.getElementById('nav-dl-btn');
  const cmdEl = document.getElementById('launch-cmd');
  const picker = document.getElementById('os-picker');
  if (heroBtn) { heroBtn.href = url; heroBtn.textContent = 'Download for ' + asset.label + ' — Free'; }
  if (step1Btn) { step1Btn.href = url; step1Btn.textContent = 'Download ' + asset.file; }
  if (navBtn) { navBtn.href = url; }
  if (cmdEl) { cmdEl.textContent = asset.cmd; }
  if (picker && picker.value !== key) picker.value = key;
}

function switchSetupTab(id, btn) {
  document.querySelectorAll('#quickstart .tab-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('#quickstart .tab-panel').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  const el = document.getElementById('setup-' + id);
  if (el) el.classList.add('active');
}

function switchProductTab(id, btn) {
  document.querySelectorAll('#pricing > .tabs .tab-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('#pricing > .tab-panel').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  const el = document.getElementById('prod-' + id);
  if (el) el.classList.add('active');
}

function scrollToFreeTrial() {
  document.getElementById('free-trial-card').scrollIntoView({ behavior: 'smooth', block: 'center' });
}

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    const prev = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = prev; }, 1400);
  } catch (_) {}
}

// Live Network Status Bar (honest degradation)
async function loadLiveNetwork() {
  const dot = document.getElementById('net-dot');
  const head = document.getElementById('net-headline');
  const sub = document.getElementById('net-sub');
  const chips = document.getElementById('relay-chips');
  try {
    const [hRes, dRes] = await Promise.all([fetch('/v1/health/relays'), fetch('/v1/directory')]);
    const health = hRes.ok ? await hRes.json() : null;
    const dir = dRes.ok ? await dRes.json() : null;
    const relays = (dir && dir.payload && dir.payload.relays) ? dir.payload.relays : [];
    const alive = health ? (health.aliveRelays || 0) : relays.length;
    const total = health ? (health.totalRelays || relays.length) : relays.length;
    const probed = health && health.prober === 'active';

    if (total > 0 && alive === total) {
      dot.className = 'status-dot ok';
      head.textContent = alive + '/' + total + ' relays online';
    } else if (alive > 0) {
      dot.className = 'status-dot warn';
      head.textContent = alive + '/' + total + ' relays online (degraded)';
    } else {
      dot.className = 'status-dot';
      head.textContent = 'Relay status unavailable';
    }
    sub.textContent = probed ? '· Live probed' : '· Self-reported';

    chips.innerHTML = '';
    relays.forEach(r => {
      const span = document.createElement('span');
      span.className = 'relay-chip';
      const roleLabel = r.role === 'exit' ? 'Exit' : 'Entry';
      span.textContent = r.jurisdiction + ' · ' + roleLabel + ' · AS' + r.asn;
      chips.appendChild(span);
    });
  } catch (_) {
    dot.className = 'status-dot';
    head.textContent = 'Live status unavailable';
  }
}

// Human-friendly error mapping
function friendlyError(raw) {
  const s = String(raw || '');
  if (s.includes('not configured')) return 'Card checkout is temporarily unavailable. Try the free PoW trial or Solana $TSOTCHKE.';
  if (s.includes('not finalized') || s.includes('not found')) return 'Transaction not finalized on Solana yet — finality takes ~15 seconds. Wait a moment and retry.';
  if (s.includes('already') || s.includes('double-spend')) return 'Those passes were already minted. Check your downloads for qveil-vouchers.json.';
  if (s.includes('quota')) return 'Requested more passes than this receipt entitles. Try selecting 3 passes for a free trial or 10 for a standard pack.';
  return s;
}

// Browser 20-bit SHA-256 Hashcash PoW Free Trial (matches pow_verifier.go)
function hasLeadingZeroBits(bytes, bits) {
  let rem = bits;
  for (let i = 0; i < bytes.length && rem > 0; i++) {
    if (rem >= 8) {
      if (bytes[i] !== 0) return false;
      rem -= 8;
    } else {
      const mask = 0xff << (8 - rem);
      return (bytes[i] & mask) === 0;
    }
  }
  return true;
}

async function runFreePoWTrial() {
  const btn = document.getElementById('pow-btn');
  const status = document.getElementById('mint-status');
  const card = document.getElementById('minter-card');
  card.scrollIntoView({ behavior: 'smooth', block: 'center' });
  btn.disabled = true;
  status.style.color = '#94a3b8';
  status.textContent = 'Solving 20-bit anti-abuse proof locally in your browser (~2 seconds)...';
  try {
    let epoch = '__EPOCH__';
    let diff = 20;
    let chalHex = '';
    const chResp = await fetch('/v1/pow/challenge');
    if (chResp.ok) {
      const chData = await chResp.json();
      if (chData.epoch) epoch = chData.epoch;
      if (chData.difficultyBits) diff = chData.difficultyBits;
      if (chData.challengeHex) chalHex = chData.challengeHex;
    }
    if (!chalHex) {
      const chal = new Uint8Array(16);
      crypto.getRandomValues(chal);
      chalHex = Array.from(chal).map(b => b.toString(16).padStart(2, '0')).join('');
    }
    const prefix = 'qveil-pow-v1:' + epoch + ':' + chalHex + ':';
    const enc = new TextEncoder();
    let receipt = '';
    for (let nonce = 0; ; nonce++) {
      const nonceHex = nonce.toString(16);
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(prefix + nonceHex)));
      if (hasLeadingZeroBits(digest, diff)) {
        receipt = 'pow:' + epoch + ':' + chalHex + ':' + nonceHex;
        break;
      }
      if ((nonce & 0xfff) === 0) {
        status.textContent = 'Solving anti-abuse proof (' + nonce.toLocaleString() + ' hashes checked)...';
        await new Promise(r => setTimeout(r, 0));
      }
    }
    document.getElementById('receipt').value = receipt;
    document.getElementById('count').value = '3';
    await mintInBrowser();
  } catch (err) {
    status.style.color = '#f87171';
    status.textContent = 'Free trial failed: ' + friendlyError(err.message);
  } finally {
    btn.disabled = false;
  }
}

let mintedVouchers = [];
try {
  const cached = sessionStorage.getItem('qveil_minted_vouchers');
  if (cached) {
    mintedVouchers = JSON.parse(cached);
    if (Array.isArray(mintedVouchers) && mintedVouchers.length > 0) {
      document.getElementById('download-row').style.display = 'flex';
      document.getElementById('mint-status').style.color = '#34d399';
      document.getElementById('mint-status').textContent = 'Restored ' + mintedVouchers.length + ' access passes from this browser session. Download qveil-vouchers.json before closing.';
    }
  }
} catch (_) {}

async function startStripeCheckout(planId) {
  const st = document.getElementById('stripe-status');
  st.style.color = '#94a3b8';
  st.textContent = 'Creating secure Stripe Checkout session...';
  try {
    const ref = (new URLSearchParams(location.search).get('ref') || '').trim();
    const payload = ref ? { planId, ref } : { planId };
    const res = await fetch('/v1/billing/stripe-checkout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    if (!res.ok) throw new Error(await res.text());
    const data = await res.json();
    window.location.href = data.url;
  } catch (err) {
    st.style.color = '#f87171';
    st.textContent = friendlyError(err.message);
  }
}

let activeStealthInvoice = null;

async function createStealthInvoice(packId) {
  const status = document.getElementById('mint-status');
  const box = document.getElementById('stealth-box');
  const addrEl = document.getElementById('stealth-addr');
  const metaEl = document.getElementById('stealth-meta');
  try {
    const secret = new Uint8Array(32);
    crypto.getRandomValues(secret);
    const secretHex = Array.from(secret).map(b => b.toString(16).padStart(2, '0')).join('');
    const prefix = new TextEncoder().encode('qveil-stealth-claim-v1:');
    const msg = new Uint8Array(prefix.length + secret.length);
    msg.set(prefix, 0);
    msg.set(secret, prefix.length);
    const digestBuf = await crypto.subtle.digest('SHA-256', msg);
    const commitHex = Array.from(new Uint8Array(digestBuf)).map(b => b.toString(16).padStart(2, '0')).join('');

    const res = await fetch('/v1/billing/stealth-invoice', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ packId: packId, claimCommitHex: commitHex })
    });
    if (!res.ok) throw new Error(await res.text());
    const inv = await res.json();
    activeStealthInvoice = { invoiceId: inv.invoiceId, secretHex: secretHex, quota: inv.voucherQuota, address: inv.stealthAddress };
    box.style.display = 'block';
    addrEl.textContent = inv.stealthAddress;
    metaEl.textContent = 'Send ' + inv.requiredTokens + ' $TSOTCHKE (' + inv.voucherQuota + ' passes) from ANY wallet or exchange. After sending, paste your tx signature below and click "Sign Solana Claim" to build your private stealthclaim receipt.';
    const link = document.getElementById('solana-pay-link');
    if (link) {
      link.href = 'solana:' + inv.stealthAddress + '?amount=' + inv.requiredTokens + '&spl-token=' + inv.tokenMint + '&label=Private%20Transfer';
      link.textContent = 'Pay Stealth Address (' + inv.requiredTokens + ' $TSOTCHKE) ↗';
    }
    const sel = document.getElementById('count');
    if (sel && (inv.voucherQuota === 60 || inv.voucherQuota === 365)) sel.value = String(inv.voucherQuota);
    status.style.color = '#34d399';
    status.textContent = 'Private one-time stealth address ready! Send ' + inv.requiredTokens + ' $TSOTCHKE to ' + inv.stealthAddress + ', then paste the tx signature below.';
  } catch (err) {
    status.style.color = '#f87171';
    status.textContent = 'Stealth invoice error: ' + err.message;
  }
}

async function signSolanaClaim() {
  const status = document.getElementById('mint-status');
  const inp = document.getElementById('receipt');
  const raw = (inp.value || '').trim();
  if (!raw || raw.startsWith('stripe:') || raw.startsWith('pow:') || raw.startsWith('solclaim:') || raw.startsWith('stealthclaim:')) {
    status.style.color = '#fbbf24';
    status.textContent = 'Paste your finalized Solana transaction signature first, then click Sign Solana Claim.';
    return;
  }
  // If user created a one-time Stealth Invoice, bind their local claimSecret preimage (no wallet signMessage needed — works from CEX/Ledger/burners!)
  if (activeStealthInvoice) {
    inp.value = 'stealthclaim:' + activeStealthInvoice.invoiceId + ':' + raw + ':' + activeStealthInvoice.secretHex;
    status.style.color = '#34d399';
    status.textContent = 'Stealth claim secret attached (zero Solscan treasury link, front-run proof)! Click "Get My Access Passes" now.';
    return;
  }
  const provider = (window.solana && window.solana.signMessage) ? window.solana : (window.solflare && window.solflare.signMessage ? window.solflare : null);
  if (!provider) {
    status.style.color = '#f87171';
    status.textContent = 'No Solana browser wallet (Phantom / Solflare / Backpack) detected. Sign "qveil-claim-v1:' + raw + '" with your sending wallet and paste solclaim:<tx>:<base64Sig>.';
    return;
  }
  try {
    if (provider.connect) await provider.connect();
    const msgBytes = new TextEncoder().encode('qveil-claim-v1:' + raw);
    const signed = await provider.signMessage(msgBytes, 'utf8');
    const sigArr = signed.signature ? signed.signature : signed;
    let bin = '';
    for (let i = 0; i < sigArr.length; i++) bin += String.fromCharCode(sigArr[i]);
    inp.value = 'solclaim:' + raw + ':' + btoa(bin);
    status.style.color = '#34d399';
    status.textContent = 'Wallet ownership signed (anti-front-run protected)! Click "Get My Access Passes" now.';
  } catch (err) {
    status.style.color = '#f87171';
    status.textContent = 'Wallet signing cancelled or failed: ' + err.message;
  }
}

async function mintInBrowser() {
  const status = document.getElementById('mint-status');
  const receipt = document.getElementById('receipt').value.trim();
  let count = parseInt(document.getElementById('count').value || '10', 10);
  if (receipt.startsWith('pow:') && count > 3) {
    count = 3;
    document.getElementById('count').value = '3';
  }
  if (!receipt) {
    status.style.color = '#fbbf24';
    status.textContent = 'Paste a payment receipt or click "Mint 3 Free Passes Now" above.';
    return;
  }
  try {
    status.style.color = '#94a3b8';
    status.textContent = '1/3 Fetching issuer public key...';
    const dir = await fetch('/v1/directory').then(r => r.json());
    const freeKey = dir.payload && dir.payload.tierRsaPubDer && dir.payload.tierRsaPubDer[dir.payload.epoch + ':free'];
    const useFreeTier = receipt.startsWith('pow:') && Boolean(freeKey);
    const pubDer = useFreeTier ? freeKey : dir.payload.issuerRsaPubDer;
    status.textContent = '2/3 Blinding ' + count + ' passes locally in your browser (RFC 9474)...';
    const pending = [];
    for (let i = 0; i < count; i++) pending.push(await QVeilRFC9474.blindVoucher(pubDer));
    status.textContent = '3/3 Requesting blind signatures...';
    const reqBody = { paymentReceipt: receipt, blindedMessages: pending.map(p => p.blindedMessageB64) };
    if (useFreeTier) reqBody.tier = 'free';
    const res = await fetch('/v1/vouchers/blind-sign', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody)
    });
    if (!res.ok) throw new Error(await res.text());
    const signed = await res.json();
    mintedVouchers = signed.blindSignatures.map((sig, i) => QVeilRFC9474.finalizeVoucher(signed.epoch, pending[i], sig));
    try { sessionStorage.setItem('qveil_minted_vouchers', JSON.stringify(mintedVouchers)); } catch (_) {}
    status.style.color = '#34d399';
    status.textContent = 'Ready! Minted & locally verified ' + mintedVouchers.length + ' unlinkable passes (epoch ' + signed.epoch + '). Download qveil-vouchers.json and load it into Q-Veil.';
    document.getElementById('download-row').style.display = 'flex';
  } catch (err) {
    status.style.color = '#f87171';
    status.textContent = friendlyError(err.message);
  }
}

function downloadVouchers() {
  const blob = new Blob([JSON.stringify(mintedVouchers, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'qveil-vouchers.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function copyVouchers(btn) {
  copyText(JSON.stringify(mintedVouchers, null, 2), btn);
}

async function loadTsotchkePricing() {
  const el = document.getElementById('tsotchke-live-quote');
  const link = document.getElementById('solana-pay-link');
  if (!el) return;
  try {
    const r = await fetch('/v1/pricing/tsotchke');
    if (!r.ok) return;
    const d = await r.json();
    const p30 = (d.packs || []).find(p => p.id === '30day');
    const p1y = (d.packs || []).find(p => p.id === '1year');
    if (p30 && p1y) {
      el.innerHTML = 'Live 25% coin discount (spot $' + Number(d.spotUsd || 0).toFixed(6) + '): <strong>' +
        Number(p30.tokens).toLocaleString() + ' $TSOTCHKE</strong> (Monthly · $3.75) · <strong>' +
        Number(p1y.tokens).toLocaleString() + ' $TSOTCHKE</strong> (Yearly · $36.75). Paste your finalized Solana tx below.';
      if (link) {
        link.href = 'solana:3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc?amount=' + p30.tokens +
          '&spl-token=4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump&label=Q-Veil%20VPN&message=30-Day%20Blind%20Vouchers';
      }
    }
  } catch (_) {}
}

applyOSSelection(detectOSKey());
loadLiveNetwork();
loadTsotchkePricing();
setInterval(loadLiveNetwork, 60000);
setInterval(loadTsotchkePricing, 120000);
</script>
</body>
</html>`
