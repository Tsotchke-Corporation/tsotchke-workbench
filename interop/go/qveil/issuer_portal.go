package qveil

import (
	"fmt"
	"net/http"
	"strings"
)

func (s *IssuerHTTPServer) handlePortal(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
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
	writeLegalPage(w, "Terms of Service — Q-Veil & Tsotchke Post-Quantum Services", `
<p><strong>Effective Date:</strong> December 2026 &middot; <strong>Operator:</strong> Tsotchke Corporation</p>
<h2>1. Service Scope</h2>
<p>Q-Veil provides post-quantum encrypted multi-hop VPN routing (<code>HQC-256 + SLH-DSA + ML-KEM-1024 + ML-DSA-87</code>) and zero-knowledge blind-voucher LLM inference (<code>api.tsotchke.ai/v1</code>).</p>
<h2>2. Acceptable Use</h2>
<p>You may not use Q-Veil relays for outbound SMTP spam (port 25 is blocked at the exit policy layer), DDoS attacks, unauthorized intrusion, or illegal exploitation. Abuse reports may be sent to <code>abuse@tsotchke.net</code>.</p>
<h2>3. Cryptographic Unlinkability</h2>
<p>RFC 9474 blind vouchers are bearer instruments. Because Tsotchke cannot link vouchers to payment accounts, lost voucher files cannot be recovered after minting.</p>
`)
}

func (s *IssuerHTTPServer) handleLegalPrivacy(w http.ResponseWriter, _ *http.Request) {
	writeLegalPage(w, "No-Logs Privacy Policy — Q-Veil & Tsotchke", `
<p><strong>Zero Activity Logs. Verified Cryptographically, Not Just by Promise.</strong></p>
<h2>1. RAM-Only Relays</h2>
<p>Q-Veil Guard and Exit nodes run with swap disabled and ephemeral RAM-only state. No source IP addresses, destination domains, DNS queries, or traffic payloads are ever written to persistent storage.</p>
<h2>2. RFC 9474 Cryptographic Unlinkability</h2>
<p>When you pay via Stripe or Solana <code>$TSOTCHKE</code>, your browser blinds your voucher tokens locally using <code>RSABSSA-SHA384-PSS-Randomized</code> before submitting them to <code>qveil-issuer</code>. The issuer never sees your unblinded voucher or nullifier.</p>
<h2>3. Nullifier-Only Anti-Double-Spend WAL</h2>
<p>To prevent voucher replay across restarts, the issuer stores only opaque 32-byte <code>SHA3-256</code> nullifier digests of spent vouchers and receipts — zero user identity, zero IP addresses, zero prompts.</p>
`)
}

func (s *IssuerHTTPServer) handleLegalRefunds(w http.ResponseWriter, _ *http.Request) {
	writeLegalPage(w, "30-Day Refund Policy — Q-Veil", `
<h2>Stripe Fiat Purchases</h2>
<p>All Stripe card and Apple Pay purchases include a <strong>30-day no-questions-asked refund policy</strong>. Email <code>billing@tsotchke.net</code> with your Stripe checkout session ID or receipt email and we will issue a full refund within 2 business days.</p>
<h2>Solana $TSOTCHKE Purchases</h2>
<p>On-chain SPL transfers to the Squads Treasury are final on Solana Mainnet-Beta. If you experience any minting issue before redeeming your transaction signature, contact <code>billing@tsotchke.net</code> with your transaction hash.</p>
`)
}

func writeLegalPage(w http.ResponseWriter, title, bodyHTML string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title><style>body{font-family:ui-sans-serif,system-ui,sans-serif;background:#0a0d14;color:#e6edf7;max-width:780px;margin:2rem auto;padding:0 1.2rem;line-height:1.65}a{color:#38bdf8}code{background:#121826;padding:.15rem .4rem;border-radius:6px;color:#7dd3fc}h1,h2{color:#f8fafc}</style></head><body><p><a href="/">&larr; Back to Q-Veil Issuer</a></p><h1>%s</h1>%s</body></html>`, title, title, bodyHTML)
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
<title>Q-Veil Commercial Blind-Voucher Issuer</title>
<style>
  :root { --bg:#0a0d14; --card:#111624; --border:#1f2a44; --fg:#e6edf7; --muted:#94a3b8; --accent:#22d3ee; --ok:#34d399; }
  * { box-sizing:border-box; }
  body { font-family:ui-sans-serif,system-ui,sans-serif; background:var(--bg); color:var(--fg); max-width:900px; margin:2rem auto; padding:0 1.2rem; line-height:1.6; }
  code, pre { background:#0c111d; padding:.2rem .45rem; border-radius:6px; color:#7dd3fc; font-size:.88rem; }
  pre { padding:1rem; overflow:auto; border:1px solid var(--border); }
  .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:1.35rem; margin:1.1rem 0; }
  .badge { display:inline-block; background:#16302b; color:var(--ok); padding:.2rem .65rem; border-radius:999px; font-size:.8rem; font-weight:600; margin-right:.35rem; }
  .row { display:flex; gap:.75rem; flex-wrap:wrap; align-items:center; margin-top:.75rem; }
  input, select { background:#0c111d; border:1px solid var(--border); color:var(--fg); padding:.6rem .8rem; border-radius:8px; font-size:.92rem; flex:1; min-width:200px; }
  button, a.btn { cursor:pointer; border:0; border-radius:8px; padding:.65rem 1.1rem; font-weight:600; font-size:.9rem; text-decoration:none; display:inline-block; }
  .primary { background:var(--accent); color:#042f2e; }
  .ghost { background:#1f2937; color:var(--fg); }
  footer { margin-top:2rem; font-size:.82rem; color:var(--muted); display:flex; gap:1rem; flex-wrap:wrap; }
  footer a { color:#38bdf8; }
</style>
</head>
<body>
  <h1>Q-Veil Commercial Blind-Voucher Issuer</h1>
  <p>
    <span class="badge">Zero-Lattice-SPOF PQC</span>
    <span class="badge">RFC 9474 Unlinkable Vouchers</span>
    <span class="badge">Epoch __EPOCH__</span>
  </p>

  <div class="card">
    <h2>1. Pay with Card / Apple Pay (Stripe) or Solana <code>$TSOTCHKE</code></h2>
    <p><strong>Option A — Fiat Card / Apple Pay (Instant Auto-Mint):</strong></p>
    <div class="row" style="margin-bottom:1rem;">
      <button class="primary" onclick="startStripeCheckout('vpn_monthly')">Q-Veil VPN — $9/mo (10 Vouchers)</button>
      <button class="ghost" onclick="startStripeCheckout('vpn_yearly')">Q-Veil VPN — $90/yr (32 Vouchers)</button>
      <button class="ghost" onclick="startStripeCheckout('zk_pack_10')">ZK LLM Pack — $10 (10 Vouchers)</button>
      <button class="ghost" onclick="startStripeCheckout('zk_pack_50')">ZK LLM Pro — $50 (32 Vouchers)</button>
    </div>
    <div id="stripe-status" style="font-size:.88rem;color:var(--muted);margin-bottom:1rem;"></div>
    <p><strong>Option B — Solana Mainnet <code>$TSOTCHKE</code>:</strong> Send <strong>10 $TSOTCHKE</strong> (6 decimals, Mint <code>4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump</code>) to Squads Treasury <code>3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc</code>.</p>
    <div class="row">
      <a class="btn primary" id="solana-pay-btn" href="solana:3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc?amount=10&spl-token=4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump&label=Q-Veil%20VPN&message=10%20Blind%20Vouchers">Pay via Mobile Solana Pay ↗</a>
      <a class="btn ghost" href="https://pq.tsotchke.net/console" target="_blank" rel="noopener">Open Multi-Wallet Console ↗</a>
    </div>
  </div>

  <div class="card">
    <h2>2. Mint Unlinkable Blind Vouchers In-Browser (Zero CLI)</h2>
    <p style="color:var(--muted);font-size:.9rem;">Your browser blinds every voucher locally with <code>RSABSSA-SHA384-PSS-Randomized</code> before sending it here. Tsotchke never sees your unblinded vouchers or nullifiers.</p>
    <div class="row">
      <input id="receipt" placeholder="Paste Solana tx signature or Stripe receipt (stripe:cs_...)" />
      <select id="count" style="max-width:160px;">
        <option value="1">1 Voucher</option>
        <option value="5">5 Vouchers</option>
        <option value="10" selected>10 Vouchers</option>
      </select>
      <button class="primary" onclick="mintInBrowser()">Blind &amp; Mint Vouchers</button>
    </div>
    <div id="mint-status" style="margin-top:.75rem;font-size:.9rem;color:var(--muted);"></div>
    <div class="row" id="download-row" style="display:none;">
      <button class="primary" onclick="downloadVouchers()">Download qveil-vouchers.json</button>
    </div>
  </div>

  <div class="card">
    <h2>One Blind Voucher Unlocks Both Products</h2>
    <ul>
      <li><strong>Q-Veil VPN:</strong> Unblockable TLS 1.3 Stealth + 2/3-Hop RAM-only relays (<code>HQC-256 + SLH-DSA + ML-KEM-1024 + ML-DSA-87</code>)</li>
      <li><strong>Zero-Knowledge LLM Inference (<code>api.tsotchke.ai/v1</code>):</strong> Prompt-unlinkable inference with 256-byte uniform SSE padding</li>
    </ul>
    <p style="color:var(--muted);font-size:.85rem;">Authority ID: <code>__AUTHORITY_ID__</code> &middot; Endpoints: <code>/healthz</code> &middot; <code>/v1/health/relays</code> &middot; <code>/v1/directory</code> &middot; <code>/v1/vouchers/blind-sign</code> &middot; <code>/v1/vouchers/verify</code></p>
  </div>

  <footer>
    <a href="/status">System Status &amp; Proofs</a>
    <a href="/terms">Terms of Service</a>
    <a href="/privacy">No-Logs Privacy Policy</a>
    <a href="/refunds">30-Day Refund Policy</a>
    <a href="/v1/health/relays">Relay Fleet Health JSON</a>
  </footer>

<script>` + BrowserRFC9474JS + `
let mintedVouchers = [];
async function startStripeCheckout(planId) {
  const st = document.getElementById('stripe-status');
  st.style.color = '#94a3b8';
  st.textContent = 'Creating Stripe Checkout session...';
  try {
    const res = await fetch('/v1/billing/stripe-checkout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ planId })
    });
    if (!res.ok) throw new Error(await res.text());
    const data = await res.json();
    window.location.href = data.url;
  } catch (err) {
    st.style.color = '#f87171';
    st.textContent = 'Stripe Checkout unavailable: ' + err.message;
  }
}
async function mintInBrowser() {
  const status = document.getElementById('mint-status');
  const receipt = document.getElementById('receipt').value.trim();
  const count = parseInt(document.getElementById('count').value || '10', 10);
  if (!receipt) { status.textContent = 'Enter a finalized Solana tx signature or Stripe receipt first.'; return; }
  try {
    status.textContent = '1/3 Fetching signed directory & issuer RSA public key...';
    const dir = await fetch('/v1/directory').then(r => r.json());
    const pubDer = dir.payload.issuerRsaPubDer;
    status.textContent = '2/3 Blinding ' + count + ' vouchers locally in your browser (RFC 9474)...';
    const pending = [];
    for (let i = 0; i < count; i++) pending.push(await QVeilRFC9474.blindVoucher(pubDer));
    status.textContent = '3/3 Requesting blind signatures from issuer...';
    const res = await fetch('/v1/vouchers/blind-sign', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ paymentReceipt: receipt, blindedMessages: pending.map(p => p.blindedMessageB64) })
    });
    if (!res.ok) throw new Error(await res.text());
    const signed = await res.json();
    mintedVouchers = signed.blindSignatures.map((sig, i) => QVeilRFC9474.finalizeVoucher(signed.epoch, pending[i], sig));
    status.style.color = '#34d399';
    status.textContent = 'SUCCESS: Minted & locally verified ' + mintedVouchers.length + ' unlinkable RFC 9474 vouchers (epoch ' + signed.epoch + '). Download and keep them safe!';
    document.getElementById('download-row').style.display = 'flex';
  } catch (err) {
    status.style.color = '#f87171';
    status.textContent = 'Mint failed: ' + err.message;
  }
}
function downloadVouchers() {
  const blob = new Blob([JSON.stringify(mintedVouchers, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'qveil-vouchers.json';
  a.click();
}
</script>
</body>
</html>`
