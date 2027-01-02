'use strict';

/**
 * Q-Veil AI/LLM Discovery, Zero-Hype Comparison Pages & Self-Service Partner Program
 *
 * - /llms.txt, /llms-full.txt, /sitemap.xml, /robots.txt, /feed.xml
 * - /compare/:slug (mullvad, proton, signal, wetransfer, tor, twitch) with JSON-LD
 * - Zero-PII Self-Service 30% Recurring Partner Program (SHA-256 hashed QVP tokens, WAL)
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const DEFAULT_WORKBENCH_ORIGIN = 'https://workbench.tsotchke.net';
const DEFAULT_VPN_ORIGIN = 'https://vpn.tsotchke.net';
const HANDLE_RE = /^[A-Za-z0-9_-]{3,24}$/;
const VALID_PAYOUT_METHODS = new Set(['usdc_solana', 'stripe_connect', 'tsotchke_spl', 'pro_credits']);
const PARTNER_REV_SHARE_PERCENT = 30;
const PARTNER_VIEWER_DISCOUNT_PERCENT = 20;
const DEFAULT_PARTNER_RATE_MAX = 5;
const DEFAULT_PARTNER_RATE_WINDOW_MS = 60 * 60 * 1000;
const MAX_TRACKED_IPS = 4096;

const normalizeOrigin = (origin, fallback = DEFAULT_WORKBENCH_ORIGIN) =>
  (typeof origin === 'string' && origin.trim() ? origin.trim() : fallback).replace(/\/+$/, '');

const escHtml = (s) => String(s == null ? '' : s)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

const safeJsonLd = (obj) => JSON.stringify(obj).replace(/<\//g, '<\\/').replace(/<!--/g, '<\\!--');
const sha256Hex = (input) => crypto.createHash('sha256').update(String(input), 'utf8').digest('hex');

function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length || !a.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

function isPrivateOrDisallowedHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h || !h.includes('.')) return true;
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal') || h.endsWith('.localhost')) return true;
  if (h === '::1' || h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd')) return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) {
    const [a, b] = h.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 100 && b >= 64 && b <= 127)) return true;
  }
  return false;
}

function validateChannelUrl(rawUrl) {
  if (rawUrl == null || String(rawUrl).trim() === '') return { ok: true, value: '' };
  const s = String(rawUrl).trim();
  if (s.length > 256 || /[\u0000-\u001f<>'"`\\]/.test(s)) return { ok: false, error: 'channelUrl contains invalid characters or exceeds 256 chars' };
  let parsed;
  try { parsed = new URL(s); } catch { return { ok: false, error: 'channelUrl must be a valid https:// URL' }; }
  if (parsed.protocol !== 'https:') return { ok: false, error: 'channelUrl must use https:// scheme' };
  if (parsed.username || parsed.password) return { ok: false, error: 'channelUrl must not contain embedded credentials' };
  if (isPrivateOrDisallowedHost(parsed.hostname)) return { ok: false, error: 'channelUrl must reference a public domain' };
  return { ok: true, value: parsed.toString() };
}

const COMPARISONS = Object.freeze({
  mullvad: {
    slug: 'mullvad',
    competitor: 'Mullvad',
    title: 'Q-Veil VPN vs Mullvad',
    description: 'Technical comparison of Q-Veil VPN (X25519 + HQC-256 + ML-KEM-1024, RFC 9474 blind passes, .qveil 3-hop onion mode, Whisper, Drop, Cast) and Mullvad VPN.',
    summary: 'Mullvad pioneered numbered accounts and WireGuard privacy. Q-Veil removes persistent account numbers using RFC 9474 blind-signed passes, adds triple-hybrid key exchange (X25519 + HQC-256 + ML-KEM-1024) with no single-family lattice dependency, and bundles Whisper, Drop, Cast, IRC, and BYO Docker nodes.',
    rows: [
      ['Key Exchange', 'X25519 + HQC-256 + ML-KEM-1024 (triple-hybrid, zero-lattice SPOF)', 'WireGuard X25519 with optional ML-KEM / Classic McEliece DAITA tunnel'],
      ['Signatures', 'Ed25519 + SLH-DSA + ML-DSA-87', 'Classical Ed25519 / WireGuard static keys'],
      ['Account Model', 'Zero accounts; RFC 9474 blind-signed passes unlink Stripe from traffic', '16-digit numbered account token; cash, crypto, or card'],
      ['Formal Proofs', 'Z3 16/16 unsat (Theorems 1A-12C) + INRIA ProVerif 2.05 in public repo', 'Independent security audits; no published Z3/ProVerif protocol proofs'],
      ['Infrastructure', '7 bare-metal cities across 6 countries + 1-command BYO Docker qveil-node', 'Global RAM-only server fleet; no self-hosted BYO relay pairing'],
      ['Bundled Suite', 'VPN, .qveil 3-hop PQ-Tor, Whisper, 50 GB Drop, Cast (95% split), IRC', 'VPN and Mullvad Browser'],
      ['Pricing & Refund', '$7/mo Pro, $19/mo Sovereign; 30-day Stripe refund policy', 'EUR 5/mo flat rate; 30-day refund window'],
    ],
  },
  proton: {
    slug: 'proton',
    competitor: 'Proton VPN',
    title: 'Q-Veil VPN vs Proton VPN',
    description: 'Technical comparison of Q-Veil VPN (zero-account RFC 9474 blind passes, triple-hybrid PQC, Z3 16/16 unsat) and Proton VPN.',
    summary: 'Proton VPN ties tunnels to a Proton email account and classical WireGuard/OpenVPN handshakes. Q-Veil uses zero-account RFC 9474 blind passes, triple-hybrid post-quantum key exchange, Z3 16/16 unsat formal proofs, and self-hostable Docker nodes.',
    rows: [
      ['Key Exchange', 'X25519 + HQC-256 + ML-KEM-1024 + SPQR epoch ratchet', 'WireGuard (X25519) or OpenVPN (classical ECDHE)'],
      ['Account Model', 'Zero account, zero email, zero phone number (RFC 9474 blind passes)', 'Proton account with email/username required'],
      ['Signature Stack', 'Ed25519 + SLH-DSA + ML-DSA-87', 'Classical X.509 / Ed25519'],
      ['Onion & Hidden DNS', 'Built-in 3-hop PQ onion toggle + .qveil virtual DNS (10.88.64.0/18)', 'Tor-over-VPN exit servers (classical Tor network)'],
      ['Self-Hosted Node', '1-command Docker BYO qveil-node with qveil-node:// invite URI', 'Not supported'],
      ['Formal Verification', 'Z3 16/16 unsat + INRIA ProVerif 2.05 in public repo', 'External audits; no public Z3/ProVerif wire-protocol proofs'],
      ['Pricing & Refund', '$7/mo Pro, $19/mo Sovereign; 30-day Stripe refund policy', 'Free limited tier; paid monthly ~$9.99/mo (lower multi-year)'],
    ],
  },
  signal: {
    slug: 'signal',
    competitor: 'Signal',
    title: 'Q-Veil Whisper vs Signal',
    description: 'Technical comparison of Q-Veil Whisper (zero phone number, uniform 4096-byte RAM-only dead-drop cells, X25519 + HQC-256 + ML-KEM-1024) and Signal.',
    summary: 'Signal brought PQXDH (X25519 + ML-KEM) to mainstream messaging while requiring a phone number at registration. Q-Veil Whisper removes phone numbers entirely, adds code-based HQC-256 alongside ML-KEM-1024, pads cells to uniform 4096-byte RAM-only dead drops, and runs over a built-in VPN shield or BYO Docker node.',
    rows: [
      ['Identity Model', 'Zero phone number, zero email; local cryptographic keypair', 'Phone number required at registration (optional username discovery)'],
      ['PQ Handshake', 'X25519 + HQC-256 + ML-KEM-1024 (lattice + code-based) + SPQR ratchet', 'PQXDH (X25519 + ML-KEM-1024) + Double Ratchet'],
      ['Packet Shape', 'Uniform 4096-byte RAM-only burn-on-fetch dead-drop cells', 'Sealed Sender hides sender header; variable message sizes'],
      ['Network Transport', 'Integrated Q-Veil VPN / 3-hop PQ-Tor shield', 'Direct TLS to Signal servers (or external proxy/VPN)'],
      ['Self-Hosting', 'Self-hostable via deploy/docker/docker-compose.qveil-node.yml', 'Centralized Signal servers; federation not supported'],
      ['Files & IRC', 'Integrated 50 GB Q-Veil Drop + loopback qveil-ircd (+QV1 E2EE)', 'In-chat attachment limits (~100 MB)'],
      ['Formal Proofs', 'Z3 16/16 unsat + INRIA ProVerif 2.05 on QIP-01 transport', 'Academic analyses of Signal Protocol and PQXDH'],
    ],
  },
  wetransfer: {
    slug: 'wetransfer',
    competitor: 'WeTransfer',
    title: 'Q-Veil Drop vs WeTransfer',
    description: 'Technical comparison of Q-Veil Drop (end-to-end post-quantum browser streaming up to 50 GB, OPFS worker, 6-digit Pairing PIN) and WeTransfer.',
    summary: 'WeTransfer stores plaintext files on vendor servers where the provider holds decryption keys. Q-Veil Drop encrypts files end-to-end in the browser with WebAssembly post-quantum cryptography, streams up to 50 GB using an OPFS worker, and lets invited recipients connect via `&jt=` tokens without creating accounts.',
    rows: [
      ['Encryption Model', 'Client-side E2E (X25519 + HQC-256 + ML-KEM-1024); opaque ciphertext relay', 'Server-side TLS + storage encryption; provider holds decryption keys'],
      ['Verification', '6-digit out-of-band Pairing PIN + room-scoped &jt= Join Token', 'Email link or optional server-checked password'],
      ['Large Files', 'Up to 50 GB live streaming / 2 GB async drop via OPFS Web Worker', '2 GB free tier; larger limits on paid storage tiers'],
      ['Retention Policy', 'Ephemeral 10m live room RAM / burn-on-download async ciphertext', 'Stored on vendor servers for 3-30+ days'],
      ['Tracking & Account', 'Zero recipient account; zero tracking pixels or ad telemetry', 'Email required; web analytics and marketing telemetry'],
      ['Abuse Wall', 'RFC 9474 Pass / signed invite for senders; invited recipients pass free', 'Account gating and server-side file scanning'],
      ['Pricing', 'Included in $7/mo Pro and $19/mo Sovereign (30-day Stripe refund)', 'Free ad-supported tier or $12-$25/mo paid plans'],
    ],
  },
  tor: {
    slug: 'tor',
    competitor: 'Tor',
    title: 'Q-Veil Onion (.qveil) vs Tor',
    description: 'Technical comparison of Q-Veil Onion (.qveil 3-hop PQ-Tor, triple-hybrid PQC, 7 bare-metal cities across 6 countries) and Tor.',
    summary: 'Tor pioneered volunteer onion routing for anonymity. Q-Veil Onion adds triple-hybrid post-quantum cryptography (X25519 + HQC-256 + ML-KEM-1024), Ed25519 + SLH-DSA + ML-DSA-87 node authentication, Z3 16/16 unsat routing invariants, and low-latency bare-metal relays across 7 cities in 6 countries.',
    rows: [
      ['Circuit KEM', 'X25519 + HQC-256 + ML-KEM-1024 per-hop + SPQR ratchet', 'ntor / ntor-v3 (X25519 classical ECDH)'],
      ['Node Signing', 'Ed25519 + SLH-DSA + ML-DSA-87', 'Ed25519 + RSA identity keys'],
      ['Hidden Naming', '.qveil virtual DNS (10.88.64.0/18) + native .qveil IRCd', '.onion v3 (56-char base32 Ed25519 addresses)'],
      ['Infrastructure', '7 audited bare-metal cities across 6 countries + BYO Docker nodes', '~7,000 community-operated volunteer relays'],
      ['Formal Proofs', 'Z3 16/16 unsat (anti-correlation, zero-lattice SPOF) + ProVerif 2.05', 'Extensive peer-reviewed research papers'],
      ['Media & Drop', 'WebTransport UFT v2, 1:N Cast, and 50 GB Drop over PQ circuits', 'TCP-only circuits; high jitter for live HD media'],
      ['Funding Model', 'RFC 9474 blind passes ($7/mo Pro, $19/mo Sovereign)', 'Free public network funded by grants and donations'],
    ],
  },
  twitch: {
    slug: 'twitch',
    competitor: 'Twitch / YouTube Live',
    title: 'Q-Veil Cast vs Twitch / YouTube Live',
    description: 'Technical comparison of Q-Veil Cast (95% creator / 5% platform blind-credit PPV & tips, Ed25519 + ML-DSA-87 provenance, on-device Poincaré-ball lens) and Twitch / YouTube Live.',
    summary: 'Mainstream streaming platforms take 30% to 50% of creator revenue and run opaque server-side engagement algorithms. Q-Veil Cast pays creators an exact 95% / 5% split via anonymous blind credits, signs channels with Ed25519 + SLH-DSA + ML-DSA-87, and ranks feeds on-device using a Poincaré-ball curved-geometry lens.',
    rows: [
      ['Creator Split', '95% creator / 5% platform exact integer split (9500/500 bps)', '50% standard on Twitch (70% select tiers); 70% on YouTube Live'],
      ['Viewer Privacy', 'RFC 9474 blind-credit PPV tickets & anonymous tips', 'Account-linked cards, ad tracking, and cross-site profiling'],
      ['Feed Ranking', 'On-device Poincaré-ball curved-geometry lens; zero server tracking', 'Server-side opaque engagement algorithms'],
      ['Provenance', 'Cryptographic Ed25519 + SLH-DSA + ML-DSA-87 channel signatures', 'Platform account badge only'],
      ['Transport & Packs', 'E2E PQ broadcast + Reed-Solomon FEC + in-stream Q-Veil Drop packs', 'Unencrypted server-transcoded HLS/DASH; external links for files'],
      ['Partner Rev-Share', '30% recurring partner rev-share + 20% viewer discount (Zero-PII)', 'Affiliate/partner program tied to platform ad splits and KYC'],
      ['Portability', 'Self-hostable BYO qveil-node Docker option + portable signing keys', 'Platform-owned distribution and channel identity'],
    ],
  },
});

const COMPARISON_SLUGS = Object.freeze(Object.keys(COMPARISONS));

function renderLlmsTxt(origin) {
  const base = normalizeOrigin(origin);
  return [
    '# Q-Veil & Tsotchke Workbench',
    '',
    '> Post-quantum privacy suite and offline-verifiable compute workbench by Tsotchke Corporation. Zero accounts, RFC 9474 blind-signed passes, triple-hybrid key exchange (`X25519 + HQC-256 + ML-KEM-1024`), triple-family signatures (`Ed25519 + SLH-DSA + ML-DSA-87`), and Z3 16/16 unsat + INRIA ProVerif 2.05 formal proofs.',
    '',
    '## Core Ecosystem',
    '- [Q-Veil VPN](https://vpn.tsotchke.net): Bare-metal PQ VPN across 7 cities in 6 countries (Montreal, Zurich, Tokyo, Amsterdam, Stockholm, New York, San Jose). $7/mo Pro, $19/mo Sovereign, 30-day Stripe refund policy.',
    `- [Clearnet PQ-Tor (.qveil)](${base}/compare/tor): 3-hop post-quantum onion routing toggle and \`.qveil\` virtual DNS (\`10.88.64.0/18\`).`,
    `- [Q-Veil Whisper](${base}/whisper): Zero-phone-number E2E messenger with uniform 4096-byte RAM-only burn-on-fetch dead-drop cells and native SPQR ratchet.`,
    `- [Q-Veil Drop](${base}/drop): End-to-end encrypted browser transfer up to 50 GB live (OPFS worker), 6-digit Pairing PIN, and room-scoped \`&jt=\` invited-recipient links.`,
    `- [Q-Veil Cast](${base}/cast): Creator-sovereign live streams with Ed25519 + ML-DSA-87 signed provenance, 95% creator / 5% platform blind-credit PPV and tips, and on-device Poincaré-ball curved-geometry feed lens.`,
    '- Q-Veil IRC & `qveil-tui`: Loopback-only `qveil-ircd` on `127.0.0.1:6667` with `/qveil encrypt #channel <pin>` AES-256-GCM + HKDF-SHA3-256 `+QV1` framing.',
    '- BYO Self-Hosted `qveil-node`: 1-command Docker Compose node (`deploy/docker/docker-compose.qveil-node.yml`) emitting a `qveil-node://...` invite URI.',
    `- [Tsotchke Workbench & Private ZK-AI](${base}/): Offline-verifiable Q0-Q2 quantum circuits, H0 PyTorch handoff drill, Eshkol WASM PUC verifier, and x402/MCP blind-credit agent payments.`,
    '',
    '## Comparisons',
    ...COMPARISON_SLUGS.map((s) => `- [${COMPARISONS[s].title}](${base}/compare/${s}): ${COMPARISONS[s].description}`),
    '',
    '## Partner Program & Support',
    `- [Zero-PII Partner Portal](${base}/partners): Self-service 30% recurring rev-share + 20% viewer discount, SHA-256 hashed QVP tokens, zero cookies.`,
    `- [Autonomous AI Support Concierge](${base}/support): Instant activation, billing, install, Drop, Whisper, IRC, PQ-Tor, Cast help, live diagnostics, and redacted ticket queue.`,
    `- [Extended Technical Reference](${base}/llms-full.txt) | [Atom Feed](${base}/feed.xml)`,
    '',
  ].join('\n');
}

function renderLlmsFullTxt(origin) {
  const base = normalizeOrigin(origin);
  return [
    renderLlmsTxt(base).trimEnd(),
    '',
    '## Cryptographic & Formal Verification Specifications',
    '- Key Exchange (QIP-01): Ephemeral `X25519 + HQC-256 + ML-KEM-1024` triple-hybrid combiner (FIPS-203 ML-KEM-1024 + NIST IR 8545 HQC-256) with SPQR forward-ratchet epochs and zero single-family lattice SPOF.',
    '- Signatures & Provenance: `Ed25519 + SLH-DSA + ML-DSA-87` (FIPS-204 ML-DSA-87, FIPS-205 SLH-DSA) plus exact-byte DSSE + in-toto v1 envelopes.',
    '- Anonymous Entitlements: RFC 9474 RSA blind-signed passes decouple Stripe checkout (`cs_live_...`) from VPN, Workbench, Drop, Cast, and Private ZK-AI usage.',
    '- Formal Proofs: `formal/qip01_qveil_z3_proof.smt2` (`Z3 16/16 unsat`, Theorems 1A-12C) and `formal/qip01_qveil.pv` (INRIA ProVerif 2.05).',
    '- Scope Disclosure: QIP-01 over IP/TCP/WebRTC provides computational post-quantum security (not optical QKD and not FIPS 140-3 CMVP certified).',
    '',
    '## Infrastructure, CLI & Distribution',
    '- Bare-Metal Relays: 7 cities across 6 countries — Montreal (CA), Zurich (CH), Tokyo (JP), Amsterdam (NL), Stockholm (SE), New York (US), San Jose (US).',
    '- Self-Hosted BYO Node: `QVEIL_PUBLIC_HOST=my-vps.example.com docker compose -f deploy/docker/docker-compose.qveil-node.yml up -d`.',
    '- Packages: macOS Homebrew (`brew install --cask tsotchke-corporation/tap/qveil-vpn qveil-whisper`), Windows Winget (`winget install Tsotchke.QVeilVPN`), Linux `.deb`, Android `.apk` / F-Droid / Obtainium.',
    '- Loopback PQ-IRC: `go run ./cmd/qveil-ircd -listen 127.0.0.1:6667 -upstream irc.libera.chat:6697 -socks 127.0.0.1:1080` and `node apps/qveil-tui/main.ts --irc 127.0.0.1:6667`.',
    '',
    '## Pricing, Refunds & Partner Economics',
    '- Plans: `$7/mo Pro`, `$19/mo Sovereign`; 30-day Stripe refund policy via `cs_live_...`; self-service portal `https://vpn.tsotchke.net/billing`.',
    '- Q-Veil Cast Split: 95% creator / 5% platform exact integer basis-point ledger (`9500 / 500 bps`) for blind-credit PPV and tips.',
    `- Partner Program: 30% recurring partner rev-share + 20% viewer discount (\`?ref=<handle>\`) at ${base}/partners (USDC Solana, Stripe Connect, SPL, or Pro Credits).`,
    '- Repository: https://github.com/Tsotchke-Corporation/tsotchke-workbench | Contact: team@tsotchke.org',
    '',
  ].join('\n');
}

function renderSitemapXml(origin) {
  const base = normalizeOrigin(origin);
  const paths = [
    ['/', 'weekly', '1.0'], ['/drop', 'weekly', '0.9'], ['/whisper', 'weekly', '0.9'],
    ['/cast', 'weekly', '0.9'], ['/partners', 'weekly', '0.8'], ['/support', 'weekly', '0.8'],
    ['/llms.txt', 'weekly', '0.7'], ['/llms-full.txt', 'weekly', '0.7'], ['/feed.xml', 'weekly', '0.6'],
    ...COMPARISON_SLUGS.map((s) => [`/compare/${s}`, 'monthly', '0.8']),
  ];
  const urls = paths.map(([loc, cf, pr]) =>
    `  <url><loc>${escHtml(base + loc)}</loc><changefreq>${cf}</changefreq><priority>${pr}</priority></url>`
  ).join('\n');
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`;
}

function renderRobotsTxt(origin) {
  const base = normalizeOrigin(origin);
  return [
    'User-agent: *', 'Allow: /', 'Disallow: /api/', '',
    'User-agent: GPTBot', 'Allow: /', 'Disallow: /api/', '',
    'User-agent: ClaudeBot', 'Allow: /', 'Disallow: /api/', '',
    'User-agent: PerplexityBot', 'Allow: /', 'Disallow: /api/', '',
    `Sitemap: ${base}/sitemap.xml`, `# AI index: ${base}/llms.txt`, '',
  ].join('\n');
}

function renderAtomFeedXml(origin) {
  const base = normalizeOrigin(origin);
  const updated = '2027-01-02T00:00:00Z';
  const entries = [
    [`${base}/support#wave134`, 'Q-Veil Autonomous Support Concierge & Zero-PII 30% Partner Portal', `${base}/partners`, updated, 'Offline-first support diagnostics with pre-log secret redaction, /llms.txt, /compare/* technical tables, and 30% recurring partner referrals.'],
    [`${base}/cast#phase1`, 'Q-Veil Cast: 95% Creator Split Signed Streams & On-Device Poincaré-Ball Lens', `${base}/cast`, '2027-01-01T00:00:00Z', 'Ed25519 + ML-DSA-87 verified broadcasts with 95% creator / 5% platform blind-credit PPV and tips plus zero-tracking local hyperbolic ranking.'],
    [`${base}/drop#opfs`, 'Q-Veil Drop: 50 GB E2E Post-Quantum Browser Streaming & OPFS Worker', `${base}/drop`, '2026-12-30T00:00:00Z', 'Browser-native X25519 + HQC-256 + ML-KEM-1024 transfers with 6-digit Pairing PINs, OPFS worker, and room-scoped &jt= recipient invites.'],
    [`${base}/compare/tor#formal`, 'QIP-01 Formal Verification: Z3 16/16 Unsat & ProVerif 2.05 Proofs', `${base}/compare/tor`, '2026-12-28T00:00:00Z', 'Machine-checked Z3 SMT-LIB2 proofs (16/16 unsat) and INRIA ProVerif 2.05 models covering 3-hop PQ onion routing and zero-lattice SPOF invariants.'],
  ];
  const xml = entries.map(([id, title, link, ts, summary]) =>
    `  <entry><id>${escHtml(id)}</id><title>${escHtml(title)}</title><link href="${escHtml(link)}" /><updated>${escHtml(ts)}</updated><summary>${escHtml(summary)}</summary></entry>`
  ).join('\n');
  return `<?xml version="1.0" encoding="UTF-8"?>\n<feed xmlns="http://www.w3.org/2005/Atom">\n  <id>${escHtml(base + '/feed.xml')}</id>\n  <title>Q-Veil &amp; Tsotchke Workbench Releases</title>\n  <updated>${updated}</updated>\n  <link href="${escHtml(base + '/feed.xml')}" rel="self" />\n  <link href="${escHtml(base + '/')}" />\n  <author><name>Tsotchke Corporation</name></author>\n${xml}\n</feed>\n`;
}

function renderComparisonPage(slug, origin) {
  const key = String(slug || '').trim().toLowerCase();
  if (!Object.hasOwn(COMPARISONS, key)) return null;
  const spec = COMPARISONS[key];
  const canonicalUrl = `${normalizeOrigin(origin)}/compare/${spec.slug}`;
  const jsonLd = {
    '@context': 'https://schema.org',
    '@type': 'SoftwareApplication',
    name: 'Q-Veil Privacy Suite',
    applicationCategory: 'SecurityApplication',
    operatingSystem: 'macOS, Windows, Linux, Android, Web',
    url: canonicalUrl,
    description: spec.description,
    offers: [
      { '@type': 'Offer', name: 'Q-Veil Pro', price: '7.00', priceCurrency: 'USD' },
      { '@type': 'Offer', name: 'Q-Veil Sovereign', price: '19.00', priceCurrency: 'USD' },
    ],
    publisher: { '@type': 'Organization', name: 'Tsotchke Corporation', url: 'https://tsotchke.org' },
  };
  const tableRows = spec.rows.map(([dim, qv, other]) =>
    `<tr><th scope="row">${escHtml(dim)}</th><td class="qv">${escHtml(qv)}</td><td>${escHtml(other)}</td></tr>`
  ).join('\n');
  const otherLinks = COMPARISON_SLUGS.map((s) =>
    `<a class="pill${s === key ? ' active' : ''}" href="/compare/${s}">${escHtml(COMPARISONS[s].title)}</a>`
  ).join(' ');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${escHtml(spec.title)} — Technical Comparison | Q-Veil</title>
  <meta name="description" content="${escHtml(spec.description)}" />
  <link rel="canonical" href="${escHtml(canonicalUrl)}" />
  <script type="application/ld+json">${safeJsonLd(jsonLd)}</script>
  <style>
    :root{--bg:#080c14;--card:#101726;--card2:#0c1322;--border:#1f2a44;--fg:#f1f5f9;--muted:#94a3b8;--accent:#22d3ee}
    *{box-sizing:border-box}body{margin:0;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg);line-height:1.6;padding:24px 16px 56px}
    .wrap{max-width:1020px;margin:0 auto}.top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:20px}
    .brand{font-size:20px;font-weight:800;color:var(--fg);text-decoration:none}.brand span{color:var(--accent)}
    .nav,.cross,.cta-row{display:flex;gap:8px;flex-wrap:wrap}
    .nav a,.pill{font-size:12px;padding:6px 11px;border-radius:999px;background:#152035;border:1px solid var(--border);color:var(--muted);font-weight:600;text-decoration:none}
    .nav a:hover,.pill:hover,.pill.active{border-color:var(--accent);color:var(--fg)}
    .card{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:22px;margin-bottom:18px}
    h1{margin:0 0 10px;font-size:28px}h2{margin:0 0 12px;font-size:18px}p{margin:0 0 12px;color:var(--muted)}
    table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:12px 14px;border-bottom:1px solid var(--border);vertical-align:top}
    thead th{color:var(--fg);background:var(--card2);font-size:13px;text-transform:uppercase;letter-spacing:.04em}
    tbody th{color:#cbd5e1;width:24%;font-weight:600}td.qv{color:var(--fg);background:rgba(34,211,238,.05)}
    .btn{display:inline-flex;align-items:center;padding:9px 15px;border-radius:10px;font-size:13px;font-weight:700;text-decoration:none}
    .btn.primary{background:var(--accent);color:#042f2e}.btn.ghost{background:#1a2438;color:var(--fg);border:1px solid var(--border)}
    footer{text-align:center;font-size:12px;color:var(--muted);margin-top:26px}footer a{color:var(--accent);text-decoration:none}
  </style>
</head>
<body>
  <div class="wrap">
    <header class="top">
      <a class="brand" href="/">Q-Veil <span>Suite</span></a>
      <nav class="nav" aria-label="Q-Veil Ecosystem Navigation">
        <a href="https://vpn.tsotchke.net">VPN</a><a href="/whisper">Whisper</a><a href="/drop">Drop</a><a href="/cast">Cast</a><a href="/partners">Partners</a><a href="/support">Support</a>
      </nav>
    </header>
    <section class="card">
      <h1>${escHtml(spec.title)}</h1>
      <p>${escHtml(spec.summary)}</p>
      <div class="cta-row">
        <a class="btn primary" href="https://vpn.tsotchke.net/#pricing">Start with Q-Veil ($7/mo Pro · $19/mo Sovereign)</a>
        <a class="btn ghost" href="https://github.com/Tsotchke-Corporation/tsotchke-workbench">Inspect Z3 &amp; ProVerif Proofs</a>
        <a class="btn ghost" href="/support">Ask Support Concierge</a>
      </div>
    </section>
    <section class="card">
      <h2>Side-by-Side Technical Comparison</h2>
      <table><thead><tr><th>Capability</th><th>Q-Veil</th><th>${escHtml(spec.competitor)}</th></tr></thead><tbody>${tableRows}</tbody></table>
    </section>
    <section class="card"><h2>More Technical Comparisons</h2><div class="cross">${otherLinks}</div></section>
    <footer>Q-Veil by Tsotchke Corporation &middot; <a href="/llms.txt">llms.txt</a> &middot; <a href="/sitemap.xml">sitemap.xml</a> &middot; <a href="/feed.xml">feed.xml</a> &middot; <a href="/partners">30% Partner Portal</a> &middot; <a href="/support">Support</a></footer>
  </div>
</body>
</html>
`;
}

function buildEmbedWidgetHtml(refCode, referralUrl) {
  return `<a href="${escHtml(referralUrl)}" rel="noopener noreferrer" style="display:inline-block;padding:10px 16px;border-radius:10px;background:#080c14;color:#22d3ee;border:1px solid #1f2a44;font-family:system-ui,sans-serif;font-weight:700;text-decoration:none;">Protect your traffic with Q-Veil (20% off via ${escHtml(refCode)})</a>`;
}

const maskPayoutDest = (dest) => {
  const s = String(dest || '');
  return s.length <= 8 ? (s ? '***' : '') : `${s.slice(0, 4)}...${s.slice(-4)}`;
};

function createPartnerStore(options = {}) {
  const partnerLogPath = (typeof options.partnerLogPath === 'string' && options.partnerLogPath.trim()) || String(process.env.QVEIL_PARTNER_LOG || '').trim();
  const vpnOrigin = normalizeOrigin(options.vpnOrigin, DEFAULT_VPN_ORIGIN);
  const workbenchOrigin = normalizeOrigin(options.workbenchOrigin, DEFAULT_WORKBENCH_ORIGIN);
  const rateLimitMax = Number.isSafeInteger(options.rateLimitMax) && options.rateLimitMax > 0 ? options.rateLimitMax : DEFAULT_PARTNER_RATE_MAX;
  const rateLimitWindowMs = Number.isSafeInteger(options.rateLimitWindowMs) && options.rateLimitWindowMs > 0 ? options.rateLimitWindowMs : DEFAULT_PARTNER_RATE_WINDOW_MS;
  const nowFn = typeof options.nowFn === 'function' ? options.nowFn : () => Date.now();

  const partnersByHandle = new Map();
  const ipBuckets = new Map();

  if (partnerLogPath && fs.existsSync(partnerLogPath)) {
    try {
      for (const line of fs.readFileSync(partnerLogPath, 'utf8').split('\n').filter(Boolean)) {
        try {
          const rec = JSON.parse(line);
          if (rec && typeof rec.refCode === 'string' && typeof rec.tokenHash === 'string') partnersByHandle.set(rec.refCode.toLowerCase(), rec);
        } catch { /* skip corrupt WAL line */ }
      }
    } catch { /* ignore startup WAL read errors */ }
  }

  function checkRegistrationRateLimit(ip) {
    const key = String(ip || 'unknown').trim() || 'unknown';
    const now = nowFn();
    if (ipBuckets.size > MAX_TRACKED_IPS) {
      for (const [k, stamps] of ipBuckets.entries()) {
        const fresh = stamps.filter((t) => now - t < rateLimitWindowMs);
        if (!fresh.length) ipBuckets.delete(k);
        else ipBuckets.set(k, fresh);
      }
    }
    const existing = (ipBuckets.get(key) || []).filter((t) => now - t < rateLimitWindowMs);
    if (existing.length >= rateLimitMax) {
      const retryAfterSec = Math.max(1, Math.ceil((rateLimitWindowMs - (now - existing[0])) / 1000));
      ipBuckets.set(key, existing);
      return { allowed: false, retryAfterSec };
    }
    existing.push(now);
    ipBuckets.set(key, existing);
    return { allowed: true, retryAfterSec: 0 };
  }

  function buildPartnerUrls(refCode) {
    const enc = encodeURIComponent(refCode);
    const referralUrl = `${vpnOrigin}/?ref=${enc}#pricing`;
    return {
      referralUrl,
      dropReferralUrl: `${workbenchOrigin}/drop?ref=${enc}`,
      castReferralUrl: `${workbenchOrigin}/cast?ref=${enc}`,
      embedWidgetHtml: buildEmbedWidgetHtml(refCode, referralUrl),
    };
  }

  function registerPartner({ handle, payoutMethod, payoutDest, channelUrl, ip } = {}) {
    const rl = checkRegistrationRateLimit(ip);
    if (!rl.allowed) return { ok: false, statusCode: 429, error: `Partner registration rate limit exceeded (max ${rateLimitMax} per hour)`, retryAfterSec: rl.retryAfterSec };

    const rawHandle = typeof handle === 'string' ? handle.trim() : '';
    if (!HANDLE_RE.test(rawHandle)) return { ok: false, statusCode: 400, error: 'handle must be 3-24 characters matching [A-Za-z0-9_-]' };
    const refCode = rawHandle.toLowerCase();
    if (partnersByHandle.has(refCode)) return { ok: false, statusCode: 409, error: `Partner handle "${refCode}" is already registered` };

    const method = typeof payoutMethod === 'string' ? payoutMethod.trim().toLowerCase() : '';
    if (!VALID_PAYOUT_METHODS.has(method)) return { ok: false, statusCode: 400, error: 'payoutMethod must be one of: usdc_solana, stripe_connect, tsotchke_spl, pro_credits' };

    const dest = typeof payoutDest === 'string' ? payoutDest.trim() : '';
    if (method !== 'pro_credits' && !dest) return { ok: false, statusCode: 400, error: `payoutDest is required for ${method}` };
    if (dest.length > 160 || /[\u0000-\u001f<>'"`]/.test(dest)) return { ok: false, statusCode: 400, error: 'payoutDest contains invalid characters or exceeds 160 chars' };

    const urlCheck = validateChannelUrl(channelUrl);
    if (!urlCheck.ok) return { ok: false, statusCode: 400, error: urlCheck.error };

    const partnerToken = 'QVP-' + crypto.randomBytes(24).toString('base64url');
    const urls = buildPartnerUrls(refCode);
    const record = {
      refCode,
      payoutMethod: method,
      payoutDest: dest || `pro-credits:${refCode}`,
      channelUrl: urlCheck.value,
      tokenHash: sha256Hex(partnerToken),
      revSharePercent: PARTNER_REV_SHARE_PERCENT,
      viewerDiscountPercent: PARTNER_VIEWER_DISCOUNT_PERCENT,
      createdAt: new Date(nowFn()).toISOString(),
      metrics: { clicks: 0, referralsCount: 0, activeSubscribers: 0, pendingPayoutCents: 0, lifetimePayoutCents: 0 },
    };

    partnersByHandle.set(refCode, record);
    if (partnerLogPath) {
      try {
        fs.mkdirSync(path.dirname(partnerLogPath), { recursive: true });
        fs.appendFileSync(partnerLogPath, JSON.stringify(record) + '\n', { mode: 0o600 });
      } catch { /* retain in-memory record if WAL write fails */ }
    }

    return {
      ok: true, statusCode: 201, partnerToken, refCode, ...urls,
      revSharePercent: PARTNER_REV_SHARE_PERCENT, viewerDiscountPercent: PARTNER_VIEWER_DISCOUNT_PERCENT,
      payoutMethod: record.payoutMethod, channelUrl: record.channelUrl, createdAt: record.createdAt,
    };
  }

  function getPartnerStats(handle, partnerToken) {
    const rawHandle = typeof handle === 'string' ? handle.trim().toLowerCase() : '';
    const rawToken = typeof partnerToken === 'string' ? partnerToken.trim() : '';
    if (!rawHandle || !HANDLE_RE.test(rawHandle) || !rawToken.startsWith('QVP-')) {
      return { ok: false, statusCode: 403, error: 'Invalid partner handle or X-QVeil-Partner-Token' };
    }
    const rec = partnersByHandle.get(rawHandle);
    if (!rec || !timingSafeHexEqual(sha256Hex(rawToken), rec.tokenHash)) {
      return { ok: false, statusCode: 403, error: 'Invalid partner handle or X-QVeil-Partner-Token' };
    }
    return {
      ok: true, statusCode: 200, refCode: rec.refCode, payoutMethod: rec.payoutMethod,
      payoutDestMasked: maskPayoutDest(rec.payoutDest), channelUrl: rec.channelUrl,
      ...buildPartnerUrls(rec.refCode),
      revSharePercent: rec.revSharePercent, viewerDiscountPercent: rec.viewerDiscountPercent,
      createdAt: rec.createdAt, metrics: { ...rec.metrics },
    };
  }

  return {
    registerPartner,
    getPartnerStats,
    hasPartner: (h) => partnersByHandle.has(String(h || '').trim().toLowerCase()),
    getPartnerCount: () => partnersByHandle.size,
  };
}

module.exports = {
  COMPARISONS, COMPARISON_SLUGS, HANDLE_RE, VALID_PAYOUT_METHODS,
  PARTNER_REV_SHARE_PERCENT, PARTNER_VIEWER_DISCOUNT_PERCENT,
  validateChannelUrl, renderLlmsTxt, renderLlmsFullTxt, renderSitemapXml,
  renderRobotsTxt, renderAtomFeedXml, renderComparisonPage, createPartnerStore,
};
