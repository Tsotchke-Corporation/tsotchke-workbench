'use strict';

/**
 * Q-Veil Autonomous Zero-PII Support Concierge & Guardrailed Ticket Queue
 *
 * - Pre-log redaction of QV- keys, QVI- invites, QVP- tokens, Stripe secrets,
 *   PEM private keys, >=64-hex secrets, and probable 12/24-word seed phrases.
 * - Deterministic offline knowledgebase ($0 LLM cost) + optional curved-geometry
 *   LLM hook (8s timeout + automatic deterministic fallback).
 * - Guardrailed ticket queue: 5/10min per-IP limit, 2000-char cap, 1000-ticket RAM
 *   cap, optional JSONL WAL, optional webhook, timing-safe X-QVeil-Wall-Admin auth.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const STRIPE_SESSION_RE = /^cs_(live|test)_[a-zA-Z0-9_]{8,128}$/;
const VALID_TICKET_CATEGORIES = new Set([
  'refund_request',
  'bug_report',
  'billing',
  'partner_inquiry',
  'abuse_report',
  'general',
]);
const DEFAULT_MAX_MESSAGE_CHARS = 2000;
const DEFAULT_MAX_TICKETS_RAM = 1000;
const DEFAULT_RATE_LIMIT_MAX = 5;
const DEFAULT_RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;
const DEFAULT_LLM_TIMEOUT_MS = 8000;
const MAX_TRACKED_IPS = 4096;

const PROSE_NON_SEED_WORDS = new Set((
  'the and for that with this from have been will would could should what when ' +
  'where which how does cannot cant dont please help need want install error failed ' +
  'working refund billing support connect server client browser windows macos linux ' +
  'android qveil drop whisper cast node docker stripe subscription activate activation ' +
  'ticket issue problem after before because through during without using your their ' +
  'there here just some more very check today'
).split(' '));

const BIP39_CORE_WORDS = new Set((
  'abandon ability able about above absent absorb abstract absurd abuse access accident ' +
  'acoustic advice again amount anchor ancient animal annual apple april arch arctic area ' +
  'arena argue armor army around arrow artist aspect asset assist atom attack attend audit ' +
  'august autumn avocado avoid awake aware awesome axis baby bacon badge balance balcony ' +
  'ball bamboo banana banner bargain barrel base basic basket battle beach bean beauty ' +
  'become beef begin behave behind believe below belt bench benefit best betray better ' +
  'between beyond bicycle bike bind biology bird birth bitter black blade blame blanket ' +
  'blast bleak bless blind blood blossom blouse blue blur board boat body boil bomb bone ' +
  'bonus book boost border boring borrow boss bottom bounce box boy bracket brain brand ' +
  'brass brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze ' +
  'zoo wrong worth wood wolf witness wish wise winter winner window wild wife width wide ' +
  'whip wheel wheat whale wet west welcome weird weekend legal winner thank year wave ' +
  'sausage gravity machine north sort system witch collapse practice feed shame open ' +
  'despair creek road ice least letter cage doctor hamster diagram private dutch cause'
).split(' '));

function timingSafeStrEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

function redactUnlabeledSeedRuns(text, onRedact) {
  return text.replace(/\b([a-z]{3,10}(?:[ \t]+[a-z]{3,10}){11,})\b/g, (match) => {
    const words = match.split(/[ \t]+/);
    const out = [];
    let i = 0;
    while (i < words.length) {
      let matchedLen = 0;
      for (const winLen of [24, 12]) {
        if (i + winLen > words.length) continue;
        let proseHits = 0;
        let bipHits = 0;
        for (let k = i; k < i + winLen; k++) {
          if (PROSE_NON_SEED_WORDS.has(words[k])) proseHits += 1;
          if (BIP39_CORE_WORDS.has(words[k])) bipHits += 1;
        }
        if (proseHits === 0 || (proseHits <= 1 && bipHits >= Math.ceil(winLen * 0.75))) {
          matchedLen = winLen;
          break;
        }
      }
      if (matchedLen > 0) {
        onRedact();
        out.push('[REDACTED_SEED_PHRASE]');
        i += matchedLen;
      } else {
        out.push(words[i]);
        i += 1;
      }
    }
    return out.join(' ');
  });
}

function inspectAndRedactSensitiveInput(rawInput) {
  if (rawInput == null) return { text: '', redactionCount: 0, types: [] };
  let text = String(rawInput);
  let redactionCount = 0;
  const types = new Set();

  const applyReplace = (re, replacement, typeTag) => {
    text = text.replace(re, () => {
      redactionCount += 1;
      types.add(typeTag);
      return replacement;
    });
  };

  applyReplace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
    '[REDACTED_PRIVATE_KEY]',
    'private_key_pem'
  );
  applyReplace(/\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}\b/g, '[REDACTED_STRIPE_SECRET]', 'stripe_secret');
  applyReplace(/\bwhsec_[A-Za-z0-9]{12,}\b/g, '[REDACTED_WEBHOOK_SECRET]', 'webhook_secret');
  applyReplace(/\bQV-[A-Za-z0-9-]{8,}\b/g, '[REDACTED_ACCESS_KEY]', 'qveil_access_key');
  applyReplace(/\bQVI-[A-Za-z0-9._-]{4,}\b/g, '[REDACTED_INVITE_CODE]', 'qveil_invite_code');
  applyReplace(/\bQVP-[A-Za-z0-9._-]{8,}\b/g, '[REDACTED_PARTNER_TOKEN]', 'qveil_partner_token');
  applyReplace(/(?<![A-Za-z0-9_])(?:0x)?[0-9a-fA-F]{64,}(?![A-Za-z0-9_])/g, '[REDACTED_HEX_KEY]', 'hex_secret');
  applyReplace(
    /((?:seed|mnemonic|recovery|backup)\s*(?:phrase|words?)?\s*(?:is\b\s*)?[:=\-]?\s*)(?:(?:\d{1,2}[.)]\s*)?[a-zA-Z]{2,12}(?:[\s,]+|$)){12,24}/gi,
    '$1[REDACTED_SEED_PHRASE] ',
    'seed_phrase'
  );
  text = redactUnlabeledSeedRuns(text, () => {
    redactionCount += 1;
    types.add('seed_phrase');
  });

  return { text: text.trim(), redactionCount, types: Array.from(types) };
}

function redactSensitiveInput(text) {
  return inspectAndRedactSensitiveInput(text).text;
}

const KB_TOPICS = Object.freeze([
  {
    id: 'activation',
    title: 'Subscription Activation & Zero-Account Blind Passes',
    keywords: ['activate', 'activation', 'qveil://', 'qv-', 'access key', 'blind pass', 'mint', 'account', 'login', 'sign in', 'pass', 'subscribe'],
    answer: 'Q-Veil uses a zero-account design backed by RFC 9474 blind-signed passes. After checkout ($7/mo Pro or $19/mo Sovereign), activate any desktop or mobile app via `qveil://activate?k=...` or paste your `QV-...` Access Key directly in Q-Veil settings. The client auto-mints blind passes locally without linking billing records to network traffic. Never paste `QV-...` keys in support tickets.',
    commands: ['open "qveil://activate?k=<YOUR_KEY>"'],
    links: [
      { label: 'Q-Veil Pricing & Activation', url: 'https://vpn.tsotchke.net/#pricing' },
      { label: 'Billing Portal', url: 'https://vpn.tsotchke.net/billing' },
    ],
  },
  {
    id: 'billing_refund',
    title: 'Billing, Upgrades, Cancellations & 30-Day Stripe Refunds',
    keywords: ['refund', 'billing', 'cancel', 'upgrade', 'downgrade', 'stripe', 'cs_live', 'cs_test', 'invoice', 'receipt', 'charge', 'price', 'pricing', 'sovereign', 'pro plan'],
    answer: 'Q-Veil plans are $7/mo Pro and $19/mo Sovereign, both covered by a 30-day Stripe refund policy. Manage upgrades, invoices, or cancellations at https://vpn.tsotchke.net/billing. To request a 30-day refund, submit a `refund_request` ticket with your Stripe checkout session ID (`cs_live_...`) for eligibility verification. Never paste `sk_live_...` secret keys.',
    commands: [],
    links: [
      { label: 'Self-Service Billing Portal', url: 'https://vpn.tsotchke.net/billing' },
      { label: 'Plan Comparison', url: 'https://vpn.tsotchke.net/#pricing' },
    ],
  },
  {
    id: 'install_platform',
    title: 'Platform Installation & OS Trust Prompts',
    keywords: ['install', 'download', 'macos', 'gatekeeper', 'quarantine', 'xattr', 'homebrew', 'brew', 'windows', 'smartscreen', 'winget', 'linux', 'deb', 'dpkg', 'android', 'apk', 'f-droid', 'fdroid', 'obtainium'],
    answer: 'Verify release SHA-256 digests before running installers. macOS: install via Homebrew Cask or DMG; clear Gatekeeper quarantine with `xattr -dr com.apple.quarantine "/Applications/Q-Veil VPN.app"`. Windows: install via Winget (`winget install Tsotchke.QVeilVPN`) or signed setup EXE (click More info -> Run anyway if SmartScreen prompts on a fresh release hash). Linux: `sudo dpkg -i Q-Veil-*-linux-amd64.deb`. Android: sideload signed `.apk` or track via F-Droid / Obtainium.',
    commands: [
      'xattr -dr com.apple.quarantine "/Applications/Q-Veil VPN.app"',
      'brew install --cask tsotchke-corporation/tap/qveil-vpn qveil-whisper',
      'winget install Tsotchke.QVeilVPN',
      'sudo dpkg -i Q-Veil-*-linux-amd64.deb',
    ],
    links: [
      { label: 'GitHub Releases (Checksums)', url: 'https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases' },
      { label: 'Q-Veil Downloads', url: 'https://vpn.tsotchke.net/#downloads' },
    ],
  },
  {
    id: 'drop',
    title: 'Q-Veil Drop Encrypted Transfers & Invited Recipients',
    keywords: ['drop', 'file drop', 'transfer', 'jt=', 'join token', 'pairing pin', 'pin', 'opfs', 'large file', 'abuse wall', 'wall', 'invite', '50 gb'],
    answer: 'Q-Veil Drop streams end-to-end encrypted files between browsers (up to 50 GB live or 2 GB async) using an on-device OPFS worker so large files stay off browser RAM. Room creators pass the anti-abuse wall with a Q-Veil Pass or operator invite, then share the room link containing `&jt=...` so invited recipients connect without a subscription. Confirm the 6-digit Pairing PIN out-of-band to verify post-quantum key agreement.',
    commands: [],
    links: [
      { label: 'Open Q-Veil Drop', url: 'https://workbench.tsotchke.net/drop' },
      { label: 'Q-Veil Drop vs WeTransfer', url: 'https://workbench.tsotchke.net/compare/wetransfer' },
    ],
  },
  {
    id: 'whisper_byo',
    title: 'Q-Veil Whisper & BYO Self-Hosted qveil-node Docker',
    keywords: ['whisper', 'byo', 'self-host', 'self host', 'docker', 'docker compose', 'qveil-node', 'qveil-node://', 'dead drop', 'dead-drop', 'mailbox', 'vps'],
    answer: 'Q-Veil Whisper delivers zero-phone-number E2E messaging using uniform 4096-byte RAM-only burn-on-fetch dead-drop cells and native SPQR triple-hybrid `X25519 + HQC-256 + ML-KEM-1024`. Self-host your own node via `deploy/docker/docker-compose.qveil-node.yml` with `QVEIL_PUBLIC_HOST` set, then pair clients using the `qveil-node://...` URI printed in container logs.',
    commands: [
      'QVEIL_PUBLIC_HOST=my-vps.example.com docker compose -f deploy/docker/docker-compose.qveil-node.yml up -d',
      'docker compose -f deploy/docker/docker-compose.qveil-node.yml logs qveil-node | grep "qveil-node://"',
    ],
    links: [
      { label: 'Open Q-Veil Whisper Web', url: 'https://workbench.tsotchke.net/whisper' },
      { label: 'Q-Veil Whisper vs Signal', url: 'https://workbench.tsotchke.net/compare/signal' },
    ],
  },
  {
    id: 'irc',
    title: 'Q-Veil Post-Quantum IRC (qveil-ircd & qveil-tui)',
    keywords: ['irc', 'qveil-ircd', '6667', '/qveil', 'qveil-tui', 'libera', 'bouncer', 'encrypt #', 'tui'],
    answer: '`qveil-ircd` runs as a loopback-only post-quantum IRC bouncer bound strictly to `127.0.0.1:6667`, supporting clearnet IRC over SOCKS5 and native `.qveil` hidden IRC servers. Run `/qveil encrypt #channel <pin>` in `qveil-tui` or any IRC client for AES-256-GCM + HKDF-SHA3-256 `+QV1` channel encryption, `/qveil rotate #channel` to ratchet epochs, and `/qveil status` to inspect encrypted channels.',
    commands: [
      'go run ./cmd/qveil-ircd -listen 127.0.0.1:6667 -upstream irc.libera.chat:6697 -socks 127.0.0.1:1080',
      'node apps/qveil-tui/main.ts --irc 127.0.0.1:6667 --api http://127.0.0.1:8787 --nick alice',
      '/qveil encrypt #channel <pin>',
    ],
    links: [
      { label: 'qveil-tui Source & Guide', url: 'https://github.com/Tsotchke-Corporation/tsotchke-workbench/tree/main/apps/qveil-tui' },
    ],
  },
  {
    id: 'pq_tor',
    title: 'Clearnet PQ-Tor (.qveil Virtual DNS & 3-Hop Onion Routing)',
    keywords: ['tor', 'onion', '.qveil', '3-hop', '3hop', 'three-hop', 'virtual dns', 'vdns', '10.88', 'z3', 'proverif', 'bare-metal', 'cities'],
    answer: 'Q-Veil includes clearnet 3-hop post-quantum onion routing and `.qveil` hidden services via local virtual DNS (`10.88.64.0/18`) across 7 bare-metal cities in 6 countries (Montreal, Zurich, Tokyo, Amsterdam, Stockholm, New York, San Jose). Toggle 3-hop onion mode in `qveil-ui` or via `/3hop` and `/vdns` in `qveil-tui`. Handshake secrecy and anti-correlation invariants are verified by Z3 (16/16 unsat) and INRIA ProVerif 2.05.',
    commands: ['/3hop', '/vdns'],
    links: [{ label: 'Q-Veil Onion (.qveil) vs Tor', url: 'https://workbench.tsotchke.net/compare/tor' }],
  },
  {
    id: 'cast',
    title: 'Q-Veil Cast (95% Creator Payout, Signed Channels & Local Lens)',
    keywords: ['cast', 'stream', 'broadcast', 'ppv', 'tip', '95%', 'creator', 'ed25519', 'ml-dsa', 'lens', 'poincare', 'hyperbolic', 'feed'],
    answer: 'Q-Veil Cast delivers creator-sovereign live streams signed with Ed25519 + SLH-DSA + ML-DSA-87 provenance and settled via blind-credit PPV tickets and tips at an exact 95% creator / 5% platform split. Viewers rank feeds strictly on-device with a Poincaré-ball curved-geometry lens and zero server-side tracking.',
    commands: [],
    links: [
      { label: 'Open Q-Veil Cast', url: 'https://workbench.tsotchke.net/cast' },
      { label: 'Q-Veil Cast vs Twitch / YouTube Live', url: 'https://workbench.tsotchke.net/compare/twitch' },
    ],
  },
  {
    id: 'status',
    title: 'Live Relay & Anti-Abuse Wall Diagnostics',
    keywords: ['status', 'health', 'outage', 'down', 'latency', 'relay', 'diagnostic', 'ping', 'online', 'offline'],
    answer: 'Live relay and anti-abuse wall diagnostics run directly against the configured telemetry probe across 7 bare-metal cities in 6 countries (Montreal, Zurich, Tokyo, Amsterdam, Stockholm, New York, San Jose). Switch exit regions or enable 3-hop onion mode if a single relay shows elevated latency.',
    commands: ['curl -fsS https://workbench.tsotchke.net/api/qveil/wall/status'],
    links: [{ label: 'Support & Live Diagnostics', url: 'https://workbench.tsotchke.net/support' }],
  },
]);

function scoreTopics(redactedQuery) {
  const q = redactedQuery.toLowerCase();
  const scored = [];
  for (const topic of KB_TOPICS) {
    let score = 0;
    for (const kw of topic.keywords) {
      if (q.includes(kw)) score += kw.length >= 6 ? 3 : 2;
    }
    if (score > 0) scored.push({ topic, score });
  }
  scored.sort((a, b) => b.score - a.score);
  return scored;
}

function classifyTicketCategory(explicitCategory, redactedMessage, stripeSessionId) {
  const norm = typeof explicitCategory === 'string' ? explicitCategory.trim().toLowerCase() : '';
  if (norm && VALID_TICKET_CATEGORIES.has(norm) && norm !== 'general') return norm;
  const m = redactedMessage.toLowerCase();
  if (stripeSessionId || /\b(refund|money back|chargeback|30-day)\b/.test(m)) return 'refund_request';
  if (/\b(abuse|dmca|malware|phishing|takedown|spam|harassment)\b/.test(m)) return 'abuse_report';
  if (/\b(partner|affiliate|rev-share|revshare|referral|creator program|sponsor)\b/.test(m)) return 'partner_inquiry';
  if (/\b(bug|crash|panic|exception|broken|stall|freeze|stack trace|segfault|error)\b/.test(m)) return 'bug_report';
  if (/\b(billing|invoice|cancel|upgrade|downgrade|stripe|subscription|receipt)\b/.test(m)) return 'billing';
  return VALID_TICKET_CATEGORIES.has(norm) ? norm : 'general';
}

function createSupportConcierge(options = {}) {
  const llmUrl = typeof options.llmUrl === 'string' ? options.llmUrl.trim() : String(process.env.QVEIL_SUPPORT_LLM_URL || '').trim();
  const llmApiKey = typeof options.llmApiKey === 'string' ? options.llmApiKey.trim() : String(process.env.QVEIL_SUPPORT_LLM_API_KEY || '').trim();
  const llmModel = (typeof options.llmModel === 'string' && options.llmModel.trim()) || String(process.env.QVEIL_SUPPORT_LLM_MODEL || 'qveil-support').trim();
  const llmTimeoutMs = Number.isSafeInteger(options.llmTimeoutMs) && options.llmTimeoutMs > 0 ? options.llmTimeoutMs : DEFAULT_LLM_TIMEOUT_MS;
  const fetchFn = typeof options.fetchFn === 'function' ? options.fetchFn : globalThis.fetch;
  const getLiveStatusFn = typeof options.getLiveStatusFn === 'function' ? options.getLiveStatusFn : null;
  const ticketLogPath = (typeof options.ticketLogPath === 'string' && options.ticketLogPath.trim()) || String(process.env.QVEIL_SUPPORT_TICKET_LOG || '').trim();
  const escalateWebhookUrl = (typeof options.escalateWebhookUrl === 'string' && options.escalateWebhookUrl.trim()) || String(process.env.QVEIL_SUPPORT_WEBHOOK_URL || '').trim();
  const adminKey = typeof options.adminKey === 'string' ? options.adminKey.trim() : String(process.env.QVEIL_WALL_ADMIN_KEY || process.env.QVEIL_SUPPORT_ADMIN_KEY || '').trim();
  const maxMessageChars = Number.isSafeInteger(options.maxMessageChars) && options.maxMessageChars > 0 ? options.maxMessageChars : DEFAULT_MAX_MESSAGE_CHARS;
  const maxTicketsInMemory = Number.isSafeInteger(options.maxTicketsInMemory) && options.maxTicketsInMemory > 0 ? options.maxTicketsInMemory : DEFAULT_MAX_TICKETS_RAM;
  const rateLimitMax = Number.isSafeInteger(options.ticketRateLimitMax) && options.ticketRateLimitMax > 0 ? options.ticketRateLimitMax : DEFAULT_RATE_LIMIT_MAX;
  const rateLimitWindowMs = Number.isSafeInteger(options.ticketRateLimitWindowMs) && options.ticketRateLimitWindowMs > 0 ? options.ticketRateLimitWindowMs : DEFAULT_RATE_LIMIT_WINDOW_MS;
  const nowFn = typeof options.nowFn === 'function' ? options.nowFn : () => Date.now();

  const tickets = [];
  const ipRateBuckets = new Map();

  if (ticketLogPath && fs.existsSync(ticketLogPath)) {
    try {
      const lines = fs.readFileSync(ticketLogPath, 'utf8').split('\n').filter(Boolean);
      for (const line of lines.slice(-maxTicketsInMemory)) {
        try {
          const parsed = JSON.parse(line);
          if (parsed && typeof parsed.ticketId === 'string') tickets.push(parsed);
        } catch { /* skip corrupt WAL line */ }
      }
    } catch { /* ignore startup WAL read errors */ }
  }

  function checkTicketRateLimit(ip) {
    const key = String(ip || 'unknown').trim() || 'unknown';
    const now = nowFn();
    if (ipRateBuckets.size > MAX_TRACKED_IPS) {
      for (const [k, stamps] of ipRateBuckets.entries()) {
        const fresh = stamps.filter((t) => now - t < rateLimitWindowMs);
        if (fresh.length === 0) ipRateBuckets.delete(k);
        else ipRateBuckets.set(k, fresh);
      }
    }
    const existing = (ipRateBuckets.get(key) || []).filter((t) => now - t < rateLimitWindowMs);
    if (existing.length >= rateLimitMax) {
      const retryAfterSec = Math.max(1, Math.ceil((rateLimitWindowMs - (now - existing[0])) / 1000));
      ipRateBuckets.set(key, existing);
      return { allowed: false, retryAfterSec };
    }
    existing.push(now);
    ipRateBuckets.set(key, existing);
    return { allowed: true, retryAfterSec: 0 };
  }

  async function fetchLiveDiagnostics() {
    if (!getLiveStatusFn) {
      return { available: false, checkedAt: new Date(nowFn()).toISOString(), summary: '7 bare-metal cities across 6 countries configured.' };
    }
    try {
      const data = await getLiveStatusFn();
      return { available: true, checkedAt: new Date(nowFn()).toISOString(), ...((data && typeof data === 'object') ? data : { status: String(data) }) };
    } catch (err) {
      return { available: false, checkedAt: new Date(nowFn()).toISOString(), error: `Live status probe degraded: ${err && err.message ? err.message : 'unavailable'}` };
    }
  }

  async function queryOptionalLlm(redactedQuestion, deterministicAnswer, topicId) {
    if (!llmUrl || typeof fetchFn !== 'function') return null;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), llmTimeoutMs);
    if (typeof timer.unref === 'function') timer.unref();
    try {
      const headers = { 'Content-Type': 'application/json' };
      if (llmApiKey) headers.Authorization = `Bearer ${llmApiKey}`;
      const resp = await fetchFn(llmUrl, {
        method: 'POST',
        headers,
        signal: ctrl.signal,
        body: JSON.stringify({
          model: llmModel,
          temperature: 0.1,
          max_tokens: 450,
          messages: [
            { role: 'system', content: 'You are Q-Veil Support Concierge. Answer concisely using ONLY verified facts from the grounding context. Never request secrets or private keys.' },
            { role: 'user', content: `Topic: ${topicId}\nGrounding:\n${deterministicAnswer}\n\nQuestion:\n${redactedQuestion}` },
          ],
        }),
      });
      if (!resp || !resp.ok) return null;
      const json = await resp.json();
      const content = json && json.choices && json.choices[0] && json.choices[0].message && json.choices[0].message.content;
      return typeof content === 'string' && content.trim() ? redactSensitiveInput(content.trim()) : null;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  async function ask({ question, message, includeLiveStatus = false } = {}) {
    const raw = typeof question === 'string' ? question : (typeof message === 'string' ? message : '');
    const trimmed = raw.trim();
    if (!trimmed) return { ok: false, statusCode: 400, error: 'Question text is required' };
    if (trimmed.length > maxMessageChars) return { ok: false, statusCode: 400, error: `Question exceeds ${maxMessageChars}-character limit` };

    const { text: redacted, redactionCount, types: redactedTypes } = inspectAndRedactSensitiveInput(trimmed);
    const scored = scoreTopics(redacted);
    const primary = scored.length > 0 ? scored[0].topic : null;
    const matchedTopics = scored.slice(0, 3).map((s) => s.topic.id);

    let topic = 'general';
    let answer;
    let commands = [];
    let links = [];

    if (primary) {
      topic = primary.id;
      const secondary = scored.length > 1 && scored[1].score >= 3 ? scored[1].topic : null;
      answer = secondary ? `${primary.answer}\n\n${secondary.answer}` : primary.answer;
      commands = [...primary.commands, ...(secondary ? secondary.commands : [])];
      links = [...primary.links, ...(secondary ? secondary.links : [])];
    } else {
      answer = 'Q-Veil Support covers RFC 9474 activation (`qveil://activate?k=...`), 30-day Stripe refunds (`https://vpn.tsotchke.net/billing`), macOS/Windows/Linux/Android install, Q-Veil Drop, Whisper & BYO Docker `qveil-node`, IRC (`qveil-ircd`/`qveil-tui`), `.qveil` 3-hop PQ-Tor, and Q-Veil Cast (95% creator split). Submit a redacted ticket below if you need operator review.';
      links = [
        { label: 'Q-Veil Billing Portal', url: 'https://vpn.tsotchke.net/billing' },
        { label: 'Q-Veil Partner Portal', url: 'https://workbench.tsotchke.net/partners' },
      ];
    }

    const sessionMatch = redacted.match(/\bcs_(?:live|test)_[a-zA-Z0-9_]{8,128}\b/);
    if (sessionMatch) {
      answer += `\n\nDetected Stripe checkout session ID (${sessionMatch[0]}). Submit a \`refund_request\` ticket with this ID to verify 30-day Stripe refund eligibility.`;
    }
    if (redactionCount > 0) {
      answer = `Notice: ${redactionCount} sensitive secret(s) (${redactedTypes.join(', ')}) were automatically redacted before processing.\n\n${answer}`;
    }

    const wantsStatus = includeLiveStatus || topic === 'status' || /\b(status|health|outage|down|relay|diagnostic)\b/i.test(redacted);
    const liveStatus = wantsStatus ? await fetchLiveDiagnostics() : null;
    if (liveStatus && liveStatus.available && liveStatus.summary) answer += `\n\nLive Diagnostics: ${liveStatus.summary}`;

    let source = 'deterministic_kb';
    if (llmUrl) {
      const llmReply = await queryOptionalLlm(redacted, answer, topic);
      if (llmReply) {
        answer = llmReply;
        source = 'llm_grounded';
      } else {
        source = 'deterministic_kb_fallback';
      }
    }

    return { ok: true, statusCode: 200, topic, matchedTopics, answer, commands, links, redactedSecretCount: redactionCount, redactedTypes, source, liveStatus };
  }

  async function submitTicket({ category, message, stripeSessionId, contactRef, ip } = {}) {
    const rl = checkTicketRateLimit(ip);
    if (!rl.allowed) {
      return { ok: false, statusCode: 429, error: `Ticket rate limit exceeded (max ${rateLimitMax} per ${Math.round(rateLimitWindowMs / 60000)} minutes)`, retryAfterSec: rl.retryAfterSec };
    }
    const rawMsg = typeof message === 'string' ? message.trim() : '';
    if (!rawMsg) return { ok: false, statusCode: 400, error: 'Ticket message is required' };
    if (rawMsg.length > maxMessageChars) return { ok: false, statusCode: 400, error: `Ticket message exceeds ${maxMessageChars}-character limit` };

    const rawSession = typeof stripeSessionId === 'string' ? stripeSessionId.trim() : '';
    if (rawSession && !STRIPE_SESSION_RE.test(rawSession)) {
      return { ok: false, statusCode: 400, error: 'Invalid stripeSessionId format (expected cs_live_... or cs_test_...)' };
    }

    const msgRedacted = inspectAndRedactSensitiveInput(rawMsg);
    const contactRedacted = typeof contactRef === 'string' && contactRef.trim()
      ? inspectAndRedactSensitiveInput(contactRef.trim().slice(0, 200))
      : { text: '', redactionCount: 0, types: [] };

    const extractedSession = rawSession || (msgRedacted.text.match(/\bcs_(?:live|test)_[a-zA-Z0-9_]{8,128}\b/) || [''])[0];
    const resolvedCategory = classifyTicketCategory(category, msgRedacted.text, extractedSession);
    const refundEligibility = resolvedCategory === 'refund_request'
      ? { stripeSessionFormatValid: Boolean(extractedSession && STRIPE_SESSION_RE.test(extractedSession)), policyWindowDays: 30, billingPortalUrl: 'https://vpn.tsotchke.net/billing' }
      : null;

    const ticket = {
      ticketId: 'QVT-' + crypto.randomBytes(6).toString('hex').toUpperCase(),
      createdAt: new Date(nowFn()).toISOString(),
      category: resolvedCategory,
      message: msgRedacted.text,
      stripeSessionId: extractedSession || null,
      contactRef: contactRedacted.text || null,
      redactedSecretCount: msgRedacted.redactionCount + contactRedacted.redactionCount,
      status: 'queued',
      refundEligibility,
    };

    tickets.push(ticket);
    if (tickets.length > maxTicketsInMemory) tickets.splice(0, tickets.length - maxTicketsInMemory);

    if (ticketLogPath) {
      try {
        fs.mkdirSync(path.dirname(ticketLogPath), { recursive: true });
        fs.appendFileSync(ticketLogPath, JSON.stringify(ticket) + '\n', { mode: 0o600 });
      } catch { /* retain in-memory queue if WAL write fails */ }
    }

    if (escalateWebhookUrl && typeof fetchFn === 'function') {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 5000);
      if (typeof timer.unref === 'function') timer.unref();
      Promise.resolve(fetchFn(escalateWebhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: ctrl.signal,
        body: JSON.stringify({ event: 'qveil_support_ticket', ticket }),
      })).catch(() => {}).finally(() => clearTimeout(timer));
    }

    return { ok: true, statusCode: 201, ticket };
  }

  function verifyAdminHeader(providedHeader, overrideAdminKey) {
    const expected = (typeof overrideAdminKey === 'string' && overrideAdminKey.trim()) ? overrideAdminKey.trim() : adminKey;
    if (!expected) return { ok: false, statusCode: 503, error: 'Support admin key is not configured' };
    const supplied = typeof providedHeader === 'string' ? providedHeader.trim() : '';
    if (!timingSafeStrEqual(supplied, expected)) return { ok: false, statusCode: 403, error: 'Valid X-QVeil-Wall-Admin header required' };
    return { ok: true };
  }

  function listTickets({ adminHeader, adminKeyOverride, category, limit = 50 } = {}) {
    const auth = verifyAdminHeader(adminHeader, adminKeyOverride);
    if (!auth.ok) return auth;
    const boundedLimit = Math.min(200, Math.max(1, Number.isSafeInteger(Number(limit)) ? Number(limit) : 50));
    const cat = typeof category === 'string' ? category.trim().toLowerCase() : '';
    const filtered = cat && VALID_TICKET_CATEGORIES.has(cat) ? tickets.filter((t) => t.category === cat) : tickets;
    const recent = filtered.slice(-boundedLimit).reverse();
    return { ok: true, statusCode: 200, count: recent.length, totalInMemory: tickets.length, tickets: recent };
  }

  return { ask, submitTicket, listTickets, verifyAdminHeader, fetchLiveDiagnostics, getTicketCount: () => tickets.length };
}

module.exports = {
  STRIPE_SESSION_RE,
  VALID_TICKET_CATEGORIES,
  KB_TOPICS,
  redactSensitiveInput,
  inspectAndRedactSensitiveInput,
  createSupportConcierge,
};
