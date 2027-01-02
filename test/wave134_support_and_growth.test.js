'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { pathToFileURL } = require('node:url');

const {
  redactSensitiveInput,
  inspectAndRedactSensitiveInput,
  createSupportConcierge,
} = require('../src/support_concierge');
const {
  COMPARISON_SLUGS,
  renderLlmsTxt,
  renderLlmsFullTxt,
  renderSitemapXml,
  renderRobotsTxt,
  renderAtomFeedXml,
  renderComparisonPage,
  createPartnerStore,
} = require('../src/growth_and_seo');
const { handleWave134Http, STRICT_HTML_CSP } = require('../src/wave134_routes');

const GROWTH_STUDIO_PATH = path.join(__dirname, '..', 'scripts', 'agent_growth_studio.mjs');

async function loadGrowthStudio() {
  return import(pathToFileURL(GROWTH_STUDIO_PATH).href);
}

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function startWave134Server(ctx = {}) {
  const server = http.createServer(async (req, res) => {
    const handled = await handleWave134Http(req, res, ctx);
    if (!handled) {
      res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: false, error: 'unhandled' }));
    }
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function stopServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

// ---------------------------------------------------------------------------
// 1. Secret Redaction Tests
// ---------------------------------------------------------------------------
test('redactSensitiveInput strips QV-, QVI-, QVP-, sk_live_, PEM private keys, 64-hex, and 12/24-word seed phrases', () => {
  const qvKey = 'QV-ABCD1234-EFGH5678';
  const qviCode = 'QVI-INVITE.2027_token99';
  const qvpToken = 'QVP-abcdef0123456789_secret';
  const stripeSk = ['sk', 'live', '51SyntheticRedactionTest999'].join('_');
  const stripeTest = ['sk', 'test', '99SyntheticRedactionTest12345'].join('_');
  const pemKey = [
    '-----BEGIN OPENSSH PRIVATE KEY-----',
    'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW',
    '-----END OPENSSH PRIVATE KEY-----',
  ].join('\n');
  const hex64 = 'a'.repeat(32) + '0123456789abcdef0123456789abcdef';
  const seed12 = 'abandon ability able about above absent absorb abstract absurd abuse access accident';
  const seed24 = [
    'zoo', 'wrong', 'worth', 'wood', 'wolf', 'witness', 'wish', 'wise',
    'winter', 'winner', 'window', 'wild', 'wife', 'width', 'wide', 'whip',
    'wheel', 'wheat', 'whale', 'wet', 'west', 'welcome', 'weird', 'weekend',
  ].join(' ');
  const csSession = 'cs_live_a1B2c3D4e5F6g7H8i9J0k1L2';

  const sample = [
    `My key is ${qvKey} and invite ${qviCode} and partner ${qvpToken}`,
    `Stripe secret ${stripeSk} and ${stripeTest} but checkout session ${csSession}`,
    pemKey,
    `Raw key: ${hex64}`,
    `Backup phrase: ${seed12}`,
    `Unlabeled: ${seed24}`,
  ].join('\n');

  const result = inspectAndRedactSensitiveInput(sample);
  const redacted = redactSensitiveInput(sample);
  assert.equal(redacted, result.text);
  assert.ok(result.redactionCount >= 8, `expected >=8 redactions, got ${result.redactionCount}`);

  for (const secret of [qvKey, qviCode, qvpToken, stripeSk, stripeTest, 'b3BlbnNzaC1rZXktdjE', hex64, 'abandon ability', 'zoo wrong worth']) {
    assert.equal(redacted.includes(secret), false, `secret leaked into redacted output: ${secret}`);
  }
  assert.equal(redacted.includes('[REDACTED_ACCESS_KEY]'), true);
  assert.equal(redacted.includes('[REDACTED_INVITE_CODE]'), true);
  assert.equal(redacted.includes('[REDACTED_PARTNER_TOKEN]'), true);
  assert.equal(redacted.includes('[REDACTED_STRIPE_SECRET]'), true);
  assert.equal(redacted.includes('[REDACTED_PRIVATE_KEY]'), true);
  assert.equal(redacted.includes('[REDACTED_HEX_KEY]'), true);
  assert.equal(redacted.includes('[REDACTED_SEED_PHRASE]'), true);
  // Checkout session IDs must remain intact for 30-day refund verification
  assert.equal(redacted.includes(csSession), true);

  // Normal support question must NOT be false-positive redacted
  const normal = 'How does Q-Veil Drop work with Safari OPFS worker and the 6-digit Pairing PIN?';
  assert.equal(redactSensitiveInput(normal), normal);
});

// ---------------------------------------------------------------------------
// 2. Support Concierge: Offline KB, Live Diagnostics, LLM Fallback, Tickets & Admin Auth
// ---------------------------------------------------------------------------
test('Support Concierge answers all 8 Q-Veil categories offline ($0 LLM) + live diagnostics', async () => {
  const concierge = createSupportConcierge({
    adminKey: 'super-secret-admin-key-wave134',
    getLiveStatusFn: async () => ({
      healthyCities: 7,
      totalCities: 7,
      wallMode: 'pass_or_invite',
      summary: '7/7 bare-metal cities healthy; anti-abuse wall active.',
    }),
  });

  const cases = [
    ['activation', 'How do I activate with qveil://activate?k=QV-TEST1234-5678 and zero-account blind pass?', /RFC 9474|qveil:\/\/activate/i],
    ['billing_refund', 'I need a 30-day Stripe refund for cs_live_AbCdEfGhIjKlMnOpQrStUvWx', /30-day Stripe refund|vpn\.tsotchke\.net\/billing/i],
    ['install_platform', 'macOS Gatekeeper quarantine xattr and Windows SmartScreen or Linux deb and Android F-Droid', /xattr -dr com\.apple\.quarantine/i],
    ['drop', 'How do invited recipients use Q-Veil Drop &jt= join token, 6-digit Pairing PIN, and OPFS?', /OPFS|6-digit Pairing PIN/i],
    ['whisper_byo', 'How do I self-host BYO qveil-node Docker Compose for Whisper?', /docker-compose\.qveil-node\.yml|qveil-node:\/\//i],
    ['irc', 'How do I start qveil-ircd on 127.0.0.1:6667 and run /qveil encrypt #channel in qveil-tui?', /127\.0\.0\.1:6667|\/qveil encrypt/i],
    ['pq_tor', 'How do .qveil virtual DNS and 3-hop PQ-Tor onion routing work with Z3 proofs?', /10\.88\.64\.0\/18|16\/16 unsat/i],
    ['cast', 'How does Q-Veil Cast 95% creator payout and Poincaré-ball curved-geometry lens work?', /95% creator|Poincaré-ball/i],
  ];

  for (const [expectedTopic, q, pattern] of cases) {
    const res = await concierge.ask({ question: q });
    assert.equal(res.ok, true);
    assert.equal(res.source, 'deterministic_kb');
    assert.equal(res.topic, expectedTopic, `expected topic ${expectedTopic} for "${q}", got ${res.topic}`);
    assert.match(res.answer, pattern);
  }

  // Secret in activation prompt must be redacted and counted
  const secRes = await concierge.ask({ question: 'Activate QV-SECRET99-ABCD1234 please' });
  assert.equal(secRes.redactedSecretCount, 1);
  assert.equal(secRes.answer.includes('QV-SECRET99-ABCD1234'), false);

  // Live diagnostics hook
  const diagRes = await concierge.ask({ question: 'Check relay status and health', includeLiveStatus: true });
  assert.equal(diagRes.ok, true);
  assert.equal(diagRes.liveStatus.available, true);
  assert.equal(diagRes.liveStatus.healthyCities, 7);
  assert.match(diagRes.answer, /7\/7 bare-metal cities healthy/);
});

test('Support Concierge optional LLM hook forwards ONLY redacted text and falls back on error/timeout', async () => {
  let seenBody = null;
  const failingConcierge = createSupportConcierge({
    llmUrl: 'https://api.tsotchke.ai/v1/chat/completions',
    llmTimeoutMs: 50,
    fetchFn: async (_url, init) => {
      seenBody = JSON.parse(init.body);
      throw new Error('upstream timeout');
    },
  });

  const out = await failingConcierge.ask({ question: 'Help activate QV-MYSECRET-KEY123456' });
  assert.equal(out.ok, true);
  assert.equal(out.source, 'deterministic_kb_fallback');
  assert.ok(seenBody, 'LLM hook should have been invoked');
  const forwarded = JSON.stringify(seenBody);
  assert.equal(forwarded.includes('QV-MYSECRET-KEY123456'), false, 'raw QV key must never be sent to LLM');
  assert.equal(forwarded.includes('[REDACTED_ACCESS_KEY]'), true);
});

test('Support ticket queue redacts secrets before WAL persistence, validates Stripe IDs, enforces rate limits & admin auth', async () => {
  const tmp = makeTempDir('qveil-w134-tickets-');
  const walPath = path.join(tmp, 'tickets.jsonl');
  const webhookEvents = [];
  const adminKey = 'admin-token-9f8e7d6c5b4a';

  const concierge = createSupportConcierge({
    adminKey,
    ticketLogPath: walPath,
    escalateWebhookUrl: 'https://ops.example.invalid/hook',
    fetchFn: async (_url, init) => {
      webhookEvents.push(JSON.parse(init.body));
      return { ok: true, status: 200 };
    },
  });

  // Invalid Stripe session ID -> 400
  const badStripe = await concierge.submitTicket({
    category: 'refund_request',
    message: 'Refund please',
    stripeSessionId: 'not_a_stripe_session',
    ip: '198.51.100.10',
  });
  assert.equal(badStripe.ok, false);
  assert.equal(badStripe.statusCode, 400);

  // Over 2000 chars -> 400
  const tooLong = await concierge.submitTicket({
    message: 'x'.repeat(2001),
    ip: '198.51.100.10',
  });
  assert.equal(tooLong.ok, false);
  assert.equal(tooLong.statusCode, 400);

  // Valid refund ticket containing leaked secrets -> redacted BEFORE WAL & webhook
  const t1 = await concierge.submitTicket({
    message: 'Please refund cs_live_1234567890abcdef my key was QV-LEAKEDKEY-99998888 and sk_live_secret12345678',
    stripeSessionId: 'cs_live_1234567890abcdef',
    ip: '198.51.100.11',
  });
  assert.equal(t1.ok, true);
  assert.equal(t1.statusCode, 201);
  assert.equal(t1.ticket.category, 'refund_request');
  assert.equal(t1.ticket.redactedSecretCount, 2);
  assert.equal(t1.ticket.message.includes('QV-LEAKEDKEY-99998888'), false);
  assert.equal(t1.ticket.message.includes('sk_live_secret12345678'), false);
  assert.equal(t1.ticket.stripeSessionId, 'cs_live_1234567890abcdef');
  assert.equal(t1.ticket.refundEligibility.policyWindowDays, 30);

  const walContent = fs.readFileSync(walPath, 'utf8');
  assert.equal(walContent.includes('QV-LEAKEDKEY-99998888'), false);
  assert.equal(walContent.includes('sk_live_secret12345678'), false);
  assert.equal(walContent.includes(t1.ticket.ticketId), true);
  assert.equal(webhookEvents.length, 1);
  assert.equal(JSON.stringify(webhookEvents[0]).includes('QV-LEAKEDKEY-99998888'), false);

  // Rate limit: 5 tickets / 10 min per IP (t1 was #1 on .11 -> #2..#5 succeed, #6 returns 429)
  for (let i = 2; i <= 5; i++) {
    const okTicket = await concierge.submitTicket({ message: `Bug crash #${i}`, ip: '198.51.100.11' });
    assert.equal(okTicket.statusCode, 201);
    assert.equal(okTicket.ticket.category, 'bug_report');
  }
  const rateLimited = await concierge.submitTicket({ message: 'Ticket #6 should fail', ip: '198.51.100.11' });
  assert.equal(rateLimited.ok, false);
  assert.equal(rateLimited.statusCode, 429);
  assert.ok(rateLimited.retryAfterSec >= 1);

  // Admin auth: missing/wrong -> 403, valid -> 200
  assert.equal(concierge.listTickets({ adminHeader: '' }).statusCode, 403);
  assert.equal(concierge.listTickets({ adminHeader: 'wrong-key' }).statusCode, 403);
  const listed = concierge.listTickets({ adminHeader: adminKey });
  assert.equal(listed.ok, true);
  assert.equal(listed.statusCode, 200);
  assert.equal(listed.count, 5);

  // Reloading from WAL restores persisted tickets
  const reloaded = createSupportConcierge({ adminKey, ticketLogPath: walPath });
  assert.equal(reloaded.getTicketCount(), 5);

  // Fail-closed 503 when adminKey is unconfigured + bounded RAM cap
  const boundedConcierge = createSupportConcierge({ adminKey: '', maxTicketsInMemory: 3, ticketRateLimitMax: 10 });
  assert.equal(boundedConcierge.listTickets({ adminHeader: 'anything' }).statusCode, 503);
  for (let i = 1; i <= 5; i++) {
    const r = await boundedConcierge.submitTicket({
      message: `Issue #${i}`,
      contactRef: 'contact QV-CONTACTSECRET-1234',
      ip: '198.51.100.20',
    });
    assert.equal(r.statusCode, 201);
    assert.equal(r.ticket.contactRef.includes('QV-CONTACTSECRET-1234'), false);
  }
  assert.equal(boundedConcierge.getTicketCount(), 3);

  // Optional LLM success path (redacts both outbound prompt and inbound reply)
  const okLlmConcierge = createSupportConcierge({
    llmUrl: 'https://api.tsotchke.ai/v1/chat/completions',
    fetchFn: async () => ({
      ok: true,
      json: async () => ({ choices: [{ message: { content: 'Use qveil://activate?k=... and never share QV-LEAKEDREPLY-9999.' } }] }),
    }),
  });
  const llmOut = await okLlmConcierge.ask({ question: 'How do I activate?' });
  assert.equal(llmOut.source, 'llm_grounded');
  assert.equal(llmOut.answer.includes('QV-LEAKEDREPLY-9999'), false);

  fs.rmSync(tmp, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// 3. Discovery, SEO, Comparisons, UI Strict CSP & Zero-Hype Voice Lint over HTTP
// ---------------------------------------------------------------------------
test('HTTP routes serve /llms.txt, /llms-full.txt, /sitemap.xml, /robots.txt, /feed.xml, all 6 /compare/*, /support, /partners with valid MIME, CSP & 0 voice violations', async () => {
  const { lintMessagingVoice } = await loadGrowthStudio();
  const adminKey = 'http-admin-secret-wave134';
  const concierge = createSupportConcierge({
    adminKey,
    getLiveStatusFn: async () => ({ healthyCities: 7, wallMode: 'pass_or_invite' }),
  });
  const partnerStore = createPartnerStore();
  const { server, baseUrl } = await startWave134Server({
    concierge,
    partnerStore,
    adminKey,
    publicOrigin: 'https://workbench.tsotchke.net',
  });

  try {
    const discoveryEndpoints = [
      ['/llms.txt', 'text/plain'],
      ['/llms-full.txt', 'text/plain'],
      ['/sitemap.xml', 'application/xml'],
      ['/robots.txt', 'text/plain'],
      ['/feed.xml', 'application/atom+xml'],
    ];

    for (const [route, expectedMime] of discoveryEndpoints) {
      const resp = await fetch(`${baseUrl}${route}`);
      assert.equal(resp.status, 200, `expected 200 for ${route}`);
      assert.ok((resp.headers.get('content-type') || '').includes(expectedMime), `bad MIME on ${route}`);
      const body = await resp.text();
      assert.ok(body.length > 80, `${route} body too short`);
      const voice = lintMessagingVoice(body);
      assert.equal(voice.ok, true, `voice lint failed on ${route}: ${JSON.stringify(voice.violations)}`);
    }

    // All 6 comparison pages
    assert.deepEqual([...COMPARISON_SLUGS].sort(), ['mullvad', 'proton', 'signal', 'tor', 'twitch', 'wetransfer']);
    for (const slug of COMPARISON_SLUGS) {
      const resp = await fetch(`${baseUrl}/compare/${slug}`);
      assert.equal(resp.status, 200, `expected 200 for /compare/${slug}`);
      assert.ok((resp.headers.get('content-type') || '').includes('text/html'));
      assert.equal(resp.headers.get('content-security-policy'), STRICT_HTML_CSP);
      const html = await resp.text();
      assert.match(html, /"@type":"SoftwareApplication"/);
      assert.match(html, /href="\/support"/);
      assert.match(html, /href="\/partners"/);
      // No executable inline <script> (only ld+json allowed)
      assert.equal(/<script(?![^>]*type="application\/ld\+json")/i.test(html), false, `executable inline script found in /compare/${slug}`);
      const voice = lintMessagingVoice(html);
      assert.equal(voice.ok, true, `voice lint failed on /compare/${slug}: ${JSON.stringify(voice.violations)}`);
    }

    // Unknown comparison page -> 404
    const missingCmp = await fetch(`${baseUrl}/compare/nonexistent`);
    assert.equal(missingCmp.status, 404);

    // Support & Partner strict-CSP HTML + JS pages (ZERO inline script, 0 voice violations)
    for (const page of ['/support', '/partners']) {
      const resp = await fetch(`${baseUrl}${page}`);
      assert.equal(resp.status, 200, `expected 200 for ${page}`);
      assert.equal(resp.headers.get('content-security-policy'), STRICT_HTML_CSP);
      const html = await resp.text();
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(html), false, `inline script detected in ${page}`);
      assert.equal(/\son[a-z]+\s*=/i.test(html), false, `inline event handler detected in ${page}`);
      const voice = lintMessagingVoice(html);
      assert.equal(voice.ok, true, `voice lint failed on ${page}: ${JSON.stringify(voice.violations)}`);
    }
    for (const jsAsset of ['/support.js', '/partners.js']) {
      const resp = await fetch(`${baseUrl}${jsAsset}`);
      assert.equal(resp.status, 200);
      assert.ok((resp.headers.get('content-type') || '').includes('application/javascript'));
      const js = await resp.text();
      const voice = lintMessagingVoice(js);
      assert.equal(voice.ok, true, `voice lint failed on ${jsAsset}: ${JSON.stringify(voice.violations)}`);
    }

    // HTTP Support API roundtrip: ask -> ticket -> admin list
    const askResp = await fetch(`${baseUrl}/api/support/ask`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: 'How does Q-Veil Cast 95% split work?', includeLiveStatus: true }),
    });
    assert.equal(askResp.status, 200);
    const askJson = await askResp.json();
    assert.equal(askJson.ok, true);
    assert.equal(askJson.topic, 'cast');
    assert.equal(askJson.liveStatus.healthyCities, 7);

    const ticketResp = await fetch(`${baseUrl}/api/support/ticket`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ category: 'billing', message: 'Need invoice copy for QV-SHOULDBEREDACTED-1234' }),
    });
    assert.equal(ticketResp.status, 201);
    const ticketJson = await ticketResp.json();
    assert.equal(ticketJson.ticket.message.includes('QV-SHOULDBEREDACTED-1234'), false);

    const unauthTickets = await fetch(`${baseUrl}/api/support/tickets`);
    assert.equal(unauthTickets.status, 403);
    const authTickets = await fetch(`${baseUrl}/api/support/tickets`, {
      headers: { 'X-QVeil-Wall-Admin': adminKey },
    });
    assert.equal(authTickets.status, 200);
    const listJson = await authTickets.json();
    assert.equal(listJson.count, 1);
  } finally {
    await stopServer(server);
  }
});

// ---------------------------------------------------------------------------
// 4. Partner Portal Registration, Duplicate 409, XSS/SSRF Rejection, Hashed Token Auth
// ---------------------------------------------------------------------------
test('Partner Portal registers handles, rejects duplicates (409) & bad URLs (400), hashes QVP tokens, and gates /api/partners/stats', async () => {
  const tmp = makeTempDir('qveil-w134-partners-');
  const partnerLogPath = path.join(tmp, 'partners.jsonl');
  const partnerStore = createPartnerStore({ partnerLogPath });
  const { server, baseUrl } = await startWave134Server({ partnerStore });

  try {
    // Valid registration
    const regResp = await fetch(`${baseUrl}/api/partners/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        handle: 'LinuxPrivacyLab',
        payoutMethod: 'usdc_solana',
        payoutDest: 'So11111111111111111111111111111111111111112',
        channelUrl: 'https://linuxprivacylab.example.org/videos',
      }),
    });
    assert.equal(regResp.status, 201);
    const reg = await regResp.json();
    assert.equal(reg.ok, true);
    assert.equal(reg.refCode, 'linuxprivacylab');
    assert.ok(reg.partnerToken.startsWith('QVP-'));
    assert.equal(reg.referralUrl, 'https://vpn.tsotchke.net/?ref=linuxprivacylab#pricing');
    assert.equal(reg.dropReferralUrl, 'https://workbench.tsotchke.net/drop?ref=linuxprivacylab');
    assert.equal(reg.castReferralUrl, 'https://workbench.tsotchke.net/cast?ref=linuxprivacylab');
    assert.equal(reg.revSharePercent, 30);
    assert.equal(reg.viewerDiscountPercent, 20);
    assert.match(reg.embedWidgetHtml, /rel="noopener noreferrer"/);

    // WAL MUST store SHA-256 hash ONLY — never raw QVP token
    const walText = fs.readFileSync(partnerLogPath, 'utf8');
    assert.equal(walText.includes(reg.partnerToken), false, 'plaintext QVP token leaked to WAL!');
    assert.match(walText, /"tokenHash":"[0-9a-f]{64}"/);

    // Case-insensitive duplicate handle -> 409
    const dupResp = await fetch(`${baseUrl}/api/partners/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        handle: 'LINUXPRIVACYLAB',
        payoutMethod: 'pro_credits',
      }),
    });
    assert.equal(dupResp.status, 409);

    // Invalid / XSS / SSRF channel URLs -> 400
    const badUrls = [
      'javascript:alert(1)',
      'http://insecure.example.org',
      'https://127.0.0.1/admin',
      'https://localhost/secret',
      'https://169.254.169.254/latest/meta-data',
      'https://evil.example.org/"><script>alert(1)</script>',
    ];
    for (let i = 0; i < badUrls.length; i++) {
      const storeFresh = createPartnerStore();
      const res = storeFresh.registerPartner({
        handle: `badurl_${i}`,
        payoutMethod: 'pro_credits',
        channelUrl: badUrls[i],
        ip: `203.0.113.${i + 1}`,
      });
      assert.equal(res.ok, false, `expected rejection for URL ${badUrls[i]}`);
      assert.equal(res.statusCode, 400);
    }

    // Authenticated stats lookup -> 200
    const statsOk = await fetch(`${baseUrl}/api/partners/stats?handle=linuxprivacylab`, {
      headers: { 'X-QVeil-Partner-Token': reg.partnerToken },
    });
    assert.equal(statsOk.status, 200);
    const statsJson = await statsOk.json();
    assert.equal(statsJson.ok, true);
    assert.equal(statsJson.refCode, 'linuxprivacylab');
    assert.equal(statsJson.revSharePercent, 30);
    assert.equal(statsJson.payoutDestMasked, 'So11...1112');

    // Invalid or missing token -> 403
    const statsBad = await fetch(`${baseUrl}/api/partners/stats?handle=linuxprivacylab`, {
      headers: { 'X-QVeil-Partner-Token': 'QVP-invalid-token-value' },
    });
    assert.equal(statsBad.status, 403);
    const statsMissing = await fetch(`${baseUrl}/api/partners/stats?handle=linuxprivacylab`);
    assert.equal(statsMissing.status, 403);

    // Reload from WAL preserves SHA-256 auth
    const reloadedStore = createPartnerStore({ partnerLogPath });
    assert.equal(reloadedStore.getPartnerStats('linuxprivacylab', reg.partnerToken).statusCode, 200);
    assert.equal(reloadedStore.getPartnerStats('linuxprivacylab', 'QVP-wrong').statusCode, 403);

    // Rate limit: max 5 partner registrations / hour per IP (HTTP 429 + Retry-After)
    const rlStore = createPartnerStore({ rateLimitMax: 5 });
    const rlSrv = await startWave134Server({
      partnerStore: rlStore,
      staticFiles: { '/support': '<!doctype html><title>Custom Support</title>' },
    });
    try {
      for (let i = 1; i <= 5; i++) {
        const r = await fetch(`${rlSrv.baseUrl}/api/partners/register`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ handle: `creator_${i}`, payoutMethod: 'pro_credits' }),
        });
        assert.equal(r.status, 201);
      }
      const blocked = await fetch(`${rlSrv.baseUrl}/api/partners/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ handle: 'creator_6', payoutMethod: 'pro_credits' }),
      });
      assert.equal(blocked.status, 429);
      assert.ok(Number(blocked.headers.get('retry-after')) >= 1);

      // Invalid JSON body -> 400, staticFiles injection -> 200, HEAD -> 200 empty body
      const badJson = await fetch(`${rlSrv.baseUrl}/api/partners/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{not-valid-json',
      });
      assert.equal(badJson.status, 400);

      const customSupport = await fetch(`${rlSrv.baseUrl}/support`);
      assert.equal(customSupport.status, 200);
      assert.equal(await customSupport.text(), '<!doctype html><title>Custom Support</title>');

      const headLlms = await fetch(`${rlSrv.baseUrl}/llms.txt`, { method: 'HEAD' });
      assert.equal(headLlms.status, 200);
      assert.equal(await headLlms.text(), '');
    } finally {
      await stopServer(rlSrv.server);
    }
  } finally {
    await stopServer(server);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 5. Agent Growth Studio: Voice Linter, 8 Drafts & Safe-By-Default CLI Queue
// ---------------------------------------------------------------------------
test('scripts/agent_growth_studio.mjs enforces MESSAGING.md voice lint and builds 8 verified promotion drafts', async () => {
  const { lintMessagingVoice, buildPromotionPack } = await loadGrowthStudio();

  // Every banned hype word must fail lint
  const bannedHypeWords = [
    'revolutionary', 'game-changing', 'groundbreaking', 'unprecedented',
    'cutting-edge', 'paradigm', 'disruptive', 'unlock', 'supercharge', 'seamless',
  ];
  for (const word of bannedHypeWords) {
    const res = lintMessagingVoice(`Q-Veil is a ${word} privacy tool.`);
    assert.equal(res.ok, false, `lintMessagingVoice should reject hype word "${word}"`);
    assert.ok(res.violations.some((v) => v.type === 'hype'));
  }

  // Internal codenames & cloud jargon must fail lint
  for (const forbidden of ['tsotchke-chan', 'computer_mesh', 'OBLITERATUS', 'DARPA', 'railway.app', 'Cloudflare Workers']) {
    const res = lintMessagingVoice(`Powered internally by ${forbidden}.`);
    assert.equal(res.ok, false, `lintMessagingVoice should reject forbidden term "${forbidden}"`);
  }

  // Build all 8 drafts and verify every single one passes lintMessagingVoice
  const pack = buildPromotionPack({ creatorHandle: 'tech-reviewer', creatorName: 'Alex' });
  assert.equal(pack.draftCount, 8);
  assert.equal(pack.publishedExternally, false);
  const ids = pack.drafts.map((d) => d.id);
  assert.deepEqual(ids, [
    'show_hn',
    'reddit_localllama',
    'reddit_selfhosted',
    'reddit_privacy',
    'reddit_irc',
    'social_thread',
    'hf_model_card_cta',
    'creator_outreach',
  ]);
  for (const draft of pack.drafts) {
    const check = lintMessagingVoice(`${draft.title}\n${draft.body}`);
    assert.equal(check.ok, true, `draft ${draft.id} failed voice lint: ${JSON.stringify(check.violations)}`);
    assert.equal(draft.published, false);
    assert.equal(draft.status, 'pending_review');
  }

  // CLI smoke test: --mode draft-pack writes JSON + 8 Markdown files cleanly
  const outDir = makeTempDir('qveil-w134-growth-');
  try {
    const stdout = execFileSync(process.execPath, [GROWTH_STUDIO_PATH, '--mode', 'draft-pack', '--out', outDir], {
      encoding: 'utf8',
    });
    const cliResult = JSON.parse(stdout);
    assert.equal(cliResult.ok, true);
    assert.equal(cliResult.draftCount, 8);
    assert.equal(cliResult.publishedExternally, false);
    assert.equal(fs.existsSync(path.join(outDir, 'manifest.json')), true);
    for (const id of ids) {
      assert.equal(fs.existsSync(path.join(outDir, `${id}.md`)), true, `missing ${id}.md`);
    }

    // Fail-closed --publish without credentials exits non-zero (2)
    let publishFailed = false;
    try {
      execFileSync(process.execPath, [GROWTH_STUDIO_PATH, '--mode', 'draft-pack', '--out', outDir, '--publish'], {
        encoding: 'utf8',
        env: { ...process.env, QVEIL_GROWTH_PUBLISH_TOKEN: '', QVEIL_GROWTH_PUBLISH_ENDPOINT: '' },
        stdio: 'pipe',
      });
    } catch (err) {
      publishFailed = err.status === 2;
    }
    assert.equal(publishFailed, true, '--publish without credentials must fail closed with exit code 2');
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

// Sanity check that standalone render functions & KB topics pass voice lint and produce valid JSON-LD/XML
test('Standalone SEO/comparison renderers & KB topics pass MESSAGING.md voice lint and emit valid JSON-LD', async () => {
  const { lintMessagingVoice } = await loadGrowthStudio();
  const { KB_TOPICS } = require('../src/support_concierge');

  for (const topic of KB_TOPICS) {
    const check = lintMessagingVoice(`${topic.title}\n${topic.answer}`);
    assert.equal(check.ok, true, `KB topic ${topic.id} failed voice lint: ${JSON.stringify(check.violations)}`);
  }

  assert.match(renderLlmsTxt('https://workbench.tsotchke.net'), /X25519 \+ HQC-256 \+ ML-KEM-1024/);
  assert.match(renderLlmsFullTxt('https://workbench.tsotchke.net'), /Ed25519 \+ SLH-DSA \+ ML-DSA-87/);
  assert.match(renderSitemapXml('https://workbench.tsotchke.net'), /<urlset xmlns="http:\/\/www\.sitemaps\.org\/schemas\/sitemap\/0\.9">/);
  assert.match(renderRobotsTxt('https://workbench.tsotchke.net'), /Sitemap: https:\/\/workbench\.tsotchke\.net\/sitemap\.xml/);
  assert.match(renderAtomFeedXml('https://workbench.tsotchke.net'), /<feed xmlns="http:\/\/www\.w3\.org\/2005\/Atom">/);
  assert.equal(renderComparisonPage('unknown-slug', 'https://workbench.tsotchke.net'), null);

  for (const slug of COMPARISON_SLUGS) {
    const html = renderComparisonPage(slug, 'https://workbench.tsotchke.net');
    const ldMatch = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/);
    assert.ok(ldMatch, `missing JSON-LD in /compare/${slug}`);
    const parsed = JSON.parse(ldMatch[1]);
    assert.equal(parsed['@type'], 'SoftwareApplication');
    assert.equal(parsed.offers.length, 2);
  }
});
