#!/usr/bin/env node
/**
 * Q-Veil Autonomous Agent Growth Studio (`scripts/agent_growth_studio.mjs`)
 *
 * - Enforces Tsotchke MESSAGING.md voice & sanitization rules via `lintMessagingVoice(text)`.
 * - Builds 8 verified, zero-hype promotion artifacts grounded in live telemetry.
 * - Safe-by-default queue: writes drafts to disk as structured JSON + Markdown;
 *   NEVER publishes externally unless `--publish` AND operator API credentials are provided.
 */

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const BANNED_HYPE_PATTERNS = Object.freeze([
  { rule: 'hype:revolutionary', re: /\brevolutionary\b/gi },
  { rule: 'hype:game-changing', re: /\bgame[- ]changing\b/gi },
  { rule: 'hype:groundbreaking', re: /\bgroundbreaking\b/gi },
  { rule: 'hype:unprecedented', re: /\bunprecedented\b/gi },
  { rule: 'hype:cutting-edge', re: /\bcutting[- ]edge\b/gi },
  { rule: 'hype:paradigm', re: /\bparadigm\b/gi },
  { rule: 'hype:disruptive', re: /\bdisruptive\b/gi },
  { rule: 'hype:unlock', re: /\bunlock(?:s|ed|ing)?\b/gi },
  { rule: 'hype:supercharge', re: /\bsupercharg(?:e|es|ed|ing)\b/gi },
  { rule: 'hype:seamless', re: /\bseamless(?:ly)?\b/gi },
]);

export const BANNED_INTERNAL_PATTERNS = Object.freeze([
  { rule: 'internal:proposal_framing', re: /\b(DARPA|AIQ|ANSR|ML2P|QBI|HARQ)\b|DARPA-P[AS]-/gi },
  { rule: 'internal:trl_rating', re: /\bTRL\b|technology readiness level/gi },
  { rule: 'internal:packet_id', re: /\bTSK-(INFO|DARPA)\b/g },
  { rule: 'internal:icc_bus', re: /\bICC\b|infinite[_ ]context[_ ]coder|coordination bus/gi },
  { rule: 'internal:fleet_host', re: /computer_mesh|(?<!(?:polytope|phase) )\bAtlas\b|\bEnki\b|old-donkey|cosbox|\bxavier\b(?! initiali[sz]ation)|jack-blupc/gi },
  { rule: 'internal:private_project', re: /tsotchke-chan|tsotchke[-_]private|tsotchke[-_]intimate|infinite[-_]jest|quantum_blockchain|\bmothra\b/gi },
  { rule: 'internal:private_ml', re: /GeoRefine Internal|\buncensor\w*\b|refusal[- ](?:direction|calibrat\w*|behaviou?r)|abliterat\w*|OBLITERATUS/gi },
  { rule: 'internal:metrics', re: /Heart scheduler/gi },
  { rule: 'cloud:jargon', re: /\brailway\.app\b|RAILWAY_ENVIRONMENT|\bCloudflare Workers\b|\bHeroku\b|\bRender\.com\b|\bFly\.io\b|\bVercel\b|\bEC2\b|\bS3 bucket\b|\bkube-system\b|\bus-east-1\b/gi },
]);

export function lintMessagingVoice(text) {
  const input = String(text == null ? '' : text);
  const violations = [];

  for (const { rule, re } of BANNED_HYPE_PATTERNS) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(input)) !== null) {
      violations.push({ type: 'hype', match: m[0], rule, index: m.index });
    }
  }
  for (const { rule, re } of BANNED_INTERNAL_PATTERNS) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(input)) !== null) {
      violations.push({
        type: rule.startsWith('cloud:') ? 'cloud_jargon' : 'internal_codename',
        match: m[0],
        rule,
        index: m.index,
      });
    }
  }

  return {
    ok: violations.length === 0,
    violationCount: violations.length,
    violations,
  };
}

export const DEFAULT_TELEMETRY = Object.freeze({
  version: '1.6.9',
  citiesCount: 7,
  countriesCount: 6,
  cities: ['Montreal', 'Zurich', 'Tokyo', 'Amsterdam', 'Stockholm', 'New York', 'San Jose'],
  z3UnsatCount: 16,
  z3TotalCount: 16,
  proPriceUsd: 7,
  sovereignPriceUsd: 19,
  refundWindowDays: 30,
  creatorSharePercent: 95,
  platformFeePercent: 5,
  partnerRevSharePercent: 30,
  viewerDiscountPercent: 20,
  vpnOrigin: 'https://vpn.tsotchke.net',
  workbenchOrigin: 'https://workbench.tsotchke.net',
  repoUrl: 'https://github.com/Tsotchke-Corporation/tsotchke-workbench',
  creatorHandle: 'privacy-creator',
  creatorName: 'Creator',
});

export function buildPromotionPack(customTelemetry = {}) {
  const t = { ...DEFAULT_TELEMETRY, ...(customTelemetry || {}) };
  const cityList = Array.isArray(t.cities) && t.cities.length > 0 ? t.cities.join(', ') : DEFAULT_TELEMETRY.cities.join(', ');
  const wb = String(t.workbenchOrigin || DEFAULT_TELEMETRY.workbenchOrigin).replace(/\/+$/, '');
  const vpn = String(t.vpnOrigin || DEFAULT_TELEMETRY.vpnOrigin).replace(/\/+$/, '');
  const handle = String(t.creatorHandle || DEFAULT_TELEMETRY.creatorHandle).replace(/[^A-Za-z0-9_-]/g, '') || 'privacy-creator';
  const partnerLink = `${vpn}/?ref=${encodeURIComponent(handle)}#pricing`;

  const rawDrafts = [
    {
      id: 'show_hn',
      channel: 'Hacker News (Show HN)',
      title: `Show HN: Q-Veil v${t.version} – Zero-account PQ VPN, Drop, Whisper, Cast, and Z3 16/16 proofs`,
      targetUrl: `${wb}/`,
      tags: ['show-hn', 'post-quantum', 'privacy', 'formal-verification'],
      body: [
        `We built Q-Veil v${t.version} and published the wire specification, Go/WASM reference code, and formal models at ${t.repoUrl}.`,
        '',
        'What is implemented and verifiable today:',
        `- Triple-hybrid KEM: X25519 + HQC-256 + ML-KEM-1024 (combining classical ECDH, code-based NIST IR 8545 HQC-256, and lattice FIPS-203 ML-KEM-1024 so a break in any single family does not compromise confidentiality).`,
        `- Triple-family signatures: Ed25519 + SLH-DSA + ML-DSA-87.`,
        `- Zero accounts via RFC 9474 RSA blind-signed passes: Stripe checkout ($${t.proPriceUsd}/mo Pro or $${t.sovereignPriceUsd}/mo Sovereign, ${t.refundWindowDays}-day Stripe refund policy) is cryptographically decoupled from tunnel and workbench usage.`,
        `- Machine-checked proofs: Z3 ${t.z3UnsatCount}/${t.z3TotalCount} unsat (formal/qip01_qveil_z3_proof.smt2) and INRIA ProVerif 2.05 (formal/qip01_qveil.pv).`,
        `- Infrastructure: ${t.citiesCount} bare-metal cities across ${t.countriesCount} countries (${cityList}), plus 1-command self-hosted BYO Docker qveil-node.`,
        `- Bundled tools: 3-hop .qveil PQ-Tor, Whisper uniform 4096-byte RAM-only dead-drop messenger, 50 GB E2E browser Drop (OPFS worker), loopback qveil-ircd (+QV1 E2EE), and Cast (${t.creatorSharePercent}% creator / ${t.platformFeePercent}% platform split).`,
        '',
        `Technical comparisons: ${wb}/compare/mullvad · Machine-readable index: ${wb}/llms.txt`,
      ].join('\n'),
    },
    {
      id: 'reddit_localllama',
      channel: 'Reddit r/LocalLLaMA',
      title: 'Offline-verifiable PyTorch handoff drill (H0), Eshkol WASM verifiers, and zero-tracking local hyperbolic feed ranking',
      targetUrl: `${wb}/cast`,
      tags: ['LocalLLaMA', 'verifiable-compute', 'wasm', 'privacy'],
      body: [
        `Sharing two open tools from Tsotchke Workbench (${wb}) built for local ML engineers who want verifiable artifacts and zero telemetry:`,
        '',
        '1. PyTorch H0 Model Handoff Drill (`python3 bin/handoff_drill.py --smoke --json`): checks checkpoints for weights-only export traps, split tied parameters, positional optimizer-group swaps, and stale data cursors in under 2 seconds on CPU.',
        '2. Client-side compiled Eshkol WASM verifiers + Moonlab PQC WASM (`public/wasm/`): verify Proof-of-Useful-Compute (PUC) receipts and post-quantum signatures locally in Node or the browser without trusting a remote server.',
        `3. Q-Veil Cast on-device Poincaré-ball curved-geometry feed lens (${wb}/cast): ranks signed live channels locally in browser RAM with zero behavioral profiling, paired with a ${t.creatorSharePercent}% creator / ${t.platformFeePercent}% platform blind-credit PPV split.`,
        '4. Private ZK-AI & x402/MCP blind-credit entitlements backed by RFC 9474 blind-signed passes.',
        '',
        `Source & reproducible tests (zero npm install): ${t.repoUrl}`,
      ].join('\n'),
    },
    {
      id: 'reddit_selfhosted',
      channel: 'Reddit r/selfhosted',
      title: `Self-host your own post-quantum relay + Whisper dead-drop node in one Docker Compose command (qveil-node v${t.version})`,
      targetUrl: `${wb}/whisper`,
      tags: ['selfhosted', 'docker', 'privacy', 'post-quantum'],
      body: [
        `We packaged a hardened single-container BYO Q-Veil node (read-only rootfs, cap_drop: ALL, no-new-privileges) so you can run your own post-quantum relay and Whisper dead-drop mailbox on any VPS:`,
        '',
        '```bash',
        'QVEIL_PUBLIC_HOST=my-vps.example.com \\',
        '  docker compose -f deploy/docker/docker-compose.qveil-node.yml up -d',
        'docker compose -f deploy/docker/docker-compose.qveil-node.yml logs qveil-node | grep "qveil-node://"',
        '```',
        '',
        'Key specs:',
        '- Triple-hybrid X25519 + HQC-256 + ML-KEM-1024 key exchange and Ed25519 + SLH-DSA + ML-DSA-87 verification.',
        '- Whisper uses uniform 4096-byte RAM-only burn-on-fetch dead-drop cells with zero phone number or email signup.',
        `- Pair clients by importing the \`qveil-node://...\` URI, or combine with the ${t.citiesCount}-city bare-metal fleet across ${t.countriesCount} countries (${cityList}).`,
        '',
        `Compose file & docs: ${t.repoUrl}/tree/main/deploy/docker`,
        `Support & troubleshooting: ${wb}/support`,
      ].join('\n'),
    },
    {
      id: 'reddit_privacy',
      channel: 'Reddit r/privacy',
      title: `Q-Veil v${t.version}: RFC 9474 blind-signed VPN passes, triple-hybrid PQC (X25519 + HQC-256 + ML-KEM-1024), and Z3 16/16 formal proofs`,
      targetUrl: `${wb}/compare/mullvad`,
      tags: ['privacy', 'vpn', 'post-quantum', 'tor'],
      body: [
        'Two hard privacy problems in VPNs are payment-to-traffic correlation and long-term harvest-now-decrypt-later risk against single-family post-quantum lattices.',
        '',
        `How Q-Veil v${t.version} addresses both with verifiable code (${t.repoUrl}):`,
        '- Zero accounts: clients mint RFC 9474 RSA blind-signed passes locally so Stripe checkout cannot be linked to active sessions.',
        '- Zero-lattice SPOF: ephemeral X25519 + code-based HQC-256 + lattice ML-KEM-1024 key exchange, plus Ed25519 + SLH-DSA + ML-DSA-87 signatures.',
        `- Formal verification: Z3 ${t.z3UnsatCount}/${t.z3TotalCount} unsat theorems and INRIA ProVerif 2.05 models checked in CI.`,
        `- Network: ${t.citiesCount} bare-metal cities across ${t.countriesCount} countries (${cityList}) with a 3-hop .qveil PQ-Tor onion toggle.`,
        `- Transparent pricing: $${t.proPriceUsd}/mo Pro or $${t.sovereignPriceUsd}/mo Sovereign with a ${t.refundWindowDays}-day Stripe refund policy.`,
        '',
        `Side-by-side comparisons: ${wb}/compare/mullvad | ${wb}/compare/proton | ${wb}/compare/signal | ${wb}/compare/tor`,
      ].join('\n'),
    },
    {
      id: 'reddit_irc',
      channel: 'Reddit r/irc',
      title: 'qveil-ircd + qveil-tui: Loopback-only post-quantum IRC bouncer with +QV1 AES-256-GCM channel encryption and .qveil hidden servers',
      targetUrl: `${wb}/support`,
      tags: ['irc', 'encryption', 'tui', 'post-quantum'],
      body: [
        'Built a loopback-only IRC bouncer (`qveil-ircd`, bound strictly to `127.0.0.1:6667`) and terminal client (`qveil-tui`, runs on Node 24+ or Deno) for encrypted channels over clearnet IRC or `.qveil` hidden IRCd servers.',
        '',
        'Quick start:',
        '```bash',
        'go run ./cmd/qveil-ircd -listen 127.0.0.1:6667 -upstream irc.libera.chat:6697 -socks 127.0.0.1:1080',
        'node apps/qveil-tui/main.ts --irc 127.0.0.1:6667 --nick alice',
        '```',
        '',
        'Inside any connected client:',
        '- `/qveil encrypt #channel <pin>` enables AES-256-GCM + HKDF-SHA3-256 `+QV1` framing locally (secrets never leave loopback).',
        '- `/qveil rotate #channel` forward-ratchets the channel epoch.',
        '- `/3hop` and `/vdns` inspect 3-hop PQ onion mode and `.qveil` virtual DNS (`10.88.64.0/18`).',
        '',
        `Code and tests: ${t.repoUrl}/tree/main/apps/qveil-tui`,
      ].join('\n'),
    },
    {
      id: 'social_thread',
      channel: 'X / Bluesky / Mastodon / Nostr Technical Thread',
      title: `Q-Veil v${t.version} Technical Thread (6 Posts)`,
      targetUrl: `${vpn}/#pricing`,
      tags: ['post-quantum', 'privacy', 'open-source', 'creators'],
      body: [
        `1/6 Q-Veil v${t.version} ships a single zero-account privacy suite: bare-metal VPN, .qveil 3-hop PQ-Tor, Whisper messenger, 50 GB browser Drop, Cast live streams, loopback PQ-IRC, and BYO Docker nodes. Spec + code: ${t.repoUrl}`,
        '',
        '2/6 Key exchange combines three independent assumptions: X25519 + code-based HQC-256 + lattice ML-KEM-1024, paired with Ed25519 + SLH-DSA + ML-DSA-87 signatures. No single-family lattice point of failure.',
        '',
        `3/6 Formal models are checked in the public repo: Z3 ${t.z3UnsatCount}/${t.z3TotalCount} unsat (Theorems 1A-12C) and INRIA ProVerif 2.05. Entitlements use RFC 9474 RSA blind-signed passes so billing never links to network sessions.`,
        '',
        `4/6 Fleet footprint: ${t.citiesCount} bare-metal cities across ${t.countriesCount} countries (${cityList}) — or run your own hardened Docker node with \`docker compose -f deploy/docker/docker-compose.qveil-node.yml up -d\`.`,
        '',
        `5/6 Q-Veil Cast (${wb}/cast) pays creators an exact ${t.creatorSharePercent}% creator / ${t.platformFeePercent}% platform split on blind-credit PPV and tips, with Ed25519 + ML-DSA-87 channel signatures and an on-device Poincaré-ball feed lens (zero server tracking).`,
        '',
        `6/6 Plans: $${t.proPriceUsd}/mo Pro, $${t.sovereignPriceUsd}/mo Sovereign (${t.refundWindowDays}-day Stripe refund policy). Creators can register a zero-PII ${t.partnerRevSharePercent}% recurring partner link (${t.viewerDiscountPercent}% viewer discount) at ${wb}/partners.`,
      ].join('\n'),
    },
    {
      id: 'hf_model_card_cta',
      channel: 'Hugging Face Model Card CTA Snippet',
      title: 'Verifiable Checkpoint Handoff & Q-Veil Transport CTA',
      targetUrl: `${wb}/`,
      tags: ['huggingface', 'model-card', 'reproducibility'],
      body: [
        '## Reproducible Handoff & Private Transport',
        '',
        `- **Verify PyTorch training handoffs locally (<2s CPU):** \`python3 bin/handoff_drill.py --inspect checkpoint.pt --json\` ([tsotchke-workbench](${t.repoUrl}))`,
        `- **Transfer large model weights E2E encrypted (up to 50 GB browser OPFS):** [Q-Veil Drop](${wb}/drop) — \`X25519 + HQC-256 + ML-KEM-1024\`, 6-digit Pairing PIN, zero recipient account.`,
        `- **Private inference & bare-metal PQ VPN:** [Q-Veil](${vpn}/#pricing) ($${t.proPriceUsd}/mo Pro · $${t.sovereignPriceUsd}/mo Sovereign · RFC 9474 blind passes · Z3 ${t.z3UnsatCount}/${t.z3TotalCount} unsat proofs).`,
        `- **AI/Agent Index:** [${wb}/llms.txt](${wb}/llms.txt)`,
      ].join('\n'),
    },
    {
      id: 'creator_outreach',
      channel: 'Privacy & Linux Creator Outreach Template',
      title: `Review Key + ${t.partnerRevSharePercent}% Recurring Zero-PII Partner Invite for ${t.creatorName}`,
      targetUrl: `${wb}/partners`,
      tags: ['outreach', 'creators', 'linux', 'privacy', 'partner-program'],
      body: [
        `Hi ${t.creatorName},`,
        '',
        `We follow your coverage of Linux, self-hosting, and privacy tooling and wanted to share a complimentary Q-Veil Sovereign review key ($${t.sovereignPriceUsd}/mo tier) with zero sponsorship strings attached.`,
        '',
        'Concrete items worth inspecting or stress-testing on camera:',
        `- Wire protocol & formal proofs: X25519 + HQC-256 + ML-KEM-1024, Ed25519 + SLH-DSA + ML-DSA-87, Z3 ${t.z3UnsatCount}/${t.z3TotalCount} unsat, and INRIA ProVerif 2.05 (${t.repoUrl}).`,
        `- Zero-account RFC 9474 blind passes across ${t.citiesCount} bare-metal cities in ${t.countriesCount} countries (${cityList}), plus 1-command self-hosted Docker \`qveil-node\`.`,
        `- Q-Veil Drop (50 GB E2E browser transfers with 6-digit Pairing PIN), Whisper (4096-byte RAM-only dead-drop cells), loopback PQ-IRC (\`qveil-ircd\` / \`qveil-tui\`), and Q-Veil Cast (${t.creatorSharePercent}% creator / ${t.platformFeePercent}% platform split).`,
        '',
        `If you decide to cover Q-Veil and want a reader/viewer link, our self-service Zero-PII Partner Portal (${wb}/partners) issues an instant \`?ref=\` handle (example: ${partnerLink}) with:`,
        `- ${t.partnerRevSharePercent}% recurring partner rev-share (USDC on Solana, Stripe Connect, SPL, or Pro Credits)`,
        `- ${t.viewerDiscountPercent}% discount for your audience (plus our standard ${t.refundWindowDays}-day Stripe refund policy)`,
        '- Zero cookies, zero email signup, and SHA-256 hashed dashboard tokens.',
        '',
        `Side-by-side technical tables for reference: ${wb}/compare/mullvad and ${wb}/compare/signal.`,
        'Reply if you would like a Sovereign review key issued.',
      ].join('\n'),
    },
  ];

  const drafts = rawDrafts.map((draft) => {
    const voiceCheck = lintMessagingVoice(`${draft.title}\n${draft.body}`);
    if (!voiceCheck.ok) {
      const summary = voiceCheck.violations.map((v) => `${v.rule}("${v.match}")`).join(', ');
      throw new Error(`Messaging voice lint failed for draft "${draft.id}": ${summary}`);
    }
    return {
      ...draft,
      status: 'pending_review',
      published: false,
      voiceCheck,
    };
  });

  return {
    schemaVersion: 'qveil.growth_pack/v1',
    generatedAt: new Date().toISOString(),
    safeMode: 'review_queue_only',
    publishedExternally: false,
    telemetry: t,
    draftCount: drafts.length,
    drafts,
  };
}

export function writePromotionPack(outDir, telemetry = {}) {
  const pack = buildPromotionPack(telemetry);
  fs.mkdirSync(outDir, { recursive: true });
  const manifestPath = path.join(outDir, 'manifest.json');
  fs.writeFileSync(manifestPath, JSON.stringify(pack, null, 2) + '\n', 'utf8');

  const writtenFiles = [manifestPath];
  for (const draft of pack.drafts) {
    const mdPath = path.join(outDir, `${draft.id}.md`);
    const md = [
      `# ${draft.title}`,
      '',
      `- Channel: ${draft.channel}`,
      `- Target URL: ${draft.targetUrl}`,
      `- Status: ${draft.status}`,
      `- Voice Lint: PASS (0 violations)`,
      '',
      draft.body,
      '',
    ].join('\n');
    fs.writeFileSync(mdPath, md, 'utf8');
    writtenFiles.push(mdPath);
  }
  return { pack, manifestPath, writtenFiles };
}

function parseArgs(argv) {
  const out = { mode: 'draft-pack', outDir: '', file: '', publish: false, telemetryFile: '' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--mode' && argv[i + 1]) { out.mode = argv[++i]; continue; }
    if (a === '--out' && argv[i + 1]) { out.outDir = argv[++i]; continue; }
    if (a === '--file' && argv[i + 1]) { out.file = argv[++i]; continue; }
    if (a === '--telemetry' && argv[i + 1]) { out.telemetryFile = argv[++i]; continue; }
    if (a === '--publish') { out.publish = true; continue; }
  }
  return out;
}

export async function runCli(argv = process.argv.slice(2), env = process.env) {
  const args = parseArgs(argv);

  if (args.mode === 'lint') {
    if (!args.file) throw new Error('--file <path> is required for --mode lint');
    const content = fs.readFileSync(args.file, 'utf8');
    const res = lintMessagingVoice(content);
    process.stdout.write(JSON.stringify({ file: args.file, ...res }, null, 2) + '\n');
    return res.ok ? 0 : 1;
  }

  if (args.mode !== 'draft-pack') {
    throw new Error(`Unsupported --mode "${args.mode}" (expected draft-pack or lint)`);
  }

  let telemetry = {};
  if (args.telemetryFile) {
    telemetry = JSON.parse(fs.readFileSync(args.telemetryFile, 'utf8'));
  }

  const targetDir = args.outDir || path.join(process.cwd(), 'dist', 'growth-queue');
  const { pack, manifestPath, writtenFiles } = writePromotionPack(targetDir, telemetry);

  if (args.publish) {
    const token = String(env.QVEIL_GROWTH_PUBLISH_TOKEN || '').trim();
    const endpoint = String(env.QVEIL_GROWTH_PUBLISH_ENDPOINT || '').trim();
    if (!token || !endpoint) {
      process.stderr.write(
        'Refusing external publish: set QVEIL_GROWTH_PUBLISH_TOKEN and QVEIL_GROWTH_PUBLISH_ENDPOINT to authorize external posting.\n'
      );
      return 2;
    }
    const resp = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(pack),
    });
    if (!resp.ok) {
      process.stderr.write(`External publish failed with HTTP ${resp.status}\n`);
      return 1;
    }
  }

  process.stdout.write(JSON.stringify({
    ok: true,
    mode: args.mode,
    publishedExternally: Boolean(args.publish),
    draftCount: pack.draftCount,
    manifestPath,
    writtenFilesCount: writtenFiles.length,
  }, null, 2) + '\n');
  return 0;
}

const isDirectEntry = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isDirectEntry) {
  runCli().then((code) => { process.exitCode = code; }).catch((err) => {
    process.stderr.write(`${err && err.message ? err.message : String(err)}\n`);
    process.exitCode = 1;
  });
}
