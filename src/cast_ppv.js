'use strict';

/**
 * Q-Veil Cast Phase 1 — Creator-Sovereign PPV Streaming & Blind-Credit Engine (`src/cast_ppv.js`)
 *
 * - Strict creator Ed25519 signature verification over canonical channel payloads
 * - Blind-Credit PPV unlock & anonymous tips with SHA-256 nullifier replay prevention
 * - Exact integer 95% creator / 5% platform fee split (zero float drift)
 * - Room-scoped signed `castTicket` tokens for unlocked broadcast viewers
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { canonicalJson } = require('./card');

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const CHANNEL_ID_RE = /^[a-zA-Z0-9_-]{3,64}$/;
const CAST_ROOM_ID_RE = /^cast-[a-z0-9_-]{4,64}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX128_RE = /^[0-9a-f]{128}$/;
const CREATOR_SHARE_BPS = 9500;
const PLATFORM_FEE_BPS = 500;
const DEFAULT_TICKET_TTL_SEC = 4 * 60 * 60;
const MAX_CHANNELS = 512;
const MAX_RECENT_TIPS = 50;
const DEFAULT_MAX_SPENT_NULLIFIERS = 100_000;

const sha256Hex = (input) => crypto.createHash('sha256').update(input).digest('hex');

function timingSafeStrEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

function splitPayout95_5(grossCredits) {
  if (!Number.isSafeInteger(grossCredits) || grossCredits < 0) {
    throw new Error('grossCredits must be a non-negative safe integer');
  }
  const grossBig = BigInt(grossCredits);
  const feeBig = (grossBig * BigInt(PLATFORM_FEE_BPS)) / 10000n;
  const creatorBig = grossBig - feeBig;
  return {
    grossCredits,
    creatorNetCredits: Number(creatorBig),
    platformFeeCredits: Number(feeBig),
    creatorShareBps: CREATOR_SHARE_BPS,
    platformFeeBps: PLATFORM_FEE_BPS,
  };
}

function sanitizeDropPackUrl(raw) {
  if (raw === undefined || raw === null || raw === '') return '';
  if (typeof raw !== 'string') return null;
  const t = raw.trim();
  if (!t) return '';
  if (t.length > 1024) return null;
  if (t.startsWith('/drop#') || t.startsWith('/drop?') || t === '/drop') return t;
  try { return new URL(t).protocol === 'https:' ? t : null; } catch { return null; }
}

function sanitizeTags(raw) {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw) || raw.length > 12) return null;
  const out = [];
  for (const t of raw) {
    if (typeof t !== 'string') return null;
    const clean = t.trim().toLowerCase().slice(0, 32);
    if (!clean) continue;
    if (!/^[a-z0-9_+./ -]+$/.test(clean)) return null;
    out.push(clean);
  }
  return out;
}

function normalizeTopicVector(raw) {
  if (raw === undefined || raw === null) return null;
  if (!Array.isArray(raw)) return undefined;
  if (raw.length === 0) return null;
  if (raw.length > 64) return undefined;
  const out = [];
  for (let i = 0; i < Math.min(raw.length, 4); i++) {
    const n = Number(raw[i]);
    if (!Number.isFinite(n)) return undefined;
    out.push(n);
  }
  return out;
}

function canonicalChannelPayload(ch) {
  const normVec = normalizeTopicVector(ch.topicVector);
  return `qveil-cast-channel-v2:${canonicalJson({
    channelId: String(ch.channelId || '').trim(),
    title: String(ch.title || '').trim(),
    creatorName: String(ch.creatorName || '').trim(),
    broadcasterPubKeyHex: String(ch.broadcasterPubKeyHex || '').trim().toLowerCase(),
    ticketCredits: ch.ticketCredits,
    mediaCodec: String(ch.mediaCodec || '').trim(),
    dropPackUrl: String(ch.dropPackUrl || '').trim(),
    tags: Array.isArray(ch.tags) ? ch.tags.map((t) => String(t).trim().toLowerCase()) : [],
    roomId: String(ch.roomId || '').trim(),
    description: typeof ch.description === 'string' ? ch.description.trim().slice(0, 500) : '',
    live: ch.live !== false,
    topicVector: normVec === undefined ? null : normVec,
    seq: Number.isSafeInteger(ch.seq) ? ch.seq : 0,
  })}`;
}

function toPublicChannel(ch) {
  const { signatureHex: _omitSig, ...rest } = ch;
  return {
    ...rest,
    provenanceVerified: true,
  };
}

function signChannelPayload(channelFields, ed25519PrivateKey) {
  return crypto.sign(null, Buffer.from(canonicalChannelPayload(channelFields), 'utf8'), ed25519PrivateKey).toString('hex');
}

function verifyChannelSignature(channelFields, signatureHex) {
  const pubHex = String(channelFields.broadcasterPubKeyHex || '').trim().toLowerCase();
  const sigHex = String(signatureHex || '').trim().toLowerCase();
  if (!HEX64_RE.test(pubHex) || !HEX128_RE.test(sigHex)) {
    return { ok: false, error: 'broadcasterPubKeyHex (64 hex) and signatureHex (128 hex) required' };
  }
  try {
    const pubKey = crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubHex, 'hex')]), format: 'der', type: 'spki' });
    const ok = crypto.verify(null, Buffer.from(canonicalChannelPayload(channelFields), 'utf8'), pubKey, Buffer.from(sigHex, 'hex'));
    if (!ok) return { ok: false, error: 'Creator Ed25519 channel provenance signature verification failed' };
    return { ok: true, keyFingerprint: sha256Hex(Buffer.from(pubHex, 'hex')).slice(0, 16) };
  } catch {
    return { ok: false, error: 'Malformed Ed25519 public key or signature' };
  }
}

function createCastStore(options = {}) {
  const rawSecret = options.castTicketSecret ?? options.wallSecret ?? process.env.QVEIL_WALL_SECRET ?? options.relayMacSecret ?? process.env.QVEIL_RELAY_MAC_SECRET;
  const secretBuf = rawSecret
    ? (Buffer.isBuffer(rawSecret) ? rawSecret : Buffer.from(String(rawSecret), 'utf8'))
    : crypto.randomBytes(32);
  const ticketKey = crypto.createHash('sha256').update('qveil-cast-ticket-v1:', 'utf8').update(secretBuf).digest();

  const issuerUrl = String(options.issuerUrl ?? process.env.QVEIL_ISSUER_URL ?? '').trim().replace(/\/+$/, '');
  const wallIssuerSecret = String(options.wallIssuerSecret ?? process.env.QVEIL_WALL_SHARED_SECRET ?? process.env.QVEIL_WALL_SECRET ?? '').trim();
  const verifyCreditFn = typeof options.verifyCreditFn === 'function' ? options.verifyCreditFn : null;
  const ticketTtlSec = Number.isSafeInteger(options.castTicketTtlSec) && options.castTicketTtlSec > 0 ? options.castTicketTtlSec : DEFAULT_TICKET_TTL_SEC;
  const maxSpentNullifiers = Number.isSafeInteger(options.maxSpentNullifiers) && options.maxSpentNullifiers > 0
    ? options.maxSpentNullifiers
    : DEFAULT_MAX_SPENT_NULLIFIERS;
  const walPath = String(options.castWalPath ?? options.walPath ?? process.env.QVEIL_CAST_WAL_PATH ?? '').trim();
  const nowMsFn = typeof options.castNowMs === 'function' ? options.castNowMs : Date.now;
  const nowSec = () => Math.floor(nowMsFn() / 1000);

  const channels = new Map();
  const roomToChannel = new Map();
  const payouts = new Map();
  const spentNullifiers = new Set();
  const pendingNullifiers = new Set();

  function loadNullifierWal() {
    if (!walPath) return;
    try {
      if (!fs.existsSync(walPath)) return;
      const lines = fs.readFileSync(walPath, 'utf8').split('\n');
      for (const line of lines) {
        const hex = line.trim().toLowerCase();
        if (HEX64_RE.test(hex) && spentNullifiers.size < maxSpentNullifiers) {
          spentNullifiers.add(hex);
        }
      }
    } catch {}
  }

  function appendNullifierWal(nullifiers) {
    if (!walPath || !nullifiers.length) return;
    try {
      const dir = path.dirname(walPath);
      if (dir && !fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      fs.appendFileSync(walPath, `${nullifiers.join('\n')}\n`, { mode: 0o600 });
    } catch {}
  }

  loadNullifierWal();

  function signCastTicket({ channelId, roomId, ttlSec = ticketTtlSec }) {
    const iat = nowSec();
    const exp = iat + Math.max(60, Math.floor(ttlSec));
    const ticketId = 'ct-' + crypto.randomBytes(10).toString('hex');
    const p = Buffer.from(JSON.stringify({ v: 1, kind: 'cast_ticket', ticketId, channelId, roomId, iat, exp }), 'utf8').toString('base64url');
    const m = crypto.createHmac('sha256', ticketKey).update(p, 'utf8').digest('base64url');
    return { castTicket: `${p}.${m}`, ticketId, expiresAt: exp };
  }

  function verifyCastTicket(rawTicket, expectedRoomId = '', expectedChannelId = '') {
    if (typeof rawTicket !== 'string') return null;
    const t = rawTicket.trim();
    if (!t || t.length > 1024) return null;
    const dot = t.indexOf('.');
    if (dot <= 0 || dot !== t.lastIndexOf('.')) return null;
    const p = t.slice(0, dot);
    const s = t.slice(dot + 1);
    if (!/^[A-Za-z0-9_-]+$/.test(p) || !/^[A-Za-z0-9_-]+$/.test(s)) return null;
    const expMac = crypto.createHmac('sha256', ticketKey).update(p, 'utf8').digest('base64url');
    if (!timingSafeStrEqual(s, expMac)) return null;
    try {
      const d = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
      if (!d || d.v !== 1 || d.kind !== 'cast_ticket' || !Number.isSafeInteger(d.exp) || d.exp <= nowSec()) return null;
      if (expectedRoomId && !timingSafeStrEqual(d.roomId, expectedRoomId)) return null;
      if (expectedChannelId && !timingSafeStrEqual(d.channelId, expectedChannelId)) return null;
      return d;
    } catch { return null; }
  }

  function getPaidChannelByRoomId(roomId) {
    const clean = typeof roomId === 'string' ? roomId.trim() : '';
    if (!clean) return null;
    const cid = roomToChannel.get(clean);
    if (!cid) return null;
    const ch = channels.get(cid);
    return ch && ch.ticketCredits > 0 ? toPublicChannel(ch) : null;
  }

  function registerChannel(body) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) return { statusCode: 400, error: 'Channel JSON object required' };
    const channelId = typeof body.channelId === 'string' ? body.channelId.trim() : '';
    const title = typeof body.title === 'string' ? body.title.trim() : '';
    const creatorName = typeof body.creatorName === 'string' ? body.creatorName.trim() : '';
    const broadcasterPubKeyHex = typeof body.broadcasterPubKeyHex === 'string' ? body.broadcasterPubKeyHex.trim().toLowerCase() : '';
    const signatureHex = typeof body.signatureHex === 'string' ? body.signatureHex.trim().toLowerCase() : '';
    const ticketCredits = body.ticketCredits;
    const mediaCodec = typeof body.mediaCodec === 'string' ? body.mediaCodec.trim().slice(0, 64) : '';
    const dropPackUrl = sanitizeDropPackUrl(body.dropPackUrl);
    const tags = sanitizeTags(body.tags);
    const roomId = typeof body.roomId === 'string' && body.roomId.trim() ? body.roomId.trim() : `cast-${channelId.toLowerCase()}`;
    const description = typeof body.description === 'string' ? body.description.trim().slice(0, 500) : '';
    if (body.live !== undefined && typeof body.live !== 'boolean') {
      return { statusCode: 400, error: 'live must be a boolean' };
    }
    const live = body.live !== false;
    const topicVector = normalizeTopicVector(body.topicVector);
    const seq = body.seq;

    if (!CHANNEL_ID_RE.test(channelId)) return { statusCode: 400, error: 'channelId must be 3-64 alphanumeric/_/- characters' };
    if (!title || title.length > 160) return { statusCode: 400, error: 'title is required (<= 160 chars)' };
    if (!creatorName || creatorName.length > 80) return { statusCode: 400, error: 'creatorName is required (<= 80 chars)' };
    if (!Number.isSafeInteger(ticketCredits) || ticketCredits < 0 || ticketCredits > 1_000_000_000_000) return { statusCode: 400, error: 'ticketCredits must be a non-negative safe integer' };
    if (!CAST_ROOM_ID_RE.test(roomId)) return { statusCode: 400, error: 'Cast roomId must use dedicated cast- namespace (/^cast-[a-z0-9_-]{4,64}$/)' };
    if (dropPackUrl === null) return { statusCode: 400, error: 'dropPackUrl must be empty, a /drop# link, or an https:// URL' };
    if (tags === null) return { statusCode: 400, error: 'tags must be an array of up to 12 safe tag strings' };
    if (topicVector === undefined) return { statusCode: 400, error: 'topicVector must be null or an array of finite numbers (<= 64 dims)' };
    if (!Number.isSafeInteger(seq) || seq < 1) return { statusCode: 400, error: 'seq must be a strictly positive safe integer (>= 1)' };

    const existing = channels.get(channelId);
    if (!existing && channels.size >= MAX_CHANNELS) return { statusCode: 503, error: 'Cast channel directory at capacity' };
    if (existing && !timingSafeStrEqual(existing.broadcasterPubKeyHex, broadcasterPubKeyHex)) {
      return { statusCode: 403, error: 'Channel already owned by a different Ed25519 broadcaster key' };
    }

    // Strict 1-to-1 roomId -> channelId ownership check (prevents PPV room aliasing / free shadow channel bypass)
    const boundChannelId = roomToChannel.get(roomId);
    if (boundChannelId) {
      const boundCh = channels.get(boundChannelId);
      if (boundChannelId !== channelId || (boundCh && !timingSafeStrEqual(boundCh.broadcasterPubKeyHex, broadcasterPubKeyHex))) {
        return { statusCode: 409, error: 'roomId is already bound to a different Cast channel or broadcaster key' };
      }
    }

    // Strictly monotonic sequence check (prevents replay/rollback of old signed channel updates)
    if (existing && seq <= existing.seq) {
      return { statusCode: 409, error: `Channel update seq (${seq}) must be strictly greater than current seq (${existing.seq})` };
    }

    const fields = {
      channelId, title, creatorName, broadcasterPubKeyHex, ticketCredits,
      mediaCodec, dropPackUrl, tags, roomId, description, live, topicVector, seq,
    };
    const sigCheck = verifyChannelSignature(fields, signatureHex);
    if (!sigCheck.ok) return { statusCode: 403, error: sigCheck.error };

    const now = nowMsFn();
    const record = {
      ...fields,
      provenanceVerified: true,
      provenance: { verified: true, algorithm: 'Ed25519', pqBadge: 'ML-DSA-87 / Ed25519', keyFingerprint: sigCheck.keyFingerprint },
      createdAt: existing ? existing.createdAt : now,
      updatedAt: now,
    };
    if (existing && existing.roomId !== roomId) {
      roomToChannel.delete(existing.roomId);
    }
    channels.set(channelId, record);
    roomToChannel.set(roomId, channelId);
    if (!payouts.has(channelId)) {
      payouts.set(channelId, {
        channelId, broadcasterPubKeyHex, grossCredits: 0, creatorNetCredits: 0,
        platformFeeCredits: 0, ticketCount: 0, tipCount: 0, tipGrossCredits: 0, recentTips: [],
      });
    }
    return { statusCode: 200, channel: toPublicChannel(record) };
  }

  function getPayouts(channelId) {
    if (!CHANNEL_ID_RE.test(String(channelId || ''))) return null;
    const led = payouts.get(channelId);
    if (!led) return null;
    return { ...led, creatorShareBps: CREATOR_SHARE_BPS, platformFeeBps: PLATFORM_FEE_BPS, recentTips: led.recentTips.slice() };
  }

  function listChannels() {
    return Array.from(channels.values()).map((ch) => {
      const led = payouts.get(ch.channelId);
      return { ...toPublicChannel(ch), stats: led ? { ticketCount: led.ticketCount, tipCount: led.tipCount, grossCredits: led.grossCredits } : { ticketCount: 0, tipCount: 0, grossCredits: 0 } };
    });
  }

  function getChannel(channelId) {
    if (!CHANNEL_ID_RE.test(String(channelId || ''))) return null;
    const ch = channels.get(channelId);
    return ch ? { channel: toPublicChannel(ch), payouts: getPayouts(channelId) } : null;
  }

  async function verifyAndSettleBlindCredit({ channelId, requiredCredits, body, kind }) {
    const creditToken = body.creditToken;
    const notes = Array.isArray(body.notes) ? body.notes : null;
    const reservationId = typeof body.reservationId === 'string' ? body.reservationId.trim() : '';
    if (!creditToken && (!notes || notes.length === 0) && !reservationId) {
      return { ok: false, statusCode: 400, error: 'Blind creditToken, notes, or reservationId required' };
    }
    const rawKey = creditToken
      ? (typeof creditToken === 'string' ? creditToken.trim() : canonicalJson(creditToken))
      : (reservationId || canonicalJson(notes));
    if (!rawKey) return { ok: false, statusCode: 400, error: 'Empty blind credit payload' };

    const defaultNullifier = sha256Hex(`qveil-cast-nullifier-v1:${rawKey}`);
    const initialResNullifier = reservationId ? sha256Hex(`qveil-cast-nullifier-v1:res:${reservationId}`) : '';

    // Synchronous capacity + replay + in-flight TOCTOU check BEFORE any await!
    if (spentNullifiers.size + pendingNullifiers.size + 2 > maxSpentNullifiers) {
      return { ok: false, statusCode: 503, error: 'Blind credit nullifier ledger at capacity' };
    }
    if (
      spentNullifiers.has(defaultNullifier) ||
      pendingNullifiers.has(defaultNullifier) ||
      (initialResNullifier && (spentNullifiers.has(initialResNullifier) || pendingNullifiers.has(initialResNullifier)))
    ) {
      return { ok: false, statusCode: 409, error: 'Blind credit replay or concurrent double-spend rejected' };
    }

    const lockedKeys = [defaultNullifier];
    pendingNullifiers.add(defaultNullifier);
    if (initialResNullifier && initialResNullifier !== defaultNullifier) {
      pendingNullifiers.add(initialResNullifier);
      lockedKeys.push(initialResNullifier);
    }

    try {
      let settledAmount = requiredCredits;
      let effectiveNullifier = initialResNullifier || defaultNullifier;

      if (verifyCreditFn) {
        let vRes;
        try { vRes = await verifyCreditFn({ channelId, requiredCredits, creditToken, notes, reservationId, kind, body }); }
        catch { return { ok: false, statusCode: 503, error: 'Blind credit verifier error' }; }
        if (!vRes || (vRes.ok !== true && vRes.valid !== true)) {
          return { ok: false, statusCode: (vRes && vRes.statusCode) || 403, error: (vRes && vRes.error) || 'Blind credit verification failed' };
        }
        if (vRes.nullifier && typeof vRes.nullifier === 'string') {
          effectiveNullifier = sha256Hex(`qveil-cast-nullifier-v1:${vRes.nullifier.trim()}`);
          if (!lockedKeys.includes(effectiveNullifier)) {
            if (spentNullifiers.has(effectiveNullifier) || pendingNullifiers.has(effectiveNullifier)) {
              return { ok: false, statusCode: 409, error: 'Blind credit replay or concurrent double-spend rejected' };
            }
            pendingNullifiers.add(effectiveNullifier);
            lockedKeys.push(effectiveNullifier);
          }
        }
        if (Number.isSafeInteger(vRes.amountCredits)) settledAmount = vRes.amountCredits;
        if (!Number.isSafeInteger(settledAmount) || settledAmount < requiredCredits) {
          return { ok: false, statusCode: 402, error: `Insufficient blind credits (${settledAmount} < ${requiredCredits})` };
        }
      } else if (issuerUrl) {
        const headers = { 'Content-Type': 'application/json' };
        if (wallIssuerSecret) headers['X-QVeil-Wall-Secret'] = wallIssuerSecret;
        try {
          let activeResId = reservationId;
          if (!activeResId) {
            const parsedNotes = notes || (typeof creditToken === 'object' && Array.isArray(creditToken.notes) ? creditToken.notes : null);
            if (!parsedNotes || parsedNotes.length === 0) return { ok: false, statusCode: 400, error: 'Live issuer settlement requires notes[] or reservationId' };
            const rResp = await fetch(`${issuerUrl}/v1/credits/reserve`, {
              method: 'POST', headers, body: JSON.stringify({ service: `qveil-cast:${kind}`, notes: parsedNotes, minRequiredMicrocredits: requiredCredits }), signal: AbortSignal.timeout(8000),
            });
            if (!rResp.ok) return { ok: false, statusCode: rResp.status === 409 ? 409 : 402, error: (await rResp.text().catch(() => '')).trim() || 'Blind credit reserve rejected' };
            const rData = await rResp.json();
            activeResId = rData.reservationId || rData.id || '';
            if (!activeResId) return { ok: false, statusCode: 503, error: 'Issuer returned empty reservationId' };
          }
          effectiveNullifier = sha256Hex(`qveil-cast-nullifier-v1:res:${activeResId}`);
          if (!lockedKeys.includes(effectiveNullifier)) {
            if (spentNullifiers.has(effectiveNullifier) || pendingNullifiers.has(effectiveNullifier)) {
              return { ok: false, statusCode: 409, error: 'Blind credit reservation already settled or in flight' };
            }
            pendingNullifiers.add(effectiveNullifier);
            lockedKeys.push(effectiveNullifier);
          }
          const sResp = await fetch(`${issuerUrl}/v1/credits/settle`, {
            method: 'POST', headers,
            body: JSON.stringify({ reservationId: activeResId, actualDebitMicrocredits: requiredCredits, blindedChangeBase64: (body.blindedChangeBase64 && typeof body.blindedChangeBase64 === 'object') ? body.blindedChangeBase64 : {} }),
            signal: AbortSignal.timeout(8000),
          });
          if (!sResp.ok) return { ok: false, statusCode: sResp.status === 409 ? 409 : 402, error: (await sResp.text().catch(() => '')).trim() || 'Blind credit settlement rejected' };
          settledAmount = requiredCredits;
        } catch { return { ok: false, statusCode: 503, error: 'Blind credit issuer unreachable' }; }
      } else {
        return { ok: false, statusCode: 503, error: 'Blind credit verifier (QVEIL_ISSUER_URL) not configured' };
      }

      if (spentNullifiers.has(effectiveNullifier) || spentNullifiers.has(defaultNullifier)) {
        return { ok: false, statusCode: 409, error: 'Blind credit replay rejected (nullifier already spent)' };
      }
      const toCommit = effectiveNullifier === defaultNullifier ? [defaultNullifier] : [defaultNullifier, effectiveNullifier];
      if (spentNullifiers.size + toCommit.length > maxSpentNullifiers) {
        return { ok: false, statusCode: 503, error: 'Blind credit nullifier ledger at capacity' };
      }
      for (const n of toCommit) spentNullifiers.add(n);
      appendNullifierWal(toCommit);
      return { ok: true, settledAmount, nullifier: effectiveNullifier };
    } finally {
      for (const k of lockedKeys) pendingNullifiers.delete(k);
    }
  }

  async function unlockChannel(body) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) return { statusCode: 400, error: 'Unlock JSON object required' };
    const channelId = typeof body.channelId === 'string' ? body.channelId.trim() : '';
    const ch = channels.get(channelId);
    if (!ch) return { statusCode: 404, error: 'Cast channel not found' };

    let split = splitPayout95_5(0);
    if (ch.ticketCredits > 0) {
      const creditRes = await verifyAndSettleBlindCredit({ channelId, requiredCredits: ch.ticketCredits, body, kind: 'unlock' });
      if (!creditRes.ok) return { statusCode: creditRes.statusCode, error: creditRes.error };
      split = splitPayout95_5(ch.ticketCredits);
      const led = payouts.get(channelId);
      led.grossCredits += split.grossCredits;
      led.creatorNetCredits += split.creatorNetCredits;
      led.platformFeeCredits += split.platformFeeCredits;
      led.ticketCount += 1;
    } else {
      payouts.get(channelId).ticketCount += 1;
    }
    const { castTicket, ticketId, expiresAt } = signCastTicket({ channelId: ch.channelId, roomId: ch.roomId });
    return { statusCode: 200, result: { ok: true, channelId: ch.channelId, roomId: ch.roomId, ticketId, castTicket, expiresAt, split, dropPackUrl: ch.dropPackUrl || '' } };
  }

  async function tipChannel(body) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) return { statusCode: 400, error: 'Tip JSON object required' };
    const channelId = typeof body.channelId === 'string' ? body.channelId.trim() : '';
    const ch = channels.get(channelId);
    if (!ch) return { statusCode: 404, error: 'Cast channel not found' };
    const amountCredits = body.amountCredits;
    if (!Number.isSafeInteger(amountCredits) || amountCredits < 1 || amountCredits > 1_000_000_000_000) {
      return { statusCode: 400, error: 'amountCredits must be a positive safe integer' };
    }
    const message = typeof body.message === 'string' ? body.message.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, 280) : '';
    const creditRes = await verifyAndSettleBlindCredit({ channelId, requiredCredits: amountCredits, body, kind: 'tip' });
    if (!creditRes.ok) return { statusCode: creditRes.statusCode, error: creditRes.error };

    const split = splitPayout95_5(amountCredits);
    const led = payouts.get(channelId);
    led.grossCredits += split.grossCredits;
    led.creatorNetCredits += split.creatorNetCredits;
    led.platformFeeCredits += split.platformFeeCredits;
    led.tipCount += 1;
    led.tipGrossCredits += split.grossCredits;
    const tipRecord = { id: 'tip-' + crypto.randomBytes(8).toString('hex'), amountCredits: split.grossCredits, creatorNetCredits: split.creatorNetCredits, message, ts: nowMsFn() };
    led.recentTips.unshift(tipRecord);
    if (led.recentTips.length > MAX_RECENT_TIPS) led.recentTips.pop();
    return { statusCode: 200, result: { ok: true, channelId: ch.channelId, split, tip: tipRecord, payouts: getPayouts(channelId) } };
  }

  return {
    registerChannel, listChannels, getChannel, getPaidChannelByRoomId, getPayouts,
    unlockChannel, tipChannel, signCastTicket, verifyCastTicket,
    channels, roomToChannel, payouts, spentNullifiers, pendingNullifiers, maxSpentNullifiers,
  };
}

module.exports = {
  CREATOR_SHARE_BPS, PLATFORM_FEE_BPS, CAST_ROOM_ID_RE, DEFAULT_MAX_SPENT_NULLIFIERS,
  splitPayout95_5, canonicalChannelPayload, signChannelPayload, verifyChannelSignature, createCastStore,
};
