'use strict';

/**
 * Q-Veil Workbench & Drop Anti-Abuse Wall (`src/abuse_wall.js`)
 *
 * Fail-closed access control, room-scoped invited-recipient exceptions,
 * adaptive SHA-256 PoW, signed operator invites with revocation,
 * Access Key / blind voucher verification, per-tier quotas, and IP strike tarpit.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const SUBSCRIBE_URL = 'https://vpn.tsotchke.net/#pricing';
const WALL_COOKIE_NAME = 'qveil_wall_pass';
const VALID_WALL_MODES = new Set(['open', 'pass_or_invite', 'tiered_pow']);
const VALID_PASS_TIERS = new Set(['pro', 'sovereign', 'team', 'invite', 'voucher']);
const DEFAULT_PASS_TTL_SEC = 12 * 60 * 60;
const DEFAULT_JOIN_TOKEN_TTL_SEC = 20 * 60;
const DEFAULT_POW_TTL_SEC = 5 * 60;
const DEFAULT_POW_BASE_BITS = 18;
const DEFAULT_POW_MAX_BITS = 22;
const DEFAULT_KEY_CACHE_TTL_MS = 60 * 1000;
const DEFAULT_STRIKE_WINDOW_MS = 10 * 60 * 1000;
const DEFAULT_STRIKE_THRESHOLD = 8;
const DEFAULT_STRIKE_BLOCK_MS = 60 * 1000;
const MAX_STRIKE_BLOCK_MS = 15 * 60 * 1000;
const MAX_TRACKED_IPS = 4096;
const MAX_CACHE_ENTRIES = 4096;
const MAX_USED_CHALLENGES = 8192;
const ROOM_ID_RE = /^[a-zA-Z0-9_-]{4,64}$/;

const QUOTAS = Object.freeze({
  open: Object.freeze({ maxLiveBytes: 50 * 1024 ** 3, maxAsyncBytes: 2 * 1024 ** 3, maxRoomsPerIp: 8, maxBroadcastViewers: 64 }),
  pass: Object.freeze({ maxLiveBytes: 50 * 1024 ** 3, maxAsyncBytes: 2 * 1024 ** 3, maxRoomsPerIp: 32, maxBroadcastViewers: 128 }),
  free_pow: Object.freeze({ maxLiveBytes: 100 * 1024 ** 2, maxAsyncBytes: 25 * 1024 ** 2, maxRoomsPerIp: 2, maxBroadcastViewers: 8 }),
  invited: Object.freeze({ maxLiveBytes: 50 * 1024 ** 3, maxAsyncBytes: 0, maxRoomsPerIp: 0, maxBroadcastViewers: 0 }),
  locked: Object.freeze({ maxLiveBytes: 0, maxAsyncBytes: 0, maxRoomsPerIp: 0, maxBroadcastViewers: 0 }),
});

function isTestRuntime(env = process.env, execArgv = process.execArgv) {
  return (
    env.NODE_ENV === 'test' ||
    Boolean(env.NODE_TEST_CONTEXT) ||
    (Array.isArray(execArgv) && execArgv.some((a) => a === '--test' || a.startsWith('--test-')))
  );
}

function resolveWallMode(options = {}, env = process.env, execArgv = process.execArgv) {
  const rawOpt = options && options.wallMode != null ? String(options.wallMode).trim().toLowerCase() : '';
  if (rawOpt) return VALID_WALL_MODES.has(rawOpt) ? rawOpt : 'pass_or_invite';
  const rawEnv = env && env.QVEIL_WALL_MODE != null ? String(env.QVEIL_WALL_MODE).trim().toLowerCase() : '';
  if (rawEnv) return VALID_WALL_MODES.has(rawEnv) ? rawEnv : 'pass_or_invite';
  if (options && options.isProduction) return 'pass_or_invite';
  if (env && (env.RAILWAY_ENVIRONMENT || env.NODE_ENV === 'production')) return 'pass_or_invite';
  return isTestRuntime(env, execArgv) ? 'open' : 'pass_or_invite';
}

function quotasForTier(tier, mode) {
  if (mode === 'open' || tier === 'open') return { ...QUOTAS.open };
  if (tier === 'free_pow') return { ...QUOTAS.free_pow };
  if (tier === 'invited') return { ...QUOTAS.invited };
  if (VALID_PASS_TIERS.has(tier)) return { ...QUOTAS.pass };
  return { ...QUOTAS.locked };
}

const sha256Hex = (input) => crypto.createHash('sha256').update(input).digest('hex');

function timingSafeStrEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

const deriveKey = (secretBuf, domain) => crypto.createHash('sha256').update(domain, 'utf8').update(secretBuf).digest();

function signToken(keyBuf, payloadObj) {
  const p = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const m = crypto.createHmac('sha256', keyBuf).update(p, 'utf8').digest('base64url');
  return `${p}.${m}`;
}

function verifyToken(keyBuf, rawToken, maxLen = 2048) {
  if (typeof rawToken !== 'string') return null;
  const t = rawToken.trim();
  if (!t || t.length > maxLen) return null;
  const dot = t.indexOf('.');
  if (dot <= 0 || dot !== t.lastIndexOf('.')) return null;
  const p = t.slice(0, dot);
  const s = t.slice(dot + 1);
  if (!/^[A-Za-z0-9_-]+$/.test(p) || !/^[A-Za-z0-9_-]+$/.test(s)) return null;
  const exp = crypto.createHmac('sha256', keyBuf).update(p, 'utf8').digest('base64url');
  if (!timingSafeStrEqual(s, exp)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch { return null; }
}

function countLeadingZeroBits(buf) {
  let bits = 0;
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0) bits += 8;
    else { bits += Math.clz32(buf[i]) - 24; break; }
  }
  return bits;
}

function solvePowChallenge(challenge, bits, maxIterations = 5_000_000) {
  const reqBits = Number.isInteger(bits) && bits >= 0 ? bits : DEFAULT_POW_BASE_BITS;
  for (let n = 0; n < maxIterations; n++) {
    const d = crypto.createHash('sha256').update(`${challenge}:${n}`, 'utf8').digest();
    if (countLeadingZeroBits(d) >= reqBits) return { nonce: String(n), hashHex: d.toString('hex'), iterations: n + 1 };
  }
  return null;
}

function parseCookies(req) {
  const out = {};
  const raw = req && req.headers && req.headers.cookie;
  if (typeof raw !== 'string' || !raw) return out;
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i <= 0) continue;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (k && !(k in out)) out[k] = v;
  }
  return out;
}

function isHttpsRequest(req) {
  if (req && req.socket && req.socket.encrypted) return true;
  const proto = req && req.headers && req.headers['x-forwarded-proto'];
  if (typeof proto === 'string' && proto.split(',')[0].trim().toLowerCase() === 'https') return true;
  return Boolean(process.env.RAILWAY_ENVIRONMENT);
}

function buildPassCookieHeader(token, ttlSec, secure) {
  const attrs = [`${WALL_COOKIE_NAME}=${token}`, 'HttpOnly', 'SameSite=Strict', 'Path=/', `Max-Age=${Math.max(60, Math.floor(ttlSec))}`];
  if (secure) attrs.push('Secure');
  return attrs.join('; ');
}

const getHeaderStr = (req, name) => (req && req.headers && typeof req.headers[name] === 'string' ? req.headers[name].trim() : '');

function createAbuseWall(options = {}) {
  const env = options.env || process.env;
  const mode = resolveWallMode(options, env);
  const customFreeQuotas = options.freePowQuotas && typeof options.freePowQuotas === 'object' ? options.freePowQuotas : null;
  const resolveQuotas = (tier, m = mode) => {
    const base = quotasForTier(tier, m);
    return tier === 'free_pow' && customFreeQuotas ? { ...base, ...customFreeQuotas } : base;
  };

  const rawSecret = options.wallSecret ?? env.QVEIL_WALL_SECRET ?? options.relayMacSecret ?? env.QVEIL_RELAY_MAC_SECRET;
  const hasExplicitSecret = Boolean(rawSecret && (Buffer.isBuffer(rawSecret) ? rawSecret.length > 0 : String(rawSecret).trim().length > 0));
  const allowEphemeralSecret = options.allowEphemeralWallSecret === true || env.QVEIL_ALLOW_EPHEMERAL_WALL_SECRET === '1';
  const requirePersistentSecret = options.requirePersistentSecret === true || env.QVEIL_REQUIRE_PERSISTENT_WALL_SECRET === '1';
  const inTestEnv = options.isTestEnv !== undefined ? Boolean(options.isTestEnv) : isTestRuntime(env);

  if (mode !== 'open' && !hasExplicitSecret && !allowEphemeralSecret) {
    if (requirePersistentSecret) {
      throw new Error('QVEIL_WALL_SECRET (or QVEIL_RELAY_MAC_SECRET) is required in non-open mode when requirePersistentSecret is enabled');
    }
    if (!inTestEnv) {
      const warnFn = typeof options.warnFn === 'function' ? options.warnFn : console.warn;
      warnFn(
        `[Q-Veil Abuse Wall WARNING] Running in ${mode} mode with an EPHEMERAL random wall secret because neither QVEIL_WALL_SECRET nor QVEIL_RELAY_MAC_SECRET is set. All pass cookies, QVI invites, and room join tokens will invalidate on restart. Set QVEIL_WALL_SECRET in production (or QVEIL_ALLOW_EPHEMERAL_WALL_SECRET=1 to acknowledge).`
      );
    }
  }

  const secretBuf = hasExplicitSecret
    ? (Buffer.isBuffer(rawSecret) ? rawSecret : Buffer.from(String(rawSecret), 'utf8'))
    : crypto.randomBytes(32);

  const passKey = deriveKey(secretBuf, 'qveil-wall-pass-v1:');
  const inviteKey = deriveKey(secretBuf, 'qveil-wall-invite-v1:');
  const joinKey = deriveKey(secretBuf, 'qveil-wall-jt-v1:');
  const powKey = deriveKey(secretBuf, 'qveil-wall-pow-v1:');

  const adminKey = String(options.wallAdminKey ?? env.QVEIL_WALL_ADMIN_KEY ?? '').trim();
  const issuerUrl = String(options.issuerUrl ?? env.QVEIL_ISSUER_URL ?? '').trim().replace(/\/+$/, '');
  const wallIssuerSecret = String(options.wallIssuerSecret ?? env.QVEIL_WALL_SHARED_SECRET ?? env.QVEIL_WALL_SECRET ?? '').trim();
  const wallStatePath = String(options.wallStatePath ?? env.QVEIL_WALL_STATE_PATH ?? '').trim();
  const verifyAccessKeyFn = typeof options.verifyAccessKeyFn === 'function' ? options.verifyAccessKeyFn : null;
  const verifyVoucherFn = typeof options.verifyVoucherFn === 'function' ? options.verifyVoucherFn : null;

  const posInt = (v, fb) => (Number.isSafeInteger(v) && v > 0 ? v : fb);
  const passTtlSec = posInt(options.passTtlSec, DEFAULT_PASS_TTL_SEC);
  const joinTokenTtlSec = posInt(options.joinTokenTtlSec, DEFAULT_JOIN_TOKEN_TTL_SEC);
  const powTtlSec = posInt(options.powTtlSec, DEFAULT_POW_TTL_SEC);
  const powBaseBits = Number.isInteger(options.powBaseBits) && options.powBaseBits >= 1 && options.powBaseBits <= 26 ? options.powBaseBits : DEFAULT_POW_BASE_BITS;
  const powMaxBits = Number.isInteger(options.powMaxBits) && options.powMaxBits >= powBaseBits && options.powMaxBits <= 28 ? options.powMaxBits : Math.max(powBaseBits, DEFAULT_POW_MAX_BITS);
  const keyCacheTtlMs = posInt(options.keyCacheTtlMs, DEFAULT_KEY_CACHE_TTL_MS);
  const strikeWindowMs = posInt(options.strikeWindowMs, DEFAULT_STRIKE_WINDOW_MS);
  const strikeThreshold = posInt(options.strikeThreshold, DEFAULT_STRIKE_THRESHOLD);
  const strikeBlockMs = posInt(options.strikeBlockMs, DEFAULT_STRIKE_BLOCK_MS);
  const enforceLoopbackStrikes = Boolean(options.enforceLoopbackStrikes);
  const nowMsFn = typeof options.wallNowMs === 'function' ? options.wallNowMs : Date.now;
  const nowSec = () => Math.floor(nowMsFn() / 1000);

  const accessKeyCache = new Map();
  const inviteUses = new Map();
  const revokedInvites = new Set();
  const usedChallenges = new Map();
  const powBurstByIp = new Map();
  const strikesByIp = new Map();

  function loadWallState() {
    if (!wallStatePath) return;
    try {
      if (!fs.existsSync(wallStatePath)) return;
      const lines = fs.readFileSync(wallStatePath, 'utf8').split('\n');
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const rec = JSON.parse(trimmed);
          if (!rec || typeof rec !== 'object') continue;
          if (rec.op === 'invite_use' && typeof rec.codeId === 'string' && rec.codeId) {
            const cur = inviteUses.get(rec.codeId) || 0;
            const next = Number.isSafeInteger(rec.count) && rec.count > 0 ? Math.max(cur, rec.count) : (cur + 1);
            inviteUses.set(rec.codeId, next);
          } else if (rec.op === 'revoke_invite' && typeof rec.codeId === 'string' && rec.codeId) {
            revokedInvites.add(rec.codeId);
          }
        } catch {}
      }
    } catch {}
  }

  function appendWallState(entry) {
    if (!wallStatePath) return;
    try {
      const dir = path.dirname(wallStatePath);
      if (dir && !fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      fs.appendFileSync(wallStatePath, `${JSON.stringify({ ...entry, ts: nowMsFn() })}\n`, { mode: 0o600 });
    } catch {}
  }

  loadWallState();

  const shouldEnforceStrikes = (ip, isLoopback) => Boolean(ip && !(isLoopback && isTestRuntime() && !enforceLoopbackStrikes));

  function checkTarpit(ip, isLoopback) {
    if (!shouldEnforceStrikes(ip, isLoopback)) return { blocked: false, retryAfterSec: 0 };
    const rec = strikesByIp.get(ip);
    if (!rec) return { blocked: false, retryAfterSec: 0 };
    const now = nowMsFn();
    if (rec.blockedUntil > now) return { blocked: true, retryAfterSec: Math.max(1, Math.ceil((rec.blockedUntil - now) / 1000)) };
    if (now - rec.windowStart > strikeWindowMs) strikesByIp.delete(ip);
    return { blocked: false, retryAfterSec: 0 };
  }

  function recordStrike(ip, isLoopback, reason = 'auth_failure', weight = 1) {
    if (!shouldEnforceStrikes(ip, isLoopback)) return { blocked: false, strikes: 0, retryAfterSec: 0 };
    const now = nowMsFn();
    let rec = strikesByIp.get(ip);
    if (!rec || now - rec.windowStart > strikeWindowMs) {
      if (!rec && strikesByIp.size >= MAX_TRACKED_IPS) strikesByIp.delete(strikesByIp.keys().next().value);
      rec = { count: 0, windowStart: now, blockedUntil: 0, blockCount: 0, lastReason: '' };
      strikesByIp.set(ip, rec);
    }
    rec.count += Math.max(1, Number(weight) || 1);
    rec.lastReason = String(reason || 'strike');
    if (rec.count >= strikeThreshold) {
      rec.blockCount += 1;
      const dur = Math.min(MAX_STRIKE_BLOCK_MS, strikeBlockMs * (2 ** Math.min(rec.blockCount - 1, 5)));
      rec.blockedUntil = Math.max(rec.blockedUntil, now + dur);
      return { blocked: true, strikes: rec.count, retryAfterSec: Math.max(1, Math.ceil((rec.blockedUntil - now) / 1000)) };
    }
    return { blocked: false, strikes: rec.count, retryAfterSec: 0 };
  }

  function computePowDifficulty(ip) {
    const now = nowMsFn();
    const burst = ip ? powBurstByIp.get(ip) : null;
    const strike = ip ? strikesByIp.get(ip) : null;
    let extra = 0;
    if (burst && now - burst.windowStart <= 5 * 60 * 1000) extra += Math.floor(burst.count / 2);
    if (strike && now - strike.windowStart <= strikeWindowMs) extra += Math.floor(strike.count / 2);
    return Math.min(powMaxBits, powBaseBits + extra);
  }

  function mintPowChallenge(ip) {
    const now = nowMsFn();
    const nSec = Math.floor(now / 1000);
    if (ip) {
      let b = powBurstByIp.get(ip);
      if (!b || now - b.windowStart > 5 * 60 * 1000) {
        if (!b && powBurstByIp.size >= MAX_TRACKED_IPS) powBurstByIp.delete(powBurstByIp.keys().next().value);
        b = { count: 0, windowStart: now };
        powBurstByIp.set(ip, b);
      }
      b.count += 1;
    }
    const bits = computePowDifficulty(ip);
    const id = crypto.randomBytes(12).toString('hex');
    const exp = nSec + powTtlSec;
    const ipHash = ip ? sha256Hex(`ip:${ip}`).slice(0, 16) : '';
    const challenge = signToken(powKey, { v: 1, kind: 'pow', id, bits, ipHash, iat: nSec, exp });
    return { challenge, bits, difficulty: bits, algorithm: 'sha256-leading-zero-bits', expiresAt: exp, mode };
  }

  function verifyPowSolution(challenge, nonce, ip) {
    if (mode !== 'tiered_pow') return { ok: false, statusCode: 403, error: 'Proof-of-Work unlock is only enabled in tiered_pow mode' };
    if (typeof challenge !== 'string' || (typeof nonce !== 'string' && typeof nonce !== 'number')) {
      return { ok: false, statusCode: 400, error: 'challenge and nonce are required' };
    }
    const payload = verifyToken(powKey, challenge, 1024);
    if (!payload || payload.v !== 1 || payload.kind !== 'pow' || typeof payload.id !== 'string') {
      return { ok: false, statusCode: 401, error: 'Invalid or tampered PoW challenge' };
    }
    const nSec = nowSec();
    if (!Number.isSafeInteger(payload.exp) || payload.exp <= nSec) return { ok: false, statusCode: 401, error: 'Expired PoW challenge' };
    if (payload.ipHash && ip && !timingSafeStrEqual(payload.ipHash, sha256Hex(`ip:${ip}`).slice(0, 16))) {
      return { ok: false, statusCode: 403, error: 'PoW challenge bound to different client IP' };
    }
    for (const [cid, expSec] of usedChallenges.entries()) {
      if (expSec <= nSec) usedChallenges.delete(cid);
    }
    if (usedChallenges.has(payload.id)) return { ok: false, statusCode: 409, error: 'PoW challenge already redeemed' };
    const nonceStr = String(nonce).trim();
    if (!nonceStr || nonceStr.length > 128) return { ok: false, statusCode: 400, error: 'Invalid PoW nonce' };
    const zeroBits = countLeadingZeroBits(crypto.createHash('sha256').update(`${challenge}:${nonceStr}`, 'utf8').digest());
    if (zeroBits < payload.bits) return { ok: false, statusCode: 401, error: `Insufficient PoW work (${zeroBits}/${payload.bits} leading zero bits)` };
    if (usedChallenges.size >= MAX_USED_CHALLENGES) usedChallenges.delete(usedChallenges.keys().next().value);
    usedChallenges.set(payload.id, payload.exp);
    return { ok: true, tier: 'free_pow', method: 'pow', subHash: sha256Hex(`pow:${payload.id}`).slice(0, 16) };
  }

  function mintPassToken({ tier, method, subHash = '', inviteCodeId = '', ttlSec = passTtlSec }) {
    const iat = nowSec();
    const exp = iat + Math.max(60, Math.floor(ttlSec));
    const payload = { v: 1, kind: 'pass', tier, method, subHash, iat, exp };
    if (inviteCodeId) payload.inviteCodeId = inviteCodeId;
    return { token: signToken(passKey, payload), expiresAt: exp };
  }

  function verifyPassToken(rawToken) {
    const p = verifyToken(passKey, rawToken, 2048);
    if (!p || p.v !== 1 || p.kind !== 'pass' || !Number.isSafeInteger(p.exp) || p.exp <= nowSec()) return null;
    if (p.inviteCodeId && revokedInvites.has(p.inviteCodeId)) return null;
    if (p.tier === 'free_pow' && mode === 'pass_or_invite') return null;
    if (p.tier !== 'free_pow' && !VALID_PASS_TIERS.has(p.tier)) return null;
    return p;
  }

  function mintRoomJoinToken(roomId, ttlSec = joinTokenTtlSec) {
    const clean = String(roomId || '').trim();
    if (!ROOM_ID_RE.test(clean)) return null;
    const iat = nowSec();
    const exp = iat + Math.max(60, Math.floor(ttlSec));
    return { joinToken: signToken(joinKey, { v: 1, kind: 'jt', roomId: clean, iat, exp }), roomId: clean, expiresAt: exp };
  }

  function verifyRoomJoinToken(rawToken, expectedRoomId) {
    if (!expectedRoomId || !ROOM_ID_RE.test(expectedRoomId)) return null;
    const p = verifyToken(joinKey, rawToken, 1024);
    if (!p || p.v !== 1 || p.kind !== 'jt' || !Number.isSafeInteger(p.exp) || p.exp <= nowSec()) return null;
    return timingSafeStrEqual(p.roomId, expectedRoomId) ? p : null;
  }

  function verifyAdminHeader(req) {
    if (!adminKey) return { ok: false, statusCode: 503, error: 'Wall admin key (QVEIL_WALL_ADMIN_KEY) not configured' };
    return timingSafeStrEqual(getHeaderStr(req, 'x-qveil-wall-admin'), adminKey)
      ? { ok: true }
      : { ok: false, statusCode: 403, error: 'Invalid X-QVeil-Wall-Admin key' };
  }

  function mintInviteCode({ tier = 'pro', ttlSec = 7 * 86400, maxUses = 1, note = '' } = {}) {
    const normTier = VALID_PASS_TIERS.has(String(tier).toLowerCase()) ? String(tier).toLowerCase() : 'pro';
    const uses = Number.isSafeInteger(maxUses) && maxUses >= 1 && maxUses <= 10_000 ? maxUses : 1;
    const ttl = Number.isSafeInteger(ttlSec) && ttlSec >= 60 ? ttlSec : 7 * 86400;
    const codeId = 'inv-' + crypto.randomBytes(8).toString('hex');
    const exp = nowSec() + ttl;
    const cleanNote = typeof note === 'string' ? note.trim().slice(0, 160) : '';
    const token = signToken(inviteKey, { v: 1, kind: 'invite', codeId, tier: normTier, exp, maxUses: uses, note: cleanNote });
    return { inviteCode: `QVI-${token}`, codeId, tier: normTier, maxUses: uses, expiresAt: exp, note: cleanNote };
  }

  function parseInviteCode(rawCode) {
    if (typeof rawCode !== 'string' || !rawCode.trim().startsWith('QVI-')) return null;
    const p = verifyToken(inviteKey, rawCode.trim().slice(4), 2048);
    return p && p.v === 1 && p.kind === 'invite' && typeof p.codeId === 'string' ? p : null;
  }

  function redeemInviteCode(rawCode, { consume = true } = {}) {
    const p = parseInviteCode(rawCode);
    if (!p) return { ok: false, statusCode: 401, error: 'Invalid or tampered QVI invite code' };
    if (!Number.isSafeInteger(p.exp) || p.exp <= nowSec()) return { ok: false, statusCode: 401, error: 'Invite code expired' };
    if (revokedInvites.has(p.codeId)) return { ok: false, statusCode: 403, error: 'Invite code has been revoked' };
    const used = inviteUses.get(p.codeId) || 0;
    if (used >= p.maxUses) return { ok: false, statusCode: 403, error: 'Invite code max uses exhausted' };
    const nextUsed = consume ? used + 1 : used;
    if (consume) {
      inviteUses.set(p.codeId, nextUsed);
      appendWallState({ op: 'invite_use', codeId: p.codeId, count: nextUsed });
    }
    return {
      ok: true,
      tier: VALID_PASS_TIERS.has(p.tier) ? p.tier : 'invite',
      method: 'invite_code',
      inviteCodeId: p.codeId,
      subHash: sha256Hex(`inv:${p.codeId}:${nextUsed}`).slice(0, 16),
      remainingUses: Math.max(0, p.maxUses - nextUsed),
    };
  }

  function revokeInviteCode({ codeId = '', inviteCode = '' } = {}) {
    let targetId = typeof codeId === 'string' ? codeId.trim() : '';
    if (!targetId && typeof inviteCode === 'string' && inviteCode.trim()) {
      const parsed = parseInviteCode(inviteCode.trim());
      if (parsed && parsed.codeId) targetId = parsed.codeId;
    }
    if (!targetId) return { ok: false, statusCode: 400, error: 'Valid codeId or inviteCode required' };
    revokedInvites.add(targetId);
    appendWallState({ op: 'revoke_invite', codeId: targetId });
    return { ok: true, revoked: true, codeId: targetId };
  }

  async function verifyAccessKey(rawKey) {
    if (typeof rawKey !== 'string') return { ok: false, statusCode: 401, error: 'Invalid accessKey format' };
    const key = rawKey.trim();
    if (!key.startsWith('QV-') || key.length < 8 || key.length > 256 || /\s/.test(key)) {
      return { ok: false, statusCode: 401, error: 'Access key must start with QV-' };
    }
    const keyHash = sha256Hex(key);
    const now = nowMsFn();
    const cached = accessKeyCache.get(keyHash);
    if (cached && cached.expiresAtMs > now) return cached.result;

    let result;
    if (verifyAccessKeyFn) {
      try {
        const res = await verifyAccessKeyFn(key);
        if (res && (res.ok === true || res.active === true || res.valid === true)) {
          const t = String(res.tier || 'pro').toLowerCase();
          if (t === 'free') {
            result = { ok: false, statusCode: 403, error: 'Paid Q-Veil Pro, Sovereign, or Team subscription required' };
          } else {
            result = { ok: true, tier: VALID_PASS_TIERS.has(t) ? t : 'pro', method: 'access_key', subHash: keyHash.slice(0, 16) };
          }
        } else {
          result = { ok: false, statusCode: 401, error: (res && res.error) || 'Inactive or invalid Q-Veil Access Key' };
        }
      } catch { return { ok: false, statusCode: 503, error: 'Subscription verifier error' }; }
    } else if (issuerUrl) {
      try {
        const headers = { 'Content-Type': 'application/json' };
        if (wallIssuerSecret) headers['X-QVeil-Wall-Secret'] = wallIssuerSecret;
        const resp = await fetch(`${issuerUrl}/v1/subscriptions/verify`, {
          method: 'POST', headers, body: JSON.stringify({ accessKey: key }), signal: AbortSignal.timeout(8000),
        });
        const data = await resp.json().catch(() => ({}));
        if (resp.ok && (data.active === true || data.valid === true || data.ok === true)) {
          const t = String(data.tier || 'pro').toLowerCase();
          if (t === 'free') {
            result = { ok: false, statusCode: 403, error: 'Paid Q-Veil Pro, Sovereign, or Team subscription required' };
          } else {
            result = { ok: true, tier: VALID_PASS_TIERS.has(t) ? t : 'pro', method: 'access_key', subHash: keyHash.slice(0, 16) };
          }
        } else {
          result = { ok: false, statusCode: 401, error: data.error || 'Inactive or invalid Q-Veil Access Key' };
        }
      } catch { return { ok: false, statusCode: 503, error: 'Subscription issuer unreachable' }; }
    } else {
      return { ok: false, statusCode: 503, error: 'QVEIL_ISSUER_URL is not configured for Access Key verification' };
    }
    if (accessKeyCache.size >= MAX_CACHE_ENTRIES) accessKeyCache.delete(accessKeyCache.keys().next().value);
    accessKeyCache.set(keyHash, { result, expiresAtMs: now + (result.ok ? keyCacheTtlMs : Math.min(10_000, keyCacheTtlMs)) });
    return result;
  }

  async function verifyBlindVoucher(rawVoucher) {
    if (!rawVoucher || (typeof rawVoucher !== 'string' && typeof rawVoucher !== 'object')) {
      return { ok: false, statusCode: 401, error: 'Invalid blind voucher' };
    }
    const vHash = sha256Hex(`voucher:${typeof rawVoucher === 'string' ? rawVoucher : JSON.stringify(rawVoucher)}`).slice(0, 16);
    if (verifyVoucherFn) {
      try {
        const res = await verifyVoucherFn(rawVoucher);
        if (res && (res.ok === true || res.valid === true)) {
          const t = String(res.tier || '').trim().toLowerCase();
          if (!VALID_PASS_TIERS.has(t)) {
            return { ok: false, statusCode: 403, error: 'Paid Q-Veil Pro, Sovereign, or Team blind voucher required' };
          }
          return { ok: true, tier: t, method: 'blind_voucher', subHash: vHash };
        }
        return { ok: false, statusCode: (res && res.statusCode === 403) ? 403 : 401, error: (res && res.error) || 'Invalid or already-spent blind voucher' };
      } catch { return { ok: false, statusCode: 503, error: 'Voucher verifier error' }; }
    }
    if (!issuerUrl) return { ok: false, statusCode: 503, error: 'QVEIL_ISSUER_URL is not configured for blind voucher verification' };
    try {
      let payload = rawVoucher;
      if (typeof rawVoucher === 'string') {
        const tr = rawVoucher.trim();
        try { payload = JSON.parse(tr); } catch {
          try { payload = JSON.parse(Buffer.from(tr, 'base64').toString('utf8')); } catch { payload = { voucher: tr }; }
        }
      }
      const headers = { 'Content-Type': 'application/json' };
      if (wallIssuerSecret) headers['X-QVeil-Wall-Secret'] = wallIssuerSecret;
      const resp = await fetch(`${issuerUrl}/v1/vouchers/verify`, {
        method: 'POST', headers, body: JSON.stringify(payload), signal: AbortSignal.timeout(8000),
      });
      const data = await resp.json().catch(() => ({}));
      if (resp.ok && data.valid !== false && data.ok !== false) {
        const t = String(data.tier || '').trim().toLowerCase();
        if (!VALID_PASS_TIERS.has(t)) {
          return { ok: false, statusCode: 403, error: 'Paid Q-Veil Pro, Sovereign, or Team blind voucher required' };
        }
        return { ok: true, tier: t, method: 'blind_voucher', subHash: vHash };
      }
      return { ok: false, statusCode: resp.status === 403 ? 403 : 401, error: data.error || 'Blind voucher rejected' };
    } catch { return { ok: false, statusCode: 503, error: 'Blind voucher issuer unreachable' }; }
  }

  function extractJoinToken(req, urlObj = null, bodyObj = null) {
    const hdr = getHeaderStr(req, 'x-qveil-join-token');
    if (hdr) return hdr;
    if (urlObj && urlObj.searchParams) {
      const q = String(urlObj.searchParams.get('jt') || '').trim();
      if (q) return q;
    }
    return bodyObj && typeof bodyObj.joinToken === 'string' && bodyObj.joinToken.trim() ? bodyObj.joinToken.trim() : '';
  }

  function inspectSessionPass(req) {
    const hdr = getHeaderStr(req, 'x-qveil-pass-token');
    if (hdr) { const p = verifyPassToken(hdr); if (p) return p; }
    const cookies = parseCookies(req);
    return cookies[WALL_COOKIE_NAME] ? verifyPassToken(cookies[WALL_COOKIE_NAME]) : null;
  }

  async function authenticateRequest(req, { consumeCredentials = true } = {}) {
    if (mode === 'open') return { ok: true, unlocked: true, tier: 'open', method: 'open', quotas: resolveQuotas('open', 'open') };
    const sess = inspectSessionPass(req);
    if (sess) return { ok: true, unlocked: true, tier: sess.tier, method: sess.method, subHash: sess.subHash || '', quotas: resolveQuotas(sess.tier, mode) };
    const ak = getHeaderStr(req, 'x-qveil-access-key');
    if (ak) { const r = await verifyAccessKey(ak); return r.ok ? { ...r, unlocked: true, quotas: resolveQuotas(r.tier, mode) } : { ok: false, unlocked: false, statusCode: r.statusCode || 401, error: r.error }; }
    const inv = getHeaderStr(req, 'x-qveil-invite-code');
    if (inv) { const r = redeemInviteCode(inv, { consume: consumeCredentials }); return r.ok ? { ...r, unlocked: true, quotas: resolveQuotas(r.tier, mode) } : { ok: false, unlocked: false, statusCode: r.statusCode || 401, error: r.error }; }
    const v = getHeaderStr(req, 'x-qveil-voucher');
    if (v) { const r = await verifyBlindVoucher(v); return r.ok ? { ...r, unlocked: true, quotas: resolveQuotas(r.tier, mode) } : { ok: false, unlocked: false, statusCode: r.statusCode || 401, error: r.error }; }
    return { ok: false, unlocked: false, statusCode: 401, tier: 'locked', quotas: resolveQuotas('locked', mode), error: 'Q-Veil Pass, Invite Code, or Blind Voucher required' };
  }

  async function handleUnlock(req, body, clientIp, isLoopback) {
    const tarpit = checkTarpit(clientIp, isLoopback);
    if (tarpit.blocked) {
      return { statusCode: 429, headers: { 'Retry-After': String(tarpit.retryAfterSec) }, body: { ok: false, error: 'Too many invalid attempts — temporarily blocked', retryAfterSec: tarpit.retryAfterSec } };
    }
    const b = body && typeof body === 'object' && !Array.isArray(body) ? body : {};
    const accessKey = typeof b.accessKey === 'string' && b.accessKey.trim() ? b.accessKey.trim() : getHeaderStr(req, 'x-qveil-access-key');
    const inviteCode = typeof b.inviteCode === 'string' && b.inviteCode.trim() ? b.inviteCode.trim() : getHeaderStr(req, 'x-qveil-invite-code');
    const voucher = b.voucher || getHeaderStr(req, 'x-qveil-voucher');
    const hasPow = typeof b.challenge === 'string' && (typeof b.nonce === 'string' || typeof b.nonce === 'number');

    let authRes;
    if (accessKey) authRes = await verifyAccessKey(accessKey);
    else if (inviteCode) authRes = redeemInviteCode(inviteCode, { consume: true });
    else if (voucher) authRes = await verifyBlindVoucher(voucher);
    else if (hasPow) authRes = verifyPowSolution(b.challenge, b.nonce, clientIp);
    else {
      const st = recordStrike(clientIp, isLoopback, 'empty_unlock');
      return { statusCode: st.blocked ? 429 : 400, headers: st.blocked ? { 'Retry-After': String(st.retryAfterSec) } : {}, body: { ok: false, error: 'Provide accessKey (QV-...), inviteCode (QVI-...), voucher, or PoW { challenge, nonce }' } };
    }
    if (!authRes.ok) {
      const st = recordStrike(clientIp, isLoopback, 'failed_unlock');
      return { statusCode: st.blocked ? 429 : (authRes.statusCode || 401), headers: st.blocked ? { 'Retry-After': String(st.retryAfterSec) } : {}, body: { ok: false, error: authRes.error || 'Unlock denied' } };
    }
    const ttl = authRes.tier === 'free_pow' ? Math.min(passTtlSec, 2 * 60 * 60) : passTtlSec;
    const { token, expiresAt } = mintPassToken({ tier: authRes.tier, method: authRes.method, subHash: authRes.subHash || '', inviteCodeId: authRes.inviteCodeId || '', ttlSec: ttl });
    return {
      statusCode: 200,
      headers: { 'Set-Cookie': buildPassCookieHeader(token, ttl, isHttpsRequest(req)) },
      body: { ok: true, unlocked: true, mode, tier: authRes.tier, quotas: resolveQuotas(authRes.tier, mode), passToken: token, expiresAt },
    };
  }

  function getStatusForRequest(req, clientIp) {
    if (mode === 'open') return { mode: 'open', unlocked: true, tier: 'open', quotas: resolveQuotas('open', 'open'), powRequired: false, powDifficulty: powBaseBits, subscribeUrl: SUBSCRIBE_URL };
    const sess = inspectSessionPass(req);
    const unlocked = Boolean(sess);
    const tier = unlocked ? sess.tier : 'locked';
    return { mode, unlocked, tier, quotas: resolveQuotas(tier, mode), powRequired: mode === 'tiered_pow' && !unlocked, powDifficulty: computePowDifficulty(clientIp), subscribeUrl: SUBSCRIBE_URL };
  }

  async function authorizeRoomAccess({ req, urlObj = null, bodyObj = null, roomId, isWrite = false, roomExists = false, role = '', hasValidAgentCert = false, verifyCastTicketFn = null, paidCastChannel = null, hasBroadcasterTicket = false, clientIp = '', isLoopback = true }) {
    // C3: Strict PPV paywall enforcement for paid Cast rooms (ALWAYS enforced even in 'open' mode or with a regular wall pass!)
    if (!isWrite && paidCastChannel && paidCastChannel.ticketCredits > 0) {
      const castTok = getHeaderStr(req, 'x-qveil-cast-ticket') || (urlObj && urlObj.searchParams ? String(urlObj.searchParams.get('castTicket') || '').trim() : '');
      if (castTok && typeof verifyCastTicketFn === 'function' && verifyCastTicketFn(castTok, roomId, paidCastChannel.channelId)) {
        return { allowed: true, canCreateRoom: false, tier: 'cast_viewer', method: 'cast_ticket', quotas: resolveQuotas('invited', mode) };
      }
      if (hasBroadcasterTicket) {
        return { allowed: true, canCreateRoom: false, tier: 'broadcaster', method: 'room_ticket', quotas: resolveQuotas('pass', mode) };
      }
      const st = recordStrike(clientIp, isLoopback, 'cast_ppv_paywall_denied');
      return {
        allowed: false,
        statusCode: st.blocked ? 429 : (castTok ? 403 : 402),
        headers: st.blocked ? { 'Retry-After': String(st.retryAfterSec) } : {},
        error: castTok
          ? 'Invalid, expired, or channel-mismatched Cast PPV ticket'
          : 'Paid Q-Veil Cast PPV ticket (castTicket) required for this broadcast room',
      };
    }

    if (mode === 'open') return { allowed: true, canCreateRoom: true, tier: 'open', quotas: resolveQuotas('open', 'open') };
    const auth = await authenticateRequest(req);
    if (auth.ok) return { allowed: true, canCreateRoom: true, ...auth };
    const jt = extractJoinToken(req, urlObj, bodyObj);
    if (jt) {
      if (verifyRoomJoinToken(jt, roomId) && roomExists) {
        return { allowed: true, canCreateRoom: false, tier: 'invited', method: 'join_token', quotas: resolveQuotas('invited', mode) };
      }
      const st = recordStrike(clientIp, isLoopback, 'invalid_join_token');
      return { allowed: false, statusCode: st.blocked ? 429 : 403, headers: st.blocked ? { 'Retry-After': String(st.retryAfterSec) } : {}, error: 'Invalid, expired, or room-mismatched Join Token (or room does not exist)' };
    }
    if (!isWrite && roomExists) {
      const castTok = getHeaderStr(req, 'x-qveil-cast-ticket') || (urlObj && urlObj.searchParams ? String(urlObj.searchParams.get('castTicket') || '').trim() : '');
      if (castTok && typeof verifyCastTicketFn === 'function' && verifyCastTicketFn(castTok, roomId)) {
        return { allowed: true, canCreateRoom: false, tier: 'cast_viewer', method: 'cast_ticket', quotas: resolveQuotas('invited', mode) };
      }
      if (role === 'agent_listener' && hasValidAgentCert) {
        return { allowed: true, canCreateRoom: false, tier: 'agent_listener', method: 'agent_cert', quotas: resolveQuotas('invited', mode) };
      }
    }
    const st = recordStrike(clientIp, isLoopback, 'room_wall_denied');
    return { allowed: false, statusCode: st.blocked ? 429 : (auth.statusCode || 401), headers: st.blocked ? { 'Retry-After': String(st.retryAfterSec) } : {}, error: auth.error || 'Q-Veil Pass, Invite Code, or room-scoped Join Token required' };
  }

  const isWorkbenchComputePath = (p) => (
    p === '/api/run' || p === '/api/run-qasm' || p === '/api/run-card' || p === '/api/fork' || p === '/api/verify' || p === '/api/export-intoto' ||
    p === '/api/q0' || p.startsWith('/api/q0/') || p === '/api/q1' || p.startsWith('/api/q1/') ||
    p === '/api/q2' || p.startsWith('/api/q2/') || p === '/api/h0' || p.startsWith('/api/h0/') ||
    p === '/api/puc' || p.startsWith('/api/puc/') || p === '/api/qveil/puc' || p.startsWith('/api/qveil/puc/') ||
    p === '/api/peercompute' || p.startsWith('/api/peercompute/')
  );

  const isAsyncDropUploadPath = (m, p) => (
    (m === 'POST' && (p === '/api/qveil/drop/async/create' || p === '/api/qveil/async-drop' || p.startsWith('/api/qveil/async-drop/'))) ||
    (m === 'PUT' && /^\/api\/qveil\/(?:drop\/async|async-drop)\/[^/]+\/chunk\/[^/]+$/.test(p)) ||
    (m === 'POST' && /^\/api\/qveil\/(?:drop\/async|async-drop)\/[^/]+\/finalize$/.test(p))
  );

  return {
    mode, SUBSCRIBE_URL, WALL_COOKIE_NAME, ephemeralSecret: !hasExplicitSecret,
    checkTarpit, recordStrike, computePowDifficulty, mintPowChallenge, verifyPowSolution,
    mintPassToken, verifyPassToken, mintRoomJoinToken, verifyRoomJoinToken,
    verifyAdminHeader, mintInviteCode, redeemInviteCode, revokeInviteCode,
    verifyAccessKey, verifyBlindVoucher, extractJoinToken, inspectSessionPass,
    authenticateRequest, authorizeRoomAccess, handleUnlock, getStatusForRequest,
    isWorkbenchComputePath, isAsyncDropUploadPath,
    quotasForTier: (tier) => resolveQuotas(tier, mode),
  };
}

module.exports = {
  SUBSCRIBE_URL, WALL_COOKIE_NAME, QUOTAS,
  isTestRuntime, resolveWallMode, countLeadingZeroBits, solvePowChallenge, createAbuseWall,
};
