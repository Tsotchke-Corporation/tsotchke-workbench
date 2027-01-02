'use strict';

/**
 * Thin HTTP route dispatcher for Q-Veil Anti-Abuse Wall, Room Init, Compute Aliases, & Cast Phase 1.
 * Keeps `server.js` diff minimal and clean.
 */

const crypto = require('node:crypto');
const { CREATOR_SHARE_BPS, PLATFORM_FEE_BPS } = require('./cast_ppv');

const ROOM_ID_RE = /^[a-zA-Z0-9_-]{4,64}$/;
const COMPUTE_PROFILE_BY_PATH = Object.freeze({
  '/api/q0': 'quantum_preflight/v1',
  '/api/q1': 'ghz_witness/v1',
  '/api/q2': 'qgt_witness/v1',
  '/api/h0': 'model_handoff_drill/v1',
});

function resolveCallerQuotaKey(access, clientIp) {
  if (access && typeof access.subHash === 'string' && access.subHash.trim()) {
    return `sub:${access.subHash.trim()}`;
  }
  if (typeof clientIp === 'string' && clientIp.trim()) {
    return `ip:${clientIp.trim()}`;
  }
  return 'anon';
}

function countActiveRoomsForQuotaKey(roomsMap, quotaKey) {
  if (!quotaKey) return 0;
  let n = 0;
  for (const room of roomsMap.values()) {
    if (room.creatorQuotaKey === quotaKey) n += 1;
  }
  return n;
}

function applyRoomWallQuotas(room, access, clientIp) {
  if (!room) return;
  if (!room.creatorQuotaKey) room.creatorQuotaKey = resolveCallerQuotaKey(access, clientIp);
  if (!access || access.tier === 'open') return;
  if (!room.quotaMaxLiveBytes && access.quotas && access.quotas.maxLiveBytes > 0) {
    room.quotaMaxLiveBytes = access.quotas.maxLiveBytes;
  }
  if (!room.quotaMaxBroadcastViewers && access.quotas && access.quotas.maxBroadcastViewers > 0) {
    room.quotaMaxBroadcastViewers = access.quotas.maxBroadcastViewers;
  }
  if (typeof room.cumulativeLiveBytes !== 'number') room.cumulativeLiveBytes = 0;
}

function checkRoomCreationQuota(roomsMap, access, clientIp, wallMode) {
  if (wallMode === 'open' || !access) return { ok: true };
  if (!access.canCreateRoom) {
    return { ok: false, statusCode: 403, error: 'Room-scoped Join Token cannot create new rooms' };
  }
  const maxRooms = access.quotas && Number.isSafeInteger(access.quotas.maxRoomsPerIp) ? access.quotas.maxRoomsPerIp : 0;
  if (maxRooms <= 0) {
    return { ok: false, statusCode: 403, error: 'Room creation not permitted for current tier' };
  }
  const quotaKey = resolveCallerQuotaKey(access, clientIp);
  if (countActiveRoomsForQuotaKey(roomsMap, quotaKey) >= maxRooms) {
    return { ok: false, statusCode: 429, error: `Active room limit reached for ${access.tier} tier (max ${maxRooms})` };
  }
  return { ok: true, quotaKey };
}

async function handleWave132Http({
  req,
  res,
  pathname,
  clientIp,
  loopback,
  abuseWall,
  castStore,
  roomsMap,
  maxQveilRooms,
  serverInstanceId,
  getOrCreateQveilRoom,
  pruneQveilRooms,
  readJsonBody,
  sendJson,
  planJob,
  executeAndBuildCard,
  gallery,
  checkComputeRateLimit,
  verifyCreatorRoomTicket,
}) {
  // 1. Always enforce strike tarpit on API routes
  if (pathname.startsWith('/api/')) {
    const tarpit = abuseWall.checkTarpit(clientIp, loopback);
    if (tarpit.blocked) {
      sendJson(res, 429, { ok: false, error: 'Too many invalid requests — temporarily tarpitted', retryAfterSec: tarpit.retryAfterSec }, { 'Retry-After': String(tarpit.retryAfterSec) });
      return true;
    }
  }

  // 2. Wall management & unlock routes (/api/qveil/wall/*)
  if (pathname.startsWith('/api/qveil/wall/')) {
    if (req.method === 'GET' && pathname === '/api/qveil/wall/status') {
      sendJson(res, 200, abuseWall.getStatusForRequest(req, clientIp));
      return true;
    }
    if (req.method === 'GET' && pathname === '/api/qveil/wall/challenge') {
      sendJson(res, 200, abuseWall.mintPowChallenge(clientIp));
      return true;
    }
    if (req.method === 'POST' && pathname === '/api/qveil/wall/unlock') {
      const body = await readJsonBody(req, 16 * 1024);
      const out = await abuseWall.handleUnlock(req, body, clientIp, loopback);
      sendJson(res, out.statusCode, out.body, out.headers);
      return true;
    }
    if (req.method === 'POST' && pathname === '/api/qveil/wall/room-invite') {
      const body = await readJsonBody(req, 8 * 1024);
      const roomId = typeof (body && body.roomId) === 'string' ? body.roomId.trim() : '';
      if (!ROOM_ID_RE.test(roomId)) {
        sendJson(res, 400, { ok: false, error: 'Valid roomId (4-64 alphanumeric/_/- chars) required' });
        return true;
      }
      const now = Date.now();
      pruneQveilRooms(now);
      const room = roomsMap.get(roomId);
      const hasValidCreatorTicket = Boolean(
        room &&
        typeof verifyCreatorRoomTicket === 'function' &&
        verifyCreatorRoomTicket(req, body, roomId, room)
      );

      let auth = null;
      if (!hasValidCreatorTicket) {
        if (abuseWall.mode !== 'open') {
          auth = await abuseWall.authenticateRequest(req);
          if (!auth.ok) {
            const st = abuseWall.recordStrike(clientIp, loopback, 'room_invite_denied');
            sendJson(res, st.blocked ? 429 : (auth.statusCode || 401), { ok: false, error: auth.error || 'Unlocked pass required to mint room join token' }, st.blocked ? { 'Retry-After': String(st.retryAfterSec) } : undefined);
            return true;
          }
        } else {
          auth = { ok: true, tier: 'open' };
        }
      }

      if (!room) {
        sendJson(res, 403, { ok: false, error: 'Room does not exist or caller is not authorized to mint join tokens for this room' });
        return true;
      }

      if (!hasValidCreatorTicket) {
        const callerQuotaKey = resolveCallerQuotaKey(auth, clientIp);
        if (!room.creatorQuotaKey || room.creatorQuotaKey !== callerQuotaKey) {
          const st = abuseWall.recordStrike(clientIp, loopback, 'room_invite_owner_mismatch');
          sendJson(res, st.blocked ? 429 : 403, { ok: false, error: 'Only the room creator or authorized initiator/broadcaster can mint join tokens for this room' }, st.blocked ? { 'Retry-After': String(st.retryAfterSec) } : undefined);
          return true;
        }
      }

      const minted = abuseWall.mintRoomJoinToken(roomId);
      if (!minted) {
        sendJson(res, 400, { ok: false, error: 'Valid roomId (4-64 alphanumeric/_/- chars) required' });
        return true;
      }
      sendJson(res, 200, { ok: true, roomId: minted.roomId, joinToken: minted.joinToken, jt: minted.joinToken, expiresAt: minted.expiresAt });
      return true;
    }
    if (req.method === 'POST' && (pathname === '/api/qveil/wall/mint-invite' || pathname === '/api/qveil/wall/revoke-invite')) {
      const adm = abuseWall.verifyAdminHeader(req);
      if (!adm.ok) {
        const st = abuseWall.recordStrike(clientIp, loopback, 'wall_admin_denied');
        sendJson(res, st.blocked ? 429 : adm.statusCode, { ok: false, error: adm.error }, st.blocked ? { 'Retry-After': String(st.retryAfterSec) } : undefined);
        return true;
      }
      const body = await readJsonBody(req, 8 * 1024);
      if (pathname === '/api/qveil/wall/mint-invite') {
        sendJson(res, 200, { ok: true, ...abuseWall.mintInviteCode(body || {}) });
      } else {
        const rev = abuseWall.revokeInviteCode(body || {});
        sendJson(res, rev.ok ? 200 : rev.statusCode, rev);
      }
      return true;
    }
    sendJson(res, 404, { ok: false, error: 'Unknown wall route' });
    return true;
  }

  // 3. Room pre-initialization route (POST /api/qveil/room & POST /api/qveil/rooms)
  if (req.method === 'POST' && (pathname === '/api/qveil/room' || pathname === '/api/qveil/rooms')) {
    const access = abuseWall.mode === 'open'
      ? { ok: true, canCreateRoom: true, tier: 'open', quotas: abuseWall.quotasForTier('open') }
      : await abuseWall.authenticateRequest(req);
    if (!access.ok) {
      const st = abuseWall.recordStrike(clientIp, loopback, 'room_create_wall_denied');
      sendJson(res, st.blocked ? 429 : (access.statusCode || 401), { ok: false, error: access.error || 'Unlocked pass required to create a room', subscribeUrl: abuseWall.SUBSCRIBE_URL }, st.blocked ? { 'Retry-After': String(st.retryAfterSec) } : undefined);
      return true;
    }
    access.canCreateRoom = true;
    const body = await readJsonBody(req, 8 * 1024);
    const roomId = typeof body.roomId === 'string' && body.roomId.trim()
      ? body.roomId.trim()
      : ('qv-' + crypto.randomBytes(12).toString('hex'));
    if (!ROOM_ID_RE.test(roomId)) {
      sendJson(res, 400, { ok: false, error: 'roomId must be 4-64 alphanumeric/_/- characters' });
      return true;
    }
    const now = Date.now();
    pruneQveilRooms(now);
    const callerQuotaKey = resolveCallerQuotaKey(access, clientIp);
    const existingRoom = roomsMap.get(roomId);
    if (existingRoom) {
      if (!existingRoom.creatorQuotaKey || existingRoom.creatorQuotaKey !== callerQuotaKey) {
        sendJson(res, 409, { ok: false, error: 'Room already exists and belongs to a different creator' });
        return true;
      }
    } else {
      const qCheck = checkRoomCreationQuota(roomsMap, access, clientIp, abuseWall.mode);
      if (!qCheck.ok) {
        sendJson(res, qCheck.statusCode, { ok: false, error: qCheck.error });
        return true;
      }
    }
    const reqMode = String(body.mode || 'pending').trim().toLowerCase();
    const roomMode = reqMode === 'broadcast' ? 'broadcast' : (reqMode === 'p2p' ? 'p2p' : 'pending');
    const roomRes = getOrCreateQveilRoom(roomId, now, maxQveilRooms, clientIp, loopback, { mode: roomMode });
    if (roomRes.error) {
      sendJson(res, roomRes.statusCode, { ok: false, error: roomRes.error });
      return true;
    }
    applyRoomWallQuotas(roomRes.room, access, clientIp);
    const minted = abuseWall.mintRoomJoinToken(roomId);
    sendJson(res, 200, {
      ok: true,
      roomId,
      mode: roomRes.room.mode,
      joinToken: minted.joinToken,
      jt: minted.joinToken,
      expiresAt: minted.expiresAt,
      serverInstanceId,
    });
    return true;
  }

  // 4. Q-Veil Cast Phase 1 routes (/api/qveil/cast/*)
  if (pathname.startsWith('/api/qveil/cast/')) {
    if (req.method === 'POST' && pathname === '/api/qveil/cast/channel') {
      if (abuseWall.mode !== 'open') {
        const auth = await abuseWall.authenticateRequest(req);
        if (!auth.ok) {
          const st = abuseWall.recordStrike(clientIp, loopback, 'cast_channel_wall_denied');
          sendJson(res, st.blocked ? 429 : (auth.statusCode || 401), { ok: false, error: auth.error || 'Unlocked pass required to publish a Cast channel', subscribeUrl: abuseWall.SUBSCRIBE_URL }, st.blocked ? { 'Retry-After': String(st.retryAfterSec) } : undefined);
          return true;
        }
      }
      const body = await readJsonBody(req, 64 * 1024);
      const out = castStore.registerChannel(body);
      if (out.error) {
        if (out.statusCode === 403) abuseWall.recordStrike(clientIp, loopback, 'cast_bad_signature');
        sendJson(res, out.statusCode, { ok: false, error: out.error });
        return true;
      }
      sendJson(res, 200, { ok: true, channel: out.channel });
      return true;
    }
    if (req.method === 'GET' && pathname === '/api/qveil/cast/channels') {
      const list = castStore.listChannels();
      sendJson(res, 200, { ok: true, channels: list, count: list.length, creatorShareBps: CREATOR_SHARE_BPS, platformFeeBps: PLATFORM_FEE_BPS });
      return true;
    }
    const chMatch = req.method === 'GET' ? pathname.match(/^\/api\/qveil\/cast\/channels\/([^/]+)$/) : null;
    if (chMatch) {
      let id = '';
      try { id = decodeURIComponent(chMatch[1]); } catch { sendJson(res, 400, { ok: false, error: 'Invalid channelId' }); return true; }
      const found = castStore.getChannel(id);
      if (!found) { sendJson(res, 404, { ok: false, error: 'Cast channel not found' }); return true; }
      sendJson(res, 200, { ok: true, ...found });
      return true;
    }
    if (req.method === 'POST' && (pathname === '/api/qveil/cast/unlock' || pathname === '/api/qveil/cast/tip')) {
      const body = await readJsonBody(req, 64 * 1024);
      const out = pathname.endsWith('/unlock') ? await castStore.unlockChannel(body) : await castStore.tipChannel(body);
      if (out.error) {
        if (out.statusCode === 403 || out.statusCode === 409) abuseWall.recordStrike(clientIp, loopback, 'cast_credit_rejected');
        sendJson(res, out.statusCode, { ok: false, error: out.error });
        return true;
      }
      sendJson(res, 200, out.result);
      return true;
    }
    const payMatch = req.method === 'GET' ? pathname.match(/^\/api\/qveil\/cast\/payouts\/([^/]+)$/) : null;
    if (payMatch) {
      let id = '';
      try { id = decodeURIComponent(payMatch[1]); } catch { sendJson(res, 400, { ok: false, error: 'Invalid channelId' }); return true; }
      const p = castStore.getPayouts(id);
      if (!p) { sendJson(res, 404, { ok: false, error: 'Cast channel not found' }); return true; }
      sendJson(res, 200, { ok: true, ...p });
      return true;
    }
    sendJson(res, 404, { ok: false, error: 'Unknown Cast route' });
    return true;
  }

  // 5. Workbench compute wall gate (fail-closed BEFORE compute endpoints execute)
  if (abuseWall.mode !== 'open' && abuseWall.isWorkbenchComputePath(pathname)) {
    const auth = await abuseWall.authenticateRequest(req);
    if (!auth.ok) {
      const st = abuseWall.recordStrike(clientIp, loopback, 'compute_wall_denied');
      sendJson(res, st.blocked ? 429 : (auth.statusCode || 401), { ok: false, error: auth.error || 'Unlocked Q-Veil Pass required for Workbench compute', wallMode: abuseWall.mode, subscribeUrl: abuseWall.SUBSCRIBE_URL }, st.blocked ? { 'Retry-After': String(st.retryAfterSec) } : undefined);
      return true;
    }
  }

  // 6. Authenticated Workbench compute alias routes (/api/q0, /api/q1, /api/q2, /api/h0, /api/run-card)
  if (req.method === 'POST' && (pathname === '/api/run-card' || Object.hasOwn(COMPUTE_PROFILE_BY_PATH, pathname))) {
    if (typeof checkComputeRateLimit === 'function') {
      const rl = checkComputeRateLimit(clientIp, Date.now(), loopback);
      if (!rl.allowed) {
        sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
        return true;
      }
    }
    const body = await readJsonBody(req);
    const hasFixture = typeof body.fixtureId === 'string' && Object.hasOwn(gallery, body.fixtureId);
    const jobInput = hasFixture
      ? gallery[body.fixtureId]
      : (Object.hasOwn(COMPUTE_PROFILE_BY_PATH, pathname) ? { ...body, jobType: body.jobType || COMPUTE_PROFILE_BY_PATH[pathname] } : body);
    if (!jobInput || !jobInput.spec) {
      sendJson(res, 400, { error: 'fixtureId or { jobType, spec } required' });
      return true;
    }
    sendJson(res, 200, executeAndBuildCard(planJob(jobInput)));
    return true;
  }

  return false;
}

module.exports = {
  resolveCallerQuotaKey,
  countActiveRoomsForQuotaKey,
  applyRoomWallQuotas,
  checkRoomCreationQuota,
  handleWave132Http,
};
