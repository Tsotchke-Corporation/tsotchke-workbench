'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const {
  createWorkbenchServer,
  QVEIL_ROOMS,
  checkComputeRateLimit,
  getClientIp,
  isRequestLoopback,
  trustCfProxy,
  isPrivateOrLoopbackIp,
} = require('../server');
const { resolveWallMode, solvePowChallenge, createAbuseWall, SUBSCRIBE_URL } = require('../src/abuse_wall');
const { splitPayout95_5, signChannelPayload, createCastStore } = require('../src/cast_ppv');
const castLens = require('../public/qveil_cast_lens');
const { loadMoonlabPqcWasm } = require('../public/moonlab_pqc_wasm');
const { QVeilRoomClient } = require('../public/qveil_room');
const dropMod = require('../public/drop');

function openSse(url, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.get(url, { headers }, (res) => {
      if (res.statusCode !== 200) {
        let body = '';
        res.on('data', (c) => { body += c.toString('utf8'); });
        res.on('end', () => resolve({ statusCode: res.statusCode, body, close: () => {} }));
        return;
      }
      resolve({
        statusCode: 200,
        headers: res.headers,
        res,
        close: () => {
          try { req.destroy(); } catch {}
          try { res.destroy(); } catch {}
        },
      });
    });
    req.on('error', reject);
  });
}

function makeEd25519Creator() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const rawPubHex = spki.subarray(spki.length - 32).toString('hex');
  return { rawPubHex, privateKey };
}

test('Wave 132 #1: resolveWallMode defaults to pass_or_invite in prod/non-test, open in test/explicit open, and strictly enforces QVEIL_WALL_MODE', () => {
  assert.equal(resolveWallMode({}, { NODE_ENV: 'production' }, []), 'pass_or_invite');
  assert.equal(resolveWallMode({}, { RAILWAY_ENVIRONMENT: 'production' }, []), 'pass_or_invite');
  assert.equal(resolveWallMode({}, {}, []), 'pass_or_invite');
  assert.equal(resolveWallMode({}, { NODE_ENV: 'test' }, []), 'open');
  assert.equal(resolveWallMode({ wallMode: 'open' }, { NODE_ENV: 'production' }, []), 'open');
  assert.equal(resolveWallMode({}, { NODE_ENV: 'test', QVEIL_WALL_MODE: 'pass_or_invite' }, []), 'pass_or_invite');
  assert.equal(resolveWallMode({}, { NODE_ENV: 'test', QVEIL_WALL_MODE: 'tiered_pow' }, []), 'tiered_pow');
  assert.equal(resolveWallMode({ wallMode: 'unknown_mode' }, { NODE_ENV: 'test' }, []), 'pass_or_invite');
});

test('Wave 132 #2: Hard Wall (pass_or_invite) fails closed across rooms, relay, async-drop, Cast channel create, Workbench compute, and rejects PoW', async () => {
  const srv = createWorkbenchServer({
    wallMode: 'pass_or_invite',
    wallSecret: 'test-wall-secret-01',
    wallAdminKey: 'admin-key-secret-01',
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const status = await fetch(`${base}/api/qveil/wall/status`).then((r) => r.json());
    assert.equal(status.mode, 'pass_or_invite');
    assert.equal(status.unlocked, false);
    assert.equal(status.powRequired, false);
    assert.equal(status.subscribeUrl, SUBSCRIBE_URL);

    // Block room creation & unknown room probing
    const blockedChecks = [
      fetch(`${base}/api/qveil/room`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ roomId: 'room-unauth-1' }) }),
      fetch(`${base}/api/qveil/rooms`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ roomId: 'room-unauth-2' }) }),
      fetch(`${base}/api/qveil/relay`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ roomId: 'room-unauth-3', senderId: 'mallory', opaqueEnvelope: { x: 1 } }) }),
      fetch(`${base}/api/qveil/relay-bin?roomId=room-unauth-4&senderId=mallory`, { method: 'POST', body: Buffer.from([1, 2, 3]) }),
      fetch(`${base}/api/qveil/poll?roomId=room-unauth-probe&since=0`),
      fetch(`${base}/api/qveil/stream?roomId=room-unauth-probe&since=0`),
      fetch(`${base}/api/qveil/chunk?roomId=room-unauth-probe&seq=1`),
      // Block async drop uploads (both canonical and alias)
      fetch(`${base}/api/qveil/drop/async/create`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ declaredCipherBytes: 1024, expectedChunks: 1 }) }),
      fetch(`${base}/api/qveil/async-drop/create`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ declaredCipherBytes: 1024, expectedChunks: 1 }) }),
      // Block Cast channel publish
      fetch(`${base}/api/qveil/cast/channel`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ channelId: 'bad-unauth' }) }),
      // Block ALL Workbench compute endpoints
      fetch(`${base}/api/run`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ fixtureId: 'z_vs_identity' }) }),
      fetch(`${base}/api/run-card`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ fixtureId: 'z_vs_identity' }) }),
      fetch(`${base}/api/q0`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ fixtureId: 'z_vs_identity' }) }),
      fetch(`${base}/api/q1`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ fixtureId: 'ghz3_144_shots' }) }),
      fetch(`${base}/api/q2`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ fixtureId: 'qgt_gauge_invariance' }) }),
      fetch(`${base}/api/h0`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ fixtureId: 'handoff_full_tier_s' }) }),
      fetch(`${base}/api/puc/verify`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }),
      fetch(`${base}/api/qveil/puc/verify`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }),
      fetch(`${base}/api/peercompute/run`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }),
    ];
    const responses = await Promise.all(blockedChecks);
    for (const r of responses) {
      assert.equal(r.status, 401, `Expected 401 for ${r.url}, got ${r.status}`);
    }

    // PoW unlock MUST be rejected with 403 in pass_or_invite mode
    const ch = await fetch(`${base}/api/qveil/wall/challenge`).then((r) => r.json());
    const powRes = await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ challenge: ch.challenge, nonce: '0' }),
    });
    assert.equal(powRes.status, 403);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Wave 132 #3: Invited Recipient Exception (jt) allows zero-friction PQ handshake in THAT existing room ONLY and rejects cross-room/new-room/compute abuse', async () => {
  const srv = createWorkbenchServer({
    wallMode: 'pass_or_invite',
    wallSecret: 'test-wall-secret-03',
    wallAdminKey: 'admin-key-03',
    verifyAccessKeyFn: async (key) => (key === 'QV-SOVEREIGN-ACTIVE-001' ? { ok: true, active: true, tier: 'sovereign' } : { ok: false }),
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const roomA = 'qv-invited-room-a-' + crypto.randomBytes(4).toString('hex');
  const roomB = 'qv-other-room-b-' + crypto.randomBytes(4).toString('hex');
  try {
    // Creator unlocks with QV-... Access Key
    const unlockRes = await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-Proto': 'https' },
      body: JSON.stringify({ accessKey: 'QV-SOVEREIGN-ACTIVE-001' }),
    });
    assert.equal(unlockRes.status, 200);
    const setCookie = unlockRes.headers.get('set-cookie') || '';
    assert.ok(setCookie.includes('qveil_wall_pass='));
    assert.ok(setCookie.includes('HttpOnly'));
    assert.ok(setCookie.includes('SameSite=Strict'));
    assert.ok(setCookie.includes('Path=/'));
    assert.ok(setCookie.includes('Secure'));
    const cookiePair = setCookie.split(';')[0];
    assert.ok(cookiePair.startsWith('qveil_wall_pass='));
    // Verify Cookie-based unlock also works on status & room creation
    const statusUnlocked = await fetch(`${base}/api/qveil/wall/status`, {
      headers: { Cookie: cookiePair },
    }).then((r) => r.json());
    assert.equal(statusUnlocked.unlocked, true);
    assert.equal(statusUnlocked.tier, 'sovereign');
    assert.equal(statusUnlocked.quotas.maxLiveBytes, 50 * 1024 ** 3);
    assert.equal(statusUnlocked.quotas.maxAsyncBytes, 2 * 1024 ** 3);
    assert.equal(statusUnlocked.quotas.maxBroadcastViewers, 128);

    const unlockBody = await unlockRes.json();
    assert.equal(unlockBody.tier, 'sovereign');
    const passHeader = { 'X-QVeil-Pass-Token': unlockBody.passToken };

    // Creator pre-creates roomA & roomB; gets jt ONLY for roomA
    const initA = await fetch(`${base}/api/qveil/rooms`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...passHeader },
      body: JSON.stringify({ roomId: roomA, mode: 'p2p' }),
    }).then((r) => r.json());
    assert.equal(initA.ok, true);
    assert.ok(initA.joinToken && initA.joinToken.includes('.'));
    const jtA = initA.joinToken;

    const initB = await fetch(`${base}/api/qveil/rooms`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...passHeader },
      body: JSON.stringify({ roomId: roomB, mode: 'p2p' }),
    }).then((r) => r.json());
    assert.equal(initB.ok, true);

    // 1. Invited peer using jtA on roomA succeeds on SSE (?jt=), poll, relay, relay-bin, chunk!
    const sseOk = await openSse(`${base}/api/qveil/stream?roomId=${roomA}&since=0&jt=${encodeURIComponent(jtA)}`);
    assert.equal(sseOk.statusCode, 200);
    sseOk.close();

    const pollOk = await fetch(`${base}/api/qveil/poll?roomId=${roomA}&since=0`, {
      headers: { 'X-QVeil-Join-Token': jtA },
    });
    assert.equal(pollOk.status, 200);

    // Full real Moonlab PQC handshake: creator (pass) <-> invited recipient (jtA ONLY, zero pass!)
    const wasmBytes = new Uint8Array(fs.readFileSync(path.join(__dirname, '..', 'public', 'wasm', 'moonlab_pqc.wasm')));
    const pqc = await loadMoonlabPqcWasm(wasmBytes);
    const roomLive = 'qv-invited-pqc-' + crypto.randomBytes(4).toString('hex');
    const initLive = await fetch(`${base}/api/qveil/rooms`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...passHeader },
      body: JSON.stringify({ roomId: roomLive, mode: 'p2p' }),
    }).then((r) => r.json());

    let creatorRecv = null;
    let peerRecv = null;
    // Creator client uses pass cookie via custom fetch wrapper; peer uses ONLY joinToken natively in QVeilRoomClient!
    const origFetch = global.fetch;
    global.fetch = (url, opts = {}) => {
      const sUrl = String(url);
      const sBody = typeof opts.body === 'string' ? opts.body : '';
      const hdrs = { ...(opts.headers || {}) };
      const isBob = Boolean(hdrs['X-QVeil-Join-Token']) || sBody.includes(initLive.joinToken);
      if (!isBob && (sUrl.includes(roomLive) || sBody.includes(roomLive))) {
        hdrs.Cookie = cookiePair;
      }
      return origFetch(url, { ...opts, headers: hdrs });
    };
    const alice = new QVeilRoomClient({
      baseUrl: base, roomId: roomLive, role: 'initiator', pqc,
      onMessage: (m) => { if (m.type === 'chat') creatorRecv = m.text; },
    });
    const bob = new QVeilRoomClient({
      baseUrl: base, roomId: roomLive, role: 'responder', pqc, joinToken: initLive.joinToken,
      onMessage: (m) => { if (m.type === 'chat') peerRecv = m.text; },
    });
    try {
      await alice.start({ pollIntervalMs: 30 });
      await bob.start({ pollIntervalMs: 30 });
      const deadline = Date.now() + 8000;
      while ((alice.state !== 'connected' || bob.state !== 'connected') && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      assert.equal(alice.state, 'connected');
      assert.equal(bob.state, 'connected');
      assert.equal(alice.sas, bob.sas);
      await alice.sendEncrypted({ type: 'chat', text: 'hello invited peer' });
      await bob.sendEncrypted({ type: 'chat', text: 'hello creator via jt' });
      const msgDeadline = Date.now() + 5000;
      while ((!creatorRecv || !peerRecv) && Date.now() < msgDeadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      assert.equal(peerRecv, 'hello invited peer');
      assert.equal(creatorRecv, 'hello creator via jt');
    } finally {
      alice.stop();
      bob.stop();
      global.fetch = origFetch;
      QVEIL_ROOMS.delete(roomLive);
    }

    // 2. Strict Scoping: jtA MUST be rejected on roomB (existing different room)
    const crossRoomPoll = await fetch(`${base}/api/qveil/poll?roomId=${roomB}&since=0`, {
      headers: { 'X-QVeil-Join-Token': jtA },
    });
    assert.equal(crossRoomPoll.status, 403);

    const crossRoomRelay = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Join-Token': jtA },
      body: JSON.stringify({ roomId: roomB, senderId: 'bob', opaqueEnvelope: { x: 1 } }),
    });
    assert.equal(crossRoomRelay.status, 403);

    // 3. /wall/room-invite MUST reject non-existent rooms (403), and a jt for a non-existent room & tampered jt MUST be rejected
    const missingRoom = 'qv-nonexistent-' + crypto.randomBytes(4).toString('hex');
    const mintForMissingRes = await fetch(`${base}/api/qveil/wall/room-invite`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...passHeader },
      body: JSON.stringify({ roomId: missingRoom }),
    });
    assert.equal(mintForMissingRes.status, 403);
    const directMissingJt = srv.abuseWall.mintRoomJoinToken(missingRoom);
    const createViaJt = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Join-Token': directMissingJt.joinToken },
      body: JSON.stringify({ roomId: missingRoom, senderId: 'mallory', opaqueEnvelope: { x: 1 } }),
    });
    assert.equal(createViaJt.status, 403);

    const tamperedJt = jtA.slice(0, -4) + 'AAAA';
    const tamperRes = await fetch(`${base}/api/qveil/poll?roomId=${roomA}&since=0`, {
      headers: { 'X-QVeil-Join-Token': tamperedJt },
    });
    assert.equal(tamperRes.status, 403);

    // 4. jtA CANNOT upload async drops or call Workbench compute!
    const jtAsync = await fetch(`${base}/api/qveil/drop/async/create`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Join-Token': jtA },
      body: JSON.stringify({ declaredCipherBytes: 1024, expectedChunks: 1 }),
    });
    assert.equal(jtAsync.status, 401);

    const jtCompute = await fetch(`${base}/api/q0`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Join-Token': jtA },
      body: JSON.stringify({ fixtureId: 'z_vs_identity' }),
    });
    assert.equal(jtCompute.status, 401);
  } finally {
    QVEIL_ROOMS.delete(roomA);
    QVEIL_ROOMS.delete(roomB);
    await new Promise((r) => srv.close(r));
  }
});

test('Wave 132 #4: Operator QVI invite minting, max-uses enforcement, instant revocation (incl. active sessions), QV Access Key 60s caching & Blind Voucher unlock', async () => {
  let keyVerifyCalls = 0;
  let voucherVerifyCalls = 0;
  const srv = createWorkbenchServer({
    wallMode: 'pass_or_invite',
    wallSecret: 'test-wall-secret-04',
    wallAdminKey: 'super-secret-admin-04',
    verifyAccessKeyFn: async (key) => {
      keyVerifyCalls += 1;
      if (key === 'QV-PRO-USER-9999') return { ok: true, active: true, tier: 'pro' };
      return { ok: false, error: 'Subscription canceled' };
    },
    verifyVoucherFn: async (v) => {
      voucherVerifyCalls += 1;
      if (v === 'blind-voucher-valid-1') return { ok: true, tier: 'team' };
      return { ok: false, error: 'Voucher already spent' };
    },
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    // Admin gate rejects missing or wrong X-QVeil-Wall-Admin
    const badAdmin = await fetch(`${base}/api/qveil/wall/mint-invite`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Wall-Admin': 'wrong-key' },
      body: JSON.stringify({ tier: 'pro', maxUses: 2 }),
    });
    assert.equal(badAdmin.status, 403);

    // Mint a 2-use QVI invite code
    const minted = await fetch(`${base}/api/qveil/wall/mint-invite`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Wall-Admin': 'super-secret-admin-04' },
      body: JSON.stringify({ tier: 'pro', maxUses: 2, ttlSec: 3600, note: 'beta-partner' }),
    }).then((r) => r.json());
    assert.equal(minted.ok, true);
    assert.ok(minted.inviteCode.startsWith('QVI-'));

    // Redeem twice (succeeds), 3rd time fails with 403 (maxUses exhausted)
    const u1 = await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteCode: minted.inviteCode }),
    });
    assert.equal(u1.status, 200);
    const u1Body = await u1.json();
    assert.equal(u1Body.tier, 'pro');

    const u2 = await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteCode: minted.inviteCode }),
    });
    assert.equal(u2.status, 200);

    const u3 = await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteCode: minted.inviteCode }),
    });
    assert.equal(u3.status, 403);

    // Active passToken from u1 works on compute BEFORE revocation
    const okRun = await fetch(`${base}/api/q0`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Pass-Token': u1Body.passToken },
      body: JSON.stringify({ fixtureId: 'z_vs_identity' }),
    });
    assert.equal(okRun.status, 200);

    // Revoke invite -> immediately kills active session token from u1!
    const rev = await fetch(`${base}/api/qveil/wall/revoke-invite`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Wall-Admin': 'super-secret-admin-04' },
      body: JSON.stringify({ codeId: minted.codeId }),
    }).then((r) => r.json());
    assert.equal(rev.revoked, true);

    const revokedRun = await fetch(`${base}/api/q0`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Pass-Token': u1Body.passToken },
      body: JSON.stringify({ fixtureId: 'z_vs_identity' }),
    });
    assert.equal(revokedRun.status, 401);

    // QV-... Access Key verification + 60s SHA-256 caching
    const k1 = await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ accessKey: 'QV-PRO-USER-9999' }),
    });
    assert.equal(k1.status, 200);
    const k2 = await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ accessKey: 'QV-PRO-USER-9999' }),
    });
    assert.equal(k2.status, 200);
    assert.equal(keyVerifyCalls, 1, 'Active QV-... Access Key must be cached for 60s by SHA-256');

    const kBad = await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ accessKey: 'QV-CANCELED-KEY' }),
    });
    assert.equal(kBad.status, 401);

    // RFC 9474 Blind Voucher unlock via X-QVeil-Voucher header
    const vOk = await fetch(`${base}/api/q0`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Voucher': 'blind-voucher-valid-1' },
      body: JSON.stringify({ fixtureId: 'z_vs_identity' }),
    });
    assert.equal(vOk.status, 200);
    assert.equal(voucherVerifyCalls, 1);

    const vBad = await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ voucher: 'blind-voucher-spent' }),
    });
    assert.equal(vBad.status, 401);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Wave 132 #5: tiered_pow mode validates adaptive SHA-256 PoW, blocks replay, and enforces free_pow quota ceilings (rooms, async bytes, live bytes, broadcast viewers)', async () => {
  const srv = createWorkbenchServer({
    wallMode: 'tiered_pow',
    wallSecret: 'test-wall-secret-05',
    powBaseBits: 10, // fast deterministic solve in test; adaptive escalation verified too
    powMaxBits: 14,
    freePowQuotas: { maxLiveBytes: 4096 }, // override only live bytes for fast test while preserving exact async/rooms/viewers defaults
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const createdRooms = [];
  const openStreams = [];
  try {
    const st = await fetch(`${base}/api/qveil/wall/status`).then((r) => r.json());
    assert.equal(st.mode, 'tiered_pow');
    assert.equal(st.powRequired, true);
    assert.equal(st.powDifficulty, 10);

    // Request multiple challenges to verify adaptive burst escalation (10 -> 11 -> 12)
    const ch1 = await fetch(`${base}/api/qveil/wall/challenge`).then((r) => r.json());
    const ch2 = await fetch(`${base}/api/qveil/wall/challenge`).then((r) => r.json());
    const ch3 = await fetch(`${base}/api/qveil/wall/challenge`).then((r) => r.json());
    assert.ok(ch3.bits > ch1.bits, `Expected adaptive PoW difficulty escalation (${ch1.bits} -> ${ch3.bits})`);

    // Reject wrong PoW nonce
    const badNonce = await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ challenge: ch1.challenge, nonce: 'definitely-not-a-valid-solution-xyz' }),
    });
    assert.equal(badNonce.status, 401);

    // Solve ch1 validly -> unlocks free_pow tier!
    const solved = solvePowChallenge(ch1.challenge, ch1.bits);
    assert.ok(solved && solved.nonce !== undefined);
    const unlock = await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ challenge: ch1.challenge, nonce: solved.nonce }),
    });
    assert.equal(unlock.status, 200);
    const uBody = await unlock.json();
    assert.equal(uBody.tier, 'free_pow');
    assert.equal(uBody.quotas.maxAsyncBytes, 25 * 1024 * 1024);
    assert.equal(uBody.quotas.maxRoomsPerIp, 2);
    assert.equal(uBody.quotas.maxBroadcastViewers, 8);
    const passHdr = { 'X-QVeil-Pass-Token': uBody.passToken };

    // Replay of SAME PoW challenge MUST fail with 409 Conflict!
    const replayPow = await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ challenge: ch1.challenge, nonce: solved.nonce }),
    });
    assert.equal(replayPow.status, 409);

    // Free async drop quota cap: 26 MiB rejected (413), 1 MiB allowed (200)
    const bigAsync = await fetch(`${base}/api/qveil/drop/async/create`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...passHdr },
      body: JSON.stringify({ declaredCipherBytes: 26 * 1024 * 1024, expectedChunks: 26 }),
    });
    assert.equal(bigAsync.status, 413);

    const okAsync = await fetch(`${base}/api/qveil/drop/async/create`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...passHdr },
      body: JSON.stringify({ declaredCipherBytes: 1024 * 1024, expectedChunks: 1 }),
    });
    assert.equal(okAsync.status, 200);

    // Free rooms cap (maxRoomsPerIp = 2): room 1 & room 2 succeed, room 3 gets 429!
    for (let i = 1; i <= 2; i++) {
      const rid = `qv-pow-r${i}-` + crypto.randomBytes(4).toString('hex');
      createdRooms.push(rid);
      const r = await fetch(`${base}/api/qveil/relay`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', ...passHdr },
        body: JSON.stringify({ roomId: rid, senderId: 'alice', mode: i === 1 ? 'broadcast' : 'p2p', opaqueEnvelope: { hello: i } }),
      });
      assert.equal(r.status, 200);
    }
    const r3 = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...passHdr },
      body: JSON.stringify({ roomId: 'qv-pow-r3-' + crypto.randomBytes(4).toString('hex'), senderId: 'alice', opaqueEnvelope: { hello: 3 } }),
    });
    assert.equal(r3.status, 429);

    // Free live bytes cap (4096 B override): 5000 B binary frame gets 413!
    const overLive = await fetch(`${base}/api/qveil/relay-bin?roomId=${createdRooms[1]}&senderId=alice`, {
      method: 'POST', headers: { 'Content-Type': 'application/octet-stream', ...passHdr },
      body: Buffer.alloc(5000, 0x41),
    });
    assert.equal(overLive.status, 413);

    // Free broadcast viewers cap (maxBroadcastViewers = 8): 8 SSE viewers OK, 9th gets 429!
    const bcastRoom = createdRooms[0];
    for (let i = 0; i < 8; i++) {
      const s = await openSse(`${base}/api/qveil/stream?roomId=${bcastRoom}&role=viewer&since=0`, passHdr);
      assert.equal(s.statusCode, 200);
      openStreams.push(s);
    }
    const ninth = await openSse(`${base}/api/qveil/stream?roomId=${bcastRoom}&role=viewer&since=0`, passHdr);
    assert.equal(ninth.statusCode, 429);
  } finally {
    for (const s of openStreams) s.close();
    for (const rid of createdRooms) QVEIL_ROOMS.delete(rid);
    await new Promise((r) => srv.close(r));
  }
});

test('Wave 132 #6: Strike-based 429 tarpit automatically blocks abusive IPs with Retry-After header', async () => {
  const srv = createWorkbenchServer({
    wallMode: 'pass_or_invite',
    wallSecret: 'test-wall-secret-06',
    strikeThreshold: 3,
    strikeBlockMs: 30_000,
    enforceLoopbackStrikes: true,
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const r1 = await fetch(`${base}/api/q0`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(r1.status, 401);
    const r2 = await fetch(`${base}/api/q0`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(r2.status, 401);
    // 3rd strike trips tarpit -> 429 + Retry-After!
    const r3 = await fetch(`${base}/api/q0`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(r3.status, 429);
    const retryAfter = Number(r3.headers.get('retry-after'));
    assert.ok(Number.isFinite(retryAfter) && retryAfter >= 1);

    // Subsequent API requests from tarpitted IP are immediately blocked with 429 + Retry-After
    const r4 = await fetch(`${base}/api/qveil/wall/status`);
    assert.equal(r4.status, 429);
    assert.ok(Number(r4.headers.get('retry-after')) >= 1);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Wave 132 #7: Q-Veil Cast Phase 1 — Ed25519 provenance rejection on tampering/hijack, exact 95/5 integer payout split, SHA-256 nullifier replay block, tips & signed castTicket', async () => {
  // Exact integer split invariant across edge cases (zero float drift)
  for (const gross of [0, 1, 19, 20, 99, 100, 333_333, 1_000_000, 999_999_999_999]) {
    const s = splitPayout95_5(gross);
    assert.equal(s.creatorNetCredits + s.platformFeeCredits, gross);
    assert.equal(s.platformFeeCredits, Number((BigInt(gross) * 500n) / 10000n));
    assert.ok(s.creatorNetCredits >= Math.floor(gross * 0.95));
  }

  const creator1 = makeEd25519Creator();
  const attacker = makeEd25519Creator();
  const srv = createWorkbenchServer({
    wallMode: 'pass_or_invite',
    wallSecret: 'test-cast-secret-07',
    verifyAccessKeyFn: async (k) => (k === 'QV-CREATOR-PASS-7' ? { ok: true, active: true, tier: 'sovereign' } : { ok: false }),
    verifyCreditFn: async ({ creditToken, requiredCredits }) => {
      if (typeof creditToken === 'string' && creditToken.startsWith('bc-valid-')) {
        return { ok: true, amountCredits: requiredCredits };
      }
      return { ok: false, error: 'Invalid blind credit token' };
    },
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const castRoom = 'cast-synth-room-07';
  try {
    const unlock = await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ accessKey: 'QV-CREATOR-PASS-7' }),
    }).then((r) => r.json());
    const passHdr = { 'X-QVeil-Pass-Token': unlock.passToken };

    const channelFields = {
      channelId: 'synth-studio-07',
      title: 'Modular Tape Loops Live',
      creatorName: 'Kira Lindholm',
      broadcasterPubKeyHex: creator1.rawPubHex,
      ticketCredits: 1_000_000, // $1.00 = 1,000,000 uC -> 950,000 creator / 50,000 platform
      mediaCodec: 'av1-svc-opus',
      dropPackUrl: '/drop#async=qd-0123456789abcdef01234567',
      tags: ['music', 'synth', 'craft'],
      roomId: castRoom,
      description: 'Live modular patch session',
      live: true,
      topicVector: [0.5, -0.1, 0.4, 0.1],
      seq: 1,
    };
    const validSig = signChannelPayload(channelFields, creator1.privateKey);

    // 1. Tampered title MUST be rejected with HTTP 403!
    const tampered = await fetch(`${base}/api/qveil/cast/channel`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...passHdr },
      body: JSON.stringify({ ...channelFields, title: 'TAMPERED TITLE', signatureHex: validSig }),
    });
    assert.equal(tampered.status, 403);

    // 2. Valid Ed25519 signed channel registers cleanly and omits signatureHex from public responses!
    const regRes = await fetch(`${base}/api/qveil/cast/channel`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...passHdr },
      body: JSON.stringify({ ...channelFields, signatureHex: validSig }),
    });
    assert.equal(regRes.status, 200);
    const regBody = await regRes.json();
    assert.equal(regBody.channel.provenance.verified, true);
    assert.equal(regBody.channel.provenanceVerified, true);
    assert.equal(regBody.channel.seq, 1);
    assert.equal(regBody.channel.signatureHex, undefined);
    assert.equal(regBody.channel.provenance.algorithm, 'Ed25519');

    // 3. Different broadcaster key CANNOT hijack existing channelId (403)!
    const hijackFields = { ...channelFields, broadcasterPubKeyHex: attacker.rawPubHex, title: 'Hijacked' };
    const hijackSig = signChannelPayload(hijackFields, attacker.privateKey);
    const hijackRes = await fetch(`${base}/api/qveil/cast/channel`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...passHdr },
      body: JSON.stringify({ ...hijackFields, signatureHex: hijackSig }),
    });
    assert.equal(hijackRes.status, 403);

    // 4. Directory listing & single channel lookup
    const dir = await fetch(`${base}/api/qveil/cast/channels`).then((r) => r.json());
    assert.equal(dir.count, 1);
    assert.equal(dir.creatorShareBps, 9500);
    assert.equal(dir.platformFeeBps, 500);
    const single = await fetch(`${base}/api/qveil/cast/channels/synth-studio-07`).then((r) => r.json());
    assert.equal(single.channel.channelId, 'synth-studio-07');

    // Create the live broadcast room for the channel
    await fetch(`${base}/api/qveil/rooms`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...passHdr },
      body: JSON.stringify({ roomId: castRoom, mode: 'broadcast' }),
    });

    // 5. PPV unlock with Blind Credit -> 95% creator (950,000) / 5% platform (50,000) + signed castTicket
    const unlockPpv = await fetch(`${base}/api/qveil/cast/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ channelId: 'synth-studio-07', creditToken: 'bc-valid-ticket-001' }),
    });
    assert.equal(unlockPpv.status, 200);
    const ppvBody = await unlockPpv.json();
    assert.equal(ppvBody.split.grossCredits, 1_000_000);
    assert.equal(ppvBody.split.creatorNetCredits, 950_000);
    assert.equal(ppvBody.split.platformFeeCredits, 50_000);
    assert.ok(ppvBody.castTicket && ppvBody.castTicket.includes('.'));

    // Signed castTicket unlocks read-only viewer poll on the broadcast room without a subscription pass!
    const viewerPoll = await fetch(`${base}/api/qveil/poll?roomId=${castRoom}&role=viewer&since=0`, {
      headers: { 'X-QVeil-Cast-Ticket': ppvBody.castTicket },
    });
    assert.equal(viewerPoll.status, 200);

    // 6. Replaying SAME blind creditToken MUST fail with 409 Conflict!
    const replayPpv = await fetch(`${base}/api/qveil/cast/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ channelId: 'synth-studio-07', creditToken: 'bc-valid-ticket-001' }),
    });
    assert.equal(replayPpv.status, 409);

    // 7. Anonymous Blind-Credit Tip (200,000 uC -> 190,000 creator / 10,000 fee) + replay rejection
    const tipRes = await fetch(`${base}/api/qveil/cast/tip`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ channelId: 'synth-studio-07', amountCredits: 200_000, creditToken: 'bc-valid-tip-001', message: 'Incredible modular patch!' }),
    });
    assert.equal(tipRes.status, 200);
    const tipBody = await tipRes.json();
    assert.equal(tipBody.split.creatorNetCredits, 190_000);
    assert.equal(tipBody.split.platformFeeCredits, 10_000);

    const replayTip = await fetch(`${base}/api/qveil/cast/tip`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ channelId: 'synth-studio-07', amountCredits: 200_000, creditToken: 'bc-valid-tip-001', message: 'replay' }),
    });
    assert.equal(replayTip.status, 409);

    // 8. Creator payouts ledger reflects exact cumulative integer split
    const payouts = await fetch(`${base}/api/qveil/cast/payouts/synth-studio-07`).then((r) => r.json());
    assert.equal(payouts.grossCredits, 1_200_000);
    assert.equal(payouts.creatorNetCredits, 1_140_000);
    assert.equal(payouts.platformFeeCredits, 60_000);
    assert.equal(payouts.ticketCount, 1);
    assert.equal(payouts.tipCount, 1);
    assert.equal(payouts.recentTips.length, 1);
  } finally {
    QVEIL_ROOMS.delete(castRoom);
    await new Promise((r) => srv.close(r));
  }
});

test('Wave 132 #8: On-device Poincaré-ball feed lens (qveil_cast_lens.js) guarantees bounded norm safety, exact hyperbolic distance, determinism, and transparent breakdowns', () => {
  // 1. Bounded norm safety on extreme / hostile inputs
  const extreme = castLens.projectToPoincareBall([1e12, -1e12, NaN, Infinity]);
  const norm = Math.hypot(...extreme);
  assert.ok(Number.isFinite(norm) && norm <= castLens.MAX_BALL_NORM + 1e-12);
  const dExtreme = castLens.hyperbolicDistance([1e9, 1e9, 1e9, 1e9], [-1e9, -1e9, 0, NaN]);
  assert.ok(Number.isFinite(dExtreme) && dExtreme > 0);

  // 2. Identity & symmetry & exact formula check
  assert.equal(castLens.hyperbolicDistance([0.2, -0.3, 0.1, 0.0], [0.2, -0.3, 0.1, 0.0]), 0);
  const dAB = castLens.hyperbolicDistance([0.5, 0, 0, 0], [0, 0.5, 0, 0]);
  const dBA = castLens.hyperbolicDistance([0, 0.5, 0, 0], [0.5, 0, 0, 0]);
  assert.ok(Math.abs(dAB - dBA) < 1e-12);
  const expected = Math.acosh(1 + (2 * (0.25 + 0.25)) / ((1 - 0.25) * (1 - 0.25)));
  assert.ok(Math.abs(dAB - expected) < 1e-12);

  // 3. Deterministic ranking + lens steering + tie-breaking
  const fixedNow = 1_800_000_000_000;
  const items = [
    { channelId: 'ch-music', title: 'Modular Synth', tags: ['music', 'synth', 'craft'], provenance: { verified: true }, createdAt: fixedNow - 3600_000 },
    { channelId: 'ch-tech', title: 'PQC Systems', tags: ['tech', 'science', 'quantum', 'pqc'], provenance: { verified: true }, createdAt: fixedNow - 3600_000 },
    { channelId: 'ch-tie-b', title: 'Tie B', topicVector: [0.1, 0.1, 0.1, 0.1], provenance: { verified: false }, createdAt: fixedNow - 7200_000 },
    { channelId: 'ch-tie-a', title: 'Tie A', topicVector: [0.1, 0.1, 0.1, 0.1], provenance: { verified: false }, createdAt: fixedNow - 7200_000 },
  ];
  const musicRank1 = castLens.rankFeedHyperbolic(items, { chronological: 0.1, musicCraft: 1.0, techScience: 0.0, trustedPeers: 0.5, serendipity: 0.0 }, { nowMs: fixedNow, seed: 7 });
  const musicRank2 = castLens.rankFeedHyperbolic(items, { chronological: 0.1, musicCraft: 1.0, techScience: 0.0, trustedPeers: 0.5, serendipity: 0.0 }, { nowMs: fixedNow, seed: 7 });
  assert.deepEqual(musicRank1.map((x) => x.id), musicRank2.map((x) => x.id), 'Hyperbolic ranker must be 100% deterministic');
  assert.equal(musicRank1[0].id, 'ch-music');
  assert.ok(musicRank1[0].breakdown.whyYouSeeThis.includes('Poincare d='));

  const techRank = castLens.rankFeedHyperbolic(items, { chronological: 0.1, musicCraft: 0.0, techScience: 1.0, trustedPeers: 0.5, serendipity: 0.0 }, { nowMs: fixedNow, seed: 7 });
  assert.equal(techRank[0].id, 'ch-tech');
});

test('Wave 132 #9: Static UI endpoints (/cast, /drop, /) serve Wall UI, Invited Badge, Conversion Banner, Cast Lens, and zero private codenames', async () => {
  const srv = createWorkbenchServer({ wallMode: 'open' });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const [castRes, castJsRes, lensJsRes, dropRes, indexRes] = await Promise.all([
      fetch(`${base}/cast`),
      fetch(`${base}/cast.js`),
      fetch(`${base}/qveil_cast_lens.js`),
      fetch(`${base}/drop`),
      fetch(`${base}/`),
    ]);
    assert.equal(castRes.status, 200);
    assert.equal(castJsRes.status, 200);
    assert.equal(lensJsRes.status, 200);

    const castHtml = await castRes.text();
    const castJs = await castJsRes.text();
    const dropHtml = await dropRes.text();
    const indexHtml = await indexRes.text();

    assert.ok(castHtml.includes('ML-DSA-87 / Ed25519'));
    assert.ok(castHtml.includes('95% creator / 5% platform'));
    assert.ok(castHtml.includes('Curved-Geometry Feed Lens'));
    assert.ok(castHtml.includes('/qveil_cast_lens.js?v=20270101a'));
    assert.ok(castJs.includes('rankFeedHyperbolic'));

    assert.ok(dropHtml.includes('id="wall-access-panel"'));
    assert.ok(dropHtml.includes('Invited Recipient Access — Authorized by Room Creator'));
    assert.ok(dropHtml.includes('https://vpn.tsotchke.net/#pricing'));
    assert.ok(dropHtml.includes('Get Q-Veil Pro ($7/mo) or Sovereign ($19/mo)'));
    assert.ok(dropMod.CONVERSION_BANNER_HTML.includes('Verified end-to-end post-quantum transfer.'));
    assert.ok(dropMod.CONVERSION_BANNER_HTML.includes('https://vpn.tsotchke.net/#pricing'));

    const parsedWithJt = dropMod.parseInviteString('https://workbench.tsotchke.net/drop#r=qv-room1234&ik=abcdef0123456789&jt=payload123.sig456&ct=casttok.sig789');
    assert.equal(parsedWithJt.roomId, 'qv-room1234');
    assert.equal(parsedWithJt.ik, 'abcdef0123456789');
    assert.equal(parsedWithJt.jt, 'payload123.sig456');
    assert.equal(parsedWithJt.ct, 'casttok.sig789');

    assert.ok(indexHtml.includes('id="wb-wall-badge"'));
    assert.ok(indexHtml.includes('id="wb-wall-modal"'));
    assert.ok(indexHtml.includes('Same Circuit?'));

    // Zero private codenames / cloud jargon in new Cast UI & public wall panels
    const forbidden = /\b(mothra|selene|astra|georefine|railway|cloudflare|kubernetes|aws|gcp)\b/i;
    assert.equal(forbidden.test(castHtml), false, 'cast.html must not contain private codenames or cloud jargon');
    assert.equal(forbidden.test(castJs), false, 'cast.js must not contain private codenames or cloud jargon');
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Wave 132 #10: Live HTTP QVEIL_ISSUER_URL integration (/v1/subscriptions/verify, /v1/vouchers/verify, /v1/credits/reserve + settle) & expired jt rejection', async () => {
  const seenCalls = [];
  const mockIssuer = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c.toString('utf8'); });
    req.on('end', () => {
      const body = raw ? JSON.parse(raw) : {};
      seenCalls.push({ url: req.url, wallSecret: req.headers['x-qveil-wall-secret'], body });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (req.url === '/v1/subscriptions/verify') {
        return res.end(JSON.stringify({ active: body.accessKey === 'QV-LIVE-ISSUER-KEY', tier: 'pro' }));
      }
      if (req.url === '/v1/vouchers/verify') {
        return res.end(JSON.stringify({ valid: body.token === 'v-live-1', tier: 'pro' }));
      }
      if (req.url === '/v1/credits/reserve') {
        return res.end(JSON.stringify({ reservationId: 'res-live-001', reservedMicrocredits: body.minRequiredMicrocredits }));
      }
      if (req.url === '/v1/credits/settle') {
        return res.end(JSON.stringify({ settled: true, actualDebitMicrocredits: body.actualDebitMicrocredits }));
      }
      res.writeHead(404);
      res.end('{}');
    });
  });
  await new Promise((r) => mockIssuer.listen(0, '127.0.0.1', r));
  const issuerBase = `http://127.0.0.1:${mockIssuer.address().port}`;

  let fakeNowMs = 1_800_000_000_000;
  const srv = createWorkbenchServer({
    wallMode: 'pass_or_invite',
    wallSecret: 'shared-wall-hmac-secret',
    issuerUrl: issuerBase,
    wallIssuerSecret: 'issuer-shared-secret',
    joinTokenTtlSec: 120,
    wallNowMs: () => fakeNowMs,
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const roomExp = 'qv-exp-jt-test-1';
  try {
    // 1. Live HTTP /v1/subscriptions/verify with X-QVeil-Wall-Secret
    const uKey = await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ accessKey: 'QV-LIVE-ISSUER-KEY' }),
    });
    assert.equal(uKey.status, 200);
    const uKeyBody = await uKey.json();
    assert.equal(seenCalls[0].url, '/v1/subscriptions/verify');
    assert.equal(seenCalls[0].wallSecret, 'issuer-shared-secret');

    // 2. Live HTTP /v1/vouchers/verify
    const uVouch = await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ voucher: { token: 'v-live-1' } }),
    });
    assert.equal(uVouch.status, 200);

    // 3. Expired jt token MUST be rejected with 403 once TTL passes
    const passHdr = { 'X-QVeil-Pass-Token': uKeyBody.passToken };
    const created = await fetch(`${base}/api/qveil/rooms`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...passHdr },
      body: JSON.stringify({ roomId: roomExp, mode: 'p2p' }),
    }).then((r) => r.json());
    const validNow = await fetch(`${base}/api/qveil/poll?roomId=${roomExp}&since=0`, {
      headers: { 'X-QVeil-Join-Token': created.joinToken },
    });
    assert.equal(validNow.status, 200);

    fakeNowMs += 180 * 1000; // Advance 3 min past 2 min TTL
    const expiredLater = await fetch(`${base}/api/qveil/poll?roomId=${roomExp}&since=0`, {
      headers: { 'X-QVeil-Join-Token': created.joinToken },
    });
    assert.equal(expiredLater.status, 403);

    // 4. Live HTTP /v1/credits/reserve + /v1/credits/settle via Cast PPV unlock
    const creator = makeEd25519Creator();
    const fields = {
      channelId: 'live-issuer-cast',
      title: 'Live Issuer Settlement Check',
      creatorName: 'Live Tester',
      broadcasterPubKeyHex: creator.rawPubHex,
      ticketCredits: 500_000,
      mediaCodec: 'av1-live',
      dropPackUrl: '/drop',
      tags: ['tech'],
      roomId: 'cast-live-issuer-cast',
      description: 'Live issuer test stream',
      live: true,
      topicVector: null,
      seq: 1,
    };
    const sig = signChannelPayload(fields, creator.privateKey);
    const chRes = await fetch(`${base}/api/qveil/cast/channel`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...passHdr },
      body: JSON.stringify({ ...fields, signatureHex: sig }),
    });
    assert.equal(chRes.status, 200);

    const ppvRes = await fetch(`${base}/api/qveil/cast/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ channelId: 'live-issuer-cast', notes: [{ denom: 500_000, sig: 'mock' }] }),
    });
    assert.equal(ppvRes.status, 200);
    const ppvData = await ppvRes.json();
    assert.equal(ppvData.split.creatorNetCredits, 475_000);
    assert.equal(ppvData.split.platformFeeCredits, 25_000);
    assert.ok(seenCalls.some((c) => c.url === '/v1/credits/reserve'));
    assert.ok(seenCalls.some((c) => c.url === '/v1/credits/settle'));
  } finally {
    QVEIL_ROOMS.delete(roomExp);
    await new Promise((r) => srv.close(r));
    await new Promise((r) => mockIssuer.close(r));
  }
});

// ============================================================================
// Wave 133 Security Hardening Adversarial Regression Tests
// ============================================================================

test('Wave 133 C2: verifyBlindVoucher rejects :free, free, missing, and unknown tiers in BOTH callback and live issuerUrl branches', async () => {
  // 1. Callback branch (verifyVoucherFn)
  const wallCb = createAbuseWall({
    wallMode: 'pass_or_invite',
    wallSecret: 'w133-c2-secret',
    verifyVoucherFn: async (v) => {
      if (v === 'v-free') return { ok: true, tier: 'free' };
      if (v === 'v-colon-free') return { ok: true, tier: 'qveil:free' };
      if (v === 'v-missing') return { ok: true };
      if (v === 'v-empty') return { ok: true, tier: '' };
      if (v === 'v-unknown') return { ok: true, tier: 'guest' };
      if (v === 'v-pro') return { ok: true, tier: 'pro' };
      if (v === 'v-sov') return { ok: true, tier: 'SOVEREIGN' };
      return { ok: false };
    },
  });
  for (const bad of ['v-free', 'v-colon-free', 'v-missing', 'v-empty', 'v-unknown']) {
    const r = await wallCb.verifyBlindVoucher(bad);
    assert.equal(r.ok, false, `Expected voucher ${bad} to be rejected`);
    assert.equal(r.statusCode, 403, `Expected 403 for ${bad}, got ${r.statusCode}`);
  }
  const okPro = await wallCb.verifyBlindVoucher('v-pro');
  assert.equal(okPro.ok, true);
  assert.equal(okPro.tier, 'pro');
  const okSov = await wallCb.verifyBlindVoucher('v-sov');
  assert.equal(okSov.ok, true);
  assert.equal(okSov.tier, 'sovereign');

  // 2. Live HTTP issuerUrl branch
  const mockIssuer = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c.toString('utf8'); });
    req.on('end', () => {
      const b = raw ? JSON.parse(raw) : {};
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (b.token === 'live-free') return res.end(JSON.stringify({ valid: true, tier: 'free' }));
      if (b.token === 'live-colon-free') return res.end(JSON.stringify({ valid: true, tier: 'qveil:free' }));
      if (b.token === 'live-missing') return res.end(JSON.stringify({ valid: true }));
      if (b.token === 'live-bogus') return res.end(JSON.stringify({ valid: true, tier: 'trial' }));
      if (b.token === 'live-team') return res.end(JSON.stringify({ valid: true, tier: 'team' }));
      res.end(JSON.stringify({ valid: false }));
    });
  });
  await new Promise((r) => mockIssuer.listen(0, '127.0.0.1', r));
  try {
    const wallHttp = createAbuseWall({
      wallMode: 'pass_or_invite',
      wallSecret: 'w133-c2-http-secret',
      issuerUrl: `http://127.0.0.1:${mockIssuer.address().port}`,
    });
    for (const tok of ['live-free', 'live-colon-free', 'live-missing', 'live-bogus']) {
      const r = await wallHttp.verifyBlindVoucher({ token: tok });
      assert.equal(r.ok, false, `Live issuer voucher ${tok} MUST be rejected`);
      assert.equal(r.statusCode, 403);
    }
    const okTeam = await wallHttp.verifyBlindVoucher({ token: 'live-team' });
    assert.equal(okTeam.ok, true);
    assert.equal(okTeam.tier, 'team');
  } finally {
    await new Promise((r) => mockIssuer.close(r));
  }
});

test('Wave 133 C3: Dual Cast PPV paywall bypass eliminated (1-to-1 roomId + cast- namespace + strict PPV check in open/wall/pow modes)', async () => {
  const creator = makeEd25519Creator();
  const attacker = makeEd25519Creator();
  const roomPaid = 'cast-ppv-locked-' + crypto.randomBytes(4).toString('hex');
  const roomOther = 'cast-ppv-other-' + crypto.randomBytes(4).toString('hex');

  // Test in open, pass_or_invite, AND tiered_pow (with solved free_pow pass)!
  for (const wallMode of ['open', 'pass_or_invite', 'tiered_pow']) {
    const srv = createWorkbenchServer({
      wallMode,
      wallSecret: 'w133-c3-secret-' + wallMode,
      powBaseBits: 8,
      powMaxBits: 10,
      verifyAccessKeyFn: async (k) => (k === 'QV-SOV-USER' || k === 'QV-BROADCASTER' ? { ok: true, active: true, tier: 'sovereign' } : { ok: false }),
      verifyCreditFn: async ({ creditToken, requiredCredits }) => (
        typeof creditToken === 'string' && creditToken.startsWith('bc-ok-')
          ? { ok: true, amountCredits: requiredCredits }
          : { ok: false }
      ),
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    try {
      let bcastHdr = {};
      let regularPassHdr = {};
      if (wallMode !== 'open') {
        const bUn = await fetch(`${base}/api/qveil/wall/unlock`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ accessKey: 'QV-BROADCASTER' }),
        }).then((r) => r.json());
        bcastHdr = { 'X-QVeil-Pass-Token': bUn.passToken };

        if (wallMode === 'tiered_pow') {
          const ch = await fetch(`${base}/api/qveil/wall/challenge`).then((r) => r.json());
          const solved = solvePowChallenge(ch.challenge, ch.bits);
          const powUn = await fetch(`${base}/api/qveil/wall/unlock`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ challenge: ch.challenge, nonce: solved.nonce }),
          }).then((r) => r.json());
          assert.equal(powUn.tier, 'free_pow');
          regularPassHdr = { 'X-QVeil-Pass-Token': powUn.passToken };
        } else {
          const rUn = await fetch(`${base}/api/qveil/wall/unlock`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ accessKey: 'QV-SOV-USER' }),
          }).then((r) => r.json());
          regularPassHdr = { 'X-QVeil-Pass-Token': rUn.passToken };
        }
      }

      // Vector 1A: Cast channel CANNOT bind to non-cast- Q-Veil Drop room (e.g. qv-...) -> 400!
      const badNsFields = {
        channelId: 'bad-ns-ch',
        title: 'Namespace Hijack Attempt',
        creatorName: 'Mallory',
        broadcasterPubKeyHex: attacker.rawPubHex,
        ticketCredits: 0,
        mediaCodec: 'av1',
        dropPackUrl: '',
        tags: ['tech'],
        roomId: 'qv-victim-drop-room',
        description: '',
        live: true,
        topicVector: null,
        seq: 1,
      };
      const badNsRes = await fetch(`${base}/api/qveil/cast/channel`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', ...bcastHdr },
        body: JSON.stringify({ ...badNsFields, signatureHex: signChannelPayload(badNsFields, attacker.privateKey) }),
      });
      assert.equal(badNsRes.status, 400, 'Cast channel MUST reject non-cast- roomId');

      // Register legitimate PAID Cast channel on roomPaid
      const paidFields = {
        channelId: 'paid-concert-1',
        title: 'Exclusive Live Modular Concert',
        creatorName: 'Kira',
        broadcasterPubKeyHex: creator.rawPubHex,
        ticketCredits: 500_000,
        mediaCodec: 'av1-svc',
        dropPackUrl: '',
        tags: ['music'],
        roomId: roomPaid,
        description: 'Paid PPV stream',
        live: true,
        topicVector: [0.6, 0, 0.4, 0],
        seq: 1,
      };
      const regPaid = await fetch(`${base}/api/qveil/cast/channel`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', ...bcastHdr },
        body: JSON.stringify({ ...paidFields, signatureHex: signChannelPayload(paidFields, creator.privateKey) }),
      });
      assert.equal(regPaid.status, 200);

      // Vector 1B: Attacker registering a FREE shadow channel pointing to the SAME roomPaid MUST fail with 409 Conflict!
      const shadowFields = {
        channelId: 'free-shadow-bypass',
        title: 'Free Shadow Bypass',
        creatorName: 'Mallory',
        broadcasterPubKeyHex: attacker.rawPubHex,
        ticketCredits: 0,
        mediaCodec: 'av1',
        dropPackUrl: '',
        tags: ['music'],
        roomId: roomPaid,
        description: '',
        live: true,
        topicVector: null,
        seq: 1,
      };
      const shadowRes = await fetch(`${base}/api/qveil/cast/channel`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', ...bcastHdr },
        body: JSON.stringify({ ...shadowFields, signatureHex: signChannelPayload(shadowFields, attacker.privateKey) }),
      });
      assert.equal(shadowRes.status, 409, '1-to-1 roomId->channelId ownership MUST reject shadow channel with 409');

      // Also register a second free channel on roomOther to obtain a valid castTicket for the WRONG channel
      const otherFields = {
        channelId: 'other-free-ch',
        title: 'Other Channel',
        creatorName: 'Other',
        broadcasterPubKeyHex: attacker.rawPubHex,
        ticketCredits: 0,
        mediaCodec: 'av1',
        dropPackUrl: '',
        tags: ['tech'],
        roomId: roomOther,
        description: '',
        live: true,
        topicVector: null,
        seq: 1,
      };
      assert.equal((await fetch(`${base}/api/qveil/cast/channel`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', ...bcastHdr },
        body: JSON.stringify({ ...otherFields, signatureHex: signChannelPayload(otherFields, attacker.privateKey) }),
      })).status, 200);
      const otherTicket = (await fetch(`${base}/api/qveil/cast/unlock`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ channelId: 'other-free-ch' }),
      }).then((r) => r.json())).castTicket;

      // Broadcaster starts broadcast room & posts a binary chunk to get broadcaster roomTicket
      const bPost = await fetch(`${base}/api/qveil/relay-bin?roomId=${roomPaid}&senderId=bcast-1&mode=broadcast`, {
        method: 'POST', headers: { 'Content-Type': 'application/octet-stream', ...bcastHdr },
        body: Buffer.from([0xde, 0xad, 0xbe, 0xef]),
      });
      assert.equal(bPost.status, 200);
      const bPostBody = await bPost.json();
      assert.ok(bPostBody.roomTicket, 'Broadcaster must receive signed roomTicket');

      // Vector 2: Unpaid viewers CANNOT read paid PPV room via ANY read route even in open mode or with Sovereign pass!
      const readUrls = [
        `${base}/api/qveil/poll?roomId=${roomPaid}&role=viewer&since=0`,
        `${base}/api/qveil/rooms/${roomPaid}/poll?role=viewer&since=0`,
        `${base}/api/qveil/stream?roomId=${roomPaid}&role=viewer&since=0`,
        `${base}/api/qveil/rooms/${roomPaid}/stream?role=viewer&since=0`,
        `${base}/api/qveil/chunk?roomId=${roomPaid}&seq=${bPostBody.seq}`,
      ];
      for (const u of readUrls) {
        // No ticket / regular wall pass -> 402!
        const rNoTicket = await fetch(u, { headers: regularPassHdr });
        assert.equal(rNoTicket.status, 402, `[${wallMode}] Unpaid read to ${u} MUST return 402, got ${rNoTicket.status}`);
        // Wrong-channel castTicket -> 403!
        const rWrong = await fetch(u, { headers: { ...regularPassHdr, 'X-QVeil-Cast-Ticket': otherTicket } });
        assert.equal(rWrong.status, 403, `[${wallMode}] Wrong-channel castTicket to ${u} MUST return 403, got ${rWrong.status}`);
      }

      // Authorized path (b): Broadcaster roomTicket CAN read poll, stream, chunk!
      const bPoll = await fetch(`${base}/api/qveil/poll?roomId=${roomPaid}&since=0`, {
        headers: { 'X-QVeil-Room-Ticket': bPostBody.roomTicket },
      });
      assert.equal(bPoll.status, 200);
      const bChunk = await fetch(`${base}/api/qveil/chunk?roomId=${roomPaid}&seq=${bPostBody.seq}`, {
        headers: { 'X-QVeil-Room-Ticket': bPostBody.roomTicket },
      });
      assert.equal(bChunk.status, 200);

      // Authorized path (a): Viewer pays PPV -> valid castTicket unlocks poll, stream, AND chunk!
      const ppvUnlock = await fetch(`${base}/api/qveil/cast/unlock`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ channelId: 'paid-concert-1', creditToken: 'bc-ok-' + wallMode }),
      }).then((r) => r.json());
      assert.equal(ppvUnlock.ok, true);

      const vPoll = await fetch(`${base}/api/qveil/rooms/${roomPaid}/poll?role=viewer&since=0`, {
        headers: { 'X-QVeil-Cast-Ticket': ppvUnlock.castTicket },
      });
      assert.equal(vPoll.status, 200);
      const vChunk = await fetch(`${base}/api/qveil/chunk?roomId=${roomPaid}&seq=${bPostBody.seq}`, {
        headers: { 'X-QVeil-Cast-Ticket': ppvUnlock.castTicket },
      });
      assert.equal(vChunk.status, 200);
      const vSse = await openSse(`${base}/api/qveil/rooms/${roomPaid}/stream?role=viewer&since=0&castTicket=${encodeURIComponent(ppvUnlock.castTicket)}`);
      assert.equal(vSse.statusCode, 200);
      vSse.close();
    } finally {
      QVEIL_ROOMS.delete(roomPaid);
      QVEIL_ROOMS.delete(roomOther);
      await new Promise((r) => srv.close(r));
    }
  }
});

test('Wave 133 H4: Spoofable CF-Connecting-IP eliminated on Railway; requires TRUST_CF_PROXY=1 + CF_ORIGIN_AUTH_SECRET or private edge hop; safe rightmost XFF', () => {
  const saved = {
    TRUST_CF_PROXY: process.env.TRUST_CF_PROXY,
    CF_ORIGIN_AUTH_SECRET: process.env.CF_ORIGIN_AUTH_SECRET,
    RAILWAY_ENVIRONMENT: process.env.RAILWAY_ENVIRONMENT,
    TRUST_PROXY: process.env.TRUST_PROXY,
  };
  try {
    // 1. RAILWAY_ENVIRONMENT alone MUST NOT trust CF-Connecting-IP!
    delete process.env.TRUST_CF_PROXY;
    delete process.env.CF_ORIGIN_AUTH_SECRET;
    delete process.env.TRUST_PROXY;
    process.env.RAILWAY_ENVIRONMENT = 'production';

    const railwayReq = {
      socket: { remoteAddress: '100.64.12.5' },
      headers: {
        'cf-connecting-ip': '1.1.1.1',
        'x-forwarded-for': '9.9.9.9, 198.51.100.42, 10.0.0.3',
      },
    };
    assert.equal(trustCfProxy(railwayReq), false);
    assert.equal(getClientIp(railwayReq), '198.51.100.42', 'Must ignore spoofed CF-Connecting-IP and pick rightmost non-private XFF');
    assert.equal(isRequestLoopback(railwayReq), false);

    // 2. Direct caller from PUBLIC remoteAddress cannot spoof XFF or CF-Connecting-IP!
    const directPublicReq = {
      socket: { remoteAddress: '203.0.113.9' },
      headers: {
        'cf-connecting-ip': '1.1.1.1',
        'x-forwarded-for': '198.51.100.42',
      },
    };
    assert.equal(getClientIp(directPublicReq), '203.0.113.9');

    // 3. Spoofed XFF with only loopback/private entries must NOT grant loopback bypass
    const spoofLoopbackXff = {
      socket: { remoteAddress: '100.64.12.5' },
      headers: { 'x-forwarded-for': '127.0.0.1, 10.0.0.1' },
    };
    assert.equal(getClientIp(spoofLoopbackXff), '100.64.12.5');
    assert.equal(isRequestLoopback(spoofLoopbackXff), false);

    // 4. TRUST_CF_PROXY=1 + CF_ORIGIN_AUTH_SECRET requires matching X-CF-Origin-Auth!
    process.env.TRUST_CF_PROXY = '1';
    process.env.CF_ORIGIN_AUTH_SECRET = 'cf-edge-shared-secret-xyz';
    const spoofedCfReq = {
      socket: { remoteAddress: '100.64.12.5' },
      headers: {
        'cf-connecting-ip': '8.8.8.8',
        'x-cf-origin-auth': 'wrong-secret',
        'x-forwarded-for': '198.51.100.77',
      },
    };
    assert.equal(trustCfProxy(spoofedCfReq), false);
    assert.equal(getClientIp(spoofedCfReq), '198.51.100.77', 'Wrong X-CF-Origin-Auth must ignore CF-Connecting-IP');

    const validCfReq = {
      socket: { remoteAddress: '100.64.12.5' },
      headers: {
        'cf-connecting-ip': '198.51.100.99',
        'x-cf-origin-auth': 'cf-edge-shared-secret-xyz',
      },
    };
    assert.equal(trustCfProxy(validCfReq), true);
    assert.equal(getClientIp(validCfReq), '198.51.100.99');
    assert.equal(isRequestLoopback(validCfReq), false);

    // 5. TRUST_CF_PROXY=1 without CF_ORIGIN_AUTH_SECRET rejects non-private public remoteAddress
    delete process.env.CF_ORIGIN_AUTH_SECRET;
    assert.equal(trustCfProxy(directPublicReq), false);
    assert.equal(getClientIp(directPublicReq), '203.0.113.9');

    // Private/loopback IP classification checks
    assert.equal(isPrivateOrLoopbackIp('10.1.2.3'), true);
    assert.equal(isPrivateOrLoopbackIp('100.64.0.1'), true);
    assert.equal(isPrivateOrLoopbackIp('172.16.5.1'), true);
    assert.equal(isPrivateOrLoopbackIp('172.32.0.1'), false);
    assert.equal(isPrivateOrLoopbackIp('192.168.1.1'), true);
    assert.equal(isPrivateOrLoopbackIp('::ffff:127.0.0.1'), true);
    assert.equal(isPrivateOrLoopbackIp('fd12:3456::1'), true);
    assert.equal(isPrivateOrLoopbackIp('203.0.113.5'), false);
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
});

test('Wave 133 H5: Cast signs ALL mutable fields (description, live, topicVector, seq), rejects rollback/replay (409), and omits signatureHex publicly', async () => {
  const creator = makeEd25519Creator();
  const store = createCastStore({ castTicketSecret: 'w133-h5-secret' });

  const baseFields = {
    channelId: 'signed-mutable-ch',
    title: 'Signed Metadata Channel',
    creatorName: 'Dr. Nova',
    broadcasterPubKeyHex: creator.rawPubHex,
    ticketCredits: 100_000,
    mediaCodec: 'av1-1080p',
    dropPackUrl: '/drop',
    tags: ['science'],
    roomId: 'cast-signed-mutable-ch',
    description: 'Original description',
    live: true,
    topicVector: [0.1, 0.7, 0.4, 0.2],
    seq: 1,
  };
  const sig1 = signChannelPayload(baseFields, creator.privateKey);

  // 1. Missing seq or seq < 1 -> 400
  assert.equal(store.registerChannel({ ...baseFields, seq: 0, signatureHex: sig1 }).statusCode, 400);
  const { seq: _omitSeq, ...noSeqFields } = baseFields;
  assert.equal(store.registerChannel({ ...noSeqFields, signatureHex: sig1 }).statusCode, 400);

  // 2. Tampering ANY mutable field without re-signing -> 403!
  assert.equal(store.registerChannel({ ...baseFields, description: 'Tampered desc', signatureHex: sig1 }).statusCode, 403);
  assert.equal(store.registerChannel({ ...baseFields, live: false, signatureHex: sig1 }).statusCode, 403);
  assert.equal(store.registerChannel({ ...baseFields, topicVector: [0.9, -0.9, 0, 0], signatureHex: sig1 }).statusCode, 403);
  assert.equal(store.registerChannel({ ...baseFields, seq: 2, signatureHex: sig1 }).statusCode, 403);

  // 3. Valid seq=1 registers cleanly and omits signatureHex
  const r1 = store.registerChannel({ ...baseFields, signatureHex: sig1 });
  assert.equal(r1.statusCode, 200);
  assert.equal(r1.channel.signatureHex, undefined);
  assert.equal(r1.channel.provenanceVerified, true);
  assert.equal(r1.channel.seq, 1);

  // 4. Replaying exact same seq=1 -> 409 Conflict!
  assert.equal(store.registerChannel({ ...baseFields, signatureHex: sig1 }).statusCode, 409);

  // 5. Updating with seq=2 succeeds
  const v2Fields = { ...baseFields, description: 'Updated description v2', live: false, seq: 2 };
  const sig2 = signChannelPayload(v2Fields, creator.privateKey);
  const r2 = store.registerChannel({ ...v2Fields, signatureHex: sig2 });
  assert.equal(r2.statusCode, 200);
  assert.equal(r2.channel.seq, 2);
  assert.equal(r2.channel.live, false);

  // 6. Rollback replay with old valid sig1 (seq=1 <= 2) -> 409 Conflict!
  assert.equal(store.registerChannel({ ...baseFields, signatureHex: sig1 }).statusCode, 409);

  // 7. Public listChannels() & getChannel() omit signatureHex and expose provenanceVerified + broadcasterPubKeyHex + seq
  const listed = store.listChannels();
  assert.equal(listed.length, 1);
  assert.equal(listed[0].signatureHex, undefined);
  assert.equal(listed[0].provenanceVerified, true);
  assert.equal(listed[0].broadcasterPubKeyHex, creator.rawPubHex);
  assert.equal(listed[0].seq, 2);

  const got = store.getChannel('signed-mutable-ch');
  assert.equal(got.channel.signatureHex, undefined);
  assert.equal(got.channel.provenanceVerified, true);
  assert.equal(got.channel.seq, 2);
});

test('Wave 133 H6: Prevent arbitrary room join token (jt) minting & cross-owner room hijack', async () => {
  const srv = createWorkbenchServer({
    wallMode: 'pass_or_invite',
    wallSecret: 'w133-h6-secret',
    verifyAccessKeyFn: async (k) => {
      if (k === 'QV-ALICE-OWNER-1' || k === 'QV-MALLORY-OTHER-2') return { ok: true, active: true, tier: 'pro' };
      return { ok: false };
    },
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const aliceRoom = 'qv-h6-alice-' + crypto.randomBytes(4).toString('hex');
  try {
    const alicePass = (await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ accessKey: 'QV-ALICE-OWNER-1' }),
    }).then((r) => r.json())).passToken;
    const malloryPass = (await fetch(`${base}/api/qveil/wall/unlock`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ accessKey: 'QV-MALLORY-OTHER-2' }),
    }).then((r) => r.json())).passToken;

    // 1. Alice creates room & gets initiator roomTicket on first relay
    const initRes = await fetch(`${base}/api/qveil/rooms`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-QVeil-Pass-Token': alicePass },
      body: JSON.stringify({ roomId: aliceRoom, mode: 'p2p' }),
    });
    assert.equal(initRes.status, 200);
    const initData = await initRes.json();

    const alicePost = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-QVeil-Pass-Token': alicePass },
      body: JSON.stringify({ roomId: aliceRoom, senderId: 'alice-init', opaqueEnvelope: { hs: 1 } }),
    }).then((r) => r.json());
    assert.ok(alicePost.roomTicket);

    // Bob joins as invited responder via Alice's jt and gets a p2p (non-initiator) roomTicket
    const bobPost = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-QVeil-Join-Token': initData.joinToken },
      body: JSON.stringify({ roomId: aliceRoom, senderId: 'bob-resp', opaqueEnvelope: { hs: 2 } }),
    }).then((r) => r.json());
    assert.ok(bobPost.roomTicket);

    // 2. Mallory calling POST /api/qveil/rooms or /api/qveil/room for Alice's existing room -> 409 Conflict!
    for (const ep of ['/api/qveil/room', '/api/qveil/rooms']) {
      const hijack = await fetch(`${base}${ep}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'X-QVeil-Pass-Token': malloryPass },
        body: JSON.stringify({ roomId: aliceRoom }),
      });
      assert.equal(hijack.status, 409, `Mallory MUST get 409 on ${ep} for Alice's existing room`);
    }

    // 3. Mallory calling POST /api/qveil/wall/room-invite for Alice's room -> 403 Forbidden!
    const malloryInv = await fetch(`${base}/api/qveil/wall/room-invite`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-QVeil-Pass-Token': malloryPass },
      body: JSON.stringify({ roomId: aliceRoom }),
    });
    assert.equal(malloryInv.status, 403);

    // 4. Bob (responder with p2p roomTicket, NOT initiator) calling /room-invite -> 403 Forbidden!
    const bobInv = await fetch(`${base}/api/qveil/wall/room-invite`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-QVeil-Room-Ticket': bobPost.roomTicket },
      body: JSON.stringify({ roomId: aliceRoom }),
    });
    assert.equal(bobInv.status, 401); // Rejected because p2p responder ticket is not creator ticket & Bob has no pass

    const bobWithMalloryPass = await fetch(`${base}/api/qveil/wall/room-invite`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Pass-Token': malloryPass, 'X-QVeil-Room-Ticket': bobPost.roomTicket },
      body: JSON.stringify({ roomId: aliceRoom }),
    });
    assert.equal(bobWithMalloryPass.status, 403);

    // 5. Alice (owner pass) AND Alice (initiator roomTicket) both succeed (200)!
    const aliceInvPass = await fetch(`${base}/api/qveil/wall/room-invite`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-QVeil-Pass-Token': alicePass },
      body: JSON.stringify({ roomId: aliceRoom }),
    });
    assert.equal(aliceInvPass.status, 200);

    const aliceInvTicket = await fetch(`${base}/api/qveil/wall/room-invite`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-QVeil-Room-Ticket': alicePost.roomTicket },
      body: JSON.stringify({ roomId: aliceRoom }),
    });
    assert.equal(aliceInvTicket.status, 200);
  } finally {
    QVEIL_ROOMS.delete(aliceRoom);
    await new Promise((r) => srv.close(r));
  }
});

test('Wave 133 M1: Cast async TOCTOU concurrent double-spend blocked + bounded nullifier cap + durable WAL persistence', async () => {
  const creator = makeEd25519Creator();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'w133-cast-wal-'));
  const walPath = path.join(tmpDir, 'cast_nullifiers.wal');
  let verifyCalls = 0;
  try {
    const store = createCastStore({
      castTicketSecret: 'w133-m1-secret',
      castWalPath: walPath,
      maxSpentNullifiers: 4,
      verifyCreditFn: async ({ requiredCredits }) => {
        verifyCalls += 1;
        await new Promise((r) => setTimeout(r, 35)); // Artificial async delay to expose TOCTOU races
        return { ok: true, amountCredits: requiredCredits };
      },
    });
    const fields = {
      channelId: 'race-test-ch',
      title: 'Concurrency Test',
      creatorName: 'Tester',
      broadcasterPubKeyHex: creator.rawPubHex,
      ticketCredits: 100_000,
      mediaCodec: 'av1',
      dropPackUrl: '',
      tags: ['tech'],
      roomId: 'cast-race-test-ch',
      description: '',
      live: true,
      topicVector: null,
      seq: 1,
    };
    assert.equal(store.registerChannel({ ...fields, signatureHex: signChannelPayload(fields, creator.privateKey) }).statusCode, 200);

    // Fire 10 simultaneous unlocks with the EXACT SAME blind credit token
    const results = await Promise.all(
      Array.from({ length: 10 }, () => store.unlockChannel({ channelId: 'race-test-ch', creditToken: 'bc-race-token-001' }))
    );
    const okCount = results.filter((r) => r.statusCode === 200).length;
    const conflictCount = results.filter((r) => r.statusCode === 409).length;
    assert.equal(okCount, 1, 'Exactly ONE concurrent spend must succeed');
    assert.equal(conflictCount, 9, 'All 9 concurrent replays must fail with 409');
    assert.equal(verifyCalls, 1, 'Verifier must be called exactly once (synchronous pendingNullifiers lock)');
    assert.equal(store.pendingNullifiers.size, 0, 'pendingNullifiers must be cleaned up in finally');
    assert.equal(store.getPayouts('race-test-ch').ticketCount, 1);

    // Durable WAL survives store restart!
    const storeRestarted = createCastStore({
      castTicketSecret: 'w133-m1-secret',
      castWalPath: walPath,
      maxSpentNullifiers: 4,
      verifyCreditFn: async ({ requiredCredits }) => ({ ok: true, amountCredits: requiredCredits }),
    });
    assert.equal(storeRestarted.registerChannel({ ...fields, signatureHex: signChannelPayload(fields, creator.privateKey) }).statusCode, 200);
    const postRestartReplay = await storeRestarted.unlockChannel({ channelId: 'race-test-ch', creditToken: 'bc-race-token-001' });
    assert.equal(postRestartReplay.statusCode, 409, 'WAL-persisted nullifier MUST reject replay after restart');

    // Bounded nullifier capacity cap -> 503 when full!
    assert.equal((await storeRestarted.unlockChannel({ channelId: 'race-test-ch', creditToken: 'bc-cap-2' })).statusCode, 200);
    assert.equal((await storeRestarted.unlockChannel({ channelId: 'race-test-ch', creditToken: 'bc-cap-3' })).statusCode, 200);
    const capHit = await storeRestarted.unlockChannel({ channelId: 'race-test-ch', creditToken: 'bc-cap-4' });
    assert.equal(capHit.statusCode, 503, 'Nullifier cap MUST fail closed with 503');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Wave 133 M2: Compute rate limit enforced across ALL compute aliases (/api/q0, /api/q1, /api/q2, /api/h0, /api/run-card, /api/verify) + /api/verify walled', async () => {
  const prevTrustCf = process.env.TRUST_CF_PROXY;
  const prevSecret = process.env.CF_ORIGIN_AUTH_SECRET;
  process.env.TRUST_CF_PROXY = '1';
  delete process.env.CF_ORIGIN_AUTH_SECRET;

  const srvOpen = createWorkbenchServer({ wallMode: 'open' });
  const srvWalled = createWorkbenchServer({ wallMode: 'pass_or_invite', wallSecret: 'w133-m2-secret' });
  await new Promise((r) => srvOpen.listen(0, '127.0.0.1', r));
  await new Promise((r) => srvWalled.listen(0, '127.0.0.1', r));
  const baseOpen = `http://127.0.0.1:${srvOpen.address().port}`;
  const baseWalled = `http://127.0.0.1:${srvWalled.address().port}`;
  try {
    // /api/verify MUST be walled in pass_or_invite mode
    const verifyUnauth = await fetch(`${baseWalled}/api/verify`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ card: { job: {} } }),
    });
    assert.equal(verifyUnauth.status, 401);

    // Exhaust compute bucket for a non-loopback IP and verify ALL aliases return 429 + Retry-After!
    const exhaustedIp = `198.51.100.${Math.floor(Math.random() * 40) + 10}`;
    const tNow = Date.now();
    for (let i = 0; i < 60; i++) checkComputeRateLimit(exhaustedIp, tNow, false);
    assert.equal(checkComputeRateLimit(exhaustedIp, tNow, false).allowed, false);

    const endpoints = [
      ['/api/q0', { fixtureId: 'z_vs_identity' }],
      ['/api/q1', { fixtureId: 'ghz3_144_shots' }],
      ['/api/q2', { fixtureId: 'qgt_gauge_invariance' }],
      ['/api/h0', { fixtureId: 'handoff_full_tier_s' }],
      ['/api/run-card', { fixtureId: 'z_vs_identity' }],
      ['/api/verify', { card: { job: {} } }],
    ];
    for (const [ep, payload] of endpoints) {
      const r = await fetch(`${baseOpen}${ep}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': exhaustedIp },
        body: JSON.stringify(payload),
      });
      assert.equal(r.status, 429, `Exhausted IP MUST get 429 on ${ep}, got ${r.status}`);
      assert.ok(Number(r.headers.get('retry-after')) >= 1);
    }
  } finally {
    if (prevTrustCf === undefined) delete process.env.TRUST_CF_PROXY;
    else process.env.TRUST_CF_PROXY = prevTrustCf;
    if (prevSecret === undefined) delete process.env.CF_ORIGIN_AUTH_SECRET;
    else process.env.CF_ORIGIN_AUTH_SECRET = prevSecret;
    await new Promise((r) => srvOpen.close(r));
    await new Promise((r) => srvWalled.close(r));
  }
});

test('Wave 133 M5 + M6 + L4: Password inputs + clear-on-unlock, zero geoRefine codename in Cast/Drop UI & API, rel=noopener noreferrer & fragment ct handoff', () => {
  const root = path.join(__dirname, '..');
  const dropHtml = fs.readFileSync(path.join(root, 'public', 'drop.html'), 'utf8');
  const dropJs = fs.readFileSync(path.join(root, 'public', 'drop.js'), 'utf8');
  const indexHtml = fs.readFileSync(path.join(root, 'public', 'index.html'), 'utf8');
  const appJs = fs.readFileSync(path.join(root, 'public', 'app.js'), 'utf8');
  const castHtml = fs.readFileSync(path.join(root, 'public', 'cast.html'), 'utf8');
  const castJs = fs.readFileSync(path.join(root, 'public', 'cast.js'), 'utf8');
  const castPpvJs = fs.readFileSync(path.join(root, 'src', 'cast_ppv.js'), 'utf8');

  // M5: Wall & Cast credential inputs use type="password" + autocomplete="off" + clear value on unlock
  assert.match(dropHtml, /id="wall-cred-input"[^>]*type="password"[^>]*autocomplete="off"/);
  assert.match(indexHtml, /id="wb-wall-input"[^>]*type="password"[^>]*autocomplete="off"/);
  assert.match(castJs, /type="password" class="ppv-token-input" autocomplete="off"/);
  assert.match(castJs, /type="password" class="tip-token-input" autocomplete="off"/);
  assert.ok(appJs.includes("inputEl.value = ''"));
  assert.ok(castJs.includes("tokenInput.value = ''"));
  assert.ok(dropJs.includes("input.value = ''"));

  // M6: Zero geoRefine codename across Cast API & public UI
  for (const [name, src] of [
    ['src/cast_ppv.js', castPpvJs],
    ['public/cast.html', castHtml],
    ['public/cast.js', castJs],
    ['public/drop.html', dropHtml],
    ['public/drop.js', dropJs],
    ['public/index.html', indexHtml],
    ['public/app.js', appJs],
  ]) {
    assert.equal(/georefine/i.test(src), false, `${name} MUST NOT contain internal codename geoRefine`);
  }
  assert.ok(castPpvJs.includes('mediaCodec'));
  assert.ok(castJs.includes('mediaCodec'));

  // L4: rel="noopener noreferrer" on external dropPackUrl & fragment ct handoff (never query string!)
  assert.ok(castJs.includes('target="_blank" rel="noopener noreferrer"'));
  assert.ok(castJs.includes('&ct=${encodeURIComponent(unlocked.castTicket)}'));
  const fragParsed = dropMod.parseInviteString('https://workbench.tsotchke.net/drop#r=cast-show1&m=broadcast&ct=tok123.mac456');
  assert.equal(fragParsed.roomId, 'cast-show1');
  assert.equal(fragParsed.mode, 'broadcast');
  assert.equal(fragParsed.ct, 'tok123.mac456');
  const queryLeakParsed = dropMod.parseInviteString('https://workbench.tsotchke.net/drop?room=cast-show1&ct=leaked_in_query');
  assert.equal(queryLeakParsed.ct, '', 'ct MUST only be parsed from URL #fragment, never query string');
});

test('Wave 133 L3: qveil_cast_lens.js preserves exact direction on 1e200 vectors without Infinity overflow & enforces dim<=64 and feed<=2048 caps', () => {
  // Large-float overflow preservation: [3e200, 4e200] has exact direction (3/5, 4/5) at radius 0.99!
  const proj = castLens.projectToPoincareBall([3e200, 4e200]);
  assert.equal(proj.length, 2);
  assert.ok(Math.abs(proj[0] - 0.99 * 0.6) < 1e-12, `Expected 0.594, got ${proj[0]}`);
  assert.ok(Math.abs(proj[1] - 0.99 * 0.8) < 1e-12, `Expected 0.792, got ${proj[1]}`);
  assert.ok(Math.abs(Math.hypot(proj[0], proj[1]) - 0.99) < 1e-12);

  // Opposite 1e200 vectors MUST NOT collapse to [0,0] -> hyperbolicDistance must be finite & large!
  const distOpp = castLens.hyperbolicDistance([3e200, 4e200], [-3e200, -4e200]);
  assert.ok(Number.isFinite(distOpp) && distOpp > 5, `Expected large finite distance for opposite 1e200 vectors, got ${distOpp}`);

  // Dimension cap <= 64
  const hugeVec = new Array(500).fill(1);
  assert.equal(castLens.projectToPoincareBall(hugeVec).length, 64);

  // Feed length cap <= 2048
  const hugeFeed = Array.from({ length: 3000 }, (_, i) => ({
    channelId: `ch-${i}`,
    tags: ['tech'],
    createdAt: 1_800_000_000_000 - i * 1000,
  }));
  const ranked = castLens.rankFeedHyperbolic(hugeFeed, {}, { nowMs: 1_800_000_000_000 });
  assert.equal(ranked.length, 2048);
});

test('Wave 133 L6: Ephemeral wall secret startup warning/fail-fast guard & durable wallStatePath JSONL persistence', () => {
  const warnings = [];
  // 1. Non-test pass_or_invite without explicit secret logs stern warning
  const wWarn = createAbuseWall({
    wallMode: 'pass_or_invite',
    env: {},
    isTestEnv: false,
    warnFn: (msg) => warnings.push(msg),
  });
  assert.equal(wWarn.ephemeralSecret, true);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /EPHEMERAL random wall secret/i);

  // 2. QVEIL_ALLOW_EPHEMERAL_WALL_SECRET=1 silences warning
  const warningsMuted = [];
  createAbuseWall({
    wallMode: 'pass_or_invite',
    env: { QVEIL_ALLOW_EPHEMERAL_WALL_SECRET: '1' },
    isTestEnv: false,
    warnFn: (msg) => warningsMuted.push(msg),
  });
  assert.equal(warningsMuted.length, 0);

  // 3. requirePersistentSecret: true fails fast when no secret configured
  assert.throws(
    () => createAbuseWall({ wallMode: 'pass_or_invite', env: {}, isTestEnv: false, requirePersistentSecret: true }),
    /QVEIL_WALL_SECRET/
  );

  // 4. Durable wallStatePath persists inviteUses & revokedInvites across restarts
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'w133-wall-state-'));
  const statePath = path.join(tmpDir, 'wall_state.jsonl');
  try {
    const w1 = createAbuseWall({
      wallMode: 'pass_or_invite',
      wallSecret: 'persistent-wall-secret-l6',
      wallStatePath: statePath,
    });
    const invUse = w1.mintInviteCode({ tier: 'pro', maxUses: 1, ttlSec: 3600 });
    const invRev = w1.mintInviteCode({ tier: 'sovereign', maxUses: 5, ttlSec: 3600 });
    assert.equal(w1.redeemInviteCode(invUse.inviteCode).ok, true);
    assert.equal(w1.revokeInviteCode({ codeId: invRev.codeId }).revoked, true);

    // Restart wall with same wallSecret + wallStatePath
    const w2 = createAbuseWall({
      wallMode: 'pass_or_invite',
      wallSecret: 'persistent-wall-secret-l6',
      wallStatePath: statePath,
    });
    const rExhausted = w2.redeemInviteCode(invUse.inviteCode);
    assert.equal(rExhausted.ok, false);
    assert.equal(rExhausted.statusCode, 403);
    assert.match(rExhausted.error, /max uses exhausted/i);

    const rRevoked = w2.redeemInviteCode(invRev.inviteCode);
    assert.equal(rRevoked.ok, false);
    assert.equal(rRevoked.statusCode, 403);
    assert.match(rRevoked.error, /revoked/i);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
