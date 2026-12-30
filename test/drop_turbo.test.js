'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const {
  createWorkbenchServer,
  QVEIL_ROOMS,
  QVEIL_MAX_ROOMS_PER_IP,
  deleteQveilRoom,
  checkQveilRateLimit,
  checkComputeRateLimit,
  isValidAgentCert,
} = require('../server');
const { canonicalJson } = require('../src/card');

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/**
 * Minimal zero-dependency SSE client over node:http for deterministic testing.
 */
function openSseStream(url, onEvent) {
  return new Promise((resolve, reject) => {
    const req = http.get(url, (res) => {
      if (res.statusCode !== 200) {
        reject(new Error(`SSE HTTP ${res.statusCode}`));
        return;
      }
      let buffer = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => {
        buffer += chunk;
        let idx;
        while ((idx = buffer.indexOf('\n\n')) !== -1) {
          const frame = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          for (const line of frame.split('\n')) {
            if (line.startsWith('data: ')) {
              const payload = JSON.parse(line.slice(6));
              onEvent(payload);
            }
          }
        }
      });
      resolve({
        res,
        close() {
          req.destroy();
          res.destroy();
        },
      });
    });
    req.on('error', (err) => {
      if (err && err.code === 'ECONNRESET') return;
      reject(err);
    });
  });
}

test('Drop Turbo #1: 16 MB (32 x 512 KiB) 4-way pipelined binary relay + SSE push + raw chunk GET + SHA-256 + ackSeq RAM pruning', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  let sse = null;

  try {
    const roomId = `turbo16m_${crypto.randomBytes(5).toString('hex')}`;
    const totalChunks = 32;
    const chunkSize = 512 * 1024; // 512 KiB
    const totalBytes = totalChunks * chunkSize; // 16 MiB
    const payload = crypto.randomBytes(totalBytes);
    const expectedSha256 = sha256Hex(payload);

    // 1. Post 2 handshake JSON messages (seq 1 & seq 2) to establish 2-party room
    const hs1 = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'alice-turbo', senderRole: 'initiator', opaqueEnvelope: { kind: 'qveil_hs1' } }),
    }).then((r) => r.json());
    assert.equal(hs1.seq, 1);

    const hs2 = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'bob-turbo', senderRole: 'responder', opaqueEnvelope: { kind: 'qveil_hs2' } }),
    }).then((r) => r.json());
    assert.equal(hs2.seq, 2);

    // 2. Open SSE stream from since=0; verify backlog flush of seq 1 & 2, then receive all 32 binary notifications in real time
    const receivedEvents = [];
    const fetchedChunks = new Map(); // chunkIndex -> Buffer
    const fetchPromises = [];
    let resolveAllChunks;
    const allChunksDone = new Promise((r) => { resolveAllChunks = r; });

    // Track highest contiguous acked seq to prune RAM progressively
    let highestAckedSeq = 2;

    sse = await openSseStream(`${base}/api/qveil/stream?roomId=${roomId}&since=0&senderId=bob-turbo`, (evt) => {
      receivedEvents.push(evt);
      if (evt.isBinary) {
        assert.equal(evt.byteSize, chunkSize + 4); // 4-byte chunkIndex header + 512 KiB payload
        assert.equal(evt.senderRole, 'initiator');
        const seq = evt.seq;
        const p = (async () => {
          const ackParam = highestAckedSeq > 2 ? `&ackSeq=${highestAckedSeq}` : '';
          const res = await fetch(`${base}/api/qveil/chunk?roomId=${roomId}&seq=${seq}${ackParam}&senderId=bob-turbo`);
          assert.equal(res.status, 200);
          assert.equal(res.headers.get('content-type'), 'application/octet-stream');
          assert.equal(res.headers.get('cache-control'), 'no-store');
          const buf = Buffer.from(await res.arrayBuffer());
          assert.equal(buf.length, chunkSize + 4);
          const idx = buf.readUInt32BE(0);
          fetchedChunks.set(idx, buf.subarray(4));
          if (seq > highestAckedSeq) highestAckedSeq = seq;
          if (fetchedChunks.size === totalChunks) resolveAllChunks();
        })();
        fetchPromises.push(p);
      }
    });

    // 3. 4-way parallel pipelined POST /api/qveil/relay-bin for all 32 x 512 KiB chunks
    const t0 = performance.now();
    let nextIdx = 0;
    const workers = Array.from({ length: 4 }, async () => {
      while (true) {
        const idx = nextIdx++;
        if (idx >= totalChunks) break;
        const header = Buffer.allocUnsafe(4);
        header.writeUInt32BE(idx, 0);
        const frame = Buffer.concat([header, payload.subarray(idx * chunkSize, (idx + 1) * chunkSize)]);
        const res = await fetch(`${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=alice-turbo&senderRole=initiator`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/octet-stream' },
          body: frame,
        });
        assert.equal(res.status, 200);
        const json = await res.json();
        assert.equal(json.accepted, true);
        assert.equal(json.roomId, roomId);
        assert.equal(json.byteSize, frame.length);
        assert.ok(json.seq > 2);
      }
    });

    await Promise.all(workers);
    await allChunksDone;
    await Promise.all(fetchPromises);
    const elapsedMs = performance.now() - t0;
    const throughputMBs = (totalBytes / (1024 * 1024)) / (elapsedMs / 1000);

    // 4. Verify SHA-256 bit-exact reassembly of all 16 MiB
    const ordered = [];
    for (let i = 0; i < totalChunks; i++) {
      const part = fetchedChunks.get(i);
      assert.ok(part, `Missing chunk ${i}`);
      ordered.push(part);
    }
    const reassembled = Buffer.concat(ordered, totalBytes);
    assert.equal(reassembled.length, totalBytes);
    assert.equal(sha256Hex(reassembled), expectedSha256);

    // Verify SSE delivered both handshake backlog events + all 32 binary push events
    assert.equal(receivedEvents.filter((e) => !e.isBinary).length, 2);
    assert.equal(receivedEvents.filter((e) => e.isBinary).length, totalChunks);

    // 5. Final ackSeq prune via /api/qveil/poll removes all remaining binary chunks (seq > 2) while preserving handshake (seq 1, 2)
    const maxSeq = Math.max(...receivedEvents.map((e) => e.seq));
    const pollAfterPrune = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&since=0&ackSeq=${maxSeq}&senderId=bob-turbo`).then((r) => r.json());
    assert.deepEqual(pollAfterPrune.messages.map((m) => m.seq), [1, 2]);

    // Pruned binary chunk must return 404 from /api/qveil/chunk
    const prunedRes = await fetch(`${base}/api/qveil/chunk?roomId=${roomId}&seq=${maxSeq}`);
    assert.equal(prunedRes.status, 404);

    console.log(`[Drop Turbo] 16 MiB (32 x 512 KiB, 4-way pipeline + SSE + raw GET) verified SHA-256 in ${elapsedMs.toFixed(1)} ms (${throughputMBs.toFixed(1)} MiB/s)`);
  } finally {
    if (sse) sse.close();
    await new Promise((r) => srv.close(r));
  }
});

test('Drop Turbo #2: 3rd-party HTTP 403 room lock on POST /api/qveil/relay-bin & /api/qveil/poll binary metadata fallback', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;

  try {
    const roomId = `lockbin_${crypto.randomBytes(5).toString('hex')}`;
    const sampleA = crypto.randomBytes(1024);
    const sampleB = crypto.randomBytes(2048);

    // Participant 1 posts binary
    const r1 = await fetch(`${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=alice-01&senderRole=initiator`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: sampleA,
    });
    assert.equal(r1.status, 200);
    const j1 = await r1.json();
    assert.equal(j1.seq, 1);
    assert.equal(j1.byteSize, 1024);

    // Participant 2 posts binary
    const r2 = await fetch(`${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=bob-02&senderRole=responder`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: sampleB,
    });
    assert.equal(r2.status, 200);
    const j2 = await r2.json();
    assert.equal(j2.seq, 2);
    assert.equal(j2.byteSize, 2048);

    // 3rd-party intruder must get HTTP 403
    const r3 = await fetch(`${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=eve-03&senderRole=attacker`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: crypto.randomBytes(512),
    });
    assert.equal(r3.status, 403);
    const j3 = await r3.json();
    assert.match(j3.error, /Room is locked to 2 authorized participants/);

    // Original participant can still post binary (seq 3)
    const sampleC = crypto.randomBytes(4096);
    const r4 = await fetch(`${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=alice-01&senderRole=initiator`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: sampleC,
    });
    assert.equal(r4.status, 200);
    const j4 = await r4.json();
    assert.equal(j4.seq, 3);

    // Poll fallback returns binary metadata without opaqueEnvelope: undefined
    const poll = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&since=0`).then((r) => r.json());
    assert.equal(poll.messages.length, 3);
    assert.equal(poll.messages[2].seq, 3);
    assert.equal(poll.messages[2].isBinary, true);
    assert.equal(poll.messages[2].byteSize, 4096);
    assert.equal(poll.messages[2].senderRole, 'initiator');
    assert.equal(Object.hasOwn(poll.messages[2], 'opaqueEnvelope'), false);

    // Fetch seq 3 with unauthenticated ackSeq=3 (missing/unknown senderId): returns raw bytes but does NOT prune!
    const c3Unauth = await fetch(`${base}/api/qveil/chunk?roomId=${roomId}&seq=3&ackSeq=3`);
    assert.equal(c3Unauth.status, 200);
    assert.deepEqual(Buffer.from(await c3Unauth.arrayBuffer()), sampleC);

    // Fetch seq 3 with authorized participant senderId & ackSeq=3: returns raw bytes AND prunes seq 3 from RAM immediately
    const c3 = await fetch(`${base}/api/qveil/chunk?roomId=${roomId}&seq=3&ackSeq=3&senderId=bob-02`);
    assert.equal(c3.status, 200);
    assert.deepEqual(Buffer.from(await c3.arrayBuffer()), sampleC);

    // Re-fetching seq 3 now returns 404 because ackSeq=3 pruned it
    const c3Again = await fetch(`${base}/api/qveil/chunk?roomId=${roomId}&seq=3`);
    assert.equal(c3Again.status, 404);

    // Anonymous (empty senderId) POST to locked 2-party room must also return HTTP 403
    const rAnonBin = await fetch(`${base}/api/qveil/relay-bin?roomId=${roomId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: crypto.randomBytes(64),
    });
    assert.equal(rAnonBin.status, 403);
    assert.match((await rAnonBin.json()).error, /Room is locked to 2 authorized participants/);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Drop Turbo #3: agent_listener role requires QVEIL-AGENT-CERT-V1, stays read-only, and never steals a 2-party write slot', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  let sse = null;
  const roomId = `agent_ro_${crypto.randomBytes(5).toString('hex')}`;

  try {
    // 1. Missing or invalid cert -> HTTP 403 on poll and stream
    const pollNoCert = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&role=agent_listener`);
    assert.equal(pollNoCert.status, 403);
    assert.match((await pollNoCert.json()).error, /Approved QVEIL-AGENT-CERT-V1 required for agent_listener role/);

    const pollBadCert = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&role=agent_listener&agentCert=INVALID-CERT`);
    assert.equal(pollBadCert.status, 403);

    // Garbage payload with valid prefix must be rejected with HTTP 403
    const pollGarbageCert = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&role=agent_listener&agentCert=${encodeURIComponent('QVEIL-AGENT-CERT-V1:anything')}`);
    assert.equal(pollGarbageCert.status, 403);

    // Expired well-formed cert must be rejected with HTTP 403
    const expiredCertPayload = {
      agentId: 'observer-expired-01',
      machineId: 'machine-01',
      scopes: ['qveil:listen'],
      signatureHex: 'a'.repeat(64),
      expiresAt: Math.floor(Date.now() / 1000) - 60,
    };
    const expiredCert = `QVEIL-AGENT-CERT-V1:${Buffer.from(JSON.stringify(expiredCertPayload), 'utf8').toString('base64url')}`;
    const pollExpiredCert = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&role=agent_listener&agentCert=${encodeURIComponent(expiredCert)}`);
    assert.equal(pollExpiredCert.status, 403);

    const streamNoCert = await fetch(`${base}/api/qveil/stream?roomId=${roomId}&role=agent_listener`);
    assert.equal(streamNoCert.status, 403);
    assert.match((await streamNoCert.json()).error, /Approved QVEIL-AGENT-CERT-V1 required for agent_listener role/);

    // 2. Approved agent_listener subscribes via SSE FIRST (with query param cert) BEFORE humans join
    const validCertPayload = {
      agentId: 'observer-demo-01',
      machineId: 'workbench-node-01',
      scopes: ['qveil:listen'],
      signatureHex: crypto.randomBytes(32).toString('hex'),
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
    };
    const validCert = `QVEIL-AGENT-CERT-V1:${Buffer.from(JSON.stringify(validCertPayload), 'utf8').toString('base64url')}`;
    const agentEvents = [];
    let resolveTwoEvents;
    const twoEventsPromise = new Promise((r) => { resolveTwoEvents = r; });
    sse = await openSseStream(
      `${base}/api/qveil/stream?roomId=${roomId}&since=0&role=agent_listener&agentCert=${encodeURIComponent(validCert)}`,
      (evt) => {
        agentEvents.push(evt);
        if (agentEvents.length === 2) resolveTwoEvents();
      }
    );

    // Room has 0 participants even though agent_listener is subscribed
    assert.equal(QVEIL_ROOMS.get(roomId).participants.size, 0);

    // 3. Both humans (Alice + Bob) still get their 2-party write slots
    const p1 = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'alice-human', senderRole: 'initiator', opaqueEnvelope: { msg: 'hi-bob' } }),
    });
    assert.equal(p1.status, 200);

    const p2 = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'bob-human', senderRole: 'responder', opaqueEnvelope: { msg: 'hi-alice' } }),
    });
    assert.equal(p2.status, 200);
    assert.equal(QVEIL_ROOMS.get(roomId).participants.size, 2);

    await twoEventsPromise;
    assert.equal(agentEvents.length, 2);
    assert.equal(agentEvents[0].opaqueEnvelope.msg, 'hi-bob');
    assert.equal(agentEvents[1].opaqueEnvelope.msg, 'hi-alice');

    // 4. Approved agent_listener can also poll using X-QVeil-Agent-Cert header
    const pollWithHeader = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&since=0&role=agent_listener`, {
      headers: { 'X-QVeil-Agent-Cert': validCert },
    });
    assert.equal(pollWithHeader.status, 200);
    const pollJson = await pollWithHeader.json();
    assert.equal(pollJson.messages.length, 2);
    assert.equal(QVEIL_ROOMS.get(roomId).participants.size, 2);

    // 5. POST /api/qveil/relay and POST /api/qveil/relay-bin with senderRole=agent_listener -> HTTP 403
    const postJson = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'agent-1', senderRole: 'agent_listener', opaqueEnvelope: { msg: 'inject' } }),
    });
    assert.equal(postJson.status, 403);
    assert.match((await postJson.json()).error, /agent_listener is read-only/);

    const postBin = await fetch(`${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=agent-1&senderRole=agent_listener`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: Buffer.from([1, 2, 3, 4]),
    });
    assert.equal(postBin.status, 403);
    assert.match((await postBin.json()).error, /agent_listener is read-only/);
  } finally {
    if (sse) sse.close();
    deleteQveilRoom(roomId);
    await new Promise((r) => srv.close(r));
  }
});

test('Drop Turbo #4: Room capacity returns HTTP 503 without evicting active rooms & per-IP rate limiter returns HTTP 429 on flood', async () => {
  const baselineRooms = QVEIL_ROOMS.size;
  const maxQveilRooms = baselineRooms + 2;
  const srv = createWorkbenchServer({ maxQveilRooms });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const roomA = `capA_${crypto.randomBytes(4).toString('hex')}`;
  const roomB = `capB_${crypto.randomBytes(4).toString('hex')}`;
  const roomOverflow = `capOver_${crypto.randomBytes(4).toString('hex')}`;

  try {
    // Fill the 2 available room slots
    const rA = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId: roomA, senderId: 'alice', opaqueEnvelope: { ok: 'A' } }),
    });
    assert.equal(rA.status, 200);

    const rB = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId: roomB, senderId: 'bob', opaqueEnvelope: { ok: 'B' } }),
    });
    assert.equal(rB.status, 200);

    // 3rd brand-new room must fail with HTTP 503 on both /relay and /relay-bin
    const rOverJson = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId: roomOverflow, senderId: 'mallory', opaqueEnvelope: { flood: true } }),
    });
    assert.equal(rOverJson.status, 503);
    assert.match((await rOverJson.json()).error, /Relay at capacity/);

    const rOverBin = await fetch(`${base}/api/qveil/relay-bin?roomId=${roomOverflow}&senderId=mallory`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: Buffer.from([9, 8, 7]),
    });
    assert.equal(rOverBin.status, 503);
    assert.match((await rOverBin.json()).error, /Relay at capacity/);

    // Existing active roomA was NOT evicted and still accepts messages
    assert.equal(QVEIL_ROOMS.has(roomA), true);
    assert.equal(QVEIL_ROOMS.has(roomOverflow), false);
    const rA2 = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId: roomA, senderId: 'alice', opaqueEnvelope: { ok: 'A2' } }),
    });
    assert.equal(rA2.status, 200);
    assert.equal((await rA2.json()).seq, 2);

    // Per-IP token bucket: loopback is exempt; non-loopback IP exhausts 120-token burst -> 429
    const floodIp = `198.51.100.${Math.floor(Math.random() * 200) + 1}`;
    const tFixed = Date.now();
    for (let i = 0; i < 120; i++) {
      assert.equal(checkQveilRateLimit(floodIp, tFixed).allowed, true);
    }
    const blocked = checkQveilRateLimit(floodIp, tFixed);
    assert.equal(blocked.allowed, false);
    assert.ok(blocked.retryAfterSec >= 1);
    assert.equal(checkQveilRateLimit('127.0.0.1', tFixed).allowed, true);
    assert.equal(checkQveilRateLimit('::1', tFixed).allowed, true);

    // End-to-end HTTP 429 check on /api/qveil/relay using the exhausted floodIp via CF-Connecting-IP
    // when TRUST_CF_PROXY=1 (Railway/Cloudflare production mode).
    // Spoofed X-Forwarded-For: 127.0.0.1 must NOT bypass the rate limit!
    const prevTrustCf = process.env.TRUST_CF_PROXY;
    process.env.TRUST_CF_PROXY = '1';
    try {
      const res429 = await fetch(`${base}/api/qveil/relay`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': floodIp,
          'X-Forwarded-For': '127.0.0.1',
        },
        body: JSON.stringify({ roomId: roomA, senderId: 'alice', opaqueEnvelope: { flood: 1 } }),
      });
      assert.equal(res429.status, 429);

      // GET /api/qveil/stream, /poll, and /chunk must also enforce rate limit (429) for exhausted floodIp
      const stream429 = await fetch(`${base}/api/qveil/stream?roomId=${roomA}&since=0`, {
        headers: { 'CF-Connecting-IP': floodIp },
      });
      assert.equal(stream429.status, 429);

      const poll429 = await fetch(`${base}/api/qveil/poll?roomId=${roomA}&since=0`, {
        headers: { 'CF-Connecting-IP': floodIp },
      });
      assert.equal(poll429.status, 429);

      const chunk429 = await fetch(`${base}/api/qveil/chunk?roomId=${roomA}&seq=1`, {
        headers: { 'CF-Connecting-IP': floodIp },
      });
      assert.equal(chunk429.status, 429);
    } finally {
      if (prevTrustCf === undefined) delete process.env.TRUST_CF_PROXY;
      else process.env.TRUST_CF_PROXY = prevTrustCf;
    }

    // When TRUST_CF_PROXY and RAILWAY_ENVIRONMENT are unset, spoofed CF-Connecting-IP is ignored
    const prevRail = process.env.RAILWAY_ENVIRONMENT;
    const prevTrust2 = process.env.TRUST_CF_PROXY;
    delete process.env.TRUST_CF_PROXY;
    delete process.env.RAILWAY_ENVIRONMENT;
    try {
      const spoofIgnored = await fetch(`${base}/api/qveil/poll?roomId=${roomA}&since=0`, {
        headers: { 'CF-Connecting-IP': floodIp },
      });
      assert.equal(spoofIgnored.status, 200);
    } finally {
      if (prevTrust2 !== undefined) process.env.TRUST_CF_PROXY = prevTrust2;
      if (prevRail !== undefined) process.env.RAILWAY_ENVIRONMENT = prevRail;
    }

    // GET /api/qveil/stream must cap room.sseClients.size < 4 (5th client gets 429)
    const openStreams = [];
    try {
      for (let i = 0; i < 4; i++) {
        openStreams.push(await openSseStream(`${base}/api/qveil/stream?roomId=${roomA}&since=0`, () => {}));
      }
      const fifthStream = await fetch(`${base}/api/qveil/stream?roomId=${roomA}&since=0`);
      assert.equal(fifthStream.status, 429);
    } finally {
      for (const s of openStreams) s.close();
    }

    // SSE id: emission & Last-Event-ID resume (since=0 + Last-Event-ID: 1 -> only seq 2 delivered)
    const sseFrames = [];
    let resolveSeq2;
    const seq2Done = new Promise((r) => { resolveSeq2 = r; });
    const resumeReq = http.get(`${base}/api/qveil/stream?roomId=${roomA}&since=0`, {
      headers: { 'Last-Event-ID': '1' },
    }, (res) => {
      assert.equal(res.statusCode, 200);
      let buf = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => {
        buf += chunk;
        let idx;
        while ((idx = buf.indexOf('\n\n')) !== -1) {
          const frame = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          if (frame.includes('data: ')) {
            sseFrames.push(frame);
            resolveSeq2();
          }
        }
      });
    });
    await seq2Done;
    resumeReq.destroy();
    assert.equal(sseFrames.length, 1);
    assert.ok(sseFrames[0].includes('id: 2\n'));
    assert.ok(sseFrames[0].includes('"seq":2'));
  } finally {
    deleteQveilRoom(roomA);
    deleteQveilRoom(roomB);
    deleteQveilRoom(roomOverflow);
    await new Promise((r) => srv.close(r));
  }
});

test('Drop Turbo #5 (P2-P6 Hardening): notBefore/scopes/Ed25519 cert, X-QVeil-Agent-Cert, agent_listener ackSeq protection, per-room RAM cap, per-IP room cap, Referrer-Policy, array reject, compute RL', async () => {
  const srv = createWorkbenchServer({ maxQveilBytesPerRoom: 8192 });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const createdRooms = [];
  let listenerSse = null;

  const makeCert = (payload) => `QVEIL-AGENT-CERT-V1:${Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url')}`;

  try {
    const nowSec = Math.floor(Date.now() / 1000);

    // 1. P2-3: isValidAgentCert notBefore, scopes, and optional QVEIL_AGENT_ROOT_ED25519_PUB_HEX
    const basePayload = {
      agentId: 'agent-p23',
      machineId: 'node-01',
      scopes: ['drop:listen'],
      notBefore: nowSec - 10,
      expiresAt: nowSec + 3600,
      signatureHex: 'b'.repeat(64),
    };
    assert.equal(isValidAgentCert(makeCert(basePayload), nowSec), true);
    assert.equal(isValidAgentCert(makeCert({ ...basePayload, scopes: ['read_stream'] }), nowSec), true);
    // Future notBefore rejected
    assert.equal(isValidAgentCert(makeCert({ ...basePayload, notBefore: nowSec + 60 }), nowSec), false);
    // Non-numeric notBefore rejected
    assert.equal(isValidAgentCert(makeCert({ ...basePayload, notBefore: '2026-01-01' }), nowSec), false);
    // Disallowed scope rejected
    assert.equal(isValidAgentCert(makeCert({ ...basePayload, scopes: ['admin:write'] }), nowSec), false);
    // Empty or non-string scope entry rejected
    assert.equal(isValidAgentCert(makeCert({ ...basePayload, scopes: ['drop:listen', ''] }), nowSec), false);
    assert.equal(isValidAgentCert(makeCert({ ...basePayload, scopes: ['drop:listen', 123] }), nowSec), false);

    // Ed25519 root key verification when QVEIL_AGENT_ROOT_ED25519_PUB_HEX is set
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
    const rawPubHex = spkiDer.subarray(spkiDer.length - 32).toString('hex');
    const unsigned = {
      agentId: 'agent-ed25519',
      machineId: 'node-ed',
      scopes: ['drop:listen'],
      notBefore: nowSec - 5,
      expiresAt: nowSec + 600,
    };
    const sigHex = crypto.sign(null, Buffer.from(canonicalJson(unsigned), 'utf8'), privateKey).toString('hex');
    const signedCert = makeCert({ ...unsigned, signatureHex: sigHex });
    const tamperedCert = makeCert({ ...unsigned, agentId: 'evil-agent', signatureHex: sigHex });

    const prevRoot = process.env.QVEIL_AGENT_ROOT_ED25519_PUB_HEX;
    process.env.QVEIL_AGENT_ROOT_ED25519_PUB_HEX = rawPubHex;
    try {
      assert.equal(isValidAgentCert(signedCert, nowSec), true);
      assert.equal(isValidAgentCert(tamperedCert, nowSec), false);
      assert.equal(isValidAgentCert(makeCert(basePayload), nowSec), false);
    } finally {
      if (prevRoot === undefined) delete process.env.QVEIL_AGENT_ROOT_ED25519_PUB_HEX;
      else process.env.QVEIL_AGENT_ROOT_ED25519_PUB_HEX = prevRoot;
    }

    // 2. P5-1: Referrer-Policy: no-referrer on /drop and Array opaqueEnvelope rejected with 400
    const dropRes = await fetch(`${base}/drop`);
    assert.equal(dropRes.status, 200);
    assert.equal(dropRes.headers.get('referrer-policy'), 'no-referrer');

    const arrRoom = `arr_${crypto.randomBytes(4).toString('hex')}`;
    const arrRes = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId: arrRoom, senderId: 'alice', opaqueEnvelope: [1, 2, 3] }),
    });
    assert.equal(arrRes.status, 400);

    // 3. P4-1: Missing/empty senderId on fresh room returns 400 on /relay and /relay-bin
    const anonRoom = `anon_${crypto.randomBytes(4).toString('hex')}`;
    const noSenderJson = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId: anonRoom, opaqueEnvelope: { kind: 'qveil_hs1' } }),
    });
    assert.equal(noSenderJson.status, 400);

    const noSenderBin = await fetch(`${base}/api/qveil/relay-bin?roomId=${anonRoom}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: Buffer.from([1, 2, 3]),
    });
    assert.equal(noSenderBin.status, 400);

    // 4. P4-1: X-QVeil-Agent-Cert header (preferred over query) + agent_listener skips ackSeq pruning while attached
    const listenRoom = `lguard_${crypto.randomBytes(4).toString('hex')}`;
    createdRooms.push(listenRoom);
    const validDropCert = makeCert(basePayload);

    // Open SSE as agent_listener via X-QVeil-Agent-Cert header (even with invalid query param, header wins)
    const sseReq = await new Promise((resolve, reject) => {
      const req = http.get(
        `${base}/api/qveil/stream?roomId=${listenRoom}&since=0&role=agent_listener&agentCert=INVALID`,
        { headers: { 'X-QVeil-Agent-Cert': validDropCert } },
        (res) => {
          if (res.statusCode !== 200) {
            reject(new Error(`Expected 200, got ${res.statusCode}`));
            return;
          }
          resolve({ req, res, close() { req.destroy(); res.destroy(); } });
        }
      );
      req.on('error', (err) => { if (err && err.code !== 'ECONNRESET') reject(err); });
    });
    listenerSse = sseReq;

    for (let i = 1; i <= 4; i++) {
      const r = await fetch(`${base}/api/qveil/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          roomId: listenRoom,
          senderId: i === 2 ? 'bob-lg' : 'alice-lg',
          opaqueEnvelope: { kind: i <= 2 ? `hs${i}` : 'data', i },
        }),
      });
      assert.equal(r.status, 200);
    }

    // While agent_listener is attached, bob's ackSeq=4 must NOT prune seq 3 or 4
    const pollWhileAttached = await fetch(`${base}/api/qveil/poll?roomId=${listenRoom}&since=0&ackSeq=4&senderId=bob-lg`).then((r) => r.json());
    assert.deepEqual(pollWhileAttached.messages.map((m) => m.seq), [1, 2, 3, 4]);

    // Disconnect agent_listener and wait briefly for server cleanup
    listenerSse.close();
    listenerSse = null;
    await new Promise((r) => setTimeout(r, 30));

    // Now bob's ackSeq=4 prunes seq 3 and 4, leaving handshake [1, 2]
    const pollAfterDetach = await fetch(`${base}/api/qveil/poll?roomId=${listenRoom}&since=0&ackSeq=4&senderId=bob-lg`).then((r) => r.json());
    assert.deepEqual(pollAfterDetach.messages.map((m) => m.seq), [1, 2]);

    // 5. P2-5: Per-room RAM cap prunes oldest non-handshake messages (seq > 2) from offending room without evicting other rooms
    const capRoom = `ramcap_${crypto.randomBytes(4).toString('hex')}`;
    createdRooms.push(capRoom);
    // Handshake seq 1 & 2 (small)
    await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId: capRoom, senderId: 'alice-c', opaqueEnvelope: { kind: 'hs1' } }),
    });
    await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId: capRoom, senderId: 'bob-c', opaqueEnvelope: { kind: 'hs2' } }),
    });
    // Post 4 binary chunks of 3072 bytes each (12 KiB > 8 KiB room cap)
    for (let i = 0; i < 4; i++) {
      const r = await fetch(`${base}/api/qveil/relay-bin?roomId=${capRoom}&senderId=alice-c`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: Buffer.alloc(3072, i + 1),
      });
      assert.equal(r.status, 200);
    }
    const capPoll = await fetch(`${base}/api/qveil/poll?roomId=${capRoom}&since=0`).then((r) => r.json());
    const capSeqs = capPoll.messages.map((m) => m.seq);
    assert.ok(capSeqs.includes(1) && capSeqs.includes(2), 'handshake seq 1 & 2 must be preserved');
    assert.ok(!capSeqs.includes(3), 'oldest non-handshake seq 3 must be pruned under per-room RAM cap');
    assert.ok(capSeqs.includes(6), 'newest chunk seq 6 must be retained');
    assert.ok(QVEIL_ROOMS.get(capRoom).bytes <= 8192);
    // Other room (listenRoom) must NOT have been evicted
    assert.equal(QVEIL_ROOMS.has(listenRoom), true);

    // 6. P2-5: Per-IP room creation cap (QVEIL_MAX_ROOMS_PER_IP = 8) blocks 9th room via /stream or /relay with 429
    const prevTrustCf = process.env.TRUST_CF_PROXY;
    process.env.TRUST_CF_PROXY = '1';
    const ipCap = `203.0.113.${Math.floor(Math.random() * 200) + 1}`;
    try {
      for (let i = 0; i < QVEIL_MAX_ROOMS_PER_IP; i++) {
        const rid = `ipcap_${i}_${crypto.randomBytes(3).toString('hex')}`;
        createdRooms.push(rid);
        const r = await fetch(`${base}/api/qveil/relay`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ipCap },
          body: JSON.stringify({ roomId: rid, senderId: 'alice-ip', opaqueEnvelope: { i } }),
        });
        assert.equal(r.status, 200);
      }
      const ninthRoom = `ipcap_9_${crypto.randomBytes(3).toString('hex')}`;
      const r9Stream = await fetch(`${base}/api/qveil/stream?roomId=${ninthRoom}&since=0`, {
        headers: { 'CF-Connecting-IP': ipCap },
      });
      assert.equal(r9Stream.status, 429);
      const r9Post = await fetch(`${base}/api/qveil/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ipCap },
        body: JSON.stringify({ roomId: ninthRoom, senderId: 'alice-ip', opaqueEnvelope: { i: 9 } }),
      });
      assert.equal(r9Post.status, 429);

      // 7. P6-1: Compute endpoint rate-limit (non-loopback exhausted IP -> 429)
      const computeIp = `198.51.100.${Math.floor(Math.random() * 50) + 201}`;
      const tNow = Date.now();
      for (let i = 0; i < 60; i++) {
        assert.equal(checkComputeRateLimit(computeIp, tNow).allowed, true);
      }
      assert.equal(checkComputeRateLimit(computeIp, tNow).allowed, false);
      const run429 = await fetch(`${base}/api/run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': computeIp },
        body: JSON.stringify({ fixtureId: 'ghz3_144_shots' }),
      });
      assert.equal(run429.status, 429);
    } finally {
      if (prevTrustCf === undefined) delete process.env.TRUST_CF_PROXY;
      else process.env.TRUST_CF_PROXY = prevTrustCf;
    }
  } finally {
    if (listenerSse) listenerSse.close();
    for (const rid of createdRooms) deleteQveilRoom(rid);
    await new Promise((r) => srv.close(r));
  }
});

test('Drop Turbo #6 (Wave 113A): 1:N mode=broadcast locks writes to single broadcaster (HTTP 403 for 2nd writer), serves 6 concurrent read-only SSE viewers without stealing write slot, and skips ackSeq pruning', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const roomId = `bcast_${crypto.randomBytes(5).toString('hex')}`;
  const viewerStreams = [];

  try {
    // 1. Broadcaster creates room with ?mode=broadcast (seq 1 & seq 2)
    const r1 = await fetch(`${base}/api/qveil/relay?mode=broadcast`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomId,
        senderId: 'broadcaster-1',
        senderRole: 'initiator',
        opaqueEnvelope: { kind: 'live_init', title: 'PQ Broadcast' },
      }),
    });
    assert.equal(r1.status, 200);
    assert.equal((await r1.json()).seq, 1);

    const room = QVEIL_ROOMS.get(roomId);
    assert.equal(room.mode, 'broadcast');
    assert.equal(room.broadcasterId, 'broadcaster-1');
    assert.equal(room.participants.size, 1);

    // 2. 2nd writer gets HTTP 403 on BOTH /relay and /relay-bin (zero hijack!)
    const hijackJson = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomId,
        senderId: 'intruder-2',
        senderRole: 'responder',
        opaqueEnvelope: { kind: 'hijack' },
      }),
    });
    assert.equal(hijackJson.status, 403);
    assert.match((await hijackJson.json()).error, /Broadcast room is locked to its single authorized broadcaster/);

    const hijackBin = await fetch(`${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=intruder-2&senderRole=responder`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: Buffer.from([0xde, 0xad, 0xbe, 0xef]),
    });
    assert.equal(hijackBin.status, 403);
    assert.match((await hijackBin.json()).error, /Broadcast room is locked to its single authorized broadcaster/);

    // 3. Connect 6 concurrent read-only viewers via SSE (> QVEIL_MAX_SSE_PER_ROOM = 4!)
    const viewerEvents = Array.from({ length: 6 }, () => []);
    const viewerDonePromises = [];
    for (let i = 0; i < 6; i++) {
      let resolveDone;
      viewerDonePromises.push(new Promise((r) => { resolveDone = r; }));
      const sse = await openSseStream(
        `${base}/api/qveil/stream?roomId=${roomId}&role=viewer&since=0`,
        (evt) => {
          viewerEvents[i].push(evt);
          if (viewerEvents[i].length >= 4) resolveDone();
        }
      );
      viewerStreams.push(sse);
    }

    // Viewers did NOT steal the broadcaster write slot
    assert.equal(room.participants.size, 1);
    assert.equal(room.sseClients.size, 6);

    // 4. Broadcaster posts additional JSON + binary frames (seq 2, 3, 4)
    const r2 = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomId,
        senderId: 'broadcaster-1',
        opaqueEnvelope: { kind: 'live_meta', seqNote: 2 },
      }),
    });
    assert.equal(r2.status, 200);
    assert.equal((await r2.json()).seq, 2);

    const frame3 = crypto.randomBytes(2048);
    const r3 = await fetch(`${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=broadcaster-1&senderRole=initiator`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: frame3,
    });
    assert.equal(r3.status, 200);
    assert.equal((await r3.json()).seq, 3);

    const frame4 = crypto.randomBytes(2048);
    const r4 = await fetch(`${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=broadcaster-1&senderRole=initiator`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: frame4,
    });
    assert.equal(r4.status, 200);
    assert.equal((await r4.json()).seq, 4);

    // All 6 concurrent viewers receive all 4 SSE frames!
    await Promise.all(viewerDonePromises);
    for (let i = 0; i < 6; i++) {
      assert.deepEqual(viewerEvents[i].map((e) => e.seq), [1, 2, 3, 4]);
      assert.equal(viewerEvents[i][2].isBinary, true);
      assert.equal(viewerEvents[i][3].isBinary, true);
    }

    // 5. ackSeq on /poll and /chunk must NOT prune broadcast frames prematurely
    const pollAckViewer = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&role=viewer&since=0&ackSeq=4&senderId=broadcaster-1`).then((r) => r.json());
    assert.deepEqual(pollAckViewer.messages.map((m) => m.seq), [1, 2, 3, 4]);

    const chunk3Res = await fetch(`${base}/api/qveil/chunk?roomId=${roomId}&seq=3&ackSeq=4&senderId=broadcaster-1`);
    assert.equal(chunk3Res.status, 200);
    assert.deepEqual(Buffer.from(await chunk3Res.arrayBuffer()), frame3);

    // Re-fetching seq 3 and polling as a late viewer still returns all 4 frames intact!
    const lateViewerPoll = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&role=viewer&since=0`).then((r) => r.json());
    assert.deepEqual(lateViewerPoll.messages.map((m) => m.seq), [1, 2, 3, 4]);
    const chunk3Late = await fetch(`${base}/api/qveil/chunk?roomId=${roomId}&seq=3`);
    assert.equal(chunk3Late.status, 200);
    assert.deepEqual(Buffer.from(await chunk3Late.arrayBuffer()), frame3);
  } finally {
    for (const s of viewerStreams) s.close();
    deleteQveilRoom(roomId);
    await new Promise((r) => srv.close(r));
  }
});

test('Drop Turbo #7 (Wave 116B): POST /api/qveil/puc/verify validates PUC receipts, computes overflow-safe reward, rejects replay (HTTP 409), invalid jobClass, insufficient quorum, and expired deadline', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;

  const makeReceipt = (overrides = {}) => ({
    jobClass: 0,
    computeUnits: 100,
    unitRate: 25,
    maxReward: 10000,
    verifierCount: 3,
    minQuorum: 2,
    completedAt: 1700001000,
    deadlineAt: 1700002000,
    nonce: `puc-${crypto.randomBytes(16).toString('hex')}`,
    inputMerkleRoot: crypto.randomBytes(32).toString('hex'),
    outputMerkleRoot: crypto.randomBytes(32).toString('hex'),
    ...overrides,
  });

  const postPuc = (payload, headers = {}) => fetch(`${base}/api/qveil/puc/verify`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(payload),
  });

  try {
    // 1. Valid receipt returns 200 with reward, jobClassName, wasmPolicyModule, and Referrer-Policy: no-referrer
    const validReceipt = makeReceipt();
    const resValid = await postPuc(validReceipt);
    assert.equal(resValid.status, 200);
    assert.equal(resValid.headers.get('referrer-policy'), 'no-referrer');
    const jsonValid = await resValid.json();
    assert.deepEqual(jsonValid, {
      ok: true,
      reward: 2500,
      jobClassName: 'quantum_sim',
      wasmPolicyModule: '/wasm/eshkol_qveil_puc_verify.wasm',
    });

    // 2. Replay of the same nonce returns HTTP 409 fail-closed
    const resReplay = await postPuc(validReceipt);
    assert.equal(resReplay.status, 409);
    const jsonReplay = await resReplay.json();
    assert.deepEqual(jsonReplay, { ok: false, error: 'PUC receipt nonce replay' });

    // 3. All remaining jobClasses (1..3) and exact overflow-safe boundary (400 * 25 === 10000)
    const expectedClasses = ['quantum_sim', 'georefine_quant', 'inference_verify', 'merkle_relay'];
    for (let cls = 1; cls <= 3; cls++) {
      const r = await postPuc(makeReceipt({ jobClass: cls, computeUnits: 400, unitRate: 25, maxReward: 10000 }));
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.ok, true);
      assert.equal(j.reward, 10000);
      assert.equal(j.jobClassName, expectedClasses[cls]);
      assert.equal(j.wasmPolicyModule, '/wasm/eshkol_qveil_puc_verify.wasm');
    }

    // 4. Overflow-safe bound rejection (401 > floor(10000 / 25) === 400)
    const resOverflow = await postPuc(makeReceipt({ computeUnits: 401, unitRate: 25, maxReward: 10000 }));
    assert.equal(resOverflow.status, 400);
    assert.equal((await resOverflow.json()).ok, false);

    // 5. Invalid jobClass (-1, 4, string) rejected with HTTP 400 and does NOT consume nonce
    const preservedNonce = `puc-preserve-${crypto.randomBytes(12).toString('hex')}`;
    for (const badClass of [-1, 4, '0']) {
      const r = await postPuc(makeReceipt({ jobClass: badClass, nonce: preservedNonce }));
      assert.equal(r.status, 400);
      assert.equal((await r.json()).ok, false);
    }
    const resAfterBad = await postPuc(makeReceipt({ nonce: preservedNonce }));
    assert.equal(resAfterBad.status, 200);
    assert.equal((await resAfterBad.json()).ok, true);

    // 6. Insufficient quorum (verifierCount < minQuorum or minQuorum < 1) -> HTTP 400
    const resLowQuorum = await postPuc(makeReceipt({ verifierCount: 1, minQuorum: 2 }));
    assert.equal(resLowQuorum.status, 400);
    assert.equal((await resLowQuorum.json()).ok, false);

    const resZeroQuorum = await postPuc(makeReceipt({ verifierCount: 1, minQuorum: 0 }));
    assert.equal(resZeroQuorum.status, 400);
    assert.equal((await resZeroQuorum.json()).ok, false);

    // 7. Expired deadline (completedAt > deadlineAt) -> HTTP 400
    const resExpired = await postPuc(makeReceipt({ completedAt: 1700002001, deadlineAt: 1700002000 }));
    assert.equal(resExpired.status, 400);
    assert.equal((await resExpired.json()).ok, false);

    // 8. Malformed Merkle roots & empty nonce -> HTTP 400
    const resBadInRoot = await postPuc(makeReceipt({ inputMerkleRoot: 'not-hex' }));
    assert.equal(resBadInRoot.status, 400);
    assert.equal((await resBadInRoot.json()).ok, false);

    const resBadOutRoot = await postPuc(makeReceipt({ outputMerkleRoot: 'a'.repeat(63) }));
    assert.equal(resBadOutRoot.status, 400);
    assert.equal((await resBadOutRoot.json()).ok, false);

    const resEmptyNonce = await postPuc(makeReceipt({ nonce: '   ' }));
    assert.equal(resEmptyNonce.status, 400);
    assert.equal((await resEmptyNonce.json()).ok, false);

    // 9. Rate-limit enforcement on exhausted non-loopback IP -> HTTP 429
    const floodIp = `198.51.100.${Math.floor(Math.random() * 40) + 150}`;
    const tFixed = Date.now();
    for (let i = 0; i < 120; i++) {
      assert.equal(checkQveilRateLimit(floodIp, tFixed).allowed, true);
    }
    const prevTrustCf = process.env.TRUST_CF_PROXY;
    process.env.TRUST_CF_PROXY = '1';
    try {
      const res429 = await postPuc(makeReceipt(), { 'CF-Connecting-IP': floodIp });
      assert.equal(res429.status, 429);
    } finally {
      if (prevTrustCf === undefined) delete process.env.TRUST_CF_PROXY;
      else process.env.TRUST_CF_PROXY = prevTrustCf;
    }
  } finally {
    await new Promise((r) => srv.close(r));
  }
});
