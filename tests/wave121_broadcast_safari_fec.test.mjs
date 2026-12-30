import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const require = createRequire(import.meta.url);

const {
  createWorkbenchServer,
  QVEIL_ROOMS,
  QVEIL_MAX_BYTES_PER_ROOM,
  deleteQveilRoom,
} = require('../server.js');
const { loadMoonlabPqcWasm } = require('../public/moonlab_pqc_wasm.js');
const { QVeilRoomClient } = require('../public/qveil_room.js');
const QVeilFec = require('../public/qveil_fec.js');
const {
  QVeilLivestreamController,
  pickRecorderMimeType,
  computeBroadcasterPin,
  verifyBroadcastAnnouncement,
} = require('../public/qveil_livestream.js');

let cachedPqc = null;
async function getPqc() {
  if (!cachedPqc) {
    const wasmBytes = new Uint8Array(
      fs.readFileSync(path.join(__dirname, '..', 'public', 'wasm', 'moonlab_pqc.wasm'))
    );
    cachedPqc = await loadMoonlabPqcWasm(wasmBytes);
  }
  return cachedPqc;
}

function openSseStream(url, onEvent) {
  return new Promise((resolve, reject) => {
    const req = http.get(url, (res) => {
      if (res.statusCode !== 200) {
        res.resume();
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
              onEvent(JSON.parse(line.slice(6)));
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

// ============================================================================
// TEST 1: Broadcast Pinning Across >2500 Chunks / >16 MiB Rollover + /drop CSP
// ============================================================================
test('Wave 121A Test #1: Broadcast room pins announce + MSE init + latest keyframe across >2500 chunks / >16 MiB rollover; late joiner receives strict ascending seq order + /drop CSP includes worker-src', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const roomId = `w121_pin_${crypto.randomBytes(5).toString('hex')}`;
  let lateSse = null;

  try {
    // Verify /drop CSP includes worker-src 'self' blob: while /whisper CSP stays untouched
    const dropRes = await fetch(`${base}/drop`);
    assert.equal(dropRes.status, 200);
    const dropCsp = dropRes.headers.get('content-security-policy') || '';
    assert.ok(dropCsp.includes("worker-src 'self' blob:"), `Expected worker-src in /drop CSP, got: ${dropCsp}`);

    const whisperRes = await fetch(`${base}/whisper`);
    assert.equal(whisperRes.status, 200);
    const whisperCsp = whisperRes.headers.get('content-security-policy') || '';
    assert.ok(whisperCsp.includes('https://vpn.tsotchke.net'), '/whisper CSP must remain untouched');

    // 1. Broadcaster posts pinned announce (seq 1)
    const rAnnounce = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomId,
        senderId: 'broadcaster-1',
        senderRole: 'initiator',
        mode: 'broadcast',
        pin: 'announce',
        opaqueEnvelope: { kind: 'broadcast_announce', streamId: 'bc-rollover-1', epoch: 0 },
      }),
    });
    assert.equal(rAnnounce.status, 200);
    const jAnnounce = await rAnnounce.json();
    assert.equal(jAnnounce.seq, 1);
    assert.equal(jAnnounce.pin, 'announce');

    // 2. Broadcaster posts pinned MSE init segment (seq 2)
    const initBytes = crypto.randomBytes(4096);
    const rInit = await fetch(
      `${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=broadcaster-1&senderRole=initiator&mode=broadcast&pin=init`,
      { method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: initBytes }
    );
    assert.equal(rInit.status, 200);
    const jInit = await rInit.json();
    assert.equal(jInit.seq, 2);
    assert.equal(jInit.pin, 'init');

    // 3. Broadcaster posts an early keyframe (seq 3) that will later be superseded
    const oldKeyframeBytes = crypto.randomBytes(8192);
    const rOldKf = await fetch(
      `${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=broadcaster-1&senderRole=initiator&pin=keyframe`,
      { method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: oldKeyframeBytes }
    );
    assert.equal(rOldKf.status, 200);
    const jOldKf = await rOldKf.json();
    assert.equal(jOldKf.seq, 3);

    // 4. Stream 2520 unpinned media chunks of 8 KiB each (~20.16 MiB > 16 MiB cap AND > 2048 msg ring cap!)
    const mediaChunk = Buffer.alloc(8192, 0x42);
    let totalSentBytes = 0;
    const TOTAL_PRE_KF = 2520;
    for (let i = 0; i < TOTAL_PRE_KF; i++) {
      const r = await fetch(
        `${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=broadcaster-1&senderRole=initiator`,
        { method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: mediaChunk }
      );
      assert.equal(r.status, 200);
      totalSentBytes += mediaChunk.length;
    }
    assert.ok(totalSentBytes > QVEIL_MAX_BYTES_PER_ROOM, 'Test must exceed 16 MiB room cap');

    // 5. Post latest keyframe (replaces old keyframe so memory stays strictly bounded) + 5 subsequent delta chunks
    const latestKeyframeBytes = crypto.randomBytes(8192);
    const rLatestKf = await fetch(
      `${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=broadcaster-1&senderRole=initiator&pin=keyframe`,
      { method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: latestKeyframeBytes }
    );
    assert.equal(rLatestKf.status, 200);
    const jLatestKf = await rLatestKf.json();
    assert.equal(jLatestKf.seq, 3 + TOTAL_PRE_KF + 1); // 2524
    assert.equal(jLatestKf.pin, 'keyframe');

    const postKfSeqs = [];
    for (let i = 0; i < 5; i++) {
      const r = await fetch(
        `${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=broadcaster-1&senderRole=initiator`,
        { method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: Buffer.alloc(4096, i + 1) }
      );
      assert.equal(r.status, 200);
      postKfSeqs.push((await r.json()).seq);
    }

    // Verify room RAM and ring buffer stayed strictly bounded
    const room = QVEIL_ROOMS.get(roomId);
    assert.ok(room.messages.length <= 2048, `Ring buffer must stay <= 2048, got ${room.messages.length}`);
    assert.ok(room.bytes <= QVEIL_MAX_BYTES_PER_ROOM, `Room bytes must stay <= 16 MiB, got ${room.bytes}`);

    // Old unpinned chunk (seq 4) AND replaced early keyframe (seq 3) were evicted
    const evictedChunk = await fetch(`${base}/api/qveil/chunk?roomId=${roomId}&seq=4`);
    assert.equal(evictedChunk.status, 404);
    const evictedOldKf = await fetch(`${base}/api/qveil/chunk?roomId=${roomId}&seq=3`);
    assert.equal(evictedOldKf.status, 404);

    // 6. Late-joining viewer polls /poll?since=0 -> gets announce (1), init (2), latest keyframe (2524), + 5 post-keyframe deltas
    const latePoll = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&role=viewer&since=0`).then((r) => r.json());
    const expectedSeqs = [1, 2, jLatestKf.seq, ...postKfSeqs];
    const pollSeqs = latePoll.messages.map((m) => m.seq);
    assert.deepEqual(pollSeqs, expectedSeqs);
    for (let i = 1; i < pollSeqs.length; i++) {
      assert.ok(pollSeqs[i] > pollSeqs[i - 1], 'Late-join /poll seqs must be strictly monotonically increasing');
    }
    assert.equal(latePoll.messages[0].pin, 'announce');
    assert.equal(latePoll.messages[1].pin, 'init');
    assert.equal(latePoll.messages[2].pin, 'keyframe');

    // Pinned init segment (seq 2) and latest keyframe are fetchable bit-exact via /api/qveil/chunk!
    const fetchedInit = Buffer.from(await (await fetch(`${base}/api/qveil/chunk?roomId=${roomId}&seq=2`)).arrayBuffer());
    assert.deepEqual(fetchedInit, initBytes);
    const fetchedKf = Buffer.from(await (await fetch(`${base}/api/qveil/chunk?roomId=${roomId}&seq=${jLatestKf.seq}`)).arrayBuffer());
    assert.deepEqual(fetchedKf, latestKeyframeBytes);

    // 7. Late-joining viewer connecting via SSE /api/qveil/stream?since=0 ALSO receives exact ascending sequence
    const sseEvents = [];
    let resolveSseDone;
    const sseDone = new Promise((r) => { resolveSseDone = r; });
    lateSse = await openSseStream(`${base}/api/qveil/stream?roomId=${roomId}&role=viewer&since=0`, (evt) => {
      sseEvents.push(evt);
      if (sseEvents.length >= expectedSeqs.length) resolveSseDone();
    });
    await sseDone;
    assert.deepEqual(sseEvents.map((e) => e.seq), expectedSeqs);
  } finally {
    if (lateSse) lateSse.close();
    deleteQveilRoom(roomId);
    await new Promise((r) => srv.close(r));
  }
});

// ============================================================================
// TEST 2: GET /stream Before Broadcaster POST Must NEVER Create a p2p Room
// ============================================================================
test('Wave 121A Test #2: GET /api/qveil/rooms/<new-room>/stream & /api/qveil/stream before broadcaster POST returns 404 without creating a p2p room; broadcaster creates broadcast room cleanly', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const roomId = `w121_nohijack_${crypto.randomBytes(5).toString('hex')}`;
  let viewerSse = null;

  try {
    assert.equal(QVEIL_ROOMS.has(roomId), false);

    // 1. Fast viewer hits RESTful /api/qveil/rooms/:roomId/stream BEFORE broadcaster posts -> 404, zero room created
    const resRoomsStream = await fetch(`${base}/api/qveil/rooms/${roomId}/stream?role=viewer&since=0`);
    assert.equal(resRoomsStream.status, 404);
    assert.equal(QVEIL_ROOMS.has(roomId), false, 'GET /rooms/:id/stream MUST NOT auto-create a p2p room');

    // 2. Fast viewer hits /api/qveil/stream?roomId=... BEFORE broadcaster posts -> 404, zero room created
    const resQueryStream = await fetch(`${base}/api/qveil/stream?roomId=${roomId}&role=viewer&since=0`);
    assert.equal(resQueryStream.status, 404);
    assert.equal(QVEIL_ROOMS.has(roomId), false, 'GET /stream MUST NOT auto-create a p2p room');

    // 3. Fast viewer hits /api/qveil/poll BEFORE broadcaster posts -> 200 empty, zero room created
    const resPoll = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&role=viewer&since=0`);
    assert.equal(resPoll.status, 200);
    assert.deepEqual((await resPoll.json()).messages, []);
    assert.equal(QVEIL_ROOMS.has(roomId), false, 'GET /poll MUST NOT auto-create a p2p room');

    // 4. Broadcaster now creates the broadcast room cleanly via authenticated POST
    const rCreate = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomId,
        senderId: 'broadcaster-owner',
        senderRole: 'initiator',
        mode: 'broadcast',
        pin: 'announce',
        opaqueEnvelope: { kind: 'broadcast_announce', title: 'Live Broadcast' },
      }),
    });
    assert.equal(rCreate.status, 200);
    const room = QVEIL_ROOMS.get(roomId);
    assert.ok(room);
    assert.equal(room.mode, 'broadcast');
    assert.equal(room.broadcasterId, 'broadcaster-owner');

    // 5. Viewer can now connect via /api/qveil/rooms/:roomId/stream and receive the announcement!
    const received = [];
    let resolveFirst;
    const firstDone = new Promise((r) => { resolveFirst = r; });
    viewerSse = await openSseStream(`${base}/api/qveil/rooms/${roomId}/stream?role=viewer&since=0`, (evt) => {
      received.push(evt);
      resolveFirst();
    });
    await firstDone;
    assert.equal(received.length, 1);
    assert.equal(received[0].seq, 1);
    assert.equal(received[0].opaqueEnvelope.kind, 'broadcast_announce');

    // 6. Unauthorized 2nd writer cannot hijack the broadcast room
    const hijack = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomId,
        senderId: 'mallory-hijack',
        senderRole: 'initiator',
        opaqueEnvelope: { kind: 'evil' },
      }),
    });
    assert.equal(hijack.status, 403);
  } finally {
    if (viewerSse) viewerSse.close();
    deleteQveilRoom(roomId);
    await new Promise((r) => srv.close(r));
  }
});

// ============================================================================
// TEST 3: Concurrent SSE + _pollOnce Out-of-Order Sequencing (3, 1, 2, 1 -> 1, 2, 3)
// ============================================================================
test('Wave 121A Test #3: Concurrent SSE + _pollOnce arriving out-of-order (seq 3, 1, 2, 1) dispatches strictly 1, 2, 3 with zero duplicates', async () => {
  const pqc = await getPqc();
  const roomId = `w121_order_${crypto.randomBytes(5).toString('hex')}`;

  const broadcaster = new QVeilRoomClient({
    baseUrl: 'http://mock.local',
    roomId,
    role: 'initiator',
    mode: 'broadcast',
    pqc,
  });
  // Activate broadcast session without hitting network
  broadcaster.identity = {
    scopedIdHex: 'a'.repeat(64),
    publicIdentity: { scopedIdHex: 'a'.repeat(64) },
  };
  broadcaster.senderId = 'broadcaster-order';
  await broadcaster._activateBroadcastSession();

  // Encrypt 3 binary frames with frameSeq 0, 1, 2 mapped to relay seq 1, 2, 3
  const binFrames = new Map();
  for (let i = 0; i < 3; i++) {
    const encryptedBin = await broadcaster._encryptBinaryFrame(
      { type: 'live_media', frameSeq: i, isInit: i === 0 },
      new Uint8Array([0x10 + i, 0x20 + i])
    );
    binFrames.set(i + 1, encryptedBin);
  }

  // Mock EventSource and fetch (with intentional latency inversion: chunk seq 1 slower than seq 2 & 3!)
  const origES = globalThis.EventSource;
  const origFetch = globalThis.fetch;
  let mockEsInstance = null;
  const pollPayload = {
    roomId,
    messages: [
      { seq: 3, ts: Date.now(), isBinary: true, byteSize: binFrames.get(3).length, senderRole: 'initiator' },
      { seq: 1, ts: Date.now(), isBinary: true, byteSize: binFrames.get(1).length, senderRole: 'initiator' },
      { seq: 2, ts: Date.now(), isBinary: true, byteSize: binFrames.get(2).length, senderRole: 'initiator' },
      { seq: 1, ts: Date.now(), isBinary: true, byteSize: binFrames.get(1).length, senderRole: 'initiator' },
    ],
  };

  try {
    globalThis.EventSource = class MockEventSource {
      constructor(url) {
        this.url = url;
        this.readyState = 1;
        this.onopen = null;
        this.onmessage = null;
        this.onerror = null;
        mockEsInstance = this;
      }
      close() { this.readyState = 2; }
    };
    globalThis.EventSource.CLOSED = 2;

    globalThis.fetch = async (url) => {
      const s = String(url);
      if (s.includes('/api/qveil/poll')) {
        return {
          ok: true,
          status: 200,
          headers: new Map(),
          async json() { return pollPayload; },
        };
      }
      if (s.includes('/api/qveil/chunk')) {
        const u = new URL(s);
        const seq = Number(u.searchParams.get('seq'));
        // Make seq 1 take longer than seq 2 and seq 3 to expose any concurrency race!
        const delayMs = seq === 1 ? 25 : (seq === 2 ? 8 : 2);
        await new Promise((r) => setTimeout(r, delayMs));
        const bytes = binFrames.get(seq);
        return {
          ok: true,
          status: 200,
          headers: new Map(),
          async arrayBuffer() { return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength); },
        };
      }
      throw new Error(`Unexpected fetch URL: ${s}`);
    };

    const dispatchedOrder = [];
    const viewer = new QVeilRoomClient({
      baseUrl: 'http://mock.local',
      roomId,
      role: 'responder',
      mode: 'broadcast',
      broadcastKeyHex: broadcaster.broadcastKeyHex,
      pqc,
      reorderHoldMs: 50,
      onBinaryMessage(meta, payload) {
        dispatchedOrder.push({ frameSeq: meta.frameSeq, isInit: meta.isInit, firstByte: payload[0] });
      },
    });
    viewer.identity = { scopedIdHex: 'b'.repeat(64), publicIdentity: { scopedIdHex: 'b'.repeat(64) } };
    viewer.senderId = 'viewer-order';
    await viewer._activateBroadcastSession();
    viewer._startEventSource();
    assert.ok(mockEsInstance, 'Mock EventSource should be started');

    // Race SSE delivering seq=3 FIRST, duplicate seq=1, AND concurrent _pollOnce returning [3, 1, 2, 1]!
    mockEsInstance.onmessage({ data: JSON.stringify({ seq: 3, isBinary: true, senderRole: 'initiator' }) });
    // Before seq 1 & 2 arrive, seq 3 MUST remain buffered (not prematurely dispatched!)
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(dispatchedOrder.length, 0, 'seq 3 MUST be held until seq 1 and seq 2 arrive');
    assert.equal(viewer.sinceSeq, 0, 'sinceSeq must NOT advance past missing seq 1 & 2');

    // Concurrently fire _pollOnce + out-of-order SSE deliveries (seq 2, duplicate seq 1, duplicate seq 3)
    const pollPromise = viewer._pollOnce();
    mockEsInstance.onmessage({ data: JSON.stringify({ seq: 2, isBinary: true, senderRole: 'initiator' }) });
    mockEsInstance.onmessage({ data: JSON.stringify({ seq: 1, isBinary: true, senderRole: 'initiator' }) });
    mockEsInstance.onmessage({ data: JSON.stringify({ seq: 1, isBinary: true, senderRole: 'initiator' }) });
    mockEsInstance.onmessage({ data: JSON.stringify({ seq: 3, isBinary: true, senderRole: 'initiator' }) });

    await pollPromise;
    await viewer._dispatchChain;

    // Dispatched STRICTLY in order frameSeq 0, 1, 2 (relay seq 1, 2, 3) with ZERO duplicates!
    assert.deepEqual(
      dispatchedOrder,
      [
        { frameSeq: 0, isInit: true, firstByte: 0x10 },
        { frameSeq: 1, isInit: false, firstByte: 0x11 },
        { frameSeq: 2, isInit: false, firstByte: 0x12 },
      ]
    );
    assert.equal(viewer.sinceSeq, 3);
    assert.equal(viewer._lastDispatchedRelaySeq, 3);

    viewer.stop();
    broadcaster.stop();
  } finally {
    if (origES !== undefined) globalThis.EventSource = origES;
    else delete globalThis.EventSource;
    globalThis.fetch = origFetch;
  }
});

// ============================================================================
// TEST 4: Late Join at Epoch = 45 (Forward-Secret Ratchet) + #ik= Pin Rejection
// ============================================================================
test('Wave 121A Test #4: Late joiner at epoch=45 (past old 17-epoch wall) ratchets/syncs & decrypts frames with forward secrecy, while forged/mismatched #ik= broadcaster pin is REJECTED', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const roomId = `w121_ep45_${crypto.randomBytes(5).toString('hex')}`;

  try {
    const pqc = await getPqc();

    // 1. Broadcaster creates 1:N broadcast room + livestream controller
    const broadcasterRoom = new QVeilRoomClient({
      baseUrl: base,
      roomId,
      role: 'initiator',
      mode: 'broadcast',
      pqc,
    });
    await broadcasterRoom.start({ pollIntervalMs: 0 });
    const broadcasterLive = new QVeilLivestreamController({
      roomClient: broadcasterRoom,
      epochRotationMs: 0,
    });
    const broadcasterPin = broadcasterLive.getBroadcasterPin();
    assert.match(broadcasterPin, /^[0-9a-f]{16}$/);
    const fullSha256Pin = await computeBroadcasterPin(broadcasterRoom.identity.publicIdentity);
    assert.ok(fullSha256Pin.startsWith(broadcasterPin));

    // 2. Broadcaster sends init segment + epoch-0 frame (save epoch-0 ciphertext for forward-secrecy check!)
    const initSegmentBytes = new Uint8Array(Buffer.from('ftypisom-moov-init-segment-v1'));
    await broadcasterLive.sendLiveChunk(initSegmentBytes, {
      isInit: true,
      mimeType: 'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
      mode: 'camera',
    });
    const epoch0Payload = new Uint8Array(Buffer.from('secret-epoch-0-frame-before-viewer-joined'));
    const sentEpoch0 = await broadcasterLive.sendLiveChunk(epoch0Payload, { isKeyframe: true });

    // 3. Broadcaster ratchets 45 times (epoch 0 -> epoch 45, well past the old 17-epoch lockout!)
    for (let ep = 1; ep <= 45; ep++) {
      // Only publish pinned announce on final rotation to keep test snappy, exercising full 45-step forward-secret chain
      const nextEp = await broadcasterLive.ratchetNow({ publishAnnounce: ep === 45 });
      assert.equal(nextEp, ep);
    }
    assert.equal(broadcasterLive.txEpoch, 45);

    // Send keyframe & delta at epoch 45, then advance to epoch 46 (delta frame, keeping epoch 45 keyframe pinned
    // so late joiner receives announce@45 + init@45 + keyframe@45 + delta@45 + frame@46 in one sync!)
    const epoch45Keyframe = crypto.randomBytes(2048);
    const epoch45Delta = crypto.randomBytes(1024);
    await broadcasterLive.sendLiveChunk(epoch45Keyframe, { isKeyframe: true });
    await broadcasterLive.sendLiveChunk(epoch45Delta);

    await broadcasterLive.ratchetNow({ publishAnnounce: false });
    assert.equal(broadcasterLive.txEpoch, 46);
    const epoch46Frame = crypto.randomBytes(1536);
    // Send epoch 46 frame as non-keyframe (suppressing auto-keyframe flag) to verify both epoch 45 and 46 decrypt
    broadcasterLive._nextChunkIsKeyframe = false;
    await broadcasterLive.sendLiveChunk(epoch46Frame, { isKeyframe: false });

    // 4. Late Joiner #1 connects at epoch 45+ with VALID #ik= broadcaster pin
    const lateFrames = [];
    const lateSecurityErrors = [];
    let lateLive = null;
    const lateRoom = new QVeilRoomClient({
      baseUrl: base,
      roomId,
      role: 'responder',
      mode: 'broadcast',
      broadcastKeyHex: broadcasterRoom.broadcastKeyHex,
      pqc,
      async onMessage(msg) {
        if (lateLive) await lateLive.handleControlMessage(msg);
      },
      async onBinaryMessage(meta, payload) {
        if (lateLive) await lateLive.handleBinaryMessage(meta, payload);
      },
    });
    lateLive = new QVeilLivestreamController({
      roomClient: lateRoom,
      epochRotationMs: 0,
      expectedBroadcasterPin: broadcasterPin,
      onDecryptedFrame: (f) => lateFrames.push(f),
      onSecurityError: (err) => lateSecurityErrors.push(err),
    });
    // start() connects broadcast session and runs initial _pollOnce() from since=0,
    // receiving pinned announce@45 + re-pinned init@45 + epoch 45/46 frames cleanly!
    await lateRoom.start({ pollIntervalMs: 0 });

    assert.equal(lateSecurityErrors.length, 0);
    assert.equal(lateLive._broadcasterVerified, true);
    assert.equal(lateLive.rxEpoch, 46);
    // Decrypted: re-pinned init (epoch 45), epoch 45 keyframe, epoch 45 delta, epoch 46 frame
    assert.ok(lateFrames.length >= 4, `Expected >= 4 decrypted frames, got ${lateFrames.length}`);
    assert.equal(lateFrames.some((f) => f.epoch === 45 && Buffer.from(f.plainBytes).equals(Buffer.from(initSegmentBytes))), true);
    assert.equal(lateFrames.some((f) => f.epoch === 45 && Buffer.from(f.plainBytes).equals(epoch45Keyframe)), true);
    assert.equal(lateFrames.some((f) => f.epoch === 45 && Buffer.from(f.plainBytes).equals(epoch45Delta)), true);
    assert.equal(lateFrames.some((f) => f.epoch === 46 && Buffer.from(f.plainBytes).equals(epoch46Frame)), true);

    // Forward Secrecy check: late joiner at epoch 45/46 CANNOT decrypt recorded epoch-0 frame!
    await assert.rejects(
      () => lateLive.handleBinaryMessage(sentEpoch0.meta, sentEpoch0.encryptedFrame),
      /Past epoch 0 unavailable|forward secrecy/i
    );

    // 5. Late Joiner #2 with MISMATCHED #ik= broadcaster pin MUST REJECT fail-closed & fire onSecurityError!
    const wrongPin = broadcasterPin === '0000000000000000' ? 'ffffffffffffffff' : '0000000000000000';
    const mismatchSecurityErrors = [];
    const mismatchFrames = [];
    let mismatchLive = null;
    const mismatchRoom = new QVeilRoomClient({
      baseUrl: base,
      roomId,
      role: 'responder',
      mode: 'broadcast',
      broadcastKeyHex: broadcasterRoom.broadcastKeyHex,
      pqc,
      async onMessage(msg) {
        if (mismatchLive) await mismatchLive.handleControlMessage(msg);
      },
      async onBinaryMessage(meta, payload) {
        if (mismatchLive) await mismatchLive.handleBinaryMessage(meta, payload);
      },
    });
    mismatchLive = new QVeilLivestreamController({
      roomClient: mismatchRoom,
      epochRotationMs: 0,
      expectedBroadcasterPin: wrongPin,
      onDecryptedFrame: (f) => mismatchFrames.push(f),
      onSecurityError: (err) => mismatchSecurityErrors.push(err),
    });

    await assert.rejects(() => mismatchRoom.start({ pollIntervalMs: 0 }), /pin mismatch|Broadcaster rejected/i);
    assert.ok(mismatchSecurityErrors.length >= 1, 'onSecurityError MUST fire on #ik= broadcaster pin mismatch');
    assert.equal(mismatchSecurityErrors[0].code, 'BROADCASTER_PIN_MISMATCH');
    assert.equal(mismatchLive._broadcasterVerified, false);
    assert.equal(mismatchFrames.length, 0, 'ZERO frames may be decrypted when broadcaster pin fails');

    // 6. Tampered ML-DSA-87 signature on broadcast_announce MUST ALSO be rejected fail-closed!
    const validAnnounce = await broadcasterLive.publishBroadcastAnnounce();
    const tamperedAnnounce = structuredClone(validAnnounce);
    // Flip a byte inside the ML-DSA-87 signature
    const sigBuf = Buffer.from(tamperedAnnounce.broadcasterSigs.mldsa87SigB64, 'base64');
    sigBuf[10] ^= 0xff;
    tamperedAnnounce.broadcasterSigs.mldsa87SigB64 = sigBuf.toString('base64');
    const verTampered = await verifyBroadcastAnnouncement(tamperedAnnounce, {
      pqc,
      expectedBroadcasterPin: broadcasterPin,
    });
    assert.equal(verTampered.ok, false);
    assert.equal(verTampered.code, 'INVALID_MLDSA87_SIGNATURE');

    // 7. Frame arriving BEFORE any verified announcement when expectedBroadcasterPin is set -> REJECTED!
    const unverifiedSecErrors = [];
    const unverifiedCtrl = new QVeilLivestreamController({
      roomClient: lateRoom,
      expectedBroadcasterPin: broadcasterPin,
      onSecurityError: (e) => unverifiedSecErrors.push(e),
    });
    await assert.rejects(
      () => unverifiedCtrl.handleBinaryMessage(sentEpoch0.meta, sentEpoch0.encryptedFrame),
      /before broadcaster ML-DSA-87/i
    );
    assert.equal(unverifiedSecErrors.length, 1);
    assert.equal(unverifiedSecErrors[0].code, 'UNVERIFIED_BROADCASTER');

    await broadcasterLive.stop();
    await lateLive.stop();
    await mismatchLive.stop();
    broadcasterRoom.stop();
    lateRoom.stop();
    mismatchRoom.stop();
  } finally {
    deleteQveilRoom(roomId);
    await new Promise((r) => srv.close(r));
  }
});

// ============================================================================
// TEST 5: iOS Safari ManagedMediaSource, Autoplay NotAllowedError, SourceBuffer
//         Recovery, Universal MP4 Codec, RS-FEC HTTP Standby (0 429s) & FEC Prune
// ============================================================================
test('Wave 121A Test #5: iOS Safari ManagedMediaSource uses srcObject (never createObjectURL), NotAllowedError mutes & fires onAutoplayMuted, SourceBuffer recovers, universal MP4 broadcast codec, RS-FEC HTTP standby (1 frame=1 POST, zero 429s) & pruneStaleBlocks bounds memory', async () => {
  const pqRawKey = new Uint8Array(crypto.randomBytes(32));
  const origMS = globalThis.MediaSource;
  const origMMS = globalThis.ManagedMediaSource;
  const origMR = globalThis.MediaRecorder;
  const origCreateObjUrl = globalThis.URL && globalThis.URL.createObjectURL;

  try {
    // --- Part A: iOS Safari ManagedMediaSource (NO MediaSource) + Autoplay NotAllowedError ---
    delete globalThis.MediaSource;
    let sbListeners = {};
    const appendedChunks = [];
    const removedRanges = [];
    let mockMsInstances = [];

    globalThis.ManagedMediaSource = class MockSafariManagedMediaSource {
      static isTypeSupported(m) {
        return m.startsWith('video/mp4') && /avc1|mp4/.test(m);
      }
      constructor() {
        this.readyState = 'open';
        this._listeners = {};
        mockMsInstances.push(this);
      }
      addEventListener(ev, fn) { this._listeners[ev] = fn; }
      addSourceBuffer() {
        sbListeners = {};
        return {
          mode: 'segments',
          updating: false,
          buffered: { length: 1, start: () => 0, end: () => 40 },
          addEventListener(ev, fn) { sbListeners[ev] = fn; },
          appendBuffer(buf) { appendedChunks.push(new Uint8Array(buf)); },
          remove(s, e) { removedRanges.push([s, e]); },
        };
      }
      endOfStream() { this.readyState = 'ended'; }
    };

    let createObjectUrlCalls = 0;
    if (globalThis.URL) {
      globalThis.URL.createObjectURL = () => {
        createObjectUrlCalls += 1;
        throw new Error('Safari rejects URL.createObjectURL(ManagedMediaSource)!');
      };
    }

    let playCalls = 0;
    const autoplayMutedEvents = [];
    const fakeSafariVideo = {
      disableRemotePlayback: false,
      srcObject: null,
      src: '',
      muted: false,
      playsInline: false,
      paused: true,
      currentTime: 30,
      buffered: { length: 1, start: () => 0, end: () => 40 },
      play() {
        playCalls += 1;
        if (playCalls === 1) {
          const err = new Error('The request is not allowed by the user agent');
          err.name = 'NotAllowedError';
          return Promise.reject(err);
        }
        this.paused = false;
        return Promise.resolve();
      },
      pause() { this.paused = true; },
      removeAttribute(attr) { if (attr === 'src') this.src = ''; },
      setAttribute() {},
      load() {},
      addEventListener() {},
      removeEventListener() {},
    };

    const safariCtrl = new QVeilLivestreamController({
      roomClient: { state: 'connected', mediaSessionKey: pqRawKey },
      remoteVideoEl: fakeSafariVideo,
      epochRotationMs: 0,
      onAutoplayMuted: (info) => autoplayMutedEvents.push(info),
    });

    safariCtrl._watching = true;
    safariCtrl.rxMimeType = 'video/mp4; codecs="avc1.640028,mp4a.40.2"';
    safariCtrl._initRemoteMediaSource(safariCtrl.rxMimeType);

    // Wait microtasks for NotAllowedError catch -> mute + retry play()
    await new Promise((r) => setTimeout(r, 15));

    assert.equal(createObjectUrlCalls, 0, 'ManagedMediaSource MUST NEVER call URL.createObjectURL');
    assert.equal(fakeSafariVideo.disableRemotePlayback, true);
    assert.equal(fakeSafariVideo.srcObject, safariCtrl._mediaSource);
    assert.equal(fakeSafariVideo.src, '');
    assert.equal(fakeSafariVideo.muted, true, 'NotAllowedError MUST mute video');
    assert.equal(fakeSafariVideo.playsInline, true, 'NotAllowedError MUST set playsInline=true');
    assert.equal(autoplayMutedEvents.length, 1, 'onAutoplayMuted MUST fire on NotAllowedError');
    assert.equal(playCalls, 2, 'video.play() MUST be retried after muting');

    // Trigger sourceopen -> verify error listener attached & QuotaExceededError prunes [0, currentTime - 5] = [0, 7]
    assert.equal(typeof mockMsInstances[0]._listeners.sourceopen, 'function');
    mockMsInstances[0]._listeners.sourceopen();
    assert.equal(typeof sbListeners.error, 'function', 'SourceBuffer error listener MUST be attached');

    fakeSafariVideo.currentTime = 12;
    const quotaSbRemoved = [];
    const quotaErr = Object.assign(new Error('quota exceeded'), { name: 'QuotaExceededError' });
    safariCtrl._sourceBuffer = {
      updating: false,
      buffered: { length: 1, start: () => 0, end: () => 15 },
      remove(s, e) { quotaSbRemoved.push([s, e]); },
      appendBuffer() { throw quotaErr; },
    };
    safariCtrl._appendQueue = [new Uint8Array([1, 2, 3])];
    safariCtrl._pumpSourceBuffer();
    assert.equal(safariCtrl._quotaRetries, 1, 'QuotaExceededError path must execute and schedule retry');
    assert.deepEqual(quotaSbRemoved, [[0, 7]], 'QuotaExceededError MUST prune [0, currentTime - 5]');

    // Fire SourceBuffer 'error' event -> re-initializes MSE & recovers cleanly on next keyframe + init segment
    safariCtrl._initSegment = new Uint8Array([0xaa, 0xbb]);
    const prevMsCount = mockMsInstances.length;
    safariCtrl._handleSourceBufferError(new Error('decode error'));
    assert.equal(safariCtrl.sourceBufferRecoveries, 1);
    assert.equal(safariCtrl._awaitingRecoveryKeyframe, true);
    assert.equal(mockMsInstances.length, prevMsCount + 1, 'MSE should re-initialize cleanly on SourceBuffer error');
    await safariCtrl.stop();

    // --- Part B: Universal 1:N Broadcast Codec Selection (Chrome picks Safari+Chrome MP4, not WebM) ---
    const chromeAllMimes = [
      'video/webm;codecs="av01.0.04M.08,opus"',
      'video/webm;codecs=vp9,opus',
      'video/mp4; codecs="avc1.640028,mp4a.40.2"',
      'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
      'video/webm;codecs=vp8,opus',
    ];
    globalThis.MediaRecorder = { isTypeSupported: (m) => chromeAllMimes.includes(m) };
    globalThis.MediaSource = { isTypeSupported: (m) => chromeAllMimes.includes(m) };
    delete globalThis.ManagedMediaSource;

    const bcastMime = pickRecorderMimeType('camera', true, null, 'auto', { roomMode: 'broadcast' });
    assert.match(bcastMime, /^video\/mp4;.*avc1/i, `1:N broadcast must pick universal fMP4, got: ${bcastMime}`);

    // Explicit user override still works
    const explicitVp9 = pickRecorderMimeType('camera', true, null, 'vp9', { roomMode: 'broadcast' });
    assert.match(explicitVp9, /vp9/i);

    // Fallback to WebM ONLY if MP4 MediaRecorder is unavailable
    const webmOnlyMimes = ['video/webm;codecs=vp9,opus', 'video/webm;codecs=vp8,opus'];
    globalThis.MediaRecorder = { isTypeSupported: (m) => webmOnlyMimes.includes(m) };
    globalThis.MediaSource = { isTypeSupported: (m) => webmOnlyMimes.includes(m) };
    const fallbackWebm = pickRecorderMimeType('camera', true, null, 'auto', { roomMode: 'broadcast' });
    assert.match(fallbackWebm, /^video\/webm;.*vp9/i);

    // --- Part C: B-3 RS-FEC Standby Over HTTP/TCP Relay (1 frame = 1 POST, zero 429s) ---
    const srv = createWorkbenchServer();
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    const roomId = `w121_fec_${crypto.randomBytes(5).toString('hex')}`;

    try {
      const pqc = await getPqc();
      const bcastClient = new QVeilRoomClient({
        baseUrl: base,
        roomId,
        role: 'initiator',
        mode: 'broadcast',
        pqc,
      });
      await bcastClient.start({ pollIntervalMs: 0 });
      assert.equal(bcastClient.transport, 'relay');

      // Wrap _postBinary to count exact HTTP POSTs and confirm ZERO 429s
      let binPostCount = 0;
      const origPostBin = bcastClient._postBinary.bind(bcastClient);
      bcastClient._postBinary = async (frameBytes, opts) => {
        binPostCount += 1;
        return origPostBin(frameBytes, opts);
      };

      const standbyEvents = [];
      const bcastLive = new QVeilLivestreamController({
        roomClient: bcastClient,
        epochRotationMs: 0,
        enableFec: true, // User checked FEC toggle over HTTP relay!
        fecModule: QVeilFec,
        onEvent: (ev) => standbyEvents.push(ev),
      });

      // Send 15 large 24 KiB frames (> 4 KiB FEC threshold!) over reliable HTTP/TCP relay
      const FRAME_COUNT = 15;
      for (let i = 0; i < FRAME_COUNT; i++) {
        const bigFrame = new Uint8Array(crypto.randomBytes(24 * 1024));
        const res = await bcastLive.sendLiveChunk(bigFrame, {
          isInit: i === 0,
          isKeyframe: i % 5 === 0,
          privacyTier: 'standard',
        });
        assert.equal(res.fecShards, undefined, 'HTTP/TCP relay MUST NOT split frames into RS-FEC POST shards');
        assert.equal(res.meta.fec, undefined);
      }

      // Strictly 1 frame = 1 HTTP POST (NOT 15 * 8 = 120 POSTs -> zero 429 self-DDoS!)
      assert.equal(binPostCount, FRAME_COUNT, `Expected exactly ${FRAME_COUNT} binary POSTs, got ${binPostCount}`);
      assert.ok(
        standbyEvents.some((e) => e.type === 'fec_standby' && /FEC standby.*WebTransport\/UDP/i.test(e.message)),
        'Must emit clear FEC standby event when enableFec=true over reliable TCP relay'
      );

      // Conversely, when transport === 'webtransport-datagram', RS-FEC engages automatically!
      const dgSent = [];
      const dgCtrl = new QVeilLivestreamController({
        roomClient: {
          state: 'connected',
          role: 'initiator',
          transport: 'webtransport-datagram',
          mediaSessionKey: pqRawKey,
          sendBinaryEncrypted: async (meta, frame) => dgSent.push({ meta, frame }),
        },
        epochRotationMs: 0,
        enableFec: true,
        fecModule: QVeilFec,
      });
      const dgRes = await dgCtrl.sendLiveChunk(new Uint8Array(crypto.randomBytes(16 * 1024)), {
        privacyTier: 'standard',
      });
      assert.ok(Array.isArray(dgRes.fecShards) && dgRes.fecShards.length === 6, 'RS-FEC MUST engage on webtransport-datagram');
      assert.equal(dgSent.length, 6);

      await bcastLive.stop();
      await dgCtrl.stop();
      bcastClient.stop();
    } finally {
      deleteQveilRoom(roomId);
      await new Promise((r) => srv.close(r));
    }

    // --- Part D: FecFramePacketizer.pruneStaleBlocks Bounds Memory Automatically ---
    let fakeNow = 10_000;
    const txFec = new QVeilFec.FecFramePacketizer({ dataCount: 4, parityCount: 2 });
    const rxFec = new QVeilFec.FecFramePacketizer({
      maxPendingBlocks: 64,
      maxBlockAgeMs: 5000,
      pruneIntervalMs: 2000,
      clock: () => fakeNow,
    });

    // Feed 1 shard (incomplete!) for 50 distinct blocks at t = 10_000
    for (let blockId = 1; blockId <= 50; blockId++) {
      const shards = txFec.packetize(crypto.randomBytes(4096), { blockId, dataCount: 4, parityCount: 2 });
      const res = rxFec.receivePacket(shards[0]);
      assert.equal(res, null);
    }
    assert.equal(rxFec.pendingBlockCount, 50);

    // Advance clock by 6000ms (> 5000ms maxBlockAgeMs) and receive 1 packet for block 51 -> all 50 stale blocks pruned!
    fakeNow += 6000;
    const freshShards = txFec.packetize(crypto.randomBytes(4096), { blockId: 51, dataCount: 4, parityCount: 2 });
    rxFec.receivePacket(freshShards[0]);
    assert.equal(rxFec.pendingBlockCount, 1, 'Stale incomplete FEC blocks must be pruned on packet arrival');
    assert.equal(rxFec.prunedBlocksCount, 50);

    // Periodic auto-prune timer also bounds memory during idle periods
    rxFec.startAutoPrune(15, 5000);
    fakeNow += 6000;
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(rxFec.pendingBlockCount, 0, 'Periodic auto-prune timer must evict stale blocks during idle');
    rxFec.destroy();
  } finally {
    if (origMS !== undefined) globalThis.MediaSource = origMS;
    else delete globalThis.MediaSource;
    if (origMMS !== undefined) globalThis.ManagedMediaSource = origMMS;
    else delete globalThis.ManagedMediaSource;
    if (origMR !== undefined) globalThis.MediaRecorder = origMR;
    else delete globalThis.MediaRecorder;
    if (globalThis.URL && origCreateObjUrl) globalThis.URL.createObjectURL = origCreateObjUrl;
  }
});
