'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');

const {
  createWorkbenchServer,
  QVEIL_ROOMS,
  QVEIL_MAX_BYTES_PER_ROOM,
  deleteQveilRoom,
} = require('../server');
const { loadMoonlabPqcWasm } = require('../public/moonlab_pqc_wasm');
const { QVeilRoomClient } = require('../public/qveil_room');
const dropMod = require('../public/drop');

let cachedPqc = null;
async function getPqc() {
  if (!cachedPqc) {
    const wasmBytes = new Uint8Array(fs.readFileSync(path.join(__dirname, '..', 'public', 'wasm', 'moonlab_pqc.wasm')));
    cachedPqc = await loadMoonlabPqcWasm(wasmBytes);
  }
  return cachedPqc;
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

test('Wave 131 #1: enforceQveilRoomCap evicts binary chunks FIRST and preserves tiny JSON control frames (file_start, file_ack, chat) + 32 MiB room cap', async () => {
  assert.equal(QVEIL_MAX_BYTES_PER_ROOM, 32 * 1024 * 1024, 'Default per-room cap must be 32 MiB (>2.6x 24-chunk window)');

  const capBytes = 8 * 1024 * 1024;
  const srv = createWorkbenchServer({ maxQveilBytesPerRoom: capBytes });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const roomId = `w131_evict_${crypto.randomBytes(4).toString('hex')}`;

  try {
    // Handshake seq 1 & 2
    await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'alice', opaqueEnvelope: { kind: 'qveil_hs1' } }),
    });
    await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'bob', opaqueEnvelope: { kind: 'qveil_hs2' } }),
    });

    // Tiny JSON control frames: seq 3 (file_start), seq 4 (file_ack), seq 5 (chat)
    const ctrlSeqs = [];
    for (const [sid, tag] of [['alice', 'file_start'], ['bob', 'file_ack'], ['alice', 'chat']]) {
      const r = await fetch(`${base}/api/qveil/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ roomId, senderId: sid, opaqueEnvelope: { kind: 'qveil_data', tag } }),
      }).then((res) => res.json());
      ctrlSeqs.push(r.seq);
    }
    assert.deepEqual(ctrlSeqs, [3, 4, 5]);

    // Blast 20 x 512 KiB = 10 MiB (> 8 MiB room cap) of binary chunks
    const chunk = Buffer.alloc(512 * 1024, 0x5a);
    for (let i = 0; i < 20; i++) {
      const r = await fetch(`${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=alice&senderRole=initiator`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: chunk,
      });
      assert.equal(r.status, 200);
    }

    const room = QVEIL_ROOMS.get(roomId);
    assert.ok(room.bytes <= capBytes, `room.bytes (${room.bytes}) must stay <= cap (${capBytes})`);

    const poll = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&since=0`).then((r) => r.json());
    const seqs = poll.messages.map((m) => m.seq);

    // Handshake (1, 2) AND all 3 JSON control frames (3, 4, 5) MUST survive eviction!
    for (const mustKeep of [1, 2, 3, 4, 5]) {
      assert.ok(seqs.includes(mustKeep), `Control frame seq=${mustKeep} was wrongly evicted under binary load!`);
    }
    // Oldest binary chunk (seq 6) WAS evicted to respect cap, while newest (seq 25) survived
    assert.equal(seqs.includes(6), false, 'Oldest binary chunk seq 6 should have been evicted first');
    assert.equal(seqs.includes(25), true, 'Newest binary chunk seq 25 must be retained');
  } finally {
    deleteQveilRoom(roomId);
    await new Promise((r) => srv.close(r));
  }
});

test('Wave 131 #2: Opportunistic ackSeq pruning on POST /api/qveil/relay & POST /api/qveil/relay-bin frees received peer binary chunks immediately', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const roomId = `w131_postack_${crypto.randomBytes(4).toString('hex')}`;

  try {
    const hs1 = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'alice-p', opaqueEnvelope: { kind: 'qveil_hs1' } }),
    }).then((r) => r.json());
    await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'bob-p', opaqueEnvelope: { kind: 'qveil_hs2' } }),
    });

    // Alice uploads 6 x 256 KiB binary chunks (seq 3..8 = 1.5 MiB)
    const buf = Buffer.alloc(256 * 1024, 0x33);
    let lastBinSeq = 0;
    for (let i = 0; i < 6; i++) {
      const r = await fetch(`${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=alice-p&senderRole=initiator`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: buf,
      }).then((res) => res.json());
      lastBinSeq = r.seq;
    }
    assert.equal(lastBinSeq, 8);
    assert.ok(QVEIL_ROOMS.get(roomId).bytes >= 6 * 256 * 1024);

    // Wrong instanceId MUST NOT prune
    await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomId,
        senderId: 'bob-p',
        ackSeq: 8,
        instanceId: '00000000deadbeef',
        opaqueEnvelope: { kind: 'qveil_data', tag: 'wrong_inst' },
      }),
    });
    assert.ok(QVEIL_ROOMS.get(roomId).bytes >= 6 * 256 * 1024, 'Mismatched instanceId must not prune');

    // Bob posts file_ack with matching instanceId & ackSeq=8 -> IMMEDIATELY prunes all 6 of Alice's binary chunks!
    const ackRes = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomId,
        senderId: 'bob-p',
        ackSeq: 8,
        instanceId: hs1.serverInstanceId,
        opaqueEnvelope: { kind: 'qveil_data', tag: 'file_ack' },
      }),
    });
    assert.equal(ackRes.status, 200);
    assert.ok(QVEIL_ROOMS.get(roomId).bytes < 4096, `Expected binary chunks pruned immediately, got ${QVEIL_ROOMS.get(roomId).bytes} B`);

    // Bob sends 2 binary chunks (seq 11, 12); Alice sends 1 binary chunk with ackSeq=12 -> prunes Bob's chunks!
    for (let i = 0; i < 2; i++) {
      await fetch(`${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=bob-p&senderRole=responder`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: buf,
      });
    }
    const aliceBin = await fetch(
      `${base}/api/qveil/relay-bin?roomId=${roomId}&senderId=alice-p&senderRole=initiator&ackSeq=12&instanceId=${encodeURIComponent(hs1.serverInstanceId)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: Buffer.alloc(1024, 0x77),
      }
    );
    assert.equal(aliceBin.status, 200);
    assert.ok(QVEIL_ROOMS.get(roomId).bytes < 8192, `Expected Bob binary chunks pruned via /relay-bin ackSeq, got ${QVEIL_ROOMS.get(roomId).bytes} B`);
  } finally {
    deleteQveilRoom(roomId);
    await new Promise((r) => srv.close(r));
  }
});

test('Wave 131 #3: Late out-of-order seq arriving AFTER reorderHoldMs gap flush is delivered (not dropped) and duplicate replay is still blocked', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const roomId = `w131_gap_${crypto.randomBytes(4).toString('hex')}`;
  const pqc = await getPqc();

  const alice = new QVeilRoomClient({ baseUrl: base, roomId, role: 'initiator', pqc, reorderHoldMs: 15 });
  const received = [];
  const bob = new QVeilRoomClient({
    baseUrl: base,
    roomId,
    role: 'responder',
    pqc,
    reorderHoldMs: 15,
    onMessage: (m) => received.push(m),
  });

  try {
    await alice.start({ pollIntervalMs: 0 });
    await bob.start({ pollIntervalMs: 0 });
    await alice._pollOnce();
    await bob._pollOnce();
    assert.equal(alice.state, 'connected');
    assert.equal(bob.state, 'connected');

    await alice.sendEncrypted({ type: 'file_start', transferId: 'tx-gap-1' }); // seq 4
    await alice.sendEncrypted({ type: 'chat', text: 'after-start' }); // seq 5

    const msgs = (await fetch(`${base}/api/qveil/poll?roomId=${roomId}&since=3`).then((r) => r.json())).messages;
    assert.equal(msgs.length, 2);

    // Deliver seq 5 FIRST and wait past reorderHoldMs (15ms) so seq 5 flushes and _lastDispatchedRelaySeq becomes 5
    await bob._ingestRelayItems([msgs[1]]);
    await new Promise((r) => setTimeout(r, 40));
    assert.deepEqual(received.map((m) => m.type), ['chat']);

    // Now deliver late seq 4 (file_start) -> MUST STILL BE DELIVERED!
    await bob._ingestRelayItems([msgs[0]]);
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(received.map((m) => m.type), ['chat', 'file_start']);

    // Re-ingesting seq 4 a second time MUST still be deduplicated/blocked!
    await bob._ingestRelayItems([msgs[0]]);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(received.length, 2);
  } finally {
    alice.stop();
    bob.stop();
    deleteQveilRoom(roomId);
    await new Promise((r) => srv.close(r));
  }
});

test('Wave 131 #4: Silent/half-open EventSource (onopen fired, zero future events, zero onerror) is healed by background watchdog poll & stale SSE recycle', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const roomId = `w131_dead_sse_${crypto.randomBytes(4).toString('hex')}`;
  const pqc = await getPqc();

  const prevEventSource = globalThis.EventSource;
  const createdStreams = [];
  class SilentHalfOpenEventSource {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      this.closed = false;
      this.listeners = new Map();
      createdStreams.push(this);
      setTimeout(() => {
        if (!this.closed && typeof this.onopen === 'function') this.onopen();
      }, 5);
    }
    addEventListener(type, fn) {
      this.listeners.set(type, fn);
    }
    close() {
      this.closed = true;
      this.readyState = 2;
    }
  }
  SilentHalfOpenEventSource.CLOSED = 2;
  globalThis.EventSource = SilentHalfOpenEventSource;

  const aliceMsgs = [];
  const bobMsgs = [];
  const alice = new QVeilRoomClient({
    baseUrl: base,
    roomId,
    role: 'initiator',
    pqc,
    watchdogIntervalMs: 80,
    sseStaleMs: 180,
    onMessage: (m) => aliceMsgs.push(m),
  });
  const bob = new QVeilRoomClient({
    baseUrl: base,
    roomId,
    role: 'responder',
    pqc,
    watchdogIntervalMs: 80,
    sseStaleMs: 180,
    onMessage: (m) => bobMsgs.push(m),
  });

  try {
    await alice.start({ pollIntervalMs: 200 });
    await bob.start({ pollIntervalMs: 200 });

    // Wait for handshake to complete PURELY through background watchdog poll despite dead EventSource!
    const deadline = Date.now() + 5000;
    while ((alice.state !== 'connected' || bob.state !== 'connected') && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 40));
    }
    assert.equal(alice.state, 'connected');
    assert.equal(bob.state, 'connected');

    // Exchange bidirectional encrypted messages (simulating file_start + file_ack) while SSE stays 100% silent
    await alice.sendEncrypted({ type: 'file_start', transferId: 'silent-sse-tx' });
    await bob.sendEncrypted({ type: 'file_ack', transferId: 'silent-sse-tx', index: 7 });

    const msgDeadline = Date.now() + 3000;
    while ((bobMsgs.length === 0 || aliceMsgs.length === 0) && Date.now() < msgDeadline) {
      await new Promise((r) => setTimeout(r, 40));
    }
    assert.equal(bobMsgs[0].type, 'file_start');
    assert.equal(aliceMsgs[0].type, 'file_ack');
    assert.equal(aliceMsgs[0].index, 7);

    // Wait past sseStaleMs (180ms) and verify stale half-open EventSource was closed and recycled!
    await new Promise((r) => setTimeout(r, 320));
    assert.ok(createdStreams.some((es) => es.closed), 'Stale half-open EventSource must be closed and recycled');
    assert.ok(createdStreams.length > 2, 'Watchdog must reopen fresh EventSource after stale detection');
  } finally {
    alice.stop();
    bob.stop();
    if (prevEventSource === undefined) delete globalThis.EventSource;
    else globalThis.EventSource = prevEventSource;
    deleteQveilRoom(roomId);
    await new Promise((r) => srv.close(r));
  }
});

test('Wave 131 #5: 4-way parallel binary prefetch delivers frames in strict seq order WITHOUT head-of-line blocking JSON control frames', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const roomId = `w131_parallel_${crypto.randomBytes(4).toString('hex')}`;
  const pqc = await getPqc();

  const alice = new QVeilRoomClient({ baseUrl: base, roomId, role: 'initiator', pqc });
  const deliveryOrder = [];
  const receivedBin = [];
  const bob = new QVeilRoomClient({
    baseUrl: base,
    roomId,
    role: 'responder',
    pqc,
    binaryFetchConcurrency: 4,
    onMessage: (m) => deliveryOrder.push(`ctrl:${m.type}`),
    onBinaryMessage: (meta, payload) => {
      deliveryOrder.push(`bin:${meta.index}`);
      receivedBin.push({ index: meta.index, len: payload.length });
    },
  });

  const realFetch = globalThis.fetch;
  try {
    await alice.start({ pollIntervalMs: 0 });
    await bob.start({ pollIntervalMs: 0 });
    await alice._pollOnce();
    await bob._pollOnce();

    // Alice sends 4 binary chunks (seq 4, 5, 6, 7) followed by a JSON control frame (seq 8: file_ack)
    for (let i = 0; i < 4; i++) {
      await alice.sendBinaryEncrypted({ type: 'file_chunk', index: i }, crypto.randomBytes(16 * 1024));
    }
    await alice.sendEncrypted({ type: 'file_ack', transferId: 'other-tx', index: 3 });

    // Delay ONLY the first binary chunk (seq=4) by 220ms; seq 5, 6, 7 return immediately
    let chunk4StartedAt = 0;
    let ctrlDeliveredAt = 0;
    const origOnMsg = bob.onMessage;
    bob.onMessage = (m) => {
      ctrlDeliveredAt = Date.now();
      return origOnMsg(m);
    };

    globalThis.fetch = async (url, opts) => {
      if (typeof url === 'string' && url.includes('/api/qveil/chunk') && url.includes('seq=4')) {
        chunk4StartedAt = Date.now();
        await new Promise((r) => setTimeout(r, 220));
      }
      return realFetch(url, opts);
    };

    const t0 = Date.now();
    await bob._pollOnce();
    const totalMs = Date.now() - t0;

    // 1. JSON control frame MUST arrive BEFORE the delayed binary chunk (zero head-of-line blocking!)
    assert.ok(ctrlDeliveredAt > 0, 'Control frame must be delivered');
    assert.equal(deliveryOrder[0], 'ctrl:file_ack', `Control frame must bypass slow binary fetch, got order: ${deliveryOrder.join(',')}`);
    assert.ok(ctrlDeliveredAt - t0 < 150, `Control frame blocked behind binary fetch (${ctrlDeliveredAt - t0}ms)`);

    // 2. Binary frames MUST still be delivered in strict seq order [0, 1, 2, 3]!
    assert.deepEqual(receivedBin.map((x) => x.index), [0, 1, 2, 3]);
    assert.ok(chunk4StartedAt > 0);
    assert.ok(totalMs < 1000, `Parallel 4-way fetch took too long: ${totalMs}ms`);
  } finally {
    globalThis.fetch = realFetch;
    alice.stop();
    bob.stop();
    deleteQveilRoom(roomId);
    await new Promise((r) => srv.close(r));
  }
});

test('Wave 131 #6: Hung binary chunk GET aborts via AbortController timeout, fires onBinaryChunkMissing, and does NOT deadlock subsequent chunks', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const roomId = `w131_timeout_${crypto.randomBytes(4).toString('hex')}`;
  const pqc = await getPqc();

  const missingEvents = [];
  const receivedBin = [];
  const alice = new QVeilRoomClient({ baseUrl: base, roomId, role: 'initiator', pqc });
  const bob = new QVeilRoomClient({
    baseUrl: base,
    roomId,
    role: 'responder',
    pqc,
    fetchTimeoutMs: 500,
    onBinaryChunkMissing: (ev) => missingEvents.push(ev),
    onBinaryMessage: (meta) => receivedBin.push(meta.index),
  });

  const realFetch = globalThis.fetch;
  try {
    await alice.start({ pollIntervalMs: 0 });
    await bob.start({ pollIntervalMs: 0 });
    await alice._pollOnce();
    await bob._pollOnce();

    await alice.sendBinaryEncrypted({ type: 'file_chunk', index: 0 }, crypto.randomBytes(4096)); // seq 4 (will return 404)
    await alice.sendBinaryEncrypted({ type: 'file_chunk', index: 1 }, crypto.randomBytes(4096)); // seq 5 (will hang & abort on attempt 1, then succeed!)
    await alice.sendBinaryEncrypted({ type: 'file_chunk', index: 2 }, crypto.randomBytes(4096)); // seq 6 (succeeds)

    let seq5Calls = 0;
    globalThis.fetch = async (url, opts) => {
      if (typeof url === 'string' && url.includes('/api/qveil/chunk') && url.includes('seq=4')) {
        return new Response(JSON.stringify({ error: 'evicted' }), { status: 404, headers: { 'Content-Type': 'application/json' } });
      }
      if (typeof url === 'string' && url.includes('/api/qveil/chunk') && url.includes('seq=5')) {
        seq5Calls += 1;
        if (seq5Calls === 1) {
          // Hang until AbortController fires!
          return new Promise((_resolve, reject) => {
            if (opts && opts.signal) {
              opts.signal.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
            }
          });
        }
      }
      return realFetch(url, opts);
    };

    await bob._pollOnce();

    // seq 4 (404) fired onBinaryChunkMissing, while seq 5 (aborted hung attempt 1 -> retried attempt 2!) and seq 6 BOTH succeeded!
    assert.equal(missingEvents.length, 1);
    assert.equal(missingEvents[0].seq, 4);
    assert.equal(missingEvents[0].status, 404);
    assert.equal(seq5Calls, 2, 'Hung first fetch attempt must abort via timeout and retry cleanly');
    assert.deepEqual(receivedBin, [1, 2]);
  } finally {
    globalThis.fetch = realFetch;
    alice.stop();
    bob.stop();
    deleteQveilRoom(roomId);
    await new Promise((r) => srv.close(r));
  }
});

test('Wave 131 #7: drop.js ACK_CADENCE_CHUNKS === 4 and computeReceiverNackMissing unblocks full-buffer head-of-line gap', () => {
  assert.equal(dropMod.ACK_CADENCE_CHUNKS, 4);

  // Simulate OPFS mode where chunk #0 was dropped and chunks 1..24 filled st.buffered (size === 24)
  const receivedSet = new Set();
  const buffered = new Map();
  for (let i = 1; i <= 24; i++) {
    receivedSet.add(i);
    buffered.set(i, new Uint8Array(4));
  }
  const st = {
    mode: 'opfs',
    totalChunks: 70,
    nextWriteIndex: 0,
    contiguousAck: -1,
    receivedSet,
    buffered,
    aborted: false,
    closed: false,
    opfsPending: false,
  };

  const missing = dropMod.computeReceiverNackMissing(st, 24, 32);
  assert.deepEqual(missing, [0], 'Full buffered window with missing head-of-line chunk #0 MUST still NACK [0] instead of deadlocking!');
});

test('Wave 131 #8: SSE emits named event: ping keepalive that does not trigger unnamed onmessage', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const roomId = `w131_sse_${crypto.randomBytes(4).toString('hex')}`;

  try {
    await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'alice-s', opaqueEnvelope: { kind: 'qveil_hs1' } }),
    });

    const firstChunk = await new Promise((resolve, reject) => {
      const req = http.get(`${base}/api/qveil/stream?roomId=${roomId}&since=0`, (res) => {
        assert.equal(res.statusCode, 200);
        let buf = '';
        res.setEncoding('utf8');
        res.on('data', (c) => {
          buf += c;
          if (buf.includes('"seq":1')) {
            req.destroy();
            resolve(buf);
          }
        });
      });
      req.on('error', (err) => {
        if (err && err.code !== 'ECONNRESET') reject(err);
      });
    });

    assert.ok(firstChunk.includes('event: connected'));
    assert.ok(firstChunk.includes('id: 1\ndata: '));
    // Verify server.js source uses named event: ping with no space after data:
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
    assert.ok(serverSrc.includes('event: ping\\ndata:{"ts":'));
  } finally {
    deleteQveilRoom(roomId);
    await new Promise((r) => srv.close(r));
  }
});
