'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const { createWorkbenchServer } = require('../server');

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

    // Fetch seq 3 with ackSeq=3: returns raw bytes AND prunes seq 3 from RAM immediately
    const c3 = await fetch(`${base}/api/qveil/chunk?roomId=${roomId}&seq=3&ackSeq=3`);
    assert.equal(c3.status, 200);
    assert.deepEqual(Buffer.from(await c3.arrayBuffer()), sampleC);

    // Re-fetching seq 3 now returns 404 because ackSeq=3 pruned it
    const c3Again = await fetch(`${base}/api/qveil/chunk?roomId=${roomId}&seq=3`);
    assert.equal(c3Again.status, 404);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});
