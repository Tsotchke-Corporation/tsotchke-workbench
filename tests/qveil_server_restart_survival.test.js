'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');

const ROOT_DIR = path.resolve(__dirname, '..');
const {
  createWorkbenchServer,
  QVEIL_ROOMS,
  deleteQveilRoom,
} = require(path.join(ROOT_DIR, 'server.js'));
const { loadMoonlabPqcWasm } = require(path.join(ROOT_DIR, 'public', 'moonlab_pqc_wasm.js'));
const { QVeilRoomClient } = require(path.join(ROOT_DIR, 'public', 'qveil_room.js'));
const {
  deriveMediaEpochKey,
  encryptMediaFrame,
  decryptMediaFrame,
} = require(path.join(ROOT_DIR, 'public', 'qveil_livestream.js'));

let cachedPqc = null;
async function getPqc() {
  if (!cachedPqc) {
    const wasmBytes = fs.readFileSync(path.join(ROOT_DIR, 'public', 'wasm', 'moonlab_pqc.wasm'));
    cachedPqc = await loadMoonlabPqcWasm(wasmBytes);
  }
  return cachedPqc;
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function pickFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function clearAllQveilRooms() {
  for (const roomId of Array.from(QVEIL_ROOMS.keys())) {
    deleteQveilRoom(roomId);
  }
}

async function startServerOnPort(port, opts = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qveil-restart-test-'));
  const server = createWorkbenchServer({
    asyncDropDir: path.join(tmpDir, 'async'),
    pucNonceWalPath: path.join(tmpDir, 'puc.wal.jsonl'),
    ...opts,
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  return {
    server,
    port,
    baseUrl: `http://127.0.0.1:${port}`,
    serverInstanceId: server.serverInstanceId,
    async close() {
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
      await new Promise((resolve) => server.close(() => resolve()));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

function readSseNamedEvents(url, stopWhen) {
  return new Promise((resolve, reject) => {
    const events = [];
    const req = http.get(url, (res) => {
      if (res.statusCode !== 200) {
        res.resume();
        reject(new Error(`SSE HTTP ${res.statusCode}`));
        return;
      }
      const headers = res.headers;
      let buf = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => {
        buf += chunk;
        let idx;
        while ((idx = buf.indexOf('\n\n')) !== -1) {
          const block = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          let eventType = 'message';
          let eventId = null;
          const dataLines = [];
          for (const line of block.split('\n')) {
            if (!line || line.startsWith(':')) continue;
            const colon = line.indexOf(':');
            if (colon === -1) continue;
            const field = line.slice(0, colon);
            let value = line.slice(colon + 1);
            if (value.startsWith(' ')) value = value.slice(1);
            if (field === 'event') eventType = value;
            else if (field === 'id') eventId = value;
            else if (field === 'data') dataLines.push(value);
          }
          if (dataLines.length > 0) {
            const rawData = dataLines.join('\n');
            events.push({ event: eventType, id: eventId, data: JSON.parse(rawData) });
            if (stopWhen(events)) {
              req.destroy();
              res.destroy();
              resolve({ headers, events });
              return;
            }
          }
        }
      });
    });
    req.on('error', (err) => {
      if (err && err.code === 'ECONNRESET') return;
      reject(err);
    });
  });
}

// ============================================================================
// TEST 1: Full 2-Party Server Restart Survival (2 MiB Multi-Chunk File + Chat)
// ============================================================================
test('Restart Survival #1: Active 2-party PQ room survives server container restart and transfers 2 MiB binary file + chat without re-handshaking', async () => {
  const pqc = await getPqc();
  const port = await pickFreePort();
  const roomId = `qv_restart_file_${crypto.randomBytes(5).toString('hex')}`;
  const pin = '482913';

  let srv1 = await startServerOnPort(port);
  let srv2 = null;
  let alice = null;
  let bob = null;

  try {
    assert.match(srv1.serverInstanceId, /^[0-9a-f]{16}$/);

    const aliceChats = [];
    const aliceCompleted = [];
    const aliceRestarts = [];
    const bobChats = [];
    const bobRestarts = [];
    const bobFileState = {
      start: null,
      chunks: new Map(),
      endReceived: false,
    };

    alice = new QVeilRoomClient({
      baseUrl: srv1.baseUrl,
      roomId,
      role: 'initiator',
      pqc,
      pairingPin: pin,
      onServerRestart: (ev) => aliceRestarts.push(ev),
      onMessage(msg) {
        if (msg.type === 'chat') aliceChats.push(msg.text);
        if (msg.type === 'file_complete') aliceCompleted.push(msg.transferId);
      },
    });
    await alice.start({ pollIntervalMs: 0 });
    const aliceIk = alice.getInitiatorKeyHash();

    bob = new QVeilRoomClient({
      baseUrl: srv1.baseUrl,
      roomId,
      role: 'responder',
      pqc,
      pairingPin: pin,
      expectedInitiatorKeyHash: aliceIk,
      onServerRestart: (ev) => bobRestarts.push(ev),
      async onMessage(msg) {
        if (msg.type === 'chat') bobChats.push(msg.text);
        if (msg.type === 'file_start') {
          bobFileState.start = msg;
        }
        if (msg.type === 'file_end') {
          bobFileState.endReceived = true;
          if (bobFileState.start && bobFileState.chunks.size === bobFileState.start.totalChunks) {
            await bob.sendEncrypted({ type: 'file_complete', transferId: msg.transferId });
          }
        }
      },
      async onBinaryMessage(meta, payloadBytes) {
        if (meta && meta.type === 'file_chunk') {
          assert.equal(sha256Hex(payloadBytes), meta.chunkSha256);
          bobFileState.chunks.set(meta.index, Buffer.from(payloadBytes));
          if (bobFileState.endReceived && bobFileState.start && bobFileState.chunks.size === bobFileState.start.totalChunks) {
            await bob.sendEncrypted({ type: 'file_complete', transferId: meta.transferId });
          }
        }
      },
    });
    await bob.start({ pollIntervalMs: 0 });
    await alice._pollOnce();
    await bob._pollOnce();

    assert.equal(alice.state, 'connected');
    assert.equal(bob.state, 'connected');
    assert.equal(alice.sas, bob.sas);
    assert.equal(alice._serverInstanceId, srv1.serverInstanceId);
    assert.equal(bob._serverInstanceId, srv1.serverInstanceId);

    // Exchange 16 encrypted chat messages so both peers have sinceSeq >= 15 on Server #1!
    for (let i = 0; i < 8; i++) {
      await alice.sendEncrypted({ type: 'chat', text: `pre-a-${i}` });
      await bob.sendEncrypted({ type: 'chat', text: `pre-b-${i}` });
    }
    await alice._pollOnce();
    await bob._pollOnce();

    assert.equal(bobChats.length, 8);
    assert.equal(aliceChats.length, 8);
    assert.ok(alice.sinceSeq >= 15, `Expected alice.sinceSeq >= 15, got ${alice.sinceSeq}`);
    assert.ok(bob.sinceSeq >= 15, `Expected bob.sinceSeq >= 15, got ${bob.sinceSeq}`);

    // Snapshot cryptographic session identity & keys before container restart
    const preSas = alice.sas;
    const preTranscript = alice.transcriptHashHex;
    const preAliceTxKey = alice.txKey;
    const preAliceRxKey = alice.rxKey;
    const preBobTxKey = bob.txKey;
    const preBobRxKey = bob.rxKey;
    const preAliceTxSeq = alice.txSeq;
    const preBobRxHighest = bob.rxHighest;
    const preMediaKeyHex = Buffer.from(alice.mediaSessionKey).toString('hex');

    // === SIMULATE RAILWAY SERVER CONTAINER RESTART ON EXACT SAME PORT ===
    await srv1.close();
    srv1 = null;
    clearAllQveilRooms();
    assert.equal(QVEIL_ROOMS.size, 0, 'Fresh container must have empty QVEIL_ROOMS');

    srv2 = await startServerOnPort(port);
    assert.notEqual(srv2.serverInstanceId, alice._serverInstanceId, 'Server #2 must generate a fresh serverInstanceId');
    assert.equal(QVEIL_ROOMS.size, 0);

    // WITHOUT re-handshaking, Alice IMMEDIATELY sends a 2 MiB multi-chunk binary file + post-restart chat!
    const chunkBytes = 512 * 1024;
    const totalChunks = 4;
    const filePayload = crypto.randomBytes(chunkBytes * totalChunks); // Exact 2 MiB
    const expectedFileSha256 = sha256Hex(filePayload);
    const transferId = 'tx-post-restart-2mib';

    await alice.sendEncrypted({
      type: 'file_start',
      transferId,
      name: 'post-restart-2mib.bin',
      size: filePayload.length,
      chunkBytes,
      totalChunks,
      sha256: expectedFileSha256,
    });

    // Verify Server #2 assigned seq === 1 to file_start on the recreated room!
    const recreatedRoom = QVEIL_ROOMS.get(roomId);
    assert.ok(recreatedRoom, 'Server #2 recreated room on Alice POST');
    assert.equal(recreatedRoom.messages[0].seq, 1, 'file_start must be seq=1 on restarted Server #2');

    // Send all 4 x 512 KiB chunks + file_end + post-restart chat
    for (let idx = 0; idx < totalChunks; idx++) {
      const slice = filePayload.subarray(idx * chunkBytes, (idx + 1) * chunkBytes);
      await alice.sendBinaryEncrypted(
        {
          type: 'file_chunk',
          transferId,
          index: idx,
          chunkSha256: sha256Hex(slice),
        },
        slice
      );
    }
    await alice.sendEncrypted({ type: 'file_end', transferId, totalChunks });
    await alice.sendEncrypted({ type: 'chat', text: 'survived-railway-restart!' });

    // Bob's sinceSeq is STILL >= 15 from Server #1; one poll detects new serverInstanceId,
    // resets relay cursor to 0, re-polls since=0, and receives seq=1..7 seamlessly!
    await bob._pollOnce();
    await alice._pollOnce();

    // Verify Bob received file_start, all 4 chunks, exact 2 MiB SHA-256, and post-restart chat
    assert.ok(bobFileState.start, 'Bob must receive file_start (seq=1) after server restart');
    assert.equal(bobFileState.start.transferId, transferId);
    assert.equal(bobFileState.chunks.size, totalChunks);
    assert.equal(bobFileState.endReceived, true);

    const reassembled = Buffer.concat([
      bobFileState.chunks.get(0),
      bobFileState.chunks.get(1),
      bobFileState.chunks.get(2),
      bobFileState.chunks.get(3),
    ]);
    assert.equal(reassembled.length, 2 * 1024 * 1024);
    assert.equal(sha256Hex(reassembled), expectedFileSha256);
    assert.ok(bobChats.includes('survived-railway-restart!'));

    // Verify Alice received Bob's file_complete!
    assert.deepEqual(aliceCompleted, [transferId]);

    // Verify ZERO cryptographic downgrade: exact same in-RAM PQ keys, SAS, transcript, monotonic txSeq & replay window!
    assert.equal(alice.sas, preSas);
    assert.equal(bob.sas, preSas);
    assert.equal(alice.transcriptHashHex, preTranscript);
    assert.equal(alice.txKey, preAliceTxKey);
    assert.equal(alice.rxKey, preAliceRxKey);
    assert.equal(bob.txKey, preBobTxKey);
    assert.equal(bob.rxKey, preBobRxKey);
    assert.equal(Buffer.from(alice.mediaSessionKey).toString('hex'), preMediaKeyHex);
    assert.ok(alice.txSeq > preAliceTxSeq, 'txSeq must remain strictly monotonic across restart');
    assert.ok(bob.rxHighest > preBobRxHighest, 'rxHighest replay counter must NEVER reset');
    assert.equal(alice._serverInstanceId, srv2.serverInstanceId);
    assert.equal(bob._serverInstanceId, srv2.serverInstanceId);
    assert.equal(alice._instanceResetCount, 1);
    assert.equal(bob._instanceResetCount, 1);
    assert.equal(aliceRestarts.length, 1);
    assert.equal(bobRestarts.length, 1);
    assert.equal(aliceRestarts[0].reason, 'server_restart');
    assert.equal(bobRestarts[0].reason, 'server_restart');
  } finally {
    if (alice) alice.stop();
    if (bob) bob.stop();
    clearAllQveilRooms();
    if (srv1) await srv1.close();
    if (srv2) await srv2.close();
  }
});

// ============================================================================
// TEST 2: 2-Party Room Re-Lock via qveil_ping + 3rd-Party Forgery Resilience
// ============================================================================
test('Restart Survival #2: Both peers auto-re-lock 2-party room on Server #2 via encrypted qveil_ping (3rd-party gets HTTP 403), and forged frames never break connected session', async () => {
  const pqc = await getPqc();
  const port = await pickFreePort();
  const roomId = `qv_restart_lock_${crypto.randomBytes(5).toString('hex')}`;

  let srv1 = await startServerOnPort(port);
  let srv2 = null;
  let srv3 = null;
  let alice = null;
  let bob = null;

  try {
    const aliceMsgs = [];
    const bobMsgs = [];
    const bobStatuses = [];

    alice = new QVeilRoomClient({
      baseUrl: srv1.baseUrl,
      roomId,
      role: 'initiator',
      pqc,
      onMessage: (m) => aliceMsgs.push(m),
    });
    await alice.start({ pollIntervalMs: 0 });

    bob = new QVeilRoomClient({
      baseUrl: srv1.baseUrl,
      roomId,
      role: 'responder',
      pqc,
      expectedInitiatorKeyHash: alice.getInitiatorKeyHash(),
      onStatus: (s) => bobStatuses.push(s),
      onMessage: (m) => bobMsgs.push(m),
    });
    await bob.start({ pollIntervalMs: 0 });
    await alice._pollOnce();
    await bob._pollOnce();
    assert.equal(alice.state, 'connected');
    assert.equal(bob.state, 'connected');

    // Exchange some messages on Server #1
    for (let i = 0; i < 6; i++) {
      await alice.sendEncrypted({ type: 'chat', text: `msg-${i}` });
    }
    await bob._pollOnce();
    await alice._pollOnce();
    assert.equal(bobMsgs.length, 6);

    // === RESTART INTO SERVER #2 (EMPTY ROOMS) ===
    await srv1.close();
    srv1 = null;
    clearAllQveilRooms();
    srv2 = await startServerOnPort(port);

    // Idle tabs simply poll Server #2 -> BOTH detect serverInstanceId change and send encrypted qveil_ping!
    await alice._pollOnce();
    await bob._pollOnce();
    await alice._pollOnce();

    // Verify Server #2 room is immediately re-locked to Alice & Bob!
    const room2 = QVEIL_ROOMS.get(roomId);
    assert.ok(room2, 'Room should be recreated on Server #2 by encrypted qveil_ping');
    assert.equal(room2.participants.size, 2);
    assert.equal(room2.participants.has(alice.senderId), true);
    assert.equal(room2.participants.has(bob.senderId), true);

    // Zero spurious qveil_ping messages leaked into application onMessage handlers!
    assert.equal(aliceMsgs.length, 0);
    assert.equal(bobMsgs.length, 6);

    // 3rd-party intruder gets HTTP 403 on BOTH /relay and /relay-bin!
    const intrudeJson = await fetch(`${srv2.baseUrl}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomId,
        senderId: 'mallory-intruder-001',
        senderRole: 'responder',
        opaqueEnvelope: { kind: 'qveil_hs1', forged: true },
      }),
    });
    assert.equal(intrudeJson.status, 403);
    assert.match((await intrudeJson.json()).error, /locked to 2 authorized participants/i);

    const intrudeBin = await fetch(`${srv2.baseUrl}/api/qveil/relay-bin?roomId=${roomId}&senderId=mallory-intruder-001&senderRole=responder`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: crypto.randomBytes(128),
    });
    assert.equal(intrudeBin.status, 403);

    // === ADVERSARIAL RACE: RESTART INTO SERVER #3, MALLORY RACES IN BEFORE BOB POLLS ===
    await srv2.close();
    srv2 = null;
    clearAllQveilRooms();
    srv3 = await startServerOnPort(port);

    // Alice claims slot #1 on Server #3
    await alice.sendEncrypted({ type: 'chat', text: 'alice-before-mallory' });
    const nextExpectedAliceSeq = alice.txSeq; // Mallory guesses Alice's next seq!

    // Mallory races into slot #2 on Server #3 and injects a forged JSON frame (matching transcriptHashHex + next seq!)
    // AND a forged binary frame (0x51 + matching rxPrefix + next seq!)
    const forgedJsonRes = await fetch(`${srv3.baseUrl}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomId,
        senderId: 'mallory-racer-999',
        senderRole: 'initiator',
        opaqueEnvelope: {
          kind: 'qveil_data',
          protocol: 'QIP-01/QVEIL-LIVE-ROOM-V1',
          transcriptHashHex: alice.transcriptHashHex,
          fromRole: 'initiator',
          seq: nextExpectedAliceSeq,
          ciphertextB64: crypto.randomBytes(64).toString('base64'),
        },
      }),
    });
    assert.equal(forgedJsonRes.status, 200);

    const forgedBin = Buffer.alloc(22 + 48);
    forgedBin[0] = 0x51;
    forgedBin[1] = 0; // claims fromRole = initiator
    forgedBin.writeBigUInt64BE(BigInt(nextExpectedAliceSeq + 1), 2);
    Buffer.from(bob.rxPrefix).copy(forgedBin, 10);
    forgedBin.writeBigUInt64BE(BigInt(nextExpectedAliceSeq + 1), 14);
    crypto.randomBytes(48).copy(forgedBin, 22);
    const forgedBinRes = await fetch(`${srv3.baseUrl}/api/qveil/relay-bin?roomId=${roomId}&senderId=mallory-racer-999&senderRole=initiator`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: forgedBin,
    });
    assert.equal(forgedBinRes.status, 200);

    // Alice now sends authentic messages using the exact seq numbers Mallory tried to forge/poison!
    await alice.sendEncrypted({ type: 'chat', text: 'alice-after-mallory-1' });
    await alice.sendEncrypted({ type: 'chat', text: 'alice-after-mallory-2' });

    // Bob polls Server #3: forged messages MUST fail AES-GCM decryption without breaking Bob's session,
    // without poisoning Bob's replay window, without looping sinceSeq, and Bob MUST STILL receive
    // ALL of Alice's authentic messages!
    const errCountBefore = bobStatuses.filter((s) => s.state === 'error').length;
    await assert.rejects(() => bob._pollOnce()); // Direct _pollOnce reports batch decrypt failure
    assert.equal(bob.state, 'connected', 'Connected session must remain intact after forged frames');
    assert.equal(bobStatuses.filter((s) => s.state === 'error').length, errCountBefore);

    const bobTexts = bobMsgs.map((m) => m.text);
    assert.ok(bobTexts.includes('alice-before-mallory'));
    assert.ok(bobTexts.includes('alice-after-mallory-1'), 'Mallory forgery MUST NOT poison authentic seq in replay window');
    assert.ok(bobTexts.includes('alice-after-mallory-2'));

    // Subsequent poll must NOT re-fetch Mallory's forged messages (no infinite sinceSeq reset loop!)
    const sinceBefore = bob.sinceSeq;
    const resetsBefore = bob._instanceResetCount;
    await bob._pollOnce();
    assert.equal(bob.sinceSeq, sinceBefore);
    assert.equal(bob._instanceResetCount, resetsBefore);
  } finally {
    if (alice) alice.stop();
    if (bob) bob.stop();
    clearAllQveilRooms();
    if (srv1) await srv1.close();
    if (srv2) await srv2.close();
    if (srv3) await srv3.close();
  }
});

// ============================================================================
// TEST 3: AEAD Replay Protection Survives Server Restart Intact
// ============================================================================
test('Restart Survival #3: Replaying pre-restart JSON and binary ciphertext frames on Server #2 is 100% REJECTED by preserved replay window', async () => {
  const pqc = await getPqc();
  const port = await pickFreePort();
  const roomId = `qv_restart_replay_${crypto.randomBytes(5).toString('hex')}`;

  let srv1 = await startServerOnPort(port);
  let srv2 = null;
  let alice = null;
  let bob = null;

  try {
    const bobMsgs = [];
    const bobBins = [];

    alice = new QVeilRoomClient({
      baseUrl: srv1.baseUrl,
      roomId,
      role: 'initiator',
      pqc,
    });
    await alice.start({ pollIntervalMs: 0 });

    bob = new QVeilRoomClient({
      baseUrl: srv1.baseUrl,
      roomId,
      role: 'responder',
      pqc,
      expectedInitiatorKeyHash: alice.getInitiatorKeyHash(),
      onMessage: (m) => bobMsgs.push(m),
      onBinaryMessage: (meta, bytes) => bobBins.push({ meta, len: bytes.length }),
    });
    await bob.start({ pollIntervalMs: 0 });
    await alice._pollOnce();
    await bob._pollOnce();

    // Alice sends 2 JSON messages + 1 binary frame on Server #1
    await alice.sendEncrypted({ type: 'chat', text: 'pre-restart-secret-0' });
    await alice.sendEncrypted({ type: 'chat', text: 'pre-restart-secret-1' });
    await alice.sendBinaryEncrypted({ type: 'file_chunk', index: 0 }, crypto.randomBytes(1024));

    // Capture raw pre-restart ciphertexts from Server #1 BEFORE Bob prunes them
    const room1 = QVEIL_ROOMS.get(roomId);
    const capturedJsonEnv = structuredClone(
      room1.messages.find((m) => !m.isBinary && m.opaqueEnvelope && m.opaqueEnvelope.kind === 'qveil_data' && m.opaqueEnvelope.seq === 0).opaqueEnvelope
    );
    const capturedBinBuf = Buffer.from(
      room1.messages.find((m) => m.isBinary).binBuf
    );
    assert.ok(capturedJsonEnv);
    assert.ok(capturedBinBuf.length > 22);

    // Bob receives all 3 pre-restart frames -> replay window records seq 0, 1, 2
    await bob._pollOnce();
    assert.equal(bobMsgs.length, 2);
    assert.equal(bobBins.length, 1);
    assert.equal(bob.rxHighest, 2);
    assert.equal(bob.rxBitmap, 0b111n);

    // === RESTART INTO SERVER #2 ===
    await srv1.close();
    srv1 = null;
    clearAllQveilRooms();
    srv2 = await startServerOnPort(port);

    // Replay the captured pre-restart JSON ciphertext (seq=0) and binary ciphertext (seq=2) onto Server #2!
    const replayJsonRes = await fetchWithRetry(`${srv2.baseUrl}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomId,
        senderId: alice.senderId,
        senderRole: 'initiator',
        opaqueEnvelope: capturedJsonEnv,
      }),
    });
    assert.equal(replayJsonRes.status, 200);

    const replayBinRes = await fetchWithRetry(`${srv2.baseUrl}/api/qveil/relay-bin?roomId=${roomId}&senderId=${alice.senderId}&senderRole=initiator`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: capturedBinBuf,
    });
    assert.equal(replayBinRes.status, 200);

    // Alice also sends a legitimate fresh post-restart message (txSeq = 3)
    await alice.sendEncrypted({ type: 'chat', text: 'fresh-post-restart-3' });

    // Bob polls Server #2 -> detects restart, resets relay cursor, fetches seq 1, 2, 3 on Server #2
    await bob._pollOnce();

    // BOTH replayed pre-restart frames MUST be silently rejected by Bob's preserved replay window!
    assert.equal(bobMsgs.length, 3, 'Only the 1 fresh post-restart chat should be delivered (zero replayed chats)');
    assert.equal(bobMsgs[2].text, 'fresh-post-restart-3');
    assert.equal(bobBins.length, 1, 'Replayed pre-restart binary frame MUST be rejected');
    assert.equal(bob.rxHighest, 3);
    assert.equal(bob._checkReplayWindow(0), false);
    assert.equal(bob._checkReplayWindow(1), false);
    assert.equal(bob._checkReplayWindow(2), false);
    assert.equal(bob._checkReplayWindow(3), false);
  } finally {
    if (alice) alice.stop();
    if (bob) bob.stop();
    clearAllQveilRooms();
    if (srv1) await srv1.close();
    if (srv2) await srv2.close();
  }
});

// ============================================================================
// TEST 4: 1:N Broadcast Room Survives Server Restart Without Resetting Media Key
// ============================================================================
test('Restart Survival #4: 1:N Broadcast room survives server restart (broadcaster re-publishes init + frames; viewer continues receiving with intact SFrame/media key and zero 403 POSTs)', async () => {
  const pqc = await getPqc();
  const port = await pickFreePort();
  const roomId = `qv_bcast_restart_${crypto.randomBytes(5).toString('hex')}`;

  let srv1 = await startServerOnPort(port);
  let srv2 = null;
  let broadcaster = null;
  let viewer = null;

  try {
    const broadcasterRestarts = [];
    const viewerRestarts = [];
    const viewerControlMsgs = [];
    const viewerFrames = [];

    broadcaster = new QVeilRoomClient({
      baseUrl: srv1.baseUrl,
      roomId,
      role: 'initiator',
      mode: 'broadcast',
      pqc,
      onServerRestart: (ev) => broadcasterRestarts.push(ev),
    });
    await broadcaster.start({ pollIntervalMs: 0 });
    assert.equal(broadcaster.state, 'connected');
    assert.match(broadcaster.broadcastKeyHex, /^[0-9a-f]{64}$/);

    viewer = new QVeilRoomClient({
      baseUrl: srv1.baseUrl,
      roomId,
      role: 'responder',
      mode: 'broadcast',
      broadcastKeyHex: broadcaster.broadcastKeyHex,
      pqc,
      onServerRestart: (ev) => viewerRestarts.push(ev),
      onMessage: (m) => viewerControlMsgs.push(m),
      onBinaryMessage: (meta, bytes) => viewerFrames.push({ meta, bytes: Buffer.from(bytes) }),
    });
    await viewer.start({ pollIntervalMs: 0 });
    assert.equal(viewer.state, 'connected');
    assert.equal(viewer.sas, broadcaster.sas);

    // Derive SFrame / PQ livestream media key from the shared mediaSessionKey
    const streamId = 'bcast-stream-01';
    const bMedia = await deriveMediaEpochKey(broadcaster.mediaSessionKey, 0, streamId);
    const vMedia = await deriveMediaEpochKey(viewer.mediaSessionKey, 0, streamId);
    const preViewerMediaKeyHex = Buffer.from(viewer.mediaSessionKey).toString('hex');
    const preViewerRxKey = viewer.rxKey;

    // Broadcaster publishes announce + init + 12 media frames on Server #1
    await broadcaster.sendEncrypted({ type: 'broadcast_announce', streamId, codec: 'av1' }, { pin: 'announce' });
    const initPlain = Buffer.from('WEB_INIT_SEGMENT_HEADER_V1');
    const initCipher = await encryptMediaFrame(bMedia.mediaKey, bMedia.ivPrefix, 0, 0, initPlain, streamId);
    await broadcaster.sendBinaryEncrypted({ type: 'live_media', isInit: true, frameSeq: 0, epoch: 0, streamId }, initCipher, { pin: 'init' });

    for (let f = 1; f <= 12; f++) {
      const plain = Buffer.from(`pre-restart-media-frame-${f}`);
      const enc = await encryptMediaFrame(bMedia.mediaKey, bMedia.ivPrefix, 0, f, plain, streamId);
      await broadcaster.sendBinaryEncrypted({ type: 'live_media', frameSeq: f, epoch: 0, streamId }, enc);
    }

    await viewer._pollOnce();
    assert.equal(viewerControlMsgs.length, 1);
    assert.equal(viewerFrames.length, 13);
    assert.ok(viewer.sinceSeq >= 14, `Expected viewer.sinceSeq >= 14, got ${viewer.sinceSeq}`);

    // === RESTART INTO SERVER #2 ===
    await srv1.close();
    srv1 = null;
    clearAllQveilRooms();
    srv2 = await startServerOnPort(port);

    // Broadcaster re-publishes pinned init + 3 fresh post-restart media frames on Server #2
    const initCipher2 = await encryptMediaFrame(bMedia.mediaKey, bMedia.ivPrefix, 0, 100, initPlain, streamId);
    await broadcaster.sendBinaryEncrypted({ type: 'live_media', isInit: true, frameSeq: 100, epoch: 0, streamId }, initCipher2, { pin: 'init' });

    const expectedPostFrames = [];
    for (let f = 101; f <= 103; f++) {
      const plain = Buffer.from(`post-restart-live-frame-${f}`);
      expectedPostFrames.push({ frameSeq: f, plain });
      const enc = await encryptMediaFrame(bMedia.mediaKey, bMedia.ivPrefix, 0, f, plain, streamId);
      await broadcaster.sendBinaryEncrypted({ type: 'live_media', frameSeq: f, epoch: 0, streamId }, enc);
    }

    // Verify Server #2 recreated the broadcast room locked to broadcaster's senderId!
    const bRoom2 = QVEIL_ROOMS.get(roomId);
    assert.ok(bRoom2);
    assert.equal(bRoom2.mode, 'broadcast');
    assert.equal(bRoom2.broadcasterId, broadcaster.senderId);
    assert.equal(bRoom2.pinned.has('init_bin'), true);

    const hijackRes = await fetch(`${srv2.baseUrl}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomId,
        senderId: 'unauthorized-writer',
        senderRole: 'initiator',
        opaqueEnvelope: { kind: 'hijack' },
      }),
    });
    assert.equal(hijackRes.status, 403);

    // Viewer polls Server #2 -> detects restart, resets relay cursor WITHOUT sending any POST,
    // preserves mediaSessionKey / rxKey, and decrypts re-published init + all 3 post-restart media frames!
    await viewer._pollOnce();

    assert.equal(viewerRestarts.length, 1);
    assert.equal(broadcasterRestarts.length, 1);
    assert.equal(Buffer.from(viewer.mediaSessionKey).toString('hex'), preViewerMediaKeyHex, 'mediaSessionKey must NOT reset');
    assert.equal(viewer.rxKey, preViewerRxKey, 'rxKey must NOT reset');
    assert.equal(viewerFrames.length, 13 + 4);

    // Decrypt the post-restart media frames with the UNCHANGED SFrame/media key!
    const postInitFrame = viewerFrames[13];
    assert.equal(postInitFrame.meta.isInit, true);
    const decInit = await decryptMediaFrame(vMedia.mediaKey, vMedia.ivPrefix, postInitFrame.bytes, 0, streamId);
    assert.deepEqual(Buffer.from(decInit.plainBytes), initPlain);

    for (let i = 0; i < expectedPostFrames.length; i++) {
      const rx = viewerFrames[14 + i];
      assert.equal(rx.meta.frameSeq, expectedPostFrames[i].frameSeq);
      const dec = await decryptMediaFrame(vMedia.mediaKey, vMedia.ivPrefix, rx.bytes, 0, streamId);
      assert.deepEqual(Buffer.from(dec.plainBytes), expectedPostFrames[i].plain);
    }
  } finally {
    if (broadcaster) broadcaster.stop();
    if (viewer) viewer.stop();
    clearAllQveilRooms();
    if (srv1) await srv1.close();
    if (srv2) await srv2.close();
  }
});

// ============================================================================
// TEST 5: SSE event: connected, Same-Instance Room Expiry, Stale ackSeq Guard,
//         & Anti-Flap Protection
// ============================================================================
test('Restart Survival #5: SSE event: connected metadata, EventSource auto-reset, same-instance roomMaxSeq regression recovery, stale ackSeq protection, & anti-flap guard', async () => {
  const pqc = await getPqc();
  const port = await pickFreePort();
  const roomId = `qv_sse_meta_${crypto.randomBytes(5).toString('hex')}`;

  let srv1 = await startServerOnPort(port);
  let srv2 = null;
  let alice = null;
  let bob = null;

  try {
    // 5a. Verify POST /relay, POST /relay-bin, GET /poll, GET /rooms/:id/poll include serverInstanceId & roomMaxSeq
    const post1 = await fetch(`${srv1.baseUrl}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomId,
        senderId: 'sender-sse-1',
        senderRole: 'initiator',
        opaqueEnvelope: { kind: 'test_msg', n: 1 },
      }),
    }).then((r) => r.json());
    assert.equal(post1.ok, true);
    assert.equal(post1.seq, 1);
    assert.equal(post1.serverInstanceId, srv1.serverInstanceId);

    const postBin = await fetch(`${srv1.baseUrl}/api/qveil/relay-bin?roomId=${roomId}&senderId=sender-sse-1&senderRole=initiator`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: Buffer.from([1, 2, 3, 4]),
    }).then((r) => r.json());
    assert.equal(postBin.ok, true);
    assert.equal(postBin.seq, 2);
    assert.equal(postBin.serverInstanceId, srv1.serverInstanceId);

    const poll1 = await fetch(`${srv1.baseUrl}/api/qveil/poll?roomId=${roomId}&since=0`).then((r) => r.json());
    assert.equal(poll1.serverInstanceId, srv1.serverInstanceId);
    assert.equal(poll1.roomMaxSeq, 2);

    const pollRest = await fetch(`${srv1.baseUrl}/api/qveil/rooms/${roomId}/poll?since=0`).then((r) => r.json());
    assert.equal(pollRest.serverInstanceId, srv1.serverInstanceId);
    assert.equal(pollRest.roomMaxSeq, 2);

    // 5b. Verify GET /api/qveil/stream and /api/qveil/rooms/:roomId/stream emit `event: connected` immediately!
    const sse1 = await readSseNamedEvents(
      `${srv1.baseUrl}/api/qveil/stream?roomId=${roomId}&since=0`,
      (evts) => evts.length >= 2
    );
    assert.equal(sse1.headers['x-qveil-server-instance'], srv1.serverInstanceId);
    assert.equal(sse1.events[0].event, 'connected');
    assert.deepEqual(sse1.events[0].data, {
      serverInstanceId: srv1.serverInstanceId,
      roomId,
      roomMaxSeq: 2,
    });
    assert.equal(sse1.events[1].event, 'message');
    assert.equal(sse1.events[1].data.seq, 1);

    const sseRest = await readSseNamedEvents(
      `${srv1.baseUrl}/api/qveil/rooms/${roomId}/stream?since=0`,
      (evts) => evts.length >= 1
    );
    assert.equal(sseRest.events[0].event, 'connected');
    assert.equal(sseRest.events[0].data.serverInstanceId, srv1.serverInstanceId);
    assert.equal(sseRest.events[0].data.roomMaxSeq, 2);

    deleteQveilRoom(roomId);

    // 5c. Same-instance room expiry + recreation (roomMaxSeq < sinceSeq) recovers cleanly ONCE without infinite loop
    const roomId2 = `qv_same_inst_${crypto.randomBytes(5).toString('hex')}`;
    const bobMsgs = [];
    const bobRestarts = [];

    alice = new QVeilRoomClient({ baseUrl: srv1.baseUrl, roomId: roomId2, role: 'initiator', pqc });
    await alice.start({ pollIntervalMs: 0 });
    bob = new QVeilRoomClient({
      baseUrl: srv1.baseUrl,
      roomId: roomId2,
      role: 'responder',
      pqc,
      expectedInitiatorKeyHash: alice.getInitiatorKeyHash(),
      onServerRestart: (ev) => bobRestarts.push(ev),
      onMessage: (m) => bobMsgs.push(m),
    });
    await bob.start({ pollIntervalMs: 0 });
    await alice._pollOnce();
    await bob._pollOnce();

    for (let i = 0; i < 6; i++) {
      await alice.sendEncrypted({ type: 'chat', text: `before-ttl-${i}` });
    }
    await bob._pollOnce();
    await alice._pollOnce();
    assert.ok(bob.sinceSeq >= 8);

    // Simulate 10-minute idle TTL eviction on the SAME server instance
    deleteQveilRoom(roomId2);
    assert.equal(QVEIL_ROOMS.has(roomId2), false);

    // Alice posts a new message (seq = 1 on the SAME serverInstanceId!)
    await alice.sendEncrypted({ type: 'chat', text: 'after-10min-ttl-expiry' });
    assert.equal(QVEIL_ROOMS.get(roomId2).nextSeq, 2);

    // Bob polls same server -> sees roomMaxSeq = 1 < sinceSeq (>= 8) -> resets cleanly and receives message!
    await bob._pollOnce();
    assert.ok(bobMsgs.some((m) => m.text === 'after-10min-ttl-expiry'));
    assert.equal(bobRestarts.some((r) => r.reason === 'room_seq_regression'), true);

    // Guard against infinite loop: calling _handleServerInstanceChange repeatedly with same roomMaxSeq does NOT re-reset!
    const resetEpochBefore = bob._relayResetEpoch;
    bob.sinceSeq = 50;
    const secondReg = bob._handleServerInstanceChange(srv1.serverInstanceId, 1, { deferPoll: true, sendKeepalive: false });
    assert.equal(secondReg.reset, false, 'Must NOT loop-reset for the same roomMaxSeq');
    assert.equal(bob._relayResetEpoch, resetEpochBefore);

    // 5d. Verify EventSource `connected` event triggers clean SSE reconnect from since=0
    const origES = globalThis.EventSource;
    const createdEsUrls = [];
    let closedCount = 0;
    const listenersByInstance = [];
    try {
      globalThis.EventSource = class MockEventSource {
        constructor(url) {
          this.url = url;
          this.readyState = 1;
          this.onopen = null;
          this.onmessage = null;
          this.onerror = null;
          this._listeners = new Map();
          createdEsUrls.push(url);
          listenersByInstance.push(this._listeners);
        }
        addEventListener(type, fn) {
          if (!this._listeners.has(type)) this._listeners.set(type, []);
          this._listeners.get(type).push(fn);
        }
        close() {
          this.readyState = 2;
          closedCount += 1;
        }
      };
      globalThis.EventSource.CLOSED = 2;

      bob.sinceSeq = 42;
      bob._startEventSource();
      assert.equal(createdEsUrls.length, 1);
      assert.ok(createdEsUrls[0].includes('since=42'));

      // Clear room to mirror an empty restarted server, then deliver `event: connected` from a brand-new serverInstanceId!
      deleteQveilRoom(roomId2);
      const newFakeId = 'abcdef0123456789';
      const connectedHandlers = listenersByInstance[0].get('connected') || [];
      assert.equal(connectedHandlers.length, 1);
      connectedHandlers[0]({
        data: JSON.stringify({ serverInstanceId: newFakeId, roomId: roomId2, roomMaxSeq: 0 }),
      });

      assert.equal(bob.sinceSeq, 0, 'sinceSeq must reset synchronously to 0 on SSE connected restart event');
      // Wait briefly for pingPromise.finally(reopenSse)
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(closedCount, 1, 'Old EventSource must be closed on serverInstanceId change');
      assert.equal(bob._serverInstanceId, newFakeId);
      assert.ok(createdEsUrls.length >= 2, 'Fresh EventSource must be opened');
      assert.ok(createdEsUrls[1].includes('since=0'), `New EventSource must connect with since=0, got ${createdEsUrls[1]}`);

      // Anti-flap guard: stale late response with old srv1.serverInstanceId MUST NOT revert/thrash!
      const countBeforeFlap = bob._instanceResetCount;
      const flapRes = bob._handleServerInstanceChange(srv1.serverInstanceId, 2, { deferPoll: true, sendKeepalive: false });
      assert.equal(flapRes.reset, false);
      assert.equal(bob._serverInstanceId, newFakeId);
      assert.equal(bob._instanceResetCount, countBeforeFlap);

      // Invalid/malformed serverInstanceId values are ignored cleanly
      assert.equal(bob._handleServerInstanceChange('not-hex!!', 1).reset, false);
      assert.equal(bob._handleServerInstanceChange('1234', 1).reset, false);
      assert.equal(bob._handleServerInstanceChange(null, 1).reset, false);
    } finally {
      if (bob && bob._es) {
        bob._es.close();
        bob._es = null;
      }
      if (origES !== undefined) globalThis.EventSource = origES;
      else delete globalThis.EventSource;
    }

    // 5e. Verify Server #2 ignores stale ackSeq tagged with Server #1's instanceId!
    await srv1.close();
    srv1 = null;
    clearAllQveilRooms();
    srv2 = await startServerOnPort(port);

    const staleRoomId = `qv_stale_ack_${crypto.randomBytes(5).toString('hex')}`;
    for (let i = 1; i <= 5; i++) {
      await fetchWithRetry(`${srv2.baseUrl}/api/qveil/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          roomId: staleRoomId,
          senderId: i === 2 ? 'peer-b' : 'peer-a',
          senderRole: i === 2 ? 'responder' : 'initiator',
          opaqueEnvelope: { kind: 'qveil_data', seq: i },
        }),
      });
    }
    // Peer B sends stale ackSeq=50 with OLD Server #1 instanceId -> MUST NOT prune seq 3..5 on Server #2!
    const stalePoll = await fetch(
      `${srv2.baseUrl}/api/qveil/poll?roomId=${staleRoomId}&since=0&ackSeq=50&senderId=peer-b&instanceId=${oldIdOrFallback(alice._serverInstanceId, '1111222233334444')}`
    ).then((r) => r.json());
    assert.deepEqual(stalePoll.messages.map((m) => m.seq), [1, 2, 3, 4, 5], 'Stale ackSeq from old serverInstanceId MUST NOT prune new server messages');

    // Peer B sends fresh ackSeq=5 with CURRENT Server #2 instanceId -> DOES prune seq 3..5 cleanly!
    const freshPoll = await fetch(
      `${srv2.baseUrl}/api/qveil/poll?roomId=${staleRoomId}&since=0&ackSeq=5&senderId=peer-b&instanceId=${srv2.serverInstanceId}`
    ).then((r) => r.json());
    assert.deepEqual(freshPoll.messages.map((m) => m.seq), [1, 2], 'Matching instanceId ackSeq must prune normally');
  } finally {
    if (alice) alice.stop();
    if (bob) bob.stop();
    clearAllQveilRooms();
    if (srv1) await srv1.close();
    if (srv2) await srv2.close();
  }
});

// ============================================================================
// TEST 6: RST-1 (file_ack loss deadlock recovery + onServerRestart),
//         RST-2 (_ackSeq pollution across restart), & RST-3 (stale sseSince)
// ============================================================================
test('Restart Survival #6 (RST-1, RST-2, RST-3): file_ack loss recovery via file_nack contiguousAck & onServerRestart, _ackSeq epoch guard, and EventSource Math.max(sseSince, sinceSeq)', async () => {
  const drop = require(path.join(ROOT_DIR, 'public', 'drop.js'));
  const pqc = await getPqc();

  // --- RST-1a: getReceiverContiguousAck + requestMissingChunks includes contiguousAck & re-emits file_ack ---
  assert.equal(drop.getReceiverContiguousAck({ mode: 'disk', nextWriteIndex: 24, contiguousAck: -1 }), 23);
  assert.equal(drop.getReceiverContiguousAck({ mode: 'opfs', nextWriteIndex: 16, contiguousAck: -1 }), 15);
  assert.equal(drop.getReceiverContiguousAck({ mode: 'opfs_worker', nextWriteIndex: 0, contiguousAck: 11 }), 11);
  assert.equal(drop.getReceiverContiguousAck({ mode: 'blob', nextWriteIndex: 0, contiguousAck: 7 }), 7);

  const rxSentControl = [];
  const fakeRxClient = {
    state: 'connected',
    mode: 'p2p',
    role: 'responder',
    async sendEncrypted(msg) { rxSentControl.push(msg); },
  };
  const stalledRx = {
    transferId: 'tx-ack-loss-1',
    name: 'archive.bin',
    size: 40 * 512 * 1024,
    totalChunks: 40,
    mode: 'opfs',
    nextWriteIndex: 24,
    contiguousAck: -1,
    receivedSet: new Set(Array.from({ length: 24 }, (_, i) => i)),
    buffered: new Map(),
    receivedBytes: 24 * 512 * 1024,
    startedAt: Date.now(),
    aborted: false,
    closed: false,
    opfsPending: false,
    stallTimer: null,
  };
  drop.requestMissingChunks(stalledRx, { roomClient: fakeRxClient });
  if (stalledRx.stallTimer) clearTimeout(stalledRx.stallTimer);
  assert.equal(rxSentControl.length, 2, 'requestMissingChunks must emit both file_ack and file_nack');
  assert.deepEqual(rxSentControl[0], { type: 'file_ack', transferId: 'tx-ack-loss-1', index: 23 });
  assert.equal(rxSentControl[1].type, 'file_nack');
  assert.equal(rxSentControl[1].contiguousAck, 23);
  assert.equal(rxSentControl[1].missing[0], 24);

  // --- RST-1b: enqueueAndDrainFileNack advances out.ackedUpTo, prunes pendingNackSet, wakes ackWaiters BEFORE maxAllowedIdx ---
  const out = drop.createOutgoingTransfer({
    file: { size: 40 * 512 * 1024, name: 'archive.bin', type: 'application/octet-stream' },
    transferId: 'tx-ack-loss-1',
    totalChunks: 40,
  });
  out.ackedUpTo = -1; // Sender lost file_ack during server restart!
  out.pendingNackSet.add(10);
  out.pendingNackSet.add(23);
  let ackWaiterWoken = false;
  out.ackWaiters.push(() => { ackWaiterWoken = true; });
  const resentChunks = [];
  const nackRes = await drop.enqueueAndDrainFileNack(
    out,
    { type: 'file_nack', transferId: 'tx-ack-loss-1', missing: [24, 25, 26], contiguousAck: 23 },
    async (idx) => { resentChunks.push(idx); }
  );
  assert.equal(out.ackedUpTo, 23, 'contiguousAck in file_nack MUST advance out.ackedUpTo');
  assert.equal(ackWaiterWoken, true, 'ackWaiters MUST wake when contiguousAck advances window');
  assert.equal(out.pendingNackSet.has(10), false, 'Indices <= contiguousAck must be pruned from pendingNackSet');
  assert.equal(out.pendingNackSet.has(23), false);
  assert.deepEqual(resentChunks.sort((a, b) => a - b), [24, 25, 26], 'Chunks > 23 must now be within updated maxAllowedIdx window');
  assert.equal(nackRes.sent.length, 3);

  // --- RST-1c: handleRoomServerRestart recovers incoming transfers, unacked outgoing file_start, and active broadcast ---
  const restartSent = [];
  const restartClient = {
    state: 'connected',
    mode: 'p2p',
    role: 'initiator',
    async sendEncrypted(m) { restartSent.push(m); },
  };
  const inMap = new Map([['tx-in-1', { ...stalledRx, transferId: 'tx-in-1', stallTimer: null }]]);
  const outUnacked = drop.createOutgoingTransfer({
    file: { size: 1024, name: 'unacked.bin', type: 'application/octet-stream' },
    transferId: 'tx-out-unacked',
    totalChunks: 1,
  });
  outUnacked.ackedUpTo = -1;
  const outAcked = drop.createOutgoingTransfer({
    file: { size: 2048, name: 'acked.bin', type: 'application/octet-stream' },
    transferId: 'tx-out-acked',
    totalChunks: 2,
  });
  outAcked.ackedUpTo = 0;
  const outMap = new Map([
    [outUnacked.transferId, outUnacked],
    [outAcked.transferId, outAcked],
  ]);
  drop.handleRoomServerRestart({
    roomClient: restartClient,
    incomingMap: inMap,
    outgoingMap: outMap,
  });
  if (inMap.get('tx-in-1').stallTimer) clearTimeout(inMap.get('tx-in-1').stallTimer);
  assert.ok(restartSent.some((m) => m.type === 'file_ack' && m.transferId === 'tx-in-1' && m.index === 23));
  assert.ok(restartSent.some((m) => m.type === 'file_nack' && m.transferId === 'tx-in-1' && m.contiguousAck === 23));
  assert.ok(restartSent.some((m) => m.type === 'file_start' && m.transferId === 'tx-out-unacked'));
  assert.equal(restartSent.some((m) => m.type === 'file_start' && m.transferId === 'tx-out-acked'), false);

  // Active broadcast initiator re-publishes broadcast_announce + re-pins _txInitSegment
  const bcastActions = [];
  const fakeLivestream = {
    _broadcasting: true,
    _txInitSegment: new Uint8Array([1, 2, 3, 4]),
    mimeType: 'video/mp4',
    mode: 'camera',
    _sendQueue: Promise.resolve(),
    async publishBroadcastAnnounce() { bcastActions.push('announce'); },
    async sendLiveChunk(bytes, opts) { bcastActions.push({ init: opts.isInit, repin: opts.isInitRepin, len: bytes.length }); },
  };
  drop.handleRoomServerRestart({
    roomClient: { state: 'connected', mode: 'broadcast', role: 'initiator', sendEncrypted: async () => {} },
    incomingMap: new Map(),
    outgoingMap: new Map(),
    livestreamCtrl: fakeLivestream,
  });
  await fakeLivestream._sendQueue;
  assert.deepEqual(bcastActions, ['announce', { init: true, repin: true, len: 4 }]);

  // --- RST-2: _dispatchSingleRelayItem MUST NOT pollute _ackSeq when _relayResetEpoch changes during await ---
  const clientRst2 = new QVeilRoomClient({ baseUrl: 'http://127.0.0.1:1', roomId: 'qv_rst2_check', role: 'responder', pqc });
  clientRst2.state = 'connected';
  clientRst2._ackSeq = 10;
  clientRst2._handleRelayMessage = async () => {
    // Simulate server restart occurring mid-dispatch!
    clientRst2._resetRelayTransportState({ reason: 'server_restart', deferPoll: true, sendKeepalive: false });
  };
  await clientRst2._dispatchSingleRelayItem({
    seq: 99,
    isBinary: false,
    opaqueEnvelope: { kind: 'qveil_data', fromRole: 'initiator' },
  });
  assert.equal(clientRst2._ackSeq, 0, 'Pre-restart JSON item.seq MUST NOT overwrite reset _ackSeq=0');

  // Same check for binary item crossing restart during _fetchBinaryChunk / _handleBinaryFrame
  clientRst2._ackSeq = 5;
  clientRst2._fetchBinaryChunk = async () => {
    clientRst2._resetRelayTransportState({ reason: 'server_restart', deferPoll: true, sendKeepalive: false });
    return new Uint8Array(32);
  };
  let binHandledAfterReset = false;
  clientRst2._handleBinaryFrame = async () => { binHandledAfterReset = true; };
  await clientRst2._dispatchSingleRelayItem({ seq: 150, isBinary: true, senderRole: 'initiator' });
  assert.equal(clientRst2._ackSeq, 0, 'Pre-restart binary item.seq MUST NOT pollute reset _ackSeq=0');
  assert.equal(binHandledAfterReset, false, 'Stale binary item fetched across restart epoch should be skipped');
  clientRst2.stop();

  // --- RST-3: _startEventSource connected handler uses Math.max(sseSince, this.sinceSeq) ---
  const origES = globalThis.EventSource;
  const esListeners = [];
  try {
    globalThis.EventSource = class MockES {
      constructor(url) {
        this.url = url;
        this.readyState = 1;
        this._l = new Map();
        esListeners.push(this._l);
      }
      addEventListener(type, fn) {
        if (!this._l.has(type)) this._l.set(type, []);
        this._l.get(type).push(fn);
      }
      close() { this.readyState = 2; }
    };
    globalThis.EventSource.CLOSED = 2;

    const clientRst3 = new QVeilRoomClient({ baseUrl: 'http://127.0.0.1:1', roomId: 'qv_rst3_check', role: 'responder', pqc });
    clientRst3.state = 'connected';
    clientRst3._serverInstanceId = 'aaaa1111bbbb2222';
    clientRst3.sinceSeq = 0; // Initial EventSource opened with sseSince = 0
    const resets = [];
    clientRst3.onServerRestart = (ev) => resets.push(ev);
    clientRst3._sendKeepalivePing = async () => {};
    clientRst3._pollOnce = async () => {};
    clientRst3._startEventSource();

    // Advance sinceSeq to 50 while the same EventSource stayed open, then native reconnect fires `connected`
    // from the SAME server instance with roomMaxSeq = 1 (room expired & recreated!)
    clientRst3.sinceSeq = 50;
    const connectedCb = esListeners[0].get('connected')[0];
    connectedCb({
      data: JSON.stringify({ serverInstanceId: 'aaaa1111bbbb2222', roomId: 'qv_rst3_check', roomMaxSeq: 1 }),
    });
    assert.equal(resets.length, 1, 'Stale sseSince=0 MUST NOT hide room_seq_regression when this.sinceSeq=50');
    assert.equal(resets[0].reason, 'room_seq_regression');
    assert.equal(clientRst3.sinceSeq, 0);
    clientRst3.stop();
  } finally {
    if (origES !== undefined) globalThis.EventSource = origES;
    else delete globalThis.EventSource;
  }
});

// ============================================================================
// TEST 7: RST-4 / Bug A-1 — Stateless HMAC Room-Slot Tickets & Post-Restart
//         Slot-Hijack Eviction (P2P Double-Squatter DoS & Broadcast Hijack)
// ============================================================================
test('Restart Survival #7 (RST-4 / Bug A-1): Stateless HMAC room tickets evict unticketed squatters post-restart for both P2P and Broadcast while never evicting ticketed peers', async () => {
  const { deriveRelayMacKey, signRoomTicket, verifyRoomTicket } = require(path.join(ROOT_DIR, 'server.js'));
  const pqc = await getPqc();
  const port = await pickFreePort();
  const sharedSecret = 'wave129-cluster-relay-mac-secret-0123456789';
  const roomId = `qv_ticket_evict_${crypto.randomBytes(5).toString('hex')}`;

  // Unit check: signRoomTicket / verifyRoomTicket reject wrong room, wrong sender, wrong key, expired ticket
  const macKey = deriveRelayMacKey({ relayMacSecret: sharedSecret });
  const otherKey = deriveRelayMacKey({ relayMacSecret: 'wrong-secret' });
  const goodTicket = signRoomTicket(macKey, {
    roomId,
    mode: 'p2p',
    senderId: 'alice-01',
    slotRole: 'p2p',
    ttlSec: 3600,
    nowSec: 1_700_000_000,
  });
  assert.ok(goodTicket);
  assert.ok(verifyRoomTicket(macKey, goodTicket, { roomId, senderId: 'alice-01', nowSec: 1_700_000_100 }));
  assert.equal(verifyRoomTicket(otherKey, goodTicket, { roomId, senderId: 'alice-01', nowSec: 1_700_000_100 }), null);
  assert.equal(verifyRoomTicket(macKey, goodTicket, { roomId: 'other-room', senderId: 'alice-01', nowSec: 1_700_000_100 }), null);
  assert.equal(verifyRoomTicket(macKey, goodTicket, { roomId, senderId: 'mallory', nowSec: 1_700_000_100 }), null);
  assert.equal(verifyRoomTicket(macKey, goodTicket, { roomId, senderId: 'alice-01', nowSec: 1_700_004_000 }), null);

  let srv1 = await startServerOnPort(port, { relayMacSecret: sharedSecret });
  let srv2 = null;
  let srv3 = null;
  let alice = null;
  let bob = null;
  let broadcaster = null;

  try {
    const aliceMsgs = [];
    const bobMsgs = [];
    alice = new QVeilRoomClient({
      baseUrl: srv1.baseUrl,
      roomId,
      role: 'initiator',
      pqc,
      onMessage: (m) => aliceMsgs.push(m),
    });
    await alice.start({ pollIntervalMs: 0 });
    bob = new QVeilRoomClient({
      baseUrl: srv1.baseUrl,
      roomId,
      role: 'responder',
      pqc,
      expectedInitiatorKeyHash: alice.getInitiatorKeyHash(),
      onMessage: (m) => bobMsgs.push(m),
    });
    await bob.start({ pollIntervalMs: 0 });
    await alice._pollOnce();
    await bob._pollOnce();

    assert.equal(alice.state, 'connected');
    assert.equal(bob.state, 'connected');
    assert.ok(alice._roomTicket && alice._roomTicket.includes('.'), 'Alice must store issued roomTicket');
    assert.ok(bob._roomTicket && bob._roomTicket.includes('.'), 'Bob must store issued roomTicket');

    // === RESTART INTO SERVER #2 (SAME relayMacSecret, EMPTY ROOMS) ===
    await srv1.close();
    srv1 = null;
    clearAllQveilRooms();
    srv2 = await startServerOnPort(port, { relayMacSecret: sharedSecret });

    // TWO unticketed squatters immediately flood the fresh post-restart room and grab BOTH P2P slots!
    const sq1Res = await fetchWithRetry(`${srv2.baseUrl}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'squatter-1', senderRole: 'initiator', opaqueEnvelope: { kind: 'spam1' } }),
    });
    assert.equal(sq1Res.status, 200);
    const sq1Json = await sq1Res.json();
    assert.ok(sq1Json.roomTicket, 'Squatter 1 receives a fresh ticket on Server #2');

    // Even if squatter-1 echoes its fresh Server #2 ticket back, it MUST stay evictable by pre-restart ticket holders!
    const sq1Echo = await fetchWithRetry(`${srv2.baseUrl}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Room-Ticket': sq1Json.roomTicket },
      body: JSON.stringify({ roomId, senderId: 'squatter-1', senderRole: 'initiator', opaqueEnvelope: { kind: 'spam1b' } }),
    });
    assert.equal(sq1Echo.status, 200);

    const sq2Res = await fetchWithRetry(`${srv2.baseUrl}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'squatter-2', senderRole: 'responder', opaqueEnvelope: { kind: 'spam2' } }),
    });
    assert.equal(sq2Res.status, 200);
    assert.equal(QVEIL_ROOMS.get(roomId).participants.size, 2);

    // Genuine Alice posts with her pre-restart roomTicket -> EVICTS squatter-1 and succeeds (HTTP 200)!
    await alice.sendEncrypted({ type: 'chat', text: 'alice-reclaimed-slot!' });
    assert.equal(QVEIL_ROOMS.get(roomId).participants.has(alice.senderId), true);
    assert.equal(QVEIL_ROOMS.get(roomId).ticketedParticipants.has(alice.senderId), true);

    // Genuine Bob posts with his pre-restart roomTicket -> EVICTS squatter-2 and succeeds (HTTP 200)!
    await bob.sendEncrypted({ type: 'chat', text: 'bob-reclaimed-slot!' });
    const roomAfterReclaim = QVEIL_ROOMS.get(roomId);
    assert.equal(roomAfterReclaim.participants.size, 2);
    assert.equal(roomAfterReclaim.participants.has(alice.senderId), true);
    assert.equal(roomAfterReclaim.participants.has(bob.senderId), true);
    assert.equal(roomAfterReclaim.ticketedParticipants.size, 2);

    // Neither squatter-1 (even with its Server #2 ticket!), nor squatter-2, nor a 3rd forged ticket can evict Alice or Bob!
    const sq1Retry = await fetch(`${srv2.baseUrl}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Room-Ticket': sq1Json.roomTicket },
      body: JSON.stringify({ roomId, senderId: 'squatter-1', senderRole: 'initiator', opaqueEnvelope: { kind: 'retry' } }),
    });
    assert.equal(sq1Retry.status, 403, 'Evicted squatter MUST be rejected with HTTP 403 once genuine peers reclaim');

    const forgedTicket = signRoomTicket(otherKey, { roomId, mode: 'p2p', senderId: 'mallory-forged', slotRole: 'p2p' });
    const forgedRes = await fetch(`${srv2.baseUrl}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-QVeil-Room-Ticket': forgedTicket },
      body: JSON.stringify({ roomId, senderId: 'mallory-forged', senderRole: 'responder', opaqueEnvelope: { kind: 'forged' } }),
    });
    assert.equal(forgedRes.status, 403);

    // Alice & Bob both receive each other's post-eviction messages cleanly!
    await alice._pollOnce();
    await bob._pollOnce();
    assert.ok(aliceMsgs.some((m) => m.text === 'bob-reclaimed-slot!'));
    assert.ok(bobMsgs.some((m) => m.text === 'alice-reclaimed-slot!'));

    // === BROADCAST MODE: Broadcaster ticket evicts unticketed squatter (whether p2p or broadcast!) ===
    const bcastRoomId = `qv_bcast_ticket_${crypto.randomBytes(5).toString('hex')}`;
    broadcaster = new QVeilRoomClient({
      baseUrl: srv2.baseUrl,
      roomId: bcastRoomId,
      role: 'initiator',
      mode: 'broadcast',
      pqc,
    });
    await broadcaster.start({ pollIntervalMs: 0 });
    await broadcaster.sendEncrypted({ type: 'broadcast_announce', streamId: 's-1' }, { pin: 'announce' });
    assert.ok(broadcaster._roomTicket, 'Broadcaster must receive broadcaster roomTicket');

    await srv2.close();
    srv2 = null;
    clearAllQveilRooms();
    srv3 = await startServerOnPort(port, { relayMacSecret: sharedSecret });

    // Unticketed squatter grabs bcastRoomId as a rival broadcast room BEFORE genuine broadcaster posts!
    const bcastSquat = await fetchWithRetry(`${srv3.baseUrl}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomId: bcastRoomId,
        senderId: 'evil-broadcaster',
        senderRole: 'initiator',
        mode: 'broadcast',
        opaqueEnvelope: { kind: 'fake_announce' },
      }),
    });
    assert.equal(bcastSquat.status, 200);
    assert.equal(QVEIL_ROOMS.get(bcastRoomId).broadcasterId, 'evil-broadcaster');

    // Genuine broadcaster posts with valid broadcaster ticket -> EVICTS unticketed squatter & reclaims broadcasterId!
    await broadcaster.sendBinaryEncrypted({ type: 'live_media', isInit: true, epoch: 0, seq: 0 }, Buffer.from('INIT_BYTES'), { pin: 'init' });
    const reclaimedBcast = QVEIL_ROOMS.get(bcastRoomId);
    assert.equal(reclaimedBcast.mode, 'broadcast');
    assert.equal(reclaimedBcast.broadcasterId, broadcaster.senderId);
    assert.equal(reclaimedBcast.ticketedParticipants.has(broadcaster.senderId), true);

    // Squatter is now permanently locked out with HTTP 403!
    const bcastSquatRetry = await fetch(`${srv3.baseUrl}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomId: bcastRoomId,
        senderId: 'evil-broadcaster',
        senderRole: 'initiator',
        mode: 'broadcast',
        opaqueEnvelope: { kind: 'fake_2' },
      }),
    });
    assert.equal(bcastSquatRetry.status, 403);
  } finally {
    if (alice) alice.stop();
    if (bob) bob.stop();
    if (broadcaster) broadcaster.stop();
    clearAllQveilRooms();
    if (srv1) await srv1.close();
    if (srv2) await srv2.close();
    if (srv3) await srv3.close();
  }
});

function oldIdOrFallback(id, fallback) {
  return typeof id === 'string' && /^[0-9a-f]{8,64}$/i.test(id) ? id : fallback;
}

async function fetchWithRetry(url, init, attempts = 3) {
  let lastErr = null;
  for (let i = 0; i < attempts; i++) {
    try {
      return await fetch(url, init);
    } catch (err) {
      lastErr = err;
      await new Promise((r) => setTimeout(r, 25));
    }
  }
  throw lastErr;
}
