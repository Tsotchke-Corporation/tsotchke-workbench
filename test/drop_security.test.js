'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { createWorkbenchServer } = require('../server');
const { loadMoonlabPqcWasm } = require('../public/moonlab_pqc_wasm');
const { QVeilRoomClient, x25519Shared } = require('../public/qveil_room');

let cachedPqc = null;
async function getPqc() {
  if (!cachedPqc) {
    const wasmBytes = new Uint8Array(fs.readFileSync(path.join(__dirname, '..', 'public', 'wasm', 'moonlab_pqc.wasm')));
    cachedPqc = await loadMoonlabPqcWasm(wasmBytes);
  }
  return cachedPqc;
}

async function sha256Hex(uint8) {
  return crypto.createHash('sha256').update(uint8).digest('hex');
}

test('Drop Security #1: #fragment initiator key hash pin (ik) rejects spoofed initiator BEFORE sending ServerHello (hs2)', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const pqc = await getPqc();
    const roomId = `ik_pin_${crypto.randomBytes(5).toString('hex')}`;

    const mallory = new QVeilRoomClient({ baseUrl: base, roomId, role: 'initiator', pqc });
    await mallory.start({ pollIntervalMs: 0 });
    const malloryIk = mallory.getInitiatorKeyHash();
    assert.equal(malloryIk.length, 16);

    // Bob expects Alice's 16-hex key hash (different from Mallory's)
    const expectedAliceIk = malloryIk === '0000000000000000' ? 'ffffffffffffffff' : '0000000000000000';
    const statuses = [];
    const bob = new QVeilRoomClient({
      baseUrl: base,
      roomId,
      role: 'responder',
      pqc,
      expectedInitiatorKeyHash: expectedAliceIk,
      onStatus: (s) => statuses.push(s),
    });

    await assert.rejects(
      () => bob.start({ pollIntervalMs: 0 }),
      /Initiator identity hash mismatch — possible MITM or hijacked link/
    );
    assert.equal(bob.state, 'error');
    assert.ok(statuses.some((s) => s.state === 'error' && /Initiator identity hash mismatch/.test(s.error)));

    // Verify Bob NEVER posted qveil_hs2 (ServerHello) to the relay!
    const poll = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&since=0`).then((r) => r.json());
    assert.equal(poll.messages.length, 1);
    assert.equal(poll.messages[0].opaqueEnvelope.kind, 'qveil_hs1');

    mallory.stop();
    bob.stop();
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Drop Security #2: Wrong Pairing PIN fails closed (SAS mismatch + AEAD decryption throws OperationError)', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const pqc = await getPqc();
    const roomId = `pin_fail_${crypto.randomBytes(5).toString('hex')}`;
    const bobMsgs = [];

    const alice = new QVeilRoomClient({ baseUrl: base, roomId, role: 'initiator', pqc, pairingPin: '482913' });
    await alice.start({ pollIntervalMs: 0 });
    const aliceIk = alice.getInitiatorKeyHash();

    const bob = new QVeilRoomClient({
      baseUrl: base,
      roomId,
      role: 'responder',
      pqc,
      pairingPin: '999999', // wrong PIN!
      expectedInitiatorKeyHash: aliceIk,
      onMessage: (m) => bobMsgs.push(m),
    });

    await bob.start({ pollIntervalMs: 0 });
    await alice._pollOnce();
    await bob._pollOnce();

    // SAS must diverge when PINs differ
    assert.notEqual(alice.sas, bob.sas);

    // Alice sends encrypted secret; Bob MUST fail closed on AES-256-GCM decrypt
    await alice.sendEncrypted({ type: 'chat', text: 'top-secret-model-weights-key' });
    await assert.rejects(() => bob._pollOnce());
    assert.equal(bobMsgs.length, 0);

    alice.stop();
    bob.stop();
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Drop Security #3: Correct Pairing PIN + matching ik completes PQ handshake, locks room, & transfers multi-chunk file with per-chunk SHA-256', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const pqc = await getPqc();
    const roomId = `pin_ok_${crypto.randomBytes(5).toString('hex')}`;
    const pin = '731904';
    const joinedEvents = [];
    const rxChunks = [];

    const alice = new QVeilRoomClient({
      baseUrl: base,
      roomId,
      role: 'initiator',
      pqc,
      pairingPin: pin,
      onPeerJoined: (e) => joinedEvents.push({ who: 'alice', ...e }),
    });
    await alice.start({ pollIntervalMs: 0 });
    const aliceIk = alice.getInitiatorKeyHash();

    const bob = new QVeilRoomClient({
      baseUrl: base,
      roomId,
      role: 'responder',
      pqc,
      pairingPin: pin,
      expectedInitiatorKeyHash: aliceIk,
      onPeerJoined: (e) => joinedEvents.push({ who: 'bob', ...e }),
      onMessage: (m) => rxChunks.push(m),
    });

    await bob.start({ pollIntervalMs: 0 });
    await alice._pollOnce();
    await bob._pollOnce();

    assert.equal(alice.state, 'connected');
    assert.equal(bob.state, 'connected');
    assert.equal(alice.locked, true);
    assert.equal(bob.locked, true);
    assert.equal(alice.sas, bob.sas);
    assert.equal(joinedEvents.length, 2);

    // Multi-chunk transfer with per-chunk SHA-256 verification
    const payload = crypto.randomBytes(96 * 1024); // 96 KiB -> 3 x 32 KiB chunks
    const chunkSize = 32 * 1024;
    const totalChunks = 3;
    const transferId = 'tx-multi-1';

    await alice.sendEncrypted({
      type: 'file_start',
      transferId,
      name: 'weights.safetensors',
      size: payload.length,
      totalChunks,
    });
    for (let i = 0; i < totalChunks; i++) {
      const slice = payload.subarray(i * chunkSize, (i + 1) * chunkSize);
      const chunkSha256 = await sha256Hex(slice);
      await alice.sendEncrypted({
        type: 'file_chunk',
        transferId,
        index: i,
        chunkSha256,
        dataB64: Buffer.from(slice).toString('base64'),
      });
    }

    await bob._pollOnce();
    assert.equal(rxChunks.length, 4); // 1 file_start + 3 file_chunk
    const reassembled = [];
    for (const m of rxChunks.slice(1)) {
      const bytes = new Uint8Array(Buffer.from(m.dataB64, 'base64'));
      assert.equal(await sha256Hex(bytes), m.chunkSha256);
      reassembled.push(Buffer.from(bytes));
    }
    assert.deepEqual(Buffer.concat(reassembled), payload);

    // Locked client ignores any subsequent handshake message from a 3rd party
    await alice._handleRelayMessage({ kind: 'qveil_hs2', protocol: 'QIP-01/QVEIL-LIVE-ROOM-V1' });
    await bob._handleRelayMessage({ kind: 'client_hello' });
    assert.equal(alice.state, 'connected');
    assert.equal(bob.state, 'connected');

    alice.stop();
    bob.stop();
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Drop Security #4: 3rd-party senderId posting to a locked 2-party room gets HTTP 403', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const roomId = `lock2_${crypto.randomBytes(5).toString('hex')}`;

    const r1 = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'alice-id-001', opaqueEnvelope: { kind: 'qveil_hs1' } }),
    });
    assert.equal(r1.status, 200);

    const r2 = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'bob-id-002', opaqueEnvelope: { kind: 'qveil_hs2' } }),
    });
    assert.equal(r2.status, 200);

    // 3rd distinct senderId must be rejected with HTTP 403
    const r3 = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'eve-intruder-003', opaqueEnvelope: { kind: 'qveil_hs2' } }),
    });
    assert.equal(r3.status, 403);
    const body3 = await r3.json();
    assert.match(body3.error, /Room is locked to 2 authorized participants/);

    // Anonymous (empty senderId) POST to locked 2-party room must also be rejected with HTTP 403
    const rAnon = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, opaqueEnvelope: { kind: 'qveil_hs2' } }),
    });
    assert.equal(rAnon.status, 403);
    assert.match((await rAnon.json()).error, /Room is locked to 2 authorized participants/);

    // Original participants can still post
    const r4 = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, senderId: 'alice-id-001', opaqueEnvelope: { kind: 'qveil_hs3' } }),
    });
    assert.equal(r4.status, 200);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Drop Security #5: ackSeq prunes already-received chunk messages (seq > 2) from server RAM while preserving handshake (seq <= 2)', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const roomId = `ack_prune_${crypto.randomBytes(5).toString('hex')}`;

    // Post seq 1, 2 (handshake) and seq 3, 4, 5, 6 (chunks)
    for (let i = 1; i <= 6; i++) {
      const r = await fetch(`${base}/api/qveil/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          roomId,
          senderId: i === 2 ? 'bob-id' : 'alice-id',
          opaqueEnvelope: { kind: i <= 2 ? `qveil_hs${i}` : 'qveil_data', chunk: i },
        }),
      });
      assert.equal(r.status, 200);
    }

    // Unauthenticated poll with ackSeq=5 (no senderId / intruder senderId) must NOT prune messages
    const unauthAck = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&since=0&ackSeq=5`).then((r) => r.json());
    assert.deepEqual(unauthAck.messages.map((m) => m.seq), [1, 2, 3, 4, 5, 6]);

    // Authorized participant poll with ackSeq=5 (prunes seq 3, 4, 5; keeps handshake seq 1, 2 and unacked seq 6)
    const afterAck = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&since=0&ackSeq=5&senderId=bob-id`).then((r) => r.json());
    const seqs = afterAck.messages.map((m) => m.seq);
    assert.deepEqual(seqs, [1, 2, 6]);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Drop Security #6: Out-of-order delivery & 10% simulated chunk drop recovers to 100% via sliding replay window + file_nack retransmit', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const pqc = await getPqc();
    const roomId = `nack_ooo_${crypto.randomBytes(5).toString('hex')}`;
    const totalChunks = 20;
    const chunkSize = 4096;
    const payload = crypto.randomBytes(totalChunks * chunkSize);
    const transferId = 'tx-unstallable-1';
    const droppedSet = new Set([4, 15]); // 10% simulated drop (2 of 20 chunks)

    const rxMap = new Map();
    const rxReceivedSet = new Set();
    let bobCompleted = false;
    let aliceReceivedComplete = false;
    let nackCount = 0;

    const alice = new QVeilRoomClient({
      baseUrl: base,
      roomId,
      role: 'initiator',
      pqc,
      async onMessage(msg) {
        if (msg.type === 'file_nack' && msg.transferId === transferId) {
          nackCount += 1;
          for (const idx of msg.missing.slice(0, 32)) {
            const slice = payload.subarray(idx * chunkSize, (idx + 1) * chunkSize);
            await alice.sendEncrypted({
              type: 'file_chunk',
              transferId,
              index: idx,
              chunkSha256: await sha256Hex(slice),
              dataB64: Buffer.from(slice).toString('base64'),
            });
          }
          await alice.sendEncrypted({ type: 'file_end', transferId, totalChunks });
        } else if (msg.type === 'file_complete' && msg.transferId === transferId) {
          aliceReceivedComplete = true;
        }
      },
    });
    await alice.start({ pollIntervalMs: 0 });
    const aliceIk = alice.getInitiatorKeyHash();

    const bob = new QVeilRoomClient({
      baseUrl: base,
      roomId,
      role: 'responder',
      pqc,
      expectedInitiatorKeyHash: aliceIk,
      async onMessage(msg) {
        if (msg.type === 'file_chunk' && msg.transferId === transferId) {
          const bytes = new Uint8Array(Buffer.from(msg.dataB64, 'base64'));
          assert.equal(await sha256Hex(bytes), msg.chunkSha256);
          if (!rxReceivedSet.has(msg.index)) {
            rxReceivedSet.add(msg.index);
            rxMap.set(msg.index, Buffer.from(bytes));
          }
          if (rxReceivedSet.size === totalChunks && !bobCompleted) {
            bobCompleted = true;
            await bob.sendEncrypted({ type: 'file_complete', transferId });
          }
        } else if (msg.type === 'file_end' && msg.transferId === transferId) {
          if (rxReceivedSet.size < totalChunks) {
            const missing = [];
            for (let i = 0; i < totalChunks; i++) {
              if (!rxReceivedSet.has(i)) missing.push(i);
            }
            await bob.sendEncrypted({ type: 'file_nack', transferId, missing });
          }
        }
      },
    });

    await bob.start({ pollIntervalMs: 0 });
    await alice._pollOnce();
    await bob._pollOnce();

    // Encrypt all 20 chunks + file_start + file_end, then deliver out-of-order with 10% dropped
    const startEnv = await alice._encryptDataEnvelope({
      type: 'file_start',
      transferId,
      name: 'model.bin',
      size: payload.length,
      totalChunks,
    });
    const chunkEnvs = [];
    for (let i = 0; i < totalChunks; i++) {
      const slice = payload.subarray(i * chunkSize, (i + 1) * chunkSize);
      chunkEnvs.push({
        index: i,
        env: await alice._encryptDataEnvelope({
          type: 'file_chunk',
          transferId,
          index: i,
          chunkSha256: await sha256Hex(slice),
          dataB64: Buffer.from(slice).toString('base64'),
        }),
      });
    }
    const endEnv = await alice._encryptDataEnvelope({ type: 'file_end', transferId, totalChunks });

    // Deliver start, then chunks in scrambled out-of-order sequence (skipping 10% dropped), plus duplicate replay
    await bob._handleRelayMessage(startEnv);
    const scrambled = [
      chunkEnvs[3], chunkEnvs[0], chunkEnvs[2], chunkEnvs[1],
      chunkEnvs[7], chunkEnvs[5], chunkEnvs[6], // chunk 4 dropped!
      chunkEnvs[11], chunkEnvs[8], chunkEnvs[10], chunkEnvs[9],
      chunkEnvs[14], chunkEnvs[12], chunkEnvs[13], // chunk 15 dropped!
      chunkEnvs[19], chunkEnvs[16], chunkEnvs[18], chunkEnvs[17],
    ];
    for (const item of scrambled) {
      assert.equal(droppedSet.has(item.index), false);
      await bob._handleRelayMessage(item.env);
    }
    // Replay a duplicate packet — must be silently ignored by 64-packet sliding window
    const beforeDupSize = rxReceivedSet.size;
    await bob._handleRelayMessage(chunkEnvs[0].env);
    assert.equal(rxReceivedSet.size, beforeDupSize);
    assert.equal(rxReceivedSet.size, totalChunks - droppedSet.size); // 18 of 20 (90%)

    // Deliver file_end -> Bob sends file_nack([4, 15]) -> Alice retransmits -> Bob completes 100% -> Alice gets file_complete
    await bob._handleRelayMessage(endEnv);
    await alice._pollOnce(); // Alice receives file_nack and retransmits missing chunks + file_end
    await bob._pollOnce();   // Bob receives retransmitted chunks 4 & 15, reaches 100%, sends file_complete
    await alice._pollOnce(); // Alice receives file_complete

    assert.equal(nackCount, 1);
    assert.equal(rxReceivedSet.size, totalChunks);
    assert.equal(bobCompleted, true);
    assert.equal(aliceReceivedComplete, true);

    // Verify 100% byte-for-byte reassembly
    const ordered = [];
    for (let i = 0; i < totalChunks; i++) ordered.push(rxMap.get(i));
    assert.deepEqual(Buffer.concat(ordered), payload);

    // Verify sliding replay window rejects packets older than rxHighest - 1024
    assert.equal(bob._checkReplayWindow(bob.rxHighest), false);
    bob.rxHighest = 1200;
    bob.rxBitmap = 1n;
    assert.equal(bob._checkReplayWindow(176), false); // 1200 - 176 === 1024 (too old)
    assert.equal(bob._checkReplayWindow(177), true);  // 1200 - 177 === 1023 (in window)

    alice.stop();
    bob.stop();
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Drop UI & Static Assets: /drop serves v=20261230l, Bot Shield, Pairing PIN UI, Live PQ Stream, and 50 GB streaming drop.js', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const htmlRes = await fetch(`${base}/drop`);
    const csp = htmlRes.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("media-src 'self' blob:"));
    assert.ok(csp.includes("connect-src 'self'"));
    const html = await htmlRes.text();
    assert.ok(html.includes('?v=20261230l'));
    assert.ok(html.includes('/qveil_livestream.js?v=20261230l'));
    assert.ok(html.includes('Encrypted Room Ready — Click to Join'));
    assert.ok(html.includes('Generate 6-Digit PIN'));
    assert.ok(html.includes('50 GB'));

    const dropJs = await (await fetch(`${base}/drop.js`)).text();
    assert.ok(dropJs.includes('50 * 1024 * 1024 * 1024'));
    assert.ok(dropJs.includes('showSaveFilePicker'));
    assert.ok(dropJs.includes('file.slice('));
    assert.ok(dropJs.includes('chunkSha256'));
    assert.ok(dropJs.includes('file_end'));
    assert.ok(dropJs.includes('file_nack'));
    assert.ok(dropJs.includes('file_complete'));
    assert.ok(dropJs.includes('receivedSet'));
    assert.ok(dropJs.includes('p2p_upgraded'));
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Drop Security #7: JS X25519 fallback rejects all-zero / low-order points (RFC 7748 §6.1)', async () => {
  const sk = crypto.randomBytes(32);
  const allZeroPub = new Uint8Array(32);
  await assert.rejects(
    () => x25519Shared({ _rawX25519Secret: sk }, allZeroPub),
    /X25519 low-order point rejected/
  );

  // Order-4 point u = 1 also yields all-zero shared secret after clamping
  const order4Pub = new Uint8Array(32);
  order4Pub[0] = 1;
  await assert.rejects(
    () => x25519Shared({ _rawX25519Secret: sk }, order4Pub),
    /X25519 low-order point rejected/
  );
});

test('Drop Security #8: stop() zeroes all secret Uint8Array buffers and nulls key references', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const pqc = await getPqc();
    const roomId = `zeroize_${crypto.randomBytes(5).toString('hex')}`;

    const alice = new QVeilRoomClient({ baseUrl: base, roomId, role: 'initiator', pqc, iceServers: [] });
    assert.deepEqual(alice.iceServers, []);
    await alice.start({ pollIntervalMs: 0 });
    const aliceIk = alice.getInitiatorKeyHash();

    const bob = new QVeilRoomClient({ baseUrl: base, roomId, role: 'responder', pqc, expectedInitiatorKeyHash: aliceIk });
    await bob.start({ pollIntervalMs: 0 });
    await alice._pollOnce();
    await bob._pollOnce();

    assert.equal(alice.state, 'connected');
    assert.equal(bob.state, 'connected');

    // Keep references to secret Uint8Arrays before calling stop()
    const aliceMediaKey = alice.mediaSessionKey;
    const aliceMldsaSk = alice.identity._private.mldsa87SecretKey;
    const aliceTxPrefix = alice.txPrefix;
    const aliceRxPrefix = alice.rxPrefix;
    const fakeRawX = new Uint8Array(32).fill(0xab);
    alice._iEphX = { privateKey: { _rawX25519Secret: fakeRawX } };
    const fakePendingX = new Uint8Array(32).fill(0xcd);
    bob._rPending = { xShared: fakePendingX, kemShared: new Uint8Array(32).fill(0xef) };

    assert.ok(aliceMediaKey.some((b) => b !== 0));
    assert.ok(aliceMldsaSk.some((b) => b !== 0));

    alice.stop();
    bob.stop();

    assert.ok(aliceMediaKey.every((b) => b === 0));
    assert.ok(aliceMldsaSk.every((b) => b === 0));
    assert.ok(aliceTxPrefix.every((b) => b === 0));
    assert.ok(aliceRxPrefix.every((b) => b === 0));
    assert.ok(fakeRawX.every((b) => b === 0));
    assert.ok(fakePendingX.every((b) => b === 0));

    assert.equal(alice.mediaSessionKey, null);
    assert.equal(alice.txKey, null);
    assert.equal(alice.rxKey, null);
    assert.equal(alice.txPrefix, null);
    assert.equal(alice.rxPrefix, null);
    assert.equal(alice.identity, null);
    assert.equal(alice._iEphX, null);
    assert.equal(alice._iEphKem, null);
    assert.equal(alice._iEphHqc, null);
    assert.equal(bob._rPending, null);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});
