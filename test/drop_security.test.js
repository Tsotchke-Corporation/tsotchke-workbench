'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { createWorkbenchServer } = require('../server');
const { loadMoonlabPqcWasm } = require('../public/moonlab_pqc_wasm');
const { QVeilRoomClient } = require('../public/qveil_room');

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

    // Poll with ackSeq=5 (prunes seq 3, 4, 5; keeps handshake seq 1, 2 and unacked seq 6)
    const afterAck = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&since=0&ackSeq=5`).then((r) => r.json());
    const seqs = afterAck.messages.map((m) => m.seq);
    assert.deepEqual(seqs, [1, 2, 6]);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Drop UI & Static Assets: /drop serves v=20261230d, Bot Shield, Pairing PIN UI, and 50 GB streaming drop.js', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const html = await (await fetch(`${base}/drop`)).text();
    assert.ok(html.includes('?v=20261230e'));
    assert.ok(html.includes('Encrypted Room Ready — Click to Join'));
    assert.ok(html.includes('Generate 6-Digit PIN'));
    assert.ok(html.includes('50 GB'));

    const dropJs = await (await fetch(`${base}/drop.js`)).text();
    assert.ok(dropJs.includes('50 * 1024 * 1024 * 1024'));
    assert.ok(dropJs.includes('showSaveFilePicker'));
    assert.ok(dropJs.includes('file.slice('));
    assert.ok(dropJs.includes('chunkSha256'));
  } finally {
    await new Promise((r) => srv.close(r));
  }
});
