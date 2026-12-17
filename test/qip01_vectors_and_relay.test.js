'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { createWorkbenchServer } = require('../server');
const { loadMoonlabPqcWasm } = require('../public/moonlab_pqc_wasm');
const { generateScopedIdentity, establishBrowserQip01Pair } = require('../public/qip01_browser');
const { QVeilRoomClient } = require('../public/qveil_room');

test('QIP-01 Deterministic Wire Test Vectors match Moonlab 69 KB WASM bit-for-bit', async () => {
  const vectors = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'vectors', 'qip01_test_vectors.json'), 'utf8'));
  const wasmBytes = new Uint8Array(fs.readFileSync(path.join(__dirname, '..', 'public', 'wasm', 'moonlab_pqc.wasm')));
  assert.equal(crypto.createHash('sha256').update(wasmBytes).digest('hex'), vectors.wasmModuleSha256);

  const pqc = await loadMoonlabPqcWasm(wasmBytes);
  const msg = new TextEncoder().encode(vectors.sha3_256.inputUtf8);
  assert.equal(Buffer.from(pqc.sha3_256(msg)).toString('hex'), vectors.sha3_256.digestHex);

  const d = new Uint8Array(Buffer.from(vectors.mlkem1024.dHex, 'hex'));
  const z = new Uint8Array(Buffer.from(vectors.mlkem1024.zHex, 'hex'));
  const m = new Uint8Array(Buffer.from(vectors.mlkem1024.mHex, 'hex'));
  const kem = pqc.mlkem1024Keygen(d, z);
  assert.equal(crypto.createHash('sha256').update(kem.publicKey).digest('hex'), vectors.mlkem1024.publicKeySha256);
  const enc = pqc.mlkem1024Encaps(kem.publicKey, m);
  assert.equal(crypto.createHash('sha256').update(enc.ciphertext).digest('hex'), vectors.mlkem1024.ciphertextSha256);
  assert.equal(Buffer.from(enc.sharedSecret).toString('hex'), vectors.mlkem1024.sharedSecretHex);

  const xi = new Uint8Array(Buffer.from(vectors.mldsa87.xiHex, 'hex'));
  const rnd = new Uint8Array(Buffer.from(vectors.mldsa87.rndHex, 'hex'));
  const dsa = pqc.mldsa87Keygen(xi);
  assert.equal(crypto.createHash('sha256').update(dsa.publicKey).digest('hex'), vectors.mldsa87.publicKeySha256);
  const sig = pqc.mldsa87Sign(dsa.secretKey, msg, rnd);
  assert.equal(crypto.createHash('sha256').update(sig).digest('hex'), vectors.mldsa87.signatureSha256);
  assert.equal(pqc.mldsa87Verify(dsa.publicKey, msg, sig), true);
});

test('Live Zero-Knowledge Q-Veil Browser Relay API: two peers exchange E2E PQ-encrypted frames via /api/qveil/relay & /poll', async () => {
  const srv = createWorkbenchServer();
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    const wasmBytes = new Uint8Array(await (await fetch(`${base}/wasm/moonlab_pqc.wasm`)).arrayBuffer());
    const pqc = await loadMoonlabPqcWasm(wasmBytes);
    const alice = await generateScopedIdentity(pqc, 'ephemeral_client');
    const bob = await generateScopedIdentity(pqc, 'ephemeral_client');
    const { initiatorSession: aliceSess, responderSession: bobSess } = await establishBrowserQip01Pair(pqc, alice, bob);

    const roomId = `qveil_${crypto.randomBytes(6).toString('hex')}`;
    const encFrame = await aliceSess.encryptJson({ text: 'hello-over-zero-knowledge-qveil-relay', v: 1 });

    // Alice posts ONLY opaque ciphertext to relay
    const postRes = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId, opaqueEnvelope: encFrame }),
    }).then((r) => r.json());
    assert.equal(postRes.accepted, true);
    assert.equal(postRes.seq, 1);

    // Bob polls opaque ciphertext and decrypts locally with E2E session key
    const pollRes = await fetch(`${base}/api/qveil/poll?roomId=${roomId}&since=0`).then((r) => r.json());
    assert.equal(pollRes.messages.length, 1);
    const decrypted = await bobSess.decryptJson(pollRes.messages[0].opaqueEnvelope);
    assert.deepEqual(decrypted, { text: 'hello-over-zero-knowledge-qveil-relay', v: 1 });
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});

test('Live 2-Device QVeilRoomClient: Initiator & Responder complete 3-msg PQ handshake over HTTP relay and exchange encrypted messages', async () => {
  const srv = createWorkbenchServer();
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    const wasmBytes = new Uint8Array(await (await fetch(`${base}/wasm/moonlab_pqc.wasm`)).arrayBuffer());
    const pqc = await loadMoonlabPqcWasm(wasmBytes);
    const roomId = `live_2dev_${crypto.randomBytes(5).toString('hex')}`;
    const receivedByBob = [];
    const receivedByAlice = [];

    const alice = new QVeilRoomClient({ baseUrl: base, roomId, role: 'initiator', pqc, onMessage: (m) => receivedByAlice.push(m) });
    const bob = new QVeilRoomClient({ baseUrl: base, roomId, role: 'responder', pqc, onMessage: (m) => receivedByBob.push(m) });

    await alice.start({ pollIntervalMs: 0 });
    await bob.start({ pollIntervalMs: 0 }); // Bob receives hs1, posts hs2
    await alice._pollOnce(); // Alice receives hs2, verifies Responder ML-DSA-87, posts hs3, connects
    await bob._pollOnce(); // Bob receives hs3, verifies Initiator ML-DSA-87, connects

    assert.equal(alice.state, 'connected');
    assert.equal(bob.state, 'connected');
    assert.equal(alice.transcriptHashHex, bob.transcriptHashHex);

    await alice.sendEncrypted({ type: 'chat', text: 'pq-hello-from-alice' });
    await bob._pollOnce();
    assert.deepEqual(receivedByBob, [{ type: 'chat', text: 'pq-hello-from-alice' }]);

    await bob.sendEncrypted({ type: 'chat', text: 'pq-ack-from-bob' });
    await alice._pollOnce();
    assert.deepEqual(receivedByAlice, [{ type: 'chat', text: 'pq-ack-from-bob' }]);

    alice.stop();
    bob.stop();
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});
