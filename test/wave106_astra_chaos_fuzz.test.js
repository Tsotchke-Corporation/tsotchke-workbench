'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');

const {
  createWorkbenchServer,
  QVEIL_ROOMS,
  QVEIL_MAX_ROOMS_PER_IP,
  QVEIL_MAX_BYTES_PER_ROOM,
  deleteQveilRoom,
  isValidAgentCert,
} = require('../server');
const { loadMoonlabPqcWasm } = require('../public/moonlab_pqc_wasm');
const { QVeilRoomClient, x25519Shared } = require('../public/qveil_room');
const {
  FRAME_MAGIC,
  HEADER_BYTES,
  deriveMediaEpochKey,
  peekMediaFrameHeader,
  encryptMediaFrame,
  decryptMediaFrame,
  QVeilLivestreamController,
} = require('../public/qveil_livestream');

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

function fromHex(hex) {
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

// ============================================================================
// FUZZ #1: 1,200+ Mutated / Truncated / Overflow Binary Media Frames
// ============================================================================
test('Astra Fuzz #1: 1,200+ mutated, truncated, overflow, and random binary frames fail closed with 0 unhandled exceptions', async () => {
  const pqRawKey = new Uint8Array(crypto.randomBytes(32));
  const streamId = 'ls-initiator-fuzz0123456789ab';
  const epoch = 7;
  const frameSeq = 1337;
  const { mediaKey, ivPrefix } = await deriveMediaEpochKey(pqRawKey, epoch, streamId);

  const plain = new Uint8Array(crypto.randomBytes(96));
  const validFrame = await encryptMediaFrame(mediaKey, ivPrefix, epoch, frameSeq, plain, streamId);

  // Sanity check: valid frame decrypts cleanly
  const ok = await decryptMediaFrame(mediaKey, ivPrefix, validFrame, epoch, streamId);
  assert.equal(ok.epoch, epoch);
  assert.equal(ok.frameSeq, frameSeq);
  assert.deepEqual(Buffer.from(ok.plainBytes), Buffer.from(plain));

  let totalFuzzCases = 0;
  let rejectedCount = 0;

  // 1) 400 random garbage buffers of lengths 0..128
  for (let i = 0; i < 400; i++) {
    const len = i < 129 ? i : crypto.randomInt(0, 129);
    const junk = new Uint8Array(crypto.randomBytes(len));
    totalFuzzCases += 1;
    // peekMediaFrameHeader must never crash with unhandled exception
    try {
      const hdr = peekMediaFrameHeader(junk);
      assert.equal(hdr.magic, FRAME_MAGIC);
      assert.ok(junk.length >= HEADER_BYTES + 16);
    } catch (err) {
      assert.ok(err instanceof Error);
    }
    // decryptMediaFrame MUST reject 100% of random junk
    await assert.rejects(() => decryptMediaFrame(mediaKey, ivPrefix, junk, epoch, streamId));
    rejectedCount += 1;
  }

  // 2) Every possible truncation length (0 .. validFrame.length - 1)
  for (let len = 0; len < validFrame.length; len++) {
    const truncated = validFrame.subarray(0, len);
    totalFuzzCases += 1;
    await assert.rejects(() => decryptMediaFrame(mediaKey, ivPrefix, truncated, epoch, streamId));
    rejectedCount += 1;
  }

  // 3) Overflow / appended trailing bytes (1..32 extra bytes)
  for (let extra = 1; extra <= 32; extra++) {
    const extended = new Uint8Array(validFrame.length + extra);
    extended.set(validFrame, 0);
    extended.set(crypto.randomBytes(extra), validFrame.length);
    totalFuzzCases += 1;
    await assert.rejects(() => decryptMediaFrame(mediaKey, ivPrefix, extended, epoch, streamId));
    rejectedCount += 1;
  }

  // 4) Wrong magic byte (all 254 invalid magic values; 0x56=standard, 0x57=stealth/padded)
  for (let b = 0; b < 256; b++) {
    if (b === FRAME_MAGIC || b === 0x57) continue;
    const mutated = new Uint8Array(validFrame);
    mutated[0] = b;
    totalFuzzCases += 1;
    assert.throws(() => peekMediaFrameHeader(mutated), /Invalid media frame magic/);
    await assert.rejects(() => decryptMediaFrame(mediaKey, ivPrefix, mutated, epoch, streamId), /bad magic/);
    rejectedCount += 1;
  }
  // Flipping 0x56 -> 0x57 still fails AEAD authentication (magic byte is bound in AAD)
  {
    const crossMagic = new Uint8Array(validFrame);
    crossMagic[0] = 0x57;
    totalFuzzCases += 1;
    await assert.rejects(() => decryptMediaFrame(mediaKey, ivPrefix, crossMagic, epoch, streamId));
    rejectedCount += 1;
  }

  // 5) Single-byte & multi-byte bit-flip mutations across every offset (header, epoch, seq, IV, ciphertext, GCM tag)
  for (let i = 0; i < 400; i++) {
    const mutated = new Uint8Array(validFrame);
    const flips = 1 + (i % 4);
    for (let f = 0; f < flips; f++) {
      const pos = (i + f * 17) % mutated.length;
      const mask = 1 << ((i + f) % 8);
      mutated[pos] ^= mask;
    }
    // Ensure we actually changed at least one byte
    if (Buffer.compare(mutated, validFrame) === 0) {
      mutated[HEADER_BYTES] ^= 0x01;
    }
    totalFuzzCases += 1;
    await assert.rejects(() => decryptMediaFrame(mediaKey, ivPrefix, mutated, undefined, streamId));
    rejectedCount += 1;
  }

  // 6) Wrong streamId variations (AAD binding)
  const wrongStreamIds = [
    'default',
    '',
    'ls-initiator-fuzz0123456789ac',
    streamId.toUpperCase(),
    streamId + '\x00',
    streamId + ' ',
    ' ' + streamId,
    'ls-responder-fuzz0123456789ab',
  ];
  for (const badId of wrongStreamIds) {
    totalFuzzCases += 1;
    await assert.rejects(() => decryptMediaFrame(mediaKey, ivPrefix, validFrame, epoch, badId));
    rejectedCount += 1;
  }

  // 7) Invalid input types -> clean TypeError
  for (const badInput of [null, undefined, {}, 'not-bytes', 12345, []]) {
    totalFuzzCases += 1;
    assert.throws(() => peekMediaFrameHeader(badInput), TypeError);
    await assert.rejects(() => decryptMediaFrame(mediaKey, ivPrefix, badInput, epoch, streamId), TypeError);
    rejectedCount += 1;
  }

  assert.ok(totalFuzzCases >= 1200, `Expected >= 1200 fuzz cases, ran ${totalFuzzCases}`);
  assert.equal(rejectedCount, totalFuzzCases, '100% of tampered/fuzzed frames MUST be rejected');
});

// ============================================================================
// FUZZ #2: All 8 RFC 7748 Low-Order X25519 Points + 50-Keypair Native Interop
// ============================================================================
test('Astra Fuzz #2: All RFC 7748 low-order X25519 points rejected + 50-keypair bit-exact interop with Node native crypto.diffieHellman', async () => {
  const sk = new Uint8Array(crypto.randomBytes(32));

  // All 8 canonical Curve25519 low-order points (RFC 7748 §6.1 / §7) + high-bit-masked variants
  const lowOrderHexPoints = [
    // 0 (order 1)
    '0000000000000000000000000000000000000000000000000000000000000000',
    // 1 (order 4)
    '0100000000000000000000000000000000000000000000000000000000000000',
    // 325606250916557431795983626356110631294008115727848805560023387167927233504 (order 8)
    'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
    // 39382357235489614581723060781553021112529911719440698176882885853963445705823 (order 8)
    '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
    // p - 1 = 2^255 - 20 (order 2)
    'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    // p = 2^255 - 19 (equiv to 0 mod p)
    'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    // p + 1 = 2^255 - 18 (equiv to 1 mod p)
    'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    // High-bit set variants (bit 255 masked by RFC 7748)
    '0000000000000000000000000000000000000000000000000000000000000080',
    '0100000000000000000000000000000000000000000000000000000000000080',
    'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
    'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
    'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  ];

  for (const hex of lowOrderHexPoints) {
    const pt = fromHex(hex);
    assert.equal(pt.length, 32);
    await assert.rejects(
      () => x25519Shared({ _rawX25519Secret: sk }, pt),
      /X25519 low-order point rejected/,
      `Low-order point ${hex} was NOT rejected!`
    );
  }

  // 50 random X25519 keypairs cross-checked bit-for-bit against Node's native OpenSSL crypto.diffieHellman
  for (let i = 0; i < 50; i++) {
    const alice = crypto.generateKeyPairSync('x25519');
    const bob = crypto.generateKeyPairSync('x25519');

    const nativeShared = crypto.diffieHellman({
      privateKey: alice.privateKey,
      publicKey: bob.publicKey,
    });

    // Extract raw 32-byte private scalars (last 32 bytes of PKCS8 DER) and raw 32-byte public keys (last 32 bytes of SPKI DER)
    const alicePrivDer = alice.privateKey.export({ format: 'der', type: 'pkcs8' });
    const bobPrivDer = bob.privateKey.export({ format: 'der', type: 'pkcs8' });
    const alicePubDer = alice.publicKey.export({ format: 'der', type: 'spki' });
    const bobPubDer = bob.publicKey.export({ format: 'der', type: 'spki' });

    const alicePrivRaw = new Uint8Array(alicePrivDer.subarray(alicePrivDer.length - 32));
    const bobPrivRaw = new Uint8Array(bobPrivDer.subarray(bobPrivDer.length - 32));
    const alicePubRaw = new Uint8Array(alicePubDer.subarray(alicePubDer.length - 32));
    const bobPubRaw = new Uint8Array(bobPubDer.subarray(bobPubDer.length - 32));

    const jsSharedAB = await x25519Shared({ _rawX25519Secret: alicePrivRaw }, bobPubRaw);
    const jsSharedBA = await x25519Shared({ _rawX25519Secret: bobPrivRaw }, alicePubRaw);

    assert.deepEqual(Buffer.from(jsSharedAB), nativeShared, `Pair #${i} Alice->Bob mismatch with native X25519`);
    assert.deepEqual(Buffer.from(jsSharedBA), nativeShared, `Pair #${i} Bob->Alice mismatch with native X25519`);
  }
});

// ============================================================================
// CHAOS #3: Rapid Livestream Restart + Dual-Peer Simultaneous Broadcast
// ============================================================================
test('Astra Chaos #3: Rapid 3x livestream restart (distinct streamIds/IVs at epoch=0,seq=0) + dual-peer simultaneous broadcast', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  let aliceLive = null;
  let bobLive = null;
  let alice = null;
  let bob = null;
  try {
    const pqc = await getPqc();
    const roomId = `chaos_dual_${crypto.randomBytes(5).toString('hex')}`;

    const aliceRxFrames = [];
    const bobRxFrames = [];

    alice = new QVeilRoomClient({
      baseUrl: base,
      roomId,
      role: 'initiator',
      pqc,
      async onBinaryMessage(meta, payloadBytes) {
        if (meta && meta.type === 'live_media' && aliceLive) {
          await aliceLive.handleBinaryMessage(meta, payloadBytes);
        }
      },
      async onMessage(msg) {
        if (msg && (msg.type === 'live_start' || msg.type === 'live_stop' || msg.type === 'live_ratchet') && aliceLive) {
          await aliceLive.handleControlMessage(msg);
        }
      },
    });
    await alice.start({ pollIntervalMs: 0 });
    const aliceIk = alice.getInitiatorKeyHash();

    bob = new QVeilRoomClient({
      baseUrl: base,
      roomId,
      role: 'responder',
      pqc,
      expectedInitiatorKeyHash: aliceIk,
      async onBinaryMessage(meta, payloadBytes) {
        if (meta && meta.type === 'live_media' && bobLive) {
          await bobLive.handleBinaryMessage(meta, payloadBytes);
        }
      },
      async onMessage(msg) {
        if (msg && (msg.type === 'live_start' || msg.type === 'live_stop' || msg.type === 'live_ratchet') && bobLive) {
          await bobLive.handleControlMessage(msg);
        }
      },
    });

    await bob.start({ pollIntervalMs: 0 });
    await alice._pollOnce();
    await bob._pollOnce();

    assert.equal(alice.state, 'connected');
    assert.equal(bob.state, 'connected');
    assert.equal(alice.sas, bob.sas);

    aliceLive = new QVeilLivestreamController({
      roomClient: alice,
      epochRotationMs: 0,
      onDecryptedFrame: (f) => aliceRxFrames.push(f),
    });
    bobLive = new QVeilLivestreamController({
      roomClient: bob,
      epochRotationMs: 0,
      onDecryptedFrame: (f) => bobRxFrames.push(f),
    });

    // Identical plaintext sent by Alice at epoch=0, seq=0 across 3 rapid restarts
    const identicalPlain = new Uint8Array(Buffer.from('IDENTICAL-KEYFRAME-PAYLOAD-AT-EPOCH-0-SEQ-0-'.repeat(16)));
    const aliceStreamIds = [];
    const aliceInitFrames = [];
    const aliceInitIvs = [];
    const bobSentPayloads = [];

    // Bob starts streaming simultaneously right away
    const bobInit = new Uint8Array(crypto.randomBytes(512));
    bobSentPayloads.push(bobInit);
    const bobSent0 = await bobLive.sendLiveChunk(bobInit, { mode: 'camera' });
    assert.equal(bobSent0.meta.epoch, 0);
    assert.equal(bobSent0.meta.seq, 0);

    for (let restart = 0; restart < 3; restart++) {
      // Alice starts a fresh broadcast at epoch=0, seq=0 with identical plaintext
      const sentInit = await aliceLive.sendLiveChunk(identicalPlain, { mode: 'camera' });
      assert.equal(sentInit.meta.epoch, 0, `Restart ${restart}: expected epoch=0`);
      assert.equal(sentInit.meta.seq, 0, `Restart ${restart}: expected seq=0`);

      aliceStreamIds.push(sentInit.meta.streamId);
      aliceInitFrames.push(Buffer.from(sentInit.encryptedFrame));
      aliceInitIvs.push(Buffer.from(sentInit.encryptedFrame.subarray(9, 21)).toString('hex'));

      // Alice sends a second chunk (seq=1)
      const secondPlain = new Uint8Array(Buffer.from(`alice-restart-${restart}-frame-1`));
      await aliceLive.sendLiveChunk(secondPlain);

      // Meanwhile Bob simultaneously streams back to Alice!
      const bobChunk = new Uint8Array(Buffer.from(`bob-simultaneous-chunk-${restart + 1}-${crypto.randomBytes(8).toString('hex')}`));
      bobSentPayloads.push(bobChunk);
      const bobSent = await bobLive.sendLiveChunk(bobChunk);
      assert.equal(bobSent.meta.streamId, bobSent0.meta.streamId, 'Bob continuous broadcast must keep its own streamId');

      // Both peers exchange frames simultaneously
      await alice._pollOnce();
      await bob._pollOnce();

      // Alice stops her broadcast (triggers live_stop to Bob) before next restart
      await aliceLive.stop();
      await bob._pollOnce();

      // Bob's broadcast MUST still be alive after receiving Alice's live_stop!
      assert.equal(bobLive.state, 'broadcasting', `Restart ${restart}: Bob's active broadcast must NOT be killed by Alice's live_stop`);
    }

    // Deliver any remaining frames
    await alice._pollOnce();
    await bob._pollOnce();

    // Verify 3 distinct streamIds, 3 distinct IVs, and 3 distinct ciphertexts for identical plaintext at epoch=0, seq=0!
    assert.equal(new Set(aliceStreamIds).size, 3, '3 restarts MUST generate 3 distinct streamIds');
    assert.equal(new Set(aliceInitIvs).size, 3, '3 restarts MUST derive 3 distinct IVs at epoch=0, seq=0');
    assert.notDeepEqual(aliceInitFrames[0], aliceInitFrames[1]);
    assert.notDeepEqual(aliceInitFrames[1], aliceInitFrames[2]);
    assert.notDeepEqual(aliceInitFrames[0], aliceInitFrames[2]);

    // Verify Bob received all 6 of Alice's frames (2 per restart x 3 restarts) with 100% integrity
    assert.equal(bobRxFrames.length, 6, `Expected Bob to receive 6 frames from Alice, got ${bobRxFrames.length}`);
    for (let restart = 0; restart < 3; restart++) {
      const f0 = bobRxFrames[restart * 2];
      const f1 = bobRxFrames[restart * 2 + 1];
      assert.equal(f0.streamId, aliceStreamIds[restart]);
      assert.equal(f0.epoch, 0);
      assert.equal(f0.seq, 0);
      assert.deepEqual(Buffer.from(f0.plainBytes), Buffer.from(identicalPlain));
      assert.equal(f1.streamId, aliceStreamIds[restart]);
      assert.equal(f1.seq, 1);
      assert.equal(Buffer.from(f1.plainBytes).toString('utf8'), `alice-restart-${restart}-frame-1`);
    }

    // Verify Alice received ALL 4 of Bob's simultaneous frames with zero corruption
    assert.equal(aliceRxFrames.length, bobSentPayloads.length, `Expected Alice to receive ${bobSentPayloads.length} frames from Bob, got ${aliceRxFrames.length}`);
    for (let i = 0; i < bobSentPayloads.length; i++) {
      assert.equal(aliceRxFrames[i].streamId, bobSent0.meta.streamId);
      assert.deepEqual(Buffer.from(aliceRxFrames[i].plainBytes), Buffer.from(bobSentPayloads[i]));
    }

    alice.stop();
    bob.stop();
  } finally {
    if (bobLive) await bobLive.stop().catch(() => {});
    if (aliceLive) await aliceLive.stop().catch(() => {});
    if (alice) alice.stop();
    if (bob) bob.stop();
    if (typeof srv.closeAllConnections === 'function') srv.closeAllConnections();
    await new Promise((r) => srv.close(r));
  }
});

// ============================================================================
// CHAOS #4: Chaotic Network Proxy (HTTP 429 Burst + Reordering + Duplicates)
// ============================================================================
test('Astra Chaos #4: Chaotic HTTP proxy injecting ~20% HTTP 429 (Retry-After: 0) + poll reordering + duplicates', async () => {
  const realSrv = createWorkbenchServer();
  await new Promise((r) => realSrv.listen(0, '127.0.0.1', r));
  const realPort = realSrv.address().port;

  let reqCounter = 0;
  let injected429s = 0;
  let injectedReorders = 0;
  let injectedDups = 0;

  const proxySrv = http.createServer((req, res) => {
    reqCounter += 1;
    // Deterministically inject HTTP 429 with Retry-After: 0 on 20% of all requests
    if (reqCounter % 5 === 0) {
      injected429s += 1;
      res.writeHead(429, {
        'Content-Type': 'application/json',
        'Retry-After': '0',
      });
      res.end(JSON.stringify({ error: 'Chaos proxy injected 429' }));
      return;
    }

    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyBuf = chunks.length ? Buffer.concat(chunks) : null;
      const upstream = http.request(
        {
          hostname: '127.0.0.1',
          port: realPort,
          path: req.url,
          method: req.method,
          headers: { ...req.headers, host: `127.0.0.1:${realPort}` },
        },
        (upRes) => {
          const upChunks = [];
          upRes.on('data', (c) => upChunks.push(c));
          upRes.on('end', () => {
            let outBuf = upChunks.length ? Buffer.concat(upChunks) : Buffer.alloc(0);
            const headers = { ...upRes.headers };

            // On /api/qveil/poll responses with >= 2 messages, scramble order and duplicate one item!
            if (req.url.startsWith('/api/qveil/poll') && upRes.statusCode === 200) {
              try {
                const parsed = JSON.parse(outBuf.toString('utf8'));
                if (Array.isArray(parsed.messages) && parsed.messages.length >= 2) {
                  // Only scramble data messages (keep handshake order intact if any hs present, or scramble all post-hs)
                  const hasHandshake = parsed.messages.some(
                    (m) => m.opaqueEnvelope && typeof m.opaqueEnvelope.kind === 'string' && m.opaqueEnvelope.kind.startsWith('qveil_hs')
                  );
                  if (!hasHandshake) {
                    parsed.messages.reverse();
                    injectedReorders += 1;
                  }
                  // Duplicate the first message in the batch
                  parsed.messages.push(structuredClone(parsed.messages[0]));
                  injectedDups += 1;
                  outBuf = Buffer.from(JSON.stringify(parsed), 'utf8');
                  delete headers['transfer-encoding'];
                  headers['content-length'] = String(outBuf.length);
                }
              } catch (_e) {}
            }

            res.writeHead(upRes.statusCode, headers);
            res.end(outBuf);
          });
        }
      );
      upstream.on('error', (err) => {
        if (!res.headersSent) {
          res.writeHead(502, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: err.message }));
        }
      });
      if (bodyBuf && bodyBuf.length > 0) upstream.write(bodyBuf);
      upstream.end();
    });
  });

  await new Promise((r) => proxySrv.listen(0, '127.0.0.1', r));
  const proxyBase = `http://127.0.0.1:${proxySrv.address().port}`;

  try {
    const pqc = await getPqc();
    const roomId = `chaos_429_${crypto.randomBytes(5).toString('hex')}`;
    const bobJsonMsgs = [];
    const bobBinMsgs = [];

    const alice = new QVeilRoomClient({ baseUrl: proxyBase, roomId, role: 'initiator', pqc });
    await alice.start({ pollIntervalMs: 0 });
    const aliceIk = alice.getInitiatorKeyHash();

    const bob = new QVeilRoomClient({
      baseUrl: proxyBase,
      roomId,
      role: 'responder',
      pqc,
      expectedInitiatorKeyHash: aliceIk,
      onMessage: (m) => bobJsonMsgs.push(m),
      onBinaryMessage: (meta, bytes) => bobBinMsgs.push({ meta, bytes: Buffer.from(bytes) }),
    });

    await bob.start({ pollIntervalMs: 0 });
    await alice._pollOnce();
    await bob._pollOnce();

    assert.equal(alice.state, 'connected');
    assert.equal(bob.state, 'connected');
    assert.equal(alice.sas, bob.sas);

    // Send 10 encrypted JSON messages and 10 encrypted binary chunks through the chaos proxy
    const expectedJson = [];
    const expectedBin = new Map();
    for (let i = 0; i < 10; i++) {
      const text = `chaos-msg-${i}-${crypto.randomBytes(6).toString('hex')}`;
      expectedJson.push(text);
      await alice.sendEncrypted({ type: 'chat', idx: i, text });

      const binPayload = crypto.randomBytes(2048);
      expectedBin.set(i, binPayload);
      await alice.sendBinaryEncrypted({ type: 'blob', idx: i }, new Uint8Array(binPayload));
    }

    await bob._pollOnce();

    assert.ok(injected429s >= 4, `Expected chaos proxy to inject >= 4 HTTP 429s, got ${injected429s}`);
    assert.ok(injectedReorders >= 1, `Expected chaos proxy to reorder poll batches, got ${injectedReorders}`);
    assert.ok(injectedDups >= 1, `Expected chaos proxy to inject duplicates, got ${injectedDups}`);

    // Verify 100% delivery with ZERO duplicates and ZERO corruption
    assert.equal(bobJsonMsgs.length, 10, `Expected 10 unique JSON messages, got ${bobJsonMsgs.length}`);
    assert.equal(bobBinMsgs.length, 10, `Expected 10 unique binary chunks, got ${bobBinMsgs.length}`);

    const gotJsonByIdx = new Map(bobJsonMsgs.map((m) => [m.idx, m.text]));
    for (let i = 0; i < 10; i++) {
      assert.equal(gotJsonByIdx.get(i), expectedJson[i], `JSON message #${i} mismatch`);
    }
    const gotBinByIdx = new Map(bobBinMsgs.map((b) => [b.meta.idx, b.bytes]));
    for (let i = 0; i < 10; i++) {
      assert.deepEqual(gotBinByIdx.get(i), expectedBin.get(i), `Binary chunk #${i} mismatch`);
    }

    alice.stop();
    bob.stop();
  } finally {
    if (typeof proxySrv.closeAllConnections === 'function') proxySrv.closeAllConnections();
    if (typeof realSrv.closeAllConnections === 'function') realSrv.closeAllConnections();
    await new Promise((r) => proxySrv.close(r));
    await new Promise((r) => realSrv.close(r));
  }
});

// ============================================================================
// CHAOS #5: Adversarial Relay Attacks (20 MiB RAM Bomb, Prototype Pollution, Weird Inputs, Spoofed CF-Connecting-IP)
// ============================================================================
test('Astra Chaos #5: 20 MiB single-room RAM bomb isolation + prototype pollution + weird roomId/agentCert/spoofed CF IP fuzz', async () => {
  const prevTrustCf = process.env.TRUST_CF_PROXY;
  const prevRailway = process.env.RAILWAY_ENVIRONMENT;
  delete process.env.TRUST_CF_PROXY;
  delete process.env.RAILWAY_ENVIRONMENT;

  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const createdRooms = [];

  try {
    // --- Part A: 20 MiB Single-Room RAM Bomb ---
    const victimRoom = `victim_${crypto.randomBytes(4).toString('hex')}`;
    const attackerRoom = `bomb_${crypto.randomBytes(4).toString('hex')}`;
    createdRooms.push(victimRoom, attackerRoom);

    // Victim establishes handshake (seq 1, 2) + encrypted data (seq 3)
    for (const [senderId, kind] of [['v-alice', 'qveil_hs1'], ['v-bob', 'qveil_hs2'], ['v-alice', 'qveil_data']]) {
      const r = await fetch(`${base}/api/qveil/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ roomId: victimRoom, senderId, opaqueEnvelope: { kind, secret: 'victim-intact' } }),
      });
      assert.equal(r.status, 200);
    }

    // Attacker blasts 20 x 1 MiB = 20 MiB into attackerRoom
    const oneMiB = Buffer.alloc(1024 * 1024, 0x41);
    for (let i = 0; i < 20; i++) {
      const r = await fetch(`${base}/api/qveil/relay-bin?roomId=${attackerRoom}&senderId=attacker1&senderRole=initiator`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: oneMiB,
      });
      assert.equal(r.status, 200);
    }

    // Per-room 16 MiB cap absorbed the bomb
    const atkState = QVEIL_ROOMS.get(attackerRoom);
    assert.ok(atkState, 'Attacker room should exist');
    assert.ok(atkState.bytes <= QVEIL_MAX_BYTES_PER_ROOM, `Attacker room bytes (${atkState.bytes}) exceeded 16 MiB cap`);

    // Victim room's handshake + message MUST be 100% intact!
    const victimPoll = await fetch(`${base}/api/qveil/poll?roomId=${victimRoom}&since=0`).then((r) => r.json());
    assert.equal(victimPoll.messages.length, 3);
    assert.equal(victimPoll.messages[0].opaqueEnvelope.kind, 'qveil_hs1');
    assert.equal(victimPoll.messages[1].opaqueEnvelope.kind, 'qveil_hs2');
    assert.equal(victimPoll.messages[2].opaqueEnvelope.secret, 'victim-intact');

    // --- Part B: Prototype Pollution Fuzz ---
    const protoRoom = `proto_${crypto.randomBytes(4).toString('hex')}`;
    createdRooms.push(protoRoom);
    const protoPayload = '{"roomId":"' + protoRoom + '","senderId":"evil","opaqueEnvelope":{"__proto__":{"polluted":true},"constructor":{"prototype":{"x":1}}}}';
    const protoRes1 = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: protoPayload,
    });
    assert.ok(protoRes1.status < 500);

    const protoRes2 = await fetch(`${base}/api/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"__proto__":{"polluted":true},"constructor":{"prototype":{"x":1}},"fixtureId":"__proto__"}',
    });
    assert.equal(protoRes2.status, 400);

    const protoRes3 = await fetch(`${base}/api/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"__proto__":{"polluted":true},"constructor":{"prototype":{"x":1}}}',
    });
    assert.equal(protoRes3.status, 400);

    assert.equal(Object.prototype.polluted, undefined);
    assert.equal(({}).polluted, undefined);
    assert.equal(({}).x, undefined);

    // --- Part C: Weird / Malicious roomIds & Malformed Bodies (Zero 500s, Strict 400s) ---
    const badRoomIds = [
      '../etc/passwd',
      'qv-a\x00b',
      'qv-🔥',
      '',
      'abc',
      'a'.repeat(65),
      'room with spaces',
      'room/slash',
      'room?query=1',
    ];
    for (const badId of badRoomIds) {
      const rPost = await fetch(`${base}/api/qveil/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ roomId: badId, senderId: 'u1', opaqueEnvelope: { kind: 'qveil_hs1' } }),
      });
      assert.equal(rPost.status, 400, `POST /relay with bad roomId ${JSON.stringify(badId)} should be 400, got ${rPost.status}`);

      const rPoll = await fetch(`${base}/api/qveil/poll?roomId=${encodeURIComponent(badId)}&since=0`);
      assert.equal(rPoll.status, 400, `GET /poll with bad roomId ${JSON.stringify(badId)} should be 400, got ${rPoll.status}`);

      const rStream = await fetch(`${base}/api/qveil/stream?roomId=${encodeURIComponent(badId)}`);
      assert.equal(rStream.status, 400, `GET /stream with bad roomId ${JSON.stringify(badId)} should be 400, got ${rStream.status}`);
    }

    // Malformed / non-object JSON bodies -> strict 400, zero 500s
    for (const rawBody of ['null', '[]', '"hello"', '123', '{invalid-json']) {
      const r = await fetch(`${base}/api/qveil/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: rawBody,
      });
      assert.equal(r.status, 400, `Malformed body ${rawBody} should return 400, got ${r.status}`);
    }

    // --- Part D: Oversized 100 KB agentCert ---
    const hugeCert100KB = 'QVEIL-AGENT-CERT-V1:' + 'A'.repeat(100 * 1024);
    assert.equal(isValidAgentCert(hugeCert100KB), false, '100 KB agentCert MUST be rejected by isValidAgentCert');

    // HTTP test with 10 KB agentCert header (exceeds 8192-byte cert cap, fits under Node 16 KB HTTP header limit)
    const cert10KB = 'QVEIL-AGENT-CERT-V1:' + 'A'.repeat(10 * 1024);
    const certRes = await fetch(`${base}/api/qveil/poll?roomId=${victimRoom}&role=agent_listener`, {
      headers: { 'X-QVeil-Agent-Cert': cert10KB },
    });
    assert.equal(certRes.status, 403, `Oversized agentCert over HTTP must return 403, got ${certRes.status}`);

    // --- Part E: Spoofed CF-Connecting-IP when TRUST_CF_PROXY is unset ---
    const spoofIp = '203.0.113.99';
    for (let i = 0; i < QVEIL_MAX_ROOMS_PER_IP + 2; i++) {
      const rid = `spoof_${i}_${crypto.randomBytes(3).toString('hex')}`;
      createdRooms.push(rid);
      const r = await fetch(`${base}/api/qveil/relay`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': spoofIp,
        },
        body: JSON.stringify({ roomId: rid, senderId: 's1', opaqueEnvelope: { kind: 'qveil_hs1' } }),
      });
      assert.equal(r.status, 200, `With TRUST_CF_PROXY unset, loopback request #${i} must ignore spoofed CF-Connecting-IP`);
      const st = QVEIL_ROOMS.get(rid);
      assert.notEqual(st.creatorIp, spoofIp, 'Server must NOT trust spoofed CF-Connecting-IP when TRUST_CF_PROXY is unset');
    }
  } finally {
    for (const rid of createdRooms) deleteQveilRoom(rid);
    if (prevTrustCf !== undefined) process.env.TRUST_CF_PROXY = prevTrustCf;
    else delete process.env.TRUST_CF_PROXY;
    if (prevRailway !== undefined) process.env.RAILWAY_ENVIRONMENT = prevRailway;
    else delete process.env.RAILWAY_ENVIRONMENT;
    await new Promise((r) => srv.close(r));
  }
});

// ============================================================================
// CHAOS #6: Slow-Loris SSE Backpressure & Burst Room Exhaustion
// ============================================================================
test('Astra Chaos #6: Burst room exhaustion blocked at 8/IP without starving other IPs + SSE per-room cap & slow-loris eviction', async () => {
  const prevTrustCf = process.env.TRUST_CF_PROXY;
  process.env.TRUST_CF_PROXY = '1';

  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const base = `http://127.0.0.1:${port}`;
  const createdRooms = [];
  const openSockets = [];

  try {
    const attackerIp = '203.0.113.66';
    const honestIp = '198.51.100.77';

    // 1) Attacker IP creates QVEIL_MAX_ROOMS_PER_IP (8) rooms -> all 200
    for (let i = 0; i < QVEIL_MAX_ROOMS_PER_IP; i++) {
      const rid = `burst_atk_${i}_${crypto.randomBytes(3).toString('hex')}`;
      createdRooms.push(rid);
      const r = await fetch(`${base}/api/qveil/relay`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': attackerIp,
        },
        body: JSON.stringify({ roomId: rid, senderId: 'atk', opaqueEnvelope: { kind: 'qveil_hs1' } }),
      });
      assert.equal(r.status, 200, `Attacker room #${i} should succeed`);
    }

    // 2) Attacker tries rooms 9..12 -> ALL MUST be rejected with HTTP 429!
    for (let i = 0; i < 4; i++) {
      const rid = `burst_atk_over_${i}_${crypto.randomBytes(3).toString('hex')}`;
      createdRooms.push(rid);
      const r = await fetch(`${base}/api/qveil/relay`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': attackerIp,
        },
        body: JSON.stringify({ roomId: rid, senderId: 'atk', opaqueEnvelope: { kind: 'qveil_hs1' } }),
      });
      assert.equal(r.status, 429, `Attacker room over cap (#${i}) MUST be rejected with 429, got ${r.status}`);
      const body = await r.json();
      assert.match(body.error, /Too many active rooms for this IP/);
    }

    // 3) Honest user IP can STILL create rooms (global 128-room table was NOT exhausted!)
    const honestRoom = `honest_${crypto.randomBytes(4).toString('hex')}`;
    createdRooms.push(honestRoom);
    const honestRes = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CF-Connecting-IP': honestIp,
      },
      body: JSON.stringify({ roomId: honestRoom, senderId: 'alice', opaqueEnvelope: { kind: 'qveil_hs1' } }),
    });
    assert.equal(honestRes.status, 200, 'Honest IP MUST still be able to create rooms');

    // 4) SSE Per-Room Cap (max 4 SSE streams per room -> 5th gets HTTP 429)
    const openSseRaw = (roomId, ip) =>
      new Promise((resolve, reject) => {
        const sock = net.connect(port, '127.0.0.1', () => {
          sock.write(
            `GET /api/qveil/stream?roomId=${roomId}&since=0 HTTP/1.1\r\n` +
            `Host: 127.0.0.1:${port}\r\n` +
            `CF-Connecting-IP: ${ip}\r\n` +
            `\r\n`
          );
        });
        openSockets.push(sock);
        let head = '';
        const onData = (chunk) => {
          head += chunk.toString('utf8');
          if (head.includes('\r\n\r\n')) {
            sock.off('data', onData);
            const statusLine = head.split('\r\n')[0];
            const status = Number(statusLine.split(' ')[1]);
            resolve({ sock, status });
          }
        };
        sock.on('data', onData);
        sock.on('error', reject);
      });

    for (let i = 0; i < 4; i++) {
      const conn = await openSseRaw(honestRoom, `198.51.100.${10 + i}`);
      assert.equal(conn.status, 200, `SSE client #${i + 1} should connect with 200`);
    }

    // 5th SSE stream to same room -> HTTP 429
    const fifth = await openSseRaw(honestRoom, '198.51.100.99');
    assert.equal(fifth.status, 429, `5th SSE stream to same room MUST be rejected with 429, got ${fifth.status}`);

    // Close the 4 SSE sockets and verify server cleans up sseClients
    for (const s of openSockets) s.destroy();
    openSockets.length = 0;
    await new Promise((r) => setTimeout(r, 50));

    const roomState = QVEIL_ROOMS.get(honestRoom);
    assert.equal(roomState.sseClients.size, 0, 'Disconnected SSE clients must be cleaned up');

    // 5) Slow-Loris SSE Backpressure Eviction: inject a stalled mock SSE client with writableLength > 2 MiB
    let slowEnded = false;
    const fakeSlowClient = {
      writableEnded: false,
      destroyed: false,
      writableLength: 3 * 1024 * 1024, // > QVEIL_SSE_MAX_BACKPRESSURE_BYTES (2 MiB)
      write() { throw new Error('Should NOT write to backpressured slow-loris client'); },
      end() { slowEnded = true; this.writableEnded = true; },
    };
    roomState.sseClients.add(fakeSlowClient);

    // Broadcasting a single message MUST evict and end the slow-loris client cleanly
    const postAfterSlow = await fetch(`${base}/api/qveil/relay`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CF-Connecting-IP': honestIp,
      },
      body: JSON.stringify({ roomId: honestRoom, senderId: 'alice', opaqueEnvelope: { kind: 'qveil_data', msg: 'evict-slow-loris' } }),
    });
    assert.equal(postAfterSlow.status, 200);
    assert.equal(slowEnded, true, 'Slow-loris SSE client exceeding 2 MiB backpressure MUST be evicted and ended');
    assert.equal(roomState.sseClients.has(fakeSlowClient), false, 'Evicted slow-loris SSE client MUST be removed from room.sseClients');
  } finally {
    for (const s of openSockets) {
      try { s.destroy(); } catch {}
    }
    for (const rid of createdRooms) deleteQveilRoom(rid);
    if (prevTrustCf !== undefined) process.env.TRUST_CF_PROXY = prevTrustCf;
    else delete process.env.TRUST_CF_PROXY;
    await new Promise((r) => srv.close(r));
  }
});
