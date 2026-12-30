'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { createWorkbenchServer } = require('../server');
const { loadMoonlabPqcWasm } = require('../public/moonlab_pqc_wasm');
const { QVeilRoomClient } = require('../public/qveil_room');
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

test('Livestream #1: encryptMediaFrame / decryptMediaFrame round-trip & wire format', async () => {
  const pqRawKey = new Uint8Array(crypto.randomBytes(32));
  const { mediaKey, ivPrefix, epoch } = await deriveMediaEpochKey(pqRawKey, 0);
  assert.equal(epoch, 0);
  assert.equal(ivPrefix.length, 4);

  const plain = new Uint8Array(crypto.randomBytes(4096));
  const frame = await encryptMediaFrame(mediaKey, ivPrefix, 0, 42, plain);

  // Wire format: [1B 0x56][4B BE epoch][4B BE frameSeq][12B IV][ct + 16B tag]
  assert.equal(frame[0], FRAME_MAGIC);
  assert.equal(frame.length, HEADER_BYTES + plain.length + 16);

  const hdr = peekMediaFrameHeader(frame);
  assert.equal(hdr.magic, 0x56);
  assert.equal(hdr.epoch, 0);
  assert.equal(hdr.frameSeq, 42);

  const dec = await decryptMediaFrame(mediaKey, ivPrefix, frame, 0);
  assert.equal(dec.epoch, 0);
  assert.equal(dec.frameSeq, 42);
  assert.deepEqual(Buffer.from(dec.plainBytes), Buffer.from(plain));
});

test('Livestream #2: 1-bit ciphertext, tag, or header/AAD tamper fails closed', async () => {
  const pqRawKey = new Uint8Array(crypto.randomBytes(32));
  const { mediaKey, ivPrefix } = await deriveMediaEpochKey(pqRawKey, 3);
  const plain = new Uint8Array(crypto.randomBytes(1024));
  const frame = await encryptMediaFrame(mediaKey, ivPrefix, 3, 7, plain);

  // Flip 1 bit in ciphertext body
  const tamperedCt = new Uint8Array(frame);
  tamperedCt[HEADER_BYTES + 10] ^= 0x01;
  await assert.rejects(() => decryptMediaFrame(mediaKey, ivPrefix, tamperedCt, 3));

  // Flip 1 bit in GCM auth tag (last byte)
  const tamperedTag = new Uint8Array(frame);
  tamperedTag[tamperedTag.length - 1] ^= 0x80;
  await assert.rejects(() => decryptMediaFrame(mediaKey, ivPrefix, tamperedTag, 3));

  // Flip 1 bit in frameSeq header (AAD + IV binding)
  const tamperedSeq = new Uint8Array(frame);
  tamperedSeq[8] ^= 0x01;
  await assert.rejects(() => decryptMediaFrame(mediaKey, ivPrefix, tamperedSeq, 3));

  // Corrupt magic byte
  const badMagic = new Uint8Array(frame);
  badMagic[0] = 0x55;
  await assert.rejects(
    () => decryptMediaFrame(mediaKey, ivPrefix, badMagic, 3),
    /bad magic/
  );
});

test('Livestream #3: Epoch mismatch rejection & PQ media key ratchet rotation (epoch 0 -> epoch 1)', async () => {
  const pqRawKey = new Uint8Array(crypto.randomBytes(32));
  const k0 = await deriveMediaEpochKey(pqRawKey, 0);
  const k1 = await deriveMediaEpochKey(pqRawKey, 1);

  // Distinct IV prefixes across epochs
  assert.notDeepEqual(Buffer.from(k0.ivPrefix), Buffer.from(k1.ivPrefix));

  const plain = new Uint8Array(Buffer.from('webm-opus-live-frame-payload'));
  const frameEpoch0 = await encryptMediaFrame(k0.mediaKey, k0.ivPrefix, 0, 1, plain);
  const frameEpoch1 = await encryptMediaFrame(k1.mediaKey, k1.ivPrefix, 1, 2, plain);

  // Decrypting epoch 0 frame while expecting epoch 1 MUST fail closed
  await assert.rejects(
    () => decryptMediaFrame(k0.mediaKey, k0.ivPrefix, frameEpoch0, 1),
    /epoch mismatch/
  );

  // Cross-epoch key MUST fail closed (epoch 0 frame with epoch 1 key, and vice versa)
  await assert.rejects(() => decryptMediaFrame(k1.mediaKey, k1.ivPrefix, frameEpoch0));
  await assert.rejects(() => decryptMediaFrame(k0.mediaKey, k0.ivPrefix, frameEpoch1));

  // Correct keys succeed
  const d0 = await decryptMediaFrame(k0.mediaKey, k0.ivPrefix, frameEpoch0, 0);
  const d1 = await decryptMediaFrame(k1.mediaKey, k1.ivPrefix, frameEpoch1, 1);
  assert.deepEqual(Buffer.from(d0.plainBytes), Buffer.from(plain));
  assert.deepEqual(Buffer.from(d1.plainBytes), Buffer.from(plain));
});

test('Livestream #4: Live PQ-E2EE binary streaming across two QVeilRoomClient instances with mid-stream ratchet & clean live_stop', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const pqc = await getPqc();
    const roomId = `live_e2e_${crypto.randomBytes(5).toString('hex')}`;

    let bobLive = null;
    const bobDecryptedFrames = [];
    const bobEvents = [];
    const bobStats = [];

    const alice = new QVeilRoomClient({ baseUrl: base, roomId, role: 'initiator', pqc });
    await alice.start({ pollIntervalMs: 0 });
    const aliceIk = alice.getInitiatorKeyHash();

    const bob = new QVeilRoomClient({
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
        if (msg && (msg.type === 'live_stop' || msg.type === 'live_ratchet') && bobLive) {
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
    assert.ok(alice.mediaSessionKey instanceof Uint8Array && alice.mediaSessionKey.length === 32);
    assert.deepEqual(Buffer.from(alice.mediaSessionKey), Buffer.from(bob.mediaSessionKey));

    const aliceLive = new QVeilLivestreamController({
      roomClient: alice,
      epochRotationMs: 0,
    });
    bobLive = new QVeilLivestreamController({
      roomClient: bob,
      epochRotationMs: 0,
      onEvent: (ev) => bobEvents.push(ev),
      onStats: (st) => bobStats.push(st),
      onDecryptedFrame: (f) => bobDecryptedFrames.push(f),
    });

    // Send 3 live chunks in Epoch 0
    const chunk0 = new Uint8Array(crypto.randomBytes(8192));
    const chunk1 = new Uint8Array(crypto.randomBytes(6144));
    const chunk2 = new Uint8Array(crypto.randomBytes(4096));

    await aliceLive.sendLiveChunk(chunk0, { mimeType: 'video/webm;codecs=vp9,opus', mode: 'camera' });
    await aliceLive.sendLiveChunk(chunk1);
    await aliceLive.sendLiveChunk(chunk2);

    await bob._pollOnce();
    assert.equal(bobDecryptedFrames.length, 3);
    assert.equal(bobLive.state, 'watching');
    assert.equal(bobLive.rxEpoch, 0);
    assert.equal(bobDecryptedFrames[0].isInit, true);
    assert.equal(bobDecryptedFrames[0].epoch, 0);
    assert.equal(bobDecryptedFrames[0].seq, 0);
    assert.deepEqual(Buffer.from(bobDecryptedFrames[0].plainBytes), Buffer.from(chunk0));
    assert.deepEqual(Buffer.from(bobDecryptedFrames[1].plainBytes), Buffer.from(chunk1));
    assert.deepEqual(Buffer.from(bobDecryptedFrames[2].plainBytes), Buffer.from(chunk2));

    // Manual PQ media key ratchet (Epoch 0 -> Epoch 1) mid-stream
    const newEpoch = await aliceLive.ratchetNow();
    assert.equal(newEpoch, 1);

    const chunk3 = new Uint8Array(crypto.randomBytes(5120));
    const sent3 = await aliceLive.sendLiveChunk(chunk3);
    assert.equal(sent3.meta.epoch, 1);
    assert.equal(sent3.meta.seq, 3);
    assert.equal(sent3.meta.isInit, false);

    await bob._pollOnce();
    assert.equal(bobDecryptedFrames.length, 4);
    assert.equal(bobLive.rxEpoch, 1);
    assert.equal(bobDecryptedFrames[3].epoch, 1);
    assert.equal(bobDecryptedFrames[3].seq, 3);
    assert.deepEqual(Buffer.from(bobDecryptedFrames[3].plainBytes), Buffer.from(chunk3));

    // Tampered live_media frame is rejected fail-closed by receiver controller
    const tampered = new Uint8Array(sent3.encryptedFrame);
    tampered[HEADER_BYTES + 4] ^= 0x01;
    await assert.rejects(() => bobLive.handleBinaryMessage(sent3.meta, tampered));
    assert.equal(bobDecryptedFrames.length, 4); // unchanged

    // Clean stop sends live_stop -> Bob transitions to idle
    await aliceLive.stop();
    await bob._pollOnce();
    assert.equal(aliceLive.state, 'idle');
    assert.equal(bobLive.state, 'idle');
    assert.ok(bobEvents.some((e) => e.type === 'remote_stopped'));
    assert.ok(bobStats.some((s) => s.state === 'watching' && s.epoch === 1));

    alice.stop();
    bob.stop();
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Livestream #5: Security hardening (no transcriptHashHex fallback, epoch DoS cap, ManagedMediaSource & codec fail-closed)', async () => {
  // P0 #5: _getSessionRawKey must NOT fall back to transcriptHashHex
  const noKeyCtrl = new QVeilLivestreamController({
    roomClient: { state: 'connected', transcriptHashHex: 'deadbeef'.repeat(8) },
    epochRotationMs: 0,
  });
  assert.throws(() => noKeyCtrl._getSessionRawKey(), /PQ mediaSessionKey not established/);

  // P1 #8: Epoch jump > rxEpoch + 16 rejected before key derivation, and _rxEpochKeys capped at 4
  const pqRawKey = new Uint8Array(crypto.randomBytes(32));
  const rxCtrl = new QVeilLivestreamController({
    roomClient: { state: 'connected', mediaSessionKey: pqRawKey },
    epochRotationMs: 0,
  });
  const k20 = await deriveMediaEpochKey(pqRawKey, 20);
  const f20 = await encryptMediaFrame(k20.mediaKey, k20.ivPrefix, 20, 0, new Uint8Array([1, 2, 3, 4]));
  await assert.rejects(
    () => rxCtrl.handleBinaryMessage({ type: 'live_media', streamId: 's1', epoch: 20, seq: 0, isInit: true }, f20),
    /epoch jump rejected/i
  );
  assert.equal(rxCtrl._rxEpochKeys.size, 0);

  // Fill _rxEpochKeys with 6 epochs sequentially and verify cap <= 4
  for (let ep = 0; ep < 6; ep++) {
    await rxCtrl._getRxEpochKey(ep);
  }
  assert.ok(rxCtrl._rxEpochKeys.size <= 4);

  // P0 #2: ManagedMediaSource sets disableRemotePlayback and fails closed on cross-container mismatch
  const origMS = globalThis.MediaSource;
  const origMMS = globalThis.ManagedMediaSource;
  const origCreateObjUrl = globalThis.URL && globalThis.URL.createObjectURL;
  const errors = [];
  try {
    delete globalThis.MediaSource;
    globalThis.ManagedMediaSource = class MockMMS {
      static isTypeSupported(m) { return m === 'video/mp4;codecs="avc1.42E01E,mp4a.40.2"'; }
      addEventListener() {}
    };
    if (globalThis.URL) globalThis.URL.createObjectURL = () => 'blob:mock';

    const fakeVideo = { disableRemotePlayback: false, play: () => Promise.resolve(), pause() {}, removeAttribute() {}, load() {} };
    const mmsCtrl = new QVeilLivestreamController({
      roomClient: { state: 'connected', mediaSessionKey: pqRawKey },
      remoteVideoEl: fakeVideo,
      onError: (msg) => errors.push(msg),
    });
    // WebM stream on MP4-only Safari ManagedMediaSource MUST fail closed (not feed into MP4 SourceBuffer)
    mmsCtrl._initRemoteMediaSource('video/webm;codecs=vp8,opus');
    assert.equal(mmsCtrl._mediaSource, null);
    assert.equal(errors.length, 1);
    assert.match(errors[0], /Unsupported stream codec/);

    // Supported fMP4 initializes ManagedMediaSource and sets disableRemotePlayback = true
    mmsCtrl._initRemoteMediaSource('video/mp4;codecs="avc1.42E01E,mp4a.40.2"');
    assert.ok(mmsCtrl._mediaSource !== null);
    assert.equal(fakeVideo.disableRemotePlayback, true);
  } finally {
    if (origMS !== undefined) globalThis.MediaSource = origMS;
    else delete globalThis.MediaSource;
    if (origMMS !== undefined) globalThis.ManagedMediaSource = origMMS;
    else delete globalThis.ManagedMediaSource;
    if (globalThis.URL && origCreateObjUrl) globalThis.URL.createObjectURL = origCreateObjUrl;
  }
});
