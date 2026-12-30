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
  MEDIA_FRAME_MAGIC_PADDED,
  HEADER_BYTES,
  STEALTH_BUCKET_BYTES,
  PRIVACY_TIERS,
  QUALITY_PRESETS,
  deriveMediaEpochKey,
  peekMediaFrameHeader,
  encryptMediaFrame,
  decryptMediaFrame,
  detectLocalDecoderMimes,
  codecFamilyFromMime,
  pickRecorderMimeType,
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

test('Livestream #6 (P2-1): Distinct streamIds derive distinct epoch keys & IVs; live_start resets RX state', async () => {
  const pqRawKey = new Uint8Array(crypto.randomBytes(32));
  const kA = await deriveMediaEpochKey(pqRawKey, 0, 'ls-initiator-0123456789abcdef');
  const kB = await deriveMediaEpochKey(pqRawKey, 0, 'ls-initiator-fedcba9876543210');
  const kDefault = await deriveMediaEpochKey(pqRawKey, 0);

  // Distinct IV prefixes across streamIds (same session key, same epoch 0)
  assert.notDeepEqual(Buffer.from(kA.ivPrefix), Buffer.from(kB.ivPrefix));
  assert.notDeepEqual(Buffer.from(kA.ivPrefix), Buffer.from(kDefault.ivPrefix));

  const plain = new Uint8Array(Buffer.from('restart-key-isolation-test'));
  const frameA = await encryptMediaFrame(kA.mediaKey, kA.ivPrefix, 0, 0, plain, kA.streamId);
  const frameB = await encryptMediaFrame(kB.mediaKey, kB.ivPrefix, 0, 0, plain, kB.streamId);

  // Same plaintext + same epoch + same seq produces completely different IV & ciphertext
  assert.notDeepEqual(Buffer.from(frameA), Buffer.from(frameB));

  // Cross-stream decryption fails closed
  await assert.rejects(() => decryptMediaFrame(kB.mediaKey, kB.ivPrefix, frameA, 0, kB.streamId));
  await assert.rejects(() => decryptMediaFrame(kA.mediaKey, kA.ivPrefix, frameA, 0, kB.streamId));

  // Correct streamId decrypts cleanly
  const decA = await decryptMediaFrame(kA.mediaKey, kA.ivPrefix, frameA, 0, kA.streamId);
  assert.deepEqual(Buffer.from(decA.plainBytes), Buffer.from(plain));

  // Receiver resets _rxEpochKeys and _rxHighestSeq when a new streamId arrives on live_start
  const rxCtrl = new QVeilLivestreamController({
    roomClient: { state: 'connected', mediaSessionKey: pqRawKey },
    epochRotationMs: 0,
  });
  await rxCtrl.handleBinaryMessage(
    { type: 'live_media', streamId: kA.streamId, epoch: 0, seq: 0, isInit: true },
    frameA
  );
  assert.equal(rxCtrl._rxEpochKeys.size, 1);
  assert.equal(rxCtrl._rxHighestSeq, 0);

  await rxCtrl.handleControlMessage({
    type: 'live_start',
    streamId: kB.streamId,
    epoch: 0,
    mode: 'camera',
    mimeType: 'video/webm;codecs=vp8,opus',
  });
  assert.equal(rxCtrl._rxEpochKeys.size, 0);
  assert.equal(rxCtrl._rxHighestSeq, -1);
  assert.equal(rxCtrl.rxStreamId, kB.streamId);

  // Subsequent frame for new streamId decrypts cleanly
  const decB = await rxCtrl.handleBinaryMessage(
    { type: 'live_media', streamId: kB.streamId, epoch: 0, seq: 0, isInit: true },
    frameB
  );
  assert.ok(decB);
  assert.deepEqual(Buffer.from(decB.plainBytes), Buffer.from(plain));
  await rxCtrl.stop();
});

test('Livestream #7 (P3-5): Duplicate and out-of-order frameSeq <= _rxHighestSeq rejected before MSE append', async () => {
  const pqRawKey = new Uint8Array(crypto.randomBytes(32));
  const streamId = 'ls-initiator-aabbccddeeff0011';
  const k0 = await deriveMediaEpochKey(pqRawKey, 0, streamId);

  const origMS = globalThis.MediaSource;
  const origCreateObjUrl = globalThis.URL && globalThis.URL.createObjectURL;
  const decryptedFrames = [];
  try {
    globalThis.MediaSource = class MockMS {
      static isTypeSupported() { return true; }
      addEventListener() {}
    };
    if (globalThis.URL) globalThis.URL.createObjectURL = () => 'blob:mock-seq';

    const fakeVideo = { play: () => Promise.resolve(), pause() {}, removeAttribute() {}, load() {} };
    const rxCtrl = new QVeilLivestreamController({
      roomClient: { state: 'connected', mediaSessionKey: pqRawKey },
      remoteVideoEl: fakeVideo,
      epochRotationMs: 0,
      onDecryptedFrame: (f) => decryptedFrames.push(f),
    });

    const f0 = await encryptMediaFrame(k0.mediaKey, k0.ivPrefix, 0, 0, new Uint8Array([0]), streamId);
    const f1 = await encryptMediaFrame(k0.mediaKey, k0.ivPrefix, 0, 1, new Uint8Array([1]), streamId);
    const f2 = await encryptMediaFrame(k0.mediaKey, k0.ivPrefix, 0, 2, new Uint8Array([2]), streamId);
    const f3 = await encryptMediaFrame(k0.mediaKey, k0.ivPrefix, 0, 3, new Uint8Array([3]), streamId);

    // Accept seq 0 (init), then seq 3
    await rxCtrl.handleBinaryMessage({ type: 'live_media', streamId, epoch: 0, seq: 0, isInit: true }, f0);
    await rxCtrl.handleBinaryMessage({ type: 'live_media', streamId, epoch: 0, seq: 3, isInit: false }, f3);
    assert.equal(rxCtrl._rxHighestSeq, 3);
    assert.equal(rxCtrl._appendQueue.length, 2);
    assert.equal(decryptedFrames.length, 2);

    // Out-of-order seq 1 and seq 2, and duplicate seq 3 MUST be rejected before MSE append
    const res1 = await rxCtrl.handleBinaryMessage({ type: 'live_media', streamId, epoch: 0, seq: 1, isInit: false }, f1);
    const res2 = await rxCtrl.handleBinaryMessage({ type: 'live_media', streamId, epoch: 0, seq: 2, isInit: false }, f2);
    const res3Dup = await rxCtrl.handleBinaryMessage({ type: 'live_media', streamId, epoch: 0, seq: 3, isInit: false }, f3);

    assert.equal(res1, null);
    assert.equal(res2, null);
    assert.equal(res3Dup, null);
    assert.equal(rxCtrl._rxHighestSeq, 3);
    assert.equal(rxCtrl._appendQueue.length, 2);
    assert.equal(decryptedFrames.length, 2);
    assert.equal(rxCtrl.droppedRxFrames, 3);
    await rxCtrl.stop();
  } finally {
    if (origMS !== undefined) globalThis.MediaSource = origMS;
    else delete globalThis.MediaSource;
    if (globalThis.URL && origCreateObjUrl) globalThis.URL.createObjectURL = origCreateObjUrl;
  }
});

test('Livestream #8 (P3-4 & P4-3): startBroadcast cleans up media tracks on MediaRecorder error; audio-less screen share codec', async () => {
  const pqRawKey = new Uint8Array(crypto.randomBytes(32));
  const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const origMR = globalThis.MediaRecorder;

  const stoppedTracks = [];
  const makeTrack = (kind) => ({
    kind,
    enabled: true,
    onended: null,
    stop() { stoppedTracks.push(kind); },
  });

  try {
    const camTracks = [makeTrack('video'), makeTrack('audio')];
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: {
        mediaDevices: {
          async getUserMedia() {
            return {
              getTracks: () => camTracks,
              getAudioTracks: () => camTracks.filter((t) => t.kind === 'audio'),
            };
          },
          async getDisplayMedia() {
            const screenTracks = [makeTrack('video')]; // audio-less screen share
            return {
              getTracks: () => screenTracks,
              getAudioTracks: () => [],
            };
          },
        },
      },
    });

    // 1) MediaRecorder throws -> tracks MUST be stopped and state reset to idle
    globalThis.MediaRecorder = class ThrowingMediaRecorder {
      static isTypeSupported() { return true; }
      constructor() {
        throw new Error('Unsupported MediaRecorder configuration');
      }
    };

    const ctrl = new QVeilLivestreamController({
      roomClient: { state: 'connected', role: 'initiator', mediaSessionKey: pqRawKey, sendEncrypted: async () => {} },
      epochRotationMs: 0,
    });
    await assert.rejects(() => ctrl.startBroadcast('camera'), /Unsupported MediaRecorder/);
    assert.deepEqual(stoppedTracks, ['video', 'audio']);
    assert.equal(ctrl._localStream, null);
    assert.equal(ctrl.state, 'idle');

    // 2) Audio-less screen share picks video-only MIME and omits audioBitsPerSecond
    let capturedOptions = null;
    const sentControl = [];
    globalThis.MediaRecorder = class MockMediaRecorder {
      static isTypeSupported(m) {
        return m === 'video/webm;codecs=vp8' || m === 'video/webm;codecs=vp8,opus';
      }
      constructor(_stream, opts) {
        capturedOptions = opts;
        this.state = 'inactive';
        this.mimeType = opts.mimeType || '';
      }
      start() { this.state = 'recording'; }
      stop() { this.state = 'inactive'; }
    };

    const screenCtrl = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        role: 'initiator',
        mediaSessionKey: pqRawKey,
        sendEncrypted: async (m) => { sentControl.push(m); },
      },
      epochRotationMs: 0,
    });
    const res = await screenCtrl.startBroadcast('screen');
    assert.equal(res.mimeType, 'video/webm;codecs=vp8');
    assert.equal(capturedOptions.audioBitsPerSecond, undefined);
    assert.equal(capturedOptions.videoBitsPerSecond, 1200000);
    assert.ok(sentControl.some((m) => m.type === 'live_start' && m.streamId === res.streamId));
    await screenCtrl.stop();
  } finally {
    if (origNavDesc) Object.defineProperty(globalThis, 'navigator', origNavDesc);
    else delete globalThis.navigator;
    if (origMR !== undefined) globalThis.MediaRecorder = origMR;
    else delete globalThis.MediaRecorder;
  }
});

test('Livestream #9 (P3-3 & P4-3): SourceBuffer trims when paused, drops after 2 QuotaExceededErrors, respects _userPaused', async () => {
  const pqRawKey = new Uint8Array(crypto.randomBytes(32));
  let playCalls = 0;
  const listeners = {};
  const fakeVideo = {
    paused: true,
    currentTime: 0,
    buffered: { length: 1, start: () => 0, end: () => 25 },
    play() { playCalls += 1; return Promise.resolve(); },
    pause() {},
    removeAttribute() {},
    load() {},
    addEventListener(ev, fn) { listeners[ev] = fn; },
    removeEventListener(ev) { delete listeners[ev]; },
  };

  const ctrl = new QVeilLivestreamController({
    roomClient: { state: 'connected', mediaSessionKey: pqRawKey },
    remoteVideoEl: fakeVideo,
    epochRotationMs: 0,
  });

  // P4-3: _seekLiveEdge respects _userPaused
  ctrl.state = 'watching';
  ctrl._userPaused = true;
  ctrl._seekLiveEdge();
  assert.equal(playCalls, 0);
  ctrl._userPaused = false;
  ctrl._seekLiveEdge();
  assert.equal(playCalls, 1);

  // P3-3: Backgrounded/paused trim when bufferedEnd - start > 20
  const removedRanges = [];
  ctrl._mediaSource = { readyState: 'open' };
  ctrl._sourceBuffer = {
    updating: false,
    buffered: { length: 1, start: () => 0, end: () => 25 },
    remove(s, e) { removedRanges.push([s, e]); },
    appendBuffer() {},
  };
  ctrl._appendQueue = [new Uint8Array([1, 2, 3])];
  ctrl._pumpSourceBuffer();
  assert.deepEqual(removedRanges, [[0, 15]]);
  assert.equal(ctrl._appendQueue.length, 1); // still queued for next updateend

  // P3-3: QuotaExceededError retries once, then drops offending chunk on 2nd consecutive failure
  fakeVideo.currentTime = 0;
  const quotaErr = Object.assign(new Error('quota'), { name: 'QuotaExceededError' });
  const quotaRemoved = [];
  ctrl._sourceBuffer = {
    updating: false,
    buffered: { length: 1, start: () => 0, end: () => 5 },
    remove(s, e) { quotaRemoved.push([s, e]); },
    appendBuffer() { throw quotaErr; },
  };
  ctrl._appendQueue = [new Uint8Array([9, 9]), new Uint8Array([8, 8])];
  // 1st failure: re-queues chunk, removes [0, 4]
  ctrl._pumpSourceBuffer();
  assert.equal(ctrl._appendQueue.length, 2);
  assert.equal(ctrl._quotaRetries, 1);
  assert.deepEqual(quotaRemoved, [[0, 4]]);
  // 2nd consecutive failure: drops offending chunk, resets _quotaRetries
  ctrl._pumpSourceBuffer();
  assert.equal(ctrl._appendQueue.length, 1);
  assert.deepEqual(Array.from(ctrl._appendQueue[0]), [8, 8]);
  assert.equal(ctrl._quotaRetries, 0);
  await ctrl.stop();
});

test('Livestream #10 (P3-2): TX backpressure drops non-init chunks when _pendingTxChunks >= 8', async () => {
  const pqRawKey = new Uint8Array(crypto.randomBytes(32));
  const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const origMR = globalThis.MediaRecorder;
  let recorderInstance = null;
  const releases = [];
  const statsLog = [];

  try {
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: {
        mediaDevices: {
          async getUserMedia() {
            const tracks = [{ kind: 'video', enabled: true, onended: null, stop() {} }];
            return { getTracks: () => tracks, getAudioTracks: () => [] };
          },
        },
      },
    });
    globalThis.MediaRecorder = class MockMR {
      static isTypeSupported() { return true; }
      constructor() {
        this.state = 'inactive';
        this.mimeType = 'video/webm;codecs=vp8';
        recorderInstance = this;
      }
      start() { this.state = 'recording'; }
      stop() { this.state = 'inactive'; }
    };

    const ctrl = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        role: 'initiator',
        mediaSessionKey: pqRawKey,
        sendEncrypted: async () => {},
        sendBinaryEncrypted: () => new Promise((resolve) => releases.push(resolve)),
      },
      epochRotationMs: 0,
      onStats: (s) => statsLog.push(s),
    });

    await ctrl.startBroadcast('camera');
    const makeBlob = (v) => ({ size: 4, async arrayBuffer() { return new Uint8Array([v, v, v, v]).buffer; } });

    // Emit 10 chunks rapidly while uplink is stalled
    for (let i = 0; i < 10; i++) {
      recorderInstance.ondataavailable({ data: makeBlob(i) });
    }
    assert.equal(ctrl._pendingTxChunks, 8);
    assert.equal(ctrl.droppedTxFrames, 2);
    assert.ok(statsLog.some((s) => s.droppedTxFrames === 2));

    // Release pending sends and stop cleanly
    await ctrl.stop();
    while (releases.length > 0) releases.shift()();
    await ctrl._sendQueue;
  } finally {
    if (origNavDesc) Object.defineProperty(globalThis, 'navigator', origNavDesc);
    else delete globalThis.navigator;
    if (origMR !== undefined) globalThis.MediaRecorder = origMR;
    else delete globalThis.MediaRecorder;
  }
});

test('Livestream #11 (Wave 107A): Codec negotiation ladder (Chrome+AV1, Safari+HEVC, Chrome<->Safari H.264 fMP4)', async () => {
  const origMR = globalThis.MediaRecorder;
  const origMS = globalThis.MediaSource;
  const origMMS = globalThis.ManagedMediaSource;

  const chromeMimes = [
    'video/mp4;codecs="av01.0.04M.08,mp4a.40.2"',
    'video/webm;codecs="av01.0.04M.08,opus"',
    'video/webm;codecs="vp09.00.10.08,opus"',
    'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
    'video/webm;codecs=vp8,opus',
  ];
  const safariMimes = [
    'video/mp4;codecs="hvc1.1.6.L93.B0,mp4a.40.2"',
    'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
  ];

  try {
    // 1) Chrome+AV1 <-> Chrome+AV1 negotiates AV1 (av01)
    globalThis.MediaRecorder = { isTypeSupported: (m) => chromeMimes.includes(m) };
    globalThis.MediaSource = { isTypeSupported: (m) => chromeMimes.includes(m) };
    delete globalThis.ManagedMediaSource;

    const chromeLocalCaps = detectLocalDecoderMimes();
    assert.ok(chromeLocalCaps.includes('video/mp4;codecs="av01.0.04M.08,mp4a.40.2"'));

    const negotiatedAv1 = pickRecorderMimeType('camera', true, chromeLocalCaps, 'auto');
    assert.match(negotiatedAv1, /av01/i);
    assert.equal(codecFamilyFromMime(negotiatedAv1), 'AV1');

    // Preferred codec override (e.g. vp9) moves VP9 ahead of AV1
    const preferredVp9 = pickRecorderMimeType('camera', true, chromeLocalCaps, 'vp9');
    assert.match(preferredVp9, /vp09|vp9/i);
    assert.equal(codecFamilyFromMime(preferredVp9), 'VP9');

    // 2) Safari+HEVC <-> Safari+HEVC negotiates HEVC (hvc1)
    globalThis.MediaRecorder = { isTypeSupported: (m) => safariMimes.includes(m) };
    delete globalThis.MediaSource;
    globalThis.ManagedMediaSource = { isTypeSupported: (m) => safariMimes.includes(m) };

    const safariLocalCaps = detectLocalDecoderMimes();
    assert.ok(safariLocalCaps.includes('video/mp4;codecs="hvc1.1.6.L93.B0,mp4a.40.2"'));

    const negotiatedHevc = pickRecorderMimeType('camera', true, safariLocalCaps, 'auto');
    assert.match(negotiatedHevc, /hvc1/i);
    assert.equal(codecFamilyFromMime(negotiatedHevc), 'HEVC');

    // 3) Chrome (AV1/VP9/H264) <-> Safari (HEVC/H264) negotiates H.264 fMP4 (avc1) without container mismatch
    globalThis.MediaRecorder = { isTypeSupported: (m) => chromeMimes.includes(m) };
    globalThis.MediaSource = { isTypeSupported: (m) => chromeMimes.includes(m) };
    delete globalThis.ManagedMediaSource;

    const chromeToSafari = pickRecorderMimeType('camera', true, safariLocalCaps, 'auto');
    assert.match(chromeToSafari, /^video\/mp4;.*avc1/i);
    assert.equal(codecFamilyFromMime(chromeToSafari), 'H.264');

    // Reverse direction: Safari -> Chrome also negotiates H.264 fMP4 (avc1)
    globalThis.MediaRecorder = { isTypeSupported: (m) => safariMimes.includes(m) };
    const safariToChrome = pickRecorderMimeType('camera', true, chromeLocalCaps, 'auto');
    assert.match(safariToChrome, /^video\/mp4;.*avc1/i);
    assert.equal(codecFamilyFromMime(safariToChrome), 'H.264');

    // codecFamilyFromMime checks
    assert.equal(codecFamilyFromMime('video/webm;codecs=vp8,opus'), 'VP8');
    assert.equal(codecFamilyFromMime('audio/webm;codecs=opus'), 'OPUS');
    assert.equal(codecFamilyFromMime(''), 'UNKNOWN');
  } finally {
    if (origMR !== undefined) globalThis.MediaRecorder = origMR;
    else delete globalThis.MediaRecorder;
    if (origMS !== undefined) globalThis.MediaSource = origMS;
    else delete globalThis.MediaSource;
    if (origMMS !== undefined) globalThis.ManagedMediaSource = origMMS;
    else delete globalThis.ManagedMediaSource;
  }
});

test('Livestream #12 (Wave 107A): live_caps populates peerSupportedMimes & QUALITY_PRESETS apply exact bitrates and codecFamily in onStats', async () => {
  const pqRawKey = new Uint8Array(crypto.randomBytes(32));
  const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const origMR = globalThis.MediaRecorder;
  const origMS = globalThis.MediaSource;

  try {
    const supported = [
      'video/mp4;codecs="av01.0.04M.08,mp4a.40.2"',
      'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
    ];
    globalThis.MediaSource = { isTypeSupported: (m) => supported.includes(m) };

    const sentMsgs = [];
    const statsLog = [];
    let lastConstraints = null;
    let lastRecOpts = null;

    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: {
        mediaDevices: {
          async getUserMedia(constraints) {
            lastConstraints = constraints;
            const tracks = [
              { kind: 'video', enabled: true, onended: null, stop() {} },
              { kind: 'audio', enabled: true, onended: null, stop() {} },
            ];
            return {
              getTracks: () => tracks,
              getAudioTracks: () => tracks.filter((t) => t.kind === 'audio'),
            };
          },
        },
      },
    });

    globalThis.MediaRecorder = class MockMR {
      static isTypeSupported(m) { return supported.includes(m); }
      constructor(_stream, opts) {
        lastRecOpts = opts;
        this.state = 'inactive';
        this.mimeType = opts.mimeType || '';
      }
      start() { this.state = 'recording'; }
      stop() { this.state = 'inactive'; }
    };

    const ctrl = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        role: 'initiator',
        mediaSessionKey: pqRawKey,
        sendEncrypted: async (m) => { sentMsgs.push(m); },
      },
      epochRotationMs: 0,
      onStats: (s) => statsLog.push(s),
    });

    // announceCapabilities sends live_caps with locally detected decoder MIMEs
    const announced = await ctrl.announceCapabilities();
    assert.deepEqual(announced, supported);
    assert.ok(sentMsgs.some((m) => m.type === 'live_caps' && Array.isArray(m.supportedMimes) && m.supportedMimes.length === 2));

    // handleControlMessage('live_caps') sanitizes, deduplicates, and caps at 32 entries
    const noisyCaps = [
      'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
      'video/mp4;codecs="avc1.42E01E,mp4a.40.2"', // duplicate
      '',
      42,
      null,
      ...Array.from({ length: 40 }, (_, i) => `video/x-test-${i}`),
    ];
    await ctrl.handleControlMessage({ type: 'live_caps', supportedMimes: noisyCaps });
    assert.equal(ctrl.peerSupportedMimes.length, 32);
    assert.equal(ctrl.peerSupportedMimes[0], 'video/mp4;codecs="avc1.42E01E,mp4a.40.2"');

    // Verify QUALITY_PRESETS exact bitrates & constraints for low, balanced, high
    assert.equal(QUALITY_PRESETS.low.videoBitsPerSecond, 450_000);
    assert.equal(QUALITY_PRESETS.low.audioBitsPerSecond, 64_000);
    assert.equal(QUALITY_PRESETS.balanced.videoBitsPerSecond, 1_200_000);
    assert.equal(QUALITY_PRESETS.balanced.audioBitsPerSecond, 96_000);
    assert.equal(QUALITY_PRESETS.high.videoBitsPerSecond, 2_500_000);
    assert.equal(QUALITY_PRESETS.high.audioBitsPerSecond, 128_000);

    for (const q of ['low', 'balanced', 'high']) {
      const res = await ctrl.startBroadcast('camera', { quality: q, codec: 'auto' });
      // Peer only advertised H.264 fMP4, so even though local supports AV1, negotiation picks H.264!
      assert.equal(res.mimeType, 'video/mp4;codecs="avc1.42E01E,mp4a.40.2"');
      assert.equal(res.codecFamily, 'H.264');
      assert.equal(lastRecOpts.videoBitsPerSecond, QUALITY_PRESETS[q].videoBitsPerSecond);
      assert.equal(lastRecOpts.audioBitsPerSecond, QUALITY_PRESETS[q].audioBitsPerSecond);
      assert.equal(lastConstraints.video.width.ideal, QUALITY_PRESETS[q].width);
      assert.equal(lastConstraints.video.height.ideal, QUALITY_PRESETS[q].height);
      assert.equal(lastConstraints.video.frameRate.ideal, QUALITY_PRESETS[q].fps);
      assert.ok(statsLog.some((s) => s.state === 'broadcasting' && s.codecFamily === 'H.264' && s.quality === q));
      await ctrl.stop();
    }
  } finally {
    if (origNavDesc) Object.defineProperty(globalThis, 'navigator', origNavDesc);
    else delete globalThis.navigator;
    if (origMR !== undefined) globalThis.MediaRecorder = origMR;
    else delete globalThis.MediaRecorder;
    if (origMS !== undefined) globalThis.MediaSource = origMS;
    else delete globalThis.MediaSource;
  }
});

test('Livestream #13 (Wave 108B): Stealth 4096B bucket padding & Paranoid DAITA cover-frame pacer', async () => {
  assert.equal(STEALTH_BUCKET_BYTES, 4096);
  assert.equal(MEDIA_FRAME_MAGIC_PADDED, 0x57);
  assert.ok(PRIVACY_TIERS.standard && PRIVACY_TIERS.stealth && PRIVACY_TIERS.paranoid);

  const pqRawKey = new Uint8Array(crypto.randomBytes(32));
  const streamId = 'ls-stealth-0123456789abcdef';
  const { mediaKey, ivPrefix } = await deriveMediaEpochKey(pqRawKey, 0, streamId);

  // 1) Stealth mode pads variable-size payloads (17 B, 512 B, 3900 B, 5000 B) to exact 4096B multiples
  const sizes = [17, 512, 3900, 5000];
  const expectedWireSizes = [4096, 4096, 4096, 8192];
  for (let i = 0; i < sizes.length; i++) {
    const plain = new Uint8Array(crypto.randomBytes(sizes[i]));
    const frame = await encryptMediaFrame(mediaKey, ivPrefix, 0, i, plain, streamId, { privacyTier: 'stealth' });
    assert.equal(frame[0], MEDIA_FRAME_MAGIC_PADDED);
    assert.equal(frame.length % STEALTH_BUCKET_BYTES, 0);
    assert.equal(frame.length, expectedWireSizes[i]);

    const hdr = peekMediaFrameHeader(frame);
    assert.equal(hdr.magic, 0x57);
    assert.equal(hdr.epoch, 0);
    assert.equal(hdr.frameSeq, i);
    assert.equal(hdr.padded, true);

    const dec = await decryptMediaFrame(mediaKey, ivPrefix, frame, 0, streamId);
    assert.equal(dec.padded, true);
    assert.equal(dec.isCover, false);
    assert.deepEqual(Buffer.from(dec.plainBytes), Buffer.from(plain));
  }

  // 2) Paranoid cover frames authenticate via AES-256-GCM, are exact 4096B wire size,
  //    and are silently discarded on receiver without polluting _appendQueue or onDecryptedFrame
  const coverFrame = await encryptMediaFrame(mediaKey, ivPrefix, 0, 1, new Uint8Array(0), streamId, {
    privacyTier: 'paranoid',
    isCover: true,
  });
  assert.equal(coverFrame[0], MEDIA_FRAME_MAGIC_PADDED);
  assert.equal(coverFrame.length, STEALTH_BUCKET_BYTES);

  // 1-bit tamper on cover frame fails closed
  const tamperedCover = new Uint8Array(coverFrame);
  tamperedCover[HEADER_BYTES + 12] ^= 0x01;
  await assert.rejects(() => decryptMediaFrame(mediaKey, ivPrefix, tamperedCover, 0, streamId));

  const decCover = await decryptMediaFrame(mediaKey, ivPrefix, coverFrame, 0, streamId);
  assert.equal(decCover.isCover, true);
  assert.equal(decCover.padded, true);
  assert.equal(decCover.plainBytes.length, 0);

  const origMS = globalThis.MediaSource;
  const origCreateObjUrl = globalThis.URL && globalThis.URL.createObjectURL;
  const decryptedFrames = [];
  const rxStats = [];
  try {
    globalThis.MediaSource = class MockMS {
      static isTypeSupported() { return true; }
      addEventListener() {}
    };
    if (globalThis.URL) globalThis.URL.createObjectURL = () => 'blob:mock-daita';

    const fakeVideo = { play: () => Promise.resolve(), pause() {}, removeAttribute() {}, load() {} };
    const rxCtrl = new QVeilLivestreamController({
      roomClient: { state: 'connected', mediaSessionKey: pqRawKey },
      remoteVideoEl: fakeVideo,
      epochRotationMs: 0,
      onDecryptedFrame: (f) => decryptedFrames.push(f),
      onStats: (s) => rxStats.push(s),
    });

    const real0 = new Uint8Array(crypto.randomBytes(512));
    const real2 = new Uint8Array(crypto.randomBytes(1200));
    const f0 = await encryptMediaFrame(mediaKey, ivPrefix, 0, 0, real0, streamId, { privacyTier: 'paranoid' });
    const f2 = await encryptMediaFrame(mediaKey, ivPrefix, 0, 2, real2, streamId, { privacyTier: 'paranoid' });

    await rxCtrl.handleBinaryMessage({ type: 'live_media', streamId, epoch: 0, seq: 0, isInit: true }, f0);
    await rxCtrl.handleBinaryMessage({ type: 'live_media', streamId, epoch: 0, seq: 1, isInit: false }, coverFrame);
    await rxCtrl.handleBinaryMessage({ type: 'live_media', streamId, epoch: 0, seq: 2, isInit: false }, f2);

    assert.equal(rxCtrl.rxCoverFrames, 1);
    assert.equal(rxCtrl._appendQueue.length, 2);
    assert.equal(decryptedFrames.length, 2);
    assert.deepEqual(Buffer.from(decryptedFrames[0].plainBytes), Buffer.from(real0));
    assert.deepEqual(Buffer.from(decryptedFrames[1].plainBytes), Buffer.from(real2));
    assert.ok(rxStats.some((s) => s.rxCoverFrames === 1));
    await rxCtrl.stop();
  } finally {
    if (origMS !== undefined) globalThis.MediaSource = origMS;
    else delete globalThis.MediaSource;
    if (globalThis.URL && origCreateObjUrl) globalThis.URL.createObjectURL = origCreateObjUrl;
  }

  // 3) Paranoid mode DAITA cover-frame timer emits 4096B cover frames during silence and cleans up in stop()
  const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const origMR = globalThis.MediaRecorder;
  const sentFrames = [];
  const txStats = [];
  try {
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: {
        mediaDevices: {
          async getUserMedia() {
            const tracks = [{ kind: 'video', enabled: true, onended: null, stop() {} }];
            return { getTracks: () => tracks, getAudioTracks: () => [] };
          },
        },
      },
    });
    globalThis.MediaRecorder = class MockMR {
      static isTypeSupported() { return true; }
      constructor() {
        this.state = 'inactive';
        this.mimeType = 'video/webm;codecs=vp8';
      }
      start() { this.state = 'recording'; }
      stop() { this.state = 'inactive'; }
    };

    const txCtrl = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        role: 'initiator',
        mediaSessionKey: pqRawKey,
        sendEncrypted: async () => {},
        sendBinaryEncrypted: async (meta, frame) => { sentFrames.push({ meta, frame }); },
      },
      epochRotationMs: 0,
      onStats: (s) => txStats.push(s),
    });

    await txCtrl.startBroadcast('camera', {
      privacyTier: 'paranoid',
      coverIntervalMs: 25,
      coverIdleMs: 15,
    });
    assert.ok(txCtrl._coverTimer !== null);

    await new Promise((r) => setTimeout(r, 90));
    await txCtrl.stop();
    assert.equal(txCtrl._coverTimer, null);
    assert.ok(txCtrl.txCoverFrames >= 1);
    assert.ok(sentFrames.length >= 1);
    assert.ok(sentFrames.every((x) => x.frame.length === STEALTH_BUCKET_BYTES && x.frame[0] === MEDIA_FRAME_MAGIC_PADDED));
    assert.ok(txStats.some((s) => s.txCoverFrames >= 1 && s.privacyTier === 'paranoid'));
  } finally {
    if (origNavDesc) Object.defineProperty(globalThis, 'navigator', origNavDesc);
    else delete globalThis.navigator;
    if (origMR !== undefined) globalThis.MediaRecorder = origMR;
    else delete globalThis.MediaRecorder;
  }
});

test('Livestream #14 (Wave 113A): QVeilLivestreamController with enableFec=true + QVeilFec drops 2 shards mid-flight and recovers exact decrypted video frame', async () => {
  const QVeilFec = require('../public/qveil_fec');
  const pqRawKey = new Uint8Array(crypto.randomBytes(32));
  const capturedWireShards = [];
  const decryptedFrames = [];
  const rxStats = [];

  const txCtrl = new QVeilLivestreamController({
    roomClient: {
      state: 'connected',
      role: 'initiator',
      mediaSessionKey: pqRawKey,
      sendEncrypted: async () => {},
      sendBinaryEncrypted: async (meta, frame) => {
        capturedWireShards.push({ meta, frame: new Uint8Array(frame) });
      },
    },
    epochRotationMs: 0,
    enableFec: true,
    fecModule: QVeilFec,
  });

  const rxCtrl = new QVeilLivestreamController({
    roomClient: {
      state: 'connected',
      role: 'responder',
      mediaSessionKey: pqRawKey,
    },
    epochRotationMs: 0,
    enableFec: true,
    fecModule: QVeilFec,
    onDecryptedFrame: (f) => decryptedFrames.push(f),
    onStats: (s) => rxStats.push(s),
  });

  // 1) Send a 16 KiB video keyframe (> 4 KiB threshold) -> packetized into k=4 data + m=2 parity = 6 encrypted shards
  const bigVideoFrame = new Uint8Array(crypto.randomBytes(16384));
  const sendRes = await txCtrl.sendLiveChunk(bigVideoFrame, {
    mimeType: 'video/webm;codecs=vp9,opus',
    mode: 'camera',
    privacyTier: 'standard',
  });

  assert.ok(Array.isArray(sendRes.fecShards));
  assert.equal(sendRes.fecShards.length, 6); // k=4 + m=2
  assert.equal(capturedWireShards.length, 6);
  assert.ok(capturedWireShards.every((s) => s.meta.fec === true && s.meta.fecDataCount === 4 && s.meta.fecParityCount === 2));

  // Verify every shard has a distinct monotonically increasing seq (unique AES-GCM IV)
  assert.deepEqual(capturedWireShards.map((s) => s.meta.seq), [0, 1, 2, 3, 4, 5]);

  // 2) Drop 2 data shards mid-flight (shard 0 and shard 2) and deliver only the remaining 4 shards (1, 3, 4, 5)
  const droppedIndices = new Set([0, 2]);
  const survivingShards = capturedWireShards.filter((_, idx) => !droppedIndices.has(idx));
  assert.equal(survivingShards.length, 4);

  // Tampered surviving shard must still fail closed on PQ AEAD decryption before touching FEC
  const tamperedShard = new Uint8Array(survivingShards[0].frame);
  tamperedShard[HEADER_BYTES + 3] ^= 0x01;
  await assert.rejects(() => rxCtrl.handleBinaryMessage(survivingShards[0].meta, tamperedShard));
  assert.equal(decryptedFrames.length, 0);

  // Deliver the 4 intact surviving shards -> 0ms retransmit RS-FEC recovery!
  for (const s of survivingShards) {
    await rxCtrl.handleBinaryMessage(s.meta, s.frame);
  }

  assert.equal(decryptedFrames.length, 1);
  assert.equal(decryptedFrames[0].fecRecovered, true);
  assert.equal(decryptedFrames[0].isInit, true);
  assert.deepEqual(Buffer.from(decryptedFrames[0].plainBytes), Buffer.from(bigVideoFrame));
  assert.equal(rxCtrl.fecRecoveredFrames, 1);
  assert.ok(rxStats.some((s) => s.fecRecoveredFrames === 1 && s.enableFec === true));

  // 3) Small frame (<= 4 KiB) bypasses FEC and sends as 1 encrypted frame
  const beforeCount = capturedWireShards.length;
  const smallFrame = new Uint8Array(crypto.randomBytes(2048));
  const smallRes = await txCtrl.sendLiveChunk(smallFrame, { privacyTier: 'standard' });
  assert.equal(capturedWireShards.length, beforeCount + 1);
  assert.equal(smallRes.meta.fec, undefined);
  await rxCtrl.handleBinaryMessage(smallRes.meta, smallRes.encryptedFrame);
  assert.equal(decryptedFrames.length, 2);
  assert.deepEqual(Buffer.from(decryptedFrames[1].plainBytes), Buffer.from(smallFrame));

  await txCtrl.stop();
  await rxCtrl.stop();
});
