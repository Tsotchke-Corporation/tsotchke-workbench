'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const {
  FEC_MAGIC,
  FEC_HEADER_BYTES,
  FecFramePacketizer,
} = require('../public/qveil_fec.js');

const {
  CHUNK_MAGIC,
  CHUNK_HEADER_BYTES,
  packEncodedChunk,
  unpackEncodedChunk,
  QVeilWebCodecsPipeline,
} = require('../public/qveil_webcodecs.js');

const {
  MEDIA_FRAME_MAGIC_PADDED,
  STEALTH_BUCKET_BYTES,
  deriveMediaEpochKey,
  encryptMediaFrame,
  decryptMediaFrame,
} = require('../public/qveil_livestream.js');

const {
  QVeilRoomClient,
  scrubIceCandidate,
} = require('../public/qveil_room.js');

function mulberry32(seed) {
  let a = seed >>> 0;
  return function next() {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function fillDeterministic(len, rng) {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = Math.floor(rng() * 256);
  }
  return out;
}

function pickUniqueIndices(total, count, rng) {
  const pool = Array.from({ length: total }, (_, i) => i);
  for (let i = pool.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = pool[i];
    pool[i] = pool[j];
    pool[j] = tmp;
  }
  return pool.slice(0, count);
}

function shuffleInPlace(arr, rng) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
  return arr;
}

// ============================================================================
// Cert #1: Zero-Variance VBR Traffic-Analysis Resistance
// ============================================================================
test('Cert #1: Zero-Variance VBR Traffic-Analysis Resistance (100 stealth frames 10 B..3900 B -> identical 4096 B, stddev=0.00)', async () => {
  const rng = mulberry32(0x112a0001);
  const pqSessionKey = fillDeterministic(32, rng);
  const streamId = 'cert1-stealth-vbr';
  const epoch = 0;
  const { mediaKey, ivPrefix } = await deriveMediaEpochKey(pqSessionKey, epoch, streamId);

  const boundarySizes = [10, 11, 16, 32, 64, 127, 256, 512, 1024, 2048, 3000, 3899, 3900];
  const wireLengths = [];

  for (let i = 0; i < 100; i++) {
    const plainLen = i < boundarySizes.length
      ? boundarySizes[i]
      : 10 + Math.floor(rng() * (3900 - 10 + 1));
    const plain = fillDeterministic(plainLen, rng);

    const wire = await encryptMediaFrame(
      mediaKey,
      ivPrefix,
      epoch,
      i,
      plain,
      streamId,
      { privacyTier: 'stealth' }
    );

    assert.equal(wire[0], MEDIA_FRAME_MAGIC_PADDED, `Frame ${i} must use 0x57 stealth magic`);
    assert.equal(
      wire.byteLength,
      STEALTH_BUCKET_BYTES,
      `Frame ${i} (plainLen=${plainLen}) must be padded to exactly 4096 bytes`
    );
    wireLengths.push(wire.byteLength);

    const dec = await decryptMediaFrame(mediaKey, ivPrefix, wire, epoch, streamId);
    assert.equal(dec.epoch, epoch);
    assert.equal(dec.frameSeq, i);
    assert.equal(dec.padded, true);
    assert.equal(dec.isCover, false);
    assert.equal(dec.plainBytes.byteLength, plainLen);
    assert.equal(
      Buffer.compare(Buffer.from(dec.plainBytes), Buffer.from(plain)),
      0,
      `Frame ${i} decrypted bytes must match plaintext bit-for-bit`
    );
  }

  assert.equal(wireLengths.length, 100);
  const mean = wireLengths.reduce((acc, v) => acc + v, 0) / wireLengths.length;
  const variance = wireLengths.reduce((acc, v) => acc + (v - mean) ** 2, 0) / wireLengths.length;
  const stddev = Math.sqrt(variance);

  assert.equal(mean, 4096);
  assert.equal(stddev, 0);
  assert.equal(stddev.toFixed(2), '0.00');
});

// ============================================================================
// Cert #2: GF(256) RS-FEC + Stealth 4096B Padding Composition under 25%–33% Loss & Reordering
// ============================================================================
test('Cert #2: GF(256) RS-FEC (k=12, m=4) + Stealth 4096B Padding recovers exact 128 KiB AV1 keyframe SHA-256 under 4-shard loss & shuffling with 0 retransmits', async () => {
  const rng = mulberry32(0x112a0002);
  const pqSessionKey = fillDeterministic(32, rng);
  const streamId = 'cert2-fec-stealth-av1';
  const epoch = 3;
  const { mediaKey, ivPrefix } = await deriveMediaEpochKey(pqSessionKey, epoch, streamId);

  const keyframeSize = 128 * 1024; // 128 KiB simulated AV1 keyframe
  const keyframe = crypto.randomBytes(keyframeSize);
  const expectedSha256 = sha256Hex(keyframe);

  const dataCount = 12;
  const parityCount = 4;
  const totalShards = dataCount + parityCount; // 16 shards (dropping 4 = 25% total / 33.3% of k)

  // Run 5 trials: trial 0 drops 4 data shards (worst-case 33.3% data loss); trials 1..4 drop 4 random shards
  let seqCounter = 0;
  for (let trial = 0; trial < 5; trial++) {
    const sender = new FecFramePacketizer({ dataCount, parityCount });
    const fecPackets = sender.packetize(keyframe, {
      dataCount,
      parityCount,
      blockId: 100 + trial,
    });
    assert.equal(fecPackets.length, totalShards);

    // Encrypt every FEC shard under stealth 4096B padding
    const encryptedShards = [];
    for (let i = 0; i < fecPackets.length; i++) {
      const enc = await encryptMediaFrame(
        mediaKey,
        ivPrefix,
        epoch,
        seqCounter++,
        fecPackets[i],
        streamId,
        { privacyTier: 'stealth' }
      );
      assert.equal(enc[0], MEDIA_FRAME_MAGIC_PADDED);
      assert.equal(
        enc.byteLength % STEALTH_BUCKET_BYTES,
        0,
        `Encrypted shard ${i} must be an exact multiple of 4096 bytes`
      );
      encryptedShards.push({ idx: i, wire: enc });
    }

    // All encrypted shards in the block must have identical wire length (zero variance)
    const firstLen = encryptedShards[0].wire.byteLength;
    for (const s of encryptedShards) {
      assert.equal(s.wire.byteLength, firstLen);
    }

    // Drop 4 shards (25% of total 16 shards, 33.3% relative to k=12)
    const droppedIndices = trial === 0
      ? new Set([0, 3, 7, 11]) // 4 data shards lost -> requires all 4 parity shards
      : new Set(pickUniqueIndices(totalShards, 4, rng));

    const surviving = encryptedShards.filter((s) => !droppedIndices.has(s.idx));
    assert.equal(surviving.length, dataCount);

    // Shuffle remaining 12 shards to simulate severe network reordering
    shuffleInPlace(surviving, rng);

    // Decrypt surviving shards and feed into FecFramePacketizer with 0 retransmits
    const receiver = new FecFramePacketizer();
    let recovered = null;
    for (let i = 0; i < surviving.length; i++) {
      const dec = await decryptMediaFrame(mediaKey, ivPrefix, surviving[i].wire, epoch, streamId);
      assert.equal(dec.padded, true);
      assert.equal(dec.isCover, false);
      const res = receiver.receivePacket(dec.plainBytes);
      if (i < dataCount - 1) {
        assert.equal(res, null, 'Must not reconstruct before k=12 shards arrive');
      } else {
        recovered = res;
      }
    }

    assert.ok(recovered !== null, `Trial ${trial} must reconstruct 128 KiB keyframe`);
    assert.equal(recovered.blockId, 100 + trial);
    assert.equal(recovered.origLen, keyframeSize);
    assert.equal(recovered.data.byteLength, keyframeSize);
    assert.equal(
      sha256Hex(recovered.data),
      expectedSha256,
      `Trial ${trial} recovered 128 KiB AV1 keyframe SHA-256 mismatch`
    );
    const anyDataDropped = [...droppedIndices].some((idx) => idx < dataCount);
    assert.equal(recovered.recoveredFromParity, anyDataDropped);
  }
});

// ============================================================================
// Cert #3: 500-Iteration Fuzz of 0x57 Stealth, 0x58 FEC, & 0x59 WebCodecs Frames
// ============================================================================
test('Cert #3: 500-Iteration Fuzz of 0x57 Stealth, 0x58 FEC, & 0x59 WebCodecs Frames (0 unhandled exceptions, 100% fail-closed rejection)', async () => {
  const rng = mulberry32(0x112a0003);
  const pqSessionKey = fillDeterministic(32, rng);
  const streamId = 'cert3-fuzz-stream';
  const epoch = 1;
  const { mediaKey, ivPrefix } = await deriveMediaEpochKey(pqSessionKey, epoch, streamId);

  // Prepare valid baseline frames for each wire protocol
  const validStealth = await encryptMediaFrame(
    mediaKey,
    ivPrefix,
    epoch,
    42,
    fillDeterministic(512, rng),
    streamId,
    { privacyTier: 'stealth' }
  );
  const fecSender = new FecFramePacketizer({ dataCount: 6, parityCount: 2 });
  const validFecPackets = fecSender.packetize(fillDeterministic(600, rng), {
    dataCount: 6,
    parityCount: 2,
    blockId: 77,
  });
  const validWebCodecs = packEncodedChunk({
    data: fillDeterministic(256, rng),
    isKeyframe: true,
    svcLayer: 1,
    timestampUs: 123_456_789,
    epochRotation: false,
  });

  // Helper to craft a valid AES-GCM 0x57 frame with an arbitrary inner envelope (for testing inner origLen / truncation checks)
  async function craftStealthWithInnerPlaintext(innerPt, seq) {
    const header = new Uint8Array(9);
    header[0] = MEDIA_FRAME_MAGIC_PADDED;
    const hdv = new DataView(header.buffer);
    hdv.setUint32(1, epoch, false);
    hdv.setUint32(5, seq, false);
    const sidBytes = new TextEncoder().encode(streamId);
    const aad = new Uint8Array(9 + sidBytes.length);
    aad.set(header, 0);
    aad.set(sidBytes, 9);
    const iv = new Uint8Array(12);
    iv.set(ivPrefix, 0);
    const idv = new DataView(iv.buffer);
    idv.setUint32(4, epoch, false);
    idv.setUint32(8, seq, false);
    const ct = new Uint8Array(
      await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, mediaKey, innerPt)
    );
    const out = new Uint8Array(21 + ct.length);
    out.set(header, 0);
    out.set(iv, 9);
    out.set(ct, 21);
    return out;
  }

  let stealthRejected = 0;
  let fecRejected = 0;
  let webcodecsRejected = 0;

  const TOTAL_ITERATIONS = 500;
  for (let iter = 0; iter < TOTAL_ITERATIONS; iter++) {
    const target = iter % 3;

    if (target === 0) {
      // --- 0x57 Stealth Frame Fuzzing ---
      const mode = Math.floor(rng() * 9);
      let mutated = new Uint8Array(validStealth);
      let testEpoch = epoch;
      let testStreamId = streamId;

      if (mode === 0) {
        // Corrupt magic byte to non-0x56/0x57
        let badMagic = Math.floor(rng() * 256);
        if (badMagic === 0x56 || badMagic === 0x57) badMagic = 0x55;
        mutated[0] = badMagic;
      } else if (mode === 1) {
        // Truncate to random length < valid length
        const cut = Math.floor(rng() * (mutated.length - 1));
        mutated = mutated.slice(0, cut);
      } else if (mode === 2) {
        // Flip random bit in GCM authentication tag (last 16 bytes)
        const pos = mutated.length - 1 - Math.floor(rng() * 16);
        mutated[pos] ^= 1 << Math.floor(rng() * 8);
      } else if (mode === 3) {
        // Flip random bit in ciphertext body
        const pos = 21 + Math.floor(rng() * (mutated.length - 21 - 16));
        mutated[pos] ^= 1 << Math.floor(rng() * 8);
      } else if (mode === 4) {
        // Corrupt header epoch or frameSeq (bytes 1..8)
        const pos = 1 + Math.floor(rng() * 8);
        mutated[pos] ^= 0x01 + Math.floor(rng() * 255);
      } else if (mode === 5) {
        // Corrupt IV prefix or IV epoch/seq binding (bytes 9..20)
        const pos = 9 + Math.floor(rng() * 12);
        mutated[pos] ^= 0x01 + Math.floor(rng() * 255);
      } else if (mode === 6) {
        // Valid ciphertext, wrong expectedEpoch or expectedStreamId
        if (rng() < 0.5) {
          testEpoch = epoch + 1 + Math.floor(rng() * 10);
        } else {
          testStreamId = `${streamId}-wrong-${iter}`;
        }
      } else if (mode === 7) {
        // Crafted inner envelope with origLen > pt.length - 5 (including 0xffffffff)
        const inner = new Uint8Array(64);
        inner[0] = 0x01; // PADDED_FLAG_BUCKET
        const badOrigLen = rng() < 0.5 ? 0xffffffff : 60 + Math.floor(rng() * 10000);
        new DataView(inner.buffer).setUint32(1, badOrigLen, false);
        mutated = await craftStealthWithInnerPlaintext(inner, 10000 + iter);
      } else {
        // Crafted inner envelope truncated to < 5 bytes
        const shortInner = new Uint8Array(Math.floor(rng() * 5));
        mutated = await craftStealthWithInnerPlaintext(shortInner, 20000 + iter);
      }

      let threw = false;
      try {
        await decryptMediaFrame(mediaKey, ivPrefix, mutated, testEpoch, testStreamId);
      } catch (_err) {
        threw = true;
      }
      assert.equal(threw, true, `0x57 Stealth fuzz iter=${iter} mode=${mode} MUST fail closed`);
      stealthRejected++;
    } else if (target === 1) {
      // --- 0x58 FEC Frame Fuzzing ---
      const mode = Math.floor(rng() * 8);
      const basePkt = validFecPackets[iter % validFecPackets.length];
      let mutated = new Uint8Array(basePkt);

      if (mode === 0) {
        // Corrupt magic byte
        let badMagic = Math.floor(rng() * 256);
        if (badMagic === FEC_MAGIC) badMagic = 0x57;
        mutated[0] = badMagic;
      } else if (mode === 1) {
        // Truncate below 12-byte header
        mutated = mutated.slice(0, Math.floor(rng() * FEC_HEADER_BYTES));
      } else if (mode === 2) {
        // Exact 12-byte header with 0-byte payload
        mutated = mutated.slice(0, FEC_HEADER_BYTES);
      } else if (mode === 3) {
        // Invalid dataCount (0 or > 64)
        mutated[6] = rng() < 0.5 ? 0 : 65 + Math.floor(rng() * (255 - 65));
      } else if (mode === 4) {
        // Invalid parityCount (0 or > 32)
        mutated[7] = rng() < 0.5 ? 0 : 33 + Math.floor(rng() * (255 - 33));
      } else if (mode === 5) {
        // Invalid shardIdx >= dataCount + parityCount
        const total = mutated[6] + mutated[7];
        mutated[5] = total + Math.floor(rng() * (256 - total));
      } else if (mode === 6) {
        // Impossible origLen > dataCount * payload.byteLength (OOM / zero-pad attack)
        const payloadLen = mutated.byteLength - FEC_HEADER_BYTES;
        const maxPossible = mutated[6] * payloadLen;
        const badOrigLen = rng() < 0.5 ? 0xffffffff : maxPossible + 1 + Math.floor(rng() * 65536);
        new DataView(mutated.buffer).setUint32(8, badOrigLen, false);
      } else {
        // Inconsistent metadata across shards of the same blockId in receivePacket
        const rx = new FecFramePacketizer();
        rx.receivePacket(validFecPackets[0]);
        const conflicting = new Uint8Array(validFecPackets[1]);
        const field = Math.floor(rng() * 4);
        if (field === 0) conflicting[6] = 7; // dataCount mismatch
        else if (field === 1) conflicting[7] = 3; // parityCount mismatch
        else if (field === 2) new DataView(conflicting.buffer).setUint32(8, 599, false); // origLen mismatch
        else conflicting.set(conflicting.subarray(0, conflicting.length - 1)); // fallback below

        const toFeed = field === 3 ? conflicting.slice(0, conflicting.length - 1) : conflicting;
        let threw = false;
        try {
          rx.receivePacket(toFeed);
        } catch (_err) {
          threw = true;
        }
        assert.equal(threw, true, `0x58 FEC inconsistent-metadata fuzz iter=${iter} field=${field} MUST fail closed`);
        fecRejected++;
        continue;
      }

      let threw = false;
      try {
        const rx = new FecFramePacketizer();
        rx.receivePacket(mutated);
      } catch (_err) {
        threw = true;
      }
      assert.equal(threw, true, `0x58 FEC fuzz iter=${iter} mode=${mode} MUST fail closed`);
      fecRejected++;
    } else {
      // --- 0x59 WebCodecs Frame Fuzzing ---
      const mode = Math.floor(rng() * 6);
      let mutated = new Uint8Array(validWebCodecs);

      if (mode === 0) {
        // Corrupt magic byte
        let badMagic = Math.floor(rng() * 256);
        if (badMagic === CHUNK_MAGIC) badMagic = 0x58;
        mutated[0] = badMagic;
      } else if (mode === 1) {
        // Truncate below 14-byte header
        mutated = mutated.slice(0, Math.floor(rng() * CHUNK_HEADER_BYTES));
      } else if (mode === 2) {
        // Truncate payload shorter than declared payloadLen
        const cut = CHUNK_HEADER_BYTES + Math.floor(rng() * (mutated.length - CHUNK_HEADER_BYTES));
        mutated = mutated.slice(0, cut);
      } else if (mode === 3) {
        // Inflate payloadLen beyond buffer length (including 0xffffffff)
        const actualPayload = mutated.length - CHUNK_HEADER_BYTES;
        const badLen = rng() < 0.5 ? 0xffffffff : actualPayload + 1 + Math.floor(rng() * 65536);
        new DataView(mutated.buffer).setUint32(10, badLen, false);
      } else if (mode === 4) {
        // Deflate payloadLen below actual buffer payload length (trailing garbage / length corruption)
        const actualPayload = mutated.length - CHUNK_HEADER_BYTES;
        const smallerLen = Math.floor(rng() * actualPayload);
        new DataView(mutated.buffer).setUint32(10, smallerLen, false);
      } else {
        // Set reserved upper flag bits (bits 5..7, mask 0xe0)
        const badBits = (1 + Math.floor(rng() * 7)) << 5; // 0x20, 0x40, ..., 0xe0
        mutated[1] |= badBits;
      }

      let threw = false;
      try {
        unpackEncodedChunk(mutated);
      } catch (_err) {
        threw = true;
      }
      assert.equal(threw, true, `0x59 WebCodecs fuzz iter=${iter} mode=${mode} MUST fail closed`);
      webcodecsRejected++;
    }
  }

  assert.equal(stealthRejected + fecRejected + webcodecsRejected, TOTAL_ITERATIONS);
  assert.ok(stealthRejected >= 166);
  assert.ok(fecRejected >= 166);
  assert.ok(webcodecsRejected >= 166);
});

// ============================================================================
// Cert #4: PLI-Flood DoS + SVC L1T3 Congestion Pruning
// ============================================================================
test('Cert #4: PLI-Flood DoS (100 rapid handlePLI -> <=1 keyframe/500ms) + SVC L1T3 dropTemporalLayerAbove(0) preserves 100% T0 & drops 100% T1/T2', () => {
  let fakeNow = 50_000;
  let keyframeTriggers = 0;

  const pipeline = new QVeilWebCodecsPipeline({
    clock: () => fakeNow,
    onRequestKeyframe: () => {
      keyframeTriggers++;
    },
  });

  // 4a. Tight-loop 100 rapid PLI flood within a single 500ms window (100 calls * 4ms = 400ms < 500ms)
  let acceptedInWindow1 = 0;
  for (let i = 0; i < 100; i++) {
    const res = pipeline.handlePLI(`flood-${i}`);
    if (res.accepted) {
      acceptedInWindow1++;
      assert.equal(res.keyframeScheduled, true);
      assert.equal(res.rateLimited, false);
    } else {
      assert.equal(res.keyframeScheduled, false);
      assert.equal(res.rateLimited, true);
      assert.ok(res.retryAfterMs > 0 && res.retryAfterMs <= 500);
    }
    fakeNow += 4;
  }
  assert.equal(acceptedInWindow1, 1, '100 rapid PLIs in <500ms must trigger at most 1 keyframe');
  assert.equal(keyframeTriggers, 1);
  assert.equal(pipeline.stats.pliRequestsReceived, 100);
  assert.equal(pipeline.stats.pliAccepted, 1);
  assert.equal(pipeline.stats.pliRateLimited, 99);

  // Advance across two more 500ms windows, firing 100 rapid PLIs in each window
  fakeNow = 50_500;
  let acceptedInWindow2 = 0;
  for (let i = 0; i < 100; i++) {
    if (pipeline.handlePLI(`flood-w2-${i}`).accepted) acceptedInWindow2++;
    fakeNow += 4;
  }
  assert.equal(acceptedInWindow2, 1, 'Second 500ms window must trigger exactly 1 keyframe');

  fakeNow = 51_000;
  let acceptedInWindow3 = 0;
  for (let i = 0; i < 100; i++) {
    if (pipeline.handlePLI(`flood-w3-${i}`).accepted) acceptedInWindow3++;
    fakeNow += 4;
  }
  assert.equal(acceptedInWindow3, 1, 'Third 500ms window must trigger exactly 1 keyframe');
  assert.equal(keyframeTriggers, 3);
  assert.equal(pipeline.stats.pliRequestsReceived, 300);
  assert.equal(pipeline.stats.pliAccepted, 3);
  assert.equal(pipeline.stats.pliRateLimited, 297);

  // 4b. SVC L1T3 congestion pruning
  // Build a 60-frame L1T3 GOP sequence: 5 T0 keyframes, 15 T0 base delta frames, 20 T1 frames, 20 T2 frames
  const frames = [];
  let ts = 0;
  for (let gop = 0; gop < 5; gop++) {
    // 12 frames per GOP: [T0-key, T2, T1, T2, T0, T2, T1, T2, T0, T2, T1, T2] -> wait: let's make exact counts:
    // 1 T0-key + 3 T0-delta + 4 T1 + 4 T2 = 12 frames per GOP * 5 GOPs = 60 frames
    const pattern = [
      { key: true, layer: 0 },
      { key: false, layer: 2 },
      { key: false, layer: 1 },
      { key: false, layer: 2 },
      { key: false, layer: 0 },
      { key: false, layer: 1 },
      { key: false, layer: 2 },
      { key: false, layer: 0 },
      { key: false, layer: 1 },
      { key: false, layer: 2 },
      { key: false, layer: 0 },
      { key: false, layer: 1 },
    ];
    for (const p of pattern) {
      frames.push(
        packEncodedChunk({
          data: new Uint8Array([gop, p.layer, p.key ? 1 : 0]),
          isKeyframe: p.key,
          svcLayer: p.layer,
          timestampUs: ts,
        })
      );
      ts += 33_333;
    }
  }
  assert.equal(frames.length, 60);

  // dropTemporalLayerAbove(0) -> drop 100% of T1 & T2, preserve 100% of T0 keyframes & base frames
  pipeline.dropTemporalLayerAbove(0);
  const keptT0 = pipeline.filterChunks(frames);
  assert.equal(keptT0.length, 20, 'Must preserve all 20 T0 frames (5 keyframes + 15 base delta frames)');
  let keptKeyframes = 0;
  let keptBaseDeltas = 0;
  for (const raw of keptT0) {
    const u = unpackEncodedChunk(raw);
    assert.equal(u.svcLayer, 0, 'Zero T1/T2 frames may pass when maxTemporalLayer=0');
    if (u.isKeyframe) keptKeyframes++;
    else keptBaseDeltas++;
  }
  assert.equal(keptKeyframes, 5, '100% of T0 keyframes must be preserved');
  assert.equal(keptBaseDeltas, 15, '100% of T0 base delta frames must be preserved');

  // Verify dropTemporalLayerAbove(1) keeps T0 + T1 (40 frames) and drops all T2 (20 frames)
  pipeline.dropTemporalLayerAbove(1);
  const keptT0T1 = pipeline.filterChunks(frames);
  assert.equal(keptT0T1.length, 40);
  for (const raw of keptT0T1) {
    assert.ok(unpackEncodedChunk(raw).svcLayer <= 1);
  }

  // Verify dropTemporalLayerAbove(2) restores full L1T3 stream (60 frames)
  pipeline.dropTemporalLayerAbove(2);
  assert.equal(pipeline.filterChunks(frames).length, 60);
});

// ============================================================================
// Cert #5: Zero-Leak STUN/ICE Static + Runtime Audit
// ============================================================================
test('Cert #5: Zero-Leak STUN/ICE Static + Runtime Audit (0 hardcoded public STUN URLs; scrubIceCandidate rejects 100% host/srflx/prflx & allows relay)', () => {
  const publicDir = path.join(__dirname, '..', 'public');
  const auditedFiles = ['qveil_room.js', 'qveil_livestream.js'];

  for (const filename of auditedFiles) {
    const src = fs.readFileSync(path.join(publicDir, filename), 'utf8');
    assert.equal(
      /stun\.l\.google\.com/i.test(src),
      false,
      `${filename} must NOT contain hardcoded stun.l.google.com`
    );
    assert.equal(
      /stun\.cloudflare\.com/i.test(src),
      false,
      `${filename} must NOT contain hardcoded stun.cloudflare.com`
    );
    assert.equal(
      /['"`]stuns?:\/\//i.test(src) || /['"`]stuns?:/i.test(src),
      false,
      `${filename} must NOT contain any hardcoded stun: or stuns: URL`
    );
  }

  // Runtime audit of scrubIceCandidate (both direct export and static method)
  const forbiddenCandidates = [
    // typ host — IPv4 private, IPv4 public, IPv6 global, IPv6 link-local, mDNS .local, uppercase
    'candidate:1 1 udp 2122260223 192.168.1.42 54321 typ host generation 0',
    'candidate:2 1 udp 2122260223 10.0.0.7 51234 typ host tcptype active',
    'candidate:3 1 udp 2122260223 203.0.113.5 40000 typ host generation 0',
    'candidate:4 1 udp 2122262783 2001:db8:85a3::8a2e:370:7334 55555 typ host generation 0',
    'candidate:5 1 udp 2122262783 fe80::1ff:fe23:4567:890a 55556 typ host generation 0',
    'candidate:6 1 udp 2122260223 a1b2c3d4-e5f6-7890-abcd-ef1234567890.local 60123 typ host generation 0',
    'candidate:7 1 tcp 1518280447 f0e1d2c3-b4a5-6789-0abc-def123456789.local 9 TYP HOST tcptype active',
    // typ srflx — IPv4, IPv6
    'candidate:8 1 udp 1686052607 198.51.100.22 61234 typ srflx raddr 192.168.1.42 rport 54321 generation 0',
    'candidate:9 1 udp 1686052607 2001:db8::99 61235 typ srflx raddr :: rport 0 generation 0',
    'candidate:10 1 udp 1686052607 198.51.100.23 61236 TYP SRFLX raddr 10.0.0.7 rport 51234',
    // typ prflx — IPv4, IPv6
    'candidate:11 1 udp 1853824767 198.51.100.44 49152 typ prflx raddr 192.168.1.42 rport 54321',
    'candidate:12 1 udp 1853824767 2001:db8::ab 49153 typ prflx raddr :: rport 0',
    'candidate:13 1 udp 1853824767 203.0.113.99 49154 TYP PRFLX raddr 172.16.0.2 rport 12345',
    // Malformed / missing typ / non-strings
    '',
    'candidate:99 1 udp 2122260223 192.168.1.42 54321 generation 0',
    'candidate:100 1 udp 12345 198.51.100.1 9999 typ unknown',
    null,
    undefined,
  ];

  for (const cand of forbiddenCandidates) {
    assert.equal(
      scrubIceCandidate(cand),
      null,
      `scrubIceCandidate (default strict) MUST reject: ${String(cand)}`
    );
    assert.equal(
      scrubIceCandidate(cand, 'strict'),
      null,
      `scrubIceCandidate ('strict') MUST reject: ${String(cand)}`
    );
    assert.equal(
      QVeilRoomClient.scrubIceCandidate(cand, 'strict'),
      null,
      `QVeilRoomClient.scrubIceCandidate MUST reject: ${String(cand)}`
    );
  }

  const allowedRelayCandidates = [
    'candidate:20 1 udp 41885439 198.51.100.200 58123 typ relay raddr 0.0.0.0 rport 0 generation 0',
    'candidate:21 1 tcp 41885438 2001:db8:cafe::1 443 typ relay raddr :: rport 0 tcptype passive',
    'candidate:22 1 udp 41885439 203.0.113.250 3478 TYP RELAY raddr 0.0.0.0 rport 0',
  ];

  for (const cand of allowedRelayCandidates) {
    assert.equal(
      scrubIceCandidate(cand),
      cand,
      `scrubIceCandidate MUST allow relay candidate: ${cand}`
    );
    assert.equal(
      QVeilRoomClient.scrubIceCandidate(cand, 'strict'),
      cand,
      `QVeilRoomClient.scrubIceCandidate MUST allow relay candidate: ${cand}`
    );
  }
});
