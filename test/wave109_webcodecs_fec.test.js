'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const {
  GF_PRIM_POLY,
  FEC_MAGIC,
  FEC_HEADER_BYTES,
  gfMul,
  gfDiv,
  gfInv,
  encodeBlock,
  decodeBlock,
  FecFramePacketizer,
} = require('../public/qveil_fec.js');

const {
  CHUNK_MAGIC,
  CHUNK_HEADER_BYTES,
  packEncodedChunk,
  unpackEncodedChunk,
  QVeilWebTransportBridge,
  QVeilWebCodecsPipeline,
} = require('../public/qveil_webcodecs.js');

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

test('Test #1: GF(256) Reed-Solomon encodeBlock/decodeBlock recovers 100% bit-exact data across 50 randomized loss patterns and fails cleanly when >m shards lost', () => {
  // Verify GF(256) field axioms first
  assert.equal(GF_PRIM_POLY, 0x11d);
  for (let a = 1; a < 256; a++) {
    assert.equal(gfMul(a, gfInv(a)), 1, `a * inv(a) must equal 1 for a=${a}`);
    assert.equal(gfDiv(a, a), 1, `a / a must equal 1 for a=${a}`);
  }

  const rng = mulberry32(0x109f3c42);
  const configs = [
    { k: 10, m: 4, len: 512 },   // up to 28.6% loss
    { k: 12, m: 5, len: 1024 },  // up to 29.4% loss
    { k: 7, m: 3, len: 333 },    // odd byte length, up to 30% loss
    { k: 16, m: 7, len: 257 },   // up to 30.4% loss
    { k: 20, m: 8, len: 128 },   // 28.6% loss
  ];

  for (let trial = 0; trial < 50; trial++) {
    const cfg = configs[trial % configs.length];
    const { k, m, len } = cfg;

    // Generate random data shards
    const dataShards = Array.from({ length: k }, () => {
      const s = new Uint8Array(len);
      for (let b = 0; b < len; b++) {
        s[b] = Math.floor(rng() * 256);
      }
      return s;
    });

    const encoded = encodeBlock(dataShards, m);
    assert.equal(encoded.length, k + m);

    // Systematic check: first k shards are bit-identical to original data shards
    for (let i = 0; i < k; i++) {
      assert.equal(Buffer.compare(Buffer.from(encoded[i]), Buffer.from(dataShards[i])), 0);
    }

    // Lose between 1 and m arbitrary shards (mix of data and parity)
    const lossCount = 1 + (trial % m);
    const dropped = pickUniqueIndices(k + m, lossCount, rng);
    const received = encoded.slice();
    for (const idx of dropped) {
      received[idx] = trial % 2 === 0 ? null : undefined;
    }

    const decoded = decodeBlock(received, k);
    assert.equal(decoded.length, k);
    for (let i = 0; i < k; i++) {
      assert.equal(
        Buffer.compare(Buffer.from(decoded[i]), Buffer.from(dataShards[i])),
        0,
        `Trial ${trial} shard ${i} mismatch after losing ${lossCount}/${k + m} shards`
      );
    }
  }

  // Failure mode: losing m + 1 shards must throw cleanly
  const k = 10;
  const m = 4;
  const data = Array.from({ length: k }, (_, i) => new Uint8Array(64).fill(i + 1));
  const encoded = encodeBlock(data, m);
  const tooManyLost = encoded.slice();
  for (let i = 0; i < m + 1; i++) {
    tooManyLost[i] = null;
  }
  assert.throws(
    () => decodeBlock(tooManyLost, k),
    /Insufficient shards/i,
    'decodeBlock must fail cleanly when >m shards are lost'
  );
});

test('Test #2: FecFramePacketizer splits 180 KiB AV1 keyframe into k=12, m=4, drops 4 random shards, and recovers exact SHA-256 with 0 retransmits', () => {
  const keyframeSize = 180 * 1024; // 180 KiB simulated AV1 keyframe
  const keyframe = crypto.randomBytes(keyframeSize);
  const expectedHash = sha256Hex(keyframe);

  const sender = new FecFramePacketizer({ dataCount: 12, parityCount: 4 });
  const packets = sender.packetize(keyframe, { dataCount: 12, parityCount: 4, blockId: 42 });

  assert.equal(packets.length, 16, '12 data + 4 parity = 16 packets');

  // Verify compact 12-byte header format on every packet
  for (let i = 0; i < packets.length; i++) {
    const pkt = packets[i];
    assert.equal(pkt[0], FEC_MAGIC);
    const hdr = FecFramePacketizer.parseHeader(pkt);
    assert.equal(hdr.blockId, 42);
    assert.equal(hdr.shardIdx, i);
    assert.equal(hdr.dataCount, 12);
    assert.equal(hdr.parityCount, 4);
    assert.equal(hdr.origLen, keyframeSize);
    assert.equal(pkt.byteLength, FEC_HEADER_BYTES + Math.ceil(keyframeSize / 12));
  }

  // Drop 4 random shards (including data shards!) and shuffle arrival order
  const rng = mulberry32(0xdeadbeef);
  const droppedSet = new Set(pickUniqueIndices(16, 4, rng));
  // Ensure at least one data shard is dropped so RS recovery is actually exercised
  if (![...droppedSet].some((idx) => idx < 12)) {
    droppedSet.delete([...droppedSet][0]);
    droppedSet.add(3);
  }
  const surviving = packets.filter((_, idx) => !droppedSet.has(idx));
  assert.equal(surviving.length, 12);

  // Shuffle surviving packets to simulate QUIC out-of-order datagram delivery
  for (let i = surviving.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = surviving[i];
    surviving[i] = surviving[j];
    surviving[j] = tmp;
  }

  const receiver = new FecFramePacketizer();
  let recovered = null;
  for (const pkt of surviving) {
    const res = receiver.receivePacket(pkt);
    if (res !== null) {
      recovered = res;
    }
  }

  assert.ok(recovered !== null, 'Receiver must reconstruct keyframe once 12 packets arrive');
  assert.equal(recovered.blockId, 42);
  assert.equal(recovered.origLen, keyframeSize);
  assert.equal(recovered.recoveredFromParity, true);
  assert.equal(recovered.data.byteLength, keyframeSize);
  assert.equal(sha256Hex(recovered.data), expectedHash, 'Recovered 180 KiB keyframe SHA-256 must match bit-for-bit');
});

test('Test #3: QVeilWebCodecsPipeline chunk framing round-trip, SVC L1T3 temporal layer pruning, and 500ms PLI rate-limit guard', () => {
  let fakeNow = 10_000;
  let keyframeCallbacks = 0;

  const pipeline = new QVeilWebCodecsPipeline({
    clock: () => fakeNow,
    onRequestKeyframe: () => {
      keyframeCallbacks++;
    },
  });

  // 3a. packEncodedChunk / unpackEncodedChunk round-trip
  const payload = crypto.randomBytes(1337);
  const packed = packEncodedChunk({
    data: payload,
    isKeyframe: true,
    svcLayer: 0,
    timestampUs: 987_654_321,
    epochRotation: true,
  });

  assert.equal(packed[0], CHUNK_MAGIC);
  assert.equal(packed.byteLength, CHUNK_HEADER_BYTES + payload.byteLength);

  const unpacked = unpackEncodedChunk(packed);
  assert.equal(unpacked.magic, CHUNK_MAGIC);
  assert.equal(unpacked.isKeyframe, true);
  assert.equal(unpacked.type, 'key');
  assert.equal(unpacked.svcLayer, 0);
  assert.equal(unpacked.epochRotation, true);
  assert.equal(unpacked.timestampUs, 987_654_321);
  assert.equal(unpacked.payloadLen, payload.byteLength);
  assert.equal(Buffer.compare(Buffer.from(unpacked.data), payload), 0);

  // 3b. SVC L1T3 temporal layer pruning (T0, T1, T2)
  const svcStream = [
    packEncodedChunk({ data: new Uint8Array([1]), isKeyframe: true, svcLayer: 0, timestampUs: 0 }),
    packEncodedChunk({ data: new Uint8Array([2]), isKeyframe: false, svcLayer: 2, timestampUs: 33_333 }),
    packEncodedChunk({ data: new Uint8Array([3]), isKeyframe: false, svcLayer: 1, timestampUs: 66_666 }),
    packEncodedChunk({ data: new Uint8Array([4]), isKeyframe: false, svcLayer: 2, timestampUs: 100_000 }),
    packEncodedChunk({ data: new Uint8Array([5]), isKeyframe: false, svcLayer: 0, timestampUs: 133_333 }),
    packEncodedChunk({ data: new Uint8Array([6]), isKeyframe: false, svcLayer: 2, timestampUs: 166_666 }),
    packEncodedChunk({ data: new Uint8Array([7]), isKeyframe: false, svcLayer: 1, timestampUs: 200_000 }),
  ];

  // maxLayer = 0 -> keep only T0 base frames (2 frames)
  pipeline.dropTemporalLayerAbove(0);
  const t0Only = pipeline.filterChunks(svcStream);
  assert.equal(t0Only.length, 2);
  for (const frame of t0Only) {
    assert.equal(unpackEncodedChunk(frame).svcLayer, 0);
  }

  // maxLayer = 1 -> keep T0 + T1 frames (4 frames)
  pipeline.dropTemporalLayerAbove(1);
  const t0t1 = pipeline.filterChunks(svcStream);
  assert.equal(t0t1.length, 4);
  for (const frame of t0t1) {
    assert.ok(unpackEncodedChunk(frame).svcLayer <= 1);
  }

  // maxLayer = 2 -> keep all T0 + T1 + T2 frames (7 frames)
  pipeline.dropTemporalLayerAbove(2);
  assert.equal(pipeline.filterChunks(svcStream).length, 7);

  // 3c. handlePLI() 500ms rate-limit guard: rapid 10x PLI flood triggers only 1 keyframe
  let acceptedCount = 0;
  for (let i = 0; i < 10; i++) {
    const res = pipeline.handlePLI('flood-test');
    if (res.accepted) acceptedCount++;
    fakeNow += 20; // 10 calls over 200ms (< 500ms window)
  }
  assert.equal(acceptedCount, 1, 'Rapid 10x PLI flood within 500ms must trigger only 1 keyframe');
  assert.equal(keyframeCallbacks, 1);
  assert.equal(pipeline.stats.pliRateLimited, 9);
  assert.equal(pipeline.consumeKeyframeFlag().keyframe, true);

  // After 500ms elapses, next PLI is accepted
  fakeNow += 500;
  const afterCooldown = pipeline.handlePLI('post-cooldown');
  assert.equal(afterCooldown.accepted, true);
  assert.equal(keyframeCallbacks, 2);

  // Mandatory IDR keyframe on PQ epoch rotation bypasses PLI rate limit immediately
  const epochRes = pipeline.onPqEpochRotation(7);
  assert.equal(epochRes.keyframeScheduled, true);
  assert.equal(epochRes.mandatory, true);
  assert.equal(epochRes.epoch, 7);
  assert.equal(keyframeCallbacks, 3);
  const flags = pipeline.consumeKeyframeFlag();
  assert.equal(flags.keyframe, true);
  assert.equal(flags.epochRotation, true);
});

test('Test #4: QVeilWebTransportBridge gracefully falls back to roomClient.sendBinary when WebTransport is unavailable', async () => {
  const sentPayloads = [];
  const mockRoomClient = {
    async sendBinary(bytes) {
      sentPayloads.push(new Uint8Array(bytes));
    },
  };

  // Ensure WebTransport is undefined in this test scope
  const prevWT = globalThis.WebTransport;
  delete globalThis.WebTransport;

  try {
    const stateEvents = [];
    const bridge = new QVeilWebTransportBridge({
      url: 'https://relay.qveil.local:4433/wt',
      roomClient: mockRoomClient,
      onStateChange: (ev) => stateEvents.push(ev),
    });

    const conn = await bridge.connect();
    assert.equal(conn.mode, 'fallback');
    assert.equal(conn.connected, true);
    assert.equal(conn.fallbackReason, 'webtransport_unavailable');
    assert.equal(bridge.mode, 'fallback');

    const pkt1 = new Uint8Array([0x58, 1, 2, 3, 4]);
    const pkt2 = new Uint8Array([0x59, 5, 6, 7, 8]);

    const r1 = await bridge.sendDatagram(pkt1);
    const r2 = await bridge.sendReliable(pkt2);

    assert.equal(r1.transport, 'fallback');
    assert.equal(r1.bytes, pkt1.byteLength);
    assert.equal(r2.transport, 'fallback');
    assert.equal(r2.bytes, pkt2.byteLength);

    assert.equal(sentPayloads.length, 2);
    assert.equal(Buffer.compare(Buffer.from(sentPayloads[0]), Buffer.from(pkt1)), 0);
    assert.equal(Buffer.compare(Buffer.from(sentPayloads[1]), Buffer.from(pkt2)), 0);
    assert.equal(bridge.stats.fallbackSent, 2);
    assert.ok(stateEvents.some((e) => e.mode === 'fallback'));

    await bridge.close();
    assert.equal(bridge.mode, 'disconnected');
  } finally {
    if (prevWT !== undefined) {
      globalThis.WebTransport = prevWT;
    }
  }
});
