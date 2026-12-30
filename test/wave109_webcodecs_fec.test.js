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
  normalizeServerCertificateHashes,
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

test('Test #5 (Wave 119A): QVeilWebTransportBridge normalizes serverCertificateHashes and handles mock WebTransport UFTv2 datagram send/receive + fallback', async () => {
  const hashBytesA = crypto.randomBytes(32);
  const hashB64A = hashBytesA.toString('base64');
  const hashBytesB = new Uint8Array(crypto.randomBytes(32));

  // 5a. Direct normalization checks: base64 string, raw Uint8Array(32), and object form
  const norm = normalizeServerCertificateHashes([
    hashB64A,
    hashBytesB,
    { algorithm: 'SHA-256', value: hashB64A },
  ]);
  assert.equal(norm.length, 3);
  assert.equal(norm[0].algorithm, 'sha-256');
  assert.ok(norm[0].value instanceof Uint8Array);
  assert.equal(norm[0].value.byteLength, 32);
  assert.equal(Buffer.compare(Buffer.from(norm[0].value), hashBytesA), 0);
  assert.equal(norm[1].algorithm, 'sha-256');
  assert.ok(norm[1].value instanceof Uint8Array);
  assert.equal(Buffer.compare(Buffer.from(norm[1].value), Buffer.from(hashBytesB)), 0);
  assert.equal(norm[2].algorithm, 'sha-256');
  assert.equal(Buffer.compare(Buffer.from(norm[2].value), hashBytesA), 0);

  // Reject wrong digest length and unsupported algorithms fail-closed
  assert.throws(() => normalizeServerCertificateHashes([Buffer.alloc(16).toString('base64')]), /32-byte/i);
  assert.throws(() => normalizeServerCertificateHashes([new Uint8Array(31)]), /32-byte/i);
  assert.throws(
    () => normalizeServerCertificateHashes([{ algorithm: 'sha-1', value: hashBytesB }]),
    /sha-256/i
  );

  // 5b. Mock WebTransport verifying opts.serverCertificateHashes + sendUFTv2Frame / onUFTv2Frame
  const capturedCalls = [];
  const writtenDatagrams = [];
  const inboundQueue = [];
  let resolveInbound = null;

  function pushInboundDatagram(bytes) {
    if (resolveInbound) {
      const r = resolveInbound;
      resolveInbound = null;
      r({ value: bytes, done: false });
    } else {
      inboundQueue.push(bytes);
    }
  }

  class MockWebTransport {
    constructor(url, opts) {
      capturedCalls.push({ url, opts });
      this.closed = false;
      this.ready = Promise.resolve();
      this.datagrams = {
        writable: {
          getWriter: () => ({
            write: async (chunk) => {
              writtenDatagrams.push(new Uint8Array(chunk));
            },
            close: async () => {},
          }),
        },
        readable: {
          getReader: () => ({
            read: () => {
              if (this.closed) {
                return Promise.resolve({ value: undefined, done: true });
              }
              if (inboundQueue.length > 0) {
                return Promise.resolve({ value: inboundQueue.shift(), done: false });
              }
              return new Promise((resolve) => {
                resolveInbound = resolve;
              });
            },
            cancel: async () => {
              this.closed = true;
              if (resolveInbound) {
                const r = resolveInbound;
                resolveInbound = null;
                r({ value: undefined, done: true });
              }
            },
          }),
        },
      };
    }

    close() {
      this.closed = true;
      if (resolveInbound) {
        const r = resolveInbound;
        resolveInbound = null;
        r({ value: undefined, done: true });
      }
    }
  }

  const prevWT = globalThis.WebTransport;
  globalThis.WebTransport = MockWebTransport;

  try {
    const fallbackSent = [];
    const mockRoomClient = {
      async sendBinary(bytes) {
        fallbackSent.push(new Uint8Array(bytes));
      },
    };

    const bridge = new QVeilWebTransportBridge({
      url: 'https://127.0.0.1:4433/qveil/uft/v2?role=duplex',
      roomClient: mockRoomClient,
      serverCertificateHashes: [hashB64A, hashBytesB],
    });

    const receivedUFTv2 = [];
    const unsub = bridge.onUFTv2Frame((frame) => {
      receivedUFTv2.push(new Uint8Array(frame));
    });

    const conn = await bridge.connect();
    assert.equal(conn.mode, 'webtransport');
    assert.equal(conn.connected, true);
    assert.equal(capturedCalls.length, 1);
    assert.equal(capturedCalls[0].url, 'https://127.0.0.1:4433/qveil/uft/v2?role=duplex');
    assert.ok(Array.isArray(capturedCalls[0].opts.serverCertificateHashes));
    assert.equal(capturedCalls[0].opts.serverCertificateHashes.length, 2);
    assert.deepEqual(capturedCalls[0].opts.serverCertificateHashes[0].algorithm, 'sha-256');
    assert.equal(
      Buffer.compare(Buffer.from(capturedCalls[0].opts.serverCertificateHashes[0].value), hashBytesA),
      0
    );
    assert.equal(
      Buffer.compare(Buffer.from(capturedCalls[0].opts.serverCertificateHashes[1].value), Buffer.from(hashBytesB)),
      0
    );

    // Send a 25-byte-header UFTv2 frame over WebTransport datagram
    const outboundFrame = new Uint8Array(33);
    outboundFrame[0] = 2; // UFTv2 version
    outboundFrame[1] = 1; // LiveVideo class
    outboundFrame.set([0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4], 25);

    const sendRes = await bridge.sendUFTv2Frame(outboundFrame);
    assert.equal(sendRes.transport, 'webtransport-datagram');
    assert.equal(sendRes.bytes, outboundFrame.byteLength);
    assert.equal(writtenDatagrams.length, 1);
    assert.equal(Buffer.compare(Buffer.from(writtenDatagrams[0]), Buffer.from(outboundFrame)), 0);
    assert.equal(fallbackSent.length, 0);
    assert.equal(bridge.stats.uftv2FramesSent, 1);

    // Receive an inbound UFTv2 frame from WebTransport datagrams
    const inboundFrame = new Uint8Array(29);
    inboundFrame[0] = 2;
    inboundFrame[1] = 4; // AIWeightDAG class
    inboundFrame.set([0xca, 0xfe, 0xba, 0xbe], 25);
    pushInboundDatagram(inboundFrame);

    // Allow microtask read loop to dispatch
    await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal(receivedUFTv2.length, 1);
    assert.equal(Buffer.compare(Buffer.from(receivedUFTv2[0]), Buffer.from(inboundFrame)), 0);
    assert.equal(bridge.stats.uftv2FramesReceived, 1);

    unsub();
    await bridge.close();

    // 5c. Fallback path when WebTransport is unavailable: sendUFTv2Frame -> roomClient.sendBinary
    delete globalThis.WebTransport;
    let fallbackInboundHandler = null;
    const fbSent = [];
    const fbRoomClient = {
      async sendBinary(bytes) {
        fbSent.push(new Uint8Array(bytes));
      },
      onBinary(cb) {
        fallbackInboundHandler = cb;
        return () => {
          fallbackInboundHandler = null;
        };
      },
    };
    const fbReceived = [];
    const fbBridge = new QVeilWebTransportBridge({
      url: 'https://127.0.0.1:4433/qveil/uft/v2',
      roomClient: fbRoomClient,
      serverCertificateHashes: [hashB64A],
      onUFTv2Frame: (f) => fbReceived.push(new Uint8Array(f)),
    });
    const fbConn = await fbBridge.connect();
    assert.equal(fbConn.mode, 'fallback');
    assert.equal(fbConn.connected, true);

    const fbSendRes = await fbBridge.sendUFTv2Frame(outboundFrame);
    assert.equal(fbSendRes.transport, 'fallback');
    assert.equal(fbSent.length, 1);
    assert.equal(Buffer.compare(Buffer.from(fbSent[0]), Buffer.from(outboundFrame)), 0);
    assert.equal(fbBridge.stats.uftv2FramesSent, 1);

    assert.equal(typeof fallbackInboundHandler, 'function');
    fallbackInboundHandler(inboundFrame);
    assert.equal(fbReceived.length, 1);
    assert.equal(Buffer.compare(Buffer.from(fbReceived[0]), Buffer.from(inboundFrame)), 0);
    assert.equal(fbBridge.stats.uftv2FramesReceived, 1);

    await fbBridge.close();
    assert.equal(fallbackInboundHandler, null);
  } finally {
    if (prevWT !== undefined) {
      globalThis.WebTransport = prevWT;
    } else {
      delete globalThis.WebTransport;
    }
  }
});
