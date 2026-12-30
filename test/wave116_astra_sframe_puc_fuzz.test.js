'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const QVeilSFrame = require('../public/qveil_sframe.js');

const {
  UFT_V2_VERSION,
  STREAM_CLASS_LIVE_VIDEO,
  STREAM_CLASS_WHISPER_V3,
  STREAM_CLASS_FILE_DROP,
  STREAM_CLASS_AI_WEIGHT_DAG,
  FLAG_KEYFRAME,
  FLAG_COVER,
  FLAG_FEC,
  FLAG_MERKLE_LEAF,
  UFT_V2_AAD_HEADER_SIZE,
  UFT_V2_WIRE_HEADER_SIZE,
  MAX_WIRE_FRAME,
  SFRAME_GCM_TAG_SIZE,
  marshalUFTv2Header,
  unmarshalUFTv2Header,
  marshalUFTv2Frame,
  unmarshalUFTv2Frame,
  deriveSFrameNonce,
  sframeEncrypt,
  sframeDecrypt,
  sealUFTv2Frame,
  openUFTv2Frame,
  BlindSvcFilter,
} = QVeilSFrame;

const REPO_ROOT = path.join(__dirname, '..');
const ESK_PATH = path.join(REPO_ROOT, 'eshkol', 'qveil_puc_verify.esk');

const ALL_STREAM_CLASSES = [
  STREAM_CLASS_LIVE_VIDEO,
  STREAM_CLASS_WHISPER_V3,
  STREAM_CLASS_FILE_DROP,
  STREAM_CLASS_AI_WEIGHT_DAG,
];

// Deterministic PRNG (Mulberry32) for reproducible adversarial fuzzing
function createPrng(seed) {
  let state = seed >>> 0;
  return {
    nextUint32() {
      state = (state + 0x6d2b79f5) >>> 0;
      let t = Math.imul(state ^ (state >>> 15), 1 | state);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return (t ^ (t >>> 14)) >>> 0;
    },
    nextInt(maxExclusive) {
      return this.nextUint32() % maxExclusive;
    },
    nextBytes(len) {
      const out = new Uint8Array(len);
      for (let i = 0; i < len; i++) {
        out[i] = this.nextUint32() & 0xff;
      }
      return out;
    },
  };
}

function makeKeyAndSalt(rng) {
  return {
    key32: rng.nextBytes(32),
    salt12: rng.nextBytes(12),
  };
}

function makeValidHeader(rng, idx) {
  const hi = BigInt(rng.nextUint32());
  const lo = BigInt(rng.nextUint32());
  return {
    version: UFT_V2_VERSION,
    streamClass: ALL_STREAM_CLASSES[idx % ALL_STREAM_CLASSES.length],
    epoch: rng.nextUint32(),
    senderKID: rng.nextUint32(),
    seq: (hi << 32n) | lo,
    spatialLayer: rng.nextInt(4),
    temporalLayer: rng.nextInt(8),
    flags: [0, FLAG_KEYFRAME, FLAG_COVER, FLAG_FEC, FLAG_MERKLE_LEAF, FLAG_KEYFRAME | FLAG_FEC][
      idx % 6
    ],
  };
}

// ============================================================================
// Fuzz #1: 500-Iteration UFTv2 + SFrame Wire Fuzz
// ============================================================================
test('Fuzz #1: 500-iteration UFTv2 + SFrame adversarial wire mutation fuzz fails closed 100%', async () => {
  const rng = createPrng(0x116c2026);
  const { key32, salt12 } = makeKeyAndSalt(rng);

  // Build a baseline valid frame for deterministic structural checks first
  const baseHdr = {
    version: UFT_V2_VERSION,
    streamClass: STREAM_CLASS_LIVE_VIDEO,
    epoch: 42,
    senderKID: 0xdeadbeef,
    seq: 0x0102030405060708n,
    spatialLayer: 1,
    temporalLayer: 2,
    flags: FLAG_KEYFRAME | FLAG_FEC,
  };
  const basePlain = rng.nextBytes(64);
  const baseWire = await sealUFTv2Frame(key32, salt12, baseHdr, basePlain);

  // 1a. Deterministic bad versions: 0, 1, 3, 255
  for (const badVer of [0, 1, 3, 255]) {
    const mutated = baseWire.slice();
    mutated[0] = badVer;
    assert.throws(() => unmarshalUFTv2Frame(mutated), /unsupported version/);
    await assert.rejects(() => openUFTv2Frame(key32, salt12, mutated), /unsupported version/);
  }

  // 1b. Deterministic bad streamClass: 0, 5, 255
  for (const badClass of [0, 5, 255]) {
    const mutated = baseWire.slice();
    mutated[1] = badClass;
    assert.throws(() => unmarshalUFTv2Frame(mutated), /unsupported stream class/);
    await assert.rejects(() => openUFTv2Frame(key32, salt12, mutated), /unsupported stream class/);
  }

  // 1c. Deterministic truncated frames 0..24 bytes
  for (let len = 0; len < UFT_V2_WIRE_HEADER_SIZE; len++) {
    const trunc = baseWire.subarray(0, len);
    assert.throws(() => unmarshalUFTv2Frame(trunc), /truncated frame/);
    await assert.rejects(() => openUFTv2Frame(key32, salt12, trunc), /truncated frame/);
  }

  // 1d. Deterministic payloadLen > 4 MiB wire bombs (0x00500000, MAX_WIRE_FRAME + 1, 0xFFFFFFFF)
  for (const bombLen of [0x00500000, MAX_WIRE_FRAME + 1, 0xffffffff]) {
    const bomb = baseWire.slice();
    const view = new DataView(bomb.buffer, bomb.byteOffset, bomb.byteLength);
    view.setUint32(UFT_V2_AAD_HEADER_SIZE, bombLen, false);
    assert.throws(() => unmarshalUFTv2Frame(bomb), /exceeds MaxWireFrame/);
    await assert.rejects(() => openUFTv2Frame(key32, salt12, bomb), /exceeds MaxWireFrame/);
  }

  // 1e. Deterministic trailing bytes (+1, +7, +64)
  for (const extra of [1, 7, 64]) {
    const extended = new Uint8Array(baseWire.byteLength + extra);
    extended.set(baseWire, 0);
    extended.fill(0xaa, baseWire.byteLength);
    assert.throws(() => unmarshalUFTv2Frame(extended), /length mismatch/);
    await assert.rejects(() => openUFTv2Frame(key32, salt12, extended), /length mismatch/);
  }

  // 1f. Deterministic 1-bit flip in EVERY header byte (0..20) and length byte (21..24)
  for (let byteIdx = 0; byteIdx < UFT_V2_WIRE_HEADER_SIZE; byteIdx++) {
    const flipped = baseWire.slice();
    flipped[byteIdx] ^= 0x01;
    await assert.rejects(
      () => openUFTv2Frame(key32, salt12, flipped),
      Error,
      `bit flip at wire header byte ${byteIdx} must fail closed`
    );
  }

  // 1g. Deterministic 1-bit flip in EVERY byte of the 16-byte GCM tag + ciphertext sample
  const tagStart = baseWire.byteLength - SFRAME_GCM_TAG_SIZE;
  for (let byteIdx = tagStart; byteIdx < baseWire.byteLength; byteIdx++) {
    const flipped = baseWire.slice();
    flipped[byteIdx] ^= 0x01;
    await assert.rejects(
      () => openUFTv2Frame(key32, salt12, flipped),
      /authentication failed/,
      `bit flip at GCM tag byte ${byteIdx - tagStart} must fail closed`
    );
  }

  // 1h. 500 randomized adversarial mutation iterations
  const ITERATIONS = 500;
  let rejectedCount = 0;
  const mutationKinds = [
    'bad_version',
    'bad_stream_class',
    'truncate_header',
    'truncate_body',
    'wire_bomb',
    'trailing_bytes',
    'flip_header_byte',
    'flip_ciphertext_byte',
    'flip_gcm_tag_byte',
    'random_garbage',
  ];

  // Pre-build a pool of 16 valid sealed frames across all 4 stream classes for fast 500-iter fuzzing
  const validPool = [];
  for (let i = 0; i < 16; i++) {
    const hdr = makeValidHeader(rng, i);
    const plainLen = [0, 1, 15, 16, 32, 64, 128, 257][i % 8];
    const plain = rng.nextBytes(plainLen);
    const wire = await sealUFTv2Frame(key32, salt12, hdr, plain);
    validPool.push({ hdr, plain, wire });
  }

  for (let iter = 0; iter < ITERATIONS; iter++) {
    const sample = validPool[iter % validPool.length];
    const kind = mutationKinds[iter % mutationKinds.length];
    let mutated;

    switch (kind) {
      case 'bad_version': {
        mutated = sample.wire.slice();
        const badVersions = [0, 1, 3, 4, 127, 255];
        mutated[0] = badVersions[rng.nextInt(badVersions.length)];
        break;
      }
      case 'bad_stream_class': {
        mutated = sample.wire.slice();
        const badClasses = [0, 5, 6, 0x7f, 0xfe, 0xff];
        mutated[1] = badClasses[rng.nextInt(badClasses.length)];
        break;
      }
      case 'truncate_header': {
        const len = rng.nextInt(UFT_V2_WIRE_HEADER_SIZE); // 0..24
        mutated = sample.wire.slice(0, len);
        break;
      }
      case 'truncate_body': {
        const cut = 1 + rng.nextInt(sample.wire.byteLength - UFT_V2_WIRE_HEADER_SIZE);
        mutated = sample.wire.slice(0, sample.wire.byteLength - cut);
        break;
      }
      case 'wire_bomb': {
        mutated = sample.wire.slice();
        const view = new DataView(mutated.buffer, mutated.byteOffset, mutated.byteLength);
        const bombSize = MAX_WIRE_FRAME + 1 + rng.nextInt(0x00200000);
        view.setUint32(UFT_V2_AAD_HEADER_SIZE, bombSize, false);
        break;
      }
      case 'trailing_bytes': {
        const extra = 1 + rng.nextInt(32);
        mutated = new Uint8Array(sample.wire.byteLength + extra);
        mutated.set(sample.wire, 0);
        mutated.set(rng.nextBytes(extra), sample.wire.byteLength);
        break;
      }
      case 'flip_header_byte': {
        mutated = sample.wire.slice();
        const pos = rng.nextInt(UFT_V2_WIRE_HEADER_SIZE);
        const bit = 1 << rng.nextInt(8);
        mutated[pos] ^= bit;
        break;
      }
      case 'flip_ciphertext_byte': {
        mutated = sample.wire.slice();
        const ctLen = sample.wire.byteLength - UFT_V2_WIRE_HEADER_SIZE;
        const pos = UFT_V2_WIRE_HEADER_SIZE + rng.nextInt(ctLen);
        const bit = 1 << rng.nextInt(8);
        mutated[pos] ^= bit;
        break;
      }
      case 'flip_gcm_tag_byte': {
        mutated = sample.wire.slice();
        const pos = sample.wire.byteLength - SFRAME_GCM_TAG_SIZE + rng.nextInt(SFRAME_GCM_TAG_SIZE);
        const bit = 1 << rng.nextInt(8);
        mutated[pos] ^= bit;
        break;
      }
      case 'random_garbage': {
        const len = rng.nextInt(96);
        mutated = rng.nextBytes(len);
        // Ensure random bytes do not accidentally equal the exact valid frame
        if (mutated.byteLength >= 1 && mutated[0] === UFT_V2_VERSION) {
          mutated[0] ^= 0x01;
        }
        break;
      }
      default:
        throw new Error(`Unexpected mutation kind: ${kind}`);
    }

    let failedClosed = false;
    try {
      await openUFTv2Frame(key32, salt12, mutated);
    } catch (err) {
      assert.ok(err instanceof Error, `iter ${iter} (${kind}): rejection must be an Error instance`);
      failedClosed = true;
    }
    assert.equal(
      failedClosed,
      true,
      `iter ${iter} (${kind}): mutated UFTv2 frame MUST fail closed`
    );

    // Also verify 4-arg sframeDecrypt rejects the same mutated wire frame
    let failed4Arg = false;
    try {
      await sframeDecrypt(key32, salt12, null, mutated);
    } catch (err) {
      assert.ok(err instanceof Error);
      failed4Arg = true;
    }
    assert.equal(
      failed4Arg,
      true,
      `iter ${iter} (${kind}): 4-arg sframeDecrypt MUST fail closed on mutated wire frame`
    );

    rejectedCount++;
  }

  assert.equal(rejectedCount, ITERATIONS, 'All 500 fuzz iterations must execute and fail closed');
});

// ============================================================================
// Fuzz #2: SFrame Nonce & Boundary Edge Cases
// ============================================================================
test('Fuzz #2: SFrame nonce XOR boundaries, uint64 ctr/kid edges, invalid lengths, and ciphertext distinctness', async () => {
  const rng = createPrng(0x226c2026);
  const { key32, salt12 } = makeKeyAndSalt(rng);
  const plaintext = new TextEncoder().encode('identical-plaintext-for-nonce-uniqueness-check');
  const metadata = new TextEncoder().encode('wave116-aad-metadata');

  // 2a. Valid boundary counters and KIDs (round-trip + nonce XOR formula verification)
  const boundaryCounters = [
    0n,
    1n,
    0xffffffffn,
    0x100000000n,
    0x7fffffffffffffffn,
    0xfffffffffffffffen,
    0xffffffffffffffffn, // max uint64
  ];
  const boundaryKids = [0n, 1n, 0xffffffffn, 0xffffffffffffffffn];

  const seenCiphertexts = new Set();
  const seenNonces = new Set();

  for (const ctr of boundaryCounters) {
    const nonce = deriveSFrameNonce(salt12, ctr);
    assert.equal(nonce.byteLength, 12);
    // Prefix bytes 0..3 must match salt[0..3]
    assert.deepEqual(nonce.subarray(0, 4), salt12.subarray(0, 4));
    // Suffix bytes 4..11 must equal salt[4..11] XOR bigEndian64(ctr)
    const expectedTail = new Uint8Array(8);
    new DataView(expectedTail.buffer).setBigUint64(0, ctr, false);
    for (let i = 0; i < 8; i++) {
      expectedTail[i] ^= salt12[4 + i];
    }
    assert.deepEqual(nonce.subarray(4, 12), expectedTail);

    const nonceHex = Buffer.from(nonce).toString('hex');
    assert.equal(seenNonces.has(nonceHex), false, `duplicate nonce for ctr=${ctr}`);
    seenNonces.add(nonceHex);

    const ct = await sframeEncrypt(key32, salt12, 0n, ctr, metadata, plaintext);
    assert.equal(ct.byteLength, plaintext.byteLength + SFRAME_GCM_TAG_SIZE);
    const ctHex = Buffer.from(ct).toString('hex');
    assert.equal(
      seenCiphertexts.has(ctHex),
      false,
      `identical plaintext at distinct ctr=${ctr} must produce distinct ciphertext`
    );
    seenCiphertexts.add(ctHex);

    const dec = await sframeDecrypt(key32, salt12, 0n, ctr, metadata, ct);
    assert.deepEqual(dec, plaintext);
  }

  // Round-trip all boundary KIDs including 0n and 0xFFFFFFFFn
  for (const kid of boundaryKids) {
    const ct = await sframeEncrypt(key32, salt12, kid, 0xffffffffffffffffn, metadata, plaintext);
    const dec = await sframeDecrypt(key32, salt12, kid, 0xffffffffffffffffn, metadata, ct);
    assert.deepEqual(dec, plaintext);
    // Wrong KID must fail authentication
    const wrongKid = kid ^ 1n;
    await assert.rejects(
      () => sframeDecrypt(key32, salt12, wrongKid, 0xffffffffffffffffn, metadata, ct),
      /authentication failed/
    );
  }

  // 2b. Negative & out-of-range ctr / kid MUST reject
  const badUint64Values = [
    -1,
    -1n,
    -0xffffffffn,
    0x10000000000000000n, // uint64 overflow (2^64)
    Number.MAX_SAFE_INTEGER + 1,
    NaN,
    Infinity,
    -Infinity,
    1.5,
    '0',
    null,
    undefined,
  ];
  const validCt = await sframeEncrypt(key32, salt12, 1n, 1n, metadata, plaintext);

  for (const bad of badUint64Values) {
    assert.throws(() => deriveSFrameNonce(salt12, bad), Error, `deriveSFrameNonce must reject ctr=${String(bad)}`);
    await assert.rejects(
      () => sframeEncrypt(key32, salt12, 1n, bad, metadata, plaintext),
      Error,
      `sframeEncrypt must reject ctr=${String(bad)}`
    );
    await assert.rejects(
      () => sframeEncrypt(key32, salt12, bad, 1n, metadata, plaintext),
      Error,
      `sframeEncrypt must reject kid=${String(bad)}`
    );
    await assert.rejects(
      () => sframeDecrypt(key32, salt12, 1n, bad, metadata, validCt),
      Error,
      `sframeDecrypt must reject ctr=${String(bad)}`
    );
    await assert.rejects(
      () => sframeDecrypt(key32, salt12, bad, 1n, metadata, validCt),
      Error,
      `sframeDecrypt must reject kid=${String(bad)}`
    );
  }

  // 2c. Wrong key lengths (0B, 16B, 31B, 33B, 64B) MUST reject
  for (const badKeyLen of [0, 16, 31, 33, 64]) {
    const badKey = rng.nextBytes(badKeyLen);
    await assert.rejects(
      () => sframeEncrypt(badKey, salt12, 0n, 0n, metadata, plaintext),
      /key must be 32 bytes/,
      `sframeEncrypt must reject ${badKeyLen}-byte key`
    );
    await assert.rejects(
      () => sframeDecrypt(badKey, salt12, 0n, 0n, metadata, validCt),
      /key must be 32 bytes/,
      `sframeDecrypt must reject ${badKeyLen}-byte key`
    );
  }

  // 2d. Wrong salt lengths (0B, 11B, 13B, 16B) MUST reject
  for (const badSaltLen of [0, 11, 13, 16]) {
    const badSalt = rng.nextBytes(badSaltLen);
    assert.throws(
      () => deriveSFrameNonce(badSalt, 0n),
      /salt must be 12 bytes/,
      `deriveSFrameNonce must reject ${badSaltLen}-byte salt`
    );
    await assert.rejects(
      () => sframeEncrypt(key32, badSalt, 0n, 0n, metadata, plaintext),
      /salt must be 12 bytes/,
      `sframeEncrypt must reject ${badSaltLen}-byte salt`
    );
    await assert.rejects(
      () => sframeDecrypt(key32, badSalt, 0n, 0n, metadata, validCt),
      /salt must be 12 bytes/,
      `sframeDecrypt must reject ${badSaltLen}-byte salt`
    );
  }

  // 2e. Ciphertext shorter than 16-byte GCM tag MUST reject
  for (let len = 0; len < SFRAME_GCM_TAG_SIZE; len++) {
    await assert.rejects(
      () => sframeDecrypt(key32, salt12, 1n, 1n, metadata, new Uint8Array(len)),
      /shorter than GCM tag/
    );
  }
});

// ============================================================================
// Fuzz #3: BlindSvcFilter Adversarial Header Fuzz
// ============================================================================
test('Fuzz #3: BlindSvcFilter adversarial header/buffer/bounds fuzz has 0 crashes and strict layer filtering', async () => {
  const rng = createPrng(0x336c2026);
  const { key32, salt12 } = makeKeyAndSalt(rng);
  const filter = new BlindSvcFilter({ maxSpatial: 2, maxTemporal: 3 });

  // 3a. Non-object inputs MUST throw cleanly (never crash or return true)
  const nonObjects = [null, undefined, 0, 1, -1, NaN, '', 'hdr', true, false, Symbol('s'), () => {}, []];
  for (const bad of nonObjects) {
    assert.throws(
      () => BlindSvcFilter.shouldForward(bad, 2, 3),
      Error,
      `shouldForward must reject non-header input ${String(bad)}`
    );
    assert.throws(
      () => filter.shouldForward(bad),
      Error,
      `instance.shouldForward must reject non-header input ${String(bad)}`
    );
  }

  // 3b. Malformed & truncated buffers (0..24 bytes, bad 21-byte header, wire bomb, length mismatch)
  for (let len = 0; len < UFT_V2_WIRE_HEADER_SIZE; len++) {
    if (len === UFT_V2_AAD_HEADER_SIZE) {
      // 21-byte buffer with bad version or bad streamClass must throw
      const bad21Ver = new Uint8Array(UFT_V2_AAD_HEADER_SIZE);
      bad21Ver[0] = 1;
      bad21Ver[1] = STREAM_CLASS_LIVE_VIDEO;
      assert.throws(() => BlindSvcFilter.shouldForward(bad21Ver, 2, 3), /unsupported version/);

      const bad21Cls = new Uint8Array(UFT_V2_AAD_HEADER_SIZE);
      bad21Cls[0] = UFT_V2_VERSION;
      bad21Cls[1] = 0xff;
      assert.throws(() => BlindSvcFilter.shouldForward(bad21Cls, 2, 3), /unsupported stream class/);
      continue;
    }
    const buf = rng.nextBytes(len);
    assert.throws(
      () => BlindSvcFilter.shouldForward(buf, 2, 3),
      Error,
      `truncated buffer of len ${len} must throw`
    );
  }

  // Wire bomb buffer (25 bytes claiming payloadLen = 0x00500000)
  const wireBomb = new Uint8Array(UFT_V2_WIRE_HEADER_SIZE);
  wireBomb[0] = UFT_V2_VERSION;
  wireBomb[1] = STREAM_CLASS_LIVE_VIDEO;
  new DataView(wireBomb.buffer).setUint32(UFT_V2_AAD_HEADER_SIZE, 0x00500000, false);
  assert.throws(() => BlindSvcFilter.shouldForward(wireBomb, 2, 3), /exceeds MaxWireFrame/);

  // 3c. Out-of-range layer bounds MUST throw
  const validHdr = {
    version: UFT_V2_VERSION,
    streamClass: STREAM_CLASS_LIVE_VIDEO,
    epoch: 1,
    senderKID: 1,
    seq: 1n,
    spatialLayer: 1,
    temporalLayer: 1,
    flags: 0,
  };
  const badBounds = [-1, -100, 256, 1024, 1.5, NaN, Infinity, -Infinity, '1', null];
  for (const b of badBounds) {
    assert.throws(() => BlindSvcFilter.shouldForward(validHdr, b, 2), Error, `bad maxSpatial=${String(b)}`);
    assert.throws(() => BlindSvcFilter.shouldForward(validHdr, 2, b), Error, `bad maxTemporal=${String(b)}`);
    assert.throws(() => new BlindSvcFilter(b, 2), Error, `ctor bad maxSpatial=${String(b)}`);
    assert.throws(() => new BlindSvcFilter(2, b), Error, `ctor bad maxTemporal=${String(b)}`);
    assert.throws(
      () => BlindSvcFilter.shouldForward({ ...validHdr, spatialLayer: b }, 2, 2),
      Error,
      `bad header spatialLayer=${String(b)}`
    );
    assert.throws(
      () => BlindSvcFilter.shouldForward({ ...validHdr, temporalLayer: b }, 2, 2),
      Error,
      `bad header temporalLayer=${String(b)}`
    );
  }

  // 3d. Strict layer filtering across 100 randomized + boundary cases (object, 21B AAD, full sealed wire frame)
  const boundaryPairs = [
    [0, 0, 0, 0],
    [0, 1, 0, 0],
    [1, 0, 0, 0],
    [255, 255, 255, 255],
    [255, 254, 254, 255],
    [254, 255, 255, 254],
  ];
  for (let i = 0; i < 100; i++) {
    const [s, t, maxS, maxT] =
      i < boundaryPairs.length
        ? boundaryPairs[i]
        : [rng.nextInt(256), rng.nextInt(256), rng.nextInt(256), rng.nextInt(256)];
    const expected = s <= maxS && t <= maxT;
    const hdr = {
      version: UFT_V2_VERSION,
      streamClass: ALL_STREAM_CLASSES[i % ALL_STREAM_CLASSES.length],
      epoch: i,
      senderKID: 0x1000 + i,
      seq: BigInt(i),
      spatialLayer: s,
      temporalLayer: t,
      flags: 0,
    };
    assert.equal(BlindSvcFilter.shouldForward(hdr, maxS, maxT), expected);

    const aad21 = marshalUFTv2Header(hdr);
    assert.equal(BlindSvcFilter.shouldForward(aad21, maxS, maxT), expected);

    // Also test full sealed wire frame on first 16 iterations
    if (i < 16) {
      const wire = await sealUFTv2Frame(key32, salt12, hdr, rng.nextBytes(16));
      assert.equal(BlindSvcFilter.shouldForward(wire, maxS, maxT), expected);
    }
  }
});

// ============================================================================
// Fuzz #4: Eshkol PUC Verifier Extreme Integer Boundary Fuzz
// ============================================================================
test('Fuzz #4: Eshkol PUC verifier extreme integer & overflow boundary fuzz fails closed 100% via eshkol-run', (t) => {
  let eshkolBin = null;
  try {
    eshkolBin = execFileSync('which', ['eshkol-run'], { encoding: 'utf8' }).trim();
  } catch {
    t.skip('eshkol-run not available on PATH');
    return;
  }

  const baseSrc = fs.readFileSync(ESK_PATH, 'utf8');
  const defsOnly = baseSrc.split(';; Emit structured numeric witness lines')[0];

  const INT64_MAX = '9223372036854775807';
  const NEG_LARGE = '-9223372036854775807';
  const ONE_TRILLION = '1000000000000';

  const probes = [
    // Extreme max-reward = 1000000000000 boundaries
    ['trillion_allow_exact', `(puc-reward-safe? ${ONE_TRILLION} 1 ${ONE_TRILLION})`, 1],
    ['trillion_deny_plus_1', `(puc-reward-safe? 1000000000001 1 ${ONE_TRILLION})`, 0],
    ['trillion_allow_half', `(puc-reward-safe? 500000000000 2 ${ONE_TRILLION})`, 1],
    ['trillion_deny_half_plus_1', `(puc-reward-safe? 500000000001 2 ${ONE_TRILLION})`, 0],

    // Near-INT64_MAX compute-units overflow probes (must NOT wrap around to allow!)
    ['int64max_units_deny_vs_trillion', `(puc-reward-safe? ${INT64_MAX} 1 ${ONE_TRILLION})`, 0],
    ['int64max_units_rate2_deny_vs_int64max', `(puc-reward-safe? ${INT64_MAX} 2 ${INT64_MAX})`, 0],
    ['int64max_units_rate1_allow_vs_int64max', `(puc-reward-safe? ${INT64_MAX} 1 ${INT64_MAX})`, 1],
    ['int64max_rate_units1_allow', `(puc-reward-safe? 1 ${INT64_MAX} ${INT64_MAX})`, 1],
    ['int64max_rate_units2_deny', `(puc-reward-safe? 2 ${INT64_MAX} ${INT64_MAX})`, 0],
    ['int64max_both_mul_overflow_deny', `(puc-reward-safe? ${INT64_MAX} ${INT64_MAX} ${ONE_TRILLION})`, 0],
    ['int64max_receipt_overflow_deny', `(verify-puc-job-receipt 0 ${INT64_MAX} 2 ${ONE_TRILLION} 3 2 100 200 1)`, 0],

    // Negative compute-units, unit-rate, max-reward
    ['neg_units_1_deny', `(puc-reward-safe? -1 1 ${ONE_TRILLION})`, 0],
    ['neg_units_extreme_deny', `(puc-reward-safe? ${NEG_LARGE} 1 ${ONE_TRILLION})`, 0],
    ['neg_rate_extreme_deny', `(puc-reward-safe? 1 ${NEG_LARGE} ${ONE_TRILLION})`, 0],
    ['neg_max_reward_extreme_deny', `(puc-reward-safe? 1 1 ${NEG_LARGE})`, 0],
    ['neg_units_receipt_deny', `(verify-puc-job-receipt 0 -1 1 ${ONE_TRILLION} 3 2 100 200 1)`, 0],
    ['neg_units_extreme_receipt_deny', `(verify-puc-job-receipt 0 ${NEG_LARGE} 1 ${ONE_TRILLION} 3 2 100 200 1)`, 0],

    // unit-rate = 0 (must short-circuit before quotient, zero divide-by-zero crashes)
    ['zero_rate_reward_deny', `(puc-reward-safe? 1 0 ${ONE_TRILLION})`, 0],
    ['zero_rate_int64max_units_deny', `(puc-reward-safe? ${INT64_MAX} 0 ${ONE_TRILLION})`, 0],
    ['zero_rate_receipt_deny', `(verify-puc-job-receipt 0 100 0 ${ONE_TRILLION} 3 2 100 200 1)`, 0],

    // min-quorum = 0 and negative quorum edges
    ['zero_min_quorum_deny', `(puc-quorum-valid? 0 0)`, 0],
    ['zero_min_quorum_high_verifiers_deny', `(puc-quorum-valid? ${INT64_MAX} 0)`, 0],
    ['neg_min_quorum_deny', `(puc-quorum-valid? 5 ${NEG_LARGE})`, 0],
    ['neg_verifiers_deny', `(puc-quorum-valid? ${NEG_LARGE} 1)`, 0],
    ['zero_min_quorum_receipt_deny', `(verify-puc-job-receipt 0 100 1 ${ONE_TRILLION} 5 0 100 200 1)`, 0],

    // completed-at > deadline-at and negative timestamps
    ['expired_by_1_deny', `(verify-puc-job-receipt 0 100 1 ${ONE_TRILLION} 3 2 201 200 1)`, 0],
    ['expired_int64max_deny', `(verify-puc-job-receipt 0 100 1 ${ONE_TRILLION} 3 2 ${INT64_MAX} 9223372036854775806 1)`, 0],
    ['exact_int64max_deadline_allow', `(verify-puc-job-receipt 0 100 1 ${ONE_TRILLION} 3 2 ${INT64_MAX} ${INT64_MAX} 1)`, 1],
    ['neg_completed_at_deny', `(verify-puc-job-receipt 0 100 1 ${ONE_TRILLION} 3 2 -1 200 1)`, 0],
    ['both_neg_timestamps_deny', `(verify-puc-job-receipt 0 100 1 ${ONE_TRILLION} 3 2 -10 -5 1)`, 0],

    // nonce-fresh = 0 / 2 / -1 / extreme (only 1 is allowed)
    ['nonce_0_deny', `(verify-puc-job-receipt 0 100 1 ${ONE_TRILLION} 3 2 100 200 0)`, 0],
    ['nonce_2_deny', `(verify-puc-job-receipt 0 100 1 ${ONE_TRILLION} 3 2 100 200 2)`, 0],
    ['nonce_neg1_deny', `(verify-puc-job-receipt 0 100 1 ${ONE_TRILLION} 3 2 100 200 -1)`, 0],
    ['nonce_int64max_deny', `(verify-puc-job-receipt 0 100 1 ${ONE_TRILLION} 3 2 100 200 ${INT64_MAX})`, 0],
    ['nonce_neg_extreme_deny', `(verify-puc-job-receipt 0 100 1 ${ONE_TRILLION} 3 2 100 200 ${NEG_LARGE})`, 0],

    // Extreme job-class values
    ['class_int64max_deny', `(puc-job-class-valid? ${INT64_MAX})`, 0],
    ['class_neg_extreme_deny', `(puc-job-class-valid? ${NEG_LARGE})`, 0],
    ['class_int64max_receipt_deny', `(verify-puc-job-receipt ${INT64_MAX} 100 1 ${ONE_TRILLION} 3 2 100 200 1)`, 0],
  ];

  const harnessLines = [
    defsOnly,
    '(display "FUZZ_PROBE_START") (newline)',
    ...probes.map(([, expr]) => `(display ${expr}) (newline)`),
  ];

  const tmpFile = path.join(os.tmpdir(), `wave116_puc_fuzz_${process.pid}.esk`);
  fs.writeFileSync(tmpFile, harnessLines.join('\n'), 'utf8');
  try {
    const stdout = execFileSync(eshkolBin, ['-r', tmpFile], { encoding: 'utf8' });
    const markerIdx = stdout.indexOf('FUZZ_PROBE_START');
    assert.ok(markerIdx >= 0, `Expected FUZZ_PROBE_START in eshkol-run output, got:\n${stdout}`);
    const results = stdout
      .slice(markerIdx + 'FUZZ_PROBE_START'.length)
      .trim()
      .split(/\r?\n/)
      .map((line) => Number(line.trim()));

    assert.equal(results.length, probes.length, `Expected ${probes.length} probe results, got ${results.length}`);
    for (let i = 0; i < probes.length; i++) {
      const [label, expr, expected] = probes[i];
      assert.equal(
        results[i],
        expected,
        `Fuzz probe ${label} (${expr}) expected ${expected}, got ${results[i]}`
      );
    }
  } finally {
    fs.rmSync(tmpFile, { force: true });
  }
});
