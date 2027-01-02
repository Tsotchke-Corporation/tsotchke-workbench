'use strict';

/**
 * Tsotchke Workbench — Zero-Dependency Public HTTP Server
 * Serves the keyboard-accessible 'Same Circuit?' web app + read-only/bounded JSON API.
 * Zero wallet, zero login, zero tracking pixels.
 */

const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { loadMoonlabPqcWasm } = require('./public/moonlab_pqc_wasm');
const { MAX_QUBITS, MAX_OPS, ALLOWED_GATES } = require('./src/quantum_preflight');
const { parseOpenQasm } = require('./src/openqasm');
const { SCHEMA_VERSION, canonicalJson, planJob, executeAndBuildCard, verifyCardOffline, forkCard } = require('./src/card');
const { buildInTotoStatementForCard, signDsseInTotoEnvelope, verifyDsseInTotoEnvelope } = require('./src/dsse_intoto');
const crypto = require('node:crypto');
const EPHEMERAL_DSSE_KEY = crypto.generateKeyPairSync('ed25519');
const { QUANTUM_PREFLIGHT_FIXTURES } = require('./src/fixtures');
const { createInitialGoldenState, stepGoldenTrainer } = require('./src/model_handoff');
const { createAbuseWall } = require('./src/abuse_wall');
const { createCastStore } = require('./src/cast_ppv');
const { applyRoomWallQuotas, checkRoomCreationQuota, handleWave132Http } = require('./src/wall_cast_routes');
const { createSupportConcierge } = require('./src/support_concierge');
const { createPartnerStore } = require('./src/growth_and_seo');
const { handleWave134Http } = require('./src/wave134_routes');

const PORT = Number(process.env.PORT || 3000);
const PUBLIC_DIR = path.join(__dirname, 'public');
const PUBLIC_REAL_DIR = fs.realpathSync(PUBLIC_DIR);
const EXAMPLES_DIR = path.join(__dirname, 'examples');
const PROCESS_RELAY_MAC_SECRET = crypto.randomBytes(32);
const QVEIL_ROOM_TICKET_DEFAULT_TTL_SEC = 24 * 60 * 60;
const QVEIL_PUC_DEFAULT_MAX_UNIT_RATE = 10_000;
const QVEIL_PUC_DEFAULT_MAX_REWARD = 10_000_000;
const QVEIL_PUC_DEFAULT_WAL_COMPACT_THRESHOLD = 64;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.wasm': 'application/wasm',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
};

function buildAllGalleryFixtures() {
  const refCkpt = stepGoldenTrainer(createInitialGoldenState(), 5);
  const weightsOnly = {
    trainerVersion: refCkpt.trainerVersion,
    weights: structuredClone(refCkpt.weights),
    declaredTies: structuredClone(refCkpt.declaredTies),
  };

  return {
    ...QUANTUM_PREFLIGHT_FIXTURES,
    reset_vs_gate_body: {
      jobType: 'quantum_preflight/v1',
      title: 'Q0: Reset-to-|0> Full-Program Channel (reset; I vs reset; Z -> Accepted on |0>, Rejected as Gate Body)',
      spec: {
        programScope: 'full_program_reset_zero',
        equivalenceMode: 'standalone_global_phase',
        tolerance: 1e-6,
        referenceCircuit: { numQubits: 1, ops: [{ gate: 'I', qubits: [0] }] },
        candidateCircuit: { numQubits: 1, ops: [{ gate: 'Z', qubits: [0] }] },
      },
    },
    swap_with_manifest: {
      jobType: 'quantum_preflight/v1',
      title: 'Q0: SWAP-routed CX with declared terminal permutation [1,0]',
      spec: {
        equivalenceMode: 'controlled_context',
        tolerance: 1e-6,
        terminalPermutation: [1, 0],
        referenceCircuit: { numQubits: 2, ops: [{ gate: 'CX', qubits: [0, 1] }] },
        candidateCircuit: { numQubits: 2, ops: [{ gate: 'CX', qubits: [0, 1] }, { gate: 'SWAP', qubits: [0, 1] }] },
      },
    },
    ghz3_144_shots: {
      jobType: 'ghz_witness/v1',
      title: 'Q1: Three Qubits, Two Questions — 144-shot (72/basis) 95% lower bound',
      spec: { mode: 'finite_shots', zShots: 72, zFailures: 0, xShots: 72, xFailures: 0, targetFidelity: 0.9, alpha: 0.05 },
    },
    ghz3_minus_fails_x: {
      jobType: 'ghz_witness/v1',
      title: 'Q1: GHZ- vs GHZ+ (identical Z histogram, rejected by X parity)',
      spec: { mode: 'analytic', stateLabel: 'GHZ-', targetFidelity: 0.9 },
    },
    qgt_gauge_invariance: {
      jobType: 'qgt_witness/v1',
      title: 'Q2: QGT Coordinate Transform (θ=2u, φ=-3v) & Pure Gauge Invariance',
      spec: {
        theta: Math.PI / 2, a: 2, b: -3, gaugeAlpha: 1, gaugeBeta: 2,
        candidateQgt: { Q_uu: [1, 0], Q_vv: [2.25, 0], Q_uv: [0, -1.5], berryCurvatureOmegaUV: 3 },
      },
    },
    qgt_conjugation_bug: {
      jobType: 'qgt_witness/v1',
      title: 'Q2: QGT Conjugation Bug (metric matches, Berry curvature Ω sign flipped)',
      spec: {
        theta: Math.PI / 2, a: 2, b: -3,
        candidateQgt: { Q_uu: [1, 0], Q_vv: [2.25, 0], Q_uv: [0, 1.5], berryCurvatureOmegaUV: -3 },
      },
    },
    handoff_weights_only_tier_s: {
      jobType: 'model_handoff_drill/v1',
      title: 'H0: Model Handoff Drill — Weights-only export evaluated at Tier S (rejected)',
      spec: { targetTier: 'S', referenceCheckpoint: refCkpt, exportedCheckpoint: weightsOnly, continuationSteps: 3 },
    },
    handoff_full_tier_s: {
      jobType: 'model_handoff_drill/v1',
      title: 'H0: Model Handoff Drill — Full checkpoint Tier S bit-exact continuation',
      spec: { targetTier: 'S', referenceCheckpoint: refCkpt, exportedCheckpoint: structuredClone(refCkpt), continuationSteps: 3 },
    },
  };
}

const GALLERY = buildAllGalleryFixtures();

// Bounded, ephemeral, zero-knowledge Q-Veil opaque-ciphertext relay (10m TTL, max 128 rooms, 2048 msgs/room, 32 MiB/room, 192 MiB global RAM cap)
const QVEIL_ROOMS = new Map();
const QVEIL_MAX_ROOMS = 128;
const QVEIL_MAX_ROOMS_PER_IP = 8;
const QVEIL_MAX_MSGS_PER_ROOM = 2048;
const QVEIL_MAX_SSE_PER_ROOM = 4;
const QVEIL_MAX_BROADCAST_SSE = 64;
const QVEIL_MAX_BYTES_PER_ROOM = 32 * 1024 * 1024;
const QVEIL_MAX_GLOBAL_BYTES = 192 * 1024 * 1024;
const QVEIL_SSE_MAX_BACKPRESSURE_BYTES = 2 * 1024 * 1024;
const QVEIL_TTL_MS = 10 * 60 * 1000;
const QVEIL_AGENT_CERT_PREFIX = 'QVEIL-AGENT-CERT-V1:';
const QVEIL_ALLOWED_LISTEN_SCOPES = new Set(['drop:listen', 'read_stream', 'qveil:listen']);
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const QVEIL_RL_BURST = 120;
const QVEIL_RL_REFILL_PER_SEC = 40;
const QVEIL_RL_MAX_IPS = 4096;
const QVEIL_RATE_BUCKETS = new Map();
const COMPUTE_RL_BURST = 60;
const COMPUTE_RL_REFILL_PER_SEC = 10;
const COMPUTE_RATE_BUCKETS = new Map();
const QVEIL_PUC_JOB_CLASSES = ['quantum_sim', 'georefine_quant', 'inference_verify', 'merkle_relay'];
const QVEIL_PUC_SEEN_NONCES = new Set(); // Retained export mirror for diagnostics; live enforcement uses durable append-only WAL with ZERO FIFO eviction.
const QVEIL_PUC_WASM_MODULE = '/wasm/eshkol_qveil_puc_verify.wasm';
const QVEIL_PUC_DEFAULT_WASM_PATH = path.join(PUBLIC_DIR, 'wasm', 'eshkol_qveil_puc_verify.wasm');
const QVEIL_PUC_DEFAULT_PQC_WASM_PATH = path.join(PUBLIC_DIR, 'wasm', 'moonlab_pqc.wasm');
const QVEIL_PUC_DEFAULT_TIMESTAMP_WINDOW_SEC = 24 * 60 * 60; // ±24h strict freshness window
const QVEIL_PUC_MIN_NONCE_BYTES = 16;
const QVEIL_PUC_MAX_NONCE_BYTES = 64;
const QVEIL_PUC_MAX_BODY_BYTES = 256 * 1024; // Accommodates Triple-Family PQ worker + quorum attestations (bounded anti-OOM)
const QVEIL_PUC_DEFAULT_WAL_PATH = path.join(os.tmpdir(), 'tsotchke-workbench-puc-nonces.wal.jsonl');
let qveilGlobalBytes = 0;

// ============================================================================
// WAVE 122C (C-3a): REAL CRYPTOGRAPHIC PQ + ESHKOL WASM PUC VERIFICATION & WAL
// ============================================================================

const BLAKE2B_IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn,
  0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn,
  0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];
const BLAKE2B_SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];
const MASK64 = 0xffffffffffffffffn;

function blake2bRotr64(x, n) {
  return ((x >> n) | ((x << (64n - n)) & MASK64)) & MASK64;
}

// RFC 7693 BLAKE2b-256 (bit-exact with Go golang.org/x/crypto/blake2b.New256(nil)).
function blake2b256(input) {
  const data = Buffer.isBuffer(input) ? input : Buffer.from(input);
  const h = BLAKE2B_IV.slice();
  h[0] ^= 0x01010020n; // fanout=1, depth=1, keylen=0, digest_length=32

  const m = new Array(16);
  const v = new Array(16);
  const compress = (block, t, isLast) => {
    for (let i = 0; i < 16; i++) {
      m[i] = block.readBigUInt64LE(i * 8);
    }
    for (let i = 0; i < 8; i++) {
      v[i] = h[i];
      v[i + 8] = BLAKE2B_IV[i];
    }
    v[12] ^= t & MASK64;
    v[13] ^= (t >> 64n) & MASK64;
    if (isLast) v[14] ^= MASK64;

    const G = (a, b, c, d, x, y) => {
      v[a] = (v[a] + v[b] + x) & MASK64;
      v[d] = blake2bRotr64(v[d] ^ v[a], 32n);
      v[c] = (v[c] + v[d]) & MASK64;
      v[b] = blake2bRotr64(v[b] ^ v[c], 24n);
      v[a] = (v[a] + v[b] + y) & MASK64;
      v[d] = blake2bRotr64(v[d] ^ v[a], 16n);
      v[c] = (v[c] + v[d]) & MASK64;
      v[b] = blake2bRotr64(v[b] ^ v[c], 63n);
    };

    for (let r = 0; r < 12; r++) {
      const s = BLAKE2B_SIGMA[r];
      G(0, 4, 8, 12, m[s[0]], m[s[1]]);
      G(1, 5, 9, 13, m[s[2]], m[s[3]]);
      G(2, 6, 10, 14, m[s[4]], m[s[5]]);
      G(3, 7, 11, 15, m[s[6]], m[s[7]]);
      G(0, 5, 10, 15, m[s[8]], m[s[9]]);
      G(1, 6, 11, 12, m[s[10]], m[s[11]]);
      G(2, 7, 8, 13, m[s[12]], m[s[13]]);
      G(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (let i = 0; i < 8; i++) {
      h[i] = (h[i] ^ v[i] ^ v[i + 8]) & MASK64;
    }
  };

  const block = Buffer.alloc(128);
  let offset = 0;
  while (data.length - offset > 128) {
    data.copy(block, 0, offset, offset + 128);
    offset += 128;
    compress(block, BigInt(offset), false);
  }
  block.fill(0);
  const rem = data.length - offset;
  if (rem > 0) data.copy(block, 0, offset, data.length);
  compress(block, BigInt(data.length), true);

  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) {
    out.writeBigUInt64LE(h[i], i * 8);
  }
  return out;
}

// FIPS-205 SLH-DSA-SHA2-128f pure verifier (empty context, bit-exact with Go circl slhdsa.SHA2_128f).
const SLHDSA_SHA2_128F_ZERO_PAD = Buffer.alloc(48);
function slhSha2_128fHash(pkSeed, adrsC, payload) {
  return crypto.createHash('sha256')
    .update(pkSeed)
    .update(SLHDSA_SHA2_128F_ZERO_PAD)
    .update(adrsC)
    .update(payload)
    .digest()
    .subarray(0, 16);
}
function slhBase2b(bytes, b, outLen) {
  const out = new Array(outLen);
  let inIdx = 0;
  let bits = 0;
  let total = 0;
  const mask = (1 << b) - 1;
  for (let i = 0; i < outLen; i++) {
    while (bits < b) {
      total = (total << 8) | bytes[inIdx++];
      bits += 8;
    }
    bits -= b;
    out[i] = (total >>> bits) & mask;
  }
  return out;
}
function verifySlhDsaSha2_128f(pkBytes, msgBytes, sigBytes) {
  if (!pkBytes || pkBytes.length !== 32 || !sigBytes || sigBytes.length !== 17088) return false;
  const pk = Buffer.from(pkBytes);
  const sig = Buffer.from(sigBytes);
  const msg = Buffer.from(msgBytes);
  const pkSeed = pk.subarray(0, 16);
  const pkRoot = pk.subarray(16, 32);

  // FIPS-205 pure domain prefix M' = 0x00 || len(ctx=0) || M
  const R = sig.subarray(0, 16);
  const inner = crypto.createHash('sha256')
    .update(R)
    .update(pkSeed)
    .update(pkRoot)
    .update(Buffer.from([0x00, 0x00]))
    .update(msg)
    .digest();
  const mgfSeed = Buffer.concat([R, pkSeed, inner]);
  const h0 = crypto.createHash('sha256').update(mgfSeed).update(Buffer.from([0, 0, 0, 0])).digest();
  const h1 = crypto.createHash('sha256').update(mgfSeed).update(Buffer.from([0, 0, 0, 1])).digest();
  const digest = Buffer.concat([h0, h1.subarray(0, 2)]); // m = 34 bytes

  const md = digest.subarray(0, 25);
  let idxTree = digest.readBigUInt64BE(25) & ((1n << 63n) - 1n);
  let idxLeaf = digest[33] & 0x07;

  // Compressed 22-byte ADRS^c: [0]=layer(1B), [1..8]=tree(8B BE), [9]=type(1B), [10..13]=w5, [14..17]=w6, [18..21]=w7
  const makeAdrs = (layer, tree, type) => {
    const a = Buffer.alloc(22);
    a[0] = layer & 0xff;
    a.writeBigUInt64BE(tree, 1);
    a[9] = type & 0xff;
    return a;
  };

  // 1. FORS verification (k=33, a=6, n=16 -> 3696 bytes starting at offset 16)
  const indices = slhBase2b(md, 6, 33);
  const forsRoots = Buffer.alloc(33 * 16);
  let sigOff = 16;
  const forsAdrs = makeAdrs(0, idxTree, 3); // FORS_TREE = 3
  forsAdrs.writeUInt32BE(idxLeaf, 10);
  const pairBuf = Buffer.alloc(32);

  for (let i = 0; i < 33; i++) {
    const sk = sig.subarray(sigOff, sigOff + 16);
    sigOff += 16;
    let treeIdx = (i << 6) + indices[i];
    forsAdrs.writeUInt32BE(0, 14);
    forsAdrs.writeUInt32BE(treeIdx >>> 0, 18);
    let node = slhSha2_128fHash(pkSeed, forsAdrs, sk);
    for (let j = 0; j < 6; j++) {
      const auth = sig.subarray(sigOff, sigOff + 16);
      sigOff += 16;
      forsAdrs.writeUInt32BE(j + 1, 14);
      if (((indices[i] >>> j) & 1) === 0) {
        treeIdx = treeIdx >>> 1;
        forsAdrs.writeUInt32BE(treeIdx >>> 0, 18);
        node.copy(pairBuf, 0);
        auth.copy(pairBuf, 16);
      } else {
        treeIdx = (treeIdx - 1) >>> 1;
        forsAdrs.writeUInt32BE(treeIdx >>> 0, 18);
        auth.copy(pairBuf, 0);
        node.copy(pairBuf, 16);
      }
      node = slhSha2_128fHash(pkSeed, forsAdrs, pairBuf);
    }
    node.copy(forsRoots, i * 16);
  }
  const forsPkAdrs = makeAdrs(0, idxTree, 4); // FORS_ROOTS = 4
  forsPkAdrs.writeUInt32BE(idxLeaf, 10);
  let node = slhSha2_128fHash(pkSeed, forsPkAdrs, forsRoots);

  // 2. Hypertree XMSS verification (d=22 layers, hp=3, WOTS+ len=35)
  const wotsTmp = Buffer.alloc(35 * 16);
  for (let layer = 0; layer < 22; layer++) {
    const nibbles = slhBase2b(node, 4, 32);
    let csum = 0;
    for (let i = 0; i < 32; i++) csum += 15 - nibbles[i];
    nibbles.push((csum >>> 8) & 0xf, (csum >>> 4) & 0xf, csum & 0xf);

    const wotsAdrs = makeAdrs(layer, idxTree, 0); // WOTS_HASH = 0
    wotsAdrs.writeUInt32BE(idxLeaf, 10);
    for (let i = 0; i < 35; i++) {
      let tmp = sig.subarray(sigOff, sigOff + 16);
      sigOff += 16;
      wotsAdrs.writeUInt32BE(i, 14);
      for (let step = nibbles[i]; step < 15; step++) {
        wotsAdrs.writeUInt32BE(step, 18);
        tmp = slhSha2_128fHash(pkSeed, wotsAdrs, tmp);
      }
      tmp.copy(wotsTmp, i * 16);
    }
    const wotsPkAdrs = makeAdrs(layer, idxTree, 1); // WOTS_PK = 1
    wotsPkAdrs.writeUInt32BE(idxLeaf, 10);
    node = slhSha2_128fHash(pkSeed, wotsPkAdrs, wotsTmp);

    const treeAdrs = makeAdrs(layer, idxTree, 2); // TREE = 2
    let tIdx = idxLeaf;
    for (let j = 0; j < 3; j++) {
      const auth = sig.subarray(sigOff, sigOff + 16);
      sigOff += 16;
      treeAdrs.writeUInt32BE(j + 1, 14);
      if (((idxLeaf >>> j) & 1) === 0) {
        tIdx = tIdx >>> 1;
        treeAdrs.writeUInt32BE(tIdx >>> 0, 18);
        node.copy(pairBuf, 0);
        auth.copy(pairBuf, 16);
      } else {
        tIdx = (tIdx - 1) >>> 1;
        treeAdrs.writeUInt32BE(tIdx >>> 0, 18);
        auth.copy(pairBuf, 0);
        node.copy(pairBuf, 16);
      }
      node = slhSha2_128fHash(pkSeed, treeAdrs, pairBuf);
    }
    if (layer < 21) {
      idxLeaf = Number(idxTree & 7n);
      idxTree >>= 3n;
    }
  }
  return crypto.timingSafeEqual(node, pkRoot);
}

// Isolated EshkolRuntime sandbox + compiled WASM module cache (zero global console mutation).
let eshkolSandbox = null;
const eshkolCompiledCache = new Map();
const moonlabPqcCache = new Map();

function getEshkolRuntimeSandbox() {
  if (eshkolSandbox) return eshkolSandbox;
  const rtPath = path.join(PUBLIC_DIR, 'vendor', 'eshkol-runtime.js');
  const src = fs.readFileSync(rtPath, 'utf8');
  let activeSink = null;
  const isolatedConsole = {
    log: (...args) => {
      if (!activeSink) return;
      const s = args.map((a) => String(a)).join(' ').trim();
      if (!s) return;
      for (const part of s.split(/\r?\n/)) {
        const trimmed = part.trim();
        if (trimmed) activeSink.push(trimmed);
      }
    },
    warn: () => {},
    error: () => {},
  };
  const ctx = {
    console: isolatedConsole,
    TextDecoder,
    TextEncoder,
    Uint8Array,
    Int32Array,
    Uint32Array,
    Float64Array,
    BigInt64Array,
    BigUint64Array,
    DataView,
    ArrayBuffer,
    Math,
    Date,
    performance,
    WebAssembly,
    Map,
    Set,
    Error,
    document: {
      getElementById: () => null,
      createElement: () => ({}),
      querySelector: () => null,
    },
    navigator: { userAgent: 'tsotchke-workbench-server' },
  };
  ctx.globalThis = ctx;
  ctx.window = ctx;
  vm.runInNewContext(`${src}\nthis.__EshkolRuntime = EshkolRuntime;`, ctx);
  if (typeof ctx.__EshkolRuntime !== 'function') {
    throw new Error('EshkolRuntime failed to initialize from public/vendor/eshkol-runtime.js');
  }
  eshkolSandbox = {
    RuntimeCtor: ctx.__EshkolRuntime,
    setSink(arr) {
      activeSink = arr;
    },
  };
  return eshkolSandbox;
}

// Instantiates and executes the REAL compiled Eshkol WASM policy verifier (`eshkol_qveil_puc_verify.wasm`)
// via Node's WebAssembly.instantiate and validates all 4 formal witness lines [1, 1, 1, 1].
// Fails CLOSED on missing file, invalid WASM, instantiation error, or witness failure.
async function executeEshkolPucPolicyWasm(wasmPath) {
  const targetPath = wasmPath || QVEIL_PUC_DEFAULT_WASM_PATH;
  const st = fs.statSync(targetPath);
  const cacheKey = `${targetPath}:${st.size}:${st.mtimeMs}`;
  let entry = eshkolCompiledCache.get(cacheKey);
  if (!entry) {
    const bytes = new Uint8Array(fs.readFileSync(targetPath));
    const wasmMod = await WebAssembly.compile(bytes);
    const importsList = WebAssembly.Module.imports(wasmMod);
    entry = { bytes, wasmMod, importsList };
    if (eshkolCompiledCache.size >= 8) eshkolCompiledCache.clear();
    eshkolCompiledCache.set(cacheKey, entry);
  }
  const sandbox = getEshkolRuntimeSandbox();
  const rt = new sandbox.RuntimeCtor();
  rt.prepareWasm(entry.bytes);
  const imps = rt.createImports();
  if (imps && imps.env) {
    for (const imp of entry.importsList) {
      if (imp.module === 'env' && imp.kind === 'function' && typeof imps.env[imp.name] !== 'function') {
        imps.env[imp.name] = () => {
          throw new Error(`Unexpected call to unlinked Eshkol WASM symbol env.${imp.name}`);
        };
      }
    }
  }
  const instance = await WebAssembly.instantiate(entry.wasmMod, imps);
  rt.setInstance(instance);
  if (typeof instance.exports.main !== 'function') {
    throw new Error('Eshkol PUC WASM module does not export main()');
  }
  const lines = [];
  sandbox.setSink(lines);
  try {
    instance.exports.main(0, 0);
  } finally {
    sandbox.setSink(null);
  }
  const nums = lines.map((l) => Number(l));
  const passed = (
    nums.length === 4 &&
    nums[0] === 1 &&
    nums[1] === 1 &&
    nums[2] === 1 &&
    nums[3] === 1
  );
  if (!passed) {
    throw new Error(`Eshkol PUC WASM witness verification failed: ${JSON.stringify(lines)}`);
  }
  return {
    passed: true,
    witnessLines: nums,
    wasmBytes: entry.bytes.byteLength,
  };
}

async function getMoonlabPqcVerifier(pqcWasmPath) {
  const targetPath = pqcWasmPath || QVEIL_PUC_DEFAULT_PQC_WASM_PATH;
  const st = fs.statSync(targetPath);
  const cacheKey = `${targetPath}:${st.size}:${st.mtimeMs}`;
  let pqcPromise = moonlabPqcCache.get(cacheKey);
  if (!pqcPromise) {
    const bytes = new Uint8Array(fs.readFileSync(targetPath));
    pqcPromise = loadMoonlabPqcWasm(bytes);
    if (moonlabPqcCache.size >= 8) moonlabPqcCache.clear();
    moonlabPqcCache.set(cacheKey, pqcPromise);
  }
  return pqcPromise;
}

// Durable append-only JSONL Nonce WAL with ZERO FIFO eviction of valid unexpired nonces,
// startup skipping of expired entries, and atomic temp+fsync+rename compaction.
function createPucNonceWAL(
  walPath,
  windowSec,
  mirrorSet = null,
  nowFn = () => Math.floor(Date.now() / 1000),
  compactThreshold = QVEIL_PUC_DEFAULT_WAL_COMPACT_THRESHOLD
) {
  const seen = new Map(); // normNonce -> { completedAt, jobId, recordedAt }
  const resolvedPath = typeof walPath === 'string' && walPath.trim() ? walPath.trim() : '';
  const dir = resolvedPath ? path.dirname(resolvedPath) : '';
  const effectiveCompactThreshold = Number.isSafeInteger(compactThreshold) && compactThreshold > 0
    ? compactThreshold
    : QVEIL_PUC_DEFAULT_WAL_COMPACT_THRESHOLD;
  let expiredSinceCompact = 0;

  function compact() {
    if (!resolvedPath) {
      expiredSinceCompact = 0;
      return false;
    }
    const lines = [];
    for (const [nonce, meta] of seen.entries()) {
      lines.push(JSON.stringify({
        nonce,
        completedAt: meta.completedAt,
        jobId: meta.jobId || '',
        recordedAt: meta.recordedAt || meta.completedAt,
      }));
    }
    const payload = lines.length > 0 ? (lines.join('\n') + '\n') : '';
    const tmpPath = `${resolvedPath}.compact.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    try {
      const fd = fs.openSync(tmpPath, 'w', 0o600);
      try {
        if (payload.length > 0) {
          fs.writeSync(fd, payload, null, 'utf8');
        }
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      fs.renameSync(tmpPath, resolvedPath);
      expiredSinceCompact = 0;
      return true;
    } catch (err) {
      try { fs.rmSync(tmpPath, { force: true }); } catch {}
      throw err;
    }
  }

  if (dir) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  if (resolvedPath && fs.existsSync(resolvedPath)) {
    const raw = fs.readFileSync(resolvedPath, 'utf8');
    const lines = raw.split(/\r?\n/);
    const startupNowSec = nowFn();
    const startupCutoff = windowSec > 0 ? startupNowSec - windowSec : -Infinity;
    let skippedExpiredOnStartup = 0;
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      let rec;
      try {
        rec = JSON.parse(trimmed);
      } catch {
        throw new Error(`Corrupt PUC nonce WAL line in ${resolvedPath}`);
      }
      if (rec && typeof rec.nonce === 'string' && rec.nonce.length > 0) {
        const ts = Number.isSafeInteger(rec.completedAt) ? rec.completedAt : 0;
        if (windowSec > 0 && ts > 0 && ts < startupCutoff) {
          skippedExpiredOnStartup += 1;
          continue;
        }
        seen.set(rec.nonce, {
          completedAt: ts,
          jobId: typeof rec.jobId === 'string' ? rec.jobId : '',
          recordedAt: Number.isSafeInteger(rec.recordedAt) ? rec.recordedAt : ts,
        });
        if (mirrorSet) mirrorSet.add(rec.nonce);
      }
    }
    if (skippedExpiredOnStartup > 0) {
      compact();
    }
  }

  function pruneExpired(nowSec) {
    if (!(windowSec > 0)) return 0;
    // ONLY prune nonces whose completedAt is strictly older than the freshness window;
    // any replay of such a receipt is guaranteed rejected by the timestamp window check first!
    // ZERO FIFO eviction of valid unexpired nonces!
    const cutoff = nowSec - windowSec;
    let pruned = 0;
    for (const [nonceKey, meta] of seen.entries()) {
      const completedAt = meta && Number.isSafeInteger(meta.completedAt) ? meta.completedAt : 0;
      if (completedAt > 0 && completedAt < cutoff) {
        seen.delete(nonceKey);
        if (mirrorSet) mirrorSet.delete(nonceKey);
        pruned += 1;
      }
    }
    if (pruned > 0) {
      expiredSinceCompact += pruned;
      if (expiredSinceCompact >= effectiveCompactThreshold || expiredSinceCompact >= seen.size) {
        try { compact(); } catch {}
      }
    }
    return pruned;
  }

  return {
    walPath: resolvedPath,
    has(normNonce) {
      return seen.has(normNonce);
    },
    size() {
      return seen.size;
    },
    compact,
    pruneExpired,
    commit(normNonce, completedAt, jobId, nowSec) {
      if (seen.has(normNonce)) return false;
      if (resolvedPath) {
        const entry = JSON.stringify({
          nonce: normNonce,
          completedAt,
          jobId,
          recordedAt: nowSec,
        }) + '\n';
        const fd = fs.openSync(resolvedPath, 'a', 0o600);
        try {
          fs.writeSync(fd, entry, null, 'utf8');
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
      }
      seen.set(normNonce, { completedAt, jobId: jobId || '', recordedAt: nowSec });
      if (mirrorSet) mirrorSet.add(normNonce);
      return true;
    },
  };
}

function decodePucFixedBytes(raw, expectedLen) {
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    if (trimmed.length === expectedLen * 2 && /^[0-9a-fA-F]+$/.test(trimmed)) {
      return Buffer.from(trimmed, 'hex');
    }
    const b64 = Buffer.from(trimmed, 'base64');
    if (b64.length === expectedLen) return b64;
    return null;
  }
  if (Array.isArray(raw) && raw.length === expectedLen) {
    const out = Buffer.alloc(expectedLen);
    for (let i = 0; i < expectedLen; i++) {
      const v = raw[i];
      if (!Number.isInteger(v) || v < 0 || v > 255) return null;
      out[i] = v;
    }
    return out;
  }
  if (raw instanceof Uint8Array && raw.length === expectedLen) {
    return Buffer.from(raw);
  }
  return null;
}

function decodePucVarBytes(raw) {
  if (raw === undefined || raw === null || raw === '') return Buffer.alloc(0);
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return Buffer.alloc(0);
    // Prefer standard base64 (Go json.Marshal for []byte) unless strictly hex-only when prefixed or unambiguous
    if (trimmed.startsWith('0x') && /^[0-9a-fA-F]+$/.test(trimmed.slice(2)) && trimmed.length % 2 === 0) {
      return Buffer.from(trimmed.slice(2), 'hex');
    }
    const b64 = Buffer.from(trimmed, 'base64');
    if (b64.length > 0 && b64.toString('base64').replace(/=+$/, '') === trimmed.replace(/=+$/, '')) {
      return b64;
    }
    if (trimmed.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(trimmed)) {
      return Buffer.from(trimmed, 'hex');
    }
    return null;
  }
  if (Array.isArray(raw)) {
    const out = Buffer.alloc(raw.length);
    for (let i = 0; i < raw.length; i++) {
      const v = raw[i];
      if (!Number.isInteger(v) || v < 0 || v > 255) return null;
      out[i] = v;
    }
    return out;
  }
  return null;
}

function writeU32LenPrefixed(chunks, str) {
  const utf8 = Buffer.from(str, 'utf8');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(utf8.length, 0);
  chunks.push(lenBuf, utf8);
}

// Exact Go `PUCReceiptDigest` BLAKE2b-256 signing transcript (`interop/go/qveil/puc_compute_verifier.go`).
function computePucReceiptDigest(fields) {
  const chunks = [Buffer.from('qveil-puc-receipt-v1:', 'utf8')];
  writeU32LenPrefixed(chunks, fields.jobId);
  writeU32LenPrefixed(chunks, fields.workerId);
  chunks.push(Buffer.from([fields.jobClass & 0xff]));
  chunks.push(fields.inputMerkleRootBuf);
  chunks.push(fields.outputMerkleRootBuf);
  const numBuf = Buffer.alloc(24);
  numBuf.writeBigUInt64BE(BigInt(fields.computeUnits), 0);
  numBuf.writeBigUInt64BE(BigInt(fields.completedAt), 8);
  numBuf.writeBigUInt64BE(BigInt(fields.deadlineAt), 16);
  chunks.push(numBuf);
  writeU32LenPrefixed(chunks, fields.normNonce);
  return blake2b256(Buffer.concat(chunks));
}

// Exact Go `pucVerifierAttestDigest` BLAKE2b-256 transcript.
function computePucVerifierAttestDigest(receiptDigestBuf, verifierId) {
  const chunks = [
    Buffer.from('qveil-puc-verifier-attest-v1:', 'utf8'),
    receiptDigestBuf,
  ];
  writeU32LenPrefixed(chunks, verifierId);
  return blake2b256(Buffer.concat(chunks));
}

// Exact Go `PublicIdentity.Validate()` pin verification: sha3-256("qveil-id:" + role + ":" || edPub || slhPub || dsaPub).
function parseAndValidatePucPublicIdentity(pubObj) {
  if (!pubObj || typeof pubObj !== 'object' || Array.isArray(pubObj)) {
    return { ok: false, error: 'Missing or malformed PublicIdentity' };
  }
  const role = typeof pubObj.role === 'string' ? pubObj.role.trim() : '';
  const idHex = typeof pubObj.idHex === 'string' ? pubObj.idHex.trim().toLowerCase() : '';
  if (!role || !/^[0-9a-f]{64}$/.test(idHex)) {
    return { ok: false, error: 'PublicIdentity requires non-empty role and 64-hex idHex' };
  }
  const edPub = decodePucFixedBytes(pubObj.edPub, 32);
  if (!edPub) return { ok: false, error: 'PublicIdentity edPub must be 32 bytes' };
  const dsaPub = decodePucFixedBytes(pubObj.dsaPub, 2592);
  if (!dsaPub) return { ok: false, error: 'PublicIdentity dsaPub must be 2592 bytes (FIPS-204 ML-DSA-87)' };
  const slhPub = decodePucVarBytes(pubObj.slhPub);
  if (slhPub === null || (slhPub.length !== 0 && slhPub.length !== 32)) {
    return { ok: false, error: 'PublicIdentity slhPub must be empty or 32 bytes (FIPS-205 SLH-DSA-128f)' };
  }
  const slhAlg = typeof pubObj.slhAlg === 'string' ? pubObj.slhAlg.trim().toLowerCase() : '';

  const computedId = crypto.createHash('sha3-256')
    .update(`qveil-id:${role}:`)
    .update(edPub)
    .update(slhPub)
    .update(dsaPub)
    .digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(computedId, 'utf8'), Buffer.from(idHex, 'utf8'))) {
    return { ok: false, error: 'PublicIdentity idHex does not match cryptographic public keys (forged pin rejected)' };
  }
  return { ok: true, role, idHex, edPub, slhPub, dsaPub, slhAlg };
}

function verifyPucDualSignature(pub, digestBuf, sigObj, pqcWasm) {
  if (!sigObj || typeof sigObj !== 'object' || Array.isArray(sigObj)) {
    return { ok: false, error: 'Missing cryptographic PQ signature object' };
  }
  const edSig = decodePucFixedBytes(sigObj.edSig, 64);
  if (!edSig) return { ok: false, error: 'Invalid or missing 64-byte Ed25519 signature' };
  const dsaSig = decodePucFixedBytes(sigObj.dsaSig, 4627);
  if (!dsaSig) return { ok: false, error: 'Invalid or missing 4627-byte FIPS-204 ML-DSA-87 signature' };

  // 1. Classical Ed25519 verification via Node crypto
  try {
    const edKeyObj = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, pub.edPub]),
      format: 'der',
      type: 'spki',
    });
    if (!crypto.verify(null, digestBuf, edKeyObj, edSig)) {
      return { ok: false, error: 'Ed25519 signature verification failed' };
    }
  } catch {
    return { ok: false, error: 'Ed25519 signature verification error' };
  }

  // 2. Post-Quantum FIPS-204 ML-DSA-87 verification via Moonlab PQC WASM
  const dsaOk = pqcWasm.mldsa87Verify(
    new Uint8Array(pub.dsaPub),
    new Uint8Array(digestBuf),
    new Uint8Array(dsaSig)
  );
  if (!dsaOk) {
    return { ok: false, error: 'FIPS-204 ML-DSA-87 signature verification failed' };
  }

  const algorithms = ['ed25519', 'ml-dsa-87'];

  // 3. Post-Quantum FIPS-205 SLH-DSA verification (mandatory whenever slhPub or slhSig is present)
  const hasSlhSig = sigObj.slhSig !== undefined && sigObj.slhSig !== null && sigObj.slhSig !== '';
  if (pub.slhPub.length === 32 || hasSlhSig) {
    if (pub.slhPub.length !== 32) {
      return { ok: false, error: 'SLH-DSA signature supplied without 32-byte slhPub' };
    }
    const slhSig = decodePucFixedBytes(sigObj.slhSig, 17088);
    if (!slhSig) {
      return { ok: false, error: 'Invalid or missing 17088-byte FIPS-205 SLH-DSA-128f signature' };
    }
    const alg = (typeof sigObj.slhAlg === 'string' && sigObj.slhAlg.trim().toLowerCase()) || pub.slhAlg || 'slh-dsa-sha2-128f';
    if (alg === 'slh-dsa-shake-128f') {
      const shakeOk = pqcWasm.slhdsaShake128fVerify(
        new Uint8Array(pub.slhPub),
        new Uint8Array(digestBuf),
        new Uint8Array(slhSig)
      );
      if (!shakeOk) {
        return { ok: false, error: 'FIPS-205 SLH-DSA-SHAKE-128f signature verification failed' };
      }
      algorithms.push('slh-dsa-shake-128f');
    } else if (alg === 'slh-dsa-sha2-128f') {
      if (!verifySlhDsaSha2_128f(pub.slhPub, digestBuf, slhSig)) {
        return { ok: false, error: 'FIPS-205 SLH-DSA-SHA2-128f signature verification failed' };
      }
      algorithms.push('slh-dsa-sha2-128f');
    } else {
      return { ok: false, error: `Unsupported SLH-DSA parameter set: ${alg}` };
    }
  }

  return { ok: true, algorithms };
}

function parseTrustedVerifierSet(optTrusted) {
  const set = new Set();
  const addChecked = (raw, source) => {
    if (typeof raw !== 'string') {
      throw new Error(`Invalid trusted PUC verifier entry in ${source}: expected 64-hex string`);
    }
    const id = raw.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(id)) {
      throw new Error(`Malformed trusted PUC verifier ID in ${source}: "${raw.trim()}" (expected 64-char hex)`);
    }
    set.add(id);
  };
  if (optTrusted instanceof Set) {
    for (const id of optTrusted) addChecked(id, 'options.pucTrustedVerifiers');
  } else if (Array.isArray(optTrusted)) {
    for (const id of optTrusted) addChecked(id, 'options.pucTrustedVerifiers');
  } else if (optTrusted && typeof optTrusted === 'object') {
    for (const key of Object.keys(optTrusted)) addChecked(key, 'options.pucTrustedVerifiers');
  } else if (optTrusted !== undefined && optTrusted !== null) {
    throw new Error('options.pucTrustedVerifiers must be a Set, Array, or Object');
  }
  const rawEnv = process.env.QVEIL_PUC_TRUSTED_VERIFIERS;
  if (optTrusted === undefined && rawEnv !== undefined) {
    const envVal = String(rawEnv).trim();
    if (envVal.length > 0) {
      for (const part of envVal.split(',')) {
        const trimmed = part.trim();
        if (!trimmed) {
          throw new Error('Malformed QVEIL_PUC_TRUSTED_VERIFIERS: empty comma-separated verifier token');
        }
        addChecked(trimmed, 'QVEIL_PUC_TRUSTED_VERIFIERS');
      }
    }
  }
  return set;
}

function parseStrictPositiveIntConfig(optVal, envName, fallback) {
  if (optVal !== undefined && optVal !== null) {
    if (!Number.isSafeInteger(optVal) || optVal < 1) {
      throw new Error(`Invalid ${envName} option: expected positive safe integer`);
    }
    return optVal;
  }
  const rawEnv = process.env[envName];
  if (rawEnv !== undefined && String(rawEnv).trim() !== '') {
    const n = Number(String(rawEnv).trim());
    if (!Number.isSafeInteger(n) || n < 1) {
      throw new Error(`Invalid ${envName} env value: "${rawEnv}" (expected positive safe integer)`);
    }
    return n;
  }
  return fallback;
}

function deriveRelayMacKey(options = {}) {
  const rawSecret = options.relayMacSecret !== undefined && options.relayMacSecret !== null && options.relayMacSecret !== ''
    ? options.relayMacSecret
    : (String(process.env.QVEIL_RELAY_MAC_SECRET || '').trim() || PROCESS_RELAY_MAC_SECRET);
  const secretBuf = Buffer.isBuffer(rawSecret)
    ? rawSecret
    : (rawSecret instanceof Uint8Array ? Buffer.from(rawSecret) : Buffer.from(String(rawSecret), 'utf8'));
  return crypto.createHash('sha256')
    .update('qveil-room-ticket-key-v1:')
    .update(secretBuf)
    .digest();
}

function signRoomTicket(macKey, { roomId, mode, senderId, slotRole, ttlSec = QVEIL_ROOM_TICKET_DEFAULT_TTL_SEC, nowSec = Math.floor(Date.now() / 1000) }) {
  if (!roomId || !senderId || /[\|\r\n]/.test(senderId)) return null;
  const normMode = mode === 'broadcast' ? 'broadcast' : 'p2p';
  const normRole = normMode === 'broadcast'
    ? (slotRole === 'broadcaster' ? 'broadcaster' : '')
    : (slotRole === 'initiator' ? 'initiator' : (slotRole === 'broadcaster' ? '' : 'p2p'));
  if (!normRole) return null;
  const exp = nowSec + Math.max(60, Math.floor(ttlSec));
  const payload = `v1|${roomId}|${normMode}|${senderId}|${normRole}|${exp}`;
  const macB64 = crypto.createHmac('sha256', macKey).update(payload, 'utf8').digest('base64url');
  const payloadB64 = Buffer.from(payload, 'utf8').toString('base64url');
  return `${payloadB64}.${macB64}`;
}

function verifyRoomTicketPayload(macKey, ticketStr, { roomId, senderId = '', allowedRoles = null, nowSec = Math.floor(Date.now() / 1000) }) {
  if (typeof ticketStr !== 'string') return null;
  const trimmed = ticketStr.trim();
  if (!trimmed || trimmed.length > 1024) return null;
  const dotIdx = trimmed.indexOf('.');
  if (dotIdx <= 0 || dotIdx !== trimmed.lastIndexOf('.')) return null;
  const payloadB64 = trimmed.slice(0, dotIdx);
  const sigB64 = trimmed.slice(dotIdx + 1);
  if (!/^[A-Za-z0-9_-]+$/.test(payloadB64) || !/^[A-Za-z0-9_-]+$/.test(sigB64)) return null;
  let payload;
  try {
    payload = Buffer.from(payloadB64, 'base64url').toString('utf8');
  } catch {
    return null;
  }
  const expectedSigB64 = crypto.createHmac('sha256', macKey).update(payload, 'utf8').digest('base64url');
  const a = Buffer.from(sigB64, 'utf8');
  const b = Buffer.from(expectedSigB64, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  const parts = payload.split('|');
  if (parts.length !== 6) return null;
  const [ver, tRoomId, tMode, tSenderId, tSlotRole, tExpStr] = parts;
  if (ver !== 'v1') return null;
  if (tRoomId !== roomId) return null;
  if (senderId && tSenderId !== senderId) return null;
  if (tMode !== 'p2p' && tMode !== 'broadcast') return null;
  if (tMode === 'broadcast' && tSlotRole !== 'broadcaster') return null;
  if (tMode === 'p2p' && tSlotRole !== 'p2p' && tSlotRole !== 'initiator') return null;
  if (Array.isArray(allowedRoles) && !allowedRoles.includes(tSlotRole)) return null;
  if (!/^\d+$/.test(tExpStr)) return null;
  const exp = Number(tExpStr);
  if (!Number.isSafeInteger(exp) || exp <= nowSec) return null;
  return { roomId: tRoomId, mode: tMode, senderId: tSenderId, slotRole: tSlotRole, exp };
}

function verifyRoomTicket(macKey, ticketStr, { roomId, senderId, nowSec = Math.floor(Date.now() / 1000) }) {
  if (!senderId) return null;
  return verifyRoomTicketPayload(macKey, ticketStr, { roomId, senderId, nowSec });
}

function extractRoomTicket(req, bodyObj = null, urlObj = null) {
  const hdr = req && req.headers ? req.headers['x-qveil-room-ticket'] : '';
  if (typeof hdr === 'string' && hdr.trim()) return hdr.trim();
  if (bodyObj && typeof bodyObj.roomTicket === 'string' && bodyObj.roomTicket.trim()) {
    return bodyObj.roomTicket.trim();
  }
  if (urlObj && urlObj.searchParams) {
    const q = String(urlObj.searchParams.get('roomTicket') || '').trim();
    if (q) return q;
  }
  return '';
}

function admitQveilRelayParticipant({
  roomId,
  rawSenderId,
  requestedMode,
  incomingTicket,
  now,
  clientIp,
  loopback,
  maxQveilRooms,
  relayMacKey,
  roomTicketTtlSec,
}) {
  const nowSec = Math.floor(now / 1000);
  const validTicket = incomingTicket
    ? verifyRoomTicket(relayMacKey, incomingTicket, { roomId, senderId: rawSenderId, nowSec })
    : null;
  const existingRoom = QVEIL_ROOMS.get(roomId);
  const isPreexistingTicketHolder = Boolean(
    validTicket && (!existingRoom || !existingRoom.unverifiedAdmitted.has(rawSenderId))
  );

  if (existingRoom) {
    if (isPreexistingTicketHolder && validTicket.slotRole === 'broadcaster') {
      if (existingRoom.mode === 'broadcast' && existingRoom.broadcasterId === rawSenderId) {
        existingRoom.ticketedParticipants.add(rawSenderId);
      } else if (
        existingRoom.mode === 'broadcast' &&
        existingRoom.broadcasterId &&
        existingRoom.ticketedParticipants.has(existingRoom.broadcasterId)
      ) {
        return { statusCode: 403, error: 'Broadcast room is locked to its single authorized broadcaster' };
      } else if (
        existingRoom.ticketedParticipants.size > 0 &&
        !existingRoom.ticketedParticipants.has(rawSenderId)
      ) {
        return { statusCode: 403, error: 'Room is locked to authorized participants' };
      } else {
        // Valid broadcaster ticket reclaims room from any unticketed squatter(s).
        for (const pid of Array.from(existingRoom.participants)) {
          if (!existingRoom.ticketedParticipants.has(pid)) {
            if (existingRoom.unverifiedAdmitted.size < 64) existingRoom.unverifiedAdmitted.add(pid);
            existingRoom.participants.delete(pid);
          }
        }
        existingRoom.mode = 'broadcast';
        existingRoom.broadcasterId = rawSenderId;
        existingRoom.participants.add(rawSenderId);
        existingRoom.ticketedParticipants.add(rawSenderId);
      }
    } else if (isPreexistingTicketHolder && (validTicket.slotRole === 'p2p' || validTicket.slotRole === 'initiator')) {
      if (existingRoom.mode === 'broadcast') {
        if (existingRoom.broadcasterId && existingRoom.ticketedParticipants.has(existingRoom.broadcasterId)) {
          return { statusCode: 403, error: 'Broadcast room is locked to its single authorized broadcaster' };
        }
        // Evict unticketed squatter who created the restarted p2p room as broadcast.
        if (existingRoom.broadcasterId && existingRoom.unverifiedAdmitted.size < 64) {
          existingRoom.unverifiedAdmitted.add(existingRoom.broadcasterId);
        }
        existingRoom.participants.clear();
        existingRoom.pinned.clear();
        existingRoom.mode = 'p2p';
        existingRoom.broadcasterId = '';
      }
      if (validTicket.slotRole === 'initiator') {
        existingRoom.initiatorId = rawSenderId;
      }
      if (existingRoom.participants.has(rawSenderId)) {
        existingRoom.ticketedParticipants.add(rawSenderId);
      } else if (existingRoom.participants.size < 2) {
        existingRoom.participants.add(rawSenderId);
        existingRoom.ticketedParticipants.add(rawSenderId);
      } else {
        // Evict an unticketed squatter slot so the genuine ticket-holding peer cannot be DoS-locked out!
        // NEVER evict another ticketed participant!
        let victim = null;
        for (const pid of existingRoom.participants) {
          if (!existingRoom.ticketedParticipants.has(pid)) {
            victim = pid;
            break;
          }
        }
        if (!victim) {
          return { statusCode: 403, error: 'Room is locked to 2 authorized participants' };
        }
        existingRoom.participants.delete(victim);
        if (existingRoom.unverifiedAdmitted.size < 64) existingRoom.unverifiedAdmitted.add(victim);
        existingRoom.participants.add(rawSenderId);
        existingRoom.ticketedParticipants.add(rawSenderId);
      }
    } else if (existingRoom.mode === 'broadcast') {
      if (!rawSenderId || rawSenderId !== existingRoom.broadcasterId) {
        return { statusCode: 403, error: 'Broadcast room is locked to its single authorized broadcaster' };
      }
    } else if (existingRoom.participants.size >= 2 && (!rawSenderId || !existingRoom.participants.has(rawSenderId))) {
      return { statusCode: 403, error: 'Room is locked to 2 authorized participants' };
    }
  }

  if (!rawSenderId) {
    return { statusCode: 400, error: 'senderId is required' };
  }

  const effectiveMode = isPreexistingTicketHolder ? validTicket.mode : requestedMode;
  const roomRes = getOrCreateQveilRoom(roomId, now, maxQveilRooms, clientIp, loopback, {
    mode: effectiveMode,
    broadcasterId: effectiveMode === 'broadcast' ? rawSenderId : '',
  });
  if (roomRes.error) {
    return { statusCode: roomRes.statusCode, error: roomRes.error };
  }
  const room = roomRes.room;
  if (
    room.mode === 'pending' ||
    (effectiveMode === 'broadcast' && room.mode !== 'broadcast' && room.participants.size === 0 && room.messages.length === 0 && !room.broadcasterId)
  ) {
    room.mode = effectiveMode;
    if (effectiveMode === 'broadcast') {
      room.broadcasterId = rawSenderId;
    }
  }
  const wasParticipant = room.participants.has(rawSenderId);
  if (room.mode === 'p2p' && !room.initiatorId && room.participants.size === 0) {
    room.initiatorId = rawSenderId;
  }
  room.participants.add(rawSenderId);
  if (isPreexistingTicketHolder) {
    room.ticketedParticipants.add(rawSenderId);
  } else if (!wasParticipant && !room.ticketedParticipants.has(rawSenderId)) {
    if (room.unverifiedAdmitted.size < 64) {
      room.unverifiedAdmitted.add(rawSenderId);
    }
  }

  let roomTicket = null;
  if (!validTicket) {
    const ticketMode = room.mode === 'broadcast' ? 'broadcast' : 'p2p';
    const slotRole = ticketMode === 'broadcast'
      ? 'broadcaster'
      : (room.initiatorId === rawSenderId ? 'initiator' : 'p2p');
    roomTicket = signRoomTicket(relayMacKey, {
      roomId,
      mode: ticketMode,
      senderId: rawSenderId,
      slotRole,
      ttlSec: roomTicketTtlSec,
      nowSec,
    });
  }
  return { room, roomTicket };
}

function timingSafeHeaderEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

function normalizeIpAddress(raw) {
  if (typeof raw !== 'string') return '';
  let s = raw.trim().toLowerCase();
  if (s.startsWith('::ffff:')) s = s.slice(7);
  return s;
}

function isLoopbackIp(ip) {
  const norm = normalizeIpAddress(ip);
  return norm === '127.0.0.1' || norm === '::1' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(norm);
}

function isPrivateOrLoopbackIp(rawIp) {
  const ip = normalizeIpAddress(rawIp);
  if (!ip) return false;
  if (ip === '::1') return true;
  if (/^f[cd][0-9a-f]{2}:/i.test(ip) || /^fe[89ab][0-9a-f]:/i.test(ip)) return true;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  const c = Number(m[3]);
  const d = Number(m[4]);
  if (a > 255 || b > 255 || c > 255 || d > 255) return false;
  if (a === 127) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

function extractRightmostPublicXff(xffHeader) {
  if (typeof xffHeader !== 'string' || !xffHeader.trim()) return '';
  const parts = xffHeader.split(',');
  for (let i = parts.length - 1; i >= 0; i--) {
    const cand = parts[i].trim();
    if (!cand || cand.length > 64 || /\s/.test(cand)) continue;
    if (!isPrivateOrLoopbackIp(cand)) return cand;
  }
  return '';
}

function trustCfProxy(req = null) {
  if (process.env.TRUST_CF_PROXY !== '1') return false;
  const originAuthSecret = String(process.env.CF_ORIGIN_AUTH_SECRET || '').trim();
  if (originAuthSecret) {
    if (!req || !req.headers) return false;
    const hdr = typeof req.headers['x-cf-origin-auth'] === 'string' ? req.headers['x-cf-origin-auth'].trim() : '';
    return timingSafeHeaderEqual(hdr, originAuthSecret);
  }
  if (!req) return true;
  const remote = (req.socket && req.socket.remoteAddress) || '';
  return isPrivateOrLoopbackIp(remote);
}

function resolveClientIpInfo(req) {
  const remote = (req && req.socket && req.socket.remoteAddress) || '';
  if (trustCfProxy(req)) {
    const cfIp = req && req.headers && req.headers['cf-connecting-ip'];
    if (typeof cfIp === 'string') {
      const cleanCf = cfIp.trim();
      if (cleanCf && cleanCf.length <= 64 && !/\s/.test(cleanCf)) {
        return { ip: cleanCf, proxied: true };
      }
    }
  }
  if ((Boolean(process.env.RAILWAY_ENVIRONMENT) || process.env.TRUST_PROXY === '1') && isPrivateOrLoopbackIp(remote)) {
    const xffIp = extractRightmostPublicXff(req && req.headers && req.headers['x-forwarded-for']);
    if (xffIp) {
      return { ip: xffIp, proxied: true };
    }
  }
  return { ip: remote || 'unknown', proxied: false };
}

function getClientIp(req) {
  return resolveClientIpInfo(req).ip;
}

function isRequestLoopback(req) {
  const info = resolveClientIpInfo(req);
  if (info.proxied) return false;
  return isLoopbackIp(info.ip);
}

function checkQveilRateLimit(ip, now = Date.now(), allowLoopbackExempt = true, cost = 1) {
  if (!ip || (allowLoopbackExempt && isLoopbackIp(ip))) return { allowed: true, retryAfterSec: 0 };
  const tokenCost = typeof cost === 'number' && Number.isFinite(cost) && cost > 0 ? cost : 1;
  let bucket = QVEIL_RATE_BUCKETS.get(ip);
  if (!bucket) {
    if (QVEIL_RATE_BUCKETS.size >= QVEIL_RL_MAX_IPS) {
      const oldestIp = QVEIL_RATE_BUCKETS.keys().next().value;
      QVEIL_RATE_BUCKETS.delete(oldestIp);
    }
    bucket = { tokens: QVEIL_RL_BURST, lastRefill: now };
    QVEIL_RATE_BUCKETS.set(ip, bucket);
  } else {
    const elapsedSec = Math.max(0, (now - bucket.lastRefill) / 1000);
    if (elapsedSec > 0) {
      bucket.tokens = Math.min(QVEIL_RL_BURST, bucket.tokens + elapsedSec * QVEIL_RL_REFILL_PER_SEC);
      bucket.lastRefill = now;
    }
  }
  if (bucket.tokens < tokenCost) {
    const retryAfterSec = Math.max(1, Math.ceil((tokenCost - bucket.tokens) / QVEIL_RL_REFILL_PER_SEC));
    return { allowed: false, retryAfterSec };
  }
  bucket.tokens -= tokenCost;
  return { allowed: true, retryAfterSec: 0 };
}

function checkComputeRateLimit(ip, now = Date.now(), allowLoopbackExempt = true) {
  if (!ip || (allowLoopbackExempt && isLoopbackIp(ip))) return { allowed: true, retryAfterSec: 0 };
  let bucket = COMPUTE_RATE_BUCKETS.get(ip);
  if (!bucket) {
    if (COMPUTE_RATE_BUCKETS.size >= QVEIL_RL_MAX_IPS) {
      const oldestIp = COMPUTE_RATE_BUCKETS.keys().next().value;
      COMPUTE_RATE_BUCKETS.delete(oldestIp);
    }
    bucket = { tokens: COMPUTE_RL_BURST, lastRefill: now };
    COMPUTE_RATE_BUCKETS.set(ip, bucket);
  } else {
    const elapsedSec = Math.max(0, (now - bucket.lastRefill) / 1000);
    if (elapsedSec > 0) {
      bucket.tokens = Math.min(COMPUTE_RL_BURST, bucket.tokens + elapsedSec * COMPUTE_RL_REFILL_PER_SEC);
      bucket.lastRefill = now;
    }
  }
  if (bucket.tokens < 1) {
    const retryAfterSec = Math.max(1, Math.ceil((1 - bucket.tokens) / COMPUTE_RL_REFILL_PER_SEC));
    return { allowed: false, retryAfterSec };
  }
  bucket.tokens -= 1;
  return { allowed: true, retryAfterSec: 0 };
}

function getAgentCert(req, urlObj) {
  const rawHeader = req.headers && req.headers['x-qveil-agent-cert'];
  if (typeof rawHeader === 'string' && rawHeader.trim()) {
    return rawHeader.trim();
  }
  return String(urlObj.searchParams.get('agentCert') || '').trim();
}

function isValidAgentCert(cert, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof cert !== 'string' || !cert.startsWith(QVEIL_AGENT_CERT_PREFIX)) return false;
  const encoded = cert.slice(QVEIL_AGENT_CERT_PREFIX.length).trim();
  if (!encoded || encoded.length > 8192 || !/^[A-Za-z0-9_-]+$/.test(encoded)) return false;
  let payload;
  try {
    const jsonStr = Buffer.from(encoded, 'base64url').toString('utf8');
    payload = JSON.parse(jsonStr);
  } catch {
    return false;
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return false;
  if (typeof payload.agentId !== 'string' || payload.agentId.trim().length === 0) return false;
  if (typeof payload.machineId !== 'string' || payload.machineId.trim().length === 0) return false;
  if (!Array.isArray(payload.scopes) || payload.scopes.length === 0) return false;
  if (!payload.scopes.every((s) => typeof s === 'string' && s.trim().length > 0)) return false;
  if (!payload.scopes.some((s) => QVEIL_ALLOWED_LISTEN_SCOPES.has(s))) return false;
  if (payload.notBefore !== undefined) {
    if (typeof payload.notBefore !== 'number' || !Number.isFinite(payload.notBefore) || payload.notBefore > nowSec) {
      return false;
    }
  }
  if (typeof payload.expiresAt !== 'number' || !Number.isFinite(payload.expiresAt) || payload.expiresAt <= nowSec) return false;
  if (typeof payload.signatureHex !== 'string' || !/^[0-9a-fA-F]{64,}$/.test(payload.signatureHex)) return false;

  const rootPubHex = String(process.env.QVEIL_AGENT_ROOT_ED25519_PUB_HEX || '').trim();
  const isProdEnv = Boolean(process.env.RAILWAY_ENVIRONMENT || process.env.NODE_ENV === 'production');
  if (!rootPubHex && isProdEnv) {
    // Fail closed in production: never accept unverified agent_listener certs when root pubkey is not configured
    return false;
  }
  if (rootPubHex) {
    if (!/^[0-9a-fA-F]{64}$/.test(rootPubHex)) return false;
    if (payload.signatureHex.length !== 128) return false;
    try {
      const pubKey = crypto.createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(rootPubHex, 'hex')]),
        format: 'der',
        type: 'spki',
      });
      const unsignedPayload = { ...payload };
      delete unsignedPayload.signatureHex;
      const msgBytes = Buffer.from(canonicalJson(unsignedPayload), 'utf8');
      const sigBytes = Buffer.from(payload.signatureHex, 'hex');
      if (!crypto.verify(null, msgBytes, pubKey, sigBytes)) return false;
    } catch {
      return false;
    }
  }
  return true;
}

function deleteQveilRoom(roomId) {
  const room = QVEIL_ROOMS.get(roomId);
  if (!room) return;
  if (room.sseClients) {
    for (const clientRes of room.sseClients) {
      try { clientRes.end(); } catch {}
    }
    room.sseClients.clear();
  }
  if (room.pinned) {
    room.pinned.clear();
  }
  qveilGlobalBytes = Math.max(0, qveilGlobalBytes - (room.bytes || 0));
  QVEIL_ROOMS.delete(roomId);
}

const QVEIL_VALID_PINS = new Set(['announce', 'init', 'keyframe']);

function parseQveilPin(rawPin, opaqueEnvelope = null) {
  const normalized = typeof rawPin === 'string' ? rawPin.trim().toLowerCase() : '';
  if (QVEIL_VALID_PINS.has(normalized)) return normalized;
  if (opaqueEnvelope && typeof opaqueEnvelope === 'object') {
    const envPin = typeof opaqueEnvelope.pin === 'string' ? opaqueEnvelope.pin.trim().toLowerCase() : '';
    if (QVEIL_VALID_PINS.has(envPin)) return envPin;
    if (opaqueEnvelope.kind === 'broadcast_announce' || opaqueEnvelope.type === 'broadcast_announce') {
      return 'announce';
    }
  }
  return '';
}

function releaseQveilMsgBytesIfUnused(room, msg) {
  if (!room || !msg || msg._inRing || msg._pinned || msg._bytesReleased) return;
  msg._bytesReleased = true;
  const b = msg.approxBytes || 0;
  room.bytes = Math.max(0, (room.bytes || 0) - b);
  qveilGlobalBytes = Math.max(0, qveilGlobalBytes - b);
}

function applyQveilBroadcastPin(room, msg, pinType) {
  if (!room || room.mode !== 'broadcast' || !QVEIL_VALID_PINS.has(pinType)) return;
  if (!room.pinned) room.pinned = new Map();
  const slot = pinType === 'init' ? (msg.isBinary ? 'init_bin' : 'init_json') : pinType;
  const prev = room.pinned.get(slot);
  if (prev && prev !== msg) {
    prev._pinned = false;
    releaseQveilMsgBytesIfUnused(room, prev);
  }
  msg.pin = pinType;
  msg._pinned = true;
  room.pinned.set(slot, msg);
}

function findQveilBinaryMessage(room, seq) {
  if (!room) return null;
  if (room.pinned) {
    for (const m of room.pinned.values()) {
      if (m && m.seq === seq && m.isBinary && m.binBuf) return m;
    }
  }
  return room.messages.find((m) => m.seq === seq && m.isBinary && m.binBuf) || null;
}

function getQveilMessagesSince(room, since) {
  if (!room) return [];
  const bySeq = new Map();
  const lateJoinBroadcastKeyframe = (
    room.mode === 'broadcast' &&
    since === 0 &&
    room.pinned &&
    room.pinned.has('keyframe')
  );
  if (room.pinned) {
    for (const m of room.pinned.values()) {
      if (m && m.seq > since) {
        bySeq.set(m.seq, m);
      }
    }
  }
  const minRingSeq = lateJoinBroadcastKeyframe ? room.pinned.get('keyframe').seq : (since + 1);
  for (const m of room.messages) {
    if (m.seq > since && m.seq >= minRingSeq) {
      bySeq.set(m.seq, m);
    }
  }
  return Array.from(bySeq.values()).sort((a, b) => a.seq - b.seq);
}

function countActiveRoomsForIp(ip) {
  if (!ip) return 0;
  let count = 0;
  for (const room of QVEIL_ROOMS.values()) {
    if (room.creatorIp === ip) count += 1;
  }
  return count;
}

function getOrCreateQveilRoom(roomId, now = Date.now(), maxRooms = QVEIL_MAX_ROOMS, creatorIp = '', isLoopback = true, opts = {}) {
  if (!QVEIL_ROOMS.has(roomId)) {
    if (!isLoopback && creatorIp && countActiveRoomsForIp(creatorIp) >= QVEIL_MAX_ROOMS_PER_IP) {
      return { error: 'Too many active rooms for this IP', statusCode: 429 };
    }
    if (QVEIL_ROOMS.size >= maxRooms) {
      return { error: 'Relay at capacity — retry shortly', statusCode: 503 };
    }
    const mode = opts && opts.mode === 'broadcast'
      ? 'broadcast'
      : (opts && opts.mode === 'pending' ? 'pending' : 'p2p');
    const broadcasterId = mode === 'broadcast' && typeof opts.broadcasterId === 'string' ? opts.broadcasterId : '';
    QVEIL_ROOMS.set(roomId, {
      nextSeq: 1,
      updatedAt: now,
      bytes: 0,
      creatorIp: isLoopback ? '' : (creatorIp || ''),
      mode,
      broadcasterId,
      initiatorId: '',
      participants: new Set(),
      ticketedParticipants: new Set(),
      unverifiedAdmitted: new Set(),
      sseClients: new Set(),
      pinned: new Map(),
      messages: [],
    });
  }
  return { room: QVEIL_ROOMS.get(roomId) };
}

function formatQveilWireMessage(m) {
  if (m.isBinary) {
    const out = {
      seq: m.seq,
      ts: m.ts,
      isBinary: true,
      byteSize: m.byteSize,
      senderRole: m.senderRole || '',
    };
    if (m.pin) out.pin = m.pin;
    return out;
  }
  const out = { seq: m.seq, ts: m.ts, opaqueEnvelope: m.opaqueEnvelope };
  if (m.pin) out.pin = m.pin;
  return out;
}

function broadcastQveilSse(room, payloadObj) {
  if (!room || !room.sseClients || room.sseClients.size === 0) return;
  const idPrefix = typeof payloadObj.seq === 'number' ? `id: ${payloadObj.seq}\n` : '';
  const frame = `${idPrefix}data: ${JSON.stringify(payloadObj)}\n\n`;
  for (const clientRes of room.sseClients) {
    if (clientRes.writableEnded || clientRes.destroyed) {
      room.sseClients.delete(clientRes);
      continue;
    }
    if ((clientRes.writableLength || 0) > QVEIL_SSE_MAX_BACKPRESSURE_BYTES) {
      room.sseClients.delete(clientRes);
      try { clientRes.end(); } catch {}
      continue;
    }
    try {
      clientRes.write(frame);
    } catch {
      room.sseClients.delete(clientRes);
    }
  }
}

function hasActiveAgentListener(room) {
  if (!room || !room.sseClients || room.sseClients.size === 0) return false;
  for (const clientRes of room.sseClients) {
    if (!clientRes.writableEnded && !clientRes.destroyed && clientRes._qveilRole === 'agent_listener') {
      return true;
    }
  }
  return false;
}

function pruneQveilAckedMessages(room, ackSeq, senderId) {
  if (!room || ackSeq <= 2) return;
  if (room.mode === 'broadcast') return;
  if (hasActiveAgentListener(room)) return;
  const kept = [];
  for (const m of room.messages) {
    const shouldPrune = m.seq > 2 && m.seq <= ackSeq && (!senderId || !m.senderId || m.senderId !== senderId);
    if (shouldPrune) {
      m._inRing = false;
      releaseQveilMsgBytesIfUnused(room, m);
    } else {
      kept.push(m);
    }
  }
  room.messages = kept;
}

function enforceQveilRoomCap(room, maxBytesPerRoom = QVEIL_MAX_BYTES_PER_ROOM) {
  if (!room) return;
  while (room.bytes > maxBytesPerRoom && room.messages.length > 1) {
    // Always evict oldest non-pinned binary chunks FIRST before ever touching tiny JSON control frames
    // (file_start, file_ack, file_nack, file_complete, file_ack_probe, chat).
    let dropIdx = room.messages.findIndex((m) => m.isBinary && (room.mode === 'broadcast' ? !m._pinned : m.seq > 2));
    if (dropIdx === -1 || dropIdx === room.messages.length - 1) {
      dropIdx = room.messages.findIndex((m) => (room.mode === 'broadcast' ? !m._pinned : m.seq > 2));
    }
    if (dropIdx === -1 || dropIdx === room.messages.length - 1) break;
    const [dropped] = room.messages.splice(dropIdx, 1);
    if (dropped) {
      dropped._inRing = false;
      releaseQveilMsgBytesIfUnused(room, dropped);
    }
  }
}

function readRawBody(req, maxBytes = 4 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let tooLarge = false;
    const chunks = [];
    req.on('data', (c) => {
      if (tooLarge) return;
      size += c.length;
      if (size > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
        const err = new Error('Payload too large');
        err.statusCode = 413;
        reject(err);
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (tooLarge) return;
      resolve(chunks.length ? Buffer.concat(chunks, size) : Buffer.alloc(0));
    });
    req.on('error', (e) => {
      if (!tooLarge) reject(e);
    });
  });
}

function pruneQveilRooms(now = Date.now()) {
  for (const [roomId, room] of QVEIL_ROOMS.entries()) {
    const kept = [];
    for (const m of room.messages) {
      if (now - m.ts <= QVEIL_TTL_MS) {
        kept.push(m);
      } else {
        m._inRing = false;
        releaseQveilMsgBytesIfUnused(room, m);
      }
    }
    room.messages = kept;
    if (room.messages.length === 0 && now - room.updatedAt > QVEIL_TTL_MS) {
      deleteQveilRoom(roomId);
    }
  }
}

function enforceQveilGlobalCap(protectedRoomId) {
  while (qveilGlobalBytes > QVEIL_MAX_GLOBAL_BYTES && QVEIL_ROOMS.size > 1) {
    let victimKey = null;
    for (const key of QVEIL_ROOMS.keys()) {
      if (key !== protectedRoomId) {
        victimKey = key;
        break;
      }
    }
    if (!victimKey) break;
    deleteQveilRoom(victimKey);
  }
  if (qveilGlobalBytes > QVEIL_MAX_GLOBAL_BYTES && protectedRoomId && QVEIL_ROOMS.has(protectedRoomId)) {
    const room = QVEIL_ROOMS.get(protectedRoomId);
    while (qveilGlobalBytes > QVEIL_MAX_GLOBAL_BYTES && room.messages.length > 1) {
      let dropIdx = room.messages.findIndex((m) => m.isBinary && (room.mode === 'broadcast' ? !m._pinned : m.seq > 2));
      if (dropIdx === -1) {
        dropIdx = room.mode === 'broadcast'
          ? room.messages.findIndex((m) => !m._pinned)
          : 0;
      }
      if (dropIdx === -1) break;
      const [dropped] = room.messages.splice(dropIdx, 1);
      if (dropped) {
        dropped._inRing = false;
        releaseQveilMsgBytesIfUnused(room, dropped);
      }
    }
  }
}

function readJsonBody(req, maxBytes = 128 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let tooLarge = false;
    const chunks = [];
    req.on('data', (c) => {
      if (tooLarge) return;
      size += c.length;
      if (size > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
        const err = new Error('Payload too large');
        err.statusCode = 413;
        reject(err);
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (tooLarge) return;
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {});
      } catch {
        const err = new Error('Invalid JSON body');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', (e) => {
      if (!tooLarge) reject(e);
    });
  });
}

function sendJson(res, status, data, extraHeaders) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
    ...(extraHeaders || {}),
  });
  res.end(body);
}

const QVEIL_SWEEPER_INTERVAL = setInterval(() => pruneQveilRooms(), 30_000);
if (typeof QVEIL_SWEEPER_INTERVAL.unref === 'function') QVEIL_SWEEPER_INTERVAL.unref();

// Bounded, disk-backed, zero-knowledge Async Encrypted File Drop store (0 MB server RAM streaming).
const QVEIL_ASYNC_DROP_ID_RE = /^qd-[0-9a-f]{24}$/;
const QVEIL_ASYNC_DROP_MAX_FILE_BYTES_DEFAULT = 600 * 1024 * 1024; // 600 MiB
const QVEIL_ASYNC_DROP_MAX_GLOBAL_BYTES_DEFAULT = 1536 * 1024 * 1024; // 1.5 GiB
const QVEIL_ASYNC_DROP_TTL_MS_DEFAULT = 2 * 60 * 60 * 1000; // 2 hours
const QVEIL_ASYNC_DROP_UNFINALIZED_TTL_MS_DEFAULT = 15 * 60 * 1000; // 15 minutes
const QVEIL_ASYNC_DROP_MAX_CHUNKS_DEFAULT = 2048;
const QVEIL_ASYNC_DROP_MAX_CHUNK_BYTES = 2 * 1024 * 1024 + 4096;
const QVEIL_ASYNC_DROP_MAX_META_B64 = 32 * 1024;
const QVEIL_ASYNC_DROP_MAX_ACTIVE = 128;
const QVEIL_ASYNC_DROP_MAX_PER_IP = 16;

function parsePositiveIntEnv(val, fallback) {
  const n = Number(val);
  return Number.isSafeInteger(n) && n > 0 ? n : fallback;
}

function extractAsyncDropToken(req, headerName) {
  const raw = req.headers && req.headers[headerName];
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (/^bearer\s+/i.test(trimmed)) {
    return trimmed.replace(/^bearer\s+/i, '').trim();
  }
  return trimmed;
}

function timingSafeTokenEqual(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string' || !provided || !expected) {
    return false;
  }
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function createAsyncDropStore(options = {}) {
  const rawDir = typeof options.asyncDropDir === 'string' && options.asyncDropDir.trim()
    ? options.asyncDropDir.trim()
    : (String(process.env.QVEIL_ASYNC_DROP_DIR || '').trim() || path.join(os.tmpdir(), 'qveil-async-drops'));
  const baseDir = path.resolve(rawDir);
  const maxFileBytes = parsePositiveIntEnv(
    options.asyncDropMaxFileBytes ?? process.env.QVEIL_ASYNC_DROP_MAX_FILE_BYTES,
    QVEIL_ASYNC_DROP_MAX_FILE_BYTES_DEFAULT
  );
  const maxGlobalBytes = parsePositiveIntEnv(
    options.asyncDropMaxGlobalBytes ?? process.env.QVEIL_ASYNC_DROP_MAX_GLOBAL_BYTES,
    QVEIL_ASYNC_DROP_MAX_GLOBAL_BYTES_DEFAULT
  );
  const ttlMs = parsePositiveIntEnv(
    options.asyncDropTtlMs ?? process.env.QVEIL_ASYNC_DROP_TTL_MS,
    QVEIL_ASYNC_DROP_TTL_MS_DEFAULT
  );
  const unfinalizedTtlMs = parsePositiveIntEnv(
    options.asyncDropUnfinalizedTtlMs ?? process.env.QVEIL_ASYNC_DROP_UNFINALIZED_TTL_MS,
    QVEIL_ASYNC_DROP_UNFINALIZED_TTL_MS_DEFAULT
  );
  const maxChunks = parsePositiveIntEnv(
    options.asyncDropMaxChunks ?? process.env.QVEIL_ASYNC_DROP_MAX_CHUNKS,
    QVEIL_ASYNC_DROP_MAX_CHUNKS_DEFAULT
  );
  const maxChunkBytes = parsePositiveIntEnv(
    options.asyncDropMaxChunkBytes,
    QVEIL_ASYNC_DROP_MAX_CHUNK_BYTES
  );
  const nowFn = typeof options.asyncDropNowMs === 'function' ? options.asyncDropNowMs : Date.now;

  const drops = new Map(); // dropId -> record
  let globalBytes = 0;

  function ensureBaseDir() {
    fs.mkdirSync(baseDir, { recursive: true, mode: 0o700 });
  }

  function resolveDropDir(dropId) {
    if (!QVEIL_ASYNC_DROP_ID_RE.test(dropId)) return null;
    const candidate = path.resolve(baseDir, dropId);
    if (!candidate.startsWith(baseDir + path.sep)) return null;
    return candidate;
  }

  function resolveChunkPath(dropDir, idx) {
    if (!Number.isInteger(idx) || idx < 0 || idx >= maxChunks) return null;
    const name = `chunk-${String(idx).padStart(6, '0')}.enc`;
    const candidate = path.resolve(dropDir, name);
    if (!candidate.startsWith(dropDir + path.sep)) return null;
    return candidate;
  }

  function deleteDrop(dropId) {
    const rec = drops.get(dropId);
    if (rec) {
      rec.deleted = true;
      globalBytes = Math.max(0, globalBytes - (rec.totalCipherBytes || 0) - (rec.inFlightBytes || 0));
      rec.inFlightBytes = 0;
      drops.delete(dropId);
      try { fs.rmSync(rec.dir, { recursive: true, force: true }); } catch {}
      return true;
    }
    const dir = resolveDropDir(dropId);
    if (dir && fs.existsSync(dir)) {
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      return true;
    }
    return false;
  }

  function isRecordExpired(rec, now) {
    if (!rec) return true;
    if (rec.expiresAt <= now) return true;
    if (!rec.finalized && (now - (rec.lastActivityAt || rec.createdAt)) >= unfinalizedTtlMs) {
      return true;
    }
    return false;
  }

  function purgeStartupOrphans() {
    if (!fs.existsSync(baseDir)) return;
    let entries;
    try {
      entries = fs.readdirSync(baseDir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (!ent.isDirectory() || !ent.name.startsWith('qd-')) continue;
      if (ent.name.includes('/') || ent.name.includes('\\') || ent.name === '.' || ent.name === '..') continue;
      const dir = path.resolve(baseDir, ent.name);
      if (!dir.startsWith(baseDir + path.sep)) continue;
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
    }
  }

  function pruneExpired(now = nowFn()) {
    for (const [dropId, rec] of drops.entries()) {
      if (isRecordExpired(rec, now)) {
        deleteDrop(dropId);
      }
    }
    // Also sweep expired/stale orphan drop directories on disk
    if (!fs.existsSync(baseDir)) return;
    let entries;
    try {
      entries = fs.readdirSync(baseDir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (!ent.isDirectory() || !QVEIL_ASYNC_DROP_ID_RE.test(ent.name)) continue;
      if (drops.has(ent.name)) continue;
      const dir = resolveDropDir(ent.name);
      if (!dir) continue;
      let expired = false;
      const stateFile = path.join(dir, 'state.json');
      try {
        if (fs.existsSync(stateFile)) {
          const parsed = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
          if (!parsed || typeof parsed.expiresAt !== 'number' || parsed.expiresAt <= now) {
            expired = true;
          }
        } else {
          const st = fs.statSync(dir);
          if (now - st.mtimeMs >= ttlMs) expired = true;
        }
      } catch {
        expired = true;
      }
      if (expired) {
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      }
    }
  }

  function countForIp(ip) {
    if (!ip) return 0;
    let n = 0;
    for (const rec of drops.values()) {
      if (rec.creatorIp === ip) n += 1;
    }
    return n;
  }

  function persistState(rec) {
    const stateFile = path.join(rec.dir, 'state.json');
    const tmpFile = stateFile + '.tmp';
    const data = JSON.stringify({
      dropId: rec.dropId,
      createdAt: rec.createdAt,
      expiresAt: rec.expiresAt,
      finalized: rec.finalized,
      totalChunks: rec.totalChunks,
      totalCipherBytes: rec.totalCipherBytes,
      burnAfterDownload: rec.burnAfterDownload,
    });
    try {
      fs.writeFileSync(tmpFile, data, { mode: 0o600 });
      fs.renameSync(tmpFile, stateFile);
    } catch {}
  }

  function createDrop(clientIp, isLoopback, declaredCipherBytes = 0, expectedChunks = 0, maxFileBytesOverride = null) {
    const now = nowFn();
    pruneExpired(now);
    const effectiveMaxFileBytes = Number.isSafeInteger(maxFileBytesOverride) && maxFileBytesOverride > 0
      ? Math.min(maxFileBytes, maxFileBytesOverride)
      : maxFileBytes;
    if (!isLoopback && clientIp && countForIp(clientIp) >= QVEIL_ASYNC_DROP_MAX_PER_IP) {
      return { statusCode: 429, error: 'Too many active async drops for this IP' };
    }
    if (drops.size >= QVEIL_ASYNC_DROP_MAX_ACTIVE) {
      return { statusCode: 503, error: 'Async drop storage at capacity — retry shortly' };
    }
    if (declaredCipherBytes > effectiveMaxFileBytes) {
      return { statusCode: 413, error: `File exceeds async drop limit (${effectiveMaxFileBytes} bytes)` };
    }
    if (expectedChunks > maxChunks) {
      return { statusCode: 413, error: `Chunk count exceeds async drop limit (${maxChunks})` };
    }
    if (globalBytes + Math.max(0, declaredCipherBytes) > maxGlobalBytes) {
      return { statusCode: 507, error: 'Global async drop storage quota reached — retry later' };
    }
    ensureBaseDir();
    const dropId = 'qd-' + crypto.randomBytes(12).toString('hex');
    const dir = resolveDropDir(dropId);
    if (!dir) {
      return { statusCode: 500, error: 'Failed to resolve drop directory' };
    }
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const rec = {
      dropId,
      dir,
      uploadToken: crypto.randomBytes(32).toString('hex'),
      deleteToken: crypto.randomBytes(32).toString('hex'),
      consumeToken: crypto.randomBytes(32).toString('hex'),
      creatorIp: isLoopback ? '' : (clientIp || ''),
      createdAt: now,
      lastActivityAt: now,
      expiresAt: now + ttlMs,
      finalized: false,
      totalChunks: 0,
      totalCipherBytes: 0,
      maxFileBytes: effectiveMaxFileBytes,
      metaCiphertextB64: '',
      burnAfterDownload: false,
      chunkSizes: new Map(),
      inFlightBytes: 0,
      inFlightUploads: 0,
    };
    drops.set(dropId, rec);
    persistState(rec);
    return { statusCode: 200, record: rec };
  }

  function getActiveDrop(dropId) {
    if (!QVEIL_ASYNC_DROP_ID_RE.test(dropId)) return null;
    const now = nowFn();
    const rec = drops.get(dropId);
    if (!rec) return null;
    if (isRecordExpired(rec, now)) {
      deleteDrop(dropId);
      return null;
    }
    return rec;
  }

  function streamChunkUpload(req, rec, idx) {
    return new Promise((resolve) => {
      if (rec.deleted || rec.finalized) {
        req.resume();
        return resolve({ statusCode: 409, error: 'Async drop is already finalized or deleted' });
      }
      const finalPath = resolveChunkPath(rec.dir, idx);
      if (!finalPath) {
        req.resume();
        return resolve({ statusCode: 400, error: 'Chunk index out of bounds' });
      }

      rec.inFlightUploads = (rec.inFlightUploads || 0) + 1;
      rec.lastActivityAt = nowFn();
      let inFlightReleased = false;
      const releaseInFlight = () => {
        if (inFlightReleased) return;
        inFlightReleased = true;
        rec.inFlightUploads = Math.max(0, (rec.inFlightUploads || 0) - 1);
      };
      const finishResolve = (result) => {
        releaseInFlight();
        resolve(result);
      };

      try {
        const prevChunkSize = rec.chunkSizes.get(idx) || 0;
        const contentLenHeader = req.headers && req.headers['content-length'];
        const declaredLen = contentLenHeader !== undefined ? Number(contentLenHeader) : NaN;
        if (Number.isFinite(declaredLen)) {
          if (declaredLen <= 0) {
            req.resume();
            return finishResolve({ statusCode: 400, error: 'Empty encrypted chunk body' });
          }
          if (declaredLen > maxChunkBytes) {
            req.resume();
            return finishResolve({ statusCode: 413, error: `Chunk exceeds max ciphertext size (${maxChunkBytes} bytes)` });
          }
          const recMaxFileBytes = rec.maxFileBytes || maxFileBytes;
          const projectedFile = rec.totalCipherBytes + rec.inFlightBytes - prevChunkSize + declaredLen;
          if (projectedFile > recMaxFileBytes) {
            req.resume();
            return finishResolve({ statusCode: 413, error: `Drop exceeds max file quota (${recMaxFileBytes} bytes)` });
          }
          const projectedGlobal = globalBytes - prevChunkSize + declaredLen;
          if (projectedGlobal > maxGlobalBytes) {
            req.resume();
            return finishResolve({ statusCode: 507, error: 'Global async drop storage quota exceeded' });
          }
        }

        const tmpName = `chunk-${String(idx).padStart(6, '0')}.enc.tmp-${crypto.randomBytes(6).toString('hex')}`;
        const tmpPath = path.resolve(rec.dir, tmpName);
        if (!tmpPath.startsWith(rec.dir + path.sep)) {
          req.resume();
          return finishResolve({ statusCode: 400, error: 'Invalid chunk destination' });
        }

        const ws = fs.createWriteStream(tmpPath, { mode: 0o600 });
        let receivedBytes = 0;
        let settled = false;

        const fail = (statusCode, errorMsg) => {
          if (settled) return;
          settled = true;
          if (!rec.deleted) {
            rec.inFlightBytes = Math.max(0, rec.inFlightBytes - receivedBytes);
            globalBytes = Math.max(0, globalBytes - receivedBytes);
          }
          req.removeListener('data', onData);
          req.removeListener('end', onEnd);
          req.removeListener('error', onReqError);
          req.removeListener('aborted', onAborted);
          ws.destroy();
          fs.rm(tmpPath, { force: true }, () => {});
          // Drain unread bytes briefly so the client receives the HTTP error response cleanly
          req.resume();
          finishResolve({ statusCode, error: errorMsg });
        };

        const onData = (buf) => {
          if (settled) return;
          if (rec.deleted || rec.finalized) {
            return fail(409, 'Async drop finalized or deleted during upload');
          }
          const len = buf.length;
          if (receivedBytes + len > maxChunkBytes) {
            return fail(413, `Chunk exceeds max ciphertext size (${maxChunkBytes} bytes)`);
          }
          const recMaxFileBytes = rec.maxFileBytes || maxFileBytes;
          const projectedFile = rec.totalCipherBytes + rec.inFlightBytes - prevChunkSize + len;
          if (projectedFile > recMaxFileBytes) {
            return fail(413, `Drop exceeds max file quota (${recMaxFileBytes} bytes)`);
          }
          if (globalBytes - prevChunkSize + len > maxGlobalBytes) {
            return fail(507, 'Global async drop storage quota exceeded');
          }
          receivedBytes += len;
          rec.inFlightBytes += len;
          globalBytes += len;
          rec.lastActivityAt = nowFn();
          if (!ws.write(buf)) {
            req.pause();
            ws.once('drain', () => {
              if (!settled) req.resume();
            });
          }
        };

        const onEnd = () => {
          if (settled) return;
          if (receivedBytes === 0) {
            return fail(400, 'Empty encrypted chunk body');
          }
          ws.end();
        };

        const onReqError = () => fail(400, 'Upload stream interrupted');
        const onAborted = () => fail(499, 'Upload aborted by client');

        ws.on('error', () => fail(500, 'Failed writing encrypted chunk to disk'));
        ws.on('finish', () => {
          if (settled) return;
          if (rec.deleted || rec.finalized) {
            return fail(409, 'Async drop finalized or deleted during upload');
          }
          fs.rename(tmpPath, finalPath, (renErr) => {
            if (renErr) {
              return fail(500, 'Failed committing encrypted chunk');
            }
            if (rec.deleted || rec.finalized) {
              settled = true;
              if (!rec.deleted) {
                rec.inFlightBytes = Math.max(0, rec.inFlightBytes - receivedBytes);
                globalBytes = Math.max(0, globalBytes - receivedBytes);
              } else {
                fs.rm(finalPath, { force: true }, () => {});
              }
              return finishResolve({ statusCode: 409, error: 'Async drop finalized or deleted during upload' });
            }
            settled = true;
            // Move bytes from inFlightBytes to committed chunkSizes (accounting for overwrites)
            rec.inFlightBytes = Math.max(0, rec.inFlightBytes - receivedBytes);
            const oldSize = rec.chunkSizes.get(idx) || 0;
            if (oldSize > 0) {
              rec.totalCipherBytes = Math.max(0, rec.totalCipherBytes - oldSize);
              globalBytes = Math.max(0, globalBytes - oldSize);
            }
            rec.chunkSizes.set(idx, receivedBytes);
            rec.totalCipherBytes += receivedBytes;
            rec.lastActivityAt = nowFn();
            finishResolve({ statusCode: 200, cipherBytes: receivedBytes });
          });
        });

        req.on('data', onData);
        req.on('end', onEnd);
        req.on('error', onReqError);
        req.on('aborted', onAborted);
      } catch {
        req.resume();
        finishResolve({ statusCode: 500, error: 'Failed starting encrypted chunk upload' });
      }
    });
  }

  // Startup cleanup: purge all pre-existing qd-* orphan directories (tokens/metadata live in RAM only)
  try {
    ensureBaseDir();
    purgeStartupOrphans();
    pruneExpired();
  } catch {}

  const sweeper = setInterval(() => pruneExpired(), 30_000);
  if (typeof sweeper.unref === 'function') sweeper.unref();

  return {
    baseDir,
    maxFileBytes,
    maxGlobalBytes,
    ttlMs,
    unfinalizedTtlMs,
    maxChunks,
    maxChunkBytes,
    drops,
    getGlobalBytes: () => globalBytes,
    resolveDropDir,
    resolveChunkPath,
    createDrop,
    getActiveDrop,
    deleteDrop,
    pruneExpired,
    persistState,
    streamChunkUpload,
    close() {
      clearInterval(sweeper);
    },
  };
}

function createWorkbenchServer(options = {}) {
  const serverInstanceId = (
    typeof options.serverInstanceId === 'string' &&
    /^[0-9a-f]{8,64}$/i.test(options.serverInstanceId.trim())
  )
    ? options.serverInstanceId.trim().toLowerCase()
    : crypto.randomBytes(8).toString('hex');
  const maxQveilRooms = Number.isInteger(options.maxQveilRooms) && options.maxQveilRooms > 0
    ? options.maxQveilRooms
    : QVEIL_MAX_ROOMS;
  const maxQveilBytesPerRoom = Number.isInteger(options.maxQveilBytesPerRoom) && options.maxQveilBytesPerRoom > 0
    ? options.maxQveilBytesPerRoom
    : QVEIL_MAX_BYTES_PER_ROOM;
  const pucWasmPath = typeof options.pucWasmPath === 'string' && options.pucWasmPath.trim()
    ? options.pucWasmPath.trim()
    : (String(process.env.QVEIL_PUC_WASM_PATH || '').trim() || QVEIL_PUC_DEFAULT_WASM_PATH);
  const pqcWasmPath = typeof options.pqcWasmPath === 'string' && options.pqcWasmPath.trim()
    ? options.pqcWasmPath.trim()
    : QVEIL_PUC_DEFAULT_PQC_WASM_PATH;
  const pucTimestampWindowSec = Number.isSafeInteger(options.pucTimestampWindowSec) && options.pucTimestampWindowSec > 0
    ? options.pucTimestampWindowSec
    : (Number.isSafeInteger(Number(process.env.QVEIL_PUC_TIMESTAMP_WINDOW_SEC)) && Number(process.env.QVEIL_PUC_TIMESTAMP_WINDOW_SEC) > 0
      ? Number(process.env.QVEIL_PUC_TIMESTAMP_WINDOW_SEC)
      : QVEIL_PUC_DEFAULT_TIMESTAMP_WINDOW_SEC);
  const pucNowSec = typeof options.pucNowSec === 'function'
    ? options.pucNowSec
    : () => Math.floor(Date.now() / 1000);
  const pucTrustedVerifiers = parseTrustedVerifierSet(options.pucTrustedVerifiers);
  const pucMinQuorumFloor = parseStrictPositiveIntConfig(
    options.pucMinQuorum,
    'QVEIL_PUC_MIN_QUORUM',
    pucTrustedVerifiers.size > 0 ? Math.min(2, pucTrustedVerifiers.size) : 1
  );
  const pucMaxUnitRate = parseStrictPositiveIntConfig(
    options.pucMaxUnitRate,
    'QVEIL_PUC_MAX_UNIT_RATE',
    QVEIL_PUC_DEFAULT_MAX_UNIT_RATE
  );
  const pucMaxRewardCap = parseStrictPositiveIntConfig(
    options.pucMaxReward,
    'QVEIL_PUC_MAX_REWARD',
    QVEIL_PUC_DEFAULT_MAX_REWARD
  );
  const pucWalCompactThreshold = parseStrictPositiveIntConfig(
    options.pucWalCompactThreshold,
    'QVEIL_PUC_WAL_COMPACT_THRESHOLD',
    QVEIL_PUC_DEFAULT_WAL_COMPACT_THRESHOLD
  );
  const relayMacKey = deriveRelayMacKey(options);
  const roomTicketTtlSec = Number.isSafeInteger(options.roomTicketTtlSec) && options.roomTicketTtlSec > 0
    ? options.roomTicketTtlSec
    : QVEIL_ROOM_TICKET_DEFAULT_TTL_SEC;
  const hasExplicitWalPath = (typeof options.pucNonceWalPath === 'string' && options.pucNonceWalPath.trim().length > 0)
    || Boolean(String(process.env.QVEIL_PUC_NONCE_WAL || '').trim());
  const pucNonceWalPath = typeof options.pucNonceWalPath === 'string' && options.pucNonceWalPath.trim()
    ? options.pucNonceWalPath.trim()
    : (String(process.env.QVEIL_PUC_NONCE_WAL || '').trim() || QVEIL_PUC_DEFAULT_WAL_PATH);
  const pucNonceWAL = createPucNonceWAL(
    pucNonceWalPath,
    pucTimestampWindowSec,
    hasExplicitWalPath ? null : QVEIL_PUC_SEEN_NONCES,
    pucNowSec,
    pucWalCompactThreshold
  );
  const asyncDropStore = createAsyncDropStore(options);
  const abuseWall = createAbuseWall(options);
  const castStore = createCastStore(options);
  const concierge = createSupportConcierge({
    adminKey: options.wallAdminKey || process.env.QVEIL_WALL_ADMIN_KEY || '',
    llmUrl: options.supportLlmUrl || process.env.QVEIL_SUPPORT_LLM_URL || '',
    ticketLogPath: options.supportTicketLogPath || process.env.QVEIL_SUPPORT_TICKET_LOG || '',
    escalateWebhookUrl: options.supportEscalateWebhook || process.env.QVEIL_SUPPORT_ESCALATE_WEBHOOK || '',
    getLiveStatusFn: async () => ({
      wallMode: abuseWall.mode,
      activeRooms: QVEIL_ROOMS.size,
      maxRooms: maxQveilRooms,
      service: 'tsotchke-workbench',
      version: 'v1.6.9',
    }),
  });
  const partnerStore = createPartnerStore({
    partnerLogPath: options.partnerLogPath || process.env.QVEIL_PARTNER_LOG || '',
  });
  const verifyCreatorRoomTicket = (req, body, roomId, room) => {
    const rawTicket = extractRoomTicket(req, body, null);
    if (!rawTicket || !room) return false;
    const parsed = verifyRoomTicketPayload(relayMacKey, rawTicket, {
      roomId,
      allowedRoles: ['initiator', 'broadcaster'],
    });
    if (!parsed) return false;
    if (room.mode === 'broadcast') {
      return parsed.slotRole === 'broadcaster' && (!room.broadcasterId || room.broadcasterId === parsed.senderId);
    }
    return parsed.slotRole === 'initiator' && (!room.initiatorId || room.initiatorId === parsed.senderId);
  };
  const hasBroadcasterReadTicket = (req, urlObj, roomId, room) => {
    const rawTicket = extractRoomTicket(req, null, urlObj);
    if (!rawTicket) return false;
    const parsed = verifyRoomTicketPayload(relayMacKey, rawTicket, {
      roomId,
      allowedRoles: ['broadcaster', 'initiator'],
    });
    if (!parsed) return false;
    if (room && room.mode === 'broadcast') {
      return parsed.slotRole === 'broadcaster' && (!room.broadcasterId || room.broadcasterId === parsed.senderId);
    }
    if (room && room.initiatorId) {
      return parsed.slotRole === 'broadcaster' || parsed.senderId === room.initiatorId;
    }
    return true;
  };
  const server = http.createServer(async (req, res) => {
    let pathname = '/';
    try {
      const urlObj = new URL(req.url || '/', 'http://workbench.local');
      pathname = urlObj.pathname;
      const reqClientIp = getClientIp(req);
      const reqLoopback = isRequestLoopback(req);
      if (await handleWave132Http({
        req,
        res,
        pathname,
        clientIp: reqClientIp,
        loopback: reqLoopback,
        abuseWall,
        castStore,
        roomsMap: QVEIL_ROOMS,
        maxQveilRooms,
        serverInstanceId,
        getOrCreateQveilRoom,
        pruneQveilRooms,
        readJsonBody,
        sendJson,
        planJob,
        executeAndBuildCard,
        gallery: GALLERY,
        checkComputeRateLimit,
        verifyCreatorRoomTicket,
      })) {
        return;
      }
      if (await handleWave134Http(req, res, {
        pathname,
        url: urlObj,
        clientIp: reqClientIp,
        concierge,
        partnerStore,
        publicOrigin: String(options.publicOrigin || process.env.QVEIL_PUBLIC_ORIGIN || 'https://workbench.tsotchke.net').replace(/\/+$/, ''),
        adminKey: options.wallAdminKey || process.env.QVEIL_WALL_ADMIN_KEY || '',
      })) {
        return;
      }
      if (req.method === 'GET' && pathname === '/api/describe') {
        return sendJson(res, 200, {
          service: 'tsotchke-workbench',
          schemaVersion: SCHEMA_VERSION,
          walletRequired: false,
          apiKeyRequired: false,
          profiles: ['quantum_preflight/v1', 'ghz_witness/v1', 'qgt_witness/v1', 'model_handoff_drill/v1'],
          clientWasmVerifiers: [
            { id: 'eshkol_quantum_witness', path: '/wasm/eshkol_quantum_witness.wasm', engine: 'Eshkol v1.4.0 LLVM->WASM' },
            { id: 'eshkol_qgt_ad', path: '/wasm/eshkol_qgt_ad.wasm', engine: 'Eshkol v1.4.0 LLVM->WASM (Forward-Mode Dual AD)' },
            { id: 'eshkol_qveil_policy', path: '/wasm/eshkol_qveil_policy.wasm', engine: 'Eshkol v1.4.0 LLVM->WASM (Q-Veil Anti-Corr + Zero-Lattice-SPOF + Dual-AD Side-Channel Proof)' },
            { id: 'eshkol_cptp_channel', path: '/wasm/eshkol_cptp_channel.wasm', engine: 'Eshkol v1.4.0 LLVM->WASM (Quantum CPTP Choi-Matrix Verifier)' },
            { id: 'eshkol_routing_oracle', path: '/wasm/eshkol_routing_oracle.wasm', engine: 'Eshkol v1.4.0 LLVM->WASM (Q-Veil 3-Hop Routing & DAITA Information-Theoretic Oracle)' },
            { id: 'moonlab_pqc', path: '/wasm/moonlab_pqc.wasm', engine: 'Moonlab C->WASM (Code-Based NIST IR 8545 HQC-256 + Hash-Based FIPS-205 SLH-DSA-SHAKE-128f + FIPS-203 ML-KEM-1024 + FIPS-204 ML-DSA-87 + FIPS-202 SHA3-256)' },
          ],
          peerComputeTransport: {
            protocol: 'Q-VEIL-v1 (QIP-01)',
            kem: 'X25519 + FIPS-203 ML-KEM-1024 + Code-Based NIST IR 8545 HQC-256',
            signature: 'Ed25519 + FIPS-204 ML-DSA-87 + Hash-Based FIPS-205 SLH-DSA',
            aead: 'AES-256-GCM (HKDF-SHA3-256)',
            honestScope: 'Zero-Lattice-SPOF Post-Quantum Cryptography (PQC) over classical P2P transport (not optical QKD)',
          },
          quantumPreflightLimits: { maxQubits: MAX_QUBITS, maxOps: MAX_OPS, allowedGates: ALLOWED_GATES },
          fixtures: Object.entries(GALLERY).map(([id, f]) => ({ id, jobType: f.jobType, title: f.title })),
        });
      }

      if (req.method === 'GET' && pathname === '/api/examples/puc-card') {
        const d1Path = path.join(EXAMPLES_DIR, 'puc_d1_verified_card.json');
        const legacyPath = path.join(EXAMPLES_DIR, 'quantum_preflight_puc_verified_card.json');
        const p = fs.existsSync(d1Path) ? d1Path : legacyPath;
        if (!fs.existsSync(p)) return sendJson(res, 404, { error: 'PUC example card not generated yet' });
        return sendJson(res, 200, JSON.parse(fs.readFileSync(p, 'utf8')));
      }

      if (req.method === 'POST' && pathname === '/api/run-qasm') {
        const rl = checkComputeRateLimit(getClientIp(req), Date.now(), isRequestLoopback(req));
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
        }
        const body = await readJsonBody(req);
        const refCircuit = parseOpenQasm(body.referenceQasm);
        const candCircuit = parseOpenQasm(body.candidateQasm);
        const planned = planJob({
          jobType: 'quantum_preflight/v1',
          title: String(body.title || 'Custom OpenQASM Circuit Comparison'),
          spec: {
            equivalenceMode: body.equivalenceMode === 'controlled_context' ? 'controlled_context' : 'standalone_global_phase',
            tolerance: Number(body.tolerance || 1e-6),
            referenceCircuit: refCircuit,
            candidateCircuit: candCircuit,
          },
        });
        const card = executeAndBuildCard(planned);
        return sendJson(res, 200, card);
      }

      if (req.method === 'POST' && pathname === '/api/run') {
        const rl = checkComputeRateLimit(getClientIp(req), Date.now(), isRequestLoopback(req));
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
        }
        const body = await readJsonBody(req);
        const hasFixture = typeof body.fixtureId === 'string' && Object.hasOwn(GALLERY, body.fixtureId);
        const jobInput = hasFixture ? GALLERY[body.fixtureId] : body;
        if (!jobInput || !jobInput.spec) return sendJson(res, 400, { error: 'fixtureId or { jobType, spec } required' });
        const planned = planJob(jobInput);
        const card = executeAndBuildCard(planned);
        return sendJson(res, 200, card);
      }

      if (req.method === 'POST' && pathname === '/api/fork') {
        const rl = checkComputeRateLimit(getClientIp(req), Date.now(), isRequestLoopback(req));
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
        }
        const body = await readJsonBody(req);
        if (!body.card || !body.card.job) return sendJson(res, 400, { error: 'card object required' });
        const forkedPlan = forkCard(body.card, body.specPatch || {}, body.title);
        const forkedCard = executeAndBuildCard(forkedPlan);
        return sendJson(res, 200, forkedCard);
      }

      if (req.method === 'POST' && pathname === '/api/verify') {
        const rl = checkComputeRateLimit(getClientIp(req), Date.now(), isRequestLoopback(req));
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
        }
        const body = await readJsonBody(req);
        const card = body.card || body;
        if (!card || !card.job) return sendJson(res, 400, { error: 'card object required' });
        return sendJson(res, 200, verifyCardOffline(card));
      }

      if (req.method === 'POST' && pathname === '/api/qveil/puc/verify') {
        const clientIp = getClientIp(req);
        const loopback = isRequestLoopback(req);
        const rl = checkQveilRateLimit(clientIp, Date.now(), loopback);
        if (!rl.allowed) {
          return sendJson(res, 429, { ok: false, error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
        }
        const isProdEnv = Boolean(options.isProduction || process.env.RAILWAY_ENVIRONMENT || process.env.NODE_ENV === 'production');
        if (isProdEnv && pucTrustedVerifiers.size === 0) {
          return sendJson(res, 503, {
            ok: false,
            error: 'PUC trusted verifier set (QVEIL_PUC_TRUSTED_VERIFIERS) is not configured in production (fail-closed)',
          });
        }
        const body = await readJsonBody(req, QVEIL_PUC_MAX_BODY_BYTES);
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          return sendJson(res, 400, { ok: false, error: 'PUC receipt JSON object required' });
        }

        // Accept both flat payloads and Go `{ receipt: <PUCJobReceipt>, unitRate, maxReward, minQuorum, attestations }` wrappers.
        const src = (body.receipt && typeof body.receipt === 'object' && !Array.isArray(body.receipt))
          ? { ...body.receipt, ...body }
          : body;

        const jobId = typeof src.jobId === 'string' ? src.jobId.trim() : '';
        const workerId = typeof src.workerId === 'string' ? src.workerId.trim().toLowerCase() : '';
        const jobClass = src.jobClass;
        const computeUnits = src.computeUnits;
        const unitRate = src.unitRate;
        const maxReward = src.maxReward;
        const minQuorum = src.minQuorum;
        const requireAttestations = isProdEnv || pucTrustedVerifiers.size > 0;
        if (src.attestations !== undefined && src.attestations !== null && !Array.isArray(src.attestations)) {
          return sendJson(res, 400, { ok: false, error: 'attestations must be an array when supplied' });
        }
        const attestations = Array.isArray(src.attestations) ? src.attestations : null;
        if (requireAttestations && attestations === null) {
          return sendJson(res, 403, { ok: false, error: 'Missing required independent verifier PQ attestations' });
        }
        const verifierCount = requireAttestations
          ? attestations.length
          : (Number.isSafeInteger(src.verifierCount)
            ? src.verifierCount
            : (attestations ? attestations.length : NaN));
        const completedAt = Number.isSafeInteger(src.completedAtUnix) ? src.completedAtUnix : src.completedAt;
        const deadlineAt = Number.isSafeInteger(src.deadlineUnix) ? src.deadlineUnix : src.deadlineAt;
        const rawNonce = typeof src.nonceHex === 'string' ? src.nonceHex : src.nonce;

        // 1. Cheap scalar & structural schema validation (zero crypto cost).
        if (!jobId || jobId.length > 256) {
          return sendJson(res, 400, { ok: false, error: 'jobId must be a non-empty string (<= 256 chars)' });
        }
        if (!/^[0-9a-f]{64}$/.test(workerId)) {
          return sendJson(res, 400, { ok: false, error: 'workerId must be a 64-hex PQ identity pin' });
        }
        if (!Number.isInteger(jobClass) || jobClass < 0 || jobClass > 3) {
          return sendJson(res, 400, { ok: false, error: 'Invalid PUC jobClass (expected integer 0..3)' });
        }
        if (!Number.isSafeInteger(computeUnits) || computeUnits < 1) {
          return sendJson(res, 400, { ok: false, error: 'computeUnits must be a positive safe integer >= 1' });
        }
        if (!Number.isSafeInteger(unitRate) || unitRate < 1) {
          return sendJson(res, 400, { ok: false, error: 'unitRate must be a positive safe integer >= 1' });
        }
        if (unitRate > pucMaxUnitRate) {
          return sendJson(res, 400, { ok: false, error: `unitRate exceeds server-enforced maximum (${pucMaxUnitRate})` });
        }
        if (!Number.isSafeInteger(maxReward) || maxReward < 1) {
          return sendJson(res, 400, { ok: false, error: 'maxReward must be a positive safe integer >= 1' });
        }
        if (maxReward > pucMaxRewardCap) {
          return sendJson(res, 400, { ok: false, error: `maxReward exceeds server-enforced maximum (${pucMaxRewardCap})` });
        }
        if (!Number.isSafeInteger(minQuorum) || minQuorum < 1) {
          return sendJson(res, 400, { ok: false, error: 'Insufficient PUC verifier quorum (require verifierCount >= minQuorum >= 1)' });
        }
        if (minQuorum < pucMinQuorumFloor) {
          return sendJson(res, 400, {
            ok: false,
            error: `PUC minQuorum (${minQuorum}) below server-enforced floor (${pucMinQuorumFloor})`,
          });
        }
        const effectiveMinQuorum = Math.max(minQuorum, pucMinQuorumFloor);
        if (!Number.isSafeInteger(verifierCount) || verifierCount < effectiveMinQuorum) {
          return sendJson(res, requireAttestations ? 403 : 400, {
            ok: false,
            error: requireAttestations
              ? 'Missing required independent verifier PQ attestations'
              : 'Insufficient PUC verifier quorum (require verifierCount >= minQuorum >= 1)',
          });
        }
        if (!Number.isSafeInteger(completedAt) || completedAt < 0 || !Number.isSafeInteger(deadlineAt) || deadlineAt < 0) {
          return sendJson(res, 400, { ok: false, error: 'completedAt and deadlineAt must be non-negative safe integers' });
        }
        if (completedAt > deadlineAt) {
          return sendJson(res, 400, { ok: false, error: 'PUC receipt expired (completedAt > deadlineAt)' });
        }
        const trimmedNonce = typeof rawNonce === 'string' ? rawNonce.trim() : '';
        if (
          trimmedNonce.length < QVEIL_PUC_MIN_NONCE_BYTES * 2 ||
          trimmedNonce.length > QVEIL_PUC_MAX_NONCE_BYTES * 2 ||
          trimmedNonce.length % 2 !== 0 ||
          !/^[0-9a-fA-F]+$/.test(trimmedNonce)
        ) {
          return sendJson(res, 400, {
            ok: false,
            error: `nonceHex must be ${QVEIL_PUC_MIN_NONCE_BYTES}..${QVEIL_PUC_MAX_NONCE_BYTES} hex-encoded bytes`,
          });
        }
        const normNonce = trimmedNonce.toLowerCase();

        const inputMerkleRootBuf = decodePucFixedBytes(src.inputMerkleRoot, 32);
        const outputMerkleRootBuf = decodePucFixedBytes(src.outputMerkleRoot, 32);
        if (!inputMerkleRootBuf || inputMerkleRootBuf.every((b) => b === 0)) {
          return sendJson(res, 400, { ok: false, error: 'inputMerkleRoot must be a non-zero 32-byte digest (64 hex or 32-byte array)' });
        }
        if (!outputMerkleRootBuf || outputMerkleRootBuf.every((b) => b === 0)) {
          return sendJson(res, 400, { ok: false, error: 'outputMerkleRoot must be a non-zero 32-byte digest (64 hex or 32-byte array)' });
        }

        // Overflow-safe reward check matching eshkol/qveil_puc_verify.esk (capped by server maxReward)
        const effectiveMaxReward = Math.min(maxReward, pucMaxRewardCap);
        if (computeUnits > Math.floor(effectiveMaxReward / unitRate)) {
          return sendJson(res, 400, { ok: false, error: 'PUC reward exceeds safe bound (computeUnits > floor(maxReward / unitRate))' });
        }

        // 2. Strict timestamp freshness window (±24h) BEFORE nonce check or PQ signature verification.
        //    Eliminates ancient-receipt replay forever without ever FIFO-evicting unexpired nonces.
        const nowSec = pucNowSec();
        if (completedAt < nowSec - pucTimestampWindowSec || completedAt > nowSec + pucTimestampWindowSec) {
          return sendJson(res, 400, {
            ok: false,
            error: `PUC receipt timestamp outside ±${pucTimestampWindowSec}s freshness window`,
          });
        }
        pucNonceWAL.pruneExpired(nowSec);

        // 3. Replay check BEFORE expensive Eshkol WASM & PQ signature verification (anti-CPU DoS).
        if (pucNonceWAL.has(normNonce)) {
          return sendJson(res, 409, { ok: false, error: 'PUC receipt nonce replay' });
        }

        // 4. Execute REAL compiled Eshkol WASM verifier (public/wasm/eshkol_qveil_puc_verify.wasm).
        //    Fail CLOSED (HTTP 503) if WASM cannot compile/instantiate or fails its formal witness check!
        let eshkolWitness;
        try {
          eshkolWitness = await executeEshkolPucPolicyWasm(pucWasmPath);
        } catch (wasmErr) {
          return sendJson(res, 503, {
            ok: false,
            error: `Eshkol PUC policy WASM verifier unavailable (fail-closed): ${wasmErr.message}`,
          });
        }

        // 5. Load REAL Moonlab PQC WASM (FIPS-204 ML-DSA-87 + FIPS-205 SLH-DSA-SHAKE-128f).
        //    Fail CLOSED (HTTP 503) if PQC WASM cannot instantiate!
        let pqcWasm;
        try {
          pqcWasm = await getMoonlabPqcVerifier(pqcWasmPath);
        } catch (pqcErr) {
          return sendJson(res, 503, {
            ok: false,
            error: `Moonlab PQC WASM verifier unavailable (fail-closed): ${pqcErr.message}`,
          });
        }

        // 6. Real cryptographic signature verification over Go's exact BLAKE2b-256 `PUCReceiptDigest`
        //    (Node crypto Ed25519 + Moonlab WASM FIPS-204 ML-DSA-87 + FIPS-205 SLH-DSA).
        const parsedWorkerPub = parseAndValidatePucPublicIdentity(src.workerPub);
        if (!parsedWorkerPub.ok) {
          return sendJson(res, 403, { ok: false, error: `Invalid workerPub: ${parsedWorkerPub.error}` });
        }
        if (!crypto.timingSafeEqual(Buffer.from(parsedWorkerPub.idHex, 'utf8'), Buffer.from(workerId, 'utf8'))) {
          return sendJson(res, 403, { ok: false, error: 'workerPub.idHex does not match workerId' });
        }
        const receiptDigestBuf = computePucReceiptDigest({
          jobId,
          workerId,
          jobClass,
          inputMerkleRootBuf,
          outputMerkleRootBuf,
          computeUnits,
          completedAt,
          deadlineAt,
          normNonce,
        });
        const workerSigResult = verifyPucDualSignature(parsedWorkerPub, receiptDigestBuf, src.workerSig, pqcWasm);
        if (!workerSigResult.ok) {
          return sendJson(res, 403, { ok: false, error: `Worker PQ signature rejected: ${workerSigResult.error}` });
        }

        // 7. Always verify independent PQ verifier attestations in production or whenever trusted verifiers
        //    are configured (or attestations are supplied) — never allow unattested verifierCount in production!
        let verifiedAttestationCount = 0;
        if (requireAttestations || attestations !== null) {
          if (!attestations || attestations.length < effectiveMinQuorum) {
            return sendJson(res, 403, { ok: false, error: 'Missing required independent verifier PQ attestations' });
          }
          const seenVerifierIds = new Set();
          for (const att of attestations) {
            if (!att || typeof att !== 'object' || Array.isArray(att)) continue;
            const vId = typeof att.verifierId === 'string' ? att.verifierId.trim().toLowerCase() : '';
            if (!/^[0-9a-f]{64}$/.test(vId)) continue;
            if (vId === workerId) continue; // Worker cannot self-attest
            if (seenVerifierIds.has(vId)) continue;
            if (pucTrustedVerifiers.size > 0 && !pucTrustedVerifiers.has(vId)) continue;
            const vPub = parseAndValidatePucPublicIdentity(att.verifierPub);
            if (!vPub.ok || vPub.idHex !== vId) continue;
            const attDigest = computePucVerifierAttestDigest(receiptDigestBuf, vId);
            const attSigCheck = verifyPucDualSignature(vPub, attDigest, att.signature, pqcWasm);
            if (!attSigCheck.ok) continue;
            seenVerifierIds.add(vId);
            verifiedAttestationCount++;
          }
          if (verifiedAttestationCount < effectiveMinQuorum) {
            return sendJson(res, 403, {
              ok: false,
              error: `Insufficient verified independent PQ verifier quorum (${verifiedAttestationCount}/${effectiveMinQuorum})`,
            });
          }
        }

        // 8. Re-check replay (TOCTOU guard) and durably flush nonce to append-only WAL (O_APPEND + fsync).
        if (pucNonceWAL.has(normNonce)) {
          return sendJson(res, 409, { ok: false, error: 'PUC receipt nonce replay' });
        }
        try {
          const committed = pucNonceWAL.commit(normNonce, completedAt, jobId, nowSec);
          if (!committed) {
            return sendJson(res, 409, { ok: false, error: 'PUC receipt nonce replay' });
          }
        } catch (walErr) {
          return sendJson(res, 503, { ok: false, error: `PUC nonce WAL persistence failed (fail-closed): ${walErr.message}` });
        }

        const reward = computeUnits * unitRate;
        const jobClassName = QVEIL_PUC_JOB_CLASSES[jobClass];
        return sendJson(res, 200, {
          ok: true,
          reward,
          jobClassName,
          wasmPolicyModule: QVEIL_PUC_WASM_MODULE,
          wasmWitnessPassed: eshkolWitness.passed,
          digestHex: receiptDigestBuf.toString('hex'),
          verifiedAlgorithms: workerSigResult.algorithms,
          verifiedAttestations: verifiedAttestationCount,
        });
      }

      if (req.method === 'POST' && pathname === '/api/qveil/relay') {
        const clientIp = getClientIp(req);
        const loopback = isRequestLoopback(req);
        const rl = checkQveilRateLimit(clientIp, Date.now(), loopback);
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
        }
        const body = await readJsonBody(req, 4 * 1024 * 1024);
        const roomId = String(body.roomId || '').trim();
        if (!/^[a-zA-Z0-9_-]{4,64}$/.test(roomId)) {
          return sendJson(res, 400, { error: 'roomId must be 4-64 alphanumeric/_/- characters' });
        }
        if (!body.opaqueEnvelope || typeof body.opaqueEnvelope !== 'object' || Array.isArray(body.opaqueEnvelope)) {
          return sendJson(res, 400, { error: 'opaqueEnvelope object required' });
        }
        const senderRole = typeof body.senderRole === 'string' ? body.senderRole.trim().slice(0, 64) : '';
        if (senderRole === 'agent_listener') {
          return sendJson(res, 403, { error: 'agent_listener is read-only' });
        }
        if (senderRole === 'viewer') {
          return sendJson(res, 403, { error: 'viewer is read-only' });
        }
        const explicitSenderId = typeof body.senderId === 'string' ? body.senderId.trim().slice(0, 128) : '';
        const fallbackTranscriptId = (!explicitSenderId && !senderRole && typeof body.opaqueEnvelope.transcriptHashHex === 'string' && /^[0-9a-fA-F]{16,128}$/.test(body.opaqueEnvelope.transcriptHashHex))
          ? `tx:${body.opaqueEnvelope.transcriptHashHex.slice(0, 32)}`
          : '';
        const rawSenderId = explicitSenderId || (senderRole ? `role:${senderRole}` : fallbackTranscriptId);
        const requestedMode = String(urlObj.searchParams.get('mode') || (typeof body.mode === 'string' ? body.mode : '') || 'p2p').trim().toLowerCase() === 'broadcast'
          ? 'broadcast'
          : 'p2p';
        const now = Date.now();
        pruneQveilRooms(now);
        const roomExistedBefore = QVEIL_ROOMS.has(roomId);
        const wallAccess = await abuseWall.authorizeRoomAccess({
          req, urlObj, bodyObj: body, roomId, isWrite: true, roomExists: roomExistedBefore, clientIp, isLoopback: loopback,
        });
        if (!wallAccess.allowed) {
          return sendJson(res, wallAccess.statusCode, { error: wallAccess.error, subscribeUrl: abuseWall.SUBSCRIBE_URL }, wallAccess.headers);
        }
        if (!roomExistedBefore) {
          const qCheck = checkRoomCreationQuota(QVEIL_ROOMS, wallAccess, clientIp, abuseWall.mode);
          if (!qCheck.ok) return sendJson(res, qCheck.statusCode, { error: qCheck.error });
        }
        const incomingTicket = extractRoomTicket(req, body, urlObj);
        const admitRes = admitQveilRelayParticipant({
          roomId,
          rawSenderId,
          requestedMode,
          incomingTicket,
          now,
          clientIp,
          loopback,
          maxQveilRooms,
          relayMacKey,
          roomTicketTtlSec,
        });
        if (admitRes.error) {
          return sendJson(res, admitRes.statusCode, { error: admitRes.error });
        }
        const room = admitRes.room;
        if (!roomExistedBefore) applyRoomWallQuotas(room, wallAccess, clientIp);
        // Opportunistic ackSeq pruning on POST /relay so file_ack/file_complete/chat frees received peer chunks immediately
        const rawRelayAckSeq = Number(body.ackSeq !== undefined ? body.ackSeq : (urlObj.searchParams.get('ackSeq') || '0'));
        const relayAckSeq = Number.isFinite(rawRelayAckSeq) && rawRelayAckSeq > 2 ? Math.floor(rawRelayAckSeq) : 0;
        const relayInstanceId = String(body.instanceId !== undefined ? body.instanceId : (urlObj.searchParams.get('instanceId') || '')).trim().toLowerCase();
        if (relayAckSeq > 2 && (!relayInstanceId || relayInstanceId === serverInstanceId) && room.participants.has(rawSenderId)) {
          pruneQveilAckedMessages(room, relayAckSeq, rawSenderId);
        }
        const approxBytes = Buffer.byteLength(JSON.stringify(body.opaqueEnvelope), 'utf8');
        if (room.quotaMaxLiveBytes > 0 && ((room.cumulativeLiveBytes || 0) + approxBytes) > room.quotaMaxLiveBytes) {
          return sendJson(res, 413, { error: `Live transfer exceeds tier quota (${room.quotaMaxLiveBytes} bytes)` });
        }
        room.cumulativeLiveBytes = (room.cumulativeLiveBytes || 0) + approxBytes;
        const seq = room.nextSeq++;
        room.updatedAt = now;
        const pinType = parseQveilPin(
          urlObj.searchParams.get('pin') || (typeof body.pin === 'string' ? body.pin : '') || (req.headers && req.headers['x-qveil-pin']),
          body.opaqueEnvelope
        );
        const msg = {
          seq,
          ts: now,
          approxBytes,
          senderId: rawSenderId,
          opaqueEnvelope: body.opaqueEnvelope,
          _inRing: true,
          _pinned: false,
          _bytesReleased: false,
        };
        if (room.mode === 'broadcast' && pinType) {
          applyQveilBroadcastPin(room, msg, pinType);
        }
        room.messages.push(msg);
        room.bytes += approxBytes;
        qveilGlobalBytes += approxBytes;
        if (room.messages.length > QVEIL_MAX_MSGS_PER_ROOM) {
          const dropped = room.messages.shift();
          if (dropped) {
            dropped._inRing = false;
            releaseQveilMsgBytesIfUnused(room, dropped);
          }
        }
        enforceQveilRoomCap(room, maxQveilBytesPerRoom);
        enforceQveilGlobalCap(roomId);
        broadcastQveilSse(room, formatQveilWireMessage(msg));
        return sendJson(res, 200, {
          ok: true,
          accepted: true,
          roomId,
          seq,
          serverInstanceId,
          ...(admitRes.roomTicket ? { roomTicket: admitRes.roomTicket } : {}),
          ...(msg.pin ? { pin: msg.pin } : {}),
          ttlSeconds: QVEIL_TTL_MS / 1000,
          honestScope: 'Zero-knowledge opaque relay: server stores ciphertext in bounded RAM and never holds E2E keys.',
        });
      }

      if (req.method === 'POST' && pathname === '/api/qveil/relay-bin') {
        const clientIp = getClientIp(req);
        const loopback = isRequestLoopback(req);
        const rl = checkQveilRateLimit(clientIp, Date.now(), loopback);
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
        }
        const roomId = String(urlObj.searchParams.get('roomId') || '').trim();
        if (!/^[a-zA-Z0-9_-]{4,64}$/.test(roomId)) {
          return sendJson(res, 400, { error: 'roomId must be 4-64 alphanumeric/_/- characters' });
        }
        const qSenderId = String(urlObj.searchParams.get('senderId') || '').trim();
        const qSenderRole = String(urlObj.searchParams.get('senderRole') || '').trim().slice(0, 64);
        if (qSenderRole === 'agent_listener') {
          return sendJson(res, 403, { error: 'agent_listener is read-only' });
        }
        if (qSenderRole === 'viewer') {
          return sendJson(res, 403, { error: 'viewer is read-only' });
        }
        const rawSenderId = qSenderId
          ? qSenderId.slice(0, 128)
          : (qSenderRole ? `role:${qSenderRole}` : '');
        const requestedMode = String(urlObj.searchParams.get('mode') || 'p2p').trim().toLowerCase() === 'broadcast'
          ? 'broadcast'
          : 'p2p';
        const now = Date.now();
        pruneQveilRooms(now);
        const roomExistedBefore = QVEIL_ROOMS.has(roomId);
        const wallAccess = await abuseWall.authorizeRoomAccess({
          req, urlObj, roomId, isWrite: true, roomExists: roomExistedBefore, clientIp, isLoopback: loopback,
        });
        if (!wallAccess.allowed) {
          req.resume();
          return sendJson(res, wallAccess.statusCode, { error: wallAccess.error, subscribeUrl: abuseWall.SUBSCRIBE_URL }, wallAccess.headers);
        }
        if (!roomExistedBefore) {
          const qCheck = checkRoomCreationQuota(QVEIL_ROOMS, wallAccess, clientIp, abuseWall.mode);
          if (!qCheck.ok) {
            req.resume();
            return sendJson(res, qCheck.statusCode, { error: qCheck.error });
          }
        }
        const buf = await readRawBody(req, 4 * 1024 * 1024);
        if (!buf || buf.length === 0) {
          return sendJson(res, 400, { error: 'Binary payload required' });
        }
        const incomingTicket = extractRoomTicket(req, null, urlObj);
        const admitRes = admitQveilRelayParticipant({
          roomId,
          rawSenderId,
          requestedMode,
          incomingTicket,
          now,
          clientIp,
          loopback,
          maxQveilRooms,
          relayMacKey,
          roomTicketTtlSec,
        });
        if (admitRes.error) {
          return sendJson(res, admitRes.statusCode, { error: admitRes.error });
        }
        const room = admitRes.room;
        if (!roomExistedBefore) applyRoomWallQuotas(room, wallAccess, clientIp);
        if (room.quotaMaxLiveBytes > 0 && ((room.cumulativeLiveBytes || 0) + buf.length) > room.quotaMaxLiveBytes) {
          return sendJson(res, 413, { error: `Live transfer exceeds tier quota (${room.quotaMaxLiveBytes} bytes)` });
        }
        room.cumulativeLiveBytes = (room.cumulativeLiveBytes || 0) + buf.length;
        // Opportunistic ackSeq pruning on POST /relay-bin so bidirectional senders free received peer chunks immediately
        const rawBinAckSeq = Number(urlObj.searchParams.get('ackSeq') || '0');
        const binAckSeq = Number.isFinite(rawBinAckSeq) && rawBinAckSeq > 2 ? Math.floor(rawBinAckSeq) : 0;
        const binInstanceId = String(urlObj.searchParams.get('instanceId') || '').trim().toLowerCase();
        if (binAckSeq > 2 && (!binInstanceId || binInstanceId === serverInstanceId) && room.participants.has(rawSenderId)) {
          pruneQveilAckedMessages(room, binAckSeq, rawSenderId);
        }
        const seq = room.nextSeq++;
        room.updatedAt = now;
        const pinType = parseQveilPin(
          urlObj.searchParams.get('pin') || (req.headers && req.headers['x-qveil-pin'])
        );
        const msg = {
          seq,
          ts: now,
          isBinary: true,
          senderId: rawSenderId,
          senderRole: qSenderRole,
          binBuf: buf,
          byteSize: buf.length,
          approxBytes: buf.length,
          _inRing: true,
          _pinned: false,
          _bytesReleased: false,
        };
        if (room.mode === 'broadcast' && pinType) {
          applyQveilBroadcastPin(room, msg, pinType);
        }
        room.messages.push(msg);
        room.bytes += buf.length;
        qveilGlobalBytes += buf.length;
        if (room.messages.length > QVEIL_MAX_MSGS_PER_ROOM) {
          const dropped = room.messages.shift();
          if (dropped) {
            dropped._inRing = false;
            releaseQveilMsgBytesIfUnused(room, dropped);
          }
        }
        enforceQveilRoomCap(room, maxQveilBytesPerRoom);
        enforceQveilGlobalCap(roomId);
        broadcastQveilSse(room, formatQveilWireMessage(msg));
        return sendJson(res, 200, {
          ok: true,
          accepted: true,
          roomId,
          seq,
          serverInstanceId,
          byteSize: buf.length,
          ...(admitRes.roomTicket ? { roomTicket: admitRes.roomTicket } : {}),
          ...(msg.pin ? { pin: msg.pin } : {}),
        });
      }

      if (req.method === 'GET' && pathname === '/api/qveil/chunk') {
        const rl = checkQveilRateLimit(getClientIp(req), Date.now(), isRequestLoopback(req), 0.25);
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
        }
        const roomId = String(urlObj.searchParams.get('roomId') || '').trim();
        if (!/^[a-zA-Z0-9_-]{4,64}$/.test(roomId)) {
          return sendJson(res, 400, { error: 'Invalid roomId' });
        }
        const rawSeq = Number(urlObj.searchParams.get('seq'));
        if (!Number.isInteger(rawSeq) || rawSeq < 1) {
          return sendJson(res, 400, { error: 'Invalid seq' });
        }
        const rawAckSeq = Number(urlObj.searchParams.get('ackSeq') || '0');
        const ackSeq = Number.isFinite(rawAckSeq) && rawAckSeq > 2 ? Math.floor(rawAckSeq) : 0;
        const chunkSenderId = String(urlObj.searchParams.get('senderId') || '').trim().slice(0, 128);
        const chunkInstanceId = String(urlObj.searchParams.get('instanceId') || '').trim().toLowerCase();
        const ackInstanceOk = !chunkInstanceId || chunkInstanceId === serverInstanceId;
        pruneQveilRooms();
        const room = QVEIL_ROOMS.get(roomId);
        const paidCastChannel = castStore.getPaidChannelByRoomId(roomId);
        const chunkWall = await abuseWall.authorizeRoomAccess({
          req, urlObj, roomId, isWrite: false, roomExists: Boolean(room),
          verifyCastTicketFn: castStore.verifyCastTicket,
          paidCastChannel,
          hasBroadcasterTicket: paidCastChannel ? hasBroadcasterReadTicket(req, urlObj, roomId, room) : false,
          clientIp: getClientIp(req), isLoopback: isRequestLoopback(req),
        });
        if (!chunkWall.allowed) {
          return sendJson(res, chunkWall.statusCode, { error: chunkWall.error, subscribeUrl: abuseWall.SUBSCRIBE_URL }, chunkWall.headers);
        }
        const found = findQveilBinaryMessage(room, rawSeq);
        const binBuf = found ? found.binBuf : null;
        if (room && ackInstanceOk && ackSeq > 2 && chunkSenderId && room.participants.has(chunkSenderId)) {
          pruneQveilAckedMessages(room, ackSeq, chunkSenderId);
        }
        if (!binBuf) {
          return sendJson(res, 404, { error: 'Binary chunk not found', serverInstanceId });
        }
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(binBuf.length),
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        });
        return res.end(binBuf);
      }

      const roomStreamMatch = req.method === 'GET' ? pathname.match(/^\/api\/qveil\/rooms\/([^/]+)\/stream$/) : null;
      if (req.method === 'GET' && (pathname === '/api/qveil/stream' || roomStreamMatch)) {
        const clientIp = getClientIp(req);
        const loopback = isRequestLoopback(req);
        const rl = checkQveilRateLimit(clientIp, Date.now(), loopback);
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
        }
        let roomId = '';
        if (roomStreamMatch) {
          try {
            roomId = decodeURIComponent(roomStreamMatch[1]).trim();
          } catch {
            return sendJson(res, 400, { error: 'Invalid roomId' });
          }
        } else {
          roomId = String(urlObj.searchParams.get('roomId') || '').trim();
        }
        if (!/^[a-zA-Z0-9_-]{4,64}$/.test(roomId)) {
          return sendJson(res, 400, { error: 'Invalid roomId' });
        }
        const role = String(urlObj.searchParams.get('role') || '').trim();
        let hasValidAgentCert = false;
        if (role === 'agent_listener') {
          const agentCert = getAgentCert(req, urlObj);
          if (!isValidAgentCert(agentCert)) {
            return sendJson(res, 403, { error: 'Approved QVEIL-AGENT-CERT-V1 required for agent_listener role' });
          }
          hasValidAgentCert = true;
        }
        const rawSince = Number(urlObj.searchParams.get('since') || '0');
        const sinceQuery = Number.isFinite(rawSince) && rawSince >= 0 ? Math.floor(rawSince) : 0;
        const rawLastEventId = Number(req.headers && req.headers['last-event-id']);
        const lastEventId = Number.isFinite(rawLastEventId) && rawLastEventId >= 0 ? Math.floor(rawLastEventId) : 0;
        const since = Math.max(sinceQuery, lastEventId);
        const now = Date.now();
        pruneQveilRooms(now);
        let room = QVEIL_ROOMS.get(roomId);
        const paidCastChannel = castStore.getPaidChannelByRoomId(roomId);
        const streamWall = await abuseWall.authorizeRoomAccess({
          req, urlObj, roomId, isWrite: false, roomExists: Boolean(room), role, hasValidAgentCert,
          verifyCastTicketFn: castStore.verifyCastTicket,
          paidCastChannel,
          hasBroadcasterTicket: paidCastChannel ? hasBroadcasterReadTicket(req, urlObj, roomId, room) : false,
          clientIp, isLoopback: loopback,
        });
        if (!streamWall.allowed) {
          return sendJson(res, streamWall.statusCode, { error: streamWall.error, subscribeUrl: abuseWall.SUBSCRIBE_URL }, streamWall.headers);
        }
        if (!room) {
          if (!loopback && clientIp && countActiveRoomsForIp(clientIp) >= QVEIL_MAX_ROOMS_PER_IP) {
            return sendJson(res, 429, { error: 'Too many active rooms for this IP' });
          }
          if (role === 'agent_listener') {
            // Cert-authenticated agent_listener may wait on a pending non-mode-locking room;
            // first authenticated POST sets mode ('p2p' or 'broadcast') so viewers can never hijack mode!
            const roomRes = getOrCreateQveilRoom(roomId, now, maxQveilRooms, clientIp, loopback, { mode: 'pending' });
            if (roomRes.error) {
              return sendJson(res, roomRes.statusCode, { error: roomRes.error });
            }
            room = roomRes.room;
          } else {
            // Never auto-create a 'p2p' room on GET /stream before broadcaster/initiator POSTs
            return sendJson(res, 404, {
              error: 'Room not found — waiting for broadcaster or creator',
              serverInstanceId,
              roomMaxSeq: 0,
            });
          }
        }
        const maxSseForRoom = room.mode === 'broadcast'
          ? (room.quotaMaxBroadcastViewers || QVEIL_MAX_BROADCAST_SSE)
          : QVEIL_MAX_SSE_PER_ROOM;
        if (room.sseClients.size >= maxSseForRoom) {
          return sendJson(res, 429, { error: 'Too many active SSE streams for this room' });
        }
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          'Connection': 'keep-alive',
          'X-Accel-Buffering': 'no',
          'X-Content-Type-Options': 'nosniff',
          'X-QVeil-Server-Instance': serverInstanceId,
        });
        if (typeof res.flushHeaders === 'function') res.flushHeaders();
        const roomMaxSeq = room ? Math.max(0, room.nextSeq - 1) : 0;
        res.write(`: connected\n\nevent: connected\ndata:${JSON.stringify({ serverInstanceId, roomId, roomMaxSeq })}\n\n`);
        for (const m of getQveilMessagesSince(room, since)) {
          const wire = formatQveilWireMessage(m);
          res.write(`id: ${wire.seq}\ndata: ${JSON.stringify(wire)}\n\n`);
        }
        res._qveilRole = role;
        room.sseClients.add(res);
        let cleaned = false;
        const cleanup = () => {
          if (cleaned) return;
          cleaned = true;
          clearInterval(keepalive);
          room.sseClients.delete(res);
        };
        const keepalive = setInterval(() => {
          if (res.writableEnded || res.destroyed) {
            cleanup();
            return;
          }
          if ((res.writableLength || 0) > QVEIL_SSE_MAX_BACKPRESSURE_BYTES) {
            cleanup();
            try { res.end(); } catch {}
            return;
          }
          try {
            res.write(`event: ping\ndata:{"ts":${Date.now()}}\n\n`);
          } catch {
            cleanup();
          }
        }, 20000);
        if (typeof keepalive.unref === 'function') keepalive.unref();
        req.on('close', cleanup);
        res.on('close', cleanup);
        return;
      }

      const roomPollMatch = req.method === 'GET' ? pathname.match(/^\/api\/qveil\/rooms\/([^/]+)\/poll$/) : null;
      if (req.method === 'GET' && (pathname === '/api/qveil/poll' || roomPollMatch)) {
        const rl = checkQveilRateLimit(getClientIp(req), Date.now(), isRequestLoopback(req), 0.25);
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
        }
        let roomId = '';
        if (roomPollMatch) {
          try {
            roomId = decodeURIComponent(roomPollMatch[1]).trim();
          } catch {
            return sendJson(res, 400, { error: 'Invalid roomId' });
          }
        } else {
          roomId = String(urlObj.searchParams.get('roomId') || '').trim();
        }
        const role = String(urlObj.searchParams.get('role') || '').trim();
        const rawSince = Number(urlObj.searchParams.get('since') || '0');
        const since = Number.isFinite(rawSince) && rawSince >= 0 ? rawSince : 0;
        const rawAckSeq = Number(urlObj.searchParams.get('ackSeq') || '0');
        const ackSeq = Number.isFinite(rawAckSeq) && rawAckSeq > 2 ? Math.floor(rawAckSeq) : 0;
        const pollSenderId = String(urlObj.searchParams.get('senderId') || '').trim().slice(0, 128);
        if (!/^[a-zA-Z0-9_-]{4,64}$/.test(roomId)) {
          return sendJson(res, 400, { error: 'Invalid roomId' });
        }
        let pollValidAgentCert = false;
        if (role === 'agent_listener') {
          const agentCert = getAgentCert(req, urlObj);
          if (!isValidAgentCert(agentCert)) {
            return sendJson(res, 403, { error: 'Approved QVEIL-AGENT-CERT-V1 required for agent_listener role' });
          }
          pollValidAgentCert = true;
        }
        const pollInstanceId = String(urlObj.searchParams.get('instanceId') || '').trim().toLowerCase();
        const ackInstanceOk = !pollInstanceId || pollInstanceId === serverInstanceId;
        pruneQveilRooms();
        const room = QVEIL_ROOMS.get(roomId);
        const paidCastChannel = castStore.getPaidChannelByRoomId(roomId);
        const pollWall = await abuseWall.authorizeRoomAccess({
          req, urlObj, roomId, isWrite: false, roomExists: Boolean(room), role, hasValidAgentCert: pollValidAgentCert,
          verifyCastTicketFn: castStore.verifyCastTicket,
          paidCastChannel,
          hasBroadcasterTicket: paidCastChannel ? hasBroadcasterReadTicket(req, urlObj, roomId, room) : false,
          clientIp: getClientIp(req), isLoopback: isRequestLoopback(req),
        });
        if (!pollWall.allowed) {
          return sendJson(res, pollWall.statusCode, { error: pollWall.error, subscribeUrl: abuseWall.SUBSCRIBE_URL }, pollWall.headers);
        }
        if (room && ackInstanceOk && ackSeq > 2 && role !== 'agent_listener' && pollSenderId && room.participants.has(pollSenderId)) {
          pruneQveilAckedMessages(room, ackSeq, pollSenderId);
        }
        const roomMaxSeq = room ? Math.max(0, room.nextSeq - 1) : 0;
        const msgs = room
          ? getQveilMessagesSince(room, since).map(formatQveilWireMessage)
          : [];
        return sendJson(res, 200, { roomId, serverInstanceId, roomMaxSeq, messages: msgs });
      }

      // ---- Bounded Zero-Knowledge Async Encrypted File Drop Routes (0 MB Server RAM) ----
      if (
        pathname === '/api/qveil/drop/async/create' ||
        pathname.startsWith('/api/qveil/drop/async/') ||
        pathname === '/api/qveil/async-drop' ||
        pathname.startsWith('/api/qveil/async-drop/')
      ) {
        const clientIp = getClientIp(req);
        const loopback = isRequestLoopback(req);
        let asyncWallAuth = null;
        if (abuseWall.mode !== 'open' && abuseWall.isAsyncDropUploadPath(req.method, pathname)) {
          asyncWallAuth = await abuseWall.authenticateRequest(req);
          if (!asyncWallAuth.ok) {
            req.resume();
            const st = abuseWall.recordStrike(clientIp, loopback, 'async_drop_wall_denied');
            return sendJson(
              res,
              st.blocked ? 429 : (asyncWallAuth.statusCode || 401),
              { ok: false, error: asyncWallAuth.error || 'Unlocked Q-Veil Pass required to upload async drops', subscribeUrl: abuseWall.SUBSCRIBE_URL },
              st.blocked ? { 'Retry-After': String(st.retryAfterSec) } : undefined
            );
          }
        }

        if (req.method === 'POST' && (pathname === '/api/qveil/drop/async/create' || pathname === '/api/qveil/async-drop' || pathname === '/api/qveil/async-drop/create')) {
          const rl = checkQveilRateLimit(clientIp, Date.now(), loopback);
          if (!rl.allowed) {
            return sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
          }
          const body = await readJsonBody(req, 16 * 1024);
          const declaredCipherBytes = Number.isSafeInteger(body.declaredCipherBytes) && body.declaredCipherBytes >= 0
            ? body.declaredCipherBytes
            : 0;
          const expectedChunks = Number.isSafeInteger(body.expectedChunks) && body.expectedChunks >= 0
            ? body.expectedChunks
            : 0;
          const quotaMaxAsyncBytes = asyncWallAuth && asyncWallAuth.quotas && asyncWallAuth.quotas.maxAsyncBytes > 0
            ? asyncWallAuth.quotas.maxAsyncBytes
            : null;
          const created = asyncDropStore.createDrop(clientIp, loopback, declaredCipherBytes, expectedChunks, quotaMaxAsyncBytes);
          if (created.error) {
            return sendJson(res, created.statusCode, { error: created.error });
          }
          const rec = created.record;
          return sendJson(res, 200, {
            dropId: rec.dropId,
            uploadToken: rec.uploadToken,
            deleteToken: rec.deleteToken,
            consumeToken: rec.consumeToken,
            maxFileBytes: rec.maxFileBytes || asyncDropStore.maxFileBytes,
            maxChunks: asyncDropStore.maxChunks,
            maxChunkBytes: asyncDropStore.maxChunkBytes,
            ttlSec: Math.floor(asyncDropStore.ttlMs / 1000),
            expiresAt: rec.expiresAt,
          });
        }

        const asyncChunkMatch = pathname.match(/^\/api\/qveil\/drop\/async\/([^/]+)\/chunk\/([^/]+)$/);
        if (asyncChunkMatch && (req.method === 'PUT' || req.method === 'GET')) {
          const rl = checkQveilRateLimit(clientIp, Date.now(), loopback, 0.25);
          if (!rl.allowed) {
            return sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
          }
          let dropId = '';
          let rawIdx = '';
          try {
            dropId = decodeURIComponent(asyncChunkMatch[1]);
            rawIdx = decodeURIComponent(asyncChunkMatch[2]);
          } catch {
            return sendJson(res, 400, { error: 'Invalid async drop path encoding' });
          }
          if (!QVEIL_ASYNC_DROP_ID_RE.test(dropId)) {
            return sendJson(res, 400, { error: 'Invalid dropId format' });
          }
          if (!/^\d+$/.test(rawIdx)) {
            return sendJson(res, 400, { error: 'Invalid chunk index' });
          }
          const idx = Number(rawIdx);
          if (!Number.isSafeInteger(idx) || idx < 0 || idx >= asyncDropStore.maxChunks) {
            return sendJson(res, 400, { error: 'Chunk index out of bounds' });
          }

          if (req.method === 'PUT') {
            const rec = asyncDropStore.getActiveDrop(dropId);
            if (!rec) {
              return sendJson(res, 404, { error: 'Async drop not found or expired' });
            }
            const providedToken = extractAsyncDropToken(req, 'x-qveil-upload-token');
            if (!timingSafeTokenEqual(providedToken, rec.uploadToken)) {
              return sendJson(res, 403, { error: 'Invalid upload token' });
            }
            if (rec.finalized) {
              return sendJson(res, 409, { error: 'Async drop is already finalized' });
            }
            const uploadRes = await asyncDropStore.streamChunkUpload(req, rec, idx);
            if (uploadRes.error) {
              if (!res.headersSent) {
                return sendJson(res, uploadRes.statusCode, { error: uploadRes.error });
              }
              return;
            }
            return sendJson(res, 200, {
              ok: true,
              dropId,
              index: idx,
              cipherBytes: uploadRes.cipherBytes,
            });
          }

          // GET /api/qveil/drop/async/:dropId/chunk/:idx
          const rec = asyncDropStore.getActiveDrop(dropId);
          if (!rec || !rec.finalized) {
            return sendJson(res, 404, { error: 'Async drop not found or expired' });
          }
          if (idx >= rec.totalChunks) {
            return sendJson(res, 404, { error: 'Encrypted chunk not found' });
          }
          const chunkPath = asyncDropStore.resolveChunkPath(rec.dir, idx);
          if (!chunkPath || !fs.existsSync(chunkPath)) {
            return sendJson(res, 404, { error: 'Encrypted chunk not found' });
          }
          let st;
          try {
            st = fs.statSync(chunkPath);
          } catch {
            return sendJson(res, 404, { error: 'Encrypted chunk not found' });
          }
          const rs = fs.createReadStream(chunkPath);
          rs.on('error', () => {
            if (!res.headersSent) {
              sendJson(res, 404, { error: 'Encrypted chunk unreadable' });
            } else {
              res.destroy();
            }
          });
          rs.on('open', () => {
            if (res.writableEnded || res.destroyed) {
              rs.destroy();
              return;
            }
            res.writeHead(200, {
              'Content-Type': 'application/octet-stream',
              'Content-Length': String(st.size),
              'Cache-Control': 'no-store',
              'X-Content-Type-Options': 'nosniff',
            });
            rs.pipe(res);
          });
          res.on('close', () => rs.destroy());
          return;
        }

        const asyncActionMatch = pathname.match(/^\/api\/qveil\/drop\/async\/([^/]+)\/(finalize|meta|consume)$/);
        if (asyncActionMatch) {
          const rl = checkQveilRateLimit(clientIp, Date.now(), loopback);
          if (!rl.allowed) {
            return sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
          }
          let dropId = '';
          try {
            dropId = decodeURIComponent(asyncActionMatch[1]);
          } catch {
            return sendJson(res, 400, { error: 'Invalid dropId encoding' });
          }
          if (!QVEIL_ASYNC_DROP_ID_RE.test(dropId)) {
            return sendJson(res, 400, { error: 'Invalid dropId format' });
          }
          const action = asyncActionMatch[2];

          if (action === 'finalize' && req.method === 'POST') {
            const rec = asyncDropStore.getActiveDrop(dropId);
            if (!rec) {
              return sendJson(res, 404, { error: 'Async drop not found or expired' });
            }
            const providedToken = extractAsyncDropToken(req, 'x-qveil-upload-token');
            if (!timingSafeTokenEqual(providedToken, rec.uploadToken)) {
              return sendJson(res, 403, { error: 'Invalid upload token' });
            }
            if (rec.finalized) {
              return sendJson(res, 409, { error: 'Async drop is already finalized' });
            }
            if ((rec.inFlightUploads || 0) > 0) {
              return sendJson(res, 409, { error: 'Cannot finalize while chunk uploads are in flight' });
            }
            const body = await readJsonBody(req, 64 * 1024);
            if (rec.deleted || !asyncDropStore.getActiveDrop(dropId)) {
              return sendJson(res, 404, { error: 'Async drop not found or expired' });
            }
            if (rec.finalized) {
              return sendJson(res, 409, { error: 'Async drop is already finalized' });
            }
            if ((rec.inFlightUploads || 0) > 0) {
              return sendJson(res, 409, { error: 'Cannot finalize while chunk uploads are in flight' });
            }
            const totalChunks = body.totalChunks;
            if (!Number.isInteger(totalChunks) || totalChunks < 1 || totalChunks > asyncDropStore.maxChunks) {
              return sendJson(res, 400, { error: `totalChunks must be integer 1..${asyncDropStore.maxChunks}` });
            }
            const metaCiphertextB64 = typeof body.metaCiphertextB64 === 'string' ? body.metaCiphertextB64.trim() : '';
            if (
              !metaCiphertextB64 ||
              metaCiphertextB64.length > QVEIL_ASYNC_DROP_MAX_META_B64 ||
              !/^[A-Za-z0-9+/=_-]+$/.test(metaCiphertextB64)
            ) {
              return sendJson(res, 400, { error: 'Valid metaCiphertextB64 required' });
            }
            if (rec.chunkSizes.size !== totalChunks) {
              return sendJson(res, 400, { error: `Uploaded chunk count (${rec.chunkSizes.size}) does not match totalChunks (${totalChunks})` });
            }
            let actualCipherSum = 0;
            for (let i = 0; i < totalChunks; i++) {
              const sz = rec.chunkSizes.get(i);
              const cp = asyncDropStore.resolveChunkPath(rec.dir, i);
              if (!sz || !cp || !fs.existsSync(cp)) {
                return sendJson(res, 400, { error: `Missing uploaded encrypted chunk #${i}` });
              }
              actualCipherSum += sz;
            }
            if (actualCipherSum !== rec.totalCipherBytes) {
              return sendJson(res, 409, { error: 'Uploaded chunk byte accounting mismatch — retry finalize' });
            }
            if (body.totalCipherBytes !== undefined && body.totalCipherBytes !== actualCipherSum) {
              return sendJson(res, 400, { error: 'totalCipherBytes mismatch with uploaded chunks' });
            }
            if (actualCipherSum > (rec.maxFileBytes || asyncDropStore.maxFileBytes)) {
              return sendJson(res, 413, { error: 'Drop exceeds max file quota' });
            }
            rec.finalized = true;
            rec.totalChunks = totalChunks;
            rec.metaCiphertextB64 = metaCiphertextB64;
            rec.burnAfterDownload = Boolean(body.burnAfterDownload);
            asyncDropStore.persistState(rec);
            return sendJson(res, 200, {
              ok: true,
              dropId: rec.dropId,
              totalChunks: rec.totalChunks,
              totalCipherBytes: rec.totalCipherBytes,
              burnAfterDownload: rec.burnAfterDownload,
              expiresAt: rec.expiresAt,
            });
          }

          if (action === 'meta' && req.method === 'GET') {
            asyncDropStore.pruneExpired();
            const rec = asyncDropStore.getActiveDrop(dropId);
            if (!rec || !rec.finalized) {
              return sendJson(res, 404, { error: 'Async drop not found or expired' });
            }
            return sendJson(res, 200, {
              dropId: rec.dropId,
              totalChunks: rec.totalChunks,
              totalCipherBytes: rec.totalCipherBytes,
              metaCiphertextB64: rec.metaCiphertextB64,
              burnAfterDownload: rec.burnAfterDownload,
              expiresAt: rec.expiresAt,
            });
          }

          if (action === 'consume' && req.method === 'POST') {
            const rec = asyncDropStore.getActiveDrop(dropId);
            if (!rec) {
              return sendJson(res, 404, { error: 'Async drop not found or expired' });
            }
            const providedDeleteToken = extractAsyncDropToken(req, 'x-qveil-delete-token');
            const providedConsumeToken = extractAsyncDropToken(req, 'x-qveil-consume-token');
            const authorizedByDeleteToken = timingSafeTokenEqual(providedDeleteToken, rec.deleteToken);
            const authorizedByConsumeToken = Boolean(
              rec.finalized &&
              rec.burnAfterDownload === true &&
              timingSafeTokenEqual(providedConsumeToken, rec.consumeToken)
            );
            if (!authorizedByDeleteToken && !authorizedByConsumeToken) {
              return sendJson(res, 403, { error: 'Valid X-QVeil-Delete-Token or X-QVeil-Consume-Token required' });
            }
            asyncDropStore.deleteDrop(dropId);
            return sendJson(res, 200, { ok: true, deleted: true, dropId });
          }
        }

        return sendJson(res, 400, { error: 'Invalid async drop route or method' });
      }

      if (req.method === 'POST' && pathname === '/api/export-intoto') {
        const rl = checkComputeRateLimit(getClientIp(req), Date.now(), isRequestLoopback(req));
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
        }
        const body = await readJsonBody(req);
        const card = body.card || body;
        if (!card || !card.job) return sendJson(res, 400, { error: 'card object required' });
        const stmt = buildInTotoStatementForCard(card);
        const dsseEnvelope = signDsseInTotoEnvelope(stmt, {
          keyId: 'workbench-ephemeral-ed25519',
          privateKey: EPHEMERAL_DSSE_KEY.privateKey,
        });
        const selfCheck = verifyDsseInTotoEnvelope(dsseEnvelope, {
          expectedCardBytes: Buffer.from(canonicalJson(card), 'utf8'),
        });
        return sendJson(res, 200, {
          dsseEnvelope,
          ephemeralPublicKeyPem: EPHEMERAL_DSSE_KEY.publicKey.export({ type: 'spki', format: 'pem' }),
          unpinnedCheck: selfCheck,
        });
      }

      // Static files
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.writeHead(405, {
          'Content-Type': 'text/plain; charset=utf-8',
          'Allow': 'GET, HEAD',
          'X-Content-Type-Options': 'nosniff',
        });
        return res.end('Method not allowed');
      }
      const safePath = pathname === '/' || pathname === '/gallery' || pathname === '/docs'
        ? '/index.html'
        : pathname === '/drop' || pathname === '/filedrop'
          ? '/drop.html'
          : pathname === '/cast'
            ? '/cast.html'
            : pathname === '/whisper'
              ? '/whisper.html'
              : pathname;
      let decodedSafePath = safePath;
      try {
        decodedSafePath = decodeURIComponent(safePath);
      } catch {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Not found');
      }
      if (decodedSafePath.includes('\0')) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Not found');
      }
      const candidatePath = path.normalize(path.join(PUBLIC_DIR, decodedSafePath));
      if (!candidatePath.startsWith(PUBLIC_DIR + path.sep)) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Not found');
      }
      let filePath;
      let stat;
      try {
        filePath = fs.realpathSync(candidatePath);
        if (!filePath.startsWith(PUBLIC_REAL_DIR + path.sep)) {
          res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
          return res.end('Not found');
        }
        stat = fs.statSync(filePath);
        if (!stat.isFile()) {
          res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
          return res.end('Not found');
        }
      } catch {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Not found');
      }
      const ext = path.extname(filePath).toLowerCase();
      const isStaticImage = ext === '.jpg' || ext === '.jpeg' || ext === '.png';
      const isWhisperPage = safePath === '/whisper.html';
      const isDropPage = safePath === '/drop.html';
      const cspHeader = isWhisperPage
        ? "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob: data:; connect-src 'self' https://vpn.tsotchke.net https://whisper.tsotchke.net https://workbench.tsotchke.net; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
        : isDropPage
          ? "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; style-src 'self' 'unsafe-inline'; media-src 'self' blob:; connect-src 'self' https://vpn.tsotchke.net https:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
          : "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; style-src 'self' 'unsafe-inline'; media-src 'self' blob:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'";
      const headers = {
        'Content-Type': MIME[ext] || 'application/octet-stream',
        'Content-Length': String(stat.size),
        'Cache-Control': isStaticImage ? 'public, max-age=86400' : 'no-cache',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
        'Content-Security-Policy': cspHeader,
      };
      if (safePath === '/qveil_drop_sw.js') {
        headers['Service-Worker-Allowed'] = '/';
      }
      if (req.method === 'HEAD') {
        res.writeHead(200, headers);
        return res.end();
      }
      const fileStream = fs.createReadStream(filePath);
      fileStream.on('error', () => {
        if (!res.headersSent) res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end();
      });
      fileStream.on('open', () => {
        if (res.writableEnded || res.destroyed) {
          fileStream.destroy();
          return;
        }
        res.writeHead(200, headers);
        fileStream.pipe(res);
      });
      res.on('close', () => fileStream.destroy());
    } catch (err) {
      const code = Number.isInteger(err && err.statusCode) ? err.statusCode : 400;
      if (pathname.startsWith('/api/') && (code === 400 || code === 413)) {
        const st = abuseWall.recordStrike(getClientIp(req), isRequestLoopback(req), 'malformed_request');
        if (st.blocked && !res.headersSent) {
          return sendJson(res, 429, { ok: false, error: 'Too many malformed requests — temporarily blocked', retryAfterSec: st.retryAfterSec }, { 'Retry-After': String(st.retryAfterSec) });
        }
      }
      if (!res.headersSent) {
        sendJson(res, code, { error: err.message });
      }
    }
  });
  server.on('close', () => {
    asyncDropStore.close();
  });
  server.asyncDropStore = asyncDropStore;
  server.serverInstanceId = serverInstanceId;
  server.abuseWall = abuseWall;
  server.castStore = castStore;
  return server;
}

if (require.main === module) {
  const srv = createWorkbenchServer();
  srv.listen(PORT, () => {
    console.log(`Tsotchke Workbench listening on :${PORT} (zero wallet, zero login)`);
  });
}

module.exports = {
  createWorkbenchServer,
  GALLERY,
  QVEIL_ROOMS,
  QVEIL_MAX_ROOMS,
  QVEIL_MAX_ROOMS_PER_IP,
  QVEIL_MAX_SSE_PER_ROOM,
  QVEIL_MAX_BROADCAST_SSE,
  QVEIL_MAX_BYTES_PER_ROOM,
  QVEIL_PUC_SEEN_NONCES,
  blake2b256,
  computePucReceiptDigest,
  verifySlhDsaSha2_128f,
  executeEshkolPucPolicyWasm,
  parseTrustedVerifierSet,
  createPucNonceWAL,
  deriveRelayMacKey,
  signRoomTicket,
  verifyRoomTicket,
  verifyRoomTicketPayload,
  trustCfProxy,
  getClientIp,
  isRequestLoopback,
  isPrivateOrLoopbackIp,
  deleteQveilRoom,
  checkQveilRateLimit,
  checkComputeRateLimit,
  isValidAgentCert,
};
