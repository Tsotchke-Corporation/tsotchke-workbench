'use strict';

/**
 * Tsotchke Workbench — Zero-Dependency Public HTTP Server
 * Serves the keyboard-accessible 'Same Circuit?' web app + read-only/bounded JSON API.
 * Zero wallet, zero login, zero tracking pixels.
 */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { MAX_QUBITS, MAX_OPS, ALLOWED_GATES } = require('./src/quantum_preflight');
const { parseOpenQasm } = require('./src/openqasm');
const { SCHEMA_VERSION, canonicalJson, planJob, executeAndBuildCard, verifyCardOffline, forkCard } = require('./src/card');
const { buildInTotoStatementForCard, signDsseInTotoEnvelope, verifyDsseInTotoEnvelope } = require('./src/dsse_intoto');
const crypto = require('node:crypto');
const EPHEMERAL_DSSE_KEY = crypto.generateKeyPairSync('ed25519');
const { QUANTUM_PREFLIGHT_FIXTURES } = require('./src/fixtures');
const { createInitialGoldenState, stepGoldenTrainer } = require('./src/model_handoff');

const PORT = Number(process.env.PORT || 3000);
const PUBLIC_DIR = path.join(__dirname, 'public');
const EXAMPLES_DIR = path.join(__dirname, 'examples');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.wasm': 'application/wasm',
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

// Bounded, ephemeral, zero-knowledge Q-Veil opaque-ciphertext relay (10m TTL, max 128 rooms, 2048 msgs/room, 16 MiB/room, 192 MiB global RAM cap)
const QVEIL_ROOMS = new Map();
const QVEIL_MAX_ROOMS = 128;
const QVEIL_MAX_ROOMS_PER_IP = 8;
const QVEIL_MAX_MSGS_PER_ROOM = 2048;
const QVEIL_MAX_SSE_PER_ROOM = 4;
const QVEIL_MAX_BROADCAST_SSE = 64;
const QVEIL_MAX_BYTES_PER_ROOM = 16 * 1024 * 1024;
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
const QVEIL_PUC_MAX_SEEN_NONCES = 16384;
const QVEIL_PUC_SEEN_NONCES = new Set();
const QVEIL_PUC_WASM_MODULE = '/wasm/eshkol_qveil_puc_verify.wasm';
let qveilGlobalBytes = 0;

function trustCfProxy() {
  return process.env.TRUST_CF_PROXY === '1' || Boolean(process.env.RAILWAY_ENVIRONMENT);
}

function getClientIp(req) {
  if (trustCfProxy()) {
    const cfIp = req.headers && req.headers['cf-connecting-ip'];
    if (typeof cfIp === 'string' && cfIp.trim()) {
      return cfIp.trim();
    }
  }
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}

function isLoopbackIp(ip) {
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
}

function isRequestLoopback(req) {
  if (trustCfProxy()) {
    const cfIp = req.headers && req.headers['cf-connecting-ip'];
    if (typeof cfIp === 'string' && cfIp.trim()) return false;
  }
  const remote = (req.socket && req.socket.remoteAddress) || '';
  return isLoopbackIp(remote);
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
  qveilGlobalBytes = Math.max(0, qveilGlobalBytes - (room.bytes || 0));
  QVEIL_ROOMS.delete(roomId);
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
    const mode = opts && opts.mode === 'broadcast' ? 'broadcast' : 'p2p';
    const broadcasterId = mode === 'broadcast' && typeof opts.broadcasterId === 'string' ? opts.broadcasterId : '';
    QVEIL_ROOMS.set(roomId, {
      nextSeq: 1,
      updatedAt: now,
      bytes: 0,
      creatorIp: isLoopback ? '' : (creatorIp || ''),
      mode,
      broadcasterId,
      participants: new Set(),
      sseClients: new Set(),
      messages: [],
    });
  }
  return { room: QVEIL_ROOMS.get(roomId) };
}

function formatQveilWireMessage(m) {
  if (m.isBinary) {
    return {
      seq: m.seq,
      ts: m.ts,
      isBinary: true,
      byteSize: m.byteSize,
      senderRole: m.senderRole || '',
    };
  }
  return { seq: m.seq, ts: m.ts, opaqueEnvelope: m.opaqueEnvelope };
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
  let prunedBytes = 0;
  const kept = [];
  for (const m of room.messages) {
    const shouldPrune = m.seq > 2 && m.seq <= ackSeq && (!senderId || !m.senderId || m.senderId !== senderId);
    if (shouldPrune) {
      prunedBytes += m.approxBytes || 0;
    } else {
      kept.push(m);
    }
  }
  room.messages = kept;
  if (prunedBytes > 0) {
    room.bytes = Math.max(0, room.bytes - prunedBytes);
    qveilGlobalBytes = Math.max(0, qveilGlobalBytes - prunedBytes);
  }
}

function enforceQveilRoomCap(room, maxBytesPerRoom = QVEIL_MAX_BYTES_PER_ROOM) {
  if (!room) return;
  while (room.bytes > maxBytesPerRoom && room.messages.length > 1) {
    const dropIdx = room.messages.findIndex((m) => m.seq > 2);
    if (dropIdx === -1 || dropIdx === room.messages.length - 1) break;
    const [dropped] = room.messages.splice(dropIdx, 1);
    const b = dropped ? dropped.approxBytes || 0 : 0;
    room.bytes = Math.max(0, (room.bytes || 0) - b);
    qveilGlobalBytes = Math.max(0, qveilGlobalBytes - b);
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
    let removedBytes = 0;
    const kept = [];
    for (const m of room.messages) {
      if (now - m.ts <= QVEIL_TTL_MS) {
        kept.push(m);
      } else {
        removedBytes += m.approxBytes || 0;
      }
    }
    room.messages = kept;
    if (removedBytes > 0) {
      room.bytes = Math.max(0, (room.bytes || 0) - removedBytes);
      qveilGlobalBytes = Math.max(0, qveilGlobalBytes - removedBytes);
    }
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
      const dropped = room.messages.shift();
      const b = dropped ? dropped.approxBytes || 0 : 0;
      room.bytes = Math.max(0, (room.bytes || 0) - b);
      qveilGlobalBytes = Math.max(0, qveilGlobalBytes - b);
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

function createWorkbenchServer(options = {}) {
  const maxQveilRooms = Number.isInteger(options.maxQveilRooms) && options.maxQveilRooms > 0
    ? options.maxQveilRooms
    : QVEIL_MAX_ROOMS;
  const maxQveilBytesPerRoom = Number.isInteger(options.maxQveilBytesPerRoom) && options.maxQveilBytesPerRoom > 0
    ? options.maxQveilBytesPerRoom
    : QVEIL_MAX_BYTES_PER_ROOM;
  return http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url || '/', 'http://workbench.local');
      const pathname = urlObj.pathname;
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
        const body = await readJsonBody(req, 64 * 1024);
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          return sendJson(res, 400, { ok: false, error: 'PUC receipt JSON object required' });
        }
        const {
          jobClass,
          computeUnits,
          unitRate,
          maxReward,
          verifierCount,
          minQuorum,
          completedAt,
          deadlineAt,
          nonce,
          inputMerkleRoot,
          outputMerkleRoot,
        } = body;

        if (!Number.isInteger(jobClass) || jobClass < 0 || jobClass > 3) {
          return sendJson(res, 400, { ok: false, error: 'Invalid PUC jobClass (expected integer 0..3)' });
        }
        if (!Number.isSafeInteger(computeUnits) || computeUnits < 1) {
          return sendJson(res, 400, { ok: false, error: 'computeUnits must be a positive safe integer >= 1' });
        }
        if (!Number.isSafeInteger(unitRate) || unitRate < 1) {
          return sendJson(res, 400, { ok: false, error: 'unitRate must be a positive safe integer >= 1' });
        }
        if (!Number.isSafeInteger(maxReward) || maxReward < 1) {
          return sendJson(res, 400, { ok: false, error: 'maxReward must be a positive safe integer >= 1' });
        }
        if (!Number.isSafeInteger(minQuorum) || minQuorum < 1 || !Number.isSafeInteger(verifierCount) || verifierCount < minQuorum) {
          return sendJson(res, 400, { ok: false, error: 'Insufficient PUC verifier quorum (require verifierCount >= minQuorum >= 1)' });
        }
        if (!Number.isSafeInteger(completedAt) || completedAt < 0 || !Number.isSafeInteger(deadlineAt) || deadlineAt < 0) {
          return sendJson(res, 400, { ok: false, error: 'completedAt and deadlineAt must be non-negative safe integers' });
        }
        if (completedAt > deadlineAt) {
          return sendJson(res, 400, { ok: false, error: 'PUC receipt expired (completedAt > deadlineAt)' });
        }
        const normNonce = typeof nonce === 'string' ? nonce.trim() : '';
        if (!normNonce || normNonce.length > 256) {
          return sendJson(res, 400, { ok: false, error: 'nonce must be a non-empty string (<= 256 chars)' });
        }
        if (typeof inputMerkleRoot !== 'string' || !/^[0-9a-fA-F]{64}$/.test(inputMerkleRoot)) {
          return sendJson(res, 400, { ok: false, error: 'inputMerkleRoot must be 64 hex characters' });
        }
        if (typeof outputMerkleRoot !== 'string' || !/^[0-9a-fA-F]{64}$/.test(outputMerkleRoot)) {
          return sendJson(res, 400, { ok: false, error: 'outputMerkleRoot must be 64 hex characters' });
        }
        // Overflow-safe reward check matching eshkol/qveil_puc_verify.esk
        if (computeUnits > Math.floor(maxReward / unitRate)) {
          return sendJson(res, 400, { ok: false, error: 'PUC reward exceeds safe bound (computeUnits > floor(maxReward / unitRate))' });
        }
        if (QVEIL_PUC_SEEN_NONCES.has(normNonce)) {
          return sendJson(res, 409, { ok: false, error: 'PUC receipt nonce replay' });
        }
        if (QVEIL_PUC_SEEN_NONCES.size >= QVEIL_PUC_MAX_SEEN_NONCES) {
          const oldestNonce = QVEIL_PUC_SEEN_NONCES.values().next().value;
          QVEIL_PUC_SEEN_NONCES.delete(oldestNonce);
        }
        QVEIL_PUC_SEEN_NONCES.add(normNonce);
        const reward = computeUnits * unitRate;
        const jobClassName = QVEIL_PUC_JOB_CLASSES[jobClass];
        return sendJson(res, 200, {
          ok: true,
          reward,
          jobClassName,
          wasmPolicyModule: QVEIL_PUC_WASM_MODULE,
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
        const existingRoom = QVEIL_ROOMS.get(roomId);
        if (existingRoom && existingRoom.mode === 'broadcast') {
          if (!rawSenderId || rawSenderId !== existingRoom.broadcasterId) {
            return sendJson(res, 403, { error: 'Broadcast room is locked to its single authorized broadcaster' });
          }
        } else if (existingRoom && existingRoom.participants.size >= 2 && (!rawSenderId || !existingRoom.participants.has(rawSenderId))) {
          // Strict 2-party room lock: reject any 3rd distinct or anonymous participant
          return sendJson(res, 403, { error: 'Room is locked to 2 authorized participants' });
        }
        if (!rawSenderId) {
          return sendJson(res, 400, { error: 'senderId is required' });
        }
        const roomRes = getOrCreateQveilRoom(roomId, now, maxQveilRooms, clientIp, loopback, {
          mode: requestedMode,
          broadcasterId: requestedMode === 'broadcast' ? rawSenderId : '',
        });
        if (roomRes.error) {
          return sendJson(res, roomRes.statusCode, { error: roomRes.error });
        }
        const room = roomRes.room;
        if (requestedMode === 'broadcast' && room.mode !== 'broadcast' && room.participants.size === 0 && room.messages.length === 0 && !room.broadcasterId) {
          room.mode = 'broadcast';
          room.broadcasterId = rawSenderId;
        }
        room.participants.add(rawSenderId);
        const approxBytes = Buffer.byteLength(JSON.stringify(body.opaqueEnvelope), 'utf8');
        const seq = room.nextSeq++;
        room.updatedAt = now;
        const msg = { seq, ts: now, approxBytes, senderId: rawSenderId, opaqueEnvelope: body.opaqueEnvelope };
        room.messages.push(msg);
        room.bytes += approxBytes;
        qveilGlobalBytes += approxBytes;
        if (room.messages.length > QVEIL_MAX_MSGS_PER_ROOM) {
          const dropped = room.messages.shift();
          const b = dropped ? dropped.approxBytes || 0 : 0;
          room.bytes = Math.max(0, room.bytes - b);
          qveilGlobalBytes = Math.max(0, qveilGlobalBytes - b);
        }
        enforceQveilRoomCap(room, maxQveilBytesPerRoom);
        enforceQveilGlobalCap(roomId);
        broadcastQveilSse(room, formatQveilWireMessage(msg));
        return sendJson(res, 200, {
          accepted: true,
          roomId,
          seq,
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
        const buf = await readRawBody(req, 4 * 1024 * 1024);
        if (!buf || buf.length === 0) {
          return sendJson(res, 400, { error: 'Binary payload required' });
        }
        const now = Date.now();
        pruneQveilRooms(now);
        const existingRoom = QVEIL_ROOMS.get(roomId);
        if (existingRoom && existingRoom.mode === 'broadcast') {
          if (!rawSenderId || rawSenderId !== existingRoom.broadcasterId) {
            return sendJson(res, 403, { error: 'Broadcast room is locked to its single authorized broadcaster' });
          }
        } else if (existingRoom && existingRoom.participants.size >= 2 && (!rawSenderId || !existingRoom.participants.has(rawSenderId))) {
          // Strict 2-party room lock: reject any 3rd distinct or anonymous participant
          return sendJson(res, 403, { error: 'Room is locked to 2 authorized participants' });
        }
        if (!rawSenderId) {
          return sendJson(res, 400, { error: 'senderId is required' });
        }
        const roomRes = getOrCreateQveilRoom(roomId, now, maxQveilRooms, clientIp, loopback, {
          mode: requestedMode,
          broadcasterId: requestedMode === 'broadcast' ? rawSenderId : '',
        });
        if (roomRes.error) {
          return sendJson(res, roomRes.statusCode, { error: roomRes.error });
        }
        const room = roomRes.room;
        if (requestedMode === 'broadcast' && room.mode !== 'broadcast' && room.participants.size === 0 && room.messages.length === 0 && !room.broadcasterId) {
          room.mode = 'broadcast';
          room.broadcasterId = rawSenderId;
        }
        room.participants.add(rawSenderId);
        const seq = room.nextSeq++;
        room.updatedAt = now;
        const msg = {
          seq,
          ts: now,
          isBinary: true,
          senderId: rawSenderId,
          senderRole: qSenderRole,
          binBuf: buf,
          byteSize: buf.length,
          approxBytes: buf.length,
        };
        room.messages.push(msg);
        room.bytes += buf.length;
        qveilGlobalBytes += buf.length;
        if (room.messages.length > QVEIL_MAX_MSGS_PER_ROOM) {
          const dropped = room.messages.shift();
          const b = dropped ? dropped.approxBytes || 0 : 0;
          room.bytes = Math.max(0, room.bytes - b);
          qveilGlobalBytes = Math.max(0, qveilGlobalBytes - b);
        }
        enforceQveilRoomCap(room, maxQveilBytesPerRoom);
        enforceQveilGlobalCap(roomId);
        broadcastQveilSse(room, formatQveilWireMessage(msg));
        return sendJson(res, 200, {
          accepted: true,
          roomId,
          seq,
          byteSize: buf.length,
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
        pruneQveilRooms();
        const room = QVEIL_ROOMS.get(roomId);
        const found = room ? room.messages.find((m) => m.seq === rawSeq && m.isBinary && m.binBuf) : null;
        const binBuf = found ? found.binBuf : null;
        if (room && ackSeq > 2 && chunkSenderId && room.participants.has(chunkSenderId)) {
          pruneQveilAckedMessages(room, ackSeq, chunkSenderId);
        }
        if (!binBuf) {
          return sendJson(res, 404, { error: 'Binary chunk not found' });
        }
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(binBuf.length),
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        });
        return res.end(binBuf);
      }

      if (req.method === 'GET' && pathname === '/api/qveil/stream') {
        const clientIp = getClientIp(req);
        const loopback = isRequestLoopback(req);
        const rl = checkQveilRateLimit(clientIp, Date.now(), loopback);
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
        }
        const roomId = String(urlObj.searchParams.get('roomId') || '').trim();
        if (!/^[a-zA-Z0-9_-]{4,64}$/.test(roomId)) {
          return sendJson(res, 400, { error: 'Invalid roomId' });
        }
        const role = String(urlObj.searchParams.get('role') || '').trim();
        if (role === 'agent_listener') {
          const agentCert = getAgentCert(req, urlObj);
          if (!isValidAgentCert(agentCert)) {
            return sendJson(res, 403, { error: 'Approved QVEIL-AGENT-CERT-V1 required for agent_listener role' });
          }
        }
        const rawSince = Number(urlObj.searchParams.get('since') || '0');
        const sinceQuery = Number.isFinite(rawSince) && rawSince >= 0 ? Math.floor(rawSince) : 0;
        const rawLastEventId = Number(req.headers && req.headers['last-event-id']);
        const lastEventId = Number.isFinite(rawLastEventId) && rawLastEventId >= 0 ? Math.floor(rawLastEventId) : 0;
        const since = Math.max(sinceQuery, lastEventId);
        const now = Date.now();
        pruneQveilRooms(now);
        const roomRes = getOrCreateQveilRoom(roomId, now, maxQveilRooms, clientIp, loopback);
        if (roomRes.error) {
          return sendJson(res, roomRes.statusCode, { error: roomRes.error });
        }
        const room = roomRes.room;
        const maxSseForRoom = room.mode === 'broadcast' ? QVEIL_MAX_BROADCAST_SSE : QVEIL_MAX_SSE_PER_ROOM;
        if (room.sseClients.size >= maxSseForRoom) {
          return sendJson(res, 429, { error: 'Too many active SSE streams for this room' });
        }
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          'Connection': 'keep-alive',
          'X-Accel-Buffering': 'no',
          'X-Content-Type-Options': 'nosniff',
        });
        if (typeof res.flushHeaders === 'function') res.flushHeaders();
        res.write(': connected\n\n');
        for (const m of room.messages) {
          if (m.seq > since) {
            const wire = formatQveilWireMessage(m);
            res.write(`id: ${wire.seq}\ndata: ${JSON.stringify(wire)}\n\n`);
          }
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
            res.write(': keepalive\n\n');
          } catch {
            cleanup();
          }
        }, 20000);
        if (typeof keepalive.unref === 'function') keepalive.unref();
        req.on('close', cleanup);
        res.on('close', cleanup);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/qveil/poll') {
        const rl = checkQveilRateLimit(getClientIp(req), Date.now(), isRequestLoopback(req), 0.25);
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded — retry shortly' }, { 'Retry-After': String(rl.retryAfterSec) });
        }
        const roomId = String(urlObj.searchParams.get('roomId') || '').trim();
        const role = String(urlObj.searchParams.get('role') || '').trim();
        const rawSince = Number(urlObj.searchParams.get('since') || '0');
        const since = Number.isFinite(rawSince) && rawSince >= 0 ? rawSince : 0;
        const rawAckSeq = Number(urlObj.searchParams.get('ackSeq') || '0');
        const ackSeq = Number.isFinite(rawAckSeq) && rawAckSeq > 2 ? Math.floor(rawAckSeq) : 0;
        const pollSenderId = String(urlObj.searchParams.get('senderId') || '').trim().slice(0, 128);
        if (!/^[a-zA-Z0-9_-]{4,64}$/.test(roomId)) {
          return sendJson(res, 400, { error: 'Invalid roomId' });
        }
        if (role === 'agent_listener') {
          const agentCert = getAgentCert(req, urlObj);
          if (!isValidAgentCert(agentCert)) {
            return sendJson(res, 403, { error: 'Approved QVEIL-AGENT-CERT-V1 required for agent_listener role' });
          }
        }
        pruneQveilRooms();
        const room = QVEIL_ROOMS.get(roomId);
        if (room && ackSeq > 2 && role !== 'agent_listener' && pollSenderId && room.participants.has(pollSenderId)) {
          pruneQveilAckedMessages(room, ackSeq, pollSenderId);
        }
        const msgs = room
          ? room.messages
            .filter((m) => m.seq > since)
            .map(formatQveilWireMessage)
          : [];
        return sendJson(res, 200, { roomId, messages: msgs });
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
      const safePath = pathname === '/' || pathname === '/gallery' || pathname === '/docs'
        ? '/index.html'
        : pathname === '/drop' || pathname === '/filedrop'
          ? '/drop.html'
          : pathname === '/whisper'
            ? '/whisper.html'
            : pathname;
      const filePath = path.normalize(path.join(PUBLIC_DIR, safePath));
      if (!filePath.startsWith(PUBLIC_DIR + path.sep) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Not found');
      }
      const ext = path.extname(filePath);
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
        res.writeHead(200, {
          'Content-Type': MIME[ext] || 'application/octet-stream',
          'Cache-Control': 'no-cache',
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
          'Referrer-Policy': 'no-referrer',
          'Content-Security-Policy': "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; media-src 'self' blob:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'",
        });
        fileStream.pipe(res);
      });
      res.on('close', () => fileStream.destroy());
    } catch (err) {
      const code = Number.isInteger(err && err.statusCode) ? err.statusCode : 400;
      if (!res.headersSent) {
        sendJson(res, code, { error: err.message });
      }
    }
  });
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
  deleteQveilRoom,
  checkQveilRateLimit,
  checkComputeRateLimit,
  isValidAgentCert,
};
