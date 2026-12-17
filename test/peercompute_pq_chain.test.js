'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {
  PROTOCOL_ID,
  generateHybridPqPeerIdentity,
  initiateHybridPqHandshake,
  acceptHybridPqHandshake,
} = require('../src/pq_peer_channel');
const {
  buildArtifactDescriptor,
  dispatchEncryptedPeerComputeJob,
  validateReplicaQuorum,
} = require('../src/peercompute_adapter');
const { planJob, executeAndBuildCard, verifyCardOffline } = require('../src/card');
const eshkolWasmRunner = require('../public/eshkol_wasm_runner');

function loadEshkolRuntimeCtor() {
  const src = fs.readFileSync(path.join(__dirname, '..', 'public', 'vendor', 'eshkol-runtime.js'), 'utf8');
  const ctx = {
    console,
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
    document: { getElementById: () => null, createElement: () => ({}), querySelector: () => null },
    navigator: { userAgent: 'peercompute-test-worker' },
  };
  ctx.globalThis = ctx;
  ctx.window = ctx;
  vm.runInNewContext(`${src}\nthis.__EshkolRuntime = EshkolRuntime;`, ctx);
  return ctx.__EshkolRuntime;
}

test('Hybrid PQ E2E channel (X25519 + ML-KEM-1024 + ML-DSA-87 + AES-256-GCM) encrypts, authenticates & rejects tampering/replay', () => {
  const alice = generateHybridPqPeerIdentity('coord-alice');
  const bob = generateHybridPqPeerIdentity('peer-bob');

  const { handshakeMessage, session: aliceSession } = initiateHybridPqHandshake(alice, bob.publicBundle);
  const bobSession = acceptHybridPqHandshake(bob, alice.publicBundle, handshakeMessage);

  assert.equal(aliceSession.protocol, PROTOCOL_ID);
  assert.equal(aliceSession.transcriptHashHex, bobSession.transcriptHashHex);

  // Bidirectional E2E encrypted round-trip
  const env1 = aliceSession.encryptJson({ circuit: 'H·H vs I', secretNonce: 42 }, { jobId: 'job-pq-1' });
  assert.equal(env1.kem, 'X25519+ML-KEM-1024');
  assert.equal(env1.auth, 'Ed25519+ML-DSA-87');
  assert.deepEqual(bobSession.decryptJson(env1), { circuit: 'H·H vs I', secretNonce: 42 });

  const env2 = bobSession.encryptJson({ status: 'ok', dist: 0 }, { jobId: 'job-pq-1' });
  assert.deepEqual(aliceSession.decryptJson(env2), { status: 'ok', dist: 0 });

  // Replay protection: re-delivering env1 must fail closed
  assert.throws(() => bobSession.decryptJson(env1), /Replay or out-of-order/);

  // Tampered ciphertext must fail AEAD authentication
  const env3 = aliceSession.encryptJson({ msg: 'tamper-me' });
  const badCt = Buffer.from(env3.ciphertextB64, 'base64');
  badCt[0] ^= 0xff;
  assert.throws(() => bobSession.decryptJson({ ...env3, ciphertextB64: badCt.toString('base64') }));

  // Forged FIPS-204 ML-DSA-87 handshake signature must fail closed
  const badDsaSig = Buffer.from(handshakeMessage.mldsa87SigB64, 'base64');
  badDsaSig[0] ^= 0x01;
  assert.throws(
    () => acceptHybridPqHandshake(bob, alice.publicBundle, { ...handshakeMessage, mldsa87SigB64: badDsaSig.toString('base64') }),
    /ML-DSA-87/,
  );
});

test('Verified Compute Chain: Workbench -> 2-Peer PQ-Encrypted PeerCompute Mesh -> Eshkol WASM -> Quorum -> Offline Card Verify', async () => {
  const RuntimeCtor = loadEshkolRuntimeCtor();
  const qgtWasmBytes = fs.readFileSync(path.join(__dirname, '..', 'public', 'wasm', 'eshkol_qgt_ad.wasm'));
  const wasmArtifact = buildArtifactDescriptor(qgtWasmBytes, 'application/wasm');

  const coordinator = generateHybridPqPeerIdentity('workbench-coordinator');
  const peerAlpha = {
    identity: generateHybridPqPeerIdentity('peercompute-alpha'),
    hardwareFingerprint: 'hw-apple-m3-webgpu-simd',
    runtimeFingerprint: 'eshkol-v1.4.0-wasm',
  };
  const peerBeta = {
    identity: generateHybridPqPeerIdentity('peercompute-beta'),
    hardwareFingerprint: 'hw-linux-vulkan-simd',
    runtimeFingerprint: 'eshkol-v1.4.0-wasm',
  };

  const plannedJob = planJob({
    jobType: 'qgt_witness/v1',
    title: 'PQ-Encrypted 2-Peer PeerCompute Eshkol WASM QGT Verification',
    spec: {
      theta: Math.PI / 2,
      a: 2,
      b: -3,
      gaugeAlpha: 1,
      gaugeBeta: 2,
      candidateQgt: { Q_uu: [1, 0], Q_vv: [2.25, 0], Q_uv: [0, -1.5], berryCurvatureOmegaUV: 3 },
    },
  });

  // Dispatch E2E PQ-encrypted job to both PeerCompute peers; each runs compiled Eshkol .wasm locally
  const meshRun = await dispatchEncryptedPeerComputeJob({
    coordinatorIdentity: coordinator,
    peers: [peerAlpha, peerBeta],
    plannedJob,
    wasmArtifact,
    executeOnPeer: async (_peer, decryptedReq) => {
      assert.equal(decryptedReq.wasmArtifactCid, wasmArtifact.cid);
      const res = await eshkolWasmRunner.runQgtAdWasm({ bytes: qgtWasmBytes, RuntimeCtor });
      assert.equal(res.passed, true);
      return {
        Q_uu: res.metrics.Q_uu,
        Q_vv: res.metrics.Q_vv,
        Q_uv_im: res.metrics.Q_uv_im,
        berryCurvatureOmegaUV: res.metrics.berryCurvatureOmegaUV,
      };
    },
  });

  // 1. Both PQ sessions used X25519 + ML-KEM-1024 + ML-DSA-87 with distinct transcript hashes
  assert.equal(meshRun.pqSessions.length, 2);
  assert.notEqual(meshRun.pqSessions[0].transcriptHashHex, meshRun.pqSessions[1].transcriptHashHex);

  // 2. Both ModelEvidenceRecords enforce executorId != requesterId and reference the verified WASM CID
  for (const ev of meshRun.evidenceRecords) {
    assert.equal(ev.executorDistinctFromRequester, true);
    assert.equal(ev.artifactCid, wasmArtifact.cid);
    assert.equal(ev.outcome, 'ok');
  }

  // 3. PeerCompute 2-of-2 replica quorum passes
  assert.equal(meshRun.quorumReport.accepted, true);
  assert.equal(meshRun.quorumReport.matchingReplicaCount, 2);

  // 4. Negative quorum test: if one peer lies (flips Berry curvature sign), 2-of-2 quorum FAILS closed
  const dishonestQuorum = validateReplicaQuorum(
    [
      meshRun.replicas[0],
      { peerId: 'peercompute-dishonest', output: { ...meshRun.replicas[1].output, berryCurvatureOmegaUV: -3 } },
    ],
    { minReplicaCount: 2, minMatchingReplicas: 2 },
  );
  assert.equal(dishonestQuorum.accepted, false);

  // 5. Build canonical Runnable Card and verify 100% offline independently
  const card = executeAndBuildCard(plannedJob);
  const offline = verifyCardOffline(card);
  assert.equal(offline.valid, true);
  assert.equal(card.verifierVerdict.status, 'accepted');
});
