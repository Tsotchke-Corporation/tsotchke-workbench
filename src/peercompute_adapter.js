'use strict';

/**
 * Tsotchke Workbench <-> PeerCompute Mesh Adapter
 *
 * Bridges Tsotchke Workbench Runnable Cards with PeerCompute's real architectural contracts:
 *   - ArtifactStore content-addressed SHA-256 descriptors (circuits, Eshkol .wasm, H0 checkpoints)
 *   - ModelEvidenceContracts privacy-projected execution evidence (executorId != requesterId)
 *   - RemoteResultQuorumValidator (peercompute.compute.remote-result-quorum.v0) K-of-N replica check
 *   - Hybrid Post-Quantum E2E encrypted peer transport (X25519 + ML-KEM-1024 + ML-DSA-87 + AES-256-GCM)
 */

const crypto = require('node:crypto');
const { canonicalJson, sha256Hex } = require('./card');
const {
  PROTOCOL_ID: PQ_PROTOCOL_ID,
  initiateHybridPqHandshake,
  acceptHybridPqHandshake,
} = require('./pq_peer_channel');

const PEERCOMPUTE_QUORUM_SCHEMA = 'peercompute.compute.remote-result-quorum.v0';
const PEERCOMPUTE_EVIDENCE_SCHEMA = 'peercompute.model-evidence.v1';

function buildArtifactDescriptor(input, kind = 'application/json') {
  const buf = Buffer.isBuffer(input)
    ? input
    : input instanceof Uint8Array
      ? Buffer.from(input)
      : Buffer.from(typeof input === 'string' ? input : canonicalJson(input), 'utf8');
  const digest = crypto.createHash('sha256').update(buf).digest('hex');
  return {
    cid: `sha256-${digest}`,
    sha256: digest,
    byteLength: buf.length,
    kind,
  };
}

function buildModelEvidenceRecord({
  requesterId,
  executorId,
  hardwareFingerprint,
  runtimeFingerprint,
  artifactCid,
  outcome,
  elapsedMs,
  pqTranscriptHashHex,
}) {
  if (!executorId) throw new Error('ModelEvidenceRecord requires explicit executorId');
  return {
    schema: PEERCOMPUTE_EVIDENCE_SCHEMA,
    requesterId: String(requesterId || 'unknown'),
    executorId: String(executorId),
    executorDistinctFromRequester: String(executorId) !== String(requesterId),
    hardwareFingerprint: String(hardwareFingerprint || 'unknown-hw'),
    runtimeFingerprint: String(runtimeFingerprint || 'eshkol-v1.4.0-wasm'),
    artifactCid: String(artifactCid || ''),
    outcome: outcome === 'ok' ? 'ok' : 'failed',
    elapsedMs: Number(elapsedMs || 0),
    pqTransport: {
      protocol: PQ_PROTOCOL_ID,
      transcriptHashHex: pqTranscriptHashHex || null,
    },
    privacyProjection: 'structural_numeric_only_no_prompts_or_weights',
    honestScopeDisclosure:
      'Evidence authenticates the reporting executor under its declared key; it is NOT proof of mathematical truth.',
  };
}

/**
 * PeerCompute RemoteResultQuorumValidator-compatible replica check.
 * Checks distinct peers and matching canonical SHA-256 output digests.
 */
function validateReplicaQuorum(replicas, options = {}) {
  const minReplicaCount = Number(options.minReplicaCount || 2);
  const minMatchingReplicas = Number(options.minMatchingReplicas || minReplicaCount);
  const seenPeers = new Set();
  const buckets = new Map();
  const normalizedReplicas = [];

  for (const r of replicas || []) {
    const peerId = String(r.peerId || '').trim();
    if (!peerId || seenPeers.has(peerId)) continue;
    seenPeers.add(peerId);
    const outputHash = `sha256-${sha256Hex(canonicalJson(r.output))}`;
    normalizedReplicas.push({
      peerId,
      outputHash,
      pqTranscriptHashHex: r.pqTranscriptHashHex || null,
    });
    if (!buckets.has(outputHash)) buckets.set(outputHash, []);
    buckets.get(outputHash).push(peerId);
  }

  let winningHash = null;
  let winningPeers = [];
  for (const [hash, peers] of buckets.entries()) {
    if (peers.length > winningPeers.length) {
      winningHash = hash;
      winningPeers = peers;
    }
  }

  const enoughReplicas = normalizedReplicas.length >= minReplicaCount;
  const quorumReached = enoughReplicas && winningPeers.length >= minMatchingReplicas;

  return {
    schema: PEERCOMPUTE_QUORUM_SCHEMA,
    accepted: quorumReached,
    minReplicaCount,
    minMatchingReplicas,
    distinctReplicaCount: normalizedReplicas.length,
    matchingReplicaCount: winningPeers.length,
    winningOutputHash: winningHash,
    winningPeers,
    replicas: normalizedReplicas,
    honestScopeDisclosure:
      'PeerCompute replica quorum is a fast fault detector over distinct peers, NOT Byzantine consensus and NOT a substitute for independent mathematical verification.',
  };
}

/**
 * Dispatches a bounded Workbench job to K PeerCompute peers over Hybrid Post-Quantum
 * E2E encrypted channels (X25519 + ML-KEM-1024 + ML-DSA-87 + AES-256-GCM),
 * collects signed ModelEvidence records + outputs, and validates K-of-K quorum.
 */
async function dispatchEncryptedPeerComputeJob({
  coordinatorIdentity,
  peers,
  plannedJob,
  wasmArtifact,
  executeOnPeer,
  minMatchingReplicas,
}) {
  if (!Array.isArray(peers) || peers.length === 0) {
    throw new Error('At least one PeerCompute worker peer is required');
  }

  const jobArtifact = buildArtifactDescriptor(plannedJob, 'application/vnd.tsotchke.job+json');
  const pqSessions = [];
  const replicas = [];
  const evidenceRecords = [];

  for (const peer of peers) {
    // 1. Hybrid Post-Quantum E2E Handshake (X25519 + ML-KEM-1024 + Ed25519 + ML-DSA-87)
    const { handshakeMessage, session: coordSession } = initiateHybridPqHandshake(
      coordinatorIdentity,
      peer.identity.publicBundle,
    );
    const peerSession = acceptHybridPqHandshake(
      peer.identity,
      coordinatorIdentity.publicBundle,
      handshakeMessage,
    );

    // 2. Coordinator encrypts the job request + content-addressed artifact manifest E2E
    const encryptedRequest = coordSession.encryptJson(
      {
        jobId: plannedJob.jobId,
        jobType: plannedJob.jobType,
        spec: plannedJob.spec,
        jobArtifactCid: jobArtifact.cid,
        wasmArtifactCid: wasmArtifact ? wasmArtifact.cid : null,
      },
      { jobId: plannedJob.jobId, phase: 'dispatch' },
    );

    // 3. Peer decrypts inside its own boundary and executes locally (e.g., Eshkol WASM worker)
    const decryptedRequest = peerSession.decryptJson(encryptedRequest);
    const t0 = Date.now();
    const peerOutput = await executeOnPeer(peer, decryptedRequest);
    const elapsedMs = Date.now() - t0;

    const evidence = buildModelEvidenceRecord({
      requesterId: coordinatorIdentity.peerId,
      executorId: peer.identity.peerId,
      hardwareFingerprint: peer.hardwareFingerprint,
      runtimeFingerprint: peer.runtimeFingerprint,
      artifactCid: wasmArtifact ? wasmArtifact.cid : jobArtifact.cid,
      outcome: 'ok',
      elapsedMs,
      pqTranscriptHashHex: peerSession.transcriptHashHex,
    });

    // 4. Peer encrypts its execution result + ModelEvidence E2E back to coordinator
    const encryptedResponse = peerSession.encryptJson(
      { output: peerOutput, evidence },
      { jobId: plannedJob.jobId, phase: 'result' },
    );

    // 5. Coordinator decrypts and authenticates response
    const decryptedResponse = coordSession.decryptJson(encryptedResponse);

    pqSessions.push(coordSession.summary());
    evidenceRecords.push(decryptedResponse.evidence);
    replicas.push({
      peerId: peer.identity.peerId,
      output: decryptedResponse.output,
      pqTranscriptHashHex: coordSession.transcriptHashHex,
    });
  }

  const quorumReport = validateReplicaQuorum(replicas, {
    minReplicaCount: peers.length,
    minMatchingReplicas: minMatchingReplicas || peers.length,
  });

  return {
    transportProtocol: PQ_PROTOCOL_ID,
    artifactManifest: {
      jobArtifact,
      wasmArtifact: wasmArtifact || null,
    },
    pqSessions,
    evidenceRecords,
    quorumReport,
    replicas,
  };
}

module.exports = {
  PEERCOMPUTE_QUORUM_SCHEMA,
  PEERCOMPUTE_EVIDENCE_SCHEMA,
  buildArtifactDescriptor,
  buildModelEvidenceRecord,
  validateReplicaQuorum,
  dispatchEncryptedPeerComputeJob,
};
