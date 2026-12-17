'use strict';

/**
 * Tsotchke Workbench — Canonical Job, Runnable Card & Offline Verifier
 *
 * Strictly separates:
 *  - jobId (stable task identity) vs executionId (unique per run)
 *  - job (typed inputs, schema, declared predicate)
 *  - providerResult (what the execution provider produced)
 *  - verifierVerdict (independent offline mathematical check)
 *  - attestation (optional RFC-3161-style / ML-DSA-87 existence timestamp — NOT correctness proof)
 *  - settlement (none / PUC devnet receipt / optional payment ref — NEVER conflated with verdict)
 */

const crypto = require('node:crypto');
const { evaluateQuantumPreflight } = require('./quantum_preflight');
const { verifyCliffordExact } = require('./clifford_verifier');
const { evaluateModelHandoff } = require('./model_handoff');
const { evaluateGhzWitness } = require('./ghz_witness');
const { evaluateQgtWitness } = require('./qgt_witness');

const SCHEMA_VERSION = 'tsotchke-workbench-card/v1';
const DSSE_PAYLOAD_TYPE = 'application/vnd.in-toto+json';
const PREDICATE_TYPE = 'https://tsotchke.net/workbench/card/v1';

function canonicalJson(obj) {
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return '[' + obj.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(obj).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(obj[k])).join(',') + '}';
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function generateSigningKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

function signCanonical(domain, payloadObj, privateKeyPem) {
  const canonical = `${domain}\n${canonicalJson(payloadObj)}`;
  const sig = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKeyPem);
  return {
    domain,
    digestSha256: sha256Hex(canonical),
    signatureHex: sig.toString('hex'),
  };
}

function verifyCanonical(domain, payloadObj, signatureHex, publicKeyPem) {
  try {
    const canonical = `${domain}\n${canonicalJson(payloadObj)}`;
    return crypto.verify(
      null,
      Buffer.from(canonical, 'utf8'),
      publicKeyPem,
      Buffer.from(signatureHex, 'hex')
    );
  } catch {
    return false;
  }
}

function planJob(jobSpec, { parentJobId = null } = {}) {
  const normalized = {
    jobType: jobSpec.jobType || 'quantum_preflight/v1',
    title: String(jobSpec.title || 'Untitled Workbench Job'),
    parentJobId,
    spec: jobSpec.spec,
  };
  const inputCommitmentSha256 = sha256Hex(canonicalJson(normalized.spec));
  const jobId = `job_${inputCommitmentSha256.slice(0, 16)}`;
  return {
    schemaVersion: SCHEMA_VERSION,
    jobId,
    parentJobId,
    jobType: normalized.jobType,
    title: normalized.title,
    inputCommitmentSha256,
    spec: normalized.spec,
  };
}

function runBuiltInEvaluator(jobType, spec) {
  if (jobType === 'quantum_preflight/v1') return evaluateQuantumPreflight(spec);
  if (jobType === 'ghz_witness/v1') return evaluateGhzWitness(spec);
  if (jobType === 'qgt_witness/v1') return evaluateQgtWitness(spec);
  if (jobType === 'model_handoff_drill/v1') return evaluateModelHandoff(spec);
  return { status: 'unsupported', reason: `No built-in evaluator for jobType '${jobType}'` };
}

function executeAndBuildCard(plannedJob, {
  providerId = 'local-reference-runner/v0.1',
  providerKeypair = null,
  verifierId = 'tsotchke-offline-verifier/v0.1',
  verifierKeypair = null,
  settlement = null,
  attestation = null,
  customEvaluator = null,
} = {}) {
  const executionId = `exec_${crypto.randomBytes(8).toString('hex')}`;
  const executedAt = new Date().toISOString();

  const evalOut = customEvaluator
    ? customEvaluator(plannedJob.spec)
    : runBuiltInEvaluator(plannedJob.jobType, plannedJob.spec);

  const providerResult = {
    executionId,
    jobId: plannedJob.jobId,
    providerId,
    executedAt,
    inputCommitmentSha256: plannedJob.inputCommitmentSha256,
    result: evalOut,
  };
  const providerDigestSha256 = sha256Hex(canonicalJson(providerResult));

  const provKeys = providerKeypair || generateSigningKeypair();
  const providerSignature = signCanonical('TSOTCHKE-WORKBENCH-PROVIDER-V1', providerResult, provKeys.privateKeyPem);

  // Independent offline verification pass (separate role, separate keypair)
  const verKeys = verifierKeypair || generateSigningKeypair();
  const independentEval = customEvaluator
    ? customEvaluator(plannedJob.spec)
    : runBuiltInEvaluator(plannedJob.jobType, plannedJob.spec);

  const verifierVerdict = {
    executionId,
    jobId: plannedJob.jobId,
    verifierId,
    verifiedAt: new Date().toISOString(),
    providerDigestSha256,
    status: independentEval.status,
    matchesProviderStatus: independentEval.status === evalOut.status,
    reason: independentEval.reason,
    declaredScope: plannedJob.jobType === 'quantum_preflight/v1'
      ? `Bounded exact unitary check (<=4 qubits, <=200 ops, mode=${plannedJob.spec.equivalenceMode || 'standalone_global_phase'})`
      : 'Typed deterministic acceptance predicate',
  };
  const verifierSignature = signCanonical('TSOTCHKE-WORKBENCH-VERIFIER-V1', verifierVerdict, verKeys.privateKeyPem);

  return {
    schemaVersion: SCHEMA_VERSION,
    envelope: {
      format: 'dsse-in-toto-compatible',
      payloadType: DSSE_PAYLOAD_TYPE,
      predicateType: PREDICATE_TYPE,
    },
    jobId: plannedJob.jobId,
    executionId,
    parentJobId: plannedJob.parentJobId || null,
    job: {
      jobType: plannedJob.jobType,
      title: plannedJob.title,
      inputCommitmentSha256: plannedJob.inputCommitmentSha256,
      spec: plannedJob.spec,
    },
    providerResult,
    verifierVerdict,
    attestation: attestation || {
      type: 'none',
      note: 'No external timestamp attached. Note: an RFC-3161 or ML-DSA-87 timestamp attests evidence existence only, never mathematical correctness.',
    },
    settlement: settlement || {
      rail: 'none',
      status: 'no_payment_required',
      note: 'Public offline-verifiable card. Settlement is decoupled from mathematical verification.',
    },
    signatures: {
      provider: {
        algorithm: 'Ed25519',
        publicKeyPem: provKeys.publicKeyPem,
        ...providerSignature,
      },
      verifier: {
        algorithm: 'Ed25519',
        publicKeyPem: verKeys.publicKeyPem,
        ...verifierSignature,
      },
    },
  };
}

/**
 * 100% offline verification of a Runnable Card — zero API keys, zero wallet, zero network!
 */
function verifyCardOffline(card, { customEvaluator = null } = {}) {
  const checks = [];
  const add = (name, ok, detail) => checks.push({ name, ok: Boolean(ok), detail });

  add('schema_version', card && card.schemaVersion === SCHEMA_VERSION, card?.schemaVersion);

  const recomputedInputHash = sha256Hex(canonicalJson(card.job.spec));
  add(
    'input_commitment_match',
    recomputedInputHash === card.job.inputCommitmentSha256 &&
      recomputedInputHash === card.providerResult.inputCommitmentSha256,
    recomputedInputHash
  );

  add(
    'ids_consistent',
    card.jobId === card.providerResult.jobId &&
      card.jobId === card.verifierVerdict.jobId &&
      card.executionId === card.providerResult.executionId &&
      card.executionId === card.verifierVerdict.executionId,
    `${card.jobId} / ${card.executionId}`
  );

  const provSigOk = verifyCanonical(
    'TSOTCHKE-WORKBENCH-PROVIDER-V1',
    card.providerResult,
    card.signatures?.provider?.signatureHex,
    card.signatures?.provider?.publicKeyPem
  );
  add('provider_signature_valid', provSigOk, provSigOk ? 'Ed25519 OK' : 'INVALID');

  const verSigOk = verifyCanonical(
    'TSOTCHKE-WORKBENCH-VERIFIER-V1',
    card.verifierVerdict,
    card.signatures?.verifier?.signatureHex,
    card.signatures?.verifier?.publicKeyPem
  );
  add('verifier_signature_valid', verSigOk, verSigOk ? 'Ed25519 OK' : 'INVALID');

  const recomputedProvDigest = sha256Hex(canonicalJson(card.providerResult));
  add(
    'verifier_binds_provider_result',
    recomputedProvDigest === card.verifierVerdict.providerDigestSha256,
    recomputedProvDigest.slice(0, 16)
  );

  // Independent mathematical replay (the real test — never trust signatures alone!)
  const replayOut = customEvaluator
    ? customEvaluator(card.job.spec)
    : runBuiltInEvaluator(card.job.jobType, card.job.spec);
  const replayMatches = replayOut.status === card.verifierVerdict.status;
  add(
    'independent_math_replay',
    replayMatches,
    `replayed=${replayOut.status} recorded=${card.verifierVerdict.status}`
  );

  // Genuine second independent checker for Clifford Q0 circuits (zero floating-point, zero shared matrix code!)
  let cliffordCrossCheck = null;
  if (!customEvaluator && card.job.jobType === 'quantum_preflight/v1') {
    const scope = card.job.spec.programScope || 'reusable_gate_body';
    if (scope === 'reusable_gate_body') {
      cliffordCrossCheck = verifyCliffordExact(card.job.spec);
      if (cliffordCrossCheck.applicable) {
        add(
          'independent_clifford_tableau_crosscheck',
          cliffordCrossCheck.status === replayOut.status,
          `clifford_exact=${cliffordCrossCheck.status} unitary=${replayOut.status}`
        );
      }
    } else {
      cliffordCrossCheck = {
        applicable: false,
        reason: `Program scope '${scope}' includes non-unitary reset-to-|0> preparation; pure unitary Clifford tableau check is not applicable.`,
      };
    }
  }

  const allOk = checks.every((c) => c.ok);
  return {
    valid: allOk,
    verdictStatus: replayOut.status,
    jobId: card.jobId,
    executionId: card.executionId,
    checks,
    cliffordCrossCheck,
    replaySummary: replayOut.reason,
  };
}

function forkCard(originalCard, specPatch, newTitle) {
  const mergedSpec = { ...originalCard.job.spec, ...specPatch };
  return planJob(
    {
      jobType: originalCard.job.jobType,
      title: newTitle || `${originalCard.job.title} (fork)`,
      spec: mergedSpec,
    },
    { parentJobId: originalCard.jobId }
  );
}

module.exports = {
  SCHEMA_VERSION,
  canonicalJson,
  sha256Hex,
  generateSigningKeypair,
  planJob,
  executeAndBuildCard,
  verifyCardOffline,
  forkCard,
};
