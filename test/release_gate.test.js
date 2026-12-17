'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { canonicalJson, planJob, executeAndBuildCard, verifyCardOffline } = require('../src/card');
const {
  buildInTotoStatementForCard,
  signDsseInTotoEnvelope,
  verifyDsseInTotoEnvelope,
} = require('../src/dsse_intoto');

test('Pre-publish gate: DSSE + in-toto v1 verifies exact raw PAE bytes, rejects unpinned/stale trust & whitespace tampering', () => {
  const kp = crypto.generateKeyPairSync('ed25519');
  const planned = planJob({
    jobType: 'quantum_preflight/v1',
    title: 'DSSE Release Gate Card',
    spec: {
      equivalenceMode: 'standalone_global_phase',
      tolerance: 1e-6,
      referenceCircuit: { numQubits: 1, ops: [{ gate: 'H', qubits: [0] }, { gate: 'H', qubits: [0] }] },
      candidateCircuit: { numQubits: 1, ops: [{ gate: 'I', qubits: [0] }] },
    },
  });
  const card = executeAndBuildCard(planned);
  const cardBytes = Buffer.from(canonicalJson(card), 'utf8');
  const stmt = buildInTotoStatementForCard(card);
  const envelope = signDsseInTotoEnvelope(stmt, { keyId: 'tsotchke-release-test-key', privateKey: kp.privateKey });

  // 1. Pinned fresh trust policy -> trusted + verified
  const okRes = verifyDsseInTotoEnvelope(envelope, {
    expectedCardBytes: cardBytes,
    trustPolicy: {
      trustedKeys: { 'pinned-verifier-1': kp.publicKey.export({ type: 'spki', format: 'pem' }) },
      expiresAt: '2099-01-01T00:00:00Z',
    },
  });
  assert.equal(okRes.inTotoSchemaValid, true);
  assert.equal(okRes.artifactIntegrityStatus, 'verified');
  assert.equal(okRes.attestationTrustStatus, 'trusted');

  // 2. Missing trust policy -> unpinned_trust_policy (keyid NEVER confers trust)
  const unpinnedRes = verifyDsseInTotoEnvelope(envelope, { expectedCardBytes: cardBytes });
  assert.equal(unpinnedRes.artifactIntegrityStatus, 'verified');
  assert.equal(unpinnedRes.attestationTrustStatus, 'unpinned_trust_policy');

  // 3. Stale trust policy -> stale_trust_policy
  const staleRes = verifyDsseInTotoEnvelope(envelope, {
    expectedCardBytes: cardBytes,
    trustPolicy: {
      trustedKeys: { 'pinned-verifier-1': kp.publicKey.export({ type: 'spki', format: 'pem' }) },
      expiresAt: '2020-01-01T00:00:00Z',
    },
    evaluationTime: '2026-12-17T00:00:00Z',
  });
  assert.equal(staleRes.attestationTrustStatus, 'stale_trust_policy');

  // 4. Exact-byte check: trailing whitespace added to raw payload bytes parses to identical JSON
  //    but MUST fail DSSE PAE signature verification (proving no JSON reserialization!)
  const rawPayload = Buffer.from(envelope.payload, 'base64');
  const paddedPayload = Buffer.concat([rawPayload, Buffer.from('\n', 'utf8')]);
  const tamperedRes = verifyDsseInTotoEnvelope(
    { ...envelope, payload: paddedPayload.toString('base64') },
    {
      expectedCardBytes: cardBytes,
      trustPolicy: {
        trustedKeys: { 'pinned-verifier-1': kp.publicKey.export({ type: 'spki', format: 'pem' }) },
      },
    },
  );
  assert.equal(tamperedRes.attestationTrustStatus, 'signature_invalid_or_untrusted_key');
});

test('Pre-publish gate: Reset-to-|0> full-program channel (reset; I vs reset; Z) distinguishes full-program vs gate-body scope', () => {
  const fullProgramPlan = planJob({
    jobType: 'quantum_preflight/v1',
    title: 'Reset Full-Program Scope',
    spec: {
      programScope: 'full_program_reset_zero',
      equivalenceMode: 'standalone_global_phase',
      tolerance: 1e-6,
      referenceCircuit: { numQubits: 1, ops: [{ gate: 'I', qubits: [0] }] },
      candidateCircuit: { numQubits: 1, ops: [{ gate: 'Z', qubits: [0] }] },
    },
  });
  const fullCard = executeAndBuildCard(fullProgramPlan);
  assert.equal(fullCard.verifierVerdict.status, 'accepted');
  assert.ok(Math.abs(fullCard.providerResult.result.metrics.reusableGateBodyDistance - Math.SQRT2) < 1e-12);
  assert.equal(verifyCardOffline(fullCard).valid, true);

  const gateBodyPlan = planJob({
    jobType: 'quantum_preflight/v1',
    title: 'Reusable Gate-Body Scope',
    spec: {
      programScope: 'reusable_gate_body',
      equivalenceMode: 'standalone_global_phase',
      tolerance: 1e-6,
      referenceCircuit: { numQubits: 1, ops: [{ gate: 'I', qubits: [0] }] },
      candidateCircuit: { numQubits: 1, ops: [{ gate: 'Z', qubits: [0] }] },
    },
  });
  const gateCard = executeAndBuildCard(gateBodyPlan);
  assert.equal(gateCard.verifierVerdict.status, 'rejected');
  assert.equal(verifyCardOffline(gateCard).valid, true);
});

test('Pre-publish gate: PyTorch H0 CPU resume smoke fixture passes all 3 steps + 5 negative controls under 10s', () => {
  const scriptPath = path.join(__dirname, '..', 'fixtures', 'h0_resume_smoke.py');
  const t0 = Date.now();
  const stdout = execFileSync('python3', [scriptPath], { encoding: 'utf8', timeout: 15000 }).trim();
  const elapsedMs = Date.now() - t0;
  assert.ok(stdout.startsWith('PASS | torch '), `Unexpected H0 output: ${stdout}`);
  assert.ok(stdout.includes('3 matched steps + 5 negative controls'), stdout);
  assert.ok(elapsedMs < 10000, `H0 CI fixture took ${elapsedMs}ms (budget <10000ms)`);
});
