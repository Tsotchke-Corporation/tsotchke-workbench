'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { planJob, executeAndBuildCard, verifyCardOffline, forkCard } = require('../src/card');
const { QUANTUM_PREFLIGHT_FIXTURES } = require('../src/fixtures');

test('H*H vs I passes standalone & controlled context and verifies 100% offline', () => {
  const card = executeAndBuildCard(planJob(QUANTUM_PREFLIGHT_FIXTURES.hh_vs_identity));
  assert.equal(card.verifierVerdict.status, 'accepted');
  assert.equal(card.settlement.rail, 'none');
  const check = verifyCardOffline(card);
  assert.equal(check.valid, true);
  assert.equal(check.verdictStatus, 'accepted');
});

test('Z vs I is rejected even though |0> computational basis samples match', () => {
  const card = executeAndBuildCard(planJob(QUANTUM_PREFLIGHT_FIXTURES.z_vs_identity));
  assert.equal(card.verifierVerdict.status, 'rejected');
  assert.equal(card.providerResult.result.metrics.basisZeroMaxProbDiff, 0);
  const check = verifyCardOffline(card);
  assert.equal(check.valid, true);
  assert.equal(check.verdictStatus, 'rejected');
});

test('I vs -I passes standalone_global_phase but FAILS controlled_context with |+> witness fidelity 0', () => {
  const standaloneCard = executeAndBuildCard(planJob(QUANTUM_PREFLIGHT_FIXTURES.global_phase_standalone));
  assert.equal(standaloneCard.verifierVerdict.status, 'accepted');

  // Fork the exact card into controlled_context without mutating the original!
  const forkedPlan = forkCard(standaloneCard, { equivalenceMode: 'controlled_context' });
  assert.equal(forkedPlan.parentJobId, standaloneCard.jobId);
  assert.notEqual(forkedPlan.jobId, standaloneCard.jobId);

  const controlledCard = executeAndBuildCard(forkedPlan);
  assert.equal(controlledCard.verifierVerdict.status, 'rejected');
  assert.ok(controlledCard.providerResult.result.metrics.controlledPlusWitnessFidelity < 1e-12);
  assert.equal(verifyCardOffline(controlledCard).valid, true);
});

test('near-boundary floating-point perturbation returns inconclusive inside guard band', () => {
  const card = executeAndBuildCard(planJob(QUANTUM_PREFLIGHT_FIXTURES.near_boundary_inconclusive));
  assert.equal(card.verifierVerdict.status, 'inconclusive');
  assert.equal(verifyCardOffline(card).valid, true);
});

test('Bell Phi+ vs Phi- is rejected and computes exact 3,118-shot Hoeffding plan', () => {
  const card = executeAndBuildCard(planJob(QUANTUM_PREFLIGHT_FIXTURES.bell_phi_plus_vs_minus));
  assert.equal(card.verifierVerdict.status, 'rejected');
  const plan = card.providerResult.result.bellShotPlan;
  assert.equal(plan.shotsPerBasis, 1559);
  assert.equal(plan.totalShots, 3118);
  assert.equal(verifyCardOffline(card).valid, true);
});

test('tampering with a card verdict or circuit invalidates offline verification', () => {
  const card = executeAndBuildCard(planJob(QUANTUM_PREFLIGHT_FIXTURES.z_vs_identity));
  const tampered = structuredClone(card);
  tampered.verifierVerdict.status = 'accepted';
  const res = verifyCardOffline(tampered);
  assert.equal(res.valid, false);
  assert.equal(res.checks.find((c) => c.name === 'verifier_signature_valid').ok, false);
  assert.equal(res.checks.find((c) => c.name === 'independent_math_replay').ok, false);
});
