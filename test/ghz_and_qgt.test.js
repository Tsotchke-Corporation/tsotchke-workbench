'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { planJob, executeAndBuildCard, verifyCardOffline } = require('../src/card');

test('Q0 SWAP-routed circuit passes with declared terminalPermutation and fails without it', () => {
  const baseSpec = {
    equivalenceMode: 'controlled_context',
    tolerance: 1e-6,
    referenceCircuit: { numQubits: 2, ops: [{ gate: 'CX', qubits: [0, 1] }] },
    // Routed circuit applies CX(0,1) then SWAP(0,1); terminalPermutation [1,0] restores logical wires
    candidateCircuit: { numQubits: 2, ops: [{ gate: 'CX', qubits: [0, 1] }, { gate: 'SWAP', qubits: [0, 1] }] },
  };
  const withoutPerm = executeAndBuildCard(planJob({ jobType: 'quantum_preflight/v1', title: 'SWAP without manifest', spec: baseSpec }));
  assert.equal(withoutPerm.verifierVerdict.status, 'rejected');

  const withPerm = executeAndBuildCard(planJob({
    jobType: 'quantum_preflight/v1',
    title: 'SWAP with declared terminalPermutation [1,0]',
    spec: { ...baseSpec, terminalPermutation: [1, 0] },
  }));
  assert.equal(withPerm.verifierVerdict.status, 'accepted');
  assert.equal(verifyCardOffline(withPerm).valid, true);
});

test('Q1 GHZ3: analytic states (GHZ+, GHZ-, GHZ(i), |000>, |001> sentinel) & 144-shot exact binomial 0.9001118', () => {
  const ghzPlus = executeAndBuildCard(planJob({
    jobType: 'ghz_witness/v1',
    title: 'GHZ+ analytic witness',
    spec: { mode: 'analytic', stateLabel: 'GHZ+', targetFidelity: 0.9 },
  }));
  assert.equal(ghzPlus.verifierVerdict.status, 'accepted');

  const ghzMinus = executeAndBuildCard(planJob({
    jobType: 'ghz_witness/v1',
    title: 'GHZ- analytic witness (same Z histogram, fails X parity)',
    spec: { mode: 'analytic', stateLabel: 'GHZ-', targetFidelity: 0.9 },
  }));
  assert.equal(ghzMinus.verifierVerdict.status, 'rejected');

  const orderSentinel = executeAndBuildCard(planJob({
    jobType: 'ghz_witness/v1',
    title: 'Ordering sentinel |001> bitstring check',
    spec: { mode: 'analytic', stateLabel: '|001>', reportedBitstring: '100', targetFidelity: 0.9 },
  }));
  assert.equal(orderSentinel.verifierVerdict.status, 'rejected');

  const finite144 = executeAndBuildCard(planJob({
    jobType: 'ghz_witness/v1',
    title: '144-shot (72/basis) all-pass 95% conservative lower bound',
    spec: { mode: 'finite_shots', zShots: 72, zFailures: 0, xShots: 72, xFailures: 0, targetFidelity: 0.9, alpha: 0.05 },
  }));
  assert.equal(finite144.verifierVerdict.status, 'accepted');
  assert.ok(Math.abs(finite144.providerResult.result.conservativeLowerFidelity - 0.9001118) < 1e-6);
  assert.equal(verifyCardOffline(finite144).valid, true);
});

test('Q2 QGT: coordinate transform (Quu=1, Qvv=9/4, Quv=-3i/2, Omega=+3), gauge invariance, conjugation bug & theta=0 sentinel', () => {
  const passCard = executeAndBuildCard(planJob({
    jobType: 'qgt_witness/v1',
    title: 'QGT coordinate + pure phase gauge invariance',
    spec: {
      theta: Math.PI / 2, a: 2, b: -3, gaugeAlpha: 1, gaugeBeta: 2,
      candidateQgt: { Q_uu: [1, 0], Q_vv: [2.25, 0], Q_uv: [0, -1.5], berryCurvatureOmegaUV: 3 },
    },
  }));
  assert.equal(passCard.verifierVerdict.status, 'accepted');
  assert.equal(verifyCardOffline(passCard).valid, true);

  const conjBug = executeAndBuildCard(planJob({
    jobType: 'qgt_witness/v1',
    title: 'QGT conjugation bug (metric ok, Omega flipped)',
    spec: {
      theta: Math.PI / 2, a: 2, b: -3,
      candidateQgt: { Q_uu: [1, 0], Q_vv: [2.25, 0], Q_uv: [0, 1.5], berryCurvatureOmegaUV: -3 },
    },
  }));
  assert.equal(conjBug.verifierVerdict.status, 'rejected');
  assert.equal(conjBug.providerResult.result.conjugationBugDetected, true);

  const singular = executeAndBuildCard(planJob({
    jobType: 'qgt_witness/v1',
    title: 'QGT singularity sentinel theta=0',
    spec: { theta: 0, a: 2, b: -3, requireMetricInversion: true },
  }));
  assert.equal(singular.verifierVerdict.status, 'unsupported');
});
