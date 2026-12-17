'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const { parseOpenQasm, circuitToOpenQasm } = require('../src/openqasm');
const { verifyCliffordExact } = require('../src/clifford_verifier');
const { planJob, executeAndBuildCard, verifyCardOffline } = require('../src/card');
const { QUANTUM_PREFLIGHT_FIXTURES } = require('../src/fixtures');

test('OpenQASM 2.0/3.0 parser parses unitaries, round-trips, and rejects non-unitary measure cleanly', () => {
  const c = parseOpenQasm('OPENQASM 2.0;\nqreg q[2];\nh q[0];\ncx q[0], q[1];\nrz(-pi/2) q[1];');
  assert.equal(c.numQubits, 2);
  assert.equal(c.ops.length, 3);
  assert.ok(Math.abs(c.ops[2].param + Math.PI / 2) < 1e-12);
  const qasmOut = circuitToOpenQasm(c);
  assert.ok(qasmOut.includes('cx q[0], q[1];'));

  assert.throws(
    () => parseOpenQasm('OPENQASM 2.0; qreg q[1]; h q[0]; measure q[0] -> c[0];'),
    /Unsupported non-unitary/
  );
});

test('Independent exact Clifford signed-Pauli tableau cross-checks Q0 cards with zero FP error', () => {
  const zCard = executeAndBuildCard(planJob(QUANTUM_PREFLIGHT_FIXTURES.z_vs_identity));
  const res = verifyCardOffline(zCard);
  assert.equal(res.valid, true);
  assert.equal(res.cliffordCrossCheck.applicable, true);
  assert.equal(res.cliffordCrossCheck.exactArithmetic, true);
  assert.equal(res.cliffordCrossCheck.status, 'rejected');
  assert.ok(res.checks.some((c) => c.name === 'independent_clifford_tableau_crosscheck' && c.ok));

  // Verify global phase standalone passes exact Clifford tableau
  const gpCheck = verifyCliffordExact(QUANTUM_PREFLIGHT_FIXTURES.global_phase_standalone.spec);
  assert.equal(gpCheck.applicable, true);
  assert.equal(gpCheck.status, 'accepted');
});

test('Separate-process provider_worker.js executes Q0 in an isolated PID and signs providerResult', () => {
  const planned = planJob(QUANTUM_PREFLIGHT_FIXTURES.hh_vs_identity);
  const workerPath = path.join(__dirname, '..', 'bin', 'provider_worker.js');
  const out = execFileSync(process.execPath, [workerPath], {
    input: JSON.stringify(planned),
    encoding: 'utf8',
  });
  const parsed = JSON.parse(out);
  assert.notEqual(parsed.providerResult.workerPid, process.pid);
  assert.equal(parsed.providerResult.result.status, 'accepted');
  assert.equal(parsed.providerSignature.algorithm, 'Ed25519');
});

test('Native Eshkol v1.4.0 compiled AD verifier independently reproduces Q2 QGT (Quu=1, Qvv=2.25, Quv=-1.5i, Omega=+3)', () => {
  let eshkolBin = null;
  try {
    eshkolBin = execFileSync('which', ['eshkol-run'], { encoding: 'utf8' }).trim();
  } catch {
    return; // Skip only in environments without eshkol-run installed
  }
  const eskPath = path.join(__dirname, '..', 'verifiers', 'eshkol_qgt_ad.esk');
  const tmpBin = '/tmp/tw_eshkol_qgt_test';
  execFileSync(eshkolBin, [eskPath, '-o', tmpBin], { stdio: 'pipe' });
  const raw = execFileSync(tmpBin, [], { encoding: 'utf8' }).trim();
  const data = JSON.parse(raw);
  assert.equal(data.verifier, 'eshkol-ad-v1.4');
  assert.ok(Math.abs(data.Q_uu - 1.0) < 1e-12);
  assert.ok(Math.abs(data.Q_vv - 2.25) < 1e-12);
  assert.ok(Math.abs(data.Q_uv_re) < 1e-12);
  assert.ok(Math.abs(data.Q_uv_im + 1.5) < 1e-12);
  assert.ok(Math.abs(data.berryCurvatureOmegaUV - 3.0) < 1e-12);
});
