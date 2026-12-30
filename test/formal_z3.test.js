'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

test('Formal Z3 SMT-LIB2 security proofs: all 16 QIP-01 + Q-Veil theorems prove unsat', (t) => {
  try {
    execFileSync('which', ['z3'], { stdio: 'ignore' });
  } catch {
    t.skip('z3 binary not installed in this environment');
    return;
  }
  const smtPath = path.join(__dirname, '..', 'formal', 'qip01_qveil_z3_proof.smt2');
  const out = execFileSync('z3', [smtPath], { encoding: 'utf8' });
  const unsatCount = (out.match(/^unsat$/gm) || []).length;
  assert.equal(unsatCount, 16, `Expected 16 unsat theorems from Z3, got:\n${out}`);
});
