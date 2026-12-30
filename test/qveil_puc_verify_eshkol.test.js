'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { execFileSync } = require('node:child_process');
const eshkolWasmRunner = require('../public/eshkol_wasm_runner');

const REPO_ROOT = path.join(__dirname, '..');
const ESK_PATH = path.join(REPO_ROOT, 'eshkol', 'qveil_puc_verify.esk');
const WASM_PATH = path.join(REPO_ROOT, 'public', 'wasm', 'eshkol_qveil_puc_verify.wasm');

function loadEshkolRuntimeCtor() {
  const src = fs.readFileSync(path.join(REPO_ROOT, 'public', 'vendor', 'eshkol-runtime.js'), 'utf8');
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
    document: {
      getElementById: () => null,
      createElement: () => ({}),
      querySelector: () => null,
    },
    navigator: { userAgent: 'node-test' },
  };
  ctx.globalThis = ctx;
  ctx.window = ctx;
  vm.runInNewContext(`${src}\nthis.__EshkolRuntime = EshkolRuntime;`, ctx);
  assert.equal(typeof ctx.__EshkolRuntime, 'function', 'EshkolRuntime must load from vendor/eshkol-runtime.js');
  return ctx.__EshkolRuntime;
}

test('Eshkol Q-Veil PUC Verifier WASM executes in EshkolRuntime and passes all 4 built-in witness lines', async () => {
  const RuntimeCtor = loadEshkolRuntimeCtor();
  assert.ok(fs.existsSync(WASM_PATH), `Compiled WASM must exist at ${WASM_PATH}`);
  const bytes = new Uint8Array(fs.readFileSync(WASM_PATH));
  assert.ok(bytes.length > 10000, 'Compiled WASM module must be non-trivial');

  const out = await eshkolWasmRunner.executeEshkolWasmBytes(bytes, RuntimeCtor);
  const nums = out.lines.map((line) => Number(line));
  assert.equal(nums.length, 4, `Expected 4 witness lines, got ${nums.length}: ${JSON.stringify(out.lines)}`);
  const [jobClassPass, quorumRewardPass, receiptPass, allPass] = nums;
  assert.equal(jobClassPass, 1, 'job_class_policy_pass must be 1');
  assert.equal(quorumRewardPass, 1, 'quorum_reward_policy_pass must be 1');
  assert.equal(receiptPass, 1, 'receipt_policy_pass must be 1');
  assert.equal(allPass, 1, 'all_pass must be 1');
});

test('Eshkol Q-Veil PUC Verifier policy functions enforce all allow and deny edge cases via eshkol-run', (t) => {
  let eshkolBin = null;
  try {
    eshkolBin = execFileSync('which', ['eshkol-run'], { encoding: 'utf8' }).trim();
  } catch {
    t.skip('eshkol-run not available on PATH');
    return;
  }

  const baseSrc = fs.readFileSync(ESK_PATH, 'utf8');
  const defsOnly = baseSrc.split(';; Emit structured numeric witness lines')[0];

  const probes = [
    // puc-job-class-valid?: ALLOW (0..3) and DENY (<0, >3)
    ['class_allow_0_quantum_sim', '(puc-job-class-valid? 0)', 1],
    ['class_allow_1_georefine_quant', '(puc-job-class-valid? 1)', 1],
    ['class_allow_2_inference_verify', '(puc-job-class-valid? 2)', 1],
    ['class_allow_3_merkle_relay', '(puc-job-class-valid? 3)', 1],
    ['class_deny_negative_1', '(puc-job-class-valid? -1)', 0],
    ['class_deny_4', '(puc-job-class-valid? 4)', 0],
    ['class_deny_99', '(puc-job-class-valid? 99)', 0],

    // puc-quorum-valid?: ALLOW and DENY boundaries
    ['quorum_allow_exact_1_of_1', '(puc-quorum-valid? 1 1)', 1],
    ['quorum_allow_exact_3_of_3', '(puc-quorum-valid? 3 3)', 1],
    ['quorum_allow_surplus_5_of_3', '(puc-quorum-valid? 5 3)', 1],
    ['quorum_deny_short_2_of_3', '(puc-quorum-valid? 2 3)', 0],
    ['quorum_deny_zero_verifiers', '(puc-quorum-valid? 0 1)', 0],
    ['quorum_deny_zero_min_quorum', '(puc-quorum-valid? 2 0)', 0],
    ['quorum_deny_negative_min_quorum', '(puc-quorum-valid? 2 -1)', 0],

    // puc-reward-safe?: ALLOW and DENY boundaries (including overflow-safe division check)
    ['reward_allow_min_1_1_1', '(puc-reward-safe? 1 1 1)', 1],
    ['reward_allow_exact_cap', '(puc-reward-safe? 200 50 10000)', 1],
    ['reward_allow_under_cap', '(puc-reward-safe? 199 50 10000)', 1],
    ['reward_allow_floor_quotient', '(puc-reward-safe? 3 3 10)', 1],
    ['reward_deny_just_over_cap', '(puc-reward-safe? 201 50 10000)', 0],
    ['reward_deny_above_floor_quotient', '(puc-reward-safe? 4 3 10)', 0],
    ['reward_deny_zero_compute_units', '(puc-reward-safe? 0 50 10000)', 0],
    ['reward_deny_negative_compute_units', '(puc-reward-safe? -5 50 10000)', 0],
    ['reward_deny_zero_unit_rate', '(puc-reward-safe? 10 0 10000)', 0],
    ['reward_deny_negative_unit_rate', '(puc-reward-safe? 10 -1 10000)', 0],
    ['reward_deny_zero_max_reward', '(puc-reward-safe? 10 50 0)', 0],
    ['reward_deny_large_overflow_attempt', '(puc-reward-safe? 1000000000000 1000000000 1000000000000)', 0],

    // verify-puc-job-receipt: ALLOW cases
    ['rcpt_allow_quantum_sim', '(verify-puc-job-receipt 0 100 25 10000 3 2 1700001000 1700002000 1)', 1],
    ['rcpt_allow_georefine_quant_exact_deadline', '(verify-puc-job-receipt 1 400 25 10000 2 2 1700002000 1700002000 1)', 1],
    ['rcpt_allow_inference_verify_min_bounds', '(verify-puc-job-receipt 2 1 1 1 1 1 0 0 1)', 1],
    ['rcpt_allow_merkle_relay', '(verify-puc-job-receipt 3 250 40 10000 5 3 1700000500 1700009999 1)', 1],

    // verify-puc-job-receipt: DENY cases
    ['rcpt_deny_invalid_class_neg', '(verify-puc-job-receipt -1 100 25 10000 3 2 1700001000 1700002000 1)', 0],
    ['rcpt_deny_invalid_class_4', '(verify-puc-job-receipt 4 100 25 10000 3 2 1700001000 1700002000 1)', 0],
    ['rcpt_deny_zero_compute_units', '(verify-puc-job-receipt 0 0 25 10000 3 2 1700001000 1700002000 1)', 0],
    ['rcpt_deny_zero_unit_rate', '(verify-puc-job-receipt 0 100 0 10000 3 2 1700001000 1700002000 1)', 0],
    ['rcpt_deny_reward_overflow', '(verify-puc-job-receipt 0 401 25 10000 3 2 1700001000 1700002000 1)', 0],
    ['rcpt_deny_insufficient_quorum', '(verify-puc-job-receipt 0 100 25 10000 1 2 1700001000 1700002000 1)', 0],
    ['rcpt_deny_zero_min_quorum', '(verify-puc-job-receipt 0 100 25 10000 3 0 1700001000 1700002000 1)', 0],
    ['rcpt_deny_deadline_exceeded_by_1s', '(verify-puc-job-receipt 0 100 25 10000 3 2 1700002001 1700002000 1)', 0],
    ['rcpt_deny_negative_completed_at', '(verify-puc-job-receipt 0 100 25 10000 3 2 -1 1700002000 1)', 0],
    ['rcpt_deny_replayed_nonce_0', '(verify-puc-job-receipt 0 100 25 10000 3 2 1700001000 1700002000 0)', 0],
    ['rcpt_deny_malformed_nonce_flag_2', '(verify-puc-job-receipt 0 100 25 10000 3 2 1700001000 1700002000 2)', 0],
  ];

  const harnessLines = [
    defsOnly,
    '(display "PROBE_START") (newline)',
    ...probes.map(([, expr]) => `(display ${expr}) (newline)`),
  ];

  const tmpFile = path.join(os.tmpdir(), `qveil_puc_verify_test_${process.pid}.esk`);
  fs.writeFileSync(tmpFile, harnessLines.join('\n'), 'utf8');
  try {
    const stdout = execFileSync(eshkolBin, ['-r', tmpFile], { encoding: 'utf8' });
    const markerIdx = stdout.indexOf('PROBE_START');
    assert.ok(markerIdx >= 0, `Expected PROBE_START in eshkol-run output, got:\n${stdout}`);
    const results = stdout
      .slice(markerIdx + 'PROBE_START'.length)
      .trim()
      .split(/\r?\n/)
      .map((line) => Number(line.trim()));

    assert.equal(results.length, probes.length, `Expected ${probes.length} probe results, got ${results.length}`);
    for (let i = 0; i < probes.length; i++) {
      const [label, expr, expected] = probes[i];
      assert.equal(results[i], expected, `Probe ${label} (${expr}) expected ${expected}, got ${results[i]}`);
    }
  } finally {
    fs.rmSync(tmpFile, { force: true });
  }
});
