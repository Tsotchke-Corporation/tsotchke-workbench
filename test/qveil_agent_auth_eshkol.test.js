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
const ESK_PATH = path.join(REPO_ROOT, 'eshkol', 'qveil_agent_auth.esk');
const WASM_PATH = path.join(REPO_ROOT, 'public', 'wasm', 'eshkol_qveil_agent_auth.wasm');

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

test('Eshkol Q-Veil Agent Auth WASM executes in EshkolRuntime and passes all 3 built-in witness lines', async () => {
  const RuntimeCtor = loadEshkolRuntimeCtor();
  assert.ok(fs.existsSync(WASM_PATH), `Compiled WASM must exist at ${WASM_PATH}`);
  const bytes = new Uint8Array(fs.readFileSync(WASM_PATH));
  assert.ok(bytes.length > 10000, 'Compiled WASM module must be non-trivial');

  const out = await eshkolWasmRunner.executeEshkolWasmBytes(bytes, RuntimeCtor);
  const nums = out.lines.map((line) => Number(line));
  assert.equal(nums.length, 3, `Expected 3 witness lines, got ${nums.length}: ${JSON.stringify(out.lines)}`);
  const [agentCertPolicyPass, listenerIsolationPass, allPass] = nums;
  assert.equal(agentCertPolicyPass, 1, 'agent_cert_policy_pass must be 1');
  assert.equal(listenerIsolationPass, 1, 'listener_isolation_pass must be 1');
  assert.equal(allPass, 1, 'all_pass must be 1');
});

test('Eshkol Q-Veil Agent Auth policy functions enforce all allow and deny edge cases via eshkol-run', (t) => {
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
    // verify-agent-cert: ALLOW cases
    ['allow_valid_single_scope', '(verify-agent-cert 1 1700000500 1700000000 1700003600 2 2 1 5)', 1],
    ['allow_exact_not_before_boundary', '(verify-agent-cert 1 1700000000 1700000000 1700003600 2 2 2 63)', 1],
    ['allow_higher_cert_epoch', '(verify-agent-cert 1 1700000500 1700000000 1700003600 7 3 32 63)', 1],
    ['allow_multi_scope_mask', '(verify-agent-cert 1 1700000500 1700000000 1700003600 1 1 33 35)', 1],
    ['allow_exact_30d_ttl', '(verify-agent-cert 1 1700000500 1700000000 1702592000 2 2 1 63)', 1],

    // verify-agent-cert: DENY cases
    ['deny_invalid_signature', '(verify-agent-cert 0 1700000500 1700000000 1700003600 2 2 1 63)', 0],
    ['deny_expired_cert_exact', '(verify-agent-cert 1 1700003600 1700000000 1700003600 2 2 1 63)', 0],
    ['deny_expired_cert_past', '(verify-agent-cert 1 1700009999 1700000000 1700003600 2 2 1 63)', 0],
    ['deny_not_yet_valid_cert', '(verify-agent-cert 1 1699999999 1700000000 1700003600 2 2 1 63)', 0],
    ['deny_excess_ttl_over_30d', '(verify-agent-cert 1 1700000500 1700000000 1702592001 2 2 1 63)', 0],
    ['deny_revoked_epoch', '(verify-agent-cert 1 1700000500 1700000000 1700003600 1 2 1 63)', 0],
    ['deny_missing_scope_bit', '(verify-agent-cert 1 1700000500 1700000000 1700003600 2 2 8 3)', 0],
    ['deny_partial_multi_scope_bit', '(verify-agent-cert 1 1700000500 1700000000 1700003600 2 2 5 1)', 0],
    ['deny_zero_req_scope_bit', '(verify-agent-cert 1 1700000500 1700000000 1700003600 2 2 0 63)', 0],
    ['deny_zero_cert_scope_mask', '(verify-agent-cert 1 1700000500 1700000000 1700003600 2 2 1 0)', 0],
    ['deny_req_scope_above_63', '(verify-agent-cert 1 1700000500 1700000000 1700003600 2 2 64 64)', 0],
    ['deny_cert_scope_mask_above_63', '(verify-agent-cert 1 1700000500 1700000000 1700003600 2 2 1 127)', 0],
    ['deny_negative_machine_epoch', '(verify-agent-cert 1 1700000500 1700000000 1700003600 0 -1 1 63)', 0],

    // verify-listener-isolation: ALLOW cases
    ['allow_human_initiator', '(verify-listener-isolation 0 0 0 1)', 1],
    ['allow_human_joiner', '(verify-listener-isolation 1 0 0 2)', 1],
    ['allow_approved_agent_listener', '(verify-listener-isolation 2 1 1 2)', 1],
    ['allow_approved_agent_listener_0_humans', '(verify-listener-isolation 2 1 1 0)', 1],
    ['allow_certified_agent_role_0', '(verify-listener-isolation 0 1 1 1)', 1],

    // verify-listener-isolation: DENY cases
    ['deny_unapproved_agent_listener_no_cert', '(verify-listener-isolation 2 0 0 2)', 0],
    ['deny_unapproved_agent_listener_cert_not_ok', '(verify-listener-isolation 2 1 0 2)', 0],
    ['deny_unapproved_agent_listener_no_cert_flag', '(verify-listener-isolation 2 0 1 2)', 0],
    ['deny_agent_claiming_role_0_without_valid_cert', '(verify-listener-isolation 0 1 0 1)', 0],
    ['deny_agent_claiming_role_1_without_valid_cert', '(verify-listener-isolation 1 1 0 2)', 0],
    ['deny_role_0_spurious_cert_ok_without_cert', '(verify-listener-isolation 0 0 1 1)', 0],
    ['deny_role_0_zero_active_humans', '(verify-listener-isolation 0 0 0 0)', 0],
    ['deny_role_1_zero_active_humans', '(verify-listener-isolation 1 0 0 0)', 0],
    ['deny_exceed_two_active_humans_agent', '(verify-listener-isolation 2 1 1 3)', 0],
    ['deny_exceed_two_active_humans_human', '(verify-listener-isolation 1 0 0 3)', 0],
    ['deny_negative_active_humans', '(verify-listener-isolation 2 1 1 -1)', 0],
    ['deny_invalid_role_3', '(verify-listener-isolation 3 1 1 1)', 0],
  ];

  const harnessLines = [
    defsOnly,
    '(display "PROBE_START") (newline)',
    ...probes.map(([, expr]) => `(display ${expr}) (newline)`),
  ];

  const tmpFile = path.join(os.tmpdir(), `qveil_agent_auth_test_${process.pid}.esk`);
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
