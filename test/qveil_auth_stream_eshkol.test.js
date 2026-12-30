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
const ESK_PATH = path.join(REPO_ROOT, 'eshkol', 'qveil_auth_stream.esk');
const WASM_PATH = path.join(REPO_ROOT, 'public', 'wasm', 'eshkol_qveil_auth_stream.wasm');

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

test('Eshkol Q-Veil Authorized-Stream WASM executes in EshkolRuntime and passes all built-in proofs', async () => {
  const RuntimeCtor = loadEshkolRuntimeCtor();
  assert.ok(fs.existsSync(WASM_PATH), `Compiled WASM must exist at ${WASM_PATH}`);
  const bytes = new Uint8Array(fs.readFileSync(WASM_PATH));
  assert.ok(bytes.length > 10000, 'Compiled WASM module must be non-trivial');

  const out = await eshkolWasmRunner.runQVeilAuthStreamWasm({ bytes, RuntimeCtor });
  assert.equal(out.passed, true, `Auth-Stream WASM verifier failed: ${JSON.stringify(out)}`);
  assert.equal(out.metrics.room_policy_pass, 1);
  assert.equal(out.metrics.chunk_policy_pass, 1);
  assert.equal(out.metrics.ratchet_policy_pass, 1);
  assert.equal(out.metrics.all_pass, 1);
  assert.equal(Number(out.raw[4]), 1, 'mls_group_policy_pass must be 1');
  assert.equal(Number(out.raw[5]), 1, 'datagram_window_policy_pass must be 1');
  assert.equal(Number(out.raw[6]), 1, 'fec_padding_policy_pass must be 1');
});

test('Eshkol Q-Veil Authorized-Stream policy functions enforce all allow and deny edge cases via eshkol-run', (t) => {
  let eshkolBin = null;
  try {
    eshkolBin = execFileSync('which', ['eshkol-run'], { encoding: 'utf8' }).trim();
  } catch {
    t.skip('eshkol-run not available on PATH');
    return;
  }

  const baseSrc = fs.readFileSync(ESK_PATH, 'utf8');
  // Strip top-level witness display lines and append targeted edge-case assertions
  const defsOnly = baseSrc.split(';; Emit structured numeric witness lines')[0];

  const probes = [
    // Room transitions: ALLOW
    ['allow_idle_to_waiting', '(verify-room-transition 0 1 0 1 1 1 1)', 1],
    ['allow_waiting_to_handshake', '(verify-room-transition 1 2 1 1 1 1 2)', 1],
    ['allow_handshake_to_authorized_no_pin', '(verify-room-transition 2 3 1 0 0 1 2)', 1],
    ['allow_authorized_to_burned', '(verify-room-transition 3 4 0 0 0 1 2)', 1],

    // Room transitions: DENY
    ['deny_wrong_pin', '(verify-room-transition 1 2 1 1 0 1 2)', 0],
    ['deny_invalid_has_pin_2', '(verify-room-transition 1 2 1 2 1 1 2)', 0],
    ['deny_invalid_has_pin_neg', '(verify-room-transition 1 2 1 -1 1 1 2)', 0],
    ['deny_third_party_peer_count_3', '(verify-room-transition 1 2 1 1 1 1 3)', 0],
    ['deny_negative_peer_count', '(verify-room-transition 1 2 1 1 1 1 -1)', 0],
    ['deny_initiator_key_mismatch', '(verify-room-transition 1 2 1 1 1 0 2)', 0],
    ['deny_transition_from_burned', '(verify-room-transition 4 5 0 0 0 1 1)', 0],
    ['deny_invalid_role', '(verify-room-transition 1 2 2 0 0 1 2)', 0],
    ['deny_state_rollback_direct', '(verify-room-transition 3 1 0 0 0 1 2)', 0],
    ['deny_state_skip_direct', '(verify-room-transition 0 3 0 1 1 1 2)', 0],
    ['deny_state_rollback', '(if (room-transition-monotonic? 3 1) 1 0)', 0],
    ['deny_state_skip', '(if (room-transition-monotonic? 0 3) 1 0)', 0],

    // Chunk monotonicity & RAM budget: ALLOW
    ['allow_valid_chunk_seq_0', '(verify-chunk-monotonic 0 0 65536 524288 0 524288000)', 1],
    ['allow_exact_ram_boundary', '(verify-chunk-monotonic 10 10 524288 524288 523763712 524288000)', 1],

    // Chunk monotonicity & RAM budget: DENY
    ['deny_replayed_chunk_seq', '(verify-chunk-monotonic 5 4 1024 524288 4096 1048576)', 0],
    ['deny_reordered_chunk_seq', '(verify-chunk-monotonic 5 6 1024 524288 4096 1048576)', 0],
    ['deny_oversized_chunk', '(verify-chunk-monotonic 1 1 524289 524288 0 10485760)', 0],
    ['deny_zero_byte_chunk', '(verify-chunk-monotonic 1 1 0 524288 0 10485760)', 0],
    ['deny_exceeded_ram_budget', '(verify-chunk-monotonic 1 1 65536 524288 1000000 1048576)', 0],
    ['deny_room_bytes_gt_max', '(verify-chunk-monotonic 1 1 1024 524288 2000000 1048576)', 0],
    ['deny_i64_overflow_ram_sum', '(verify-chunk-monotonic 1 1 524288 524288 9223372036854775800 524288000)', 0],

    // Stream ratchet health: ALLOW & DENY
    ['allow_healthy_ratchet', '(verify-stream-ratchet 1 30 300 100 10000)', 1],
    ['allow_max_valid_epoch', '(verify-stream-ratchet 4294967295 30 300 100 10000)', 1],
    ['deny_expired_ratchet_epoch_exact', '(verify-stream-ratchet 1 300 300 100 10000)', 0],
    ['deny_expired_ratchet_epoch_over', '(verify-stream-ratchet 1 450 300 100 10000)', 0],
    ['deny_exhausted_frame_budget', '(verify-stream-ratchet 1 10 300 10000 10000)', 0],
    ['deny_negative_epoch', '(verify-stream-ratchet -1 10 300 0 10000)', 0],
    ['deny_overflow_epoch_u32', '(verify-stream-ratchet 4294967296 10 300 0 10000)', 0],

    // 1:N PQ-MLS Group Policy: ALLOW & DENY
    ['allow_mls_group_valid', '(verify-mls-group-policy 10 256 6 5 0)', 1],
    ['allow_mls_group_exact_bounds', '(verify-mls-group-policy 256 256 5 5 0)', 1],
    ['allow_mls_group_singleton', '(verify-mls-group-policy 1 1 0 0 0)', 1],
    ['deny_mls_group_empty', '(verify-mls-group-policy 0 256 6 5 0)', 0],
    ['deny_mls_group_oversize', '(verify-mls-group-policy 257 256 6 5 0)', 0],
    ['deny_mls_group_stale_epoch', '(verify-mls-group-policy 10 256 4 5 0)', 0],
    ['deny_mls_group_revoked', '(verify-mls-group-policy 10 256 6 5 1)', 0],

    // QUIC Datagram 1024-bit Sliding Window: ALLOW & DENY
    ['allow_dgram_advance_highest', '(verify-datagram-window 2050 2000 1024)', 1],
    ['allow_dgram_exact_highest', '(verify-datagram-window 2000 2000 1024)', 1],
    ['allow_dgram_exact_window_edge', '(verify-datagram-window 976 2000 1024)', 1],
    ['allow_dgram_seq_zero_in_window', '(verify-datagram-window 0 1024 1024)', 1],
    ['deny_dgram_outside_window', '(verify-datagram-window 975 2000 1024)', 0],
    ['deny_dgram_negative_seq', '(verify-datagram-window -1 2000 1024)', 0],

    // FEC & Padding Bucket Policy: ALLOW & DENY
    ['allow_fec_padding_standard', '(verify-fec-and-padding-policy 16 4 4096 256)', 1],
    ['allow_fec_padding_max_bounds', '(verify-fec-and-padding-policy 64 32 1280 128)', 1],
    ['allow_fec_padding_zero_parity', '(verify-fec-and-padding-policy 1 0 512 512)', 1],
    ['deny_fec_zero_data_shards', '(verify-fec-and-padding-policy 0 4 4096 256)', 0],
    ['deny_fec_excess_data_shards', '(verify-fec-and-padding-policy 65 4 4096 256)', 0],
    ['deny_fec_negative_parity', '(verify-fec-and-padding-policy 16 -1 4096 256)', 0],
    ['deny_fec_excess_parity', '(verify-fec-and-padding-policy 16 33 4096 256)', 0],
    ['deny_fec_zero_pad_bucket', '(verify-fec-and-padding-policy 16 4 4096 0)', 0],
    ['deny_fec_unaligned_wire_len', '(verify-fec-and-padding-policy 16 4 4097 256)', 0],
  ];

  const harnessLines = [
    defsOnly,
    '(display "PROBE_START") (newline)',
    ...probes.map(([, expr]) => `(display ${expr}) (newline)`),
  ];

  const tmpFile = path.join(os.tmpdir(), `qveil_auth_stream_test_${process.pid}.esk`);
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
