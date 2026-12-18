'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createWorkbenchServer } = require('../server');
const eshkolWasmRunner = require('../public/eshkol_wasm_runner');

function loadEshkolRuntimeCtor() {
  const src = fs.readFileSync(path.join(__dirname, '..', 'public', 'vendor', 'eshkol-runtime.js'), 'utf8');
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
  assert.equal(typeof ctx.__EshkolRuntime, 'function', 'EshkolRuntime class must load from vendor/eshkol-runtime.js');
  return ctx.__EshkolRuntime;
}

test('Eshkol v1.4.0 WASM end-to-end: HTTP MIME/CSP + live client-side execution of QGT AD & Q0/Q1 verifiers', async () => {
  const RuntimeCtor = loadEshkolRuntimeCtor();
  const srv = createWorkbenchServer();
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. /api/describe advertises all 6 client-side WASM modules (5 Eshkol v1.4.0 + Moonlab PQC)
    const desc = await fetch(`${baseUrl}/api/describe`).then((r) => r.json());
    assert.equal(desc.clientWasmVerifiers.length, 6);

    // 2. HTML page includes wasm-unsafe-eval CSP and loads vendor runtime + runner
    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const csp = htmlRes.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("'wasm-unsafe-eval'"), `CSP must allow wasm-unsafe-eval, got: ${csp}`);
    const html = await htmlRes.text();
    assert.ok(html.includes('/vendor/eshkol-runtime.js'));
    assert.ok(html.includes('/eshkol_wasm_runner.js'));

    // 3. Static WASM files serve with exact application/wasm MIME type
    const qgtRes = await fetch(`${baseUrl}/wasm/eshkol_qgt_ad.wasm`);
    assert.equal(qgtRes.status, 200);
    assert.equal(qgtRes.headers.get('content-type'), 'application/wasm');
    const qgtBytes = new Uint8Array(await qgtRes.arrayBuffer());
    assert.ok(qgtBytes.length > 10000);

    const qwRes = await fetch(`${baseUrl}/wasm/eshkol_quantum_witness.wasm`);
    assert.equal(qwRes.status, 200);
    assert.equal(qwRes.headers.get('content-type'), 'application/wasm');
    const qwBytes = new Uint8Array(await qwRes.arrayBuffer());
    assert.ok(qwBytes.length > 10000);

    // 4. Execute compiled Eshkol QGT forward-mode AD WASM module
    const qgtOut = await eshkolWasmRunner.runQgtAdWasm({ bytes: qgtBytes, RuntimeCtor });
    assert.equal(qgtOut.passed, true, `QGT AD WASM failed: ${JSON.stringify(qgtOut)}`);
    assert.ok(Math.abs(qgtOut.metrics.Q_uu - 1.0) < 1e-12);
    assert.ok(Math.abs(qgtOut.metrics.Q_vv - 2.25) < 1e-12);
    assert.ok(Math.abs(qgtOut.metrics.Q_uv_im - (-1.5)) < 1e-12);
    assert.ok(Math.abs(qgtOut.metrics.berryCurvatureOmegaUV - 3.0) < 1e-12);

    // 5. Execute compiled Eshkol Q0+Q1 Quantum Witness WASM module
    const qwOut = await eshkolWasmRunner.runQuantumWitnessWasm({ bytes: qwBytes, RuntimeCtor });
    assert.equal(qwOut.passed, true, `Quantum Witness WASM failed: ${JSON.stringify(qwOut)}`);
    assert.ok(qwOut.metrics.hhVsIdentityDist < 1e-12);
    assert.ok(Math.abs(qwOut.metrics.zVsIdentityDist - Math.SQRT2) < 1e-12);
    assert.equal(qwOut.metrics.controlledMinusIFidelity, 0);
    assert.equal(qwOut.metrics.bellShotsPerBasis, 1559);
    assert.equal(qwOut.metrics.bellTotalShots, 3118);
    assert.ok(Math.abs(qwOut.metrics.ghz144LowerBound95 - 0.9001118325882906) < 1e-10);

    // 6. Execute compiled Eshkol Q-Veil Policy + Zero-Lattice-SPOF + Dual-AD Side-Channel WASM module
    const qpRes = await fetch(`${baseUrl}/wasm/eshkol_qveil_policy.wasm`);
    assert.equal(qpRes.status, 200);
    assert.equal(qpRes.headers.get('content-type'), 'application/wasm');
    const qpBytes = new Uint8Array(await qpRes.arrayBuffer());
    const qpOut = await eshkolWasmRunner.runQVeilPolicyWasm({ bytes: qpBytes, RuntimeCtor });
    assert.equal(qpOut.passed, true, `Q-Veil Policy WASM failed: ${JSON.stringify(qpOut)}`);
    assert.equal(qpOut.metrics.anti_corr_3hop_pass, 1);
    assert.equal(qpOut.metrics.anti_corr_collocated_rejected, 1);
    assert.equal(qpOut.metrics.zero_lattice_spof_pass, 1);
    assert.equal(qpOut.metrics.sse_sidechannel_grad, 0);

    // 7. Execute compiled Eshkol Quantum CPTP Choi-Matrix Verifier WASM module
    const cptpRes = await fetch(`${baseUrl}/wasm/eshkol_cptp_channel.wasm`);
    assert.equal(cptpRes.status, 200);
    assert.equal(cptpRes.headers.get('content-type'), 'application/wasm');
    const cptpBytes = new Uint8Array(await cptpRes.arrayBuffer());
    const cptpOut = await eshkolWasmRunner.runCptpChannelWasm({ bytes: cptpBytes, RuntimeCtor });
    assert.equal(cptpOut.passed, true, `CPTP Channel WASM failed: ${JSON.stringify(cptpOut)}`);
    assert.equal(cptpOut.metrics.reset_cptp, 1);
    assert.equal(cptpOut.metrics.amp_damp_cptp, 1);
    assert.equal(cptpOut.metrics.transpose_rejected, 1);

    // 8. Execute compiled Eshkol Q-Veil 3-Hop Routing & DAITA Information-Theoretic Oracle WASM module
    const roRes = await fetch(`${baseUrl}/wasm/eshkol_routing_oracle.wasm`);
    assert.equal(roRes.status, 200);
    assert.equal(roRes.headers.get('content-type'), 'application/wasm');
    const roBytes = new Uint8Array(await roRes.arrayBuffer());
    const roOut = await eshkolWasmRunner.runRoutingOracleWasm({ bytes: roBytes, RuntimeCtor });
    assert.equal(roOut.passed, true, `Routing Oracle WASM failed: ${JSON.stringify(roOut)}`);
    assert.equal(roOut.metrics.d_cell_d_payload, 0);
    assert.equal(roOut.metrics.d_rate_d_burst, 0);
    assert.ok(Math.abs(roOut.metrics.path_entropy_bits - 3.0) < 1e-9);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});
