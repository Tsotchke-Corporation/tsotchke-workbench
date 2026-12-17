/* global EshkolRuntime */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.TsotchkeEshkolWasm = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const moduleByteCache = new Map();

  function getRuntimeCtor() {
    if (typeof EshkolRuntime !== 'undefined') return EshkolRuntime;
    if (typeof globalThis !== 'undefined' && globalThis.EshkolRuntime) return globalThis.EshkolRuntime;
    throw new Error('EshkolRuntime is not loaded. Ensure /vendor/eshkol-runtime.js is included first.');
  }

  async function fetchWasmBytes(url) {
    if (moduleByteCache.has(url)) return moduleByteCache.get(url);
    const res = await fetch(url);
    if (!res.ok) throw new Error(`Failed to fetch Eshkol WASM module ${url}: HTTP ${res.status}`);
    const bytes = new Uint8Array(await res.arrayBuffer());
    moduleByteCache.set(url, bytes);
    return bytes;
  }

  async function executeEshkolWasmBytes(bytes, RuntimeCtor, consoleObj) {
    const Ctor = RuntimeCtor || getRuntimeCtor();
    const targetConsole = consoleObj || console;
    const t0 = typeof performance !== 'undefined' && performance.now ? performance.now() : Date.now();
    const lines = [];
    const rt = new Ctor();

    rt.prepareWasm(bytes);
    const imps = rt.createImports();
    // Real-lane numeric modules compiled by Eshkol LLVM->WASM declare complex-branch
    // symbols in their import table even when never called on real inputs.
    if (imps && imps.env) {
      for (const sym of ['eshkol_complex_cos', 'eshkol_complex_sin', 'eshkol_complex_log']) {
        if (!imps.env[sym]) {
          imps.env[sym] = () => {
            throw new Error(`Unexpected complex-lane call to ${sym} in real-lane Eshkol WASM verifier`);
          };
        }
      }
    }

    const { instance } = await WebAssembly.instantiate(bytes, imps);
    rt.setInstance(instance);
    if (typeof instance.exports.main !== 'function') {
      throw new Error('Eshkol WASM module does not export main()');
    }

    const origLog = targetConsole.log;
    targetConsole.log = (...args) => {
      const s = args.map((a) => String(a)).join(' ').trim();
      if (s) {
        for (const part of s.split(/\r?\n/)) {
          const trimmed = part.trim();
          if (trimmed) lines.push(trimmed);
        }
      }
    };
    try {
      instance.exports.main(0, 0);
    } finally {
      targetConsole.log = origLog;
    }

    const t1 = typeof performance !== 'undefined' && performance.now ? performance.now() : Date.now();
    return {
      elapsedMs: Number((t1 - t0).toFixed(2)),
      lines,
    };
  }

  async function runQgtAdWasm(opts) {
    const options = opts || {};
    const bytes = options.bytes || await fetchWasmBytes(options.url || '/wasm/eshkol_qgt_ad.wasm');
    const out = await executeEshkolWasmBytes(bytes, options.RuntimeCtor, options.consoleObj);
    const nums = out.lines.map((x) => Number(x));
    return {
      engine: 'Eshkol v1.4.0 LLVM->WASM (Client-Side Forward-Mode Dual AD)',
      module: 'eshkol_qgt_ad.wasm',
      executionLocation: 'browser_client_local_zero_server',
      elapsedMs: out.elapsedMs,
      metrics: {
        Q_uu: nums[0],
        Q_vv: nums[1],
        Q_uv_re: nums[2],
        Q_uv_im: nums[3],
        berryCurvatureOmegaUV: nums[4],
      },
      passed:
        Math.abs(nums[0] - 1.0) < 1e-12 &&
        Math.abs(nums[1] - 2.25) < 1e-12 &&
        Math.abs(nums[2]) < 1e-12 &&
        Math.abs(nums[3] - (-1.5)) < 1e-12 &&
        Math.abs(nums[4] - 3.0) < 1e-12,
      raw: out.lines,
    };
  }

  async function runQuantumWitnessWasm(opts) {
    const options = opts || {};
    const bytes = options.bytes || await fetchWasmBytes(options.url || '/wasm/eshkol_quantum_witness.wasm');
    const out = await executeEshkolWasmBytes(bytes, options.RuntimeCtor, options.consoleObj);
    const nums = out.lines.map((x) => Number(x));
    return {
      engine: 'Eshkol v1.4.0 LLVM->WASM (Client-Side Q0+Q1 Verifier)',
      module: 'eshkol_quantum_witness.wasm',
      executionLocation: 'browser_client_local_zero_server',
      elapsedMs: out.elapsedMs,
      metrics: {
        hhVsIdentityDist: nums[0],
        zVsIdentityDist: nums[1],
        controlledMinusIFidelity: nums[2],
        bellShotsPerBasis: nums[3],
        bellTotalShots: nums[4],
        ghz144LowerBound95: nums[5],
      },
      passed:
        nums[0] < 1e-12 &&
        Math.abs(nums[1] - Math.SQRT2) < 1e-12 &&
        Math.abs(nums[2]) < 1e-12 &&
        nums[3] === 1559 &&
        nums[4] === 3118 &&
        Math.abs(nums[5] - 0.9001118325882906) < 1e-10,
      raw: out.lines,
    };
  }

  return {
    executeEshkolWasmBytes,
    runQgtAdWasm,
    runQuantumWitnessWasm,
  };
});
