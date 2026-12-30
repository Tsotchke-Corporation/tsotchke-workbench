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
    // Real-lane numeric modules compiled by Eshkol LLVM->WASM declare unused runtime
    // symbols (e.g. complex/taylor branches) in their import table even when never called.
    if (imps && imps.env) {
      const wasmMod = await WebAssembly.compile(bytes);
      for (const imp of WebAssembly.Module.imports(wasmMod)) {
        if (imp.module === 'env' && imp.kind === 'function' && typeof imps.env[imp.name] !== 'function') {
          imps.env[imp.name] = () => {
            throw new Error(`Unexpected call to unlinked Eshkol WASM symbol env.${imp.name}`);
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
      stdout: lines.join('\n'),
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

  async function runQVeilPolicyWasm(opts) {
    const options = opts || {};
    const bytes = options.bytes || await fetchWasmBytes(options.url || '/wasm/eshkol_qveil_policy.wasm');
    const out = await executeEshkolWasmBytes(bytes, options.RuntimeCtor, options.consoleObj);
    const nums = out.lines.map((x) => Number(x));
    const parsed = {
      anti_corr_3hop_pass: nums[0],
      anti_corr_collocated_rejected: nums[1],
      surviving_kem_bits_no_lattice: nums[2],
      surviving_sig_bits_no_lattice: nums[3],
      zero_lattice_spof_pass: nums[4],
      sse_wire_len_diff: nums[5],
      sse_sidechannel_grad: nums[6],
    };
    return {
      engine: 'Eshkol v1.4.0 LLVM->WASM (Q-Veil Anti-Corr + Zero-Lattice-SPOF + Dual-AD Side-Channel)',
      module: 'eshkol_qveil_policy.wasm',
      executionLocation: 'browser_client_local_zero_server',
      elapsedMs: out.elapsedMs,
      metrics: parsed,
      passed:
        parsed.anti_corr_3hop_pass === 1 &&
        parsed.anti_corr_collocated_rejected === 1 &&
        parsed.surviving_kem_bits_no_lattice >= 256 &&
        parsed.surviving_sig_bits_no_lattice >= 128 &&
        parsed.zero_lattice_spof_pass === 1 &&
        Math.abs(parsed.sse_wire_len_diff) < 1e-12 &&
        Math.abs(parsed.sse_sidechannel_grad) < 1e-12,
      raw: out.lines,
    };
  }

  async function runCptpChannelWasm(opts) {
    const options = opts || {};
    const bytes = options.bytes || await fetchWasmBytes(options.url || '/wasm/eshkol_cptp_channel.wasm');
    const out = await executeEshkolWasmBytes(bytes, options.RuntimeCtor, options.consoleObj);
    const nums = out.lines.map((x) => Number(x));
    const parsed = {
      reset_tp_defect: nums[0],
      reset_cptp: nums[1],
      amp_damp_tp_defect: nums[2],
      amp_damp_choi_trace: nums[3],
      amp_damp_cptp: nums[4],
      transpose_min_eig: nums[5],
      transpose_rejected: nums[6],
    };
    return {
      engine: 'Eshkol v1.4.0 LLVM->WASM (Quantum CPTP Choi-Matrix Verifier)',
      module: 'eshkol_cptp_channel.wasm',
      executionLocation: 'browser_client_local_zero_server',
      elapsedMs: out.elapsedMs,
      metrics: parsed,
      passed:
        parsed.reset_tp_defect < 1e-12 &&
        parsed.reset_cptp === 1 &&
        parsed.amp_damp_tp_defect < 1e-12 &&
        Math.abs(parsed.amp_damp_choi_trace - 2.0) < 1e-12 &&
        parsed.amp_damp_cptp === 1 &&
        Math.abs(parsed.transpose_min_eig - (-1.0)) < 1e-12 &&
        parsed.transpose_rejected === 1,
      raw: out.lines,
    };
  }

  async function runRoutingOracleWasm(opts) {
    const options = opts || {};
    const bytes = options.bytes || await fetchWasmBytes(options.url || '/wasm/eshkol_routing_oracle.wasm');
    const out = await executeEshkolWasmBytes(bytes, options.RuntimeCtor, options.consoleObj);
    const nums = out.lines.map((x) => Number(x));
    const kv = {
      d_cell_d_payload: nums[0],
      d_rate_d_burst: nums[1],
      path_entropy_bits: nums[2],
      cell_4096_zero_leak: nums[3],
      daita_zero_leak: nums[4],
      routing_3hop_anticorr: nums[5],
      all_pass: nums[6],
    };
    const passed =
      Math.abs(kv.d_cell_d_payload) < 1e-12 &&
      Math.abs(kv.d_rate_d_burst) < 1e-12 &&
      Math.abs(kv.path_entropy_bits - 3.0) < 1e-9 &&
      kv.cell_4096_zero_leak === 1 &&
      kv.daita_zero_leak === 1 &&
      kv.routing_3hop_anticorr === 1 &&
      kv.all_pass === 1;
    return {
      engine: 'Eshkol v1.4.0 LLVM->WASM (Q-Veil 3-Hop Routing & DAITA Information-Theoretic Oracle)',
      module: 'eshkol_routing_oracle.wasm',
      executionLocation: 'browser_client_local_zero_server',
      elapsedMs: out.elapsedMs,
      metrics: kv,
      passed,
      raw: out.lines,
    };
  }

  async function runQVeilAuthStreamWasm(opts) {
    const options = opts || {};
    const bytes = options.bytes || await fetchWasmBytes(options.url || '/wasm/eshkol_qveil_auth_stream.wasm');
    const out = await executeEshkolWasmBytes(bytes, options.RuntimeCtor, options.consoleObj);
    const nums = out.lines.map((x) => Number(x));
    const metrics = {
      room_policy_pass: nums[0],
      chunk_policy_pass: nums[1],
      ratchet_policy_pass: nums[2],
      all_pass: nums[3],
    };
    const passed =
      metrics.room_policy_pass === 1 &&
      metrics.chunk_policy_pass === 1 &&
      metrics.ratchet_policy_pass === 1 &&
      metrics.all_pass === 1;
    return {
      engine: 'Eshkol v1.4.0 LLVM->WASM (Q-Veil 1-to-1 Authorized-Stream Policy Verifier)',
      module: 'eshkol_qveil_auth_stream.wasm',
      executionLocation: 'browser_client_local_zero_server',
      elapsedMs: out.elapsedMs,
      metrics,
      passed,
      raw: out.lines,
    };
  }

  return {
    executeEshkolWasmBytes,
    runQgtAdWasm,
    runQuantumWitnessWasm,
    runQVeilPolicyWasm,
    runCptpChannelWasm,
    runRoutingOracleWasm,
    runQVeilAuthStreamWasm,
  };
});
