'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { loadMoonlabPqcWasm } = require('../../public/moonlab_pqc_wasm');
const { QVeilRoomClient } = require('../../public/qveil_room');

const DEFAULT_WASM_PATH = path.resolve(__dirname, '../../public/wasm/moonlab_pqc.wasm');

/**
 * Loads the 87 KB standalone Moonlab Post-Quantum WebAssembly module:
 * - NIST FIPS-203 ML-KEM-1024
 * - NIST FIPS-204 ML-DSA-87
 * - NIST IR 8545 HQC-256 (Category 5 code-based non-lattice backup KEM)
 * - NIST FIPS-202 SHA3-256
 */
async function loadQVeilPqc(wasmPathOrBytes = DEFAULT_WASM_PATH) {
  const bytes = typeof wasmPathOrBytes === 'string'
    ? new Uint8Array(fs.readFileSync(wasmPathOrBytes))
    : wasmPathOrBytes;
  return loadMoonlabPqcWasm(bytes);
}

module.exports = {
  DEFAULT_WASM_PATH,
  loadQVeilPqc,
  loadMoonlabPqcWasm,
  QVeilRoomClient,
};
