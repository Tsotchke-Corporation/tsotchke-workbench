'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { runBrowserQip01SelfTest } = require('../public/qip01_browser');

test('QIP-01 Pure-Browser WebCrypto + 69 KB Moonlab WASM: mutual ephemeral handshake + SPQR ratchet + 2-hop PQ-Onion', async () => {
  const wasmBytes = new Uint8Array(fs.readFileSync(path.join(__dirname, '..', 'public', 'wasm', 'moonlab_pqc.wasm')));
  const res = await runBrowserQip01SelfTest(wasmBytes);
  assert.equal(res.passed, true, `Browser QIP-01 self-test failed: ${JSON.stringify(res)}`);
  assert.equal(res.epochAfterRatchet, 1);
  assert.equal(res.hopsTraversed, 2);
  assert.ok(res.elapsedMs < 1000, `Expected <1000ms browser QIP-01 full 2-hop PQ-onion, got ${res.elapsedMs}ms`);
});
