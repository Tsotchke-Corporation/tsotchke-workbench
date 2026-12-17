'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createWorkbenchServer } = require('../server');
const { loadMoonlabPqcWasm } = require('../public/moonlab_pqc_wasm');

test('Moonlab PQC Browser WASM (69 KB): FIPS-203 ML-KEM-1024, FIPS-204 ML-DSA-87 & FIPS-202 SHA3-256 served over HTTP', async () => {
  const srv = createWorkbenchServer();
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const res = await fetch(`${baseUrl}/wasm/moonlab_pqc.wasm`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-type'), 'application/wasm');
    const wasmBytes = new Uint8Array(await res.arrayBuffer());
    assert.ok(wasmBytes.length < 130000, `Expected compact <130KB PQC WASM, got ${wasmBytes.length}`);

    const pqc = await loadMoonlabPqcWasm(wasmBytes);

    // 1. FIPS-202 SHA3-256 bit-for-bit match against Node OpenSSL SHA3-256
    const msg = new TextEncoder().encode('QIP-01-Moonlab-WASM-Browser-PQC-Verification');
    const wasmHashHex = Buffer.from(pqc.sha3_256(msg)).toString('hex');
    const nodeHashHex = crypto.createHash('sha3-256').update(msg).digest('hex');
    assert.equal(wasmHashHex, nodeHashHex);

    // 2. FIPS-203 ML-KEM-1024 KeyGen -> Encaps -> Decaps + Implicit Rejection
    const tKem0 = performance.now();
    const kemKeys = pqc.mlkem1024Keygen();
    assert.equal(kemKeys.publicKey.length, 1568);
    assert.equal(kemKeys.secretKey.length, 3168);

    const { ciphertext, sharedSecret: ssEnc } = pqc.mlkem1024Encaps(kemKeys.publicKey);
    assert.equal(ciphertext.length, 1568);
    assert.equal(ssEnc.length, 32);

    const ssDec = pqc.mlkem1024Decaps(ciphertext, kemKeys.secretKey);
    const kemMs = performance.now() - tKem0;
    assert.deepEqual(ssDec, ssEnc);
    assert.ok(kemMs < 1000, `ML-KEM-1024 WASM round-trip took ${kemMs.toFixed(1)}ms`);

    // Implicit rejection: tampering ciphertext yields a DIFFERENT 32-byte pseudorandom secret
    const badCt = new Uint8Array(ciphertext);
    badCt[0] ^= 0xff;
    const ssBad = pqc.mlkem1024Decaps(badCt, kemKeys.secretKey);
    assert.equal(ssBad.length, 32);
    assert.notDeepEqual(ssBad, ssEnc);

    // 3. FIPS-204 ML-DSA-87 KeyGen -> Sign -> Verify + Tamper Rejection
    const tDsa0 = performance.now();
    const dsaKeys = pqc.mldsa87Keygen();
    assert.equal(dsaKeys.publicKey.length, 2592);
    assert.equal(dsaKeys.secretKey.length, 4896);

    const sig = pqc.mldsa87Sign(dsaKeys.secretKey, msg);
    assert.equal(sig.length, 4627);
    assert.equal(pqc.mldsa87Verify(dsaKeys.publicKey, msg, sig), true);
    const dsaMs = performance.now() - tDsa0;
    assert.ok(dsaMs < 2000, `ML-DSA-87 WASM round-trip took ${dsaMs.toFixed(1)}ms`);

    // Tampered message & tampered signature must fail verification
    const badMsg = new Uint8Array(msg);
    badMsg[0] ^= 0x01;
    assert.equal(pqc.mldsa87Verify(dsaKeys.publicKey, badMsg, sig), false);

    const badSig = new Uint8Array(sig);
    badSig[10] ^= 0x80;
    assert.equal(pqc.mldsa87Verify(dsaKeys.publicKey, msg, badSig), false);

    // 4. NIST IR 8545 HQC-256 (Category 5 Code-Based Non-Lattice Backup KEM) KeyGen -> Encaps -> Decaps + Implicit Rejection
    const tHqc0 = performance.now();
    const hqcKeys = pqc.hqc256Keygen();
    assert.equal(hqcKeys.publicKey.length, 7245);
    const { ciphertext: hqcCt, sharedSecret: hqcSsEnc } = pqc.hqc256Encaps(hqcKeys.publicKey);
    assert.equal(hqcCt.length, 14421);
    assert.equal(hqcSsEnc.length, 32);
    const hqcSsDec = pqc.hqc256Decaps(hqcCt, hqcKeys.secretKey);
    const hqcMs = performance.now() - tHqc0;
    assert.deepEqual(hqcSsDec, hqcSsEnc);
    assert.ok(hqcMs < 5000, `HQC-256 WASM round-trip took ${hqcMs.toFixed(1)}ms`);

    const badHqcCt = new Uint8Array(hqcCt);
    badHqcCt[0] ^= 0xff;
    const hqcSsBad = pqc.hqc256Decaps(badHqcCt, hqcKeys.secretKey);
    assert.equal(hqcSsBad.length, 32);
    assert.notDeepEqual(hqcSsBad, hqcSsEnc);

    // 5. NIST FIPS-205 SLH-DSA-SHAKE-128f (Pure Hash-Based Stateless Signature — ZERO Lattice Assumptions!)
    const slhKeys = pqc.slhdsaShake128fKeygen();
    assert.equal(slhKeys.publicKey.length, 32);
    assert.equal(slhKeys.secretKey.length, 64);
    const slhSig = pqc.slhdsaShake128fSign(slhKeys.secretKey, msg);
    assert.equal(slhSig.length, 17088);
    assert.equal(pqc.slhdsaShake128fVerify(slhKeys.publicKey, msg, slhSig), true);
    assert.equal(pqc.slhdsaShake128fVerify(slhKeys.publicKey, badMsg, slhSig), false);
    const badSlhSig = new Uint8Array(slhSig);
    badSlhSig[0] ^= 0x01;
    assert.equal(pqc.slhdsaShake128fVerify(slhKeys.publicKey, msg, badSlhSig), false);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});
