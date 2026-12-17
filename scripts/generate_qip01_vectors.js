'use strict';

/**
 * Generates deterministic bit-exact QIP-01 wire test vectors from Moonlab's 69 KB
 * FIPS-203 ML-KEM-1024 + FIPS-204 ML-DSA-87 + FIPS-202 SHA3-256 WASM module.
 *
 * Any independent implementation (C, Go, Rust, Python, JS) can verify byte-for-byte
 * conformance against vectors/qip01_test_vectors.json.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { loadMoonlabPqcWasm } = require('../public/moonlab_pqc_wasm');

function detBytes(label, len) {
  let out = Buffer.alloc(0);
  let i = 0;
  while (out.length < len) {
    out = Buffer.concat([out, crypto.createHash('sha3-256').update(`${label}:${i}`).digest()]);
    i += 1;
  }
  return new Uint8Array(out.subarray(0, len));
}

function hex(u8) {
  return Buffer.from(u8).toString('hex');
}

(async () => {
  const wasmPath = path.join(__dirname, '..', 'public', 'wasm', 'moonlab_pqc.wasm');
  const wasmBytes = new Uint8Array(fs.readFileSync(wasmPath));
  const pqc = await loadMoonlabPqcWasm(wasmBytes);

  const msg = new TextEncoder().encode('QIP-01-DETERMINISTIC-TEST-VECTOR-V1');
  const d = detBytes('qip01-mlkem-d', 32);
  const z = detBytes('qip01-mlkem-z', 32);
  const m = detBytes('qip01-mlkem-m', 32);
  const xi = detBytes('qip01-mldsa-xi', 32);
  const rnd = detBytes('qip01-mldsa-rnd', 32);

  const kem = pqc.mlkem1024Keygen(d, z);
  const enc = pqc.mlkem1024Encaps(kem.publicKey, m);
  const decSs = pqc.mlkem1024Decaps(enc.ciphertext, kem.secretKey);
  if (hex(decSs) !== hex(enc.sharedSecret)) throw new Error('ML-KEM-1024 vector self-check failed');

  const dsa = pqc.mldsa87Keygen(xi);
  const sig = pqc.mldsa87Sign(dsa.secretKey, msg, rnd);
  if (!pqc.mldsa87Verify(dsa.publicKey, msg, sig)) throw new Error('ML-DSA-87 vector self-check failed');

  const vectors = {
    schema: 'qip01.wire-test-vectors.v1',
    wasmModuleSha256: crypto.createHash('sha256').update(wasmBytes).digest('hex'),
    sha3_256: {
      inputUtf8: 'QIP-01-DETERMINISTIC-TEST-VECTOR-V1',
      digestHex: hex(pqc.sha3_256(msg)),
    },
    mlkem1024: {
      dHex: hex(d),
      zHex: hex(z),
      mHex: hex(m),
      publicKeyBytes: kem.publicKey.length,
      publicKeySha256: crypto.createHash('sha256').update(kem.publicKey).digest('hex'),
      secretKeyBytes: kem.secretKey.length,
      ciphertextBytes: enc.ciphertext.length,
      ciphertextSha256: crypto.createHash('sha256').update(enc.ciphertext).digest('hex'),
      sharedSecretHex: hex(enc.sharedSecret),
    },
    mldsa87: {
      xiHex: hex(xi),
      rndHex: hex(rnd),
      messageUtf8: 'QIP-01-DETERMINISTIC-TEST-VECTOR-V1',
      publicKeyBytes: dsa.publicKey.length,
      publicKeySha256: crypto.createHash('sha256').update(dsa.publicKey).digest('hex'),
      secretKeyBytes: dsa.secretKey.length,
      signatureBytes: sig.length,
      signatureSha256: crypto.createHash('sha256').update(sig).digest('hex'),
      verified: true,
    },
  };

  const outPath = path.join(__dirname, '..', 'vectors', 'qip01_test_vectors.json');
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(vectors, null, 2) + '\n');
  console.log(`Wrote deterministic QIP-01 vectors to ${outPath}`);
})();
