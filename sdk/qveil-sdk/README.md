# `@tsotchke/qveil-sdk`

Zero-dependency Post-Quantum Cryptography & `Q-Veil` (`QIP-01`) E2E Overlay SDK powered by Tsotchke's **87 KB standalone Moonlab WebAssembly engine**.

## Included Primitives
- **NIST FIPS-203 `ML-KEM-1024`** (1,568 B pk, 1,568 B ct, 32 B ss — bit-for-bit verified against Go `cloudflare/circl`)
- **NIST FIPS-204 `ML-DSA-87`** (2,592 B pk, 4,627 B sig)
- **NIST IR 8545 `HQC-256`** (7,245 B pk, 14,421 B ct, 32 B ss — Category 5 code-based non-lattice backup KEM)
- **NIST FIPS-202 `SHA3-256`**
- **`QVeilRoomClient`** — mutual ephemeral `X25519 + ML-KEM-1024 + Ed25519 + ML-DSA-87 + AES-256-GCM` E2E channel over zero-knowledge relays

## 5-Line Quickstart

```js
const { loadQVeilPqc } = require('@tsotchke/qveil-sdk');

(async () => {
  const pqc = await loadQVeilPqc();
  const { publicKey, secretKey } = pqc.mlkem1024Keygen();
  const { ciphertext, sharedSecret } = pqc.mlkem1024Encaps(publicKey);
  const recovered = pqc.mlkem1024Decaps(ciphertext, secretKey);
  console.log('ML-KEM-1024 match:', Buffer.from(sharedSecret).equals(Buffer.from(recovered)));

  const hqc = pqc.hqc256Keygen();
  const hqcEnc = pqc.hqc256Encaps(hqc.publicKey);
  const hqcDec = pqc.hqc256Decaps(hqcEnc.ciphertext, hqc.secretKey);
  console.log('HQC-256 match:', Buffer.from(hqcEnc.sharedSecret).equals(Buffer.from(hqcDec)));
})();
```
