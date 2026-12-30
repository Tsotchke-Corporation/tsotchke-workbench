/* global crypto */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.MoonlabPqcWasm = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const MLKEM1024_PK_BYTES = 1568;
  const MLKEM1024_SK_BYTES = 3168;
  const MLKEM1024_CT_BYTES = 1568;
  const MLKEM1024_SS_BYTES = 32;

  const MLDSA87_PK_BYTES = 2592;
  const MLDSA87_SK_BYTES = 4896;
  const MLDSA87_SIG_BYTES = 4627;

  function randomBytes(n) {
    const out = new Uint8Array(n);
    if (typeof globalThis !== 'undefined' && globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
      globalThis.crypto.getRandomValues(out);
      return out;
    }
    throw new Error('WebCrypto crypto.getRandomValues is required for MoonlabPqcWasm entropy');
  }

  async function loadMoonlabPqcWasm(source) {
    let bytes;
    if (source instanceof Uint8Array || (typeof Buffer !== 'undefined' && Buffer.isBuffer(source))) {
      bytes = source;
    } else {
      const url = typeof source === 'string' ? source : '/wasm/moonlab_pqc.wasm';
      const res = await fetch(url);
      if (!res.ok) throw new Error(`Failed to fetch ${url}: HTTP ${res.status}`);
      bytes = new Uint8Array(await res.arrayBuffer());
    }

    const { instance } = await WebAssembly.instantiate(bytes, {
      env: {
        emscripten_notify_memory_growth: () => {},
      },
    });
    const ex = instance.exports;
    if (typeof ex._initialize === 'function') ex._initialize();

    function mem() {
      return new Uint8Array(ex.memory.buffer);
    }

    function allocCopy(u8) {
      const ptr = ex.wasm_alloc(Math.max(1, u8.length));
      if (!ptr) throw new Error('WASM allocation failed');
      mem().set(u8, ptr);
      return ptr;
    }

    function allocZero(len) {
      const ptr = ex.wasm_alloc(Math.max(1, len));
      if (!ptr) throw new Error('WASM allocation failed');
      mem().fill(0, ptr, ptr + len);
      return ptr;
    }

    function freeZero(ptr, len) {
      if (!ptr) return;
      if (len > 0) mem().fill(0, ptr, ptr + len);
      ex.wasm_free(ptr);
    }

    function readCopy(ptr, len) {
      return new Uint8Array(ex.memory.buffer.slice(ptr, ptr + len));
    }

    function mlkem1024Keygen(dOpt, zOpt) {
      const d = dOpt || randomBytes(32);
      const z = zOpt || randomBytes(32);
      const ekPtr = allocZero(MLKEM1024_PK_BYTES);
      const dkPtr = allocZero(MLKEM1024_SK_BYTES);
      const dPtr = allocCopy(d);
      const zPtr = allocCopy(z);
      try {
        const rc = ex.wasm_mlkem1024_keygen(ekPtr, dkPtr, dPtr, zPtr);
        if (rc !== 0) throw new Error(`ML-KEM-1024 keygen failed (rc=${rc})`);
        return {
          publicKey: readCopy(ekPtr, MLKEM1024_PK_BYTES),
          secretKey: readCopy(dkPtr, MLKEM1024_SK_BYTES),
        };
      } finally {
        freeZero(ekPtr, MLKEM1024_PK_BYTES);
        freeZero(dkPtr, MLKEM1024_SK_BYTES);
        freeZero(dPtr, 32);
        freeZero(zPtr, 32);
      }
    }

    function mlkem1024Encaps(publicKey, mOpt) {
      if (!(publicKey instanceof Uint8Array) || publicKey.length !== MLKEM1024_PK_BYTES) {
        throw new Error(`ML-KEM-1024 publicKey must be ${MLKEM1024_PK_BYTES} bytes`);
      }
      const m = mOpt || randomBytes(32);
      const ctPtr = allocZero(MLKEM1024_CT_BYTES);
      const ssPtr = allocZero(MLKEM1024_SS_BYTES);
      const ekPtr = allocCopy(publicKey);
      const mPtr = allocCopy(m);
      try {
        const rc = ex.wasm_mlkem1024_encaps(ctPtr, ssPtr, ekPtr, mPtr);
        if (rc !== 0) throw new Error(`ML-KEM-1024 encaps failed (rc=${rc})`);
        return {
          ciphertext: readCopy(ctPtr, MLKEM1024_CT_BYTES),
          sharedSecret: readCopy(ssPtr, MLKEM1024_SS_BYTES),
        };
      } finally {
        freeZero(ctPtr, MLKEM1024_CT_BYTES);
        freeZero(ssPtr, MLKEM1024_SS_BYTES);
        freeZero(ekPtr, MLKEM1024_PK_BYTES);
        freeZero(mPtr, 32);
      }
    }

    function mlkem1024Decaps(ciphertext, secretKey) {
      if (!(ciphertext instanceof Uint8Array) || ciphertext.length !== MLKEM1024_CT_BYTES) {
        throw new Error(`ML-KEM-1024 ciphertext must be ${MLKEM1024_CT_BYTES} bytes`);
      }
      if (!(secretKey instanceof Uint8Array) || secretKey.length !== MLKEM1024_SK_BYTES) {
        throw new Error(`ML-KEM-1024 secretKey must be ${MLKEM1024_SK_BYTES} bytes`);
      }
      const ssPtr = allocZero(MLKEM1024_SS_BYTES);
      const ctPtr = allocCopy(ciphertext);
      const dkPtr = allocCopy(secretKey);
      try {
        const rc = ex.wasm_mlkem1024_decaps(ssPtr, ctPtr, dkPtr);
        if (rc !== 0) throw new Error(`ML-KEM-1024 decaps failed (rc=${rc})`);
        return readCopy(ssPtr, MLKEM1024_SS_BYTES);
      } finally {
        freeZero(ssPtr, MLKEM1024_SS_BYTES);
        freeZero(ctPtr, MLKEM1024_CT_BYTES);
        freeZero(dkPtr, MLKEM1024_SK_BYTES);
      }
    }

    function mldsa87Keygen(xiOpt) {
      const xi = xiOpt || randomBytes(32);
      const xiPtr = allocCopy(xi);
      const pkPtr = allocZero(MLDSA87_PK_BYTES);
      const skPtr = allocZero(MLDSA87_SK_BYTES);
      try {
        const rc = ex.wasm_mldsa87_keygen(xiPtr, pkPtr, skPtr);
        if (rc !== 0) throw new Error(`ML-DSA-87 keygen failed (rc=${rc})`);
        return {
          publicKey: readCopy(pkPtr, MLDSA87_PK_BYTES),
          secretKey: readCopy(skPtr, MLDSA87_SK_BYTES),
        };
      } finally {
        freeZero(xiPtr, 32);
        freeZero(pkPtr, MLDSA87_PK_BYTES);
        freeZero(skPtr, MLDSA87_SK_BYTES);
      }
    }

    function mldsa87Sign(secretKey, msgBytes, rndOpt) {
      if (!(secretKey instanceof Uint8Array) || secretKey.length !== MLDSA87_SK_BYTES) {
        throw new Error(`ML-DSA-87 secretKey must be ${MLDSA87_SK_BYTES} bytes`);
      }
      const msg = msgBytes instanceof Uint8Array ? msgBytes : new TextEncoder().encode(String(msgBytes));
      const rnd = rndOpt || randomBytes(32);
      const skPtr = allocCopy(secretKey);
      const msgPtr = allocCopy(msg);
      const rndPtr = allocCopy(rnd);
      const sigPtr = allocZero(MLDSA87_SIG_BYTES);
      try {
        const rc = ex.wasm_mldsa87_sign(skPtr, msgPtr, msg.length, rndPtr, sigPtr);
        if (rc !== 0) throw new Error(`ML-DSA-87 sign failed (rc=${rc})`);
        return readCopy(sigPtr, MLDSA87_SIG_BYTES);
      } finally {
        freeZero(skPtr, MLDSA87_SK_BYTES);
        freeZero(msgPtr, msg.length);
        freeZero(rndPtr, 32);
        freeZero(sigPtr, MLDSA87_SIG_BYTES);
      }
    }

    function mldsa87Verify(publicKey, msgBytes, signature) {
      if (!(publicKey instanceof Uint8Array) || publicKey.length !== MLDSA87_PK_BYTES) return false;
      if (!(signature instanceof Uint8Array) || signature.length !== MLDSA87_SIG_BYTES) return false;
      const msg = msgBytes instanceof Uint8Array ? msgBytes : new TextEncoder().encode(String(msgBytes));
      const pkPtr = allocCopy(publicKey);
      const msgPtr = allocCopy(msg);
      const sigPtr = allocCopy(signature);
      try {
        return ex.wasm_mldsa87_verify(pkPtr, msgPtr, msg.length, sigPtr) === 1;
      } finally {
        freeZero(pkPtr, MLDSA87_PK_BYTES);
        freeZero(msgPtr, msg.length);
        freeZero(sigPtr, MLDSA87_SIG_BYTES);
      }
    }

    function sha3_256(msgBytes) {
      const msg = msgBytes instanceof Uint8Array ? msgBytes : new TextEncoder().encode(String(msgBytes));
      const outPtr = allocZero(32);
      const inPtr = allocCopy(msg);
      try {
        ex.wasm_sha3_256(outPtr, inPtr, msg.length);
        return readCopy(outPtr, 32);
      } finally {
        freeZero(outPtr, 32);
        freeZero(inPtr, msg.length);
      }
    }

    const HQC256_PK_BYTES = 7245;
    const HQC256_CT_BYTES = 14421;
    const HQC256_SS_BYTES = 32;
    const HQC256_SK_BYTES = typeof ex.wasm_hqc256_sk_size === 'function' ? Number(ex.wasm_hqc256_sk_size()) : 14488;

    function hqc256Keygen(seed40Opt) {
      const seed = seed40Opt || randomBytes(40);
      if (!(seed instanceof Uint8Array) || seed.length !== 40) {
        throw new Error('HQC-256 keygen seed must be 40 bytes');
      }
      const seedPtr = allocCopy(seed);
      const pkPtr = allocZero(HQC256_PK_BYTES);
      const skPtr = allocZero(HQC256_SK_BYTES);
      try {
        const rc = ex.wasm_hqc256_keygen(seedPtr, pkPtr, skPtr);
        if (rc !== 0) throw new Error(`HQC-256 keygen failed (rc=${rc})`);
        return {
          publicKey: readCopy(pkPtr, HQC256_PK_BYTES),
          secretKey: readCopy(skPtr, HQC256_SK_BYTES),
        };
      } finally {
        freeZero(seedPtr, 40);
        freeZero(pkPtr, HQC256_PK_BYTES);
        freeZero(skPtr, HQC256_SK_BYTES);
      }
    }

    function hqc256Encaps(publicKey, coins48Opt) {
      if (!(publicKey instanceof Uint8Array) || publicKey.length !== HQC256_PK_BYTES) {
        throw new Error(`HQC-256 publicKey must be ${HQC256_PK_BYTES} bytes`);
      }
      const coins = coins48Opt || randomBytes(48);
      if (!(coins instanceof Uint8Array) || coins.length !== 48) {
        throw new Error('HQC-256 encaps coins must be 48 bytes');
      }
      const pkPtr = allocCopy(publicKey);
      const coinsPtr = allocCopy(coins);
      const ctPtr = allocZero(HQC256_CT_BYTES);
      const ssPtr = allocZero(HQC256_SS_BYTES);
      try {
        const rc = ex.wasm_hqc256_encaps(pkPtr, coinsPtr, ctPtr, ssPtr);
        if (rc !== 0) throw new Error(`HQC-256 encaps failed (rc=${rc})`);
        return {
          ciphertext: readCopy(ctPtr, HQC256_CT_BYTES),
          sharedSecret: readCopy(ssPtr, HQC256_SS_BYTES),
        };
      } finally {
        freeZero(pkPtr, HQC256_PK_BYTES);
        freeZero(coinsPtr, 48);
        freeZero(ctPtr, HQC256_CT_BYTES);
        freeZero(ssPtr, HQC256_SS_BYTES);
      }
    }

    function hqc256Decaps(ciphertext, secretKey) {
      if (!(ciphertext instanceof Uint8Array) || ciphertext.length !== HQC256_CT_BYTES) {
        throw new Error(`HQC-256 ciphertext must be ${HQC256_CT_BYTES} bytes`);
      }
      if (!(secretKey instanceof Uint8Array) || secretKey.length !== HQC256_SK_BYTES) {
        throw new Error(`HQC-256 secretKey must be ${HQC256_SK_BYTES} bytes`);
      }
      const skPtr = allocCopy(secretKey);
      const ctPtr = allocCopy(ciphertext);
      const ssPtr = allocZero(HQC256_SS_BYTES);
      try {
        const rc = ex.wasm_hqc256_decaps(skPtr, ctPtr, ssPtr);
        if (rc !== 0) throw new Error(`HQC-256 decaps failed (rc=${rc})`);
        return readCopy(ssPtr, HQC256_SS_BYTES);
      } finally {
        freeZero(skPtr, HQC256_SK_BYTES);
        freeZero(ctPtr, HQC256_CT_BYTES);
        freeZero(ssPtr, HQC256_SS_BYTES);
      }
    }

    const SLHDSA_128F_PK_BYTES = 32;
    const SLHDSA_128F_SK_BYTES = 64;
    const SLHDSA_128F_SIG_BYTES = 17088;

    function slhdsaShake128fKeygen(seed48Opt) {
      const seed = seed48Opt || randomBytes(48);
      if (!(seed instanceof Uint8Array) || seed.length !== 48) {
        throw new Error('SLH-DSA-SHAKE-128f seed must be 48 bytes');
      }
      const seedPtr = allocCopy(seed);
      const pkPtr = allocZero(SLHDSA_128F_PK_BYTES);
      const skPtr = allocZero(SLHDSA_128F_SK_BYTES);
      try {
        const rc = ex.wasm_slhdsa_shake128f_keygen(seedPtr, pkPtr, skPtr);
        if (rc !== 0) throw new Error(`SLH-DSA-SHAKE-128f keygen failed (rc=${rc})`);
        return {
          publicKey: readCopy(pkPtr, SLHDSA_128F_PK_BYTES),
          secretKey: readCopy(skPtr, SLHDSA_128F_SK_BYTES),
        };
      } finally {
        freeZero(seedPtr, 48);
        freeZero(pkPtr, SLHDSA_128F_PK_BYTES);
        freeZero(skPtr, SLHDSA_128F_SK_BYTES);
      }
    }

    function slhdsaShake128fSign(secretKey, msgBytes) {
      if (!(secretKey instanceof Uint8Array) || secretKey.length !== SLHDSA_128F_SK_BYTES) {
        throw new Error(`SLH-DSA-SHAKE-128f secretKey must be ${SLHDSA_128F_SK_BYTES} bytes`);
      }
      const msg = msgBytes instanceof Uint8Array ? msgBytes : new TextEncoder().encode(String(msgBytes));
      const skPtr = allocCopy(secretKey);
      const msgPtr = allocCopy(msg);
      const sigPtr = allocZero(SLHDSA_128F_SIG_BYTES);
      try {
        const rc = ex.wasm_slhdsa_shake128f_sign(skPtr, msgPtr, msg.length, sigPtr);
        if (rc !== 0) throw new Error(`SLH-DSA-SHAKE-128f sign failed (rc=${rc})`);
        return readCopy(sigPtr, SLHDSA_128F_SIG_BYTES);
      } finally {
        freeZero(skPtr, SLHDSA_128F_SK_BYTES);
        freeZero(msgPtr, msg.length);
        freeZero(sigPtr, SLHDSA_128F_SIG_BYTES);
      }
    }

    function slhdsaShake128fVerify(publicKey, msgBytes, signature) {
      if (!(publicKey instanceof Uint8Array) || publicKey.length !== SLHDSA_128F_PK_BYTES) return false;
      if (!(signature instanceof Uint8Array) || signature.length !== SLHDSA_128F_SIG_BYTES) return false;
      const msg = msgBytes instanceof Uint8Array ? msgBytes : new TextEncoder().encode(String(msgBytes));
      const pkPtr = allocCopy(publicKey);
      const msgPtr = allocCopy(msg);
      const sigPtr = allocCopy(signature);
      try {
        return ex.wasm_slhdsa_shake128f_verify(pkPtr, msgPtr, msg.length, sigPtr) === 1;
      } finally {
        freeZero(pkPtr, SLHDSA_128F_PK_BYTES);
        freeZero(msgPtr, msg.length);
        freeZero(sigPtr, SLHDSA_128F_SIG_BYTES);
      }
    }

    return {
      sizes: {
        MLKEM1024_PK_BYTES,
        MLKEM1024_SK_BYTES,
        MLKEM1024_CT_BYTES,
        MLKEM1024_SS_BYTES,
        MLDSA87_PK_BYTES,
        MLDSA87_SK_BYTES,
        MLDSA87_SIG_BYTES,
        HQC256_PK_BYTES,
        HQC256_SK_BYTES,
        HQC256_CT_BYTES,
        HQC256_SS_BYTES,
        SLHDSA_128F_PK_BYTES,
        SLHDSA_128F_SK_BYTES,
        SLHDSA_128F_SIG_BYTES,
      },
      mlkem1024Keygen,
      mlkem1024Encaps,
      mlkem1024Decaps,
      mldsa87Keygen,
      mldsa87Sign,
      mldsa87Verify,
      sha3_256,
      hqc256Keygen,
      hqc256Encaps,
      hqc256Decaps,
      slhdsaShake128fKeygen,
      slhdsaShake128fSign,
      slhdsaShake128fVerify,
    };
  }

  return { loadMoonlabPqcWasm };
});
