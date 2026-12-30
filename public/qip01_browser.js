/* global crypto, MoonlabPqcWasm */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.Qip01Browser = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const PROTOCOL_ID = 'QIP-01/BROWSER-WASM-PQ-XX-V1';

  function subtle() {
    if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle) {
      return globalThis.crypto.subtle;
    }
    throw new Error('WebCrypto crypto.subtle is required for Qip01Browser');
  }

  function randomBytes(n) {
    const out = new Uint8Array(n);
    globalThis.crypto.getRandomValues(out);
    return out;
  }

  function concatBytes(...arrs) {
    let total = 0;
    for (const a of arrs) total += a.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const a of arrs) {
      out.set(a, off);
      off += a.length;
    }
    return out;
  }

  function toHex(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, '0');
    return s;
  }

  function toB64(u8) {
    if (typeof Buffer !== 'undefined') return Buffer.from(u8).toString('base64');
    const parts = [];
    for (let i = 0; i < u8.length; i += 0x8000) {
      parts.push(String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)));
    }
    return btoa(parts.join(''));
  }

  function fromB64(b64) {
    if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(b64, 'base64'));
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function encUtf8(str) {
    return new TextEncoder().encode(str);
  }

  function decUtf8(u8) {
    return new TextDecoder().decode(u8);
  }

  // RFC 2104 HMAC-SHA3-256 built directly over Moonlab WASM FIPS-202 SHA3-256 (rate = 136 bytes)
  function hmacSha3_256(pqc, keyBytes, dataBytes) {
    const blockSize = 136;
    const k = keyBytes.length > blockSize ? pqc.sha3_256(keyBytes) : keyBytes;
    const keyPad = new Uint8Array(blockSize);
    keyPad.set(k, 0);
    const iPad = new Uint8Array(blockSize);
    const oPad = new Uint8Array(blockSize);
    for (let i = 0; i < blockSize; i++) {
      iPad[i] = keyPad[i] ^ 0x36;
      oPad[i] = keyPad[i] ^ 0x5c;
    }
    const inner = pqc.sha3_256(concatBytes(iPad, dataBytes));
    return pqc.sha3_256(concatBytes(oPad, inner));
  }

  function hkdfSha3_256(pqc, ikm, salt, infoStr, len = 32) {
    const prk = hmacSha3_256(pqc, salt, ikm);
    const info = encUtf8(infoStr);
    let out = new Uint8Array(0);
    let prev = new Uint8Array(0);
    let counter = 1;
    while (out.length < len) {
      prev = hmacSha3_256(pqc, prk, concatBytes(prev, info, new Uint8Array([counter])));
      out = concatBytes(out, prev);
      counter += 1;
    }
    return out.slice(0, len);
  }

  // Pure-JS RFC 7748 X25519 fallback for browsers (e.g. macOS Safari / WebKit)
  // where WebCrypto X25519 throws NotSupportedError.
  const X25519_P = (1n << 255n) - 19n;
  const X25519_A24 = 121665n;

  function x25519Mod(a) {
    const r = a % X25519_P;
    return r >= 0n ? r : r + X25519_P;
  }

  function x25519Pow(base, exp) {
    let result = 1n;
    let b = x25519Mod(base);
    let e = exp;
    while (e > 0n) {
      if (e & 1n) result = (result * b) % X25519_P;
      b = (b * b) % X25519_P;
      e >>= 1n;
    }
    return result;
  }

  function x25519DecodeLE(bytes) {
    let v = 0n;
    for (let i = 31; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]);
    return v;
  }

  function x25519EncodeLE(v) {
    const out = new Uint8Array(32);
    let x = x25519Mod(v);
    for (let i = 0; i < 32; i++) {
      out[i] = Number(x & 0xffn);
      x >>= 8n;
    }
    return out;
  }

  function x25519ScalarMult(scalarBytes, uBytes) {
    const kArr = new Uint8Array(scalarBytes);
    kArr[0] &= 248;
    kArr[31] &= 127;
    kArr[31] |= 64;
    const k = x25519DecodeLE(kArr);

    const uArr = new Uint8Array(uBytes);
    uArr[31] &= 127;
    const u = x25519Mod(x25519DecodeLE(uArr));

    let x1 = u;
    let x2 = 1n;
    let z2 = 0n;
    let x3 = u;
    let z3 = 1n;
    let swap = 0n;

    for (let t = 254; t >= 0; t--) {
      const kt = (k >> BigInt(t)) & 1n;
      swap ^= kt;
      if (swap) {
        [x2, x3] = [x3, x2];
        [z2, z3] = [z3, z2];
      }
      swap = kt;

      const A = x25519Mod(x2 + z2);
      const AA = (A * A) % X25519_P;
      const B = x25519Mod(x2 - z2);
      const BB = (B * B) % X25519_P;
      const E = x25519Mod(AA - BB);
      const C = x25519Mod(x3 + z3);
      const D = x25519Mod(x3 - z3);
      const DA = (D * A) % X25519_P;
      const CB = (C * B) % X25519_P;
      const sumDC = x25519Mod(DA + CB);
      const diffDC = x25519Mod(DA - CB);
      x3 = (sumDC * sumDC) % X25519_P;
      z3 = (x1 * ((diffDC * diffDC) % X25519_P)) % X25519_P;
      x2 = (AA * BB) % X25519_P;
      z2 = (E * x25519Mod(AA + ((X25519_A24 * E) % X25519_P))) % X25519_P;
    }
    if (swap) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    const z2Inv = x25519Pow(z2, X25519_P - 2n);
    return x25519EncodeLE((x2 * z2Inv) % X25519_P);
  }

  const X25519_BASEPOINT = new Uint8Array(32);
  X25519_BASEPOINT[0] = 9;

  async function generateX25519Pair() {
    try {
      const kp = await subtle().generateKey({ name: 'X25519' }, true, ['deriveBits']);
      const rawPub = new Uint8Array(await subtle().exportKey('raw', kp.publicKey));
      return { privateKey: kp.privateKey, publicKeyRaw: rawPub };
    } catch (_err) {
      const sk = randomBytes(32);
      const pk = x25519ScalarMult(sk, X25519_BASEPOINT);
      return { privateKey: { _rawX25519Secret: sk }, publicKeyRaw: pk };
    }
  }

  async function deriveX25519Shared(privateKey, remotePubRaw) {
    if (privateKey && privateKey._rawX25519Secret) {
      return x25519ScalarMult(privateKey._rawX25519Secret, remotePubRaw);
    }
    const remoteKey = await subtle().importKey('raw', remotePubRaw, { name: 'X25519' }, false, []);
    const bits = await subtle().deriveBits({ name: 'X25519', public: remoteKey }, privateKey, 256);
    return new Uint8Array(bits);
  }

  async function generateScopedIdentity(pqc, scopeRole = 'ephemeral_client') {
    const ed = await subtle().generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    const edPubRaw = new Uint8Array(await subtle().exportKey('raw', ed.publicKey));
    const mldsa = pqc.mldsa87Keygen();

    const scopedIdHex = toHex(
      pqc.sha3_256(concatBytes(encUtf8(`qip01-id:${scopeRole}:`), edPubRaw, mldsa.publicKey)),
    );

    return {
      scopeRole,
      scopedIdHex,
      publicIdentity: {
        scopeRole,
        scopedIdHex,
        ed25519PubB64: toB64(edPubRaw),
        mldsa87PubB64: toB64(mldsa.publicKey),
      },
      _private: {
        ed25519PrivateKey: ed.privateKey,
        mldsa87SecretKey: mldsa.secretKey,
      },
    };
  }

  async function dualSign(pqc, identity, digestBytes) {
    const edSig = new Uint8Array(await subtle().sign({ name: 'Ed25519' }, identity._private.ed25519PrivateKey, digestBytes));
    const dsaSig = pqc.mldsa87Sign(identity._private.mldsa87SecretKey, digestBytes);
    return { ed25519SigB64: toB64(edSig), mldsa87SigB64: toB64(dsaSig) };
  }

  async function dualVerify(pqc, publicIdentity, digestBytes, sigs) {
    const edPub = await subtle().importKey('raw', fromB64(publicIdentity.ed25519PubB64), { name: 'Ed25519' }, false, ['verify']);
    const edOk = await subtle().verify({ name: 'Ed25519' }, edPub, fromB64(sigs.ed25519SigB64), digestBytes);
    if (!edOk) return { ok: false, reason: 'Invalid Ed25519 signature' };
    const dsaOk = pqc.mldsa87Verify(fromB64(publicIdentity.mldsa87PubB64), digestBytes, fromB64(sigs.mldsa87SigB64));
    if (!dsaOk) return { ok: false, reason: 'Invalid FIPS-204 ML-DSA-87 signature' };
    return { ok: true };
  }

  async function importAesKey(rawKey32) {
    return subtle().importKey('raw', rawKey32, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }

  async function deriveEpochMaterial(pqc, { chainKey, x25519Shared, mlkemShared, qkdKey, salt, epoch }) {
    const parts = [chainKey, x25519Shared, mlkemShared];
    if (qkdKey && qkdKey.length > 0) parts.push(encUtf8('QKD-ETSI-014-MIX:'), qkdKey);
    const ikm = concatBytes(...parts);
    const nextChainKey = hkdfSha3_256(pqc, ikm, salt, `qip01/epoch-${epoch}/chain`, 32);
    const i2rKey = await importAesKey(hkdfSha3_256(pqc, ikm, salt, `qip01/epoch-${epoch}/i2r/key`, 32));
    const r2iKey = await importAesKey(hkdfSha3_256(pqc, ikm, salt, `qip01/epoch-${epoch}/r2i/key`, 32));
    const i2rPrefix = hkdfSha3_256(pqc, ikm, salt, `qip01/epoch-${epoch}/i2r/nonce`, 4);
    const r2iPrefix = hkdfSha3_256(pqc, ikm, salt, `qip01/epoch-${epoch}/r2i/nonce`, 4);
    return { nextChainKey, i2rKey, r2iKey, i2rPrefix, r2iPrefix, qkdMixed: Boolean(qkdKey && qkdKey.length > 0) };
  }

  class BrowserQip01Session {
    constructor(pqc, { role, localIdHex, remoteIdHex, transcriptHashHex, chainKey, txKey, rxKey, txPrefix, rxPrefix, qkdMixed }) {
      this._pqc = pqc;
      this.protocol = PROTOCOL_ID;
      this.role = role;
      this.localIdHex = localIdHex;
      this.remoteIdHex = remoteIdHex;
      this.transcriptHashHex = transcriptHashHex;
      this.epoch = 0;
      this.qkdMixed = Boolean(qkdMixed);
      this._chainKey = chainKey;
      this._txKey = txKey;
      this._rxKey = rxKey;
      this._txPrefix = txPrefix;
      this._rxPrefix = rxPrefix;
      this._txSeq = 0;
      this._rxHighestSeq = -1;
      this._pendingRekey = null;
    }

    _nonce(prefix4, epoch, seq) {
      const iv = new Uint8Array(12);
      iv.set(prefix4, 0);
      const dv = new DataView(iv.buffer);
      dv.setUint32(4, epoch >>> 0, false);
      dv.setUint32(8, seq >>> 0, false);
      return iv;
    }

    async encryptJson(obj, aadMeta = {}) {
      const seq = this._txSeq;
      this._txSeq += 1;
      const iv = this._nonce(this._txPrefix, this.epoch, seq);
      const aad = encUtf8(JSON.stringify({
        protocol: PROTOCOL_ID,
        transcriptHashHex: this.transcriptHashHex,
        epoch: this.epoch,
        seq,
        ...aadMeta,
      }));
      const pt = encUtf8(JSON.stringify(obj));
      const ct = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: aad }, this._txKey, pt));
      return {
        protocol: PROTOCOL_ID,
        transcriptHashHex: this.transcriptHashHex,
        epoch: this.epoch,
        seq,
        aadMeta,
        ciphertextB64: toB64(ct),
      };
    }

    async decryptJson(frame) {
      if (!frame || frame.protocol !== PROTOCOL_ID) throw new Error('Invalid QIP-01 browser frame protocol');
      if (frame.transcriptHashHex !== this.transcriptHashHex) throw new Error('Transcript mismatch');
      if (frame.epoch !== this.epoch) throw new Error(`Stale epoch rejected (frame=${frame.epoch}, active=${this.epoch})`);
      if (!Number.isInteger(frame.seq) || frame.seq <= this._rxHighestSeq) {
        throw new Error(`Replay rejected (seq=${frame.seq}, highest=${this._rxHighestSeq})`);
      }
      const iv = this._nonce(this._rxPrefix, frame.epoch, frame.seq);
      const aad = encUtf8(JSON.stringify({
        protocol: PROTOCOL_ID,
        transcriptHashHex: this.transcriptHashHex,
        epoch: frame.epoch,
        seq: frame.seq,
        ...(frame.aadMeta || {}),
      }));
      const pt = new Uint8Array(await subtle().decrypt(
        { name: 'AES-GCM', iv, additionalData: aad },
        this._rxKey,
        fromB64(frame.ciphertextB64),
      ));
      this._rxHighestSeq = frame.seq;
      return JSON.parse(decUtf8(pt));
    }

    async initiateRekeyOffer() {
      const nextEpoch = this.epoch + 1;
      const ephX = await generateX25519Pair();
      const ephKem = this._pqc.mlkem1024Keygen();
      const offer = {
        nextEpoch,
        ephemeralX25519B64: toB64(ephX.publicKeyRaw),
        ephemeralMlKem1024B64: toB64(ephKem.publicKey),
        nonceB64: toB64(randomBytes(16)),
      };
      this._pendingRekey = { nextEpoch, ephX, ephKem, offer };
      return this.encryptJson({ type: 'qip01_rekey_offer', offer }, { control: 'rekey_offer' });
    }

    async acceptRekeyOfferAndCommit(offerFrame, { qkdKey = null } = {}) {
      const msg = await this.decryptJson(offerFrame);
      if (!msg || msg.type !== 'qip01_rekey_offer' || msg.offer.nextEpoch !== this.epoch + 1) {
        throw new Error('Invalid rekey offer');
      }
      const nextEpoch = msg.offer.nextEpoch;
      const ephX = await generateX25519Pair();
      const xShared = await deriveX25519Shared(ephX.privateKey, fromB64(msg.offer.ephemeralX25519B64));
      const { ciphertext: kemCt, sharedSecret: kemShared } = this._pqc.mlkem1024Encaps(fromB64(msg.offer.ephemeralMlKem1024B64));
      const commit = {
        nextEpoch,
        responderX25519B64: toB64(ephX.publicKeyRaw),
        mlkemCiphertextB64: toB64(kemCt),
      };
      const commitFrame = await this.encryptJson({ type: 'qip01_rekey_commit', commit }, { control: 'rekey_commit' });
      const salt = this._pqc.sha3_256(encUtf8(JSON.stringify({ offer: msg.offer, commit })));
      const mat = await deriveEpochMaterial(this._pqc, {
        chainKey: this._chainKey,
        x25519Shared: xShared,
        mlkemShared: kemShared,
        qkdKey,
        salt,
        epoch: nextEpoch,
      });
      this._applyEpoch(nextEpoch, mat);
      return commitFrame;
    }

    async finalizeRekeyCommit(commitFrame, { qkdKey = null } = {}) {
      if (!this._pendingRekey) throw new Error('No pending rekey');
      const msg = await this.decryptJson(commitFrame);
      const { nextEpoch, ephX, ephKem, offer } = this._pendingRekey;
      if (!msg || msg.type !== 'qip01_rekey_commit' || msg.commit.nextEpoch !== nextEpoch) {
        throw new Error('Invalid rekey commit');
      }
      const xShared = await deriveX25519Shared(ephX.privateKey, fromB64(msg.commit.responderX25519B64));
      const kemShared = this._pqc.mlkem1024Decaps(fromB64(msg.commit.mlkemCiphertextB64), ephKem.secretKey);
      ephKem.secretKey.fill(0);
      const salt = this._pqc.sha3_256(encUtf8(JSON.stringify({ offer, commit: msg.commit })));
      const mat = await deriveEpochMaterial(this._pqc, {
        chainKey: this._chainKey,
        x25519Shared: xShared,
        mlkemShared: kemShared,
        qkdKey,
        salt,
        epoch: nextEpoch,
      });
      this._pendingRekey = null;
      this._applyEpoch(nextEpoch, mat);
      return { epoch: this.epoch, qkdMixed: this.qkdMixed };
    }

    _applyEpoch(nextEpoch, mat) {
      this.epoch = nextEpoch;
      this._chainKey = mat.nextChainKey;
      this.qkdMixed = mat.qkdMixed;
      if (this.role === 'initiator') {
        this._txKey = mat.i2rKey;
        this._rxKey = mat.r2iKey;
        this._txPrefix = mat.i2rPrefix;
        this._rxPrefix = mat.r2iPrefix;
      } else {
        this._txKey = mat.r2iKey;
        this._rxKey = mat.i2rKey;
        this._txPrefix = mat.r2iPrefix;
        this._rxPrefix = mat.i2rPrefix;
      }
      this._txSeq = 0;
      this._rxHighestSeq = -1;
    }
  }

  async function establishBrowserQip01Pair(pqc, initId, respId, { qkdKey = null } = {}) {
    // Msg 1: Initiator ephemeral X25519 + ephemeral ML-KEM-1024
    const iEphX = await generateX25519Pair();
    const iEphKem = pqc.mlkem1024Keygen();
    const msg1 = {
      protocol: PROTOCOL_ID,
      ephemeralX25519B64: toB64(iEphX.publicKeyRaw),
      ephemeralMlKem1024B64: toB64(iEphKem.publicKey),
      initiatorNonceB64: toB64(randomBytes(32)),
    };

    // Msg 2: Responder ephemeral X25519 + ML-KEM-1024 encaps + dual Ed25519/ML-DSA-87 signature
    const rEphX = await generateX25519Pair();
    const rXShared = await deriveX25519Shared(rEphX.privateKey, fromB64(msg1.ephemeralX25519B64));
    const { ciphertext: kemCt, sharedSecret: rKemShared } = pqc.mlkem1024Encaps(fromB64(msg1.ephemeralMlKem1024B64));
    const msg2Body = {
      protocol: PROTOCOL_ID,
      responderEphemeralX25519B64: toB64(rEphX.publicKeyRaw),
      mlkemCiphertextB64: toB64(kemCt),
      responderNonceB64: toB64(randomBytes(32)),
      responderIdentity: respId.publicIdentity,
    };
    const t12Hash = pqc.sha3_256(encUtf8(JSON.stringify({ msg1, msg2Body })));
    const responderSigs = await dualSign(pqc, respId, t12Hash);

    // Initiator verifies Responder dual sig + decapsulates ML-KEM-1024 + zeroizes ephemeral SK
    const vResp = await dualVerify(pqc, msg2Body.responderIdentity, t12Hash, responderSigs);
    if (!vResp.ok) throw new Error(`Responder auth failed: ${vResp.reason}`);
    const iXShared = await deriveX25519Shared(iEphX.privateKey, fromB64(msg2Body.responderEphemeralX25519B64));
    const iKemShared = pqc.mlkem1024Decaps(fromB64(msg2Body.mlkemCiphertextB64), iEphKem.secretKey);
    iEphKem.secretKey.fill(0);

    // Msg 3: Initiator dual Ed25519/ML-DSA-87 signature
    const msg3Body = { protocol: PROTOCOL_ID, initiatorIdentity: initId.publicIdentity };
    const t123Hash = pqc.sha3_256(encUtf8(JSON.stringify({ t12HashHex: toHex(t12Hash), msg3Body })));
    const initiatorSigs = await dualSign(pqc, initId, t123Hash);

    // Responder verifies Initiator dual sig
    const vInit = await dualVerify(pqc, msg3Body.initiatorIdentity, t123Hash, initiatorSigs);
    if (!vInit.ok) throw new Error(`Initiator auth failed: ${vInit.reason}`);

    const matI = await deriveEpochMaterial(pqc, {
      chainKey: new Uint8Array(32),
      x25519Shared: iXShared,
      mlkemShared: iKemShared,
      qkdKey,
      salt: t123Hash,
      epoch: 0,
    });
    const matR = await deriveEpochMaterial(pqc, {
      chainKey: new Uint8Array(32),
      x25519Shared: rXShared,
      mlkemShared: rKemShared,
      qkdKey,
      salt: t123Hash,
      epoch: 0,
    });

    const initiatorSession = new BrowserQip01Session(pqc, {
      role: 'initiator',
      localIdHex: initId.scopedIdHex,
      remoteIdHex: respId.scopedIdHex,
      transcriptHashHex: toHex(t123Hash),
      chainKey: matI.nextChainKey,
      txKey: matI.i2rKey,
      rxKey: matI.r2iKey,
      txPrefix: matI.i2rPrefix,
      rxPrefix: matI.r2iPrefix,
      qkdMixed: matI.qkdMixed,
    });
    const responderSession = new BrowserQip01Session(pqc, {
      role: 'responder',
      localIdHex: respId.scopedIdHex,
      remoteIdHex: initId.scopedIdHex,
      transcriptHashHex: toHex(t123Hash),
      chainKey: matR.nextChainKey,
      txKey: matR.r2iKey,
      rxKey: matR.i2rKey,
      txPrefix: matR.r2iPrefix,
      rxPrefix: matR.i2rPrefix,
      qkdMixed: matR.qkdMixed,
    });

    return { initiatorSession, responderSession, transcriptHashHex: toHex(t123Hash) };
  }

  /**
   * Self-contained browser demo: executes full QIP-01 mutual ephemeral handshake + SPQR ratchet
   * + 2-hop PQ-Onion routing completely inside the browser using 69 KB Moonlab WASM + WebCrypto.
   */
  async function runBrowserQip01SelfTest(pqcSource) {
    const t0 = performance.now();
    const loader = typeof MoonlabPqcWasm !== 'undefined'
      ? MoonlabPqcWasm.loadMoonlabPqcWasm
      : require('./moonlab_pqc_wasm').loadMoonlabPqcWasm;
    const pqc = await loader(pqcSource || '/wasm/moonlab_pqc.wasm');

    const client = await generateScopedIdentity(pqc, 'ephemeral_client');
    const guard = await generateScopedIdentity(pqc, 'relay');
    const exitOverlay = await generateScopedIdentity(pqc, 'relay');
    const dest = await generateScopedIdentity(pqc, 'provider');

    const { initiatorSession: e2eI, responderSession: e2eD } = await establishBrowserQip01Pair(pqc, client, dest);
    const offer = await e2eI.initiateRekeyOffer();
    const commit = await e2eD.acceptRekeyOfferAndCommit(offer);
    await e2eI.finalizeRekeyCommit(commit);

    // 2-hop PQ-Onion wrap over separate Guard and Exit-Overlay sessions
    const { initiatorSession: toGuard, responderSession: guardRx } = await establishBrowserQip01Pair(pqc, client, guard);
    const { initiatorSession: toExit, responderSession: exitRx } = await establishBrowserQip01Pair(pqc, client, exitOverlay);

    const e2eFrame = await e2eI.encryptJson({ check: 'QIP-01-browser-onion', epoch: e2eI.epoch });
    const innerLayer = await toExit.encryptJson({ nextHopId: dest.scopedIdHex, innerFrame: e2eFrame });
    const outerLayer = await toGuard.encryptJson({ nextHopId: exitOverlay.scopedIdHex, innerFrame: innerLayer });

    const peeled1 = await guardRx.decryptJson(outerLayer);
    const peeled2 = await exitRx.decryptJson(peeled1.innerFrame);
    const delivered = await e2eD.decryptJson(peeled2.innerFrame);

    const elapsedMs = Number((performance.now() - t0).toFixed(1));
    return {
      passed:
        peeled1.nextHopId === exitOverlay.scopedIdHex &&
        peeled2.nextHopId === dest.scopedIdHex &&
        delivered.check === 'QIP-01-browser-onion' &&
        delivered.epoch === 1,
      engine: 'Moonlab 69 KB WASM (ML-KEM-1024 + ML-DSA-87 + SHA3-256) + WebCrypto (X25519 + Ed25519 + AES-256-GCM)',
      elapsedMs,
      epochAfterRatchet: e2eI.epoch,
      hopsTraversed: 2,
      transcriptHashPrefix: e2eI.transcriptHashHex.slice(0, 16),
    };
  }

  return {
    PROTOCOL_ID,
    generateScopedIdentity,
    establishBrowserQip01Pair,
    runBrowserQip01SelfTest,
  };
});
