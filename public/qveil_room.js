/* global MoonlabPqcWasm, Qip01Browser */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.QVeilLiveRoom = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const PROTOCOL = 'QIP-01/QVEIL-LIVE-ROOM-V1';

  const subtle = () => globalThis.crypto.subtle;
  const encUtf8 = (s) => new TextEncoder().encode(s);
  const decUtf8 = (u) => new TextDecoder().decode(u);
  const toHex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');
  const toB64 = (u) => {
    if (typeof Buffer !== 'undefined') return Buffer.from(u).toString('base64');
    let bin = '';
    for (let i = 0; i < u.length; i++) bin += String.fromCharCode(u[i]);
    return btoa(bin);
  };
  const fromB64 = (s) => {
    if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(s, 'base64'));
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  };
  const randBytes = (n) => {
    const out = new Uint8Array(n);
    globalThis.crypto.getRandomValues(out);
    return out;
  };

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

  function hmacSha3(pqc, keyBytes, dataBytes) {
    const bs = 136;
    const k = keyBytes.length > bs ? pqc.sha3_256(keyBytes) : keyBytes;
    const kp = new Uint8Array(bs);
    kp.set(k, 0);
    const ip = new Uint8Array(bs);
    const op = new Uint8Array(bs);
    for (let i = 0; i < bs; i++) {
      ip[i] = kp[i] ^ 0x36;
      op[i] = kp[i] ^ 0x5c;
    }
    return pqc.sha3_256(concatBytes(op, pqc.sha3_256(concatBytes(ip, dataBytes))));
  }

  function hkdfSha3(pqc, ikm, salt, infoStr, len = 32) {
    const prk = hmacSha3(pqc, salt, ikm);
    const info = encUtf8(infoStr);
    let out = new Uint8Array(0);
    let prev = new Uint8Array(0);
    let c = 1;
    while (out.length < len) {
      prev = hmacSha3(pqc, prk, concatBytes(prev, info, new Uint8Array([c])));
      out = concatBytes(out, prev);
      c += 1;
    }
    return out.slice(0, len);
  }

  const X25519_P = (1n << 255n) - 19n;
  const X25519_A24 = 121665n;
  const X25519_BASEPOINT = new Uint8Array(32);
  X25519_BASEPOINT[0] = 9;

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

  function x25519ScalarMult(scalarBytes, uBytes) {
    const kArr = new Uint8Array(scalarBytes);
    kArr[0] &= 248;
    kArr[31] &= 127;
    kArr[31] |= 64;
    let k = 0n;
    for (let i = 31; i >= 0; i--) k = (k << 8n) | BigInt(kArr[i]);
    const uArr = new Uint8Array(uBytes);
    uArr[31] &= 127;
    let u = 0n;
    for (let i = 31; i >= 0; i--) u = (u << 8n) | BigInt(uArr[i]);
    u = x25519Mod(u);

    let x1 = u, x2 = 1n, z2 = 0n, x3 = u, z3 = 1n, swap = 0n;
    for (let t = 254; t >= 0; t--) {
      const kt = (k >> BigInt(t)) & 1n;
      swap ^= kt;
      if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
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
    if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
    let res = (x2 * x25519Pow(z2, X25519_P - 2n)) % X25519_P;
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) { out[i] = Number(res & 0xffn); res >>= 8n; }
    return out;
  }

  async function genX25519() {
    try {
      const kp = await subtle().generateKey({ name: 'X25519' }, true, ['deriveBits']);
      return { privateKey: kp.privateKey, pubRaw: new Uint8Array(await subtle().exportKey('raw', kp.publicKey)) };
    } catch (_err) {
      const sk = new Uint8Array(32);
      globalThis.crypto.getRandomValues(sk);
      return { privateKey: { _rawX25519Secret: sk }, pubRaw: x25519ScalarMult(sk, X25519_BASEPOINT) };
    }
  }

  async function x25519Shared(priv, pubRaw) {
    if (priv && priv._rawX25519Secret) {
      return x25519ScalarMult(priv._rawX25519Secret, pubRaw);
    }
    const rk = await subtle().importKey('raw', pubRaw, { name: 'X25519' }, false, []);
    return new Uint8Array(await subtle().deriveBits({ name: 'X25519', public: rk }, priv, 256));
  }

  /**
   * Two-device live Q-Veil client operating purely over a zero-knowledge opaque relay
   * (`POST /api/qveil/relay` + `GET /api/qveil/poll`).
   */
  class QVeilRoomClient {
    constructor({
      baseUrl = '',
      roomId,
      role,
      pqc,
      pairingPin = '',
      expectedInitiatorKeyHash = '',
      onStatus,
      onMessage,
      onPeerJoined,
    }) {
      this.baseUrl = baseUrl;
      this.roomId = roomId;
      this.role = role; // 'initiator' | 'responder'
      this.pqc = pqc;
      this.pairingPin = typeof pairingPin === 'string' ? pairingPin.trim() : '';
      this.expectedInitiatorKeyHash = typeof expectedInitiatorKeyHash === 'string'
        ? expectedInitiatorKeyHash.trim().toLowerCase()
        : '';
      this.onStatus = onStatus || (() => {});
      this.onMessage = onMessage || (() => {});
      this.onPeerJoined = onPeerJoined || (() => {});
      this.identity = null;
      this.senderId = null;
      this.peerIdHex = null;
      this.sinceSeq = 0;
      this._ackSeq = 0;
      this.pollTimer = null;
      this.state = 'idle';
      this.locked = false;
      this.transcriptHashHex = null;
      this.sas = null;
      this.txKey = null;
      this.rxKey = null;
      this.txPrefix = null;
      this.rxPrefix = null;
      this.txSeq = 0;
      this.rxHighest = -1;
      this._iEphX = null;
      this._iEphKem = null;
      this._msg1 = null;
      this._rPending = null;
      this._hs1InitiatorIdHex = null;
    }

    getInitiatorKeyHash() {
      if (!this.identity || !this.identity.scopedIdHex) return null;
      return this.identity.scopedIdHex.slice(0, 16);
    }

    async _post(opaqueEnvelope) {
      const res = await fetch(`${this.baseUrl}/api/qveil/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          roomId: this.roomId,
          senderId: this.senderId,
          senderRole: this.role,
          opaqueEnvelope,
        }),
      });
      if (!res.ok) {
        let detail = '';
        try {
          const errBody = await res.json();
          if (errBody && errBody.error) detail = ` (${errBody.error})`;
        } catch (_e) {}
        const err = new Error(`Relay POST failed: HTTP ${res.status}${detail}`);
        err.status = res.status;
        throw err;
      }
      return res.json();
    }

    async _pollOnce() {
      if (this._polling) return;
      this._polling = true;
      try {
        let url = `${this.baseUrl}/api/qveil/poll?roomId=${encodeURIComponent(this.roomId)}&since=${this.sinceSeq}`;
        if (this._ackSeq > 0) url += `&ackSeq=${this._ackSeq}`;
        if (this.senderId) url += `&senderId=${encodeURIComponent(this.senderId)}`;
        const res = await fetch(url);
        if (!res.ok) return;
        const data = await res.json();
        let batchErr = null;
        for (const item of data.messages || []) {
          if (item.seq > this.sinceSeq) this.sinceSeq = item.seq;
          try {
            await this._handleRelayMessage(item.opaqueEnvelope);
          } catch (msgErr) {
            if (this.state !== 'connected') {
              throw msgErr;
            }
            if (!batchErr) batchErr = msgErr;
            continue;
          }
          if (
            item.opaqueEnvelope &&
            item.opaqueEnvelope.kind === 'qveil_data' &&
            item.opaqueEnvelope.fromRole !== this.role &&
            item.seq > this._ackSeq
          ) {
            this._ackSeq = item.seq;
          }
        }
        if (batchErr) throw batchErr;
      } finally {
        this._polling = false;
      }
    }

    async _dualSign(digest) {
      const edSig = new Uint8Array(await subtle().sign({ name: 'Ed25519' }, this.identity._private.ed25519PrivateKey, digest));
      const dsaSig = this.pqc.mldsa87Sign(this.identity._private.mldsa87SecretKey, digest);
      return { ed25519SigB64: toB64(edSig), mldsa87SigB64: toB64(dsaSig) };
    }

    async _dualVerify(pubId, digest, sigs) {
      if (!pubId || !pubId.ed25519PubB64 || !pubId.mldsa87PubB64 || !sigs) return { ok: false, reason: 'missing identity or signature fields' };
      const edRaw = fromB64(pubId.ed25519PubB64);
      const dsaRaw = fromB64(pubId.mldsa87PubB64);
      if (pubId.scopedIdHex && pubId.scopeRole) {
        const expectedHex = toHex(this.pqc.sha3_256(concatBytes(encUtf8(`qip01-id:${pubId.scopeRole}:`), edRaw, dsaRaw)));
        if (pubId.scopedIdHex !== expectedHex) return { ok: false, reason: 'scopedIdHex mismatch' };
      }
      const edPub = await subtle().importKey('raw', edRaw, { name: 'Ed25519' }, false, ['verify']);
      const edOk = await subtle().verify({ name: 'Ed25519' }, edPub, fromB64(sigs.ed25519SigB64), digest);
      if (!edOk) return { ok: false, reason: `Ed25519 verify failed (digest=${toHex(digest).slice(0, 12)})` };
      const dsaOk = this.pqc.mldsa87Verify(dsaRaw, digest, fromB64(sigs.mldsa87SigB64));
      if (!dsaOk) return { ok: false, reason: `ML-DSA-87 verify failed (digest=${toHex(digest).slice(0, 12)})` };
      return { ok: true, reason: 'ok' };
    }

    async _activateSession(xShared, kemShared, hqcShared, t123Hash) {
      const ikmParts = [xShared, kemShared];
      if (hqcShared) ikmParts.push(hqcShared);
      let sasHash = t123Hash;
      if (this.pairingPin) {
        const pinBytes = encUtf8('qveil-pin-v1:' + this.pairingPin);
        ikmParts.push(pinBytes);
        sasHash = this.pqc.sha3_256(concatBytes(t123Hash, pinBytes));
      }
      const ikm = concatBytes(...ikmParts);
      const i2rKey = await subtle().importKey('raw', hkdfSha3(this.pqc, ikm, sasHash, 'qveil-room/i2r/key', 32), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
      const r2iKey = await subtle().importKey('raw', hkdfSha3(this.pqc, ikm, sasHash, 'qveil-room/r2i/key', 32), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
      const i2rPrefix = hkdfSha3(this.pqc, ikm, sasHash, 'qveil-room/i2r/iv', 4);
      const r2iPrefix = hkdfSha3(this.pqc, ikm, sasHash, 'qveil-room/r2i/iv', 4);

      this.transcriptHashHex = toHex(t123Hash);
      this.sas = toHex(sasHash).slice(0, 16);
      this.txKey = this.role === 'initiator' ? i2rKey : r2iKey;
      this.rxKey = this.role === 'initiator' ? r2iKey : i2rKey;
      this.txPrefix = this.role === 'initiator' ? i2rPrefix : r2iPrefix;
      this.rxPrefix = this.role === 'initiator' ? r2iPrefix : i2rPrefix;
      this.txSeq = 0;
      this.rxHighest = -1;
      this.state = 'connected';
      this.locked = true;
      this.onStatus({
        state: 'connected',
        sas: this.sas,
        role: this.role,
        roomId: this.roomId,
        locked: true,
        pinBound: Boolean(this.pairingPin),
      });
      this.onPeerJoined({
        role: this.role,
        peerIdHex: this.peerIdHex,
        sas: this.sas,
        roomId: this.roomId,
      });
    }

    async start({ pollIntervalMs = 800 } = {}) {
      const genId = typeof Qip01Browser !== 'undefined'
        ? Qip01Browser.generateScopedIdentity
        : require('./qip01_browser').generateScopedIdentity;
      this.identity = await genId(this.pqc, 'ephemeral_client');
      this.senderId = this.identity.scopedIdHex.slice(0, 24);

      if (this.role === 'initiator') {
        this._iEphX = await genX25519();
        this._iEphKem = this.pqc.mlkem1024Keygen();
        this._iEphHqc = typeof this.pqc.hqc256Keygen === 'function' ? this.pqc.hqc256Keygen() : null;
        this._msg1 = {
          kind: 'qveil_hs1',
          protocol: PROTOCOL,
          initiatorScopedIdHex: this.identity.scopedIdHex,
          ephemeralX25519B64: toB64(this._iEphX.pubRaw),
          ephemeralMlKem1024B64: toB64(this._iEphKem.publicKey),
          ...(this._iEphHqc ? { ephemeralHqc256B64: toB64(this._iEphHqc.publicKey) } : {}),
          nonceB64: toB64(randBytes(32)),
        };
        this.state = 'awaiting_hs2';
        await this._post(this._msg1);
        this.onStatus({
          state: 'awaiting_hs2',
          role: 'initiator',
          roomId: this.roomId,
          initiatorKeyHash: this.getInitiatorKeyHash(),
        });
      } else {
        this.state = 'awaiting_hs1';
        this.onStatus({ state: 'awaiting_hs1', role: 'responder', roomId: this.roomId });
      }

      if (pollIntervalMs > 0) {
        this.pollTimer = setInterval(() => {
          this._pollOnce().catch((err) => {
            this.onStatus({
              state: 'error',
              error: err && err.message ? err.message : String(err),
              role: this.role,
              roomId: this.roomId,
            });
          });
        }, pollIntervalMs);
      }
      await this._pollOnce();
    }

    stop() {
      if (this.pollTimer) {
        clearInterval(this.pollTimer);
        this.pollTimer = null;
      }
    }

    async _handleRelayMessage(env) {
      if (!env || typeof env !== 'object') return;

      // Once 1 peer has completed handshake (locked), ignore any subsequent handshake attempts from 3rd parties
      if (
        this.locked &&
        (env.kind === 'qveil_hs1' ||
          env.kind === 'qveil_hs2' ||
          env.kind === 'qveil_hs3' ||
          env.kind === 'client_hello' ||
          env.kind === 'server_hello')
      ) {
        return;
      }

      if (this.role === 'responder' && this.state === 'awaiting_hs1' && env.kind === 'qveil_hs1') {
        this.state = 'processing_hs1';
        const hs1IdHex = typeof env.initiatorScopedIdHex === 'string'
          ? env.initiatorScopedIdHex
          : (env.initiatorIdentity && typeof env.initiatorIdentity.scopedIdHex === 'string' ? env.initiatorIdentity.scopedIdHex : '');
        if (this.expectedInitiatorKeyHash) {
          if (!hs1IdHex || !hs1IdHex.toLowerCase().startsWith(this.expectedInitiatorKeyHash)) {
            const msg = 'Initiator identity hash mismatch — possible MITM or hijacked link';
            this.state = 'error';
            this.stop();
            this.onStatus({ state: 'error', error: msg, role: this.role, roomId: this.roomId });
            throw new Error(msg);
          }
        }
        this._hs1InitiatorIdHex = hs1IdHex || null;

        const rEphX = await genX25519();
        const xShared = await x25519Shared(rEphX.privateKey, fromB64(env.ephemeralX25519B64));
        const { ciphertext: kemCt, sharedSecret: kemShared } = this.pqc.mlkem1024Encaps(fromB64(env.ephemeralMlKem1024B64));
        let hqcCt = null;
        let hqcShared = null;
        if (env.ephemeralHqc256B64 && typeof this.pqc.hqc256Encaps === 'function') {
          const hqcRes = this.pqc.hqc256Encaps(fromB64(env.ephemeralHqc256B64));
          hqcCt = hqcRes.ciphertext;
          hqcShared = hqcRes.sharedSecret;
        }
        const msg2Body = {
          kind: 'qveil_hs2',
          protocol: PROTOCOL,
          responderX25519B64: toB64(rEphX.pubRaw),
          mlkemCiphertextB64: toB64(kemCt),
          ...(hqcCt ? { hqc256CiphertextB64: toB64(hqcCt) } : {}),
          nonceB64: toB64(randBytes(32)),
          responderIdentity: this.identity.publicIdentity,
        };
        const t12Hash = this.pqc.sha3_256(encUtf8(JSON.stringify({ msg1: env, msg2Body })));
        const responderSigs = await this._dualSign(t12Hash);
        this._rPending = { t12Hash, xShared, kemShared, hqcShared };
        this.state = 'awaiting_hs3';
        await this._post({ ...msg2Body, responderSigs });
        this.onStatus({ state: 'awaiting_hs3', role: 'responder', roomId: this.roomId });
        return;
      }

      if (this.role === 'initiator' && this.state === 'awaiting_hs2' && env.kind === 'qveil_hs2') {
        this.state = 'processing_hs2';
        const { responderSigs, ...msg2Body } = env;
        const t12Hash = this.pqc.sha3_256(encUtf8(JSON.stringify({ msg1: this._msg1, msg2Body })));
        const vResp = await this._dualVerify(msg2Body.responderIdentity, t12Hash, responderSigs);
        if (!vResp.ok) throw new Error(`Q-Veil handshake rejected: invalid Responder signature (${vResp.reason})`);

        const xShared = await x25519Shared(this._iEphX.privateKey, fromB64(msg2Body.responderX25519B64));
        const kemShared = this.pqc.mlkem1024Decaps(fromB64(msg2Body.mlkemCiphertextB64), this._iEphKem.secretKey);
        this._iEphKem.secretKey.fill(0);
        let hqcShared = null;
        if (this._iEphHqc && msg2Body.hqc256CiphertextB64) {
          hqcShared = this.pqc.hqc256Decaps(fromB64(msg2Body.hqc256CiphertextB64), this._iEphHqc.secretKey);
          this._iEphHqc.secretKey.fill(0);
        }

        this.peerIdHex = msg2Body.responderIdentity.scopedIdHex || null;
        const msg3Body = { kind: 'qveil_hs3', protocol: PROTOCOL, initiatorIdentity: this.identity.publicIdentity };
        const t123Hash = this.pqc.sha3_256(encUtf8(JSON.stringify({ t12HashHex: toHex(t12Hash), msg3Body })));
        const initiatorSigs = await this._dualSign(t123Hash);
        await this._post({ ...msg3Body, initiatorSigs });
        await this._activateSession(xShared, kemShared, hqcShared, t123Hash);
        return;
      }

      if (this.role === 'responder' && this.state === 'awaiting_hs3' && env.kind === 'qveil_hs3') {
        this.state = 'processing_hs3';
        const { initiatorSigs, ...msg3Body } = env;
        const t123Hash = this.pqc.sha3_256(encUtf8(JSON.stringify({ t12HashHex: toHex(this._rPending.t12Hash), msg3Body })));
        const vInit = await this._dualVerify(msg3Body.initiatorIdentity, t123Hash, initiatorSigs);
        if (!vInit.ok) throw new Error(`Q-Veil handshake rejected: invalid Initiator signature (${vInit.reason})`);

        const verifiedIdHex = (msg3Body.initiatorIdentity && msg3Body.initiatorIdentity.scopedIdHex) || '';
        if (
          (this.expectedInitiatorKeyHash && !verifiedIdHex.toLowerCase().startsWith(this.expectedInitiatorKeyHash)) ||
          (this._hs1InitiatorIdHex && verifiedIdHex !== this._hs1InitiatorIdHex)
        ) {
          const msg = 'Initiator identity hash mismatch — possible MITM or hijacked link';
          this.state = 'error';
          this.stop();
          this.onStatus({ state: 'error', error: msg, role: this.role, roomId: this.roomId });
          throw new Error(msg);
        }

        this.peerIdHex = verifiedIdHex || null;
        await this._activateSession(this._rPending.xShared, this._rPending.kemShared, this._rPending.hqcShared, t123Hash);
        this._rPending = null;
        return;
      }

      if (this.state === 'connected' && env.kind === 'qveil_data' && env.fromRole !== this.role) {
        if (env.transcriptHashHex !== this.transcriptHashHex) return;
        if (!Number.isInteger(env.seq) || env.seq <= this.rxHighest) return;
        const iv = new Uint8Array(12);
        iv.set(this.rxPrefix, 0);
        new DataView(iv.buffer).setBigUint64(4, BigInt(env.seq), false);
        const aad = encUtf8(JSON.stringify({ protocol: PROTOCOL, transcriptHashHex: this.transcriptHashHex, seq: env.seq, fromRole: env.fromRole }));
        const pt = new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: aad }, this.rxKey, fromB64(env.ciphertextB64)));
        this.rxHighest = env.seq;
        this.onMessage(JSON.parse(decUtf8(pt)));
      }
    }

    async sendEncrypted(payloadObj) {
      if (this.state !== 'connected') throw new Error('Q-Veil session not connected yet');
      const seq = this.txSeq++;
      const iv = new Uint8Array(12);
      iv.set(this.txPrefix, 0);
      new DataView(iv.buffer).setBigUint64(4, BigInt(seq), false);
      const aad = encUtf8(JSON.stringify({ protocol: PROTOCOL, transcriptHashHex: this.transcriptHashHex, seq, fromRole: this.role }));
      const ct = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: aad }, this.txKey, encUtf8(JSON.stringify(payloadObj))));
      await this._post({
        kind: 'qveil_data',
        protocol: PROTOCOL,
        transcriptHashHex: this.transcriptHashHex,
        fromRole: this.role,
        seq,
        ciphertextB64: toB64(ct),
      });
    }
  }

  return { QVeilRoomClient };
});
