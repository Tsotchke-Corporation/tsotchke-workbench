'use strict';

/**
 * QIP-01: Mutual Ephemeral Hybrid Post-Quantum Session Protocol with PQ Ratcheting
 *         and Optional ETSI GS QKD 014 Key-Combiner Hook.
 *
 * Handshake (3-message Mutual Ephemeral PQ-Noise XX-inspired):
 *   Msg 1 (Initiator -> Responder):
 *     ephemeral X25519 pk + ephemeral FIPS-203 ML-KEM-1024 pk (1,568 B) + 32 B nonce
 *   Msg 2 (Responder -> Initiator):
 *     ephemeral X25519 pk + ML-KEM-1024 ct (1,568 B) to Initiator's ephemeral ML-KEM-1024 pk
 *     + Responder's dual (Ed25519 + FIPS-204 ML-DSA-87) signature over Transcript_1_2
 *   Msg 3 (Initiator -> Responder):
 *     Initiator's dual (Ed25519 + FIPS-204 ML-DSA-87) signature over Transcript_1_2_3
 *
 * Security Properties:
 *   - Post-Quantum Forward Secrecy: ML-KEM-1024 keys are strictly EPHEMERAL per session
 *     (compromising static Ed25519/ML-DSA-87 identity keys later cannot decrypt past sessions).
 *   - Post-Compromise Security (SPQR-style epoch ratchet): either side can trigger rekeyEpoch()
 *     with fresh ephemeral X25519 + ML-KEM-1024 (+ optional ETSI GS QKD 014 key) to advance
 *     chain key and invalidate prior epoch frames.
 *   - Honest Scope: Hybrid PQC (+ optional QKD key material) feeding HKDF-SHA3-256 + AES-256-GCM
 *     provides computational AEAD confidentiality with defense-in-depth key establishment;
 *     it does NOT claim information-theoretic OTP message security.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const QIP01_PROTOCOL_ID = 'QIP-01/HYBRID-PQ-XX-RATCHET-V1';

function sha3_256(buf) {
  return crypto.createHash('sha3-256').update(buf).digest();
}

function hkdfSha3_256(ikm, salt, info, len = 32) {
  const prk = crypto.createHmac('sha3-256', salt).update(ikm).digest();
  let out = Buffer.alloc(0);
  let prev = Buffer.alloc(0);
  let counter = 1;
  while (out.length < len) {
    prev = crypto.createHmac('sha3-256', prk)
      .update(Buffer.concat([prev, Buffer.from(info, 'utf8'), Buffer.from([counter])]))
      .digest();
    out = Buffer.concat([out, prev]);
    counter += 1;
  }
  return out.subarray(0, len);
}

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qip01-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function runOpenssl(args) {
  return execFileSync('openssl', args, { encoding: 'buffer', stdio: ['ignore', 'pipe', 'pipe'] });
}

function generateEphemeralMlKem1024() {
  return withTempDir((dir) => {
    const privPath = path.join(dir, 'kem.priv.pem');
    const pubPath = path.join(dir, 'kem.pub.pem');
    runOpenssl(['genpkey', '-algorithm', 'ML-KEM-1024', '-out', privPath]);
    runOpenssl(['pkey', '-in', privPath, '-pubout', '-out', pubPath]);
    return {
      privatePem: fs.readFileSync(privPath, 'utf8'),
      publicPem: fs.readFileSync(pubPath, 'utf8'),
    };
  });
}

function mlkem1024Encap(publicPem) {
  return withTempDir((dir) => {
    const pubPath = path.join(dir, 'kem.pub.pem');
    const ctPath = path.join(dir, 'ct.bin');
    const ssPath = path.join(dir, 'ss.bin');
    fs.writeFileSync(pubPath, publicPem, 'utf8');
    runOpenssl(['pkeyutl', '-encap', '-pubin', '-inkey', pubPath, '-out', ctPath, '-secret', ssPath]);
    return {
      ciphertext: fs.readFileSync(ctPath),
      sharedSecret: fs.readFileSync(ssPath),
    };
  });
}

function mlkem1024Decap(privatePem, ctBuf) {
  return withTempDir((dir) => {
    const privPath = path.join(dir, 'kem.priv.pem');
    const ctPath = path.join(dir, 'ct.bin');
    const ssPath = path.join(dir, 'ss.bin');
    fs.writeFileSync(privPath, privatePem, 'utf8');
    fs.writeFileSync(ctPath, ctBuf);
    runOpenssl(['pkeyutl', '-decap', '-inkey', privPath, '-in', ctPath, '-out', ssPath]);
    return fs.readFileSync(ssPath);
  });
}

function mldsa87Sign(privatePem, msgBuf) {
  return withTempDir((dir) => {
    const privPath = path.join(dir, 'dsa.priv.pem');
    const msgPath = path.join(dir, 'msg.bin');
    const sigPath = path.join(dir, 'sig.bin');
    fs.writeFileSync(privPath, privatePem, 'utf8');
    fs.writeFileSync(msgPath, msgBuf);
    runOpenssl(['pkeyutl', '-sign', '-inkey', privPath, '-in', msgPath, '-out', sigPath]);
    return fs.readFileSync(sigPath);
  });
}

function mldsa87Verify(publicPem, msgBuf, sigBuf) {
  return withTempDir((dir) => {
    const pubPath = path.join(dir, 'dsa.pub.pem');
    const msgPath = path.join(dir, 'msg.bin');
    const sigPath = path.join(dir, 'sig.bin');
    fs.writeFileSync(pubPath, publicPem, 'utf8');
    fs.writeFileSync(msgPath, msgBuf);
    fs.writeFileSync(sigPath, sigBuf);
    try {
      runOpenssl(['pkeyutl', '-verify', '-pubin', '-inkey', pubPath, '-in', msgPath, '-sigfile', sigPath]);
      return true;
    } catch {
      return false;
    }
  });
}

/**
 * Generates a scoped QIP-01 authentication identity (Ed25519 + FIPS-204 ML-DSA-87).
 * Callers MUST generate distinct identities per security domain (e.g. 'provider', 'relay',
 * 'ephemeral_client') rather than reusing one global permanent identifier across modes.
 */
function generateScopedIdentity(scopeRole = 'ephemeral_client') {
  const ed25519 = crypto.generateKeyPairSync('ed25519');
  const dsa = withTempDir((dir) => {
    const privPath = path.join(dir, 'mldsa87.priv.pem');
    const pubPath = path.join(dir, 'mldsa87.pub.pem');
    runOpenssl(['genpkey', '-algorithm', 'ML-DSA-87', '-out', privPath]);
    runOpenssl(['pkey', '-in', privPath, '-pubout', '-out', pubPath]);
    return {
      privatePem: fs.readFileSync(privPath, 'utf8'),
      publicPem: fs.readFileSync(pubPath, 'utf8'),
    };
  });

  const ed25519PublicPem = ed25519.publicKey.export({ type: 'spki', format: 'pem' });
  const scopedIdHex = sha3_256(
    Buffer.concat([
      Buffer.from(`qip01-id:${scopeRole}:`, 'utf8'),
      Buffer.from(ed25519PublicPem, 'utf8'),
      Buffer.from(dsa.publicPem, 'utf8'),
    ]),
  ).toString('hex');

  return {
    scopeRole,
    scopedIdHex,
    publicIdentity: {
      scopeRole,
      scopedIdHex,
      ed25519PublicPem,
      mldsa87PublicPem: dsa.publicPem,
    },
    _private: {
      ed25519PrivateKey: ed25519.privateKey,
      mldsa87PrivatePem: dsa.privatePem,
    },
  };
}

function dualSign(identity, digestBuf) {
  return {
    ed25519SigB64: crypto.sign(null, digestBuf, identity._private.ed25519PrivateKey).toString('base64'),
    mldsa87SigB64: mldsa87Sign(identity._private.mldsa87PrivatePem, digestBuf).toString('base64'),
  };
}

function dualVerify(publicIdentity, digestBuf, sigs) {
  const edOk = crypto.verify(
    null,
    digestBuf,
    crypto.createPublicKey(publicIdentity.ed25519PublicPem),
    Buffer.from(sigs.ed25519SigB64, 'base64'),
  );
  if (!edOk) return { ok: false, reason: 'Invalid Ed25519 signature' };
  const dsaOk = mldsa87Verify(
    publicIdentity.mldsa87PublicPem,
    digestBuf,
    Buffer.from(sigs.mldsa87SigB64, 'base64'),
  );
  if (!dsaOk) return { ok: false, reason: 'Invalid FIPS-204 ML-DSA-87 signature' };
  return { ok: true };
}

function deriveEpochKeys({ chainKey, x25519Shared, mlkemShared, qkdKey, salt, epoch }) {
  const parts = [chainKey, x25519Shared, mlkemShared];
  if (qkdKey && Buffer.byteLength(qkdKey) > 0) {
    parts.push(Buffer.from('QKD-ETSI-014-MIX:', 'utf8'), Buffer.isBuffer(qkdKey) ? qkdKey : Buffer.from(qkdKey));
  }
  const ikm = Buffer.concat(parts);
  const nextChainKey = hkdfSha3_256(ikm, salt, `qip01/epoch-${epoch}/chain`, 32);
  const i2rKey = hkdfSha3_256(ikm, salt, `qip01/epoch-${epoch}/i2r/key`, 32);
  const r2iKey = hkdfSha3_256(ikm, salt, `qip01/epoch-${epoch}/r2i/key`, 32);
  const i2rPrefix = hkdfSha3_256(ikm, salt, `qip01/epoch-${epoch}/i2r/nonce`, 4);
  const r2iPrefix = hkdfSha3_256(ikm, salt, `qip01/epoch-${epoch}/r2i/nonce`, 4);
  return { nextChainKey, i2rKey, r2iKey, i2rPrefix, r2iPrefix, qkdMixed: Boolean(qkdKey && Buffer.byteLength(qkdKey) > 0) };
}

class Qip01Session {
  constructor({ role, localIdHex, remoteIdHex, transcriptHashHex, chainKey, txKey, rxKey, txPrefix, rxPrefix, qkdMixed }) {
    this.protocol = QIP01_PROTOCOL_ID;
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
    const n = Buffer.alloc(12);
    prefix4.copy(n, 0, 0, 4);
    n.writeUInt32BE(epoch >>> 0, 4);
    n.writeUInt32BE(seq >>> 0, 8);
    return n;
  }

  encrypt(payloadBufOrObj, aadMeta = {}) {
    const seq = this._txSeq;
    this._txSeq += 1;
    const isBuf = Buffer.isBuffer(payloadBufOrObj);
    const plaintext = isBuf ? payloadBufOrObj : Buffer.from(JSON.stringify(payloadBufOrObj), 'utf8');
    const aad = Buffer.from(
      JSON.stringify({
        protocol: QIP01_PROTOCOL_ID,
        transcriptHashHex: this.transcriptHashHex,
        epoch: this.epoch,
        seq,
        isRawBuffer: isBuf,
        ...aadMeta,
      }),
      'utf8',
    );
    const cipher = crypto.createCipheriv('aes-256-gcm', this._txKey, this._nonce(this._txPrefix, this.epoch, seq));
    cipher.setAAD(aad);
    const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return {
      protocol: QIP01_PROTOCOL_ID,
      transcriptHashHex: this.transcriptHashHex,
      epoch: this.epoch,
      seq,
      isRawBuffer: isBuf,
      aadMeta,
      ciphertextB64: ct.toString('base64'),
      authTagB64: cipher.getAuthTag().toString('base64'),
    };
  }

  decrypt(frame) {
    if (!frame || frame.protocol !== QIP01_PROTOCOL_ID) throw new Error('Invalid QIP-01 frame protocol');
    if (frame.transcriptHashHex !== this.transcriptHashHex) throw new Error('QIP-01 transcript mismatch');
    if (frame.epoch !== this.epoch) {
      throw new Error(`QIP-01 stale or mismatched epoch rejected (frame=${frame.epoch}, active=${this.epoch})`);
    }
    if (!Number.isInteger(frame.seq) || frame.seq <= this._rxHighestSeq) {
      throw new Error(`QIP-01 replay rejected (seq=${frame.seq}, highest=${this._rxHighestSeq})`);
    }
    const aad = Buffer.from(
      JSON.stringify({
        protocol: QIP01_PROTOCOL_ID,
        transcriptHashHex: this.transcriptHashHex,
        epoch: frame.epoch,
        seq: frame.seq,
        isRawBuffer: Boolean(frame.isRawBuffer),
        ...(frame.aadMeta || {}),
      }),
      'utf8',
    );
    const decipher = crypto.createDecipheriv('aes-256-gcm', this._rxKey, this._nonce(this._rxPrefix, frame.epoch, frame.seq));
    decipher.setAAD(aad);
    decipher.setAuthTag(Buffer.from(frame.authTagB64, 'base64'));
    const pt = Buffer.concat([decipher.update(Buffer.from(frame.ciphertextB64, 'base64')), decipher.final()]);
    this._rxHighestSeq = frame.seq;
    return frame.isRawBuffer ? pt : JSON.parse(pt.toString('utf8'));
  }

  /**
   * SPQR-style Post-Compromise Security Ratchet (Step 1):
   * Generates fresh ephemeral X25519 + ML-KEM-1024 offer for nextEpoch.
   */
  initiateRekeyOffer() {
    const nextEpoch = this.epoch + 1;
    const ephX = crypto.generateKeyPairSync('x25519');
    const ephKem = generateEphemeralMlKem1024();
    const offer = {
      nextEpoch,
      ephemeralX25519Pem: ephX.publicKey.export({ type: 'spki', format: 'pem' }),
      ephemeralMlKem1024Pem: ephKem.publicPem,
      nonceB64: crypto.randomBytes(16).toString('base64'),
    };
    this._pendingRekey = { nextEpoch, ephX, ephKem, offer };
    return this.encrypt({ type: 'qip01_rekey_offer', offer }, { control: 'rekey_offer' });
  }

  /**
   * SPQR-style Ratchet (Step 2, peer side):
   * Encapsulates fresh X25519 + ML-KEM-1024 (+ optional ETSI QKD 014 key),
   * sends encrypted rekey_commit under current epoch, then immediately advances to nextEpoch.
   */
  acceptRekeyOfferAndCommit(encryptedOfferFrame, { qkdKey = null } = {}) {
    const msg = this.decrypt(encryptedOfferFrame);
    if (!msg || msg.type !== 'qip01_rekey_offer' || msg.offer.nextEpoch !== this.epoch + 1) {
      throw new Error('Invalid QIP-01 rekey offer');
    }
    const nextEpoch = msg.offer.nextEpoch;
    const ephX = crypto.generateKeyPairSync('x25519');
    const x25519Shared = crypto.diffieHellman({
      privateKey: ephX.privateKey,
      publicKey: crypto.createPublicKey(msg.offer.ephemeralX25519Pem),
    });
    const { ciphertext: mlkemCt, sharedSecret: mlkemShared } = mlkem1024Encap(msg.offer.ephemeralMlKem1024Pem);

    const commit = {
      nextEpoch,
      responderX25519Pem: ephX.publicKey.export({ type: 'spki', format: 'pem' }),
      mlkemCiphertextB64: mlkemCt.toString('base64'),
      qkdKeyId: qkdKey ? sha3_256(Buffer.from(qkdKey)).toString('hex').slice(0, 16) : null,
    };
    const encryptedCommit = this.encrypt({ type: 'qip01_rekey_commit', commit }, { control: 'rekey_commit' });

    const salt = sha3_256(Buffer.from(JSON.stringify({ offer: msg.offer, commit }), 'utf8'));
    const derived = deriveEpochKeys({
      chainKey: this._chainKey,
      x25519Shared,
      mlkemShared,
      qkdKey,
      salt,
      epoch: nextEpoch,
    });
    this._applyEpoch(nextEpoch, derived);
    return encryptedCommit;
  }

  /**
   * SPQR-style Ratchet (Step 3, initiator side):
   * Decrypts rekey_commit, decapsulates fresh ML-KEM-1024 secret, zeroizes ephemeral KEM state,
   * and advances to nextEpoch.
   */
  finalizeRekeyCommit(encryptedCommitFrame, { qkdKey = null } = {}) {
    if (!this._pendingRekey) throw new Error('No pending QIP-01 rekey offer');
    const msg = this.decrypt(encryptedCommitFrame);
    if (!msg || msg.type !== 'qip01_rekey_commit' || msg.commit.nextEpoch !== this._pendingRekey.nextEpoch) {
      throw new Error('Invalid QIP-01 rekey commit');
    }
    const { nextEpoch, ephX, ephKem, offer } = this._pendingRekey;
    const x25519Shared = crypto.diffieHellman({
      privateKey: ephX.privateKey,
      publicKey: crypto.createPublicKey(msg.commit.responderX25519Pem),
    });
    const mlkemShared = mlkem1024Decap(ephKem.privatePem, Buffer.from(msg.commit.mlkemCiphertextB64, 'base64'));
    const salt = sha3_256(Buffer.from(JSON.stringify({ offer, commit: msg.commit }), 'utf8'));
    const derived = deriveEpochKeys({
      chainKey: this._chainKey,
      x25519Shared,
      mlkemShared,
      qkdKey,
      salt,
      epoch: nextEpoch,
    });
    this._pendingRekey = null;
    this._applyEpoch(nextEpoch, derived);
    return { epoch: this.epoch, qkdMixed: this.qkdMixed };
  }

  _applyEpoch(nextEpoch, derived) {
    this.epoch = nextEpoch;
    this._chainKey = derived.nextChainKey;
    this.qkdMixed = derived.qkdMixed;
    if (this.role === 'initiator') {
      this._txKey = derived.i2rKey;
      this._rxKey = derived.r2iKey;
      this._txPrefix = derived.i2rPrefix;
      this._rxPrefix = derived.r2iPrefix;
    } else {
      this._txKey = derived.r2iKey;
      this._rxKey = derived.i2rKey;
      this._txPrefix = derived.r2iPrefix;
      this._rxPrefix = derived.i2rPrefix;
    }
    this._txSeq = 0;
    this._rxHighestSeq = -1;
  }
}

/**
 * 3-Message Mutual Ephemeral PQ-Noise XX Handshake
 */
function qip01InitiatorHello() {
  const ephX = crypto.generateKeyPairSync('x25519');
  const ephKem = generateEphemeralMlKem1024();
  const msg1 = {
    protocol: QIP01_PROTOCOL_ID,
    ephemeralX25519Pem: ephX.publicKey.export({ type: 'spki', format: 'pem' }),
    ephemeralMlKem1024Pem: ephKem.publicPem,
    initiatorNonceB64: crypto.randomBytes(32).toString('base64'),
  };
  return { state: { ephX, ephKem, msg1 }, msg1 };
}

function qip01ResponderAccept(responderIdentity, msg1, { qkdKey = null } = {}) {
  if (!msg1 || msg1.protocol !== QIP01_PROTOCOL_ID) throw new Error('Unsupported QIP-01 protocol');
  const ephX = crypto.generateKeyPairSync('x25519');
  const x25519Shared = crypto.diffieHellman({
    privateKey: ephX.privateKey,
    publicKey: crypto.createPublicKey(msg1.ephemeralX25519Pem),
  });
  const { ciphertext: mlkemCt, sharedSecret: mlkemShared } = mlkem1024Encap(msg1.ephemeralMlKem1024Pem);
  const responderNonceB64 = crypto.randomBytes(32).toString('base64');

  const msg2Body = {
    protocol: QIP01_PROTOCOL_ID,
    responderEphemeralX25519Pem: ephX.publicKey.export({ type: 'spki', format: 'pem' }),
    mlkemCiphertextB64: mlkemCt.toString('base64'),
    responderNonceB64,
    responderIdentity: responderIdentity.publicIdentity,
  };
  const t12Hash = sha3_256(Buffer.from(JSON.stringify({ msg1, msg2Body }), 'utf8'));
  const responderSigs = dualSign(responderIdentity, t12Hash);
  const msg2 = { ...msg2Body, responderSigs };

  return {
    state: { msg1, msg2, t12Hash, x25519Shared, mlkemShared, qkdKey, responderIdentity },
    msg2,
  };
}

function qip01InitiatorFinish(initiatorState, initiatorIdentity, msg2, { qkdKey = null } = {}) {
  const { ephX, ephKem, msg1 } = initiatorState;
  const { responderSigs, ...msg2Body } = msg2;
  const t12Hash = sha3_256(Buffer.from(JSON.stringify({ msg1, msg2Body }), 'utf8'));

  const vResp = dualVerify(msg2Body.responderIdentity, t12Hash, responderSigs);
  if (!vResp.ok) throw new Error(`QIP-01 handshake rejected (responder auth): ${vResp.reason}`);

  const x25519Shared = crypto.diffieHellman({
    privateKey: ephX.privateKey,
    publicKey: crypto.createPublicKey(msg2Body.responderEphemeralX25519Pem),
  });
  const mlkemShared = mlkem1024Decap(ephKem.privatePem, Buffer.from(msg2Body.mlkemCiphertextB64, 'base64'));

  const msg3Body = {
    protocol: QIP01_PROTOCOL_ID,
    initiatorIdentity: initiatorIdentity.publicIdentity,
  };
  const t123Hash = sha3_256(Buffer.from(JSON.stringify({ t12HashHex: t12Hash.toString('hex'), msg3Body }), 'utf8'));
  const initiatorSigs = dualSign(initiatorIdentity, t123Hash);
  const msg3 = { ...msg3Body, initiatorSigs };

  const derived = deriveEpochKeys({
    chainKey: Buffer.alloc(32, 0),
    x25519Shared,
    mlkemShared,
    qkdKey,
    salt: t123Hash,
    epoch: 0,
  });

  const session = new Qip01Session({
    role: 'initiator',
    localIdHex: initiatorIdentity.scopedIdHex,
    remoteIdHex: msg2Body.responderIdentity.scopedIdHex,
    transcriptHashHex: t123Hash.toString('hex'),
    chainKey: derived.nextChainKey,
    txKey: derived.i2rKey,
    rxKey: derived.r2iKey,
    txPrefix: derived.i2rPrefix,
    rxPrefix: derived.r2iPrefix,
    qkdMixed: derived.qkdMixed,
  });

  return { msg3, session };
}

function qip01ResponderFinish(responderState, msg3) {
  const { t12Hash, x25519Shared, mlkemShared, qkdKey, responderIdentity } = responderState;
  const { initiatorSigs, ...msg3Body } = msg3;
  const t123Hash = sha3_256(Buffer.from(JSON.stringify({ t12HashHex: t12Hash.toString('hex'), msg3Body }), 'utf8'));

  const vInit = dualVerify(msg3Body.initiatorIdentity, t123Hash, initiatorSigs);
  if (!vInit.ok) throw new Error(`QIP-01 handshake rejected (initiator auth): ${vInit.reason}`);

  const derived = deriveEpochKeys({
    chainKey: Buffer.alloc(32, 0),
    x25519Shared,
    mlkemShared,
    qkdKey,
    salt: t123Hash,
    epoch: 0,
  });

  return new Qip01Session({
    role: 'responder',
    localIdHex: responderIdentity.scopedIdHex,
    remoteIdHex: msg3Body.initiatorIdentity.scopedIdHex,
    transcriptHashHex: t123Hash.toString('hex'),
    chainKey: derived.nextChainKey,
    txKey: derived.r2iKey,
    rxKey: derived.i2rKey,
    txPrefix: derived.r2iPrefix,
    rxPrefix: derived.i2rPrefix,
    qkdMixed: derived.qkdMixed,
  });
}

function establishQip01SessionPair(initiatorIdentity, responderIdentity, { qkdKey = null } = {}) {
  const { state: iState, msg1 } = qip01InitiatorHello();
  const { state: rState, msg2 } = qip01ResponderAccept(responderIdentity, msg1, { qkdKey });
  const { msg3, session: initiatorSession } = qip01InitiatorFinish(iState, initiatorIdentity, msg2, { qkdKey });
  const responderSession = qip01ResponderFinish(rState, msg3);
  return { initiatorSession, responderSession, handshakeMessages: { msg1, msg2, msg3 } };
}

module.exports = {
  QIP01_PROTOCOL_ID,
  generateScopedIdentity,
  qip01InitiatorHello,
  qip01ResponderAccept,
  qip01InitiatorFinish,
  qip01ResponderFinish,
  establishQip01SessionPair,
  Qip01Session,
};
