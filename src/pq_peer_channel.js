'use strict';

/**
 * Tsotchke Verified Compute Chain — Hybrid Post-Quantum E2E Peer Channel
 *
 * Protocol: HYBRID-PQC-E2E-v1
 *   - Key Exchange:  X25519 (classical ECDH) + FIPS-203 ML-KEM-1024 (NIST Level 5 PQ KEM)
 *   - Peer Identity: Ed25519 + FIPS-204 ML-DSA-87 (NIST Level 5 PQ signature) over full handshake transcript
 *   - Key Schedule:  HKDF-SHA3-256(ikm = x25519Shared || mlkem1024Shared, salt = transcriptHash, info = direction)
 *   - Data Plane:    AES-256-GCM AEAD with deterministic monotonic 96-bit nonces + AAD binding + replay guard
 *
 * Honest cryptographic scope:
 *   This is Post-Quantum Cryptography (PQC) over classical P2P/WebRTC/libp2p/TCP links to defeat
 *   Harvest-Now-Decrypt-Later (HNDL) and Shor's algorithm. It is NOT optical Quantum Key Distribution (QKD).
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const PROTOCOL_ID = 'TSOTCHKE-HYBRID-PQC-E2E-v1';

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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tsotchke-pqc-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function runOpenssl(args) {
  return execFileSync('openssl', args, { encoding: 'buffer', stdio: ['ignore', 'pipe', 'pipe'] });
}

/**
 * Generates a hybrid classical + NIST Level 5 Post-Quantum peer identity:
 *   - ML-KEM-1024 (FIPS 203) static/ephemeral KEM keypair
 *   - ML-DSA-87   (FIPS 204) authentication signing keypair
 *   - X25519      (RFC 7748) classical ECDH keypair
 *   - Ed25519     (RFC 8032) classical signing keypair
 */
function generateHybridPqPeerIdentity(peerId) {
  const id = String(peerId || `peer-${crypto.randomBytes(6).toString('hex')}`);

  const x25519 = crypto.generateKeyPairSync('x25519');
  const ed25519 = crypto.generateKeyPairSync('ed25519');

  const pq = withTempDir((dir) => {
    const kemPrivPath = path.join(dir, 'mlkem1024.priv.pem');
    const kemPubPath = path.join(dir, 'mlkem1024.pub.pem');
    const dsaPrivPath = path.join(dir, 'mldsa87.priv.pem');
    const dsaPubPath = path.join(dir, 'mldsa87.pub.pem');

    runOpenssl(['genpkey', '-algorithm', 'ML-KEM-1024', '-out', kemPrivPath]);
    runOpenssl(['pkey', '-in', kemPrivPath, '-pubout', '-out', kemPubPath]);

    runOpenssl(['genpkey', '-algorithm', 'ML-DSA-87', '-out', dsaPrivPath]);
    runOpenssl(['pkey', '-in', dsaPrivPath, '-pubout', '-out', dsaPubPath]);

    return {
      mlkem1024PrivatePem: fs.readFileSync(kemPrivPath, 'utf8'),
      mlkem1024PublicPem: fs.readFileSync(kemPubPath, 'utf8'),
      mldsa87PrivatePem: fs.readFileSync(dsaPrivPath, 'utf8'),
      mldsa87PublicPem: fs.readFileSync(dsaPubPath, 'utf8'),
    };
  });

  const publicBundle = {
    peerId: id,
    protocol: PROTOCOL_ID,
    x25519PublicPem: x25519.publicKey.export({ type: 'spki', format: 'pem' }),
    ed25519PublicPem: ed25519.publicKey.export({ type: 'spki', format: 'pem' }),
    mlkem1024PublicPem: pq.mlkem1024PublicPem,
    mldsa87PublicPem: pq.mldsa87PublicPem,
  };

  return {
    peerId: id,
    publicBundle,
    _private: {
      x25519PrivateKey: x25519.privateKey,
      ed25519PrivateKey: ed25519.privateKey,
      mlkem1024PrivatePem: pq.mlkem1024PrivatePem,
      mldsa87PrivatePem: pq.mldsa87PrivatePem,
    },
  };
}

function mlkem1024Encapsulate(recipientMlkemPublicPem) {
  return withTempDir((dir) => {
    const pubPath = path.join(dir, 'pub.pem');
    const ctPath = path.join(dir, 'ct.bin');
    const ssPath = path.join(dir, 'ss.bin');
    fs.writeFileSync(pubPath, recipientMlkemPublicPem, 'utf8');
    runOpenssl(['pkeyutl', '-encap', '-pubin', '-inkey', pubPath, '-out', ctPath, '-secret', ssPath]);
    return {
      ciphertext: fs.readFileSync(ctPath),
      sharedSecret: fs.readFileSync(ssPath),
    };
  });
}

function mlkem1024Decapsulate(recipientMlkemPrivatePem, ciphertextBuf) {
  return withTempDir((dir) => {
    const privPath = path.join(dir, 'priv.pem');
    const ctPath = path.join(dir, 'ct.bin');
    const ssPath = path.join(dir, 'ss.bin');
    fs.writeFileSync(privPath, recipientMlkemPrivatePem, 'utf8');
    fs.writeFileSync(ctPath, ciphertextBuf);
    runOpenssl(['pkeyutl', '-decap', '-inkey', privPath, '-in', ctPath, '-out', ssPath]);
    return fs.readFileSync(ssPath);
  });
}

function mldsa87Sign(mldsaPrivatePem, messageBuf) {
  return withTempDir((dir) => {
    const privPath = path.join(dir, 'dsa.priv.pem');
    const msgPath = path.join(dir, 'msg.bin');
    const sigPath = path.join(dir, 'sig.bin');
    fs.writeFileSync(privPath, mldsaPrivatePem, 'utf8');
    fs.writeFileSync(msgPath, messageBuf);
    runOpenssl(['pkeyutl', '-sign', '-inkey', privPath, '-in', msgPath, '-out', sigPath]);
    return fs.readFileSync(sigPath);
  });
}

function mldsa87Verify(mldsaPublicPem, messageBuf, sigBuf) {
  return withTempDir((dir) => {
    const pubPath = path.join(dir, 'dsa.pub.pem');
    const msgPath = path.join(dir, 'msg.bin');
    const sigPath = path.join(dir, 'sig.bin');
    fs.writeFileSync(pubPath, mldsaPublicPem, 'utf8');
    fs.writeFileSync(msgPath, messageBuf);
    fs.writeFileSync(sigPath, sigBuf);
    try {
      runOpenssl(['pkeyutl', '-verify', '-pubin', '-inkey', pubPath, '-in', msgPath, '-sigfile', sigPath]);
      return true;
    } catch {
      return false;
    }
  });
}

function buildHandshakeTranscript({
  initiatorPeerId,
  responderPeerId,
  initiatorEphemeralX25519Pem,
  responderX25519Pem,
  responderMlkem1024Pem,
  mlkemCiphertextB64,
  nonceB64,
}) {
  return Buffer.from(
    JSON.stringify({
      protocol: PROTOCOL_ID,
      initiatorPeerId,
      responderPeerId,
      initiatorEphemeralX25519Pem,
      responderX25519Pem,
      responderMlkem1024Pem,
      mlkemCiphertextB64,
      nonceB64,
    }),
    'utf8',
  );
}

class HybridPqSession {
  constructor({ role, localPeerId, remotePeerId, transcriptHashHex, txKey, rxKey, txNoncePrefix, rxNoncePrefix }) {
    this.protocol = PROTOCOL_ID;
    this.role = role;
    this.localPeerId = localPeerId;
    this.remotePeerId = remotePeerId;
    this.transcriptHashHex = transcriptHashHex;
    this._txKey = txKey;
    this._rxKey = rxKey;
    this._txNoncePrefix = txNoncePrefix;
    this._rxNoncePrefix = rxNoncePrefix;
    this._txSeq = 0;
    this._rxHighestSeq = -1;
  }

  _buildNonce(prefix4, seq) {
    const nonce = Buffer.alloc(12);
    prefix4.copy(nonce, 0, 0, 4);
    nonce.writeBigUInt64BE(BigInt(seq), 4);
    return nonce;
  }

  encryptJson(payload, aadContext = {}) {
    const seq = this._txSeq;
    this._txSeq += 1;
    const nonce = this._buildNonce(this._txNoncePrefix, seq);
    const aad = Buffer.from(
      JSON.stringify({
        protocol: PROTOCOL_ID,
        transcriptHashHex: this.transcriptHashHex,
        from: this.localPeerId,
        to: this.remotePeerId,
        seq,
        ...aadContext,
      }),
      'utf8',
    );
    const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
    const cipher = crypto.createCipheriv('aes-256-gcm', this._txKey, nonce);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      protocol: PROTOCOL_ID,
      cipher: 'AES-256-GCM',
      kem: 'X25519+ML-KEM-1024',
      auth: 'Ed25519+ML-DSA-87',
      transcriptHashHex: this.transcriptHashHex,
      from: this.localPeerId,
      to: this.remotePeerId,
      seq,
      aadContext,
      ciphertextB64: ciphertext.toString('base64'),
      authTagB64: authTag.toString('base64'),
    };
  }

  decryptJson(envelope) {
    if (!envelope || envelope.protocol !== PROTOCOL_ID) {
      throw new Error('Invalid hybrid PQ envelope protocol');
    }
    if (envelope.transcriptHashHex !== this.transcriptHashHex) {
      throw new Error('Envelope transcriptHashHex mismatch');
    }
    if (!Number.isInteger(envelope.seq) || envelope.seq <= this._rxHighestSeq) {
      throw new Error(`Replay or out-of-order PQ frame rejected (seq=${envelope.seq}, highest=${this._rxHighestSeq})`);
    }
    const nonce = this._buildNonce(this._rxNoncePrefix, envelope.seq);
    const aad = Buffer.from(
      JSON.stringify({
        protocol: PROTOCOL_ID,
        transcriptHashHex: this.transcriptHashHex,
        from: envelope.from,
        to: envelope.to,
        seq: envelope.seq,
        ...(envelope.aadContext || {}),
      }),
      'utf8',
    );
    const decipher = crypto.createDecipheriv('aes-256-gcm', this._rxKey, nonce);
    decipher.setAAD(aad);
    decipher.setAuthTag(Buffer.from(envelope.authTagB64, 'base64'));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertextB64, 'base64')),
      decipher.final(),
    ]);
    this._rxHighestSeq = envelope.seq;
    return JSON.parse(plaintext.toString('utf8'));
  }

  summary() {
    return {
      protocol: this.protocol,
      kem: 'X25519 + FIPS-203 ML-KEM-1024',
      signature: 'Ed25519 + FIPS-204 ML-DSA-87',
      aead: 'AES-256-GCM (HKDF-SHA3-256)',
      localPeerId: this.localPeerId,
      remotePeerId: this.remotePeerId,
      transcriptHashHex: this.transcriptHashHex,
      honestScopeDisclosure:
        'Post-Quantum Cryptography (PQC) over classical P2P transport to defend against Harvest-Now-Decrypt-Later and Shor algorithms. Not optical QKD.',
    };
  }
}

/**
 * Initiator side of Hybrid PQ Handshake:
 *  1. Generates ephemeral X25519 keypair + 32-byte random nonce
 *  2. Computes X25519 ECDH with responder's X25519 public key
 *  3. Encapsulates 32-byte shared secret with responder's FIPS-203 ML-KEM-1024 public key
 *  4. Signs full handshake transcript with BOTH Ed25519 AND FIPS-204 ML-DSA-87
 *  5. Derives directional AES-256-GCM keys via HKDF-SHA3-256
 */
function initiateHybridPqHandshake(initiatorIdentity, responderPublicBundle) {
  const ephX25519 = crypto.generateKeyPairSync('x25519');
  const initiatorEphemeralX25519Pem = ephX25519.publicKey.export({ type: 'spki', format: 'pem' });
  const responderX25519Key = crypto.createPublicKey(responderPublicBundle.x25519PublicPem);

  const x25519Shared = crypto.diffieHellman({
    privateKey: ephX25519.privateKey,
    publicKey: responderX25519Key,
  });

  const { ciphertext: mlkemCt, sharedSecret: mlkemShared } = mlkem1024Encapsulate(
    responderPublicBundle.mlkem1024PublicPem,
  );

  const nonceB64 = crypto.randomBytes(32).toString('base64');
  const mlkemCiphertextB64 = mlkemCt.toString('base64');

  const transcript = buildHandshakeTranscript({
    initiatorPeerId: initiatorIdentity.peerId,
    responderPeerId: responderPublicBundle.peerId,
    initiatorEphemeralX25519Pem,
    responderX25519Pem: responderPublicBundle.x25519PublicPem,
    responderMlkem1024Pem: responderPublicBundle.mlkem1024PublicPem,
    mlkemCiphertextB64,
    nonceB64,
  });
  const transcriptHash = sha3_256(transcript);

  const ed25519Sig = crypto.sign(null, transcriptHash, initiatorIdentity._private.ed25519PrivateKey);
  const mldsa87Sig = mldsa87Sign(initiatorIdentity._private.mldsa87PrivatePem, transcriptHash);

  const ikm = Buffer.concat([x25519Shared, mlkemShared]);
  const i2rKey = hkdfSha3_256(ikm, transcriptHash, 'tsotchke/pqc-e2e/i2r/key', 32);
  const r2iKey = hkdfSha3_256(ikm, transcriptHash, 'tsotchke/pqc-e2e/r2i/key', 32);
  const i2rPrefix = hkdfSha3_256(ikm, transcriptHash, 'tsotchke/pqc-e2e/i2r/nonce', 4);
  const r2iPrefix = hkdfSha3_256(ikm, transcriptHash, 'tsotchke/pqc-e2e/r2i/nonce', 4);

  const handshakeMessage = {
    protocol: PROTOCOL_ID,
    initiatorPeerId: initiatorIdentity.peerId,
    responderPeerId: responderPublicBundle.peerId,
    initiatorEphemeralX25519Pem,
    mlkemCiphertextB64,
    nonceB64,
    ed25519SigB64: ed25519Sig.toString('base64'),
    mldsa87SigB64: mldsa87Sig.toString('base64'),
  };

  const session = new HybridPqSession({
    role: 'initiator',
    localPeerId: initiatorIdentity.peerId,
    remotePeerId: responderPublicBundle.peerId,
    transcriptHashHex: transcriptHash.toString('hex'),
    txKey: i2rKey,
    rxKey: r2iKey,
    txNoncePrefix: i2rPrefix,
    rxNoncePrefix: r2iPrefix,
  });

  return { handshakeMessage, session };
}

/**
 * Responder side of Hybrid PQ Handshake:
 *  1. Verifies BOTH Ed25519 AND FIPS-204 ML-DSA-87 signatures over the reconstructed transcript (fail-closed)
 *  2. Computes X25519 ECDH + ML-KEM-1024 decapsulation
 *  3. Derives identical directional AES-256-GCM keys via HKDF-SHA3-256
 */
function acceptHybridPqHandshake(responderIdentity, initiatorPublicBundle, handshakeMessage) {
  if (!handshakeMessage || handshakeMessage.protocol !== PROTOCOL_ID) {
    throw new Error('Unsupported PQ handshake protocol');
  }
  if (handshakeMessage.responderPeerId !== responderIdentity.peerId) {
    throw new Error('PQ handshake responderPeerId mismatch');
  }

  const transcript = buildHandshakeTranscript({
    initiatorPeerId: handshakeMessage.initiatorPeerId,
    responderPeerId: responderIdentity.peerId,
    initiatorEphemeralX25519Pem: handshakeMessage.initiatorEphemeralX25519Pem,
    responderX25519Pem: responderIdentity.publicBundle.x25519PublicPem,
    responderMlkem1024Pem: responderIdentity.publicBundle.mlkem1024PublicPem,
    mlkemCiphertextB64: handshakeMessage.mlkemCiphertextB64,
    nonceB64: handshakeMessage.nonceB64,
  });
  const transcriptHash = sha3_256(transcript);

  // Verify classical Ed25519 signature
  const edOk = crypto.verify(
    null,
    transcriptHash,
    crypto.createPublicKey(initiatorPublicBundle.ed25519PublicPem),
    Buffer.from(handshakeMessage.ed25519SigB64, 'base64'),
  );
  if (!edOk) throw new Error('PQ handshake rejected: invalid Ed25519 transcript signature');

  // Verify post-quantum FIPS-204 ML-DSA-87 signature
  const dsaOk = mldsa87Verify(
    initiatorPublicBundle.mldsa87PublicPem,
    transcriptHash,
    Buffer.from(handshakeMessage.mldsa87SigB64, 'base64'),
  );
  if (!dsaOk) throw new Error('PQ handshake rejected: invalid FIPS-204 ML-DSA-87 transcript signature');

  const x25519Shared = crypto.diffieHellman({
    privateKey: responderIdentity._private.x25519PrivateKey,
    publicKey: crypto.createPublicKey(handshakeMessage.initiatorEphemeralX25519Pem),
  });

  const mlkemShared = mlkem1024Decapsulate(
    responderIdentity._private.mlkem1024PrivatePem,
    Buffer.from(handshakeMessage.mlkemCiphertextB64, 'base64'),
  );

  const ikm = Buffer.concat([x25519Shared, mlkemShared]);
  const i2rKey = hkdfSha3_256(ikm, transcriptHash, 'tsotchke/pqc-e2e/i2r/key', 32);
  const r2iKey = hkdfSha3_256(ikm, transcriptHash, 'tsotchke/pqc-e2e/r2i/key', 32);
  const i2rPrefix = hkdfSha3_256(ikm, transcriptHash, 'tsotchke/pqc-e2e/i2r/nonce', 4);
  const r2iPrefix = hkdfSha3_256(ikm, transcriptHash, 'tsotchke/pqc-e2e/r2i/nonce', 4);

  return new HybridPqSession({
    role: 'responder',
    localPeerId: responderIdentity.peerId,
    remotePeerId: initiatorPublicBundle.peerId,
    transcriptHashHex: transcriptHash.toString('hex'),
    txKey: r2iKey,
    rxKey: i2rKey,
    txNoncePrefix: r2iPrefix,
    rxNoncePrefix: i2rPrefix,
  });
}

module.exports = {
  PROTOCOL_ID,
  generateHybridPqPeerIdentity,
  initiateHybridPqHandshake,
  acceptHybridPqHandshake,
  HybridPqSession,
};
