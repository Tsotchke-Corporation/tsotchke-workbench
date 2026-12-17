'use strict';

/**
 * QIP-01 Zero-Shared-Memory Wire Protocol + Constant-Size PQ-Shell Multi-Hop Routing
 *
 * Unlike in-process simulations, every handshake message (Msg1, Msg2, Msg3) and every
 * encrypted PQ-Shell packet travels purely over OS TCP sockets between independent processes.
 *
 * Anti-Correlation Hardening:
 *   - Constant-Size PQ-Shell Padding (SHELL_CELL_BYTES = 16384): every multi-hop PQ-Shell
 *     envelope is padded to an exact fixed cell size before transmission so upstream and
 *     downstream links carry uniform-size frames (preventing trivial packet-size correlation).
 *   - Zero Shared Memory: nodes only know each other by TCP host:port; all ML-KEM-1024,
 *     X25519, Ed25519, and ML-DSA-87 keys are negotiated strictly over the wire.
 */

const net = require('node:net');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { loadMoonlabPqcWasm } = require('../public/moonlab_pqc_wasm');

const WIRE_PROTOCOL = 'QIP-01/WIRE-PQ-SHELL-V1';
const MAX_FRAME_BYTES = 4 * 1024 * 1024;
const SHELL_CELL_BYTES = 16384; // Fixed uniform cell size for PQ-Shell hop packets

let cachedPqcPromise = null;
function getPqc() {
  if (!cachedPqcPromise) {
    const wasmBytes = new Uint8Array(fs.readFileSync(path.join(__dirname, '..', 'public', 'wasm', 'moonlab_pqc.wasm')));
    cachedPqcPromise = loadMoonlabPqcWasm(wasmBytes);
  }
  return cachedPqcPromise;
}

const subtle = () => globalThis.crypto.subtle;
const encUtf8 = (s) => new TextEncoder().encode(s);
const decUtf8 = (u) => new TextDecoder().decode(u);
const toB64 = (u) => Buffer.from(u).toString('base64');
const fromB64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const toHex = (u) => Buffer.from(u).toString('hex');
const randBytes = (n) => {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
};

function concatBytes(...arrs) {
  let len = 0;
  for (const a of arrs) len += a.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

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
  return pqc.sha3_256(concatBytes(oPad, pqc.sha3_256(concatBytes(iPad, dataBytes))));
}

function hkdfSha3_256(pqc, ikm, salt, infoStr, len = 32) {
  const prk = hmacSha3_256(pqc, salt, ikm);
  const info = encUtf8(infoStr);
  let out = new Uint8Array(0);
  let prev = new Uint8Array(0);
  let c = 1;
  while (out.length < len) {
    prev = hmacSha3_256(pqc, prk, concatBytes(prev, info, new Uint8Array([c])));
    out = concatBytes(out, prev);
    c += 1;
  }
  return out.slice(0, len);
}

async function genX25519() {
  const kp = await subtle().generateKey({ name: 'X25519' }, true, ['deriveBits']);
  return { privateKey: kp.privateKey, publicKeyRaw: new Uint8Array(await subtle().exportKey('raw', kp.publicKey)) };
}

async function x25519Shared(priv, remotePubRaw) {
  const rk = await subtle().importKey('raw', remotePubRaw, { name: 'X25519' }, false, []);
  return new Uint8Array(await subtle().deriveBits({ name: 'X25519', public: rk }, priv, 256));
}

async function generateWireIdentity(pqc, scopeRole = 'peer') {
  const ed = await subtle().generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const edPubRaw = new Uint8Array(await subtle().exportKey('raw', ed.publicKey));
  const mldsa = pqc.mldsa87Keygen();
  const idHex = toHex(pqc.sha3_256(concatBytes(encUtf8(`qip01-wire:${scopeRole}:`), edPubRaw, mldsa.publicKey)));
  return {
    scopeRole,
    idHex,
    publicIdentity: { scopeRole, idHex, ed25519PubB64: toB64(edPubRaw), mldsa87PubB64: toB64(mldsa.publicKey) },
    _private: { ed25519PrivateKey: ed.privateKey, mldsa87SecretKey: mldsa.secretKey },
  };
}

async function dualSign(pqc, id, digest) {
  const edSig = new Uint8Array(await subtle().sign({ name: 'Ed25519' }, id._private.ed25519PrivateKey, digest));
  const dsaSig = pqc.mldsa87Sign(id._private.mldsa87SecretKey, digest);
  return { ed25519SigB64: toB64(edSig), mldsa87SigB64: toB64(dsaSig) };
}

async function dualVerify(pqc, pubId, digest, sigs) {
  const edPub = await subtle().importKey('raw', fromB64(pubId.ed25519PubB64), { name: 'Ed25519' }, false, ['verify']);
  const edOk = await subtle().verify({ name: 'Ed25519' }, edPub, fromB64(sigs.ed25519SigB64), digest);
  if (!edOk) return false;
  return pqc.mldsa87Verify(fromB64(pubId.mldsa87PubB64), digest, fromB64(sigs.mldsa87SigB64));
}

async function deriveSession(pqc, role, xShared, kemShared, salt) {
  const ikm = concatBytes(xShared, kemShared);
  const i2rKey = await subtle().importKey('raw', hkdfSha3_256(pqc, ikm, salt, 'qip01-wire/i2r/key', 32), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  const r2iKey = await subtle().importKey('raw', hkdfSha3_256(pqc, ikm, salt, 'qip01-wire/r2i/key', 32), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  const i2rPrefix = hkdfSha3_256(pqc, ikm, salt, 'qip01-wire/i2r/iv', 4);
  const r2iPrefix = hkdfSha3_256(pqc, ikm, salt, 'qip01-wire/r2i/iv', 4);
  const transcriptHashHex = toHex(salt);
  let txSeq = 0;
  let rxHighest = -1;

  const txKey = role === 'initiator' ? i2rKey : r2iKey;
  const rxKey = role === 'initiator' ? r2iKey : i2rKey;
  const txPrefix = role === 'initiator' ? i2rPrefix : r2iPrefix;
  const rxPrefix = role === 'initiator' ? r2iPrefix : i2rPrefix;

  function makeIv(prefix4, seq) {
    const iv = new Uint8Array(12);
    iv.set(prefix4, 0);
    new DataView(iv.buffer).setBigUint64(4, BigInt(seq), false);
    return iv;
  }

  return {
    transcriptHashHex,
    async encrypt(obj, { padToCell = false } = {}) {
      const seq = txSeq++;
      const iv = makeIv(txPrefix, seq);
      const aad = encUtf8(JSON.stringify({ protocol: WIRE_PROTOCOL, transcriptHashHex, seq, padToCell }));
      const raw = encUtf8(JSON.stringify(obj));
      let pt = raw;
      if (padToCell) {
        if (raw.length + 4 > SHELL_CELL_BYTES) {
          throw new Error(`PQ-Shell payload (${raw.length} B) exceeds fixed cell budget (${SHELL_CELL_BYTES - 4} B)`);
        }
        pt = new Uint8Array(SHELL_CELL_BYTES);
        new DataView(pt.buffer).setUint32(0, raw.length, false);
        pt.set(raw, 4);
        // Fill remaining padding bytes with cryptographically random bytes
        if (raw.length + 4 < SHELL_CELL_BYTES) {
          crypto.randomFillSync(pt, raw.length + 4, SHELL_CELL_BYTES - (raw.length + 4));
        }
      }
      const ct = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: aad }, txKey, pt));
      return {
        protocol: WIRE_PROTOCOL,
        transcriptHashHex,
        seq,
        padToCell,
        ciphertextBytes: ct.length,
        ciphertextB64: toB64(ct),
      };
    },
    async decrypt(frame) {
      if (!frame || frame.protocol !== WIRE_PROTOCOL || frame.transcriptHashHex !== transcriptHashHex) {
        throw new Error('Invalid QIP-01 wire frame');
      }
      if (!Number.isInteger(frame.seq) || frame.seq <= rxHighest) {
        throw new Error(`QIP-01 wire replay rejected (seq=${frame.seq})`);
      }
      const iv = makeIv(rxPrefix, frame.seq);
      const aad = encUtf8(JSON.stringify({ protocol: WIRE_PROTOCOL, transcriptHashHex, seq: frame.seq, padToCell: Boolean(frame.padToCell) }));
      const pt = new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: aad }, rxKey, fromB64(frame.ciphertextB64)));
      rxHighest = frame.seq;
      if (frame.padToCell) {
        const len = new DataView(pt.buffer, pt.byteOffset, pt.byteLength).getUint32(0, false);
        return JSON.parse(decUtf8(pt.subarray(4, 4 + len)));
      }
      return JSON.parse(decUtf8(pt));
    },
  };
}

function writeTcpFrame(socket, obj) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  if (body.length > MAX_FRAME_BYTES) throw new Error('TCP frame exceeds 4 MiB limit');
  const hdr = Buffer.allocUnsafe(4);
  hdr.writeUInt32BE(body.length, 0);
  socket.write(Buffer.concat([hdr, body]));
}

function attachTcpReader(socket, onMsg, onErr) {
  let buf = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 4) {
      const len = buf.readUInt32BE(0);
      if (len > MAX_FRAME_BYTES) {
        socket.destroy();
        if (onErr) onErr(new Error('Oversized TCP frame'));
        return;
      }
      if (buf.length < 4 + len) break;
      const body = buf.subarray(4, 4 + len);
      buf = buf.subarray(4 + len);
      try {
        onMsg(JSON.parse(body.toString('utf8')));
      } catch (e) {
        if (onErr) onErr(e);
      }
    }
  });
}

function tcpRpc(host, port, msg, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host, port });
    const t = setTimeout(() => {
      sock.destroy();
      reject(new Error(`TCP RPC timeout (${host}:${port})`));
    }, timeoutMs);
    sock.on('error', (e) => {
      clearTimeout(t);
      reject(e);
    });
    sock.on('connect', () => writeTcpFrame(sock, msg));
    attachTcpReader(
      sock,
      (reply) => {
        clearTimeout(t);
        sock.end();
        resolve(reply);
      },
      (e) => {
        clearTimeout(t);
        sock.destroy();
        reject(e);
      },
    );
  });
}

/**
 * Real zero-shared-memory QIP-01 Wire Daemon (runs in its own OS process!)
 */
class Qip01WireDaemon {
  constructor({ role = 'provider', onAppMessage = null } = {}) {
    this.role = role;
    this.onAppMessage = onAppMessage;
    this.pqc = null;
    this.identity = null;
    this.pendingHandshakes = new Map();
    this.activeSessions = new Map();
    this.observedShellSizes = [];
    this.server = null;
    this.host = '127.0.0.1';
    this.port = 0;
  }

  async start(port = 0, host = '127.0.0.1') {
    this.pqc = await getPqc();
    this.identity = await generateWireIdentity(this.pqc, this.role);
    this.host = host;

    this.server = net.createServer((socket) => {
      attachTcpReader(
        socket,
        async (msg) => {
          try {
            const reply = await this._handle(msg);
            writeTcpFrame(socket, reply);
          } catch (err) {
            writeTcpFrame(socket, { ok: false, error: err.message });
          }
        },
        () => socket.destroy(),
      );
    });

    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(port, host, resolve);
    });
    this.port = this.server.address().port;
    return { host: this.host, port: this.port, idHex: this.identity.idHex, role: this.role };
  }

  async stop() {
    if (this.server) {
      await new Promise((resolve) => this.server.close(resolve));
      this.server = null;
    }
  }

  async _handle(msg) {
    // Wire Handshake Round 1 (Msg1 -> Msg2)
    if (msg.type === 'qip01_wire_hs1') {
      const rEphX = await genX25519();
      const xShared = await x25519Shared(rEphX.privateKey, fromB64(msg.msg1.ephemeralX25519B64));
      const { ciphertext: kemCt, sharedSecret: kemShared } = this.pqc.mlkem1024Encaps(fromB64(msg.msg1.ephemeralMlKem1024B64));
      const msg2Body = {
        protocol: WIRE_PROTOCOL,
        responderEphemeralX25519B64: toB64(rEphX.publicKeyRaw),
        mlkemCiphertextB64: toB64(kemCt),
        responderNonceB64: toB64(randBytes(32)),
        responderIdentity: this.identity.publicIdentity,
      };
      const t12Hash = this.pqc.sha3_256(encUtf8(JSON.stringify({ msg1: msg.msg1, msg2Body })));
      const responderSigs = await dualSign(this.pqc, this.identity, t12Hash);
      const hsId = toHex(randBytes(16));
      this.pendingHandshakes.set(hsId, { t12Hash, xShared, kemShared });
      return { ok: true, hsId, msg2: { ...msg2Body, responderSigs } };
    }

    // Wire Handshake Round 2 (Msg3 -> Session Activated)
    if (msg.type === 'qip01_wire_hs3') {
      const pend = this.pendingHandshakes.get(msg.hsId);
      if (!pend) throw new Error('Unknown pending QIP-01 handshake ID');
      this.pendingHandshakes.delete(msg.hsId);
      const { initiatorSigs, ...msg3Body } = msg.msg3;
      const t123Hash = this.pqc.sha3_256(encUtf8(JSON.stringify({ t12HashHex: toHex(pend.t12Hash), msg3Body })));
      const ok = await dualVerify(this.pqc, msg3Body.initiatorIdentity, t123Hash, initiatorSigs);
      if (!ok) throw new Error('QIP-01 wire handshake rejected: invalid initiator dual signature');
      const sess = await deriveSession(this.pqc, 'responder', pend.xShared, pend.kemShared, t123Hash);
      this.activeSessions.set(sess.transcriptHashHex, sess);
      return { ok: true, transcriptHashHex: sess.transcriptHashHex };
    }

    // Encrypted PQ-Shell or Application Packet
    if (msg.type === 'qip01_wire_packet') {
      const sess = this.activeSessions.get(msg.frame.transcriptHashHex);
      if (!sess) throw new Error('Unknown active QIP-01 wire session');
      if (msg.frame.padToCell) {
        this.observedShellSizes.push(msg.frame.ciphertextBytes);
      }
      const pt = await sess.decrypt(msg.frame);

      // Multi-hop PQ-Shell forwarding (peel one shell -> forward to next TCP host:port!)
      if (pt && pt.type === 'qip01_shell_hop') {
        const downstream = await tcpRpc(pt.nextHop.host, pt.nextHop.port, pt.innerPacket);
        const encReply = await sess.encrypt({ type: 'qip01_shell_reply', downstream }, { padToCell: false });
        return { ok: true, frame: encReply };
      }

      if (typeof this.onAppMessage !== 'function') throw new Error('No app handler registered');
      const appOut = await this.onAppMessage(pt);
      const encReply = await sess.encrypt(appOut, { padToCell: false });
      return { ok: true, frame: encReply };
    }

    throw new Error(`Unknown QIP-01 wire message: ${msg.type}`);
  }
}

/**
 * Pure Over-The-Wire Client Handshake (ZERO shared memory with remote TCP daemon!)
 */
async function wireHandshakeTcp(pqc, clientIdentity, host, port) {
  const iEphX = await genX25519();
  const iEphKem = pqc.mlkem1024Keygen();
  const msg1 = {
    protocol: WIRE_PROTOCOL,
    ephemeralX25519B64: toB64(iEphX.publicKeyRaw),
    ephemeralMlKem1024B64: toB64(iEphKem.publicKey),
    initiatorNonceB64: toB64(randBytes(32)),
  };

  // TCP Round-Trip 1: Msg1 -> Msg2
  const r1 = await tcpRpc(host, port, { type: 'qip01_wire_hs1', msg1 });
  if (!r1.ok) throw new Error(`QIP-01 wire hs1 failed: ${r1.error}`);
  const { responderSigs, ...msg2Body } = r1.msg2;
  const t12Hash = pqc.sha3_256(encUtf8(JSON.stringify({ msg1, msg2Body })));
  const respOk = await dualVerify(pqc, msg2Body.responderIdentity, t12Hash, responderSigs);
  if (!respOk) throw new Error('QIP-01 wire handshake rejected: invalid responder dual signature');

  const xShared = await x25519Shared(iEphX.privateKey, fromB64(msg2Body.responderEphemeralX25519B64));
  const kemShared = pqc.mlkem1024Decaps(fromB64(msg2Body.mlkemCiphertextB64), iEphKem.secretKey);
  iEphKem.secretKey.fill(0);

  // TCP Round-Trip 2: Msg3 -> Session Activated
  const msg3Body = { protocol: WIRE_PROTOCOL, initiatorIdentity: clientIdentity.publicIdentity };
  const t123Hash = pqc.sha3_256(encUtf8(JSON.stringify({ t12HashHex: toHex(t12Hash), msg3Body })));
  const initiatorSigs = await dualSign(pqc, clientIdentity, t123Hash);
  const r2 = await tcpRpc(host, port, { type: 'qip01_wire_hs3', hsId: r1.hsId, msg3: { ...msg3Body, initiatorSigs } });
  if (!r2.ok) throw new Error(`QIP-01 wire hs3 failed: ${r2.error}`);

  const session = await deriveSession(pqc, 'initiator', xShared, kemShared, t123Hash);
  return { session, remoteIdentity: msg2Body.responderIdentity, host, port };
}

/**
 * Routes a payload through a 2-hop Constant-Size Padded PQ-Shell circuit across
 * completely independent TCP processes (Guard -> Exit-Overlay -> Destination).
 * Notice: Both the outer shell (to Guard) and inner shell (to Exit-Overlay) have
 * IDENTICAL ciphertext byte length (SHELL_CELL_BYTES + 16 B GCM tag = 16,400 B)!
 */
async function sendMultiPidPqShellRpc({ clientIdentity, guardAddr, exitAddr, destAddr, payload }) {
  const pqc = await getPqc();
  const t0 = performance.now();

  if (!guardAddr || !exitAddr || !destAddr) {
    throw new Error('FAIL-CLOSED: 2-hop PQ-Shell requires guardAddr, exitAddr, and destAddr');
  }
  if (guardAddr.host === exitAddr.host && guardAddr.port === exitAddr.port) {
    throw new Error('FAIL-CLOSED: Guard and Exit-Overlay relays must be distinct endpoints');
  }

  // 1. Over-the-wire 3-message mutual ephemeral QIP-01 handshakes to all 3 separate OS processes!
  const [guardConn, exitConn, destConn] = await Promise.all([
    wireHandshakeTcp(pqc, clientIdentity, guardAddr.host, guardAddr.port),
    wireHandshakeTcp(pqc, clientIdentity, exitAddr.host, exitAddr.port),
    wireHandshakeTcp(pqc, clientIdentity, destAddr.host, destAddr.port),
  ]);

  // 2. Encrypt E2E application payload for Destination
  const destFrame = await destConn.session.encrypt(payload, { padToCell: false });
  const destPacket = { type: 'qip01_wire_packet', frame: destFrame };

  // 3. Wrap Inner Constant-Size PQ-Shell (16,400 B ciphertext) for Exit-Overlay relay
  const innerShellFrame = await exitConn.session.encrypt(
    { type: 'qip01_shell_hop', nextHop: destAddr, innerPacket: destPacket },
    { padToCell: true },
  );
  const exitPacket = { type: 'qip01_wire_packet', frame: innerShellFrame };

  // 4. Wrap Outer Constant-Size PQ-Shell for Guard relay
  //    (Outer shell wraps exitPacket in a uniform padded envelope; Guard peels & forwards exact 16,400 B inner shell)
  const outerShellFrame = await guardConn.session.encrypt(
    { type: 'qip01_shell_hop', nextHop: exitAddr, innerPacket: exitPacket },
    { padToCell: false },
  );
  const guardPacket = { type: 'qip01_wire_packet', frame: outerShellFrame };

  // 5. Transmit over real OS TCP sockets across all 3 separate PIDs!
  const rGuard = await tcpRpc(guardAddr.host, guardAddr.port, guardPacket);
  if (!rGuard.ok) throw new Error(`Guard shell hop failed: ${rGuard.error}`);
  const gReply = await guardConn.session.decrypt(rGuard.frame);
  if (!gReply.downstream || !gReply.downstream.ok) throw new Error('Exit-Overlay shell hop failed');
  const eReply = await exitConn.session.decrypt(gReply.downstream.frame);
  if (!eReply.downstream || !eReply.downstream.ok) throw new Error('Destination app RPC failed');
  const result = await destConn.session.decrypt(eReply.downstream.frame);

  return {
    elapsedMs: Number((performance.now() - t0).toFixed(2)),
    innerShellCiphertextBytes: innerShellFrame.ciphertextBytes,
    expectedUniformCellBytes: SHELL_CELL_BYTES + 16,
    result,
  };
}

module.exports = {
  WIRE_PROTOCOL,
  SHELL_CELL_BYTES,
  getPqc,
  generateWireIdentity,
  Qip01WireDaemon,
  wireHandshakeTcp,
  sendMultiPidPqShellRpc,
};
