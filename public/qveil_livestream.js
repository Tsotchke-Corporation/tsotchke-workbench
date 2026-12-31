(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.QVeilLivestream = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const FRAME_MAGIC = 0x56; // 'V'
  const MEDIA_FRAME_MAGIC_PADDED = 0x57; // 'W' — 4096B stealth bucket / DAITA cover frame
  const HEADER_BYTES = 21; // [1B magic][4B BE epoch][4B BE frameSeq][12B IV]
  const GCM_TAG_BYTES = 16;
  const STEALTH_BUCKET_BYTES = 4096;
  const PADDED_FLAG_BUCKET = 0x01;
  const PADDED_FLAG_COVER = 0x02;
  const PADDED_FLAG_INIT = 0x04;
  const PADDED_FLAG_INIT_REPIN = 0x08;
  const PADDED_ENVELOPE_BYTES = 5; // [1B flags][4B BE origLen]
  const DAITA_COVER_INTERVAL_MS = 500;
  const DAITA_IDLE_THRESHOLD_MS = 450;
  const DEFAULT_EPOCH_ROTATION_MS = 5 * 60 * 1000; // 5 minutes
  const DEFAULT_TIMESLICE_MS = 300; // 250ms-500ms low-latency MediaRecorder chunks
  const FEC_THRESHOLD_BYTES = 4096; // Frames > 4 KiB are RS-FEC packetized when enableFec=true on datagrams
  const FEC_PARITY_SHARDS = 2;
  const MAX_RATCHET_CATCHUP = 64; // Bounded catch-up steps from a verified broadcast ratchet anchor
  const FEC_PRUNE_INTERVAL_MS = 2000;
  const FEC_MAX_BLOCK_AGE_MS = 5000;
  const DEFAULT_SEEN_FRAME_WINDOW = 2048; // Bounded sequence-number dedup window for WT + HTTP/SSE dual-delivery
  const DUAL_DELIVERY_REORDER_WINDOW = 64;
  const DUAL_DELIVERY_FEC_SHARD_BYTES = 1080; // 1080B shard + 12B FEC hdr + 25B UFTv2 hdr = 1117B <= 1150B datagram!
  const UFT_V2_CLASS_LIVE_VIDEO = 0x01;
  const UFT_V2_FLAG_KEYFRAME = 1 << 0;
  const UFT_V2_FLAG_COVER = 1 << 1;
  const UFT_V2_FLAG_FEC = 1 << 2;
  const UFT_V2_FLAG_INIT = 1 << 4;
  const UFT_V2_FLAG_INIT_REPIN = 1 << 5;
  const FEC_PACKET_MAGIC = 0x58;
  const HKDF_SALT = new TextEncoder().encode('qveil-pq-livestream-salt-v1');
  const RATCHET_HKDF_SALT = new TextEncoder().encode('qveil-pq-livestream-ratchet-salt-v2');

  function computeStreamSenderKID(streamId) {
    const str = (typeof streamId === 'string' && streamId.length > 0) ? streamId : 'default';
    let h = 0x811c9dc5;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    return h >>> 0;
  }

  function getQVeilFec(override) {
    if (override && typeof override.FecFramePacketizer === 'function') return override;
    if (globalThis.QVeilFec && typeof globalThis.QVeilFec.FecFramePacketizer === 'function') {
      return globalThis.QVeilFec;
    }
    if (typeof require === 'function') {
      try {
        const mod = require('./qveil_fec');
        if (mod && typeof mod.FecFramePacketizer === 'function') return mod;
      } catch (_e) {}
    }
    return null;
  }

  function getQVeilWebCodecs(override) {
    if (
      override &&
      typeof override.discoverUftWebTransportRelays === 'function' &&
      typeof override.UftWebTransportBridge === 'function'
    ) {
      return override;
    }
    if (
      globalThis.QVeilWebCodecs &&
      typeof globalThis.QVeilWebCodecs.discoverUftWebTransportRelays === 'function' &&
      typeof globalThis.QVeilWebCodecs.UftWebTransportBridge === 'function'
    ) {
      return globalThis.QVeilWebCodecs;
    }
    if (typeof require === 'function') {
      try {
        const mod = require('./qveil_webcodecs');
        if (
          mod &&
          typeof mod.discoverUftWebTransportRelays === 'function' &&
          typeof mod.UftWebTransportBridge === 'function'
        ) {
          return mod;
        }
      } catch (_e) {}
    }
    return null;
  }

  const PRIVACY_TIERS = Object.freeze({
    standard: Object.freeze({
      id: 'standard',
      label: 'Standard',
      bucketBytes: 0,
      daitaCover: false,
    }),
    stealth: Object.freeze({
      id: 'stealth',
      label: 'Stealth (4KB Pad)',
      bucketBytes: STEALTH_BUCKET_BYTES,
      daitaCover: false,
    }),
    paranoid: Object.freeze({
      id: 'paranoid',
      label: 'Paranoid (DAITA Cover)',
      bucketBytes: STEALTH_BUCKET_BYTES,
      daitaCover: true,
    }),
  });

  const subtle = () => globalThis.crypto.subtle;
  const encUtf8 = (s) => new TextEncoder().encode(s);

  function fillRandomBytes(buf) {
    const MAX_CHUNK = 65536;
    for (let offset = 0; offset < buf.length; offset += MAX_CHUNK) {
      const end = Math.min(buf.length, offset + MAX_CHUNK);
      globalThis.crypto.getRandomValues(buf.subarray(offset, end));
    }
    return buf;
  }

  function toUint8Array(input) {
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) {
      return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }
    throw new TypeError('Expected Uint8Array, ArrayBuffer, or TypedArray');
  }

  function randomHex(byteLen = 8) {
    const b = new Uint8Array(byteLen);
    globalThis.crypto.getRandomValues(b);
    return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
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

  function compareEpochSeq(epA, seqA, epB, seqB) {
    if (epA !== epB) return epA < epB ? -1 : 1;
    if (seqA !== seqB) return seqA < seqB ? -1 : 1;
    return 0;
  }

  function bytesEqual(a, b) {
    if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
    if (a.byteLength !== b.byteLength) return false;
    let diff = 0;
    for (let i = 0; i < a.byteLength; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff === 0;
  }

  function canonicalizeJson(val) {
    if (val === null || typeof val !== 'object') return JSON.stringify(val);
    if (Array.isArray(val)) return '[' + val.map(canonicalizeJson).join(',') + ']';
    const keys = Object.keys(val).sort();
    return '{' + keys
      .filter((k) => val[k] !== undefined)
      .map((k) => JSON.stringify(k) + ':' + canonicalizeJson(val[k]))
      .join(',') + '}';
  }

  /**
   * Computes the canonical SHA-256 hex fingerprint of a broadcaster's hybrid
   * (Ed25519 || ML-DSA-87) public key pair for `#ik=<pin>` URL pin verification.
   */
  async function computeBroadcasterPin(publicIdentity) {
    if (!publicIdentity || !publicIdentity.ed25519PubB64 || !publicIdentity.mldsa87PubB64) {
      throw new Error('publicIdentity with ed25519PubB64 and mldsa87PubB64 is required');
    }
    const edRaw = fromB64(publicIdentity.ed25519PubB64);
    const dsaRaw = fromB64(publicIdentity.mldsa87PubB64);
    const digest = new Uint8Array(await subtle().digest('SHA-256', concatBytes(edRaw, dsaRaw)));
    return toHex(digest);
  }

  async function computeBroadcastAnnounceDigest(unsignedBody) {
    const payloadBytes = encUtf8('qveil-broadcast-announce-v2:' + canonicalizeJson(unsignedBody));
    return new Uint8Array(await subtle().digest('SHA-256', payloadBytes));
  }

  async function signBroadcastAnnouncement(unsignedBody, identity, pqc) {
    if (!identity || !identity._private || !identity._private.ed25519PrivateKey || !identity._private.mldsa87SecretKey) {
      throw new Error('Broadcaster private identity (Ed25519 + ML-DSA-87) is required to sign broadcast_announce');
    }
    if (!pqc || typeof pqc.mldsa87Sign !== 'function') {
      throw new Error('Moonlab PQC WASM (mldsa87Sign) is required to sign broadcast_announce');
    }
    const digest = await computeBroadcastAnnounceDigest(unsignedBody);
    const edSig = new Uint8Array(await subtle().sign({ name: 'Ed25519' }, identity._private.ed25519PrivateKey, digest));
    const dsaSig = pqc.mldsa87Sign(identity._private.mldsa87SecretKey, digest);
    return {
      ...unsignedBody,
      broadcasterSigs: {
        ed25519SigB64: toB64(edSig),
        mldsa87SigB64: toB64(dsaSig),
      },
    };
  }

  /**
   * Verifies a dual-signed `broadcast_announce` (Ed25519 + FIPS-204 ML-DSA-87) and
   * optionally pins the broadcaster public key fingerprint against `expectedBroadcasterPin` (`#ik=`).
   */
  async function verifyBroadcastAnnouncement(msg, { pqc = null, expectedBroadcasterPin = '' } = {}) {
    if (!msg || typeof msg !== 'object') {
      return { ok: false, code: 'INVALID_ANNOUNCEMENT', reason: 'Missing broadcast announcement object' };
    }
    const pubId = msg.broadcasterIdentity;
    const sigs = msg.broadcasterSigs;
    if (
      !pubId || typeof pubId !== 'object' ||
      typeof pubId.ed25519PubB64 !== 'string' || !pubId.ed25519PubB64 ||
      typeof pubId.mldsa87PubB64 !== 'string' || !pubId.mldsa87PubB64 ||
      !sigs || typeof sigs !== 'object' ||
      typeof sigs.ed25519SigB64 !== 'string' || !sigs.ed25519SigB64 ||
      typeof sigs.mldsa87SigB64 !== 'string' || !sigs.mldsa87SigB64
    ) {
      return {
        ok: false,
        code: 'MISSING_SIGNATURE',
        reason: 'Broadcast announcement missing Ed25519 or ML-DSA-87 identity/signature fields',
      };
    }

    let edRaw;
    let dsaRaw;
    let edSigRaw;
    let dsaSigRaw;
    try {
      edRaw = fromB64(pubId.ed25519PubB64);
      dsaRaw = fromB64(pubId.mldsa87PubB64);
      edSigRaw = fromB64(sigs.ed25519SigB64);
      dsaSigRaw = fromB64(sigs.mldsa87SigB64);
    } catch (_e) {
      return { ok: false, code: 'MALFORMED_ENCODING', reason: 'Malformed base64 in broadcaster identity or signature' };
    }

    const sha256PinHex = toHex(new Uint8Array(await subtle().digest('SHA-256', concatBytes(edRaw, dsaRaw))));
    let recomputedScopedIdHex = '';
    if (pqc && typeof pqc.sha3_256 === 'function' && typeof pubId.scopeRole === 'string' && pubId.scopeRole) {
      recomputedScopedIdHex = toHex(
        pqc.sha3_256(concatBytes(encUtf8(`qip01-id:${pubId.scopeRole}:`), edRaw, dsaRaw))
      );
      if (pubId.scopedIdHex && pubId.scopedIdHex !== recomputedScopedIdHex) {
        return {
          ok: false,
          code: 'SCOPED_ID_MISMATCH',
          reason: 'Broadcaster scopedIdHex does not match Ed25519+ML-DSA-87 public keys',
          sha256PinHex,
        };
      }
    }

    const normalizedPin = typeof expectedBroadcasterPin === 'string'
      ? expectedBroadcasterPin.trim().toLowerCase()
      : '';
    if (normalizedPin) {
      if (!/^[0-9a-f]{8,64}$/.test(normalizedPin)) {
        return {
          ok: false,
          code: 'INVALID_EXPECTED_PIN',
          reason: 'expectedBroadcasterPin must be 8-64 lowercase hex characters',
          sha256PinHex,
        };
      }
      const matchesSha256 = sha256PinHex.startsWith(normalizedPin);
      const matchesScoped = Boolean(recomputedScopedIdHex && recomputedScopedIdHex.startsWith(normalizedPin));
      if (!matchesSha256 && !matchesScoped) {
        return {
          ok: false,
          code: 'BROADCASTER_PIN_MISMATCH',
          reason: `Broadcaster #ik= pin mismatch — expected ${normalizedPin}, got ${sha256PinHex.slice(0, normalizedPin.length)}`,
          sha256PinHex,
          scopedIdHex: recomputedScopedIdHex || null,
        };
      }
    }

    const unsignedBody = { ...msg };
    delete unsignedBody.broadcasterSigs;
    const digest = await computeBroadcastAnnounceDigest(unsignedBody);

    let edOk = false;
    try {
      const edPub = await subtle().importKey('raw', edRaw, { name: 'Ed25519' }, false, ['verify']);
      edOk = await subtle().verify({ name: 'Ed25519' }, edPub, edSigRaw, digest);
    } catch (_e) {
      edOk = false;
    }
    if (!edOk) {
      return {
        ok: false,
        code: 'INVALID_ED25519_SIGNATURE',
        reason: 'Broadcast announcement Ed25519 signature verification failed',
        sha256PinHex,
      };
    }

    if (!pqc || typeof pqc.mldsa87Verify !== 'function') {
      return {
        ok: false,
        code: 'MISSING_PQC_VERIFIER',
        reason: 'Moonlab PQC WASM (mldsa87Verify) required to verify broadcast announcement',
        sha256PinHex,
      };
    }
    let dsaOk = false;
    try {
      dsaOk = Boolean(pqc.mldsa87Verify(dsaRaw, digest, dsaSigRaw));
    } catch (_e) {
      dsaOk = false;
    }
    if (!dsaOk) {
      return {
        ok: false,
        code: 'INVALID_MLDSA87_SIGNATURE',
        reason: 'Broadcast announcement ML-DSA-87 post-quantum signature verification failed',
        sha256PinHex,
      };
    }

    return {
      ok: true,
      sha256PinHex,
      scopedIdHex: recomputedScopedIdHex || null,
      ed25519PubB64: pubId.ed25519PubB64,
      mldsa87PubB64: pubId.mldsa87PubB64,
    };
  }

  /**
   * Derives the initial epoch-0 forward-secret ratchet chain key (32 bytes) from the
   * PQ session raw key + optional fresh entropy (mixed via HKDF-SHA-256).
   */
  async function deriveInitialChainKey(pqSessionRawKey, streamId, extraEntropy = null) {
    const raw = toUint8Array(pqSessionRawKey);
    if (raw.length < 16) {
      throw new Error('pqSessionRawKey must be at least 16 bytes');
    }
    const effectiveStreamId = (typeof streamId === 'string' && streamId.length > 0) ? streamId : 'default';
    const ikm = extraEntropy ? concatBytes(raw, toUint8Array(extraEntropy)) : new Uint8Array(raw);
    try {
      const baseKey = await subtle().importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
      const info = encUtf8('qveil-pq-livestream-ratchet-v2:' + effectiveStreamId + ':init');
      return new Uint8Array(
        await subtle().deriveBits(
          { name: 'HKDF', hash: 'SHA-256', salt: RATCHET_HKDF_SALT, info },
          baseKey,
          32 * 8
        )
      );
    } finally {
      ikm.fill(0);
    }
  }

  /**
   * One-way forward-secret ratchet step: derives chainKey_{nextEpoch} from chainKey_{nextEpoch-1}.
   * Irreversible — once the previous chain key is zeroized, past epochs cannot be recovered.
   */
  async function ratchetChainKeyStep(prevChainKey, nextEpoch, streamId) {
    const prev = toUint8Array(prevChainKey);
    if (prev.length !== 32) {
      throw new Error('chainKey must be exactly 32 bytes');
    }
    if (!Number.isInteger(nextEpoch) || nextEpoch < 1 || nextEpoch > 0xffffffff) {
      throw new RangeError('nextEpoch must be an integer >= 1');
    }
    const effectiveStreamId = (typeof streamId === 'string' && streamId.length > 0) ? streamId : 'default';
    const baseKey = await subtle().importKey('raw', prev, 'HKDF', false, ['deriveBits']);
    const info = encUtf8('qveil-pq-livestream-ratchet-v2:' + effectiveStreamId + ':step:' + nextEpoch);
    return new Uint8Array(
      await subtle().deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: RATCHET_HKDF_SALT, info },
        baseKey,
        32 * 8
      )
    );
  }

  /**
   * Advances a ratchet chain key forward from anchorEpoch to targetEpoch, zeroizing
   * every intermediate chain key along the way. Enforces bounded catch-up `maxSteps`.
   */
  async function ratchetChainKeyToEpoch(anchorChainKey, anchorEpoch, targetEpoch, streamId, maxSteps = MAX_RATCHET_CATCHUP) {
    if (!Number.isInteger(anchorEpoch) || anchorEpoch < 0 || !Number.isInteger(targetEpoch) || targetEpoch < 0) {
      throw new RangeError('anchorEpoch and targetEpoch must be non-negative integers');
    }
    if (targetEpoch < anchorEpoch) {
      throw new Error(`Cannot ratchet backward from epoch ${anchorEpoch} to ${targetEpoch} (forward secrecy)`);
    }
    const steps = targetEpoch - anchorEpoch;
    if (steps > maxSteps) {
      throw new Error(`Live media ratchet jump rejected: ${steps} steps exceeds max ${maxSteps}`);
    }
    let cur = new Uint8Array(toUint8Array(anchorChainKey));
    for (let ep = anchorEpoch + 1; ep <= targetEpoch; ep++) {
      const next = await ratchetChainKeyStep(cur, ep, streamId);
      cur.fill(0);
      cur = next;
    }
    return cur;
  }

  /**
   * Derives a per-epoch AES-256-GCM media key + 4-byte IV prefix from a 32-byte ratchet chain key.
   */
  async function deriveMediaKeyFromChainKey(chainKey, epoch, streamId) {
    const raw = toUint8Array(chainKey);
    if (raw.length !== 32) {
      throw new Error('chainKey must be exactly 32 bytes');
    }
    if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffffffff) {
      throw new RangeError('epoch must be a uint32 integer');
    }
    const effectiveStreamId = (typeof streamId === 'string' && streamId.length > 0) ? streamId : 'default';
    const baseKey = await subtle().importKey('raw', raw, 'HKDF', false, ['deriveBits']);
    const info = encUtf8('qveil-pq-livestream-ratchet-v2:' + effectiveStreamId + ':media:' + epoch);
    const derived = new Uint8Array(
      await subtle().deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: RATCHET_HKDF_SALT, info },
        baseKey,
        36 * 8
      )
    );
    const keyMaterial = derived.slice(0, 32);
    const ivPrefix = derived.slice(32, 36);
    derived.fill(0);
    let mediaKey;
    try {
      mediaKey = await subtle().importKey(
        'raw',
        keyMaterial,
        { name: 'AES-GCM' },
        false,
        ['encrypt', 'decrypt']
      );
    } finally {
      keyMaterial.fill(0);
    }
    return { mediaKey, ivPrefix, epoch, streamId: effectiveStreamId };
  }

  /**
   * Derives a per-stream, per-epoch 256-bit AES-GCM media key + 4-byte IV prefix
   * from the PQ session raw key using WebCrypto HKDF-SHA-256.
   * Info string: "qveil-pq-livestream-v1:" + (streamId || 'default') + ":epoch:" + epoch
   *
   * @param {Uint8Array|ArrayBuffer} pqSessionRawKey
   * @param {number} epoch
   * @param {string} [streamId='default']
   * @returns {Promise<{ mediaKey: CryptoKey, ivPrefix: Uint8Array, epoch: number, streamId: string }>}
   */
  async function deriveMediaEpochKey(pqSessionRawKey, epoch, streamId) {
    const raw = toUint8Array(pqSessionRawKey);
    if (raw.length < 16) {
      throw new Error('pqSessionRawKey must be at least 16 bytes');
    }
    if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffffffff) {
      throw new RangeError('epoch must be a uint32 integer');
    }
    const effectiveStreamId = (typeof streamId === 'string' && streamId.length > 0) ? streamId : 'default';
    const baseKey = await subtle().importKey('raw', raw, 'HKDF', false, ['deriveBits']);
    const info = encUtf8('qveil-pq-livestream-v1:' + effectiveStreamId + ':epoch:' + epoch);
    const derived = new Uint8Array(
      await subtle().deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info },
        baseKey,
        36 * 8 // 32B AES-256 key + 4B IV prefix
      )
    );
    const keyMaterial = derived.slice(0, 32);
    const ivPrefix = derived.slice(32, 36);
    derived.fill(0);
    let mediaKey;
    try {
      mediaKey = await subtle().importKey(
        'raw',
        keyMaterial,
        { name: 'AES-GCM' },
        false,
        ['encrypt', 'decrypt']
      );
    } finally {
      keyMaterial.fill(0);
    }
    return { mediaKey, ivPrefix, epoch, streamId: effectiveStreamId };
  }

  /**
   * Peeks the unauthenticated header of a media frame (magic, epoch, frameSeq, padded).
   * Accepts both 0x56 (standard) and 0x57 (4096B stealth padded / DAITA cover).
   * Always pass the frame through decryptMediaFrame before trusting any bytes.
   */
  function peekMediaFrameHeader(frameBytes) {
    const buf = toUint8Array(frameBytes);
    if (buf.length < HEADER_BYTES + GCM_TAG_BYTES) {
      throw new Error('Media frame too short');
    }
    if (buf[0] !== FRAME_MAGIC && buf[0] !== MEDIA_FRAME_MAGIC_PADDED) {
      throw new Error('Invalid media frame magic');
    }
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    return {
      magic: buf[0],
      epoch: dv.getUint32(1, false),
      frameSeq: dv.getUint32(5, false),
      padded: buf[0] === MEDIA_FRAME_MAGIC_PADDED,
    };
  }

  /**
   * Encrypts a single live media frame with AES-256-GCM.
   * Standard (0x56) wire format:
   *   [1B magic 0x56][4B BE epoch][4B BE frameSeq][12B IV][AES-256-GCM ciphertext+tag]
   * Stealth / Paranoid (0x57) wire format:
   *   [1B magic 0x57][4B BE epoch][4B BE frameSeq][12B IV][AES-256-GCM ciphertext+tag]
   *   where decrypted plaintext is [1B flags][4B BE origLen][origBytes...][randomPad...]
   *   padded so total wire length is an exact multiple of STEALTH_BUCKET_BYTES (4096 B).
   * AAD = [1B magic][4B BE epoch][4B BE frameSeq][UTF-8 streamId]
   * IV  = [4B ivPrefix][4B BE epoch][4B BE frameSeq]
   *
   * @param {CryptoKey} mediaKey
   * @param {Uint8Array} ivPrefix
   * @param {number} epoch
   * @param {number} frameSeq
   * @param {Uint8Array|ArrayBuffer} plainBytes
   * @param {string|object} [streamId='default']
   * @param {{ privacyTier?: 'standard'|'stealth'|'paranoid', isCover?: boolean }} [opts]
   * @returns {Promise<Uint8Array>}
   */
  async function encryptMediaFrame(mediaKey, ivPrefix, epoch, frameSeq, plainBytes, streamId, opts) {
    const prefix = toUint8Array(ivPrefix);
    if (prefix.length !== 4) {
      throw new Error('ivPrefix must be exactly 4 bytes');
    }
    if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffffffff) {
      throw new RangeError('epoch must be a uint32 integer');
    }
    if (!Number.isInteger(frameSeq) || frameSeq < 0 || frameSeq > 0xffffffff) {
      throw new RangeError('frameSeq must be a uint32 integer');
    }
    let resolvedStreamId = streamId;
    let resolvedOpts = opts;
    if (streamId && typeof streamId === 'object') {
      resolvedOpts = streamId;
      resolvedStreamId = resolvedOpts.streamId;
    }
    const options = (resolvedOpts && typeof resolvedOpts === 'object') ? resolvedOpts : {};
    const isCover = Boolean(options.isCover);
    const isInit = !isCover && Boolean(options.isInit);
    const isInitRepin = !isCover && Boolean(options.isInitRepin);
    const tier = typeof options.privacyTier === 'string'
      ? options.privacyTier.trim().toLowerCase()
      : 'standard';
    const useBucketPadding = isCover || tier === 'stealth' || tier === 'paranoid';
    const useEnvelope = useBucketPadding || isInit || isInitRepin;

    const rawPt = isCover
      ? new Uint8Array(0)
      : toUint8Array(plainBytes);

    let magic = FRAME_MAGIC;
    let ptToEncrypt = rawPt;
    if (useEnvelope) {
      magic = MEDIA_FRAME_MAGIC_PADDED;
      const flags =
        (useBucketPadding ? PADDED_FLAG_BUCKET : 0) |
        (isCover ? PADDED_FLAG_COVER : 0) |
        (isInit ? PADDED_FLAG_INIT : 0) |
        (isInitRepin ? PADDED_FLAG_INIT_REPIN : 0);
      const minPtLen = PADDED_ENVELOPE_BYTES + rawPt.length;
      let targetPtLen = minPtLen;
      if (useBucketPadding) {
        const minWireLen = HEADER_BYTES + GCM_TAG_BYTES + minPtLen;
        const targetWireLen = Math.max(
          STEALTH_BUCKET_BYTES,
          Math.ceil(minWireLen / STEALTH_BUCKET_BYTES) * STEALTH_BUCKET_BYTES
        );
        targetPtLen = targetWireLen - HEADER_BYTES - GCM_TAG_BYTES;
      }
      const envelope = new Uint8Array(targetPtLen);
      envelope[0] = flags;
      const envDv = new DataView(envelope.buffer);
      envDv.setUint32(1, rawPt.length, false);
      if (rawPt.length > 0) {
        envelope.set(rawPt, PADDED_ENVELOPE_BYTES);
      }
      const padStart = PADDED_ENVELOPE_BYTES + rawPt.length;
      if (padStart < targetPtLen) {
        fillRandomBytes(envelope.subarray(padStart));
      }
      ptToEncrypt = envelope;
    }

    const effectiveStreamId = (typeof resolvedStreamId === 'string' && resolvedStreamId.length > 0)
      ? resolvedStreamId
      : 'default';
    const streamIdBytes = encUtf8(effectiveStreamId);

    const header = new Uint8Array(9);
    header[0] = magic;
    const hdrDv = new DataView(header.buffer);
    hdrDv.setUint32(1, epoch, false);
    hdrDv.setUint32(5, frameSeq, false);

    const aad = new Uint8Array(9 + streamIdBytes.length);
    aad.set(header, 0);
    aad.set(streamIdBytes, 9);

    const iv = new Uint8Array(12);
    iv.set(prefix, 0);
    const ivDv = new DataView(iv.buffer);
    ivDv.setUint32(4, epoch, false);
    ivDv.setUint32(8, frameSeq, false);

    const ct = new Uint8Array(
      await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: aad }, mediaKey, ptToEncrypt)
    );

    const frame = new Uint8Array(HEADER_BYTES + ct.length);
    frame.set(header, 0);
    frame.set(iv, 9);
    frame.set(ct, HEADER_BYTES);
    return frame;
  }

  /**
   * Decrypts and authenticates a single live media frame (fail-closed on any tamper or epoch/stream mismatch).
   * Accepts both 0x56 (standard) and 0x57 (4096B stealth padded / DAITA cover).
   *
   * @param {CryptoKey} mediaKey
   * @param {Uint8Array} ivPrefix
   * @param {Uint8Array|ArrayBuffer} frameBytes
   * @param {number} [expectedEpoch]
   * @param {string} [expectedStreamId='default']
   * @returns {Promise<{ epoch: number, frameSeq: number, plainBytes: Uint8Array, isCover: boolean, padded: boolean }>}
   */
  async function decryptMediaFrame(mediaKey, ivPrefix, frameBytes, expectedEpoch, expectedStreamId) {
    const prefix = toUint8Array(ivPrefix);
    if (prefix.length !== 4) {
      throw new Error('ivPrefix must be exactly 4 bytes');
    }
    const frame = toUint8Array(frameBytes);
    if (frame.length < HEADER_BYTES + GCM_TAG_BYTES) {
      throw new Error('Invalid media frame: truncated');
    }
    const magic = frame[0];
    if (magic !== FRAME_MAGIC && magic !== MEDIA_FRAME_MAGIC_PADDED) {
      throw new Error('Invalid media frame: bad magic');
    }

    const dv = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
    const epoch = dv.getUint32(1, false);
    const frameSeq = dv.getUint32(5, false);

    if (expectedEpoch !== undefined && expectedEpoch !== null && epoch !== expectedEpoch) {
      throw new Error(`Media frame epoch mismatch: expected ${expectedEpoch}, got ${epoch}`);
    }

    const iv = frame.subarray(9, 21);
    for (let i = 0; i < 4; i++) {
      if (iv[i] !== prefix[i]) {
        throw new Error('Media frame IV prefix mismatch (epoch/key mismatch)');
      }
    }
    const ivDv = new DataView(iv.buffer, iv.byteOffset, iv.byteLength);
    if (ivDv.getUint32(4, false) !== epoch || ivDv.getUint32(8, false) !== frameSeq) {
      throw new Error('Media frame IV binding mismatch');
    }

    const effectiveStreamId = (typeof expectedStreamId === 'string' && expectedStreamId.length > 0) ? expectedStreamId : 'default';
    const streamIdBytes = encUtf8(effectiveStreamId);
    const aad = new Uint8Array(9 + streamIdBytes.length);
    aad.set(frame.subarray(0, 9), 0);
    aad.set(streamIdBytes, 9);

    const ct = frame.subarray(HEADER_BYTES);
    const pt = new Uint8Array(
      await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: aad }, mediaKey, ct)
    );

    if (magic === MEDIA_FRAME_MAGIC_PADDED) {
      if (pt.length < PADDED_ENVELOPE_BYTES) {
        throw new Error('Invalid padded media frame: truncated envelope');
      }
      const flags = pt[0];
      const ptDv = new DataView(pt.buffer, pt.byteOffset, pt.byteLength);
      const origLen = ptDv.getUint32(1, false);
      if (PADDED_ENVELOPE_BYTES + origLen > pt.length) {
        throw new Error('Invalid padded media frame: origLen exceeds plaintext');
      }
      const isCover = (flags & PADDED_FLAG_COVER) !== 0;
      const padded = (flags & PADDED_FLAG_BUCKET) !== 0;
      const isInit = !isCover && (flags & PADDED_FLAG_INIT) !== 0;
      const isInitRepin = !isCover && (flags & PADDED_FLAG_INIT_REPIN) !== 0;
      const plainBytes = isCover
        ? new Uint8Array(0)
        : pt.slice(PADDED_ENVELOPE_BYTES, PADDED_ENVELOPE_BYTES + origLen);
      return { epoch, frameSeq, plainBytes, isCover, padded, isInit, isInitRepin };
    }

    return { epoch, frameSeq, plainBytes: pt, isCover: false, padded: false, isInit: false, isInitRepin: false };
  }

  const CODEC_LADDER = Object.freeze({
    av1: Object.freeze({
      av: Object.freeze([
        'video/mp4;codecs="av01.0.04M.08,mp4a.40.2"',
        'video/webm;codecs="av01.0.04M.08,opus"',
        'video/webm;codecs=av01,opus',
      ]),
      videoOnly: Object.freeze([
        'video/mp4;codecs="av01.0.04M.08"',
        'video/webm;codecs="av01.0.04M.08"',
        'video/webm;codecs=av01',
      ]),
    }),
    hevc: Object.freeze({
      av: Object.freeze([
        'video/mp4;codecs="hvc1.1.6.L93.B0,mp4a.40.2"',
        'video/mp4;codecs="hev1.1.6.L93.B0,mp4a.40.2"',
        'video/mp4;codecs=hvc1,mp4a',
      ]),
      videoOnly: Object.freeze([
        'video/mp4;codecs="hvc1.1.6.L93.B0"',
        'video/mp4;codecs="hev1.1.6.L93.B0"',
        'video/mp4;codecs=hvc1',
      ]),
    }),
    vp9: Object.freeze({
      av: Object.freeze([
        'video/webm;codecs="vp09.00.10.08,opus"',
        'video/webm;codecs=vp9,opus',
      ]),
      videoOnly: Object.freeze([
        'video/webm;codecs="vp09.00.10.08"',
        'video/webm;codecs=vp9',
      ]),
    }),
    h264: Object.freeze({
      av: Object.freeze([
        'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
        'video/mp4;codecs=avc1,mp4a',
      ]),
      videoOnly: Object.freeze([
        'video/mp4;codecs="avc1.42E01E"',
        'video/mp4;codecs=avc1',
      ]),
    }),
    vp8: Object.freeze({
      av: Object.freeze([
        'video/webm;codecs=vp8,opus',
      ]),
      videoOnly: Object.freeze([
        'video/webm;codecs=vp8',
      ]),
    }),
  });

  const CODEC_FAMILY_ORDER = Object.freeze(['av1', 'hevc', 'vp9', 'h264', 'vp8']);

  const AUDIO_CODEC_CANDIDATES = Object.freeze([
    'audio/mp4;codecs="mp4a.40.2"',
    'audio/mp4',
    'audio/webm;codecs=opus',
    'audio/webm',
  ]);

  const QUALITY_PRESETS = Object.freeze({
    low: Object.freeze({
      width: 854,
      height: 480,
      fps: 24,
      videoBitsPerSecond: 450_000,
      audioBitsPerSecond: 64_000,
      label: '480p · 450 kbps',
    }),
    balanced: Object.freeze({
      width: 1280,
      height: 720,
      fps: 30,
      videoBitsPerSecond: 1_200_000,
      audioBitsPerSecond: 96_000,
      label: '720p · 1.2 Mbps',
    }),
    high: Object.freeze({
      width: 1920,
      height: 1080,
      fps: 30,
      videoBitsPerSecond: 2_500_000,
      audioBitsPerSecond: 128_000,
      label: '1080p · 2.5 Mbps',
    }),
  });

  function getMediaSourceCtor() {
    return globalThis.MediaSource || globalThis.ManagedMediaSource || null;
  }

  function codecFamilyFromMime(mime) {
    if (typeof mime !== 'string' || mime.length === 0) return 'UNKNOWN';
    const m = mime.toLowerCase();
    if (m.includes('av01') || m.includes('av1')) return 'AV1';
    if (m.includes('hvc1') || m.includes('hev1') || m.includes('hevc') || m.includes('h265')) return 'HEVC';
    if (m.includes('vp09') || m.includes('vp9')) return 'VP9';
    if (m.includes('avc1') || m.includes('h264') || m.includes('h.264')) return 'H.264';
    if (m.includes('vp8') || m.includes('vp08')) return 'VP8';
    if (m.includes('opus')) return 'OPUS';
    return 'UNKNOWN';
  }

  function detectLocalDecoderMimes() {
    const MS = getMediaSourceCtor();
    if (!MS || typeof MS.isTypeSupported !== 'function') return [];
    const seen = new Set();
    const out = [];
    const check = (mime) => {
      if (seen.has(mime)) return;
      seen.add(mime);
      try {
        if (MS.isTypeSupported(mime)) out.push(mime);
      } catch (_e) {}
    };
    for (const family of CODEC_FAMILY_ORDER) {
      for (const mime of CODEC_LADDER[family].av) check(mime);
      for (const mime of CODEC_LADDER[family].videoOnly) check(mime);
    }
    for (const mime of AUDIO_CODEC_CANDIDATES) check(mime);
    return out;
  }

  function normalizeMimeKey(mime) {
    return typeof mime === 'string' ? mime.trim().toLowerCase().replace(/\s+/g, '') : '';
  }

  const UNIVERSAL_MP4_CANDIDATES = Object.freeze({
    av: Object.freeze([
      'video/mp4; codecs="avc1.640028,mp4a.40.2"',
      'video/mp4;codecs="avc1.640028,mp4a.40.2"',
      'video/mp4; codecs="avc1.42E01E,mp4a.40.2"',
      'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
      'video/mp4;codecs=avc1,mp4a',
      'video/mp4',
    ]),
    videoOnly: Object.freeze([
      'video/mp4; codecs="avc1.640028"',
      'video/mp4;codecs="avc1.640028"',
      'video/mp4; codecs="avc1.42E01E"',
      'video/mp4;codecs="avc1.42E01E"',
      'video/mp4;codecs=avc1',
      'video/mp4',
    ]),
  });

  function pickRecorderMimeType(mode, hasAudio = true, peerSupportedMimes = null, preferredCodec = 'auto', opts = null) {
    const roomMode = opts && opts.roomMode === 'broadcast' ? 'broadcast' : 'p2p';
    const rawPref = typeof preferredCodec === 'string' ? preferredCodec.trim().toLowerCase() : 'auto';
    const normalizedPref = rawPref === 'h.264' ? 'h264' : rawPref;
    const preferUniversalMp4 = mode !== 'audio' && (
      normalizedPref === 'universal-mp4' ||
      (roomMode === 'broadcast' && (normalizedPref === 'auto' || normalizedPref === ''))
    );

    if (typeof MediaRecorder === 'undefined' || typeof MediaRecorder.isTypeSupported !== 'function') {
      if (mode === 'audio') return 'audio/webm;codecs=opus';
      if (preferUniversalMp4) {
        return hasAudio ? 'video/mp4;codecs="avc1.42E01E,mp4a.40.2"' : 'video/mp4;codecs="avc1.42E01E"';
      }
      return hasAudio ? 'video/webm;codecs=vp8,opus' : 'video/webm;codecs=vp8';
    }
    const MS = getMediaSourceCtor();
    const msSupports = (mime) => !MS || typeof MS.isTypeSupported !== 'function' || MS.isTypeSupported(mime);

    let candidates = [];
    if (mode === 'audio') {
      candidates = AUDIO_CODEC_CANDIDATES.slice();
    } else if (preferUniversalMp4) {
      // 1:N Broadcast default: Safari+Chrome universal fragmented MP4 (H.264 + AAC) first,
      // falling back to WebM VP9/VP8 ONLY if MP4 MediaRecorder isn't supported.
      const trackKey = hasAudio ? 'av' : 'videoOnly';
      candidates.push(...UNIVERSAL_MP4_CANDIDATES[trackKey]);
      candidates.push(...CODEC_LADDER.vp9[trackKey]);
      candidates.push(...CODEC_LADDER.vp8[trackKey]);
      candidates.push('video/webm');
    } else {
      const familyOrder = (normalizedPref !== 'auto' && CODEC_LADDER[normalizedPref])
        ? [normalizedPref, ...CODEC_FAMILY_ORDER.filter((f) => f !== normalizedPref)]
        : CODEC_FAMILY_ORDER;
      const trackKey = hasAudio ? 'av' : 'videoOnly';
      for (const family of familyOrder) {
        candidates.push(...CODEC_LADDER[family][trackKey]);
      }
      candidates.push('video/webm', 'video/mp4');
    }

    const peerList = !preferUniversalMp4 && Array.isArray(peerSupportedMimes)
      ? peerSupportedMimes.filter((m) => typeof m === 'string' && m.trim().length > 0)
      : [];
    if (peerList.length > 0) {
      const peerSet = new Set(peerList.map(normalizeMimeKey));
      for (const mime of candidates) {
        if (MediaRecorder.isTypeSupported(mime) && peerSet.has(normalizeMimeKey(mime))) {
          return mime;
        }
      }
    }

    for (const mime of candidates) {
      if (MediaRecorder.isTypeSupported(mime) && msSupports(mime)) return mime;
    }
    for (const mime of candidates) {
      if (MediaRecorder.isTypeSupported(mime)) return mime;
    }
    return '';
  }

  function resolveSupportedSourceBufferMime(MS, mimeType) {
    if (!MS || typeof MS.isTypeSupported !== 'function') return null;
    if (mimeType && MS.isTypeSupported(mimeType)) return mimeType;
    const lower = typeof mimeType === 'string' ? mimeType.toLowerCase() : '';
    const family = codecFamilyFromMime(lower);
    let variants = [];
    if (lower.startsWith('video/mp4')) {
      if (family === 'AV1') {
        variants = ['video/mp4;codecs="av01.0.04M.08,mp4a.40.2"', 'video/mp4;codecs="av01.0.04M.08"'];
      } else if (family === 'HEVC') {
        variants = [
          'video/mp4;codecs="hvc1.1.6.L93.B0,mp4a.40.2"',
          'video/mp4;codecs="hev1.1.6.L93.B0,mp4a.40.2"',
          'video/mp4;codecs=hvc1,mp4a',
          'video/mp4;codecs="hvc1.1.6.L93.B0"',
          'video/mp4;codecs="hev1.1.6.L93.B0"',
          'video/mp4;codecs=hvc1',
        ];
      } else {
        variants = [
          'video/mp4;codecs="avc1.640028,mp4a.40.2"',
          'video/mp4; codecs="avc1.640028,mp4a.40.2"',
          'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
          'video/mp4; codecs="avc1.42E01E,mp4a.40.2"',
          'video/mp4;codecs=avc1,mp4a',
          'video/mp4;codecs="avc1.640028"',
          'video/mp4;codecs="avc1.42E01E"',
          'video/mp4;codecs=avc1',
          'video/mp4',
        ];
      }
    } else if (lower.startsWith('audio/mp4')) {
      variants = ['audio/mp4;codecs="mp4a.40.2"', 'audio/mp4'];
    } else if (lower.startsWith('video/webm')) {
      if (family === 'AV1') {
        variants = [
          'video/webm;codecs="av01.0.04M.08,opus"',
          'video/webm;codecs=av01,opus',
          'video/webm;codecs="av01.0.04M.08"',
          'video/webm;codecs=av01',
        ];
      } else if (family === 'VP9') {
        variants = [
          'video/webm;codecs="vp09.00.10.08,opus"',
          'video/webm;codecs=vp9,opus',
          'video/webm;codecs="vp09.00.10.08"',
          'video/webm;codecs=vp9',
        ];
      } else {
        variants = [
          'video/webm;codecs=vp8,opus',
          'video/webm;codecs=vp9,opus',
          'video/webm;codecs=vp8',
          'video/webm;codecs=vp9',
          'video/webm',
        ];
      }
    } else if (lower.startsWith('audio/webm')) {
      variants = ['audio/webm;codecs=opus', 'audio/webm'];
    }
    for (const v of variants) {
      if (MS.isTypeSupported(v)) return v;
    }
    return null;
  }

  class QVeilLivestreamController {
    constructor({
      roomClient,
      pqSessionRawKey = null,
      localVideoEl = null,
      remoteVideoEl = null,
      epochRotationMs = DEFAULT_EPOCH_ROTATION_MS,
      timesliceMs = DEFAULT_TIMESLICE_MS,
      enableFec = false,
      fecModule = null,
      webTransportDiscoveryUrl = '',
      enableWebTransportUpgrade = false,
      enableWebTransportDualDelivery = false,
      webTransportAutoReconnect = null,
      webTransportReconnectBaseMs = 500,
      webTransportMaxReconnectAttempts = 10,
      webTransportConnectTimeoutMs = 2500,
      maxWebTransportProbes = 2,
      seenFrameSeqWindowSize = DEFAULT_SEEN_FRAME_WINDOW,
      sframeContext = null,
      webCodecsModule = null,
      webTransportFetch = null,
      webTransport = undefined,
      codecPref = null,
      expectedBroadcasterPin = '',
      pqc = null,
      broadcasterIdentity = null,
      forwardSecretRatchet = null,
      onStats = null,
      onEvent = null,
      onError = null,
      onSecurityError = null,
      onAutoplayMuted = null,
      onDecryptedFrame = null,
    }) {
      if (!roomClient) throw new Error('roomClient is required');
      this.roomClient = roomClient;
      this._pqSessionRawKeyOverride = pqSessionRawKey ? toUint8Array(pqSessionRawKey) : null;
      this._pqcOverride = pqc || null;
      this._broadcasterIdentityOverride = broadcasterIdentity || null;
      this.localVideoEl = localVideoEl;
      this.remoteVideoEl = remoteVideoEl;
      this.epochRotationMs = epochRotationMs;
      this.timesliceMs = timesliceMs;
      this.enableFec = Boolean(enableFec);
      this._fecModule = fecModule;
      this._txFecPacketizer = null;
      this._rxFecPacketizer = null;
      this._wtRxFecPacketizer = null;
      this._fecPruneTimer = null;
      this._fecStandbyLogged = false;
      this.fecRecoveredFrames = 0;
      this.enableWebTransportDualDelivery = Boolean(enableWebTransportDualDelivery);
      this.enableWebTransportUpgrade = Boolean(
        enableWebTransportUpgrade ||
        this.enableWebTransportDualDelivery ||
        (typeof webTransportDiscoveryUrl === 'string' && webTransportDiscoveryUrl.trim().length > 0)
      );
      this.webTransportDiscoveryUrl = (typeof webTransportDiscoveryUrl === 'string' && webTransportDiscoveryUrl.trim().length > 0)
        ? webTransportDiscoveryUrl.trim()
        : 'https://vpn.tsotchke.net/v1/uft/relays';
      this._wtAutoReconnect = webTransportAutoReconnect !== null
        ? Boolean(webTransportAutoReconnect)
        : this.enableWebTransportDualDelivery;
      this._wtReconnectBaseMs =
        typeof webTransportReconnectBaseMs === 'number' && Number.isFinite(webTransportReconnectBaseMs) && webTransportReconnectBaseMs > 0
          ? webTransportReconnectBaseMs
          : 500;
      this._wtMaxReconnectAttempts =
        typeof webTransportMaxReconnectAttempts === 'number' && webTransportMaxReconnectAttempts >= 0
          ? webTransportMaxReconnectAttempts
          : 10;
      this._wtConnectTimeoutMs =
        typeof webTransportConnectTimeoutMs === 'number' && Number.isFinite(webTransportConnectTimeoutMs) && webTransportConnectTimeoutMs > 0
          ? webTransportConnectTimeoutMs
          : 2500;
      this.maxWebTransportProbes =
        Number.isInteger(maxWebTransportProbes) && maxWebTransportProbes > 0
          ? maxWebTransportProbes
          : 2;
      this._webCodecsModule = webCodecsModule || null;
      this._webTransportFetch = typeof webTransportFetch === 'function' ? webTransportFetch : null;
      this._webTransportCtor = webTransport;
      this._wtBridge = null;
      this._wtRelay = null;
      this._wtSubBridge = null;
      this._wtSubRelay = null;
      this._wtSubConnecting = false;
      this._wtUpgradeGen = 0;
      this._wtSubGen = 0;
      this._wtUpgradePromise = null;
      this.droppedMseOutOfOrderFrames = 0;
      this._sframeContext = sframeContext || null;
      this.seenFrameSeqWindowSize =
        Number.isInteger(seenFrameSeqWindowSize) && seenFrameSeqWindowSize > 0
          ? seenFrameSeqWindowSize
          : DEFAULT_SEEN_FRAME_WINDOW;
      this.seenFrameSeqs = new Set();
      this._inFlightFrameSeqs = new Map();
      this.wtFramesRx = 0;
      this.sseFramesRx = 0;
      this.dedupedFrames = 0;
      this.activeMediaTransport = 'http_sse';
      this._transportMode = (roomClient && typeof roomClient.transport === 'string' && roomClient.transport)
        ? roomClient.transport
        : 'relay';
      const rawPin = (typeof expectedBroadcasterPin === 'string' && expectedBroadcasterPin.trim())
        ? expectedBroadcasterPin
        : (roomClient && roomClient.mode === 'broadcast' && typeof roomClient.expectedInitiatorKeyHash === 'string'
          ? roomClient.expectedInitiatorKeyHash
          : '');
      this.expectedBroadcasterPin = rawPin.trim().toLowerCase();
      this._useForwardSecretRatchet = forwardSecretRatchet !== null
        ? Boolean(forwardSecretRatchet)
        : Boolean(roomClient && roomClient.mode === 'broadcast');
      this.onStats = typeof onStats === 'function' ? onStats : () => {};
      this.onEvent = typeof onEvent === 'function' ? onEvent : () => {};
      this.onError = typeof onError === 'function'
        ? onError
        : (msg) => this.onEvent({ type: 'error', message: typeof msg === 'string' ? msg : (msg && msg.message ? msg.message : String(msg)) });
      this.onSecurityError = typeof onSecurityError === 'function' ? onSecurityError : null;
      this.onAutoplayMuted = typeof onAutoplayMuted === 'function' ? onAutoplayMuted : null;
      this.onDecryptedFrame = typeof onDecryptedFrame === 'function' ? onDecryptedFrame : null;

      this.state = 'idle'; // 'idle' | 'broadcasting' | 'watching'
      this._broadcasting = false;
      this._watching = false;
      this.mode = null; // 'camera' | 'screen' | 'audio'
      this.rxMode = null;
      this.streamId = null;
      this.mimeType = null;
      this.quality = 'balanced';
      this.preferredCodec = (typeof codecPref === 'string' && codecPref.trim())
        ? codecPref.trim().toLowerCase()
        : (roomClient && roomClient.mode === 'broadcast' ? 'universal-mp4' : 'auto');
      this.privacyTier = 'stealth';
      this.peerSupportedMimes = [];
      this.muted = false;

      // TX state
      this.txEpoch = 0;
      this.txFrameSeq = 0;
      this._txKeyEntry = null;
      this._txChainKey = null;
      this._txChainEpoch = 0;
      this._txAnnounced = false;
      this._txInitSegment = null;
      this._nextChunkIsKeyframe = false;
      this.broadcasterPinHex = (
        (roomClient && typeof roomClient.broadcasterPinHex === 'string' && roomClient.broadcasterPinHex) ||
        (roomClient && typeof roomClient.getBroadcasterPin === 'function' && roomClient.getBroadcasterPin()) ||
        (roomClient && typeof roomClient.getInitiatorKeyHash === 'function' && roomClient.getInitiatorKeyHash()) ||
        ''
      );
      this._localStream = null;
      this._recorder = null;
      this._epochTimer = null;
      this._coverTimer = null;
      this._lastTxAt = 0;
      this._sendQueue = Promise.resolve();
      this._pendingTxChunks = 0;
      this._initQueued = false;
      this.droppedTxFrames = 0;
      this.txCoverFrames = 0;

      // RX state
      this.rxStreamId = null;
      this.rxEpoch = 0;
      this.rxMimeType = null;
      this._rxEpochKeys = new Map();
      this._rxChainKey = null;
      this._rxChainEpoch = -1;
      this._rxRatchetActive = false;
      this._broadcasterVerified = false;
      this._verifiedBroadcasterPub = null;
      this._securityRejected = false;
      this._rxStreamInitialized = false;
      this._mediaSource = null;
      this._sourceBuffer = null;
      this._mediaSourceUrl = null;
      this._appendQueue = [];
      this._initSegment = null;
      this._initAppended = false;
      this._rxHighestEpoch = -1;
      this._rxHighestSeq = -1;
      this._quotaRetries = 0;
      this._awaitingRecoveryKeyframe = false;
      this._recoveryDroppedCount = 0;
      this._recoveryTimestamps = [];
      this.sourceBufferRecoveries = 0;
      this._autoplayMutedFired = false;
      this.droppedRxFrames = 0;
      this.rxCoverFrames = 0;
      this._userPaused = false;
      this._internalPause = false;
      this._onRemotePause = null;
      this._onRemotePlay = null;

      // Stats rolling window
      this._statSamples = []; // { ts, bytes }
      this._framesSent = 0;
      this._framesReceived = 0;
      this._bytesTotal = 0;
      this._statsTimer = null;
    }

    _getPqc() {
      return this._pqcOverride || (this.roomClient && this.roomClient.pqc) || null;
    }

    _getBroadcasterIdentity() {
      return this._broadcasterIdentityOverride || (this.roomClient && this.roomClient.identity) || null;
    }

    getBroadcasterPin(prefixLen = 16) {
      const cached = this.broadcasterPinHex ||
        (this.roomClient && typeof this.roomClient.broadcasterPinHex === 'string' ? this.roomClient.broadcasterPinHex : '') ||
        (this.roomClient && typeof this.roomClient.getBroadcasterPin === 'function' ? this.roomClient.getBroadcasterPin() : '') ||
        (this.roomClient && typeof this.roomClient.getInitiatorKeyHash === 'function' ? this.roomClient.getInitiatorKeyHash() : '') ||
        '';
      if (!cached) return '';
      return Number.isInteger(prefixLen) && prefixLen > 0 ? cached.slice(0, prefixLen) : cached;
    }

    async computeCurrentBroadcasterPin(prefixLen = 16) {
      const id = this._getBroadcasterIdentity();
      if (!id || !id.publicIdentity) return this.getBroadcasterPin(prefixLen);
      const fullHex = await computeBroadcasterPin(id.publicIdentity);
      this.broadcasterPinHex = fullHex.slice(0, 16);
      return Number.isInteger(prefixLen) && prefixLen > 0 ? fullHex.slice(0, prefixLen) : fullHex;
    }

    _isFecTransportEligible() {
      const localMode = typeof this._transportMode === 'string'
        ? this._transportMode.trim().toLowerCase()
        : '';
      if (localMode === 'webtransport-datagram' || localMode === 'webtransport' || localMode === 'udp' || localMode === 'datagram') {
        return true;
      }
      const transport = this.roomClient && typeof this.roomClient.transport === 'string'
        ? this.roomClient.transport.trim().toLowerCase()
        : '';
      if (transport === 'webtransport-datagram' || transport === 'webtransport' || transport === 'udp' || transport === 'datagram') {
        return true;
      }
      if (transport === 'relay' || transport === 'http' || transport === 'tcp' || transport === 'webrtc_p2p') {
        return false;
      }
      // Real QVeilRoomClient instances default to HTTP/TCP relay (never fan out HTTP POST shards!)
      if (this.roomClient && (typeof this.roomClient._postBinary === 'function' || typeof this.roomClient.baseUrl === 'string')) {
        return false;
      }
      // Minimal mock transports in unit tests with an explicit fecModule may exercise FEC directly
      return Boolean(this._fecModule);
    }

    async _teardownWebTransport(reason = null) {
      const prev = this._wtBridge;
      this._wtBridge = null;
      this._wtRelay = null;
      const fallbackTransport = (this.roomClient && typeof this.roomClient.transport === 'string' && this.roomClient.transport)
        ? this.roomClient.transport
        : 'relay';
      this._transportMode = fallbackTransport;
      if (!this._wtSubBridge || !this._wtSubBridge.connected) {
        this.activeMediaTransport = 'http_sse';
      }
      if (prev && typeof prev.close === 'function') {
        try {
          await prev.close();
        } catch (_e) {}
      }
      if (reason) {
        this.onEvent({
          type: 'webtransport_fallback',
          reason,
          transportMode: this._transportMode,
          activeMediaTransport: this.activeMediaTransport,
          message: `WebTransport unavailable (${reason}) — using reliable HTTP/SSE relay`,
        });
        this._emitStats();
      }
    }

    async _teardownSubscriberWebTransport(reason = null) {
      const prev = this._wtSubBridge;
      this._wtSubBridge = null;
      this._wtSubRelay = null;
      this._wtSubConnecting = false;
      if (!this._wtBridge || !this._wtBridge.connected) {
        this.activeMediaTransport = 'http_sse';
      }
      if (this._wtRxFecPacketizer) {
        if (typeof this._wtRxFecPacketizer.destroy === 'function') this._wtRxFecPacketizer.destroy();
        else if (typeof this._wtRxFecPacketizer.clear === 'function') this._wtRxFecPacketizer.clear();
        this._wtRxFecPacketizer = null;
      }
      if (prev && typeof prev.close === 'function') {
        try {
          await prev.close();
        } catch (_e) {}
      }
      if (reason) {
        this.onEvent({
          type: 'webtransport_fallback',
          role: 'subscriber',
          reason,
          activeMediaTransport: this.activeMediaTransport,
          message: `Subscriber WebTransport RX unavailable (${reason}) — continuing on HTTP/SSE`,
        });
        this._emitStats();
      }
    }

    _markFrameSeqSeen(dedupKey) {
      if (this.seenFrameSeqs.has(dedupKey)) return;
      while (this.seenFrameSeqs.size >= this.seenFrameSeqWindowSize) {
        const oldest = this.seenFrameSeqs.values().next().value;
        this.seenFrameSeqs.delete(oldest);
      }
      this.seenFrameSeqs.add(dedupKey);
    }

    _clearSeenFrameSeqs() {
      this.seenFrameSeqs.clear();
      this._inFlightFrameSeqs.clear();
    }

    _resolveWebTransportCtor(override) {
      if (override !== undefined) {
        return typeof override === 'function' ? override : undefined;
      }
      if (this._webTransportCtor !== undefined) {
        return typeof this._webTransportCtor === 'function' ? this._webTransportCtor : undefined;
      }
      return (typeof globalThis !== 'undefined' && typeof globalThis.WebTransport === 'function')
        ? globalThis.WebTransport
        : undefined;
    }

    getTransportTelemetry() {
      return {
        wtFramesRx: this.wtFramesRx,
        sseFramesRx: this.sseFramesRx,
        dedupedFrames: this.dedupedFrames,
        activeMediaTransport: this.activeMediaTransport,
        dualDeliveryEnabled: this.enableWebTransportDualDelivery,
        webTransportConnected: Boolean(
          (this._wtBridge && this._wtBridge.connected) ||
          (this._wtSubBridge && this._wtSubBridge.connected)
        ),
        webTransportRelay: this._wtSubRelay
          ? this._wtSubRelay.webTransportUrl
          : (this._wtRelay ? this._wtRelay.webTransportUrl : null),
      };
    }

    /**
     * Opportunistically discovers and attaches a PQ-pinned HTTP/3 WebTransport UFT v2 bridge
     * in 1:N `broadcast` mode (`_transportMode = 'webtransport-datagram'`, enabling RS-FEC!),
     * always falling back cleanly to the reliable HTTP/SSE relay if WebTransport is unavailable
     * or blocked (e.g. Safari or corporate UDP-443 firewalls).
     */
    async tryUpgradeWebTransport(opts = {}) {
      const options = opts && typeof opts === 'object' ? opts : {};
      const upgradeGen = this._wtUpgradeGen;
      const fallbackTransport = (this.roomClient && typeof this.roomClient.transport === 'string' && this.roomClient.transport)
        ? this.roomClient.transport
        : 'relay';
      if (!options.force && (!this.roomClient || this.roomClient.mode !== 'broadcast')) {
        this._transportMode = fallbackTransport;
        this.activeMediaTransport = 'http_sse';
        return { upgraded: false, transportMode: this._transportMode, activeMediaTransport: this.activeMediaTransport, reason: 'not_broadcast_mode' };
      }

      const WT = this._resolveWebTransportCtor(options.WebTransport);
      if (typeof WT !== 'function') {
        await this._teardownWebTransport('webtransport_unavailable');
        return { upgraded: false, transportMode: this._transportMode, activeMediaTransport: this.activeMediaTransport, reason: 'webtransport_unavailable' };
      }

      const wcMod = getQVeilWebCodecs(options.webCodecsModule || this._webCodecsModule);
      if (!wcMod) {
        await this._teardownWebTransport('webcodecs_module_unavailable');
        return { upgraded: false, transportMode: this._transportMode, activeMediaTransport: this.activeMediaTransport, reason: 'webcodecs_module_unavailable' };
      }

      const discoveryUrl = (typeof options.discoveryUrl === 'string' && options.discoveryUrl.trim())
        ? options.discoveryUrl.trim()
        : this.webTransportDiscoveryUrl;
      const relays = await wcMod.discoverUftWebTransportRelays(discoveryUrl, {
        fetchFn: options.fetchFn || this._webTransportFetch,
        timeoutMs: options.timeoutMs || 3000,
      });
      if (this._wtUpgradeGen !== upgradeGen) {
        return { upgraded: false, transportMode: this._transportMode, activeMediaTransport: this.activeMediaTransport, reason: 'stopped_during_upgrade' };
      }
      if (!Array.isArray(relays) || relays.length === 0) {
        await this._teardownWebTransport('no_pinned_relays');
        return { upgraded: false, transportMode: this._transportMode, activeMediaTransport: this.activeMediaTransport, reason: 'no_pinned_relays' };
      }

      const maxProbes =
        Number.isInteger(options.maxWebTransportProbes) && options.maxWebTransportProbes > 0
          ? options.maxWebTransportProbes
          : this.maxWebTransportProbes;
      const connectTimeoutMs =
        typeof options.connectTimeoutMs === 'number' && Number.isFinite(options.connectTimeoutMs) && options.connectTimeoutMs > 0
          ? options.connectTimeoutMs
          : this._wtConnectTimeoutMs;
      const relaysToProbe = relays.slice(0, maxProbes);

      const roomId = (this.roomClient && typeof this.roomClient.roomId === 'string' && this.roomClient.roomId)
        ? this.roomClient.roomId
        : (this.streamId || 'default');
      const role = typeof options.role === 'string'
        ? options.role
        : (this.roomClient && this.roomClient.role === 'responder' ? 'subscriber' : 'publisher');

      let lastReason = 'connect_failed';
      for (const relay of relaysToProbe) {
        if (this._wtUpgradeGen !== upgradeGen) {
          return { upgraded: false, transportMode: this._transportMode, activeMediaTransport: this.activeMediaTransport, reason: 'stopped_during_upgrade' };
        }
        let bridge = null;
        try {
          bridge = new wcMod.UftWebTransportBridge({
            relayUrl: relay.webTransportUrl,
            roomId,
            role,
            serverCertificateHashes: relay.serverCertificateHashes,
            connectTimeoutMs,
            WebTransport: WT,
            onClose: () => {
              if (this._wtBridge === bridge) {
                this._teardownWebTransport('transport_closed').catch(() => {});
              }
            },
          });
          await bridge.connect({ connectTimeoutMs });
          if (this._wtUpgradeGen !== upgradeGen) {
            try { await bridge.close(); } catch (_e) {}
            return { upgraded: false, transportMode: this._transportMode, activeMediaTransport: this.activeMediaTransport, reason: 'stopped_during_upgrade' };
          }
          await this._teardownWebTransport(null);
          this._wtBridge = bridge;
          this._wtRelay = relay;
          this._transportMode = 'webtransport-datagram';
          this.activeMediaTransport = 'webtransport';
          this._fecStandbyLogged = false;
          this.onEvent({
            type: 'webtransport_upgraded',
            relayUrl: relay.webTransportUrl,
            jurisdiction: relay.jurisdiction,
            rttMs: relay.rttMs,
            transportMode: this._transportMode,
            activeMediaTransport: this.activeMediaTransport,
            dualDelivery: this.enableWebTransportDualDelivery,
            message: `Upgraded broadcast transport to pinned HTTP/3 WebTransport (${relay.jurisdiction || 'edge'})`,
          });
          this._emitStats();
          return {
            upgraded: true,
            transportMode: this._transportMode,
            activeMediaTransport: this.activeMediaTransport,
            relay,
            bridge,
          };
        } catch (err) {
          lastReason = err && err.message ? err.message : 'connect_failed';
          if (bridge) {
            try { await bridge.close(); } catch (_e) {}
          }
        }
      }

      if (this._wtUpgradeGen === upgradeGen) {
        await this._teardownWebTransport(lastReason);
      }
      return { upgraded: false, transportMode: this._transportMode, activeMediaTransport: this.activeMediaTransport, reason: lastReason };
    }

    /**
     * Attaches a subscriber-side PQ-pinned HTTP/3 WebTransport RX bridge (`role=subscriber`)
     * alongside the room SSE stream strictly in 1:N `broadcast` mode when
     * `enableWebTransportDualDelivery` is enabled and `typeof WebTransport === 'function'`.
     * 1:1 P2P rooms NEVER connect to or leak `roomId` to external UFT relays.
     * Falls back cleanly to `http_sse` on Safari, cert-pin mismatch, or UDP block.
     */
    async tryAttachSubscriberWebTransport(opts = {}) {
      const options = opts && typeof opts === 'object' ? opts : {};
      // M-4: Strictly gate external UFT relay attachment to 1:N broadcast rooms only!
      if (!this.roomClient || this.roomClient.mode !== 'broadcast') {
        return { attached: false, activeMediaTransport: this.activeMediaTransport, reason: 'not_broadcast_mode' };
      }
      if (!options.force && !this.enableWebTransportDualDelivery) {
        return { attached: false, activeMediaTransport: this.activeMediaTransport, reason: 'dual_delivery_disabled' };
      }

      const subGen = this._wtSubGen;
      const WT = this._resolveWebTransportCtor(options.WebTransport);
      if (typeof WT !== 'function') {
        await this._teardownSubscriberWebTransport('webtransport_unavailable');
        return { attached: false, activeMediaTransport: this.activeMediaTransport, reason: 'webtransport_unavailable' };
      }

      const wcMod = getQVeilWebCodecs(options.webCodecsModule || this._webCodecsModule);
      if (!wcMod) {
        await this._teardownSubscriberWebTransport('webcodecs_module_unavailable');
        return { attached: false, activeMediaTransport: this.activeMediaTransport, reason: 'webcodecs_module_unavailable' };
      }

      if (this._wtSubBridge && this._wtSubBridge.connected && !options.force) {
        return {
          attached: true,
          activeMediaTransport: this.activeMediaTransport,
          relay: this._wtSubRelay,
          bridge: this._wtSubBridge,
        };
      }

      this._wtSubConnecting = true;
      try {
        const discoveryUrl = (typeof options.discoveryUrl === 'string' && options.discoveryUrl.trim())
          ? options.discoveryUrl.trim()
          : this.webTransportDiscoveryUrl;
        const relays = Array.isArray(options.relays) && options.relays.length > 0
          ? options.relays
          : await wcMod.discoverUftWebTransportRelays(discoveryUrl, {
            fetchFn: options.fetchFn || this._webTransportFetch,
            timeoutMs: options.timeoutMs || 3000,
          });
        if (this._wtSubGen !== subGen) {
          return { attached: false, activeMediaTransport: this.activeMediaTransport, reason: 'stopped_during_attach' };
        }
        if (!Array.isArray(relays) || relays.length === 0) {
          await this._teardownSubscriberWebTransport('no_pinned_relays');
          return { attached: false, activeMediaTransport: this.activeMediaTransport, reason: 'no_pinned_relays' };
        }

        const maxProbes =
          Number.isInteger(options.maxWebTransportProbes) && options.maxWebTransportProbes > 0
            ? options.maxWebTransportProbes
            : this.maxWebTransportProbes;
        const connectTimeoutMs =
          typeof options.connectTimeoutMs === 'number' && Number.isFinite(options.connectTimeoutMs) && options.connectTimeoutMs > 0
            ? options.connectTimeoutMs
            : this._wtConnectTimeoutMs;
        const relaysToProbe = relays.slice(0, maxProbes);

        const roomId = (typeof options.roomId === 'string' && options.roomId.trim())
          ? options.roomId.trim()
          : ((this.roomClient && typeof this.roomClient.roomId === 'string' && this.roomClient.roomId)
            ? this.roomClient.roomId
            : (this.rxStreamId || 'default'));

        let lastReason = 'connect_failed';
        for (const relay of relaysToProbe) {
          if (this._wtSubGen !== subGen) {
            return { attached: false, activeMediaTransport: this.activeMediaTransport, reason: 'stopped_during_attach' };
          }
          let bridge = null;
          try {
            bridge = new wcMod.UftWebTransportBridge({
              relayUrl: relay.webTransportUrl,
              discoveryUrl,
              fetchFn: options.fetchFn || this._webTransportFetch,
              roomId,
              role: 'subscriber',
              maxSpatial: options.maxSpatial ?? 2,
              maxTemporal: options.maxTemporal ?? 2,
              serverCertificateHashes: relay.serverCertificateHashes,
              connectTimeoutMs,
              WebTransport: WT,
              autoReconnect: options.autoReconnect !== undefined ? Boolean(options.autoReconnect) : this._wtAutoReconnect,
              reconnectBaseDelayMs: options.reconnectBaseDelayMs ?? this._wtReconnectBaseMs,
              maxReconnectAttempts: options.maxReconnectAttempts ?? this._wtMaxReconnectAttempts,
              onFrame: (rawFrame, info) => {
                this.handleWebTransportFrame(rawFrame, info).catch((err) => {
                  if (err && err.code && this._securityRejected) return;
                  this.onEvent({
                    type: 'webtransport_rx_error',
                    message: err && err.message ? err.message : String(err),
                  });
                });
              },
              onClose: (closeInfo) => {
                if (this._wtSubBridge === bridge) {
                  this.activeMediaTransport = 'http_sse';
                  this.onEvent({
                    type: 'webtransport_fallback',
                    role: 'subscriber',
                    reason: (closeInfo && closeInfo.reason) || 'transport_closed',
                    willReconnect: Boolean(closeInfo && closeInfo.willReconnect),
                    activeMediaTransport: this.activeMediaTransport,
                    message: 'Subscriber WebTransport disconnected — seamless HTTP/SSE fallback active',
                  });
                  this._emitStats();
                }
              },
              onReconnect: (reconnInfo) => {
                if (this._wtSubBridge === bridge) {
                  this.activeMediaTransport = 'webtransport';
                  this.onEvent({
                    type: 'webtransport_subscriber_reconnected',
                    attempt: reconnInfo && reconnInfo.attempt,
                    url: reconnInfo && reconnInfo.url,
                    activeMediaTransport: this.activeMediaTransport,
                  });
                  this._emitStats();
                }
              },
            });
            await bridge.connect({ connectTimeoutMs });
            if (this._wtSubGen !== subGen) {
              try { await bridge.close(); } catch (_e) {}
              return { attached: false, activeMediaTransport: this.activeMediaTransport, reason: 'stopped_during_attach' };
            }
            await this._teardownSubscriberWebTransport(null);
            this._wtSubBridge = bridge;
            this._wtSubRelay = relay;
            this.activeMediaTransport = 'webtransport';
            this.onEvent({
              type: 'webtransport_subscriber_connected',
              relayUrl: relay.webTransportUrl,
              jurisdiction: relay.jurisdiction,
              rttMs: relay.rttMs,
              activeMediaTransport: this.activeMediaTransport,
              message: `Subscriber attached to pinned HTTP/3 WebTransport RX (${relay.jurisdiction || 'edge'})`,
            });
            this._emitStats();
            return {
              attached: true,
              activeMediaTransport: this.activeMediaTransport,
              relay,
              bridge,
            };
          } catch (err) {
            lastReason = err && err.message ? err.message : 'connect_failed';
            if (bridge) {
              try { await bridge.close(); } catch (_e) {}
            }
          }
        }

        if (this._wtSubGen === subGen) {
          await this._teardownSubscriberWebTransport(lastReason);
        }
        return { attached: false, activeMediaTransport: this.activeMediaTransport, reason: lastReason };
      } finally {
        this._wtSubConnecting = false;
      }
    }

    /**
     * Decodes a raw inbound WebTransport frame (25-byte QVEIL-UFT v2 wire header + encrypted
     * media frame OR ciphertext-level RS-FEC shard, or raw 0x56/0x57 frame) and feeds it into
     * `handleBinaryMessage` with `transportSource: 'webtransport'`.
     */
    async handleWebTransportFrame(rawFrame, info = {}) {
      const bytes = toUint8Array(rawFrame);
      if (bytes.byteLength === 0) return null;

      const wcMod = getQVeilWebCodecs(this._webCodecsModule);
      const uftDecoded = (wcMod && wcMod.UftBinaryFrame && typeof wcMod.UftBinaryFrame.tryDecode === 'function')
        ? wcMod.UftBinaryFrame.tryDecode(bytes)
        : null;

      let encryptedFrame = bytes;
      let innerFec = false;
      let fecRecoveredFromOuter = Boolean(info && info.fecRecovered);
      let isKeyframe = false;

      if (uftDecoded) {
        const { header, payload } = uftDecoded;
        // M-4: NEVER trust unauthenticated outer UFT flags (`UFT_V2_FLAG_INIT_REPIN`,
        // `UFT_V2_FLAG_INIT`) or outer epoch/seq from an untrusted relay to suppress
        // playback or overwrite the cached MSE init segment.
        isKeyframe = (header.flags & UFT_V2_FLAG_KEYFRAME) !== 0;

        if ((header.flags & UFT_V2_FLAG_FEC) !== 0) {
          if (payload.byteLength >= 12 && payload[0] === FEC_PACKET_MAGIC) {
            const fecMod = getQVeilFec(this._fecModule);
            if (!fecMod) {
              throw new Error('QVeilFec module is required to decode WebTransport RS-FEC datagram shards');
            }
            if (!this._wtRxFecPacketizer) {
              this._wtRxFecPacketizer = new fecMod.FecFramePacketizer({
                maxBlockAgeMs: FEC_MAX_BLOCK_AGE_MS,
                pruneIntervalMs: FEC_PRUNE_INTERVAL_MS,
              });
              this._startFecPruneTimer();
            }
            const reassembled = this._wtRxFecPacketizer.receivePacket(payload);
            if (!reassembled) {
              return null;
            }
            encryptedFrame = reassembled.data;
            if (reassembled.recoveredFromParity) {
              fecRecoveredFromOuter = true;
              this.fecRecoveredFrames += 1;
            }
          } else {
            encryptedFrame = payload;
            innerFec = true;
          }
        } else {
          encryptedFrame = payload;
        }
      }

      // Bind epoch/seq/isInit exclusively to the AES-256-GCM AAD-authenticated inner header.
      const hdr = peekMediaFrameHeader(encryptedFrame);
      const meta = {
        type: 'live_media',
        streamId: this.rxStreamId || 'default',
        mimeType: this.rxMimeType || 'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
        mode: this.rxMode || 'camera',
        epoch: hdr.epoch,
        seq: hdr.frameSeq,
        isInit: hdr.frameSeq === 0,
        ...(isKeyframe ? { isKeyframe: true } : {}),
        ...(innerFec ? { fec: true } : {}),
      };

      return this.handleBinaryMessage(meta, encryptedFrame, {
        transportSource: 'webtransport',
        fecRecoveredFromOuter,
        uftHeader: uftDecoded ? uftDecoded.header : null,
      });
    }

    _startFecPruneTimer() {
      if (this._fecPruneTimer) return;
      this._fecPruneTimer = setInterval(() => {
        if (this._rxFecPacketizer && typeof this._rxFecPacketizer.pruneStaleBlocks === 'function') {
          this._rxFecPacketizer.pruneStaleBlocks(FEC_MAX_BLOCK_AGE_MS);
        }
        if (this._wtRxFecPacketizer && typeof this._wtRxFecPacketizer.pruneStaleBlocks === 'function') {
          this._wtRxFecPacketizer.pruneStaleBlocks(FEC_MAX_BLOCK_AGE_MS);
        }
      }, FEC_PRUNE_INTERVAL_MS);
      if (typeof this._fecPruneTimer.unref === 'function') {
        this._fecPruneTimer.unref();
      }
    }

    _stopFecPruneTimer() {
      if (this._fecPruneTimer) {
        clearInterval(this._fecPruneTimer);
        this._fecPruneTimer = null;
      }
    }

    _failSecurity(code, message, extra = {}) {
      this._broadcasterVerified = false;
      this._securityRejected = true;
      if (this._rxChainKey instanceof Uint8Array) this._rxChainKey.fill(0);
      this._rxChainKey = null;
      this._rxChainEpoch = -1;
      this._rxRatchetActive = false;
      this._clearRxEpochKeys();
      const err = new Error(message);
      err.code = code;
      err.expectedPin = this.expectedBroadcasterPin || '';
      if (extra && extra.actualPin) err.actualPin = extra.actualPin;
      if (this.onSecurityError) {
        try { this.onSecurityError(err); } catch (_e) {}
      }
      this.onEvent({ type: 'security_error', code, message });
      this.onError(message);
      return err;
    }

    _clearRxEpochKeys() {
      for (const entry of this._rxEpochKeys.values()) {
        if (entry && entry.ivPrefix instanceof Uint8Array) entry.ivPrefix.fill(0);
      }
      this._rxEpochKeys.clear();
    }

    _getSessionRawKey() {
      if (this._pqSessionRawKeyOverride) return this._pqSessionRawKeyOverride;
      if (this.roomClient && this.roomClient.mediaSessionKey) {
        return this.roomClient.mediaSessionKey;
      }
      throw new Error('PQ mediaSessionKey not established');
    }

    _recordTraffic(bytes) {
      const now = Date.now();
      this._bytesTotal += bytes;
      this._statSamples.push({ ts: now, bytes });
      const cutoff = now - 2500;
      while (this._statSamples.length > 0 && this._statSamples[0].ts < cutoff) {
        this._statSamples.shift();
      }
    }

    _computeRates() {
      const now = Date.now();
      const cutoff = now - 2000;
      let bytes = 0;
      let count = 0;
      let oldest = now;
      for (const s of this._statSamples) {
        if (s.ts >= cutoff) {
          bytes += s.bytes;
          count += 1;
          if (s.ts < oldest) oldest = s.ts;
        }
      }
      const spanSec = Math.max(0.5, (now - oldest) / 1000);
      const kbps = Math.round((bytes * 8) / (spanSec * 1000));
      const chunksPerSec = Number((count / spanSec).toFixed(1));
      return { kbps, chunksPerSec };
    }

    _syncState() {
      if (this._broadcasting) this.state = 'broadcasting';
      else if (this._watching) this.state = 'watching';
      else this.state = 'idle';
    }

    _emitStats(extra = {}) {
      const { kbps, chunksPerSec } = this._computeRates();
      const activeEpoch = this._broadcasting ? this.txEpoch : this.rxEpoch;
      const activeMime = this._broadcasting ? this.mimeType : this.rxMimeType;
      this.onStats({
        state: this.state,
        mode: this.mode,
        epoch: activeEpoch,
        kbps,
        chunksPerSec,
        fps: chunksPerSec,
        framesSent: this._framesSent,
        framesReceived: this._framesReceived,
        droppedTxFrames: this.droppedTxFrames,
        droppedRxFrames: this.droppedRxFrames,
        txCoverFrames: this.txCoverFrames,
        rxCoverFrames: this.rxCoverFrames,
        privacyTier: this.privacyTier,
        enableFec: this.enableFec,
        fecRecoveredFrames: this.fecRecoveredFrames,
        bytesTotal: this._bytesTotal,
        transport: this._transportMode || (this.roomClient && this.roomClient.transport) || 'relay',
        webTransportRelay: this._wtSubRelay
          ? this._wtSubRelay.webTransportUrl
          : (this._wtRelay ? this._wtRelay.webTransportUrl : null),
        wtFramesRx: this.wtFramesRx,
        sseFramesRx: this.sseFramesRx,
        dedupedFrames: this.dedupedFrames,
        activeMediaTransport: this.activeMediaTransport,
        muted: this.muted,
        streamId: this._broadcasting ? this.streamId : this.rxStreamId,
        codecFamily: codecFamilyFromMime(activeMime),
        quality: this.quality,
        ...extra,
      });
    }

    _startStatsTimer() {
      if (this._statsTimer) return;
      this._statsTimer = setInterval(() => {
        if (!this._broadcasting && !this._watching && this.state === 'idle') {
          this._stopStatsTimer();
          return;
        }
        this._emitStats();
      }, 1000);
      if (typeof this._statsTimer.unref === 'function') {
        this._statsTimer.unref();
      }
    }

    _stopStatsTimer() {
      if (this._statsTimer) {
        clearInterval(this._statsTimer);
        this._statsTimer = null;
      }
    }

    _generateStreamId() {
      const roleTag = (this.roomClient && typeof this.roomClient.role === 'string' && this.roomClient.role.length > 0)
        ? this.roomClient.role
        : 'peer';
      return `ls-${roleTag}-${randomHex(8)}`;
    }

    async _ensureTxChainReady(epoch) {
      const effectiveStreamId = this.streamId || 'default';
      if (!this._txChainKey) {
        const freshEntropy = new Uint8Array(32);
        fillRandomBytes(freshEntropy);
        try {
          this._txChainKey = await deriveInitialChainKey(this._getSessionRawKey(), effectiveStreamId, freshEntropy);
        } finally {
          freshEntropy.fill(0);
        }
        this._txChainEpoch = 0;
      }
      if (epoch > this._txChainEpoch) {
        const nextChain = await ratchetChainKeyToEpoch(
          this._txChainKey,
          this._txChainEpoch,
          epoch,
          effectiveStreamId,
          Math.max(MAX_RATCHET_CATCHUP, epoch - this._txChainEpoch)
        );
        this._txChainKey.fill(0);
        this._txChainKey = nextChain;
        this._txChainEpoch = epoch;
      }
      return this._txChainKey;
    }

    async _ensureTxEpochKey(epoch) {
      const effectiveStreamId = this.streamId || 'default';
      if (
        this._txKeyEntry &&
        this._txKeyEntry.epoch === epoch &&
        this._txKeyEntry.streamId === effectiveStreamId
      ) {
        return this._txKeyEntry;
      }
      if (this._useForwardSecretRatchet) {
        const chainKey = await this._ensureTxChainReady(epoch);
        if (this._txKeyEntry && this._txKeyEntry.ivPrefix instanceof Uint8Array) {
          this._txKeyEntry.ivPrefix.fill(0);
        }
        this._txKeyEntry = await deriveMediaKeyFromChainKey(chainKey, epoch, effectiveStreamId);
        return this._txKeyEntry;
      }
      this._txKeyEntry = await deriveMediaEpochKey(this._getSessionRawKey(), epoch, effectiveStreamId);
      return this._txKeyEntry;
    }

    /**
     * Publishes a dual-signed (Ed25519 + ML-DSA-87) pinned `broadcast_announce` frame carrying
     * the current epoch's forward-secret ratchet anchor so late-joining viewers can join at any
     * epoch (e.g. epoch 45 or epoch 200+) while maintaining forward secrecy for past epochs.
     */
    async publishBroadcastAnnounce(overrides = {}) {
      if (!this.roomClient || this.roomClient.state !== 'connected') {
        throw new Error('Room client is not connected');
      }
      if (!this.streamId) {
        this.streamId = this._generateStreamId();
      }
      this._useForwardSecretRatchet = true;
      const chainKey = await this._ensureTxChainReady(this.txEpoch);
      const identity = this._getBroadcasterIdentity();
      const pqc = this._getPqc();
      if (identity && identity.publicIdentity && identity.publicIdentity.ed25519PubB64 && identity.publicIdentity.mldsa87PubB64) {
        try {
          this.broadcasterPinHex = (await computeBroadcasterPin(identity.publicIdentity)).slice(0, 16);
        } catch (_e) {}
      }
      const unsignedBody = {
        type: 'live_start',
        kind: 'broadcast_announce',
        version: 2,
        streamId: this.streamId,
        mimeType: this.mimeType || 'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
        mode: this.mode || 'camera',
        epoch: this.txEpoch,
        anchorEpoch: this.txEpoch,
        ratchetAnchorB64: toB64(chainKey),
        quality: this.quality,
        privacyTier: this.privacyTier,
        enableFec: this.enableFec,
        ts: Date.now(),
        ...(identity && identity.publicIdentity ? { broadcasterIdentity: identity.publicIdentity } : {}),
        ...overrides,
      };
      const payload = (identity && identity._private && pqc)
        ? await signBroadcastAnnouncement(unsignedBody, identity, pqc)
        : unsignedBody;
      if (typeof this.roomClient.sendEncrypted === 'function') {
        await this.roomClient.sendEncrypted(payload, { pin: 'announce' });
      }
      this._txAnnounced = true;
      return payload;
    }

    async _getRxEpochKey(epoch, streamId) {
      const effectiveStreamId = (typeof streamId === 'string' && streamId.length > 0)
        ? streamId
        : (this.rxStreamId || 'default');
      const cacheKey = `${effectiveStreamId}:${epoch}`;
      let entry = this._rxEpochKeys.get(cacheKey);
      if (!entry) {
        if (this._rxRatchetActive && this._rxChainKey && effectiveStreamId === this.rxStreamId) {
          if (epoch < this._rxChainEpoch) {
            throw new Error(`Past epoch ${epoch} unavailable (ratchet at ${this._rxChainEpoch}; forward secrecy)`);
          }
          if (epoch > this._rxChainEpoch) {
            const nextChain = await ratchetChainKeyToEpoch(
              this._rxChainKey,
              this._rxChainEpoch,
              epoch,
              effectiveStreamId,
              MAX_RATCHET_CATCHUP
            );
            this._rxChainKey.fill(0); // Zeroize superseded chain key
            this._rxChainKey = nextChain;
            this._rxChainEpoch = epoch;
          }
          entry = await deriveMediaKeyFromChainKey(this._rxChainKey, epoch, effectiveStreamId);
        } else {
          entry = await deriveMediaEpochKey(this._getSessionRawKey(), epoch, effectiveStreamId);
        }
        this._rxEpochKeys.set(cacheKey, entry);
        // Evict stale epoch keys more than 2 epochs behind for forward secrecy
        for (const [k, v] of this._rxEpochKeys.entries()) {
          if (v.streamId === effectiveStreamId && v.epoch < epoch - 2) {
            if (v.ivPrefix instanceof Uint8Array) v.ivPrefix.fill(0);
            this._rxEpochKeys.delete(k);
          }
        }
        // Hard cap cache size to prevent memory DoS
        while (this._rxEpochKeys.size > 4) {
          const oldestKey = this._rxEpochKeys.keys().next().value;
          const oldestVal = this._rxEpochKeys.get(oldestKey);
          if (oldestVal && oldestVal.ivPrefix instanceof Uint8Array) oldestVal.ivPrefix.fill(0);
          this._rxEpochKeys.delete(oldestKey);
        }
      }
      return entry;
    }

    /**
     * Rotates the PQ media encryption key to the next epoch immediately.
     * In broadcast / forward-secret ratchet mode, advances the one-way hash ratchet chain,
     * zeroizes the previous chain key, updates the pinned dual-signed `broadcast_announce`,
     * and re-pins the MSE init segment under the new epoch key so late joiners can decrypt cleanly.
     */
    ratchetNow({ publishAnnounce = true } = {}) {
      const runRatchet = async () => {
        const effectiveStreamId = this.streamId || 'default';
        this.txEpoch += 1;
        this._nextChunkIsKeyframe = true;
        if (this._useForwardSecretRatchet) {
          await this._ensureTxEpochKey(this.txEpoch);
        } else {
          this._txKeyEntry = await deriveMediaEpochKey(this._getSessionRawKey(), this.txEpoch, effectiveStreamId);
        }
        if (!this._broadcasting) {
          this._emitStats();
          return this.txEpoch;
        }
        if (this.roomClient && this.roomClient.state === 'connected') {
          if (this.roomClient.mode === 'broadcast' && publishAnnounce) {
            try {
              await this.publishBroadcastAnnounce();
            } catch (_e) {}
            // Re-encrypt and re-pin MSE init segment under the new forward-secret epoch key
            // so late joiners arriving at this epoch never need zeroized past epoch keys.
            if (this._txInitSegment && this._txInitSegment.length > 0) {
              try {
                await this.sendLiveChunk(this._txInitSegment, {
                  isInit: true,
                  isInitRepin: true,
                  mimeType: this.mimeType,
                  mode: this.mode,
                });
              } catch (_e) {}
            }
          } else if (typeof this.roomClient.sendEncrypted === 'function') {
            this.roomClient.sendEncrypted({
              type: 'live_ratchet',
              streamId: this.streamId,
              epoch: this.txEpoch,
            }).catch(() => {});
          }
        }
        this.onEvent({ type: 'ratchet', epoch: this.txEpoch, message: `PQ media key ratcheted to Epoch #${this.txEpoch + 1}` });
        this._emitStats();
        return this.txEpoch;
      };
      const p = this._sendQueue.then(runRatchet);
      this._sendQueue = p.catch(() => {});
      return p;
    }

    /**
     * Encrypts and sends a single live media chunk (or DAITA cover frame) over the room's PQ binary pipeline.
     * Used by MediaRecorder.ondataavailable and directly callable for testing.
     */
    async sendLiveChunk(plainBytes, { isInit = null, isKeyframe = false, isInitRepin = false, mimeType = null, mode = null, privacyTier = null, isCover = false, enableFec = null } = {}) {
      if (!this.roomClient || this.roomClient.state !== 'connected') {
        throw new Error('Room client is not connected');
      }
      if (!this.streamId) {
        this.streamId = this._generateStreamId();
      }
      if (!this._broadcasting) {
        this._broadcasting = true;
        this._syncState();
      }
      const effectiveTier = (typeof privacyTier === 'string' && PRIVACY_TIERS[privacyTier])
        ? privacyTier
        : this.privacyTier;
      const chunk = isCover ? new Uint8Array(0) : toUint8Array(plainBytes);
      const effectiveMime = mimeType || this.mimeType || (this.roomClient.mode === 'broadcast' ? 'video/mp4;codecs="avc1.42E01E,mp4a.40.2"' : 'video/webm;codecs=vp8,opus');
      const effectiveMode = mode || this.mode || 'camera';
      if (!this.mimeType) this.mimeType = effectiveMime;
      if (!this.mode) this.mode = effectiveMode;

      // Ensure signed broadcast_announce is pinned before the first media frame in 1:N broadcast mode
      if (this.roomClient.mode === 'broadcast' && !this._txAnnounced) {
        await this.publishBroadcastAnnounce();
      }

      const epoch = this.txEpoch;
      const keyEntry = await this._ensureTxEpochKey(epoch);
      const fecRequested = !isCover && Boolean(enableFec !== null ? enableFec : this.enableFec);
      const fecEligible = fecRequested && this._isFecTransportEligible();
      if (fecRequested && !fecEligible && !this._fecStandbyLogged) {
        this._fecStandbyLogged = true;
        this.onEvent({
          type: 'fec_standby',
          message: 'FEC standby (reliable TCP relay active; FEC engages automatically on WebTransport/UDP datagrams)',
        });
      }
      const useFec = fecEligible && chunk.length > FEC_THRESHOLD_BYTES;
      const fecMod = useFec ? getQVeilFec(this._fecModule) : null;

      const isInitFlag = isCover ? false : (isInit !== null ? Boolean(isInit) : this.txFrameSeq === 0);
      const isKeyframeFlag = !isCover && !isInitFlag && (Boolean(isKeyframe) || this._nextChunkIsKeyframe);
      if (isKeyframeFlag) {
        this._nextChunkIsKeyframe = false;
      }
      if (isInitFlag && !isInitRepin && chunk.length > 0) {
        this._txInitSegment = new Uint8Array(chunk);
      }

      const relayPinOpts = this.roomClient.mode === 'broadcast'
        ? (isInitFlag ? { pin: 'init' } : (isKeyframeFlag ? { pin: 'keyframe' } : null))
        : null;

      // Mixed Chrome/Safari Dual-Delivery mode:
      // 1. Encrypt ONCE with unique (epoch, seq) (zero AES-GCM nonce reuse).
      // 2. ALWAYS deliver MSE init, keyframes, and fallback frames over HTTP/SSE so Safari/Firefox/mobile
      //    viewers NEVER black-screen!
      // 3. Simultaneously push Go-bit-exact 25-byte UFT v2 framed media (with optional ciphertext-level
      //    RS-FEC datagrams) over WebTransport for low-latency Chrome/Edge viewers.
      if (this.enableWebTransportDualDelivery) {
        const seq = this.txFrameSeq++;
        const encryptedFrame = await encryptMediaFrame(
          keyEntry.mediaKey,
          keyEntry.ivPrefix,
          epoch,
          seq,
          chunk,
          this.streamId,
          { privacyTier: effectiveTier, isCover: Boolean(isCover), isInit: isInitFlag, isInitRepin: Boolean(isInitRepin) }
        );
        const meta = {
          type: 'live_media',
          streamId: this.streamId,
          mimeType: effectiveMime,
          mode: effectiveMode,
          epoch,
          seq,
          isInit: isInitFlag,
          ...(isKeyframeFlag ? { isKeyframe: true } : {}),
          ...(isInitRepin ? { isInitRepin: true } : {}),
        };
        this._lastTxAt = Date.now();

        let sentViaWt = false;
        let wtFecShards = null;
        if (this._wtBridge && this._wtBridge.connected) {
          const wcMod = getQVeilWebCodecs(this._webCodecsModule);
          const uftFlags =
            (isKeyframeFlag ? UFT_V2_FLAG_KEYFRAME : 0) |
            (isCover ? UFT_V2_FLAG_COVER : 0) |
            (isInitFlag ? UFT_V2_FLAG_INIT : 0) |
            (isInitRepin ? UFT_V2_FLAG_INIT_REPIN : 0);
          const senderKID = computeStreamSenderKID(this.streamId);
          const encodeUft = (payloadBytes, extraFlags = 0) => {
            if (wcMod && wcMod.UftBinaryFrame && typeof wcMod.UftBinaryFrame.encode === 'function') {
              return wcMod.UftBinaryFrame.encode({
                streamClass: UFT_V2_CLASS_LIVE_VIDEO,
                epoch,
                senderKID,
                seq: BigInt(seq),
                spatialLayer: 0,
                temporalLayer: 0,
                flags: uftFlags | extraFlags,
              }, payloadBytes);
            }
            return payloadBytes;
          };

          try {
            if (useFec && fecMod) {
              if (!this._txFecPacketizer) {
                this._txFecPacketizer = new fecMod.FecFramePacketizer({ parityCount: FEC_PARITY_SHARDS });
              }
              const dataCount = Math.min(64, Math.max(4, Math.ceil(encryptedFrame.length / DUAL_DELIVERY_FEC_SHARD_BYTES)));
              const fecPackets = this._txFecPacketizer.packetize(encryptedFrame, {
                dataCount,
                parityCount: FEC_PARITY_SHARDS,
              });
              wtFecShards = [];
              for (let i = 0; i < fecPackets.length; i++) {
                const uftShard = encodeUft(fecPackets[i], UFT_V2_FLAG_FEC);
                await this._wtBridge.sendFrame(uftShard);
                wtFecShards.push(uftShard);
              }
              sentViaWt = true;
            } else {
              const uftFrame = encodeUft(encryptedFrame, 0);
              await this._wtBridge.sendFrame(uftFrame);
              sentViaWt = true;
            }
          } catch (err) {
            wtFecShards = null;
            await this._teardownWebTransport(err && err.message ? err.message : 'webtransport_send_failed');
          }
        }

        // ALWAYS deliver over HTTP/SSE room relay in dual-delivery mode so Safari/Firefox/mobile
        // viewers never black-screen and Chrome falls back seamlessly if WebTransport drops!
        if (this.roomClient && typeof this.roomClient.sendBinaryEncrypted === 'function') {
          await this.roomClient.sendBinaryEncrypted(meta, encryptedFrame, relayPinOpts);
        }

        if (isCover) {
          this.txCoverFrames += 1;
        } else {
          this._framesSent += 1;
        }
        this._recordTraffic(encryptedFrame.length);
        this._emitStats();
        return {
          meta,
          encryptedFrame,
          dualDelivered: sentViaWt,
          ...(wtFecShards ? { fecShards: wtFecShards } : {}),
        };
      }

      if (useFec && fecMod) {
        if (!this._txFecPacketizer) {
          this._txFecPacketizer = new fecMod.FecFramePacketizer({ parityCount: FEC_PARITY_SHARDS });
        }
        const dataCount = Math.min(16, Math.max(4, Math.ceil(chunk.length / 4096)));
        const parityCount = FEC_PARITY_SHARDS;
        const fecPackets = this._txFecPacketizer.packetize(chunk, { dataCount, parityCount });
        const sentShards = [];
        let wtFecFailed = false;
        const usingWtBridge = Boolean(this._wtBridge && this._wtBridge.connected);

        for (let i = 0; i < fecPackets.length; i++) {
          const pkt = fecPackets[i];
          const seq = this.txFrameSeq++;
          const encryptedFrame = await encryptMediaFrame(
            keyEntry.mediaKey,
            keyEntry.ivPrefix,
            epoch,
            seq,
            pkt,
            this.streamId,
            { privacyTier: effectiveTier, isCover: false, isInit: isInitFlag, isInitRepin: Boolean(isInitRepin) }
          );
          const meta = {
            type: 'live_media',
            streamId: this.streamId,
            mimeType: effectiveMime,
            mode: effectiveMode,
            epoch,
            seq,
            isInit: isInitFlag,
            ...(isKeyframeFlag ? { isKeyframe: true } : {}),
            ...(isInitRepin ? { isInitRepin: true } : {}),
            fec: true,
            fecShardIdx: i,
            fecDataCount: dataCount,
            fecParityCount: parityCount,
          };
          this._lastTxAt = Date.now();
          if (usingWtBridge) {
            try {
              await this._wtBridge.sendFrame(encryptedFrame);
            } catch (err) {
              await this._teardownWebTransport(err && err.message ? err.message : 'webtransport_send_failed');
              wtFecFailed = true;
              break;
            }
          } else {
            await this.roomClient.sendBinaryEncrypted(meta, encryptedFrame, relayPinOpts);
          }
          this._recordTraffic(encryptedFrame.length);
          sentShards.push({ meta, encryptedFrame });
        }

        if (!wtFecFailed) {
          this._framesSent += 1;
          this._emitStats();
          const last = sentShards[sentShards.length - 1];
          return { meta: last.meta, encryptedFrame: last.encryptedFrame, fecShards: sentShards };
        }
        // WebTransport dropped mid-FEC: gracefully fall through below to send 1 unsplit frame over reliable HTTP/SSE!
      }

      const seq = this.txFrameSeq++;
      const encryptedFrame = await encryptMediaFrame(
        keyEntry.mediaKey,
        keyEntry.ivPrefix,
        epoch,
        seq,
        chunk,
        this.streamId,
        { privacyTier: effectiveTier, isCover: Boolean(isCover), isInit: isInitFlag, isInitRepin: Boolean(isInitRepin) }
      );
      const meta = {
        type: 'live_media',
        streamId: this.streamId,
        mimeType: effectiveMime,
        mode: effectiveMode,
        epoch,
        seq,
        isInit: isInitFlag,
        ...(isKeyframeFlag ? { isKeyframe: true } : {}),
        ...(isInitRepin ? { isInitRepin: true } : {}),
      };
      this._lastTxAt = Date.now();
      let sentViaWt = false;
      if (this._wtBridge && this._wtBridge.connected) {
        try {
          await this._wtBridge.sendFrame(encryptedFrame);
          sentViaWt = true;
        } catch (err) {
          await this._teardownWebTransport(err && err.message ? err.message : 'webtransport_send_failed');
        }
      }
      if (!sentViaWt || relayPinOpts) {
        if (this.roomClient && typeof this.roomClient.sendBinaryEncrypted === 'function') {
          await this.roomClient.sendBinaryEncrypted(meta, encryptedFrame, relayPinOpts);
        }
      }
      if (isCover) {
        this.txCoverFrames += 1;
      } else {
        this._framesSent += 1;
      }
      this._recordTraffic(encryptedFrame.length);
      this._emitStats();
      return { meta, encryptedFrame };
    }

    async sendCoverFrame() {
      return this.sendLiveChunk(new Uint8Array(0), {
        isInit: false,
        isCover: true,
        privacyTier: 'paranoid',
      });
    }

    _stopCoverTimer() {
      if (this._coverTimer) {
        clearInterval(this._coverTimer);
        this._coverTimer = null;
      }
    }

    _startCoverTimer(intervalMs = DAITA_COVER_INTERVAL_MS, idleThresholdMs = DAITA_IDLE_THRESHOLD_MS) {
      this._stopCoverTimer();
      this._coverTimer = setInterval(() => {
        if (!this._broadcasting || this.privacyTier !== 'paranoid') {
          this._stopCoverTimer();
          return;
        }
        if (this._pendingTxChunks >= 4) return;
        if (Date.now() - this._lastTxAt < idleThresholdMs) return;
        this._lastTxAt = Date.now();
        this._pendingTxChunks += 1;
        this._sendQueue = this._sendQueue
          .then(async () => {
            if (!this._broadcasting || this.privacyTier !== 'paranoid') return;
            await this.sendCoverFrame();
          })
          .catch(() => {})
          .finally(() => {
            this._pendingTxChunks = Math.max(0, this._pendingTxChunks - 1);
          });
      }, intervalMs);
      if (typeof this._coverTimer.unref === 'function') {
        this._coverTimer.unref();
      }
    }

    /**
     * Announces local MediaSource/ManagedMediaSource decoder capabilities to peer (`live_caps`).
     */
    async announceCapabilities() {
      const supportedMimes = detectLocalDecoderMimes().slice(0, 32);
      if (!this.roomClient || this.roomClient.state !== 'connected') {
        return supportedMimes;
      }
      const sendFn = typeof this.roomClient.sendJson === 'function'
        ? this.roomClient.sendJson.bind(this.roomClient)
        : (typeof this.roomClient.sendEncrypted === 'function'
          ? this.roomClient.sendEncrypted.bind(this.roomClient)
          : null);
      if (sendFn) {
        await sendFn({ type: 'live_caps', supportedMimes });
      }
      return supportedMimes;
    }

    async startCamera(opts) {
      return this.startBroadcast('camera', opts);
    }

    async startScreen(opts) {
      return this.startBroadcast('screen', opts);
    }

    async startAudio(opts) {
      return this.startBroadcast('audio', opts);
    }

    async startBroadcast(mode = 'camera', opts = {}) {
      if (!this.roomClient || this.roomClient.state !== 'connected') {
        throw new Error('Connect to a PQ room before starting a livestream');
      }
      if (this._broadcasting) {
        await this.stop();
      }
      if (typeof navigator === 'undefined' || !navigator.mediaDevices) {
        throw new Error('MediaDevices API is not available in this browser');
      }

      const qualityKey = (opts && typeof opts.quality === 'string' && QUALITY_PRESETS[opts.quality])
        ? opts.quality
        : 'balanced';
      const preset = QUALITY_PRESETS[qualityKey];
      const rawCodecOpt = (opts && typeof opts.codecPref === 'string' && opts.codecPref.trim().length > 0)
        ? opts.codecPref
        : ((opts && typeof opts.codec === 'string' && opts.codec.trim().length > 0) ? opts.codec : '');
      const preferredCodec = rawCodecOpt
        ? rawCodecOpt.trim().toLowerCase()
        : (this.roomClient.mode === 'broadcast' ? (this.preferredCodec || 'universal-mp4') : 'auto');
      const rawPrivacyTier = (opts && typeof opts.privacyTier === 'string')
        ? opts.privacyTier.trim().toLowerCase()
        : 'stealth';
      const privacyTier = PRIVACY_TIERS[rawPrivacyTier] ? rawPrivacyTier : 'stealth';
      const coverIntervalMs = (opts && Number.isFinite(opts.coverIntervalMs) && opts.coverIntervalMs > 0)
        ? opts.coverIntervalMs
        : DAITA_COVER_INTERVAL_MS;
      const coverIdleMs = (opts && Number.isFinite(opts.coverIdleMs) && opts.coverIdleMs >= 0)
        ? opts.coverIdleMs
        : DAITA_IDLE_THRESHOLD_MS;

      let stream;
      if (mode === 'screen') {
        if (typeof navigator.mediaDevices.getDisplayMedia !== 'function') {
          throw new Error('Screen sharing (getDisplayMedia) is not supported in this browser');
        }
        stream = await navigator.mediaDevices.getDisplayMedia({
          video: {
            width: { ideal: preset.width },
            height: { ideal: preset.height },
            frameRate: { ideal: preset.fps, max: preset.fps },
          },
          audio: true,
        });
      } else if (mode === 'audio') {
        stream = await navigator.mediaDevices.getUserMedia({
          video: false,
          audio: { echoCancellation: true, noiseSuppression: true },
        });
      } else {
        stream = await navigator.mediaDevices.getUserMedia({
          video: {
            width: { ideal: preset.width },
            height: { ideal: preset.height },
            frameRate: { ideal: preset.fps },
          },
          audio: { echoCancellation: true, noiseSuppression: true },
        });
      }

      try {
        this._localStream = stream;
        this.mode = mode;
        this.quality = qualityKey;
        this.preferredCodec = preferredCodec;
        this.privacyTier = privacyTier;
        if (opts && typeof opts.enableFec === 'boolean') {
          this.enableFec = opts.enableFec;
        }
        this.streamId = this._generateStreamId();
        const hasAudio = typeof stream.getAudioTracks === 'function' && stream.getAudioTracks().length > 0;
        this.mimeType = pickRecorderMimeType(
          mode,
          hasAudio,
          this.peerSupportedMimes,
          preferredCodec,
          { roomMode: this.roomClient && this.roomClient.mode }
        );
        this.txEpoch = 0;
        this.txFrameSeq = 0;
        this._txKeyEntry = null;
        if (this._txChainKey instanceof Uint8Array) this._txChainKey.fill(0);
        this._txChainKey = null;
        this._txChainEpoch = 0;
        this._txAnnounced = false;
        this._txInitSegment = null;
        this._nextChunkIsKeyframe = false;
        this._fecStandbyLogged = false;
        this._pendingTxChunks = 0;
        this._initQueued = false;
        this.droppedTxFrames = 0;
        this.txCoverFrames = 0;
        this._lastTxAt = Date.now();
        this.muted = false;
        this._framesSent = 0;
        this._bytesTotal = 0;
        this._statSamples = [];
        this._broadcasting = true;
        this._syncState();

        await this._ensureTxEpochKey(this.txEpoch);
        // B-3: Launch WebTransport upgrade asynchronously WITHOUT await so local preview,
        // MediaRecorder, and HTTP/SSE start in <100ms even if UDP/443 or QUIC is firewalled!
        if (this.enableWebTransportUpgrade && this.roomClient && this.roomClient.mode === 'broadcast' && !this._wtBridge) {
          this._wtUpgradePromise = this.tryUpgradeWebTransport().catch(() => {});
        }
        if (this.enableFec && !this._isFecTransportEligible() && !this._fecStandbyLogged) {
          this._fecStandbyLogged = true;
          this.onEvent({
            type: 'fec_standby',
            message: 'FEC standby (reliable TCP relay active; FEC engages automatically on WebTransport/UDP datagrams)',
          });
        }

        if (this.localVideoEl) {
          this.localVideoEl.srcObject = stream;
          this.localVideoEl.muted = true;
          if (typeof this.localVideoEl.play === 'function') {
            this.localVideoEl.play().catch(() => {});
          }
        }

        // Stop cleanly if the user clicks the browser's native "Stop sharing" button
        for (const track of stream.getTracks()) {
          track.onended = () => {
            if (this._broadcasting && this._localStream === stream) {
              this.stop().catch(() => {});
            }
          };
        }

        const recOptions = {};
        if (this.mimeType) recOptions.mimeType = this.mimeType;
        if (mode !== 'audio') recOptions.videoBitsPerSecond = preset.videoBitsPerSecond;
        if (hasAudio) recOptions.audioBitsPerSecond = preset.audioBitsPerSecond;

        const recorder = new MediaRecorder(stream, recOptions);
        this._recorder = recorder;
        if (!this.mimeType && recorder.mimeType) {
          this.mimeType = recorder.mimeType;
        }

        recorder.ondataavailable = (ev) => {
          if (!ev.data || ev.data.size === 0 || !this._broadcasting) return;
          const isInitChunk = this.txFrameSeq === 0 && !this._initQueued;
          if (this._pendingTxChunks >= 8 && !isInitChunk) {
            this.droppedTxFrames += 1;
            this._emitStats();
            return;
          }
          if (isInitChunk) {
            this._initQueued = true;
          }
          const blob = ev.data;
          this._pendingTxChunks += 1;
          this._sendQueue = this._sendQueue
            .then(async () => {
              if (!this._broadcasting) return;
              const buf = new Uint8Array(await blob.arrayBuffer());
              if (buf.length === 0) return;
              await this.sendLiveChunk(buf);
            })
            .catch((err) => {
              this.onEvent({ type: 'error', message: err && err.message ? err.message : String(err) });
            })
            .finally(() => {
              this._pendingTxChunks = Math.max(0, this._pendingTxChunks - 1);
            });
        };

        recorder.start(this.timesliceMs);

        if (this.roomClient && this.roomClient.state === 'connected' && typeof this.roomClient.sendEncrypted === 'function') {
          if (this.roomClient.mode === 'broadcast') {
            await this.publishBroadcastAnnounce().catch(() => {});
          } else {
            this.roomClient.sendEncrypted({
              type: 'live_start',
              streamId: this.streamId,
              mimeType: this.mimeType,
              mode: this.mode,
              epoch: this.txEpoch,
              quality: this.quality,
              privacyTier: this.privacyTier,
              enableFec: this.enableFec,
            }).catch(() => {});
          }
        }

        if (this.epochRotationMs > 0) {
          this._epochTimer = setInterval(() => {
            if (this._broadcasting) {
              this.ratchetNow().catch(() => {});
            }
          }, this.epochRotationMs);
        }

        if (this.privacyTier === 'paranoid') {
          this._startCoverTimer(coverIntervalMs, coverIdleMs);
        }

        const codecFamily = codecFamilyFromMime(this.mimeType);
        this._startStatsTimer();
        this.onEvent({
          type: 'started',
          mode,
          streamId: this.streamId,
          mimeType: this.mimeType,
          codecFamily,
          quality: this.quality,
          privacyTier: this.privacyTier,
          epoch: this.txEpoch,
          ...(this.broadcasterPinHex ? { broadcasterPinHex: this.broadcasterPinHex } : {}),
        });
        this._emitStats();
        return {
          streamId: this.streamId,
          mimeType: this.mimeType,
          codecFamily,
          mode,
          quality: this.quality,
          privacyTier: this.privacyTier,
        };
      } catch (err) {
        if (this._epochTimer) {
          clearInterval(this._epochTimer);
          this._epochTimer = null;
        }
        this._stopCoverTimer();
        if (!this._watching) this._stopStatsTimer();
        if (this._recorder) {
          try {
            if (this._recorder.state !== 'inactive') {
              this._recorder.stop();
            }
          } catch (_e) {}
          this._recorder = null;
        }
        for (const t of stream.getTracks()) {
          try { t.stop(); } catch (_e) {}
        }
        if (this.localVideoEl) {
          try { this.localVideoEl.srcObject = null; } catch (_e) {}
        }
        this._localStream = null;
        this._txKeyEntry = null;
        this._broadcasting = false;
        this.mode = this._watching ? this.rxMode : null;
        this.streamId = null;
        this._syncState();
        throw err;
      }
    }

    toggleMute() {
      if (!this._localStream) return this.muted;
      this.muted = !this.muted;
      for (const track of this._localStream.getAudioTracks()) {
        track.enabled = !this.muted;
      }
      this._emitStats();
      return this.muted;
    }

    _detachRemoteVideoListeners() {
      if (this.remoteVideoEl && typeof this.remoteVideoEl.removeEventListener === 'function') {
        if (this._onRemotePause) this.remoteVideoEl.removeEventListener('pause', this._onRemotePause);
        if (this._onRemotePlay) this.remoteVideoEl.removeEventListener('play', this._onRemotePlay);
      }
      this._onRemotePause = null;
      this._onRemotePlay = null;
    }

    _teardownMediaSource({ preserveInit = false } = {}) {
      this._detachRemoteVideoListeners();
      this._appendQueue = [];
      if (!preserveInit) {
        this._initSegment = null;
      }
      this._initAppended = false;
      this._quotaRetries = 0;
      this._userPaused = false;
      this._autoplayMutedFired = false;
      if (this._mediaSource) {
        try {
          if (this._mediaSource.readyState === 'open') {
            this._mediaSource.endOfStream();
          }
        } catch (_e) {}
        this._mediaSource = null;
      }
      this._sourceBuffer = null;
      if (this._mediaSourceUrl && typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') {
        try { URL.revokeObjectURL(this._mediaSourceUrl); } catch (_e) {}
        this._mediaSourceUrl = null;
      }
      if (this.remoteVideoEl) {
        this._internalPause = true;
        try {
          if (typeof this.remoteVideoEl.pause === 'function') this.remoteVideoEl.pause();
          if ('srcObject' in this.remoteVideoEl || this.remoteVideoEl.srcObject !== undefined) {
            this.remoteVideoEl.srcObject = null;
          }
          if (typeof this.remoteVideoEl.removeAttribute === 'function') this.remoteVideoEl.removeAttribute('src');
          if (typeof this.remoteVideoEl.load === 'function') this.remoteVideoEl.load();
        } catch (_e) {} finally {
          this._internalPause = false;
        }
      }
    }

    _attemptVideoPlay(video) {
      if (!video || typeof video.play !== 'function') return;
      let p;
      try {
        p = video.play();
      } catch (err) {
        p = Promise.reject(err);
      }
      if (!p || typeof p.then !== 'function') return;
      p.catch((err) => {
        const isNotAllowed = Boolean(
          err && (
            err.name === 'NotAllowedError' ||
            (typeof err.message === 'string' && /notallowed|user gesture|autoplay|play\(\) failed/i.test(err.message))
          )
        );
        if (!isNotAllowed) return;
        try {
          video.muted = true;
          video.playsInline = true;
          if (typeof video.setAttribute === 'function') {
            video.setAttribute('playsinline', '');
            video.setAttribute('muted', '');
          }
        } catch (_e) {}
        if (!this._autoplayMutedFired) {
          this._autoplayMutedFired = true;
          if (this.onAutoplayMuted) {
            try { this.onAutoplayMuted({ video, error: err }); } catch (_e) {}
          }
          this.onEvent({
            type: 'autoplay_muted',
            message: 'Autoplay blocked by browser — muted playback active (tap to unmute)',
          });
        }
        try {
          const retry = video.play();
          if (retry && typeof retry.catch === 'function') retry.catch(() => {});
        } catch (_e) {}
      });
    }

    _handleSourceBufferError(err) {
      const now = Date.now();
      this._recoveryTimestamps = this._recoveryTimestamps.filter((t) => now - t < 30_000);
      if (this._recoveryTimestamps.length >= 5) {
        this.onError('SourceBuffer recovery limit reached: ' + (err && err.message ? err.message : 'decode error'));
        return;
      }
      this._recoveryTimestamps.push(now);
      this.sourceBufferRecoveries += 1;
      const savedInit = this._initSegment;
      const savedMime = this.rxMimeType;
      this.onEvent({
        type: 'sourcebuffer_recovering',
        recoveries: this.sourceBufferRecoveries,
        message: 'SourceBuffer error detected — re-initializing MSE and recovering on next keyframe + init segment',
      });
      if (savedMime && this._watching && this.remoteVideoEl && getMediaSourceCtor()) {
        this._initRemoteMediaSource(savedMime, { preserveInit: true });
        this._initSegment = savedInit;
        this._awaitingRecoveryKeyframe = true;
        this._recoveryDroppedCount = 0;
      }
    }

    _initRemoteMediaSource(mimeType, { preserveInit = false } = {}) {
      const MS = getMediaSourceCtor();
      if (!this.remoteVideoEl || !MS) return;
      this._teardownMediaSource({ preserveInit });
      const chosenMime = resolveSupportedSourceBufferMime(MS, mimeType);
      if (!chosenMime) {
        this.onError('Unsupported stream codec in this browser: ' + (mimeType || 'unknown'));
        return;
      }
      const isManaged = Boolean(globalThis.ManagedMediaSource && MS === globalThis.ManagedMediaSource);
      if (isManaged) {
        this.remoteVideoEl.disableRemotePlayback = true;
      }

      if (typeof this.remoteVideoEl.addEventListener === 'function') {
        this._onRemotePause = () => {
          if (!this._internalPause && this.state === 'watching') {
            this._userPaused = true;
          }
        };
        this._onRemotePlay = () => {
          this._userPaused = false;
        };
        this.remoteVideoEl.addEventListener('pause', this._onRemotePause);
        this.remoteVideoEl.addEventListener('play', this._onRemotePlay);
      }

      const ms = new MS();
      this._mediaSource = ms;
      if (isManaged) {
        // iOS Safari 17.1+ ManagedMediaSource MUST attach via srcObject (never URL.createObjectURL!)
        this._mediaSourceUrl = null;
        this.remoteVideoEl.srcObject = ms;
      } else {
        this._mediaSourceUrl = URL.createObjectURL(ms);
        this.remoteVideoEl.src = this._mediaSourceUrl;
      }
      this._attemptVideoPlay(this.remoteVideoEl);

      ms.addEventListener('sourceopen', () => {
        if (this._mediaSource !== ms) return;
        try {
          const sb = ms.addSourceBuffer(chosenMime);
          sb.mode = 'sequence';
          this._sourceBuffer = sb;
          if (typeof sb.addEventListener === 'function') {
            sb.addEventListener('updateend', () => {
              this._seekLiveEdge();
              this._pumpSourceBuffer();
            });
            sb.addEventListener('error', (ev) => {
              if (this._sourceBuffer !== sb) return;
              this._handleSourceBufferError(ev);
            });
          }
          this._pumpSourceBuffer();
        } catch (err) {
          this.onError('MediaSource init failed: ' + (err && err.message ? err.message : String(err)));
        }
      }, { once: true });
    }

    _seekLiveEdge() {
      const video = this.remoteVideoEl;
      if (!video || !video.buffered || video.buffered.length === 0) return;
      if (this._userPaused) return;
      try {
        const end = video.buffered.end(video.buffered.length - 1);
        if (Number.isFinite(end) && end - video.currentTime > 1.0) {
          video.currentTime = Math.max(0, end - 0.15);
        }
        if (video.paused && typeof video.play === 'function') {
          this._attemptVideoPlay(video);
        }
      } catch (_e) {}
    }

    _pumpSourceBuffer() {
      const sb = this._sourceBuffer;
      const ms = this._mediaSource;
      if (!sb || !ms || ms.readyState !== 'open' || sb.updating) return;
      if (this._appendQueue.length === 0) return;

      // Trim buffered media relative to bufferedEnd (so paused/backgrounded tabs still evict old media)
      // and relative to currentTime when playing (keeping a 5s safety margin behind playhead).
      try {
        if (sb.buffered && sb.buffered.length > 0) {
          const start = sb.buffered.start(0);
          const bufferedEnd = sb.buffered.end(sb.buffered.length - 1);
          const cur = (this.remoteVideoEl && Number.isFinite(this.remoteVideoEl.currentTime))
            ? this.remoteVideoEl.currentTime
            : 0;
          if (bufferedEnd - start > 20) {
            const safeEnd = cur - 5 > start ? Math.min(bufferedEnd - 10, cur - 5) : (bufferedEnd - 10);
            if (safeEnd > start) {
              sb.remove(start, safeEnd);
              return;
            }
          }
          if (cur - start > 15) {
            sb.remove(start, cur - 5);
            return;
          }
        }
      } catch (_e) {}

      const nextChunk = this._appendQueue.shift();
      try {
        sb.appendBuffer(nextChunk);
        this._quotaRetries = 0;
        if (this._initSegment && nextChunk === this._initSegment) {
          this._initAppended = true;
        }
      } catch (err) {
        if (err && err.name === 'QuotaExceededError') {
          this._quotaRetries += 1;
          if (this._quotaRetries < 2) {
            this._appendQueue.unshift(nextChunk);
          } else {
            // Drop offending chunk after 2 consecutive QuotaExceededError failures to prevent spin-loop
            this._quotaRetries = 0;
          }
          try {
            if (sb.buffered && sb.buffered.length > 0) {
              const start = sb.buffered.start(0);
              const bufferedEnd = sb.buffered.end(sb.buffered.length - 1);
              const cur = (this.remoteVideoEl && Number.isFinite(this.remoteVideoEl.currentTime))
                ? this.remoteVideoEl.currentTime
                : 0;
              const targetEnd = cur - 5 > start ? Math.min(bufferedEnd, cur - 5) : (bufferedEnd - 1);
              if (targetEnd > start) {
                sb.remove(start, targetEnd);
              }
            }
          } catch (_e2) {
            this._handleSourceBufferError(_e2);
          }
        } else {
          this._quotaRetries = 0;
          this.onError('MediaSource appendBuffer failed: ' + (err && err.message ? err.message : String(err)));
          if (this._initSegment && this._watching) {
            this._handleSourceBufferError(err);
          }
        }
      }
    }

    /**
     * Handles an incoming encrypted `live_media` binary message from `roomClient.onBinaryMessage`
     * or `handleWebTransportFrame`.
     * Rejects any tampered, unverified-broadcaster, or epoch-mismatched frame fail-closed.
     * Deduplicates by bounded `(streamId, epoch, frameSeq)` BEFORE decryption / SFrame anti-replay
     * so frames arriving over both WebTransport and HTTP/SSE are decrypted and appended EXACTLY ONCE.
     */
    async handleBinaryMessage(meta, encryptedFrameBytes, rxOpts = {}) {
      if (!meta || meta.type !== 'live_media') return null;

      const transportSource = (rxOpts && rxOpts.transportSource === 'webtransport')
        ? 'webtransport'
        : 'http_sse';

      // B-5 fail-closed broadcaster #ik= signature pin verification gate:
      // NEVER derive media keys or accept frames before the broadcaster's signed announcement matches expectedBroadcasterPin!
      if (this._securityRejected) {
        throw new Error('Broadcaster rejected by security verification');
      }
      if (this.expectedBroadcasterPin && !this._broadcasterVerified) {
        throw this._failSecurity(
          'UNVERIFIED_BROADCASTER',
          'Rejected live_media frame before broadcaster ML-DSA-87 + Ed25519 #ik= pin verification'
        );
      }

      const hdr = peekMediaFrameHeader(encryptedFrameBytes);
      const epoch = meta.epoch;
      if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffffffff) {
        throw new Error('Invalid live_media epoch');
      }
      if (hdr.epoch !== epoch) {
        throw new Error(`Media frame epoch mismatch: expected ${epoch}, got ${hdr.epoch}`);
      }
      const effectiveStreamId = (typeof meta.streamId === 'string' && meta.streamId.length > 0)
        ? meta.streamId
        : 'default';

      // Bounded sequence-number deduplication BEFORE invoking decryption / SFrame anti-replay!
      // Engaged in dual-delivery / WebTransport RX / SFrame modes; single-transport legacy HTTP/SSE
      // preserves strict fail-closed AEAD rejection and droppedRxFrames accounting on retransmits.
      const dedupActive = Boolean(
        this.enableWebTransportDualDelivery ||
        transportSource === 'webtransport' ||
        this._sframeContext
      );
      const dedupKey = `${effectiveStreamId}:${epoch}:${hdr.frameSeq}`;
      if (dedupActive) {
        if (this.seenFrameSeqs.has(dedupKey)) {
          this.dedupedFrames += 1;
          this._emitStats();
          return null;
        }
        if (this._inFlightFrameSeqs.has(dedupKey)) {
          try {
            await this._inFlightFrameSeqs.get(dedupKey);
          } catch (_e) {}
          if (this.seenFrameSeqs.has(dedupKey)) {
            this.dedupedFrames += 1;
            this._emitStats();
            return null;
          }
        }
      }

      const streamChanged = this.rxStreamId !== meta.streamId;
      const isNewStream = streamChanged || !this._rxStreamInitialized;

      const hasVerifiedRatchetAnchor = Boolean(
        this._rxRatchetActive &&
        this._rxChainKey &&
        effectiveStreamId === this.rxStreamId
      );
      if (hasVerifiedRatchetAnchor) {
        const minAnchor = this._rxChainEpoch;
        const maxAllowedEpoch = Math.max(this.rxEpoch, minAnchor) + MAX_RATCHET_CATCHUP;
        if (epoch > maxAllowedEpoch) {
          throw new Error(`Live media epoch jump rejected: ${epoch} > ${maxAllowedEpoch}`);
        }
      } else {
        const maxAllowedEpoch = isNewStream ? 16 : this.rxEpoch + 16;
        if (epoch > maxAllowedEpoch) {
          throw new Error(`Live media epoch jump rejected: ${epoch} > ${maxAllowedEpoch}`);
        }
      }

      const senderKID = computeStreamSenderKID(effectiveStreamId);

      // Perform AEAD decryption (+ optional SFrame 1024-bit sliding anti-replay window) with
      // in-flight coordination so concurrent WT + HTTP/SSE arrivals never trigger duplicate decrypt!
      // M-4: NEVER record dedupKey in seenFrameSeqs until the frame is authenticated AND accepted!
      let resolveInFlight = null;
      const inFlightPromise = new Promise((r) => { resolveInFlight = r; });
      this._inFlightFrameSeqs.set(dedupKey, inFlightPromise);

      let decrypted;
      let framePlainBytes;
      let fecRecovered = Boolean(rxOpts && rxOpts.fecRecoveredFromOuter);
      let isInit = false;
      let isKeyframe = false;
      let isOutOfOrderForMse = false;
      let isVerifiedInitRepin = false;
      let returnEarly = null;

      try {
        if (this._sframeContext && typeof this._sframeContext.checkReplay === 'function') {
          this._sframeContext.checkReplay(epoch, senderKID, hdr.frameSeq);
        }
        const keyEntry = await this._getRxEpochKey(epoch, effectiveStreamId);
        // Fail-closed AES-256-GCM decryption + AAD/epoch/streamId verification
        decrypted = await decryptMediaFrame(
          keyEntry.mediaKey,
          keyEntry.ivPrefix,
          encryptedFrameBytes,
          epoch,
          effectiveStreamId
        );
        if (this._sframeContext && typeof this._sframeContext._markReplay === 'function') {
          this._sframeContext._markReplay(epoch, senderKID, hdr.frameSeq);
        }

        if (transportSource === 'webtransport') {
          this.wtFramesRx += 1;
          this.activeMediaTransport = 'webtransport';
        } else {
          this.sseFramesRx += 1;
          if (!this._wtSubBridge || !this._wtSubBridge.connected) {
            this.activeMediaTransport = 'http_sse';
          }
        }

        // Re-check stream initialization AFTER async decryption so two concurrently arriving
        // initial frames never double-initialize MediaSource and wipe _initSegment / _initAppended!
        const postStreamChanged = this.rxStreamId !== meta.streamId;
        const postIsNewStream = postStreamChanged || !this._rxStreamInitialized;

        // Authenticated DAITA cover/chaff frame: silently discard without polluting SourceBuffer or onDecryptedFrame
        if (decrypted.isCover) {
          if (postStreamChanged) {
            this.rxStreamId = meta.streamId;
            this.rxEpoch = epoch;
            this._rxHighestEpoch = -1;
            this._rxHighestSeq = -1;
          }
          const hasCoverCursor = this._rxHighestEpoch >= 0 && this._rxHighestSeq >= 0;
          const cmpCover = hasCoverCursor
            ? compareEpochSeq(epoch, decrypted.frameSeq, this._rxHighestEpoch, this._rxHighestSeq)
            : 1;
          if (!this.enableWebTransportDualDelivery && cmpCover <= 0) {
            this.droppedRxFrames += 1;
            returnEarly = { value: null };
          } else {
            this._markFrameSeqSeen(dedupKey);
            this.rxEpoch = Math.max(this.rxEpoch, epoch);
            if (cmpCover > 0) {
              this._rxHighestEpoch = epoch;
              this._rxHighestSeq = decrypted.frameSeq;
            }
            this.rxCoverFrames += 1;
            this._recordTraffic(encryptedFrameBytes.length);
            this._emitStats();
            returnEarly = { value: decrypted };
          }
        }

        if (!returnEarly) {
          if (postIsNewStream) {
            if (postStreamChanged) {
              for (const [k, v] of this._rxEpochKeys.entries()) {
                if (v.streamId !== effectiveStreamId) {
                  if (v.ivPrefix instanceof Uint8Array) v.ivPrefix.fill(0);
                  this._rxEpochKeys.delete(k);
                }
              }
              if (this._rxFecPacketizer) this._rxFecPacketizer.clear();
              if (this._wtRxFecPacketizer) this._wtRxFecPacketizer.clear();
              this.fecRecoveredFrames = 0;
              this.rxCoverFrames = 0;
            }
            this.rxStreamId = meta.streamId;
            this.rxEpoch = epoch;
            this.rxMimeType = meta.mimeType || this.rxMimeType || 'video/webm;codecs=vp8,opus';
            this.rxMode = meta.mode || this.rxMode || 'camera';
            if (!this._broadcasting) {
              this.mode = this.rxMode;
            }
            this._rxHighestEpoch = -1;
            this._rxHighestSeq = -1;
            this._rxStreamInitialized = true;
            this._framesReceived = 0;
            if (!this._broadcasting) {
              this._bytesTotal = 0;
              this._statSamples = [];
            }
            this._watching = true;
            this._syncState();
            this._initRemoteMediaSource(this.rxMimeType);
            this._startStatsTimer();
            this.onEvent({ type: 'watching', streamId: this.rxStreamId, mode: this.rxMode, epoch });
          }

          isInit = Boolean(decrypted.isInit) || (transportSource !== 'webtransport' && Boolean(meta.isInit)) || decrypted.frameSeq === 0;
          isKeyframe = Boolean(meta.isKeyframe);
          const isFecShard = Boolean(meta.fec);
          const hasPrevCursor = this._rxHighestEpoch >= 0 && this._rxHighestSeq >= 0;
          const cmpToHighest = hasPrevCursor
            ? compareEpochSeq(epoch, decrypted.frameSeq, this._rxHighestEpoch, this._rxHighestSeq)
            : 1;
          const tooOldForDualReorder = this.enableWebTransportDualDelivery
            ? (
                hasPrevCursor && (
                  epoch < this._rxHighestEpoch - 1 ||
                  (epoch === this._rxHighestEpoch && (this._rxHighestSeq - decrypted.frameSeq > DUAL_DELIVERY_REORDER_WINDOW))
                )
              )
            : (hasPrevCursor && cmpToHighest <= 0);
          if (!isInit && !isFecShard && tooOldForDualReorder) {
            this.droppedRxFrames += 1;
            returnEarly = { value: null };
          } else {
            framePlainBytes = decrypted.plainBytes;
            if (isFecShard) {
              const fecMod = getQVeilFec(this._fecModule);
              if (!fecMod) {
                throw new Error('QVeilFec module is required to reassemble FEC live_media frame');
              }
              if (!this._rxFecPacketizer) {
                this._rxFecPacketizer = new fecMod.FecFramePacketizer({
                  maxBlockAgeMs: FEC_MAX_BLOCK_AGE_MS,
                  pruneIntervalMs: FEC_PRUNE_INTERVAL_MS,
                });
                this._startFecPruneTimer();
              }
              const reassembled = this._rxFecPacketizer.receivePacket(decrypted.plainBytes);
              if (!reassembled) {
                this._emitStats();
                returnEarly = { value: null };
              } else {
                framePlainBytes = reassembled.data;
                fecRecovered = Boolean(reassembled.recoveredFromParity);
                if (fecRecovered) {
                  this.fecRecoveredFrames += 1;
                }
              }
            }
          }
        }

        if (!returnEarly) {
          // Only recognize init repin from AEAD-authenticated plaintext flags, authenticated
          // HTTP/SSE metadata, or exact byte match against the cached init segment.
          isVerifiedInitRepin = Boolean(
            this._initAppended &&
            this._initSegment &&
            (
              decrypted.isInitRepin ||
              (transportSource !== 'webtransport' && meta.isInitRepin) ||
              bytesEqual(framePlainBytes, this._initSegment)
            )
          );

          // Enforce strict lexicographic (epoch, frameSeq) monotonic ordering before MSE SourceBuffer
          // (mode = 'sequence') so out-of-order WT vs HTTP/SSE frames never append backward.
          const hasMseCursor = this._rxHighestEpoch >= 0 && this._rxHighestSeq >= 0;
          const cmpMse = hasMseCursor
            ? compareEpochSeq(epoch, decrypted.frameSeq, this._rxHighestEpoch, this._rxHighestSeq)
            : 1;
          isOutOfOrderForMse = !isInit && !isVerifiedInitRepin && hasMseCursor && cmpMse < 0;

          if (epoch > this.rxEpoch) {
            this.onEvent({ type: 'rx_ratchet', epoch, message: `Peer ratcheted PQ media key to Epoch #${epoch + 1}` });
          }
          this.rxEpoch = Math.max(this.rxEpoch, epoch);
          if (!hasMseCursor || cmpMse > 0) {
            this._rxHighestEpoch = epoch;
            this._rxHighestSeq = decrypted.frameSeq;
          }
          this._recordTraffic(encryptedFrameBytes.length);

          // Record in seenFrameSeqs ONLY after AEAD authentication & acceptance for playback!
          this._markFrameSeqSeen(dedupKey);
          this._framesReceived += 1;

          if (isInit && !isVerifiedInitRepin) {
            this._initSegment = framePlainBytes;
            this._initAppended = false;
          }

          if (this.remoteVideoEl && getMediaSourceCtor()) {
            if (isOutOfOrderForMse) {
              this.droppedMseOutOfOrderFrames += 1;
            } else if (this._awaitingRecoveryKeyframe) {
              // If recovering from a SourceBuffer error, wait for a keyframe (or init) and re-prepend _initSegment cleanly
              if (isInit || isKeyframe || this._recoveryDroppedCount >= 10) {
                this._awaitingRecoveryKeyframe = false;
                this._recoveryDroppedCount = 0;
                if (!isInit && this._initSegment) {
                  this._appendQueue.push(this._initSegment);
                }
                this._appendQueue.push(framePlainBytes);
                this._pumpSourceBuffer();
              } else {
                this._recoveryDroppedCount += 1;
              }
            } else if (!isVerifiedInitRepin) {
              this._appendQueue.push(framePlainBytes);
              // Prevent unbounded queue growth if tab was backgrounded, while pinning the MSE init segment
              if (this._appendQueue.length > 60) {
                this._appendQueue.splice(0, this._appendQueue.length - 20);
                if (!this._initAppended && this._initSegment && this._appendQueue[0] !== this._initSegment) {
                  this._appendQueue.unshift(this._initSegment);
                }
              }
              this._pumpSourceBuffer();
            }
          }
        }
      } finally {
        if (this._inFlightFrameSeqs.get(dedupKey) === inFlightPromise) {
          this._inFlightFrameSeqs.delete(dedupKey);
        }
        if (resolveInFlight) resolveInFlight();
      }

      if (returnEarly) {
        return returnEarly.value;
      }

      if (this.onDecryptedFrame) {
        await this.onDecryptedFrame({
          streamId: meta.streamId,
          mimeType: meta.mimeType,
          mode: meta.mode,
          epoch: decrypted.epoch,
          seq: decrypted.frameSeq,
          isInit,
          isInitRepin: Boolean(decrypted.isInitRepin || isVerifiedInitRepin),
          isKeyframe,
          plainBytes: framePlainBytes,
          fecRecovered,
          mseSkippedOutOfOrder: isOutOfOrderForMse,
          transport: transportSource,
        });
      }

      this._emitStats();
      return {
        ...decrypted,
        isInit,
        isInitRepin: Boolean(decrypted.isInitRepin || isVerifiedInitRepin),
        plainBytes: framePlainBytes,
        fecRecovered,
        mseSkippedOutOfOrder: isOutOfOrderForMse,
        transport: transportSource,
      };
    }

    /**
     * Handles incoming JSON control messages (`broadcast_announce`, `live_caps`, `live_start`, `live_stop`, `live_ratchet`).
     */
    async handleControlMessage(msg) {
      if (!msg || typeof msg !== 'object') return;
      if (msg.type === 'broadcast_announce' || (msg.type === 'live_start' && (msg.broadcasterSigs || msg.ratchetAnchorB64))) {
        const mustVerify = Boolean(this.expectedBroadcasterPin || msg.broadcasterSigs || msg.broadcasterIdentity);
        let verifiedResult = null;
        if (mustVerify) {
          verifiedResult = await verifyBroadcastAnnouncement(msg, {
            pqc: this._getPqc(),
            expectedBroadcasterPin: this.expectedBroadcasterPin,
          });
          if (!verifiedResult.ok) {
            throw this._failSecurity(
              verifiedResult.code || 'BROADCASTER_VERIFICATION_FAILED',
              verifiedResult.reason || 'Broadcaster signature or pin verification failed',
              { actualPin: verifiedResult.sha256PinHex }
            );
          }
          if (
            this._verifiedBroadcasterPub &&
            (
              this._verifiedBroadcasterPub.ed25519PubB64 !== verifiedResult.ed25519PubB64 ||
              this._verifiedBroadcasterPub.mldsa87PubB64 !== verifiedResult.mldsa87PubB64
            )
          ) {
            throw this._failSecurity(
              'BROADCASTER_KEY_SWAP',
              'Rejected mid-stream broadcaster public key change',
              { actualPin: verifiedResult.sha256PinHex }
            );
          }
          this._broadcasterVerified = true;
          this._securityRejected = false;
          this._verifiedBroadcasterPub = {
            ed25519PubB64: verifiedResult.ed25519PubB64,
            mldsa87PubB64: verifiedResult.mldsa87PubB64,
            sha256PinHex: verifiedResult.sha256PinHex,
          };
        }

        const effectiveStreamId = (typeof msg.streamId === 'string' && msg.streamId.length > 0)
          ? msg.streamId
          : (this.rxStreamId || 'default');
        const anchorEpoch = Number.isInteger(msg.anchorEpoch) && msg.anchorEpoch >= 0
          ? msg.anchorEpoch
          : (Number.isInteger(msg.epoch) && msg.epoch >= 0 ? msg.epoch : 0);

        const streamChanged = Boolean(this.rxStreamId && this.rxStreamId !== effectiveStreamId);
        if (streamChanged) {
          this._clearRxEpochKeys();
          this._clearSeenFrameSeqs();
          if (this._rxFecPacketizer) this._rxFecPacketizer.clear();
          if (this._wtRxFecPacketizer) this._wtRxFecPacketizer.clear();
          this.fecRecoveredFrames = 0;
          this._rxHighestEpoch = -1;
          this._rxHighestSeq = -1;
          this._rxStreamInitialized = false;
        }
        this.rxStreamId = effectiveStreamId;
        this.rxMimeType = msg.mimeType || this.rxMimeType || 'video/mp4;codecs="avc1.42E01E,mp4a.40.2"';
        this.rxMode = msg.mode || this.rxMode || 'camera';
        if (!this._broadcasting) {
          this.mode = this.rxMode;
        }

        if (typeof msg.ratchetAnchorB64 === 'string' && msg.ratchetAnchorB64.length > 0) {
          const anchorBytes = fromB64(msg.ratchetAnchorB64);
          if (anchorBytes.length !== 32) {
            throw new Error('Invalid broadcast ratchet anchor length (expected 32 bytes)');
          }
          // Only advance forward (never rewind an already-newer chain key on replay of an old announcement)
          if (!this._rxChainKey || streamChanged || anchorEpoch >= this._rxChainEpoch) {
            if (this._rxChainKey instanceof Uint8Array) this._rxChainKey.fill(0);
            this._rxChainKey = anchorBytes;
            this._rxChainEpoch = anchorEpoch;
            this._rxRatchetActive = true;
            this.rxEpoch = Math.max(streamChanged ? 0 : this.rxEpoch, anchorEpoch);
            await this._getRxEpochKey(anchorEpoch, effectiveStreamId);
          } else {
            anchorBytes.fill(0);
          }
        } else {
          this.rxEpoch = Math.max(streamChanged ? 0 : this.rxEpoch, anchorEpoch);
        }

        this.onEvent({
          type: 'broadcast_announced',
          streamId: this.rxStreamId,
          mode: this.rxMode,
          epoch: this.rxEpoch,
          broadcasterPin: verifiedResult ? verifiedResult.sha256PinHex.slice(0, 16) : null,
        });
        if (
          this.enableWebTransportDualDelivery &&
          this.roomClient &&
          this.roomClient.mode === 'broadcast' &&
          !this._broadcasting &&
          !this._wtSubBridge &&
          !this._wtSubConnecting &&
          typeof this._resolveWebTransportCtor() === 'function'
        ) {
          this.tryAttachSubscriberWebTransport().catch(() => {});
        }
        this._emitStats();
        return;
      }

      if (msg.type === 'live_caps') {
        if (Array.isArray(msg.supportedMimes)) {
          const seen = new Set();
          const sanitized = [];
          for (const raw of msg.supportedMimes) {
            if (typeof raw !== 'string') continue;
            const trimmed = raw.trim();
            if (!trimmed || trimmed.length > 128) continue;
            const key = normalizeMimeKey(trimmed);
            if (seen.has(key)) continue;
            seen.add(key);
            sanitized.push(trimmed);
            if (sanitized.length >= 32) break;
          }
          this.peerSupportedMimes = sanitized;
          this.onEvent({ type: 'peer_caps', supportedMimes: sanitized });
        }
      } else if (msg.type === 'live_start') {
        if (typeof msg.streamId === 'string' && msg.streamId.length > 0 && msg.streamId !== this.rxStreamId) {
          this._clearRxEpochKeys();
          this._clearSeenFrameSeqs();
          if (this._rxFecPacketizer) this._rxFecPacketizer.clear();
          if (this._wtRxFecPacketizer) this._wtRxFecPacketizer.clear();
          this.fecRecoveredFrames = 0;
          this._rxHighestEpoch = -1;
          this._rxHighestSeq = -1;
          this._rxStreamInitialized = false;
          this.rxStreamId = msg.streamId;
          this.rxEpoch = Number.isInteger(msg.epoch) && msg.epoch >= 0 ? msg.epoch : 0;
          this.rxMimeType = msg.mimeType || 'video/webm;codecs=vp8,opus';
          this.rxMode = msg.mode || 'camera';
          if (!this._broadcasting) {
            this.mode = this.rxMode;
          }
          this.onEvent({ type: 'remote_started', streamId: this.rxStreamId, mode: this.rxMode, epoch: this.rxEpoch });
          if (
            this.enableWebTransportDualDelivery &&
            this.roomClient &&
            this.roomClient.mode === 'broadcast' &&
            !this._broadcasting &&
            !this._wtSubBridge &&
            !this._wtSubConnecting &&
            typeof this._resolveWebTransportCtor() === 'function'
          ) {
            this.tryAttachSubscriberWebTransport().catch(() => {});
          }
          this._emitStats();
        }
      } else if (msg.type === 'live_stop') {
        if (!msg.streamId || msg.streamId === this.rxStreamId) {
          this._teardownMediaSource();
          this._stopFecPruneTimer();
          await this._teardownSubscriberWebTransport(null);
          this._clearSeenFrameSeqs();
          this.wtFramesRx = 0;
          this.sseFramesRx = 0;
          this.dedupedFrames = 0;
          this.rxStreamId = null;
          this.rxEpoch = 0;
          this.rxMimeType = null;
          this.rxMode = null;
          this._rxHighestEpoch = -1;
          this._rxHighestSeq = -1;
          this._rxStreamInitialized = false;
          this._clearRxEpochKeys();
          if (this._rxChainKey instanceof Uint8Array) this._rxChainKey.fill(0);
          this._rxChainKey = null;
          this._rxChainEpoch = -1;
          this._rxRatchetActive = false;
          this._watching = false;
          if (!this._broadcasting) {
            this._stopStatsTimer();
            this.mode = null;
          }
          this._syncState();
          this.onEvent({ type: 'remote_stopped', streamId: msg.streamId || null, message: 'Peer stopped livestream' });
          this._emitStats();
        }
      } else if (msg.type === 'live_ratchet') {
        const maxJump = this._rxRatchetActive ? MAX_RATCHET_CATCHUP : 16;
        if (Number.isInteger(msg.epoch) && msg.epoch >= 0 && msg.epoch <= 0xffffffff && msg.epoch <= this.rxEpoch + maxJump) {
          this.rxEpoch = Math.max(this.rxEpoch, msg.epoch);
          this._emitStats();
        }
      }
    }

    /**
     * Cleanly stops broadcasting or watching, releases camera/mic/screen tracks,
     * sends `live_stop` to peer if broadcasting, and wipes epoch keys.
     */
    async stop() {
      const wasBroadcasting = this._broadcasting || this.state === 'broadcasting';
      const stoppedStreamId = this.streamId;
      this._wtUpgradeGen += 1;
      this._wtSubGen += 1;

      if (this._epochTimer) {
        clearInterval(this._epochTimer);
        this._epochTimer = null;
      }
      this._stopCoverTimer();
      this._stopStatsTimer();
      this._stopFecPruneTimer();

      const wtToClose = this._wtBridge;
      this._wtBridge = null;
      this._wtRelay = null;
      const wtSubToClose = this._wtSubBridge;
      this._wtSubBridge = null;
      this._wtSubRelay = null;
      this._wtSubConnecting = false;
      this.activeMediaTransport = 'http_sse';
      this.wtFramesRx = 0;
      this.sseFramesRx = 0;
      this.dedupedFrames = 0;
      this._clearSeenFrameSeqs();
      this._transportMode = (this.roomClient && typeof this.roomClient.transport === 'string' && this.roomClient.transport)
        ? this.roomClient.transport
        : 'relay';

      if (this._recorder) {
        try {
          if (this._recorder.state !== 'inactive') {
            this._recorder.stop();
          }
        } catch (_e) {}
        this._recorder = null;
      }

      if (this._localStream) {
        for (const track of this._localStream.getTracks()) {
          try { track.stop(); } catch (_e) {}
        }
        this._localStream = null;
      }

      if (this.localVideoEl) {
        try { this.localVideoEl.srcObject = null; } catch (_e) {}
      }

      this._teardownMediaSource();
      if (this._txKeyEntry && this._txKeyEntry.ivPrefix instanceof Uint8Array) {
        this._txKeyEntry.ivPrefix.fill(0);
      }
      this._txKeyEntry = null;
      if (this._txChainKey instanceof Uint8Array) this._txChainKey.fill(0);
      this._txChainKey = null;
      this._txChainEpoch = 0;
      this._txAnnounced = false;
      this._txInitSegment = null;
      this._nextChunkIsKeyframe = false;
      this._fecStandbyLogged = false;
      this.txEpoch = 0;
      this.txFrameSeq = 0;
      this._clearRxEpochKeys();
      if (this._rxChainKey instanceof Uint8Array) this._rxChainKey.fill(0);
      this._rxChainKey = null;
      this._rxChainEpoch = -1;
      this._rxRatchetActive = false;
      this._broadcasterVerified = false;
      this._verifiedBroadcasterPub = null;
      this._securityRejected = false;
      if (this._rxFecPacketizer) {
        if (typeof this._rxFecPacketizer.destroy === 'function') this._rxFecPacketizer.destroy();
        else this._rxFecPacketizer.clear();
      }
      if (this._wtRxFecPacketizer) {
        if (typeof this._wtRxFecPacketizer.destroy === 'function') this._wtRxFecPacketizer.destroy();
        else this._wtRxFecPacketizer.clear();
        this._wtRxFecPacketizer = null;
      }
      this._txFecPacketizer = null;
      this.fecRecoveredFrames = 0;
      this._rxHighestEpoch = -1;
      this._rxHighestSeq = -1;
      this._rxStreamInitialized = false;
      this._awaitingRecoveryKeyframe = false;
      this._recoveryDroppedCount = 0;
      this._pendingTxChunks = 0;
      this._initQueued = false;
      this._broadcasting = false;
      this._watching = false;
      this._syncState();
      this.mode = null;
      this.rxMode = null;
      this.streamId = null;
      this.rxStreamId = null;
      this.rxEpoch = 0;
      this.muted = false;
      this._statSamples = [];

      if (wtToClose && typeof wtToClose.close === 'function') {
        try {
          await wtToClose.close();
        } catch (_e) {}
      }
      if (wtSubToClose && typeof wtSubToClose.close === 'function') {
        try {
          await wtSubToClose.close();
        } catch (_e) {}
      }

      if (wasBroadcasting && this.roomClient && this.roomClient.state === 'connected') {
        try {
          await this.roomClient.sendEncrypted({
            type: 'live_stop',
            streamId: stoppedStreamId,
          });
        } catch (_e) {}
      }

      this.onEvent({ type: 'stopped', streamId: stoppedStreamId });
      this._emitStats();
    }
  }

  return {
    FRAME_MAGIC,
    MEDIA_FRAME_MAGIC_PADDED,
    PADDED_FLAG_BUCKET,
    PADDED_FLAG_COVER,
    PADDED_FLAG_INIT,
    PADDED_FLAG_INIT_REPIN,
    HEADER_BYTES,
    STEALTH_BUCKET_BYTES,
    PRIVACY_TIERS,
    DEFAULT_EPOCH_ROTATION_MS,
    FEC_THRESHOLD_BYTES,
    FEC_PARITY_SHARDS,
    MAX_RATCHET_CATCHUP,
    CODEC_LADDER,
    UNIVERSAL_MP4_CANDIDATES,
    QUALITY_PRESETS,
    deriveMediaEpochKey,
    deriveInitialChainKey,
    ratchetChainKeyStep,
    ratchetChainKeyToEpoch,
    deriveMediaKeyFromChainKey,
    computeBroadcasterPin,
    signBroadcastAnnouncement,
    verifyBroadcastAnnouncement,
    peekMediaFrameHeader,
    encryptMediaFrame,
    decryptMediaFrame,
    detectLocalDecoderMimes,
    codecFamilyFromMime,
    pickRecorderMimeType,
    QVeilLivestreamController,
  };
});
