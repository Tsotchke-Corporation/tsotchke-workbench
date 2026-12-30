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
  const PADDED_ENVELOPE_BYTES = 5; // [1B flags][4B BE origLen]
  const DAITA_COVER_INTERVAL_MS = 500;
  const DAITA_IDLE_THRESHOLD_MS = 450;
  const DEFAULT_EPOCH_ROTATION_MS = 5 * 60 * 1000; // 5 minutes
  const DEFAULT_TIMESLICE_MS = 300; // 250ms-500ms low-latency MediaRecorder chunks
  const FEC_THRESHOLD_BYTES = 4096; // Frames > 4 KiB are RS-FEC packetized when enableFec=true
  const FEC_PARITY_SHARDS = 2;
  const HKDF_SALT = new TextEncoder().encode('qveil-pq-livestream-salt-v1');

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
    const tier = typeof options.privacyTier === 'string'
      ? options.privacyTier.trim().toLowerCase()
      : 'standard';
    const usePadded = isCover || tier === 'stealth' || tier === 'paranoid';

    const rawPt = isCover
      ? new Uint8Array(0)
      : toUint8Array(plainBytes);

    let magic = FRAME_MAGIC;
    let ptToEncrypt = rawPt;
    if (usePadded) {
      magic = MEDIA_FRAME_MAGIC_PADDED;
      const flags = PADDED_FLAG_BUCKET | (isCover ? PADDED_FLAG_COVER : 0);
      const minWireLen = HEADER_BYTES + GCM_TAG_BYTES + PADDED_ENVELOPE_BYTES + rawPt.length;
      const targetWireLen = Math.max(
        STEALTH_BUCKET_BYTES,
        Math.ceil(minWireLen / STEALTH_BUCKET_BYTES) * STEALTH_BUCKET_BYTES
      );
      const targetPtLen = targetWireLen - HEADER_BYTES - GCM_TAG_BYTES;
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
      const plainBytes = isCover
        ? new Uint8Array(0)
        : pt.slice(PADDED_ENVELOPE_BYTES, PADDED_ENVELOPE_BYTES + origLen);
      return { epoch, frameSeq, plainBytes, isCover, padded };
    }

    return { epoch, frameSeq, plainBytes: pt, isCover: false, padded: false };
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

  function pickRecorderMimeType(mode, hasAudio = true, peerSupportedMimes = null, preferredCodec = 'auto') {
    if (typeof MediaRecorder === 'undefined' || typeof MediaRecorder.isTypeSupported !== 'function') {
      if (mode === 'audio') return 'audio/webm;codecs=opus';
      return hasAudio ? 'video/webm;codecs=vp8,opus' : 'video/webm;codecs=vp8';
    }
    const MS = getMediaSourceCtor();
    const msSupports = (mime) => !MS || typeof MS.isTypeSupported !== 'function' || MS.isTypeSupported(mime);

    let candidates = [];
    if (mode === 'audio') {
      candidates = AUDIO_CODEC_CANDIDATES.slice();
    } else {
      const pref = typeof preferredCodec === 'string' ? preferredCodec.trim().toLowerCase() : 'auto';
      const normalizedPref = pref === 'h.264' ? 'h264' : pref;
      const familyOrder = (normalizedPref !== 'auto' && CODEC_LADDER[normalizedPref])
        ? [normalizedPref, ...CODEC_FAMILY_ORDER.filter((f) => f !== normalizedPref)]
        : CODEC_FAMILY_ORDER;
      const trackKey = hasAudio ? 'av' : 'videoOnly';
      for (const family of familyOrder) {
        candidates.push(...CODEC_LADDER[family][trackKey]);
      }
      candidates.push('video/webm', 'video/mp4');
    }

    const peerList = Array.isArray(peerSupportedMimes)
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
          'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
          'video/mp4;codecs=avc1,mp4a',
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
      onStats = null,
      onEvent = null,
      onError = null,
      onDecryptedFrame = null,
    }) {
      if (!roomClient) throw new Error('roomClient is required');
      this.roomClient = roomClient;
      this._pqSessionRawKeyOverride = pqSessionRawKey ? toUint8Array(pqSessionRawKey) : null;
      this.localVideoEl = localVideoEl;
      this.remoteVideoEl = remoteVideoEl;
      this.epochRotationMs = epochRotationMs;
      this.timesliceMs = timesliceMs;
      this.enableFec = Boolean(enableFec);
      this._fecModule = fecModule;
      this._txFecPacketizer = null;
      this._rxFecPacketizer = null;
      this.fecRecoveredFrames = 0;
      this.onStats = typeof onStats === 'function' ? onStats : () => {};
      this.onEvent = typeof onEvent === 'function' ? onEvent : () => {};
      this.onError = typeof onError === 'function'
        ? onError
        : (msg) => this.onEvent({ type: 'error', message: typeof msg === 'string' ? msg : (msg && msg.message ? msg.message : String(msg)) });
      this.onDecryptedFrame = typeof onDecryptedFrame === 'function' ? onDecryptedFrame : null;

      this.state = 'idle'; // 'idle' | 'broadcasting' | 'watching'
      this._broadcasting = false;
      this._watching = false;
      this.mode = null; // 'camera' | 'screen' | 'audio'
      this.rxMode = null;
      this.streamId = null;
      this.mimeType = null;
      this.quality = 'balanced';
      this.preferredCodec = 'auto';
      this.privacyTier = 'stealth';
      this.peerSupportedMimes = [];
      this.muted = false;

      // TX state
      this.txEpoch = 0;
      this.txFrameSeq = 0;
      this._txKeyEntry = null;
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
      this._rxStreamInitialized = false;
      this._mediaSource = null;
      this._sourceBuffer = null;
      this._mediaSourceUrl = null;
      this._appendQueue = [];
      this._initSegment = null;
      this._initAppended = false;
      this._rxHighestSeq = -1;
      this._quotaRetries = 0;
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
        transport: (this.roomClient && this.roomClient.transport) || 'relay',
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

    async _ensureTxEpochKey(epoch) {
      const effectiveStreamId = this.streamId || 'default';
      if (
        this._txKeyEntry &&
        this._txKeyEntry.epoch === epoch &&
        this._txKeyEntry.streamId === effectiveStreamId
      ) {
        return this._txKeyEntry;
      }
      this._txKeyEntry = await deriveMediaEpochKey(this._getSessionRawKey(), epoch, effectiveStreamId);
      return this._txKeyEntry;
    }

    async _getRxEpochKey(epoch, streamId) {
      const effectiveStreamId = (typeof streamId === 'string' && streamId.length > 0)
        ? streamId
        : (this.rxStreamId || 'default');
      const cacheKey = `${effectiveStreamId}:${epoch}`;
      let entry = this._rxEpochKeys.get(cacheKey);
      if (!entry) {
        entry = await deriveMediaEpochKey(this._getSessionRawKey(), epoch, effectiveStreamId);
        this._rxEpochKeys.set(cacheKey, entry);
        // Evict stale epoch keys more than 2 epochs behind for forward secrecy
        for (const [k, v] of this._rxEpochKeys.entries()) {
          if (v.streamId === effectiveStreamId && v.epoch < epoch - 2) {
            this._rxEpochKeys.delete(k);
          }
        }
        // Hard cap cache size to prevent memory DoS
        while (this._rxEpochKeys.size > 4) {
          const oldestKey = this._rxEpochKeys.keys().next().value;
          this._rxEpochKeys.delete(oldestKey);
        }
      }
      return entry;
    }

    /**
     * Rotates the PQ media encryption key to the next epoch immediately.
     */
    async ratchetNow() {
      const effectiveStreamId = this.streamId || 'default';
      if (!this._broadcasting) {
        this.txEpoch += 1;
        this._txKeyEntry = await deriveMediaEpochKey(this._getSessionRawKey(), this.txEpoch, effectiveStreamId);
        this._emitStats();
        return this.txEpoch;
      }
      this.txEpoch += 1;
      this._txKeyEntry = await deriveMediaEpochKey(this._getSessionRawKey(), this.txEpoch, effectiveStreamId);
      if (this.roomClient && this.roomClient.state === 'connected') {
        this.roomClient.sendEncrypted({
          type: 'live_ratchet',
          streamId: this.streamId,
          epoch: this.txEpoch,
        }).catch(() => {});
      }
      this.onEvent({ type: 'ratchet', epoch: this.txEpoch, message: `PQ media key ratcheted to Epoch #${this.txEpoch + 1}` });
      this._emitStats();
      return this.txEpoch;
    }

    /**
     * Encrypts and sends a single live media chunk (or DAITA cover frame) over the room's PQ binary pipeline.
     * Used by MediaRecorder.ondataavailable and directly callable for testing.
     */
    async sendLiveChunk(plainBytes, { isInit = null, mimeType = null, mode = null, privacyTier = null, isCover = false, enableFec = null } = {}) {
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
      const epoch = this.txEpoch;
      const keyEntry = await this._ensureTxEpochKey(epoch);
      const effectiveMime = mimeType || this.mimeType || 'video/webm;codecs=vp8,opus';
      const effectiveMode = mode || this.mode || 'camera';
      const useFec = !isCover && Boolean(enableFec !== null ? enableFec : this.enableFec) && chunk.length > FEC_THRESHOLD_BYTES;
      const fecMod = useFec ? getQVeilFec(this._fecModule) : null;

      if (useFec && fecMod) {
        if (!this._txFecPacketizer) {
          this._txFecPacketizer = new fecMod.FecFramePacketizer({ parityCount: FEC_PARITY_SHARDS });
        }
        const dataCount = Math.min(16, Math.max(4, Math.ceil(chunk.length / 4096)));
        const parityCount = FEC_PARITY_SHARDS;
        const fecPackets = this._txFecPacketizer.packetize(chunk, { dataCount, parityCount });
        const firstSeq = this.txFrameSeq;
        const isInitFlag = isInit !== null ? Boolean(isInit) : firstSeq === 0;
        const sentShards = [];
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
            { privacyTier: effectiveTier, isCover: false }
          );
          const meta = {
            type: 'live_media',
            streamId: this.streamId,
            mimeType: effectiveMime,
            mode: effectiveMode,
            epoch,
            seq,
            isInit: isInitFlag,
            fec: true,
            fecShardIdx: i,
            fecDataCount: dataCount,
            fecParityCount: parityCount,
          };
          this._lastTxAt = Date.now();
          await this.roomClient.sendBinaryEncrypted(meta, encryptedFrame);
          this._recordTraffic(encryptedFrame.length);
          sentShards.push({ meta, encryptedFrame });
        }
        this._framesSent += 1;
        this._emitStats();
        const last = sentShards[sentShards.length - 1];
        return { meta: last.meta, encryptedFrame: last.encryptedFrame, fecShards: sentShards };
      }

      const seq = this.txFrameSeq++;
      const encryptedFrame = await encryptMediaFrame(
        keyEntry.mediaKey,
        keyEntry.ivPrefix,
        epoch,
        seq,
        chunk,
        this.streamId,
        { privacyTier: effectiveTier, isCover: Boolean(isCover) }
      );
      const meta = {
        type: 'live_media',
        streamId: this.streamId,
        mimeType: effectiveMime,
        mode: effectiveMode,
        epoch,
        seq,
        isInit: isCover ? false : (isInit !== null ? Boolean(isInit) : seq === 0),
      };
      this._lastTxAt = Date.now();
      await this.roomClient.sendBinaryEncrypted(meta, encryptedFrame);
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
      const preferredCodec = (opts && typeof opts.codec === 'string' && opts.codec.trim().length > 0)
        ? opts.codec.trim().toLowerCase()
        : 'auto';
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
        this.mimeType = pickRecorderMimeType(mode, hasAudio, this.peerSupportedMimes, preferredCodec);
        this.txEpoch = 0;
        this.txFrameSeq = 0;
        this._txKeyEntry = null;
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

    _teardownMediaSource() {
      this._detachRemoteVideoListeners();
      this._appendQueue = [];
      this._initSegment = null;
      this._initAppended = false;
      this._quotaRetries = 0;
      this._userPaused = false;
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
          this.remoteVideoEl.pause();
          this.remoteVideoEl.removeAttribute('src');
          this.remoteVideoEl.load();
        } catch (_e) {} finally {
          this._internalPause = false;
        }
      }
    }

    _initRemoteMediaSource(mimeType) {
      const MS = getMediaSourceCtor();
      if (!this.remoteVideoEl || !MS) return;
      this._teardownMediaSource();
      const chosenMime = resolveSupportedSourceBufferMime(MS, mimeType);
      if (!chosenMime) {
        this.onError('Unsupported stream codec in this browser: ' + (mimeType || 'unknown'));
        return;
      }
      if (globalThis.ManagedMediaSource && MS === globalThis.ManagedMediaSource) {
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
      this._mediaSourceUrl = URL.createObjectURL(ms);
      this.remoteVideoEl.src = this._mediaSourceUrl;
      if (typeof this.remoteVideoEl.play === 'function') {
        this.remoteVideoEl.play().catch(() => {});
      }

      ms.addEventListener('sourceopen', () => {
        if (this._mediaSource !== ms) return;
        try {
          const sb = ms.addSourceBuffer(chosenMime);
          sb.mode = 'sequence';
          this._sourceBuffer = sb;
          sb.addEventListener('updateend', () => {
            this._seekLiveEdge();
            this._pumpSourceBuffer();
          });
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
          video.play().catch(() => {});
        }
      } catch (_e) {}
    }

    _pumpSourceBuffer() {
      const sb = this._sourceBuffer;
      const ms = this._mediaSource;
      if (!sb || !ms || ms.readyState !== 'open' || sb.updating) return;
      if (this._appendQueue.length === 0) return;

      // Trim buffered media relative to bufferedEnd (so paused/backgrounded tabs still evict old media)
      // and relative to currentTime when playing.
      try {
        if (sb.buffered && sb.buffered.length > 0) {
          const start = sb.buffered.start(0);
          const bufferedEnd = sb.buffered.end(sb.buffered.length - 1);
          if (bufferedEnd - start > 20) {
            sb.remove(start, bufferedEnd - 10);
            return;
          }
          if (this.remoteVideoEl) {
            const cur = this.remoteVideoEl.currentTime || 0;
            if (cur - start > 15) {
              sb.remove(start, cur - 5);
              return;
            }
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
              if (bufferedEnd - start > 1) {
                sb.remove(start, bufferedEnd - 1);
              }
            }
          } catch (_e2) {}
        } else {
          this._quotaRetries = 0;
          this.onError('MediaSource appendBuffer failed: ' + (err && err.message ? err.message : String(err)));
        }
      }
    }

    /**
     * Handles an incoming encrypted `live_media` binary message from `roomClient.onBinaryMessage`.
     * Rejects any tampered or epoch-mismatched frame fail-closed.
     */
    async handleBinaryMessage(meta, encryptedFrameBytes) {
      if (!meta || meta.type !== 'live_media') return null;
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
      const streamChanged = this.rxStreamId !== meta.streamId;
      const isNewStream = streamChanged || !this._rxStreamInitialized;
      const maxAllowedEpoch = isNewStream ? 16 : this.rxEpoch + 16;
      if (epoch > maxAllowedEpoch) {
        throw new Error(`Live media epoch jump rejected: ${epoch} > ${maxAllowedEpoch}`);
      }
      const keyEntry = await this._getRxEpochKey(epoch, effectiveStreamId);
      // Fail-closed AES-256-GCM decryption + AAD/epoch/streamId verification
      const decrypted = await decryptMediaFrame(
        keyEntry.mediaKey,
        keyEntry.ivPrefix,
        encryptedFrameBytes,
        epoch,
        effectiveStreamId
      );

      // Authenticated DAITA cover/chaff frame: silently discard without polluting SourceBuffer or onDecryptedFrame
      if (decrypted.isCover) {
        if (streamChanged) {
          this.rxStreamId = meta.streamId;
          this.rxEpoch = epoch;
          this._rxHighestSeq = -1;
        }
        if (decrypted.frameSeq <= this._rxHighestSeq) {
          this.droppedRxFrames += 1;
          return null;
        }
        this.rxEpoch = Math.max(this.rxEpoch, epoch);
        this._rxHighestSeq = Math.max(this._rxHighestSeq, decrypted.frameSeq);
        this.rxCoverFrames += 1;
        this._recordTraffic(encryptedFrameBytes.length);
        this._emitStats();
        return decrypted;
      }

      if (isNewStream) {
        if (streamChanged) {
          for (const [k, v] of this._rxEpochKeys.entries()) {
            if (v.streamId !== effectiveStreamId) {
              this._rxEpochKeys.delete(k);
            }
          }
          if (this._rxFecPacketizer) this._rxFecPacketizer.clear();
          this.fecRecoveredFrames = 0;
          this.rxCoverFrames = 0;
        }
        this.rxStreamId = meta.streamId;
        this.rxEpoch = epoch;
        this.rxMimeType = meta.mimeType || 'video/webm;codecs=vp8,opus';
        this.rxMode = meta.mode || 'camera';
        if (!this._broadcasting) {
          this.mode = this.rxMode;
        }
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

      const isInit = Boolean(meta.isInit) || decrypted.frameSeq === 0;
      const isFecShard = Boolean(meta.fec);
      if (!isInit && !isFecShard && decrypted.frameSeq <= this._rxHighestSeq) {
        this.droppedRxFrames += 1;
        return null;
      }

      if (epoch > this.rxEpoch) {
        this.onEvent({ type: 'rx_ratchet', epoch, message: `Peer ratcheted PQ media key to Epoch #${epoch + 1}` });
      }
      this.rxEpoch = Math.max(this.rxEpoch, epoch);
      if (decrypted.frameSeq > this._rxHighestSeq) {
        this._rxHighestSeq = decrypted.frameSeq;
      }
      this._recordTraffic(encryptedFrameBytes.length);

      let framePlainBytes = decrypted.plainBytes;
      let fecRecovered = false;
      if (isFecShard) {
        const fecMod = getQVeilFec(this._fecModule);
        if (!fecMod) {
          throw new Error('QVeilFec module is required to reassemble FEC live_media frame');
        }
        if (!this._rxFecPacketizer) {
          this._rxFecPacketizer = new fecMod.FecFramePacketizer();
        }
        const reassembled = this._rxFecPacketizer.receivePacket(decrypted.plainBytes);
        if (!reassembled) {
          this._emitStats();
          return null;
        }
        framePlainBytes = reassembled.data;
        fecRecovered = Boolean(reassembled.recoveredFromParity);
        if (fecRecovered) {
          this.fecRecoveredFrames += 1;
        }
      }

      this._framesReceived += 1;

      if (isInit) {
        this._initSegment = framePlainBytes;
        this._initAppended = false;
      }

      if (this.remoteVideoEl && getMediaSourceCtor()) {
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

      if (this.onDecryptedFrame) {
        await this.onDecryptedFrame({
          streamId: meta.streamId,
          mimeType: meta.mimeType,
          mode: meta.mode,
          epoch: decrypted.epoch,
          seq: decrypted.frameSeq,
          isInit: Boolean(meta.isInit),
          plainBytes: framePlainBytes,
          fecRecovered,
        });
      }

      this._emitStats();
      return { ...decrypted, plainBytes: framePlainBytes, fecRecovered };
    }

    /**
     * Handles incoming JSON control messages (`live_caps`, `live_start`, `live_stop`, `live_ratchet`).
     */
    async handleControlMessage(msg) {
      if (!msg || typeof msg !== 'object') return;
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
          this._rxEpochKeys.clear();
          if (this._rxFecPacketizer) this._rxFecPacketizer.clear();
          this.fecRecoveredFrames = 0;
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
          this._emitStats();
        }
      } else if (msg.type === 'live_stop') {
        if (!msg.streamId || msg.streamId === this.rxStreamId) {
          this._teardownMediaSource();
          this.rxStreamId = null;
          this.rxEpoch = 0;
          this.rxMimeType = null;
          this.rxMode = null;
          this._rxHighestSeq = -1;
          this._rxStreamInitialized = false;
          this._rxEpochKeys.clear();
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
        if (Number.isInteger(msg.epoch) && msg.epoch >= 0 && msg.epoch <= 0xffffffff && msg.epoch <= this.rxEpoch + 16) {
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

      if (this._epochTimer) {
        clearInterval(this._epochTimer);
        this._epochTimer = null;
      }
      this._stopCoverTimer();
      this._stopStatsTimer();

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
      this._txKeyEntry = null;
      this.txEpoch = 0;
      this.txFrameSeq = 0;
      this._rxEpochKeys.clear();
      if (this._rxFecPacketizer) this._rxFecPacketizer.clear();
      this._txFecPacketizer = null;
      this.fecRecoveredFrames = 0;
      this._rxHighestSeq = -1;
      this._rxStreamInitialized = false;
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
    HEADER_BYTES,
    STEALTH_BUCKET_BYTES,
    PRIVACY_TIERS,
    DEFAULT_EPOCH_ROTATION_MS,
    FEC_THRESHOLD_BYTES,
    FEC_PARITY_SHARDS,
    CODEC_LADDER,
    QUALITY_PRESETS,
    deriveMediaEpochKey,
    peekMediaFrameHeader,
    encryptMediaFrame,
    decryptMediaFrame,
    detectLocalDecoderMimes,
    codecFamilyFromMime,
    pickRecorderMimeType,
    QVeilLivestreamController,
  };
});
