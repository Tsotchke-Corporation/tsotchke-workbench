(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.QVeilSFrame = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // QVEIL-UFT v2 wire protocol constants — bit-exact with interop/go/qveil/uft_v2.go
  const UFT_V2_VERSION = 2;

  const STREAM_CLASS_LIVE_VIDEO = 0x01;
  const STREAM_CLASS_WHISPER_V3 = 0x02;
  const STREAM_CLASS_FILE_DROP = 0x03;
  const STREAM_CLASS_AI_WEIGHT_DAG = 0x04;

  const FLAG_KEYFRAME = 1 << 0; // 0x01
  const FLAG_COVER = 1 << 1; // 0x02
  const FLAG_FEC = 1 << 2; // 0x04
  const FLAG_MERKLE_LEAF = 1 << 3; // 0x08

  const UFT_V2_AAD_HEADER_SIZE = 21;
  const UFT_V2_WIRE_HEADER_SIZE = 25;
  const MAX_WIRE_FRAME = 4 * 1024 * 1024; // 4 MiB (matches Go qveil.MaxWireFrame)

  const SFRAME_KEY_SIZE = 32;
  const SFRAME_SALT_SIZE = 12;
  const SFRAME_HEADER_SIZE = 16; // bigEndian64(kid) || bigEndian64(ctr)
  const SFRAME_GCM_TAG_SIZE = 16;
  const SFRAME_REPLAY_WINDOW_SIZE = 1024;
  const SFRAME_REPLAY_WINDOW_SIZE_BIG = 1024n;
  const SFRAME_REPLAY_WORDS = 16; // 16 x 64 bits = 1024-bit sliding window
  const UINT64_MASK = 0xffffffffffffffffn;

  /**
   * Error thrown when an SFrame packet counter is a duplicate or older than
   * maxCounter - 1023 (outside the 1024-bit sliding anti-replay window).
   */
  class SFrameReplayError extends Error {
    constructor(message, details) {
      super(message || 'sframe: replay or out-of-window counter rejected');
      this.name = 'SFrameReplayError';
      this.code = 'ERR_SFRAME_REPLAY';
      if (details && typeof details === 'object') {
        this.epoch = details.epoch;
        this.kid = details.kid;
        this.counter = details.counter;
        this.maxCounter = details.maxCounter;
      }
    }
  }

  /**
   * 1024-bit sliding anti-replay window matching Go qveil.SFrameReplayWindow bit-for-bit:
   *   - Backed by BigUint64Array(16) (16 x 64 = 1024 bits) + maxCounter (uint64 BigInt) + initialized
   *   - Bit position delta (0 <= delta < 1024) tracks counter (maxCounter - delta)
   *   - Security invariant: callers MUST invoke check(ctr) BEFORE AEAD and mark(ctr) ONLY AFTER
   *     AES-GCM authentication succeeds, so forged high-counter packets cannot poison maxCounter.
   */
  class SFrameReplayWindow {
    constructor() {
      this.bitmap = new BigUint64Array(SFRAME_REPLAY_WORDS);
      this.maxCounter = 0n;
      this.initialized = false;
    }

    /**
     * Check whether `counter` is fresh WITHOUT mutating window state.
     * Throws SFrameReplayError if `counter + 1024 <= maxCounter` or bit is already set.
     */
    check(counter) {
      const c = toUint64BigInt(counter, 'ctr');
      if (!this.initialized) {
        return true;
      }
      if (c > this.maxCounter) {
        return true;
      }
      const delta = this.maxCounter - c;
      if (delta >= SFRAME_REPLAY_WINDOW_SIZE_BIG) {
        throw new SFrameReplayError(
          `sframe: replay rejected (counter ${c} outside 1024-bit window for maxCounter ${this.maxCounter})`,
          { counter: c, maxCounter: this.maxCounter }
        );
      }
      const word = Number(delta >> 6n);
      const bit = delta & 63n;
      if ((this.bitmap[word] & (1n << bit)) !== 0n) {
        throw new SFrameReplayError(
          `sframe: duplicate counter ${c} rejected (replay)`,
          { counter: c, maxCounter: this.maxCounter }
        );
      }
      return true;
    }

    /**
     * Record an authenticated `counter` in the 1024-bit sliding window.
     * MUST only be called AFTER AEAD verification succeeds.
     * Re-checks freshness to remain fail-closed under concurrent async decrypts.
     */
    mark(counter) {
      const c = toUint64BigInt(counter, 'ctr');
      if (!this.initialized) {
        this.initialized = true;
        this.maxCounter = c;
        this.bitmap.fill(0n);
        this.bitmap[0] = 1n;
        return;
      }
      if (c > this.maxCounter) {
        const shift = c - this.maxCounter;
        if (shift >= SFRAME_REPLAY_WINDOW_SIZE_BIG) {
          this.bitmap.fill(0n);
        } else {
          const wordShift = Number(shift >> 6n);
          const bitShift = shift & 63n;
          for (let i = SFRAME_REPLAY_WORDS - 1; i >= 0; i--) {
            if (i < wordShift) {
              this.bitmap[i] = 0n;
            } else if (bitShift === 0n) {
              this.bitmap[i] = this.bitmap[i - wordShift];
            } else {
              const hi = (this.bitmap[i - wordShift] << bitShift) & UINT64_MASK;
              const lo =
                i - wordShift - 1 >= 0 ? this.bitmap[i - wordShift - 1] >> (64n - bitShift) : 0n;
              this.bitmap[i] = hi | lo;
            }
          }
        }
        this.maxCounter = c;
        this.bitmap[0] |= 1n;
        return;
      }
      const delta = this.maxCounter - c;
      if (delta >= SFRAME_REPLAY_WINDOW_SIZE_BIG) {
        throw new SFrameReplayError(
          `sframe: replay rejected (counter ${c} outside 1024-bit window for maxCounter ${this.maxCounter})`,
          { counter: c, maxCounter: this.maxCounter }
        );
      }
      const word = Number(delta >> 6n);
      const bit = delta & 63n;
      const mask = 1n << bit;
      if ((this.bitmap[word] & mask) !== 0n) {
        throw new SFrameReplayError(
          `sframe: duplicate counter ${c} rejected (replay)`,
          { counter: c, maxCounter: this.maxCounter }
        );
      }
      this.bitmap[word] |= mask;
    }

    has(counter) {
      const c = toUint64BigInt(counter, 'ctr');
      if (!this.initialized || c > this.maxCounter) {
        return false;
      }
      const delta = this.maxCounter - c;
      if (delta >= SFRAME_REPLAY_WINDOW_SIZE_BIG) {
        return false;
      }
      const word = Number(delta >> 6n);
      const bit = delta & 63n;
      return (this.bitmap[word] & (1n << bit)) !== 0n;
    }

    getState() {
      return {
        initialized: this.initialized,
        maxCounter: this.initialized ? this.maxCounter : null,
      };
    }

    reset() {
      this.bitmap.fill(0n);
      this.maxCounter = 0n;
      this.initialized = false;
    }
  }

  const VALID_STREAM_CLASSES = new Set([
    STREAM_CLASS_LIVE_VIDEO,
    STREAM_CLASS_WHISPER_V3,
    STREAM_CLASS_FILE_DROP,
    STREAM_CLASS_AI_WEIGHT_DAG,
  ]);

  const UFTv2 = Object.freeze({
    UFT_V2_VERSION,
    VERSION: UFT_V2_VERSION,
    STREAM_CLASS_LIVE_VIDEO,
    STREAM_CLASS_WHISPER_V3,
    STREAM_CLASS_FILE_DROP,
    STREAM_CLASS_AI_WEIGHT_DAG,
    KEYFRAME: FLAG_KEYFRAME,
    COVER: FLAG_COVER,
    FEC: FLAG_FEC,
    MERKLE_LEAF: FLAG_MERKLE_LEAF,
    FLAGS: Object.freeze({
      KEYFRAME: FLAG_KEYFRAME,
      COVER: FLAG_COVER,
      FEC: FLAG_FEC,
      MERKLE_LEAF: FLAG_MERKLE_LEAF,
    }),
    AAD_HEADER_SIZE: UFT_V2_AAD_HEADER_SIZE,
    WIRE_HEADER_SIZE: UFT_V2_WIRE_HEADER_SIZE,
    MAX_WIRE_FRAME,
  });

  function getSubtleCrypto() {
    if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle) {
      return globalThis.crypto.subtle;
    }
    if (typeof require === 'function') {
      const nodeCrypto = require('crypto');
      if (nodeCrypto.webcrypto && nodeCrypto.webcrypto.subtle) {
        return nodeCrypto.webcrypto.subtle;
      }
    }
    throw new Error('sframe: WebCrypto subtle API is not available in this environment');
  }

  function toUint8Array(input, name, allowEmpty) {
    if (input === null || input === undefined) {
      if (allowEmpty) {
        return new Uint8Array(0);
      }
      throw new TypeError(`sframe: ${name} is required`);
    }
    if (input instanceof Uint8Array) {
      return input;
    }
    if (ArrayBuffer.isView(input)) {
      return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }
    if (input instanceof ArrayBuffer) {
      return new Uint8Array(input);
    }
    throw new TypeError(`sframe: ${name} must be a Uint8Array, ArrayBufferView, or ArrayBuffer`);
  }

  function toUint8(val, name) {
    if (typeof val !== 'number' || !Number.isInteger(val) || val < 0 || val > 0xff) {
      throw new RangeError(`uftv2: ${name} must be an integer in [0, 255]`);
    }
    return val;
  }

  function toUint32(val, name) {
    if (typeof val !== 'number' || !Number.isInteger(val) || val < 0 || val > 0xffffffff) {
      throw new RangeError(`uftv2: ${name} must be an integer in [0, 4294967295]`);
    }
    return val;
  }

  function toUint64BigInt(val, name) {
    if (typeof val === 'bigint') {
      if (val < 0n || val > 0xffffffffffffffffn) {
        throw new RangeError(`sframe: ${name} out of uint64 range`);
      }
      return val;
    }
    if (typeof val === 'number') {
      if (!Number.isSafeInteger(val) || val < 0) {
        throw new RangeError(`sframe: ${name} must be a non-negative safe integer or uint64 BigInt`);
      }
      return BigInt(val);
    }
    throw new TypeError(`sframe: ${name} must be a non-negative integer or BigInt`);
  }

  /**
   * Validate a QVEIL-UFT v2 routing header.
   * Matches Go (UFTv2Header).Validate().
   */
  function validateUFTv2Header(hdr) {
    if (!hdr || typeof hdr !== 'object') {
      throw new TypeError('uftv2: header object is required');
    }
    const version = hdr.version === undefined ? UFT_V2_VERSION : hdr.version;
    if (version !== UFT_V2_VERSION) {
      throw new RangeError(`uftv2: unsupported version ${version} (want ${UFT_V2_VERSION})`);
    }
    if (!VALID_STREAM_CLASSES.has(hdr.streamClass)) {
      throw new RangeError(`uftv2: unsupported stream class 0x${Number(hdr.streamClass).toString(16).padStart(2, '0')}`);
    }
    const epoch = toUint32(hdr.epoch === undefined ? 0 : hdr.epoch, 'epoch');
    const senderKIDRaw = hdr.senderKID !== undefined ? hdr.senderKID : hdr.senderKid;
    const senderKID = toUint32(senderKIDRaw === undefined ? 0 : senderKIDRaw, 'senderKID');
    const seq = toUint64BigInt(hdr.seq === undefined ? 0n : hdr.seq, 'seq');
    const spatialLayer = toUint8(hdr.spatialLayer === undefined ? 0 : hdr.spatialLayer, 'spatialLayer');
    const temporalLayer = toUint8(hdr.temporalLayer === undefined ? 0 : hdr.temporalLayer, 'temporalLayer');
    const flags = toUint8(hdr.flags === undefined ? 0 : hdr.flags, 'flags');
    return {
      version,
      streamClass: hdr.streamClass,
      epoch,
      senderKID,
      seq,
      spatialLayer,
      temporalLayer,
      flags,
    };
  }

  /**
   * Serialize the canonical 21-byte QVEIL-UFT v2 routing header (used as SFrame AAD metadata).
   * Byte-for-byte identical to Go (UFTv2Header).MarshalAAD():
   *   [0]     version (uint8)
   *   [1]     streamClass (uint8)
   *   [2..6]  epoch (uint32 BE)
   *   [6..10] senderKID (uint32 BE)
   *   [10..18] seq (uint64 BE)
   *   [18]    spatialLayer (uint8)
   *   [19]    temporalLayer (uint8)
   *   [20]    flags (uint8)
   */
  function marshalUFTv2Header(hdr) {
    const h = validateUFTv2Header(hdr);
    const out = new Uint8Array(UFT_V2_AAD_HEADER_SIZE);
    const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
    out[0] = h.version;
    out[1] = h.streamClass;
    view.setUint32(2, h.epoch, false);
    view.setUint32(6, h.senderKID, false);
    view.setBigUint64(10, h.seq, false);
    out[18] = h.spatialLayer;
    out[19] = h.temporalLayer;
    out[20] = h.flags;
    return out;
  }

  /**
   * Parse a 21-byte QVEIL-UFT v2 routing header.
   * Returns { version, streamClass, epoch, senderKID, seq (BigInt), spatialLayer, temporalLayer, flags }.
   */
  function unmarshalUFTv2Header(bytes) {
    const buf = toUint8Array(bytes, 'header bytes', false);
    if (buf.byteLength !== UFT_V2_AAD_HEADER_SIZE) {
      throw new RangeError(
        `uftv2: invalid header length (${buf.byteLength} bytes, want ${UFT_V2_AAD_HEADER_SIZE})`
      );
    }
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const hdr = {
      version: buf[0],
      streamClass: buf[1],
      epoch: view.getUint32(2, false),
      senderKID: view.getUint32(6, false),
      seq: view.getBigUint64(10, false),
      spatialLayer: buf[18],
      temporalLayer: buf[19],
      flags: buf[20],
    };
    return validateUFTv2Header(hdr);
  }

  /**
   * Encode a UFTv2Header + SFrame ciphertext into a framed QVEIL-UFT v2 wire packet:
   *   [0..21]  UFTv2Header (21 bytes)
   *   [21..25] payloadLen (uint32 BE)
   *   [25..]   sframeCiphertext
   * Byte-for-byte identical to Go qveil.MarshalUFTv2Frame.
   */
  function marshalUFTv2Frame(hdr, sframeCiphertext) {
    const headerBytes = marshalUFTv2Header(hdr);
    const ct = toUint8Array(sframeCiphertext, 'sframeCiphertext', false);
    if (ct.byteLength > MAX_WIRE_FRAME) {
      throw new RangeError(
        `uftv2: ciphertext length ${ct.byteLength} exceeds MaxWireFrame (${MAX_WIRE_FRAME})`
      );
    }
    const out = new Uint8Array(UFT_V2_WIRE_HEADER_SIZE + ct.byteLength);
    out.set(headerBytes, 0);
    const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
    view.setUint32(UFT_V2_AAD_HEADER_SIZE, ct.byteLength, false);
    out.set(ct, UFT_V2_WIRE_HEADER_SIZE);
    return out;
  }

  /**
   * Decode a QVEIL-UFT v2 wire packet into { header, ciphertext }.
   * Byte-for-byte identical to Go qveil.UnmarshalUFTv2Frame.
   */
  function unmarshalUFTv2Frame(raw) {
    const buf = toUint8Array(raw, 'raw frame', false);
    if (buf.byteLength < UFT_V2_WIRE_HEADER_SIZE) {
      throw new RangeError(
        `uftv2: truncated frame (${buf.byteLength} bytes < ${UFT_V2_WIRE_HEADER_SIZE})`
      );
    }
    const header = unmarshalUFTv2Header(buf.subarray(0, UFT_V2_AAD_HEADER_SIZE));
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const payloadLen = view.getUint32(UFT_V2_AAD_HEADER_SIZE, false);
    if (payloadLen > MAX_WIRE_FRAME) {
      throw new RangeError(`uftv2: payload length ${payloadLen} exceeds MaxWireFrame (${MAX_WIRE_FRAME})`);
    }
    const expectedLen = UFT_V2_WIRE_HEADER_SIZE + payloadLen;
    if (buf.byteLength !== expectedLen) {
      throw new RangeError(`uftv2: frame length mismatch: got ${buf.byteLength}, want ${expectedLen}`);
    }
    const ciphertext = buf.slice(UFT_V2_WIRE_HEADER_SIZE);
    return { header, ciphertext };
  }

  /**
   * Encode the 16-byte SFrame header: bigEndian64(kid) || bigEndian64(ctr).
   * Matches Go pq_mls.go sframeAAD prefix.
   */
  function encodeSFrameHeader(kid, ctr) {
    const kid64 = toUint64BigInt(kid, 'kid');
    const ctr64 = toUint64BigInt(ctr, 'ctr');
    const header = new Uint8Array(SFRAME_HEADER_SIZE);
    const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
    view.setBigUint64(0, kid64, false);
    view.setBigUint64(8, ctr64, false);
    return header;
  }

  /**
   * Compute the 12-byte SFrame AES-GCM nonce: salt12 XOR bigEndian12(ctr).
   * Matches Go pq_mls.go sframeNonce:
   *   nonce[0..3] = salt[0..3]
   *   nonce[4..11] = salt[4..11] XOR bigEndian64(ctr)
   */
  function deriveSFrameNonce(salt12, ctr) {
    const salt = toUint8Array(salt12, 'salt12', false);
    if (salt.byteLength !== SFRAME_SALT_SIZE) {
      throw new RangeError(`sframe: salt must be ${SFRAME_SALT_SIZE} bytes (got ${salt.byteLength})`);
    }
    const ctr64 = toUint64BigInt(ctr, 'ctr');
    const nonce = new Uint8Array(SFRAME_SALT_SIZE);
    nonce.set(salt, 0);
    const ctrBuf = new Uint8Array(8);
    new DataView(ctrBuf.buffer).setBigUint64(0, ctr64, false);
    for (let i = 0; i < 8; i++) {
      nonce[4 + i] ^= ctrBuf[i];
    }
    return nonce;
  }

  /**
   * Build SFrame AAD = sframeHeader (bigEndian64(kid) || bigEndian64(ctr)) || metadata.
   * Matches Go pq_mls.go sframeAAD.
   */
  function buildSFrameAAD(kid, ctr, metadata) {
    const header = encodeSFrameHeader(kid, ctr);
    const meta = toUint8Array(metadata, 'metadata', true);
    const aad = new Uint8Array(header.byteLength + meta.byteLength);
    aad.set(header, 0);
    if (meta.byteLength > 0) {
      aad.set(meta, header.byteLength);
    }
    return aad;
  }

  async function importSFrameKey(key32, usage) {
    const key = toUint8Array(key32, 'key32', false);
    if (key.byteLength !== SFRAME_KEY_SIZE) {
      throw new RangeError(`sframe: key must be ${SFRAME_KEY_SIZE} bytes (got ${key.byteLength})`);
    }
    const subtle = getSubtleCrypto();
    return subtle.importKey('raw', key, { name: 'AES-GCM', length: 256 }, false, [usage]);
  }

  /**
   * Encrypt plaintext using RFC 9605 SFrame AES-256-GCM matching Go qveil.SFrameEncrypt bit-for-bit:
   *   - nonce = salt12 XOR bigEndian12(ctr)
   *   - AAD = bigEndian64(kid) || bigEndian64(ctr) || metadata
   *   - returns Uint8Array(ciphertext || 16-byte GCM tag)
   */
  async function sframeEncrypt(key32, salt12, kid, ctr, metadata, plaintext) {
    const plain = toUint8Array(plaintext, 'plaintext', false);
    const nonce = deriveSFrameNonce(salt12, ctr);
    const aad = buildSFrameAAD(kid, ctr, metadata);
    const cryptoKey = await importSFrameKey(key32, 'encrypt');
    const subtle = getSubtleCrypto();
    const ctBuf = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        additionalData: aad,
        tagLength: SFRAME_GCM_TAG_SIZE * 8,
      },
      cryptoKey,
      plain
    );
    return new Uint8Array(ctBuf);
  }

  /**
   * Low-level stateless RFC 9605 SFrame AES-256-GCM decrypt primitive.
   */
  async function sframeDecryptCore(key32, salt12, kid, ctr, metadata, ciphertext) {
    const ct = toUint8Array(ciphertext, 'ciphertext', false);
    if (ct.byteLength < SFRAME_GCM_TAG_SIZE) {
      throw new Error('sframe: ciphertext shorter than GCM tag');
    }
    const nonce = deriveSFrameNonce(salt12, ctr);
    const aad = buildSFrameAAD(kid, ctr, metadata);
    const cryptoKey = await importSFrameKey(key32, 'decrypt');
    const subtle = getSubtleCrypto();
    try {
      const plainBuf = await subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: nonce,
          additionalData: aad,
          tagLength: SFRAME_GCM_TAG_SIZE * 8,
        },
        cryptoKey,
        ct
      );
      return new Uint8Array(plainBuf);
    } catch (err) {
      throw new Error(`sframe: authentication failed: ${err && err.message ? err.message : String(err)}`);
    }
  }

  /**
   * Stateful RFC 9605 SFrame context with per-(epoch, kid) 1024-bit sliding anti-replay
   * windows ENABLED BY DEFAULT.
   *
   * Strict security order on every decrypt:
   *   1. Check replay window BEFORE AEAD (without allocating/mutating state).
   *   2. Authenticate & decrypt via WebCrypto AES-256-GCM.
   *   3. Mark counter in sliding window ONLY AFTER AEAD authentication succeeds.
   *
   * Pass `{ stateless: true }` per-call or `new SFrameContext({ replayProtection: false })`
   * ONLY when a stateless unit test explicitly opts out of replay tracking.
   */
  class SFrameContext {
    constructor(options) {
      const opts = options && typeof options === 'object' ? options : {};
      this.replayProtection = opts.replayProtection !== false;
      this._windows = new Map();
    }

    _windowKey(epoch, kid) {
      const ep = toUint64BigInt(epoch === undefined || epoch === null ? 0n : epoch, 'epoch');
      const k = toUint64BigInt(kid, 'kid');
      return `${ep.toString()}:${k.toString()}`;
    }

    /**
     * Check replay window for (epoch, kid, ctr) WITHOUT allocating or mutating state.
     */
    checkReplay(epoch, kid, ctr) {
      const key = this._windowKey(epoch, kid);
      const win = this._windows.get(key);
      if (!win) {
        toUint64BigInt(ctr, 'ctr');
        return true;
      }
      try {
        return win.check(ctr);
      } catch (err) {
        if (err instanceof SFrameReplayError) {
          err.epoch = toUint64BigInt(epoch === undefined || epoch === null ? 0n : epoch, 'epoch');
          err.kid = toUint64BigInt(kid, 'kid');
        }
        throw err;
      }
    }

    _markReplay(epoch, kid, ctr) {
      const key = this._windowKey(epoch, kid);
      let win = this._windows.get(key);
      if (!win) {
        win = new SFrameReplayWindow();
        this._windows.set(key, win);
      }
      try {
        win.mark(ctr);
      } catch (err) {
        if (err instanceof SFrameReplayError) {
          err.epoch = toUint64BigInt(epoch === undefined || epoch === null ? 0n : epoch, 'epoch');
          err.kid = toUint64BigInt(kid, 'kid');
        }
        throw err;
      }
    }

    getWindowState(epoch, kid) {
      const win = this._windows.get(this._windowKey(epoch, kid));
      if (!win) {
        return { initialized: false, maxCounter: null };
      }
      return win.getState();
    }

    pruneEpochsBelow(minEpoch) {
      const minEp = toUint64BigInt(minEpoch, 'minEpoch');
      for (const key of Array.from(this._windows.keys())) {
        const sep = key.indexOf(':');
        const ep = BigInt(key.slice(0, sep));
        if (ep < minEp) {
          this._windows.delete(key);
        }
      }
    }

    reset() {
      this._windows.clear();
    }

    async encrypt(key32, salt12, kid, ctr, metadata, plaintext) {
      return sframeEncrypt(key32, salt12, kid, ctr, metadata, plaintext);
    }

    async sealUFTv2Frame(key32, salt12, hdr, plaintext) {
      return sealUFTv2Frame(key32, salt12, hdr, plaintext);
    }

    /**
     * Decrypt an SFrame ciphertext with 1024-bit per-(epoch, kid) replay protection enabled by default.
     * Supports:
     *   - decrypt(key32, salt12, kid, ctr, metadata, ciphertext[, opts])
     *   - decrypt(key32, salt12, metadata, frame[, opts])
     */
    async decrypt(key32, salt12, arg3, arg4, arg5, arg6, arg7) {
      let kid;
      let ctr;
      let metadata;
      let ciphertext;
      let opts = null;
      let epoch = 0n;

      if (arguments.length === 6 || arguments.length === 7) {
        kid = arg3;
        ctr = arg4;
        metadata = arg5;
        ciphertext = toUint8Array(arg6, 'ciphertext', false);
        opts = arguments.length === 7 ? arg7 : null;
        epoch = opts && opts.epoch !== undefined ? opts.epoch : 0n;
      } else if (arguments.length === 4 || arguments.length === 5) {
        metadata = arg3;
        const frame = arg4;
        opts = arguments.length === 5 ? arg5 : null;
        if (frame instanceof Uint8Array || ArrayBuffer.isView(frame) || frame instanceof ArrayBuffer) {
          const raw = toUint8Array(frame, 'frame', false);
          const parsed = unmarshalUFTv2Frame(raw);
          epoch = opts && opts.epoch !== undefined ? opts.epoch : parsed.header.epoch;
          kid = parsed.header.senderKID;
          ctr = parsed.header.seq;
          if (metadata === null || metadata === undefined) {
            metadata = raw.subarray(0, UFT_V2_AAD_HEADER_SIZE);
          }
          ciphertext = parsed.ciphertext;
        } else if (frame && typeof frame === 'object') {
          epoch =
            opts && opts.epoch !== undefined
              ? opts.epoch
              : frame.epoch !== undefined
                ? frame.epoch
                : 0n;
          kid = frame.kid !== undefined ? frame.kid : frame.senderKID;
          ctr = frame.ctr !== undefined ? frame.ctr : frame.seq;
          ciphertext = toUint8Array(frame.ciphertext, 'frame.ciphertext', false);
        } else {
          throw new TypeError('sframe: frame must be a UFTv2 wire Uint8Array or { kid, ctr, ciphertext }');
        }
      } else {
        throw new TypeError(
          'sframe: SFrameContext.decrypt expects (key32, salt12, kid, ctr, metadata, ciphertext[, opts]) or (key32, salt12, metadata, frame[, opts])'
        );
      }

      const stateless = Boolean(opts && (opts.stateless === true || opts.replayProtection === false));
      const enforceReplay = this.replayProtection && !stateless;

      // 1. Check replay window BEFORE AEAD (no state mutation!)
      if (enforceReplay) {
        this.checkReplay(epoch, kid, ctr);
      }

      // 2. Authenticate & decrypt via WebCrypto AES-256-GCM
      const plain = await sframeDecryptCore(key32, salt12, kid, ctr, metadata, ciphertext);

      // 3. Mark counter ONLY AFTER AEAD authentication succeeds!
      if (enforceReplay) {
        this._markReplay(epoch, kid, ctr);
      }

      return plain;
    }

    /**
     * Unmarshal a QVEIL-UFT v2 wire frame and decrypt/authenticate its SFrame payload
     * under the per-(header.epoch, header.senderKID) 1024-bit sliding anti-replay window.
     */
    async openUFTv2Frame(key32, salt12, rawFrame, opts) {
      const raw = toUint8Array(rawFrame, 'rawFrame', false);
      const { header, ciphertext } = unmarshalUFTv2Frame(raw);
      const aadBytes = raw.subarray(0, UFT_V2_AAD_HEADER_SIZE);
      const stateless = Boolean(opts && (opts.stateless === true || opts.replayProtection === false));
      const enforceReplay = this.replayProtection && !stateless;

      // 1. Check replay window BEFORE AEAD (no state mutation!)
      if (enforceReplay) {
        this.checkReplay(header.epoch, header.senderKID, header.seq);
      }

      // 2. Authenticate & decrypt via WebCrypto AES-256-GCM
      const plaintext = await sframeDecryptCore(
        key32,
        salt12,
        header.senderKID,
        header.seq,
        aadBytes,
        ciphertext
      );

      // 3. Mark counter ONLY AFTER AEAD authentication succeeds!
      if (enforceReplay) {
        this._markReplay(header.epoch, header.senderKID, header.seq);
      }

      return { header, plaintext };
    }
  }

  function createSFrameContext(options) {
    return new SFrameContext(options);
  }

  /**
   * Decrypt and authenticate an RFC 9605 SFrame AES-256-GCM ciphertext matching Go qveil.SFrameDecrypt.
   *
   * Supported call signatures:
   *   1. sframeDecrypt(key32, salt12, kid, ctr, metadata, ciphertext[, opts])  [matches Go 6-arg signature]
   *   2. sframeDecrypt(key32, salt12, metadata, frame[, opts])                 [4-arg convenience signature]
   *      where `frame` is either:
   *        - a raw QVEIL-UFT v2 wire frame Uint8Array (uses header.senderKID, header.seq, and
   *          metadata if provided or the 21-byte UFTv2Header bytes by default), OR
   *        - an object `{ kid, ctr, ciphertext }` (or `{ senderKID, seq, ciphertext }`).
   *
   * If `opts.context` (an SFrameContext instance) is provided, delegates with full 1024-bit
   * sliding anti-replay enforcement. For stateful browser sessions, instantiate `new SFrameContext()`.
   */
  async function sframeDecrypt(key32, salt12, arg3, arg4, arg5, arg6, arg7) {
    if (arguments.length === 7 && arg7 && arg7.context instanceof SFrameContext) {
      return arg7.context.decrypt(key32, salt12, arg3, arg4, arg5, arg6, arg7);
    }
    if (arguments.length === 5 && arg5 && arg5.context instanceof SFrameContext) {
      return arg5.context.decrypt(key32, salt12, arg3, arg4, arg5);
    }

    let kid;
    let ctr;
    let metadata;
    let ciphertext;

    if (arguments.length === 6 || arguments.length === 7) {
      kid = arg3;
      ctr = arg4;
      metadata = arg5;
      ciphertext = toUint8Array(arg6, 'ciphertext', false);
    } else if (arguments.length === 4 || arguments.length === 5) {
      metadata = arg3;
      const frame = arg4;
      if (frame instanceof Uint8Array || ArrayBuffer.isView(frame) || frame instanceof ArrayBuffer) {
        const raw = toUint8Array(frame, 'frame', false);
        const parsed = unmarshalUFTv2Frame(raw);
        kid = parsed.header.senderKID;
        ctr = parsed.header.seq;
        if (metadata === null || metadata === undefined) {
          metadata = raw.subarray(0, UFT_V2_AAD_HEADER_SIZE);
        }
        ciphertext = parsed.ciphertext;
      } else if (frame && typeof frame === 'object') {
        kid = frame.kid !== undefined ? frame.kid : frame.senderKID;
        ctr = frame.ctr !== undefined ? frame.ctr : frame.seq;
        ciphertext = toUint8Array(frame.ciphertext, 'frame.ciphertext', false);
      } else {
        throw new TypeError('sframe: frame must be a UFTv2 wire Uint8Array or { kid, ctr, ciphertext }');
      }
    } else {
      throw new TypeError(
        'sframe: sframeDecrypt expects either (key32, salt12, kid, ctr, metadata, ciphertext) or (key32, salt12, metadata, frame)'
      );
    }

    return sframeDecryptCore(key32, salt12, kid, ctr, metadata, ciphertext);
  }

  /**
   * High-level helper: encrypt plaintext with SFrame bound to UFTv2Header AAD and wrap in UFTv2 wire frame.
   */
  async function sealUFTv2Frame(key32, salt12, hdr, plaintext) {
    const validated = validateUFTv2Header(hdr);
    const aadBytes = marshalUFTv2Header(validated);
    const ct = await sframeEncrypt(key32, salt12, validated.senderKID, validated.seq, aadBytes, plaintext);
    return marshalUFTv2Frame(validated, ct);
  }

  /**
   * High-level helper: unmarshal a QVEIL-UFT v2 wire frame and decrypt/authenticate its SFrame payload.
   * When `opts.context` (an SFrameContext instance) is supplied, enforces the 1024-bit sliding anti-replay window.
   */
  async function openUFTv2Frame(key32, salt12, rawFrame, opts) {
    if (opts && opts.context instanceof SFrameContext) {
      return opts.context.openUFTv2Frame(key32, salt12, rawFrame, opts);
    }
    const raw = toUint8Array(rawFrame, 'rawFrame', false);
    const { header, ciphertext } = unmarshalUFTv2Frame(raw);
    const aadBytes = raw.subarray(0, UFT_V2_AAD_HEADER_SIZE);
    const plaintext = await sframeDecryptCore(
      key32,
      salt12,
      header.senderKID,
      header.seq,
      aadBytes,
      ciphertext
    );
    return { header, plaintext };
  }

  /**
   * BlindSvcFilter — zero-knowledge SVC spatial/temporal layer filter matching Go BlindMeshRelay.FanOut.
   * Prunes frames with spatialLayer > maxSpatial or temporalLayer > maxTemporal without touching any keys.
   */
  class BlindSvcFilter {
    constructor(maxSpatialOrOpts, maxTemporal) {
      if (maxSpatialOrOpts && typeof maxSpatialOrOpts === 'object') {
        this.maxSpatial = toUint8(
          maxSpatialOrOpts.maxSpatial === undefined ? 0xff : maxSpatialOrOpts.maxSpatial,
          'maxSpatial'
        );
        this.maxTemporal = toUint8(
          maxSpatialOrOpts.maxTemporal === undefined ? 0xff : maxSpatialOrOpts.maxTemporal,
          'maxTemporal'
        );
      } else {
        this.maxSpatial = toUint8(maxSpatialOrOpts === undefined ? 0xff : maxSpatialOrOpts, 'maxSpatial');
        this.maxTemporal = toUint8(maxTemporal === undefined ? 0xff : maxTemporal, 'maxTemporal');
      }
    }

    static shouldForward(hdr, maxSpatial, maxTemporal) {
      const maxS = toUint8(maxSpatial, 'maxSpatial');
      const maxT = toUint8(maxTemporal, 'maxTemporal');
      let parsed;
      if (hdr instanceof Uint8Array || ArrayBuffer.isView(hdr) || hdr instanceof ArrayBuffer) {
        const raw = toUint8Array(hdr, 'hdr', false);
        if (raw.byteLength === UFT_V2_AAD_HEADER_SIZE) {
          parsed = unmarshalUFTv2Header(raw);
        } else {
          parsed = unmarshalUFTv2Frame(raw).header;
        }
      } else {
        parsed = validateUFTv2Header(hdr);
      }
      if (parsed.temporalLayer > maxT || parsed.spatialLayer > maxS) {
        return false;
      }
      return true;
    }

    shouldForward(hdr, maxSpatial, maxTemporal) {
      const maxS = maxSpatial === undefined ? this.maxSpatial : maxSpatial;
      const maxT = maxTemporal === undefined ? this.maxTemporal : maxTemporal;
      return BlindSvcFilter.shouldForward(hdr, maxS, maxT);
    }
  }

  return {
    UFTv2,
    UFT_V2_VERSION,
    STREAM_CLASS_LIVE_VIDEO,
    STREAM_CLASS_WHISPER_V3,
    STREAM_CLASS_FILE_DROP,
    STREAM_CLASS_AI_WEIGHT_DAG,
    FLAG_KEYFRAME,
    FLAG_COVER,
    FLAG_FEC,
    FLAG_MERKLE_LEAF,
    UFT_V2_AAD_HEADER_SIZE,
    UFT_V2_WIRE_HEADER_SIZE,
    MAX_WIRE_FRAME,
    SFRAME_KEY_SIZE,
    SFRAME_SALT_SIZE,
    SFRAME_HEADER_SIZE,
    SFRAME_GCM_TAG_SIZE,
    SFRAME_REPLAY_WINDOW_SIZE,
    SFrameReplayError,
    SFrameReplayWindow,
    SFrameContext,
    createSFrameContext,
    validateUFTv2Header,
    marshalUFTv2Header,
    unmarshalUFTv2Header,
    marshalUFTv2Frame,
    unmarshalUFTv2Frame,
    encodeSFrameHeader,
    deriveSFrameNonce,
    buildSFrameAAD,
    sframeEncrypt,
    sframeDecrypt,
    sealUFTv2Frame,
    openUFTv2Frame,
    BlindSvcFilter,
  };
});
