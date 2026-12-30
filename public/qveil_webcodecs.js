(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.QVeilWebCodecs = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const CHUNK_MAGIC = 0x59; // 'Y'
  const CHUNK_HEADER_BYTES = 14; // [0x59][flags:1][timestampUs:8][payloadLen:4]
  const FLAG_KEYFRAME = 0x01;
  const FLAG_SVC_LAYER_MASK = 0x0e; // bits 1..3 -> temporal layer 0..7
  const FLAG_SVC_LAYER_SHIFT = 1;
  const FLAG_EPOCH_ROTATION = 0x10;
  const DEFAULT_PLI_MIN_INTERVAL_MS = 500;
  const DEFAULT_MAX_DATAGRAM_BYTES = 1200;
  const DEFAULT_UFT_DISCOVERY_ENDPOINT = 'https://vpn.tsotchke.net/v1/uft/relays';
  const UFT_MAX_DATAGRAM_BYTES = 1150;
  const UFT_MAX_STREAM_FRAME_BYTES = 4 * 1024 * 1024;
  const MAX_UFT_CERT_HASHES = 8;
  const SHA256_LOWER_HEX_RE = /^[0-9a-f]{64}$/;

  const CODEC_PREFERENCE_LIST = Object.freeze([
    Object.freeze({
      name: 'AV1',
      codec: 'av01.0.04M.08',
      scalabilityMode: 'L1T3',
      latencyMode: 'realtime',
    }),
    Object.freeze({
      name: 'VP9',
      codec: 'vp09.00.10.08',
      scalabilityMode: 'L1T3',
      latencyMode: 'realtime',
    }),
    Object.freeze({
      name: 'HEVC',
      codec: 'hvc1.1.6.L93.B0',
      scalabilityMode: 'L1T3',
      latencyMode: 'realtime',
    }),
    Object.freeze({
      name: 'H264',
      codec: 'avc1.42001f',
      scalabilityMode: undefined,
      latencyMode: 'realtime',
    }),
  ]);

  function toUint8Array(input) {
    if (input instanceof Uint8Array) {
      return input;
    }
    if (input instanceof ArrayBuffer) {
      return new Uint8Array(input);
    }
    if (ArrayBuffer.isView(input)) {
      return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }
    throw new TypeError('Expected Uint8Array, ArrayBuffer, or TypedArray');
  }

  /**
   * Packs an encoded video chunk into a compact 14-byte SFrame-compatible wire frame:
   *   [0]     magic       = 0x59 ('Y')
   *   [1]     flags       = bit 0: keyframe | bits 1..3: svcLayer (0..7) | bit 4: epochRotation
   *   [2..9]  timestampUs = uint64 BE (microseconds)
   *   [10..13] payloadLen = uint32 BE
   *   [14..]  payload     = raw encoded video chunk bytes
   */
  function packEncodedChunk(chunk) {
    if (!chunk || typeof chunk !== 'object') {
      throw new TypeError('chunk must be an object');
    }
    const payload = toUint8Array(chunk.payload !== undefined ? chunk.payload : chunk.data);
    const isKeyframe = Boolean(
      chunk.isKeyframe !== undefined
        ? chunk.isKeyframe
        : chunk.keyframe !== undefined
          ? chunk.keyframe
          : chunk.type === 'key'
    );
    const svcLayer = Number(
      chunk.svcLayer !== undefined
        ? chunk.svcLayer
        : chunk.temporalLayer !== undefined
          ? chunk.temporalLayer
          : 0
    );
    if (!Number.isInteger(svcLayer) || svcLayer < 0 || svcLayer > 7) {
      throw new RangeError(`svcLayer must be an integer 0..7, got ${svcLayer}`);
    }
    const epochRotation = Boolean(chunk.epochRotation);

    const rawTs =
      chunk.timestampUs !== undefined
        ? chunk.timestampUs
        : chunk.timestamp !== undefined
          ? chunk.timestamp
          : 0;
    const tsBig = typeof rawTs === 'bigint' ? rawTs : BigInt(Math.max(0, Math.trunc(Number(rawTs))));
    if (tsBig < 0n || tsBig > 0xffffffffffffffffn) {
      throw new RangeError('timestampUs must fit in uint64');
    }

    let flags = 0;
    if (isKeyframe) flags |= FLAG_KEYFRAME;
    flags |= (svcLayer << FLAG_SVC_LAYER_SHIFT) & FLAG_SVC_LAYER_MASK;
    if (epochRotation) flags |= FLAG_EPOCH_ROTATION;

    const out = new Uint8Array(CHUNK_HEADER_BYTES + payload.byteLength);
    const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
    out[0] = CHUNK_MAGIC;
    out[1] = flags;
    view.setBigUint64(2, tsBig, false);
    view.setUint32(10, payload.byteLength, false);
    out.set(payload, CHUNK_HEADER_BYTES);
    return out;
  }

  /**
   * Unpacks a 14-byte framed encoded video chunk.
   */
  function unpackEncodedChunk(buffer) {
    const bytes = toUint8Array(buffer);
    if (bytes.byteLength < CHUNK_HEADER_BYTES) {
      throw new Error(`Encoded chunk too short: ${bytes.byteLength} < ${CHUNK_HEADER_BYTES}`);
    }
    if (bytes[0] !== CHUNK_MAGIC) {
      throw new Error(`Invalid encoded chunk magic: expected 0x59, got 0x${bytes[0].toString(16)}`);
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const flags = bytes[1];
    const VALID_FLAGS_MASK = FLAG_KEYFRAME | FLAG_SVC_LAYER_MASK | FLAG_EPOCH_ROTATION;
    if ((flags & ~VALID_FLAGS_MASK) !== 0) {
      throw new Error(`Invalid encoded chunk flags: reserved bits set (0x${flags.toString(16)})`);
    }
    const tsBig = view.getBigUint64(2, false);
    const payloadLen = view.getUint32(10, false);

    if (bytes.byteLength < CHUNK_HEADER_BYTES + payloadLen) {
      throw new Error(
        `Truncated encoded chunk payload: expected ${payloadLen} bytes, got ${bytes.byteLength - CHUNK_HEADER_BYTES}`
      );
    }
    if (bytes.byteLength !== CHUNK_HEADER_BYTES + payloadLen) {
      throw new Error(
        `Encoded chunk length mismatch: expected ${CHUNK_HEADER_BYTES + payloadLen} bytes, got ${bytes.byteLength}`
      );
    }

    const isKeyframe = (flags & FLAG_KEYFRAME) !== 0;
    const svcLayer = (flags & FLAG_SVC_LAYER_MASK) >> FLAG_SVC_LAYER_SHIFT;
    const epochRotation = (flags & FLAG_EPOCH_ROTATION) !== 0;
    const payload = bytes.subarray(CHUNK_HEADER_BYTES, CHUNK_HEADER_BYTES + payloadLen);
    const timestampUs = tsBig <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(tsBig) : tsBig;

    return {
      magic: CHUNK_MAGIC,
      flags,
      isKeyframe,
      type: isKeyframe ? 'key' : 'delta',
      svcLayer,
      temporalLayer: svcLayer,
      epochRotation,
      timestampUs,
      timestampUsBigInt: tsBig,
      payloadLen,
      data: payload,
      payload,
    };
  }

  /**
   * Parses a strict 64-character lowercase hexadecimal SHA-256 digest into a 32-byte Uint8Array.
   * Throws TypeError on uppercase, wrong length, or non-hex characters.
   */
  function parseSha256HexToBytes(hexStr) {
    if (typeof hexStr !== 'string' || !SHA256_LOWER_HEX_RE.test(hexStr)) {
      throw new TypeError('Expected strict 64-character lowercase hex SHA-256 certificate hash');
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      out[i] = parseInt(hexStr.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function decodeBase64ToUint8Array(b64) {
    if (typeof b64 !== 'string') {
      throw new TypeError('Expected base64 string');
    }
    const normalized = b64.trim().replace(/-/g, '+').replace(/_/g, '/');
    if (normalized.length === 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) {
      throw new TypeError('Invalid base64 SHA-256 certificate hash');
    }
    const padLen = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + '='.repeat(padLen);
    if (typeof Buffer === 'function') {
      const buf = Buffer.from(padded, 'base64');
      return new Uint8Array(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength));
    }
    if (typeof globalThis !== 'undefined' && typeof globalThis.atob === 'function') {
      const bin = globalThis.atob(padded);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        out[i] = bin.charCodeAt(i);
      }
      return out;
    }
    throw new Error('No base64 decoder available in this environment');
  }

  /**
   * Normalizes W3C WebTransport `serverCertificateHashes` entries from:
   * - base64 / base64url strings (decoding to 32 bytes)
   * - 32-byte Uint8Array / ArrayBuffer / ArrayBufferView
   * - `{ algorithm?: 'sha-256', value: string | Uint8Array | ArrayBuffer }`
   * into strict W3C WebTransportHash descriptors:
   *   `{ algorithm: 'sha-256', value: Uint8Array(32) }`.
   */
  function normalizeServerCertificateHashes(input) {
    if (input === null || input === undefined) {
      return null;
    }
    const list = Array.isArray(input) ? input : [input];
    const normalized = [];
    for (let i = 0; i < list.length; i++) {
      const entry = list[i];
      let algorithm = 'sha-256';
      let rawVal = entry;

      if (
        entry &&
        typeof entry === 'object' &&
        !(entry instanceof Uint8Array) &&
        !(entry instanceof ArrayBuffer) &&
        !ArrayBuffer.isView(entry)
      ) {
        if (entry.algorithm !== undefined) {
          if (typeof entry.algorithm !== 'string' || entry.algorithm.toLowerCase() !== 'sha-256') {
            throw new RangeError(
              `serverCertificateHashes[${i}].algorithm must be 'sha-256', got ${String(entry.algorithm)}`
            );
          }
          algorithm = 'sha-256';
        }
        rawVal = entry.value;
      }

      let bytes;
      if (typeof rawVal === 'string') {
        if (SHA256_LOWER_HEX_RE.test(rawVal)) {
          bytes = parseSha256HexToBytes(rawVal);
        } else {
          bytes = decodeBase64ToUint8Array(rawVal);
        }
      } else {
        const view = toUint8Array(rawVal);
        bytes = new Uint8Array(view.byteLength);
        bytes.set(view);
      }

      if (bytes.byteLength !== 32) {
        throw new RangeError(
          `serverCertificateHashes[${i}] must be a 32-byte SHA-256 digest, got ${bytes.byteLength} bytes`
        );
      }
      normalized.push({ algorithm, value: bytes });
    }
    return normalized;
  }

  /**
   * Lightweight WebTransport QUIC Datagram + Bidirectional Stream bridge with
   * W3C `serverCertificateHashes` normalization, `QVEIL-UFT v2` frame hooks,
   * and automatic graceful fallback to `roomClient.sendBinary(...)` when WebTransport
   * is unavailable or fails to connect.
   */
  class QVeilWebTransportBridge {
    constructor(options = {}) {
      this.url = options.url || null;
      this.roomClient = options.roomClient || null;
      this.maxDatagramSize = options.maxDatagramSize ?? DEFAULT_MAX_DATAGRAM_BYTES;
      this.serverCertificateHashes = normalizeServerCertificateHashes(options.serverCertificateHashes);
      this.onDatagram = typeof options.onDatagram === 'function' ? options.onDatagram : null;
      this.onStream = typeof options.onStream === 'function' ? options.onStream : null;
      this.onStateChange = typeof options.onStateChange === 'function' ? options.onStateChange : null;

      this._uftv2Listeners = new Set();
      if (typeof options.onUFTv2Frame === 'function') {
        this._uftv2Listeners.add(options.onUFTv2Frame);
      }

      this.mode = 'disconnected'; // 'disconnected' | 'webtransport' | 'fallback'
      this._transport = null;
      this._datagramWriter = null;
      this._datagramReader = null;
      this._fallbackUnsub = null;
      this._closed = false;
      this.stats = {
        datagramsSent: 0,
        datagramsReceived: 0,
        streamsSent: 0,
        streamsReceived: 0,
        fallbackSent: 0,
        uftv2FramesSent: 0,
        uftv2FramesReceived: 0,
        errors: 0,
      };
    }

    /**
     * Registers a callback invoked for every inbound QVEIL-UFT v2 frame
     * (from WebTransport datagrams or fallback roomClient binary messages).
     * Returns an unsubscribe function.
     */
    onUFTv2Frame(cb) {
      if (typeof cb !== 'function') {
        throw new TypeError('onUFTv2Frame callback must be a function');
      }
      this._uftv2Listeners.add(cb);
      return () => {
        this._uftv2Listeners.delete(cb);
      };
    }

    _dispatchUFTv2Frame(bytes) {
      if (this._uftv2Listeners.size === 0) {
        return;
      }
      this.stats.uftv2FramesReceived++;
      for (const cb of this._uftv2Listeners) {
        cb(bytes);
      }
    }

    _attachFallbackReceiver() {
      if (
        !this._fallbackUnsub &&
        this.roomClient &&
        typeof this.roomClient.onBinary === 'function'
      ) {
        const unsub = this.roomClient.onBinary((raw) => {
          if (this._closed) return;
          const bytes = toUint8Array(raw);
          if (this.onDatagram) {
            this.onDatagram(bytes);
          }
          this._dispatchUFTv2Frame(bytes);
        });
        if (typeof unsub === 'function') {
          this._fallbackUnsub = unsub;
        }
      }
    }

    /**
     * Delivers an inbound fallback binary payload into `onUFTv2Frame` / `onDatagram` hooks
     * when the caller pumps frames from `roomClient` manually.
     */
    receiveFallbackFrame(raw) {
      const bytes = toUint8Array(raw);
      if (this.onDatagram) {
        this.onDatagram(bytes);
      }
      this._dispatchUFTv2Frame(bytes);
      return bytes;
    }

    _setMode(nextMode, reason) {
      if (this.mode !== nextMode) {
        this.mode = nextMode;
        if (this.onStateChange) {
          try {
            this.onStateChange({ mode: nextMode, reason: reason || null });
          } catch (_) {
            // ignore listener errors
          }
        }
      }
    }

    _canFallback() {
      return Boolean(this.roomClient && typeof this.roomClient.sendBinary === 'function');
    }

    async connect() {
      this._closed = false;
      const WT = typeof globalThis !== 'undefined' ? globalThis.WebTransport : undefined;

      if (typeof WT === 'function' && this.url) {
        try {
          const wtOpts = {};
          if (Array.isArray(this.serverCertificateHashes) && this.serverCertificateHashes.length > 0) {
            wtOpts.serverCertificateHashes = this.serverCertificateHashes;
          }
          const transport = new WT(this.url, wtOpts);
          await transport.ready;
          this._transport = transport;
          if (transport.datagrams && transport.datagrams.writable) {
            this._datagramWriter = transport.datagrams.writable.getWriter();
          }
          this._setMode('webtransport', 'connected');
          this._startReadLoops(transport);
          return { mode: 'webtransport', connected: true };
        } catch (err) {
          this.stats.errors++;
          if (this._canFallback()) {
            this._attachFallbackReceiver();
            this._setMode('fallback', err && err.message ? err.message : 'webtransport_failed');
            return {
              mode: 'fallback',
              connected: true,
              fallbackReason: err && err.message ? err.message : 'webtransport_failed',
            };
          }
          this._setMode('disconnected', err && err.message ? err.message : 'webtransport_failed');
          return {
            mode: 'disconnected',
            connected: false,
            error: err && err.message ? err.message : String(err),
          };
        }
      }

      if (this._canFallback()) {
        const reason = typeof WT !== 'function' ? 'webtransport_unavailable' : 'no_webtransport_url';
        this._attachFallbackReceiver();
        this._setMode('fallback', reason);
        return { mode: 'fallback', connected: true, fallbackReason: reason };
      }

      this._setMode('disconnected', 'no_transport_available');
      return { mode: 'disconnected', connected: false, fallbackReason: 'no_transport_available' };
    }

    _startReadLoops(transport) {
      if (transport.datagrams && transport.datagrams.readable) {
        const reader = transport.datagrams.readable.getReader();
        this._datagramReader = reader;
        (async () => {
          try {
            while (!this._closed) {
              const { value, done } = await reader.read();
              if (done) break;
              if (value) {
                const bytes = toUint8Array(value);
                this.stats.datagramsReceived++;
                if (this.onDatagram) {
                  this.onDatagram(bytes);
                }
                this._dispatchUFTv2Frame(bytes);
              }
            }
          } catch (_) {
            // transport closed
          }
        })();
      }

      if (transport.incomingBidirectionalStreams && this.onStream) {
        const streamReader = transport.incomingBidirectionalStreams.getReader();
        (async () => {
          try {
            while (!this._closed) {
              const { value: bidi, done } = await streamReader.read();
              if (done) break;
              if (bidi) {
                this.stats.streamsReceived++;
                this.onStream(bidi);
              }
            }
          } catch (_) {
            // transport closed
          }
        })();
      }
    }

    /**
     * Transmits one raw QVEIL-UFT v2 wire frame over HTTP/3 WebTransport datagrams,
     * falling back transparently to WebTransport reliable stream (for frames > maxDatagramSize)
     * or `roomClient.sendBinary(...)` whenever WebTransport is unavailable.
     */
    async sendUFTv2Frame(raw) {
      const bytes = toUint8Array(raw);
      if (bytes.byteLength === 0) {
        throw new RangeError('QVeilWebTransportBridge: UFTv2 frame must not be empty');
      }

      if (
        this.mode === 'webtransport' &&
        bytes.byteLength > this.maxDatagramSize &&
        this._transport &&
        typeof this._transport.createBidirectionalStream === 'function'
      ) {
        const res = await this.sendReliable(bytes);
        this.stats.uftv2FramesSent++;
        return res;
      }

      const res = await this.sendDatagram(bytes);
      this.stats.uftv2FramesSent++;
      return res;
    }

    async sendDatagram(payload) {
      const bytes = toUint8Array(payload);

      if (this.mode === 'disconnected' && this._canFallback()) {
        this._setMode('fallback', 'auto_fallback');
      }

      if (
        this.mode === 'webtransport' &&
        this._datagramWriter &&
        bytes.byteLength <= this.maxDatagramSize
      ) {
        try {
          await this._datagramWriter.write(bytes);
          this.stats.datagramsSent++;
          return { transport: 'webtransport-datagram', bytes: bytes.byteLength };
        } catch (err) {
          this.stats.errors++;
          if (!this._canFallback()) {
            throw err;
          }
          this._setMode('fallback', 'datagram_write_failed');
        }
      }

      if (this._canFallback()) {
        await this.roomClient.sendBinary(bytes);
        this.stats.fallbackSent++;
        return { transport: 'fallback', bytes: bytes.byteLength };
      }

      throw new Error('QVeilWebTransportBridge: no active WebTransport or fallback roomClient');
    }

    async sendReliable(payload) {
      const bytes = toUint8Array(payload);

      if (this.mode === 'disconnected' && this._canFallback()) {
        this._setMode('fallback', 'auto_fallback');
      }

      if (
        this.mode === 'webtransport' &&
        this._transport &&
        typeof this._transport.createBidirectionalStream === 'function'
      ) {
        try {
          const bidi = await this._transport.createBidirectionalStream();
          const writer = bidi.writable.getWriter();
          await writer.write(bytes);
          await writer.close();
          this.stats.streamsSent++;
          return { transport: 'webtransport-stream', bytes: bytes.byteLength };
        } catch (err) {
          this.stats.errors++;
          if (!this._canFallback()) {
            throw err;
          }
          this._setMode('fallback', 'stream_write_failed');
        }
      }

      if (this._canFallback()) {
        await this.roomClient.sendBinary(bytes);
        this.stats.fallbackSent++;
        return { transport: 'fallback', bytes: bytes.byteLength };
      }

      throw new Error('QVeilWebTransportBridge: no active WebTransport or fallback roomClient');
    }

    async close() {
      this._closed = true;
      if (this._fallbackUnsub) {
        try {
          this._fallbackUnsub();
        } catch (_) {
          // ignore
        }
        this._fallbackUnsub = null;
      }
      try {
        if (this._datagramWriter) {
          await this._datagramWriter.close().catch(() => {});
        }
      } finally {
        this._datagramWriter = null;
      }
      try {
        if (this._datagramReader) {
          await this._datagramReader.cancel().catch(() => {});
        }
      } finally {
        this._datagramReader = null;
      }
      if (this._transport && typeof this._transport.close === 'function') {
        try {
          this._transport.close();
        } catch (_) {
          // ignore
        }
      }
      this._transport = null;
      this._setMode('disconnected', 'closed');
    }
  }

  /**
   * Discovers live PQ-verified HTTP/3 WebTransport UFT v2 relays from qveil-issuer
   * (`GET /v1/uft/relays`), strictly validating `https://` URLs and 64-hex SHA-256
   * `serverCertificateHashes` (converted to W3C `{ algorithm: 'sha-256', value: Uint8Array(32) }`),
   * sorting by lowest `rttMs`, and failing cleanly to `[]` when offline or unreachable.
   */
  async function discoverUftWebTransportRelays(endpoint = DEFAULT_UFT_DISCOVERY_ENDPOINT, opts = {}) {
    const target = typeof endpoint === 'string' && endpoint.trim() ? endpoint.trim() : DEFAULT_UFT_DISCOVERY_ENDPOINT;
    const options = opts && typeof opts === 'object' ? opts : {};
    const fetchImpl =
      typeof options.fetchFn === 'function'
        ? options.fetchFn
        : (typeof globalThis !== 'undefined' && typeof globalThis.fetch === 'function'
          ? globalThis.fetch.bind(globalThis)
          : null);
    if (!fetchImpl) {
      return [];
    }

    const timeoutMs =
      typeof options.timeoutMs === 'number' && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
        ? options.timeoutMs
        : 4000;
    const includeDead = Boolean(options.includeDead);

    let controller = null;
    let timer = null;
    let abortListener = null;
    try {
      if (typeof AbortController === 'function') {
        controller = new AbortController();
        if (options.signal) {
          if (options.signal.aborted) {
            return [];
          }
          abortListener = () => controller.abort();
          if (typeof options.signal.addEventListener === 'function') {
            options.signal.addEventListener('abort', abortListener, { once: true });
          }
        }
        timer = setTimeout(() => {
          try { controller.abort(); } catch (_) {}
        }, timeoutMs);
        if (typeof timer.unref === 'function') {
          timer.unref();
        }
      }

      const fetchOpts = {
        method: 'GET',
        mode: 'cors',
        cache: 'no-store',
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
      };
      if (controller) {
        fetchOpts.signal = controller.signal;
      } else if (options.signal) {
        fetchOpts.signal = options.signal;
      }

      const res = await fetchImpl(target, fetchOpts);
      if (!res || !res.ok) {
        return [];
      }
      const body = await res.json();
      if (!body || typeof body !== 'object' || body.ok === false || !Array.isArray(body.relays)) {
        return [];
      }

      const validRelays = [];
      for (const item of body.relays) {
        if (!item || typeof item !== 'object') continue;
        if (!includeDead && item.alive === false) continue;

        if (typeof item.webTransportUrl !== 'string' || !item.webTransportUrl.trim()) continue;
        let parsedUrl;
        try {
          parsedUrl = new URL(item.webTransportUrl.trim());
        } catch (_) {
          continue;
        }
        if (parsedUrl.protocol !== 'https:' || !parsedUrl.hostname || parsedUrl.username || parsedUrl.password) {
          continue;
        }

        if (
          !Array.isArray(item.serverCertificateHashes) ||
          item.serverCertificateHashes.length === 0 ||
          item.serverCertificateHashes.length > MAX_UFT_CERT_HASHES
        ) {
          continue;
        }

        const seenHex = new Set();
        const w3cHashes = [];
        const hexHashes = [];
        let allHashesValid = true;
        for (const rawHash of item.serverCertificateHashes) {
          if (typeof rawHash !== 'string' || !SHA256_LOWER_HEX_RE.test(rawHash)) {
            allHashesValid = false;
            break;
          }
          if (seenHex.has(rawHash)) continue;
          seenHex.add(rawHash);
          w3cHashes.push({ algorithm: 'sha-256', value: parseSha256HexToBytes(rawHash) });
          hexHashes.push(rawHash);
        }
        if (!allHashesValid || w3cHashes.length === 0) {
          continue;
        }

        const rttMs =
          typeof item.rttMs === 'number' && Number.isFinite(item.rttMs) && item.rttMs >= 0
            ? item.rttMs
            : Number.POSITIVE_INFINITY;

        validRelays.push({
          idHex: typeof item.idHex === 'string' ? item.idHex : '',
          jurisdiction: typeof item.jurisdiction === 'string' ? item.jurisdiction : '',
          asn: Number.isInteger(item.asn) ? item.asn : 0,
          webTransportUrl: parsedUrl.href.replace(/\/+$/, ''),
          quicAddr: typeof item.quicAddr === 'string' ? item.quicAddr : '',
          serverCertificateHashes: w3cHashes,
          serverCertificateHashesHex: hexHashes,
          alive: item.alive !== false,
          rttMs,
          epoch: typeof body.epoch === 'string' ? body.epoch : '',
        });
      }

      validRelays.sort((a, b) => a.rttMs - b.rttMs);
      return validRelays;
    } catch (_) {
      return [];
    } finally {
      if (timer) {
        clearTimeout(timer);
      }
      if (abortListener && options.signal && typeof options.signal.removeEventListener === 'function') {
        options.signal.removeEventListener('abort', abortListener);
      }
    }
  }

  /**
   * QVEIL-UFT v2 HTTP/3 WebTransport bridge targeting Go's UFTWebTransportServer:
   * - Opens `new WebTransport(relayUrl + '/' + encodeURIComponent(roomId), { serverCertificateHashes })`
   * - Routes small frames (`<= 1150 B`) over unreliable HTTP/3 datagrams (enabling RS-FEC!)
   * - Routes large frames (`> 1150 B`, e.g. 64 KiB keyframes) over length-prefixed (`uint32 BE`)
   *   WebTransport unidirectional streams matching Go's `0x54` framing.
   */
  class UftWebTransportBridge {
    constructor(options = {}) {
      const rawUrl = typeof options.relayUrl === 'string' ? options.relayUrl : (options.url || '');
      this.relayUrl = typeof rawUrl === 'string' ? rawUrl.trim().replace(/\/+$/, '') : '';
      this.roomId = typeof options.roomId === 'string' ? options.roomId.trim() : '';
      this.role = typeof options.role === 'string' ? options.role.trim().toLowerCase() : '';
      this.maxDatagramBytes =
        Number.isInteger(options.maxDatagramBytes) && options.maxDatagramBytes > 0
          ? options.maxDatagramBytes
          : UFT_MAX_DATAGRAM_BYTES;
      this.maxFrameBytes =
        Number.isInteger(options.maxFrameBytes) && options.maxFrameBytes > 0
          ? options.maxFrameBytes
          : UFT_MAX_STREAM_FRAME_BYTES;
      this.serverCertificateHashes = normalizeServerCertificateHashes(options.serverCertificateHashes);
      this._allowUnpinnedCA = Boolean(options.allowUnpinnedCA);
      this._WebTransport = typeof options.WebTransport === 'function' ? options.WebTransport : null;
      this.onFrame = typeof options.onFrame === 'function' ? options.onFrame : null;
      this.onDatagram = typeof options.onDatagram === 'function' ? options.onDatagram : null;
      this.onStreamFrame = typeof options.onStreamFrame === 'function' ? options.onStreamFrame : null;
      this.onClose = typeof options.onClose === 'function' ? options.onClose : null;
      this.onError = typeof options.onError === 'function' ? options.onError : null;

      this.connected = false;
      this.mode = 'disconnected';
      this.targetUrl = '';
      this._transport = null;
      this._datagramWriter = null;
      this._datagramReader = null;
      this._uniStreamReader = null;
      this._closed = false;
      this.stats = {
        datagramsSent: 0,
        datagramsReceived: 0,
        uniStreamsSent: 0,
        uniStreamsReceived: 0,
        bytesSent: 0,
        bytesReceived: 0,
        errors: 0,
      };
    }

    buildUrl() {
      if (!this.relayUrl) {
        throw new Error('UftWebTransportBridge: relayUrl is required');
      }
      let parsed;
      try {
        parsed = new URL(this.relayUrl);
      } catch (_) {
        throw new Error(`UftWebTransportBridge: invalid relayUrl "${this.relayUrl}"`);
      }
      if (parsed.protocol !== 'https:') {
        throw new Error(`UftWebTransportBridge: relayUrl must use https://, got ${parsed.protocol}`);
      }
      if (!this.roomId) {
        throw new Error('UftWebTransportBridge: roomId is required');
      }
      let url = `${this.relayUrl}/${encodeURIComponent(this.roomId)}`;
      if (this.role === 'publisher' || this.role === 'subscriber' || this.role === 'duplex') {
        url += `?role=${encodeURIComponent(this.role)}`;
      }
      return url;
    }

    async connect() {
      this._closed = false;
      const WT = this._WebTransport || (typeof globalThis !== 'undefined' ? globalThis.WebTransport : undefined);
      if (typeof WT !== 'function') {
        throw new Error('UftWebTransportBridge: WebTransport API is unavailable');
      }
      const targetUrl = this.buildUrl();
      if (!this._allowUnpinnedCA && (!Array.isArray(this.serverCertificateHashes) || this.serverCertificateHashes.length === 0)) {
        throw new Error('UftWebTransportBridge: pinned serverCertificateHashes are required');
      }

      const wtOpts = {};
      if (Array.isArray(this.serverCertificateHashes) && this.serverCertificateHashes.length > 0) {
        wtOpts.serverCertificateHashes = this.serverCertificateHashes;
      }

      const transport = new WT(targetUrl, wtOpts);
      await transport.ready;
      this._transport = transport;
      if (transport.datagrams && transport.datagrams.writable) {
        this._datagramWriter = transport.datagrams.writable.getWriter();
      }
      this.connected = true;
      this.mode = 'webtransport-datagram';
      this.targetUrl = targetUrl;

      this._startReadLoops(transport);

      if (transport.closed && typeof transport.closed.then === 'function') {
        transport.closed
          .then(() => {
            if (!this._closed) {
              this.connected = false;
              this.mode = 'disconnected';
              if (this.onClose) {
                try { this.onClose({ reason: 'closed' }); } catch (_) {}
              }
            }
          })
          .catch((err) => {
            if (!this._closed) {
              this.connected = false;
              this.mode = 'disconnected';
              this.stats.errors++;
              if (this.onError) {
                try { this.onError(err); } catch (_) {}
              }
              if (this.onClose) {
                try { this.onClose({ reason: err && err.message ? err.message : 'closed_error' }); } catch (_) {}
              }
            }
          });
      }

      return { connected: true, mode: this.mode, url: targetUrl };
    }

    _startReadLoops(transport) {
      if (transport.datagrams && transport.datagrams.readable) {
        const reader = transport.datagrams.readable.getReader();
        this._datagramReader = reader;
        (async () => {
          try {
            while (!this._closed) {
              const { value, done } = await reader.read();
              if (done) break;
              if (value) {
                const bytes = toUint8Array(value);
                this.stats.datagramsReceived++;
                this.stats.bytesReceived += bytes.byteLength;
                if (this.onDatagram) this.onDatagram(bytes);
                if (this.onFrame) this.onFrame(bytes, { transport: 'webtransport-datagram' });
              }
            }
          } catch (_) {
            // transport closed
          }
        })();
      }

      if (transport.incomingUnidirectionalStreams && typeof transport.incomingUnidirectionalStreams.getReader === 'function') {
        const uniReader = transport.incomingUnidirectionalStreams.getReader();
        this._uniStreamReader = uniReader;
        (async () => {
          try {
            while (!this._closed) {
              const { value: readable, done } = await uniReader.read();
              if (done) break;
              if (readable) {
                this._drainIncomingUniStream(readable).catch(() => {});
              }
            }
          } catch (_) {
            // transport closed
          }
        })();
      }
    }

    async _drainIncomingUniStream(readable) {
      const streamReadable =
        readable && typeof readable.getReader === 'function'
          ? readable
          : (readable && readable.readable && typeof readable.readable.getReader === 'function'
            ? readable.readable
            : null);
      if (!streamReadable) return;

      const reader = streamReadable.getReader();
      let buf = new Uint8Array(0);
      try {
        while (!this._closed) {
          const { value, done } = await reader.read();
          if (done) break;
          if (!value) continue;
          const chunk = toUint8Array(value);
          if (buf.byteLength + chunk.byteLength > this.maxFrameBytes + 4) {
            this.stats.errors++;
            await reader.cancel().catch(() => {});
            return;
          }
          const merged = new Uint8Array(buf.byteLength + chunk.byteLength);
          merged.set(buf, 0);
          merged.set(chunk, buf.byteLength);
          buf = merged;

          while (buf.byteLength >= 4) {
            const dv = new DataView(buf.buffer, buf.byteOffset, 4);
            const frameLen = dv.getUint32(0, false);
            if (frameLen === 0 || frameLen > this.maxFrameBytes) {
              this.stats.errors++;
              await reader.cancel().catch(() => {});
              return;
            }
            if (buf.byteLength < 4 + frameLen) {
              break;
            }
            const frame = buf.slice(4, 4 + frameLen);
            buf = buf.slice(4 + frameLen);
            this.stats.uniStreamsReceived++;
            this.stats.bytesReceived += frame.byteLength;
            if (this.onStreamFrame) this.onStreamFrame(frame);
            if (this.onFrame) this.onFrame(frame, { transport: 'webtransport-unistream' });
          }
        }
      } finally {
        try { reader.releaseLock(); } catch (_) {}
      }
    }

    async sendFrame(payload) {
      const bytes = toUint8Array(payload);
      if (bytes.byteLength === 0) {
        throw new RangeError('UftWebTransportBridge: frame must not be empty');
      }
      if (bytes.byteLength > this.maxFrameBytes) {
        throw new RangeError(`UftWebTransportBridge: frame length ${bytes.byteLength} exceeds max ${this.maxFrameBytes}`);
      }
      if (!this.connected || this._closed || !this._transport) {
        throw new Error('UftWebTransportBridge: transport is not connected');
      }

      if (bytes.byteLength <= this.maxDatagramBytes && this._datagramWriter) {
        await this._datagramWriter.write(bytes);
        this.stats.datagramsSent++;
        this.stats.bytesSent += bytes.byteLength;
        return { transport: 'webtransport-datagram', bytes: bytes.byteLength };
      }

      return this.sendUniStreamFrame(bytes);
    }

    async send(payload) {
      return this.sendFrame(payload);
    }

    async sendUniStreamFrame(payload) {
      const bytes = toUint8Array(payload);
      if (bytes.byteLength === 0) {
        throw new RangeError('UftWebTransportBridge: frame must not be empty');
      }
      if (bytes.byteLength > this.maxFrameBytes) {
        throw new RangeError(`UftWebTransportBridge: frame length ${bytes.byteLength} exceeds max ${this.maxFrameBytes}`);
      }
      if (!this.connected || this._closed || !this._transport) {
        throw new Error('UftWebTransportBridge: transport is not connected');
      }
      if (typeof this._transport.createUnidirectionalStream !== 'function') {
        throw new Error('UftWebTransportBridge: createUnidirectionalStream is unavailable');
      }

      const framed = new Uint8Array(4 + bytes.byteLength);
      const dv = new DataView(framed.buffer, framed.byteOffset, 4);
      dv.setUint32(0, bytes.byteLength, false); // uint32 big-endian length prefix matching Go 0x54 framing
      framed.set(bytes, 4);

      const uni = await this._transport.createUnidirectionalStream();
      const writable =
        uni && typeof uni.getWriter === 'function'
          ? uni
          : (uni && uni.writable && typeof uni.writable.getWriter === 'function' ? uni.writable : null);
      if (!writable) {
        throw new Error('UftWebTransportBridge: unidirectional stream missing WritableStream');
      }
      const writer = writable.getWriter();
      try {
        await writer.write(framed);
        await writer.close();
      } finally {
        try { writer.releaseLock(); } catch (_) {}
      }
      this.stats.uniStreamsSent++;
      this.stats.bytesSent += bytes.byteLength;
      return {
        transport: 'webtransport-unistream',
        bytes: bytes.byteLength,
        framedBytes: framed.byteLength,
      };
    }

    async close() {
      this._closed = true;
      this.connected = false;
      this.mode = 'disconnected';
      try {
        if (this._datagramWriter) {
          await this._datagramWriter.close().catch(() => {});
        }
      } finally {
        this._datagramWriter = null;
      }
      try {
        if (this._datagramReader) {
          await this._datagramReader.cancel().catch(() => {});
        }
      } finally {
        this._datagramReader = null;
      }
      try {
        if (this._uniStreamReader) {
          await this._uniStreamReader.cancel().catch(() => {});
        }
      } finally {
        this._uniStreamReader = null;
      }
      if (this._transport && typeof this._transport.close === 'function') {
        try {
          this._transport.close();
        } catch (_) {}
      }
      this._transport = null;
    }
  }

  /**
   * Sub-80ms WebCodecs pipeline with:
   * - Hardware-accelerated AV1 / VP9 / HEVC / H.264 selection with `latencyMode: 'realtime'`
   *   and `scalabilityMode: 'L1T3'`
   * - Zero-stall SVC Temporal Layer Pruning (`dropTemporalLayerAbove(maxLayer)`)
   * - DoS-hardened Rate-Limited Keyframe-on-Demand PLI (`requestKeyframePLI` / `handlePLI`, 500ms floor)
   * - Mandatory IDR keyframe scheduling on PQ epoch rotation (`onPqEpochRotation`)
   * - Compact 14-byte SFrame-compatible encoded chunk framing (`packEncodedChunk` / `unpackEncodedChunk`)
   */
  class QVeilWebCodecsPipeline {
    constructor(options = {}) {
      this.width = options.width ?? 1280;
      this.height = options.height ?? 720;
      this.framerate = options.framerate ?? 30;
      this.bitrate = options.bitrate ?? 2_500_000;
      this.pliMinIntervalMs = Math.max(
        DEFAULT_PLI_MIN_INTERVAL_MS,
        options.pliMinIntervalMs ?? DEFAULT_PLI_MIN_INTERVAL_MS
      );
      this.maxTemporalLayer = options.maxTemporalLayer ?? 2; // L1T3: T0, T1, T2
      this._clock = typeof options.clock === 'function' ? options.clock : () => Date.now();

      this.transport = options.transport || null;
      this.onEncodedChunk = typeof options.onEncodedChunk === 'function' ? options.onEncodedChunk : null;
      this.onDecodedFrame = typeof options.onDecodedFrame === 'function' ? options.onDecodedFrame : null;
      this.onRequestKeyframe =
        typeof options.onRequestKeyframe === 'function' ? options.onRequestKeyframe : null;
      this.onPliSent = typeof options.onPliSent === 'function' ? options.onPliSent : null;
      this.onError = typeof options.onError === 'function' ? options.onError : null;

      this._encoder = null;
      this._decoder = null;
      this._selectedCodec = null;
      this._forceNextKeyframe = false;
      this._forceEpochRotation = false;
      this._currentEpoch = options.epoch ?? 0;
      this._lastPliAcceptedAt = -Infinity;
      this._lastPliSentAt = -Infinity;

      this.stats = {
        encodedFrames: 0,
        decodedFrames: 0,
        droppedTemporalFrames: 0,
        pliRequestsReceived: 0,
        pliAccepted: 0,
        pliRateLimited: 0,
        pliRequestsSent: 0,
        epochKeyframes: 0,
      };
    }

    static packEncodedChunk(chunk) {
      return packEncodedChunk(chunk);
    }

    static unpackEncodedChunk(buffer) {
      return unpackEncodedChunk(buffer);
    }

    packEncodedChunk(chunk) {
      return packEncodedChunk(chunk);
    }

    unpackEncodedChunk(buffer) {
      return unpackEncodedChunk(buffer);
    }

    /**
     * Selects the highest-priority supported realtime WebCodecs video codec:
     * AV1 (L1T3) -> VP9 (L1T3) -> HEVC (L1T3) -> H.264 (realtime).
     */
    async selectSupportedCodec(overrides = {}) {
      if (typeof globalThis.VideoEncoder !== 'function') {
        return null;
      }
      const width = overrides.width ?? this.width;
      const height = overrides.height ?? this.height;
      const bitrate = overrides.bitrate ?? this.bitrate;
      const framerate = overrides.framerate ?? this.framerate;

      for (const profile of CODEC_PREFERENCE_LIST) {
        const candidate = {
          codec: profile.codec,
          width,
          height,
          bitrate,
          framerate,
          latencyMode: profile.latencyMode,
          bitrateMode: 'variable',
        };
        if (profile.scalabilityMode) {
          candidate.scalabilityMode = profile.scalabilityMode;
        }
        try {
          const support = await globalThis.VideoEncoder.isConfigSupported(candidate);
          if (support && support.supported) {
            return { name: profile.name, config: support.config || candidate };
          }
        } catch (_) {
          // try fallback without scalabilityMode if codec rejected L1T3
          if (candidate.scalabilityMode) {
            const noSvc = Object.assign({}, candidate);
            delete noSvc.scalabilityMode;
            try {
              const support = await globalThis.VideoEncoder.isConfigSupported(noSvc);
              if (support && support.supported) {
                return { name: profile.name, config: support.config || noSvc };
              }
            } catch (_) {
              // continue to next codec
            }
          }
        }
      }
      return null;
    }

    async initEncoder(overrides = {}) {
      if (typeof globalThis.VideoEncoder !== 'function') {
        return { supported: false, codec: null };
      }
      const selected = await this.selectSupportedCodec(overrides);
      if (!selected) {
        return { supported: false, codec: null };
      }

      this._selectedCodec = selected;
      this._encoder = new globalThis.VideoEncoder({
        output: (chunk, metadata) => {
          const data = new Uint8Array(chunk.byteLength);
          chunk.copyTo(data);
          const svcLayer =
            metadata && metadata.svc && Number.isInteger(metadata.svc.temporalLayerId)
              ? metadata.svc.temporalLayerId
              : 0;
          const isKeyframe = chunk.type === 'key';
          const packed = packEncodedChunk({
            data,
            isKeyframe,
            svcLayer,
            timestampUs: chunk.timestamp,
            epochRotation: isKeyframe && this._forceEpochRotation,
          });
          if (isKeyframe) {
            this._forceEpochRotation = false;
          }
          this.stats.encodedFrames++;
          if (this.shouldForwardChunk({ isKeyframe, svcLayer })) {
            if (this.onEncodedChunk) {
              this.onEncodedChunk(packed, { isKeyframe, svcLayer, timestampUs: chunk.timestamp, metadata });
            }
          }
        },
        error: (err) => {
          if (this.onError) this.onError(err);
        },
      });

      this._encoder.configure(selected.config);
      return { supported: true, codec: selected.name, config: selected.config };
    }

    async initDecoder(decoderConfig) {
      if (typeof globalThis.VideoDecoder !== 'function') {
        return { supported: false };
      }
      this._decoder = new globalThis.VideoDecoder({
        output: (frame) => {
          this.stats.decodedFrames++;
          if (this.onDecodedFrame) {
            this.onDecodedFrame(frame);
          } else if (frame && typeof frame.close === 'function') {
            frame.close();
          }
        },
        error: (err) => {
          if (this.onError) this.onError(err);
        },
      });
      this._decoder.configure(decoderConfig);
      return { supported: true, config: decoderConfig };
    }

    /**
     * Dynamically prunes SVC temporal enhancement layers above `maxLayer` with 0ms stall.
     * For L1T3:
     *   - maxLayer = 2: keep T0 + T1 + T2 (full framerate)
     *   - maxLayer = 1: drop T2, keep T0 + T1 (half framerate)
     *   - maxLayer = 0: drop T1 + T2, keep T0 base layer only (quarter framerate, zero stall)
     */
    dropTemporalLayerAbove(maxLayer) {
      if (maxLayer === null || maxLayer === undefined || maxLayer === Infinity) {
        this.maxTemporalLayer = 7;
        return this.maxTemporalLayer;
      }
      if (!Number.isInteger(maxLayer) || maxLayer < 0 || maxLayer > 7) {
        throw new RangeError(`maxLayer must be an integer 0..7, got ${maxLayer}`);
      }
      this.maxTemporalLayer = maxLayer;
      return this.maxTemporalLayer;
    }

    /**
     * Evaluates whether an encoded chunk (unpacked object or packed Uint8Array)
     * passes the active SVC temporal layer pruning threshold.
     */
    shouldForwardChunk(chunkOrBytes) {
      let isKeyframe;
      let svcLayer;

      if (chunkOrBytes instanceof Uint8Array || ArrayBuffer.isView(chunkOrBytes) || chunkOrBytes instanceof ArrayBuffer) {
        const bytes = toUint8Array(chunkOrBytes);
        if (bytes.byteLength < CHUNK_HEADER_BYTES || bytes[0] !== CHUNK_MAGIC) {
          return false;
        }
        const flags = bytes[1];
        isKeyframe = (flags & FLAG_KEYFRAME) !== 0;
        svcLayer = (flags & FLAG_SVC_LAYER_MASK) >> FLAG_SVC_LAYER_SHIFT;
      } else if (chunkOrBytes && typeof chunkOrBytes === 'object') {
        isKeyframe = Boolean(
          chunkOrBytes.isKeyframe !== undefined
            ? chunkOrBytes.isKeyframe
            : chunkOrBytes.type === 'key'
        );
        svcLayer = Number(
          chunkOrBytes.svcLayer !== undefined
            ? chunkOrBytes.svcLayer
            : chunkOrBytes.temporalLayer !== undefined
              ? chunkOrBytes.temporalLayer
              : 0
        );
      } else {
        return false;
      }

      // Base-layer keyframes are always preserved
      if (isKeyframe && svcLayer === 0) {
        return true;
      }

      if (svcLayer > this.maxTemporalLayer) {
        this.stats.droppedTemporalFrames++;
        return false;
      }
      return true;
    }

    filterChunks(chunks) {
      const kept = [];
      for (let i = 0; i < chunks.length; i++) {
        if (this.shouldForwardChunk(chunks[i])) {
          kept.push(chunks[i]);
        }
      }
      return kept;
    }

    /**
     * Receiver-side rate-limited Picture Loss Indication (PLI) request.
     * Capped to at most 1 PLI every `pliMinIntervalMs` (500ms).
     */
    requestKeyframePLI(reason = 'packet-loss') {
      const now = this._clock();
      const elapsed = now - this._lastPliSentAt;
      if (elapsed < this.pliMinIntervalMs) {
        return {
          sent: false,
          rateLimited: true,
          retryAfterMs: Math.ceil(this.pliMinIntervalMs - elapsed),
        };
      }
      this._lastPliSentAt = now;
      this.stats.pliRequestsSent++;
      const event = { type: 'pli', reason, timestampMs: now };
      if (this.onPliSent) {
        this.onPliSent(event);
      }
      return { sent: true, rateLimited: false, timestampMs: now, reason };
    }

    /**
     * Sender-side rate-limited PLI handler.
     * Prevents PLI-flood DoS by allowing at most 1 keyframe trigger per 500ms.
     */
    handlePLI(reason = 'peer-pli') {
      this.stats.pliRequestsReceived++;
      const now = this._clock();
      const elapsed = now - this._lastPliAcceptedAt;
      if (elapsed < this.pliMinIntervalMs) {
        this.stats.pliRateLimited++;
        return {
          accepted: false,
          keyframeScheduled: false,
          rateLimited: true,
          retryAfterMs: Math.ceil(this.pliMinIntervalMs - elapsed),
        };
      }

      this._lastPliAcceptedAt = now;
      this._forceNextKeyframe = true;
      this.stats.pliAccepted++;
      if (this.onRequestKeyframe) {
        this.onRequestKeyframe({ reason, timestampMs: now, mandatory: false });
      }
      return {
        accepted: true,
        keyframeScheduled: true,
        rateLimited: false,
        timestampMs: now,
      };
    }

    /**
     * Schedules a mandatory IDR keyframe on PQ session epoch rotation.
     * Bypasses the PLI rate limit so newly re-keyed receivers can decode immediately.
     */
    onPqEpochRotation(newEpoch) {
      this._currentEpoch = newEpoch;
      this._forceNextKeyframe = true;
      this._forceEpochRotation = true;
      this.stats.epochKeyframes++;
      const now = this._clock();
      if (this.onRequestKeyframe) {
        this.onRequestKeyframe({
          reason: 'pq-epoch-rotation',
          epoch: newEpoch,
          timestampMs: now,
          mandatory: true,
        });
      }
      return {
        keyframeScheduled: true,
        epoch: newEpoch,
        mandatory: true,
        timestampMs: now,
      };
    }

    /**
     * Consumes and resets the pending keyframe flag for the next encoded frame.
     */
    consumeKeyframeFlag() {
      const keyframe = this._forceNextKeyframe;
      const epochRotation = this._forceEpochRotation;
      this._forceNextKeyframe = false;
      this._forceEpochRotation = false;
      return { keyframe, epochRotation };
    }

    encodeFrame(videoFrame, options = {}) {
      if (!this._encoder || this._encoder.state === 'closed') {
        throw new Error('VideoEncoder is not initialized');
      }
      const { keyframe } = this.consumeKeyframeFlag();
      const keyFrame = Boolean(options.keyFrame || keyframe);
      this._encoder.encode(videoFrame, { keyFrame });
      return { keyFrame };
    }

    decodePackedChunk(packedBytes) {
      const unpacked = unpackEncodedChunk(packedBytes);
      if (!this.shouldForwardChunk(unpacked)) {
        return { decoded: false, droppedBySvc: true, svcLayer: unpacked.svcLayer };
      }
      if (this._decoder && this._decoder.state !== 'closed' && typeof globalThis.EncodedVideoChunk === 'function') {
        const chunk = new globalThis.EncodedVideoChunk({
          type: unpacked.type,
          timestamp: Number(unpacked.timestampUs),
          data: unpacked.data,
        });
        this._decoder.decode(chunk);
        return { decoded: true, droppedBySvc: false, unpacked };
      }
      return { decoded: false, droppedBySvc: false, unpacked };
    }

    async close() {
      if (this._encoder && this._encoder.state !== 'closed') {
        try {
          this._encoder.close();
        } catch (_) {
          // ignore
        }
      }
      if (this._decoder && this._decoder.state !== 'closed') {
        try {
          this._decoder.close();
        } catch (_) {
          // ignore
        }
      }
      this._encoder = null;
      this._decoder = null;
    }
  }

  return {
    CHUNK_MAGIC,
    CHUNK_HEADER_BYTES,
    FLAG_KEYFRAME,
    FLAG_SVC_LAYER_MASK,
    FLAG_SVC_LAYER_SHIFT,
    FLAG_EPOCH_ROTATION,
    DEFAULT_PLI_MIN_INTERVAL_MS,
    DEFAULT_MAX_DATAGRAM_BYTES,
    DEFAULT_UFT_DISCOVERY_ENDPOINT,
    UFT_MAX_DATAGRAM_BYTES,
    UFT_MAX_STREAM_FRAME_BYTES,
    CODEC_PREFERENCE_LIST,
    packEncodedChunk,
    unpackEncodedChunk,
    parseSha256HexToBytes,
    normalizeServerCertificateHashes,
    discoverUftWebTransportRelays,
    QVeilWebTransportBridge,
    UftWebTransportBridge,
    QVeilWebCodecsPipeline,
  };
});
