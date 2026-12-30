(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.QVeilLivestream = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const FRAME_MAGIC = 0x56; // 'V'
  const HEADER_BYTES = 21; // [1B 0x56][4B BE epoch][4B BE frameSeq][12B IV]
  const GCM_TAG_BYTES = 16;
  const DEFAULT_EPOCH_ROTATION_MS = 5 * 60 * 1000; // 5 minutes
  const DEFAULT_TIMESLICE_MS = 300; // 250ms-500ms low-latency MediaRecorder chunks
  const HKDF_SALT = new TextEncoder().encode('qveil-pq-livestream-salt-v1');

  const subtle = () => globalThis.crypto.subtle;
  const encUtf8 = (s) => new TextEncoder().encode(s);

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
   * Derives a per-epoch 256-bit AES-GCM media key + 4-byte IV prefix
   * from the PQ session raw key using WebCrypto HKDF-SHA-256.
   * Info string: "qveil-pq-livestream-v1:epoch:" + epoch
   *
   * @param {Uint8Array|ArrayBuffer} pqSessionRawKey
   * @param {number} epoch
   * @returns {Promise<{ mediaKey: CryptoKey, ivPrefix: Uint8Array, epoch: number }>}
   */
  async function deriveMediaEpochKey(pqSessionRawKey, epoch) {
    const raw = toUint8Array(pqSessionRawKey);
    if (raw.length < 16) {
      throw new Error('pqSessionRawKey must be at least 16 bytes');
    }
    if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffffffff) {
      throw new RangeError('epoch must be a uint32 integer');
    }
    const baseKey = await subtle().importKey('raw', raw, 'HKDF', false, ['deriveBits']);
    const info = encUtf8('qveil-pq-livestream-v1:epoch:' + epoch);
    const derived = new Uint8Array(
      await subtle().deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info },
        baseKey,
        36 * 8 // 32B AES-256 key + 4B IV prefix
      )
    );
    const keyMaterial = derived.slice(0, 32);
    const ivPrefix = derived.slice(32, 36);
    const mediaKey = await subtle().importKey(
      'raw',
      keyMaterial,
      { name: 'AES-GCM' },
      false,
      ['encrypt', 'decrypt']
    );
    keyMaterial.fill(0);
    return { mediaKey, ivPrefix, epoch };
  }

  /**
   * Peeks the unauthenticated header of a media frame (magic, epoch, frameSeq).
   * Always pass the frame through decryptMediaFrame before trusting any bytes.
   */
  function peekMediaFrameHeader(frameBytes) {
    const buf = toUint8Array(frameBytes);
    if (buf.length < HEADER_BYTES + GCM_TAG_BYTES) {
      throw new Error('Media frame too short');
    }
    if (buf[0] !== FRAME_MAGIC) {
      throw new Error('Invalid media frame magic');
    }
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    return {
      magic: buf[0],
      epoch: dv.getUint32(1, false),
      frameSeq: dv.getUint32(5, false),
    };
  }

  /**
   * Encrypts a single live media frame with AES-256-GCM.
   * Wire format: [1B magic 0x56 ('V')][4B BE epoch][4B BE frameSeq][12B IV][AES-256-GCM ciphertext+tag]
   * AAD = [1B 0x56][4B BE epoch][4B BE frameSeq]
   * IV  = [4B ivPrefix][4B BE epoch][4B BE frameSeq]
   *
   * @param {CryptoKey} mediaKey
   * @param {Uint8Array} ivPrefix
   * @param {number} epoch
   * @param {number} frameSeq
   * @param {Uint8Array|ArrayBuffer} plainBytes
   * @returns {Promise<Uint8Array>}
   */
  async function encryptMediaFrame(mediaKey, ivPrefix, epoch, frameSeq, plainBytes) {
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
    const pt = toUint8Array(plainBytes);

    const aad = new Uint8Array(9);
    aad[0] = FRAME_MAGIC;
    const aadDv = new DataView(aad.buffer);
    aadDv.setUint32(1, epoch, false);
    aadDv.setUint32(5, frameSeq, false);

    const iv = new Uint8Array(12);
    iv.set(prefix, 0);
    const ivDv = new DataView(iv.buffer);
    ivDv.setUint32(4, epoch, false);
    ivDv.setUint32(8, frameSeq, false);

    const ct = new Uint8Array(
      await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: aad }, mediaKey, pt)
    );

    const frame = new Uint8Array(HEADER_BYTES + ct.length);
    frame.set(aad, 0);
    frame.set(iv, 9);
    frame.set(ct, HEADER_BYTES);
    return frame;
  }

  /**
   * Decrypts and authenticates a single live media frame (fail-closed on any tamper or epoch mismatch).
   *
   * @param {CryptoKey} mediaKey
   * @param {Uint8Array} ivPrefix
   * @param {Uint8Array|ArrayBuffer} frameBytes
   * @param {number} [expectedEpoch]
   * @returns {Promise<{ epoch: number, frameSeq: number, plainBytes: Uint8Array }>}
   */
  async function decryptMediaFrame(mediaKey, ivPrefix, frameBytes, expectedEpoch) {
    const prefix = toUint8Array(ivPrefix);
    if (prefix.length !== 4) {
      throw new Error('ivPrefix must be exactly 4 bytes');
    }
    const frame = toUint8Array(frameBytes);
    if (frame.length < HEADER_BYTES + GCM_TAG_BYTES) {
      throw new Error('Invalid media frame: truncated');
    }
    if (frame[0] !== FRAME_MAGIC) {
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

    const aad = frame.subarray(0, 9);
    const ct = frame.subarray(HEADER_BYTES);
    const pt = new Uint8Array(
      await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: aad }, mediaKey, ct)
    );
    return { epoch, frameSeq, plainBytes: pt };
  }

  function getMediaSourceCtor() {
    return globalThis.MediaSource || globalThis.ManagedMediaSource || null;
  }

  function pickRecorderMimeType(mode) {
    if (typeof MediaRecorder === 'undefined' || typeof MediaRecorder.isTypeSupported !== 'function') {
      return mode === 'audio' ? 'audio/webm;codecs=opus' : 'video/webm;codecs=vp8,opus';
    }
    const MS = getMediaSourceCtor();
    const msSupports = (mime) => !MS || typeof MS.isTypeSupported !== 'function' || MS.isTypeSupported(mime);
    const candidates = mode === 'audio'
      ? [
          'audio/mp4;codecs="mp4a.40.2"',
          'audio/mp4',
          'audio/webm;codecs=opus',
          'audio/webm',
        ]
      : [
          'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
          'video/mp4;codecs=avc1,mp4a',
          'video/webm;codecs=vp8,opus',
          'video/webm;codecs=vp9,opus',
          'video/webm;codecs=h264,opus',
          'video/webm',
          'video/mp4',
        ];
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
    let variants = [];
    if (lower.startsWith('video/mp4')) {
      variants = [
        'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
        'video/mp4;codecs=avc1,mp4a',
        'video/mp4',
      ];
    } else if (lower.startsWith('audio/mp4')) {
      variants = ['audio/mp4;codecs="mp4a.40.2"', 'audio/mp4'];
    } else if (lower.startsWith('video/webm')) {
      variants = [
        'video/webm;codecs=vp8,opus',
        'video/webm;codecs=vp9,opus',
        'video/webm',
      ];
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
      this.onStats = typeof onStats === 'function' ? onStats : () => {};
      this.onEvent = typeof onEvent === 'function' ? onEvent : () => {};
      this.onError = typeof onError === 'function'
        ? onError
        : (msg) => this.onEvent({ type: 'error', message: typeof msg === 'string' ? msg : (msg && msg.message ? msg.message : String(msg)) });
      this.onDecryptedFrame = typeof onDecryptedFrame === 'function' ? onDecryptedFrame : null;

      this.state = 'idle'; // 'idle' | 'broadcasting' | 'watching'
      this.mode = null; // 'camera' | 'screen' | 'audio'
      this.streamId = null;
      this.mimeType = null;
      this.muted = false;

      // TX state
      this.txEpoch = 0;
      this.txFrameSeq = 0;
      this._txKeyEntry = null;
      this._localStream = null;
      this._recorder = null;
      this._epochTimer = null;
      this._sendQueue = Promise.resolve();

      // RX state
      this.rxStreamId = null;
      this.rxEpoch = 0;
      this.rxMimeType = null;
      this._rxEpochKeys = new Map();
      this._mediaSource = null;
      this._sourceBuffer = null;
      this._mediaSourceUrl = null;
      this._appendQueue = [];
      this._initSegment = null;
      this._initAppended = false;
      this._rxHighestSeq = -1;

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

    _emitStats(extra = {}) {
      const { kbps, chunksPerSec } = this._computeRates();
      const activeEpoch = this.state === 'watching' ? this.rxEpoch : this.txEpoch;
      this.onStats({
        state: this.state,
        mode: this.mode,
        epoch: activeEpoch,
        kbps,
        chunksPerSec,
        fps: chunksPerSec,
        framesSent: this._framesSent,
        framesReceived: this._framesReceived,
        bytesTotal: this._bytesTotal,
        transport: (this.roomClient && this.roomClient.transport) || 'relay',
        muted: this.muted,
        streamId: this.state === 'watching' ? this.rxStreamId : this.streamId,
        ...extra,
      });
    }

    _startStatsTimer() {
      if (this._statsTimer) return;
      this._statsTimer = setInterval(() => {
        if (this.state === 'idle') {
          this._stopStatsTimer();
          return;
        }
        this._emitStats();
      }, 1000);
    }

    _stopStatsTimer() {
      if (this._statsTimer) {
        clearInterval(this._statsTimer);
        this._statsTimer = null;
      }
    }

    async _ensureTxEpochKey(epoch) {
      if (this._txKeyEntry && this._txKeyEntry.epoch === epoch) {
        return this._txKeyEntry;
      }
      this._txKeyEntry = await deriveMediaEpochKey(this._getSessionRawKey(), epoch);
      return this._txKeyEntry;
    }

    async _getRxEpochKey(epoch) {
      let entry = this._rxEpochKeys.get(epoch);
      if (!entry) {
        entry = await deriveMediaEpochKey(this._getSessionRawKey(), epoch);
        this._rxEpochKeys.set(epoch, entry);
        // Evict stale epoch keys more than 2 epochs behind for forward secrecy
        for (const k of this._rxEpochKeys.keys()) {
          if (k < epoch - 2) {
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
      if (this.state !== 'broadcasting') {
        this.txEpoch += 1;
        this._txKeyEntry = await deriveMediaEpochKey(this._getSessionRawKey(), this.txEpoch);
        this._emitStats();
        return this.txEpoch;
      }
      this.txEpoch += 1;
      this._txKeyEntry = await deriveMediaEpochKey(this._getSessionRawKey(), this.txEpoch);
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
     * Encrypts and sends a single live media chunk over the room's PQ binary pipeline.
     * Used by MediaRecorder.ondataavailable and directly callable for testing.
     */
    async sendLiveChunk(plainBytes, { isInit = null, mimeType = null, mode = null } = {}) {
      if (!this.roomClient || this.roomClient.state !== 'connected') {
        throw new Error('Room client is not connected');
      }
      if (!this.streamId) {
        this.streamId = 'ls-' + randomHex(6);
      }
      if (this.state === 'idle') {
        this.state = 'broadcasting';
      }
      const chunk = toUint8Array(plainBytes);
      const seq = this.txFrameSeq++;
      const epoch = this.txEpoch;
      const keyEntry = await this._ensureTxEpochKey(epoch);
      const encryptedFrame = await encryptMediaFrame(
        keyEntry.mediaKey,
        keyEntry.ivPrefix,
        epoch,
        seq,
        chunk
      );
      const meta = {
        type: 'live_media',
        streamId: this.streamId,
        mimeType: mimeType || this.mimeType || 'video/webm;codecs=vp8,opus',
        mode: mode || this.mode || 'camera',
        epoch,
        seq,
        isInit: isInit !== null ? Boolean(isInit) : seq === 0,
      };
      await this.roomClient.sendBinaryEncrypted(meta, encryptedFrame);
      this._framesSent += 1;
      this._recordTraffic(encryptedFrame.length);
      this._emitStats();
      return { meta, encryptedFrame };
    }

    async startCamera() {
      return this.startBroadcast('camera');
    }

    async startScreen() {
      return this.startBroadcast('screen');
    }

    async startAudio() {
      return this.startBroadcast('audio');
    }

    async startBroadcast(mode = 'camera') {
      if (!this.roomClient || this.roomClient.state !== 'connected') {
        throw new Error('Connect to a PQ room before starting a livestream');
      }
      if (this.state !== 'idle') {
        await this.stop();
      }
      if (typeof navigator === 'undefined' || !navigator.mediaDevices) {
        throw new Error('MediaDevices API is not available in this browser');
      }

      let stream;
      if (mode === 'screen') {
        if (typeof navigator.mediaDevices.getDisplayMedia !== 'function') {
          throw new Error('Screen sharing (getDisplayMedia) is not supported in this browser');
        }
        stream = await navigator.mediaDevices.getDisplayMedia({
          video: { frameRate: { ideal: 30, max: 30 } },
          audio: true,
        });
      } else if (mode === 'audio') {
        stream = await navigator.mediaDevices.getUserMedia({
          video: false,
          audio: { echoCancellation: true, noiseSuppression: true },
        });
      } else {
        stream = await navigator.mediaDevices.getUserMedia({
          video: { width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30 } },
          audio: { echoCancellation: true, noiseSuppression: true },
        });
      }

      this._localStream = stream;
      this.mode = mode;
      this.streamId = 'ls-' + randomHex(6);
      this.mimeType = pickRecorderMimeType(mode);
      this.txEpoch = 0;
      this.txFrameSeq = 0;
      this.muted = false;
      this._framesSent = 0;
      this._bytesTotal = 0;
      this._statSamples = [];
      this.state = 'broadcasting';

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
          if (this.state === 'broadcasting' && this._localStream === stream) {
            this.stop().catch(() => {});
          }
        };
      }

      const recOptions = {};
      if (this.mimeType) recOptions.mimeType = this.mimeType;
      if (mode !== 'audio') recOptions.videoBitsPerSecond = 1200000;
      recOptions.audioBitsPerSecond = 96000;

      const recorder = new MediaRecorder(stream, recOptions);
      this._recorder = recorder;
      if (!this.mimeType && recorder.mimeType) {
        this.mimeType = recorder.mimeType;
      }

      recorder.ondataavailable = (ev) => {
        if (!ev.data || ev.data.size === 0 || this.state !== 'broadcasting') return;
        const blob = ev.data;
        this._sendQueue = this._sendQueue
          .then(async () => {
            if (this.state !== 'broadcasting') return;
            const buf = new Uint8Array(await blob.arrayBuffer());
            if (buf.length === 0) return;
            await this.sendLiveChunk(buf);
          })
          .catch((err) => {
            this.onEvent({ type: 'error', message: err && err.message ? err.message : String(err) });
          });
      };

      recorder.start(this.timesliceMs);

      if (this.epochRotationMs > 0) {
        this._epochTimer = setInterval(() => {
          if (this.state === 'broadcasting') {
            this.ratchetNow().catch(() => {});
          }
        }, this.epochRotationMs);
      }

      this._startStatsTimer();
      this.onEvent({ type: 'started', mode, streamId: this.streamId, mimeType: this.mimeType, epoch: this.txEpoch });
      this._emitStats();
      return { streamId: this.streamId, mimeType: this.mimeType, mode };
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

    _teardownMediaSource() {
      this._appendQueue = [];
      this._initSegment = null;
      this._initAppended = false;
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
        try {
          this.remoteVideoEl.pause();
          this.remoteVideoEl.removeAttribute('src');
          this.remoteVideoEl.load();
        } catch (_e) {}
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

      // Trim buffered media > 15s behind live edge to keep memory bounded
      try {
        if (sb.buffered && sb.buffered.length > 0 && this.remoteVideoEl) {
          const start = sb.buffered.start(0);
          const cur = this.remoteVideoEl.currentTime || 0;
          if (cur - start > 15) {
            sb.remove(start, cur - 5);
            return;
          }
        }
      } catch (_e) {}

      const nextChunk = this._appendQueue.shift();
      try {
        sb.appendBuffer(nextChunk);
        if (this._initSegment && nextChunk === this._initSegment) {
          this._initAppended = true;
        }
      } catch (err) {
        if (err && err.name === 'QuotaExceededError') {
          this._appendQueue.unshift(nextChunk);
          try {
            if (sb.buffered && sb.buffered.length > 0) {
              const start = sb.buffered.start(0);
              const end = sb.buffered.end(0);
              if (end - start > 2) {
                sb.remove(start, end - 1);
              }
            }
          } catch (_e2) {}
        } else {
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
      const isNewStream = this.rxStreamId !== meta.streamId || this.state !== 'watching';
      const maxAllowedEpoch = isNewStream ? 16 : this.rxEpoch + 16;
      if (epoch > maxAllowedEpoch) {
        throw new Error(`Live media epoch jump rejected: ${epoch} > ${maxAllowedEpoch}`);
      }
      const keyEntry = await this._getRxEpochKey(epoch);
      // Fail-closed AES-256-GCM decryption + AAD/epoch verification
      const decrypted = await decryptMediaFrame(
        keyEntry.mediaKey,
        keyEntry.ivPrefix,
        encryptedFrameBytes,
        epoch
      );

      if (isNewStream) {
        this.rxStreamId = meta.streamId;
        this.rxEpoch = epoch;
        this.rxMimeType = meta.mimeType || 'video/webm;codecs=vp8,opus';
        this.mode = meta.mode || 'camera';
        this._rxHighestSeq = -1;
        this._framesReceived = 0;
        this._bytesTotal = 0;
        this._statSamples = [];
        this.state = 'watching';
        this._initRemoteMediaSource(this.rxMimeType);
        this._startStatsTimer();
        this.onEvent({ type: 'watching', streamId: this.rxStreamId, mode: this.mode, epoch });
      }

      if (epoch > this.rxEpoch) {
        this.onEvent({ type: 'rx_ratchet', epoch, message: `Peer ratcheted PQ media key to Epoch #${epoch + 1}` });
      }
      this.rxEpoch = Math.max(this.rxEpoch, epoch);
      if (decrypted.frameSeq > this._rxHighestSeq) {
        this._rxHighestSeq = decrypted.frameSeq;
      }
      this._framesReceived += 1;
      this._recordTraffic(encryptedFrameBytes.length);

      const isInit = Boolean(meta.isInit) || decrypted.frameSeq === 0;
      if (isInit) {
        this._initSegment = decrypted.plainBytes;
        this._initAppended = false;
      }

      if (this.remoteVideoEl && getMediaSourceCtor()) {
        this._appendQueue.push(decrypted.plainBytes);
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
          plainBytes: decrypted.plainBytes,
        });
      }

      this._emitStats();
      return decrypted;
    }

    /**
     * Handles incoming JSON control messages (`live_stop`, `live_ratchet`).
     */
    async handleControlMessage(msg) {
      if (!msg || typeof msg !== 'object') return;
      if (msg.type === 'live_stop') {
        if (!msg.streamId || msg.streamId === this.rxStreamId) {
          this._teardownMediaSource();
          this._stopStatsTimer();
          this.rxStreamId = null;
          this.rxEpoch = 0;
          this.rxMimeType = null;
          this._rxEpochKeys.clear();
          if (this.state === 'watching') {
            this.state = 'idle';
            this.mode = null;
          }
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
      const wasBroadcasting = this.state === 'broadcasting';
      const stoppedStreamId = this.streamId;

      if (this._epochTimer) {
        clearInterval(this._epochTimer);
        this._epochTimer = null;
      }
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
      this._rxEpochKeys.clear();
      this.state = 'idle';
      this.mode = null;
      this.streamId = null;
      this.rxStreamId = null;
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
    HEADER_BYTES,
    DEFAULT_EPOCH_ROTATION_MS,
    deriveMediaEpochKey,
    peekMediaFrameHeader,
    encryptMediaFrame,
    decryptMediaFrame,
    pickRecorderMimeType,
    QVeilLivestreamController,
  };
});
