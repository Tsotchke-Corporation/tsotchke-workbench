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
  const DC_FRAG_MAX_INFLIGHT = 16;
  const DC_FRAG_MAX_TOTAL_BYTES = 8 * 1024 * 1024;
  const DC_FRAG_MAX_SLICES = 70;
  const DC_FRAG_TTL_MS = 30 * 1000;
  const REPLAY_WINDOW_BITS = 1024;
  const REPLAY_WINDOW_BIG = 1024n;
  const REPLAY_WINDOW_MASK = (1n << 1024n) - 1n;

  const subtle = () => globalThis.crypto.subtle;
  const encUtf8 = (s) => new TextEncoder().encode(s);
  const decUtf8 = (u) => new TextDecoder().decode(u);
  const toHex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');
  const fromHex = (hex) => {
    if (typeof hex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(hex)) {
      throw new Error('broadcastKeyHex must be a 64-character (32-byte) hex string');
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  };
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
      const shared = x25519ScalarMult(priv._rawX25519Secret, pubRaw);
      let diff = 0;
      for (let i = 0; i < shared.length; i++) diff |= shared[i];
      if (diff === 0) {
        throw new Error('X25519 low-order point rejected');
      }
      return shared;
    }
    const rk = await subtle().importKey('raw', pubRaw, { name: 'X25519' }, false, []);
    return new Uint8Array(await subtle().deriveBits({ name: 'X25519', public: rk }, priv, 256));
  }

  function scrubIceCandidate(candidateStr, privacyMode = 'strict') {
    if (typeof candidateStr !== 'string' || candidateStr.length === 0) return null;
    const mode = privacyMode === 'direct' ? 'direct' : 'strict';
    if (mode === 'direct') return candidateStr;
    if (/\btyp\s+(host|srflx|prflx)\b/i.test(candidateStr)) return null;
    if (!/\btyp\s+relay\b/i.test(candidateStr)) return null;
    return candidateStr;
  }

  /**
   * Two-device live Q-Veil client operating purely over a zero-knowledge opaque relay
   * (`POST /api/qveil/relay` + `GET /api/qveil/poll`).
   */
  class QVeilRoomClient {
    static scrubIceCandidate(candidateStr, privacyMode = 'strict') {
      return scrubIceCandidate(candidateStr, privacyMode);
    }

    constructor({
      baseUrl = '',
      roomId,
      role,
      mode = 'p2p',
      broadcastKeyHex = '',
      joinToken = '',
      castTicket = '',
      pqc,
      pairingPin = '',
      expectedInitiatorKeyHash = '',
      iceServers,
      privacyMode = 'strict',
      reorderHoldMs = 40,
      onStatus,
      onError,
      onMessage,
      onBinaryMessage,
      onBinaryChunkMissing,
      onPeerJoined,
      onServerRestart,
      fetchTimeoutMs = 15000,
      binaryFetchConcurrency = 4,
      watchdogIntervalMs = 3000,
      sseStaleMs = 35000,
    }) {
      this.baseUrl = baseUrl;
      this.roomId = roomId;
      this.role = role; // 'initiator' | 'responder'
      this.mode = mode === 'broadcast' ? 'broadcast' : 'p2p';
      this.broadcastKeyHex = typeof broadcastKeyHex === 'string'
        ? broadcastKeyHex.trim().toLowerCase()
        : '';
      this.joinToken = typeof joinToken === 'string' ? joinToken.trim() : '';
      this.castTicket = typeof castTicket === 'string' ? castTicket.trim() : '';
      this.pqc = pqc;
      this.pairingPin = typeof pairingPin === 'string' ? pairingPin.trim() : '';
      this.expectedInitiatorKeyHash = typeof expectedInitiatorKeyHash === 'string'
        ? expectedInitiatorKeyHash.trim().toLowerCase()
        : '';
      this.privacyMode = privacyMode === 'direct' ? 'direct' : 'strict';
      this.iceServers = Array.isArray(iceServers) ? iceServers : [];
      this._reorderHoldMs = Number.isFinite(reorderHoldMs) && reorderHoldMs >= 0 ? reorderHoldMs : 40;
      this.onStatus = onStatus || (() => {});
      this.onError = typeof onError === 'function' ? onError : null;
      this.onMessage = onMessage || (() => {});
      this.onBinaryMessage = onBinaryMessage || (() => {});
      this.onBinaryChunkMissing = typeof onBinaryChunkMissing === 'function' ? onBinaryChunkMissing : null;
      this.onPeerJoined = onPeerJoined || (() => {});
      this.onServerRestart = typeof onServerRestart === 'function' ? onServerRestart : null;
      this._fetchTimeoutMs = Number.isFinite(fetchTimeoutMs) && fetchTimeoutMs >= 500 ? fetchTimeoutMs : 15000;
      this._binaryFetchConcurrency = Number.isInteger(binaryFetchConcurrency) && binaryFetchConcurrency >= 1
        ? Math.min(binaryFetchConcurrency, 8)
        : 4;
      this._watchdogIntervalMs = Number.isFinite(watchdogIntervalMs) && watchdogIntervalMs >= 0 ? watchdogIntervalMs : 3000;
      this._sseStaleMs = Number.isFinite(sseStaleMs) && sseStaleMs >= 100 ? sseStaleMs : 35000;
      this._watchdogTimer = null;
      this._lastSseActivityAt = 0;
      this._evictedSeqFloor = 0;
      this._activeBinFetches = 0;
      this._binFetchQueue = [];
      this._binDeliverQueue = [];
      this._binDeliverRunning = false;
      this._binFetchPromises = new Set();
      this.identity = null;
      this.broadcasterPinHex = '';
      this.senderId = null;
      this.peerIdHex = null;
      this.sinceSeq = 0;
      this._ackSeq = 0;
      this._serverInstanceId = null;
      this._roomTicket = null;
      this._instanceResetCount = 0;
      this._seenServerInstanceIds = new Map();
      this._lastRoomSeqResetMaxSeq = null;
      this._relayResetEpoch = 0;
      this._pendingRepollAfterReset = false;
      this.pollTimer = null;
      this._es = null;
      this._stopped = false;
      this._sseReconnectTimer = null;
      this._sseBackoffMs = 2000;
      this._seenRelaySeqs = new Set();
      this._dispatchedRelaySeqs = new Set();
      this._lastDispatchedRelaySeq = 0;
      this._pendingRelayItems = new Map();
      this._reorderTimer = null;
      this._dispatchChain = Promise.resolve();
      this._inFlightBinSeqs = new Set();
      this.state = 'idle';
      this.locked = false;
      this.transcriptHashHex = null;
      this.sas = null;
      this.mediaSessionKey = null;
      this.txKey = null;
      this.rxKey = null;
      this.txPrefix = null;
      this.rxPrefix = null;
      this.txSeq = 0;
      this.rxHighest = -1;
      this.rxBitmap = 0n;
      this._rxInFlight = new Set();
      this._sseQueue = Promise.resolve();
      this._iEphX = null;
      this._iEphKem = null;
      this._iEphHqc = null;
      this._msg1 = null;
      this._rPending = null;
      this._hs1InitiatorIdHex = null;
      this._pc = null;
      this._dc = null;
      this._p2pReady = false;
      this._rtcPendingIce = [];
      this._dcFragBuf = new Map();
      this._dcFragId = 0;
      this._dcBinFragBuf = new Map();
      this._dcBinMsgId = 0;
      this.transport = 'relay';
    }

    get _p2pOpen() {
      return Boolean(this._p2pReady && this._dc && this._dc.readyState === 'open');
    }

    _safeAckSeq() {
      if (this._inFlightBinSeqs.size === 0) return this._ackSeq;
      let minInFlight = Infinity;
      for (const s of this._inFlightBinSeqs) {
        if (s < minInFlight) minInFlight = s;
      }
      return Math.max(0, Math.min(this._ackSeq, minInFlight - 1));
    }

    getInitiatorKeyHash() {
      if (!this.identity || !this.identity.scopedIdHex) return null;
      return this.identity.scopedIdHex.slice(0, 16);
    }

    getBroadcasterPin() {
      if (this.broadcasterPinHex) return this.broadcasterPinHex;
      return this.getInitiatorKeyHash() || '';
    }

    _parseRetryAfterMs(res) {
      const raw = res && res.headers && typeof res.headers.get === 'function'
        ? res.headers.get('retry-after')
        : null;
      const parsed = raw !== null && raw !== '' ? Number(raw) : NaN;
      const sec = Number.isFinite(parsed) && parsed >= 0 ? Math.min(parsed, 10) : 1;
      return Math.round(sec * 1000);
    }

    _sendKeepalivePing() {
      return this._sendEncryptedViaRelay({ type: 'qveil_ping' });
    }

    _resetRelayTransportState({
      reason = 'server_restart',
      previousInstanceId = null,
      serverInstanceId = this._serverInstanceId,
      roomMaxSeq = 0,
      deferPoll = false,
      sendKeepalive = true,
    } = {}) {
      // Reset ONLY relay transport cursors & dedup caches.
      // NEVER reset PQ session keys (txKey, rxKey, txPrefix, rxPrefix, mediaSessionKey),
      // AEAD counters/replay windows (txSeq, rxHighest, rxBitmap, _rxInFlight),
      // handshake state (state, locked, sas, transcriptHashHex), or peer identity!
      this._relayResetEpoch += 1;
      this.sinceSeq = 0;
      this._ackSeq = 0;
      this._lastDispatchedRelaySeq = 0;
      this._seenRelaySeqs.clear();
      this._dispatchedRelaySeqs.clear();
      this._evictedSeqFloor = 0;
      this._pendingRelayItems.clear();
      this._inFlightBinSeqs.clear();
      this._binFetchQueue.length = 0;
      this._binDeliverQueue.length = 0;
      this._clearReorderTimer();

      if (this.onServerRestart) {
        try {
          this.onServerRestart({
            reason,
            previousInstanceId,
            serverInstanceId,
            roomMaxSeq,
            instanceResetCount: this._instanceResetCount,
            roomId: this.roomId,
            role: this.role,
            mode: this.mode,
          });
        } catch (_e) {}
      }

      if (this._stopped) {
        return { reset: true, pingPromise: null };
      }

      let pingPromise = null;
      if (sendKeepalive && this.state === 'connected' && this.mode === 'p2p') {
        // Re-claim participant slot on the restarted server immediately so the 2-party room re-locks.
        pingPromise = this._sendKeepalivePing().catch(() => {});
      } else if (sendKeepalive && this.state === 'awaiting_hs2' && this.role === 'initiator' && this._msg1) {
        // Re-post pending handshake initiation if server restarted while waiting for peer to join.
        pingPromise = this._post(this._msg1).catch(() => {});
      }

      const hadSse = Boolean(this._es || this._sseReconnectTimer);
      if (this._sseReconnectTimer) {
        clearTimeout(this._sseReconnectTimer);
        this._sseReconnectTimer = null;
      }
      if (this._es) {
        try { this._es.close(); } catch (_e) {}
        this._es = null;
      }
      if (hadSse && typeof EventSource === 'function') {
        this._sseBackoffMs = 2000;
        const reopenSse = () => {
          if (!this._stopped && !this._es) {
            this._startEventSource();
          }
        };
        if (pingPromise) {
          pingPromise.finally(reopenSse);
        } else {
          reopenSse();
        }
      }

      if (!deferPoll) {
        if (this._polling) {
          this._pendingRepollAfterReset = true;
        } else {
          queueMicrotask(() => {
            if (!this._stopped) {
              this._pollOnce().catch(() => {});
            }
          });
        }
      }

      return { reset: true, pingPromise };
    }

    _handleServerInstanceChange(incomingId, roomMaxSeq = null, opts = {}) {
      if (typeof incomingId !== 'string') {
        return { reset: false, pingPromise: null };
      }
      const trimmed = incomingId.trim();
      if (!/^[0-9a-f]{8,64}$/i.test(trimmed)) {
        return { reset: false, pingPromise: null };
      }
      const normalizedId = trimmed.toLowerCase();

      if (this._serverInstanceId === null) {
        this._serverInstanceId = normalizedId;
        return { reset: false, pingPromise: null };
      }

      if (normalizedId !== this._serverInstanceId) {
        const now = Date.now();
        const prevSeenAt = this._seenServerInstanceIds.get(normalizedId);
        if (typeof prevSeenAt === 'number' && (now - prevSeenAt) < 5000) {
          // Guard against flapping or stale late responses from a previous server instance.
          return { reset: false, pingPromise: null };
        }
        const previousInstanceId = this._serverInstanceId;
        this._seenServerInstanceIds.set(previousInstanceId, now);
        if (this._seenServerInstanceIds.size > 32) {
          const oldestKey = this._seenServerInstanceIds.keys().next().value;
          this._seenServerInstanceIds.delete(oldestKey);
        }
        this._serverInstanceId = normalizedId;
        this._instanceResetCount += 1;
        this._lastRoomSeqResetMaxSeq = null;
        return this._resetRelayTransportState({
          reason: 'server_restart',
          previousInstanceId,
          serverInstanceId: normalizedId,
          roomMaxSeq: Number.isInteger(roomMaxSeq) ? roomMaxSeq : 0,
          deferPoll: Boolean(opts && opts.deferPoll),
          sendKeepalive: opts && opts.sendKeepalive !== undefined ? Boolean(opts.sendKeepalive) : true,
        });
      }

      // Same serverInstanceId: detect room expiry + recreation (roomMaxSeq regressed below requested since).
      const checkSeqRegression = !(opts && opts.checkSeqRegression === false);
      const compareSince = opts && Number.isInteger(opts.requestedSince)
        ? opts.requestedSince
        : this.sinceSeq;
      if (
        checkSeqRegression &&
        this.state === 'connected' &&
        Number.isInteger(roomMaxSeq) &&
        roomMaxSeq > 0 &&
        roomMaxSeq < compareSince &&
        this._lastRoomSeqResetMaxSeq !== roomMaxSeq
      ) {
        this._lastRoomSeqResetMaxSeq = roomMaxSeq;
        return this._resetRelayTransportState({
          reason: 'room_seq_regression',
          previousInstanceId: this._serverInstanceId,
          serverInstanceId: this._serverInstanceId,
          roomMaxSeq,
          deferPoll: Boolean(opts && opts.deferPoll),
          sendKeepalive: opts && opts.sendKeepalive !== undefined ? Boolean(opts.sendKeepalive) : true,
        });
      }
      if (
        Number.isInteger(roomMaxSeq) &&
        roomMaxSeq > 0 &&
        this._lastRoomSeqResetMaxSeq !== null &&
        this.sinceSeq > this._lastRoomSeqResetMaxSeq &&
        roomMaxSeq >= this.sinceSeq
      ) {
        this._lastRoomSeqResetMaxSeq = null;
      }

      return { reset: false, pingPromise: null };
    }

    async _fetchWithTimeout(url, options = undefined, timeoutMs = this._fetchTimeoutMs) {
      const ms = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : this._fetchTimeoutMs;
      if (typeof AbortController !== 'function' || !ms) {
        return fetch(url, options);
      }
      const ctrl = new AbortController();
      const timer = setTimeout(() => {
        try { ctrl.abort(); } catch (_e) {}
      }, ms);
      if (typeof timer.unref === 'function') timer.unref();
      try {
        const opts = options ? { ...options, signal: ctrl.signal } : { signal: ctrl.signal };
        return await fetch(url, opts);
      } finally {
        clearTimeout(timer);
      }
    }

    async _readBodyWithTimeout(res, mode = 'json', timeoutMs = this._fetchTimeoutMs) {
      const readPromise = mode === 'arrayBuffer' ? res.arrayBuffer() : res.json();
      const ms = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : this._fetchTimeoutMs;
      if (!ms) return readPromise;
      let timer = null;
      try {
        return await Promise.race([
          readPromise,
          new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error(`HTTP body read timed out after ${ms}ms`)), ms);
            if (typeof timer.unref === 'function') timer.unref();
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    }

    nudgePoll({ recycleStaleSse = true } = {}) {
      if (this._stopped) return Promise.resolve();
      if (
        recycleStaleSse &&
        this._es &&
        this._lastSseActivityAt > 0 &&
        (Date.now() - this._lastSseActivityAt) > this._sseStaleMs
      ) {
        const deadEs = this._es;
        this._es = null;
        try { deadEs.close(); } catch (_e) {}
        if (!this._sseReconnectTimer) {
          this._startEventSource();
        }
      }
      return this._pollOnce().catch(() => {});
    }

    async _post(opaqueEnvelope, opts = null) {
      const maxRetries = 4;
      const bodyObj = {
        roomId: this.roomId,
        senderId: this.senderId,
        senderRole: this.role,
        opaqueEnvelope,
      };
      if (this.mode === 'broadcast' && this.role === 'initiator') {
        bodyObj.mode = 'broadcast';
      }
      if (opts && typeof opts.pin === 'string' && opts.pin.trim()) {
        bodyObj.pin = opts.pin.trim().toLowerCase();
      }
      const prePostSince = this.sinceSeq;
      let lastErr = null;
      for (let attempt = 0; attempt <= maxRetries; attempt++) {
        let retryDelayMs = 250 * (2 ** attempt);
        try {
          const reqHeaders = { 'Content-Type': 'application/json' };
          if (this._roomTicket) {
            bodyObj.roomTicket = this._roomTicket;
            reqHeaders['X-QVeil-Room-Ticket'] = this._roomTicket;
          }
          if (this.joinToken) {
            bodyObj.joinToken = this.joinToken;
            reqHeaders['X-QVeil-Join-Token'] = this.joinToken;
          }
          if (this.castTicket) {
            reqHeaders['X-QVeil-Cast-Ticket'] = this.castTicket;
          }
          const ack = this._safeAckSeq();
          if (ack > 2 && !(this.mode === 'broadcast' && this.role === 'responder')) {
            bodyObj.ackSeq = ack;
            if (this._serverInstanceId) bodyObj.instanceId = this._serverInstanceId;
          }
          const res = await this._fetchWithTimeout(`${this.baseUrl}/api/qveil/relay`, {
            method: 'POST',
            headers: reqHeaders,
            body: JSON.stringify(bodyObj),
          }, this._fetchTimeoutMs);
          if (res.ok) {
            const data = await this._readBodyWithTimeout(res, 'json', this._fetchTimeoutMs);
            if (data && typeof data === 'object' && typeof data.roomTicket === 'string' && data.roomTicket.trim()) {
              this._roomTicket = data.roomTicket.trim();
            }
            if (data && typeof data === 'object' && typeof data.serverInstanceId === 'string') {
              const roomRecreatedOnSameServer = (
                this.state === 'connected' &&
                data.seq === 1 &&
                prePostSince > 1
              );
              this._handleServerInstanceChange(
                data.serverInstanceId,
                roomRecreatedOnSameServer ? 1 : null,
                {
                  sendKeepalive: false,
                  checkSeqRegression: roomRecreatedOnSameServer,
                  requestedSince: prePostSince,
                }
              );
            }
            return data;
          }
          let detail = '';
          try {
            const errBody = await this._readBodyWithTimeout(res, 'json', 5000);
            if (errBody && errBody.error) detail = ` (${errBody.error})`;
          } catch (_e) {}
          const err = new Error(`Relay POST failed: HTTP ${res.status}${detail}`);
          err.status = res.status;
          if (res.status === 429) {
            retryDelayMs = this._parseRetryAfterMs(res);
            lastErr = err;
          } else if (res.status >= 400 && res.status < 500) {
            // Never retry client errors (400, 403, 413, etc.)
            throw err;
          } else {
            lastErr = err;
          }
        } catch (err) {
          if (err && typeof err.status === 'number' && err.status >= 400 && err.status < 500 && err.status !== 429) {
            throw err;
          }
          lastErr = err;
        }
        if (attempt < maxRetries) {
          await new Promise((r) => setTimeout(r, retryDelayMs));
        }
      }
      throw lastErr;
    }

    async _postBinary(frameBytes, opts = null) {
      const maxRetries = 4;
      const baseBinUrl = `${this.baseUrl}/api/qveil/relay-bin?roomId=${encodeURIComponent(this.roomId)}&senderId=${encodeURIComponent(this.senderId || '')}&senderRole=${encodeURIComponent(this.role)}` +
        (this.mode === 'broadcast' && this.role === 'initiator' ? '&mode=broadcast' : '') +
        (opts && typeof opts.pin === 'string' && opts.pin.trim() ? `&pin=${encodeURIComponent(opts.pin.trim().toLowerCase())}` : '');
      const prePostSince = this.sinceSeq;
      let lastErr = null;
      const binTimeoutMs = Math.max(this._fetchTimeoutMs, 25000);
      for (let attempt = 0; attempt <= maxRetries; attempt++) {
        let retryDelayMs = 250 * (2 ** attempt);
        try {
          let url = baseBinUrl;
          const ack = this._safeAckSeq();
          if (ack > 2 && !(this.mode === 'broadcast' && this.role === 'responder')) {
            url += `&ackSeq=${ack}`;
            if (this._serverInstanceId) url += `&instanceId=${encodeURIComponent(this._serverInstanceId)}`;
          }
          const reqHeaders = { 'Content-Type': 'application/octet-stream' };
          if (this._roomTicket) {
            reqHeaders['X-QVeil-Room-Ticket'] = this._roomTicket;
          }
          if (this.joinToken) {
            reqHeaders['X-QVeil-Join-Token'] = this.joinToken;
          }
          if (this.castTicket) {
            reqHeaders['X-QVeil-Cast-Ticket'] = this.castTicket;
          }
          const res = await this._fetchWithTimeout(url, {
            method: 'POST',
            headers: reqHeaders,
            body: frameBytes,
          }, binTimeoutMs);
          if (res.ok) {
            const data = await this._readBodyWithTimeout(res, 'json', this._fetchTimeoutMs);
            if (data && typeof data === 'object' && typeof data.roomTicket === 'string' && data.roomTicket.trim()) {
              this._roomTicket = data.roomTicket.trim();
            }
            if (data && typeof data === 'object' && typeof data.serverInstanceId === 'string') {
              const roomRecreatedOnSameServer = (
                this.state === 'connected' &&
                data.seq === 1 &&
                prePostSince > 1
              );
              this._handleServerInstanceChange(
                data.serverInstanceId,
                roomRecreatedOnSameServer ? 1 : null,
                {
                  sendKeepalive: false,
                  checkSeqRegression: roomRecreatedOnSameServer,
                  requestedSince: prePostSince,
                }
              );
            }
            return data;
          }
          let detail = '';
          try {
            const errBody = await this._readBodyWithTimeout(res, 'json', 5000);
            if (errBody && errBody.error) detail = ` (${errBody.error})`;
          } catch (_e) {}
          const err = new Error(`Binary relay POST failed: HTTP ${res.status}${detail}`);
          err.status = res.status;
          if (res.status === 429) {
            retryDelayMs = this._parseRetryAfterMs(res);
            lastErr = err;
          } else if (res.status >= 400 && res.status < 500) {
            throw err;
          } else {
            lastErr = err;
          }
        } catch (err) {
          if (err && typeof err.status === 'number' && err.status >= 400 && err.status < 500 && err.status !== 429) {
            throw err;
          }
          lastErr = err;
        }
        if (attempt < maxRetries) {
          await new Promise((r) => setTimeout(r, retryDelayMs));
        }
      }
      throw lastErr;
    }

    async _fetchBinaryChunk(seq) {
      const maxRetries = 4;
      let lastErr = null;
      for (let attempt = 0; attempt <= maxRetries; attempt++) {
        let retryDelayMs = 200 * (2 ** attempt);
        try {
          const ack = this._safeAckSeq();
          let url = `${this.baseUrl}/api/qveil/chunk?roomId=${encodeURIComponent(this.roomId)}&seq=${encodeURIComponent(seq)}`;
          if (ack > 0) {
            url += `&ackSeq=${ack}`;
            if (this._serverInstanceId) url += `&instanceId=${encodeURIComponent(this._serverInstanceId)}`;
          }
          if (this.senderId) url += `&senderId=${encodeURIComponent(this.senderId)}`;
          const chunkHeaders = {};
          if (this._roomTicket) chunkHeaders['X-QVeil-Room-Ticket'] = this._roomTicket;
          if (this.joinToken) chunkHeaders['X-QVeil-Join-Token'] = this.joinToken;
          if (this.castTicket) chunkHeaders['X-QVeil-Cast-Ticket'] = this.castTicket;
          const res = await this._fetchWithTimeout(url, Object.keys(chunkHeaders).length ? { headers: chunkHeaders } : undefined, this._fetchTimeoutMs);
          if (res.ok) return new Uint8Array(await this._readBodyWithTimeout(res, 'arrayBuffer', this._fetchTimeoutMs));
          if (res.status === 404) {
            try {
              const errBody = await this._readBodyWithTimeout(res, 'json', 5000);
              if (errBody && typeof errBody.serverInstanceId === 'string') {
                this._handleServerInstanceChange(errBody.serverInstanceId, null, { checkSeqRegression: false });
              }
            } catch (_e) {}
          }
          const err = new Error(`Binary chunk GET failed: HTTP ${res.status}`);
          err.status = res.status;
          if (res.status === 429) {
            retryDelayMs = this._parseRetryAfterMs(res);
            lastErr = err;
          } else if (res.status >= 400 && res.status < 500) {
            throw err;
          } else {
            lastErr = err;
          }
        } catch (err) {
          if (err && typeof err.status === 'number' && err.status >= 400 && err.status < 500 && err.status !== 429) {
            throw err;
          }
          lastErr = err;
        }
        if (attempt < maxRetries) {
          await new Promise((r) => setTimeout(r, retryDelayMs));
        }
      }
      throw lastErr;
    }

    _clearReorderTimer() {
      if (this._reorderTimer) {
        clearTimeout(this._reorderTimer);
        this._reorderTimer = null;
      }
    }

    _markRelaySeqDispatched(seq) {
      if (typeof seq !== 'number') return;
      this._seenRelaySeqs.add(seq);
      if (this._seenRelaySeqs.size > 4096) {
        const oldest = this._seenRelaySeqs.values().next().value;
        this._seenRelaySeqs.delete(oldest);
      }
      this._dispatchedRelaySeqs.add(seq);
      if (this._dispatchedRelaySeqs.size > 4096) {
        const oldestD = this._dispatchedRelaySeqs.values().next().value;
        this._dispatchedRelaySeqs.delete(oldestD);
        if (typeof oldestD === 'number' && oldestD > this._evictedSeqFloor) {
          this._evictedSeqFloor = oldestD;
        }
      }
      if (seq > this._lastDispatchedRelaySeq) {
        this._lastDispatchedRelaySeq = seq;
      }
      if (seq > this.sinceSeq) {
        this.sinceSeq = seq;
      }
    }

    _pumpBinaryFetchQueue() {
      while (!this._stopped && this._activeBinFetches < this._binaryFetchConcurrency && this._binFetchQueue.length > 0) {
        const task = this._binFetchQueue.shift();
        if (!task) continue;
        if (task.startEpoch !== this._relayResetEpoch) {
          task.done = true;
          task.aborted = true;
          this._pumpBinaryDeliverQueue();
          continue;
        }
        this._activeBinFetches += 1;
        const p = (async () => {
          try {
            const frameBytes = await this._fetchBinaryChunk(task.item.seq);
            task.frameBytes = frameBytes;
          } catch (err) {
            task.err = err;
          } finally {
            task.done = true;
            this._activeBinFetches = Math.max(0, this._activeBinFetches - 1);
            this._binFetchPromises.delete(p);
            this._pumpBinaryFetchQueue();
            this._pumpBinaryDeliverQueue();
          }
        })();
        this._binFetchPromises.add(p);
      }
    }

    _pumpBinaryDeliverQueue() {
      if (this._binDeliverRunning) return;
      this._binDeliverRunning = true;
      (async () => {
        try {
          while (this._binDeliverQueue.length > 0) {
            const head = this._binDeliverQueue[0];
            if (!head || !head.done) break;
            this._binDeliverQueue.shift();
            try {
              if (!head.aborted && head.startEpoch === this._relayResetEpoch && !this._stopped) {
                if (head.err) {
                  if (this.onBinaryChunkMissing) {
                    try {
                      this.onBinaryChunkMissing({
                        seq: head.item.seq,
                        status: head.err && typeof head.err.status === 'number' ? head.err.status : 0,
                        error: head.err && head.err.message ? head.err.message : String(head.err),
                      });
                    } catch (_cbErr) {}
                  }
                } else if (head.frameBytes) {
                  await this._handleBinaryFrame(head.frameBytes);
                  if (head.startEpoch === this._relayResetEpoch && typeof head.item.seq === 'number' && head.item.seq > this._ackSeq) {
                    this._ackSeq = head.item.seq;
                  }
                }
              }
            } catch (_deliverErr) {
              // Fail-closed per frame; never deadlock subsequent frames
            } finally {
              this._inFlightBinSeqs.delete(head.item.seq);
              head.resolve();
            }
          }
        } finally {
          this._binDeliverRunning = false;
          if (this._binDeliverQueue.length > 0 && this._binDeliverQueue[0] && this._binDeliverQueue[0].done) {
            this._pumpBinaryDeliverQueue();
          }
        }
      })();
    }

    _enqueueBinaryRelayItem(item) {
      if (!item || typeof item !== 'object' || item.senderRole === this.role) {
        return Promise.resolve();
      }
      const startEpoch = this._relayResetEpoch;
      this._inFlightBinSeqs.add(item.seq);
      return new Promise((resolve) => {
        const task = { item, startEpoch, resolve, done: false, aborted: false, frameBytes: null, err: null };
        this._binDeliverQueue.push(task);
        this._binFetchQueue.push(task);
        this._pumpBinaryFetchQueue();
      });
    }

    async _awaitInFlightBinaries() {
      while (this._binFetchPromises.size > 0 || this._binFetchQueue.length > 0 || this._binDeliverQueue.length > 0 || this._binDeliverRunning) {
        const snapshot = Array.from(this._binFetchPromises);
        if (snapshot.length > 0) {
          await Promise.allSettled(snapshot);
        }
        if (this._binDeliverQueue.length > 0 || this._binDeliverRunning) {
          await new Promise((r) => setTimeout(r, 5));
        } else if (this._binFetchPromises.size === 0 && this._binFetchQueue.length === 0) {
          break;
        }
      }
    }

    async _dispatchSingleRelayItem(item) {
      if (!item || typeof item !== 'object') return;
      const startEpoch = this._relayResetEpoch;
      if (item.isBinary) {
        if (item.senderRole === this.role) return;
        this._inFlightBinSeqs.add(item.seq);
        try {
          const frameBytes = await this._fetchBinaryChunk(item.seq);
          if (startEpoch !== this._relayResetEpoch) return;
          await this._handleBinaryFrame(frameBytes);
          if (startEpoch === this._relayResetEpoch && typeof item.seq === 'number' && item.seq > this._ackSeq) {
            this._ackSeq = item.seq;
          }
        } catch (err) {
          if (this.onBinaryChunkMissing && startEpoch === this._relayResetEpoch && !this._stopped) {
            try {
              this.onBinaryChunkMissing({
                seq: item.seq,
                status: err && typeof err.status === 'number' ? err.status : 0,
                error: err && err.message ? err.message : String(err),
              });
            } catch (_cbErr) {}
          }
          throw err;
        } finally {
          this._inFlightBinSeqs.delete(item.seq);
        }
        return;
      }
      await this._handleRelayMessage(item.opaqueEnvelope);
      if (
        startEpoch === this._relayResetEpoch &&
        item.opaqueEnvelope &&
        item.opaqueEnvelope.kind === 'qveil_data' &&
        item.opaqueEnvelope.fromRole !== this.role &&
        typeof item.seq === 'number' &&
        item.seq > this._ackSeq
      ) {
        this._ackSeq = item.seq;
      }
    }

    _scheduleReorderFlush() {
      if (this._stopped || this._reorderTimer || this._pendingRelayItems.size === 0) return;
      this._reorderTimer = setTimeout(() => {
        this._reorderTimer = null;
        if (this._stopped || this._pendingRelayItems.size === 0) return;
        this._drainPendingRelayItems({ flushGaps: true }).catch((err) => {
          if (this.state !== 'connected') {
            this.onStatus({
              state: 'error',
              error: err && err.message ? err.message : String(err),
              role: this.role,
              roomId: this.roomId,
            });
          }
        });
      }, this._reorderHoldMs);
      if (typeof this._reorderTimer.unref === 'function') {
        this._reorderTimer.unref();
      }
    }

    _drainPendingRelayItems({ flushGaps = false, authoritativeSeqs = null, waitForBinaries = false } = {}) {
      const run = async () => {
        let batchErr = null;
        const batchBinPromises = [];
        while (!this._stopped && this._pendingRelayItems.size > 0) {
          const nextExpected = this._lastDispatchedRelaySeq + 1;
          let targetSeq = null;
          let minSeq = Infinity;
          for (const seq of this._pendingRelayItems.keys()) {
            if (seq < minSeq) minSeq = seq;
          }
          if (minSeq === Infinity) break;
          if (minSeq <= this._lastDispatchedRelaySeq) {
            // Late-arriving gap seq that was never dispatched — dispatch immediately!
            targetSeq = minSeq;
          } else if (this._pendingRelayItems.has(nextExpected)) {
            targetSeq = nextExpected;
          } else if (flushGaps || (authoritativeSeqs && authoritativeSeqs.has(minSeq))) {
            targetSeq = minSeq;
          } else {
            this._scheduleReorderFlush();
            break;
          }
          const item = this._pendingRelayItems.get(targetSeq);
          this._pendingRelayItems.delete(targetSeq);
          if (this._dispatchedRelaySeqs.has(targetSeq)) {
            continue;
          }
          this._markRelaySeqDispatched(targetSeq);
          if (this.state === 'connected' && item && item.isBinary) {
            // Dispatch binary chunks onto bounded 4-way parallel fetch pool so control frames
            // (file_start, file_ack, file_nack, file_complete, chat) are NEVER head-of-line blocked!
            if (item.senderRole !== this.role) {
              batchBinPromises.push(this._enqueueBinaryRelayItem(item));
            }
            continue;
          }
          try {
            await this._dispatchSingleRelayItem(item);
          } catch (msgErr) {
            if (this.state !== 'connected') {
              throw msgErr;
            }
            if (!batchErr) batchErr = msgErr;
          }
        }
        if (this._pendingRelayItems.size === 0) {
          this._clearReorderTimer();
        }
        if (waitForBinaries && batchBinPromises.length > 0) {
          await Promise.allSettled(batchBinPromises);
        }
        if (batchErr) throw batchErr;
      };
      const p = this._dispatchChain.then(run);
      this._dispatchChain = p.catch(() => {});
      return p;
    }

    _ingestRelayItems(items, { authoritative = false, waitForBinaries = false } = {}) {
      const list = Array.isArray(items) ? items : [items];
      const unsequenced = [];
      const authoritativeSeqs = authoritative && !this._es ? new Set() : null;
      for (const item of list) {
        if (!item || typeof item !== 'object') continue;
        if (typeof item.seq !== 'number') {
          unsequenced.push(item);
          continue;
        }
        const seq = item.seq;
        if (
          this._dispatchedRelaySeqs.has(seq) ||
          this._pendingRelayItems.has(seq) ||
          (this._evictedSeqFloor > 0 && seq <= this._evictedSeqFloor)
        ) {
          continue;
        }
        this._pendingRelayItems.set(seq, item);
        if (authoritativeSeqs) {
          authoritativeSeqs.add(seq);
        }
      }
      if (unsequenced.length > 0) {
        const pUnseq = this._dispatchChain.then(async () => {
          for (const item of unsequenced) {
            await this._dispatchSingleRelayItem(item);
          }
        });
        this._dispatchChain = pUnseq.catch(() => {});
        if (this._pendingRelayItems.size === 0) return pUnseq;
      }
      return this._drainPendingRelayItems({ flushGaps: false, authoritativeSeqs, waitForBinaries });
    }

    async flushPendingRelayItems() {
      this._clearReorderTimer();
      await this._drainPendingRelayItems({ flushGaps: true, waitForBinaries: true });
      await this._awaitInFlightBinaries();
    }

    async _handleRelayItem(item) {
      if (!item || typeof item !== 'object') return;
      return this._ingestRelayItems([item], { authoritative: false });
    }

    async _pollOnce() {
      if (this._polling) return;
      this._polling = true;
      let needsImmediateRepoll = false;
      let pendingPingPromise = null;
      try {
        const pollSince = this.sinceSeq;
        const startEpoch = this._relayResetEpoch;
        const ack = this._safeAckSeq();
        let url = `${this.baseUrl}/api/qveil/poll?roomId=${encodeURIComponent(this.roomId)}&since=${pollSince}`;
        if (ack > 0 && !(this.mode === 'broadcast' && this.role === 'responder')) {
          url += `&ackSeq=${ack}`;
          if (this._serverInstanceId) url += `&instanceId=${encodeURIComponent(this._serverInstanceId)}`;
        }
        if (this.senderId) url += `&senderId=${encodeURIComponent(this.senderId)}`;
        if (this.mode === 'broadcast' && this.role === 'responder') {
          url += '&role=viewer';
        }
        const pollHeaders = {};
        if (this._roomTicket) pollHeaders['X-QVeil-Room-Ticket'] = this._roomTicket;
        if (this.joinToken) pollHeaders['X-QVeil-Join-Token'] = this.joinToken;
        if (this.castTicket) pollHeaders['X-QVeil-Cast-Ticket'] = this.castTicket;
        const pollFetchOpts = Object.keys(pollHeaders).length ? { headers: pollHeaders } : undefined;
        const maxRetries = 4;
        let res = null;
        for (let attempt = 0; attempt <= maxRetries; attempt++) {
          let retryDelayMs = 200 * (2 ** attempt);
          try {
            res = await this._fetchWithTimeout(url, pollFetchOpts, this._fetchTimeoutMs);
          } catch (_netErr) {
            res = null;
          }
          if (res && res.ok) break;
          if (res && res.status === 429) {
            retryDelayMs = this._parseRetryAfterMs(res);
          } else if (res && res.status >= 400 && res.status < 500) {
            return;
          }
          if (attempt < maxRetries) {
            await new Promise((r) => setTimeout(r, retryDelayMs));
          }
        }
        if (!res || !res.ok) return;
        const data = await this._readBodyWithTimeout(res, 'json', this._fetchTimeoutMs);
        const instanceCheck = this._handleServerInstanceChange(
          data.serverInstanceId,
          data.roomMaxSeq,
          { deferPoll: true, requestedSince: pollSince }
        );
        if (instanceCheck.reset || startEpoch !== this._relayResetEpoch || this._pendingRepollAfterReset) {
          this._pendingRepollAfterReset = false;
          needsImmediateRepoll = true;
          pendingPingPromise = instanceCheck.pingPromise;
        } else {
          const items = Array.isArray(data.messages) ? data.messages.slice() : [];
          items.sort((a, b) => ((a && typeof a.seq === 'number' ? a.seq : 0) - (b && typeof b.seq === 'number' ? b.seq : 0)));
          if (items.length > 0) {
            await this._ingestRelayItems(items, { authoritative: true, waitForBinaries: true });
          }
          await this._awaitInFlightBinaries();
        }
      } finally {
        this._polling = false;
      }
      if (needsImmediateRepoll && !this._stopped) {
        if (pendingPingPromise) {
          await pendingPingPromise;
        }
        if (!this._stopped) {
          await this._pollOnce();
        }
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
      let pinBytes = null;
      if (this.pairingPin) {
        pinBytes = encUtf8('qveil-pin-v1:' + this.pairingPin);
        ikmParts.push(pinBytes);
        sasHash = this.pqc.sha3_256(concatBytes(t123Hash, pinBytes));
      }
      const ikm = concatBytes(...ikmParts);
      let i2rKeyBytes = null;
      let r2iKeyBytes = null;
      let i2rKey, r2iKey, i2rPrefix, r2iPrefix, mediaKey;
      try {
        i2rKeyBytes = hkdfSha3(this.pqc, ikm, sasHash, 'qveil-room/i2r/key', 32);
        r2iKeyBytes = hkdfSha3(this.pqc, ikm, sasHash, 'qveil-room/r2i/key', 32);
        i2rKey = await subtle().importKey('raw', i2rKeyBytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
        r2iKey = await subtle().importKey('raw', r2iKeyBytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
        i2rPrefix = hkdfSha3(this.pqc, ikm, sasHash, 'qveil-room/i2r/iv', 4);
        r2iPrefix = hkdfSha3(this.pqc, ikm, sasHash, 'qveil-room/r2i/iv', 4);
        mediaKey = hkdfSha3(this.pqc, ikm, sasHash, 'qveil-room/media/master', 32);
      } finally {
        ikm.fill(0);
        if (xShared instanceof Uint8Array) xShared.fill(0);
        if (kemShared instanceof Uint8Array) kemShared.fill(0);
        if (hqcShared instanceof Uint8Array) hqcShared.fill(0);
        if (pinBytes instanceof Uint8Array) pinBytes.fill(0);
        if (i2rKeyBytes instanceof Uint8Array) i2rKeyBytes.fill(0);
        if (r2iKeyBytes instanceof Uint8Array) r2iKeyBytes.fill(0);
      }

      this.transcriptHashHex = toHex(t123Hash);
      this.sas = toHex(sasHash).slice(0, 16);
      this.mediaSessionKey = mediaKey;
      this.txKey = this.role === 'initiator' ? i2rKey : r2iKey;
      this.rxKey = this.role === 'initiator' ? r2iKey : i2rKey;
      this.txPrefix = this.role === 'initiator' ? i2rPrefix : r2iPrefix;
      this.rxPrefix = this.role === 'initiator' ? r2iPrefix : i2rPrefix;
      this.txSeq = 0;
      this.rxHighest = -1;
      this.rxBitmap = 0n;
      this._rxInFlight.clear();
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
      if (typeof RTCPeerConnection === 'function' && !(this.privacyMode === 'strict' && this.iceServers.length === 0)) {
        this._initP2P().catch(() => {});
      }
    }

    async _activateBroadcastSession() {
      let bkBytes;
      if (this.role === 'initiator') {
        if (this.broadcastKeyHex) {
          bkBytes = fromHex(this.broadcastKeyHex);
        } else {
          bkBytes = randBytes(32);
          this.broadcastKeyHex = toHex(bkBytes);
        }
      } else {
        bkBytes = fromHex(this.broadcastKeyHex);
      }

      const roomContext = this.pqc.sha3_256(encUtf8(`qveil-broadcast-v1:${this.roomId}`));
      let sasHash = roomContext;
      let pinBytes = null;
      const ikmParts = [bkBytes];
      if (this.pairingPin) {
        pinBytes = encUtf8('qveil-pin-v1:' + this.pairingPin);
        ikmParts.push(pinBytes);
        sasHash = this.pqc.sha3_256(concatBytes(roomContext, pinBytes));
      }
      const ikm = concatBytes(...ikmParts);
      let i2rKeyBytes = null;
      let r2iKeyBytes = null;
      let i2rKey, r2iKey, i2rPrefix, r2iPrefix, mediaKey;
      try {
        i2rKeyBytes = hkdfSha3(this.pqc, ikm, sasHash, 'qveil-room/i2r/key', 32);
        r2iKeyBytes = hkdfSha3(this.pqc, ikm, sasHash, 'qveil-room/r2i/key', 32);
        i2rKey = await subtle().importKey('raw', i2rKeyBytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
        r2iKey = await subtle().importKey('raw', r2iKeyBytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
        i2rPrefix = hkdfSha3(this.pqc, ikm, sasHash, 'qveil-room/i2r/iv', 4);
        r2iPrefix = hkdfSha3(this.pqc, ikm, sasHash, 'qveil-room/r2i/iv', 4);
        mediaKey = hkdfSha3(this.pqc, ikm, sasHash, 'qveil-room/media/master', 32);
      } finally {
        ikm.fill(0);
        if (bkBytes instanceof Uint8Array) bkBytes.fill(0);
        if (pinBytes instanceof Uint8Array) pinBytes.fill(0);
        if (i2rKeyBytes instanceof Uint8Array) i2rKeyBytes.fill(0);
        if (r2iKeyBytes instanceof Uint8Array) r2iKeyBytes.fill(0);
      }

      this.transcriptHashHex = toHex(roomContext);
      this.sas = toHex(sasHash).slice(0, 16);
      this.mediaSessionKey = mediaKey;
      this.txKey = this.role === 'initiator' ? i2rKey : r2iKey;
      this.rxKey = this.role === 'initiator' ? r2iKey : i2rKey;
      this.txPrefix = this.role === 'initiator' ? i2rPrefix : r2iPrefix;
      this.rxPrefix = this.role === 'initiator' ? r2iPrefix : i2rPrefix;
      this.txSeq = 0;
      this.rxHighest = -1;
      this.rxBitmap = 0n;
      this._rxInFlight.clear();
      this.state = 'connected';
      this.locked = true;
      if (this.identity && this.identity.publicIdentity && this.identity.publicIdentity.ed25519PubB64 && this.identity.publicIdentity.mldsa87PubB64) {
        try {
          const pinMaterial = concatBytes(
            fromB64(this.identity.publicIdentity.ed25519PubB64),
            fromB64(this.identity.publicIdentity.mldsa87PubB64)
          );
          const sha256Pin = new Uint8Array(await subtle().digest('SHA-256', pinMaterial));
          this.broadcasterPinHex = toHex(sha256Pin).slice(0, 16);
        } catch (_e) {
          this.broadcasterPinHex = this.getInitiatorKeyHash() || '';
        }
      } else {
        this.broadcasterPinHex = this.getInitiatorKeyHash() || '';
      }
      this.onStatus({
        state: 'connected',
        sas: this.sas,
        role: this.role,
        mode: 'broadcast',
        roomId: this.roomId,
        locked: true,
        pinBound: Boolean(this.pairingPin),
        ...(this.role === 'initiator'
          ? {
            broadcastKeyHex: this.broadcastKeyHex,
            broadcasterPinHex: this.broadcasterPinHex,
            initiatorKeyHash: this.broadcasterPinHex || this.getInitiatorKeyHash() || '',
          }
          : {}),
      });
      this.onPeerJoined({
        role: this.role,
        mode: 'broadcast',
        peerIdHex: null,
        sas: this.sas,
        roomId: this.roomId,
      });
    }

    async start({ pollIntervalMs = 800 } = {}) {
      this._stopped = false;
      let genId;
      if (typeof Qip01Browser !== 'undefined') {
        genId = Qip01Browser.generateScopedIdentity;
      } else if (typeof require === 'function') {
        genId = require('./qip01_browser').generateScopedIdentity;
      } else {
        throw new Error('Qip01Browser script not loaded');
      }
      this.identity = await genId(this.pqc, 'ephemeral_client');
      this.senderId = this.identity.scopedIdHex.slice(0, 24);

      if (this.mode === 'broadcast') {
        await this._activateBroadcastSession();
      } else if (this.role === 'initiator') {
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
        if (typeof EventSource === 'function') {
          this._startEventSource();
          this._startWatchdog();
        } else {
          this.pollTimer = setInterval(() => {
            this._pollOnce().catch((err) => {
              if (this.state !== 'connected') {
                this.onStatus({
                  state: 'error',
                  error: err && err.message ? err.message : String(err),
                  role: this.role,
                  roomId: this.roomId,
                });
              }
            });
          }, pollIntervalMs);
        }
      }
      await this._pollOnce();
    }

    _startWatchdog() {
      if (this._stopped || this._watchdogTimer || this._watchdogIntervalMs <= 0) return;
      this._watchdogTimer = setInterval(() => {
        if (this._stopped) return;
        // Background safety-net poll + half-open SSE detector: guarantees messages and ACKs
        // arrive within <= 3s even if Cloudflare/NAT/VPN/Safari silently stalls the SSE socket!
        this.nudgePoll({ recycleStaleSse: true });
      }, this._watchdogIntervalMs);
      if (typeof this._watchdogTimer.unref === 'function') {
        this._watchdogTimer.unref();
      }
    }

    _startEventSource() {
      if (this._stopped || this._es || typeof EventSource !== 'function') return;
      const sseSince = this.sinceSeq;
      let url = `${this.baseUrl}/api/qveil/stream?roomId=${encodeURIComponent(this.roomId)}&since=${sseSince}&senderId=${encodeURIComponent(this.senderId || '')}`;
      if (this.mode === 'broadcast' && this.role === 'responder') {
        url += '&role=viewer';
      }
      if (this._roomTicket) {
        url += `&roomTicket=${encodeURIComponent(this._roomTicket)}`;
      }
      if (this.joinToken) {
        url += `&jt=${encodeURIComponent(this.joinToken)}`;
      }
      if (this.castTicket) {
        url += `&castTicket=${encodeURIComponent(this.castTicket)}`;
      }
      const es = new EventSource(url);
      this._es = es;
      this._lastSseActivityAt = Date.now();
      if (typeof es.addEventListener === 'function') {
        es.addEventListener('ping', () => {
          if (this._stopped || this._es !== es) return;
          this._lastSseActivityAt = Date.now();
        });
        es.addEventListener('connected', (ev) => {
          if (this._stopped || this._es !== es) return;
          this._lastSseActivityAt = Date.now();
          let meta = null;
          try {
            meta = JSON.parse(ev.data);
          } catch (_e) {
            return;
          }
          if (meta && typeof meta === 'object') {
            this._handleServerInstanceChange(meta.serverInstanceId, meta.roomMaxSeq, {
              fromSse: true,
              requestedSince: Math.max(sseSince, this.sinceSeq),
            });
          }
        });
      }
      es.onopen = () => {
        this._lastSseActivityAt = Date.now();
        this._sseBackoffMs = 2000;
        if (this._sseReconnectTimer) {
          clearTimeout(this._sseReconnectTimer);
          this._sseReconnectTimer = null;
        }
        if (this.pollTimer) {
          clearInterval(this.pollTimer);
          this.pollTimer = null;
        }
      };
      es.onmessage = (ev) => {
        this._lastSseActivityAt = Date.now();
        let item = null;
        try {
          item = JSON.parse(ev.data);
        } catch (_e) {
          return;
        }
        this._sseQueue = this._ingestRelayItems([item], { authoritative: false })
          .catch((err) => {
            if (this.state !== 'connected') {
              this.onStatus({
                state: 'error',
                error: err && err.message ? err.message : String(err),
                role: this.role,
                roomId: this.roomId,
              });
            }
          });
      };
      es.onerror = () => {
        if (this._stopped) return;
        const closedState = typeof EventSource !== 'undefined' && typeof EventSource.CLOSED === 'number'
          ? EventSource.CLOSED
          : 2;
        if (es.readyState === closedState && this._es === es) {
          try { es.close(); } catch (_e) {}
          this._es = null;
          if (!this.pollTimer) {
            this.pollTimer = setInterval(() => {
              this._pollOnce().catch((err) => {
                if (this.state !== 'connected') {
                  this.onStatus({
                    state: 'error',
                    error: err && err.message ? err.message : String(err),
                    role: this.role,
                    roomId: this.roomId,
                  });
                }
              });
            }, 2500);
          }
          this._pollOnce().catch(() => {});
          if (!this._sseReconnectTimer) {
            const delay = this._sseBackoffMs;
            this._sseBackoffMs = Math.min(this._sseBackoffMs * 2, 30000);
            this._sseReconnectTimer = setTimeout(() => {
              this._sseReconnectTimer = null;
              if (!this._stopped) {
                this._startEventSource();
              }
            }, delay);
          }
          return;
        }
        if (!this.pollTimer && this._es === es) {
          this.pollTimer = setInterval(() => {
            this._pollOnce().catch((err) => {
              if (this.state !== 'connected') {
                this.onStatus({
                  state: 'error',
                  error: err && err.message ? err.message : String(err),
                  role: this.role,
                  roomId: this.roomId,
                });
              }
            });
          }, 2500);
          this._pollOnce().catch(() => {});
        }
      };
    }

    stop() {
      this._stopped = true;
      this._clearReorderTimer();
      if (this._watchdogTimer) {
        clearInterval(this._watchdogTimer);
        this._watchdogTimer = null;
      }
      if (this._sseReconnectTimer) {
        clearTimeout(this._sseReconnectTimer);
        this._sseReconnectTimer = null;
      }
      if (this._es) {
        try { this._es.close(); } catch (_e) {}
        this._es = null;
      }
      if (this.pollTimer) {
        clearInterval(this.pollTimer);
        this.pollTimer = null;
      }
      this._pendingRelayItems.clear();
      this._dispatchedRelaySeqs.clear();
      this._seenRelaySeqs.clear();
      this._seenServerInstanceIds.clear();
      this._evictedSeqFloor = 0;
      this._binFetchQueue.length = 0;
      for (const task of this._binDeliverQueue) {
        task.aborted = true;
        task.done = true;
        try { task.resolve(); } catch (_e) {}
      }
      this._binDeliverQueue.length = 0;
      this._binFetchPromises.clear();
      this._activeBinFetches = 0;
      this._roomTicket = null;
      this._lastRoomSeqResetMaxSeq = null;
      this._pendingRepollAfterReset = false;
      this._lastDispatchedRelaySeq = 0;
      this._inFlightBinSeqs.clear();
      this._rxInFlight.clear();
      this._dispatchChain = Promise.resolve();
      this._sseQueue = Promise.resolve();

      if (this.mediaSessionKey instanceof Uint8Array) this.mediaSessionKey.fill(0);
      this.mediaSessionKey = null;

      if (this.identity && this.identity._private && this.identity._private.mldsa87SecretKey instanceof Uint8Array) {
        this.identity._private.mldsa87SecretKey.fill(0);
      }
      this.identity = null;

      if (this._iEphKem && this._iEphKem.secretKey instanceof Uint8Array) {
        this._iEphKem.secretKey.fill(0);
      }
      this._iEphKem = null;

      if (this._iEphHqc && this._iEphHqc.secretKey instanceof Uint8Array) {
        this._iEphHqc.secretKey.fill(0);
      }
      this._iEphHqc = null;

      if (this._iEphX && this._iEphX.privateKey && this._iEphX.privateKey._rawX25519Secret instanceof Uint8Array) {
        this._iEphX.privateKey._rawX25519Secret.fill(0);
      }
      this._iEphX = null;

      if (this._rPending) {
        if (this._rPending.xShared instanceof Uint8Array) this._rPending.xShared.fill(0);
        if (this._rPending.kemShared instanceof Uint8Array) this._rPending.kemShared.fill(0);
        if (this._rPending.hqcShared instanceof Uint8Array) this._rPending.hqcShared.fill(0);
        if (this._rPending.t12Hash instanceof Uint8Array) this._rPending.t12Hash.fill(0);
      }
      this._rPending = null;

      if (this.txPrefix instanceof Uint8Array) this.txPrefix.fill(0);
      this.txPrefix = null;
      if (this.rxPrefix instanceof Uint8Array) this.rxPrefix.fill(0);
      this.rxPrefix = null;

      this.txKey = null;
      this.rxKey = null;
      this.broadcastKeyHex = '';
      this.broadcasterPinHex = '';

      this._closeP2P();
    }

    _closeP2P() {
      this._p2pReady = false;
      this.transport = 'relay';
      this._rtcPendingIce = [];
      this._dcFragBuf.clear();
      this._dcBinFragBuf.clear();
      if (this._dc) {
        try { this._dc.close(); } catch (_e) {}
        this._dc = null;
      }
      if (this._pc) {
        try { this._pc.close(); } catch (_e) {}
        this._pc = null;
      }
    }

    _createPeerConnection() {
      if (this.privacyMode === 'strict' && this.iceServers.length === 0) {
        return null;
      }
      if (this._pc) return this._pc;
      const rtcConfig = {
        iceServers: this.iceServers,
      };
      if (this.iceServers.length > 0) {
        rtcConfig.iceTransportPolicy = this.privacyMode === 'strict' ? 'relay' : 'all';
      }
      const pc = new RTCPeerConnection(rtcConfig);
      pc.onicecandidate = (ev) => {
        if (ev.candidate && this.state === 'connected') {
          const candObj = typeof ev.candidate.toJSON === 'function' ? ev.candidate.toJSON() : ev.candidate;
          const candStr = typeof candObj === 'string'
            ? candObj
            : (candObj && typeof candObj.candidate === 'string' ? candObj.candidate : '');
          if (!scrubIceCandidate(candStr, this.privacyMode)) {
            return;
          }
          this._sendEncryptedViaRelay({
            kind: 'qveil_rtc_ice',
            candidate: candObj,
          }).catch(() => {});
        }
      };
      pc.onconnectionstatechange = () => {
        if (pc.connectionState === 'failed' || pc.connectionState === 'disconnected' || pc.connectionState === 'closed') {
          this._p2pReady = false;
          this.transport = 'relay';
        }
      };
      pc.ondatachannel = (ev) => {
        if (ev && ev.channel) this._attachDataChannel(ev.channel);
      };
      this._pc = pc;
      return pc;
    }

    _attachDataChannel(dc) {
      this._dc = dc;
      try { dc.binaryType = 'arraybuffer'; } catch (_e) {}
      try { dc.bufferedAmountLowThreshold = 1024 * 1024; } catch (_e) {}
      dc.onopen = () => {
        this._p2pReady = true;
        this.transport = 'webrtc_p2p';
        this.onStatus({
          state: 'p2p_upgraded',
          transport: 'webrtc_p2p',
          sas: this.sas,
          role: this.role,
          roomId: this.roomId,
        });
      };
      dc.onclose = () => {
        this._p2pReady = false;
        this.transport = 'relay';
      };
      dc.onerror = () => {
        this._p2pReady = false;
        this.transport = 'relay';
      };
      const evictStaleFrags = (map, now) => {
        let totalBytes = 0;
        for (const [k, v] of map.entries()) {
          if (now - v.createdAt > DC_FRAG_TTL_MS) {
            map.delete(k);
          } else {
            totalBytes += v.totalLen || 0;
          }
        }
        return totalBytes;
      };
      const reportDcError = (err) => {
        const msg = err && err.message ? err.message : String(err);
        if (this.onError) {
          try { this.onError(err); } catch (_e) {}
        }
        this.onStatus({
          state: 'error',
          error: msg,
          role: this.role,
          roomId: this.roomId,
        });
      };
      const handleDcBinary = (u8) => {
        if (!u8 || u8.length < 2) return;
        if (u8[0] === 0x51) {
          this._handleBinaryFrame(u8).catch(reportDcError);
          return;
        }
        if (u8[0] === 0x52 && u8.length >= 9) {
          const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
          const msgId = dv.getUint32(1, false);
          const sliceIdx = dv.getUint16(5, false);
          const totalSlices = dv.getUint16(7, false);
          if (totalSlices <= 0 || totalSlices > DC_FRAG_MAX_SLICES || sliceIdx >= totalSlices) return;
          const now = Date.now();
          const currentBytes = evictStaleFrags(this._dcBinFragBuf, now);
          const sliceBytes = u8.subarray(9);
          let entry = this._dcBinFragBuf.get(msgId);
          if (!entry) {
            if (this._dcBinFragBuf.size >= DC_FRAG_MAX_INFLIGHT) return;
            if (currentBytes + sliceBytes.length > DC_FRAG_MAX_TOTAL_BYTES) return;
            entry = { parts: new Array(totalSlices), count: 0, total: totalSlices, totalLen: 0, createdAt: now };
            this._dcBinFragBuf.set(msgId, entry);
          } else if (entry.total !== totalSlices) {
            return;
          }
          if (entry.parts[sliceIdx] === undefined) {
            if (currentBytes + sliceBytes.length > DC_FRAG_MAX_TOTAL_BYTES) {
              this._dcBinFragBuf.delete(msgId);
              return;
            }
            entry.parts[sliceIdx] = sliceBytes;
            entry.count += 1;
            entry.totalLen += sliceBytes.length;
          }
          if (entry.count === entry.total) {
            this._dcBinFragBuf.delete(msgId);
            const full = new Uint8Array(entry.totalLen);
            let off = 0;
            for (let i = 0; i < entry.total; i++) {
              full.set(entry.parts[i], off);
              off += entry.parts[i].length;
            }
            this._handleBinaryFrame(full).catch(reportDcError);
          }
        }
      };
      dc.onmessage = (ev) => {
        try {
          if (ev.data instanceof ArrayBuffer) {
            handleDcBinary(new Uint8Array(ev.data));
            return;
          }
          if (ArrayBuffer.isView(ev.data)) {
            handleDcBinary(new Uint8Array(ev.data.buffer, ev.data.byteOffset, ev.data.byteLength));
            return;
          }
          if (typeof Blob !== 'undefined' && ev.data instanceof Blob) {
            ev.data.arrayBuffer().then((ab) => handleDcBinary(new Uint8Array(ab))).catch(() => {});
            return;
          }
          const text = typeof ev.data === 'string' ? ev.data : decUtf8(new Uint8Array(ev.data));
          if (text.startsWith('QVF:')) {
            const firstColon = text.indexOf(':', 4);
            const secondColon = text.indexOf(':', firstColon + 1);
            if (firstColon === -1 || secondColon === -1) return;
            const fid = text.slice(4, firstColon);
            const [idxStr, totalStr] = text.slice(firstColon + 1, secondColon).split('/');
            const idx = Number(idxStr);
            const total = Number(totalStr);
            const part = text.slice(secondColon + 1);
            if (!Number.isInteger(idx) || !Number.isInteger(total) || idx < 0 || idx >= total || total > DC_FRAG_MAX_SLICES) return;
            const now = Date.now();
            const currentBytes = evictStaleFrags(this._dcFragBuf, now);
            let entry = this._dcFragBuf.get(fid);
            if (!entry) {
              if (this._dcFragBuf.size >= DC_FRAG_MAX_INFLIGHT) return;
              if (currentBytes + part.length > DC_FRAG_MAX_TOTAL_BYTES) return;
              entry = { parts: new Array(total), count: 0, total, totalLen: 0, createdAt: now };
              this._dcFragBuf.set(fid, entry);
            } else if (entry.total !== total) {
              return;
            }
            if (entry.parts[idx] === undefined) {
              if (currentBytes + part.length > DC_FRAG_MAX_TOTAL_BYTES) {
                this._dcFragBuf.delete(fid);
                return;
              }
              entry.parts[idx] = part;
              entry.count += 1;
              entry.totalLen += part.length;
            }
            if (entry.count === entry.total) {
              this._dcFragBuf.delete(fid);
              const env = JSON.parse(entry.parts.join(''));
              this._handleRelayMessage(env).catch(reportDcError);
            }
            return;
          }
          const env = JSON.parse(text);
          this._handleRelayMessage(env).catch(reportDcError);
        } catch (_e) {}
      };
    }

    async _initP2P() {
      if (typeof RTCPeerConnection !== 'function' || this.state !== 'connected') return;
      if (this.privacyMode === 'strict' && this.iceServers.length === 0) return;
      if (this.role === 'initiator') {
        const pc = this._createPeerConnection();
        if (!pc) return;
        const dc = pc.createDataChannel('qveil-p2p', { ordered: true });
        this._attachDataChannel(dc);
        const offer = await pc.createOffer();
        await pc.setLocalDescription(offer);
        const sdp = pc.localDescription && typeof pc.localDescription.toJSON === 'function'
          ? pc.localDescription.toJSON()
          : { type: offer.type, sdp: offer.sdp };
        await this._sendEncryptedViaRelay({ kind: 'qveil_rtc_offer', sdp });
      }
    }

    async _handleRtcSignal(msg) {
      if (typeof RTCPeerConnection !== 'function' || this.state !== 'connected') return;
      if (this.privacyMode === 'strict' && this.iceServers.length === 0) return;
      try {
        if (msg.kind === 'qveil_rtc_offer' && this.role === 'responder') {
          const pc = this._createPeerConnection();
          if (!pc) return;
          await pc.setRemoteDescription(new RTCSessionDescription(msg.sdp));
          while (this._rtcPendingIce.length > 0) {
            const cand = this._rtcPendingIce.shift();
            await pc.addIceCandidate(new RTCIceCandidate(cand)).catch(() => {});
          }
          const answer = await pc.createAnswer();
          await pc.setLocalDescription(answer);
          const sdp = pc.localDescription && typeof pc.localDescription.toJSON === 'function'
            ? pc.localDescription.toJSON()
            : { type: answer.type, sdp: answer.sdp };
          await this._sendEncryptedViaRelay({ kind: 'qveil_rtc_answer', sdp });
        } else if (msg.kind === 'qveil_rtc_answer' && this.role === 'initiator' && this._pc) {
          await this._pc.setRemoteDescription(new RTCSessionDescription(msg.sdp));
          while (this._rtcPendingIce.length > 0) {
            const cand = this._rtcPendingIce.shift();
            await this._pc.addIceCandidate(new RTCIceCandidate(cand)).catch(() => {});
          }
        } else if (msg.kind === 'qveil_rtc_ice' && msg.candidate) {
          const candStr = typeof msg.candidate === 'string'
            ? msg.candidate
            : (msg.candidate && typeof msg.candidate.candidate === 'string' ? msg.candidate.candidate : '');
          if (!scrubIceCandidate(candStr, this.privacyMode)) {
            return;
          }
          if (this._pc && this._pc.remoteDescription) {
            await this._pc.addIceCandidate(new RTCIceCandidate(msg.candidate)).catch(() => {});
          } else {
            this._rtcPendingIce.push(msg.candidate);
          }
        }
      } catch (_e) {
        this._p2pReady = false;
        this.transport = 'relay';
      }
    }

    async _waitForDcBackpressure() {
      const MAX_BUFFERED = 4 * 1024 * 1024;
      while (this._dc && this._dc.readyState === 'open' && this._dc.bufferedAmount >= MAX_BUFFERED) {
        await new Promise((resolve) => {
          const dc = this._dc;
          let done = false;
          const finish = () => {
            if (done) return;
            done = true;
            if (dc && typeof dc.removeEventListener === 'function') {
              dc.removeEventListener('bufferedamountlow', finish);
            }
            clearTimeout(timer);
            resolve();
          };
          const timer = setTimeout(finish, 50);
          if (dc && typeof dc.addEventListener === 'function') {
            dc.addEventListener('bufferedamountlow', finish, { once: true });
          }
        });
      }
    }

    async _sendViaDataChannel(envelope) {
      if (!this._p2pReady || !this._dc || this._dc.readyState !== 'open') {
        throw new Error('DataChannel not open');
      }
      const serialized = JSON.stringify(envelope);
      const FRAME_BYTES = 60000;
      if (serialized.length <= FRAME_BYTES) {
        await this._waitForDcBackpressure();
        if (!this._dc || this._dc.readyState !== 'open') throw new Error('DataChannel closed');
        this._dc.send(serialized);
        return;
      }
      const fid = String(++this._dcFragId);
      const total = Math.ceil(serialized.length / FRAME_BYTES);
      for (let i = 0; i < total; i++) {
        await this._waitForDcBackpressure();
        if (!this._dc || this._dc.readyState !== 'open') throw new Error('DataChannel closed');
        const slice = serialized.slice(i * FRAME_BYTES, (i + 1) * FRAME_BYTES);
        this._dc.send(`QVF:${fid}:${i}/${total}:${slice}`);
      }
    }

    async _sendBinaryViaDataChannel(frameBytes) {
      if (!this._p2pOpen) {
        throw new Error('DataChannel not open');
      }
      const SLICE_BYTES = 60 * 1024;
      if (frameBytes.length <= SLICE_BYTES) {
        await this._waitForDcBackpressure();
        if (!this._dc || this._dc.readyState !== 'open') throw new Error('DataChannel closed');
        this._dc.send(frameBytes);
        return;
      }
      const msgId = (++this._dcBinMsgId) >>> 0;
      const totalSlices = Math.ceil(frameBytes.length / SLICE_BYTES);
      for (let i = 0; i < totalSlices; i++) {
        await this._waitForDcBackpressure();
        if (!this._dc || this._dc.readyState !== 'open') throw new Error('DataChannel closed');
        const slice = frameBytes.subarray(i * SLICE_BYTES, Math.min(frameBytes.length, (i + 1) * SLICE_BYTES));
        const pkt = new Uint8Array(9 + slice.length);
        pkt[0] = 0x52;
        const dv = new DataView(pkt.buffer);
        dv.setUint32(1, msgId, false);
        dv.setUint16(5, i, false);
        dv.setUint16(7, totalSlices, false);
        pkt.set(slice, 9);
        this._dc.send(pkt);
      }
    }

    async _encryptBinaryFrame(metaObj, payloadBytes) {
      if (this.state !== 'connected') throw new Error('Q-Veil session not connected yet');
      const seq = this.txSeq++;
      const iv = new Uint8Array(12);
      iv.set(this.txPrefix, 0);
      new DataView(iv.buffer).setBigUint64(4, BigInt(seq), false);
      const metaBytes = encUtf8(JSON.stringify(metaObj || {}));
      const payload = payloadBytes instanceof Uint8Array
        ? payloadBytes
        : (payloadBytes instanceof ArrayBuffer ? new Uint8Array(payloadBytes) : new Uint8Array(payloadBytes || 0));
      const pt = new Uint8Array(4 + metaBytes.length + payload.length);
      new DataView(pt.buffer).setUint32(0, metaBytes.length, false);
      pt.set(metaBytes, 4);
      pt.set(payload, 4 + metaBytes.length);
      const aad = encUtf8(JSON.stringify({
        protocol: PROTOCOL,
        transcriptHashHex: this.transcriptHashHex,
        seq,
        fromRole: this.role,
        binary: true,
      }));
      const ct = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: aad }, this.txKey, pt));
      // Wire frame: [1B 0x51][1B fromRole (0=initiator,1=responder)][8B BE seq][12B IV][AES-256-GCM ciphertext+tag]
      const frame = new Uint8Array(22 + ct.length);
      frame[0] = 0x51;
      frame[1] = this.role === 'initiator' ? 0 : 1;
      new DataView(frame.buffer).setBigUint64(2, BigInt(seq), false);
      frame.set(iv, 10);
      frame.set(ct, 22);
      return frame;
    }

    async _handleBinaryFrame(frameBytes) {
      if (this.state !== 'connected') return;
      if (!(frameBytes instanceof Uint8Array) || frameBytes.length <= 22 + 16) return;
      if (frameBytes[0] !== 0x51) return;
      const fromRole = frameBytes[1] === 0 ? 'initiator' : (frameBytes[1] === 1 ? 'responder' : null);
      if (!fromRole || fromRole === this.role) return;
      const dv = new DataView(frameBytes.buffer, frameBytes.byteOffset, frameBytes.byteLength);
      const seqBig = dv.getBigUint64(2, false);
      const seq = Number(seqBig);
      if (!this._checkReplayWindow(seq)) return;
      const iv = frameBytes.subarray(10, 22);
      // Verify IV matches derived rxPrefix || uint64(seq)
      for (let i = 0; i < 4; i++) {
        if (iv[i] !== this.rxPrefix[i]) return;
      }
      if (new DataView(iv.buffer, iv.byteOffset, iv.byteLength).getBigUint64(4, false) !== seqBig) return;
      const ct = frameBytes.subarray(22);
      const aad = encUtf8(JSON.stringify({
        protocol: PROTOCOL,
        transcriptHashHex: this.transcriptHashHex,
        seq,
        fromRole,
        binary: true,
      }));
      this._rxInFlight.add(seq);
      let pt;
      try {
        pt = new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: aad }, this.rxKey, ct));
        this._commitReplayWindow(seq);
      } finally {
        this._rxInFlight.delete(seq);
      }
      if (pt.length < 4) throw new Error('Invalid binary Q-Veil payload');
      const ptDv = new DataView(pt.buffer, pt.byteOffset, pt.byteLength);
      const metaLen = ptDv.getUint32(0, false);
      if (4 + metaLen > pt.length) throw new Error('Invalid binary Q-Veil metadata length');
      const metaObj = JSON.parse(decUtf8(pt.subarray(4, 4 + metaLen)));
      const payloadBytes = pt.subarray(4 + metaLen);
      await this.onBinaryMessage(metaObj, payloadBytes);
    }

    async sendBinaryEncrypted(metaObj, payloadBytes, opts = null) {
      const frame = await this._encryptBinaryFrame(metaObj, payloadBytes);
      if (this._p2pOpen) {
        try {
          await this._sendBinaryViaDataChannel(frame);
          return;
        } catch (_e) {
          this._p2pReady = false;
          this.transport = 'relay';
        }
      }
      await this._postBinary(frame, opts);
    }

    _checkReplayWindow(seq) {
      if (!Number.isInteger(seq) || seq < 0) return false;
      if (this._rxInFlight && this._rxInFlight.has(seq)) return false;
      if (this.rxHighest === -1) return true;
      if (seq > this.rxHighest) return true;
      const diff = this.rxHighest - seq;
      if (diff >= REPLAY_WINDOW_BITS) return false;
      return (this.rxBitmap & (1n << BigInt(diff))) === 0n;
    }

    _commitReplayWindow(seq) {
      if (this.rxHighest === -1) {
        this.rxHighest = seq;
        this.rxBitmap = 1n;
        return;
      }
      if (seq > this.rxHighest) {
        const shift = BigInt(seq - this.rxHighest);
        this.rxBitmap = shift >= REPLAY_WINDOW_BIG ? 1n : (((this.rxBitmap << shift) & REPLAY_WINDOW_MASK) | 1n);
        this.rxHighest = seq;
      } else {
        const diff = this.rxHighest - seq;
        if (diff < REPLAY_WINDOW_BITS) {
          this.rxBitmap |= (1n << BigInt(diff));
        }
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
        if (env.protocol && env.protocol !== PROTOCOL) {
          throw new Error(`Q-Veil handshake rejected: unsupported protocol (${env.protocol})`);
        }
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
        if (env.protocol && env.protocol !== PROTOCOL) {
          throw new Error(`Q-Veil handshake rejected: unsupported protocol (${env.protocol})`);
        }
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
        if (env.protocol && env.protocol !== PROTOCOL) {
          throw new Error(`Q-Veil handshake rejected: unsupported protocol (${env.protocol})`);
        }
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
        if (typeof env.ciphertextB64 !== 'string' || !env.ciphertextB64) return;
        if (!this._checkReplayWindow(env.seq)) return;
        const iv = new Uint8Array(12);
        iv.set(this.rxPrefix, 0);
        new DataView(iv.buffer).setBigUint64(4, BigInt(env.seq), false);
        const aad = encUtf8(JSON.stringify({ protocol: PROTOCOL, transcriptHashHex: this.transcriptHashHex, seq: env.seq, fromRole: env.fromRole }));
        this._rxInFlight.add(env.seq);
        let pt;
        try {
          pt = new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: aad }, this.rxKey, fromB64(env.ciphertextB64)));
          this._commitReplayWindow(env.seq);
        } finally {
          this._rxInFlight.delete(env.seq);
        }
        const msg = JSON.parse(decUtf8(pt));
        if (msg && (msg.kind === 'qveil_rtc_offer' || msg.kind === 'qveil_rtc_answer' || msg.kind === 'qveil_rtc_ice')) {
          await this._handleRtcSignal(msg);
          return;
        }
        if (msg && msg.type === 'qveil_ping') {
          return;
        }
        await this.onMessage(msg);
      }
    }

    async _encryptDataEnvelope(payloadObj) {
      if (this.state !== 'connected') throw new Error('Q-Veil session not connected yet');
      const seq = this.txSeq++;
      const iv = new Uint8Array(12);
      iv.set(this.txPrefix, 0);
      new DataView(iv.buffer).setBigUint64(4, BigInt(seq), false);
      const aad = encUtf8(JSON.stringify({ protocol: PROTOCOL, transcriptHashHex: this.transcriptHashHex, seq, fromRole: this.role }));
      const ct = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: aad }, this.txKey, encUtf8(JSON.stringify(payloadObj))));
      return {
        kind: 'qveil_data',
        protocol: PROTOCOL,
        transcriptHashHex: this.transcriptHashHex,
        fromRole: this.role,
        seq,
        ciphertextB64: toB64(ct),
      };
    }

    async _sendEncryptedViaRelay(payloadObj, opts = null) {
      const envelope = await this._encryptDataEnvelope(payloadObj);
      await this._post(envelope, opts);
    }

    async sendEncrypted(payloadObj, opts = null) {
      const envelope = await this._encryptDataEnvelope(payloadObj);
      if (this._p2pReady && this._dc && this._dc.readyState === 'open') {
        try {
          await this._sendViaDataChannel(envelope);
          return;
        } catch (_e) {
          this._p2pReady = false;
          this.transport = 'relay';
        }
      }
      await this._post(envelope, opts);
    }
  }

  return { QVeilRoomClient, x25519Shared, scrubIceCandidate };
});
