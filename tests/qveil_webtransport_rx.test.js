'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const QVeilWebCodecs = require('../public/qveil_webcodecs.js');
const {
  UftBinaryFrame,
  UftWebTransportBridge,
  UFT_MAX_DATAGRAM_BYTES,
  UFT_V2_VERSION,
  UFT_V2_WIRE_HEADER_SIZE,
  UFT_V2_CLASS_LIVE_VIDEO,
  UFT_V2_FLAG_KEYFRAME,
  UFT_V2_FLAG_FEC,
  UFT_V2_FLAG_INIT,
  UFT_V2_FLAG_INIT_REPIN,
} = QVeilWebCodecs;
const QVeilFec = require('../public/qveil_fec.js');
const QVeilSFrame = require('../public/qveil_sframe.js');
const QVeilLivestream = require('../public/qveil_livestream.js');
const { QVeilLivestreamController } = QVeilLivestream;

function sha256Hex(seed) {
  return crypto.createHash('sha256').update(seed).digest('hex');
}

function makeMockRelayDiscovery(relays) {
  return async (url) => ({
    ok: true,
    status: 200,
    async json() {
      return {
        ok: true,
        version: '2',
        epoch: '2026-12',
        relays,
      };
    },
  });
}

/**
 * In-memory mock WebTransport broker + class matching Go `interop/go/qveil/uft_webtransport.go`:
 * - Enforces pinned `serverCertificateHashes` SHA-256 verification (fail-closed!)
 * - Validates Extended CONNECT URL `/uft/v2/<roomId>?role=<publisher|subscriber|duplex>&maxSpatial=..&maxTemporal=..`
 * - Validates every published datagram / uint32-BE uni-stream frame with `UftBinaryFrame.decode`
 *   (matching Go `UFTWebTransportServer.ingestDatagram` + `ingestStreamFrame`!)
 * - Fans out valid UFT v2 frames from publisher -> all room subscribers via:
 *     - H3 Datagram if `raw.byteLength <= 1150`
 *     - uint32-BE length-prefixed unidirectional stream (`0x54`) if `raw.byteLength > 1150`
 */
function createMockUftRelayHub({
  validCertHashHex,
  strictUftV2 = true,
  failReadyPredicate = null,
  failSendAfter = Infinity,
  dropDatagramPredicate = null,
} = {}) {
  const validHashBuf = validCertHashHex ? Buffer.from(validCertHashHex, 'hex') : null;
  const instances = [];
  const rooms = new Map(); // roomId -> Set<MockWebTransport>
  let connectCount = 0;

  function registerInRoom(roomId, wt) {
    if (!rooms.has(roomId)) rooms.set(roomId, new Set());
    rooms.get(roomId).add(wt);
  }
  function unregisterFromRoom(roomId, wt) {
    const set = rooms.get(roomId);
    if (set) {
      set.delete(wt);
      if (set.size === 0) rooms.delete(roomId);
    }
  }

  function fanOutFrom(sender, rawFrame) {
    if (strictUftV2) {
      // Exact equivalent of Go `if _, _, err := UnmarshalUFTv2Frame(raw); err != nil { s.malform.Add(1); return }`
      UftBinaryFrame.decode(rawFrame);
    }
    const peers = rooms.get(sender.roomId);
    if (!peers) return;
    for (const peer of peers) {
      if (peer === sender || peer.closedFlag) continue;
      if (peer.role !== 'subscriber' && peer.role !== 'duplex') continue;
      if (rawFrame.byteLength <= UFT_MAX_DATAGRAM_BYTES) {
        if (dropDatagramPredicate && dropDatagramPredicate(rawFrame, peer)) {
          continue;
        }
        peer.pushInboundDatagram(rawFrame);
      } else {
        const framed = new Uint8Array(4 + rawFrame.byteLength);
        new DataView(framed.buffer).setUint32(0, rawFrame.byteLength, false);
        framed.set(rawFrame, 4);
        // Deliver fragmented across 3 chunks (splitting the 4-byte uint32 BE prefix too!)
        peer.pushInboundUniStreamChunks([
          framed.subarray(0, 2),
          framed.subarray(2, Math.min(framed.byteLength, 1024)),
          framed.subarray(Math.min(framed.byteLength, 1024)),
        ]);
      }
    }
  }

  class MockWebTransport {
    constructor(url, opts = {}) {
      this.url = url;
      this.opts = opts;
      this.connectIndex = ++connectCount;
      this.closedFlag = false;
      this.writtenDatagrams = [];
      this.writtenUniStreams = [];
      this.cancelledReaders = 0;
      this._sendCount = 0;
      this._inboundDatagrams = [];
      this._inboundUniStreams = [];
      this._resolveDgRead = null;
      this._resolveUniRead = null;
      this._resolveClosed = null;
      this._rejectClosed = null;
      this.closed = new Promise((resolve, reject) => {
        this._resolveClosed = resolve;
        this._rejectClosed = reject;
      });

      const parsed = new URL(url);
      const segments = parsed.pathname.split('/').filter(Boolean);
      this.roomId = decodeURIComponent(segments[segments.length - 1] || 'default');
      this.role = parsed.searchParams.get('role') || 'duplex';
      this.maxSpatial = parsed.searchParams.get('maxSpatial');
      this.maxTemporal = parsed.searchParams.get('maxTemporal');

      // Enforce W3C serverCertificateHashes TLS pin check
      let readyErr = null;
      if (failReadyPredicate) {
        const reason = failReadyPredicate(this);
        if (reason) readyErr = new Error(typeof reason === 'string' ? reason : 'WebTransport handshake failed');
      }
      if (!readyErr && validHashBuf) {
        const pins = Array.isArray(opts.serverCertificateHashes) ? opts.serverCertificateHashes : [];
        const matched = pins.some(
          (p) => p && p.algorithm === 'sha-256' && p.value && Buffer.from(p.value).equals(validHashBuf)
        );
        if (!matched) {
          readyErr = new Error('ERR_CERT_AUTHORITY_INVALID: serverCertificateHashes SHA-256 pin mismatch');
        }
      }

      if (readyErr) {
        this.ready = Promise.reject(readyErr);
        // Prevent unhandled rejection when caller catches ready
        this.closed.catch(() => {});
      } else {
        registerInRoom(this.roomId, this);
        this.ready = Promise.resolve();
      }

      this.datagrams = {
        writable: {
          getWriter: () => ({
            write: async (chunk) => {
              this._sendCount += 1;
              if (this._sendCount > failSendAfter) {
                throw new Error('datagram send failed: QUIC path lost');
              }
              const copy = new Uint8Array(chunk);
              this.writtenDatagrams.push(copy);
              fanOutFrom(this, copy);
            },
            close: async () => {},
            releaseLock() {},
          }),
        },
        readable: {
          getReader: () => ({
            read: () => {
              if (this.closedFlag) return Promise.resolve({ value: undefined, done: true });
              if (this._inboundDatagrams.length > 0) {
                return Promise.resolve({ value: this._inboundDatagrams.shift(), done: false });
              }
              return new Promise((resolve) => {
                this._resolveDgRead = resolve;
              });
            },
            cancel: async () => {
              this.cancelledReaders += 1;
              this.closedFlag = true;
              if (this._resolveDgRead) {
                const r = this._resolveDgRead;
                this._resolveDgRead = null;
                r({ value: undefined, done: true });
              }
            },
            releaseLock() {},
          }),
        },
      };

      this.incomingUnidirectionalStreams = {
        getReader: () => ({
          read: () => {
            if (this.closedFlag) return Promise.resolve({ value: undefined, done: true });
            if (this._inboundUniStreams.length > 0) {
              return Promise.resolve({ value: this._inboundUniStreams.shift(), done: false });
            }
            return new Promise((resolve) => {
              this._resolveUniRead = resolve;
            });
          },
          cancel: async () => {
            this.cancelledReaders += 1;
            this.closedFlag = true;
            if (this._resolveUniRead) {
              const r = this._resolveUniRead;
              this._resolveUniRead = null;
              r({ value: undefined, done: true });
            }
          },
          releaseLock() {},
        }),
      };

      instances.push(this);
    }

    async createUnidirectionalStream() {
      this._sendCount += 1;
      if (this._sendCount > failSendAfter) {
        throw new Error('unidirectional stream open failed: QUIC path lost');
      }
      const chunks = [];
      let closed = false;
      const record = { chunks, get closed() { return closed; } };
      this.writtenUniStreams.push(record);
      return {
        getWriter: () => ({
          write: async (chunk) => {
            chunks.push(new Uint8Array(chunk));
          },
          close: async () => {
            closed = true;
            const total = Buffer.concat(chunks.map((c) => Buffer.from(c)));
            // Parse uint32 BE length-prefixed UFT frames (exact match with Go handleIncomingUniStream)
            let off = 0;
            while (off + 4 <= total.length) {
              const len = total.readUInt32BE(off);
              off += 4;
              const frame = new Uint8Array(total.subarray(off, off + len));
              off += len;
              fanOutFrom(this, frame);
            }
          },
          releaseLock() {},
        }),
      };
    }

    pushInboundDatagram(bytes) {
      if (this.closedFlag) return;
      const copy = new Uint8Array(bytes);
      if (this._resolveDgRead) {
        const r = this._resolveDgRead;
        this._resolveDgRead = null;
        r({ value: copy, done: false });
      } else {
        this._inboundDatagrams.push(copy);
      }
    }

    pushInboundUniStreamChunks(chunkList) {
      if (this.closedFlag) return;
      let idx = 0;
      const readable = {
        getReader: () => ({
          read: async () => {
            if (idx < chunkList.length) {
              return { value: new Uint8Array(chunkList[idx++]), done: false };
            }
            return { value: undefined, done: true };
          },
          cancel: async () => {
            this.cancelledReaders += 1;
            idx = chunkList.length;
          },
          releaseLock() {},
        }),
      };
      if (this._resolveUniRead) {
        const r = this._resolveUniRead;
        this._resolveUniRead = null;
        r({ value: readable, done: false });
      } else {
        this._inboundUniStreams.push(readable);
      }
    }

    pushBlockingUniStream() {
      let resolvePending = null;
      let cancelled = false;
      const readable = {
        getReader: () => ({
          read: () => {
            if (cancelled) return Promise.resolve({ value: undefined, done: true });
            return new Promise((resolve) => {
              resolvePending = resolve;
            });
          },
          cancel: async () => {
            cancelled = true;
            this.cancelledReaders += 1;
            if (resolvePending) {
              const r = resolvePending;
              resolvePending = null;
              r({ value: undefined, done: true });
            }
          },
          releaseLock() {},
        }),
      };
      if (this._resolveUniRead) {
        const r = this._resolveUniRead;
        this._resolveUniRead = null;
        r({ value: readable, done: false });
      } else {
        this._inboundUniStreams.push(readable);
      }
    }

    simulateServerDrop(errMessage = null) {
      this.closedFlag = true;
      unregisterFromRoom(this.roomId, this);
      if (this._resolveDgRead) {
        const r = this._resolveDgRead;
        this._resolveDgRead = null;
        r({ value: undefined, done: true });
      }
      if (this._resolveUniRead) {
        const r = this._resolveUniRead;
        this._resolveUniRead = null;
        r({ value: undefined, done: true });
      }
      if (errMessage && this._rejectClosed) {
        const rej = this._rejectClosed;
        this._resolveClosed = null;
        this._rejectClosed = null;
        rej(new Error(errMessage));
      } else if (this._resolveClosed) {
        const res = this._resolveClosed;
        this._resolveClosed = null;
        this._rejectClosed = null;
        res();
      }
    }

    close() {
      this.simulateServerDrop(null);
    }
  }

  return { MockWebTransport, instances, rooms };
}

function createMockMediaSourceEnv() {
  const appendedByVideo = new WeakMap();

  class MockSourceBuffer {
    constructor(videoEl) {
      this.videoEl = videoEl;
      this.mode = 'segments';
      this.updating = false;
      this.buffered = { length: 0, start: () => 0, end: () => 0 };
      this._listeners = new Map();
    }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, []);
      this._listeners.get(type).push(fn);
    }
    appendBuffer(chunk) {
      const list = appendedByVideo.get(this.videoEl);
      list.push(new Uint8Array(chunk));
      for (const fn of this._listeners.get('updateend') || []) {
        fn();
      }
    }
  }

  class MockMediaSource {
    constructor() {
      this.readyState = 'open';
      this._listeners = new Map();
      this._videoEl = null;
    }
    static isTypeSupported() {
      return true;
    }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, []);
      this._listeners.get(type).push(fn);
      if (type === 'sourceopen') {
        queueMicrotask(() => fn());
      }
    }
    addSourceBuffer() {
      return new MockSourceBuffer(this._videoEl);
    }
    endOfStream() {
      this.readyState = 'ended';
    }
  }

  const blobMap = new Map();
  let nextBlobId = 1;
  const origCreateObjectURL = URL.createObjectURL;
  const origRevokeObjectURL = URL.revokeObjectURL;

  function makeVideoEl() {
    const el = {
      paused: false,
      muted: false,
      currentTime: 0,
      buffered: { length: 0 },
      _src: '',
      _srcObject: null,
      get src() {
        return this._src;
      },
      set src(v) {
        this._src = v;
        const ms = blobMap.get(v);
        if (ms) ms._videoEl = el;
      },
      get srcObject() {
        return this._srcObject;
      },
      set srcObject(v) {
        this._srcObject = v;
        if (v && typeof v === 'object') v._videoEl = el;
      },
      play: () => Promise.resolve(),
      pause: () => {},
      load: () => {},
      removeAttribute: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
    };
    appendedByVideo.set(el, []);
    return el;
  }

  const prevMS = globalThis.MediaSource;
  const prevMMS = globalThis.ManagedMediaSource;
  globalThis.MediaSource = MockMediaSource;
  URL.createObjectURL = (ms) => {
    const id = `blob:mock-${nextBlobId++}`;
    blobMap.set(id, ms);
    return id;
  };
  URL.revokeObjectURL = (id) => {
    blobMap.delete(id);
  };

  return {
    makeVideoEl,
    getAppended: (el) => appendedByVideo.get(el) || [],
    restore() {
      if (prevMS === undefined) delete globalThis.MediaSource;
      else globalThis.MediaSource = prevMS;
      if (prevMMS === undefined) delete globalThis.ManagedMediaSource;
      else globalThis.ManagedMediaSource = prevMMS;
      URL.createObjectURL = origCreateObjectURL;
      URL.revokeObjectURL = origRevokeObjectURL;
    },
  };
}

// ============================================================================
// TEST 1: Go uft_webtransport.go bit-exact wire format + Subscriber RX loops
// ============================================================================
test('Test #1: UftBinaryFrame & UftWebTransportBridge subscriber RX match Go uft_webtransport.go wire format bit-for-bit across datagrams (<1150 B) and unidirectional streams (>1200 B keyframes)', async () => {
  // Verify UftBinaryFrame matches QVeilSFrame.marshalUFTv2Frame & Go uft_v2.go bit-for-bit
  const samplePayload = crypto.randomBytes(64);
  const hdr = {
    version: UFT_V2_VERSION,
    streamClass: UFT_V2_CLASS_LIVE_VIDEO,
    epoch: 7,
    senderKID: 0x12345678,
    seq: 42n,
    spatialLayer: 1,
    temporalLayer: 2,
    flags: UFT_V2_FLAG_KEYFRAME,
  };
  const encodedWc = UftBinaryFrame.encode(hdr, samplePayload);
  const encodedSf = QVeilSFrame.marshalUFTv2Frame(hdr, samplePayload);
  assert.equal(encodedWc.byteLength, UFT_V2_WIRE_HEADER_SIZE + 64);
  assert.deepEqual(Buffer.from(encodedWc), Buffer.from(encodedSf), 'UftBinaryFrame MUST match QVeilSFrame/Go UFTv2 bit-for-bit');

  const decoded = UftBinaryFrame.decode(encodedWc);
  assert.equal(decoded.header.version, 2);
  assert.equal(decoded.header.streamClass, UFT_V2_CLASS_LIVE_VIDEO);
  assert.equal(decoded.header.epoch, 7);
  assert.equal(decoded.header.senderKID, 0x12345678);
  assert.equal(decoded.header.seq, 42n);
  assert.equal(decoded.header.spatialLayer, 1);
  assert.equal(decoded.header.temporalLayer, 2);
  assert.equal(decoded.header.flags, UFT_V2_FLAG_KEYFRAME);
  assert.deepEqual(Buffer.from(decoded.payload), samplePayload);

  // Discover best lowest-RTT PQ-pinned relay (NL 14ms beats SE 48ms)
  const nlHash = sha256Hex('nl-ams-live-cert');
  const seHash = sha256Hex('se-sto-live-cert');
  const fetchFn = makeMockRelayDiscovery([
    {
      idHex: 'a'.repeat(64),
      jurisdiction: 'SE',
      asn: 202053,
      webTransportUrl: 'https://145.225.90.111:8448/uft/v2',
      quicAddr: '145.225.90.111:8449',
      serverCertificateHashes: [seHash],
      alive: true,
      rttMs: 48,
    },
    {
      idHex: 'b'.repeat(64),
      jurisdiction: 'NL',
      asn: 202053,
      webTransportUrl: 'https://5.22.211.107:8448/uft/v2',
      quicAddr: '5.22.211.107:8449',
      serverCertificateHashes: [nlHash],
      alive: true,
      rttMs: 14,
    },
  ]);

  const { MockWebTransport, instances } = createMockUftRelayHub({
    validCertHashHex: nlHash,
    strictUftV2: true,
  });

  const pub = new UftWebTransportBridge({
    discoveryUrl: 'https://vpn.tsotchke.net/v1/uft/relays',
    fetchFn,
    roomId: 'room-wave125-alpha',
    role: 'publisher',
    WebTransport: MockWebTransport,
  });

  const received = [];
  const sub = new UftWebTransportBridge({
    discoveryUrl: 'https://vpn.tsotchke.net/v1/uft/relays',
    fetchFn,
    roomId: 'room-wave125-alpha',
    role: 'subscriber',
    maxSpatial: 2,
    maxTemporal: 2,
    WebTransport: MockWebTransport,
    onFrame: (frame, meta) => {
      received.push({ frame: Buffer.from(frame), meta });
    },
  });

  const pubConn = await pub.connect();
  const subConn = await sub.connect();
  assert.equal(pubConn.connected, true);
  assert.equal(subConn.connected, true);
  assert.equal(
    instances[0].url,
    'https://5.22.211.107:8448/uft/v2/room-wave125-alpha?role=publisher',
    'Publisher connects to lowest-RTT pinned relay with ?role=publisher'
  );
  assert.equal(
    instances[1].url,
    'https://5.22.211.107:8448/uft/v2/room-wave125-alpha?role=subscriber&maxSpatial=2&maxTemporal=2',
    'Subscriber Extended CONNECT URL matches Go parseWebTransportSessionParams bit-for-bit'
  );

  // Send low-latency datagram (< 1150 B)
  const smallPayload = crypto.randomBytes(600);
  const smallUft = UftBinaryFrame.encode({ epoch: 0, senderKID: 99, seq: 1n, flags: 0 }, smallPayload);
  assert.ok(smallUft.byteLength < 1150);
  const dgSend = await pub.sendFrame(smallUft);
  assert.equal(dgSend.transport, 'webtransport-datagram');

  // Send large 64 KiB keyframe (> 1200 B -> uint32 BE unidirectional stream)
  const keyframePayload = crypto.randomBytes(64 * 1024);
  const kfUft = UftBinaryFrame.encode(
    { epoch: 0, senderKID: 99, seq: 2n, flags: UFT_V2_FLAG_KEYFRAME },
    keyframePayload
  );
  const uniSend = await pub.sendFrame(kfUft);
  assert.equal(uniSend.transport, 'webtransport-unistream');

  await new Promise((r) => setTimeout(r, 25));
  assert.equal(received.length, 2);
  assert.equal(received[0].meta.transport, 'webtransport-datagram');
  assert.equal(received[0].meta.uftHeader.seq, 1n);
  assert.deepEqual(received[0].frame, Buffer.from(smallUft));
  assert.equal(received[1].meta.transport, 'webtransport-unistream');
  assert.equal(received[1].meta.uftHeader.seq, 2n);
  assert.equal(received[1].meta.uftHeader.flags, UFT_V2_FLAG_KEYFRAME);
  assert.deepEqual(received[1].frame, Buffer.from(kfUft));

  await sub.close();
  await pub.close();
  assert.equal(sub._loopPromises.size, 0, 'Zero leaked async RX loops after close()');
  assert.equal(sub._activeUniReaders.size, 0, 'Zero leaked uni-stream readers after close()');
});

// ============================================================================
// TEST 2: Bridge RS-FEC datagram recovery, auto-reconnect backoff, & clean teardown
// ============================================================================
test('Test #2: UftWebTransportBridge recovers dropped RS-FEC datagrams via QVeilFec, auto-reconnects with backoff on drop, and cancels all readers on close()', async () => {
  const chHash = sha256Hex('ch-zrh-cert');
  let dgIdx = 0;
  const { MockWebTransport, instances } = createMockUftRelayHub({
    validCertHashHex: chHash,
    strictUftV2: true,
    // Drop shards #1 and #3 out of 6 (33% UDP loss!)
    dropDatagramPredicate: () => {
      const idx = dgIdx++;
      return idx === 1 || idx === 3;
    },
  });

  const w3cPins = [{ algorithm: 'sha-256', value: Buffer.from(chHash, 'hex') }];
  const pub = new UftWebTransportBridge({
    relayUrl: 'https://89.46.232.63:8448/uft/v2',
    roomId: 'fec-reconnect-room',
    role: 'publisher',
    serverCertificateHashes: w3cPins,
    WebTransport: MockWebTransport,
  });

  const subFrames = [];
  const reconnectEvents = [];
  const closeEvents = [];
  const sub = new UftWebTransportBridge({
    relayUrl: 'https://89.46.232.63:8448/uft/v2',
    roomId: 'fec-reconnect-room',
    role: 'subscriber',
    serverCertificateHashes: w3cPins,
    WebTransport: MockWebTransport,
    enableFecDecode: true,
    fecModule: QVeilFec,
    autoReconnect: true,
    reconnectBaseDelayMs: 20,
    reconnectMaxDelayMs: 80,
    maxReconnectAttempts: 3,
    onFrame: (frame, meta) => subFrames.push({ frame: Buffer.from(frame), meta }),
    onClose: (ev) => closeEvents.push(ev),
    onReconnect: (ev) => reconnectEvents.push(ev),
  });

  await pub.connect();
  await sub.connect();

  // Packetize a 3200 B media payload into 4 data + 2 parity = 6 RS-FEC shards (each <= 900 B -> datagrams!)
  const origMedia = crypto.randomBytes(3200);
  const packetizer = new QVeilFec.FecFramePacketizer({ dataCount: 4, parityCount: 2 });
  const shards = packetizer.packetize(origMedia, { dataCount: 4, parityCount: 2 });
  assert.equal(shards.length, 6);

  for (let i = 0; i < shards.length; i++) {
    const uftShard = UftBinaryFrame.encode(
      { epoch: 1, senderKID: 7, seq: BigInt(100 + i), flags: UFT_V2_FLAG_FEC },
      shards[i]
    );
    assert.ok(uftShard.byteLength <= UFT_MAX_DATAGRAM_BYTES);
    await pub.sendFrame(uftShard);
  }

  await new Promise((r) => setTimeout(r, 25));
  assert.equal(subFrames.length, 1, 'RS-FEC decoder must emit exactly 1 reconstructed frame despite 2 lost datagrams');
  assert.equal(subFrames[0].meta.fecRecovered, true);
  assert.deepEqual(subFrames[0].frame, origMedia);
  assert.equal(sub.stats.fecRecoveredBlocks, 1);

  // Inject an in-flight blocking uni-stream, then simulate server drop -> auto-reconnect!
  const firstSubTransport = instances[1];
  firstSubTransport.pushBlockingUniStream();
  await new Promise((r) => setTimeout(r, 10));
  firstSubTransport.simulateServerDrop('QUIC idle timeout');

  // Wait for exponential backoff reconnect (~20ms)
  await new Promise((r) => setTimeout(r, 90));
  assert.ok(closeEvents.length >= 1 && closeEvents[0].willReconnect === true);
  assert.equal(reconnectEvents.length, 1, 'Subscriber must auto-reconnect cleanly');
  assert.equal(sub.connected, true);
  assert.equal(sub.stats.reconnects, 1);

  // Send a post-reconnect frame -> delivered cleanly on new transport!
  const postFrame = UftBinaryFrame.encode({ epoch: 1, senderKID: 7, seq: 200n, flags: 0 }, crypto.randomBytes(120));
  await pub.sendFrame(postFrame);
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(subFrames.length, 2);
  assert.deepEqual(subFrames[1].frame, Buffer.from(postFrame));

  // Push another blocking uni-stream on active transport and verify close() cancels EVERY reader cleanly!
  const activeSubTransport = instances[instances.length - 1];
  activeSubTransport.pushBlockingUniStream();
  await new Promise((r) => setTimeout(r, 10));
  await sub.close();
  await pub.close();
  assert.ok(activeSubTransport.cancelledReaders >= 2, 'close() must cancel datagram + uni-stream readers');
  assert.equal(sub._loopPromises.size, 0, 'Zero leaked async loops after close()');
  assert.equal(sub._activeUniReaders.size, 0, 'Zero leaked in-flight uni-stream readers after close()');
});

// ============================================================================
// TEST 3: Mixed Chrome (WT + SSE) & Safari (SSE-only) Dual-Delivery + Dedup + SFrame Anti-Replay
// ============================================================================
test('Test #3: Mixed Chrome (WebTransport + SSE) and Safari (SSE-only) dual-delivery plays simultaneously with strict frame dedup, RS-FEC recovery, out-of-order SSE repair, and ZERO SFrame replay false-positives', async () => {
  const mseEnv = createMockMediaSourceEnv();
  const prevWT = globalThis.WebTransport;
  try {
    const pqKey = new Uint8Array(crypto.randomBytes(32));
    const jpHash = sha256Hex('jp-tyo-cert');
    const fetchFn = makeMockRelayDiscovery([
      {
        idHex: 'c'.repeat(64),
        jurisdiction: 'JP',
        asn: 9009,
        webTransportUrl: 'https://185.195.66.57:8448/uft/v2',
        quicAddr: '185.195.66.57:8449',
        serverCertificateHashes: [jpHash],
        alive: true,
        rttMs: 11,
      },
    ]);

    // Configure mock relay hub to drop 2 of 6 RS-FEC shards on FEC frames AND drop seq=4 datagram on WT
    let fecDropCounter = 0;
    const { MockWebTransport } = createMockUftRelayHub({
      validCertHashHex: jpHash,
      strictUftV2: true,
      dropDatagramPredicate: (rawFrame) => {
        const dec = UftBinaryFrame.tryDecode(rawFrame);
        if (!dec) return false;
        // Drop seq=4 on WT so HTTP/SSE must repair the gap out-of-order!
        if (dec.header.seq === 4n && (dec.header.flags & UFT_V2_FLAG_FEC) === 0) {
          return true;
        }
        // Drop 2 out of 6 RS-FEC datagram shards on FEC block!
        if ((dec.header.flags & UFT_V2_FLAG_FEC) !== 0) {
          const idx = fecDropCounter++;
          return idx === 0 || idx === 2;
        }
        return false;
      },
    });

    // Shared SSE room fan-out bus simulating HTTP/SSE delivery to BOTH Chrome & Safari
    const sseListeners = [];
    const sseControlListeners = [];
    const ssePostedFrames = [];
    const broadcasterRoom = {
      state: 'connected',
      mode: 'broadcast',
      role: 'initiator',
      roomId: 'dual-mixed-room-125',
      transport: 'relay',
      baseUrl: 'https://workbench.tsotchke.net',
      mediaSessionKey: pqKey,
      sendEncrypted: async (msg) => {
        for (const fn of sseControlListeners) {
          await fn(msg);
        }
      },
      sendBinaryEncrypted: async (meta, encryptedFrame) => {
        ssePostedFrames.push({ meta, encryptedFrame: new Uint8Array(encryptedFrame) });
        // Simulate SSE arriving slightly after WebTransport (10ms) except for concurrent race on seq=2
        if (meta.seq === 2) {
          await Promise.all(sseListeners.map((fn) => fn(meta, new Uint8Array(encryptedFrame))));
        } else {
          setTimeout(() => {
            for (const fn of sseListeners) {
              fn(meta, new Uint8Array(encryptedFrame)).catch(() => {});
            }
          }, 15);
        }
      },
    };

    const viewerRoomBase = {
      state: 'connected',
      mode: 'broadcast',
      role: 'responder',
      roomId: 'dual-mixed-room-125',
      transport: 'relay',
      baseUrl: 'https://workbench.tsotchke.net',
      mediaSessionKey: pqKey,
    };

    // 1. Broadcaster (Chrome with WebTransport dual-delivery enabled)
    globalThis.WebTransport = MockWebTransport;
    const broadcaster = new QVeilLivestreamController({
      roomClient: broadcasterRoom,
      epochRotationMs: 0,
      enableFec: true,
      fecModule: QVeilFec,
      enableWebTransportDualDelivery: true,
      webTransportFetch: fetchFn,
    });
    const pubUpg = await broadcaster.tryUpgradeWebTransport({ role: 'publisher' });
    assert.equal(pubUpg.upgraded, true);
    assert.equal(broadcaster.activeMediaTransport, 'webtransport');

    // 2. Chrome Subscriber (WebTransport + SSE dual-delivery + strict SFrame 1024-bit anti-replay context!)
    const chromeVideo = mseEnv.makeVideoEl();
    const chromeSFrameCtx = new QVeilSFrame.SFrameContext({ replayProtection: true });
    const chromeDecoded = [];
    const chromeReplayErrors = [];
    const chrome = new QVeilLivestreamController({
      roomClient: { ...viewerRoomBase },
      remoteVideoEl: chromeVideo,
      epochRotationMs: 0,
      enableFec: true,
      fecModule: QVeilFec,
      enableWebTransportDualDelivery: true,
      webTransportAutoReconnect: false,
      webTransportFetch: fetchFn,
      sframeContext: chromeSFrameCtx,
      seenFrameSeqWindowSize: 2048,
      onDecryptedFrame: (f) => chromeDecoded.push(f),
      onError: (e) => chromeReplayErrors.push(e),
    });
    const chromeSubAttach = await chrome.tryAttachSubscriberWebTransport();
    assert.equal(chromeSubAttach.attached, true);
    assert.equal(chrome.activeMediaTransport, 'webtransport');

    // 3. Safari Subscriber (NO WebTransport API — SSE-only!)
    delete globalThis.WebTransport;
    const safariVideo = mseEnv.makeVideoEl();
    const safariDecoded = [];
    const safari = new QVeilLivestreamController({
      roomClient: { ...viewerRoomBase },
      remoteVideoEl: safariVideo,
      epochRotationMs: 0,
      enableWebTransportDualDelivery: true,
      webTransport: null,
      webTransportFetch: fetchFn,
      onDecryptedFrame: (f) => safariDecoded.push(f),
    });
    const safariSubAttach = await safari.tryAttachSubscriberWebTransport();
    assert.equal(safariSubAttach.attached, false);
    assert.equal(safariSubAttach.reason, 'webtransport_unavailable');
    assert.equal(safari.activeMediaTransport, 'http_sse');

    // Wire SSE control + binary listeners to BOTH Chrome and Safari
    sseControlListeners.push((msg) => chrome.handleControlMessage(msg));
    sseControlListeners.push((msg) => safari.handleControlMessage(msg));
    sseListeners.push(async (meta, frame) => {
      try {
        await chrome.handleBinaryMessage(meta, frame);
      } catch (err) {
        chromeReplayErrors.push(err);
      }
    });
    sseListeners.push(async (meta, frame) => {
      await safari.handleBinaryMessage(meta, frame);
    });

    // Restore global WebTransport for broadcaster/Chrome
    globalThis.WebTransport = MockWebTransport;

    // Broadcast mixed workload:
    // seq=0: MSE init segment (2048 B -> WT uni-stream + HTTP/SSE)
    const initSeg = crypto.randomBytes(2048);
    await broadcaster.sendLiveChunk(initSeg, { isInit: true, privacyTier: 'standard', enableFec: false });

    // seq=1, then let SSE deliver seq=0 & seq=1 in order (matching QVeilRoomClient sequential SSE queue)
    // before racing seq=2 concurrently across WT + SSE, then seq=3
    const smallFrames = [crypto.randomBytes(500), crypto.randomBytes(500), crypto.randomBytes(500)];
    await broadcaster.sendLiveChunk(smallFrames[0], { isInit: false, privacyTier: 'standard', enableFec: false });
    await new Promise((r) => setTimeout(r, 25));
    await broadcaster.sendLiveChunk(smallFrames[1], { isInit: false, privacyTier: 'standard', enableFec: false });
    await broadcaster.sendLiveChunk(smallFrames[2], { isInit: false, privacyTier: 'standard', enableFec: false });

    // seq=4 (dropped on WT, repaired by SSE!), seq=5 (arrives on WT ahead of seq=4!)
    const gapFrame4 = crypto.randomBytes(500);
    const frame5 = crypto.randomBytes(500);
    await broadcaster.sendLiveChunk(gapFrame4, { isInit: false, privacyTier: 'standard', enableFec: false });
    await broadcaster.sendLiveChunk(frame5, { isInit: false, privacyTier: 'standard', enableFec: false });

    // seq=6: Large 64 KiB keyframe (WT uni-stream + HTTP/SSE)
    const keyframe64k = crypto.randomBytes(64 * 1024);
    await broadcaster.sendLiveChunk(keyframe64k, {
      isInit: false,
      isKeyframe: true,
      privacyTier: 'standard',
      enableFec: false,
    });

    // seq=7: 4400 B frame with RS-FEC enabled on WT (6 shards, 2 dropped -> recovered by RS parity on Chrome!)
    //        AND clean single unsplit HTTP/SSE frame for Safari!
    const fecFrame = crypto.randomBytes(4400);
    const fecRes = await broadcaster.sendLiveChunk(fecFrame, {
      isInit: false,
      privacyTier: 'standard',
      enableFec: true,
    });
    assert.ok(Array.isArray(fecRes.fecShards) && fecRes.fecShards.length >= 6, 'Dual-delivery FEC emits RS shards on WT');

    // Epoch rotation (`ratchetNow()` -> re-announces + re-pins init seq=8, then Epoch 1 frame seq=9)
    await broadcaster.ratchetNow();
    const epoch1Frame = crypto.randomBytes(400);
    await broadcaster.sendLiveChunk(epoch1Frame, { isInit: false, privacyTier: 'standard', enableFec: false });

    // Let all SSE delayed deliveries settle
    await new Promise((r) => setTimeout(r, 90));

    // Verify ZERO SFrame anti-replay false positives on Chrome!
    assert.equal(
      chromeReplayErrors.length,
      0,
      `Expected ZERO SFrame replay errors on Chrome dual-delivery, got: ${chromeReplayErrors.map((e) => String(e))}`
    );

    // Total unique frames sent = 10 (seqs 0..9, including seq=8 init repin)
    assert.equal(ssePostedFrames.length, 10, 'Broadcaster MUST deliver every frame over HTTP/SSE for Safari');

    // Verify Chrome received EVERY unique seq 0..9 EXACTLY ONCE!
    const chromeSeqs = chromeDecoded.map((f) => f.seq).sort((a, b) => a - b);
    assert.deepEqual(chromeSeqs, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], 'Chrome must decode every unique seq exactly once');
    assert.ok(chrome.wtFramesRx >= 7, `Chrome must receive majority of frames over WebTransport (got ${chrome.wtFramesRx})`);
    assert.ok(chrome.sseFramesRx >= 1, `Chrome must recover dropped seq=4 via SSE (got ${chrome.sseFramesRx})`);
    assert.ok(chrome.dedupedFrames >= 8, `Chrome must deduplicate duplicate WT/SSE arrivals (got ${chrome.dedupedFrames})`);
    assert.equal(chrome.fecRecoveredFrames, 1, 'Chrome must recover the 2-dropped-shard RS-FEC frame on WebTransport');
    assert.equal(chrome.activeMediaTransport, 'webtransport');

    // Verify Chrome MSE SourceBuffer received 8 strictly monotonic appends:
    // seq=4 arrived late via SSE after seq=5 was already appended via WT so M-4 drops it before MSE,
    // and seq=8 is a verified initRepin skipped since _initAppended=true.
    const chromeAppends = mseEnv.getAppended(chromeVideo);
    assert.equal(chromeAppends.length, 8, 'Chrome MSE SourceBuffer must NEVER double-append or append backward out-of-order frames');
    assert.equal(
      chromeAppends.some((buf) => Buffer.from(buf).equals(gapFrame4)),
      false,
      'Out-of-order late SSE frame seq=4 MUST NOT append backward after seq=5 in MSE mode=sequence'
    );

    // Verify Safari (SSE-only) received EVERY unique seq 0..9 cleanly without black-screening!
    const safariSeqs = safariDecoded.map((f) => f.seq).sort((a, b) => a - b);
    assert.deepEqual(safariSeqs, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], 'Safari must decode every unique seq via HTTP/SSE');
    assert.equal(safari.wtFramesRx, 0);
    assert.equal(safari.sseFramesRx, 10);
    assert.equal(safari.dedupedFrames, 0);
    assert.equal(safari.activeMediaTransport, 'http_sse');
    const safariAppends = mseEnv.getAppended(safariVideo);
    assert.equal(safariAppends.length, 9, 'Safari MSE SourceBuffer must play all 9 media segments smoothly');

    // Verify exact byte integrity of keyframe & RS-FEC frame on BOTH Chrome and Safari
    const chromeKf = chromeDecoded.find((f) => f.seq === 6);
    const safariKf = safariDecoded.find((f) => f.seq === 6);
    assert.deepEqual(Buffer.from(chromeKf.plainBytes), keyframe64k);
    assert.deepEqual(Buffer.from(safariKf.plainBytes), keyframe64k);

    const chromeFec = chromeDecoded.find((f) => f.seq === 7);
    const safariFec = safariDecoded.find((f) => f.seq === 7);
    assert.deepEqual(Buffer.from(chromeFec.plainBytes), fecFrame);
    assert.deepEqual(Buffer.from(safariFec.plainBytes), fecFrame);
    assert.equal(chromeFec.fecRecovered, true);

    // Bounded seenFrameSeqs window check (cap = 16 -> never exceeds 16 entries)
    const boundedCtrl = new QVeilLivestreamController({
      roomClient: { ...viewerRoomBase },
      epochRotationMs: 0,
      enableWebTransportDualDelivery: true,
      seenFrameSeqWindowSize: 16,
    });
    for (let i = 0; i < 40; i++) {
      boundedCtrl._markFrameSeqSeen(`s:0:${i}`);
    }
    assert.equal(boundedCtrl.seenFrameSeqs.size, 16, 'seenFrameSeqs window MUST stay bounded');
    assert.equal(boundedCtrl.seenFrameSeqs.has('s:0:0'), false);
    assert.equal(boundedCtrl.seenFrameSeqs.has('s:0:39'), true);

    await chrome.stop();
    await safari.stop();
    await broadcaster.stop();
    await boundedCtrl.stop();
  } finally {
    if (prevWT === undefined) delete globalThis.WebTransport;
    else globalThis.WebTransport = prevWT;
    mseEnv.restore();
  }
});

// ============================================================================
// TEST 4: Clean HTTP/SSE Fallback on Mid-Stream WT Disconnect & Cert Hash Failure
// ============================================================================
test('Test #4: Subscriber and broadcaster fall back cleanly to HTTP/SSE when cert hash fails or WebTransport disconnects mid-stream', async () => {
  const prevWT = globalThis.WebTransport;
  try {
    const pqKey = new Uint8Array(crypto.randomBytes(32));
    const realHash = sha256Hex('real-relay-cert');
    const wrongHash = sha256Hex('rogue-mitm-cert');

    // --- Case A: Cert hash pin mismatch -> fail-closed rejection & immediate HTTP/SSE fallback ---
    const { MockWebTransport: PinRejectWT } = createMockUftRelayHub({
      validCertHashHex: realHash,
    });
    globalThis.WebTransport = PinRejectWT;

    const badPinEvents = [];
    const badPinDecoded = [];
    const badPinSub = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        mode: 'broadcast',
        role: 'responder',
        roomId: 'fallback-room-125',
        transport: 'relay',
        mediaSessionKey: pqKey,
      },
      epochRotationMs: 0,
      enableWebTransportDualDelivery: true,
      webTransportFetch: makeMockRelayDiscovery([
        {
          idHex: 'd'.repeat(64),
          jurisdiction: 'CA',
          asn: 9009,
          webTransportUrl: 'https://92.243.64.215:8448/uft/v2',
          serverCertificateHashes: [wrongHash], // mismatches relay cert -> fail-closed!
          alive: true,
          rttMs: 12,
        },
      ]),
      onEvent: (e) => badPinEvents.push(e),
      onDecryptedFrame: (f) => badPinDecoded.push(f),
    });

    const attachBadPin = await badPinSub.tryAttachSubscriberWebTransport();
    assert.equal(attachBadPin.attached, false);
    assert.match(attachBadPin.reason, /pin mismatch/i);
    assert.equal(badPinSub.activeMediaTransport, 'http_sse');
    assert.ok(badPinEvents.some((e) => e.type === 'webtransport_fallback'));

    // HTTP/SSE frames STILL decrypt and play cleanly!
    const key0 = await QVeilLivestream.deriveMediaEpochKey(pqKey, 0, 'stream-fallback');
    const enc0 = await QVeilLivestream.encryptMediaFrame(
      key0.mediaKey,
      key0.ivPrefix,
      0,
      0,
      new TextEncoder().encode('sse-init-after-pin-fail'),
      'stream-fallback'
    );
    await badPinSub.handleBinaryMessage(
      { type: 'live_media', streamId: 'stream-fallback', mimeType: 'video/mp4', mode: 'camera', epoch: 0, seq: 0, isInit: true },
      enc0
    );
    assert.equal(badPinDecoded.length, 1);
    assert.equal(badPinSub.sseFramesRx, 1);
    assert.equal(badPinSub.activeMediaTransport, 'http_sse');
    await badPinSub.stop();

    // --- Case B: Mid-stream WT disconnect on BOTH broadcaster & subscriber -> seamless HTTP/SSE continuation ---
    const { MockWebTransport: LiveWT, instances } = createMockUftRelayHub({
      validCertHashHex: realHash,
      strictUftV2: true,
    });
    globalThis.WebTransport = LiveWT;

    const liveFetch = makeMockRelayDiscovery([
      {
        idHex: 'e'.repeat(64),
        jurisdiction: 'US-NY',
        asn: 25697,
        webTransportUrl: 'https://209.151.149.249:8448/uft/v2',
        serverCertificateHashes: [realHash],
        alive: true,
        rttMs: 15,
      },
    ]);

    const sseBus = [];
    const pubEvents = [];
    const subEvents = [];
    const subDecoded = [];

    const pub = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        mode: 'broadcast',
        role: 'initiator',
        roomId: 'midstream-drop-room',
        transport: 'relay',
        mediaSessionKey: pqKey,
        sendEncrypted: async (msg) => {
          await sub.handleControlMessage(msg);
        },
        sendBinaryEncrypted: async (meta, frame) => {
          sseBus.push({ meta, frame: new Uint8Array(frame) });
          await sub.handleBinaryMessage(meta, new Uint8Array(frame));
        },
      },
      epochRotationMs: 0,
      enableWebTransportDualDelivery: true,
      webTransportFetch: liveFetch,
      onEvent: (e) => pubEvents.push(e),
    });

    const sub = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        mode: 'broadcast',
        role: 'responder',
        roomId: 'midstream-drop-room',
        transport: 'relay',
        mediaSessionKey: pqKey,
      },
      epochRotationMs: 0,
      enableWebTransportDualDelivery: true,
      webTransportAutoReconnect: false,
      webTransportFetch: liveFetch,
      onEvent: (e) => subEvents.push(e),
      onDecryptedFrame: (f) => subDecoded.push(f),
    });

    await pub.tryUpgradeWebTransport({ role: 'publisher' });
    await sub.tryAttachSubscriberWebTransport();
    assert.equal(pub.activeMediaTransport, 'webtransport');
    assert.equal(sub.activeMediaTransport, 'webtransport');

    // Frame 0 arrives via dual-delivery (WT + SSE)
    await pub.sendLiveChunk(crypto.randomBytes(300), { isInit: true, privacyTier: 'standard' });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(subDecoded.length, 1);

    // Abruptly sever BOTH WebTransport connections mid-stream!
    for (const inst of instances) {
      inst.simulateServerDrop('UDP 8448 blocked mid-stream');
    }
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(pub.activeMediaTransport, 'http_sse', 'Broadcaster must drop cleanly to http_sse');
    assert.equal(sub.activeMediaTransport, 'http_sse', 'Subscriber must drop cleanly to http_sse');
    assert.ok(pubEvents.some((e) => e.type === 'webtransport_fallback'));
    assert.ok(subEvents.some((e) => e.type === 'webtransport_fallback'));

    // Frames 1 & 2 continue seamlessly over HTTP/SSE without losing a single frame!
    const afterDrop1 = crypto.randomBytes(350);
    const afterDrop2 = crypto.randomBytes(350);
    await pub.sendLiveChunk(afterDrop1, { isInit: false, privacyTier: 'standard' });
    await pub.sendLiveChunk(afterDrop2, { isInit: false, privacyTier: 'standard' });
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(subDecoded.length, 3, 'All frames before & after mid-stream WT disconnect must be received');
    assert.deepEqual(Buffer.from(subDecoded[1].plainBytes), afterDrop1);
    assert.deepEqual(Buffer.from(subDecoded[2].plainBytes), afterDrop2);
    assert.equal(subDecoded[1].transport, 'http_sse');
    assert.equal(subDecoded[2].transport, 'http_sse');
    assert.equal(sub.activeMediaTransport, 'http_sse');

    await sub.stop();
    await pub.stop();
  } finally {
    if (prevWT === undefined) delete globalThis.WebTransport;
    else globalThis.WebTransport = prevWT;
  }
});

// ============================================================================
// TEST 5 (B-3): Stalled WebTransport.ready times out cleanly, probe cap=2,
//               and startBroadcast() launches upgrade async in <100ms!
// ============================================================================
test('Test #5 (B-3): Stalled WebTransport.ready times out via connectTimeoutMs, tryUpgradeWebTransport probes at most 2 lowest-RTT relays, and startBroadcast starts in <100ms without blocking', async () => {
  const prevWT = globalThis.WebTransport;
  const prevNav = globalThis.navigator;
  const prevMR = globalThis.MediaRecorder;
  try {
    const h1 = sha256Hex('hang-relay-1');
    const h2 = sha256Hex('hang-relay-2');
    const h3 = sha256Hex('hang-relay-3');
    const h4 = sha256Hex('hang-relay-4');

    const probedUrls = [];
    let closedCount = 0;
    class HangingWebTransport {
      constructor(url) {
        this.url = url;
        probedUrls.push(url);
        // Never resolves or rejects on its own (simulates UDP/443 QUIC firewall blackhole)
        this.ready = new Promise(() => {});
        this.closed = new Promise(() => {});
      }
      close() {
        closedCount += 1;
      }
    }

    // 1. Default connectTimeoutMs is 2500ms, and small override (50ms) times out & calls close() cleanly
    const defaultBridge = new UftWebTransportBridge({
      relayUrl: 'https://5.22.211.107:8448/uft/v2',
      roomId: 'timeout-default-check',
      serverCertificateHashes: [{ algorithm: 'sha-256', value: Buffer.from(h1, 'hex') }],
      WebTransport: HangingWebTransport,
    });
    assert.equal(defaultBridge.connectTimeoutMs, 2500, 'Default connectTimeoutMs must be 2500ms');

    const fastTimeoutBridge = new UftWebTransportBridge({
      relayUrl: 'https://5.22.211.107:8448/uft/v2',
      roomId: 'timeout-fast-check',
      serverCertificateHashes: [{ algorithm: 'sha-256', value: Buffer.from(h1, 'hex') }],
      connectTimeoutMs: 50,
      WebTransport: HangingWebTransport,
    });
    const t0 = Date.now();
    await assert.rejects(() => fastTimeoutBridge.connect(), /timed out after 50ms/i);
    const elapsedConnect = Date.now() - t0;
    assert.ok(elapsedConnect < 500, `Stalled connect() must fail fast within timeout, took ${elapsedConnect}ms`);
    assert.equal(closedCount, 1, 'transport.close() MUST be called on connect timeout');

    // 2. tryUpgradeWebTransport caps probes to top 2 lowest-RTT relays (out of 4 available)
    probedUrls.length = 0;
    closedCount = 0;
    globalThis.WebTransport = HangingWebTransport;
    const pqKey = new Uint8Array(crypto.randomBytes(32));
    const fourRelaysFetch = makeMockRelayDiscovery([
      { idHex: '1'.repeat(64), jurisdiction: 'US', webTransportUrl: 'https://209.151.149.1:8448/uft/v2', serverCertificateHashes: [h4], alive: true, rttMs: 95 },
      { idHex: '2'.repeat(64), jurisdiction: 'NL', webTransportUrl: 'https://5.22.211.107:8448/uft/v2', serverCertificateHashes: [h1], alive: true, rttMs: 12 },
      { idHex: '3'.repeat(64), jurisdiction: 'DE', webTransportUrl: 'https://198.51.100.2:8448/uft/v2', serverCertificateHashes: [h3], alive: true, rttMs: 65 },
      { idHex: '4'.repeat(64), jurisdiction: 'SE', webTransportUrl: 'https://145.225.90.111:8448/uft/v2', serverCertificateHashes: [h2], alive: true, rttMs: 24 },
    ]);

    const probeCtrl = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        mode: 'broadcast',
        role: 'initiator',
        roomId: 'probe-cap-room',
        transport: 'relay',
        mediaSessionKey: pqKey,
      },
      epochRotationMs: 0,
      enableWebTransportUpgrade: true,
      webTransportConnectTimeoutMs: 40,
      webTransportFetch: fourRelaysFetch,
    });
    assert.equal(probeCtrl.maxWebTransportProbes, 2, 'Default maxWebTransportProbes must be 2');
    const upgRes = await probeCtrl.tryUpgradeWebTransport();
    assert.equal(upgRes.upgraded, false);
    assert.equal(probedUrls.length, 2, `Must probe at most 2 lowest-RTT relays, probed ${probedUrls.length}`);
    assert.ok(probedUrls[0].startsWith('https://5.22.211.107:8448/uft/v2/'), 'First probe must be lowest RTT (12ms NL)');
    assert.ok(probedUrls[1].startsWith('https://145.225.90.111:8448/uft/v2/'), 'Second probe must be 2nd lowest RTT (24ms SE)');
    assert.equal(closedCount, 2, 'Both timed-out transports must be closed cleanly');
    await probeCtrl.stop();

    // 3. startBroadcast() MUST NOT await tryUpgradeWebTransport() — preview + MediaRecorder start in <100ms!
    let recorderStarted = false;
    const fakeTrack = { stop() {}, onended: null };
    const fakeStream = {
      getTracks: () => [fakeTrack],
      getAudioTracks: () => [fakeTrack],
    };
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      writable: true,
      value: {
        mediaDevices: {
          getUserMedia: async () => fakeStream,
        },
      },
    });
    globalThis.MediaRecorder = class MockMediaRecorder {
      static isTypeSupported() { return true; }
      constructor(stream, opts) {
        this.stream = stream;
        this.mimeType = (opts && opts.mimeType) || 'video/mp4';
        this.state = 'inactive';
      }
      start() {
        this.state = 'recording';
        recorderStarted = true;
      }
      stop() {
        this.state = 'inactive';
      }
    };

    const localVideoEl = { srcObject: null, muted: false, play: () => Promise.resolve() };
    const startCtrl = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        mode: 'broadcast',
        role: 'initiator',
        roomId: 'nonblocking-start-room',
        transport: 'relay',
        mediaSessionKey: pqKey,
        sendEncrypted: async () => {},
        sendBinaryEncrypted: async () => {},
      },
      localVideoEl,
      epochRotationMs: 0,
      enableWebTransportUpgrade: true,
      webTransportConnectTimeoutMs: 2500, // Long timeout proves startBroadcast does NOT await it!
      webTransportFetch: fourRelaysFetch,
    });

    const tStart = Date.now();
    await startCtrl.startBroadcast('camera');
    const startElapsedMs = Date.now() - tStart;

    assert.ok(startElapsedMs < 100, `startBroadcast() MUST return in <100ms even if WebTransport hangs, took ${startElapsedMs}ms`);
    assert.equal(localVideoEl.srcObject, fakeStream, 'Local preview must attach immediately');
    assert.equal(recorderStarted, true, 'MediaRecorder must start immediately without waiting for QUIC');
    assert.equal(startCtrl.state, 'broadcasting');

    await startCtrl.stop();
  } finally {
    if (prevWT === undefined) delete globalThis.WebTransport;
    else globalThis.WebTransport = prevWT;
    if (prevNav === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, 'navigator', { configurable: true, writable: true, value: prevNav });
    if (prevMR === undefined) delete globalThis.MediaRecorder;
    else globalThis.MediaRecorder = prevMR;
  }
});

// ============================================================================
// TEST 6 (M-4): 1:1 P2P rooms NEVER connect to or leak roomId to UFT relays
// ============================================================================
test('Test #6 (M-4): 1:1 P2P rooms NEVER call WebTransport discovery or connect (zero roomId leak)', async () => {
  const prevWT = globalThis.WebTransport;
  try {
    const pqKey = new Uint8Array(crypto.randomBytes(32));
    let discoveryCalls = 0;
    let wtCtorCalls = 0;
    class SpyWebTransport {
      constructor() {
        wtCtorCalls += 1;
        this.ready = Promise.resolve();
        this.closed = new Promise(() => {});
      }
      close() {}
    }
    globalThis.WebTransport = SpyWebTransport;

    const spyFetch = async () => {
      discoveryCalls += 1;
      throw new Error('1:1 P2P room MUST NOT contact external UFT discovery');
    };

    const p2pCtrl = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        mode: 'p2p',
        role: 'responder',
        roomId: 'private-1on1-secret-room',
        transport: 'relay',
        mediaSessionKey: pqKey,
      },
      epochRotationMs: 0,
      enableWebTransportUpgrade: true,
      enableWebTransportDualDelivery: true,
      webTransportFetch: spyFetch,
    });

    // Direct call (even with force: true) must refuse because roomClient.mode !== 'broadcast'
    const attachRes = await p2pCtrl.tryAttachSubscriberWebTransport({ force: true });
    assert.equal(attachRes.attached, false);
    assert.equal(attachRes.reason, 'not_broadcast_mode');

    // Control message live_start in a 1:1 P2P room must also NEVER trigger WT attach
    await p2pCtrl.handleControlMessage({
      type: 'live_start',
      streamId: 'p2p-stream-1',
      epoch: 0,
      mode: 'camera',
      mimeType: 'video/webm;codecs=vp8,opus',
    });

    // Publisher-side tryUpgradeWebTransport must also refuse in p2p mode
    const upgRes = await p2pCtrl.tryUpgradeWebTransport();
    assert.equal(upgRes.upgraded, false);
    assert.equal(upgRes.reason, 'not_broadcast_mode');

    await new Promise((r) => setTimeout(r, 20));
    assert.equal(discoveryCalls, 0, '1:1 P2P room must NEVER fetch external UFT relay discovery');
    assert.equal(wtCtorCalls, 0, '1:1 P2P room must NEVER instantiate WebTransport');
    assert.equal(p2pCtrl.activeMediaTransport, 'http_sse');
    await p2pCtrl.stop();
  } finally {
    if (prevWT === undefined) delete globalThis.WebTransport;
    else globalThis.WebTransport = prevWT;
  }
});

// ============================================================================
// TEST 7 (M-4): Rogue UFT relay flipping UFT_V2_FLAG_INIT_REPIN cannot DoS frames
// ============================================================================
test('Test #7 (M-4): Rogue UFT relay setting UFT_V2_FLAG_INIT_REPIN/INIT cannot drop valid frames or poison seenFrameSeqs', async () => {
  const mseEnv = createMockMediaSourceEnv();
  try {
    const pqKey = new Uint8Array(crypto.randomBytes(32));
    const streamId = 'rogue-relay-stream';
    const key0 = await QVeilLivestream.deriveMediaEpochKey(pqKey, 0, streamId);

    const videoEl = mseEnv.makeVideoEl();
    const decoded = [];
    const ctrl = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        mode: 'broadcast',
        role: 'responder',
        roomId: 'rogue-flag-room',
        transport: 'relay',
        mediaSessionKey: pqKey,
      },
      remoteVideoEl: videoEl,
      epochRotationMs: 0,
      enableWebTransportDualDelivery: true,
      onDecryptedFrame: (f) => decoded.push(f),
    });
    ctrl.rxStreamId = streamId;
    ctrl.rxMimeType = 'video/mp4;codecs="avc1.42E01E,mp4a.40.2"';

    // Frame 0: genuine MSE init segment
    const initBytes = crypto.randomBytes(1024);
    const enc0 = await QVeilLivestream.encryptMediaFrame(key0.mediaKey, key0.ivPrefix, 0, 0, initBytes, streamId);
    const uft0 = UftBinaryFrame.encode({ epoch: 0, senderKID: 1, seq: 0n, flags: UFT_V2_FLAG_INIT }, enc0);
    await ctrl.handleWebTransportFrame(uft0);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(mseEnv.getAppended(videoEl).length, 1);
    assert.equal(ctrl._initAppended, true);

    // Frame 1: valid video frame, BUT rogue relay flips UFT_V2_FLAG_INIT_REPIN | UFT_V2_FLAG_INIT in outer UFT header!
    const videoFrame1 = crypto.randomBytes(600);
    const enc1 = await QVeilLivestream.encryptMediaFrame(key0.mediaKey, key0.ivPrefix, 0, 1, videoFrame1, streamId);
    const rogueUft1 = UftBinaryFrame.encode(
      { epoch: 0, senderKID: 1, seq: 1n, flags: UFT_V2_FLAG_INIT_REPIN | UFT_V2_FLAG_INIT },
      enc1
    );
    await ctrl.handleWebTransportFrame(rogueUft1);

    // Valid frame MUST be appended to MSE SourceBuffer and MUST NOT overwrite _initSegment!
    const appendsAfter1 = mseEnv.getAppended(videoEl);
    assert.equal(appendsAfter1.length, 2, 'Rogue UFT_V2_FLAG_INIT_REPIN MUST NOT cause valid video frame to be dropped');
    assert.deepEqual(Buffer.from(appendsAfter1[1]), videoFrame1);
    assert.deepEqual(Buffer.from(ctrl._initSegment), initBytes, 'Rogue UFT_V2_FLAG_INIT MUST NOT overwrite cached MSE init segment');

    // Frame 2: tampered ciphertext on WT fails AEAD and MUST NOT poison seenFrameSeqs -> SSE copy still plays!
    const videoFrame2 = crypto.randomBytes(550);
    const enc2 = await QVeilLivestream.encryptMediaFrame(key0.mediaKey, key0.ivPrefix, 0, 2, videoFrame2, streamId);
    const tamperedEnc2 = new Uint8Array(enc2);
    tamperedEnc2[tamperedEnc2.length - 1] ^= 0xff;
    const tamperedUft2 = UftBinaryFrame.encode({ epoch: 0, senderKID: 1, seq: 2n, flags: 0 }, tamperedEnc2);
    await assert.rejects(() => ctrl.handleWebTransportFrame(tamperedUft2));
    assert.equal(ctrl.seenFrameSeqs.has(`${streamId}:0:2`), false, 'Failed AEAD frame MUST NOT be recorded in seenFrameSeqs');

    // Legitimate frame 2 arrives via HTTP/SSE -> decrypts & appends cleanly!
    await ctrl.handleBinaryMessage(
      { type: 'live_media', streamId, mimeType: 'video/mp4', mode: 'camera', epoch: 0, seq: 2, isInit: false },
      enc2
    );
    const appendsAfter2 = mseEnv.getAppended(videoEl);
    assert.equal(appendsAfter2.length, 3);
    assert.deepEqual(Buffer.from(appendsAfter2[2]), videoFrame2);

    await ctrl.stop();
  } finally {
    mseEnv.restore();
  }
});

// ============================================================================
// TEST 8 (M-4): Out-of-order WT vs HTTP/SSE frames NEVER append backward to MSE
// ============================================================================
test('Test #8 (M-4): Out-of-order WT/SSE frames NEVER append backward into MSE SourceBuffer (mode=sequence)', async () => {
  const mseEnv = createMockMediaSourceEnv();
  try {
    const pqKey = new Uint8Array(crypto.randomBytes(32));
    const streamId = 'monotonic-mse-stream';
    const key0 = await QVeilLivestream.deriveMediaEpochKey(pqKey, 0, streamId);

    const videoEl = mseEnv.makeVideoEl();
    const ctrl = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        mode: 'broadcast',
        role: 'responder',
        roomId: 'monotonic-mse-room',
        transport: 'relay',
        mediaSessionKey: pqKey,
      },
      remoteVideoEl: videoEl,
      epochRotationMs: 0,
      enableWebTransportDualDelivery: true,
    });
    ctrl.rxStreamId = streamId;
    ctrl.rxMimeType = 'video/mp4;codecs="avc1.42E01E,mp4a.40.2"';

    const payloads = new Map();
    const encrypted = new Map();
    for (let s = 0; s <= 6; s++) {
      const buf = Buffer.from(`frame-payload-seq-${s}-${'x'.repeat(32)}`);
      payloads.set(s, buf);
      encrypted.set(
        s,
        await QVeilLivestream.encryptMediaFrame(key0.mediaKey, key0.ivPrefix, 0, s, buf, streamId)
      );
    }

    // Deliver seq=0 (init), seq=1 (WT), seq=5 (WT jumps ahead), then late SSE seq=4 and seq=2, then seq=6 (WT)
    await ctrl.handleWebTransportFrame(UftBinaryFrame.encode({ epoch: 0, senderKID: 1, seq: 0n, flags: UFT_V2_FLAG_INIT }, encrypted.get(0)));
    await new Promise((r) => setTimeout(r, 10));
    await ctrl.handleWebTransportFrame(UftBinaryFrame.encode({ epoch: 0, senderKID: 1, seq: 1n, flags: 0 }, encrypted.get(1)));
    await ctrl.handleWebTransportFrame(UftBinaryFrame.encode({ epoch: 0, senderKID: 1, seq: 5n, flags: 0 }, encrypted.get(5)));

    // Late HTTP/SSE frames seq=4 and seq=2 arrive behind _rxHighestSeq=5
    const r4 = await ctrl.handleBinaryMessage(
      { type: 'live_media', streamId, mimeType: 'video/mp4', mode: 'camera', epoch: 0, seq: 4, isInit: false },
      encrypted.get(4)
    );
    const r2 = await ctrl.handleBinaryMessage(
      { type: 'live_media', streamId, mimeType: 'video/mp4', mode: 'camera', epoch: 0, seq: 2, isInit: false },
      encrypted.get(2)
    );
    assert.equal(r4.mseSkippedOutOfOrder, true);
    assert.equal(r2.mseSkippedOutOfOrder, true);

    // Next forward frame seq=6 arrives cleanly
    await ctrl.handleWebTransportFrame(UftBinaryFrame.encode({ epoch: 0, senderKID: 1, seq: 6n, flags: 0 }, encrypted.get(6)));

    const appended = mseEnv.getAppended(videoEl).map((u8) => Buffer.from(u8).toString('utf8'));
    assert.deepEqual(appended, [
      payloads.get(0).toString('utf8'),
      payloads.get(1).toString('utf8'),
      payloads.get(5).toString('utf8'),
      payloads.get(6).toString('utf8'),
    ], 'MSE SourceBuffer must ONLY receive strictly monotonically increasing seqs (zero backward appends)');
    assert.equal(ctrl.droppedMseOutOfOrderFrames, 2);

    await ctrl.stop();
  } finally {
    mseEnv.restore();
  }
});

// ============================================================================
// TEST 9 (WT-1 & WT-2): Unauthenticated senderKID Replay Bypass Blocked,
//         Authenticated PADDED_FLAG_INIT / PADDED_FLAG_INIT_REPIN at Epoch>=1,
//         ratchetNow() _sendQueue Serialization, & Lexicographic (epoch, seq) MSE
// ============================================================================
test('Test #9 (WT-1 & WT-2): Spoofed outer uftHeader.senderKID cannot bypass SFrame anti-replay; authenticated PADDED_FLAG_INIT/INIT_REPIN work at epoch>=1 seq>0; ratchetNow chains _sendQueue; lexicographic (epoch,seq) MSE ordering', async () => {
  const mseEnv = createMockMediaSourceEnv();
  try {
    const pqKey = new Uint8Array(crypto.randomBytes(32));
    const streamId = 'wt1-wt2-hardening-stream';
    const key0 = await QVeilLivestream.deriveMediaEpochKey(pqKey, 0, streamId);
    const key1 = await QVeilLivestream.deriveMediaEpochKey(pqKey, 1, streamId);
    const key2 = await QVeilLivestream.deriveMediaEpochKey(pqKey, 2, streamId);

    // --- WT-1: Spoofed unauthenticated uftHeader.senderKID MUST NOT bypass SFrame anti-replay! ---
    const sframeCtx = new QVeilSFrame.SFrameContext({ replayProtection: true });
    const replayCtrl = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        mode: 'broadcast',
        role: 'responder',
        roomId: 'wt1-replay-room',
        transport: 'relay',
        mediaSessionKey: pqKey,
      },
      epochRotationMs: 0,
      enableWebTransportDualDelivery: false,
      sframeContext: sframeCtx,
    });
    const framePayload = crypto.randomBytes(256);
    const encFrame = await QVeilLivestream.encryptMediaFrame(key0.mediaKey, key0.ivPrefix, 0, 7, framePayload, streamId);
    const meta7 = { type: 'live_media', streamId, mimeType: 'video/mp4', mode: 'camera', epoch: 0, seq: 7, isInit: false };

    // First delivery with senderKID = 111 succeeds
    const okFirst = await replayCtrl.handleBinaryMessage(meta7, encFrame, {
      transportSource: 'webtransport',
      uftHeader: { senderKID: 111 },
    });
    assert.ok(okFirst);

    // Clear seenFrameSeqs to test SFrame anti-replay layer directly with a SPOOFED outer senderKID = 222!
    replayCtrl.seenFrameSeqs.clear();
    await assert.rejects(
      () => replayCtrl.handleBinaryMessage(meta7, encFrame, {
        transportSource: 'webtransport',
        uftHeader: { senderKID: 222 },
      }),
      /replay/i,
      'Spoofed outer uftHeader.senderKID MUST NOT bypass SFrame anti-replay window'
    );
    await replayCtrl.stop();

    // --- WT-2a: Authenticated PADDED_FLAG_INIT (0x04) & PADDED_FLAG_INIT_REPIN (0x08) in encrypted pt[0] ---
    assert.equal(QVeilLivestream.PADDED_FLAG_BUCKET, 0x01);
    assert.equal(QVeilLivestream.PADDED_FLAG_COVER, 0x02);
    assert.equal(QVeilLivestream.PADDED_FLAG_INIT, 0x04);
    assert.equal(QVeilLivestream.PADDED_FLAG_INIT_REPIN, 0x08);

    const initSegment = crypto.randomBytes(512);
    // Standard tier with isInit + isInitRepin authenticates flags without 4096B bucket inflation
    const encStdRepin = await QVeilLivestream.encryptMediaFrame(
      key2.mediaKey, key2.ivPrefix, 2, 50, initSegment, streamId,
      { privacyTier: 'standard', isInit: true, isInitRepin: true }
    );
    const decStdRepin = await QVeilLivestream.decryptMediaFrame(key2.mediaKey, key2.ivPrefix, encStdRepin, 2, streamId);
    assert.equal(decStdRepin.isInit, true);
    assert.equal(decStdRepin.isInitRepin, true);
    assert.equal(decStdRepin.padded, false);
    assert.equal(decStdRepin.isCover, false);
    assert.deepEqual(Buffer.from(decStdRepin.plainBytes), initSegment);

    // Stealth tier preserves 4096B bucket padding AND encodes authenticated init + repin flags
    const encStealthRepin = await QVeilLivestream.encryptMediaFrame(
      key2.mediaKey, key2.ivPrefix, 2, 51, initSegment, streamId,
      { privacyTier: 'stealth', isInit: true, isInitRepin: true }
    );
    assert.equal(encStealthRepin.byteLength, QVeilLivestream.STEALTH_BUCKET_BYTES);
    const decStealthRepin = await QVeilLivestream.decryptMediaFrame(key2.mediaKey, key2.ivPrefix, encStealthRepin, 2, streamId);
    assert.equal(decStealthRepin.isInit, true);
    assert.equal(decStealthRepin.isInitRepin, true);
    assert.equal(decStealthRepin.padded, true);
    assert.deepEqual(Buffer.from(decStealthRepin.plainBytes), initSegment);

    // Late-joining WebTransport viewer joins at epoch=2, frameSeq=50 (> 0) with NO prior seq=0 frame!
    const lateVideo = mseEnv.makeVideoEl();
    const lateCtrl = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        mode: 'broadcast',
        role: 'responder',
        roomId: 'wt2-late-room',
        transport: 'relay',
        mediaSessionKey: pqKey,
      },
      remoteVideoEl: lateVideo,
      epochRotationMs: 0,
      enableWebTransportDualDelivery: true,
    });
    lateCtrl.rxStreamId = streamId;
    lateCtrl.rxMimeType = 'video/mp4;codecs="avc1.42E01E,mp4a.40.2"';

    const lateUftInit = UftBinaryFrame.encode({ epoch: 2, senderKID: 1, seq: 50n, flags: 0 }, encStdRepin);
    const lateRes = await lateCtrl.handleWebTransportFrame(lateUftInit);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(lateRes.isInit, true, 'Late WT viewer MUST cryptographically recognize epoch>=1 init at frameSeq=50 > 0');
    assert.deepEqual(Buffer.from(lateCtrl._initSegment), initSegment);
    assert.equal(lateCtrl._initAppended, true);
    assert.equal(mseEnv.getAppended(lateVideo).length, 1);

    // Already-watching WT viewer receives a second re-pinned init at epoch=2, frameSeq=51 -> skipped as verified repin!
    const lateUftRepin2 = UftBinaryFrame.encode({ epoch: 2, senderKID: 1, seq: 51n, flags: 0 }, encStealthRepin);
    await lateCtrl.handleWebTransportFrame(lateUftRepin2);
    assert.equal(mseEnv.getAppended(lateVideo).length, 1, 'Authenticated PADDED_FLAG_INIT_REPIN must skip duplicate MSE append');
    await lateCtrl.stop();

    // --- WT-2b: ratchetNow() chains through this._sendQueue so it NEVER races queued MediaRecorder chunks ---
    const sendOrder = [];
    let releaseSlowChunk;
    const slowChunkGate = new Promise((r) => { releaseSlowChunk = r; });
    let firstSendBlocked = false;
    const queueCtrl = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        mode: 'p2p',
        role: 'initiator',
        roomId: 'wt2-queue-room',
        transport: 'relay',
        mediaSessionKey: pqKey,
        async sendEncrypted(msg) {
          if (msg.type === 'live_ratchet') sendOrder.push(`ratchet:ep=${msg.epoch}`);
        },
        async sendBinaryEncrypted(meta) {
          if (!firstSendBlocked) {
            firstSendBlocked = true;
            await slowChunkGate;
          }
          sendOrder.push(`chunk:ep=${meta.epoch}:seq=${meta.seq}`);
        },
      },
      epochRotationMs: 0,
    });
    queueCtrl._broadcasting = true;
    queueCtrl.streamId = 'queue-stream-1';
    queueCtrl.mimeType = 'video/mp4';

    // Queue chunk #0 on _sendQueue (blocks inside sendBinaryEncrypted)
    const p0 = queueCtrl._sendQueue.then(() => queueCtrl.sendLiveChunk(crypto.randomBytes(128), { isInit: true, privacyTier: 'standard' }));
    queueCtrl._sendQueue = p0.catch(() => {});
    // Invoke ratchetNow() while chunk #0 is STILL in-flight on _sendQueue!
    const pRatchet = queueCtrl.ratchetNow();
    // Queue chunk #1 right after ratchetNow()
    const p1 = queueCtrl._sendQueue.then(() => queueCtrl.sendLiveChunk(crypto.randomBytes(128), { isInit: false, privacyTier: 'standard' }));
    queueCtrl._sendQueue = p1.catch(() => {});

    // Give microtasks a tick — epoch MUST STILL be 0 until chunk #0 finishes!
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(queueCtrl.txEpoch, 0, 'ratchetNow() must wait behind in-flight _sendQueue chunk');
    releaseSlowChunk();
    await Promise.all([p0, pRatchet, p1]);
    assert.deepEqual(sendOrder, ['chunk:ep=0:seq=0', 'ratchet:ep=1', 'chunk:ep=1:seq=1']);
    await queueCtrl.stop();

    // --- WT-2c: Lexicographic (_rxHighestEpoch, _rxHighestSeq) MSE monotonic ordering across epoch rollover ---
    const lexVideo = mseEnv.makeVideoEl();
    const lexCtrl = new QVeilLivestreamController({
      roomClient: {
        state: 'connected',
        mode: 'broadcast',
        role: 'responder',
        roomId: 'wt2-lex-room',
        transport: 'relay',
        mediaSessionKey: pqKey,
      },
      remoteVideoEl: lexVideo,
      epochRotationMs: 0,
      enableWebTransportDualDelivery: true,
    });
    lexCtrl.rxStreamId = streamId;
    lexCtrl.rxMimeType = 'video/mp4;codecs="avc1.42E01E,mp4a.40.2"';

    const ep0Init = Buffer.from('ep0-init-' + 'a'.repeat(32));
    const ep0F10 = Buffer.from('ep0-seq10-' + 'b'.repeat(32));
    const ep1F0 = Buffer.from('ep1-seq0-reset-' + 'c'.repeat(32));
    const ep0F11Late = Buffer.from('ep0-seq11-late-' + 'd'.repeat(32));
    const ep1F1 = Buffer.from('ep1-seq1-' + 'e'.repeat(32));

    const encEp0Init = await QVeilLivestream.encryptMediaFrame(key0.mediaKey, key0.ivPrefix, 0, 0, ep0Init, streamId, { isInit: true });
    const encEp0F10 = await QVeilLivestream.encryptMediaFrame(key0.mediaKey, key0.ivPrefix, 0, 10, ep0F10, streamId);
    const encEp1F0 = await QVeilLivestream.encryptMediaFrame(key1.mediaKey, key1.ivPrefix, 1, 0, ep1F0, streamId);
    const encEp0F11Late = await QVeilLivestream.encryptMediaFrame(key0.mediaKey, key0.ivPrefix, 0, 11, ep0F11Late, streamId);
    const encEp1F1 = await QVeilLivestream.encryptMediaFrame(key1.mediaKey, key1.ivPrefix, 1, 1, ep1F1, streamId);

    await lexCtrl.handleWebTransportFrame(UftBinaryFrame.encode({ epoch: 0, senderKID: 1, seq: 0n, flags: UFT_V2_FLAG_INIT }, encEp0Init));
    await new Promise((r) => setTimeout(r, 10));
    await lexCtrl.handleWebTransportFrame(UftBinaryFrame.encode({ epoch: 0, senderKID: 1, seq: 10n, flags: 0 }, encEp0F10));
    assert.equal(lexCtrl._rxHighestEpoch, 0);
    assert.equal(lexCtrl._rxHighestSeq, 10);

    // Epoch rolls over to (epoch=1, seq=0): lexicographically > (0, 10), so accepted & appended!
    const rEp1F0 = await lexCtrl.handleWebTransportFrame(UftBinaryFrame.encode({ epoch: 1, senderKID: 1, seq: 0n, flags: 0 }, encEp1F0));
    assert.equal(rEp1F0.mseSkippedOutOfOrder, false);
    assert.equal(lexCtrl._rxHighestEpoch, 1);
    assert.equal(lexCtrl._rxHighestSeq, 0);

    // Late (epoch=0, seq=11) arrives AFTER (1, 0): even though 11 > 0, (0, 11) < (1, 0) lexicographically -> skipped for MSE!
    const rLateOldEp = await lexCtrl.handleBinaryMessage(
      { type: 'live_media', streamId, mimeType: 'video/mp4', mode: 'camera', epoch: 0, seq: 11, isInit: false },
      encEp0F11Late
    );
    assert.equal(rLateOldEp.mseSkippedOutOfOrder, true, 'Old epoch frame (0,11) after (1,0) must be skipped by lexicographic MSE ordering');
    assert.equal(lexCtrl.droppedMseOutOfOrderFrames, 1);

    // Forward (epoch=1, seq=1) appends cleanly!
    const rEp1F1 = await lexCtrl.handleWebTransportFrame(UftBinaryFrame.encode({ epoch: 1, senderKID: 1, seq: 1n, flags: 0 }, encEp1F1));
    assert.equal(rEp1F1.mseSkippedOutOfOrder, false);
    assert.equal(lexCtrl._rxHighestEpoch, 1);
    assert.equal(lexCtrl._rxHighestSeq, 1);

    const lexAppended = mseEnv.getAppended(lexVideo).map((u) => Buffer.from(u).toString('utf8'));
    assert.deepEqual(lexAppended, [
      ep0Init.toString('utf8'),
      ep0F10.toString('utf8'),
      ep1F0.toString('utf8'),
      ep1F1.toString('utf8'),
    ]);
    await lexCtrl.stop();
  } finally {
    mseEnv.restore();
  }
});
