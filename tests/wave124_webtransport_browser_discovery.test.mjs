import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { createWorkbenchServer } = require('../server.js');
const QVeilWebCodecs = require('../public/qveil_webcodecs.js');
const {
  discoverUftWebTransportRelays,
  UftWebTransportBridge,
  UFT_MAX_DATAGRAM_BYTES,
} = QVeilWebCodecs;
const QVeilFec = require('../public/qveil_fec.js');
const { QVeilLivestreamController } = require('../public/qveil_livestream.js');

function sha256Hex(seed) {
  return crypto.createHash('sha256').update(seed).digest('hex');
}

function makeMockWebTransportClass({ failReady = false, failSendAfter = Infinity } = {}) {
  const instances = [];

  class MockWebTransport {
    constructor(url, opts) {
      this.url = url;
      this.opts = opts;
      this.closedFlag = false;
      this.writtenDatagrams = [];
      this.writtenUniStreams = [];
      this._sendCount = 0;
      this._inboundDatagrams = [];
      this._inboundUniStreams = [];
      this._resolveDgRead = null;
      this._resolveUniRead = null;
      this._resolveClosed = null;
      this.closed = new Promise((r) => { this._resolveClosed = r; });
      this.ready = failReady
        ? Promise.reject(new Error('UDP-443 blocked by corporate firewall'))
        : Promise.resolve();

      this.datagrams = {
        writable: {
          getWriter: () => ({
            write: async (chunk) => {
              this._sendCount += 1;
              if (this._sendCount > failSendAfter) {
                throw new Error('datagram send failed: path closed');
              }
              this.writtenDatagrams.push(new Uint8Array(chunk));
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
              return new Promise((resolve) => { this._resolveDgRead = resolve; });
            },
            cancel: async () => {
              this.closedFlag = true;
              if (this._resolveDgRead) {
                const r = this._resolveDgRead;
                this._resolveDgRead = null;
                r({ value: undefined, done: true });
              }
            },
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
            return new Promise((resolve) => { this._resolveUniRead = resolve; });
          },
          cancel: async () => {
            this.closedFlag = true;
            if (this._resolveUniRead) {
              const r = this._resolveUniRead;
              this._resolveUniRead = null;
              r({ value: undefined, done: true });
            }
          },
        }),
      };

      instances.push(this);
    }

    async createUnidirectionalStream() {
      this._sendCount += 1;
      if (this._sendCount > failSendAfter) {
        throw new Error('unidirectional stream open failed: path closed');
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
          },
          releaseLock() {},
        }),
      };
    }

    pushInboundDatagram(bytes) {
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
      let idx = 0;
      const readable = {
        getReader: () => ({
          read: async () => {
            if (idx < chunkList.length) {
              return { value: new Uint8Array(chunkList[idx++]), done: false };
            }
            return { value: undefined, done: true };
          },
          cancel: async () => { idx = chunkList.length; },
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

    close() {
      this.closedFlag = true;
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
      if (this._resolveClosed) {
        const r = this._resolveClosed;
        this._resolveClosed = null;
        r();
      }
    }
  }

  return { MockWebTransport, instances };
}

// ============================================================================
// TEST 1: discoverUftWebTransportRelays validation, W3C conversion & offline safety
// ============================================================================
test('Wave 124B Test #1: discoverUftWebTransportRelays parses valid pinned HTTPS relays, rejects http:// & malformed hashes, sorts by lowest rttMs, and returns [] cleanly when offline', async () => {
  const hashSE1 = sha256Hex('se-leaf-1');
  const hashSE2 = sha256Hex('se-leaf-2');
  const hashCH = sha256Hex('ch-leaf-1');

  const payload = {
    ok: true,
    version: '2',
    epoch: '2026-12',
    relays: [
      {
        idHex: 'a'.repeat(64),
        jurisdiction: 'SE',
        asn: 202053,
        webTransportUrl: 'https://145.225.90.111:8448/uft/v2',
        quicAddr: '145.225.90.111:8449',
        serverCertificateHashes: [hashSE1, hashSE2],
        alive: true,
        rttMs: 28,
      },
      {
        idHex: 'b'.repeat(64),
        jurisdiction: 'CH',
        asn: 51852,
        webTransportUrl: 'https://194.230.10.20:8448/uft/v2/',
        quicAddr: '194.230.10.20:8449',
        serverCertificateHashes: [hashCH],
        alive: true,
        rttMs: 12,
      },
      // Insecure http:// URL -> MUST BE REJECTED!
      {
        idHex: 'c'.repeat(64),
        jurisdiction: 'XX',
        asn: 64512,
        webTransportUrl: 'http://198.51.100.1:8448/uft/v2',
        serverCertificateHashes: [hashCH],
        alive: true,
        rttMs: 1,
      },
      // Uppercase / non-64-hex hash -> MUST BE REJECTED!
      {
        idHex: 'd'.repeat(64),
        jurisdiction: 'DE',
        asn: 24940,
        webTransportUrl: 'https://198.51.100.2:8448/uft/v2',
        serverCertificateHashes: [hashCH.toUpperCase()],
        alive: true,
        rttMs: 2,
      },
      // Short 63-hex hash mixed with valid hash -> MUST BE REJECTED fail-closed!
      {
        idHex: 'e'.repeat(64),
        jurisdiction: 'NL',
        asn: 60781,
        webTransportUrl: 'https://198.51.100.3:8448/uft/v2',
        serverCertificateHashes: [hashCH, hashCH.slice(0, 63)],
        alive: true,
        rttMs: 3,
      },
      // Unpinned (empty hashes) -> MUST BE REJECTED!
      {
        idHex: 'f'.repeat(64),
        jurisdiction: 'IS',
        asn: 44515,
        webTransportUrl: 'https://198.51.100.4:8448/uft/v2',
        serverCertificateHashes: [],
        alive: true,
        rttMs: 4,
      },
      // Dead relay -> MUST BE SKIPPED!
      {
        idHex: '1'.repeat(64),
        jurisdiction: 'FI',
        asn: 24941,
        webTransportUrl: 'https://198.51.100.5:8448/uft/v2',
        serverCertificateHashes: [hashCH],
        alive: false,
        rttMs: 5,
      },
    ],
  };

  let fetchedOpts = null;
  const relays = await discoverUftWebTransportRelays('https://vpn.tsotchke.net/v1/uft/relays', {
    fetchFn: async (url, opts) => {
      assert.equal(url, 'https://vpn.tsotchke.net/v1/uft/relays');
      fetchedOpts = opts;
      return { ok: true, status: 200, async json() { return payload; } };
    },
  });

  assert.equal(fetchedOpts.referrerPolicy, 'no-referrer');
  assert.equal(fetchedOpts.cache, 'no-store');
  assert.equal(relays.length, 2, `Expected 2 valid pinned HTTPS relays, got ${relays.length}`);

  // Sorted by lowest rttMs: CH (12ms) before SE (28ms)
  assert.equal(relays[0].jurisdiction, 'CH');
  assert.equal(relays[0].rttMs, 12);
  assert.equal(relays[0].webTransportUrl, 'https://194.230.10.20:8448/uft/v2');
  assert.equal(relays[0].serverCertificateHashes.length, 1);
  assert.equal(relays[0].serverCertificateHashes[0].algorithm, 'sha-256');
  assert.ok(relays[0].serverCertificateHashes[0].value instanceof Uint8Array);
  assert.equal(relays[0].serverCertificateHashes[0].value.byteLength, 32);
  assert.deepEqual(
    Buffer.from(relays[0].serverCertificateHashes[0].value),
    Buffer.from(hashCH, 'hex')
  );

  assert.equal(relays[1].jurisdiction, 'SE');
  assert.equal(relays[1].rttMs, 28);
  assert.equal(relays[1].serverCertificateHashes.length, 2);
  assert.deepEqual(
    Buffer.from(relays[1].serverCertificateHashes[0].value),
    Buffer.from(hashSE1, 'hex')
  );
  assert.deepEqual(
    Buffer.from(relays[1].serverCertificateHashes[1].value),
    Buffer.from(hashSE2, 'hex')
  );

  // Offline / network error / HTTP 500 -> returns [] cleanly without throwing!
  const offline = await discoverUftWebTransportRelays('https://vpn.tsotchke.net/v1/uft/relays', {
    fetchFn: async () => { throw new TypeError('Failed to fetch'); },
  });
  assert.deepEqual(offline, []);

  const serverErr = await discoverUftWebTransportRelays('https://vpn.tsotchke.net/v1/uft/relays', {
    fetchFn: async () => ({ ok: false, status: 503, async json() { return {}; } }),
  });
  assert.deepEqual(serverErr, []);
});

// ============================================================================
// TEST 2: UftWebTransportBridge <= 1150 B Datagrams & > 1150 B (64 KiB) UniStreams
// ============================================================================
test('Wave 124B Test #2: UftWebTransportBridge opens room-encoded pinned WebTransport, routes <= 1150 B via datagrams and 64 KiB keyframes via uint32-BE length-prefixed createUnidirectionalStream()', async () => {
  assert.equal(UFT_MAX_DATAGRAM_BYTES, 1150);
  const hashBytes = crypto.randomBytes(32);
  const w3cHashes = [{ algorithm: 'sha-256', value: new Uint8Array(hashBytes) }];
  const { MockWebTransport, instances } = makeMockWebTransportClass();

  const receivedFrames = [];
  const bridge = new UftWebTransportBridge({
    relayUrl: 'https://145.225.90.111:8448/uft/v2',
    roomId: 'room alpha/42',
    serverCertificateHashes: w3cHashes,
    WebTransport: MockWebTransport,
    onFrame: (bytes, meta) => receivedFrames.push({ bytes: Buffer.from(bytes), transport: meta.transport }),
  });

  const conn = await bridge.connect();
  assert.equal(conn.connected, true);
  assert.equal(conn.mode, 'webtransport-datagram');
  assert.equal(instances.length, 1);

  const wt = instances[0];
  assert.equal(wt.url, 'https://145.225.90.111:8448/uft/v2/room%20alpha%2F42');
  assert.equal(wt.opts.serverCertificateHashes.length, 1);
  assert.equal(wt.opts.serverCertificateHashes[0].algorithm, 'sha-256');
  assert.deepEqual(Buffer.from(wt.opts.serverCertificateHashes[0].value), hashBytes);

  // Small frame (exact 1150 B boundary) -> unreliable datagram writer!
  const smallFrame = crypto.randomBytes(1150);
  const smallRes = await bridge.sendFrame(smallFrame);
  assert.equal(smallRes.transport, 'webtransport-datagram');
  assert.equal(smallRes.bytes, 1150);
  assert.equal(wt.writtenDatagrams.length, 1);
  assert.equal(wt.writtenUniStreams.length, 0);
  assert.deepEqual(Buffer.from(wt.writtenDatagrams[0]), smallFrame);

  // Just over boundary (1151 B) -> length-prefixed unidirectional stream!
  const borderFrame = crypto.randomBytes(1151);
  const borderRes = await bridge.sendFrame(borderFrame);
  assert.equal(borderRes.transport, 'webtransport-unistream');
  assert.equal(borderRes.framedBytes, 4 + 1151);
  assert.equal(wt.writtenUniStreams.length, 1);
  assert.equal(wt.writtenUniStreams[0].closed, true);

  // 64 KiB keyframe -> length-prefixed (uint32 BE) createUnidirectionalStream() matching Go 0x54 framing!
  const keyframe64k = crypto.randomBytes(64 * 1024);
  const kfRes = await bridge.sendFrame(keyframe64k);
  assert.equal(kfRes.transport, 'webtransport-unistream');
  assert.equal(kfRes.bytes, 65536);
  assert.equal(kfRes.framedBytes, 4 + 65536);
  assert.equal(wt.writtenUniStreams.length, 2);
  const rawUniBytes = Buffer.concat(wt.writtenUniStreams[1].chunks.map((c) => Buffer.from(c)));
  assert.equal(rawUniBytes.length, 4 + 65536);
  assert.equal(rawUniBytes.readUInt32BE(0), 65536);
  assert.deepEqual(rawUniBytes.subarray(4), keyframe64k);

  // Verify inbound datagram AND fragmented inbound length-prefixed unidirectional stream decoding
  const inDg = crypto.randomBytes(128);
  wt.pushInboundDatagram(inDg);

  const inBig = crypto.randomBytes(20 * 1024);
  const framedInBig = Buffer.alloc(4 + inBig.length);
  framedInBig.writeUInt32BE(inBig.length, 0);
  inBig.copy(framedInBig, 4);
  // Fragment across 3 chunks including split 4-byte length header!
  wt.pushInboundUniStreamChunks([
    framedInBig.subarray(0, 2),
    framedInBig.subarray(2, 5000),
    framedInBig.subarray(5000),
  ]);

  await new Promise((r) => setTimeout(r, 25));
  assert.equal(receivedFrames.length, 2);
  assert.equal(receivedFrames[0].transport, 'webtransport-datagram');
  assert.deepEqual(receivedFrames[0].bytes, inDg);
  assert.equal(receivedFrames[1].transport, 'webtransport-unistream');
  assert.deepEqual(receivedFrames[1].bytes, inBig);

  // Fail-closed: missing pinned serverCertificateHashes throws!
  const unpinned = new UftWebTransportBridge({
    relayUrl: 'https://145.225.90.111:8448/uft/v2',
    roomId: 'room1',
    WebTransport: MockWebTransport,
  });
  await assert.rejects(() => unpinned.connect(), /pinned serverCertificateHashes are required/i);

  await bridge.close();
  assert.equal(bridge.connected, false);
});

// ============================================================================
// TEST 3: QVeilLivestreamController Broadcast Auto-Upgrade, RS-FEC & Fallback
// ============================================================================
test('Wave 124B Test #3: QVeilLivestreamController engages RS-FEC on webtransport-datagram after broadcast upgrade and falls back cleanly on WebTransport failure or Safari absence', async () => {
  const pqKey = new Uint8Array(crypto.randomBytes(32));
  const pinHash = sha256Hex('live-wt-relay-se');
  const discoveryJson = {
    ok: true,
    version: '2',
    epoch: '2026-12',
    relays: [
      {
        idHex: 'a'.repeat(64),
        jurisdiction: 'SE',
        asn: 202053,
        webTransportUrl: 'https://145.225.90.111:8448/uft/v2',
        quicAddr: '145.225.90.111:8449',
        serverCertificateHashes: [pinHash],
        alive: true,
        rttMs: 19,
      },
    ],
  };
  const mockFetch = async () => ({ ok: true, status: 200, async json() { return discoveryJson; } });

  const prevWT = globalThis.WebTransport;
  try {
    // --- Case A: WebTransport available -> upgrades to 'webtransport-datagram' & engages RS-FEC! ---
    const { MockWebTransport, instances } = makeMockWebTransportClass();
    globalThis.WebTransport = MockWebTransport;

    const httpFallbackPosts = [];
    const events = [];
    const roomClient = {
      state: 'connected',
      mode: 'broadcast',
      role: 'initiator',
      roomId: 'bc-wave124-live',
      transport: 'relay',
      baseUrl: 'https://workbench.tsotchke.net',
      mediaSessionKey: pqKey,
      sendEncrypted: async () => {},
      sendBinaryEncrypted: async (meta, frame) => {
        httpFallbackPosts.push({ meta, len: frame.length });
      },
    };

    const ctrl = new QVeilLivestreamController({
      roomClient,
      epochRotationMs: 0,
      enableFec: true,
      fecModule: QVeilFec,
      enableWebTransportUpgrade: true,
      webTransportDiscoveryUrl: 'https://vpn.tsotchke.net/v1/uft/relays',
      webTransportFetch: mockFetch,
      onEvent: (ev) => events.push(ev),
    });

    // Before upgrade: reliable HTTP relay keeps RS-FEC in standby
    assert.equal(ctrl._isFecTransportEligible(), false);

    const upg = await ctrl.tryUpgradeWebTransport();
    assert.equal(upg.upgraded, true);
    assert.equal(upg.transportMode, 'webtransport-datagram');
    assert.equal(ctrl._transportMode, 'webtransport-datagram');
    assert.equal(ctrl._isFecTransportEligible(), true);
    assert.equal(instances.length, 1);
    assert.ok(events.some((e) => e.type === 'webtransport_upgraded'));

    // Send a 4.4 KiB frame (> 4 KiB FEC threshold) -> splits into 4 data + 2 parity = 6 RS-FEC shards!
    const fecPayload = new Uint8Array(crypto.randomBytes(4400));
    const resFec = await ctrl.sendLiveChunk(fecPayload, {
      isInit: false,
      privacyTier: 'standard',
    });
    assert.ok(Array.isArray(resFec.fecShards) && resFec.fecShards.length === 6, 'RS-FEC must emit 6 shards on webtransport-datagram');
    assert.equal(httpFallbackPosts.length, 0, 'FEC shards on WebTransport must NOT flood HTTP POST relay');
    const totalWtSends = instances[0].writtenDatagrams.length + instances[0].writtenUniStreams.length;
    assert.equal(totalWtSends, 6, 'All 6 RS-FEC shards must be transmitted over WebTransport bridge');

    // Send a 64 KiB keyframe with FEC off -> routed via WebTransport unidirectional stream + pinned on HTTP relay!
    const kf64 = new Uint8Array(crypto.randomBytes(64 * 1024));
    await ctrl.sendLiveChunk(kf64, {
      isInit: false,
      isKeyframe: true,
      privacyTier: 'standard',
      enableFec: false,
    });
    assert.ok(instances[0].writtenUniStreams.length >= 1, '64 KiB keyframe must use WebTransport unidirectional stream');
    assert.equal(httpFallbackPosts.length, 1, 'Pinned keyframe must also remain available on HTTP/SSE relay');

    await ctrl.stop();

    // --- Case B: Corporate UDP-443 block (WebTransport.ready rejects) -> clean HTTP/SSE fallback! ---
    const { MockWebTransport: BlockedWT } = makeMockWebTransportClass({ failReady: true });
    globalThis.WebTransport = BlockedWT;

    const blockedEvents = [];
    const blockedHttpPosts = [];
    const blockedCtrl = new QVeilLivestreamController({
      roomClient: {
        ...roomClient,
        sendBinaryEncrypted: async (meta, frame) => blockedHttpPosts.push({ meta, len: frame.length }),
      },
      epochRotationMs: 0,
      enableFec: true,
      fecModule: QVeilFec,
      enableWebTransportUpgrade: true,
      webTransportFetch: mockFetch,
      onEvent: (ev) => blockedEvents.push(ev),
    });

    const blockedRes = await blockedCtrl.tryUpgradeWebTransport();
    assert.equal(blockedRes.upgraded, false);
    assert.equal(blockedRes.transportMode, 'relay');
    assert.equal(blockedCtrl._transportMode, 'relay');
    assert.equal(blockedCtrl._isFecTransportEligible(), false);
    assert.ok(blockedEvents.some((e) => e.type === 'webtransport_fallback'));

    // Broadcast keeps running seamlessly over reliable HTTP/SSE relay (1 frame = 1 POST, no FEC shard flood!)
    const fbFrame = new Uint8Array(crypto.randomBytes(12 * 1024));
    const fbSend = await blockedCtrl.sendLiveChunk(fbFrame, { isInit: false, privacyTier: 'standard' });
    assert.equal(fbSend.fecShards, undefined);
    assert.equal(blockedHttpPosts.length, 1);
    await blockedCtrl.stop();

    // --- Case C: Safari (WebTransport undefined) -> immediate graceful fallback! ---
    delete globalThis.WebTransport;
    const safariCtrl = new QVeilLivestreamController({
      roomClient,
      epochRotationMs: 0,
      enableWebTransportUpgrade: true,
      webTransportFetch: mockFetch,
    });
    const safariRes = await safariCtrl.tryUpgradeWebTransport();
    assert.equal(safariRes.upgraded, false);
    assert.equal(safariRes.reason, 'webtransport_unavailable');
    assert.equal(safariCtrl._transportMode, 'relay');
    await safariCtrl.stop();

    // --- Case D: Mid-stream WebTransport send error falls back to HTTP/SSE without losing frame! ---
    const { MockWebTransport: FlakyWT } = makeMockWebTransportClass({ failSendAfter: 0 });
    globalThis.WebTransport = FlakyWT;
    const flakyHttpPosts = [];
    const flakyEvents = [];
    const flakyCtrl = new QVeilLivestreamController({
      roomClient: {
        ...roomClient,
        sendBinaryEncrypted: async (meta, frame) => flakyHttpPosts.push({ meta, len: frame.length }),
      },
      epochRotationMs: 0,
      enableFec: true,
      fecModule: QVeilFec,
      enableWebTransportUpgrade: true,
      webTransportFetch: mockFetch,
      onEvent: (ev) => flakyEvents.push(ev),
    });
    const flakyUpg = await flakyCtrl.tryUpgradeWebTransport();
    assert.equal(flakyUpg.upgraded, true);

    const midRes = await flakyCtrl.sendLiveChunk(new Uint8Array(crypto.randomBytes(8192)), {
      isInit: false,
      privacyTier: 'standard',
    });
    assert.equal(midRes.fecShards, undefined, 'Mid-stream drop falls back to single unsplit reliable HTTP frame');
    assert.equal(flakyCtrl._transportMode, 'relay');
    assert.equal(flakyHttpPosts.length, 1);
    assert.ok(flakyEvents.some((e) => e.type === 'webtransport_fallback'));
    await flakyCtrl.stop();
  } finally {
    if (prevWT === undefined) delete globalThis.WebTransport;
    else globalThis.WebTransport = prevWT;
  }
});

// ============================================================================
// TEST 4: /drop CSP allows WebTransport discovery/relays while keeping strict directives
// ============================================================================
test('Wave 124B Test #4: /drop CSP allows connect-src https://vpn.tsotchke.net and https: relays while preserving default-src, wasm-unsafe-eval, worker-src, and frame-ancestors', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const dropRes = await fetch(`${base}/drop`);
    assert.equal(dropRes.status, 200);
    const csp = dropRes.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("default-src 'self'"), `Missing default-src: ${csp}`);
    assert.ok(csp.includes("script-src 'self' 'wasm-unsafe-eval'"), `Missing script-src: ${csp}`);
    assert.ok(csp.includes("worker-src 'self' blob:"), `Missing worker-src: ${csp}`);
    assert.ok(csp.includes("connect-src 'self' https://vpn.tsotchke.net https:"), `Expected updated connect-src, got: ${csp}`);
    assert.ok(csp.includes("frame-ancestors 'none'"), `Missing frame-ancestors: ${csp}`);

    // Non-/drop static pages keep strict connect-src 'self';
    const rootRes = await fetch(`${base}/`);
    assert.equal(rootRes.status, 200);
    const rootCsp = rootRes.headers.get('content-security-policy') || '';
    assert.ok(rootCsp.includes("connect-src 'self';"), `Root page must keep strict connect-src 'self'; got: ${rootCsp}`);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});
