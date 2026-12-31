'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');

const ROOT_DIR = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');

const { createWorkbenchServer } = require(path.join(ROOT_DIR, 'server.js'));
const drop = require(path.join(PUBLIC_DIR, 'drop.js'));
const dropSw = require(path.join(PUBLIC_DIR, 'qveil_drop_sw.js'));
const opfsWorkerMod = require(path.join(PUBLIC_DIR, 'qveil_opfs_worker.js'));

function nodeSha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function createFakeFile(name, bytes, mime = 'application/octet-stream') {
  const u8 = new Uint8Array(bytes);
  return {
    name,
    type: mime,
    size: u8.byteLength,
    slice(start = 0, end = u8.byteLength) {
      const sub = u8.subarray(start, end);
      return {
        size: sub.byteLength,
        async arrayBuffer() {
          return new Uint8Array(sub).buffer;
        },
      };
    },
    async arrayBuffer() {
      return new Uint8Array(u8).buffer;
    },
  };
}

/**
 * In-memory OPFS mock supporting createWritable() (Chrome/Firefox) and/or createSyncAccessHandle() (Safari Worker).
 */
function createMockOpfsEnv({ allowCreateWritable = true, allowRandomAccess = true } = {}) {
  const files = new Map();

  function ensureEntry(name, create) {
    if (!files.has(name)) {
      if (!create) {
        const err = new Error(`NotFoundError: ${name}`);
        err.name = 'NotFoundError';
        throw err;
      }
      files.set(name, { data: new Uint8Array(0), handleOpen: false, writes: [] });
    }
    return files.get(name);
  }

  const root = {
    async getFileHandle(name, opts = {}) {
      const entry = ensureEntry(name, Boolean(opts && opts.create));
      const handle = {
        name,
        async getFile() {
          if (entry.handleOpen) throw new Error('SyncAccessHandle still open');
          const snap = entry.data.slice();
          const f = new File([snap], name, { type: 'application/octet-stream' });
          return f;
        },
        async createSyncAccessHandle() {
          if (entry.handleOpen) throw new Error('Exclusive lock already held');
          entry.handleOpen = true;
          let closed = false;
          return {
            write(buffer, options = {}) {
              if (closed) throw new Error('closed');
              const at = options && Number.isInteger(options.at) ? options.at : 0;
              const view = buffer instanceof Uint8Array
                ? buffer
                : (buffer instanceof ArrayBuffer
                  ? new Uint8Array(buffer)
                  : new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength));
              const end = at + view.byteLength;
              if (end > entry.data.length) {
                const grown = new Uint8Array(end);
                grown.set(entry.data, 0);
                entry.data = grown;
              }
              entry.data.set(view, at);
              return view.byteLength;
            },
            truncate(sz) {
              if (closed) throw new Error('closed');
              const next = new Uint8Array(sz);
              next.set(entry.data.subarray(0, Math.min(entry.data.length, sz)), 0);
              entry.data = next;
            },
            getSize() {
              return entry.data.length;
            },
            flush() {},
            close() {
              if (closed) return;
              closed = true;
              entry.handleOpen = false;
            },
          };
        },
      };
      if (allowCreateWritable) {
        handle.createWritable = async (wOpts) => {
          const keep = Boolean(wOpts && wOpts.keepExistingData);
          if (!keep) entry.data = new Uint8Array(0);
          let cursor = keep ? entry.data.length : 0;
          const writable = {
            async write(chunk) {
              let pos = cursor;
              let payload = chunk;
              if (chunk && typeof chunk === 'object' && chunk.type === 'write') {
                if (Number.isInteger(chunk.position) && chunk.position >= 0) {
                  pos = chunk.position;
                }
                payload = chunk.data;
              }
              const view = typeof payload === 'string'
                ? new TextEncoder().encode(payload)
                : (payload instanceof Uint8Array
                  ? payload
                  : (payload instanceof ArrayBuffer
                    ? new Uint8Array(payload)
                    : new Uint8Array(payload.buffer, payload.byteOffset, payload.byteLength)));
              const end = pos + view.byteLength;
              if (end > entry.data.length) {
                const grown = new Uint8Array(end);
                grown.set(entry.data, 0);
                entry.data = grown;
              }
              entry.data.set(view, pos);
              entry.writes.push({ position: pos, length: view.byteLength });
              cursor = end;
            },
            async close() {},
            async abort() {},
          };
          if (allowRandomAccess) {
            writable.seek = async (pos) => {
              cursor = pos;
            };
          }
          return writable;
        };
      }
      return handle;
    },
    async removeEntry(name) {
      if (!files.has(name)) {
        const err = new Error(`NotFoundError: ${name}`);
        err.name = 'NotFoundError';
        throw err;
      }
      files.delete(name);
    },
    async *entries() {
      for (const k of files.keys()) {
        yield [k, { name: k }];
      }
    },
  };

  return {
    files,
    root,
    navigator: {
      storage: {
        async getDirectory() {
          return root;
        },
      },
    },
  };
}

function spawnMockOpfsWorker(mockEnv) {
  const workerSrc = fs.readFileSync(path.join(PUBLIC_DIR, 'qveil_opfs_worker.js'), 'utf8');
  const listeners = new Map();
  let mainOnMessage = null;
  let terminated = false;

  const workerSelf = {
    onmessage: null,
    postMessage(data) {
      if (terminated) return;
      queueMicrotask(() => {
        if (!terminated && typeof mainOnMessage === 'function') {
          mainOnMessage({ data });
        }
      });
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
  };

  const sandbox = {
    self: workerSelf,
    navigator: mockEnv.navigator,
    setInterval,
    clearInterval,
    Date,
    Uint8Array,
    ArrayBuffer,
    DataView,
    Promise,
    Map,
    Set,
    Error,
    RegExp,
    Number,
    Math,
    String,
    Boolean,
    File,
    Blob,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(workerSrc, sandbox, { filename: 'qveil_opfs_worker.js' });

  return {
    get onmessage() { return mainOnMessage; },
    set onmessage(fn) { mainOnMessage = fn; },
    onerror: null,
    onmessageerror: null,
    postMessage(data) {
      if (terminated) throw new Error('Worker already terminated');
      queueMicrotask(() => {
        if (!terminated && typeof workerSelf.onmessage === 'function') {
          workerSelf.onmessage({ data });
        }
      });
    },
    terminate() {
      terminated = true;
      const closeHandlers = listeners.get('close') || [];
      for (const fn of closeHandlers) fn();
    },
  };
}

async function startTestServer(opts = {}) {
  const asyncDropDir = opts.asyncDropDir || makeTempDir('qveil-async-test-');
  const server = createWorkbenchServer({ ...opts, asyncDropDir });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    server,
    baseUrl,
    asyncDropDir,
    async close() {
      await new Promise((resolve) => server.close(resolve));
      fs.rmSync(asyncDropDir, { recursive: true, force: true });
    },
  };
}

function makeMockDocument(visibilityState = 'visible') {
  const clickedAnchors = [];
  const doc = {
    visibilityState,
    title: 'Q-Veil Drop — Test',
    body: {
      children: [],
      appendChild(el) { this.children.push(el); },
      removeChild(el) {
        const i = this.children.indexOf(el);
        if (i !== -1) this.children.splice(i, 1);
      },
    },
    createElement(tag) {
      const el = {
        tagName: tag.toUpperCase(),
        href: '',
        download: '',
        style: {},
        click() {
          clickedAnchors.push({ href: this.href, download: this.download });
        },
        remove() {},
      };
      return el;
    },
  };
  return { doc, clickedAnchors };
}

test('1. Pure-JS streaming SHA-256 matches Node crypto bit-for-bit across boundary & multi-MiB payloads', async () => {
  const sizes = [0, 1, 55, 56, 63, 64, 65, 128, 1024 * 1024 + 137];
  for (const sz of sizes) {
    const buf = crypto.randomBytes(sz);
    const hasher = drop.createSha256Hasher();
    // Feed in uneven slices to verify internal block buffering
    for (let off = 0; off < buf.length; off += 173) {
      hasher.update(buf.subarray(off, Math.min(buf.length, off + 173)));
    }
    assert.equal(hasher.digestHex(), nodeSha256Hex(buf), `SHA-256 mismatch for size=${sz}`);
  }

  const big = crypto.randomBytes(2 * 1024 * 1024 + 3333);
  const fileHash = await drop.sha256FileStream(createFakeFile('big.bin', big), 512 * 1024);
  assert.equal(fileHash, nodeSha256Hex(big));
});

test('2. Async Drop full round-trip (NO PIN, burn-after-download, Safari OPFS Worker & auto-download)', async () => {
  const srv = await startTestServer();
  try {
    const payload = crypto.randomBytes(420 * 1024 + 777); // 4 chunks @ 128 KiB
    const expectedHash = nodeSha256Hex(payload);
    const fileName = 'ColorCross_all_songs.zip';
    const fakeFile = createFakeFile(fileName, payload, 'application/zip');

    const txProgress = [];
    const uploaded = await drop.uploadAsyncDropFile(fakeFile, {
      baseUrl: srv.baseUrl,
      chunkSize: 128 * 1024,
      burnAfterDownload: true,
      onProgress: (p) => txProgress.push(p),
    });

    assert.match(uploaded.dropId, /^qd-[0-9a-f]{24}$/);
    assert.equal(uploaded.totalChunks, 4);
    assert.equal(uploaded.sha256, expectedHash);
    assert.equal(txProgress.length, 4);
    assert.ok(uploaded.shareUrl.includes(`#async=${uploaded.dropId}&ak=`));
    assert.equal(uploaded.shareUrl.includes('pin=1'), false);

    // Server /meta is zero-knowledge: NEVER exposes tokens or plaintext filename!
    const metaResp = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${uploaded.dropId}/meta`);
    assert.equal(metaResp.status, 200);
    const metaJson = await metaResp.json();
    assert.equal(metaJson.uploadToken, undefined);
    assert.equal(metaJson.deleteToken, undefined);
    assert.equal(metaJson.consumeToken, undefined);
    assert.equal(JSON.stringify(metaJson).includes(fileName), false);
    assert.equal(metaJson.burnAfterDownload, true);

    // Server disk chunks exist and do not contain plaintext
    const dropDir = path.join(srv.asyncDropDir, uploaded.dropId);
    assert.equal(fs.existsSync(path.join(dropDir, 'chunk-000000.enc')), true);
    assert.equal(fs.existsSync(path.join(dropDir, 'chunk-000003.enc')), true);

    // Parse URL and download via Safari-style OPFS Worker (omit createWritable)
    const parsed = drop.parseAsyncDropUrl(uploaded.shareUrl);
    assert.ok(parsed);
    assert.equal(parsed.dropId, uploaded.dropId);
    assert.equal(parsed.pinRequired, false);

    const safariOpfs = createMockOpfsEnv({ allowCreateWritable: false });
    // Provide a fallback writable OPFS for manifest testing via Safari worker + main mock
    const { doc, clickedAnchors } = makeMockDocument('visible');
    class SafariWorkerCtor {
      constructor() {
        return spawnMockOpfsWorker(safariOpfs);
      }
    }

    const rxProgress = [];
    const downloaded = await drop.downloadAsyncDrop({
      dropId: parsed.dropId,
      dropKeyBytes: parsed.dropKeyBytes,
      baseUrl: srv.baseUrl,
      navOverride: safariOpfs.navigator,
      WorkerCtor: SafariWorkerCtor,
      autoDownloadDeps: { doc, autoEnabled: true },
      onProgress: (p) => rxProgress.push(p),
    });

    assert.equal(downloaded.meta.name, fileName);
    assert.equal(downloaded.meta.size, payload.length);
    assert.equal(downloaded.meta.sha256, expectedHash);
    assert.equal(downloaded.consumed, true);
    assert.equal(rxProgress.length, 4);

    // Auto-download clicked anchor immediately!
    assert.equal(downloaded.autoDownload.triggered, true);
    assert.equal(clickedAnchors.length, 1);
    assert.equal(clickedAnchors[0].download, fileName);

    // Decrypted OPFS Worker file matches original bit-for-bit!
    const gotBytes = new Uint8Array(await downloaded.file.arrayBuffer());
    assert.equal(nodeSha256Hex(gotBytes), expectedHash);
    assert.equal(Buffer.compare(Buffer.from(gotBytes), payload), 0);

    // Burn-after-download erased server copy immediately!
    const metaAfter = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${uploaded.dropId}/meta`);
    assert.equal(metaAfter.status, 404);
    assert.equal(fs.existsSync(dropDir), false);
  } finally {
    await srv.close();
  }
});

test('3. Async Drop WITH 6-digit PIN: HKDF binding, wrong PIN rejection, non-burn deleteToken enforcement', async () => {
  const srv = await startTestServer();
  try {
    const payload = crypto.randomBytes(200 * 1024 + 19);
    const expectedHash = nodeSha256Hex(payload);
    const pin = '482913';

    const uploaded = await drop.uploadAsyncDropFile(createFakeFile('secrets.tar.zst', payload), {
      baseUrl: srv.baseUrl,
      chunkSize: 64 * 1024,
      pin,
      burnAfterDownload: false,
    });

    assert.ok(uploaded.shareUrl.includes('&pin=1'));
    assert.equal(uploaded.shareUrl.includes(pin), false, 'PIN must NEVER appear in share URL');

    const parsed = drop.parseAsyncDropUrl(uploaded.shareUrl);
    assert.equal(parsed.pinRequired, true);

    const chromeOpfs = createMockOpfsEnv({ allowCreateWritable: true });

    // Wrong PIN MUST fail AEAD decryption cleanly
    await assert.rejects(
      () => drop.downloadAsyncDrop({
        dropId: parsed.dropId,
        dropKeyBytes: parsed.dropKeyBytes,
        pin: '000000',
        baseUrl: srv.baseUrl,
        navOverride: chromeOpfs.navigator,
      }),
      /Decryption failed/i
    );

    // Empty PIN MUST fail AEAD decryption cleanly
    await assert.rejects(
      () => drop.downloadAsyncDrop({
        dropId: parsed.dropId,
        dropKeyBytes: parsed.dropKeyBytes,
        pin: '',
        baseUrl: srv.baseUrl,
        navOverride: chromeOpfs.navigator,
      }),
      /Decryption failed/i
    );

    // Unauthenticated consume on non-burn drop returns 403
    const unauthConsume = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${uploaded.dropId}/consume`, {
      method: 'POST',
    });
    assert.equal(unauthConsume.status, 403);

    // Wrong delete token returns 403
    const badTokConsume = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${uploaded.dropId}/consume`, {
      method: 'POST',
      headers: { 'X-QVeil-Delete-Token': '0'.repeat(64) },
    });
    assert.equal(badTokConsume.status, 403);

    // Correct PIN decrypts bit-for-bit into Chrome OPFS + persists vault manifest!
    const { doc, clickedAnchors } = makeMockDocument('visible');
    const dl = await drop.downloadAsyncDrop({
      dropId: parsed.dropId,
      dropKeyBytes: parsed.dropKeyBytes,
      pin,
      baseUrl: srv.baseUrl,
      navOverride: chromeOpfs.navigator,
      autoDownloadDeps: { doc, autoEnabled: true },
    });

    assert.equal(dl.consumed, false);
    assert.equal(dl.autoDownload.triggered, true);
    assert.equal(clickedAnchors[0].download, 'secrets.tar.zst');
    assert.equal(nodeSha256Hex(new Uint8Array(await dl.file.arrayBuffer())), expectedHash);

    // Vault manifest was persisted in OPFS!
    const vault = await drop.readCompletedVaultManifest(chromeOpfs.navigator);
    assert.equal(vault.length, 1);
    assert.equal(vault[0].transferId, uploaded.dropId);
    assert.equal(vault[0].sha256, expectedHash);
    assert.equal(vault[0].downloaded, false);

    // Valid deleteToken burns drop cleanly
    const burnRes = await drop.burnAsyncDrop({
      dropId: uploaded.dropId,
      deleteToken: uploaded.deleteToken,
      baseUrl: srv.baseUrl,
    });
    assert.equal(burnRes.deleted, true);
    const afterBurn = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${uploaded.dropId}/meta`);
    assert.equal(afterBurn.status, 404);
  } finally {
    await srv.close();
  }
});

test('4. Security: tampered chunk AAD rejection, path traversal blocking, bad upload tokens, quota caps & expiry pruning', async () => {
  let fakeNow = Date.now();
  const srv = await startTestServer({
    asyncDropMaxFileBytes: 80 * 1024,
    asyncDropMaxGlobalBytes: 120 * 1024,
    asyncDropTtlMs: 60_000,
    asyncDropNowMs: () => fakeNow,
  });

  try {
    // 4a. Path traversal & malformed dropId / chunk index probes
    const badPaths = [
      '/api/qveil/drop/async/..%2F..%2Fetc/meta',
      '/api/qveil/drop/async/qd-0123456789abcdef01234567/chunk/..%2Fetc',
      '/api/qveil/drop/async/not-a-drop-id/meta',
      '/api/qveil/drop/async/qd-0123456789abcdef01234567/chunk/-1',
      '/api/qveil/drop/async/qd-0123456789abcdef01234567/chunk/999999',
    ];
    for (const p of badPaths) {
      const r = await fetch(`${srv.baseUrl}${p}`);
      assert.equal(r.status, 400, `Expected 400 for path ${p}, got ${r.status}`);
    }

    // 4b. Upload valid 2-chunk drop (50 KiB)
    const payload = crypto.randomBytes(50 * 1024);
    const uploaded = await drop.uploadAsyncDropFile(createFakeFile('verify.bin', payload), {
      baseUrl: srv.baseUrl,
      chunkSize: 32 * 1024,
      burnAfterDownload: false,
    });

    // 4c. Wrong upload token rejected with 403
    const create2 = await (await fetch(`${srv.baseUrl}/api/qveil/drop/async/create`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    })).json();
    const badPut = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${create2.dropId}/chunk/0`, {
      method: 'PUT',
      headers: { 'X-QVeil-Upload-Token': 'f'.repeat(64) },
      body: crypto.randomBytes(64),
    });
    assert.equal(badPut.status, 403);

    // 4d. Per-file quota cap enforcement (> 80 KiB rejected with 413)
    const overFileRes = await fetch(`${srv.baseUrl}/api/qveil/drop/async/create`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ declaredCipherBytes: 90 * 1024, expectedChunks: 2 }),
    });
    assert.equal(overFileRes.status, 413);

    // Streaming PUT exceeding per-file quota rejected with 413
    const overChunkPut = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${create2.dropId}/chunk/0`, {
      method: 'PUT',
      headers: { 'X-QVeil-Upload-Token': create2.uploadToken },
      body: crypto.randomBytes(82 * 1024),
    });
    assert.equal(overChunkPut.status, 413);

    // 4e. Global quota cap enforcement (50 KiB used + 75 KiB > 120 KiB -> 507!)
    const overGlobalPut = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${create2.dropId}/chunk/0`, {
      method: 'PUT',
      headers: { 'X-QVeil-Upload-Token': create2.uploadToken },
      body: crypto.randomBytes(75 * 1024),
    });
    assert.equal(overGlobalPut.status, 507);

    // 4f. Swap chunk-000000.enc and chunk-000001.enc on disk -> AAD mismatch MUST reject fail-closed!
    const ddir = path.join(srv.asyncDropDir, uploaded.dropId);
    const c0Path = path.join(ddir, 'chunk-000000.enc');
    const c1Path = path.join(ddir, 'chunk-000001.enc');
    const c0Orig = fs.readFileSync(c0Path);
    const c1Orig = fs.readFileSync(c1Path);
    fs.writeFileSync(c0Path, c1Orig);
    fs.writeFileSync(c1Path, c0Orig);

    const parsed = drop.parseAsyncDropUrl(uploaded.shareUrl);
    const opfs = createMockOpfsEnv({ allowCreateWritable: true });
    await assert.rejects(
      () => drop.downloadAsyncDrop({
        dropId: parsed.dropId,
        dropKeyBytes: parsed.dropKeyBytes,
        baseUrl: srv.baseUrl,
        navOverride: opfs.navigator,
      })
    );
    assert.equal(opfs.files.size, 0, 'Failed AAD verification must NOT leave corrupted files in OPFS');

    // 4g. TTL expiry automatically prunes drop & removes temp dir from disk
    fakeNow += 65_000;
    const expiredMeta = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${uploaded.dropId}/meta`);
    assert.equal(expiredMeta.status, 404);
    assert.equal(fs.existsSync(ddir), false);
  } finally {
    await srv.close();
  }
});

test('5. Zero awaiting_disk stall, Auto-Download trigger, Service Worker streaming attachment, & visibilitychange recovery', async () => {
  // 5a. selectIncomingStoragePlan NEVER pauses in awaiting_disk (even on Chromium > 100 MB!)
  const plan340MB = drop.selectIncomingStoragePlan({
    size: 340 * 1024 * 1024,
    canShowSaveFilePicker: true,
    hasOpfsDirectory: true,
    hasWorker: true,
  });
  assert.equal(plan340MB.initialMode, 'opfs_pending');
  assert.equal(plan340MB.tryOpfs, true);
  assert.equal(plan340MB.allowDiskUpgrade, true);
  assert.notEqual(plan340MB.initialMode, 'awaiting_disk');

  // 5b. Auto-download toggle OFF suppresses automatic click
  const { doc: docOff, clickedAnchors: offClicks } = makeMockDocument('visible');
  const offRes = await drop.triggerAutoDownload(
    { url: 'blob:test-1', filename: 'report.pdf', transferId: 't-off' },
    { doc: docOff, autoEnabled: false }
  );
  assert.equal(offRes.triggered, false);
  assert.equal(offRes.reason, 'disabled');
  assert.equal(offClicks.length, 0);

  // 5c. Tab visible + Service Worker streaming attachment URL
  const { doc: docVis, clickedAnchors: visClicks } = makeMockDocument('visible');
  const swRes = await drop.triggerAutoDownload(
    { url: 'blob:fallback', filename: 'ColorCross.zip', opfsFileName: 'qveil-drop-abc123.part', size: 1024, transferId: 't-sw' },
    {
      doc: docVis,
      autoEnabled: true,
      requestSwUrl: async () => '/qveil-sw-download/tok12345678',
    }
  );
  assert.equal(swRes.triggered, true);
  assert.equal(swRes.usedServiceWorker, true);
  assert.equal(visClicks.length, 1);
  assert.equal(visClicks[0].href, '/qveil-sw-download/tok12345678');
  assert.equal(visClicks[0].download, '', 'MUST NOT set a.download on /qveil-sw-download/* URLs (prevents Chromium/WebKit SW bypass)');

  // 5d. Tab hidden -> Notification + document.title update + deferred -> visibilitychange flush triggers download!
  drop.pendingVisibilityDownloads.clear();
  const notifications = [];
  class MockNotification {
    constructor(title, opts) {
      notifications.push({ title, opts });
    }
  }
  MockNotification.permission = 'granted';

  const { doc: docHidden, clickedAnchors: hiddenClicks } = makeMockDocument('hidden');
  const deferred = await drop.triggerAutoDownload(
    { url: 'blob:ready-file', filename: 'album.zip', transferId: 't-hidden' },
    { doc: docHidden, autoEnabled: true, NotificationCtor: MockNotification }
  );
  assert.equal(deferred.triggered, false);
  assert.equal(deferred.deferred, true);
  assert.equal(deferred.notified, true);
  assert.equal(hiddenClicks.length, 0);
  assert.equal(docHidden.title, '[\u2713 Ready] album.zip');
  assert.equal(notifications.length, 1);
  assert.equal(notifications[0].title, 'Encrypted file ready: album.zip');

  // Tab returns to visible -> flushPendingVisibilityDownloads triggers download and restores title!
  docHidden.visibilityState = 'visible';
  const flushed = await drop.flushPendingVisibilityDownloads({ doc: docHidden });
  assert.equal(flushed.length, 1);
  assert.equal(flushed[0].triggered, true);
  assert.equal(hiddenClicks.length, 1);
  assert.equal(hiddenClicks[0].href, 'blob:ready-file');
  assert.equal(hiddenClicks[0].download, 'album.zip');
  assert.equal(docHidden.title, 'Q-Veil Drop — Test');

  // 5e. Service Worker module unit checks (Content-Disposition, traversal rejection, OPFS streaming Response)
  assert.equal(dropSw.isAllowedOpfsFileName('qveil-drop-abc123.part'), true);
  assert.equal(dropSw.isAllowedOpfsFileName('qveil-abc123.bin'), true);
  assert.equal(dropSw.isAllowedOpfsFileName('../etc/passwd'), false);
  assert.equal(dropSw.sanitizeMimeType('text/html'), 'application/octet-stream');
  assert.equal(dropSw.sanitizeMimeType('image/svg+xml'), 'application/octet-stream');
  assert.equal(dropSw.sanitizeMimeType('application/zip'), 'application/octet-stream');

  const cd = dropSw.buildContentDisposition('../../evil\r\n"quote".zip');
  assert.match(cd, /^attachment; filename="/);
  assert.equal(cd.includes('\r'), false);
  assert.equal(cd.includes('\n'), false);

  const swReg = dropSw.createSwDownloadRegistry();
  assert.equal(swReg.register({ token: 'tok1234567890', opfsFileName: '../evil', filename: 'x.bin' }).ok, false);
  const regOk = swReg.register({
    token: 'tok1234567890',
    opfsFileName: 'qveil-drop-swtest.part',
    filename: 'track.flac',
    mime: 'audio/flac',
    size: 5,
  });
  assert.equal(regOk.ok, true);

  const swOpfs = createMockOpfsEnv({ allowCreateWritable: true });
  const fh = await swOpfs.root.getFileHandle('qveil-drop-swtest.part', { create: true });
  const w = await fh.createWritable();
  await w.write(new Uint8Array([10, 20, 30, 40, 50]));
  await w.close();
  const swResp = await dropSw.buildOpfsStreamResponse(regOk.entry, swOpfs.navigator);
  assert.equal(swResp.status, 200);
  assert.equal(swResp.headers.get('content-type'), 'application/octet-stream');
  assert.equal(swResp.headers.get('content-security-policy'), "default-src 'none'; sandbox");
  assert.equal(swResp.headers.get('x-content-type-options'), 'nosniff');
  assert.match(swResp.headers.get('content-disposition'), /^attachment; filename="track\.flac"/);
  assert.equal(swResp.headers.get('content-length'), '5');
  assert.deepEqual(Array.from(new Uint8Array(await swResp.arrayBuffer())), [10, 20, 30, 40, 50]);

  // 5f. Server serves /qveil_drop_sw.js with Service-Worker-Allowed: /
  const srv = await startTestServer();
  try {
    const resp = await fetch(`${srv.baseUrl}/qveil_drop_sw.js`);
    assert.equal(resp.status, 200);
    assert.equal(resp.headers.get('service-worker-allowed'), '/');
  } finally {
    await srv.close();
  }
});

test('6. OPFS Completed Vault survives sweep/reload, explicit Burn deletes file, 24h expiry prunes, & Partial Resume works', async () => {
  const opfs = createMockOpfsEnv({ allowCreateWritable: true });
  const completedName = 'qveil-drop-keepme.part';
  const orphanName = 'qveil-drop-orphan.part';

  // Write both a completed vault file and an orphan temp file
  for (const [fname, bytes] of [[completedName, [1, 2, 3, 4]], [orphanName, [9, 9, 9]]]) {
    const h = await opfs.root.getFileHandle(fname, { create: true });
    const w = await h.createWritable();
    await w.write(new Uint8Array(bytes));
    await w.close();
  }

  const now = 1_700_000_000_000;
  await drop.addCompletedVaultEntry({
    transferId: 'keepme',
    opfsFileName: completedName,
    name: 'MasterMix.zip',
    size: 4,
    mime: 'application/zip',
    sha256: 'a'.repeat(64),
    completedAt: now,
    downloaded: false,
  }, opfs.navigator);

  // Simulate closing and reopening tab -> sweepStaleOpfsFiles MUST delete orphan but KEEP vault file!
  await drop.sweepStaleOpfsFiles(opfs.navigator, () => now + 5000);
  assert.equal(opfs.files.has(orphanName), false, 'Unreferenced orphan .part file must be swept');
  assert.equal(opfs.files.has(completedName), true, 'Completed Vault OPFS file MUST survive tab close/reopen');

  // Mark downloaded keeps file intact on disk until explicit Burn or 24h expiry
  await drop.markCompletedVaultDownloaded('keepme', opfs.navigator);
  const afterMark = await drop.readCompletedVaultManifest(opfs.navigator);
  assert.equal(afterMark[0].downloaded, true);
  assert.equal(opfs.files.has(completedName), true);

  // 24h expiry prunes old entry & deletes OPFS file
  const afterExpiry = await drop.pruneExpiredVaultEntries(opfs.navigator, () => now + drop.VAULT_TTL_MS + 1000);
  assert.equal(afterExpiry.length, 0);
  assert.equal(opfs.files.has(completedName), false);

  // Explicit Burn deletes entry & OPFS file immediately
  const h2 = await opfs.root.getFileHandle('qveil-burnme.bin', { create: true });
  const w2 = await h2.createWritable();
  await w2.write(new Uint8Array([7, 8]));
  await w2.close();
  await drop.addCompletedVaultEntry({
    transferId: 'burnme',
    opfsFileName: 'qveil-burnme.bin',
    name: 'burn.bin',
    size: 2,
    completedAt: now,
  }, opfs.navigator);
  await drop.burnCompletedVaultEntry('burnme', opfs.navigator);
  assert.equal(opfs.files.has('qveil-burnme.bin'), false);
  assert.equal((await drop.readCompletedVaultManifest(opfs.navigator)).length, 0);

  // Partial OPFS Checkpoint Resume + file_resume sender handling
  const rxState = {
    transferId: 'qv-resume-1',
    name: 'model.bin',
    mime: 'application/octet-stream',
    size: 10 * 1024,
    chunkBytes: 1024,
    totalChunks: 10,
    opfsFileName: 'qveil-drop-qv-resume-1.part',
    receivedSet: new Set([0, 1, 2, 4, 5]),
    writtenSet: new Set([0, 1, 2, 4, 5]),
  };
  await drop.savePartialCheckpoint(rxState, opfs.navigator);
  const loaded = await drop.loadPartialCheckpoint('qv-resume-1', opfs.navigator);
  assert.deepEqual(loaded.receivedIndices, [0, 1, 2, 4, 5]);

  const resumeMsg = drop.buildFileResumeMessage(rxState);
  assert.deepEqual(resumeMsg, {
    type: 'file_resume',
    transferId: 'qv-resume-1',
    haveCount: 5,
    missing: [3, 6, 7, 8, 9],
  });

  const out = drop.createOutgoingTransfer({
    file: { size: 10 * 1024, name: 'model.bin' },
    transferId: 'qv-resume-1',
    totalChunks: 10,
  });
  const resent = [];
  await drop.handleFileResumeOnSender(out, resumeMsg, async (idx) => { resent.push(idx); });
  assert.equal(out.ackedUpTo, 2);
  assert.deepEqual(resent.sort((a, b) => a - b), [3, 6, 7, 8, 9]);
});

test('7. Background-Tab Anti-Throttle (Web Lock + Worker Heartbeat), cache-bust ?v=20261230t, CSP & zero internal names', async () => {
  // 7a. Web Lock acquires qveil-drop-active-<id> and holds until release()
  let heldLockName = null;
  let lockResolved = false;
  const mockLocksNav = {
    locks: {
      request(name, cb) {
        heldLockName = name;
        return Promise.resolve(cb()).then(() => { lockResolved = true; });
      },
    },
  };
  const lock = drop.acquireTransferWebLock('tx-bg-99', mockLocksNav);
  assert.equal(lock.acquired, true);
  assert.equal(heldLockName, 'qveil-drop-active-tx-bg-99');
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(lockResolved, false, 'Web Lock must stay held while transfer is active');
  lock.release();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(lockResolved, true, 'Web Lock must release cleanly on completion');

  // 7b. Unthrottled OPFS Worker heartbeat emits ticks and stops cleanly
  const ticks = [];
  const handler = opfsWorkerMod.createOpfsWorkerHandler(null, (ev) => {
    if (ev && ev.type === 'heartbeat') ticks.push(ev);
  });
  const startRes = await handler.handleMessage({ id: 1, cmd: 'start_heartbeat', intervalMs: 100 });
  assert.equal(startRes.ok, true);
  await new Promise((r) => setTimeout(r, 340));
  const stopRes = await handler.handleMessage({ id: 2, cmd: 'stop_heartbeat' });
  assert.equal(stopRes.ok, true);
  const countAtStop = ticks.length;
  assert.ok(countAtStop >= 2, `Expected >= 2 worker heartbeat ticks, got ${countAtStop}`);
  await new Promise((r) => setTimeout(r, 220));
  assert.equal(ticks.length, countAtStop, 'Heartbeat must stop immediately after stop_heartbeat');

  // 7c. Cache-bust ?v=20261230t, Z3 16/16 text, strict CSP (zero inline scripts or on*= handlers), zero internal names
  const dropHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'drop.html'), 'utf8');
  const whisperHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'whisper.html'), 'utf8');
  const indexHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'index.html'), 'utf8');
  const dropJs = fs.readFileSync(path.join(PUBLIC_DIR, 'drop.js'), 'utf8');
  const workerJs = fs.readFileSync(path.join(PUBLIC_DIR, 'qveil_opfs_worker.js'), 'utf8');
  const swJs = fs.readFileSync(path.join(PUBLIC_DIR, 'qveil_drop_sw.js'), 'utf8');

  const scriptTags = [...dropHtml.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  assert.ok(scriptTags.length >= 7);
  for (const [, attrs, body] of scriptTags) {
    assert.match(attrs, /\bsrc="\/[^"]+\?v=20261230t"/, `Expected ?v=20261230t in ${attrs}`);
    assert.equal(body.trim(), '', 'ZERO inline <script> bodies allowed');
  }
  assert.equal(drop.OPFS_WORKER_URL, '/qveil_opfs_worker.js?v=20261230t');
  assert.equal(drop.SW_URL, '/qveil_drop_sw.js?v=20261230t');
  assert.ok(dropHtml.includes('og-drop.jpg?v=20261230t'));
  assert.ok(whisperHtml.includes('og-whisper.jpg?v=20261230t'));
  assert.ok(indexHtml.includes('og-workbench.jpg?v=20261230t'));
  assert.ok(indexHtml.includes('Z3 16/16 unsat'), 'index.html must report updated Z3 16/16 unsat count');
  assert.equal(indexHtml.includes('Z3 5/5'), false, 'index.html must not contain stale Z3 5/5 text');
  assert.equal(/\bon[a-z]+\s*=/i.test(dropHtml), false, 'ZERO inline on*= handlers allowed in drop.html');
  assert.equal(/\bonclick\s*=/i.test(dropJs), false, 'ZERO inline onclick= handlers allowed in drop.js');

  assert.ok(dropHtml.includes('id="auto-download-toggle"'));
  assert.ok(dropHtml.includes('id="vault-banner"'));
  assert.ok(dropHtml.includes('id="async-send-box"'));
  assert.ok(dropHtml.includes('id="async-receive-box"'));

  const forbiddenRe = /\b(computer_mesh|gcp|hyperscaler|edis|dual-ip|tsotchke-chan|mothra|selenite|old-donkey|antigravity|claude|codex)\b/i;
  for (const [label, text] of [
    ['public/drop.html', dropHtml],
    ['public/drop.js', dropJs],
    ['public/qveil_opfs_worker.js', workerJs],
    ['public/qveil_drop_sw.js', swJs],
  ]) {
    const m = text.match(forbiddenRe);
    assert.equal(m, null, `${label} must contain ZERO internal names (found: ${m && m[0]})`);
  }
});

test('8. Regression B-1: Extra chunks + smaller totalChunks finalize is rejected (400) and NEVER leaks globalBytes', async () => {
  const srv = await startTestServer();
  try {
    const createRes = await fetch(`${srv.baseUrl}/api/qveil/drop/async/create`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    assert.equal(createRes.status, 200);
    const created = await createRes.json();
    assert.equal(srv.server.asyncDropStore.getGlobalBytes(), 0);

    // Upload 3 chunks of 1024 bytes each (3072 bytes total)
    for (let i = 0; i < 3; i++) {
      const putRes = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${created.dropId}/chunk/${i}`, {
        method: 'PUT',
        headers: { 'X-QVeil-Upload-Token': created.uploadToken },
        body: crypto.randomBytes(1024),
      });
      assert.equal(putRes.status, 200);
    }
    assert.equal(srv.server.asyncDropStore.getGlobalBytes(), 3072);

    // Attempt to finalize declaring only totalChunks=1 to hide chunks #1 and #2 and leak 2048 globalBytes
    const finRes = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${created.dropId}/finalize`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-QVeil-Upload-Token': created.uploadToken,
      },
      body: JSON.stringify({
        totalChunks: 1,
        totalCipherBytes: 1024,
        metaCiphertextB64: Buffer.from('ciphertext-placeholder-meta-bytes').toString('base64'),
        burnAfterDownload: true,
      }),
    });
    assert.equal(finRes.status, 400);
    // globalBytes & rec.totalCipherBytes MUST remain untouched at 3072
    assert.equal(srv.server.asyncDropStore.getGlobalBytes(), 3072);
    assert.equal(srv.server.asyncDropStore.drops.get(created.dropId).totalCipherBytes, 3072);

    // Deleting drop via deleteToken reclaims ALL 3072 bytes cleanly (zero leak!)
    const delRes = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${created.dropId}/consume`, {
      method: 'POST',
      headers: { 'X-QVeil-Delete-Token': created.deleteToken },
    });
    assert.equal(delRes.status, 200);
    assert.equal(srv.server.asyncDropStore.getGlobalBytes(), 0);
  } finally {
    await srv.close();
  }
});

test('9. Regression H-1: Finalize-while-in-flight & post-finalize chunk overwrites are rejected (409) without mutating quota', async () => {
  const srv = await startTestServer();
  try {
    const created = await (await fetch(`${srv.baseUrl}/api/qveil/drop/async/create`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    })).json();

    // Upload chunk 0 synchronously
    const put0 = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${created.dropId}/chunk/0`, {
      method: 'PUT',
      headers: { 'X-QVeil-Upload-Token': created.uploadToken },
      body: crypto.randomBytes(512),
    });
    assert.equal(put0.status, 200);

    // Start chunk 1 as a slow streaming PUT and keep it open in-flight
    const urlObj = new URL(`${srv.baseUrl}/api/qveil/drop/async/${created.dropId}/chunk/1`);
    let put1Status = 0;
    const put1Done = new Promise((resolve, reject) => {
      const req = http.request({
        hostname: urlObj.hostname,
        port: urlObj.port,
        path: urlObj.pathname,
        method: 'PUT',
        headers: {
          'X-QVeil-Upload-Token': created.uploadToken,
          'Transfer-Encoding': 'chunked',
        },
      }, (res) => {
        put1Status = res.statusCode;
        res.resume();
        res.on('end', resolve);
      });
      req.on('error', reject);
      req.write(crypto.randomBytes(256));
      req.flushHeaders();

      // Wait for server to register inFlightUploads > 0, then attempt finalize -> MUST return 409!
      const pollInFlight = async () => {
        const rec = srv.server.asyncDropStore.drops.get(created.dropId);
        for (let i = 0; i < 50 && (!rec || rec.inFlightUploads === 0); i++) {
          await new Promise((r) => setTimeout(r, 10));
        }
        assert.equal(rec.inFlightUploads, 1);

        const finDuringUpload = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${created.dropId}/finalize`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-QVeil-Upload-Token': created.uploadToken,
          },
          body: JSON.stringify({
            totalChunks: 1,
            metaCiphertextB64: Buffer.from('ciphertext-placeholder-meta-bytes').toString('base64'),
          }),
        });
        assert.equal(finDuringUpload.status, 409);

        // Now complete chunk 1 cleanly
        req.end(crypto.randomBytes(256));
      };
      pollInFlight().catch(reject);
    });
    await put1Done;
    assert.equal(put1Status, 200);

    const rec = srv.server.asyncDropStore.drops.get(created.dropId);
    assert.equal(rec.inFlightUploads, 0);
    assert.equal(srv.server.asyncDropStore.getGlobalBytes(), 1024);

    // Finalize with both chunks now succeeds
    const finOk = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${created.dropId}/finalize`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-QVeil-Upload-Token': created.uploadToken,
      },
      body: JSON.stringify({
        totalChunks: 2,
        totalCipherBytes: 1024,
        metaCiphertextB64: Buffer.from('ciphertext-placeholder-meta-bytes').toString('base64'),
        burnAfterDownload: false,
      }),
    });
    assert.equal(finOk.status, 200);

    // Post-finalize chunk overwrite or new chunk MUST return 409 and NOT alter globalBytes
    const postFinOverwrite = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${created.dropId}/chunk/0`, {
      method: 'PUT',
      headers: { 'X-QVeil-Upload-Token': created.uploadToken },
      body: crypto.randomBytes(2048),
    });
    assert.equal(postFinOverwrite.status, 409);
    assert.equal(srv.server.asyncDropStore.getGlobalBytes(), 1024);
    assert.equal(rec.totalCipherBytes, 1024);
    assert.equal(rec.inFlightUploads, 0);

    // Direct streamChunkUpload mid-stream finalize race check: flips rec.finalized mid-stream -> 409, zero quota mutation!
    const created2 = await (await fetch(`${srv.baseUrl}/api/qveil/drop/async/create`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    })).json();
    const rec2 = srv.server.asyncDropStore.drops.get(created2.dropId);
    const { EventEmitter } = require('node:events');
    const fakeReq = new EventEmitter();
    fakeReq.headers = {};
    fakeReq.resume = () => {};
    fakeReq.pause = () => {};
    const racePromise = srv.server.asyncDropStore.streamChunkUpload(fakeReq, rec2, 0);
    fakeReq.emit('data', crypto.randomBytes(128));
    rec2.finalized = true;
    fakeReq.emit('data', crypto.randomBytes(128));
    const raceRes = await racePromise;
    assert.equal(raceRes.statusCode, 409);
    assert.equal(rec2.inFlightUploads, 0);
    assert.equal(rec2.totalCipherBytes, 0);
    assert.equal(srv.server.asyncDropStore.getGlobalBytes(), 1024);
  } finally {
    await srv.close();
  }
});

test('10. Regression M-1: Startup purges ALL pre-existing qd-* orphan dirs & unfinalized drops expire after unfinalizedTtlMs', async () => {
  const sharedDir = makeTempDir('qveil-m1-orphan-');
  const orphanValidId = 'qd-0123456789abcdef01234567';
  const orphanLegacyId = 'qd-pre-restart-orphan';
  const unrelatedDir = 'keep-unrelated-dir';

  fs.mkdirSync(path.join(sharedDir, orphanValidId), { recursive: true });
  fs.writeFileSync(
    path.join(sharedDir, orphanValidId, 'state.json'),
    JSON.stringify({ dropId: orphanValidId, expiresAt: Date.now() + 99999999 })
  );
  fs.writeFileSync(path.join(sharedDir, orphanValidId, 'chunk-000000.enc'), crypto.randomBytes(64));
  fs.mkdirSync(path.join(sharedDir, orphanLegacyId), { recursive: true });
  fs.mkdirSync(path.join(sharedDir, unrelatedDir), { recursive: true });

  let fakeNow = 1_700_000_000_000;
  const srv = await startTestServer({
    asyncDropDir: sharedDir,
    asyncDropTtlMs: 60_000,
    asyncDropUnfinalizedTtlMs: 5_000,
    asyncDropNowMs: () => fakeNow,
  });

  try {
    // Startup immediately purged ALL pre-existing qd-* dirs (even with future expiresAt!)
    assert.equal(fs.existsSync(path.join(sharedDir, orphanValidId)), false);
    assert.equal(fs.existsSync(path.join(sharedDir, orphanLegacyId)), false);
    assert.equal(fs.existsSync(path.join(sharedDir, unrelatedDir)), true);

    // Create Drop A (unfinalized) and Drop B (finalized)
    const dropA = await (await fetch(`${srv.baseUrl}/api/qveil/drop/async/create`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    })).json();
    const putA0 = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${dropA.dropId}/chunk/0`, {
      method: 'PUT',
      headers: { 'X-QVeil-Upload-Token': dropA.uploadToken },
      body: crypto.randomBytes(400),
    });
    assert.equal(putA0.status, 200);

    const uploadedB = await drop.uploadAsyncDropFile(createFakeFile('keep-finalized.bin', crypto.randomBytes(512)), {
      baseUrl: srv.baseUrl,
      chunkSize: 1024,
      burnAfterDownload: false,
    });

    // At +3s (< 5s unfinalizedTtlMs), upload chunk 1 to Drop A -> updates lastActivityAt
    fakeNow += 3_000;
    const putA1 = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${dropA.dropId}/chunk/1`, {
      method: 'PUT',
      headers: { 'X-QVeil-Upload-Token': dropA.uploadToken },
      body: crypto.randomBytes(400),
    });
    assert.equal(putA1.status, 200);

    // At +6s (only 3s since last activity on Drop A) -> Drop A STILL alive!
    fakeNow += 3_000;
    srv.server.asyncDropStore.pruneExpired();
    assert.ok(srv.server.asyncDropStore.getActiveDrop(dropA.dropId));
    assert.ok(srv.server.asyncDropStore.getActiveDrop(uploadedB.dropId));

    // At +12s (9s since last activity >= 5s unfinalizedTtlMs, but < 60s full ttlMs):
    // Unfinalized Drop A expires & reclaims disk/quota, while finalized Drop B survives full ttlMs!
    fakeNow += 6_000;
    srv.server.asyncDropStore.pruneExpired();
    assert.equal(srv.server.asyncDropStore.getActiveDrop(dropA.dropId), null);
    assert.equal(fs.existsSync(path.join(sharedDir, dropA.dropId)), false);
    assert.ok(srv.server.asyncDropStore.getActiveDrop(uploadedB.dropId));
    assert.equal(srv.server.asyncDropStore.getGlobalBytes(), uploadedB.totalCipherBytes);
  } finally {
    await srv.close();
  }
});

test('11. Regression M-2: Burn-after-download /consume requires valid decrypted X-QVeil-Consume-Token (403 without)', async () => {
  const srv = await startTestServer();
  try {
    const payload = crypto.randomBytes(8 * 1024);
    const uploaded = await drop.uploadAsyncDropFile(createFakeFile('burn-auth.bin', payload), {
      baseUrl: srv.baseUrl,
      chunkSize: 4 * 1024,
      burnAfterDownload: true,
    });
    assert.match(uploaded.consumeToken, /^[0-9a-f]{64}$/);

    // GET /meta MUST NEVER expose consumeToken
    const metaJson = await (await fetch(`${srv.baseUrl}/api/qveil/drop/async/${uploaded.dropId}/meta`)).json();
    assert.equal(metaJson.consumeToken, undefined);
    assert.equal(JSON.stringify(metaJson).includes(uploaded.consumeToken), false);

    // Unauthenticated POST /consume without X-QVeil-Consume-Token MUST return 403 and preserve drop
    const unauthRes = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${uploaded.dropId}/consume`, {
      method: 'POST',
    });
    assert.equal(unauthRes.status, 403);

    // Wrong X-QVeil-Consume-Token MUST return 403
    const badRes = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${uploaded.dropId}/consume`, {
      method: 'POST',
      headers: { 'X-QVeil-Consume-Token': 'a'.repeat(64) },
    });
    assert.equal(badRes.status, 403);

    // Drop is still intact after rejected consume probes
    const stillThere = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${uploaded.dropId}/meta`);
    assert.equal(stillThere.status, 200);

    // Decrypting metadata yields consumeToken, and authenticated POST /consume with X-QVeil-Consume-Token burns drop (200)
    const parsed = drop.parseAsyncDropUrl(uploaded.shareUrl);
    const aesKey = await drop.deriveAsyncAesKey(parsed.dropKeyBytes, parsed.dropId, '');
    const decryptedMeta = await drop.decryptAsyncMeta(aesKey, parsed.dropId, metaJson.metaCiphertextB64);
    assert.equal(decryptedMeta.consumeToken, uploaded.consumeToken);

    const okConsume = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${uploaded.dropId}/consume`, {
      method: 'POST',
      headers: { 'X-QVeil-Consume-Token': decryptedMeta.consumeToken },
    });
    assert.equal(okConsume.status, 200);
    const afterBurn = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${uploaded.dropId}/meta`);
    assert.equal(afterBurn.status, 404);

    // On a non-burn drop, even a valid X-QVeil-Consume-Token MUST return 403
    const nonBurn = await drop.uploadAsyncDropFile(createFakeFile('keep-me.bin', crypto.randomBytes(1024)), {
      baseUrl: srv.baseUrl,
      chunkSize: 1024,
      burnAfterDownload: false,
    });
    const nonBurnConsume = await fetch(`${srv.baseUrl}/api/qveil/drop/async/${nonBurn.dropId}/consume`, {
      method: 'POST',
      headers: { 'X-QVeil-Consume-Token': nonBurn.consumeToken },
    });
    assert.equal(nonBurnConsume.status, 403);
  } finally {
    await srv.close();
  }
});

test('12. Regression H-2: sweepStaleOpfsFiles() never deletes active OPFS downloads & boot awaits sweep before runAsyncReceive', async () => {
  const opfs = createMockOpfsEnv({ allowCreateWritable: true });
  // Create a genuinely stale orphan file
  const orphanH = await opfs.root.getFileHandle('qveil-drop-oldorphan.part', { create: true });
  const orphanW = await orphanH.createWritable();
  await orphanW.write(new Uint8Array([1, 2, 3]));
  await orphanW.close();

  // Open an active main-thread OPFS transfer (populates activeOpfsFileNames before creation)
  const activeMain = await drop.tryOpenOpfsMainThread('active-async-01', opfs.navigator);
  assert.ok(activeMain);
  await activeMain.writable.write(new Uint8Array([9, 8, 7, 6]));
  assert.equal(drop.activeOpfsFileNames.has(activeMain.fileName), true);

  // Also test worker OPFS active protection
  const safariOpfs = createMockOpfsEnv({ allowCreateWritable: false });
  class MockWorker {
    constructor() { return spawnMockOpfsWorker(safariOpfs); }
  }
  const activeWorker = await drop.tryOpenOpfsWorker('active-worker-02', 16, MockWorker);
  assert.ok(activeWorker);
  assert.equal(drop.activeOpfsFileNames.has(activeWorker.fileName), true);

  // Sweep runs concurrently while downloads are active -> MUST keep active files, sweep orphan!
  await drop.sweepStaleOpfsFiles(opfs.navigator);
  assert.equal(opfs.files.has('qveil-drop-oldorphan.part'), false, 'Inactive orphan should be swept');
  assert.equal(opfs.files.has(activeMain.fileName), true, 'Active main-thread OPFS download MUST NOT be swept');

  await drop.sweepStaleOpfsFiles(safariOpfs.navigator);
  assert.equal(safariOpfs.files.has(activeWorker.fileName), true, 'Active worker OPFS download MUST NOT be swept');

  // Cleanup clears activeOpfsFileNames cleanly
  await activeMain.writable.close();
  await activeWorker.abort();
  assert.equal(drop.activeOpfsFileNames.has(activeWorker.fileName), false);
  drop.activeOpfsFileNames.delete(activeMain.fileName);

  // Static check: boot awaits sweepStaleOpfsFiles() BEFORE invoking runAsyncReceive(...)
  const dropJs = fs.readFileSync(path.join(PUBLIC_DIR, 'drop.js'), 'utf8');
  const sweepIdx = dropJs.indexOf('await sweepStaleOpfsFiles()');
  const bootRunIdx = dropJs.indexOf('runAsyncReceive(asyncLink', sweepIdx);
  assert.ok(sweepIdx > 0 && bootRunIdx > sweepIdx, 'Boot must await sweepStaleOpfsFiles() before runAsyncReceive()');
});

test('13. Regression H-3 + M-3 + M-4: Safe octet-stream Blobs, SW & /drop CSP, bounded OPFS random-access/backpressure, honest Safari UX & P2P WT gate', async () => {
  const srv = await startTestServer();
  try {
    // H-3a: /drop CSP includes base-uri 'none' and form-action 'none'
    const dropRes = await fetch(`${srv.baseUrl}/drop`);
    assert.equal(dropRes.status, 200);
    const csp = dropRes.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("base-uri 'none'"), `Expected base-uri 'none' in /drop CSP: ${csp}`);
    assert.ok(csp.includes("form-action 'none'"), `Expected form-action 'none' in /drop CSP: ${csp}`);

    // H-3b: Attacker-supplied text/html & path-traversal / BiDi filename forced to octet-stream & sanitized
    const htmlPayload = Buffer.from('<html><script>alert(document.domain)</script></html>', 'utf8');
    const uploadedXss = await drop.uploadAsyncDropFile(
      createFakeFile('../../evil<script>.html', htmlPayload, 'text/html'),
      { baseUrl: srv.baseUrl, chunkSize: 1024, burnAfterDownload: true }
    );
    const parsedXss = drop.parseAsyncDropUrl(uploadedXss.shareUrl);
    const { doc: xssDoc, clickedAnchors: xssClicks } = makeMockDocument('visible');
    const dlRam = await drop.downloadAsyncDrop({
      dropId: parsedXss.dropId,
      dropKeyBytes: parsedXss.dropKeyBytes,
      baseUrl: srv.baseUrl,
      navOverride: {}, // Force RAM fallback Blob path
      WorkerCtor: null,
      autoDownloadDeps: { doc: xssDoc, autoEnabled: true },
    });
    assert.equal(dlRam.file.type, 'application/octet-stream');
    assert.equal(dlRam.meta.name.includes('..'), false);
    assert.equal(dlRam.meta.name.includes('<'), false);
    assert.equal(dlRam.meta.name.includes('/'), false);
    assert.equal(xssClicks[0].download, dlRam.meta.name);
    assert.equal(drop.toSafeDownloadBlob(new Blob(['<svg/>'], { type: 'image/svg+xml' })).type, 'application/octet-stream');
    assert.equal(drop.sanitizeDownloadFilename('invoice\u202egpj.exe').includes('\u202e'), false);

    // H-3c: SW response forces Content-Type: application/octet-stream + Content-Security-Policy: default-src 'none'; sandbox
    const swReg = dropSw.createSwDownloadRegistry();
    const xssEntry = swReg.register({
      token: 'tok-xss-check-1234',
      opfsFileName: 'qveil-xsscheck.bin',
      filename: 'payload.html',
      mime: 'text/html',
      size: 12,
    });
    assert.equal(xssEntry.ok, true);
    assert.equal(xssEntry.entry.mime, 'application/octet-stream');
    const swOpfs = createMockOpfsEnv({ allowCreateWritable: true });
    const h = await swOpfs.root.getFileHandle('qveil-xsscheck.bin', { create: true });
    const w = await h.createWritable();
    await w.write(new Uint8Array(Buffer.from('<h1>test</h1>')));
    await w.close();
    const swResp = await dropSw.buildOpfsStreamResponse(xssEntry.entry, swOpfs.navigator);
    assert.equal(swResp.headers.get('content-type'), 'application/octet-stream');
    assert.equal(swResp.headers.get('content-security-policy'), "default-src 'none'; sandbox");
    assert.equal(swResp.headers.get('x-content-type-options'), 'nosniff');
    assert.match(swResp.headers.get('content-disposition'), /^attachment;/);

    // M-3a: Main-thread OPFS random-access writes out-of-order chunks directly when chunk #0 stalls
    const bigPayload = crypto.randomBytes(6 * 4096 + 333);
    const bigHash = nodeSha256Hex(bigPayload);
    const upBig = await drop.uploadAsyncDropFile(createFakeFile('random-access.bin', bigPayload), {
      baseUrl: srv.baseUrl,
      chunkSize: 4096,
      burnAfterDownload: false,
    });
    const parsedBig = drop.parseAsyncDropUrl(upBig.shareUrl);
    const raOpfs = createMockOpfsEnv({ allowCreateWritable: true, allowRandomAccess: true });
    let releaseChunk0;
    const chunk0Gate = new Promise((r) => { releaseChunk0 = r; });
    let fetchedOthers = 0;
    const delayedFetch = async (url, init) => {
      if (String(url).endsWith('/chunk/0')) {
        await chunk0Gate;
      } else if (String(url).includes('/chunk/')) {
        fetchedOthers += 1;
        if (fetchedOthers >= 4) releaseChunk0();
      }
      return fetch(url, init);
    };
    const dlRa = await drop.downloadAsyncDrop({
      dropId: parsedBig.dropId,
      dropKeyBytes: parsedBig.dropKeyBytes,
      baseUrl: srv.baseUrl,
      concurrency: 4,
      fetchImpl: delayedFetch,
      navOverride: raOpfs.navigator,
      autoDownloadDeps: { autoEnabled: false },
    });
    assert.equal(nodeSha256Hex(new Uint8Array(await dlRa.file.arrayBuffer())), bigHash);
    // Confirm chunks wrote at non-zero positions BEFORE chunk #0 finished!
    const raWrites = raOpfs.files.get(dlRa.opfsFileName).writes;
    assert.ok(raWrites[0].position > 0, 'Out-of-order chunk must write immediately at random-access offset');

    // M-3b: Sequential fallback (no .seek) caps pendingOrdered backpressure to concurrency * 2
    const seqOpfs = createMockOpfsEnv({ allowCreateWritable: true, allowRandomAccess: false });
    let maxChunkIdxWhile0Stalled = 0;
    let chunk0Released = false;
    let releaseSeq0;
    const seq0Gate = new Promise((r) => { releaseSeq0 = r; });
    let seqOthers = 0;
    const seqFetch = async (url, init) => {
      const m = String(url).match(/\/chunk\/(\d+)$/);
      if (m) {
        const idx = Number(m[1]);
        if (idx === 0) {
          await seq0Gate;
        } else {
          if (!chunk0Released && idx > maxChunkIdxWhile0Stalled) maxChunkIdxWhile0Stalled = idx;
          seqOthers += 1;
          // Give workers a brief moment to prove they stop at the backpressure window (< concurrency * 2)
          if (seqOthers === 3) {
            setTimeout(() => {
              chunk0Released = true;
              releaseSeq0();
            }, 40);
          }
        }
      }
      return fetch(url, init);
    };
    const dlSeq = await drop.downloadAsyncDrop({
      dropId: parsedBig.dropId,
      dropKeyBytes: parsedBig.dropKeyBytes,
      baseUrl: srv.baseUrl,
      concurrency: 2, // maxPendingOrdered = 4 (indices 0..3 allowed while nextSeqWrite === 0)
      fetchImpl: seqFetch,
      navOverride: seqOpfs.navigator,
      autoDownloadDeps: { autoEnabled: false },
    });
    assert.equal(nodeSha256Hex(new Uint8Array(await dlSeq.file.arrayBuffer())), bigHash);
    assert.ok(maxChunkIdxWhile0Stalled < 4, `Expected backpressure cap < 4 while chunk #0 stalled, got chunk #${maxChunkIdxWhile0Stalled}`);

    // M-3c: User activation detection & downloadVaultEntry fresh SW token + clean Blob fallback
    const { doc: safariDoc, clickedAnchors: safariClicks } = makeMockDocument('visible');
    const uaRes = await drop.triggerAutoDownload(
      { url: 'blob:cold-open', filename: 'photo.jpg', transferId: 't-ua' },
      { doc: safariDoc, nav: { userActivation: { isActive: false, hasBeenActive: false } }, autoEnabled: true }
    );
    assert.equal(uaRes.triggered, true);
    assert.equal(uaRes.userActivated, false);
    assert.equal(uaRes.mayBeBlockedByBrowser, true);
    assert.equal(safariClicks.length, 1);

    // Vault download re-registers a fresh SW token on click AND falls back to blob: if SW terminated (returns null)
    const { doc: vaultDoc, clickedAnchors: vaultClicks } = makeMockDocument('visible');
    const swLiveRes = await drop.downloadVaultEntry(
      { transferId: parsedBig.dropId, opfsFileName: dlRa.opfsFileName, name: 'random-access.bin', size: bigPayload.length },
      { nav: raOpfs.navigator, doc: vaultDoc, requestSwUrl: async () => '/qveil-sw-download/fresh-token-1234' }
    );
    assert.equal(swLiveRes.ok, true);
    assert.equal(swLiveRes.usedServiceWorker, true);
    assert.equal(vaultClicks[0].href, '/qveil-sw-download/fresh-token-1234');

    const swDeadRes = await drop.downloadVaultEntry(
      { transferId: parsedBig.dropId, opfsFileName: dlRa.opfsFileName, name: 'random-access.bin', size: bigPayload.length },
      { nav: raOpfs.navigator, doc: vaultDoc, requestSwUrl: async () => null }
    );
    assert.equal(swDeadRes.ok, true);
    assert.equal(swDeadRes.usedServiceWorker, false);
    assert.match(vaultClicks[1].href, /^blob:/);

    // M-4: initLivestream gates WebTransport upgrade & dual delivery to broadcast rooms only
    const dropJs = fs.readFileSync(path.join(PUBLIC_DIR, 'drop.js'), 'utf8');
    assert.ok(dropJs.includes("const isBroadcast = Boolean(roomClient && roomClient.mode === 'broadcast');"));
    assert.ok(dropJs.includes('enableWebTransportUpgrade: isBroadcast,'));
    assert.ok(dropJs.includes('enableWebTransportDualDelivery: isBroadcast,'));
  } finally {
    await srv.close();
  }
});

test('14. Regression Bug C-1 + DROP-4 + OG-2: SW anchor omits download attr, BiDi/C1 parity, OPFS active set cleanup in finally, & static handler 405/404/realpath containment', async () => {
  // Bug C-1a: clickDownloadAnchor omits a.download for /qveil-sw-download/* and sets it ONLY for blob:/non-SW URLs
  const { doc, clickedAnchors } = makeMockDocument('visible');
  assert.equal(drop.clickDownloadAnchor('/qveil-sw-download/abcdef1234567890', 'report.pdf', doc), true);
  assert.equal(drop.clickDownloadAnchor('blob:https://workbench.tsotchke.net/1234', 'report.pdf', doc), true);
  assert.equal(clickedAnchors.length, 2);
  assert.equal(clickedAnchors[0].href, '/qveil-sw-download/abcdef1234567890');
  assert.equal(clickedAnchors[0].download, '', 'SW download URL must NOT set a.download');
  assert.equal(clickedAnchors[1].href, 'blob:https://workbench.tsotchke.net/1234');
  assert.equal(clickedAnchors[1].download, 'report.pdf', 'blob: URL must retain a.download');

  // Bug C-1b: qveil_drop_sw.js sanitizeDownloadFilename matches drop.js BiDi + C1 stripping
  const trickyNames = [
    'invoice\u202egpj.exe',
    'doc\u202a\u202b\u202c\u202d\u2066\u2067\u2068\u2069name.txt',
    'ctrl\u0080\u0085\u009f.bin',
    '../../\u0000\u001f\u007f"<>|:*?.zip',
  ];
  for (const raw of trickyNames) {
    const swClean = dropSw.sanitizeDownloadFilename(raw);
    const dropClean = drop.sanitizeDownloadFilename(raw);
    assert.equal(swClean, dropClean, `SW & drop.js sanitizeDownloadFilename must match for ${JSON.stringify(raw)}`);
    assert.equal(/[\u0080-\u009f\u202a-\u202e\u2066-\u2069]/.test(swClean), false);
  }

  // DROP-4a: downloadAsyncDrop cleans activeOpfsFileNames in finally on BOTH success (main-thread + Safari Worker) and error
  const srv = await startTestServer();
  try {
    drop.activeOpfsFileNames.clear();
    const payload = crypto.randomBytes(64 * 1024 + 55);
    const uploaded = await drop.uploadAsyncDropFile(createFakeFile('cleanup-check.bin', payload), {
      baseUrl: srv.baseUrl,
      chunkSize: 32 * 1024,
      burnAfterDownload: false,
    });
    const parsed = drop.parseAsyncDropUrl(uploaded.shareUrl);

    const chromeOpfs = createMockOpfsEnv({ allowCreateWritable: true });
    await drop.downloadAsyncDrop({
      dropId: parsed.dropId,
      dropKeyBytes: parsed.dropKeyBytes,
      baseUrl: srv.baseUrl,
      navOverride: chromeOpfs.navigator,
      autoDownloadDeps: { autoEnabled: false },
    });
    assert.equal(drop.activeOpfsFileNames.size, 0, 'Main-thread OPFS downloadAsyncDrop MUST delete activeOpfsFileNames in finally');

    const safariOpfs = createMockOpfsEnv({ allowCreateWritable: false });
    class SafariWorkerCtor {
      constructor() { return spawnMockOpfsWorker(safariOpfs); }
    }
    await drop.downloadAsyncDrop({
      dropId: parsed.dropId,
      dropKeyBytes: parsed.dropKeyBytes,
      baseUrl: srv.baseUrl,
      navOverride: safariOpfs.navigator,
      WorkerCtor: SafariWorkerCtor,
      autoDownloadDeps: { autoEnabled: false },
    });
    assert.equal(drop.activeOpfsFileNames.size, 0, 'Worker OPFS downloadAsyncDrop MUST delete activeOpfsFileNames in finally');

    // DROP-4b: flushDiskStream cleans activeOpfsFileNames in finally on success AND cleans OPFS + active set on close()/getFile() error
    const errOpfs = createMockOpfsEnv({ allowCreateWritable: true });
    const badName = 'qveil-flush-close-err.bin';
    const hErr = await errOpfs.root.getFileHandle(badName, { create: true });
    const wErr = await hErr.createWritable();
    await wErr.write(new Uint8Array([1, 2, 3, 4]));
    drop.activeOpfsFileNames.add(badName);
    const stCloseErr = {
      transferId: 'flush-close-err',
      name: 'bad.bin',
      size: 4,
      totalChunks: 1,
      mode: 'opfs',
      opfsRoot: errOpfs.root,
      opfsFileName: badName,
      opfsHandle: hErr,
      writable: {
        async write() {},
        async close() { throw new Error('disk quota I/O failure'); },
      },
      buffered: new Map([[0, new Uint8Array([1, 2, 3, 4])]]),
      nextWriteIndex: 0,
      closed: false,
      aborted: false,
      sha256: null,
    };
    await drop.flushDiskStream(stCloseErr);
    assert.equal(drop.activeOpfsFileNames.has(badName), false, 'flushDiskStream close() error must clean activeOpfsFileNames');
    assert.equal(errOpfs.files.has(badName), false, 'flushDiskStream close() error must remove partial OPFS file');

    const badGetFileName = 'qveil-flush-read-err.bin';
    const hReadErr = await errOpfs.root.getFileHandle(badGetFileName, { create: true });
    const wReadErr = await hReadErr.createWritable();
    await wReadErr.write(new Uint8Array([5, 6, 7, 8]));
    drop.activeOpfsFileNames.add(badGetFileName);
    const stReadErr = {
      transferId: 'flush-read-err',
      name: 'read-err.bin',
      size: 4,
      totalChunks: 1,
      mode: 'opfs',
      opfsRoot: errOpfs.root,
      opfsFileName: badGetFileName,
      opfsHandle: {
        async getFile() { throw new Error('OPFS handle evicted'); },
      },
      writable: {
        async write() {},
        async close() {},
      },
      buffered: new Map([[0, new Uint8Array([5, 6, 7, 8])]]),
      nextWriteIndex: 0,
      closed: false,
      aborted: false,
      sha256: 'a'.repeat(64),
    };
    await drop.flushDiskStream(stReadErr);
    assert.equal(drop.activeOpfsFileNames.has(badGetFileName), false, 'flushDiskStream getFile() error must clean activeOpfsFileNames');
    assert.equal(errOpfs.files.has(badGetFileName), false, 'flushDiskStream getFile() error must remove OPFS file');

    // DROP-4c: finalizeOpfsWorkerTransfer cleans activeOpfsFileNames in finally on success AND error
    const wkName = 'qveil-drop-wk-fin-err.part';
    drop.activeOpfsFileNames.add(wkName);
    await drop.finalizeOpfsWorkerTransfer({
      transferId: 'wk-fin-err',
      name: 'wk.bin',
      size: 4,
      totalChunks: 1,
      opfsFileName: wkName,
      opfsWorker: {
        async flush() {},
        async finalize() { throw new Error('worker finalize failed'); },
      },
      closed: false,
      aborted: false,
    });
    assert.equal(drop.activeOpfsFileNames.has(wkName), false, 'finalizeOpfsWorkerTransfer error must clean activeOpfsFileNames');

    const wkOkName = 'qveil-drop-wk-fin-ok.part';
    drop.activeOpfsFileNames.add(wkOkName);
    await drop.finalizeOpfsWorkerTransfer({
      transferId: 'wk-fin-ok',
      name: 'wk-ok.bin',
      size: 4,
      totalChunks: 1,
      opfsFileName: wkOkName,
      opfsWorker: {
        async flush() {},
        async finalize() {
          return { file: new File([new Uint8Array([1, 2, 3, 4])], wkOkName), fileName: wkOkName, size: 4 };
        },
      },
      closed: false,
      aborted: false,
      sha256: null,
    });
    assert.equal(drop.activeOpfsFileNames.has(wkOkName), false, 'finalizeOpfsWorkerTransfer success must clean activeOpfsFileNames');

    // OG-2a: Static file handler returns 405 (Allow: GET, HEAD) for non-GET/HEAD methods
    for (const [method, urlPath] of [
      ['POST', '/drop.html'],
      ['PUT', '/index.html'],
      ['DELETE', '/style.css'],
      ['PATCH', '/whisper.html'],
    ]) {
      const r = await fetch(`${srv.baseUrl}${urlPath}`, { method });
      assert.equal(r.status, 405, `Expected 405 for ${method} ${urlPath}, got ${r.status}`);
      assert.equal(r.headers.get('allow'), 'GET, HEAD');
    }

    // OG-2b: HEAD on static file returns 200 with empty body
    const headRes = await fetch(`${srv.baseUrl}/drop`, { method: 'HEAD' });
    assert.equal(headRes.status, 200);
    assert.equal((await headRes.text()).length, 0);

    // OG-2c: Missing static file & null-byte path return plain 404 Not found without leaking filesystem paths
    for (const badStatic of ['/does-not-exist-wave129.js', '/%00bad', '/..%2fpackage.json', '/%E0%A4%A']) {
      const r = await fetch(`${srv.baseUrl}${badStatic}`);
      assert.equal(r.status, 404, `Expected 404 for ${badStatic}, got ${r.status}`);
      const txt = await r.text();
      assert.equal(txt, 'Not found');
      assert.equal(txt.includes(ROOT_DIR), false, '404 body must never leak server filesystem paths');
    }

    // OG-2d: Symlink inside public/ pointing outside PUBLIC_REAL_DIR is blocked by realpathSync containment -> plain 404
    const symlinkName = `.tmp-og2-escape-${process.pid}-${Date.now()}.txt`;
    const symlinkPath = path.join(PUBLIC_DIR, symlinkName);
    fs.symlinkSync(path.join(ROOT_DIR, 'package.json'), symlinkPath);
    try {
      const symRes = await fetch(`${srv.baseUrl}/${symlinkName}`);
      assert.equal(symRes.status, 404, 'Symlink escaping PUBLIC_REAL_DIR must be blocked with 404');
      assert.equal(await symRes.text(), 'Not found');
    } finally {
      try { fs.unlinkSync(symlinkPath); } catch {}
    }
  } finally {
    await srv.close();
  }
});
