import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
const require = createRequire(import.meta.url);

const drop = require(path.join(PUBLIC_DIR, 'drop.js'));

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/**
 * In-memory mock of OPFS navigator.storage.getDirectory() + FileSystemFileHandle.createSyncAccessHandle().
 * Tracks open handles, write offsets, flushes, closes, and file removals.
 */
function createMockOpfsEnvironment({ failSyncHandleWith = null, omitCreateWritable = true } = {}) {
  const files = new Map(); // name -> { data: Uint8Array, handleOpen: boolean, flushCount: number, closeCount: number, writes: Array<{offset, length}> }

  function ensureEntry(name, create) {
    if (!files.has(name)) {
      if (!create) {
        const err = new Error(`File not found: ${name}`);
        err.name = 'NotFoundError';
        throw err;
      }
      files.set(name, {
        data: new Uint8Array(0),
        handleOpen: false,
        flushCount: 0,
        closeCount: 0,
        writes: [],
      });
    }
    return files.get(name);
  }

  const root = {
    async getFileHandle(name, opts = {}) {
      const entry = ensureEntry(name, Boolean(opts && opts.create));
      const handle = {
        name,
        async createSyncAccessHandle() {
          if (failSyncHandleWith) {
            throw failSyncHandleWith;
          }
          if (entry.handleOpen) {
            throw new Error('SyncAccessHandle already open (exclusive lock)');
          }
          entry.handleOpen = true;
          let closed = false;
          return {
            write(buffer, options = {}) {
              if (closed) throw new Error('SyncAccessHandle is closed');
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
              entry.writes.push({ offset: at, length: view.byteLength });
              return view.byteLength;
            },
            truncate(newSize) {
              if (closed) throw new Error('SyncAccessHandle is closed');
              const next = new Uint8Array(newSize);
              next.set(entry.data.subarray(0, Math.min(entry.data.length, newSize)), 0);
              entry.data = next;
            },
            getSize() {
              if (closed) throw new Error('SyncAccessHandle is closed');
              return entry.data.length;
            },
            flush() {
              if (closed) throw new Error('SyncAccessHandle is closed');
              entry.flushCount += 1;
            },
            close() {
              if (closed) return;
              closed = true;
              entry.handleOpen = false;
              entry.closeCount += 1;
            },
          };
        },
        async getFile() {
          if (entry.handleOpen) {
            throw new Error('Cannot call getFile() while SyncAccessHandle lock is still held');
          }
          const snapshot = entry.data.slice();
          return new File([snapshot], name, { type: 'application/octet-stream' });
        },
      };
      if (!omitCreateWritable) {
        handle.createWritable = async () => ({
          async write(chunk) {
            const view = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
            const grown = new Uint8Array(entry.data.length + view.byteLength);
            grown.set(entry.data, 0);
            grown.set(view, entry.data.length);
            entry.data = grown;
          },
          async close() {},
          async abort() {},
        });
      }
      return handle;
    },
    async removeEntry(name) {
      if (!files.has(name)) {
        const err = new Error(`File not found: ${name}`);
        err.name = 'NotFoundError';
        throw err;
      }
      files.delete(name);
    },
    async *entries() {
      for (const key of files.keys()) {
        yield [key, { name: key }];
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

/**
 * Loads the real public/qveil_opfs_worker.js inside an isolated VM context
 * acting as a browser Dedicated Web Worker with postMessage/onmessage.
 */
function spawnMockOpfsWorker(mockEnv) {
  const workerSrc = fs.readFileSync(path.join(PUBLIC_DIR, 'qveil_opfs_worker.js'), 'utf8');
  const listeners = new Map();
  let mainOnMessage = null;
  let terminated = false;
  const recordedTransfers = [];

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
  assert.equal(typeof workerSelf.onmessage, 'function', 'qveil_opfs_worker.js must register self.onmessage');

  const workerFacade = {
    get onmessage() { return mainOnMessage; },
    set onmessage(fn) { mainOnMessage = fn; },
    onerror: null,
    onmessageerror: null,
    recordedTransfers,
    postMessage(data, transfer = []) {
      if (terminated) throw new Error('Worker already terminated');
      recordedTransfers.push(transfer);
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

  return workerFacade;
}

test('Test 1a (B-4a): OPFS Worker out-of-order offset writes, flush, finalize File SHA-256 bit-exact, & cleanup', async () => {
  const mockEnv = createMockOpfsEnvironment({ omitCreateWritable: true });
  const worker = spawnMockOpfsWorker(mockEnv);
  const transferId = 'qv-safari-ooo-test-01';
  const expectedFileName = `qveil-drop-${transferId}.part`;

  const rpc = (msg, transfer = []) => new Promise((resolve) => {
    const prev = worker.onmessage;
    worker.onmessage = (ev) => {
      if (ev.data && ev.data.id === msg.id) {
        worker.onmessage = prev;
        resolve(ev.data);
      } else if (prev) {
        prev(ev);
      }
    };
    worker.postMessage(msg, transfer);
  });

  // 1. Init creates qveil-drop-<transferId>.part and opens SyncAccessHandle
  const initRes = await rpc({ id: 1, cmd: 'init', transferId });
  assert.equal(initRes.ok, true);
  assert.equal(initRes.fileName, expectedFileName);
  assert.equal(mockEnv.files.has(expectedFileName), true);
  assert.equal(mockEnv.files.get(expectedFileName).handleOpen, true);

  // 2. Build a realistic non-aligned multi-chunk payload (~1.3 MiB across 6 chunks)
  const chunkSize = 256 * 1024;
  const totalBytes = 5 * chunkSize + 17321;
  const original = crypto.randomBytes(totalBytes);
  const expectedHash = sha256Hex(original);
  const totalChunks = Math.ceil(totalBytes / chunkSize);
  assert.equal(totalChunks, 6);

  // Write chunks wildly out-of-order, including a Uint8Array subview with non-zero byteOffset
  const order = [4, 1, 5, 0, 3, 2];
  let reqId = 2;
  for (const idx of order) {
    const offset = idx * chunkSize;
    const slice = original.subarray(offset, Math.min(totalBytes, offset + chunkSize));
    let chunkPayload;
    if (idx === 3) {
      // Non-zero byteOffset subview (mirrors decrypted frame subarray from qveil_room.js)
      const padded = new Uint8Array(32 + slice.length + 16);
      padded.set(slice, 32);
      chunkPayload = padded.subarray(32, 32 + slice.length);
    } else {
      chunkPayload = new Uint8Array(slice);
    }
    const writeRes = await rpc(
      { id: reqId++, cmd: 'write', transferId, offset, chunk: chunkPayload },
      [chunkPayload.buffer]
    );
    assert.equal(writeRes.ok, true);
    assert.equal(writeRes.offset, offset);
    assert.equal(writeRes.bytesWritten, slice.length);
  }

  // Verify every write hit exact byte offset via SyncAccessHandle
  const entry = mockEnv.files.get(expectedFileName);
  assert.equal(entry.writes.length, 6);
  assert.deepEqual(
    entry.writes.map((w) => w.offset),
    order.map((idx) => idx * chunkSize)
  );

  // 3. Flush
  const flushRes = await rpc({ id: reqId++, cmd: 'flush', transferId });
  assert.equal(flushRes.ok, true);
  assert.ok(entry.flushCount >= 1);

  // 4. Finalize closes SyncAccessHandle BEFORE getFile() and returns assembled File matching SHA-256 bit-exact
  const finRes = await rpc({ id: reqId++, cmd: 'finalize', transferId, expectedSize: totalBytes });
  assert.equal(finRes.ok, true);
  assert.equal(finRes.fileName, expectedFileName);
  assert.equal(finRes.size, totalBytes);
  assert.equal(entry.handleOpen, false, 'SyncAccessHandle must be closed before getFile()');
  assert.equal(entry.closeCount, 1);
  assert.ok(finRes.file instanceof File);

  const assembledBytes = new Uint8Array(await finRes.file.arrayBuffer());
  assert.equal(assembledBytes.length, totalBytes);
  assert.equal(sha256Hex(assembledBytes), expectedHash, 'Finalized OPFS File must match SHA-256 bit-exact');

  // 5. Cleanup removes temp .part file from OPFS
  const cleanRes = await rpc({ id: reqId++, cmd: 'cleanup', transferId });
  assert.equal(cleanRes.ok, true);
  assert.equal(mockEnv.files.has(expectedFileName), false, 'Temp .part file must be removed on cleanup');

  worker.terminate();
});

test('Test 1b (B-4a): OPFS Worker abort removes temp .part file, invalid IDs & quota errors return structured errors', async () => {
  const mockEnv = createMockOpfsEnvironment();
  const worker = spawnMockOpfsWorker(mockEnv);
  const transferId = 'qv-abort-clean-02';
  const tempFileName = `qveil-drop-${transferId}.part`;

  const rpc = (msg) => new Promise((resolve) => {
    const prev = worker.onmessage;
    worker.onmessage = (ev) => {
      if (ev.data && ev.data.id === msg.id) {
        worker.onmessage = prev;
        resolve(ev.data);
      } else if (prev) {
        prev(ev);
      }
    };
    worker.postMessage(msg);
  });

  // Path traversal transferId rejected cleanly
  const badInit = await rpc({ id: 1, cmd: 'init', transferId: '../escape/evil' });
  assert.equal(badInit.ok, false);
  assert.match(badInit.error, /Invalid/i);
  assert.equal(mockEnv.files.size, 0);

  // Init + partial write + abort closes handle and deletes temp .part file
  const okInit = await rpc({ id: 2, cmd: 'init', transferId });
  assert.equal(okInit.ok, true);
  assert.equal(mockEnv.files.has(tempFileName), true);

  const partWrite = await rpc({ id: 3, cmd: 'write', transferId, offset: 0, chunk: new Uint8Array([1, 2, 3, 4]) });
  assert.equal(partWrite.ok, true);

  const abortRes = await rpc({ id: 4, cmd: 'abort', transferId });
  assert.equal(abortRes.ok, true);
  assert.equal(abortRes.cleaned, true);
  assert.equal(mockEnv.files.has(tempFileName), false, 'Abort must remove temp .part file from OPFS');

  // Writing after abort returns structured { id, ok: false, error }
  const postAbortWrite = await rpc({ id: 5, cmd: 'write', transferId, offset: 4, chunk: new Uint8Array([5, 6]) });
  assert.equal(postAbortWrite.id, 5);
  assert.equal(postAbortWrite.ok, false);
  assert.ok(typeof postAbortWrite.error === 'string' && postAbortWrite.error.length > 0);

  // Unknown command returns structured error
  const unknownCmd = await rpc({ id: 6, cmd: 'nonexistent_op' });
  assert.equal(unknownCmd.id, 6);
  assert.equal(unknownCmd.ok, false);
  worker.terminate();

  // Private browsing / quota-0 createSyncAccessHandle failure cleans up temp file cleanly
  const quotaErr = new Error('QuotaExceededError: private browsing storage quota is 0');
  const quotaEnv = createMockOpfsEnvironment({ failSyncHandleWith: quotaErr });
  const quotaWorker = spawnMockOpfsWorker(quotaEnv);
  const quotaRpc = (msg) => new Promise((resolve) => {
    quotaWorker.onmessage = (ev) => resolve(ev.data);
    quotaWorker.postMessage(msg);
  });
  const failInit = await quotaRpc({ id: 10, cmd: 'init', transferId: 'qv-private-mode' });
  assert.equal(failInit.id, 10);
  assert.equal(failInit.ok, false);
  assert.match(failInit.error, /QuotaExceededError/);
  assert.equal(quotaEnv.files.size, 0, 'Failed init must delete orphaned .part file');
  quotaWorker.terminate();
});

test('Test 1c (B-4a): drop.js storage hierarchy (Picker -> OPFS createWritable -> OPFS Worker -> RAM fallback) & zero-copy transfer', async () => {
  const bigSize = 600 * 1024 * 1024; // 600 MB
  const medSize = 64 * 1024 * 1024;  // 64 MB

  // Tier 1: Chromium desktop > 100 MB streams immediately via non-blocking OPFS and still offers optional Save Directly to Disk upgrade
  const tier1 = drop.selectIncomingStoragePlan({
    size: bigSize,
    canShowSaveFilePicker: true,
    hasOpfsDirectory: true,
    hasWorker: true,
  });
  assert.equal(tier1.tier, 'opfs_writable_or_worker');
  assert.equal(tier1.initialMode, 'opfs_pending');
  assert.equal(tier1.tryOpfs, true);
  assert.equal(tier1.allowDiskUpgrade, true);

  // Tier 2/3: Safari (no showSaveFilePicker, no createWritable) falls through to OPFS Worker
  const safariPlan = drop.selectIncomingStoragePlan({
    size: bigSize,
    canShowSaveFilePicker: false,
    hasOpfsDirectory: true,
    hasWorker: true,
  });
  assert.equal(safariPlan.tryOpfs, true);
  assert.equal(safariPlan.ramFallbackNotice, false);

  // Safari main-thread OPFS check returns null when createWritable is absent (and cleans up temp entry)
  const safariEnv = createMockOpfsEnvironment({ omitCreateWritable: true });
  const mainThreadOpfs = await drop.tryOpenOpfsMainThread('qv-safari-check', safariEnv.navigator);
  assert.equal(mainThreadOpfs, null);
  assert.equal(safariEnv.files.size, 0);

  // Tier 3: tryOpenOpfsWorker succeeds via qveil_opfs_worker.js and transfers ArrayBuffer zero-copy!
  let capturedWorkerUrl = null;
  let spawnedWorker = null;
  class MockWorkerCtor {
    constructor(url) {
      capturedWorkerUrl = url;
      spawnedWorker = spawnMockOpfsWorker(safariEnv);
      return spawnedWorker;
    }
  }
  const workerHandle = await drop.tryOpenOpfsWorker('qv-safari-600mb', 4096, MockWorkerCtor);
  assert.ok(workerHandle);
  assert.equal(capturedWorkerUrl, '/qveil_opfs_worker.js?v=20261230t');
  assert.equal(workerHandle.mode, 'opfs_worker');
  assert.equal(workerHandle.fileName, 'qveil-drop-qv-safari-600mb.part');

  const payload = crypto.randomBytes(4096);
  const chunkA = new Uint8Array(payload.subarray(2048));
  const chunkB = new Uint8Array(payload.subarray(0, 2048));
  await workerHandle.write(2048, chunkA);
  await workerHandle.write(0, chunkB);

  // Confirm ArrayBuffers were passed in transfer list (zero-copy transfer!)
  const writeTransfers = spawnedWorker.recordedTransfers.filter((t) => Array.isArray(t) && t.length > 0);
  assert.equal(writeTransfers.length, 2);
  assert.equal(writeTransfers[0][0], chunkA.buffer);
  assert.equal(writeTransfers[1][0], chunkB.buffer);

  await workerHandle.flush();
  const finalized = await workerHandle.finalize(4096);
  assert.equal(sha256Hex(new Uint8Array(await finalized.file.arrayBuffer())), sha256Hex(payload));
  assert.equal(workerHandle.terminated, true);

  // Tier 4: Neither OPFS nor Worker available -> RAM fallback with explicit notice
  const tier4 = drop.selectIncomingStoragePlan({
    size: medSize,
    canShowSaveFilePicker: false,
    hasOpfsDirectory: false,
    hasWorker: false,
  });
  assert.equal(tier4.tier, 'ram_fallback');
  assert.equal(tier4.initialMode, 'blob');
  assert.equal(tier4.ramFallbackNotice, true);

  // Stale OPFS sweeper predicate matches both .bin and .part temp files
  assert.equal(drop.isStaleOpfsTempFile('qveil-abc123.bin'), true);
  assert.equal(drop.isStaleOpfsTempFile('qveil-drop-abc123.part'), true);
  assert.equal(drop.isStaleOpfsTempFile('user-unrelated.txt'), false);
});

test('Test 2a (B-4b): file_nack respects ACK_WINDOW_CHUNKS, pauses under awaiting_disk backpressure, and coalesces duplicate floods', async () => {
  // 1. Receiver side: awaiting_disk and backpressure suppress file_nack completely
  const awaitingState = {
    mode: 'awaiting_disk',
    opfsPending: false,
    aborted: false,
    closed: false,
    totalChunks: 100,
    receivedSet: new Set([0, 1, 2, 3]),
    buffered: new Map([[0, new Uint8Array(1)], [1, new Uint8Array(1)]]),
    nextWriteIndex: 0,
    contiguousAck: -1,
  };
  assert.deepEqual(drop.computeReceiverNackMissing(awaitingState), []);

  // Disk write backpressure (buffered.size >= ACK_WINDOW_CHUNKS) also suppresses file_nack
  const backpressuredBuffered = new Map();
  for (let i = 0; i < drop.ACK_WINDOW_CHUNKS; i++) backpressuredBuffered.set(i + 1, new Uint8Array(1));
  const backpressuredState = {
    ...awaitingState,
    mode: 'disk',
    buffered: backpressuredBuffered,
  };
  assert.deepEqual(drop.computeReceiverNackMissing(backpressuredState), []);

  // Active disk transfer caps missing NACK indices to [0, nextWriteIndex + ACK_WINDOW_CHUNKS) and available window
  const activeRxState = {
    mode: 'disk',
    opfsPending: false,
    aborted: false,
    closed: false,
    totalChunks: 200,
    receivedSet: new Set([0, 1, 2, 3, 5, 6]),
    buffered: new Map([[5, new Uint8Array(1)], [6, new Uint8Array(1)]]),
    nextWriteIndex: 4,
    contiguousAck: 3,
  };
  const missing = drop.computeReceiverNackMissing(activeRxState);
  assert.ok(missing.length > 0);
  assert.ok(missing.length <= drop.ACK_WINDOW_CHUNKS - activeRxState.buffered.size);
  assert.ok(missing.every((idx) => idx < activeRxState.nextWriteIndex + drop.ACK_WINDOW_CHUNKS));

  // 2. Sender side: backpressurePaused (awaiting_disk) pauses NACK bursts and coalesces indices
  const out = drop.createOutgoingTransfer({
    file: { size: 100 * 512 * 1024, name: 'weights.bin' },
    transferId: 'tx-nack-fc-1',
    totalChunks: 100,
    now: 1000,
  });
  out.backpressurePaused = true;

  const sentDuringPause = [];
  const resPaused1 = await drop.enqueueAndDrainFileNack(
    out,
    { missing: [0, 1, 2, 24, 25, 30, 50], awaitingDisk: true },
    async (idx) => { sentDuringPause.push(idx); }
  );
  const resPaused2 = await drop.enqueueAndDrainFileNack(
    out,
    { missing: [0, 1, 2, 3, 24, 25] }, // overlapping duplicate flood
    async (idx) => { sentDuringPause.push(idx); }
  );
  assert.equal(sentDuringPause.length, 0, 'Must NOT transmit any NACK chunks while awaiting_disk backpressure is active');
  assert.equal(resPaused1.paused, true);
  assert.equal(resPaused2.paused, true);
  assert.deepEqual(Array.from(out.pendingNackSet).sort((a, b) => a - b), [0, 1, 2, 3, 24, 25, 30, 50]);

  // 3. Clear backpressure while ackedUpTo = -1 and fire concurrent duplicate NACK flood for [0..63]
  out.backpressurePaused = false;
  out.pendingNackSet.clear();
  const floodIndices = Array.from({ length: 64 }, (_, i) => i);
  const sentChunks = [];
  let endSentCount = 0;

  // Simulate async send latency so concurrent duplicate NACKs overlap in-flight
  const slowSendChunk = async (idx) => {
    await new Promise((r) => setTimeout(r, 2));
    sentChunks.push(idx);
  };
  const sendEnd = async () => { endSentCount += 1; };

  const [r1, r2, r3] = await Promise.all([
    drop.enqueueAndDrainFileNack(out, { missing: floodIndices }, slowSendChunk, sendEnd),
    drop.enqueueAndDrainFileNack(out, { missing: floodIndices }, slowSendChunk, sendEnd),
    drop.enqueueAndDrainFileNack(out, { missing: floodIndices }, slowSendChunk, sendEnd),
  ]);

  // Strictly respects ACK_WINDOW_CHUNKS (24): only indices 0..23 sent, ZERO duplicates, ZERO > 23!
  assert.equal(sentChunks.length, drop.ACK_WINDOW_CHUNKS, 'Burst must never exceed ACK_WINDOW_CHUNKS (24)');
  assert.equal(new Set(sentChunks).size, drop.ACK_WINDOW_CHUNKS, 'Duplicate NACK floods must coalesce with zero duplicate sends');
  assert.ok(sentChunks.every((idx) => idx <= out.ackedUpTo + drop.ACK_WINDOW_CHUNKS), 'Never blow past ackedUpTo + ACK_WINDOW_CHUNKS');
  assert.equal(r2.coalesced, true);
  assert.equal(r3.coalesced, true);
  assert.equal(endSentCount, 0, 'Must NOT send premature file_end while uploadFinished === false');
  // Indices 24..63 remain cleanly deferred until ACK advances
  assert.equal(out.pendingNackSet.has(24), true);
  assert.equal(out.pendingNackSet.has(63), true);
  assert.equal(out.pendingNackSet.has(0), false);

  // 4. Advance ackedUpTo to 23 & finish upload -> next drain sends window [24..47] and emits file_end
  out.ackedUpTo = 23;
  out.uploadFinished = true;
  const secondWave = [];
  await drop.enqueueAndDrainFileNack(out, { missing: [] }, async (idx) => { secondWave.push(idx); }, sendEnd);
  assert.equal(secondWave.length, drop.ACK_WINDOW_CHUNKS);
  assert.equal(Math.min(...secondWave), 24);
  assert.equal(Math.max(...secondWave), 47);
  assert.equal(endSentCount, 1);
  assert.ok(r1.sent.length === drop.ACK_WINDOW_CHUNKS);
});

test('Test 2b (B-4b): OUTGOING_TTL_MS uses lastActivityAt heartbeat — slow active transfers (>10 min) survive, genuinely idle transfers expire', async () => {
  const TTL = drop.OUTGOING_TTL_MS; // 600_000 ms (10 minutes)
  assert.equal(TTL, 10 * 60 * 1000);

  const map = new Map();
  let t = 1_000_000;
  const slowTransfer = drop.createOutgoingTransfer({
    file: { size: 2 * 1024 * 1024 * 1024, name: '2gb-cellular.tar' },
    transferId: 'tx-slow-2gb',
    totalChunks: 4096,
    now: t,
    ttlMs: TTL,
  });
  map.set(slowTransfer.transferId, slowTransfer);

  // Simulate 25 minutes of slow cellular progress (1 activity heartbeat every 90s: sent chunk / ACK / NACK)
  for (let step = 1; step <= 17; step++) {
    t += 90_000; // +1.5 min per step -> reaches 25.5 min (> 2.5x OUTGOING_TTL_MS)
    drop.touchOutgoingTransfer(slowTransfer, t);
    assert.equal(
      drop.isOutgoingTransferExpired(slowTransfer, t),
      false,
      `Active slow transfer must NOT expire at +${Math.round((t - slowTransfer.createdAt) / 60000)} min`
    );
    const swept = drop.sweepExpiredOutgoingTransfers(map, t);
    assert.deepEqual(swept, []);
    assert.equal(map.has(slowTransfer.transferId), true);
  }
  assert.ok(t - slowTransfer.createdAt > 2.5 * TTL, 'Simulated active transfer exceeded 2.5x OUTGOING_TTL_MS');

  // Now go completely idle from t onwards
  assert.equal(drop.isOutgoingTransferExpired(slowTransfer, t + TTL - 1), false);
  assert.equal(drop.sweepExpiredOutgoingTransfers(map, t + TTL - 1).length, 0);
  assert.equal(map.has(slowTransfer.transferId), true);

  // At exactly TTL ms after lastActivityAt, genuinely idle transfer expires cleanly
  assert.equal(drop.isOutgoingTransferExpired(slowTransfer, t + TTL), true);
  const expiredIds = drop.sweepExpiredOutgoingTransfers(map, t + TTL);
  assert.deepEqual(expiredIds, [slowTransfer.transferId]);
  assert.equal(map.has(slowTransfer.transferId), false);
  assert.equal(slowTransfer.expired, true);

  // Also verify real sliding setTimeout scheduler keeps active transfer alive past 2x TTL and evicts once idle
  let expiredCallbackFired = false;
  let fakeNow = 0;
  const liveMap = new Map();
  const timedOut = drop.createOutgoingTransfer({
    file: { size: 1024, name: 'live-timer.bin' },
    transferId: 'tx-live-timer',
    totalChunks: 2,
    now: fakeNow,
    ttlMs: 50,
    onExpire: () => { expiredCallbackFired = true; },
  });
  liveMap.set(timedOut.transferId, timedOut);
  drop.scheduleOutgoingExpiry(timedOut, liveMap, () => fakeNow);

  // Keep touching every 25ms for 125ms (> 2x 50ms TTL)
  for (let k = 0; k < 5; k++) {
    await new Promise((r) => setTimeout(r, 25));
    fakeNow += 25;
    drop.touchOutgoingTransfer(timedOut, fakeNow);
  }
  assert.equal(expiredCallbackFired, false, 'Sliding timer must NOT expire an actively touched transfer');
  assert.equal(liveMap.has(timedOut.transferId), true);

  // Now advance fake clock past idle TTL and allow timer callback to fire
  fakeNow += 60;
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(expiredCallbackFired, true, 'Sliding timer MUST expire once genuinely idle for TTL');
  assert.equal(liveMap.has(timedOut.transferId), false);
});

test('Test 3 (B-5): Broadcast #ik= URL generation/parsing, viewer 403 guards, & drop.html CSP/UX/zero-internal-names checks', () => {
  // 1. Broadcast URL #ik= generation & round-trip parsing
  const roomId = 'qv-bcast-0123456789abcdef';
  const bk = 'a'.repeat(64);
  const pinHex = 'deadbeef01234567';

  const urlWithPin = drop.buildBroadcastInviteUrl({
    origin: 'https://drop.example.net',
    roomId,
    broadcastKeyHex: bk,
    broadcasterPinHex: pinHex,
    pairingPin: '482913',
  });
  assert.equal(
    urlWithPin,
    `https://drop.example.net/drop#r=${roomId}&m=broadcast&bk=${bk}&ik=${pinHex}&pin=1`
  );

  const parsed = drop.parseInviteString(urlWithPin);
  assert.deepEqual(parsed, {
    roomId,
    mode: 'broadcast',
    bk,
    ik: pinHex,
    pinRequired: true,
  });

  // Fragment-only parsing also preserves m=broadcast and ik pin
  const fragOnly = drop.parseInviteString(`#r=${roomId}&m=broadcast&bk=${bk}&ik=${pinHex}`);
  assert.deepEqual(fragOnly, {
    roomId,
    mode: 'broadcast',
    bk,
    ik: pinHex,
    pinRequired: false,
  });

  // resolveBroadcasterPinHex checks livestream controller first, then roomClient.getInitiatorKeyHash()
  assert.equal(
    drop.resolveBroadcasterPinHex(
      { getInitiatorKeyHash: () => '1111222233334444' },
      null,
      { getBroadcasterPin: () => 'ABCD1234ef567890' }
    ),
    'abcd1234ef567890'
  );
  assert.equal(
    drop.resolveBroadcasterPinHex(
      { getInitiatorKeyHash: () => '1111222233334444' },
      null,
      null
    ),
    '1111222233334444'
  );

  // 2. Broadcast viewer read-only control/ACK guards (zero 403 POSTs)
  assert.equal(drop.isBroadcastViewerClient({ mode: 'broadcast', role: 'responder', state: 'connected' }), true);
  assert.equal(drop.canSendControlToRoom({ mode: 'broadcast', role: 'responder', state: 'connected' }), false);
  assert.equal(drop.isBroadcastViewerClient({ mode: 'broadcast', role: 'initiator', state: 'connected' }), false);
  assert.equal(drop.canSendControlToRoom({ mode: 'broadcast', role: 'initiator', state: 'connected' }), true);
  assert.equal(drop.isBroadcastViewerClient({ mode: 'p2p', role: 'responder', state: 'connected' }), false);
  assert.equal(drop.canSendControlToRoom({ mode: 'p2p', role: 'responder', state: 'connected' }), true);

  // 3. drop.html checks: ?v=20261230t cache-buster, unmute overlay, viewer controls, security banner, zero CSP violations
  const dropHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'drop.html'), 'utf8');
  const dropJs = fs.readFileSync(path.join(PUBLIC_DIR, 'drop.js'), 'utf8');
  const workerJs = fs.readFileSync(path.join(PUBLIC_DIR, 'qveil_opfs_worker.js'), 'utf8');

  const scriptTags = [...dropHtml.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  assert.ok(scriptTags.length >= 7, 'Expected all external script tags in drop.html');
  for (const [, attrs, body] of scriptTags) {
    assert.match(attrs, /\bsrc="\/[^"]+\?v=20261230t"/, `Script tag must have ?v=20261230t cache-buster: ${attrs}`);
    assert.equal(body.trim(), '', 'ZERO inline <script> bodies allowed (CSP strict script-src)');
  }
  assert.equal(dropHtml.includes('?v=20261230q'), false, 'Old cache-buster ?v=20261230q must be completely replaced');

  // ZERO inline event handlers (onclick=, onchange=, onerror=, onload=, etc.) in drop.html or drop.js
  assert.equal(/\bon[a-z]+\s*=/i.test(dropHtml), false, 'ZERO inline on*= event handlers allowed in drop.html');
  assert.equal(/\bonclick\s*=/i.test(dropJs), false, 'ZERO inline onclick= handlers allowed in drop.js');

  // Required B-5 UI elements present in drop.html
  assert.ok(dropHtml.includes('id="live-unmute-overlay"'), 'Unmute overlay button must exist in drop.html');
  assert.ok(dropHtml.includes('🔇 Tap to Unmute'), 'Unmute overlay must display "🔇 Tap to Unmute"');
  assert.ok(dropHtml.includes('id="live-viewer-controls"'), 'Viewer controls container must exist');
  assert.ok(dropHtml.includes('id="viewer-unmute-btn"'), 'Viewer unmute button must exist');
  assert.ok(dropHtml.includes('id="viewer-fullscreen-btn"'), 'Viewer fullscreen button must exist');
  assert.ok(dropHtml.includes('id="security-alert-banner"'), 'Security alert banner must exist');
  assert.ok(dropHtml.includes('id="broadcaster-pin-badge"'), 'Broadcaster safety/pin badge must exist');

  // Required Wave 121A livestream integration hooks present in drop.js
  assert.ok(dropJs.includes('expectedBroadcasterPin'), 'drop.js must pass expectedBroadcasterPin to QVeilLivestream');
  assert.ok(dropJs.includes('onAutoplayMuted'), 'drop.js must wire onAutoplayMuted callback');
  assert.ok(dropJs.includes('onSecurityError'), 'drop.js must wire onSecurityError callback');
  assert.ok(dropJs.includes('/qveil_opfs_worker.js?v=20261230t'), 'drop.js must load /qveil_opfs_worker.js?v=20261230t');

  // ZERO internal names across all 3 public assets
  const forbiddenInternalRe = /\b(wave\s*121\w*|b-4[ab]?|b-5|tsotchke-chan|mothra|selenite|old-donkey|antigravity|claude|codex)\b/i;
  for (const [name, content] of [
    ['public/drop.html', dropHtml],
    ['public/drop.js', dropJs],
    ['public/qveil_opfs_worker.js', workerJs],
  ]) {
    const match = content.match(forbiddenInternalRe);
    assert.equal(match, null, `${name} must contain ZERO internal names (found: ${match && match[0]})`);
  }
});
