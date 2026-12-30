/* Q-Veil Dedicated OPFS SyncAccessHandle Web Worker
 * Enables zero-OOM multi-GB encrypted file reception on macOS Safari, iOS Safari,
 * and any browser exposing FileSystemFileHandle.createSyncAccessHandle() inside a Worker.
 */
(function (root) {
  'use strict';

  const TEMP_PREFIX = 'qveil-drop-';
  const TEMP_SUFFIX = '.part';
  const TRANSFER_ID_RE = /^[a-zA-Z0-9_-]{1,96}$/;
  const TEMP_FILENAME_RE = /^qveil-drop-[a-zA-Z0-9_-]{1,96}\.part$/;

  function sanitizeTransferId(raw) {
    if (typeof raw !== 'string') return '';
    const trimmed = raw.trim();
    return TRANSFER_ID_RE.test(trimmed) ? trimmed : '';
  }

  function tempFileNameFor(transferId) {
    const safe = sanitizeTransferId(transferId);
    if (!safe) throw new Error('Invalid transferId');
    return TEMP_PREFIX + safe + TEMP_SUFFIX;
  }

  function normalizeChunkView(msg) {
    const src = msg.chunk !== undefined ? msg.chunk : msg.data;
    if (src instanceof Uint8Array) return src;
    if (src instanceof ArrayBuffer) return new Uint8Array(src);
    if (ArrayBuffer.isView(src)) {
      return new Uint8Array(src.buffer, src.byteOffset, src.byteLength);
    }
    if (msg.buffer instanceof ArrayBuffer) {
      const byteOffset = Number.isInteger(msg.byteOffset) && msg.byteOffset >= 0 ? msg.byteOffset : 0;
      const byteLength = Number.isInteger(msg.byteLength) && msg.byteLength >= 0
        ? msg.byteLength
        : (msg.buffer.byteLength - byteOffset);
      if (byteOffset + byteLength > msg.buffer.byteLength) {
        throw new Error('Chunk slice out of bounds');
      }
      return new Uint8Array(msg.buffer, byteOffset, byteLength);
    }
    throw new Error('Write command requires a Uint8Array or ArrayBuffer chunk');
  }

  function createOpfsWorkerHandler(envNavigator, onEvent = null) {
    const sessions = new Map();
    let activeTransferId = null;
    let commandQueue = Promise.resolve();
    let heartbeatTimer = null;
    let heartbeatSeq = 0;

    function stopHeartbeatTimer() {
      if (heartbeatTimer !== null) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
    }

    function emitEvent(ev) {
      if (typeof onEvent === 'function') {
        try { onEvent(ev); } catch (_e) {}
      } else if (typeof self !== 'undefined' && typeof self.postMessage === 'function') {
        try { self.postMessage(ev); } catch (_e) {}
      }
    }

    function getNavigator() {
      return envNavigator || (typeof navigator !== 'undefined' ? navigator : null);
    }

    async function openOpfsRoot() {
      const nav = getNavigator();
      if (!nav || !nav.storage || typeof nav.storage.getDirectory !== 'function') {
        throw new Error('OPFS navigator.storage.getDirectory() is unavailable');
      }
      return nav.storage.getDirectory();
    }

    function resolveSession(msg) {
      const explicit = msg && msg.transferId !== undefined ? sanitizeTransferId(msg.transferId) : '';
      const tid = explicit || activeTransferId;
      return tid ? sessions.get(tid) || null : null;
    }

    async function closeAndRemoveSession(session) {
      if (!session) return;
      if (session.accessHandle) {
        const handle = session.accessHandle;
        session.accessHandle = null;
        try { await handle.close(); } catch (_e) {}
      }
      session.closed = true;
      if (session.root && session.fileName) {
        try { await session.root.removeEntry(session.fileName); } catch (_e) {}
      }
      sessions.delete(session.transferId);
      if (activeTransferId === session.transferId) {
        activeTransferId = null;
      }
    }

    async function cleanupAll() {
      stopHeartbeatTimer();
      const list = Array.from(sessions.values());
      for (const session of list) {
        await closeAndRemoveSession(session);
      }
    }

    async function executeCommand(msg) {
      const id = msg && msg.id !== undefined ? msg.id : null;
      const cmd = msg && typeof (msg.cmd || msg.type) === 'string'
        ? (msg.cmd || msg.type).trim().toLowerCase()
        : '';

      if (!cmd) {
        return { id, ok: false, error: 'Missing OPFS worker command' };
      }

      try {
        if (cmd === 'start_heartbeat') {
          const rawMs = Number(msg.intervalMs);
          const intervalMs = Number.isFinite(rawMs)
            ? Math.max(100, Math.min(60_000, Math.floor(rawMs)))
            : 1000;
          stopHeartbeatTimer();
          heartbeatSeq = 0;
          heartbeatTimer = setInterval(() => {
            heartbeatSeq += 1;
            emitEvent({ type: 'heartbeat', seq: heartbeatSeq, ts: Date.now() });
          }, intervalMs);
          if (heartbeatTimer && typeof heartbeatTimer.unref === 'function') {
            heartbeatTimer.unref();
          }
          return { id, ok: true, intervalMs };
        }

        if (cmd === 'stop_heartbeat') {
          stopHeartbeatTimer();
          return { id, ok: true, stopped: true };
        }

        if (cmd === 'init') {
          const tid = sanitizeTransferId(msg.transferId);
          if (!tid) {
            throw new Error('Invalid or missing transferId');
          }
          const resume = Boolean(msg.resume);
          if (sessions.has(tid)) {
            await closeAndRemoveSession(sessions.get(tid));
          }
          const root = await openOpfsRoot();
          const fileName = tempFileNameFor(tid);
          const fileHandle = await root.getFileHandle(fileName, { create: true });
          if (!fileHandle || typeof fileHandle.createSyncAccessHandle !== 'function') {
            if (!resume) {
              try { await root.removeEntry(fileName); } catch (_e) {}
            }
            throw new Error('FileSystemFileHandle.createSyncAccessHandle() is unavailable');
          }
          let accessHandle = null;
          let existingSize = 0;
          try {
            accessHandle = await fileHandle.createSyncAccessHandle();
            if (resume && typeof accessHandle.getSize === 'function') {
              const sz = await accessHandle.getSize();
              existingSize = Number.isFinite(sz) && sz >= 0 ? sz : 0;
            } else if (!resume && typeof accessHandle.truncate === 'function') {
              await accessHandle.truncate(0);
            }
          } catch (initErr) {
            if (accessHandle) {
              try { await accessHandle.close(); } catch (_e) {}
            }
            if (!resume) {
              try { await root.removeEntry(fileName); } catch (_e) {}
            }
            throw initErr;
          }
          const session = {
            transferId: tid,
            root,
            fileName,
            fileHandle,
            accessHandle,
            bytesWritten: existingSize,
            maxExtent: existingSize,
            closed: false,
          };
          sessions.set(tid, session);
          activeTransferId = tid;
          return { id, ok: true, transferId: tid, fileName, existingSize, resumed: resume };
        }

        if (cmd === 'write') {
          const session = resolveSession(msg);
          if (!session || session.closed || !session.accessHandle) {
            throw new Error('OPFS worker session is not initialized or already closed');
          }
          const offset = msg.offset;
          if (typeof offset !== 'number' || !Number.isSafeInteger(offset) || offset < 0) {
            throw new Error('Invalid write byte offset');
          }
          const view = normalizeChunkView(msg);
          let writtenTotal = 0;
          while (writtenTotal < view.byteLength) {
            const sub = writtenTotal === 0 ? view : view.subarray(writtenTotal);
            const n = await session.accessHandle.write(sub, { at: offset + writtenTotal });
            if (typeof n !== 'number' || !Number.isFinite(n) || n <= 0) {
              throw new Error('OPFS sync access handle wrote 0 bytes');
            }
            writtenTotal += n;
          }
          session.bytesWritten += writtenTotal;
          session.maxExtent = Math.max(session.maxExtent, offset + writtenTotal);
          return {
            id,
            ok: true,
            transferId: session.transferId,
            offset,
            bytesWritten: writtenTotal,
          };
        }

        if (cmd === 'flush') {
          const session = resolveSession(msg);
          if (!session || session.closed || !session.accessHandle) {
            throw new Error('OPFS worker session is not initialized or already closed');
          }
          if (typeof session.accessHandle.flush === 'function') {
            await session.accessHandle.flush();
          }
          return { id, ok: true, transferId: session.transferId };
        }

        if (cmd === 'finalize') {
          const session = resolveSession(msg);
          if (!session || session.closed || !session.accessHandle) {
            throw new Error('OPFS worker session is not initialized or already finalized');
          }
          const accessHandle = session.accessHandle;
          session.accessHandle = null;
          session.closed = true;
          try {
            if (typeof accessHandle.flush === 'function') {
              await accessHandle.flush();
            }
          } finally {
            try { await accessHandle.close(); } catch (_e) {}
          }
          let file;
          try {
            file = await session.fileHandle.getFile();
            if (
              Number.isSafeInteger(msg.expectedSize) &&
              msg.expectedSize >= 0 &&
              file &&
              typeof file.size === 'number' &&
              file.size !== msg.expectedSize
            ) {
              throw new Error(`OPFS finalized size mismatch: expected ${msg.expectedSize}, got ${file.size}`);
            }
          } catch (finErr) {
            await closeAndRemoveSession(session);
            throw finErr;
          }
          return {
            id,
            ok: true,
            transferId: session.transferId,
            fileName: session.fileName,
            size: file && typeof file.size === 'number' ? file.size : session.maxExtent,
            file,
          };
        }

        if (cmd === 'abort' || cmd === 'cleanup') {
          const session = resolveSession(msg);
          if (session) {
            const fileName = session.fileName;
            const tid = session.transferId;
            await closeAndRemoveSession(session);
            return { id, ok: true, transferId: tid, fileName, cleaned: true };
          }
          if (typeof msg.fileName === 'string' && TEMP_FILENAME_RE.test(msg.fileName)) {
            try {
              const root = await openOpfsRoot();
              await root.removeEntry(msg.fileName).catch(() => {});
            } catch (_e) {}
            return { id, ok: true, fileName: msg.fileName, cleaned: true };
          }
          const explicitTid = sanitizeTransferId(msg.transferId);
          if (explicitTid) {
            const fileName = tempFileNameFor(explicitTid);
            try {
              const root = await openOpfsRoot();
              await root.removeEntry(fileName).catch(() => {});
            } catch (_e) {}
            return { id, ok: true, transferId: explicitTid, fileName, cleaned: true };
          }
          await cleanupAll();
          return { id, ok: true, cleaned: true };
        }

        return { id, ok: false, error: 'Unknown OPFS worker command: ' + cmd };
      } catch (err) {
        return {
          id,
          ok: false,
          error: err && err.message ? err.message : String(err),
        };
      }
    }

    function handleMessage(msg) {
      const next = commandQueue.then(() => executeCommand(msg));
      commandQueue = next.catch(() => {});
      return next;
    }

    return {
      handleMessage,
      cleanupAll,
      sessions,
    };
  }

  if (typeof module === 'object' && module.exports) {
    module.exports = {
      TEMP_PREFIX,
      TEMP_SUFFIX,
      sanitizeTransferId,
      tempFileNameFor,
      createOpfsWorkerHandler,
    };
  }

  if (typeof self !== 'undefined' && typeof self.postMessage === 'function') {
    const handler = createOpfsWorkerHandler(typeof navigator !== 'undefined' ? navigator : null);
    self.onmessage = function (event) {
      const msg = event && event.data ? event.data : {};
      handler.handleMessage(msg).then((response) => {
        self.postMessage(response);
      });
    };
    if (typeof self.addEventListener === 'function') {
      self.addEventListener('close', () => {
        handler.cleanupAll().catch(() => {});
      });
    }
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
