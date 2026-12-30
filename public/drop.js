/* global MoonlabPqcWasm, QVeilLiveRoom, QVeilLivestream */
(function () {
  'use strict';

  const $ = (id) => (typeof document !== 'undefined' && typeof document.getElementById === 'function'
    ? document.getElementById(id)
    : null);
  const FILE_CHUNK_BYTES = 512 * 1024; // 512 KiB raw binary chunks (zero Base64 overhead)
  const MAX_FILE_BYTES = 50 * 1024 * 1024 * 1024; // 50 GB streaming encrypted file drop limit
  const BROADCAST_MAX_FILE_BYTES = 12 * 1024 * 1024; // 12 MB unidirectional 1:N broadcast file limit (blind relay ring cap)
  const LARGE_FILE_DISK_THRESHOLD = 100 * 1024 * 1024; // > 100 MB offers Chromium Save Directly to Disk
  const OPFS_THRESHOLD_BYTES = 32 * 1024 * 1024; // > 32 MB auto-streams to OPFS disk (createWritable or SyncAccessHandle worker)
  const CONCURRENCY = 4; // 4-way parallel binary upload pipeline
  const ACK_WINDOW_CHUNKS = 24; // Flow-control window (12 MiB in flight)
  const ACK_CADENCE_CHUNKS = 8; // Receiver sends ACK every 8 chunks so 4-way pipeline stays full
  const ACK_STALL_TIMEOUT_MS = 60_000; // Fail cleanly if receiver stalls > 60s without ACKs
  const NACK_BATCH_LIMIT = 32; // Max missing chunk indices tracked per file_nack (burst capped to ACK_WINDOW_CHUNKS)
  const STALL_NACK_MS = 6000; // Auto-NACK if no new chunk arrives for 6 seconds
  const OUTGOING_TTL_MS = 10 * 60 * 1000; // Expire genuinely IDLE outbound transfers after 10 min of inactivity
  const OPFS_WORKER_URL = '/qveil_opfs_worker.js?v=20261230q';
  const OPFS_WORKER_INIT_TIMEOUT_MS = 15_000;
  const OPFS_WORKER_OP_TIMEOUT_MS = 60_000;
  const OPFS_POST_DOWNLOAD_CLEANUP_MS = 60_000;
  const DEFAULT_DROPZONE_TEXT = 'Drop any file here (or click to choose, up to 50 GB \u00b7 streams straight to disk) to send E2E Post-Quantum Encrypted';
  const BROADCAST_DROPZONE_TEXT = 'Drop a file (up to 12 MB in 1:N Broadcast unidirectional mode \u00b7 use a 2-party room for up to 50 GB) to send PQ-Encrypted to all viewers';

  const incomingFiles = new Map();
  const outgoingFiles = new Map();
  const pendingAcks = new Map();
  const burnCleanupUrls = new Set();
  const burnCleanupOpfs = new Set();
  const burnCleanupTimers = new Set();
  let pqc = null;
  let client = null;
  let livestream = null;
  let roomExpiryTimer = null;
  let hs1WarnTimer = null;
  let wakeLockSentinel = null;
  let activeWakeTransfers = 0;
  let isStartingRoom = false;
  let pendingInvite = null;
  let activeBroadcastMeta = null;

  function isBroadcastViewerClient(roomClient) {
    return Boolean(roomClient && roomClient.mode === 'broadcast' && roomClient.role !== 'initiator');
  }

  function canSendControlToRoom(roomClient) {
    return Boolean(roomClient && roomClient.state === 'connected' && !isBroadcastViewerClient(roomClient));
  }

  function isStaleOpfsTempFile(name) {
    return typeof name === 'string' && (
      (name.startsWith('qveil-') && name.endsWith('.bin')) ||
      (name.startsWith('qveil-drop-') && name.endsWith('.part'))
    );
  }

  async function requestWakeLockSentinel() {
    if (!wakeLockSentinel && typeof navigator !== 'undefined' && navigator.wakeLock && typeof navigator.wakeLock.request === 'function') {
      try {
        wakeLockSentinel = await navigator.wakeLock.request('screen');
        wakeLockSentinel.addEventListener('release', () => { wakeLockSentinel = null; });
      } catch (_e) {}
    }
  }

  async function acquireWakeLock() {
    activeWakeTransfers += 1;
    await requestWakeLockSentinel();
  }

  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible' && activeWakeTransfers > 0 && !wakeLockSentinel) {
        requestWakeLockSentinel().catch(() => {});
      }
    });
  }

  async function releaseWakeLock() {
    activeWakeTransfers = Math.max(0, activeWakeTransfers - 1);
    if (activeWakeTransfers === 0 && wakeLockSentinel) {
      const s = wakeLockSentinel;
      wakeLockSentinel = null;
      try { await s.release(); } catch (_e) {}
    }
  }

  async function forceReleaseWakeLock() {
    activeWakeTransfers = 0;
    if (wakeLockSentinel) {
      const s = wakeLockSentinel;
      wakeLockSentinel = null;
      try { await s.release(); } catch (_e) {}
    }
  }

  function transportBadgeHtml() {
    if (client && client.transport === 'webrtc_p2p') {
      return '<span class="tbadge p2p">⚡ P2P Binary</span>';
    }
    return '<span class="tbadge relay">🚀 Relay Binary</span>';
  }

  function renderProgressHtml({ direction, name, doneChunks, totalChunks, doneBytes, totalBytes, startedAt, extraNote = '' }) {
    const pct = totalChunks > 0 ? Math.min(100, Math.round((doneChunks / totalChunks) * 100)) : 0;
    const elapsedSec = Math.max(0.05, (Date.now() - startedAt) / 1000);
    const bytesPerSec = doneBytes / elapsedSec;
    const mbps = bytesPerSec / (1024 * 1024);
    const speedStr = mbps.toFixed(mbps >= 10 ? 1 : 2) + ' MB/s';
    const remBytes = Math.max(0, totalBytes - doneBytes);
    const etaStr = doneChunks >= totalChunks
      ? '00:00'
      : (bytesPerSec > 0 ? formatCountdown(Math.ceil(remBytes / bytesPerSec)) : '--:--');
    return (
      `<div class="pwrap">` +
      `<div class="pmeta"><span>${esc(direction)}: <strong>${esc(name)}</strong></span>${transportBadgeHtml()}</div>` +
      `<div class="pbar"><div class="pbar-fill" style="width:${pct}%"></div></div>` +
      `<div class="pstats">${doneChunks} / ${totalChunks} chunks &middot; ${pct}% &middot; ${speedStr} &middot; ETA ${etaStr}${extraNote ? ' &middot; ' + esc(extraNote) : ''}</div>` +
      `</div>`
    );
  }

  /**
   * Storage selection hierarchy for incoming large files:
   *  1. window.showSaveFilePicker (Chromium desktop direct-to-disk for > 100 MB)
   *  2. OPFS main-thread createWritable() (Chromium / Firefox)
   *  3. OPFS Dedicated Web Worker (qveil_opfs_worker.js with createSyncAccessHandle() for macOS/iOS Safari)
   *  4. Graceful RAM fallback ONLY if OPFS is unavailable (e.g., Private Browsing quota 0)
   */
  function selectIncomingStoragePlan({
    size,
    canShowSaveFilePicker = false,
    hasOpfsDirectory = false,
    hasWorker = false,
    isBroadcastViewer = false,
  }) {
    if (!Number.isFinite(size) || size <= OPFS_THRESHOLD_BYTES) {
      return {
        tier: 'blob',
        initialMode: 'blob',
        tryOpfs: false,
        ramFallbackNotice: false,
      };
    }
    if (!isBroadcastViewer && canShowSaveFilePicker && size > LARGE_FILE_DISK_THRESHOLD) {
      return {
        tier: 'save_file_picker',
        initialMode: 'awaiting_disk',
        tryOpfs: false,
        ramFallbackNotice: false,
      };
    }
    if (hasOpfsDirectory || hasWorker) {
      return {
        tier: hasOpfsDirectory ? 'opfs_writable_or_worker' : 'opfs_worker',
        initialMode: 'opfs_pending',
        tryOpfs: true,
        ramFallbackNotice: false,
      };
    }
    return {
      tier: 'ram_fallback',
      initialMode: 'blob',
      tryOpfs: false,
      ramFallbackNotice: true,
    };
  }

  async function tryOpenOpfsMainThread(transferId, navOverride = null) {
    const nav = navOverride || (typeof navigator !== 'undefined' ? navigator : null);
    if (!nav || !nav.storage || typeof nav.storage.getDirectory !== 'function') {
      return null;
    }
    try {
      const root = await nav.storage.getDirectory();
      const fileName = `qveil-${transferId}.bin`;
      const handle = await root.getFileHandle(fileName, { create: true });
      if (!handle || typeof handle.createWritable !== 'function') {
        await root.removeEntry(fileName).catch(() => {});
        return null;
      }
      const writable = await handle.createWritable();
      return { mode: 'opfs', root, fileName, handle, writable };
    } catch (_e) {
      return null;
    }
  }

  function createOpfsWorkerHandle(worker, transferId, fileName) {
    let nextReqId = 1;
    let terminated = false;
    const pending = new Map();

    const failAll = (err) => {
      const error = err instanceof Error ? err : new Error(String(err || 'OPFS worker error'));
      for (const entry of pending.values()) {
        clearTimeout(entry.timer);
        entry.reject(error);
      }
      pending.clear();
    };

    const terminateWorker = () => {
      if (terminated) return;
      terminated = true;
      try { worker.terminate(); } catch (_e) {}
    };

    worker.onmessage = (event) => {
      const data = event && event.data ? event.data : {};
      const entry = pending.get(data.id);
      if (!entry) return;
      pending.delete(data.id);
      clearTimeout(entry.timer);
      if (data.ok) {
        entry.resolve(data);
      } else {
        entry.reject(new Error(data.error || 'OPFS worker operation failed'));
      }
    };

    worker.onerror = (ev) => {
      const msg = (ev && ev.message) ? ev.message : 'OPFS worker crashed';
      failAll(new Error(msg));
      terminateWorker();
    };

    worker.onmessageerror = () => {
      failAll(new Error('OPFS worker message deserialization error'));
      terminateWorker();
    };

    const sendCommand = (payload, transferables = [], timeoutMs = OPFS_WORKER_OP_TIMEOUT_MS) => {
      if (terminated) {
        return Promise.reject(new Error('OPFS worker is already terminated'));
      }
      const id = nextReqId++;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`OPFS worker command '${payload.cmd}' timed out`));
        }, timeoutMs);
        if (typeof timer.unref === 'function') timer.unref();
        pending.set(id, { resolve, reject, timer });
        try {
          if (transferables.length > 0) {
            worker.postMessage({ ...payload, id }, transferables);
          } else {
            worker.postMessage({ ...payload, id });
          }
        } catch (postErr) {
          clearTimeout(timer);
          pending.delete(id);
          reject(postErr);
        }
      });
    };

    return {
      mode: 'opfs_worker',
      transferId,
      fileName,
      get terminated() { return terminated; },
      sendCommand,
      async write(offset, chunk) {
        const view = chunk instanceof Uint8Array
          ? chunk
          : (chunk instanceof ArrayBuffer ? new Uint8Array(chunk) : new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
        const transferables = (typeof ArrayBuffer !== 'undefined' && view.buffer instanceof ArrayBuffer)
          ? [view.buffer]
          : [];
        return sendCommand({ cmd: 'write', transferId, offset, chunk: view }, transferables);
      },
      async flush() {
        return sendCommand({ cmd: 'flush', transferId });
      },
      async finalize(expectedSize = null) {
        try {
          const res = await sendCommand({
            cmd: 'finalize',
            transferId,
            ...(Number.isSafeInteger(expectedSize) ? { expectedSize } : {}),
          });
          return {
            file: res.file,
            fileName: res.fileName || fileName,
            size: res.size,
          };
        } finally {
          terminateWorker();
        }
      },
      async abort() {
        try {
          if (!terminated) {
            await sendCommand({ cmd: 'abort', transferId, fileName }, [], 3000);
          }
        } catch (_e) {
        } finally {
          terminateWorker();
        }
      },
      async cleanup() {
        try {
          if (!terminated) {
            await sendCommand({ cmd: 'cleanup', transferId, fileName }, [], 3000);
          }
        } catch (_e) {
        } finally {
          terminateWorker();
        }
      },
      terminate: terminateWorker,
    };
  }

  async function tryOpenOpfsWorker(transferId, expectedSize = 0, WorkerCtor = (typeof Worker === 'function' ? Worker : null)) {
    if (typeof WorkerCtor !== 'function') return null;
    let worker = null;
    let handle = null;
    try {
      worker = new WorkerCtor(OPFS_WORKER_URL);
      handle = createOpfsWorkerHandle(worker, transferId, `qveil-drop-${transferId}.part`);
      const initRes = await handle.sendCommand(
        { cmd: 'init', transferId, expectedSize },
        [],
        OPFS_WORKER_INIT_TIMEOUT_MS
      );
      if (!initRes || !initRes.ok) {
        handle.terminate();
        return null;
      }
      handle.fileName = initRes.fileName || handle.fileName;
      return handle;
    } catch (_e) {
      if (handle) {
        handle.terminate();
      } else if (worker) {
        try { worker.terminate(); } catch (_e2) {}
      }
      return null;
    }
  }

  async function openOpfsWithFallback(transferId, expectedSize = 0) {
    // Tier 2: OPFS main-thread createWritable() (Chromium / Firefox)
    const mainThread = await tryOpenOpfsMainThread(transferId);
    if (mainThread) return mainThread;
    // Tier 3: OPFS Dedicated Web Worker createSyncAccessHandle() (macOS Safari / iOS Safari)
    const workerHandle = await tryOpenOpfsWorker(transferId, expectedSize);
    if (workerHandle) return workerHandle;
    return null;
  }

  async function removeOpfsEntryByName(fileName, rootOverride = null) {
    if (!fileName || typeof fileName !== 'string') return;
    try {
      const root = rootOverride || (
        typeof navigator !== 'undefined' &&
        navigator.storage &&
        typeof navigator.storage.getDirectory === 'function'
          ? await navigator.storage.getDirectory()
          : null
      );
      if (root && typeof root.removeEntry === 'function') {
        await root.removeEntry(fileName).catch(() => {});
      }
    } catch (_e) {}
  }

  async function sweepStaleOpfsFiles() {
    if (typeof navigator === 'undefined' || !navigator.storage || typeof navigator.storage.getDirectory !== 'function') {
      return;
    }
    try {
      const root = await navigator.storage.getDirectory();
      if (typeof root.entries === 'function') {
        for await (const [name] of root.entries()) {
          if (isStaleOpfsTempFile(name)) {
            await root.removeEntry(name).catch(() => {});
          }
        }
      } else if (typeof root.keys === 'function') {
        for await (const name of root.keys()) {
          if (isStaleOpfsTempFile(name)) {
            await root.removeEntry(name).catch(() => {});
          }
        }
      }
    } catch (_e) {}
  }

  function schedulePostDownloadOpfsCleanup(fileName, blobUrl, anchorEl) {
    if (!anchorEl || typeof anchorEl.addEventListener !== 'function') return;
    let scheduled = false;
    anchorEl.addEventListener('click', () => {
      if (scheduled) return;
      scheduled = true;
      const timer = setTimeout(() => {
        burnCleanupTimers.delete(timer);
        if (fileName && burnCleanupOpfs.has(fileName)) {
          burnCleanupOpfs.delete(fileName);
          removeOpfsEntryByName(fileName).catch(() => {});
        }
        if (blobUrl && burnCleanupUrls.has(blobUrl)) {
          burnCleanupUrls.delete(blobUrl);
          try { URL.revokeObjectURL(blobUrl); } catch (_e) {}
        }
      }, OPFS_POST_DOWNLOAD_CLEANUP_MS);
      if (typeof timer.unref === 'function') timer.unref();
      burnCleanupTimers.add(timer);
    });
  }

  async function cleanupOpfsFile(st) {
    if (!st) return;
    if (st.opfsWorker) {
      const w = st.opfsWorker;
      st.opfsWorker = null;
      try { await w.abort(); } catch (_e) {}
    }
    if (st.opfsFileName) {
      const name = st.opfsFileName;
      const root = st.opfsRoot || null;
      st.opfsRoot = null;
      st.opfsFileName = null;
      burnCleanupOpfs.delete(name);
      await removeOpfsEntryByName(name, root);
    }
  }

  async function abortIncomingTransfer(st, errorMessage) {
    if (!st || st.aborted) return;
    st.aborted = true;
    clearStallTimer(st);
    incomingFiles.delete(st.transferId);
    if (st.writable) {
      try { await st.writable.abort(); } catch (_e) {}
      st.writable = null;
    }
    await cleanupOpfsFile(st);
    if (st.wakeLockHeld) {
      st.wakeLockHeld = false;
      await releaseWakeLock();
    }
    if (errorMessage) {
      appendMsg('sys', `<span style="color:var(--err);">${esc(errorMessage)}</span>`);
    }
  }

  async function finalizeBlobTransfer(st) {
    if (!st || st.closed || st.aborted) return;
    st.closed = true;
    clearStallTimer(st);
    incomingFiles.delete(st.transferId);
    if (st.wakeLockHeld) {
      st.wakeLockHeld = false;
      await releaseWakeLock();
    }
    const blob = new Blob(st.chunks, { type: st.mime });
    let ok = true;
    if (st.sha256) {
      const fullBuf = new Uint8Array(await blob.arrayBuffer());
      ok = (await sha256Hex(fullBuf)) === st.sha256;
    }
    if (!ok) {
      st.chunks = null;
      appendMsg(
        'sys',
        `<span style="color:var(--err);">SHA-256 hash mismatch for ${esc(st.name)} — corrupted data discarded (no download link created).</span>`
      );
      return;
    }
    if (canSendControlToRoom(client)) {
      client.sendEncrypted({ type: 'file_complete', transferId: st.transferId }).catch(() => {});
    }
    const url = URL.createObjectURL(blob);
    burnCleanupUrls.add(url);
    appendMsg(
      'peer',
      `<strong>Encrypted File Received:</strong> ${esc(st.name)} (${formatSize(st.size)} · ${st.totalChunks} PQ chunks) · Per-Chunk SHA-256 Verified<br/><a href="${url}" download="${esc(st.name)}" style="color:#22d3ee;">Download Decrypted File ↓</a>`
    );
  }

  async function finalizeOpfsWorkerTransfer(st) {
    if (!st || st.closed || st.aborted || !st.opfsWorker) return;
    st.closed = true;
    clearStallTimer(st);
    incomingFiles.delete(st.transferId);
    const worker = st.opfsWorker;
    st.opfsWorker = null;
    if (st.wakeLockHeld) {
      st.wakeLockHeld = false;
      await releaseWakeLock();
    }
    let finalized;
    try {
      await worker.flush();
      finalized = await worker.finalize(st.size);
    } catch (err) {
      await removeOpfsEntryByName(st.opfsFileName);
      st.opfsFileName = null;
      appendMsg(
        'sys',
        `<span style="color:var(--err);">Failed to finalize OPFS disk stream for ${esc(st.name)}: ${esc(err && err.message ? err.message : String(err))}</span>`
      );
      return;
    }
    const opfsFile = finalized.file;
    const fileName = finalized.fileName || st.opfsFileName;
    st.opfsFileName = fileName;

    if (st.sha256 && opfsFile && typeof opfsFile.arrayBuffer === 'function') {
      const fullBuf = new Uint8Array(await opfsFile.arrayBuffer());
      const ok = (await sha256Hex(fullBuf)) === st.sha256;
      if (!ok) {
        await removeOpfsEntryByName(fileName);
        st.opfsFileName = null;
        appendMsg(
          'sys',
          `<span style="color:var(--err);">SHA-256 hash mismatch for ${esc(st.name)} — corrupted OPFS temp file discarded.</span>`
        );
        return;
      }
    }

    if (canSendControlToRoom(client)) {
      client.sendEncrypted({ type: 'file_complete', transferId: st.transferId }).catch(() => {});
    }
    const url = URL.createObjectURL(opfsFile);
    burnCleanupUrls.add(url);
    if (fileName) burnCleanupOpfs.add(fileName);
    const dlId = 'dl-' + st.transferId;
    appendMsg(
      'peer',
      `<strong>Encrypted File Ready (OPFS Worker Zero-RAM Disk Stream):</strong> ${esc(st.name)} (${formatSize(st.size)} · ${st.totalChunks} PQ chunks · Per-Chunk SHA-256 Verified · &lt;15 MB RAM)<br/><a id="${esc(dlId)}" href="${url}" download="${esc(st.name)}" style="color:#22d3ee;">Download Decrypted File ↓</a>`
    );
    schedulePostDownloadOpfsCleanup(fileName, url, $(dlId));
  }

  function clearRoomTimers() {
    if (roomExpiryTimer) { clearInterval(roomExpiryTimer); roomExpiryTimer = null; }
    if (hs1WarnTimer) { clearTimeout(hs1WarnTimer); hs1WarnTimer = null; }
  }

  function formatCountdown(sec) {
    const s = Math.max(0, Math.floor(sec));
    const m = Math.floor(s / 60);
    const r = s % 60;
    return String(m).padStart(2, '0') + ':' + String(r).padStart(2, '0');
  }

  function humanizeState(state, role) {
    if (state === 'awaiting_hs2') return 'Waiting for your peer to click Join… (keep this tab open)';
    if (state === 'awaiting_hs1') return 'Looking for room creator…';
    if (state === 'processing_hs1' || state === 'processing_hs2' || state === 'processing_hs3' || state === 'awaiting_hs3') {
      return 'Verifying post-quantum keys (X25519 + ML-KEM-1024 + HQC-256 + ML-DSA-87)…';
    }
    return role === 'initiator' ? 'Preparing secure room…' : 'Connecting…';
  }

  function humanizeError(raw) {
    const s = String(raw || 'Handshake or decryption failed');
    if (s.includes('403') || s.toLowerCase().includes('locked to 2')) {
      return 'This room is already locked to 2 participants. Ask the sender for a fresh link.';
    }
    if (s.toLowerCase().includes('mismatch') || s.toLowerCase().includes('mitm')) {
      return 'Security block: Initiator key fingerprint did not match the link (possible tampering or expired room).';
    }
    if (s.includes('OperationError') || s.toLowerCase().includes('decrypt')) {
      return 'Decryption failed — double-check that both peers entered the exact same 6-digit Pairing PIN.';
    }
    if (s.includes('413') || s.toLowerCase().includes('too large')) {
      return 'Chunk rejected (payload too large). Please refresh the page and retry.';
    }
    return s;
  }

  function randomRoomId() {
    const b = new Uint8Array(12);
    crypto.getRandomValues(b);
    return 'qv-' + Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  }

  function generateSixDigitPin() {
    const buf = new Uint32Array(1);
    crypto.getRandomValues(buf);
    return String(buf[0] % 1000000).padStart(6, '0');
  }

  function formatSize(bytes) {
    if (bytes >= 1024 * 1024 * 1024) return (bytes / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
    if (bytes >= 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
    if (bytes >= 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return bytes + ' B';
  }

  function buildBroadcastInviteUrl({ origin = '', roomId, broadcastKeyHex = '', broadcasterPinHex = '', pairingPin = '' }) {
    const parts = [
      `r=${encodeURIComponent(String(roomId || '').trim())}`,
      'm=broadcast',
    ];
    const bk = typeof broadcastKeyHex === 'string' ? broadcastKeyHex.trim().toLowerCase() : '';
    const ik = typeof broadcasterPinHex === 'string' ? broadcasterPinHex.trim().toLowerCase() : '';
    if (bk) parts.push(`bk=${encodeURIComponent(bk)}`);
    if (ik) parts.push(`ik=${encodeURIComponent(ik)}`);
    if (pairingPin) parts.push('pin=1');
    const base = String(origin || '').replace(/\/+$/, '');
    return `${base}/drop#${parts.join('&')}`;
  }

  function resolveBroadcasterPinHex(roomClient, statusObj = null, livestreamCtrl = null) {
    const candidates = [
      livestreamCtrl && typeof livestreamCtrl.getBroadcasterPin === 'function' ? livestreamCtrl.getBroadcasterPin() : '',
      livestreamCtrl && typeof livestreamCtrl.broadcasterPinHex === 'string' ? livestreamCtrl.broadcasterPinHex : '',
      statusObj && typeof statusObj.broadcasterPinHex === 'string' ? statusObj.broadcasterPinHex : '',
      statusObj && typeof statusObj.initiatorKeyHash === 'string' ? statusObj.initiatorKeyHash : '',
      roomClient && typeof roomClient.getBroadcasterPin === 'function' ? roomClient.getBroadcasterPin() : '',
      roomClient && typeof roomClient.getInitiatorKeyHash === 'function' ? roomClient.getInitiatorKeyHash() : '',
    ];
    for (const c of candidates) {
      if (typeof c === 'string' && c.trim().length > 0) {
        return c.trim().toLowerCase();
      }
    }
    return '';
  }

  function parseInviteString(raw) {
    const trimmed = String(raw || '').trim();
    if (!trimmed) return null;
    try {
      const originFallback = (typeof location !== 'undefined' && location && location.origin)
        ? location.origin
        : 'https://workbench.local';
      const url = trimmed.startsWith('http://') || trimmed.startsWith('https://')
        ? new URL(trimmed)
        : trimmed.startsWith('#') || trimmed.startsWith('?')
          ? new URL(originFallback + '/drop' + trimmed)
          : null;
      if (url) {
        const hashParams = new URLSearchParams(url.hash ? url.hash.replace(/^#/, '') : '');
        const queryParams = url.searchParams;
        const roomId = (hashParams.get('r') || queryParams.get('room') || '').trim();
        const ik = (hashParams.get('ik') || '').trim().toLowerCase();
        const pinRequired = hashParams.get('pin') === '1';
        const mode = (hashParams.get('m') || '').trim().toLowerCase() === 'broadcast' ? 'broadcast' : 'p2p';
        const bk = (hashParams.get('bk') || '').trim().toLowerCase();
        if (roomId) return { roomId, ik, pinRequired, mode, bk };
      }
    } catch (_e) {}
    return { roomId: trimmed, ik: '', pinRequired: false, mode: 'p2p', bk: '' };
  }

  function appendMsg(kind, htmlText) {
    const log = $('chat-log');
    if (!log) return null;
    const div = document.createElement('div');
    div.className = 'msg ' + kind;
    div.innerHTML = htmlText;
    log.appendChild(div);
    log.scrollTop = log.scrollHeight;
    return div;
  }

  function esc(s) {
    return String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  async function sha256Hex(uint8) {
    const h = await crypto.subtle.digest('SHA-256', uint8);
    return Array.from(new Uint8Array(h), (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function ensurePqc() {
    if (pqc) return pqc;
    pqc = await MoonlabPqcWasm.loadMoonlabPqcWasm('/wasm/moonlab_pqc.wasm');
    const pill = $('crypto-pill');
    if (pill) {
      pill.textContent = 'Moonlab PQC WASM Ready (ML-KEM-1024 + ML-DSA-87 + HQC-256)';
      pill.classList.remove('err');
      pill.classList.add('ok');
    }
    return pqc;
  }

  // ---- Flow-control & Outgoing TTL Helpers ----

  function createOutgoingTransfer({
    file,
    transferId,
    totalChunks,
    chunkBytes = FILE_CHUNK_BYTES,
    now = Date.now(),
    ttlMs = OUTGOING_TTL_MS,
    ackWindowChunks = ACK_WINDOW_CHUNKS,
    nackBatchLimit = NACK_BATCH_LIMIT,
    isBroadcast = false,
    onExpire = null,
  }) {
    return {
      file,
      transferId,
      totalChunks,
      chunkBytes,
      createdAt: now,
      lastActivityAt: now,
      ttlMs,
      ackWindowChunks,
      nackBatchLimit,
      isBroadcast: Boolean(isBroadcast),
      ackedUpTo: -1,
      highestSent: -1,
      uploadFinished: false,
      backpressurePaused: false,
      ackWaiters: [],
      pendingNackSet: new Set(),
      inFlightNackSet: new Set(),
      nackInFlight: false,
      nackInFlightCount: 0,
      cleanupTimer: null,
      expired: false,
      completed: false,
      onExpire,
      doneResolve: () => {},
    };
  }

  function touchOutgoingTransfer(out, now = Date.now()) {
    if (!out || out.expired || out.completed) return;
    if (now > out.lastActivityAt) {
      out.lastActivityAt = now;
    }
  }

  function isOutgoingTransferExpired(out, now = Date.now()) {
    if (!out || out.completed) return false;
    const ttl = Number.isFinite(out.ttlMs) && out.ttlMs > 0 ? out.ttlMs : OUTGOING_TTL_MS;
    return (now - out.lastActivityAt) >= ttl;
  }

  function expireOutgoingTransfer(out, map = outgoingFiles) {
    if (!out || out.expired || out.completed) return;
    out.expired = true;
    if (out.cleanupTimer) {
      clearTimeout(out.cleanupTimer);
      out.cleanupTimer = null;
    }
    if (map) map.delete(out.transferId);
    const waiters = out.ackWaiters.splice(0);
    for (const fn of waiters) fn();
    if (typeof out.onExpire === 'function') {
      out.onExpire(out);
    }
  }

  function scheduleOutgoingExpiry(out, map = outgoingFiles, nowFn = Date.now) {
    if (!out || out.expired || out.completed) return;
    if (out.cleanupTimer) {
      clearTimeout(out.cleanupTimer);
      out.cleanupTimer = null;
    }
    const ttl = Number.isFinite(out.ttlMs) && out.ttlMs > 0 ? out.ttlMs : OUTGOING_TTL_MS;
    const remaining = ttl - (nowFn() - out.lastActivityAt);
    if (remaining <= 0) {
      expireOutgoingTransfer(out, map);
      return;
    }
    out.cleanupTimer = setTimeout(() => {
      out.cleanupTimer = null;
      if (out.expired || out.completed) return;
      if (isOutgoingTransferExpired(out, nowFn())) {
        expireOutgoingTransfer(out, map);
      } else {
        scheduleOutgoingExpiry(out, map, nowFn);
      }
    }, remaining);
    if (typeof out.cleanupTimer.unref === 'function') {
      out.cleanupTimer.unref();
    }
  }

  function sweepExpiredOutgoingTransfers(map, now = Date.now()) {
    const expiredIds = [];
    for (const [tid, out] of map.entries()) {
      if (isOutgoingTransferExpired(out, now)) {
        expireOutgoingTransfer(out, map);
        expiredIds.push(tid);
      }
    }
    return expiredIds;
  }

  async function enqueueAndDrainFileNack(out, msg, sendChunkFn, sendEndFn = null, nowFn = Date.now) {
    if (!out || out.expired || out.completed || out.isBroadcast) {
      return { sent: [], deferred: [], paused: false };
    }
    touchOutgoingTransfer(out, nowFn());

    if (msg && (msg.awaitingDisk === true || msg.backpressure === true || msg.paused === true)) {
      out.backpressurePaused = true;
    } else if (msg && msg.awaitingDisk === false && msg.backpressure === false && msg.paused === false) {
      out.backpressurePaused = false;
    }

    if (msg && Array.isArray(msg.missing)) {
      for (const idx of msg.missing) {
        if (
          Number.isInteger(idx) &&
          idx >= 0 &&
          idx < out.totalChunks &&
          idx > out.ackedUpTo &&
          !(out.inFlightNackSet && out.inFlightNackSet.has(idx))
        ) {
          out.pendingNackSet.add(idx);
        }
      }
    }

    if (out.backpressurePaused) {
      return {
        sent: [],
        deferred: Array.from(out.pendingNackSet).sort((a, b) => a - b),
        paused: true,
      };
    }

    const windowLimit = out.ackWindowChunks || ACK_WINDOW_CHUNKS;
    const burstCap = Math.min(out.nackBatchLimit || NACK_BATCH_LIMIT, windowLimit);

    if (out.nackInFlight) {
      return {
        sent: [],
        deferred: Array.from(out.pendingNackSet).sort((a, b) => a - b),
        paused: false,
        coalesced: true,
      };
    }

    const sent = [];
    const maxAllowedIdx = out.ackedUpTo + windowLimit;
    const budget = Math.max(0, burstCap - out.nackInFlightCount);
    const eligible = Array.from(out.pendingNackSet)
      .filter((idx) => idx > out.ackedUpTo && idx <= maxAllowedIdx)
      .sort((a, b) => a - b)
      .slice(0, budget);

    if (eligible.length === 0) {
      return {
        sent: [],
        deferred: Array.from(out.pendingNackSet).sort((a, b) => a - b),
        paused: false,
      };
    }

    if (!out.inFlightNackSet) out.inFlightNackSet = new Set();
    for (const idx of eligible) {
      out.pendingNackSet.delete(idx);
      out.inFlightNackSet.add(idx);
    }

    out.nackInFlight = true;
    out.nackInFlightCount += eligible.length;
    try {
      let cursor = 0;
      const nackWorker = async () => {
        while (cursor < eligible.length) {
          const idx = eligible[cursor++];
          if (out.expired || out.completed || out.backpressurePaused) {
            out.inFlightNackSet.delete(idx);
            if (!out.expired && !out.completed && idx > out.ackedUpTo) {
              out.pendingNackSet.add(idx);
            }
            continue;
          }
          if (idx <= out.ackedUpTo) {
            out.inFlightNackSet.delete(idx);
            continue;
          }
          if (idx > out.ackedUpTo + windowLimit) {
            out.inFlightNackSet.delete(idx);
            out.pendingNackSet.add(idx);
            continue;
          }
          try {
            await sendChunkFn(idx);
            sent.push(idx);
            touchOutgoingTransfer(out, nowFn());
          } finally {
            out.inFlightNackSet.delete(idx);
          }
        }
      };
      await Promise.all(Array.from({ length: Math.min(CONCURRENCY, eligible.length) }, nackWorker));
      if (
        sent.length > 0 &&
        out.uploadFinished &&
        !out.backpressurePaused &&
        !out.expired &&
        !out.completed &&
        typeof sendEndFn === 'function'
      ) {
        await sendEndFn();
        touchOutgoingTransfer(out, nowFn());
      }
    } finally {
      for (const idx of eligible) {
        out.inFlightNackSet.delete(idx);
      }
      out.nackInFlightCount = Math.max(0, out.nackInFlightCount - eligible.length);
      out.nackInFlight = false;
    }

    return {
      sent,
      deferred: Array.from(out.pendingNackSet).sort((a, b) => a - b),
      paused: out.backpressurePaused,
    };
  }

  function computeReceiverNackMissing(st, ackWindowChunks = ACK_WINDOW_CHUNKS, batchLimit = NACK_BATCH_LIMIT) {
    if (!st || st.aborted || st.closed || st.receivedSet.size >= st.totalChunks) return [];
    if (st.mode === 'awaiting_disk' || st.opfsPending) return [];
    const bufferedCount = st.buffered ? st.buffered.size : 0;
    const availableWindow = Math.max(0, ackWindowChunks - bufferedCount);
    if (availableWindow === 0) return [];
    const limit = Math.min(batchLimit, availableWindow);
    const baseIdx = (st.mode === 'disk' || st.mode === 'opfs')
      ? (st.nextWriteIndex || 0)
      : Math.max(0, (st.contiguousAck !== undefined ? st.contiguousAck : -1) + 1);
    const windowEnd = Math.min(st.totalChunks, baseIdx + ackWindowChunks);
    const missing = [];
    for (let i = 0; i < windowEnd && missing.length < limit; i++) {
      if (!st.receivedSet.has(i)) missing.push(i);
    }
    return missing;
  }

  function clearStallTimer(st) {
    if (st && st.stallTimer) {
      clearTimeout(st.stallTimer);
      st.stallTimer = null;
    }
  }

  function resetStallTimer(st) {
    clearStallTimer(st);
    if (!st || st.aborted || st.closed || st.receivedSet.size >= st.totalChunks) return;
    st.stallTimer = setTimeout(() => {
      requestMissingChunks(st);
    }, STALL_NACK_MS);
  }

  function requestMissingChunks(st) {
    if (!st || st.aborted || st.closed || st.receivedSet.size >= st.totalChunks) return;
    if (st.mode === 'awaiting_disk' || st.opfsPending) {
      resetStallTimer(st);
      return;
    }
    if (!canSendControlToRoom(client)) {
      resetStallTimer(st);
      return;
    }
    const missing = computeReceiverNackMissing(st, ACK_WINDOW_CHUNKS, NACK_BATCH_LIMIT);
    if (missing.length > 0) {
      const progEl = $(st.progId);
      if (progEl) {
        progEl.innerHTML = renderProgressHtml({
          direction: 'Receiving',
          name: st.name,
          doneChunks: st.receivedSet.size,
          totalChunks: st.totalChunks,
          doneBytes: st.receivedBytes,
          totalBytes: st.size,
          startedAt: st.startedAt,
          extraNote: `recovering ${missing.length} missing chunk${missing.length === 1 ? '' : 's'}…`,
        });
      }
      client.sendEncrypted({ type: 'file_nack', transferId: st.transferId, missing }).catch(() => {});
    }
    resetStallTimer(st);
  }

  async function flushDiskStream(st) {
    if (!st.writable || st.aborted) return;
    while (st.buffered.has(st.nextWriteIndex)) {
      const chunkBytes = st.buffered.get(st.nextWriteIndex);
      st.buffered.delete(st.nextWriteIndex);
      await st.writable.write(chunkBytes);
      st.nextWriteIndex += 1;
      if (canSendControlToRoom(client) && (st.nextWriteIndex % ACK_CADENCE_CHUNKS === 0 || st.nextWriteIndex === st.totalChunks)) {
        client.sendEncrypted({ type: 'file_ack', transferId: st.transferId, index: st.nextWriteIndex - 1 }).catch(() => {});
      }
    }
    if (st.nextWriteIndex === st.totalChunks && !st.closed) {
      st.closed = true;
      clearStallTimer(st);
      await st.writable.close();
      incomingFiles.delete(st.transferId);
      if (st.wakeLockHeld) {
        st.wakeLockHeld = false;
        await releaseWakeLock();
      }
      if (canSendControlToRoom(client)) {
        client.sendEncrypted({ type: 'file_complete', transferId: st.transferId }).catch(() => {});
      }
      if (st.mode === 'opfs' && st.opfsHandle) {
        const opfsFile = await st.opfsHandle.getFile();
        const url = URL.createObjectURL(opfsFile);
        burnCleanupUrls.add(url);
        if (st.opfsFileName) burnCleanupOpfs.add(st.opfsFileName);
        const dlId = 'dl-' + st.transferId;
        appendMsg(
          'peer',
          `<strong>Encrypted File Ready (OPFS Zero-RAM Disk Stream):</strong> ${esc(st.name)} (${formatSize(st.size)} · ${st.totalChunks} PQ chunks · Per-Chunk SHA-256 Verified · &lt;15 MB RAM)<br/><a id="${esc(dlId)}" href="${url}" download="${esc(st.name)}" style="color:#22d3ee;">Download Decrypted File ↓</a>`
        );
        schedulePostDownloadOpfsCleanup(st.opfsFileName, url, $(dlId));
      } else {
        appendMsg(
          'peer',
          `<strong>Encrypted File Saved Directly to Disk:</strong> ${esc(st.name)} (${formatSize(st.size)} · ${st.totalChunks} PQ chunks · Per-Chunk SHA-256 Verified · &lt;5 MB RAM)`
        );
      }
    }
  }

  async function enableDiskStream(st) {
    if (st.aborted || st.closed || typeof window === 'undefined' || typeof window.showSaveFilePicker !== 'function') return;
    if (st.mode === 'disk' && st.writable) return;
    if ((st.mode === 'opfs' && st.nextWriteIndex > 0) || (st.mode === 'opfs_worker' && st.writtenSet && st.writtenSet.size > 0)) {
      appendMsg('sys', 'OPFS zero-RAM disk streaming is already active for this transfer.');
      return;
    }
    const handle = await window.showSaveFilePicker({ suggestedName: st.name });
    const newWritable = await handle.createWritable();
    if (st.mode === 'opfs' && st.writable) {
      try { await st.writable.abort(); } catch (_e) {}
      await cleanupOpfsFile(st);
      st.opfsHandle = null;
    } else if (st.mode === 'opfs_worker' && st.opfsWorker) {
      await cleanupOpfsFile(st);
    }
    const wasAwaitingDisk = st.mode === 'awaiting_disk';
    st.writable = newWritable;
    st.mode = 'disk';
    if (st.chunks) {
      for (let i = 0; i < st.chunks.length; i++) {
        if (st.chunks[i]) {
          st.buffered.set(i, st.chunks[i]);
          st.chunks[i] = null;
        }
      }
      st.chunks = null;
    }
    if (wasAwaitingDisk && canSendControlToRoom(client)) {
      client.sendEncrypted({ type: 'file_backpressure', transferId: st.transferId, paused: false }).catch(() => {});
    }
    st.writeQueue = st.writeQueue.then(() => flushDiskStream(st));
    await st.writeQueue;
    if (st.endReceived && !st.closed && !st.aborted && st.receivedSet.size < st.totalChunks) {
      requestMissingChunks(st);
    } else {
      resetStallTimer(st);
    }
  }

  function enqueueOpfsWorkerChunkWrite(st, chunkIndex, chunkBytesArr) {
    const offset = chunkIndex * st.chunkBytes;
    if (offset + chunkBytesArr.length > st.size) {
      st.writeQueue = st.writeQueue.then(() =>
        abortIncomingTransfer(st, `Chunk #${chunkIndex} exceeds declared size for ${st.name} — transfer aborted!`)
      );
      return st.writeQueue;
    }
    st.writeQueue = st.writeQueue.then(async () => {
      if (st.aborted || st.closed || !st.opfsWorker) return;
      try {
        await st.opfsWorker.write(offset, chunkBytesArr);
        st.writtenSet.add(chunkIndex);
        let advanced = false;
        while (st.writtenSet.has(st.contiguousAck + 1)) {
          st.contiguousAck += 1;
          advanced = true;
        }
        if (
          st.contiguousAck > st.lastAckedSent &&
          canSendControlToRoom(client) &&
          (st.contiguousAck - st.lastAckedSent >= ACK_CADENCE_CHUNKS || st.writtenSet.size === st.totalChunks)
        ) {
          st.lastAckedSent = st.contiguousAck;
          client.sendEncrypted({ type: 'file_ack', transferId: st.transferId, index: st.contiguousAck }).catch(() => {});
        }
        if (st.writtenSet.size === st.totalChunks && !st.closed && !st.aborted) {
          await finalizeOpfsWorkerTransfer(st);
        }
      } catch (err) {
        await abortIncomingTransfer(
          st,
          `OPFS disk write failed for ${st.name}: ${err && err.message ? err.message : String(err)}`
        );
      }
    });
    return st.writeQueue;
  }

  async function handleIncomingFileChunk(meta, bytes) {
    const st = incomingFiles.get(meta.transferId);
    if (!st || st.aborted || st.closed) return;
    if (!Number.isInteger(meta.index) || meta.index < 0 || meta.index >= st.totalChunks) return;

    // Incremental per-chunk SHA-256 verification before writing or transferring ownership to worker
    if (meta.chunkSha256) {
      const gotChunkHash = await sha256Hex(bytes);
      if (gotChunkHash !== meta.chunkSha256) {
        await abortIncomingTransfer(
          st,
          `Chunk #${meta.index} SHA-256 mismatch for ${st.name} — transfer aborted!`
        );
        return;
      }
    }

    // Deduplicate retransmitted chunks so receivedSet.size is exact
    if (st.receivedSet.has(meta.index)) {
      resetStallTimer(st);
      return;
    }
    st.receivedSet.add(meta.index);
    st.received = st.receivedSet.size;
    st.receivedBytes += bytes.length;
    resetStallTimer(st);

    const progEl = $(st.progId);
    if (progEl) {
      const modeLabel = st.mode === 'disk'
        ? 'streaming to disk'
        : (st.mode === 'opfs'
          ? 'OPFS zero-RAM disk'
          : (st.mode === 'opfs_worker'
            ? 'OPFS Worker zero-RAM disk'
            : (st.mode === 'awaiting_disk' ? 'paused — click Save Directly to Disk' : '')));
      progEl.innerHTML = renderProgressHtml({
        direction: 'Receiving',
        name: st.name,
        doneChunks: st.received,
        totalChunks: st.totalChunks,
        doneBytes: st.receivedBytes,
        totalBytes: st.size,
        startedAt: st.startedAt,
        extraNote: modeLabel,
      });
    }

    if (st.opfsPending) {
      st.buffered.set(meta.index, bytes);
      return;
    }

    if (st.mode === 'opfs_worker') {
      await enqueueOpfsWorkerChunkWrite(st, meta.index, bytes);
    } else if (st.mode === 'disk' || st.mode === 'opfs') {
      st.buffered.set(meta.index, bytes);
      st.writeQueue = st.writeQueue.then(() => flushDiskStream(st));
      await st.writeQueue;
    } else if (st.mode === 'awaiting_disk') {
      // Buffer initial flow-control window while waiting for user to click Save Directly to Disk
      st.buffered.set(meta.index, bytes);
    } else {
      st.chunks[meta.index] = bytes;
      while (st.receivedSet.has(st.contiguousAck + 1)) {
        st.contiguousAck += 1;
      }
      if (
        canSendControlToRoom(client) &&
        st.contiguousAck > st.lastAckedSent &&
        (st.contiguousAck - st.lastAckedSent >= ACK_CADENCE_CHUNKS || st.received === st.totalChunks)
      ) {
        st.lastAckedSent = st.contiguousAck;
        client.sendEncrypted({ type: 'file_ack', transferId: meta.transferId, index: st.contiguousAck }).catch(() => {});
      }
      if (st.receivedSet.size === st.totalChunks) {
        await finalizeBlobTransfer(st);
      }
    }
  }

  // ---- Broadcast Security Alert, Unmute Overlay & Viewer UI ----

  function showSecurityAlert(message) {
    const text = String(message || 'Security alert: Broadcaster identity verification failed — stream blocked!');
    const banner = $('security-alert-banner');
    const bannerText = $('security-alert-text');
    if (banner && bannerText) {
      bannerText.textContent = '🚨 SECURITY ALERT: ' + text;
      banner.classList.remove('hidden');
    }
    const pill = $('crypto-pill');
    if (pill) {
      pill.textContent = '🚨 SECURITY ALERT · Broadcaster Pin Mismatch';
      pill.classList.remove('ok');
      pill.classList.add('err');
    }
    showUnmuteOverlay(false);
    const remoteVid = $('remote-video');
    if (remoteVid && typeof remoteVid.pause === 'function') {
      try { remoteVid.pause(); } catch (_e) {}
    }
    appendMsg('sys', `<span style="color:var(--err);font-weight:700;">🚨 SECURITY ALERT: ${esc(text)}</span>`);
  }

  function clearSecurityAlert() {
    const banner = $('security-alert-banner');
    const bannerText = $('security-alert-text');
    if (banner) banner.classList.add('hidden');
    if (bannerText) bannerText.textContent = '';
    const pill = $('crypto-pill');
    if (pill) pill.classList.remove('err');
  }

  function updateBroadcasterPinBadge(pinHex) {
    const badge = $('broadcaster-pin-badge');
    if (!badge) return;
    if (pinHex) {
      badge.textContent = 'Pin: ' + pinHex;
      badge.classList.remove('hidden');
    } else {
      badge.textContent = '';
      badge.classList.add('hidden');
    }
  }

  function showUnmuteOverlay(visible) {
    const overlay = $('live-unmute-overlay');
    if (!overlay) return;
    if (visible) overlay.classList.remove('hidden');
    else overlay.classList.add('hidden');
    syncViewerAudioButton();
  }

  function syncViewerAudioButton() {
    const btn = $('viewer-unmute-btn');
    const vid = $('remote-video');
    if (!btn || !vid) return;
    const isMuted = Boolean(vid.muted) || (typeof vid.volume === 'number' && vid.volume === 0);
    btn.textContent = isMuted ? '🔇 Unmute Audio' : '🔊 Mute Audio';
  }

  function unmuteRemoteVideo() {
    const vid = $('remote-video');
    if (vid) {
      vid.muted = false;
      if (typeof vid.volume === 'number' && vid.volume === 0) {
        vid.volume = 1;
      }
      if (typeof vid.play === 'function') {
        vid.play().catch(() => {});
      }
    }
    showUnmuteOverlay(false);
    syncViewerAudioButton();
  }

  function updateLiveUi(stats) {
    const badge = $('live-badge');
    const stage = $('live-stage');
    const localVid = $('local-video');
    const stopBtn = $('live-stop-btn');
    const muteBtn = $('live-mute-btn');
    if (!badge) return;

    const viewerReadOnly = isBroadcastViewerClient(client);
    const epochNum = (stats && Number.isInteger(stats.epoch) ? stats.epoch : 0) + 1;
    const kbpsStr = Number((stats && stats.kbps) || 0).toLocaleString();
    const codecTag = (stats && stats.codecFamily && stats.codecFamily !== 'UNKNOWN')
      ? ` · ${stats.codecFamily}`
      : '';
    const isLive = stats && (stats.state === 'broadcasting' || stats.state === 'watching');

    if (isLive) {
      if (stage) stage.classList.remove('hidden');
      badge.classList.add('active');
      const roleTag = stats.state === 'broadcasting' ? 'LIVE' : 'WATCHING';
      badge.textContent = `🔴 ${roleTag}${codecTag} · PQ-E2EE · Epoch #${epochNum} · ${kbpsStr} kbps`;
      if (stopBtn) {
        if (viewerReadOnly) stopBtn.classList.add('hidden');
        else stopBtn.classList.remove('hidden');
      }
      if (muteBtn) {
        if (!viewerReadOnly && stats.state === 'broadcasting') {
          muteBtn.classList.remove('hidden');
          muteBtn.textContent = stats.muted ? '🔊 Unmute' : '🔇 Mute';
        } else {
          muteBtn.classList.add('hidden');
        }
      }
      if (localVid) {
        if (!viewerReadOnly && stats.state === 'broadcasting' && stats.mode !== 'audio') {
          localVid.classList.remove('hidden');
        } else {
          localVid.classList.add('hidden');
        }
      }
    } else {
      badge.classList.remove('active');
      badge.textContent = `⚪ STANDBY · PQ-E2EE · Epoch #${epochNum} · 0 kbps`;
      if (stopBtn) stopBtn.classList.add('hidden');
      if (muteBtn) muteBtn.classList.add('hidden');
      if (localVid) localVid.classList.add('hidden');
    }
    syncViewerAudioButton();
  }

  function initLivestream(roomClient, { expectedBroadcasterPin = '' } = {}) {
    if (livestream) {
      livestream.stop().catch(() => {});
      livestream = null;
    }
    if (typeof QVeilLivestream === 'undefined') return null;
    livestream = new QVeilLivestream.QVeilLivestreamController({
      roomClient,
      localVideoEl: $('local-video'),
      remoteVideoEl: $('remote-video'),
      enableFec: Boolean($('live-fec-toggle') && $('live-fec-toggle').checked),
      // Keep broadcast HTTP/SSE universal for mixed Chrome + Safari/iOS viewers until subscriber WebTransport RX is enabled.
      enableWebTransportUpgrade: false,
      webTransportDiscoveryUrl: 'https://vpn.tsotchke.net/v1/uft/relays',
      expectedBroadcasterPin: expectedBroadcasterPin || '',
      onAutoplayMuted() {
        showUnmuteOverlay(true);
      },
      onSecurityError(err) {
        const msg = typeof err === 'string'
          ? err
          : (err && err.message ? err.message : 'Broadcaster identity pin mismatch — stream blocked');
        showSecurityAlert(msg);
      },
      onStats: updateLiveUi,
      onEvent(ev) {
        if (!ev) return;
        if (ev.type === 'autoplay_muted') {
          showUnmuteOverlay(true);
        } else if (ev.type === 'security_error') {
          showSecurityAlert(ev.message || 'Broadcaster identity pin mismatch — stream blocked');
        } else if (ev.type === 'started') {
          if (activeBroadcastMeta && roomClient && roomClient.mode === 'broadcast' && roomClient.role === 'initiator') {
            const updatedPin = (typeof ev.broadcasterPinHex === 'string' && ev.broadcasterPinHex.trim())
              ? ev.broadcasterPinHex.trim().toLowerCase()
              : resolveBroadcasterPinHex(roomClient, null, livestream);
            if (updatedPin && updatedPin !== activeBroadcastMeta.broadcasterPinHex) {
              activeBroadcastMeta.broadcasterPinHex = updatedPin;
              const refreshedLink = buildBroadcastInviteUrl(activeBroadcastMeta);
              if ($('broadcast-invite-link')) $('broadcast-invite-link').textContent = refreshedLink;
              if ($('invite-link')) $('invite-link').textContent = refreshedLink;
              updateBroadcasterPinBadge(updatedPin);
            }
          }
          const codecNote = ev.codecFamily && ev.codecFamily !== 'UNKNOWN' ? ` · ${esc(ev.codecFamily)}` : '';
          appendMsg('sys', `🔴 Started PQ-E2EE livestream (${esc(ev.mode)}${codecNote} · Epoch #${(ev.epoch || 0) + 1})`);
        } else if (ev.type === 'watching') {
          if ($('live-stage')) $('live-stage').classList.remove('hidden');
          appendMsg('sys', `🔴 Peer started PQ-E2EE livestream (${esc(ev.mode)} · Epoch #${(ev.epoch || 0) + 1})`);
        } else if (ev.type === 'ratchet' || ev.type === 'rx_ratchet') {
          appendMsg('sys', `🔄 ${esc(ev.message || 'PQ media key ratcheted')}`);
        } else if (ev.type === 'remote_stopped' || ev.type === 'stopped') {
          showUnmuteOverlay(false);
          if (ev.type === 'remote_stopped') {
            appendMsg('sys', '⏹️ Peer stopped the PQ-E2EE livestream.');
          }
        } else if (ev.type === 'error' && ev.message) {
          appendMsg('sys', `<span style="color:var(--err);">Livestream error: ${esc(ev.message)}</span>`);
        }
      },
    });
    updateLiveUi({ state: 'idle', epoch: 0, kbps: 0 });
    return livestream;
  }

  function setViewerReadOnlyUi(isReadOnly) {
    const hideIds = [
      'go-live-btn',
      'live-tx-controls',
      'live-cam-btn',
      'live-screen-btn',
      'live-audio-btn',
      'live-quality-select',
      'live-codec-select',
      'live-privacy-select',
      'live-fec-label',
      'live-ratchet-btn',
      'live-mute-btn',
      'live-stop-btn',
      'chat-compose-row',
      'chat-input',
      'send-btn',
      'file-dropzone',
    ];
    const disableIds = [
      'live-cam-btn',
      'live-screen-btn',
      'live-audio-btn',
      'live-quality-select',
      'live-codec-select',
      'live-privacy-select',
      'live-fec-toggle',
      'live-ratchet-btn',
      'live-mute-btn',
      'live-stop-btn',
      'chat-input',
      'send-btn',
      'file-input',
    ];
    for (const id of hideIds) {
      const el = $(id);
      if (!el) continue;
      if (isReadOnly) el.classList.add('hidden');
      else el.classList.remove('hidden');
    }
    for (const id of disableIds) {
      const el = $(id);
      if (el) el.disabled = Boolean(isReadOnly);
    }
    const viewerBar = $('live-viewer-controls');
    if (viewerBar) {
      if (isReadOnly) viewerBar.classList.remove('hidden');
      else viewerBar.classList.add('hidden');
    }
    const roomTitle = $('room-title');
    if (roomTitle) {
      roomTitle.textContent = isReadOnly
        ? '1:N Post-Quantum Broadcast (Viewer)'
        : 'E2E Post-Quantum Channel Active';
    }
    const burnBtn = $('burn-btn');
    if (burnBtn) {
      burnBtn.textContent = isReadOnly ? 'Leave Broadcast' : 'Burn Room & Erase Keys';
    }
  }

  function updateDropzoneLabel(isBroadcastInitiator) {
    const label = $('file-dropzone-label');
    if (!label) return;
    label.textContent = isBroadcastInitiator ? BROADCAST_DROPZONE_TEXT : DEFAULT_DROPZONE_TEXT;
  }

  function drainOutgoingNacks(out, msg = null) {
    if (!out || out.expired || out.completed || out.isBroadcast || !client || client.state !== 'connected') {
      return Promise.resolve({ sent: [], deferred: [], paused: false });
    }
    return enqueueAndDrainFileNack(
      out,
      msg || { missing: [] },
      async (idx) => {
        const offset = idx * out.chunkBytes;
        const end = Math.min(out.file.size, offset + out.chunkBytes);
        const slice = new Uint8Array(await out.file.slice(offset, end).arrayBuffer());
        const chunkSha256 = await sha256Hex(slice);
        await client.sendBinaryEncrypted(
          { type: 'file_chunk', transferId: out.transferId, index: idx, chunkSha256 },
          slice
        );
      },
      async () => {
        await client.sendEncrypted({
          type: 'file_end',
          transferId: out.transferId,
          totalChunks: out.totalChunks,
        });
      }
    );
  }

  async function startRoom(roomId, role, { pairingPin = '', expectedInitiatorKeyHash = '', mode = 'p2p', broadcastKeyHex = '' } = {}) {
    try {
      clearRoomTimers();
      clearSecurityAlert();
      showUnmuteOverlay(false);
      activeBroadcastMeta = null;
      if ($('wait-status')) $('wait-status').textContent = 'Loading post-quantum cryptography (Moonlab WASM)…';
      if ($('bot-shield-status')) $('bot-shield-status').textContent = 'Loading post-quantum cryptography & checking room…';
      await ensurePqc();
      if (client) client.stop();
      const createdAt = Date.now();
      const ttlMs = 10 * 60 * 1000;
      const expectedBroadcasterPin = (mode === 'broadcast' && role === 'responder' && expectedInitiatorKeyHash)
        ? expectedInitiatorKeyHash.trim().toLowerCase()
        : '';

      client = new QVeilLiveRoom.QVeilRoomClient({
        baseUrl: '',
        roomId,
        role,
        mode,
        broadcastKeyHex,
        pqc,
        pairingPin,
        expectedInitiatorKeyHash,
        onStatus(st) {
          if (st.state === 'connected') {
            clearRoomTimers();
            clearSecurityAlert();
            $('view-start').classList.add('hidden');
            $('view-room').classList.remove('hidden');
            $('sas-code').textContent = st.sas;
            if ($('pin-badge')) {
              if (st.pinBound) $('pin-badge').classList.remove('hidden');
              else $('pin-badge').classList.add('hidden');
            }
            initLivestream(client, { expectedBroadcasterPin });
            if (st.mode === 'broadcast') {
              if ($('live-stage')) $('live-stage').classList.remove('hidden');
              if (role === 'initiator') {
                setViewerReadOnlyUi(false);
                updateDropzoneLabel(true);
                const bk = st.broadcastKeyHex || (client && client.broadcastKeyHex) || '';
                const broadcasterPinHex = resolveBroadcasterPinHex(client, st, livestream);
                activeBroadcastMeta = {
                  origin: location.origin,
                  roomId,
                  broadcastKeyHex: bk,
                  broadcasterPinHex,
                  pairingPin,
                };
                const viewerLink = buildBroadcastInviteUrl(activeBroadcastMeta);
                if ($('broadcast-invite-link')) $('broadcast-invite-link').textContent = viewerLink;
                if ($('invite-link')) $('invite-link').textContent = viewerLink;
                if ($('broadcast-invite-box')) $('broadcast-invite-box').classList.remove('hidden');
                if ($('broadcast-pin-note')) {
                  if (pairingPin) {
                    if ($('broadcast-pin-val')) $('broadcast-pin-val').textContent = pairingPin;
                    $('broadcast-pin-note').classList.remove('hidden');
                  } else {
                    $('broadcast-pin-note').classList.add('hidden');
                  }
                }
                updateBroadcasterPinBadge(broadcasterPinHex);
                $('crypto-pill').textContent = '1:N BROADCAST ROOM · SAS ' + st.sas;
                if (livestream) {
                  livestream.announceCapabilities().catch(() => {});
                }
                appendMsg(
                  'sys',
                  `1:N Broadcast Room ready (HKDF-SHA3-256${st.pinBound ? ' + Pairing PIN' : ''}${broadcasterPinHex ? ' · Broadcaster Pin ' + esc(broadcasterPinHex) : ''}, up to 64 read-only viewers). Share the viewer link above and click Stream Camera, Share Screen, or Audio Live.`
                );
              } else {
                setViewerReadOnlyUi(true);
                updateDropzoneLabel(false);
                if ($('broadcast-invite-box')) $('broadcast-invite-box').classList.add('hidden');
                updateBroadcasterPinBadge(expectedBroadcasterPin);
                $('crypto-pill').textContent = '1:N BROADCAST VIEWER (READ-ONLY) · SAS ' + st.sas;
                appendMsg(
                  'sys',
                  `Joined 1:N Broadcast Room as a read-only viewer (HKDF-SHA3-256${st.pinBound ? ' + Pairing PIN' : ''}${expectedBroadcasterPin ? ' · Pinned to ' + esc(expectedBroadcasterPin) : ''}). Waiting for broadcaster PQ-E2EE stream…`
                );
              }
            } else {
              setViewerReadOnlyUi(false);
              updateDropzoneLabel(false);
              updateBroadcasterPinBadge('');
              if ($('broadcast-invite-box')) $('broadcast-invite-box').classList.add('hidden');
              $('crypto-pill').textContent = 'E2E PQ CONNECTED · SAS ' + st.sas;
              if (livestream) {
                livestream.announceCapabilities().catch(() => {});
              }
              appendMsg(
                'sys',
                `Quantum-safe mutual handshake complete (X25519 + ML-KEM-1024 + HQC-256 + ML-DSA-87 + Ed25519${st.pinBound ? ' + Pairing PIN' : ''}). Room locked to 2 authorized peers.`
              );
            }
          } else if (st.state === 'p2p_upgraded') {
            $('crypto-pill').textContent = 'E2E PQ CONNECTED · SAS ' + (st.sas || (client && client.sas) || '') + ' · ⚡ P2P Direct';
            appendMsg('sys', '<strong>⚡ Direct P2P WebRTC Active</strong> — PQ AES-256-GCM encrypted chunks now flow directly peer-to-peer.');
          } else if (st.state === 'error') {
            clearRoomTimers();
            const errMsg = humanizeError(st.error);
            if ($('wait-status')) $('wait-status').textContent = errMsg;
            if ($('bot-shield-status')) $('bot-shield-status').textContent = errMsg;
            $('crypto-pill').textContent = errMsg;
            if (!$('view-room').classList.contains('hidden')) {
              appendMsg('sys', `<span style="color:var(--err);">${esc(errMsg)}</span>`);
            }
          } else {
            const label = humanizeState(st.state, role);
            if (st.state === 'awaiting_hs2' && !roomExpiryTimer) {
              const updateTimer = () => {
                const remSec = Math.ceil((createdAt + ttlMs - Date.now()) / 1000);
                if (remSec <= 0) {
                  clearRoomTimers();
                  if (client && client.state !== 'connected') client.stop();
                  const expMsg = 'Room expired (10-minute RAM-only limit). Click Create Quantum-Safe Room for a fresh link.';
                  if ($('wait-status')) $('wait-status').textContent = expMsg;
                  $('crypto-pill').textContent = 'Room Expired';
                  return;
                }
                if ($('wait-status')) {
                  $('wait-status').textContent = `${label} · Expires in ${formatCountdown(remSec)}`;
                }
              };
              updateTimer();
              roomExpiryTimer = setInterval(updateTimer, 1000);
            } else {
              if ($('wait-status')) $('wait-status').textContent = label;
              if ($('bot-shield-status')) $('bot-shield-status').textContent = label;
            }
            if (st.state === 'awaiting_hs1' && !hs1WarnTimer) {
              hs1WarnTimer = setTimeout(() => {
                if (client && client.state === 'awaiting_hs1') {
                  const notFoundMsg = 'Room not found or expired (rooms live in RAM for 10 minutes). Ask the sender for a fresh link and to keep their tab open.';
                  if ($('bot-shield-status')) $('bot-shield-status').textContent = notFoundMsg;
                  if ($('wait-status')) $('wait-status').textContent = notFoundMsg;
                }
              }, 5000);
            }
          }
        },
        onPeerJoined() {
          // Room is now strictly locked to this authenticated peer
        },
        async onBinaryMessage(meta, payloadBytes) {
          if (meta && meta.type === 'file_chunk') {
            await handleIncomingFileChunk(meta, payloadBytes);
          } else if (meta && meta.type === 'live_media') {
            if (!livestream && client) initLivestream(client, { expectedBroadcasterPin });
            if (livestream) {
              try {
                await livestream.handleBinaryMessage(meta, payloadBytes);
              } catch (err) {
                appendMsg('sys', `<span style="color:var(--err);">Live PQ frame rejected (fail-closed): ${esc(err && err.message ? err.message : String(err))}</span>`);
              }
            }
          }
        },
        async onMessage(msg) {
          if (msg.type === 'live_caps' || msg.type === 'live_start' || msg.type === 'broadcast_announce' || msg.type === 'live_stop' || msg.type === 'live_ratchet') {
            if (!livestream && client) initLivestream(client, { expectedBroadcasterPin });
            if (livestream) await livestream.handleControlMessage(msg);
          } else if (msg.type === 'chat') {
            appendMsg('peer', esc(msg.text));
          } else if (msg.type === 'file_backpressure') {
            const out = outgoingFiles.get(msg.transferId);
            if (!out || out.expired || out.completed) return;
            touchOutgoingTransfer(out);
            out.backpressurePaused = Boolean(msg.paused);
            if (!out.backpressurePaused) {
              const waiters = out.ackWaiters.splice(0);
              for (const fn of waiters) fn();
              if (out.pendingNackSet.size > 0) {
                await drainOutgoingNacks(out);
              }
            }
          } else if (msg.type === 'file_ack') {
            const out = outgoingFiles.get(msg.transferId);
            if (out && !out.expired && !out.completed && Number.isInteger(msg.index)) {
              touchOutgoingTransfer(out);
              if (msg.index > out.ackedUpTo) {
                out.ackedUpTo = msg.index;
                out.backpressurePaused = false;
                for (const idx of Array.from(out.pendingNackSet)) {
                  if (idx <= out.ackedUpTo) out.pendingNackSet.delete(idx);
                }
              }
              const waiters = out.ackWaiters.splice(0);
              for (const fn of waiters) fn();
              if (out.pendingNackSet.size > 0 && !out.backpressurePaused) {
                drainOutgoingNacks(out).catch(() => {});
              }
            }
            const waiter = pendingAcks.get(msg.transferId + ':' + msg.index);
            if (waiter) {
              pendingAcks.delete(msg.transferId + ':' + msg.index);
              waiter();
            }
          } else if (msg.type === 'file_nack') {
            const out = outgoingFiles.get(msg.transferId);
            if (!out || out.expired || out.completed || !Array.isArray(msg.missing) || msg.missing.length === 0) return;
            await drainOutgoingNacks(out, msg);
          } else if (msg.type === 'file_complete') {
            const out = outgoingFiles.get(msg.transferId);
            if (out) {
              out.completed = true;
              if (out.cleanupTimer) {
                clearTimeout(out.cleanupTimer);
                out.cleanupTimer = null;
              }
              outgoingFiles.delete(msg.transferId);
              if (out.doneResolve) out.doneResolve();
              appendMsg('sys', `Peer verified &amp; saved 100% of ${esc(out.file.name)}`);
            }
          } else if (msg.type === 'file_end') {
            const st = incomingFiles.get(msg.transferId);
            if (!st || st.aborted || st.closed) return;
            st.endReceived = true;
            if (st.receivedSet.size < st.totalChunks && st.mode !== 'awaiting_disk' && !st.opfsPending) {
              requestMissingChunks(st);
            }
          } else if (msg.type === 'file_start') {
            if (!msg.transferId || typeof msg.transferId !== 'string') {
              appendMsg('sys', `<span style="color:var(--err);">Rejected invalid file_start metadata for ${esc(msg.name || 'unknown')}.</span>`);
              return;
            }
            if (incomingFiles.has(msg.transferId)) {
              appendMsg('sys', `<span style="color:var(--err);">Ignored duplicate file_start for transfer ${esc(msg.transferId)}.</span>`);
              return;
            }
            const chunkBytes = Number.isInteger(msg.chunkBytes) && msg.chunkBytes > 0 ? msg.chunkBytes : FILE_CHUNK_BYTES;
            if (
              typeof msg.size !== 'number' ||
              !Number.isFinite(msg.size) ||
              msg.size <= 0 ||
              msg.size > MAX_FILE_BYTES ||
              !Number.isInteger(msg.totalChunks) ||
              msg.totalChunks !== Math.ceil(msg.size / chunkBytes)
            ) {
              appendMsg('sys', `<span style="color:var(--err);">Rejected invalid file_start metadata for ${esc(msg.name || 'unknown')}.</span>`);
              return;
            }
            const progId = 'rx-' + msg.transferId;
            const diskBtnId = 'disk-' + msg.transferId;
            const canDisk = typeof window !== 'undefined' && typeof window.showSaveFilePicker === 'function';
            const hasOpfsDirectory = typeof navigator !== 'undefined' &&
              Boolean(navigator.storage) &&
              typeof navigator.storage.getDirectory === 'function';
            const hasWorker = typeof Worker === 'function';
            const plan = selectIncomingStoragePlan({
              size: msg.size,
              canShowSaveFilePicker: canDisk,
              hasOpfsDirectory,
              hasWorker,
              isBroadcastViewer: isBroadcastViewerClient(client),
            });
            const mode = plan.initialMode === 'opfs_pending' ? 'blob' : plan.initialMode;
            const st = {
              transferId: msg.transferId,
              name: msg.name,
              mime: msg.mime || 'application/octet-stream',
              size: msg.size,
              sha256: msg.sha256 || null,
              chunkBytes,
              totalChunks: msg.totalChunks,
              mode,
              chunks: (mode === 'blob' && !plan.tryOpfs) ? new Array(msg.totalChunks) : null,
              buffered: new Map(),
              receivedSet: new Set(),
              writtenSet: new Set(),
              contiguousAck: -1,
              lastAckedSent: -1,
              writable: null,
              opfsRoot: null,
              opfsFileName: null,
              opfsHandle: null,
              opfsWorker: null,
              opfsPending: plan.tryOpfs,
              endReceived: false,
              nextWriteIndex: 0,
              writeQueue: Promise.resolve(),
              received: 0,
              receivedBytes: 0,
              startedAt: Date.now(),
              wakeLockHeld: true,
              stallTimer: null,
              aborted: false,
              closed: false,
              progId,
            };
            incomingFiles.set(msg.transferId, st);
            acquireWakeLock().catch(() => {});
            resetStallTimer(st);

            if (st.mode === 'awaiting_disk' && canSendControlToRoom(client)) {
              client.sendEncrypted({
                type: 'file_backpressure',
                transferId: st.transferId,
                paused: true,
                reason: 'awaiting_disk',
              }).catch(() => {});
            }

            if (plan.ramFallbackNotice) {
              appendMsg(
                'sys',
                `Notice: OPFS disk storage is unavailable (e.g., Private Browsing quota 0) — receiving ${esc(msg.name)} (${formatSize(msg.size)}) in browser RAM.`
              );
            }

            const diskBtnHtml = canDisk
              ? ` <button id="${esc(diskBtnId)}" class="primary" type="button" style="padding:5px 10px;font-size:12px;margin-top:6px;">Save Directly to Disk</button>`
              : '';
            appendMsg(
              'sys',
              `<span id="${esc(progId)}">${renderProgressHtml({
                direction: 'Receiving',
                name: msg.name,
                doneChunks: 0,
                totalChunks: msg.totalChunks,
                doneBytes: 0,
                totalBytes: msg.size,
                startedAt: st.startedAt,
                extraNote: plan.tryOpfs
                  ? 'initializing OPFS zero-RAM disk stream…'
                  : (st.mode === 'awaiting_disk' ? 'click Save Directly to Disk to stream' : ''),
              })}</span>${diskBtnHtml}`
            );
            if (canDisk) {
              const btn = $(diskBtnId);
              if (btn) {
                btn.addEventListener('click', async () => {
                  try {
                    btn.disabled = true;
                    btn.textContent = 'Streaming to Disk...';
                    await enableDiskStream(st);
                  } catch (e) {
                    btn.disabled = false;
                    btn.textContent = 'Save Directly to Disk';
                    appendMsg('sys', `<span style="color:var(--err);">Disk picker cancelled: ${esc(e && e.message ? e.message : String(e))}</span>`);
                  }
                });
              }
            }
            if (plan.tryOpfs) {
              const opfs = await openOpfsWithFallback(msg.transferId, msg.size);
              st.opfsPending = false;
              if (opfs && !st.aborted && !st.closed && st.mode !== 'disk') {
                if (opfs.mode === 'opfs_worker') {
                  st.mode = 'opfs_worker';
                  st.opfsWorker = opfs;
                  st.opfsFileName = opfs.fileName;
                  const bufferedEntries = Array.from(st.buffered.entries()).sort((a, b) => a[0] - b[0]);
                  st.buffered.clear();
                  for (const [idx, buf] of bufferedEntries) {
                    enqueueOpfsWorkerChunkWrite(st, idx, buf);
                  }
                  await st.writeQueue;
                } else {
                  st.mode = 'opfs';
                  st.opfsRoot = opfs.root;
                  st.opfsFileName = opfs.fileName;
                  st.opfsHandle = opfs.handle;
                  st.writable = opfs.writable;
                  st.writeQueue = st.writeQueue.then(() => flushDiskStream(st));
                  await st.writeQueue;
                }
              } else {
                if (opfs) {
                  if (opfs.mode === 'opfs_worker') {
                    opfs.abort().catch(() => {});
                  } else if (opfs.writable) {
                    try { await opfs.writable.abort(); } catch (_e) {}
                    if (opfs.root && opfs.fileName) {
                      opfs.root.removeEntry(opfs.fileName).catch(() => {});
                    }
                  }
                }
                if (!st.aborted && !st.closed && st.mode !== 'disk') {
                  if (canDisk && !isBroadcastViewerClient(client) && msg.size > LARGE_FILE_DISK_THRESHOLD) {
                    st.mode = 'awaiting_disk';
                    if (canSendControlToRoom(client)) {
                      client.sendEncrypted({
                        type: 'file_backpressure',
                        transferId: st.transferId,
                        paused: true,
                        reason: 'awaiting_disk',
                      }).catch(() => {});
                    }
                  } else {
                    st.mode = 'blob';
                    st.chunks = new Array(st.totalChunks);
                    for (const [idx, buf] of st.buffered.entries()) {
                      st.chunks[idx] = buf;
                    }
                    st.buffered.clear();
                    appendMsg(
                      'sys',
                      `Notice: OPFS disk storage unavailable (e.g., Private Browsing quota 0) — falling back to browser RAM for ${esc(st.name)} (${formatSize(st.size)}).`
                    );
                    while (st.receivedSet.has(st.contiguousAck + 1)) {
                      st.contiguousAck += 1;
                    }
                    if (canSendControlToRoom(client) && st.contiguousAck > st.lastAckedSent) {
                      st.lastAckedSent = st.contiguousAck;
                      client.sendEncrypted({ type: 'file_ack', transferId: st.transferId, index: st.contiguousAck }).catch(() => {});
                    }
                    if (st.receivedSet.size === st.totalChunks && !st.closed) {
                      await finalizeBlobTransfer(st);
                    }
                  }
                }
              }
              if (st.endReceived && !st.closed && !st.aborted && st.mode !== 'awaiting_disk' && st.receivedSet.size < st.totalChunks) {
                requestMissingChunks(st);
              }
            }
          } else if (msg.type === 'file_chunk') {
            await handleIncomingFileChunk(msg, b64ToBytes(msg.dataB64));
          }
        },
      });
      await client.start({ pollIntervalMs: 300 });
      return client;
    } catch (err) {
      const msg = 'Handshake error: ' + (err && err.message ? err.message : String(err));
      if ($('wait-status')) $('wait-status').textContent = msg;
      if ($('bot-shield-status')) $('bot-shield-status').textContent = msg;
      if ($('crypto-pill')) $('crypto-pill').textContent = msg;
      console.error('[Q-Veil Drop]', err);
      throw err;
    }
  }

  async function sendChat() {
    const input = $('chat-input');
    if (!input) return;
    const text = input.value.trim();
    if (!text || !client || client.state !== 'connected' || isBroadcastViewerClient(client)) return;
    input.value = '';
    await client.sendEncrypted({ type: 'chat', text });
    appendMsg('me', esc(text));
  }

  async function sendFile(file) {
    if (!file || !client || client.state !== 'connected') return;
    if (isBroadcastViewerClient(client)) return;
    if (file.size === 0) {
      appendMsg('sys', '<span style="color:var(--err);">Cannot send empty 0-byte file.</span>');
      return;
    }
    const isBroadcastSender = client.mode === 'broadcast' && client.role === 'initiator';
    if (isBroadcastSender && file.size > BROADCAST_MAX_FILE_BYTES) {
      appendMsg(
        'sys',
        `<span style="color:var(--err);">1:N Broadcast unidirectional file drop supports up to ${formatSize(BROADCAST_MAX_FILE_BYTES)} per file (read-only viewers cannot send ACKs). Use a 2-party room for files up to 50 GB.</span>`
      );
      return;
    }
    if (file.size > MAX_FILE_BYTES) {
      appendMsg('sys', 'File exceeds 50 GB encrypted streaming limit.');
      return;
    }
    const transferId = randomRoomId();
    const progId = 'tx-' + transferId;
    const totalChunks = Math.max(1, Math.ceil(file.size / FILE_CHUNK_BYTES));
    const startedAt = Date.now();
    appendMsg(
      'sys',
      `<span id="${esc(progId)}">${renderProgressHtml({
        direction: 'Sending',
        name: file.name,
        doneChunks: 0,
        totalChunks,
        doneBytes: 0,
        totalBytes: file.size,
        startedAt,
        extraNote: isBroadcastSender ? 'unidirectional broadcast' : '',
      })}</span>`
    );

    let doneResolve = null;
    const out = createOutgoingTransfer({
      file,
      transferId,
      totalChunks,
      chunkBytes: FILE_CHUNK_BYTES,
      now: startedAt,
      ttlMs: OUTGOING_TTL_MS,
      ackWindowChunks: ACK_WINDOW_CHUNKS,
      nackBatchLimit: NACK_BATCH_LIMIT,
      isBroadcast: isBroadcastSender,
    });
    out.doneResolve = () => { if (doneResolve) doneResolve(); };
    outgoingFiles.set(transferId, out);
    if (!isBroadcastSender) {
      scheduleOutgoingExpiry(out, outgoingFiles);
    }

    await acquireWakeLock();
    try {
      await client.sendEncrypted({
        type: 'file_start',
        transferId,
        name: file.name,
        mime: file.type || 'application/octet-stream',
        size: file.size,
        totalChunks,
        chunkBytes: FILE_CHUNK_BYTES,
        integrity: 'per-chunk-sha256',
      });
      touchOutgoingTransfer(out);

      let nextIdx = 0;
      let completedChunks = 0;
      let sentBytes = 0;
      let fatalErr = null;

      const worker = async () => {
        while (!fatalErr) {
          const i = nextIdx++;
          if (i >= totalChunks) return;
          if (!isBroadcastSender) {
            let stallStartedAt = Date.now();
            let lastAcked = out.ackedUpTo;
            while (!fatalErr && i - out.ackedUpTo > ACK_WINDOW_CHUNKS) {
              if (!client || client.state !== 'connected') {
                fatalErr = new Error('Connection lost while waiting for peer ACK.');
                return;
              }
              if (out.expired) {
                fatalErr = new Error('File transfer expired after extended inactivity.');
                return;
              }
              if (!out.backpressurePaused && Date.now() - stallStartedAt >= ACK_STALL_TIMEOUT_MS) {
                fatalErr = new Error('File transfer stalled: peer did not acknowledge chunks within 60s.');
                return;
              }
              await new Promise((resolve) => {
                let done = false;
                const onWake = () => {
                  if (done) return;
                  done = true;
                  clearTimeout(t);
                  const idx = out.ackWaiters.indexOf(onWake);
                  if (idx !== -1) out.ackWaiters.splice(idx, 1);
                  resolve();
                };
                const remaining = out.backpressurePaused
                  ? 4000
                  : Math.max(50, ACK_STALL_TIMEOUT_MS - (Date.now() - stallStartedAt));
                const t = setTimeout(onWake, Math.min(4000, remaining));
                out.ackWaiters.push(onWake);
              });
              if (out.ackedUpTo > lastAcked) {
                lastAcked = out.ackedUpTo;
                stallStartedAt = Date.now();
              } else if (out.backpressurePaused) {
                stallStartedAt = Date.now();
              }
            }
          }
          if (fatalErr) return;
          const offset = i * FILE_CHUNK_BYTES;
          const end = Math.min(file.size, offset + FILE_CHUNK_BYTES);
          const slice = new Uint8Array(await file.slice(offset, end).arrayBuffer());
          const chunkSha256 = await sha256Hex(slice);
          await client.sendBinaryEncrypted(
            { type: 'file_chunk', transferId, index: i, chunkSha256 },
            slice
          );
          if (i > out.highestSent) out.highestSent = i;
          touchOutgoingTransfer(out);
          completedChunks += 1;
          sentBytes += slice.length;
          const progEl = $(progId);
          if (progEl) {
            progEl.innerHTML = renderProgressHtml({
              direction: 'Sending',
              name: file.name,
              doneChunks: completedChunks,
              totalChunks,
              doneBytes: sentBytes,
              totalBytes: file.size,
              startedAt,
              extraNote: isBroadcastSender ? 'unidirectional broadcast' : '',
            });
          }
        }
      };

      const workerCount = Math.min(CONCURRENCY, totalChunks);
      await Promise.all(
        Array.from({ length: workerCount }, () => worker().catch((e) => { if (!fatalErr) fatalErr = e; }))
      );
      if (fatalErr) throw fatalErr;

      out.uploadFinished = true;
      touchOutgoingTransfer(out);
      await client.sendEncrypted({
        type: 'file_end',
        transferId,
        totalChunks,
      });

      const elapsedSec = Math.max(0.05, (Date.now() - startedAt) / 1000);
      const avgMbps = (file.size / (1024 * 1024)) / elapsedSec;
      if (isBroadcastSender) {
        out.completed = true;
        if (out.cleanupTimer) {
          clearTimeout(out.cleanupTimer);
          out.cleanupTimer = null;
        }
        outgoingFiles.delete(transferId);
        appendMsg(
          'me',
          `<strong>Sent Encrypted Broadcast File:</strong> ${esc(file.name)} (${formatSize(file.size)} · ${totalChunks} PQ binary chunks · ${avgMbps.toFixed(avgMbps >= 10 ? 1 : 2)} MB/s · Per-Chunk SHA-256 Verified · unidirectional broadcast)`
        );
      } else {
        appendMsg(
          'me',
          `<strong>Sent Encrypted File:</strong> ${esc(file.name)} (${formatSize(file.size)} · ${totalChunks} PQ binary chunks · ${avgMbps.toFixed(avgMbps >= 10 ? 1 : 2)} MB/s · Per-Chunk SHA-256 Verified · awaiting peer confirmation)`
        );
      }
    } catch (err) {
      if (out.cleanupTimer) {
        clearTimeout(out.cleanupTimer);
        out.cleanupTimer = null;
      }
      outgoingFiles.delete(transferId);
      appendMsg(
        'sys',
        `<span style="color:var(--err);">File transfer failed (${esc(file.name)}): ${esc(err && err.message ? err.message : String(err))}</span>`
      );
    } finally {
      await releaseWakeLock();
    }
  }

  function cleanupAllRoomMediaAndOpfs() {
    for (const timer of burnCleanupTimers) {
      clearTimeout(timer);
    }
    burnCleanupTimers.clear();
    for (const st of incomingFiles.values()) {
      st.aborted = true;
      clearStallTimer(st);
      if (st.writable) { try { st.writable.abort(); } catch (_e) {} }
      cleanupOpfsFile(st).catch(() => {});
    }
    for (const out of outgoingFiles.values()) {
      out.expired = true;
      if (out.cleanupTimer) clearTimeout(out.cleanupTimer);
      const waiters = out.ackWaiters.splice(0);
      for (const fn of waiters) fn();
    }
    incomingFiles.clear();
    outgoingFiles.clear();
    pendingAcks.clear();
    for (const u of burnCleanupUrls) {
      try { URL.revokeObjectURL(u); } catch (_e) {}
    }
    burnCleanupUrls.clear();
    if (burnCleanupOpfs.size > 0) {
      const toRemove = Array.from(burnCleanupOpfs);
      burnCleanupOpfs.clear();
      if (typeof navigator !== 'undefined' && navigator.storage && typeof navigator.storage.getDirectory === 'function') {
        navigator.storage.getDirectory()
          .then((root) => Promise.all(toRemove.map((name) => root.removeEntry(name).catch(() => {}))))
          .catch(() => {});
      }
    }
  }

  async function copyTextFromElement(linkEl, btn, defaultLabel) {
    const text = linkEl ? linkEl.textContent : '';
    if (!text) return;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(text);
        btn.textContent = 'Copied!';
        setTimeout(() => { btn.textContent = defaultLabel; }, 1500);
        return;
      }
      throw new Error('Clipboard API unavailable');
    } catch (_e) {
      let copied = false;
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        copied = document.execCommand('copy');
        document.body.removeChild(ta);
      } catch (_e2) {}
      if (copied) {
        btn.textContent = 'Copied!';
      } else {
        try {
          const range = document.createRange();
          range.selectNodeContents(linkEl);
          const sel = window.getSelection();
          sel.removeAllRanges();
          sel.addRange(range);
        } catch (_e3) {}
        btn.textContent = 'Select & Copy Link Above';
        if ($('wait-status')) {
          $('wait-status').textContent = 'Clipboard blocked by browser — please copy the highlighted invite link manually.';
        }
      }
      setTimeout(() => { btn.textContent = defaultLabel; }, 2500);
    }
  }

  // ---- Browser DOM Wiring ----
  if (typeof document !== 'undefined' && $('gen-pin-btn')) {
    $('gen-pin-btn').addEventListener('click', () => {
      $('create-pin-input').value = generateSixDigitPin();
    });

    $('create-room-btn').addEventListener('click', async () => {
      if (isStartingRoom) return;
      const btn = $('create-room-btn');
      isStartingRoom = true;
      btn.disabled = true;
      const id = randomRoomId();
      const pin = $('create-pin-input').value.trim();
      $('invite-box').classList.remove('hidden');
      $('invite-link').textContent = 'Generating PQ identity & initiator key hash...';
      try {
        const c = await startRoom(id, 'initiator', { pairingPin: pin });
        const ikHash = c.getInitiatorKeyHash() || '';
        const link = `${location.origin}/drop#r=${encodeURIComponent(id)}&ik=${encodeURIComponent(ikHash)}${pin ? '&pin=1' : ''}`;
        $('invite-link').textContent = link;
        if (pin) {
          $('invite-pin-val').textContent = pin;
          $('invite-pin-note').classList.remove('hidden');
        } else {
          $('invite-pin-note').classList.add('hidden');
        }
      } catch (_e) {
      } finally {
        isStartingRoom = false;
        btn.disabled = false;
      }
    });

    if ($('create-broadcast-btn')) {
      $('create-broadcast-btn').addEventListener('click', async () => {
        if (isStartingRoom) return;
        const btn = $('create-broadcast-btn');
        isStartingRoom = true;
        btn.disabled = true;
        const id = randomRoomId();
        const pin = $('create-pin-input').value.trim();
        try {
          await startRoom(id, 'initiator', { pairingPin: pin, mode: 'broadcast' });
        } catch (_e) {
        } finally {
          isStartingRoom = false;
          btn.disabled = false;
        }
      });
    }

    $('copy-link-btn').addEventListener('click', () => {
      copyTextFromElement($('invite-link'), $('copy-link-btn'), 'Copy Invite Link');
    });

    if ($('copy-broadcast-link-btn')) {
      $('copy-broadcast-link-btn').addEventListener('click', () => {
        copyTextFromElement($('broadcast-invite-link'), $('copy-broadcast-link-btn'), 'Copy Viewer Link');
      });
    }

    $('join-room-btn').addEventListener('click', async () => {
      if (isStartingRoom) return;
      const parsed = parseInviteString($('join-room-input').value);
      if (!parsed || !parsed.roomId) return;
      const btn = $('join-room-btn');
      isStartingRoom = true;
      btn.disabled = true;
      const pin = $('join-pin-input').value.trim();
      const usePending = pendingInvite && pendingInvite.roomId === parsed.roomId;
      const mode = parsed.mode === 'broadcast' || (usePending && pendingInvite.mode === 'broadcast') ? 'broadcast' : 'p2p';
      const broadcastKeyHex = parsed.bk || (usePending ? pendingInvite.bk : '');
      try {
        await startRoom(parsed.roomId, 'responder', {
          pairingPin: pin,
          expectedInitiatorKeyHash: parsed.ik || (usePending ? pendingInvite.ik : ''),
          mode,
          broadcastKeyHex,
        });
      } catch (_e) {
      } finally {
        isStartingRoom = false;
        btn.disabled = false;
      }
    });

    $('bot-shield-join-btn').addEventListener('click', async () => {
      if (isStartingRoom) return;
      if (!pendingInvite || !pendingInvite.roomId) return;
      const pin = ($('bot-shield-pin-input').value || $('join-pin-input').value || '').trim();
      if (pendingInvite.pinRequired && !pin) {
        $('bot-shield-status').textContent = 'Please enter the 6-digit Pairing PIN shared by the room creator.';
        $('bot-shield-pin-input').focus();
        return;
      }
      const btn = $('bot-shield-join-btn');
      isStartingRoom = true;
      btn.disabled = true;
      try {
        await startRoom(pendingInvite.roomId, 'responder', {
          pairingPin: pin,
          expectedInitiatorKeyHash: pendingInvite.ik || '',
          mode: pendingInvite.mode || 'p2p',
          broadcastKeyHex: pendingInvite.bk || '',
        });
      } catch (_e) {
      } finally {
        isStartingRoom = false;
        btn.disabled = false;
      }
    });

    $('send-btn').addEventListener('click', sendChat);
    $('chat-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') sendChat(); });

    if ($('go-live-btn')) {
      $('go-live-btn').addEventListener('click', () => {
        if (isBroadcastViewerClient(client)) return;
        if ($('live-stage')) $('live-stage').classList.toggle('hidden');
      });
    }

    async function startLiveMode(mode) {
      if (!client || client.state !== 'connected' || isBroadcastViewerClient(client)) return;
      if (!livestream) initLivestream(client);
      if (!livestream) return;
      if ($('live-stage')) $('live-stage').classList.remove('hidden');
      const quality = ($('live-quality-select') && $('live-quality-select').value) || 'balanced';
      const codec = ($('live-codec-select') && $('live-codec-select').value) || 'auto';
      const privacyTier = ($('live-privacy-select') && $('live-privacy-select').value) || 'stealth';
      const enableFec = Boolean($('live-fec-toggle') && $('live-fec-toggle').checked);
      try {
        await livestream.startBroadcast(mode, { quality, codec, privacyTier, enableFec });
      } catch (err) {
        appendMsg('sys', `<span style="color:var(--err);">Could not start ${esc(mode)} stream: ${esc(err && err.message ? err.message : String(err))}</span>`);
      }
    }

    if ($('live-cam-btn')) $('live-cam-btn').addEventListener('click', () => startLiveMode('camera'));
    if ($('live-screen-btn')) $('live-screen-btn').addEventListener('click', () => startLiveMode('screen'));
    if ($('live-audio-btn')) $('live-audio-btn').addEventListener('click', () => startLiveMode('audio'));
    if ($('live-fec-toggle')) {
      $('live-fec-toggle').addEventListener('change', () => {
        if (livestream) livestream.enableFec = Boolean($('live-fec-toggle').checked);
      });
    }
    if ($('live-ratchet-btn')) {
      $('live-ratchet-btn').addEventListener('click', async () => {
        if (!client || client.state !== 'connected' || isBroadcastViewerClient(client)) return;
        if (!livestream) initLivestream(client);
        if (livestream) {
          try {
            await livestream.ratchetNow();
          } catch (err) {
            appendMsg('sys', `<span style="color:var(--err);">Ratchet failed: ${esc(err && err.message ? err.message : String(err))}</span>`);
          }
        }
      });
    }
    if ($('live-mute-btn')) {
      $('live-mute-btn').addEventListener('click', () => {
        if (isBroadcastViewerClient(client)) return;
        if (livestream) livestream.toggleMute();
      });
    }
    if ($('live-stop-btn')) {
      $('live-stop-btn').addEventListener('click', () => {
        if (isBroadcastViewerClient(client)) return;
        if (livestream) livestream.stop().catch(() => {});
      });
    }

    if ($('live-unmute-overlay')) {
      $('live-unmute-overlay').addEventListener('click', unmuteRemoteVideo);
    }
    if ($('viewer-unmute-btn')) {
      $('viewer-unmute-btn').addEventListener('click', () => {
        const vid = $('remote-video');
        if (!vid) return;
        if (vid.muted || (typeof vid.volume === 'number' && vid.volume === 0)) {
          unmuteRemoteVideo();
        } else {
          vid.muted = true;
          syncViewerAudioButton();
        }
      });
    }
    if ($('viewer-fullscreen-btn')) {
      $('viewer-fullscreen-btn').addEventListener('click', () => {
        const vid = $('remote-video');
        if (!vid) return;
        if (typeof vid.requestFullscreen === 'function') {
          vid.requestFullscreen().catch(() => {});
        } else if (typeof vid.webkitEnterFullscreen === 'function') {
          try { vid.webkitEnterFullscreen(); } catch (_e) {}
        }
      });
    }
    if ($('remote-video')) {
      $('remote-video').addEventListener('volumechange', () => {
        const vid = $('remote-video');
        if (vid && !vid.muted && (typeof vid.volume !== 'number' || vid.volume > 0)) {
          showUnmuteOverlay(false);
        }
        syncViewerAudioButton();
      });
    }

    const dz = $('file-dropzone');
    dz.addEventListener('click', () => {
      if (isBroadcastViewerClient(client)) return;
      $('file-input').click();
    });
    dz.addEventListener('keydown', (e) => {
      if (isBroadcastViewerClient(client)) return;
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        $('file-input').click();
      }
    });
    $('file-input').addEventListener('change', (e) => {
      const file = e.target.files && e.target.files[0];
      e.target.value = '';
      if (file) sendFile(file);
    });
    dz.addEventListener('dragover', (e) => {
      if (isBroadcastViewerClient(client)) return;
      e.preventDefault();
      dz.classList.add('drag');
    });
    dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
    dz.addEventListener('drop', (e) => {
      e.preventDefault();
      dz.classList.remove('drag');
      if (isBroadcastViewerClient(client)) return;
      if (e.dataTransfer.files[0]) sendFile(e.dataTransfer.files[0]);
    });

    $('burn-btn').addEventListener('click', () => {
      clearRoomTimers();
      clearSecurityAlert();
      showUnmuteOverlay(false);
      activeBroadcastMeta = null;
      if (livestream) {
        livestream.stop().catch(() => {});
        livestream = null;
      }
      if ($('live-stage')) $('live-stage').classList.add('hidden');
      if (client) client.stop();
      client = null;
      pendingInvite = null;
      cleanupAllRoomMediaAndOpfs();
      forceReleaseWakeLock().catch(() => {});
      $('chat-log').innerHTML = '';
      setViewerReadOnlyUi(false);
      updateDropzoneLabel(false);
      updateBroadcasterPinBadge('');
      if ($('broadcast-invite-box')) $('broadcast-invite-box').classList.add('hidden');
      $('view-room').classList.add('hidden');
      $('view-start').classList.remove('hidden');
      $('invite-box').classList.add('hidden');
      $('bot-shield-box').classList.add('hidden');
      history.replaceState({}, '', '/drop');
    });

    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      window.addEventListener('pagehide', () => {
        cleanupAllRoomMediaAndOpfs();
      });
    }

    // Boot: load Moonlab PQC WASM immediately & show Click-to-Join Bot Shield if #r=... or ?room=... is in URL
    // NEVER auto-start handshake on page load (blocks Discord/Slack/iMessage link-preview crawlers!)
    sweepStaleOpfsFiles().catch(() => {});
    (async () => {
      try {
        await ensurePqc();
        const invite = parseInviteString(location.href);
        if (invite && invite.roomId && (location.hash.includes('r=') || location.search.includes('room='))) {
          pendingInvite = invite;
          $('join-room-input').value = invite.roomId;
          $('bot-shield-room').textContent = invite.roomId;
          if (invite.ik) {
            $('bot-shield-ik').textContent = invite.ik;
            if ($('bot-shield-ik-label')) {
              $('bot-shield-ik-label').textContent = invite.mode === 'broadcast' ? 'Broadcaster Key Pin' : 'Initiator Key Pin';
            }
            $('bot-shield-ik-wrap').classList.remove('hidden');
          }
          if (invite.mode === 'broadcast') {
            $('bot-shield-join-btn').textContent = '1:N Broadcast Room Ready — Click to Watch';
          }
          if (invite.pinRequired) {
            $('bot-shield-pin-row').classList.remove('hidden');
          }
          $('bot-shield-box').classList.remove('hidden');
        }
      } catch (err) {
        if ($('crypto-pill')) $('crypto-pill').textContent = 'WASM load error: ' + err.message;
      }
    })();
  }

  if (typeof module === 'object' && module.exports) {
    module.exports = {
      FILE_CHUNK_BYTES,
      MAX_FILE_BYTES,
      BROADCAST_MAX_FILE_BYTES,
      LARGE_FILE_DISK_THRESHOLD,
      OPFS_THRESHOLD_BYTES,
      ACK_WINDOW_CHUNKS,
      ACK_CADENCE_CHUNKS,
      NACK_BATCH_LIMIT,
      OUTGOING_TTL_MS,
      OPFS_WORKER_URL,
      isBroadcastViewerClient,
      canSendControlToRoom,
      isStaleOpfsTempFile,
      selectIncomingStoragePlan,
      tryOpenOpfsMainThread,
      createOpfsWorkerHandle,
      tryOpenOpfsWorker,
      buildBroadcastInviteUrl,
      resolveBroadcasterPinHex,
      parseInviteString,
      createOutgoingTransfer,
      touchOutgoingTransfer,
      isOutgoingTransferExpired,
      expireOutgoingTransfer,
      scheduleOutgoingExpiry,
      sweepExpiredOutgoingTransfers,
      enqueueAndDrainFileNack,
      computeReceiverNackMissing,
    };
  }
})();
