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
  const ACK_CADENCE_CHUNKS = 4; // Receiver sends ACK every 4 chunks (2 MiB) so 4-way pipeline never stalls
  const ACK_STALL_TIMEOUT_MS = 60_000; // Fail cleanly if receiver stalls > 60s without ACKs
  const SENDER_PROBE_INTERVAL_MS = 3000; // Active sender ACK probe & forced relay poll while waiting on window
  const NACK_BATCH_LIMIT = 32; // Max missing chunk indices tracked per file_nack (burst capped to ACK_WINDOW_CHUNKS)
  const STALL_NACK_MS = 6000; // Auto-NACK if no new chunk arrives for 6 seconds
  const OUTGOING_TTL_MS = 10 * 60 * 1000; // Expire genuinely IDLE outbound transfers after 10 min of inactivity
  const OPFS_WORKER_URL = '/qveil_opfs_worker.js?v=20270101a';
  const SW_URL = '/qveil_drop_sw.js?v=20270101a';
  const WALL_SUBSCRIBE_URL = 'https://vpn.tsotchke.net/#pricing';
  const CONVERSION_BANNER_HTML = '<div class="conv-banner"><span>Verified end-to-end post-quantum transfer.</span><a href="https://vpn.tsotchke.net/#pricing" target="_blank" rel="noopener">Get Q-Veil VPN + Whisper + 2 GB Offline Drops &rarr;</a></div>';
  const OPFS_MAIN_INIT_TIMEOUT_MS = 8_000;
  const OPFS_WORKER_INIT_TIMEOUT_MS = 15_000;
  const OPFS_WORKER_OP_TIMEOUT_MS = 60_000;
  const MAX_ORPHAN_TRANSFERS = 4;
  const ORPHAN_TTL_MS = 60_000;
  const AUTO_DOWNLOAD_STORAGE_KEY = 'qveil_drop_auto_download';
  const VAULT_MANIFEST_NAME = 'qveil-completed-vault.json';
  const VAULT_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours local OPFS vault retention
  const CHECKPOINT_PREFIX = 'qveil-ckpt-';
  const CHECKPOINT_SUFFIX = '.json';
  const CHECKPOINT_CADENCE_CHUNKS = 16;
  const ASYNC_CHUNK_BYTES = 1024 * 1024; // 1 MiB blind-encrypted async chunks
  const ASYNC_CONCURRENCY = 4;
  const ASYNC_DROP_ID_RE = /^qd-[0-9a-f]{24}$/;
  const DEFAULT_DROPZONE_TEXT = 'Drop any file here (or click to choose, up to 50 GB \u00b7 streams straight to disk) to send E2E Post-Quantum Encrypted';
  const BROADCAST_DROPZONE_TEXT = 'Drop a file (up to 12 MB in 1:N Broadcast unidirectional mode \u00b7 use a 2-party room for up to 50 GB) to send PQ-Encrypted to all viewers';

  const incomingFiles = new Map();
  const outgoingFiles = new Map();
  const pendingAcks = new Map();
  const orphanChunksByTransfer = new Map();
  const completedIncomingIds = new Set();
  const abortedIncomingIds = new Set();
  let missingChunkNackTimer = null;
  const burnCleanupUrls = new Set();
  const burnCleanupTimers = new Set();
  const pendingVisibilityDownloads = new Map();
  const activeOpfsFileNames = new Set();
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
  let activeAsyncUpload = null;
  let activeWallStatus = null;
  let swRegistrationPromise = null;
  let heartbeatController = null;
  let activeHeartbeatCount = 0;
  let originalDocumentTitle = (typeof document !== 'undefined' && typeof document.title === 'string')
    ? document.title
    : 'Q-Veil Drop';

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

  function sanitizeDownloadFilename(raw) {
    const str = String(raw || '').replace(/\\/g, '/');
    const base = str.split('/').pop() || '';
    const cleaned = base
      .replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069"<>|:*?]/g, '_')
      .replace(/^\.+/, '')
      .trim();
    if (!cleaned || cleaned === '.' || cleaned === '..') {
      return 'qveil-decrypted-file.bin';
    }
    return cleaned.slice(0, 200);
  }

  function toSafeDownloadBlob(fileOrParts) {
    if (Array.isArray(fileOrParts)) {
      return new Blob(fileOrParts, { type: 'application/octet-stream' });
    }
    if (fileOrParts && typeof Blob !== 'undefined') {
      if (fileOrParts.type === 'application/octet-stream') return fileOrParts;
      return new Blob([fileOrParts], { type: 'application/octet-stream' });
    }
    return fileOrParts;
  }

  function detectUserActivation(navOverride = null) {
    const nav = navOverride || (typeof navigator !== 'undefined' ? navigator : null);
    if (nav && nav.userActivation && typeof nav.userActivation.isActive === 'boolean') {
      return {
        supported: true,
        isActive: nav.userActivation.isActive,
        hasBeenActive: Boolean(nav.userActivation.hasBeenActive),
      };
    }
    return { supported: false, isActive: true, hasBeenActive: true };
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
      if (document.visibilityState === 'visible') {
        if (activeWakeTransfers > 0 && !wakeLockSentinel) {
          requestWakeLockSentinel().catch(() => {});
        }
        flushPendingVisibilityDownloads().catch(() => {});
      }
    });
    document.addEventListener('click', () => {
      if (pendingVisibilityDownloads.size > 0) {
        flushPendingVisibilityDownloads().catch(() => {});
      }
    });
  }

  // ---- Auto-Download Preferences, Service Worker & Background-Tab Recovery ----

  function isAutoDownloadEnabled(storageOverride = null) {
    const store = storageOverride || (typeof localStorage !== 'undefined' ? localStorage : null);
    if (!store || typeof store.getItem !== 'function') return true;
    try {
      const val = store.getItem(AUTO_DOWNLOAD_STORAGE_KEY);
      if (val === null || val === undefined) return true;
      return val !== '0' && val !== 'false';
    } catch (_e) {
      return true;
    }
  }

  function setAutoDownloadEnabled(enabled, storageOverride = null) {
    const store = storageOverride || (typeof localStorage !== 'undefined' ? localStorage : null);
    if (!store || typeof store.setItem !== 'function') return;
    try {
      store.setItem(AUTO_DOWNLOAD_STORAGE_KEY, enabled ? '1' : '0');
    } catch (_e) {}
  }

  function randomTokenHex(bytesLen = 16) {
    const b = new Uint8Array(bytesLen);
    crypto.getRandomValues(b);
    return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  }

  async function registerDropServiceWorker(navOverride = null) {
    const nav = navOverride || (typeof navigator !== 'undefined' ? navigator : null);
    if (!nav || !nav.serviceWorker || typeof nav.serviceWorker.register !== 'function') {
      return null;
    }
    if (!swRegistrationPromise) {
      swRegistrationPromise = nav.serviceWorker.register(SW_URL, { scope: '/' })
        .then((reg) => {
          const pill = $('sw-status-pill');
          if (pill) {
            pill.textContent = 'Zero-RAM OPFS + SW Auto-Download Ready';
            pill.classList.add('ok');
          }
          return reg;
        })
        .catch(() => null);
    }
    return swRegistrationPromise;
  }

  async function requestSwDownloadUrl({ opfsFileName, filename, mime, size }, navOverride = null) {
    if (!opfsFileName) return null;
    const nav = navOverride || (typeof navigator !== 'undefined' ? navigator : null);
    if (!nav || !nav.serviceWorker) return null;
    let sw = nav.serviceWorker.controller || null;
    if (!sw) {
      try {
        const reg = await registerDropServiceWorker(nav);
        sw = (reg && (reg.active || reg.waiting)) || nav.serviceWorker.controller || null;
      } catch (_e) {
        sw = null;
      }
    }
    if (!sw || sw.state === 'redundant' || typeof sw.postMessage !== 'function' || typeof MessageChannel === 'undefined') {
      return null;
    }
    // Only use SW URL if this page is currently controlled by the service worker (so fetch event intercepts it!)
    if (!nav.serviceWorker.controller || nav.serviceWorker.controller.state === 'redundant') {
      return null;
    }
    const token = randomTokenHex(16);
    return new Promise((resolve) => {
      const ch = new MessageChannel();
      const timer = setTimeout(() => resolve(null), 1500);
      if (typeof timer.unref === 'function') timer.unref();
      ch.port1.onmessage = (ev) => {
        clearTimeout(timer);
        const data = ev && ev.data ? ev.data : null;
        if (data && data.ok && typeof data.downloadUrl === 'string') {
          resolve(data.downloadUrl);
        } else {
          resolve(null);
        }
      };
      try {
        sw.postMessage({
          type: 'register_download',
          token,
          opfsFileName,
          filename: sanitizeDownloadFilename(filename),
          mime: 'application/octet-stream',
          size: Number.isSafeInteger(size) ? size : null,
        }, [ch.port2]);
      } catch (_e) {
        clearTimeout(timer);
        resolve(null);
      }
    });
  }

  function maybeRequestNotificationPermission() {
    if (typeof Notification === 'undefined' || typeof Notification.requestPermission !== 'function') return;
    if (Notification.permission === 'default') {
      try { Notification.requestPermission().catch(() => {}); } catch (_e) {}
    }
  }

  function notifyFileReadyInBackground(filename, NotificationCtor = (typeof Notification !== 'undefined' ? Notification : null)) {
    if (!NotificationCtor) return false;
    try {
      if (NotificationCtor.permission === 'granted') {
        new NotificationCtor(`Encrypted file ready: ${filename}`, {
          body: 'Return to Q-Veil Drop tab to trigger immediate download to your Downloads folder.',
          tag: 'qveil-drop-ready',
        });
        return true;
      }
    } catch (_e) {}
    return false;
  }

  function clickDownloadAnchor(downloadUrl, filename, docOverride = null) {
    const doc = docOverride || (typeof document !== 'undefined' ? document : null);
    if (!doc || typeof doc.createElement !== 'function') return false;
    const a = doc.createElement('a');
    a.href = downloadUrl;
    if (!String(downloadUrl || '').startsWith('/qveil-sw-download/')) {
      a.download = sanitizeDownloadFilename(filename);
    }
    if (a.style) a.style.display = 'none';
    const host = doc.body || doc.documentElement;
    if (host && typeof host.appendChild === 'function') {
      host.appendChild(a);
    }
    if (typeof a.click === 'function') {
      a.click();
    }
    if (host && typeof host.removeChild === 'function') {
      try { host.removeChild(a); } catch (_e) {}
    } else if (typeof a.remove === 'function') {
      try { a.remove(); } catch (_e) {}
    }
    return true;
  }

  async function triggerAutoDownload(
    { url, filename, opfsFileName = '', mime = 'application/octet-stream', size = 0, transferId = '' },
    deps = {}
  ) {
    const safeFilename = sanitizeDownloadFilename(filename);
    const autoEnabled = deps.autoEnabled !== undefined ? Boolean(deps.autoEnabled) : isAutoDownloadEnabled(deps.storage);
    if (!autoEnabled) {
      return { triggered: false, deferred: false, reason: 'disabled' };
    }
    const doc = deps.doc || (typeof document !== 'undefined' ? document : null);
    const nav = deps.nav || (typeof navigator !== 'undefined' ? navigator : null);
    const NotificationCtor = deps.NotificationCtor !== undefined
      ? deps.NotificationCtor
      : (typeof Notification !== 'undefined' ? Notification : null);
    const ua = detectUserActivation(nav);
    const userActivated = !(ua.supported && ua.isActive === false);

    if (doc && typeof doc.visibilityState === 'string' && doc.visibilityState !== 'visible') {
      const key = transferId || opfsFileName || safeFilename || String(Date.now());
      pendingVisibilityDownloads.set(key, { url, filename: safeFilename, opfsFileName, mime: 'application/octet-stream', size, transferId });
      if (typeof doc.title === 'string') {
        if (!doc.title.startsWith('[\u2713 Ready]')) {
          originalDocumentTitle = doc.title || originalDocumentTitle;
        }
        doc.title = `[\u2713 Ready] ${safeFilename}`;
      }
      const notified = notifyFileReadyInBackground(safeFilename, NotificationCtor);
      return { triggered: false, deferred: true, reason: 'tab_hidden', notified, userActivated };
    }

    let downloadUrl = url || '';
    let usedServiceWorker = false;
    if (opfsFileName) {
      const swUrl = deps.requestSwUrl
        ? await deps.requestSwUrl({ opfsFileName, filename: safeFilename, mime: 'application/octet-stream', size })
        : await requestSwDownloadUrl({ opfsFileName, filename: safeFilename, mime: 'application/octet-stream', size }, nav);
      if (swUrl) {
        downloadUrl = swUrl;
        usedServiceWorker = true;
      }
    }
    if (!downloadUrl) {
      return { triggered: false, deferred: false, reason: 'no_url', userActivated };
    }
    const clicked = clickDownloadAnchor(downloadUrl, safeFilename, doc);
    return {
      triggered: clicked,
      deferred: false,
      usedServiceWorker,
      userActivated,
      mayBeBlockedByBrowser: !userActivated || usedServiceWorker,
      downloadUrl,
    };
  }

  async function flushPendingVisibilityDownloads(deps = {}) {
    if (pendingVisibilityDownloads.size === 0) return [];
    const doc = deps.doc || (typeof document !== 'undefined' ? document : null);
    if (doc && typeof doc.visibilityState === 'string' && doc.visibilityState !== 'visible') {
      return [];
    }
    const queued = Array.from(pendingVisibilityDownloads.entries());
    pendingVisibilityDownloads.clear();
    if (doc && typeof doc.title === 'string' && doc.title.startsWith('[\u2713 Ready]')) {
      doc.title = originalDocumentTitle || 'Q-Veil Drop';
    }
    const results = [];
    for (const [, item] of queued) {
      results.push(await triggerAutoDownload(item, { ...deps, autoEnabled: true }));
    }
    return results;
  }

  // ---- Background-Tab Anti-Throttle: Web Locks + Unthrottled Worker Heartbeat ----

  function acquireTransferWebLock(transferId, navOverride = null) {
    const nav = navOverride || (typeof navigator !== 'undefined' ? navigator : null);
    let released = false;
    let releaseResolve = null;
    let acquired = false;
    const lockName = `qveil-drop-active-${String(transferId || 'transfer')}`;
    if (nav && nav.locks && typeof nav.locks.request === 'function') {
      acquired = true;
      try {
        nav.locks.request(lockName, () => new Promise((resolve) => {
          if (released) {
            resolve();
          } else {
            releaseResolve = resolve;
          }
        })).catch(() => {});
      } catch (_e) {
        acquired = false;
      }
    }
    return {
      lockName,
      acquired,
      release() {
        if (released) return;
        released = true;
        if (typeof releaseResolve === 'function') {
          const fn = releaseResolve;
          releaseResolve = null;
          fn();
        }
      },
    };
  }

  function createHeartbeatController({
    WorkerCtor = (typeof Worker === 'function' ? Worker : null),
    intervalMs = 1000,
    onTick = null,
  } = {}) {
    let worker = null;
    let running = false;

    function start() {
      if (running || typeof WorkerCtor !== 'function') return false;
      try {
        worker = new WorkerCtor(OPFS_WORKER_URL);
        running = true;
        worker.onmessage = (ev) => {
          const data = ev && ev.data ? ev.data : null;
          if (data && data.type === 'heartbeat' && typeof onTick === 'function') {
            onTick(data);
          }
        };
        worker.onerror = () => {
          stop();
        };
        worker.postMessage({ id: 1, cmd: 'start_heartbeat', intervalMs });
        return true;
      } catch (_e) {
        stop();
        return false;
      }
    }

    function stop() {
      running = false;
      if (worker) {
        const w = worker;
        worker = null;
        try { w.postMessage({ id: 2, cmd: 'stop_heartbeat' }); } catch (_e) {}
        try { w.terminate(); } catch (_e) {}
      }
    }

    return {
      start,
      stop,
      get running() { return running; },
    };
  }

  function onWorkerHeartbeatTick() {
    const now = Date.now();
    for (const st of incomingFiles.values()) {
      if (!st || st.aborted || st.closed || st.opfsPending || st.mode === 'awaiting_disk') continue;
      if (st.receivedSet.size < st.totalChunks && now - (st.lastChunkAt || st.startedAt) >= STALL_NACK_MS) {
        st.lastChunkAt = now;
        requestMissingChunks(st);
      }
    }
  }

  function acquireTransferHeartbeat() {
    activeHeartbeatCount += 1;
    if (!heartbeatController) {
      heartbeatController = createHeartbeatController({ intervalMs: 1000, onTick: onWorkerHeartbeatTick });
    }
    if (activeHeartbeatCount === 1) {
      heartbeatController.start();
    }
  }

  function releaseTransferHeartbeat() {
    activeHeartbeatCount = Math.max(0, activeHeartbeatCount - 1);
    if (activeHeartbeatCount === 0 && heartbeatController) {
      heartbeatController.stop();
    }
  }

  // ---- OPFS Completed Files Vault (Survives Closing Tab) & Partial Checkpoints ----

  async function writeOpfsJsonFile(fileName, obj, navOverride = null) {
    const nav = navOverride || (typeof navigator !== 'undefined' ? navigator : null);
    if (!nav || !nav.storage || typeof nav.storage.getDirectory !== 'function') return false;
    try {
      const root = await nav.storage.getDirectory();
      const handle = await root.getFileHandle(fileName, { create: true });
      const text = JSON.stringify(obj);
      if (typeof handle.createWritable === 'function') {
        const writable = await handle.createWritable();
        await writable.write(text);
        await writable.close();
        return true;
      }
      // Fallback for environments where main-thread createWritable is unavailable (e.g., Safari):
      // remove the empty OPFS placeholder and mirror manifest safely in localStorage so vault survives reloads!
      await root.removeEntry(fileName).catch(() => {});
      if (typeof localStorage !== 'undefined' && typeof localStorage.setItem === 'function') {
        localStorage.setItem('qveil_opfs_meta:' + fileName, text);
        return true;
      }
      return false;
    } catch (_e) {
      try {
        if (typeof localStorage !== 'undefined' && typeof localStorage.setItem === 'function') {
          localStorage.setItem('qveil_opfs_meta:' + fileName, JSON.stringify(obj));
          return true;
        }
      } catch (_e2) {}
      return false;
    }
  }

  async function readOpfsJsonFile(fileName, navOverride = null) {
    const nav = navOverride || (typeof navigator !== 'undefined' ? navigator : null);
    if (nav && nav.storage && typeof nav.storage.getDirectory === 'function') {
      try {
        const root = await nav.storage.getDirectory();
        const handle = await root.getFileHandle(fileName, { create: false });
        const file = await handle.getFile();
        if (file && file.size > 0) {
          const text = await file.text();
          if (text) return JSON.parse(text);
        }
      } catch (_e) {}
    }
    try {
      if (typeof localStorage !== 'undefined' && typeof localStorage.getItem === 'function') {
        const raw = localStorage.getItem('qveil_opfs_meta:' + fileName);
        if (raw) return JSON.parse(raw);
      }
    } catch (_e) {}
    return null;
  }

  async function deleteOpfsJsonFile(fileName, navOverride = null) {
    await removeOpfsEntryByName(fileName, null, navOverride);
    try {
      if (typeof localStorage !== 'undefined' && typeof localStorage.removeItem === 'function') {
        localStorage.removeItem('qveil_opfs_meta:' + fileName);
      }
    } catch (_e) {}
  }

  async function readCompletedVaultManifest(navOverride = null) {
    const raw = await readOpfsJsonFile(VAULT_MANIFEST_NAME, navOverride);
    if (!Array.isArray(raw)) return [];
    return raw.filter((e) => e && typeof e.transferId === 'string' && typeof e.opfsFileName === 'string' && typeof e.name === 'string');
  }

  async function writeCompletedVaultManifest(entries, navOverride = null) {
    const clean = Array.isArray(entries) ? entries : [];
    return writeOpfsJsonFile(VAULT_MANIFEST_NAME, clean, navOverride);
  }

  async function pruneExpiredVaultEntries(navOverride = null, nowFn = Date.now) {
    const now = nowFn();
    const entries = await readCompletedVaultManifest(navOverride);
    if (entries.length === 0) return [];
    const kept = [];
    let changed = false;
    for (const entry of entries) {
      const completedAt = Number(entry.completedAt) || 0;
      if (completedAt > 0 && now - completedAt >= VAULT_TTL_MS) {
        changed = true;
        await removeOpfsEntryByName(entry.opfsFileName, null, navOverride);
      } else {
        kept.push(entry);
      }
    }
    if (changed) {
      await writeCompletedVaultManifest(kept, navOverride);
    }
    return kept;
  }

  async function addCompletedVaultEntry(entry, navOverride = null) {
    if (!entry || !entry.transferId || !entry.opfsFileName) return [];
    const entries = await pruneExpiredVaultEntries(navOverride);
    const filtered = entries.filter((e) => e.transferId !== entry.transferId);
    filtered.unshift({
      transferId: String(entry.transferId),
      opfsFileName: String(entry.opfsFileName),
      name: sanitizeDownloadFilename(entry.name || 'qveil-file.bin'),
      size: Number(entry.size) || 0,
      mime: 'application/octet-stream',
      sha256: entry.sha256 ? String(entry.sha256) : null,
      completedAt: Number(entry.completedAt) || Date.now(),
      downloaded: Boolean(entry.downloaded),
    });
    await writeCompletedVaultManifest(filtered, navOverride);
    await renderCompletedVaultBanner(navOverride).catch(() => {});
    return filtered;
  }

  async function markCompletedVaultDownloaded(transferId, navOverride = null) {
    if (!transferId) return false;
    const entries = await readCompletedVaultManifest(navOverride);
    let updated = false;
    for (const e of entries) {
      if (e.transferId === transferId && !e.downloaded) {
        e.downloaded = true;
        updated = true;
      }
    }
    if (updated) {
      await writeCompletedVaultManifest(entries, navOverride);
      await renderCompletedVaultBanner(navOverride).catch(() => {});
    }
    return updated;
  }

  async function burnCompletedVaultEntry(transferId, navOverride = null) {
    const entries = await readCompletedVaultManifest(navOverride);
    const target = entries.find((e) => e.transferId === transferId);
    const remaining = entries.filter((e) => e.transferId !== transferId);
    if (target && target.opfsFileName) {
      await removeOpfsEntryByName(target.opfsFileName, null, navOverride);
    }
    await writeCompletedVaultManifest(remaining, navOverride);
    await renderCompletedVaultBanner(navOverride).catch(() => {});
    return remaining;
  }

  async function getOpfsFileFromVault(opfsFileName, navOverride = null) {
    const nav = navOverride || (typeof navigator !== 'undefined' ? navigator : null);
    if (!nav || !nav.storage || typeof nav.storage.getDirectory !== 'function') return null;
    try {
      const root = await nav.storage.getDirectory();
      const handle = await root.getFileHandle(opfsFileName, { create: false });
      return await handle.getFile();
    } catch (_e) {
      return null;
    }
  }

  async function downloadVaultEntry(entry, deps = {}) {
    const nav = deps.nav || (typeof navigator !== 'undefined' ? navigator : null);
    const doc = deps.doc || (typeof document !== 'undefined' ? document : null);
    const safeName = sanitizeDownloadFilename(entry && entry.name);
    const opfsFileName = entry && entry.opfsFileName ? String(entry.opfsFileName) : '';

    let file = null;
    if (opfsFileName) {
      file = await getOpfsFileFromVault(opfsFileName, nav);
      if (!file) {
        if (entry && entry.transferId) {
          await burnCompletedVaultEntry(entry.transferId, nav);
        }
        return { ok: false, triggered: false, reason: 'missing_opfs_file' };
      }
    }

    // Always request a fresh SW token on click (never reuse a stale SW URL that could 404 after idle termination)
    let downloadUrl = '';
    let usedServiceWorker = false;
    if (opfsFileName) {
      const swUrl = deps.requestSwUrl
        ? await deps.requestSwUrl({
          opfsFileName,
          filename: safeName,
          mime: 'application/octet-stream',
          size: entry && entry.size,
        })
        : await requestSwDownloadUrl({
          opfsFileName,
          filename: safeName,
          mime: 'application/octet-stream',
          size: entry && entry.size,
        }, nav);
      if (swUrl) {
        downloadUrl = swUrl;
        usedServiceWorker = true;
      }
    }

    // Clean fallback to safe octet-stream Blob ObjectURL when SW is unavailable or terminated
    if (!downloadUrl) {
      if (file && typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
        downloadUrl = URL.createObjectURL(toSafeDownloadBlob(file));
        burnCleanupUrls.add(downloadUrl);
      } else if (entry && entry.fallbackUrl) {
        downloadUrl = entry.fallbackUrl;
      }
    }

    if (!downloadUrl) {
      return { ok: false, triggered: false, reason: 'no_url' };
    }

    if (entry && entry.transferId && doc && typeof doc.createElement === 'function') {
      await markCompletedVaultDownloaded(entry.transferId, nav);
    }
    const triggered = clickDownloadAnchor(downloadUrl, safeName, doc);
    return { ok: triggered, triggered, usedServiceWorker, downloadUrl };
  }

  async function renderCompletedVaultBanner(navOverride = null) {
    const banner = $('vault-banner');
    const list = $('vault-list');
    if (!banner || !list) return;
    const entries = await pruneExpiredVaultEntries(navOverride);
    // Filter out entries whose backing OPFS file was evicted by the browser
    const liveEntries = [];
    let droppedMissing = false;
    for (const entry of entries) {
      const f = await getOpfsFileFromVault(entry.opfsFileName, navOverride);
      if (f) {
        liveEntries.push(entry);
      } else {
        droppedMissing = true;
      }
    }
    if (droppedMissing) {
      await writeCompletedVaultManifest(liveEntries, navOverride);
    }
    if (liveEntries.length === 0) {
      banner.classList.add('hidden');
      list.innerHTML = '';
      return;
    }
    banner.classList.remove('hidden');
    list.innerHTML = '';
    for (const entry of liveEntries) {
      const row = document.createElement('div');
      row.className = 'vault-item';

      const metaDiv = document.createElement('div');
      metaDiv.className = 'vault-item-meta';
      const nameDiv = document.createElement('div');
      nameDiv.className = 'vault-item-name';
      nameDiv.textContent = entry.name;
      const infoDiv = document.createElement('div');
      infoDiv.className = 'vault-item-info';
      const shaShort = entry.sha256 ? ` · SHA-256 ${entry.sha256.slice(0, 12)}…` : '';
      const dlTag = entry.downloaded ? ' · Downloaded' : ' · Ready';
      infoDiv.textContent = `${formatSize(entry.size)}${shaShort}${dlTag}`;
      metaDiv.appendChild(nameDiv);
      metaDiv.appendChild(infoDiv);

      const actionsDiv = document.createElement('div');
      actionsDiv.className = 'vault-item-actions';

      const dlBtn = document.createElement('button');
      dlBtn.type = 'button';
      dlBtn.className = 'primary';
      dlBtn.textContent = 'Download Now';
      dlBtn.addEventListener('click', async () => {
        await downloadVaultEntry(entry, { nav: navOverride });
      });

      const burnBtn = document.createElement('button');
      burnBtn.type = 'button';
      burnBtn.className = 'danger';
      burnBtn.textContent = 'Burn / Delete';
      burnBtn.addEventListener('click', async () => {
        await burnCompletedVaultEntry(entry.transferId, navOverride);
      });

      actionsDiv.appendChild(dlBtn);
      actionsDiv.appendChild(burnBtn);
      row.appendChild(metaDiv);
      row.appendChild(actionsDiv);
      list.appendChild(row);
    }
  }

  function checkpointFileNameFor(transferId) {
    return CHECKPOINT_PREFIX + String(transferId || '').replace(/[^a-zA-Z0-9_-]/g, '') + CHECKPOINT_SUFFIX;
  }

  async function savePartialCheckpoint(st, navOverride = null) {
    if (!st || !st.transferId || !st.opfsFileName) return false;
    const ckpt = {
      transferId: st.transferId,
      name: st.name,
      mime: st.mime,
      size: st.size,
      chunkBytes: st.chunkBytes,
      totalChunks: st.totalChunks,
      opfsFileName: st.opfsFileName,
      receivedIndices: Array.from(st.writtenSet && st.writtenSet.size > 0 ? st.writtenSet : st.receivedSet).sort((a, b) => a - b),
      updatedAt: Date.now(),
    };
    return writeOpfsJsonFile(checkpointFileNameFor(st.transferId), ckpt, navOverride);
  }

  async function loadPartialCheckpoint(transferId, navOverride = null) {
    if (!transferId) return null;
    const ckpt = await readOpfsJsonFile(checkpointFileNameFor(transferId), navOverride);
    if (!ckpt || ckpt.transferId !== transferId || !Array.isArray(ckpt.receivedIndices)) return null;
    if (Date.now() - (Number(ckpt.updatedAt) || 0) >= VAULT_TTL_MS) {
      await deletePartialCheckpoint(transferId, navOverride);
      return null;
    }
    return ckpt;
  }

  async function deletePartialCheckpoint(transferId, navOverride = null) {
    if (!transferId) return;
    await deleteOpfsJsonFile(checkpointFileNameFor(transferId), navOverride);
  }

  function buildFileResumeMessage(st) {
    if (!st || !st.transferId) return null;
    const haveSet = (st.writtenSet && st.writtenSet.size > 0) ? st.writtenSet : st.receivedSet;
    const missing = [];
    for (let i = 0; i < st.totalChunks; i++) {
      if (!haveSet.has(i)) missing.push(i);
    }
    return {
      type: 'file_resume',
      transferId: st.transferId,
      haveCount: haveSet.size,
      missing,
    };
  }

  async function handleFileResumeOnSender(out, msg, sendChunkFn, sendEndFn = null, nowFn = Date.now) {
    if (!out || out.expired || out.completed || out.isBroadcast || !msg || !Array.isArray(msg.missing)) {
      return { sent: [], deferred: [], paused: false };
    }
    touchOutgoingTransfer(out, nowFn());
    const validMissing = msg.missing
      .filter((idx) => Number.isInteger(idx) && idx >= 0 && idx < out.totalChunks)
      .sort((a, b) => a - b);
    if (validMissing.length === 0) {
      out.ackedUpTo = out.totalChunks - 1;
      if (typeof sendEndFn === 'function') await sendEndFn();
      return { sent: [], deferred: [], paused: false };
    }
    const firstMissing = validMissing[0];
    if (firstMissing - 1 > out.ackedUpTo) {
      out.ackedUpTo = firstMissing - 1;
    }
    return enqueueAndDrainFileNack(out, { missing: validMissing }, sendChunkFn, sendEndFn, nowFn);
  }

  // ---- Pure-JS Streaming FIPS 180-4 SHA-256 (0 MB whole-file RAM spike) ----

  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function createSha256Hasher() {
    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;
    const block = new Uint8Array(64);
    const w = new Uint32Array(64);
    let blockLen = 0;
    let totalBytes = 0;

    function compress(buf, off) {
      for (let i = 0; i < 16; i++) {
        const j = off + i * 4;
        w[i] = ((buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3]) >>> 0;
      }
      for (let i = 16; i < 64; i++) {
        const x = w[i - 15];
        const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        const y = w[i - 2];
        const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    return {
      update(chunk) {
        const data = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
        let offset = 0;
        let remaining = data.length;
        totalBytes += remaining;
        if (blockLen > 0) {
          const take = Math.min(64 - blockLen, remaining);
          block.set(data.subarray(0, take), blockLen);
          blockLen += take;
          offset += take;
          remaining -= take;
          if (blockLen === 64) {
            compress(block, 0);
            blockLen = 0;
          }
        }
        while (remaining >= 64) {
          compress(data, offset);
          offset += 64;
          remaining -= 64;
        }
        if (remaining > 0) {
          block.set(data.subarray(offset, offset + remaining), 0);
          blockLen = remaining;
        }
        return this;
      },
      digestHex() {
        const totalBits = BigInt(totalBytes) * 8n;
        block[blockLen++] = 0x80;
        if (blockLen > 56) {
          block.fill(0, blockLen, 64);
          compress(block, 0);
          blockLen = 0;
        }
        block.fill(0, blockLen, 56);
        const hi = Number((totalBits >> 32n) & 0xffffffffn);
        const lo = Number(totalBits & 0xffffffffn);
        block[56] = (hi >>> 24) & 0xff;
        block[57] = (hi >>> 16) & 0xff;
        block[58] = (hi >>> 8) & 0xff;
        block[59] = hi & 0xff;
        block[60] = (lo >>> 24) & 0xff;
        block[61] = (lo >>> 16) & 0xff;
        block[62] = (lo >>> 8) & 0xff;
        block[63] = lo & 0xff;
        compress(block, 0);
        return [h0, h1, h2, h3, h4, h5, h6, h7]
          .map((v) => v.toString(16).padStart(8, '0'))
          .join('');
      },
    };
  }

  async function sha256FileStream(file, sliceBytes = 1024 * 1024) {
    const hasher = createSha256Hasher();
    if (!file) return hasher.digestHex();
    if (typeof file.slice === 'function' && typeof file.size === 'number') {
      for (let off = 0; off < file.size; off += sliceBytes) {
        const end = Math.min(file.size, off + sliceBytes);
        const buf = new Uint8Array(await file.slice(off, end).arrayBuffer());
        hasher.update(buf);
      }
      return hasher.digestHex();
    }
    const full = new Uint8Array(await file.arrayBuffer());
    hasher.update(full);
    return hasher.digestHex();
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
   * Storage selection hierarchy for incoming large files (ZERO blocking clicks!):
   *  1. OPFS main-thread createWritable() (Chromium / Firefox) -> auto-streams immediately with zero click
   *  2. OPFS Dedicated Web Worker (qveil_opfs_worker.js with createSyncAccessHandle() for macOS/iOS Safari)
   *  3. Optional Chromium Save Directly to Disk upgrade button offered while streaming (NEVER pauses in awaiting_disk!)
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
        allowDiskUpgrade: false,
      };
    }
    if (hasOpfsDirectory || hasWorker) {
      return {
        tier: hasOpfsDirectory ? 'opfs_writable_or_worker' : 'opfs_worker',
        initialMode: 'opfs_pending',
        tryOpfs: true,
        ramFallbackNotice: false,
        allowDiskUpgrade: Boolean(!isBroadcastViewer && canShowSaveFilePicker && size > LARGE_FILE_DISK_THRESHOLD),
      };
    }
    return {
      tier: 'ram_fallback',
      initialMode: 'blob',
      tryOpfs: false,
      ramFallbackNotice: true,
      allowDiskUpgrade: Boolean(!isBroadcastViewer && canShowSaveFilePicker && size > LARGE_FILE_DISK_THRESHOLD),
    };
  }

  async function tryOpenOpfsMainThread(transferId, navOverride = null, { resume = false } = {}) {
    const nav = navOverride || (typeof navigator !== 'undefined' ? navigator : null);
    if (!nav || !nav.storage || typeof nav.storage.getDirectory !== 'function') {
      return null;
    }
    const fileName = `qveil-${transferId}.bin`;
    activeOpfsFileNames.add(fileName);
    let timer = null;
    try {
      const openPromise = (async () => {
        const root = await nav.storage.getDirectory();
        const handle = await root.getFileHandle(fileName, { create: true });
        if (!handle || typeof handle.createWritable !== 'function') {
          if (!resume) await root.removeEntry(fileName).catch(() => {});
          return null;
        }
        const writable = await handle.createWritable(resume ? { keepExistingData: true } : undefined);
        return { mode: 'opfs', root, fileName, handle, writable };
      })();
      const res = await Promise.race([
        openPromise,
        new Promise((resolve) => {
          timer = setTimeout(() => resolve(null), OPFS_MAIN_INIT_TIMEOUT_MS);
          if (typeof timer.unref === 'function') timer.unref();
        }),
      ]);
      if (!res) {
        activeOpfsFileNames.delete(fileName);
        return null;
      }
      return res;
    } catch (_e) {
      activeOpfsFileNames.delete(fileName);
      return null;
    } finally {
      if (timer) clearTimeout(timer);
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
          activeOpfsFileNames.delete(fileName);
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
          activeOpfsFileNames.delete(fileName);
          terminateWorker();
        }
      },
      terminate: terminateWorker,
    };
  }

  async function tryOpenOpfsWorker(
    transferId,
    expectedSize = 0,
    WorkerCtor = (typeof Worker === 'function' ? Worker : null),
    { resume = false } = {}
  ) {
    if (typeof WorkerCtor !== 'function') return null;
    const expectedFileName = `qveil-drop-${transferId}.part`;
    activeOpfsFileNames.add(expectedFileName);
    let worker = null;
    let handle = null;
    try {
      worker = new WorkerCtor(OPFS_WORKER_URL);
      handle = createOpfsWorkerHandle(worker, transferId, expectedFileName);
      const initRes = await handle.sendCommand(
        { cmd: 'init', transferId, expectedSize, resume: Boolean(resume) },
        [],
        OPFS_WORKER_INIT_TIMEOUT_MS
      );
      if (!initRes || !initRes.ok) {
        handle.terminate();
        activeOpfsFileNames.delete(expectedFileName);
        return null;
      }
      handle.fileName = initRes.fileName || handle.fileName;
      if (handle.fileName) activeOpfsFileNames.add(handle.fileName);
      return handle;
    } catch (_e) {
      activeOpfsFileNames.delete(expectedFileName);
      if (handle) {
        handle.terminate();
      } else if (worker) {
        try { worker.terminate(); } catch (_e2) {}
      }
      return null;
    }
  }

  async function openOpfsWithFallback(transferId, expectedSize = 0, opts = {}) {
    // Tier 1: OPFS main-thread createWritable() (Chromium / Firefox)
    const mainThread = await tryOpenOpfsMainThread(transferId, opts.navOverride || null, opts);
    if (mainThread) return mainThread;
    // Tier 2: OPFS Dedicated Web Worker createSyncAccessHandle() (macOS Safari / iOS Safari)
    const workerHandle = await tryOpenOpfsWorker(transferId, expectedSize, opts.WorkerCtor, opts);
    if (workerHandle) return workerHandle;
    return null;
  }

  async function removeOpfsEntryByName(fileName, rootOverride = null, navOverride = null) {
    if (!fileName || typeof fileName !== 'string') return;
    activeOpfsFileNames.delete(fileName);
    try {
      const nav = navOverride || (typeof navigator !== 'undefined' ? navigator : null);
      const root = rootOverride || (
        nav && nav.storage && typeof nav.storage.getDirectory === 'function'
          ? await nav.storage.getDirectory()
          : null
      );
      if (root && typeof root.removeEntry === 'function') {
        await root.removeEntry(fileName).catch(() => {});
      }
    } catch (_e) {}
  }

  async function sweepStaleOpfsFiles(navOverride = null, nowFn = Date.now) {
    const nav = navOverride || (typeof navigator !== 'undefined' ? navigator : null);
    if (!nav || !nav.storage || typeof nav.storage.getDirectory !== 'function') {
      return;
    }
    try {
      const validVaultEntries = await pruneExpiredVaultEntries(nav, nowFn);
      const protectedFiles = new Set([VAULT_MANIFEST_NAME]);
      for (const activeName of activeOpfsFileNames) {
        protectedFiles.add(activeName);
      }
      for (const e of validVaultEntries) {
        if (e.opfsFileName) protectedFiles.add(e.opfsFileName);
      }
      const root = await nav.storage.getDirectory();
      const names = [];
      if (typeof root.entries === 'function') {
        for await (const [name] of root.entries()) names.push(name);
      } else if (typeof root.keys === 'function') {
        for await (const name of root.keys()) names.push(name);
      }
      // Protect non-expired checkpoint metadata and their partial files so resume survives reload
      for (const name of names) {
        if (name.startsWith(CHECKPOINT_PREFIX) && name.endsWith(CHECKPOINT_SUFFIX)) {
          const ckpt = await readOpfsJsonFile(name, nav);
          if (ckpt && nowFn() - (Number(ckpt.updatedAt) || 0) < VAULT_TTL_MS) {
            protectedFiles.add(name);
            if (ckpt.opfsFileName) protectedFiles.add(ckpt.opfsFileName);
          } else {
            await root.removeEntry(name).catch(() => {});
          }
        }
      }
      for (const name of names) {
        if (protectedFiles.has(name) || activeOpfsFileNames.has(name)) continue;
        if (isStaleOpfsTempFile(name)) {
          await root.removeEntry(name).catch(() => {});
        }
      }
    } catch (_e) {}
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
      await removeOpfsEntryByName(name, root);
    }
    if (st.transferId) {
      await deletePartialCheckpoint(st.transferId);
    }
  }

  function rememberBoundedId(set, id, maxSize = 256) {
    if (!id) return;
    set.add(id);
    if (set.size > maxSize) {
      const oldest = set.values().next().value;
      set.delete(oldest);
    }
  }

  function pruneStaleOrphanChunks(now = Date.now()) {
    for (const [tid, entry] of orphanChunksByTransfer.entries()) {
      if (!entry || now - entry.createdAt >= ORPHAN_TTL_MS) {
        orphanChunksByTransfer.delete(tid);
      }
    }
  }

  async function abortIncomingTransfer(st, errorMessage) {
    if (!st || st.aborted) return;
    st.aborted = true;
    clearStallTimer(st);
    incomingFiles.delete(st.transferId);
    orphanChunksByTransfer.delete(st.transferId);
    rememberBoundedId(abortedIncomingIds, st.transferId);
    if (st.webLock) { st.webLock.release(); st.webLock = null; }
    if (st.heartbeatHeld) { st.heartbeatHeld = false; releaseTransferHeartbeat(); }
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
    if (st.webLock) { st.webLock.release(); st.webLock = null; }
    if (st.heartbeatHeld) { st.heartbeatHeld = false; releaseTransferHeartbeat(); }
    if (st.wakeLockHeld) {
      st.wakeLockHeld = false;
      await releaseWakeLock();
    }
    const safeName = sanitizeDownloadFilename(st.name);
    const blob = new Blob(st.chunks, { type: 'application/octet-stream' });
    let computedSha = null;
    if (st.sha256) {
      computedSha = await sha256FileStream(blob);
      if (computedSha !== st.sha256) {
        st.chunks = null;
        appendMsg(
          'sys',
          `<span style="color:var(--err);">SHA-256 hash mismatch for ${esc(safeName)} — corrupted data discarded (no download link created).</span>`
        );
        return;
      }
    }
    if (canSendControlToRoom(client)) {
      client.sendEncrypted({ type: 'file_complete', transferId: st.transferId }).catch(() => {});
    }
    rememberBoundedId(completedIncomingIds, st.transferId);
    const url = URL.createObjectURL(blob);
    burnCleanupUrls.add(url);
    const dlId = 'dl-' + st.transferId;
    appendMsg(
      'peer',
      `<strong>Encrypted File Received:</strong> ${esc(safeName)} (${formatSize(st.size)} · ${st.totalChunks} PQ chunks) · Per-Chunk SHA-256 Verified<br/><a id="${esc(dlId)}" href="${url}" download="${esc(safeName)}" style="color:#22d3ee;">Download Decrypted File ↓</a>${CONVERSION_BANNER_HTML}`
    );
    await triggerAutoDownload({
      url,
      filename: safeName,
      mime: 'application/octet-stream',
      size: st.size,
      transferId: st.transferId,
    });
  }

  async function finalizeOpfsWorkerTransfer(st) {
    if (!st || st.closed || st.aborted || !st.opfsWorker) return;
    st.closed = true;
    clearStallTimer(st);
    incomingFiles.delete(st.transferId);
    if (st.webLock) { st.webLock.release(); st.webLock = null; }
    if (st.heartbeatHeld) { st.heartbeatHeld = false; releaseTransferHeartbeat(); }
    const worker = st.opfsWorker;
    st.opfsWorker = null;
    if (st.wakeLockHeld) {
      st.wakeLockHeld = false;
      await releaseWakeLock();
    }
    const initialOpfsFileName = st.opfsFileName;
    let fileName = initialOpfsFileName;
    try {
      let finalized;
      try {
        await worker.flush();
        finalized = await worker.finalize(st.size);
      } catch (err) {
        await removeOpfsEntryByName(st.opfsFileName);
        await deletePartialCheckpoint(st.transferId);
        st.opfsFileName = null;
        appendMsg(
          'sys',
          `<span style="color:var(--err);">Failed to finalize OPFS disk stream for ${esc(st.name)}: ${esc(err && err.message ? err.message : String(err))}</span>`
        );
        return;
      }
      const opfsFile = finalized.file;
      fileName = finalized.fileName || st.opfsFileName;
      st.opfsFileName = fileName;

      let verifiedSha = st.sha256 || null;
      if (st.sha256 && opfsFile) {
        try {
          const gotSha = await sha256FileStream(opfsFile);
          if (gotSha !== st.sha256) {
            await removeOpfsEntryByName(fileName);
            await deletePartialCheckpoint(st.transferId);
            st.opfsFileName = null;
            appendMsg(
              'sys',
              `<span style="color:var(--err);">SHA-256 hash mismatch for ${esc(st.name)} — corrupted OPFS temp file discarded.</span>`
            );
            return;
          }
          verifiedSha = gotSha;
        } catch (shaErr) {
          await removeOpfsEntryByName(fileName);
          await deletePartialCheckpoint(st.transferId);
          st.opfsFileName = null;
          appendMsg(
            'sys',
            `<span style="color:var(--err);">Failed verifying OPFS file for ${esc(st.name)}: ${esc(shaErr && shaErr.message ? shaErr.message : String(shaErr))}</span>`
          );
          return;
        }
      }
      await deletePartialCheckpoint(st.transferId);

      if (canSendControlToRoom(client)) {
        client.sendEncrypted({ type: 'file_complete', transferId: st.transferId }).catch(() => {});
      }
      rememberBoundedId(completedIncomingIds, st.transferId);
      const safeName = sanitizeDownloadFilename(st.name);
      if (fileName) {
        await addCompletedVaultEntry({
          transferId: st.transferId,
          opfsFileName: fileName,
          name: safeName,
          size: st.size,
          mime: 'application/octet-stream',
          sha256: verifiedSha,
          completedAt: Date.now(),
          downloaded: false,
        });
      }
      const url = URL.createObjectURL(toSafeDownloadBlob(opfsFile));
      burnCleanupUrls.add(url);
      const dlId = 'dl-' + st.transferId;
      appendMsg(
        'peer',
        `<strong>Encrypted File Ready (OPFS Worker Zero-RAM Disk Stream · Saved Offline):</strong> ${esc(safeName)} (${formatSize(st.size)} · ${st.totalChunks} PQ chunks · Per-Chunk SHA-256 Verified · &lt;15 MB RAM)<br/><a id="${esc(dlId)}" href="${url}" download="${esc(safeName)}" style="color:#22d3ee;">Download Decrypted File ↓</a>${CONVERSION_BANNER_HTML}`
      );
      const dlAnchor = $(dlId);
      if (dlAnchor) {
        dlAnchor.addEventListener('click', () => {
          markCompletedVaultDownloaded(st.transferId).catch(() => {});
        });
      }
      await triggerAutoDownload({
        url,
        filename: safeName,
        opfsFileName: fileName,
        mime: 'application/octet-stream',
        size: st.size,
        transferId: st.transferId,
      });
    } finally {
      if (initialOpfsFileName) activeOpfsFileNames.delete(initialOpfsFileName);
      if (fileName) activeOpfsFileNames.delete(fileName);
      if (st.opfsFileName) activeOpfsFileNames.delete(st.opfsFileName);
    }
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

  function buildBroadcastInviteUrl({ origin = '', roomId, broadcastKeyHex = '', broadcasterPinHex = '', pairingPin = '', joinToken = '' }) {
    const parts = [
      `r=${encodeURIComponent(String(roomId || '').trim())}`,
      'm=broadcast',
    ];
    const bk = typeof broadcastKeyHex === 'string' ? broadcastKeyHex.trim().toLowerCase() : '';
    const ik = typeof broadcasterPinHex === 'string' ? broadcasterPinHex.trim().toLowerCase() : '';
    const jt = typeof joinToken === 'string' ? joinToken.trim() : '';
    if (bk) parts.push(`bk=${encodeURIComponent(bk)}`);
    if (ik) parts.push(`ik=${encodeURIComponent(ik)}`);
    if (jt) parts.push(`jt=${encodeURIComponent(jt)}`);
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
        const jt = (hashParams.get('jt') || '').trim();
        const ct = (hashParams.get('ct') || '').trim();
        if (roomId) return { roomId, ik, pinRequired, mode, bk, jt, ct };
      }
    } catch (_e) {}
    return { roomId: trimmed, ik: '', pinRequired: false, mode: 'p2p', bk: '', jt: '', ct: '' };
  }

  function countLeadingZeroBitsBytes(u8) {
    let bits = 0;
    for (let i = 0; i < u8.length; i++) {
      if (u8[i] === 0) bits += 8;
      else { bits += Math.clz32(u8[i]) - 24; break; }
    }
    return bits;
  }

  async function solveBrowserPowChallenge(challenge, bits, onProgress = null) {
    const enc = new TextEncoder();
    for (let nonce = 0; nonce < 12_000_000; nonce++) {
      const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(`${challenge}:${nonce}`)));
      if (countLeadingZeroBitsBytes(hash) >= bits) return String(nonce);
      if ((nonce & 255) === 255) {
        if (typeof onProgress === 'function') onProgress(nonce + 1);
        await new Promise((r) => setTimeout(r, 0));
      }
    }
    throw new Error('PoW search exceeded iteration limit');
  }

  async function requestRoomJoinToken(roomId, baseUrl = '', fetchImpl = (typeof fetch === 'function' ? fetch : null)) {
    if (!fetchImpl || !roomId) return '';
    try {
      const resp = await fetchImpl(`${String(baseUrl || '').replace(/\/+$/, '')}/api/qveil/wall/room-invite`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ roomId }),
      });
      if (!resp.ok) return '';
      const data = await resp.json();
      return (data && typeof data.joinToken === 'string' && data.joinToken.trim()) ? data.joinToken.trim() : '';
    } catch (_e) {
      return '';
    }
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

  function bytesToBase64(bytes) {
    let bin = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function bytesToBase64Url(bytes) {
    return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function base64UrlToBytes(str) {
    const clean = String(str || '').trim().replace(/-/g, '+').replace(/_/g, '/');
    const pad = clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4));
    return b64ToBytes(clean + pad);
  }

  function parseAsyncDropUrl(raw) {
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
      if (!url || !url.hash) return null;
      const hashParams = new URLSearchParams(url.hash.replace(/^#/, ''));
      const dropId = (hashParams.get('async') || '').trim();
      const ak = (hashParams.get('ak') || '').trim();
      if (!dropId || !ak) return null;
      if (!ASYNC_DROP_ID_RE.test(dropId)) return null;
      const keyBytes = base64UrlToBytes(ak);
      if (keyBytes.length !== 32) return null;
      return {
        mode: 'async',
        origin: url.origin,
        dropId,
        dropKeyB64Url: ak,
        dropKeyBytes: keyBytes,
        pinRequired: hashParams.get('pin') === '1',
      };
    } catch (_e) {
      return null;
    }
  }

  function buildAsyncDropUrl({ origin = '', dropId, dropKeyB64Url, pinRequired = false }) {
    const base = String(origin || '').replace(/\/+$/, '');
    return `${base}/drop#async=${encodeURIComponent(dropId)}&ak=${encodeURIComponent(dropKeyB64Url)}${pinRequired ? '&pin=1' : ''}`;
  }

  async function deriveAsyncAesKey(dropKeyBytes, dropId, pin = '') {
    if (!(dropKeyBytes instanceof Uint8Array) || dropKeyBytes.length !== 32) {
      throw new Error('Invalid 256-bit async drop key');
    }
    if (!ASYNC_DROP_ID_RE.test(dropId)) {
      throw new Error('Invalid async dropId');
    }
    const trimmedPin = String(pin || '').trim();
    if (!trimmedPin) {
      return crypto.subtle.importKey('raw', dropKeyBytes, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    }
    const enc = new TextEncoder();
    const hkdfKey = await crypto.subtle.importKey('raw', dropKeyBytes, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: enc.encode(`qveil-async-pin-v1:${dropId}`),
        info: enc.encode(trimmedPin),
      },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function encryptAsyncMeta(aesKey, dropId, metaObj) {
    const enc = new TextEncoder();
    const iv = new Uint8Array(12);
    crypto.getRandomValues(iv);
    const aad = enc.encode(`qveil-async-meta-v1:${dropId}`);
    const pt = enc.encode(JSON.stringify(metaObj));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, pt));
    const out = new Uint8Array(12 + ct.length);
    out.set(iv, 0);
    out.set(ct, 12);
    return bytesToBase64(out);
  }

  async function decryptAsyncMeta(aesKey, dropId, metaCiphertextB64) {
    const raw = b64ToBytes(metaCiphertextB64);
    if (raw.length < 28) throw new Error('Truncated encrypted drop metadata');
    const iv = raw.subarray(0, 12);
    const ct = raw.subarray(12);
    const aad = new TextEncoder().encode(`qveil-async-meta-v1:${dropId}`);
    const ptBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, ct);
    const parsed = JSON.parse(new TextDecoder().decode(ptBuf));
    if (
      !parsed ||
      typeof parsed.name !== 'string' ||
      parsed.name.length === 0 ||
      !Number.isSafeInteger(parsed.size) ||
      parsed.size <= 0 ||
      !Number.isSafeInteger(parsed.chunkSize) ||
      parsed.chunkSize <= 0 ||
      parsed.chunkSize > 2 * 1024 * 1024 ||
      !Number.isSafeInteger(parsed.totalChunks) ||
      parsed.totalChunks !== Math.ceil(parsed.size / parsed.chunkSize) ||
      typeof parsed.sha256 !== 'string' ||
      !/^[0-9a-f]{64}$/.test(parsed.sha256)
    ) {
      throw new Error('Decrypted async drop metadata failed validation');
    }
    return {
      name: sanitizeDownloadFilename(parsed.name),
      size: parsed.size,
      mime: typeof parsed.mime === 'string' && parsed.mime ? parsed.mime : 'application/octet-stream',
      totalChunks: parsed.totalChunks,
      chunkSize: parsed.chunkSize,
      sha256: parsed.sha256,
      consumeToken: typeof parsed.consumeToken === 'string' ? parsed.consumeToken.trim() : '',
    };
  }

  async function encryptAsyncChunk(aesKey, dropId, chunkIdx, totalChunks, plaintextBytes) {
    const iv = new Uint8Array(12);
    crypto.getRandomValues(iv);
    const aad = new TextEncoder().encode(`qveil-async-v1:${dropId}:${chunkIdx}:${totalChunks}`);
    const ct = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, plaintextBytes)
    );
    const out = new Uint8Array(12 + ct.length);
    out.set(iv, 0);
    out.set(ct, 12);
    return out;
  }

  async function decryptAsyncChunk(aesKey, dropId, chunkIdx, totalChunks, cipherBytes) {
    const raw = cipherBytes instanceof Uint8Array ? cipherBytes : new Uint8Array(cipherBytes);
    if (raw.length < 28) throw new Error(`Chunk #${chunkIdx} ciphertext truncated`);
    const iv = raw.subarray(0, 12);
    const ct = raw.subarray(12);
    const aad = new TextEncoder().encode(`qveil-async-v1:${dropId}:${chunkIdx}:${totalChunks}`);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, ct);
    return new Uint8Array(pt);
  }

  async function uploadAsyncDropFile(
    file,
    {
      pin = '',
      burnAfterDownload = true,
      baseUrl = '',
      chunkSize = ASYNC_CHUNK_BYTES,
      concurrency = ASYNC_CONCURRENCY,
      fetchImpl = (typeof fetch === 'function' ? fetch : null),
      onProgress = null,
    } = {}
  ) {
    if (!file || !Number.isFinite(file.size) || file.size <= 0) {
      throw new Error('Cannot upload empty 0-byte file');
    }
    if (typeof fetchImpl !== 'function') {
      throw new Error('fetch API unavailable');
    }
    const base = String(baseUrl || '').replace(/\/+$/, '');
    const effectiveChunkSize = Math.max(1024, Math.min(2 * 1024 * 1024, Math.floor(chunkSize)));
    const totalChunks = Math.ceil(file.size / effectiveChunkSize);
    const expectedCipherBytes = file.size + totalChunks * 28;
    const startedAt = Date.now();

    const createRes = await fetchImpl(`${base}/api/qveil/drop/async/create`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ declaredCipherBytes: expectedCipherBytes, expectedChunks: totalChunks }),
    });
    const createJson = await createRes.json().catch(() => ({}));
    if (!createRes.ok) {
      throw new Error(createJson.error || `Failed to initialize async drop (HTTP ${createRes.status})`);
    }

    const { dropId, uploadToken, deleteToken, consumeToken, expiresAt, ttlSec } = createJson;
    const dropKeyBytes = new Uint8Array(32);
    crypto.getRandomValues(dropKeyBytes);
    const dropKeyB64Url = bytesToBase64Url(dropKeyBytes);
    const trimmedPin = String(pin || '').trim();
    const aesKey = await deriveAsyncAesKey(dropKeyBytes, dropId, trimmedPin);

    const webLock = acquireTransferWebLock(dropId);
    await acquireWakeLock();
    acquireTransferHeartbeat();

    try {
      const hasher = createSha256Hasher();
      let doneChunks = 0;
      let doneBytes = 0;
      let totalCipherBytes = 0;
      const workerCount = Math.max(1, Math.min(concurrency, totalChunks));

      // Sequential producer hashes slices in exact order while feeding bounded queue to 4 parallel uploaders (~4 MiB peak RAM)
      let nextToRead = 0;
      let fatalErr = null;
      const readNextSequential = (() => {
        let chain = Promise.resolve();
        return () => {
          const ticket = chain.then(async () => {
            if (fatalErr || nextToRead >= totalChunks) return null;
            const idx = nextToRead++;
            const offset = idx * effectiveChunkSize;
            const end = Math.min(file.size, offset + effectiveChunkSize);
            const slice = new Uint8Array(await file.slice(offset, end).arrayBuffer());
            hasher.update(slice);
            return { idx, slice };
          });
          chain = ticket.catch(() => {});
          return ticket;
        };
      })();

      const uploadWorker = async () => {
        while (!fatalErr) {
          const item = await readNextSequential();
          if (!item || fatalErr) return;
          const cipherChunk = await encryptAsyncChunk(aesKey, dropId, item.idx, totalChunks, item.slice);
          const putRes = await fetchImpl(`${base}/api/qveil/drop/async/${encodeURIComponent(dropId)}/chunk/${item.idx}`, {
            method: 'PUT',
            headers: {
              'Content-Type': 'application/octet-stream',
              'X-QVeil-Upload-Token': uploadToken,
            },
            body: cipherChunk,
          });
          if (!putRes.ok) {
            const errJson = await putRes.json().catch(() => ({}));
            throw new Error(errJson.error || `Chunk #${item.idx} upload failed (HTTP ${putRes.status})`);
          }
          doneChunks += 1;
          doneBytes += item.slice.length;
          totalCipherBytes += cipherChunk.length;
          if (typeof onProgress === 'function') {
            onProgress({
              phase: 'uploading',
              dropId,
              name: file.name,
              doneChunks,
              totalChunks,
              doneBytes,
              totalBytes: file.size,
              startedAt,
            });
          }
        }
      };

      await Promise.all(
        Array.from({ length: workerCount }, () => uploadWorker().catch((e) => { if (!fatalErr) fatalErr = e; }))
      );
      if (fatalErr) throw fatalErr;

      const sha256 = hasher.digestHex();
      const metaPayload = {
        name: file.name || 'qveil-file.bin',
        size: file.size,
        mime: file.type || 'application/octet-stream',
        totalChunks,
        chunkSize: effectiveChunkSize,
        sha256,
        ...(typeof consumeToken === 'string' && consumeToken ? { consumeToken } : {}),
      };
      const metaCiphertextB64 = await encryptAsyncMeta(aesKey, dropId, metaPayload);

      const finRes = await fetchImpl(`${base}/api/qveil/drop/async/${encodeURIComponent(dropId)}/finalize`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-QVeil-Upload-Token': uploadToken,
        },
        body: JSON.stringify({
          totalChunks,
          totalCipherBytes,
          metaCiphertextB64,
          burnAfterDownload: Boolean(burnAfterDownload),
        }),
      });
      const finJson = await finRes.json().catch(() => ({}));
      if (!finRes.ok) {
        throw new Error(finJson.error || `Finalize failed (HTTP ${finRes.status})`);
      }

      const origin = base || (typeof location !== 'undefined' && location ? location.origin : '');
      const shareUrl = buildAsyncDropUrl({
        origin,
        dropId,
        dropKeyB64Url,
        pinRequired: Boolean(trimmedPin),
      });

      return {
        dropId,
        dropKeyB64Url,
        shareUrl,
        deleteToken,
        consumeToken: typeof consumeToken === 'string' ? consumeToken : '',
        expiresAt: finJson.expiresAt || expiresAt,
        ttlSec,
        sha256,
        totalChunks,
        totalCipherBytes,
        burnAfterDownload: Boolean(burnAfterDownload),
        pinRequired: Boolean(trimmedPin),
      };
    } catch (err) {
      // Clean up partial server state on failure using deleteToken
      try {
        await fetchImpl(`${base}/api/qveil/drop/async/${encodeURIComponent(dropId)}/consume`, {
          method: 'POST',
          headers: { 'X-QVeil-Delete-Token': deleteToken },
        });
      } catch (_e) {}
      throw err;
    } finally {
      webLock.release();
      releaseTransferHeartbeat();
      await releaseWakeLock();
    }
  }

  async function burnAsyncDrop({ dropId, deleteToken, baseUrl = '', fetchImpl = (typeof fetch === 'function' ? fetch : null) }) {
    const base = String(baseUrl || '').replace(/\/+$/, '');
    const res = await fetchImpl(`${base}/api/qveil/drop/async/${encodeURIComponent(dropId)}/consume`, {
      method: 'POST',
      headers: deleteToken ? { 'X-QVeil-Delete-Token': deleteToken } : {},
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(json.error || `Burn failed (HTTP ${res.status})`);
    }
    return json;
  }

  async function downloadAsyncDrop({
    dropId,
    dropKeyBytes,
    pin = '',
    baseUrl = '',
    concurrency = ASYNC_CONCURRENCY,
    fetchImpl = (typeof fetch === 'function' ? fetch : null),
    navOverride = null,
    WorkerCtor = undefined,
    autoDownloadDeps = {},
    onProgress = null,
  }) {
    if (!ASYNC_DROP_ID_RE.test(dropId)) {
      throw new Error('Invalid async dropId');
    }
    if (typeof fetchImpl !== 'function') {
      throw new Error('fetch API unavailable');
    }
    const base = String(baseUrl || '').replace(/\/+$/, '');
    const metaRes = await fetchImpl(`${base}/api/qveil/drop/async/${encodeURIComponent(dropId)}/meta`);
    const metaJson = await metaRes.json().catch(() => ({}));
    if (!metaRes.ok) {
      throw new Error(metaJson.error || `Async drop not found or expired (HTTP ${metaRes.status})`);
    }

    const aesKey = await deriveAsyncAesKey(dropKeyBytes, dropId, pin);
    let meta;
    try {
      meta = await decryptAsyncMeta(aesKey, dropId, metaJson.metaCiphertextB64);
    } catch (_e) {
      throw new Error('Decryption failed — verify the full link and 6-digit Pairing PIN.');
    }
    if (meta.totalChunks !== metaJson.totalChunks) {
      throw new Error('Chunk count mismatch between server manifest and encrypted metadata');
    }

    const startedAt = Date.now();
    const webLock = acquireTransferWebLock(dropId, navOverride);
    await acquireWakeLock();
    acquireTransferHeartbeat();

    let opfs = null;
    let ramChunks = null;
    let opfsFileName = null;
    let assembledFile = null;
    const candidateMainOpfsName = `qveil-${dropId}.bin`;
    const candidateWorkerOpfsName = `qveil-drop-${dropId}.part`;
    activeOpfsFileNames.add(candidateMainOpfsName);
    activeOpfsFileNames.add(candidateWorkerOpfsName);

    try {
      opfs = await openOpfsWithFallback(dropId, meta.size, { navOverride, WorkerCtor });
      if (!opfs) {
        activeOpfsFileNames.delete(candidateMainOpfsName);
        activeOpfsFileNames.delete(candidateWorkerOpfsName);
        ramChunks = new Array(meta.totalChunks);
      } else {
        opfsFileName = opfs.fileName;
        if (opfsFileName !== candidateMainOpfsName) activeOpfsFileNames.delete(candidateMainOpfsName);
        if (opfsFileName !== candidateWorkerOpfsName) activeOpfsFileNames.delete(candidateWorkerOpfsName);
        activeOpfsFileNames.add(opfsFileName);
      }

      const workerCount = Math.max(1, Math.min(concurrency, meta.totalChunks));
      const supportsRandomAccessOpfs = Boolean(
        opfs && opfs.mode === 'opfs' && opfs.writable && typeof opfs.writable.seek === 'function'
      );
      const maxPendingOrdered = Math.max(2, workerCount * 2);

      let nextIdx = 0;
      let doneChunks = 0;
      let doneBytes = 0;
      let fatalErr = null;
      const pendingOrdered = new Map();
      let nextSeqWrite = 0;
      let writeChain = Promise.resolve();
      const orderedWaiters = [];

      const notifyOrderedWaiters = () => {
        while (orderedWaiters.length > 0) {
          const fn = orderedWaiters.shift();
          fn();
        }
      };

      const waitForOrderedWindow = async (idx) => {
        while (!fatalErr && idx >= nextSeqWrite + maxPendingOrdered) {
          await new Promise((resolve) => orderedWaiters.push(resolve));
        }
      };

      const flushOrderedMainOpfs = async () => {
        if (!opfs || opfs.mode !== 'opfs' || !opfs.writable) return;
        let advanced = false;
        while (pendingOrdered.has(nextSeqWrite)) {
          const buf = pendingOrdered.get(nextSeqWrite);
          pendingOrdered.delete(nextSeqWrite);
          await opfs.writable.write(buf);
          nextSeqWrite += 1;
          advanced = true;
        }
        if (advanced) notifyOrderedWaiters();
      };

      const dlWorker = async () => {
        while (!fatalErr) {
          const idx = nextIdx++;
          if (idx >= meta.totalChunks) return;
          if (opfs && opfs.mode === 'opfs' && !supportsRandomAccessOpfs) {
            await waitForOrderedWindow(idx);
            if (fatalErr) return;
          }
          const chunkRes = await fetchImpl(`${base}/api/qveil/drop/async/${encodeURIComponent(dropId)}/chunk/${idx}`);
          if (!chunkRes.ok) {
            throw new Error(`Failed fetching chunk #${idx} (HTTP ${chunkRes.status})`);
          }
          const cipherBuf = new Uint8Array(await chunkRes.arrayBuffer());
          const plain = await decryptAsyncChunk(aesKey, dropId, idx, meta.totalChunks, cipherBuf);
          const expectedLen = idx === meta.totalChunks - 1
            ? (meta.size - idx * meta.chunkSize)
            : meta.chunkSize;
          if (plain.length !== expectedLen) {
            throw new Error(`Chunk #${idx} plaintext length mismatch (${plain.length} != ${expectedLen})`);
          }
          if (opfs && opfs.mode === 'opfs_worker') {
            const offset = idx * meta.chunkSize;
            await opfs.write(offset, plain);
          } else if (opfs && opfs.mode === 'opfs' && supportsRandomAccessOpfs) {
            const offset = idx * meta.chunkSize;
            writeChain = writeChain.then(() => opfs.writable.write({ type: 'write', position: offset, data: plain }));
            await writeChain;
          } else if (opfs && opfs.mode === 'opfs') {
            pendingOrdered.set(idx, plain);
            writeChain = writeChain.then(flushOrderedMainOpfs);
            await writeChain;
          } else {
            ramChunks[idx] = plain;
          }
          doneChunks += 1;
          doneBytes += expectedLen;
          if (typeof onProgress === 'function') {
            onProgress({
              phase: 'downloading',
              dropId,
              name: meta.name,
              doneChunks,
              totalChunks: meta.totalChunks,
              doneBytes,
              totalBytes: meta.size,
              startedAt,
              storageMode: opfs ? opfs.mode : 'blob',
            });
          }
        }
      };

      await Promise.all(
        Array.from({ length: workerCount }, () => dlWorker().catch((e) => {
          if (!fatalErr) fatalErr = e;
          notifyOrderedWaiters();
        }))
      );
      if (fatalErr) throw fatalErr;
      await writeChain;

      if (opfs && opfs.mode === 'opfs_worker') {
        await opfs.flush();
        const fin = await opfs.finalize(meta.size);
        assembledFile = fin.file;
        opfsFileName = fin.fileName || opfsFileName;
        opfs = null;
      } else if (opfs && opfs.mode === 'opfs') {
        await opfs.writable.close();
        assembledFile = await opfs.handle.getFile();
        opfsFileName = opfs.fileName;
        opfs = null;
      } else {
        assembledFile = new Blob(ramChunks, { type: 'application/octet-stream' });
        ramChunks = null;
      }

      const actualSha = await sha256FileStream(assembledFile);
      if (actualSha !== meta.sha256) {
        if (opfsFileName) {
          await removeOpfsEntryByName(opfsFileName, null, navOverride);
        }
        throw new Error(`Whole-file SHA-256 verification failed for ${meta.name}`);
      }

      if (opfsFileName) {
        await addCompletedVaultEntry({
          transferId: dropId,
          opfsFileName,
          name: meta.name,
          size: meta.size,
          mime: 'application/octet-stream',
          sha256: meta.sha256,
          completedAt: Date.now(),
          downloaded: false,
        }, navOverride);
      }

      let consumed = false;
      if (metaJson.burnAfterDownload) {
        try {
          const consumeHeaders = {};
          if (meta.consumeToken) {
            consumeHeaders['X-QVeil-Consume-Token'] = meta.consumeToken;
          }
          const cRes = await fetchImpl(`${base}/api/qveil/drop/async/${encodeURIComponent(dropId)}/consume`, {
            method: 'POST',
            headers: consumeHeaders,
          });
          consumed = cRes.ok;
        } catch (_e) {}
      }

      let blobUrl = '';
      if (typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
        blobUrl = URL.createObjectURL(toSafeDownloadBlob(assembledFile));
        burnCleanupUrls.add(blobUrl);
      }

      const autoResult = await triggerAutoDownload({
        url: blobUrl,
        filename: meta.name,
        opfsFileName: opfsFileName || '',
        mime: 'application/octet-stream',
        size: meta.size,
        transferId: dropId,
      }, autoDownloadDeps);

      return {
        dropId,
        meta,
        file: assembledFile,
        opfsFileName,
        url: blobUrl,
        consumed,
        burnAfterDownload: Boolean(metaJson.burnAfterDownload),
        autoDownload: autoResult,
      };
    } catch (err) {
      if (opfs) {
        if (opfs.mode === 'opfs_worker') {
          try { await opfs.abort(); } catch (_e) {}
        } else if (opfs.writable) {
          try { await opfs.writable.abort(); } catch (_e) {}
          if (opfs.fileName) await removeOpfsEntryByName(opfs.fileName, opfs.root, navOverride);
        }
      }
      throw err;
    } finally {
      activeOpfsFileNames.delete(candidateMainOpfsName);
      activeOpfsFileNames.delete(candidateWorkerOpfsName);
      if (opfsFileName) activeOpfsFileNames.delete(opfsFileName);
      webLock.release();
      releaseTransferHeartbeat();
      await releaseWakeLock();
    }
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

    if (
      msg &&
      Number.isInteger(msg.contiguousAck) &&
      msg.contiguousAck > out.ackedUpTo &&
      msg.contiguousAck < out.totalChunks
    ) {
      out.ackedUpTo = msg.contiguousAck;
      out.backpressurePaused = false;
      for (const idx of Array.from(out.pendingNackSet)) {
        if (idx <= out.ackedUpTo) out.pendingNackSet.delete(idx);
      }
      const waiters = out.ackWaiters.splice(0);
      for (const fn of waiters) fn();
    }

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
    const baseIdx = (st.mode === 'disk' || st.mode === 'opfs')
      ? (st.nextWriteIndex || 0)
      : Math.max(0, (st.contiguousAck !== undefined ? st.contiguousAck : -1) + 1);
    const availableWindow = Math.max(0, ackWindowChunks - bufferedCount);
    // If st.buffered is full ONLY because baseIdx is missing (head-of-line gap), still request
    // up to 4 blocking gap chunks below the highest buffered index so disk writes unblock!
    if (availableWindow === 0) {
      if (!st.receivedSet.has(baseIdx) && baseIdx < st.totalChunks) {
        const blocking = [];
        const scanEnd = Math.min(st.totalChunks, baseIdx + ackWindowChunks);
        for (let i = baseIdx; i < scanEnd && blocking.length < 4; i++) {
          if (!st.receivedSet.has(i)) blocking.push(i);
        }
        return blocking;
      }
      return [];
    }
    const limit = Math.min(batchLimit, availableWindow);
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

  function getReceiverContiguousAck(st) {
    if (!st) return -1;
    if (st.mode === 'disk' || st.mode === 'opfs') {
      return Number.isInteger(st.nextWriteIndex) ? (st.nextWriteIndex - 1) : -1;
    }
    return Number.isInteger(st.contiguousAck) ? st.contiguousAck : -1;
  }

  function requestMissingChunks(st, opts = {}) {
    if (!st || st.aborted || st.closed || st.receivedSet.size >= st.totalChunks) return;
    if (st.mode === 'awaiting_disk' || st.opfsPending) {
      resetStallTimer(st);
      return;
    }
    const activeClient = (opts && opts.roomClient) || client;
    if (!canSendControlToRoom(activeClient)) {
      resetStallTimer(st);
      return;
    }
    const contiguousAck = getReceiverContiguousAck(st);
    if (opts.emitAck !== false && contiguousAck >= 0) {
      activeClient.sendEncrypted({ type: 'file_ack', transferId: st.transferId, index: contiguousAck }).catch(() => {});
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
      activeClient.sendEncrypted({ type: 'file_nack', transferId: st.transferId, missing, contiguousAck }).catch(() => {});
    }
    resetStallTimer(st);
  }

  async function flushDiskStream(st) {
    if (!st.writable || st.aborted) return;
    while (st.buffered.has(st.nextWriteIndex)) {
      const chunkBytes = st.buffered.get(st.nextWriteIndex);
      st.buffered.delete(st.nextWriteIndex);
      try {
        await st.writable.write(chunkBytes);
      } catch (writeErr) {
        await abortIncomingTransfer(
          st,
          `Disk stream write failed for ${st.name}: ${writeErr && writeErr.message ? writeErr.message : String(writeErr)}`
        );
        return;
      }
      st.nextWriteIndex += 1;
      if (canSendControlToRoom(client) && (st.nextWriteIndex % ACK_CADENCE_CHUNKS === 0 || st.nextWriteIndex === st.totalChunks)) {
        st.lastAckedSent = st.nextWriteIndex - 1;
        client.sendEncrypted({ type: 'file_ack', transferId: st.transferId, index: st.nextWriteIndex - 1 }).catch(() => {});
      }
    }
    if (st.nextWriteIndex === st.totalChunks && !st.closed) {
      st.closed = true;
      clearStallTimer(st);
      incomingFiles.delete(st.transferId);
      if (st.webLock) { st.webLock.release(); st.webLock = null; }
      if (st.heartbeatHeld) { st.heartbeatHeld = false; releaseTransferHeartbeat(); }
      if (st.wakeLockHeld) {
        st.wakeLockHeld = false;
        await releaseWakeLock();
      }
      const initialOpfsFileName = st.opfsFileName;
      try {
        try {
          await st.writable.close();
          st.writable = null;
        } catch (closeErr) {
          st.writable = null;
          if (st.mode === 'opfs' && st.opfsFileName) {
            await removeOpfsEntryByName(st.opfsFileName, st.opfsRoot);
            st.opfsFileName = null;
          }
          await deletePartialCheckpoint(st.transferId);
          appendMsg(
            'sys',
            `<span style="color:var(--err);">Failed to finalize disk stream for ${esc(st.name)}: ${esc(closeErr && closeErr.message ? closeErr.message : String(closeErr))}</span>`
          );
          return;
        }
        await deletePartialCheckpoint(st.transferId);
        if (st.mode === 'opfs' && st.opfsHandle) {
          let opfsFile;
          let verifiedSha = st.sha256 || null;
          try {
            opfsFile = await st.opfsHandle.getFile();
            if (st.sha256 && opfsFile) {
              const gotSha = await sha256FileStream(opfsFile);
              if (gotSha !== st.sha256) {
                await removeOpfsEntryByName(st.opfsFileName, st.opfsRoot);
                st.opfsFileName = null;
                appendMsg(
                  'sys',
                  `<span style="color:var(--err);">SHA-256 hash mismatch for ${esc(st.name)} — corrupted OPFS file discarded.</span>`
                );
                return;
              }
              verifiedSha = gotSha;
            }
          } catch (verifyErr) {
            if (st.opfsFileName) {
              await removeOpfsEntryByName(st.opfsFileName, st.opfsRoot);
              st.opfsFileName = null;
            }
            appendMsg(
              'sys',
              `<span style="color:var(--err);">Failed to read or verify OPFS file for ${esc(st.name)}: ${esc(verifyErr && verifyErr.message ? verifyErr.message : String(verifyErr))}</span>`
            );
            return;
          }
          if (canSendControlToRoom(client)) {
            client.sendEncrypted({ type: 'file_complete', transferId: st.transferId }).catch(() => {});
          }
          rememberBoundedId(completedIncomingIds, st.transferId);
          const safeName = sanitizeDownloadFilename(st.name);
          if (st.opfsFileName) {
            await addCompletedVaultEntry({
              transferId: st.transferId,
              opfsFileName: st.opfsFileName,
              name: safeName,
              size: st.size,
              mime: 'application/octet-stream',
              sha256: verifiedSha,
              completedAt: Date.now(),
              downloaded: false,
            });
          }
          const url = URL.createObjectURL(toSafeDownloadBlob(opfsFile));
          burnCleanupUrls.add(url);
          const dlId = 'dl-' + st.transferId;
          appendMsg(
            'peer',
            `<strong>Encrypted File Ready (OPFS Zero-RAM Disk Stream · Saved Offline):</strong> ${esc(safeName)} (${formatSize(st.size)} · ${st.totalChunks} PQ chunks · Per-Chunk SHA-256 Verified · &lt;15 MB RAM)<br/><a id="${esc(dlId)}" href="${url}" download="${esc(safeName)}" style="color:#22d3ee;">Download Decrypted File ↓</a>${CONVERSION_BANNER_HTML}`
          );
          const dlAnchor = $(dlId);
          if (dlAnchor) {
            dlAnchor.addEventListener('click', () => {
              markCompletedVaultDownloaded(st.transferId).catch(() => {});
            });
          }
          await triggerAutoDownload({
            url,
            filename: safeName,
            opfsFileName: st.opfsFileName || '',
            mime: 'application/octet-stream',
            size: st.size,
            transferId: st.transferId,
          });
        } else {
          if (canSendControlToRoom(client)) {
            client.sendEncrypted({ type: 'file_complete', transferId: st.transferId }).catch(() => {});
          }
          rememberBoundedId(completedIncomingIds, st.transferId);
          appendMsg(
            'peer',
            `<strong>Encrypted File Saved Directly to Disk:</strong> ${esc(st.name)} (${formatSize(st.size)} · ${st.totalChunks} PQ chunks · Per-Chunk SHA-256 Verified · &lt;5 MB RAM)${CONVERSION_BANNER_HTML}`
          );
        }
      } finally {
        if (initialOpfsFileName) activeOpfsFileNames.delete(initialOpfsFileName);
        if (st.opfsFileName) activeOpfsFileNames.delete(st.opfsFileName);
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
        if (st.writtenSet.size % CHECKPOINT_CADENCE_CHUNKS === 0 && st.writtenSet.size < st.totalChunks) {
          savePartialCheckpoint(st).catch(() => {});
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
    if (!meta || !meta.transferId || typeof meta.transferId !== 'string') return;
    const st = incomingFiles.get(meta.transferId);
    if (!st) {
      if (completedIncomingIds.has(meta.transferId)) {
        if (canSendControlToRoom(client)) {
          client.sendEncrypted({ type: 'file_complete', transferId: meta.transferId }).catch(() => {});
        }
        return;
      }
      if (abortedIncomingIds.has(meta.transferId)) return;
      if (!Number.isInteger(meta.index) || meta.index < 0 || meta.index >= ACK_WINDOW_CHUNKS * 4) return;
      if (meta.chunkSha256) {
        const gotHash = await sha256Hex(bytes);
        if (gotHash !== meta.chunkSha256) return;
      }
      const now = Date.now();
      pruneStaleOrphanChunks(now);
      let orphan = orphanChunksByTransfer.get(meta.transferId);
      if (!orphan) {
        if (orphanChunksByTransfer.size >= MAX_ORPHAN_TRANSFERS) {
          const oldestKey = orphanChunksByTransfer.keys().next().value;
          orphanChunksByTransfer.delete(oldestKey);
        }
        orphan = { chunks: new Map(), createdAt: now, lastNeedStartAt: 0 };
        orphanChunksByTransfer.set(meta.transferId, orphan);
      }
      if (orphan.chunks.size < ACK_WINDOW_CHUNKS && !orphan.chunks.has(meta.index)) {
        orphan.chunks.set(meta.index, { meta, bytes });
      }
      if (canSendControlToRoom(client) && now - orphan.lastNeedStartAt >= 2000) {
        orphan.lastNeedStartAt = now;
        client.sendEncrypted({ type: 'file_need_start', transferId: meta.transferId }).catch(() => {});
      }
      return;
    }
    if (st.aborted || st.closed) return;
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
    st.lastChunkAt = Date.now();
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
    const isBroadcast = Boolean(roomClient && roomClient.mode === 'broadcast');
    livestream = new QVeilLivestream.QVeilLivestreamController({
      roomClient,
      localVideoEl: $('local-video'),
      remoteVideoEl: $('remote-video'),
      enableFec: Boolean($('live-fec-toggle') && $('live-fec-toggle').checked),
      // Dual-delivery WebTransport (Chrome/Edge low-latency RX+TX) + HTTP/SSE universal mirror (Safari/Firefox/mobile) for 1:N broadcast only.
      enableWebTransportUpgrade: isBroadcast,
      enableWebTransportDualDelivery: isBroadcast,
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

  function handleRoomServerRestart({
    roomClient = client,
    incomingMap = incomingFiles,
    outgoingMap = outgoingFiles,
    livestreamCtrl = livestream,
    requestMissingFn = requestMissingChunks,
  } = {}) {
    if (!roomClient || roomClient.state !== 'connected') return;
    if (incomingMap && typeof incomingMap.values === 'function') {
      for (const st of incomingMap.values()) {
        if (!st || st.aborted || st.closed || st.receivedSet.size >= st.totalChunks) continue;
        const contiguousAck = getReceiverContiguousAck(st);
        if (contiguousAck >= 0 && canSendControlToRoom(roomClient)) {
          roomClient.sendEncrypted({ type: 'file_ack', transferId: st.transferId, index: contiguousAck }).catch(() => {});
        }
        if (typeof requestMissingFn === 'function') {
          requestMissingFn(st, { emitAck: false, roomClient });
        }
      }
    }
    if (outgoingMap && typeof outgoingMap.values === 'function') {
      for (const out of outgoingMap.values()) {
        if (!out || out.expired || out.completed) continue;
        if (out.ackedUpTo === -1 && canSendControlToRoom(roomClient)) {
          const startPayload = out.fileStartPayload || {
            type: 'file_start',
            transferId: out.transferId,
            name: out.file && out.file.name ? out.file.name : 'file.bin',
            mime: (out.file && out.file.type) || 'application/octet-stream',
            size: out.file ? out.file.size : 0,
            totalChunks: out.totalChunks,
            chunkBytes: out.chunkBytes || FILE_CHUNK_BYTES,
            integrity: 'per-chunk-sha256',
          };
          roomClient.sendEncrypted(startPayload).catch(() => {});
        }
      }
    }
    if (roomClient.mode === 'broadcast' && roomClient.role === 'initiator' && livestreamCtrl && livestreamCtrl._broadcasting) {
      const republish = async () => {
        if (typeof livestreamCtrl.publishBroadcastAnnounce === 'function') {
          await livestreamCtrl.publishBroadcastAnnounce();
        }
        if (
          livestreamCtrl._txInitSegment &&
          livestreamCtrl._txInitSegment.length > 0 &&
          typeof livestreamCtrl.sendLiveChunk === 'function'
        ) {
          await livestreamCtrl.sendLiveChunk(livestreamCtrl._txInitSegment, {
            isInit: true,
            isInitRepin: true,
            mimeType: livestreamCtrl.mimeType,
            mode: livestreamCtrl.mode,
          });
        }
      };
      if (livestreamCtrl._sendQueue && typeof livestreamCtrl._sendQueue.then === 'function') {
        livestreamCtrl._sendQueue = livestreamCtrl._sendQueue.then(republish).catch(() => {});
      } else {
        republish().catch(() => {});
      }
    }
  }

  async function startRoom(roomId, role, { pairingPin = '', expectedInitiatorKeyHash = '', mode = 'p2p', broadcastKeyHex = '', joinToken = '', castTicket = '' } = {}) {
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
        joinToken,
        castTicket,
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
                requestRoomJoinToken(roomId).then((jt) => {
                  if (!jt || !activeBroadcastMeta || activeBroadcastMeta.roomId !== roomId) return;
                  activeBroadcastMeta.joinToken = jt;
                  const withJt = buildBroadcastInviteUrl(activeBroadcastMeta);
                  if ($('broadcast-invite-link')) $('broadcast-invite-link').textContent = withJt;
                  if ($('invite-link')) $('invite-link').textContent = withJt;
                }).catch(() => {});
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
        onServerRestart() {
          handleRoomServerRestart({
            roomClient: client,
            incomingMap: incomingFiles,
            outgoingMap: outgoingFiles,
            livestreamCtrl: livestream,
          });
        },
        onBinaryChunkMissing() {
          // Immediately trigger missing-chunk NACK & ACK sync instead of waiting 6s when a chunk returns 404/fails!
          if (missingChunkNackTimer) return;
          missingChunkNackTimer = setTimeout(() => {
            missingChunkNackTimer = null;
            for (const st of incomingFiles.values()) {
              if (!st || st.aborted || st.closed || st.opfsPending || st.mode === 'awaiting_disk') continue;
              if (st.receivedSet.size < st.totalChunks) {
                requestMissingChunks(st);
              }
            }
          }, 300);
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
            if (!out || out.expired || out.completed) return;
            const hasMissing = Array.isArray(msg.missing) && msg.missing.length > 0;
            const hasContiguousAck = Number.isInteger(msg.contiguousAck) && msg.contiguousAck > out.ackedUpTo;
            if (!hasMissing && !hasContiguousAck) return;
            await drainOutgoingNacks(out, msg);
          } else if (msg.type === 'file_resume') {
            const out = outgoingFiles.get(msg.transferId);
            if (!out || out.expired || out.completed || out.isBroadcast) return;
            await handleFileResumeOnSender(
              out,
              msg,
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
          } else if (msg.type === 'file_need_start') {
            const out = outgoingFiles.get(msg.transferId);
            if (!out || out.expired || out.completed || out.isBroadcast) return;
            const now = Date.now();
            if (now - (out.lastStartResendAt || 0) < 1500) return;
            out.lastStartResendAt = now;
            touchOutgoingTransfer(out, now);
            if (out.fileStartPayload && canSendControlToRoom(client)) {
              client.sendEncrypted(out.fileStartPayload).catch(() => {});
            }
          } else if (msg.type === 'file_ack_probe') {
            if (!msg.transferId || typeof msg.transferId !== 'string') return;
            if (!canSendControlToRoom(client)) return;
            if (completedIncomingIds.has(msg.transferId)) {
              client.sendEncrypted({ type: 'file_complete', transferId: msg.transferId }).catch(() => {});
              return;
            }
            const st = incomingFiles.get(msg.transferId);
            if (!st) {
              if (!abortedIncomingIds.has(msg.transferId)) {
                client.sendEncrypted({ type: 'file_need_start', transferId: msg.transferId }).catch(() => {});
              }
              return;
            }
            if (st.aborted || st.closed) return;
            if (st.opfsPending || st.mode === 'awaiting_disk') {
              st.sentOpfsBackpressure = true;
              client.sendEncrypted({
                type: 'file_backpressure',
                transferId: st.transferId,
                paused: true,
                reason: st.opfsPending ? 'initializing_opfs' : 'awaiting_disk',
              }).catch(() => {});
              return;
            }
            requestMissingChunks(st, { emitAck: true });
          } else if (msg.type === 'file_end') {
            const st = incomingFiles.get(msg.transferId);
            if (!st || st.aborted || st.closed) return;
            st.endReceived = true;
            if (st.receivedSet.size < st.totalChunks && st.mode !== 'awaiting_disk' && !st.opfsPending) {
              const sinceLast = Date.now() - (st.lastChunkAt || 0);
              if (sinceLast < 1200) {
                setTimeout(() => {
                  if (!st.aborted && !st.closed && st.receivedSet.size < st.totalChunks && st.mode !== 'awaiting_disk' && !st.opfsPending) {
                    requestMissingChunks(st);
                  }
                }, 1200 - sinceLast);
              } else {
                requestMissingChunks(st);
              }
            }
          } else if (msg.type === 'file_start') {
            if (!msg.transferId || typeof msg.transferId !== 'string') {
              appendMsg('sys', `<span style="color:var(--err);">Rejected invalid file_start metadata for ${esc(msg.name || 'unknown')}.</span>`);
              return;
            }
            if (completedIncomingIds.has(msg.transferId)) {
              if (canSendControlToRoom(client)) {
                client.sendEncrypted({ type: 'file_complete', transferId: msg.transferId }).catch(() => {});
              }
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
            if (incomingFiles.has(msg.transferId)) {
              const existing = incomingFiles.get(msg.transferId);
              if (
                existing &&
                existing.size === msg.size &&
                existing.totalChunks === msg.totalChunks &&
                existing.chunkBytes === chunkBytes
              ) {
                // Idempotent file_start re-sync from sender stall probe: reply with exact ACK/NACK progress!
                if (!existing.aborted && !existing.closed && !existing.opfsPending && existing.mode !== 'awaiting_disk') {
                  requestMissingChunks(existing, { emitAck: true });
                }
              } else {
                appendMsg('sys', `<span style="color:var(--err);">Rejected conflicting duplicate file_start for transfer ${esc(msg.transferId)}.</span>`);
              }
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
            const safeFileName = sanitizeDownloadFilename(msg.name || 'file.bin');
            const st = {
              transferId: msg.transferId,
              name: safeFileName,
              mime: 'application/octet-stream',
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
              lastChunkAt: Date.now(),
              wakeLockHeld: true,
              heartbeatHeld: true,
              webLock: acquireTransferWebLock(msg.transferId),
              stallTimer: null,
              aborted: false,
              closed: false,
              progId,
            };
            incomingFiles.set(msg.transferId, st);
            acquireWakeLock().catch(() => {});
            acquireTransferHeartbeat();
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
                `Notice: OPFS disk storage is unavailable (e.g., Private Browsing quota 0) — receiving ${esc(st.name)} (${formatSize(msg.size)}) in browser RAM.`
              );
            }

            const diskBtnHtml = canDisk
              ? ` <button id="${esc(diskBtnId)}" class="primary" type="button" style="padding:5px 10px;font-size:12px;margin-top:6px;">Save Directly to Disk</button>`
              : '';
            appendMsg(
              'sys',
              `<span id="${esc(progId)}">${renderProgressHtml({
                direction: 'Receiving',
                name: st.name,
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
              const existingCkpt = await loadPartialCheckpoint(msg.transferId);
              const canResumeCkpt = Boolean(
                existingCkpt &&
                existingCkpt.size === msg.size &&
                existingCkpt.totalChunks === msg.totalChunks &&
                existingCkpt.chunkBytes === chunkBytes &&
                existingCkpt.receivedIndices.length > 0
              );
              const opfs = await openOpfsWithFallback(msg.transferId, msg.size, { resume: canResumeCkpt });
              st.opfsPending = false;
              if (opfs && !st.aborted && !st.closed && st.mode !== 'disk') {
                if (canResumeCkpt && opfs.fileName === existingCkpt.opfsFileName) {
                  for (const idx of existingCkpt.receivedIndices) {
                    if (Number.isInteger(idx) && idx >= 0 && idx < st.totalChunks) {
                      st.receivedSet.add(idx);
                      st.writtenSet.add(idx);
                    }
                  }
                  st.received = st.receivedSet.size;
                  while (st.writtenSet.has(st.contiguousAck + 1)) {
                    st.contiguousAck += 1;
                  }
                  st.nextWriteIndex = st.contiguousAck + 1;
                  if (canSendControlToRoom(client)) {
                    const resumeMsg = buildFileResumeMessage(st);
                    if (resumeMsg && resumeMsg.haveCount > 0) {
                      client.sendEncrypted(resumeMsg).catch(() => {});
                    }
                  }
                }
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
                    if (opfs.fileName) {
                      await removeOpfsEntryByName(opfs.fileName, opfs.root);
                    }
                  }
                }
                if (!st.aborted && !st.closed && st.mode !== 'disk') {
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
              if (st.sentOpfsBackpressure && canSendControlToRoom(client)) {
                st.sentOpfsBackpressure = false;
                client.sendEncrypted({ type: 'file_backpressure', transferId: st.transferId, paused: false }).catch(() => {});
              }
              if (st.endReceived && !st.closed && !st.aborted && st.receivedSet.size < st.totalChunks) {
                requestMissingChunks(st);
              }
            }
            // Replay any orphan chunks that arrived before file_start (e.g. out-of-order delivery or eviction recovery)
            const bufferedOrphans = orphanChunksByTransfer.get(msg.transferId);
            if (bufferedOrphans) {
              orphanChunksByTransfer.delete(msg.transferId);
              const orderedOrphans = Array.from(bufferedOrphans.chunks.entries()).sort((a, b) => a[0] - b[0]);
              for (const [, entry] of orderedOrphans) {
                if (st.aborted || st.closed) break;
                await handleIncomingFileChunk(entry.meta, entry.bytes);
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

    const txWebLock = acquireTransferWebLock(transferId);
    await acquireWakeLock();
    acquireTransferHeartbeat();
    try {
      out.fileStartPayload = {
        type: 'file_start',
        transferId,
        name: file.name,
        mime: file.type || 'application/octet-stream',
        size: file.size,
        totalChunks,
        chunkBytes: FILE_CHUNK_BYTES,
        integrity: 'per-chunk-sha256',
      };
      await client.sendEncrypted(out.fileStartPayload);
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
              const waitElapsed = Date.now() - stallStartedAt;
              if (!out.backpressurePaused && waitElapsed >= ACK_STALL_TIMEOUT_MS) {
                fatalErr = new Error('File transfer stalled: peer did not acknowledge chunks within 60s.');
                return;
              }
              // Actively self-heal stalls: poll relay directly (bypassing any half-open SSE) and probe peer!
              const nowMs = Date.now();
              if (waitElapsed >= SENDER_PROBE_INTERVAL_MS && nowMs - (out.lastProbeAt || 0) >= SENDER_PROBE_INTERVAL_MS) {
                out.lastProbeAt = nowMs;
                out.probeCount = (out.probeCount || 0) + 1;
                if (typeof client.nudgePoll === 'function') {
                  client.nudgePoll().catch(() => {});
                }
                client.sendEncrypted({
                  type: 'file_ack_probe',
                  transferId,
                  highestSent: out.highestSent,
                  totalChunks,
                }).catch(() => {});
                if (out.ackedUpTo === -1 && out.probeCount >= 2 && out.fileStartPayload) {
                  client.sendEncrypted(out.fileStartPayload).catch(() => {});
                }
                const progEl = $(progId);
                if (progEl) {
                  const confirmed = Math.max(0, out.ackedUpTo + 1);
                  progEl.innerHTML = renderProgressHtml({
                    direction: 'Sending',
                    name: file.name,
                    doneChunks: completedChunks,
                    totalChunks,
                    doneBytes: sentBytes,
                    totalBytes: file.size,
                    startedAt,
                    extraNote: out.backpressurePaused
                      ? 'peer preparing disk stream…'
                      : `waiting for peer ACK (${confirmed}/${totalChunks} confirmed · probing…)`,
                  });
                }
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
                  ? 2500
                  : Math.max(50, ACK_STALL_TIMEOUT_MS - (Date.now() - stallStartedAt));
                const t = setTimeout(onWake, Math.min(2500, remaining));
                out.ackWaiters.push(onWake);
              });
              if (out.ackedUpTo > lastAcked) {
                lastAcked = out.ackedUpTo;
                stallStartedAt = Date.now();
                out.probeCount = 0;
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
        // Post-upload confirmation safety net: if file_complete hasn't arrived within 4s/10s, probe peer & nudge poll
        for (const delayMs of [4000, 10000]) {
          const confirmTimer = setTimeout(() => {
            burnCleanupTimers.delete(confirmTimer);
            if (!out.completed && !out.expired && client && client.state === 'connected') {
              if (typeof client.nudgePoll === 'function') client.nudgePoll().catch(() => {});
              client.sendEncrypted({
                type: 'file_ack_probe',
                transferId,
                highestSent: out.highestSent,
                totalChunks,
              }).catch(() => {});
            }
          }, delayMs);
          if (typeof confirmTimer.unref === 'function') confirmTimer.unref();
          burnCleanupTimers.add(confirmTimer);
        }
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
      txWebLock.release();
      releaseTransferHeartbeat();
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
      if (st.webLock) { st.webLock.release(); st.webLock = null; }
      if (st.heartbeatHeld) { st.heartbeatHeld = false; releaseTransferHeartbeat(); }
      if (st.writable) { try { st.writable.abort(); } catch (_e) {} }
      // Preserve checkpointed partial OPFS files if we already wrote chunks so reload can resume;
      // otherwise abort and clean up incomplete temp files. Completed vault files are NEVER deleted here.
      if (st.opfsWorker) {
        const w = st.opfsWorker;
        st.opfsWorker = null;
        if (st.writtenSet && st.writtenSet.size > 0) {
          savePartialCheckpoint(st).catch(() => {});
          try { w.terminate(); } catch (_e) {}
        } else {
          w.abort().catch(() => {});
        }
      } else if (!(st.writtenSet && st.writtenSet.size > 0)) {
        cleanupOpfsFile(st).catch(() => {});
      }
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
    orphanChunksByTransfer.clear();
    completedIncomingIds.clear();
    abortedIncomingIds.clear();
    if (missingChunkNackTimer) {
      clearTimeout(missingChunkNackTimer);
      missingChunkNackTimer = null;
    }
    for (const u of burnCleanupUrls) {
      try { URL.revokeObjectURL(u); } catch (_e) {}
    }
    burnCleanupUrls.clear();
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
        const jt = await requestRoomJoinToken(id);
        const link = `${location.origin}/drop#r=${encodeURIComponent(id)}&ik=${encodeURIComponent(ikHash)}${jt ? `&jt=${encodeURIComponent(jt)}` : ''}${pin ? '&pin=1' : ''}`;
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

    let pendingAsyncDrop = null;

    async function runAsyncReceive(parsedAsync, pinValue = '') {
      if (!parsedAsync) return;
      const box = $('async-receive-box');
      const statusEl = $('async-rx-status');
      const progEl = $('async-rx-progress');
      const doneEl = $('async-rx-done');
      const pinRow = $('async-rx-pin-row');
      if (box) box.classList.remove('hidden');
      if (doneEl) {
        doneEl.classList.add('hidden');
        doneEl.innerHTML = '';
      }
      if (statusEl) {
        statusEl.textContent = `Fetching & decrypting ${parsedAsync.dropId} straight into OPFS zero-RAM disk…`;
      }
      try {
        const result = await downloadAsyncDrop({
          dropId: parsedAsync.dropId,
          dropKeyBytes: parsedAsync.dropKeyBytes,
          pin: pinValue,
          baseUrl: (parsedAsync.origin && typeof location !== 'undefined' && parsedAsync.origin === location.origin) ? '' : (parsedAsync.origin || ''),
          onProgress(p) {
            if (progEl) {
              progEl.innerHTML = renderProgressHtml({
                direction: 'Decrypting',
                name: p.name,
                doneChunks: p.doneChunks,
                totalChunks: p.totalChunks,
                doneBytes: p.doneBytes,
                totalBytes: p.totalBytes,
                startedAt: p.startedAt,
                extraNote: p.storageMode === 'opfs_worker'
                  ? 'OPFS Worker zero-RAM disk'
                  : (p.storageMode === 'opfs' ? 'OPFS zero-RAM disk' : 'RAM fallback'),
              });
            }
          },
        });
        if (pinRow) pinRow.classList.add('hidden');
        if (statusEl) {
          const burnText = result.consumed ? ' · Server copy burned automatically' : '';
          const ad = result.autoDownload || {};
          const autoText = (ad.deferred || ad.userActivated === false || ad.usedServiceWorker || !ad.triggered)
            ? ' · Saved to Local Vault — click Download below if browser blocked automatic save'
            : ' · Auto-download attempted — click Download below if browser blocked automatic save';
          statusEl.textContent = `Verified SHA-256: ${result.meta.name} (${formatSize(result.meta.size)})${burnText}${autoText}`;
        }
        if (doneEl) {
          doneEl.classList.remove('hidden');
          const row = document.createElement('div');
          row.className = 'row';
          if (result.opfsFileName) {
            const dlBtn = document.createElement('button');
            dlBtn.type = 'button';
            dlBtn.className = 'primary';
            dlBtn.textContent = `Download ${result.meta.name} ↓`;
            dlBtn.addEventListener('click', async () => {
              await downloadVaultEntry({
                transferId: result.dropId,
                opfsFileName: result.opfsFileName,
                name: result.meta.name,
                size: result.meta.size,
                fallbackUrl: result.url,
              });
            });
            row.appendChild(dlBtn);
          } else if (result.url) {
            const a = document.createElement('a');
            a.className = 'btn primary';
            a.href = result.url;
            a.download = sanitizeDownloadFilename(result.meta.name);
            a.textContent = `Download ${result.meta.name} ↓`;
            a.addEventListener('click', () => {
              markCompletedVaultDownloaded(result.dropId).catch(() => {});
            });
            row.appendChild(a);
          }
          if (result.opfsFileName) {
            const burnLocal = document.createElement('button');
            burnLocal.type = 'button';
            burnLocal.className = 'danger';
            burnLocal.textContent = 'Burn Offline Copy';
            burnLocal.addEventListener('click', async () => {
              await burnCompletedVaultEntry(result.dropId);
              doneEl.classList.add('hidden');
            });
            row.appendChild(burnLocal);
          }
          doneEl.appendChild(row);
          const convWrap = document.createElement('div');
          convWrap.innerHTML = CONVERSION_BANNER_HTML;
          if (convWrap.firstChild) doneEl.appendChild(convWrap.firstChild);
        }
      } catch (err) {
        if (statusEl) {
          statusEl.innerHTML = `<span style="color:var(--err);">${esc(err && err.message ? err.message : String(err))}</span>`;
        }
        if (parsedAsync.pinRequired && pinRow) {
          pinRow.classList.remove('hidden');
        }
      }
    }

    async function handleAsyncFileSelected(file) {
      if (!file) return;
      maybeRequestNotificationPermission();
      const progEl = $('async-tx-progress');
      const invBox = $('async-invite-box');
      const invLink = $('async-invite-link');
      const invPinNote = $('async-invite-pin-note');
      const invPinVal = $('async-invite-pin-val');
      const invMeta = $('async-invite-meta');
      const pin = ($('async-pin-input') && $('async-pin-input').value || '').trim();
      const burnAfterDownload = Boolean(!$('async-burn-toggle') || $('async-burn-toggle').checked);
      if (invBox) invBox.classList.add('hidden');
      if (progEl) {
        progEl.innerHTML = renderProgressHtml({
          direction: 'Encrypting & Uploading',
          name: file.name,
          doneChunks: 0,
          totalChunks: Math.max(1, Math.ceil(file.size / ASYNC_CHUNK_BYTES)),
          doneBytes: 0,
          totalBytes: file.size,
          startedAt: Date.now(),
          extraNote: 'AES-256-GCM · 4-way parallel · 0 MB server RAM',
        });
      }
      try {
        const res = await uploadAsyncDropFile(file, {
          pin,
          burnAfterDownload,
          onProgress(p) {
            if (progEl) {
              progEl.innerHTML = renderProgressHtml({
                direction: 'Encrypting & Uploading',
                name: p.name,
                doneChunks: p.doneChunks,
                totalChunks: p.totalChunks,
                doneBytes: p.doneBytes,
                totalBytes: p.totalBytes,
                startedAt: p.startedAt,
                extraNote: 'AES-256-GCM · 4-way parallel',
              });
            }
          },
        });
        activeAsyncUpload = res;
        if (invLink) invLink.textContent = res.shareUrl;
        if (invPinNote && invPinVal) {
          if (pin) {
            invPinVal.textContent = pin;
            invPinNote.classList.remove('hidden');
          } else {
            invPinNote.classList.add('hidden');
          }
        }
        if (invMeta) {
          const ttlMin = Math.round((res.ttlSec || 7200) / 60);
          invMeta.textContent = `${file.name} (${formatSize(file.size)} · ${res.totalChunks} chunks · SHA-256 ${res.sha256.slice(0, 12)}… · expires in ${ttlMin} min${res.burnAfterDownload ? ' · burn after download' : ''})`;
        }
        if (invBox) invBox.classList.remove('hidden');
      } catch (err) {
        if (progEl) {
          progEl.innerHTML = `<span style="color:var(--err);font-size:13px;">Async upload failed: ${esc(err && err.message ? err.message : String(err))}</span>`;
        }
      }
    }

    if ($('auto-download-toggle')) {
      $('auto-download-toggle').checked = isAutoDownloadEnabled();
      $('auto-download-toggle').addEventListener('change', (e) => {
        setAutoDownloadEnabled(Boolean(e.target.checked));
      });
    }

    if ($('async-gen-pin-btn') && $('async-pin-input')) {
      $('async-gen-pin-btn').addEventListener('click', () => {
        $('async-pin-input').value = generateSixDigitPin();
      });
    }

    if ($('async-file-dropzone') && $('async-file-input')) {
      const adz = $('async-file-dropzone');
      adz.addEventListener('click', () => $('async-file-input').click());
      adz.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          $('async-file-input').click();
        }
      });
      $('async-file-input').addEventListener('change', (e) => {
        const f = e.target.files && e.target.files[0];
        e.target.value = '';
        if (f) handleAsyncFileSelected(f);
      });
      adz.addEventListener('dragover', (e) => {
        e.preventDefault();
        adz.classList.add('drag');
      });
      adz.addEventListener('dragleave', () => adz.classList.remove('drag'));
      adz.addEventListener('drop', (e) => {
        e.preventDefault();
        adz.classList.remove('drag');
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
          handleAsyncFileSelected(e.dataTransfer.files[0]);
        }
      });
    }

    if ($('copy-async-link-btn')) {
      $('copy-async-link-btn').addEventListener('click', () => {
        copyTextFromElement($('async-invite-link'), $('copy-async-link-btn'), 'Copy Async Drop Link');
      });
    }

    if ($('burn-async-drop-btn')) {
      $('burn-async-drop-btn').addEventListener('click', async () => {
        if (!activeAsyncUpload) return;
        const btn = $('burn-async-drop-btn');
        btn.disabled = true;
        try {
          await burnAsyncDrop({
            dropId: activeAsyncUpload.dropId,
            deleteToken: activeAsyncUpload.deleteToken,
          });
          activeAsyncUpload = null;
          if ($('async-invite-box')) $('async-invite-box').classList.add('hidden');
          if ($('async-tx-progress')) {
            $('async-tx-progress').innerHTML = '<span style="color:var(--ok);font-size:13px;">Async drop burned &amp; erased from server disk.</span>';
          }
        } catch (err) {
          if ($('async-tx-progress')) {
            $('async-tx-progress').innerHTML = `<span style="color:var(--err);font-size:13px;">${esc(err && err.message ? err.message : String(err))}</span>`;
          }
        } finally {
          btn.disabled = false;
        }
      });
    }

    if ($('async-rx-start-btn')) {
      $('async-rx-start-btn').addEventListener('click', async () => {
        if (!pendingAsyncDrop) return;
        maybeRequestNotificationPermission();
        const pinVal = ($('async-rx-pin-input') && $('async-rx-pin-input').value || '').trim();
        if (pendingAsyncDrop.pinRequired && !pinVal) {
          if ($('async-rx-status')) $('async-rx-status').textContent = 'Please enter the 6-digit Pairing PIN to decrypt this drop.';
          if ($('async-rx-pin-input')) $('async-rx-pin-input').focus();
          return;
        }
        await runAsyncReceive(pendingAsyncDrop, pinVal);
      });
    }
    if ($('async-rx-pin-input')) {
      $('async-rx-pin-input').addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && $('async-rx-start-btn')) {
          $('async-rx-start-btn').click();
        }
      });
    }

    $('join-room-btn').addEventListener('click', async () => {
      if (isStartingRoom) return;
      const rawInput = $('join-room-input').value;
      const parsedAsync = parseAsyncDropUrl(rawInput);
      if (parsedAsync) {
        pendingAsyncDrop = parsedAsync;
        const pinVal = ($('join-pin-input') && $('join-pin-input').value || '').trim();
        if (parsedAsync.pinRequired && !pinVal) {
          if ($('async-receive-box')) $('async-receive-box').classList.remove('hidden');
          if ($('async-rx-pin-row')) $('async-rx-pin-row').classList.remove('hidden');
          if ($('async-rx-pin-input')) $('async-rx-pin-input').focus();
          return;
        }
        await runAsyncReceive(parsedAsync, pinVal);
        return;
      }
      const parsed = parseInviteString(rawInput);
      if (!parsed || !parsed.roomId) return;
      const btn = $('join-room-btn');
      isStartingRoom = true;
      btn.disabled = true;
      const pin = $('join-pin-input').value.trim();
      const usePending = pendingInvite && pendingInvite.roomId === parsed.roomId;
      const mode = parsed.mode === 'broadcast' || (usePending && pendingInvite.mode === 'broadcast') ? 'broadcast' : 'p2p';
      const broadcastKeyHex = parsed.bk || (usePending ? pendingInvite.bk : '');
      const joinToken = parsed.jt || (usePending ? pendingInvite.jt : '');
      const castTicket = parsed.ct || (usePending ? pendingInvite.ct : '');
      try {
        await startRoom(parsed.roomId, 'responder', {
          pairingPin: pin,
          expectedInitiatorKeyHash: parsed.ik || (usePending ? pendingInvite.ik : ''),
          mode,
          broadcastKeyHex,
          joinToken,
          castTicket,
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
          joinToken: pendingInvite.jt || '',
          castTicket: pendingInvite.ct || '',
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

    async function refreshDropWallStatus(hasInvitedJt = false) {
      const panel = $('wall-access-panel');
      const pill = $('wall-status-pill');
      const powBtn = $('wall-pow-btn');
      const subCta = $('wall-subscribe-cta');
      const invitedBadge = $('invited-access-badge');
      try {
        const resp = await fetch('/api/qveil/wall/status');
        if (!resp.ok) return null;
        const st = await resp.json();
        activeWallStatus = st;
        if (subCta && st.subscribeUrl) subCta.href = st.subscribeUrl;
        if (st.mode === 'open') {
          if (panel) panel.classList.add('hidden');
          if (pill) pill.classList.add('hidden');
          if (invitedBadge) invitedBadge.classList.add('hidden');
          return st;
        }
        if (st.unlocked) {
          if (panel) panel.classList.add('hidden');
          if (pill) {
            pill.textContent = `Q-Veil Pass: ${String(st.tier || 'active').toUpperCase()}`;
            pill.classList.remove('hidden');
            pill.classList.add('ok');
          }
          return st;
        }
        if (pill) {
          pill.textContent = hasInvitedJt ? 'Invited Recipient' : 'Access Wall Locked';
          pill.classList.remove('hidden');
          if (hasInvitedJt) pill.classList.add('ok');
        }
        if (hasInvitedJt) {
          if (invitedBadge) invitedBadge.classList.remove('hidden');
          if (panel) panel.classList.add('hidden');
        } else {
          if (invitedBadge) invitedBadge.classList.add('hidden');
          if (panel) panel.classList.remove('hidden');
        }
        if (powBtn) {
          if (st.powRequired) powBtn.classList.remove('hidden');
          else powBtn.classList.add('hidden');
        }
        return st;
      } catch (_e) {
        return null;
      }
    }

    if ($('wall-unlock-btn')) {
      const doWallUnlock = async () => {
        const input = $('wall-cred-input');
        const statusEl = $('wall-panel-status');
        const btn = $('wall-unlock-btn');
        const raw = (input && input.value || '').trim();
        if (!raw) {
          if (statusEl) statusEl.textContent = 'Please enter a QV-... Pass Key or QVI-... Invite Code.';
          return;
        }
        const payload = raw.startsWith('QVI-')
          ? { inviteCode: raw }
          : (raw.startsWith('QV-') ? { accessKey: raw } : { voucher: raw });
        btn.disabled = true;
        if (statusEl) statusEl.textContent = 'Verifying Q-Veil access credential...';
        try {
          const resp = await fetch('/api/qveil/wall/unlock', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          });
          const data = await resp.json();
          if (!resp.ok || !data.ok) {
            if (statusEl) statusEl.innerHTML = `<span style="color:var(--err);">${esc(data.error || `Unlock failed (HTTP ${resp.status})`)}</span>`;
          } else {
            if (statusEl) statusEl.innerHTML = `<span style="color:var(--ok);">Unlocked (${esc(data.tier)} tier)!</span>`;
            if (input) input.value = '';
            await refreshDropWallStatus(false);
          }
        } catch (err) {
          if (statusEl) statusEl.innerHTML = `<span style="color:var(--err);">${esc(err && err.message ? err.message : String(err))}</span>`;
        } finally {
          btn.disabled = false;
        }
      };
      $('wall-unlock-btn').addEventListener('click', doWallUnlock);
      if ($('wall-cred-input')) {
        $('wall-cred-input').addEventListener('keydown', (e) => {
          if (e.key === 'Enter') doWallUnlock();
        });
      }
    }

    if ($('wall-pow-btn')) {
      $('wall-pow-btn').addEventListener('click', async () => {
        const btn = $('wall-pow-btn');
        const statusEl = $('wall-panel-status');
        btn.disabled = true;
        try {
          if (statusEl) statusEl.textContent = 'Requesting SHA-256 anti-abuse challenge...';
          const ch = await fetch('/api/qveil/wall/challenge').then((r) => r.json());
          if (statusEl) statusEl.textContent = `Solving ${ch.bits}-bit SHA-256 Proof-of-Work locally in your browser...`;
          const nonce = await solveBrowserPowChallenge(ch.challenge, ch.bits, (n) => {
            if (statusEl) statusEl.textContent = `Solving ${ch.bits}-bit PoW (${n.toLocaleString()} hashes)...`;
          });
          const resp = await fetch('/api/qveil/wall/unlock', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ challenge: ch.challenge, nonce }),
          });
          const data = await resp.json();
          if (!resp.ok || !data.ok) {
            if (statusEl) statusEl.innerHTML = `<span style="color:var(--err);">${esc(data.error || `PoW unlock failed (HTTP ${resp.status})`)}</span>`;
          } else {
            if (statusEl) statusEl.innerHTML = '<span style="color:var(--ok);">PoW verified — Free Tier unlocked!</span>';
            await refreshDropWallStatus(false);
          }
        } catch (err) {
          if (statusEl) statusEl.innerHTML = `<span style="color:var(--err);">${esc(err && err.message ? err.message : String(err))}</span>`;
        } finally {
          btn.disabled = false;
        }
      });
    }

    // Boot: register Service Worker, sweep stale OPFS BEFORE launching async receive, restore vault banner
    registerDropServiceWorker().catch(() => {});
    (async () => {
      try {
        await sweepStaleOpfsFiles().catch(() => {});
        renderCompletedVaultBanner().catch(() => {});
        const asyncLink = parseAsyncDropUrl(location.href);
        const earlyInvite = !asyncLink ? parseInviteString(location.href) : null;
        const hasInvitedJt = Boolean(earlyInvite && earlyInvite.roomId && (earlyInvite.jt || earlyInvite.ct) && (location.hash.includes('r=') || location.search.includes('room=')));
        await refreshDropWallStatus(hasInvitedJt);
        if (asyncLink) {
          pendingAsyncDrop = asyncLink;
          if ($('async-receive-box')) $('async-receive-box').classList.remove('hidden');
          if (asyncLink.pinRequired) {
            if ($('async-rx-pin-row')) $('async-rx-pin-row').classList.remove('hidden');
            if ($('async-rx-status')) {
              $('async-rx-status').textContent = `Async Drop ${asyncLink.dropId} requires the 6-digit Pairing PIN to decrypt and auto-download.`;
            }
            if ($('async-rx-pin-input')) $('async-rx-pin-input').focus();
          } else {
            runAsyncReceive(asyncLink, '').catch(() => {});
          }
        }
        await ensurePqc();
        const invite = parseInviteString(location.href);
        if (!asyncLink && invite && invite.roomId && (location.hash.includes('r=') || location.search.includes('room='))) {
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
      SW_URL,
      WALL_SUBSCRIBE_URL,
      CONVERSION_BANNER_HTML,
      requestRoomJoinToken,
      solveBrowserPowChallenge,
      AUTO_DOWNLOAD_STORAGE_KEY,
      VAULT_MANIFEST_NAME,
      VAULT_TTL_MS,
      ASYNC_CHUNK_BYTES,
      ASYNC_CONCURRENCY,
      ASYNC_DROP_ID_RE,
      isBroadcastViewerClient,
      canSendControlToRoom,
      isStaleOpfsTempFile,
      sanitizeDownloadFilename,
      toSafeDownloadBlob,
      detectUserActivation,
      activeOpfsFileNames,
      downloadVaultEntry,
      selectIncomingStoragePlan,
      tryOpenOpfsMainThread,
      createOpfsWorkerHandle,
      tryOpenOpfsWorker,
      openOpfsWithFallback,
      sweepStaleOpfsFiles,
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
      getReceiverContiguousAck,
      requestMissingChunks,
      flushDiskStream,
      finalizeOpfsWorkerTransfer,
      handleRoomServerRestart,
      clickDownloadAnchor,
      // Auto-download, OPFS Vault, Anti-Throttle, Partial Resume & Async Drop exports
      isAutoDownloadEnabled,
      setAutoDownloadEnabled,
      registerDropServiceWorker,
      requestSwDownloadUrl,
      triggerAutoDownload,
      flushPendingVisibilityDownloads,
      pendingVisibilityDownloads,
      acquireTransferWebLock,
      createHeartbeatController,
      readCompletedVaultManifest,
      writeCompletedVaultManifest,
      addCompletedVaultEntry,
      markCompletedVaultDownloaded,
      burnCompletedVaultEntry,
      pruneExpiredVaultEntries,
      savePartialCheckpoint,
      loadPartialCheckpoint,
      deletePartialCheckpoint,
      buildFileResumeMessage,
      handleFileResumeOnSender,
      createSha256Hasher,
      sha256FileStream,
      bytesToBase64,
      bytesToBase64Url,
      base64UrlToBytes,
      parseAsyncDropUrl,
      buildAsyncDropUrl,
      deriveAsyncAesKey,
      encryptAsyncMeta,
      decryptAsyncMeta,
      encryptAsyncChunk,
      decryptAsyncChunk,
      uploadAsyncDropFile,
      downloadAsyncDrop,
      burnAsyncDrop,
    };
  }
})();
