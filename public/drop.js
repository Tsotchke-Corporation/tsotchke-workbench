/* global MoonlabPqcWasm, QVeilLiveRoom, QVeilLivestream */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const FILE_CHUNK_BYTES = 512 * 1024; // 512 KiB raw binary chunks (zero Base64 overhead)
  const MAX_FILE_BYTES = 50 * 1024 * 1024 * 1024; // 50 GB streaming encrypted file drop limit
  const LARGE_FILE_DISK_THRESHOLD = 100 * 1024 * 1024; // > 100 MB offers Chrome Save Directly to Disk
  const OPFS_THRESHOLD_BYTES = 32 * 1024 * 1024; // > 32 MB auto-streams to OPFS disk on Safari/Firefox/Chrome
  const CONCURRENCY = 4; // 4-way parallel binary upload pipeline
  const ACK_WINDOW_CHUNKS = 24; // Flow-control window (12 MiB in flight)
  const ACK_CADENCE_CHUNKS = 8; // Receiver sends ACK every 8 chunks so 4-way pipeline stays full
  const ACK_STALL_TIMEOUT_MS = 60_000; // Fail cleanly if receiver stalls > 60s without ACKs
  const NACK_BATCH_LIMIT = 32; // Max missing chunk indices requested per file_nack
  const STALL_NACK_MS = 6000; // Auto-NACK if no new chunk arrives for 6 seconds
  const OUTGOING_TTL_MS = 10 * 60 * 1000; // Keep outbound file handle up to 10 min for NACK retransmits
  const incomingFiles = new Map();
  const outgoingFiles = new Map();
  const pendingAcks = new Map();
  const burnCleanupUrls = new Set();
  const burnCleanupOpfs = new Set();
  let pqc = null;
  let client = null;
  let livestream = null;
  let roomExpiryTimer = null;
  let hs1WarnTimer = null;
  let wakeLockSentinel = null;
  let activeWakeTransfers = 0;
  let isStartingRoom = false;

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

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && activeWakeTransfers > 0 && !wakeLockSentinel) {
      requestWakeLockSentinel().catch(() => {});
    }
  });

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

  async function tryOpenOpfs(transferId) {
    if (typeof navigator === 'undefined' || !navigator.storage || typeof navigator.storage.getDirectory !== 'function') {
      return null;
    }
    try {
      const root = await navigator.storage.getDirectory();
      const fileName = `qveil-${transferId}.bin`;
      const handle = await root.getFileHandle(fileName, { create: true });
      if (typeof handle.createWritable !== 'function') {
        await root.removeEntry(fileName).catch(() => {});
        return null;
      }
      const writable = await handle.createWritable();
      return { root, fileName, handle, writable };
    } catch (_e) {
      return null;
    }
  }

  async function sweepStaleOpfsFiles() {
    if (typeof navigator === 'undefined' || !navigator.storage || typeof navigator.storage.getDirectory !== 'function') {
      return;
    }
    try {
      const root = await navigator.storage.getDirectory();
      if (typeof root.entries === 'function') {
        for await (const [name] of root.entries()) {
          if (typeof name === 'string' && name.startsWith('qveil-') && name.endsWith('.bin')) {
            await root.removeEntry(name).catch(() => {});
          }
        }
      } else if (typeof root.keys === 'function') {
        for await (const name of root.keys()) {
          if (typeof name === 'string' && name.startsWith('qveil-') && name.endsWith('.bin')) {
            await root.removeEntry(name).catch(() => {});
          }
        }
      }
    } catch (_e) {}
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
    if (client && client.state === 'connected') {
      client.sendEncrypted({ type: 'file_complete', transferId: st.transferId }).catch(() => {});
    }
    const url = URL.createObjectURL(blob);
    burnCleanupUrls.add(url);
    appendMsg(
      'peer',
      `<strong>Encrypted File Received:</strong> ${esc(st.name)} (${formatSize(st.size)} · ${st.totalChunks} PQ chunks) · Per-Chunk SHA-256 Verified<br/><a href="${url}" download="${esc(st.name)}" style="color:#22d3ee;">Download Decrypted File ↓</a>`
    );
  }

  async function cleanupOpfsFile(st) {
    if (st && st.opfsRoot && st.opfsFileName) {
      try { await st.opfsRoot.removeEntry(st.opfsFileName); } catch (_e) {}
      st.opfsRoot = null;
      st.opfsFileName = null;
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
  let pendingInvite = null;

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

  function parseInviteString(raw) {
    const trimmed = String(raw || '').trim();
    if (!trimmed) return null;
    try {
      const url = trimmed.startsWith('http://') || trimmed.startsWith('https://')
        ? new URL(trimmed)
        : trimmed.startsWith('#') || trimmed.startsWith('?')
          ? new URL(location.origin + '/drop' + trimmed)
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

  function bytesToB64(bytes) {
    const parts = [];
    for (let i = 0; i < bytes.length; i += 0x8000) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000)));
    }
    return btoa(parts.join(''));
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
    $('crypto-pill').textContent = 'Moonlab PQC WASM Ready (ML-KEM-1024 + ML-DSA-87 + HQC-256)';
    $('crypto-pill').classList.add('ok');
    return pqc;
  }

  function getMissingIndices(st, limit = NACK_BATCH_LIMIT) {
    const missing = [];
    for (let i = 0; i < st.totalChunks && missing.length < limit; i++) {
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
    const missing = getMissingIndices(st, NACK_BATCH_LIMIT);
    if (missing.length > 0 && client && client.state === 'connected') {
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
      if (st.nextWriteIndex % ACK_CADENCE_CHUNKS === 0 || st.nextWriteIndex === st.totalChunks) {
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
      if (client && client.state === 'connected') {
        client.sendEncrypted({ type: 'file_complete', transferId: st.transferId }).catch(() => {});
      }
      if (st.mode === 'opfs' && st.opfsHandle) {
        const opfsFile = await st.opfsHandle.getFile();
        const url = URL.createObjectURL(opfsFile);
        burnCleanupUrls.add(url);
        if (st.opfsFileName) burnCleanupOpfs.add(st.opfsFileName);
        appendMsg(
          'peer',
          `<strong>Encrypted File Ready (OPFS Zero-RAM Disk Stream):</strong> ${esc(st.name)} (${formatSize(st.size)} · ${st.totalChunks} PQ chunks · Per-Chunk SHA-256 Verified · &lt;15 MB RAM)<br/><a href="${url}" download="${esc(st.name)}" style="color:#22d3ee;">Download Decrypted File ↓</a>`
        );
      } else {
        appendMsg(
          'peer',
          `<strong>Encrypted File Saved Directly to Disk:</strong> ${esc(st.name)} (${formatSize(st.size)} · ${st.totalChunks} PQ chunks · Per-Chunk SHA-256 Verified · &lt;5 MB RAM)`
        );
      }
    }
  }

  async function enableDiskStream(st) {
    if (st.aborted || st.closed || typeof window.showSaveFilePicker !== 'function') return;
    if (st.mode === 'disk' && st.writable) return;
    if (st.mode === 'opfs' && st.nextWriteIndex > 0) {
      appendMsg('sys', 'OPFS zero-RAM disk streaming is already active for this transfer.');
      return;
    }
    const handle = await window.showSaveFilePicker({ suggestedName: st.name });
    const newWritable = await handle.createWritable();
    if (st.mode === 'opfs' && st.writable) {
      try { await st.writable.abort(); } catch (_e) {}
      await cleanupOpfsFile(st);
      st.opfsHandle = null;
    }
    st.writable = newWritable;
    st.mode = 'disk';
    // Move any previously stored blob chunks into buffered map and flush straight to disk
    if (st.chunks) {
      for (let i = 0; i < st.chunks.length; i++) {
        if (st.chunks[i]) {
          st.buffered.set(i, st.chunks[i]);
          st.chunks[i] = null;
        }
      }
      st.chunks = null;
    }
    st.writeQueue = st.writeQueue.then(() => flushDiskStream(st));
    await st.writeQueue;
  }

  async function handleIncomingFileChunk(meta, bytes) {
    const st = incomingFiles.get(meta.transferId);
    if (!st || st.aborted || st.closed) return;
    if (!Number.isInteger(meta.index) || meta.index < 0 || meta.index >= st.totalChunks) return;

    // Incremental per-chunk SHA-256 verification before writing or storing
    if (meta.chunkSha256) {
      const gotChunkHash = await sha256Hex(bytes);
      if (gotChunkHash !== meta.chunkSha256) {
        st.aborted = true;
        clearStallTimer(st);
        incomingFiles.delete(meta.transferId);
        if (st.writable) {
          try { await st.writable.abort(); } catch (_e) {}
        }
        await cleanupOpfsFile(st);
        if (st.wakeLockHeld) {
          st.wakeLockHeld = false;
          await releaseWakeLock();
        }
        appendMsg('sys', `<span style="color:var(--err);">Chunk #${meta.index} SHA-256 mismatch for ${esc(st.name)} — transfer aborted!</span>`);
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
        : (st.mode === 'opfs' ? 'OPFS zero-RAM disk' : '');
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

    if (st.mode === 'disk' || st.mode === 'opfs') {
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
      if (st.contiguousAck >= 0 && (st.received % ACK_CADENCE_CHUNKS === 0 || st.received === st.totalChunks)) {
        client.sendEncrypted({ type: 'file_ack', transferId: meta.transferId, index: st.contiguousAck }).catch(() => {});
      }
      if (st.receivedSet.size === st.totalChunks) {
        await finalizeBlobTransfer(st);
      }
    }
  }

  function updateLiveUi(stats) {
    const badge = $('live-badge');
    const stage = $('live-stage');
    const localVid = $('local-video');
    const stopBtn = $('live-stop-btn');
    const muteBtn = $('live-mute-btn');
    if (!badge) return;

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
      if (stopBtn) stopBtn.classList.remove('hidden');
      if (muteBtn) {
        if (stats.state === 'broadcasting') {
          muteBtn.classList.remove('hidden');
          muteBtn.textContent = stats.muted ? '🔊 Unmute' : '🔇 Mute';
        } else {
          muteBtn.classList.add('hidden');
        }
      }
      if (localVid) {
        if (stats.state === 'broadcasting' && stats.mode !== 'audio') {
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
  }

  function initLivestream(roomClient) {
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
      onStats: updateLiveUi,
      onEvent(ev) {
        if (!ev) return;
        if (ev.type === 'started') {
          const codecNote = ev.codecFamily && ev.codecFamily !== 'UNKNOWN' ? ` · ${esc(ev.codecFamily)}` : '';
          appendMsg('sys', `🔴 Started PQ-E2EE livestream (${esc(ev.mode)}${codecNote} · Epoch #${(ev.epoch || 0) + 1})`);
        } else if (ev.type === 'watching') {
          if ($('live-stage')) $('live-stage').classList.remove('hidden');
          appendMsg('sys', `🔴 Peer started PQ-E2EE livestream (${esc(ev.mode)} · Epoch #${(ev.epoch || 0) + 1})`);
        } else if (ev.type === 'ratchet' || ev.type === 'rx_ratchet') {
          appendMsg('sys', `🔄 ${esc(ev.message || 'PQ media key ratcheted')}`);
        } else if (ev.type === 'remote_stopped') {
          appendMsg('sys', '⏹️ Peer stopped the PQ-E2EE livestream.');
        } else if (ev.type === 'error' && ev.message) {
          appendMsg('sys', `<span style="color:var(--err);">Livestream error: ${esc(ev.message)}</span>`);
        }
      },
    });
    updateLiveUi({ state: 'idle', epoch: 0, kbps: 0 });
    return livestream;
  }

  function setViewerReadOnlyUi(isReadOnly) {
    const ids = ['chat-input', 'send-btn', 'file-dropzone', 'live-cam-btn', 'live-screen-btn', 'live-audio-btn', 'live-ratchet-btn'];
    for (const id of ids) {
      const el = $(id);
      if (!el) continue;
      if (isReadOnly) el.classList.add('hidden');
      else el.classList.remove('hidden');
    }
  }

  async function startRoom(roomId, role, { pairingPin = '', expectedInitiatorKeyHash = '', mode = 'p2p', broadcastKeyHex = '' } = {}) {
    try {
      clearRoomTimers();
      if ($('wait-status')) $('wait-status').textContent = 'Loading post-quantum cryptography (Moonlab WASM)…';
      if ($('bot-shield-status')) $('bot-shield-status').textContent = 'Loading post-quantum cryptography & checking room…';
      await ensurePqc();
      if (client) client.stop();
      const createdAt = Date.now();
      const ttlMs = 10 * 60 * 1000;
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
            $('view-start').classList.add('hidden');
            $('view-room').classList.remove('hidden');
            $('sas-code').textContent = st.sas;
            if ($('pin-badge')) {
              if (st.pinBound) $('pin-badge').classList.remove('hidden');
              else $('pin-badge').classList.add('hidden');
            }
            initLivestream(client);
            if (st.mode === 'broadcast') {
              if ($('live-stage')) $('live-stage').classList.remove('hidden');
              if (role === 'initiator') {
                setViewerReadOnlyUi(false);
                const bk = st.broadcastKeyHex || (client && client.broadcastKeyHex) || '';
                const viewerLink = `${location.origin}/drop#r=${encodeURIComponent(roomId)}&m=broadcast&bk=${encodeURIComponent(bk)}${pairingPin ? '&pin=1' : ''}`;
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
                $('crypto-pill').textContent = '1:N BROADCAST ROOM · SAS ' + st.sas;
                if (livestream) {
                  livestream.announceCapabilities().catch(() => {});
                }
                appendMsg(
                  'sys',
                  `1:N Broadcast Room ready (HKDF-SHA3-256${st.pinBound ? ' + Pairing PIN' : ''}, up to 64 read-only viewers). Share the viewer link above and click Stream Camera, Share Screen, or Audio Live.`
                );
              } else {
                setViewerReadOnlyUi(true);
                if ($('broadcast-invite-box')) $('broadcast-invite-box').classList.add('hidden');
                $('crypto-pill').textContent = '1:N BROADCAST VIEWER (READ-ONLY) · SAS ' + st.sas;
                appendMsg(
                  'sys',
                  `Joined 1:N Broadcast Room as a read-only viewer (HKDF-SHA3-256${st.pinBound ? ' + Pairing PIN' : ''}). Waiting for broadcaster PQ-E2EE stream…`
                );
              }
            } else {
              setViewerReadOnlyUi(false);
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
            if (!livestream && client) initLivestream(client);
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
          if (msg.type === 'live_caps' || msg.type === 'live_start' || msg.type === 'live_stop' || msg.type === 'live_ratchet') {
            if (!livestream && client) initLivestream(client);
            if (livestream) await livestream.handleControlMessage(msg);
          } else if (msg.type === 'chat') {
            appendMsg('peer', esc(msg.text));
          } else if (msg.type === 'file_ack') {
            const out = outgoingFiles.get(msg.transferId);
            if (out && Number.isInteger(msg.index)) {
              if (msg.index > out.ackedUpTo) out.ackedUpTo = msg.index;
              const waiters = out.ackWaiters.splice(0);
              for (const fn of waiters) fn();
            }
            const waiter = pendingAcks.get(msg.transferId + ':' + msg.index);
            if (waiter) {
              pendingAcks.delete(msg.transferId + ':' + msg.index);
              waiter();
            }
          } else if (msg.type === 'file_nack') {
            const out = outgoingFiles.get(msg.transferId);
            if (!out || !Array.isArray(msg.missing) || msg.missing.length === 0) return;
            const toResend = msg.missing
              .filter((idx) => Number.isInteger(idx) && idx >= 0 && idx < out.totalChunks)
              .slice(0, NACK_BATCH_LIMIT);
            if (toResend.length === 0) return;
            let cursor = 0;
            const nackWorker = async () => {
              while (cursor < toResend.length) {
                const idx = toResend[cursor++];
                const offset = idx * out.chunkBytes;
                const end = Math.min(out.file.size, offset + out.chunkBytes);
                const slice = new Uint8Array(await out.file.slice(offset, end).arrayBuffer());
                const chunkSha256 = await sha256Hex(slice);
                await client.sendBinaryEncrypted(
                  { type: 'file_chunk', transferId: out.transferId, index: idx, chunkSha256 },
                  slice
                );
              }
            };
            await Promise.all(Array.from({ length: Math.min(CONCURRENCY, toResend.length) }, nackWorker));
            await client.sendEncrypted({
              type: 'file_end',
              transferId: out.transferId,
              totalChunks: out.totalChunks,
            });
          } else if (msg.type === 'file_complete') {
            const out = outgoingFiles.get(msg.transferId);
            if (out) {
              if (out.cleanupTimer) clearTimeout(out.cleanupTimer);
              outgoingFiles.delete(msg.transferId);
              if (out.doneResolve) out.doneResolve();
              appendMsg('sys', `Peer verified &amp; saved 100% of ${esc(out.file.name)}`);
            }
          } else if (msg.type === 'file_end') {
            const st = incomingFiles.get(msg.transferId);
            if (!st || st.aborted || st.closed) return;
            if (st.receivedSet.size < st.totalChunks) {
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
            const canDisk = typeof window.showSaveFilePicker === 'function';
            const wantsOpfs = msg.size > OPFS_THRESHOLD_BYTES &&
              typeof navigator !== 'undefined' &&
              navigator.storage &&
              typeof navigator.storage.getDirectory === 'function';
            const wantsDisk = !wantsOpfs && canDisk && msg.size > LARGE_FILE_DISK_THRESHOLD;
            const mode = wantsDisk ? 'awaiting_disk' : 'blob';
            const st = {
              transferId: msg.transferId,
              name: msg.name,
              mime: msg.mime || 'application/octet-stream',
              size: msg.size,
              sha256: msg.sha256 || null,
              totalChunks: msg.totalChunks,
              mode,
              chunks: mode === 'blob' && !wantsOpfs ? new Array(msg.totalChunks) : null,
              buffered: new Map(),
              receivedSet: new Set(),
              contiguousAck: -1,
              writable: null,
              opfsRoot: null,
              opfsFileName: null,
              opfsHandle: null,
              opfsPending: wantsOpfs,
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

            const diskBtnHtml = canDisk
              ? ` <button id="${esc(diskBtnId)}" class="primary" style="padding:5px 10px;font-size:12px;margin-top:6px;">Save Directly to Disk</button>`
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
                extraNote: wantsOpfs ? 'initializing OPFS disk stream…' : (wantsDisk ? 'click Save Directly to Disk to stream' : ''),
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
            if (wantsOpfs) {
              const opfs = await tryOpenOpfs(msg.transferId);
              st.opfsPending = false;
              if (opfs && !st.aborted && !st.closed && st.mode !== 'disk') {
                st.mode = 'opfs';
                st.opfsRoot = opfs.root;
                st.opfsFileName = opfs.fileName;
                st.opfsHandle = opfs.handle;
                st.writable = opfs.writable;
                st.writeQueue = st.writeQueue.then(() => flushDiskStream(st));
                await st.writeQueue;
              } else if (!st.aborted && !st.closed && st.mode !== 'disk') {
                // Clean fallback to in-memory blob (or awaiting_disk if Chrome >100MB)
                if (canDisk && msg.size > LARGE_FILE_DISK_THRESHOLD) {
                  st.mode = 'awaiting_disk';
                } else {
                  st.mode = 'blob';
                  st.chunks = new Array(st.totalChunks);
                  for (const [idx, buf] of st.buffered.entries()) {
                    st.chunks[idx] = buf;
                  }
                  st.buffered.clear();
                  while (st.receivedSet.has(st.contiguousAck + 1)) {
                    st.contiguousAck += 1;
                  }
                  if (st.contiguousAck >= 0 && client && client.state === 'connected') {
                    client.sendEncrypted({ type: 'file_ack', transferId: st.transferId, index: st.contiguousAck }).catch(() => {});
                  }
                  if (st.receivedSet.size === st.totalChunks && !st.closed) {
                    await finalizeBlobTransfer(st);
                  }
                }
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
      $('crypto-pill').textContent = msg;
      console.error('[Q-Veil Drop]', err);
      throw err;
    }
  }

  async function sendChat() {
    const input = $('chat-input');
    const text = input.value.trim();
    if (!text || !client || client.state !== 'connected') return;
    input.value = '';
    await client.sendEncrypted({ type: 'chat', text });
    appendMsg('me', esc(text));
  }

  async function sendFile(file) {
    if (!file || !client || client.state !== 'connected') return;
    if (file.size === 0) {
      appendMsg('sys', '<span style="color:var(--err);">Cannot send empty 0-byte file.</span>');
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
      })}</span>`
    );

    let doneResolve = null;
    const cleanupTimer = setTimeout(() => {
      outgoingFiles.delete(transferId);
    }, OUTGOING_TTL_MS);
    const out = {
      file,
      transferId,
      totalChunks,
      chunkBytes: FILE_CHUNK_BYTES,
      ackedUpTo: -1,
      ackWaiters: [],
      cleanupTimer,
      doneResolve: () => { if (doneResolve) doneResolve(); },
    };
    outgoingFiles.set(transferId, out);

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

      let nextIdx = 0;
      let completedChunks = 0;
      let sentBytes = 0;
      let fatalErr = null;

      const worker = async () => {
        while (!fatalErr) {
          const i = nextIdx++;
          if (i >= totalChunks) return;
          let stallStartedAt = Date.now();
          let lastAcked = out.ackedUpTo;
          while (!fatalErr && i - out.ackedUpTo > ACK_WINDOW_CHUNKS) {
            if (!client || client.state !== 'connected') {
              fatalErr = new Error('Connection lost while waiting for peer ACK.');
              return;
            }
            if (Date.now() - stallStartedAt >= ACK_STALL_TIMEOUT_MS) {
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
              const remaining = Math.max(50, ACK_STALL_TIMEOUT_MS - (Date.now() - stallStartedAt));
              const t = setTimeout(onWake, Math.min(4000, remaining));
              out.ackWaiters.push(onWake);
            });
            if (out.ackedUpTo > lastAcked) {
              lastAcked = out.ackedUpTo;
              stallStartedAt = Date.now();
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
            });
          }
        }
      };

      const workerCount = Math.min(CONCURRENCY, totalChunks);
      await Promise.all(
        Array.from({ length: workerCount }, () => worker().catch((e) => { if (!fatalErr) fatalErr = e; }))
      );
      if (fatalErr) throw fatalErr;

      await client.sendEncrypted({
        type: 'file_end',
        transferId,
        totalChunks,
      });
      const elapsedSec = Math.max(0.05, (Date.now() - startedAt) / 1000);
      const avgMbps = (file.size / (1024 * 1024)) / elapsedSec;
      appendMsg(
        'me',
        `<strong>Sent Encrypted File:</strong> ${esc(file.name)} (${formatSize(file.size)} · ${totalChunks} PQ binary chunks · ${avgMbps.toFixed(avgMbps >= 10 ? 1 : 2)} MB/s · Per-Chunk SHA-256 Verified · awaiting peer confirmation)`
      );
    } catch (err) {
      if (out.cleanupTimer) clearTimeout(out.cleanupTimer);
      outgoingFiles.delete(transferId);
      appendMsg(
        'sys',
        `<span style="color:var(--err);">File transfer failed (${esc(file.name)}): ${esc(err && err.message ? err.message : String(err))}</span>`
      );
    } finally {
      await releaseWakeLock();
    }
  }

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
      if ($('live-stage')) $('live-stage').classList.toggle('hidden');
    });
  }

  async function startLiveMode(mode) {
    if (!client || client.state !== 'connected') return;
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
      if (!client || client.state !== 'connected') return;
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
      if (livestream) livestream.toggleMute();
    });
  }
  if ($('live-stop-btn')) {
    $('live-stop-btn').addEventListener('click', () => {
      if (livestream) livestream.stop().catch(() => {});
    });
  }

  const dz = $('file-dropzone');
  dz.addEventListener('click', () => $('file-input').click());
  dz.addEventListener('keydown', (e) => {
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
  dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('drag'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
  dz.addEventListener('drop', (e) => {
    e.preventDefault();
    dz.classList.remove('drag');
    if (e.dataTransfer.files[0]) sendFile(e.dataTransfer.files[0]);
  });

  $('burn-btn').addEventListener('click', () => {
    clearRoomTimers();
    if (livestream) {
      livestream.stop().catch(() => {});
      livestream = null;
    }
    if ($('live-stage')) $('live-stage').classList.add('hidden');
    if (client) client.stop();
    client = null;
    pendingInvite = null;
    for (const st of incomingFiles.values()) {
      st.aborted = true;
      clearStallTimer(st);
      if (st.writable) { try { st.writable.abort(); } catch (_e) {} }
      cleanupOpfsFile(st).catch(() => {});
    }
    for (const out of outgoingFiles.values()) {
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
    forceReleaseWakeLock().catch(() => {});
    $('chat-log').innerHTML = '';
    setViewerReadOnlyUi(false);
    if ($('broadcast-invite-box')) $('broadcast-invite-box').classList.add('hidden');
    $('view-room').classList.add('hidden');
    $('view-start').classList.remove('hidden');
    $('invite-box').classList.add('hidden');
    $('bot-shield-box').classList.add('hidden');
    history.replaceState({}, '', '/drop');
  });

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
      $('crypto-pill').textContent = 'WASM load error: ' + err.message;
    }
  })();
})();
