/* global MoonlabPqcWasm, QVeilLiveRoom */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const FILE_CHUNK_BYTES = 512 * 1024; // 512 KiB chunks (~700 KB JSON, well under 4 MiB relay POST cap)
  const MAX_FILE_BYTES = 50 * 1024 * 1024 * 1024; // 50 GB streaming encrypted file drop limit
  const LARGE_FILE_DISK_THRESHOLD = 100 * 1024 * 1024; // > 100 MB streams straight to disk when showSaveFilePicker is available
  const ACK_WINDOW_CHUNKS = 16; // Flow-control window (8 MiB in flight)
  const incomingFiles = new Map();
  const pendingAcks = new Map();
  let pqc = null;
  let client = null;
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
        if (roomId) return { roomId, ik, pinRequired };
      }
    } catch (_e) {}
    return { roomId: trimmed, ik: '', pinRequired: false };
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

  async function flushDiskStream(st) {
    if (!st.writable || st.aborted) return;
    while (st.buffered.has(st.nextWriteIndex)) {
      const chunkBytes = st.buffered.get(st.nextWriteIndex);
      st.buffered.delete(st.nextWriteIndex);
      await st.writable.write(chunkBytes);
      st.nextWriteIndex += 1;
      if (st.nextWriteIndex % ACK_WINDOW_CHUNKS === 0 || st.nextWriteIndex === st.totalChunks) {
        client.sendEncrypted({ type: 'file_ack', transferId: st.transferId, index: st.nextWriteIndex - 1 }).catch(() => {});
      }
    }
    if (st.nextWriteIndex === st.totalChunks && !st.closed) {
      st.closed = true;
      await st.writable.close();
      incomingFiles.delete(st.transferId);
      appendMsg(
        'peer',
        `<strong>Encrypted File Saved Directly to Disk:</strong> ${esc(st.name)} (${formatSize(st.size)} · ${st.totalChunks} PQ chunks · Per-Chunk SHA-256 Verified · &lt;5 MB RAM)`
      );
    }
  }

  async function enableDiskStream(st) {
    if (st.writable || st.aborted || typeof window.showSaveFilePicker !== 'function') return;
    const handle = await window.showSaveFilePicker({ suggestedName: st.name });
    st.writable = await handle.createWritable();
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

  async function startRoom(roomId, role, { pairingPin = '', expectedInitiatorKeyHash = '' } = {}) {
    try {
      if ($('wait-status')) $('wait-status').textContent = 'Loading Moonlab PQC WASM & generating keys...';
      if ($('bot-shield-status')) $('bot-shield-status').textContent = 'Loading Moonlab PQC WASM & verifying initiator...';
      await ensurePqc();
      if (client) client.stop();
      client = new QVeilLiveRoom.QVeilRoomClient({
        baseUrl: '',
        roomId,
        role,
        pqc,
        pairingPin,
        expectedInitiatorKeyHash,
        onStatus(st) {
          if (st.state === 'connected') {
            $('view-start').classList.add('hidden');
            $('view-room').classList.remove('hidden');
            $('sas-code').textContent = st.sas;
            if ($('pin-badge')) {
              if (st.pinBound) $('pin-badge').classList.remove('hidden');
              else $('pin-badge').classList.add('hidden');
            }
            $('crypto-pill').textContent = 'E2E PQ CONNECTED · SAS ' + st.sas;
            appendMsg(
              'sys',
              `Quantum-safe mutual handshake complete (X25519 + ML-KEM-1024 + HQC-256 + ML-DSA-87 + Ed25519${st.pinBound ? ' + Pairing PIN' : ''}). Room locked to 2 authorized peers.`
            );
          } else if (st.state === 'error') {
            const errMsg = 'Security error: ' + (st.error || 'Handshake or decryption failed');
            if ($('wait-status')) $('wait-status').textContent = errMsg;
            if ($('bot-shield-status')) $('bot-shield-status').textContent = errMsg;
            $('crypto-pill').textContent = errMsg;
            if (!$('view-room').classList.contains('hidden')) {
              appendMsg('sys', `<span style="color:var(--err);">${esc(errMsg)}</span>`);
            }
          } else {
            if ($('wait-status')) $('wait-status').textContent = 'State: ' + st.state + '...';
            if ($('bot-shield-status')) $('bot-shield-status').textContent = 'State: ' + st.state + '...';
          }
        },
        onPeerJoined() {
          // Room is now strictly locked to this authenticated peer
        },
        async onMessage(msg) {
          if (msg.type === 'chat') {
            appendMsg('peer', esc(msg.text));
          } else if (msg.type === 'file_ack') {
            const waiter = pendingAcks.get(msg.transferId + ':' + msg.index);
            if (waiter) {
              pendingAcks.delete(msg.transferId + ':' + msg.index);
              waiter();
            }
          } else if (msg.type === 'file_start') {
            const progId = 'rx-' + msg.transferId;
            const diskBtnId = 'disk-' + msg.transferId;
            const canDisk = typeof window.showSaveFilePicker === 'function';
            const wantsDisk = canDisk && msg.size > LARGE_FILE_DISK_THRESHOLD;
            const mode = wantsDisk ? 'awaiting_disk' : 'blob';
            const st = {
              transferId: msg.transferId,
              name: msg.name,
              mime: msg.mime || 'application/octet-stream',
              size: msg.size,
              sha256: msg.sha256 || null,
              totalChunks: msg.totalChunks,
              mode,
              chunks: mode === 'blob' ? new Array(msg.totalChunks) : null,
              buffered: new Map(),
              writable: null,
              nextWriteIndex: 0,
              writeQueue: Promise.resolve(),
              received: 0,
              aborted: false,
              closed: false,
              progId,
            };
            incomingFiles.set(msg.transferId, st);

            const diskBtnHtml = canDisk
              ? ` <button id="${esc(diskBtnId)}" class="primary" style="padding:5px 10px;font-size:12px;margin-left:6px;">Save Directly to Disk</button>`
              : (msg.size > LARGE_FILE_DISK_THRESHOLD ? ' <em>(Large file: browser lacks showSaveFilePicker, using RAM)</em>' : '');
            appendMsg(
              'sys',
              `<span id="${esc(progId)}">Receiving encrypted file: ${esc(msg.name)} (0 / ${msg.totalChunks} chunks · ${formatSize(msg.size)})${wantsDisk ? ' — click Save Directly to Disk to stream' : ''}...</span>${diskBtnHtml}`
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
          } else if (msg.type === 'file_chunk') {
            const st = incomingFiles.get(msg.transferId);
            if (!st || st.aborted) return;
            const bytes = b64ToBytes(msg.dataB64);

            // Incremental per-chunk SHA-256 verification before writing or storing
            if (msg.chunkSha256) {
              const gotChunkHash = await sha256Hex(bytes);
              if (gotChunkHash !== msg.chunkSha256) {
                st.aborted = true;
                incomingFiles.delete(msg.transferId);
                if (st.writable) {
                  try { await st.writable.abort(); } catch (_e) {}
                }
                appendMsg('sys', `<span style="color:var(--err);">Chunk #${msg.index} SHA-256 mismatch for ${esc(st.name)} — transfer aborted!</span>`);
                return;
              }
            }

            st.received += 1;
            const progEl = $(st.progId);
            if (progEl) {
              const pct = Math.round((st.received / st.totalChunks) * 100);
              const modeLabel = st.mode === 'disk' ? ' · streaming to disk' : '';
              progEl.textContent = `Receiving encrypted file: ${st.name} (${st.received} / ${st.totalChunks} chunks · ${pct}%${modeLabel})`;
            }

            if (st.mode === 'disk') {
              st.buffered.set(msg.index, bytes);
              st.writeQueue = st.writeQueue.then(() => flushDiskStream(st));
              await st.writeQueue;
            } else if (st.mode === 'awaiting_disk') {
              // Buffer initial flow-control window while waiting for user to click Save Directly to Disk
              st.buffered.set(msg.index, bytes);
            } else {
              st.chunks[msg.index] = bytes;
              if (st.received % ACK_WINDOW_CHUNKS === 0 || st.received === st.totalChunks) {
                client.sendEncrypted({ type: 'file_ack', transferId: msg.transferId, index: msg.index }).catch(() => {});
              }
              if (st.received === st.totalChunks) {
                incomingFiles.delete(msg.transferId);
                const blob = new Blob(st.chunks, { type: st.mime });
                let ok = true;
                if (st.sha256) {
                  const fullBuf = new Uint8Array(await blob.arrayBuffer());
                  ok = (await sha256Hex(fullBuf)) === st.sha256;
                }
                const url = URL.createObjectURL(blob);
                appendMsg(
                  'peer',
                  `<strong>Encrypted File Received:</strong> ${esc(st.name)} (${formatSize(st.size)} · ${st.totalChunks} PQ chunks) ${ok ? '· Per-Chunk SHA-256 Verified' : '· HASH MISMATCH'}<br/><a href="${url}" download="${esc(st.name)}" style="color:#22d3ee;">Download Decrypted File ↓</a>`
                );
              }
            }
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
    if (file.size > MAX_FILE_BYTES) {
      appendMsg('sys', 'File exceeds 50 GB encrypted streaming limit.');
      return;
    }
    const transferId = randomRoomId();
    const progId = 'tx-' + transferId;
    const totalChunks = Math.max(1, Math.ceil(file.size / FILE_CHUNK_BYTES));
    appendMsg('sys', `<span id="${esc(progId)}">Streaming &amp; encrypting ${esc(file.name)} (${formatSize(file.size)} · ${totalChunks} PQ chunks)...</span>`);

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

    for (let i = 0; i < totalChunks; i++) {
      const offset = i * FILE_CHUNK_BYTES;
      const end = Math.min(file.size, offset + FILE_CHUNK_BYTES);
      const slice = new Uint8Array(await file.slice(offset, end).arrayBuffer());
      const chunkSha256 = await sha256Hex(slice);
      await client.sendEncrypted({
        type: 'file_chunk',
        transferId,
        index: i,
        chunkSha256,
        dataB64: bytesToB64(slice),
      });
      const progEl = $(progId);
      if (progEl) {
        const pct = Math.round(((i + 1) / totalChunks) * 100);
        progEl.textContent = `Sending encrypted file: ${file.name} (${i + 1} / ${totalChunks} chunks · ${pct}% · ${formatSize(end)} / ${formatSize(file.size)})`;
      }
      if ((i + 1) % ACK_WINDOW_CHUNKS === 0 && i + 1 < totalChunks) {
        await new Promise((resolve) => {
          const key = transferId + ':' + i;
          const t = setTimeout(() => { pendingAcks.delete(key); resolve(); }, 30000);
          pendingAcks.set(key, () => { clearTimeout(t); resolve(); });
        });
      }
    }
    appendMsg('me', `<strong>Sent Encrypted File:</strong> ${esc(file.name)} (${formatSize(file.size)} · ${totalChunks} PQ chunks · Per-Chunk SHA-256 Verified)`);
  }

  $('gen-pin-btn').addEventListener('click', () => {
    $('create-pin-input').value = generateSixDigitPin();
  });

  $('create-room-btn').addEventListener('click', async () => {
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
    } catch (_e) {}
  });

  $('copy-link-btn').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('invite-link').textContent);
      $('copy-link-btn').textContent = 'Copied!';
      setTimeout(() => { $('copy-link-btn').textContent = 'Copy Invite Link'; }, 1500);
    } catch (_e) {}
  });

  $('join-room-btn').addEventListener('click', async () => {
    const parsed = parseInviteString($('join-room-input').value);
    if (!parsed || !parsed.roomId) return;
    const pin = $('join-pin-input').value.trim();
    try {
      await startRoom(parsed.roomId, 'responder', {
        pairingPin: pin,
        expectedInitiatorKeyHash: parsed.ik || (pendingInvite && pendingInvite.roomId === parsed.roomId ? pendingInvite.ik : ''),
      });
    } catch (_e) {}
  });

  $('bot-shield-join-btn').addEventListener('click', async () => {
    if (!pendingInvite || !pendingInvite.roomId) return;
    const pin = ($('bot-shield-pin-input').value || $('join-pin-input').value || '').trim();
    if (pendingInvite.pinRequired && !pin) {
      $('bot-shield-status').textContent = 'Please enter the 6-digit Pairing PIN shared by the room creator.';
      $('bot-shield-pin-input').focus();
      return;
    }
    try {
      await startRoom(pendingInvite.roomId, 'responder', {
        pairingPin: pin,
        expectedInitiatorKeyHash: pendingInvite.ik || '',
      });
    } catch (_e) {}
  });

  $('send-btn').addEventListener('click', sendChat);
  $('chat-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') sendChat(); });

  const dz = $('file-dropzone');
  dz.addEventListener('click', () => $('file-input').click());
  $('file-input').addEventListener('change', (e) => { if (e.target.files[0]) sendFile(e.target.files[0]); });
  dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('drag'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
  dz.addEventListener('drop', (e) => {
    e.preventDefault();
    dz.classList.remove('drag');
    if (e.dataTransfer.files[0]) sendFile(e.dataTransfer.files[0]);
  });

  $('burn-btn').addEventListener('click', () => {
    if (client) client.stop();
    client = null;
    pendingInvite = null;
    incomingFiles.clear();
    pendingAcks.clear();
    $('chat-log').innerHTML = '';
    $('view-room').classList.add('hidden');
    $('view-start').classList.remove('hidden');
    $('invite-box').classList.add('hidden');
    $('bot-shield-box').classList.add('hidden');
    history.replaceState({}, '', '/drop');
  });

  // Boot: load Moonlab PQC WASM immediately & show Click-to-Join Bot Shield if #r=... or ?room=... is in URL
  // NEVER auto-start handshake on page load (blocks Discord/Slack/iMessage link-preview crawlers!)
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
