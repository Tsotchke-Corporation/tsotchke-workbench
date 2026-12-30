/* global MoonlabPqcWasm, QVeilLiveRoom */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const FILE_CHUNK_BYTES = 512 * 1024; // 512 KiB chunks (~700 KB JSON, well under 4 MiB relay POST cap)
  const MAX_FILE_BYTES = 500 * 1024 * 1024; // 500 MB encrypted file drop limit
  const ACK_WINDOW_CHUNKS = 16; // Flow-control window (8 MiB in flight)
  const incomingFiles = new Map();
  const pendingAcks = new Map();
  let pqc = null;
  let client = null;

  function randomRoomId() {
    const b = new Uint8Array(12);
    crypto.getRandomValues(b);
    return 'qv-' + Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  }

  function appendMsg(kind, htmlText) {
    const log = $('chat-log');
    const div = document.createElement('div');
    div.className = 'msg ' + kind;
    div.innerHTML = htmlText;
    log.appendChild(div);
    log.scrollTop = log.scrollHeight;
  }

  function esc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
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

  async function startRoom(roomId, role) {
    try {
      if ($('wait-status')) $('wait-status').textContent = 'Loading Moonlab PQC WASM & generating keys...';
      await ensurePqc();
      if (client) client.stop();
      client = new QVeilLiveRoom.QVeilRoomClient({
      baseUrl: '',
      roomId,
      role,
      pqc,
      onStatus(st) {
        if (st.state === 'connected') {
          $('view-start').classList.add('hidden');
          $('view-room').classList.remove('hidden');
          $('sas-code').textContent = st.sas;
          $('crypto-pill').textContent = 'E2E PQ CONNECTED · SAS ' + st.sas;
          appendMsg('sys', 'Quantum-safe mutual handshake complete (X25519 + ML-KEM-1024 + ML-DSA-87 + Ed25519). Zero server plaintext visibility.');
        } else if ($('wait-status')) {
          $('wait-status').textContent = 'State: ' + st.state + '...';
        }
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
          appendMsg('sys', `<span id="${esc(progId)}">Receiving encrypted file: ${esc(msg.name)} (0 / ${msg.totalChunks} chunks · ${(msg.size / (1024 * 1024)).toFixed(2)} MB)...</span>`);
          incomingFiles.set(msg.transferId, {
            name: msg.name,
            mime: msg.mime || 'application/octet-stream',
            size: msg.size,
            sha256: msg.sha256,
            totalChunks: msg.totalChunks,
            chunks: new Array(msg.totalChunks),
            received: 0,
            progId,
          });
        } else if (msg.type === 'file_chunk') {
          const st = incomingFiles.get(msg.transferId);
          if (!st) return;
          st.chunks[msg.index] = b64ToBytes(msg.dataB64);
          st.received += 1;
          const progEl = $(st.progId);
          if (progEl) {
            const pct = Math.round((st.received / st.totalChunks) * 100);
            progEl.textContent = `Receiving encrypted file: ${st.name} (${st.received} / ${st.totalChunks} chunks · ${pct}%)`;
          }
          if (st.received % ACK_WINDOW_CHUNKS === 0 || st.received === st.totalChunks) {
            client.sendEncrypted({ type: 'file_ack', transferId: msg.transferId, index: msg.index }).catch(() => {});
          }
          if (st.received === st.totalChunks) {
            incomingFiles.delete(msg.transferId);
            const raw = new Uint8Array(st.size);
            let off = 0;
            for (const c of st.chunks) {
              raw.set(c, off);
              off += c.length;
            }
            const gotHash = await sha256Hex(raw);
            const ok = gotHash === st.sha256;
            const blob = new Blob([raw], { type: st.mime });
            const url = URL.createObjectURL(blob);
            appendMsg(
              'peer',
              `<strong>Encrypted File Received:</strong> ${esc(st.name)} (${raw.length.toLocaleString()} bytes · ${st.totalChunks} PQ chunks) ${ok ? '· SHA-256 Verified' : '· HASH MISMATCH'}<br/><a href="${url}" download="${esc(st.name)}" style="color:#22d3ee;">Download Decrypted File ↓</a>`
            );
          }
        }
      },
    });
    await client.start({ pollIntervalMs: 300 });
    } catch (err) {
      const msg = 'Handshake error: ' + (err && err.message ? err.message : String(err));
      if ($('wait-status')) $('wait-status').textContent = msg;
      $('crypto-pill').textContent = msg;
      console.error('[Q-Veil Drop]', err);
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
      appendMsg('sys', 'File exceeds 500 MB browser relay limit.');
      return;
    }
    const transferId = randomRoomId();
    const progId = 'tx-' + transferId;
    appendMsg('sys', `<span id="${esc(progId)}">Encrypting &amp; preparing ${esc(file.name)} (${(file.size / (1024 * 1024)).toFixed(2)} MB)...</span>`);
    const raw = new Uint8Array(await file.arrayBuffer());
    const hash = await sha256Hex(raw);
    const totalChunks = Math.max(1, Math.ceil(raw.length / FILE_CHUNK_BYTES));
    await client.sendEncrypted({
      type: 'file_start',
      transferId,
      name: file.name,
      mime: file.type || 'application/octet-stream',
      size: raw.length,
      sha256: hash,
      totalChunks,
    });
    for (let i = 0; i < totalChunks; i++) {
      const slice = raw.subarray(i * FILE_CHUNK_BYTES, Math.min(raw.length, (i + 1) * FILE_CHUNK_BYTES));
      await client.sendEncrypted({
        type: 'file_chunk',
        transferId,
        index: i,
        dataB64: bytesToB64(slice),
      });
      const progEl = $(progId);
      if (progEl) {
        const pct = Math.round(((i + 1) / totalChunks) * 100);
        progEl.textContent = `Sending encrypted file: ${file.name} (${i + 1} / ${totalChunks} chunks · ${pct}%)`;
      }
      if ((i + 1) % ACK_WINDOW_CHUNKS === 0 && i + 1 < totalChunks) {
        await new Promise((resolve) => {
          const key = transferId + ':' + i;
          const t = setTimeout(() => { pendingAcks.delete(key); resolve(); }, 15000);
          pendingAcks.set(key, () => { clearTimeout(t); resolve(); });
        });
      }
    }
    appendMsg('me', `<strong>Sent Encrypted File:</strong> ${esc(file.name)} (${raw.length.toLocaleString()} bytes · ${totalChunks} PQ chunks · SHA-256 ${hash.slice(0, 12)}…)`);
  }

  $('create-room-btn').addEventListener('click', async () => {
    const id = randomRoomId();
    const link = `${location.origin}/drop?room=${encodeURIComponent(id)}`;
    $('invite-link').textContent = link;
    $('invite-box').classList.remove('hidden');
    await startRoom(id, 'initiator');
  });

  $('copy-link-btn').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('invite-link').textContent);
      $('copy-link-btn').textContent = 'Copied!';
      setTimeout(() => { $('copy-link-btn').textContent = 'Copy Invite Link'; }, 1500);
    } catch (_e) {}
  });

  $('join-room-btn').addEventListener('click', async () => {
    let val = $('join-room-input').value.trim();
    if (!val) return;
    try {
      if (val.includes('room=')) {
        val = new URL(val).searchParams.get('room') || val;
      }
    } catch (_e) {}
    await startRoom(val, 'responder');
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
    $('chat-log').innerHTML = '';
    $('view-room').classList.add('hidden');
    $('view-start').classList.remove('hidden');
    $('invite-box').classList.add('hidden');
    history.replaceState({}, '', '/drop');
  });

  // Boot: load Moonlab PQC WASM immediately & auto-join if ?room=... is in URL
  (async () => {
    try {
      await ensurePqc();
      const room = new URLSearchParams(location.search).get('room');
      if (room) {
        $('join-room-input').value = room;
        await startRoom(room, 'responder');
      }
    } catch (err) {
      $('crypto-pill').textContent = 'WASM load error: ' + err.message;
    }
  })();
})();
