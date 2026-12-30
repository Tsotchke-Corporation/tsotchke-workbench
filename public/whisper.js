'use strict';

(() => {
  const RELAY = 'https://vpn.tsotchke.net';
  const CELL_SIZE = 4096;
  let myKeyPair = null;
  let myPubB64 = '';
  let myBoxTag = '';

  function bytesToHex(u8) {
    return Array.from(u8)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  function bytesToB64(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i += 1) {
      s += String.fromCharCode(u8[i]);
    }
    return btoa(s);
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      u8[i] = bin.charCodeAt(i);
    }
    return u8;
  }

  async function mailboxTagFor(pubB64) {
    const day = new Date().toISOString().slice(0, 10);
    const dig = new Uint8Array(
      await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode('whisper-web-v1:' + pubB64 + ':' + day)
      )
    );
    return bytesToHex(dig);
  }

  function padCell(text) {
    const pt = new TextEncoder().encode(text);
    if (pt.length > CELL_SIZE - 4) {
      throw new Error('Message exceeds 4092-byte uniform cell');
    }
    const cell = new Uint8Array(CELL_SIZE);
    new DataView(cell.buffer).setUint32(0, pt.length, false);
    cell.set(pt, 4);
    if (pt.length < CELL_SIZE - 4) {
      crypto.getRandomValues(cell.subarray(4 + pt.length));
    }
    return cell;
  }

  function unpadCell(cell) {
    const len = new DataView(cell.buffer, cell.byteOffset, 4).getUint32(0, false);
    if (len > CELL_SIZE - 4) {
      throw new Error('Corrupt cell');
    }
    return new TextDecoder().decode(cell.subarray(4, 4 + len));
  }

  async function deriveKey(privKey, peerRawPub) {
    const peerKey = await crypto.subtle.importKey(
      'raw',
      peerRawPub,
      { name: 'ECDH', namedCurve: 'P-384' },
      false,
      []
    );
    const bits = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: peerKey },
      privKey,
      384
    );
    const keyMat = await crypto.subtle.digest('SHA-256', bits);
    return crypto.subtle.importKey(
      'raw',
      keyMat,
      { name: 'AES-GCM' },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function regenIdentity() {
    myKeyPair = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-384' },
      true,
      ['deriveBits']
    );
    const rawPub = new Uint8Array(
      await crypto.subtle.exportKey('raw', myKeyPair.publicKey)
    );
    myPubB64 = bytesToB64(rawPub);
    myBoxTag = await mailboxTagFor(myPubB64);
    const url = location.origin + '/whisper#peer=' + encodeURIComponent(myPubB64);
    const inviteEl = document.getElementById('invite-link');
    if (inviteEl) inviteEl.value = url;
    const metaEl = document.getElementById('my-meta');
    if (metaEl) {
      metaEl.textContent = 'Mailbox Tag (today): ' + myBoxTag.slice(0, 24) + '…';
    }
  }

  async function copyInvite() {
    const inviteEl = document.getElementById('invite-link');
    const metaEl = document.getElementById('my-meta');
    if (!inviteEl || !inviteEl.value) return;
    try {
      await navigator.clipboard.writeText(inviteEl.value);
      if (metaEl) {
        metaEl.textContent =
          'Invite link copied! Mailbox Tag (today): ' + myBoxTag.slice(0, 24) + '…';
      }
    } catch (_err) {
      inviteEl.select();
    }
  }

  function extractPeerPub(val) {
    const s = String(val || '').trim();
    const m = s.match(/#peer=([^&\s]+)/);
    return m ? decodeURIComponent(m[1]) : s;
  }

  async function sendMessage() {
    const st = document.getElementById('send-status');
    try {
      const peerInput = document.getElementById('peer-pub');
      const msgInput = document.getElementById('msg-input');
      const peerB64 = extractPeerPub(peerInput ? peerInput.value : '');
      const msg = msgInput ? msgInput.value : '';
      if (!peerB64 || !msg) {
        throw new Error('Enter peer invite link and message');
      }
      if (!myKeyPair) {
        await regenIdentity();
      }
      const peerRaw = b64ToBytes(peerB64);
      const aesKey = await deriveKey(myKeyPair.privateKey, peerRaw);
      const nonce = crypto.getRandomValues(new Uint8Array(12));
      const cell = padCell(
        JSON.stringify({ from: myPubB64, text: msg, ts: Date.now() })
      );
      const ct = new Uint8Array(
        await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, aesKey, cell)
      );
      const tag = await mailboxTagFor(peerB64);
      const envelope = {
        version: 'QVEIL-WHISPER-WEB-V1',
        epoch: 0,
        msgNum: Date.now(),
        nonce: bytesToB64(nonce),
        ciphertext: bytesToB64(ct),
        senderPub: { idHex: myPubB64 },
      };
      const res = await fetch(RELAY + '/v1/whisper/drop/' + tag, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(envelope),
      });
      if (!res.ok) {
        throw new Error('Relay HTTP ' + res.status + ': ' + (await res.text()));
      }
      if (st) {
        st.textContent =
          'Encrypted & dropped to blinded RAM mailbox (exact ' +
          ct.length +
          '-byte uniform cell)!';
      }
      if (msgInput) msgInput.value = '';
    } catch (e) {
      if (st) st.textContent = 'Error: ' + e.message;
    }
  }

  function renderMetaNotice(container, text) {
    container.textContent = '';
    const div = document.createElement('div');
    div.className = 'meta';
    div.style.marginTop = '10px';
    div.textContent = text;
    container.appendChild(div);
  }

  async function fetchInbox() {
    const box = document.getElementById('inbox');
    if (!box) return;
    try {
      if (!myKeyPair) {
        await regenIdentity();
      }
      const res = await fetch(RELAY + '/v1/whisper/fetch/' + myBoxTag + '?burn=1');
      if (!res.ok) {
        throw new Error('Relay HTTP ' + res.status + ': ' + (await res.text()));
      }
      const data = await res.json();
      const msgs = Array.isArray(data.messages) ? data.messages : [];
      if (!msgs.length) {
        renderMetaNotice(box, 'No new messages in blinded RAM mailbox.');
        return;
      }
      box.textContent = '';
      let renderedCount = 0;
      for (const item of msgs) {
        try {
          const env = item && item.envelope;
          const senderB64 = env && env.senderPub && env.senderPub.idHex;
          if (!senderB64 || !env.nonce || !env.ciphertext) continue;
          const aesKey = await deriveKey(myKeyPair.privateKey, b64ToBytes(senderB64));
          const ptCell = new Uint8Array(
            await crypto.subtle.decrypt(
              { name: 'AES-GCM', iv: b64ToBytes(env.nonce) },
              aesKey,
              b64ToBytes(env.ciphertext)
            )
          );
          const parsed = JSON.parse(unpadCell(ptCell));
          const card = document.createElement('div');
          card.className = 'msg';

          const meta = document.createElement('div');
          meta.className = 'meta';
          meta.textContent =
            'From ' + String(parsed.from || '').slice(0, 18) + '… · Burned from relay RAM';

          const body = document.createElement('div');
          body.style.marginTop = '6px';
          body.textContent = String(parsed.text || '');

          card.appendChild(meta);
          card.appendChild(body);
          box.appendChild(card);
          renderedCount += 1;
        } catch (_e) {
          // Ignore envelopes encrypted for a different ephemeral key
        }
      }
      if (renderedCount === 0) {
        renderMetaNotice(box, 'Unable to decrypt messages for current ephemeral key.');
      }
    } catch (e) {
      renderMetaNotice(box, 'Error: ' + e.message);
    }
  }

  async function init() {
    const copyBtn = document.getElementById('btn-copy-invite');
    const regenBtn = document.getElementById('btn-regen-identity');
    const sendBtn = document.getElementById('btn-send-msg');
    const fetchBtn = document.getElementById('btn-fetch-inbox');

    if (copyBtn) copyBtn.addEventListener('click', copyInvite);
    if (regenBtn) regenBtn.addEventListener('click', regenIdentity);
    if (sendBtn) sendBtn.addEventListener('click', sendMessage);
    if (fetchBtn) fetchBtn.addEventListener('click', fetchInbox);

    await regenIdentity();
    if (location.hash && location.hash.includes('peer=')) {
      const peerInput = document.getElementById('peer-pub');
      if (peerInput) peerInput.value = location.href;
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
