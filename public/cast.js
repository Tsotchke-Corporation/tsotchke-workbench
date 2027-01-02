/* global QVeilCastLens */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

  const now = Date.now();
  const SAMPLE_CHANNELS = [
    {
      channelId: 'demo-modular-synth-live',
      title: 'Analog Modular Tape Loops & Live DSP Mastering',
      creatorName: 'Kira Lindholm',
      broadcasterPubKeyHex: 'a4f8190ce2b47f3d51a0c98e772410fe31ab92dc74085e19a3c2f81b6d04e791',
      ticketCredits: 500000,
      mediaCodec: 'av1-svc-opus-48k',
      dropPackUrl: '/drop',
      tags: ['music', 'synth', 'modular', 'craft', 'audio'],
      roomId: 'cast-demo-modular-synth-live',
      description: 'Live 24-bit modular synthesis session with downloadable lossless stems pack via Q-Veil Drop.',
      seq: 1,
      provenanceVerified: true,
      provenance: { verified: true, algorithm: 'Ed25519', pqBadge: 'ML-DSA-87 / Ed25519', keyFingerprint: 'a4f8190ce2b47f3d' },
      stats: { ticketCount: 18, tipCount: 7, grossCredits: 12500000 },
      createdAt: now - 35 * 60 * 1000,
      sampleOnly: true,
    },
    {
      channelId: 'demo-pq-systems-lab',
      title: 'Post-Quantum Lattice & Code-Based Cryptography Deep Dive',
      creatorName: 'Dr. M. Takahashi',
      broadcasterPubKeyHex: '7c3e91a4b28d0516fe8920a14d5c7b3091f2a6e8d4035c7b1e29f0a8c6d41234',
      ticketCredits: 1000000,
      mediaCodec: 'av1-1080p-lowlat',
      dropPackUrl: '/drop',
      tags: ['tech', 'science', 'quantum', 'pqc', 'crypto', 'systems'],
      roomId: 'cast-demo-pq-systems-lab',
      description: 'Interactive walkthrough of FIPS-203 ML-KEM, HQC-256 combiners, and formal verification scripts.',
      seq: 1,
      provenanceVerified: true,
      provenance: { verified: true, algorithm: 'Ed25519', pqBadge: 'ML-DSA-87 / Ed25519', keyFingerprint: '7c3e91a4b28d0516' },
      stats: { ticketCount: 42, tipCount: 15, grossCredits: 51000000 },
      createdAt: now - 110 * 60 * 1000,
      sampleOnly: true,
    },
    {
      channelId: 'demo-luthier-workshop',
      title: 'Hand-Carved Acoustic Archtop Bracing & Tap-Tuning',
      creatorName: 'Soren Atelier',
      broadcasterPubKeyHex: '19d4f7b8e20a35c69084e1b7a2c53f9d601e4a8b7c2d5e9f0123456789abcdef',
      ticketCredits: 250000,
      mediaCodec: 'hevc-4k-craft',
      dropPackUrl: '/drop',
      tags: ['craft', 'woodwork', 'music', 'design', 'indie'],
      roomId: 'cast-demo-luthier-workshop',
      description: 'Real-time spruce soundboard voicing with CAD bracing templates attached in the Drop pack.',
      seq: 1,
      provenanceVerified: true,
      provenance: { verified: true, algorithm: 'Ed25519', pqBadge: 'ML-DSA-87 / Ed25519', keyFingerprint: '19d4f7b8e20a35c6' },
      stats: { ticketCount: 11, tipCount: 4, grossCredits: 4250000 },
      createdAt: now - 4 * 3600 * 1000,
      sampleOnly: true,
    },
    {
      channelId: 'demo-sdr-radio-astronomy',
      title: 'Backyard Hydrogen-Line 1420 MHz SDR Radio Astronomy',
      creatorName: 'Nadia Okafor',
      broadcasterPubKeyHex: 'e12c88a45b9f7301d6e24a8c509f173b4c8d2a6e910f5b3c7d8e1a2b3c4d5e6f',
      ticketCredits: 0,
      mediaCodec: 'vp9-720p-sdr',
      dropPackUrl: '/drop',
      tags: ['science', 'physics', 'hardware', 'dsp', 'open-source'],
      roomId: 'cast-demo-sdr-radio-astronomy',
      description: 'Live Milky Way spiral-arm Doppler waterfall from a homemade horn antenna + open-source IQ dataset.',
      seq: 1,
      provenanceVerified: true,
      provenance: { verified: true, algorithm: 'Ed25519', pqBadge: 'ML-DSA-87 / Ed25519', keyFingerprint: 'e12c88a45b9f7301' },
      stats: { ticketCount: 64, tipCount: 19, grossCredits: 9800000 },
      createdAt: now - 15 * 60 * 1000,
      sampleOnly: true,
    },
  ];

  const state = {
    liveChannels: [],
    lens: { ...QVeilCastLens.DEFAULT_LENS_WEIGHTS },
    unlockedTickets: new Map(),
  };

  function formatCredits(microcredits) {
    const n = Number(microcredits) || 0;
    if (n === 0) return 'Free';
    if (n >= 10000) {
      return `$${(n / 1_000_000).toFixed(2)} (${n.toLocaleString()} uC)`;
    }
    return `${n.toLocaleString()} credits`;
  }

  function readSliders() {
    const keys = ['chronological', 'musicCraft', 'techScience', 'trustedPeers', 'serendipity'];
    for (const k of keys) {
      const input = $(`lens-${k}`);
      const valEl = $(`val-${k}`);
      if (input) {
        state.lens[k] = Number(input.value);
        if (valEl) valEl.textContent = Number(input.value).toFixed(2);
      }
    }
  }

  function applyPreset(preset) {
    for (const [k, v] of Object.entries(preset)) {
      const input = $(`lens-${k}`);
      const valEl = $(`val-${k}`);
      if (input) input.value = String(v);
      if (valEl) valEl.textContent = Number(v).toFixed(2);
      state.lens[k] = v;
    }
    renderFeed();
  }

  function getActiveItems() {
    return state.liveChannels.length > 0 ? state.liveChannels : SAMPLE_CHANNELS;
  }

  function renderFeed() {
    const container = $('channel-list');
    if (!container) return;
    const items = getActiveItems();
    const t0 = performance.now();
    const ranked = QVeilCastLens.rankFeedHyperbolic(items, state.lens, { nowMs: Date.now(), seed: 42 });
    const elapsedMs = performance.now() - t0;
    if ($('lens-timing')) $('lens-timing').textContent = `${elapsedMs.toFixed(2)} ms`;
    if ($('channel-count')) {
      $('channel-count').textContent = state.liveChannels.length > 0
        ? `${state.liveChannels.length} live signed`
        : `${SAMPLE_CHANNELS.length} preview (register live via API)`;
    }

    container.innerHTML = '';
    for (const entry of ranked) {
      const ch = entry.item;
      const fp = (ch.provenance && ch.provenance.keyFingerprint) || String(ch.broadcasterPubKeyHex || '').slice(0, 16);
      const unlocked = state.unlockedTickets.get(ch.channelId);
      const card = document.createElement('article');
      card.className = 'channel-card';
      card.dataset.channelId = ch.channelId;

      const tagsHtml = (Array.isArray(ch.tags) ? ch.tags : [])
        .map((t) => `<span class="tag">#${esc(t)}</span>`)
        .join('');
      const isExternalDropPack = typeof ch.dropPackUrl === 'string' && /^https:\/\//i.test(ch.dropPackUrl.trim());
      const dropPackHtml = ch.dropPackUrl
        ? `<a class="btn ghost sm" href="${esc(ch.dropPackUrl)}"${isExternalDropPack ? ' target="_blank" rel="noopener noreferrer"' : ''}>In-Stream Q-Veil Drop Pack ↓</a>`
        : '';
      const watchRoomId = (unlocked && unlocked.roomId) || ch.roomId || ('cast-' + ch.channelId);
      const watchUrl = `/drop#r=${encodeURIComponent(watchRoomId)}&m=broadcast${unlocked && unlocked.castTicket ? `&ct=${encodeURIComponent(unlocked.castTicket)}` : ''}`;

      card.innerHTML = `
        <div class="ch-top">
          <div>
            <h2 class="ch-title">${esc(ch.title)}</h2>
            <div class="ch-creator">by <strong>${esc(ch.creatorName)}</strong> &middot; Channel <code class="mono">${esc(ch.channelId)}</code></div>
          </div>
          <div class="row">
            <span class="pill ok">✓ ML-DSA-87 / Ed25519 Verified (${esc(fp)})</span>
            <span class="pill accent">${esc(formatCredits(ch.ticketCredits))}</span>
          </div>
        </div>
        ${ch.description ? `<p class="sub" style="margin-bottom:10px;">${esc(ch.description)}</p>` : ''}
        <div class="badges">
          <span class="tag">Codec: ${esc(ch.mediaCodec || 'WebCodecs PQ')}</span>
          <span class="tag">Split: 95% Creator / 5% Platform</span>
          ${ch.sampleOnly ? '<span class="tag" style="color:var(--warn);">Preview Channel</span>' : '<span class="tag" style="color:var(--ok);">Live Directory</span>'}
          ${tagsHtml}
        </div>
        <div class="why-box">
          <span><strong>Why you see this:</strong> ${esc(entry.breakdown.whyYouSeeThis)}</span>
          <span class="mono">score=${entry.score.toFixed(3)} · d_B=${entry.hyperbolicDistance.toFixed(3)} · geo=${entry.breakdown.geometryScore} · rec=${entry.breakdown.recencyScore}</span>
        </div>
        <div class="ch-actions">
          <div class="action-panel">
            <h3>PPV Unlock (95% to Creator)</h3>
            <input type="password" class="ppv-token-input" autocomplete="off" spellcheck="false" placeholder="Paste Blind Credit Token / Reservation ID..." />
            <div class="row">
              <button type="button" class="primary sm ppv-unlock-btn">${ch.ticketCredits > 0 ? 'Unlock PPV Stream' : 'Get Free Signed Ticket'}</button>
              ${unlocked ? `<a class="btn ok sm" href="${esc(watchUrl)}">Enter Broadcast Room →</a>` : ''}
            </div>
            <div class="status-line ppv-status">${unlocked ? `Unlocked ticket ${esc(unlocked.ticketId)} · Room ${esc(unlocked.roomId)}` : ''}</div>
          </div>
          <div class="action-panel">
            <h3>Anonymous Blind-Credit Tip</h3>
            <div class="row">
              <input type="number" class="tip-amount-input" min="1" step="10000" value="100000" style="width:120px;" aria-label="Tip credits" />
              <input type="text" class="tip-msg-input" maxlength="280" placeholder="Optional anonymous note..." style="flex:1;" />
            </div>
            <input type="password" class="tip-token-input" autocomplete="off" spellcheck="false" placeholder="Blind Credit Token for tip..." />
            <div class="row">
              <button type="button" class="ghost sm tip-send-btn">Send Anonymous Tip (95/5)</button>
            </div>
            <div class="status-line tip-status"></div>
          </div>
        </div>
        <div class="payout-strip">
          <span class="payout-summary">
            Verified Ledger: <strong>${esc(String((ch.stats && ch.stats.ticketCount) || 0))}</strong> tickets &middot;
            <strong>${esc(String((ch.stats && ch.stats.tipCount) || 0))}</strong> tips &middot;
            Gross <strong>${esc(formatCredits((ch.stats && ch.stats.grossCredits) || 0))}</strong>
          </span>
          <div class="row">${dropPackHtml}</div>
        </div>
      `;

      const unlockBtn = card.querySelector('.ppv-unlock-btn');
      const tokenInput = card.querySelector('.ppv-token-input');
      const ppvStatus = card.querySelector('.ppv-status');
      if (unlockBtn) {
        unlockBtn.addEventListener('click', async () => {
          if (ch.sampleOnly) {
            ppvStatus.className = 'status-line err';
            ppvStatus.textContent = 'Preview channel — register a signed live channel via POST /api/qveil/cast/channel to settle live PPV credits.';
            return;
          }
          unlockBtn.disabled = true;
          ppvStatus.className = 'status-line';
          ppvStatus.textContent = 'Verifying blind credit & minting signed ticket...';
          try {
            const resp = await fetch('/api/qveil/cast/unlock', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ channelId: ch.channelId, creditToken: tokenInput.value.trim() }),
            });
            const data = await resp.json();
            if (!resp.ok || !data.ok) {
              ppvStatus.className = 'status-line err';
              ppvStatus.textContent = data.error || `HTTP ${resp.status}`;
            } else {
              tokenInput.value = '';
              state.unlockedTickets.set(ch.channelId, data);
              ppvStatus.className = 'status-line ok';
              ppvStatus.textContent = `Unlocked! Creator received ${data.split.creatorNetCredits} (95%) · Fee ${data.split.platformFeeCredits} (5%).`;
              await fetchDirectory();
            }
          } catch (err) {
            ppvStatus.className = 'status-line err';
            ppvStatus.textContent = err.message;
          } finally {
            unlockBtn.disabled = false;
          }
        });
      }

      const tipBtn = card.querySelector('.tip-send-btn');
      const tipAmount = card.querySelector('.tip-amount-input');
      const tipMsg = card.querySelector('.tip-msg-input');
      const tipToken = card.querySelector('.tip-token-input');
      const tipStatus = card.querySelector('.tip-status');
      if (tipBtn) {
        tipBtn.addEventListener('click', async () => {
          if (ch.sampleOnly) {
            tipStatus.className = 'status-line err';
            tipStatus.textContent = 'Preview channel — register a signed live channel to send live anonymous tips.';
            return;
          }
          tipBtn.disabled = true;
          tipStatus.className = 'status-line';
          tipStatus.textContent = 'Settling anonymous blind-credit tip...';
          try {
            const resp = await fetch('/api/qveil/cast/tip', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                channelId: ch.channelId,
                amountCredits: Math.floor(Number(tipAmount.value)),
                creditToken: tipToken.value.trim(),
                message: tipMsg.value.trim(),
              }),
            });
            const data = await resp.json();
            if (!resp.ok || !data.ok) {
              tipStatus.className = 'status-line err';
              tipStatus.textContent = data.error || `HTTP ${resp.status}`;
            } else {
              tipStatus.className = 'status-line ok';
              tipStatus.textContent = `Tip settled! Creator +${data.split.creatorNetCredits} (95%) · Platform +${data.split.platformFeeCredits} (5%).`;
              tipToken.value = '';
              tipMsg.value = '';
              await fetchDirectory();
            }
          } catch (err) {
            tipStatus.className = 'status-line err';
            tipStatus.textContent = err.message;
          } finally {
            tipBtn.disabled = false;
          }
        });
      }

      container.appendChild(card);
    }
  }

  async function fetchDirectory() {
    try {
      const resp = await fetch('/api/qveil/cast/channels');
      if (resp.ok) {
        const data = await resp.json();
        state.liveChannels = Array.isArray(data.channels) ? data.channels : [];
      }
    } catch (_e) {}
    renderFeed();
  }

  for (const k of ['chronological', 'musicCraft', 'techScience', 'trustedPeers', 'serendipity']) {
    const el = $(`lens-${k}`);
    if (el) {
      el.addEventListener('input', () => {
        readSliders();
        renderFeed();
      });
    }
  }

  $('preset-balanced')?.addEventListener('click', () => applyPreset(QVeilCastLens.DEFAULT_LENS_WEIGHTS));
  $('preset-music')?.addEventListener('click', () => applyPreset({ chronological: 0.30, musicCraft: 0.95, techScience: 0.15, trustedPeers: 0.60, serendipity: 0.20 }));
  $('preset-tech')?.addEventListener('click', () => applyPreset({ chronological: 0.35, musicCraft: 0.15, techScience: 0.95, trustedPeers: 0.75, serendipity: 0.20 }));
  $('preset-chrono')?.addEventListener('click', () => applyPreset({ chronological: 1.00, musicCraft: 0.50, techScience: 0.50, trustedPeers: 0.30, serendipity: 0.05 }));
  $('preset-explore')?.addEventListener('click', () => applyPreset({ chronological: 0.25, musicCraft: 0.50, techScience: 0.50, trustedPeers: 0.20, serendipity: 0.95 }));
  $('refresh-channels-btn')?.addEventListener('click', () => fetchDirectory());

  readSliders();
  fetchDirectory();
})();
