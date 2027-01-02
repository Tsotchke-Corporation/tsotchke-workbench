(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

  const state = { fixtures: [], activeCard: null, wallStatus: null };

  function countZeroBitsU8(u8) {
    let bits = 0;
    for (let i = 0; i < u8.length; i++) {
      if (u8[i] === 0) bits += 8;
      else { bits += Math.clz32(u8[i]) - 24; break; }
    }
    return bits;
  }

  async function solveWorkbenchPow(challenge, bits) {
    const enc = new TextEncoder();
    for (let nonce = 0; nonce < 10_000_000; nonce++) {
      const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(`${challenge}:${nonce}`)));
      if (countZeroBitsU8(hash) >= bits) return String(nonce);
      if ((nonce & 255) === 255) await new Promise((r) => setTimeout(r, 0));
    }
    throw new Error('PoW search limit reached');
  }

  async function refreshWorkbenchWallStatus() {
    const badge = $('wb-wall-badge');
    if (!badge) return;
    try {
      const resp = await fetch('/api/qveil/wall/status');
      if (!resp.ok) return;
      const st = await resp.json();
      state.wallStatus = st;
      if (st.mode === 'open') {
        badge.classList.add('hidden');
        return;
      }
      badge.classList.remove('hidden');
      if (st.unlocked) {
        badge.textContent = `Q-Veil Pass: ${String(st.tier || 'active').toUpperCase()}`;
        badge.className = 'btn btn-secondary';
      } else {
        badge.textContent = 'Access Wall: Locked — Unlock';
        badge.className = 'btn btn-ghost';
      }
      const powBtn = $('wb-wall-pow-btn');
      if (powBtn) {
        if (st.powRequired) powBtn.classList.remove('hidden');
        else powBtn.classList.add('hidden');
      }
    } catch (_e) {}
  }

  function openWallModal(promptMsg) {
    const modal = $('wb-wall-modal');
    if (!modal) return;
    if (promptMsg && $('wb-wall-msg')) $('wb-wall-msg').textContent = promptMsg;
    modal.classList.remove('hidden');
    $('wb-wall-input')?.focus();
  }

  $('wb-wall-badge')?.addEventListener('click', () => openWallModal(''));
  $('wb-wall-close-btn')?.addEventListener('click', () => $('wb-wall-modal')?.classList.add('hidden'));
  const submitWorkbenchWallUnlock = async () => {
    const inputEl = $('wb-wall-input');
    const raw = (inputEl?.value || '').trim();
    const msgEl = $('wb-wall-msg');
    if (!raw) { if (msgEl) msgEl.textContent = 'Enter a QV-... Pass Key or QVI-... Invite Code.'; return; }
    const payload = raw.startsWith('QVI-') ? { inviteCode: raw } : (raw.startsWith('QV-') ? { accessKey: raw } : { voucher: raw });
    if (msgEl) msgEl.textContent = 'Verifying credential...';
    try {
      const resp = await fetch('/api/qveil/wall/unlock', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok || !data.ok) {
        if (msgEl) msgEl.textContent = data.error || `Unlock failed (HTTP ${resp.status})`;
      } else {
        if (inputEl) inputEl.value = '';
        if (msgEl) msgEl.textContent = `Unlocked (${data.tier} tier)!`;
        await refreshWorkbenchWallStatus();
        setTimeout(() => $('wb-wall-modal')?.classList.add('hidden'), 600);
      }
    } catch (err) {
      if (msgEl) msgEl.textContent = `Unlock error: ${err.message}`;
    }
  };
  $('wb-wall-submit-btn')?.addEventListener('click', submitWorkbenchWallUnlock);
  $('wb-wall-input')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') submitWorkbenchWallUnlock();
  });
  $('wb-wall-pow-btn')?.addEventListener('click', async () => {
    const btn = $('wb-wall-pow-btn');
    const msgEl = $('wb-wall-msg');
    if (btn) btn.disabled = true;
    try {
      if (msgEl) msgEl.textContent = 'Fetching anti-abuse PoW challenge...';
      const ch = await fetch('/api/qveil/wall/challenge').then((r) => r.json());
      if (msgEl) msgEl.textContent = `Solving ${ch.bits}-bit SHA-256 Proof-of-Work locally...`;
      const nonce = await solveWorkbenchPow(ch.challenge, ch.bits);
      const resp = await fetch('/api/qveil/wall/unlock', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ challenge: ch.challenge, nonce }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.ok) {
        if (msgEl) msgEl.textContent = data.error || `PoW unlock failed (HTTP ${resp.status})`;
      } else {
        if (msgEl) msgEl.textContent = 'Unlocked (Free PoW Tier)!';
        await refreshWorkbenchWallStatus();
        setTimeout(() => $('wb-wall-modal')?.classList.add('hidden'), 600);
      }
    } catch (err) {
      if (msgEl) msgEl.textContent = `PoW error: ${err.message}`;
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  const PREVIEW_DESCRIPTIONS = {
    z_vs_identity: {
      left: 'Reference: Z on q0\nBasis |0> measurement: 100% |0>',
      right: 'Candidate: I on q0\nBasis |0> measurement: 100% |0>\nQuestion: Do they agree on |+>?',
    },
    global_phase_standalone: {
      left: 'Reference: I on q0',
      right: 'Candidate: -I (GLOBAL_PHASE pi)\nMode: standalone_global_phase',
    },
    global_phase_controlled: {
      left: 'Reference: Controlled-I',
      right: 'Candidate: Controlled-(-I)\nControl |+> witness detects Z error!',
    },
    hh_vs_identity: {
      left: 'Reference: H(0) · H(0)',
      right: 'Candidate: I(0)\nMode: controlled_context',
    },
    near_boundary_inconclusive: {
      left: 'Reference: I(0)',
      right: 'Candidate: RZ(2e-4) on q0\nTolerance: 1e-4 (guard band 0.5x..1.5x)',
    },
    bell_phi_plus_vs_minus: {
      left: 'Reference: Bell Phi+ (H(0), CX(0,1))\nH = -XX - ZZ => -2',
      right: 'Candidate: Bell Phi- (X(0), H(0), CX(0,1))\nH = -XX - ZZ => 0 (3,118 shots)',
    },
  };

  function renderPreview(id) {
    const p = PREVIEW_DESCRIPTIONS[id];
    const box = $('circuit-preview');
    if (p) {
      box.innerHTML = `
        <div class="preview-card"><h4>Reference / Baseline</h4><pre>${esc(p.left)}</pre></div>
        <div class="preview-card"><h4>Candidate / Check</h4><pre>${esc(p.right)}</pre></div>
      `;
    } else {
      const f = state.fixtures.find((x) => x.id === id);
      box.innerHTML = `
        <div class="preview-card"><h4>Selected Profile</h4><pre>${esc(f ? f.jobType : '')}\n${esc(f ? f.title : id)}</pre></div>
      `;
    }
  }

  function renderCard(card, verifyRes, prediction) {
    state.activeCard = card;
    $('card-section').classList.remove('hidden');
    $('download-card-btn').disabled = false;
    $('download-intoto-btn').disabled = false;
    $('fork-controlled-btn').disabled = card.job.jobType !== 'quantum_preflight/v1';

    const status = card.verifierVerdict.status;
    const predEl = $('prediction-feedback');
    if (prediction) {
      const hit = prediction === status;
      predEl.textContent = hit ? `✓ Prediction matched (${status})` : `✗ Predicted ${prediction}, verifier returned ${status}`;
      predEl.className = `tag ${hit ? 'v-accepted' : 'v-rejected'}`;
    } else {
      predEl.textContent = 'Loaded external card';
      predEl.className = 'tag tag-neutral';
    }

    const vBadge = $('verdict-badge');
    const icon = status === 'accepted' ? '✓' : status === 'rejected' ? '✕' : '?';
    vBadge.textContent = `${icon} ${status}`;
    vBadge.className = `verdict-badge v-${status}`;
    $('verdict-reason').textContent = card.verifierVerdict.reason;

    const r = card.providerResult.result || {};
    const metricItems = [];
    if (r.score != null) metricItems.push(['Frobenius Distance', Number(r.score).toExponential(3)]);
    if (r.metrics?.controlledPlusWitnessFidelity != null) {
      metricItems.push(['|+> Control Fidelity', Number(r.metrics.controlledPlusWitnessFidelity).toFixed(4)]);
    }
    if (r.bellShotPlan) metricItems.push(['Hoeffding Shot Plan', `${r.bellShotPlan.totalShots} total (${r.bellShotPlan.shotsPerBasis}/basis)`]);
    if (r.conservativeLowerFidelity != null) metricItems.push(['95% Lower Fidelity', r.conservativeLowerFidelity.toFixed(7)]);
    if (r.expected?.berryCurvatureOmegaUV != null) metricItems.push(['Berry Curvature Ω_uv', String(r.expected.berryCurvatureOmegaUV)]);
    if (r.tier) metricItems.push(['Handoff Tier', `Tier ${r.tier} (Tier W=${r.tierWPassed})`]);
    $('verdict-metrics').innerHTML = metricItems.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');

    const isPuc = card.settlement?.rail === 'puc-devnet-1';
    $('exec-badge').textContent = isPuc ? 'PUC Testnet (No Funds)' : 'Local Simulation';
    $('exec-details').innerHTML = `
      <dt>Job ID</dt><dd>${esc(card.jobId)}</dd>
      <dt>Execution ID</dt><dd>${esc(card.executionId)}</dd>
      <dt>Parent Job ID</dt><dd>${esc(card.parentJobId || 'none (root)')}</dd>
      <dt>Provider</dt><dd>${esc(card.providerResult.providerId)}</dd>
      <dt>Verifier</dt><dd>${esc(card.verifierVerdict.verifierId)}</dd>
    `;
    $('exec-disclosure').textContent = card.settlement?.honestScopeDisclosure || card.verifierVerdict.declaredScope;

    $('comm-badge').textContent = card.settlement?.status === 'settled_devnet_no_real_funds' ? 'PUC Devnet Receipt' : 'No Payment';
    $('comm-details').innerHTML = `
      <dt>Settlement Rail</dt><dd>${esc(card.settlement?.rail || 'none')}</dd>
      <dt>Commercial Status</dt><dd>${esc(card.settlement?.status || 'no_payment_required')}</dd>
      <dt>Existence Attestation</dt><dd>${esc(card.attestation?.type || 'none')}</dd>
    `;

    const offBadge = $('offline-verify-badge');
    const nChecks = (verifyRes.checks || []).length;
    const cliffNote = verifyRes.cliffordCrossCheck?.applicable ? ' + Exact Clifford Tableau' : '';
    offBadge.textContent = verifyRes.valid ? `✓ ${nChecks}/${nChecks} Offline Checks PASS${cliffNote}` : '✕ Offline Verify FAILED';
    offBadge.className = `verdict-badge ${verifyRes.valid ? 'v-accepted' : 'v-rejected'}`;

    // Three strictly separated badges (Artifact Integrity / Execution Attestation / Independent Math Check)
    const bInt = $('badge-artifact-integrity');
    const bAtt = $('badge-exec-attestation');
    const bMath = $('badge-independent-math');
    const hashOk = (verifyRes.checks || []).some((c) => c.name === 'input_commitment_match' && c.ok);
    const sigOk = (verifyRes.checks || []).some((c) => c.name === 'verifier_signature_valid' && c.ok);
    const replayOk = (verifyRes.checks || []).some((c) => c.name === 'independent_math_replay' && c.ok);
    if (bInt) {
      bInt.textContent = hashOk ? '1. Artifact Integrity: ✓ SHA-256 Verified' : '1. Artifact Integrity: ✕ Mismatch';
      bInt.className = `tag ${hashOk ? 'v-accepted' : 'v-rejected'}`;
    }
    if (bAtt) {
      bAtt.textContent = sigOk
        ? `2. Execution Attestation: Signed by ${card.providerResult.providerId} (unpinned local key — not global CA trust)`
        : '2. Execution Attestation: ✕ Unverified';
      bAtt.className = `tag ${sigOk ? 'tag-sim' : 'v-rejected'}`;
    }
    if (bMath) {
      bMath.textContent = replayOk
        ? `3. Independent Math Check: ✓ Recomputed (${card.verifierVerdict.status}${cliffNote})`
        : '3. Independent Math Check: ✕ Replay Failed';
      bMath.className = `tag ${replayOk ? 'v-accepted' : 'v-rejected'}`;
    }
    $('cli-snippet').textContent = `node bin/cli.js verify ${card.jobId}.json`;
    $('raw-card-json').textContent = JSON.stringify({ offlineVerification: verifyRes, card }, null, 2);

    // Automatically cross-check Q0/Q1/Q2 locally in-browser via compiled Eshkol v1.4.0 WASM
    if (window.TsotchkeEshkolWasm && card.job.jobType !== 'model_handoff_drill/v1') {
      runClientEshkolWasm(card.job.jobType);
    } else {
      $('eshkol-wasm-badge').textContent = 'Eshkol WASM Ready (click to run Q0/Q1/Q2 WASM)';
      $('eshkol-wasm-badge').className = 'tag tag-neutral';
      $('eshkol-wasm-metrics').innerHTML = '';
    }
  }

  async function runClientEshkolWasm(jobType) {
    const badge = $('eshkol-wasm-badge');
    const metricsEl = $('eshkol-wasm-metrics');
    if (!window.TsotchkeEshkolWasm) {
      badge.textContent = 'Eshkol WASM runtime not loaded';
      badge.className = 'tag v-rejected';
      return;
    }
    badge.textContent = 'Running Eshkol v1.4.0 .wasm in browser...';
    badge.className = 'tag tag-sim';
    try {
      const isQgt = jobType === 'qgt_witness/v1';
      const res = isQgt
        ? await window.TsotchkeEshkolWasm.runQgtAdWasm()
        : await window.TsotchkeEshkolWasm.runQuantumWitnessWasm();

      badge.textContent = res.passed
        ? `✓ Eshkol WASM PASS (${res.module}, ${res.elapsedMs} ms, client-side)`
        : `✕ Eshkol WASM Mismatch (${res.module})`;
      badge.className = `tag ${res.passed ? 'v-accepted' : 'v-rejected'}`;

      const rows = isQgt
        ? [
            ['WASM Engine', res.engine],
            ['Q_uu (AD)', String(res.metrics.Q_uu)],
            ['Q_vv (AD)', String(res.metrics.Q_vv)],
            ['Q_uv (AD)', `${res.metrics.Q_uv_re.toExponential(2)} + (${res.metrics.Q_uv_im})i`],
            ['Berry Curvature Ω_uv (AD)', String(res.metrics.berryCurvatureOmegaUV)],
          ]
        : [
            ['WASM Engine', res.engine],
            ['H·H vs I Distance', res.metrics.hhVsIdentityDist.toExponential(2)],
            ['Z vs I Distance', res.metrics.zVsIdentityDist.toFixed(12)],
            ['Ctrl(-I) |+> Fidelity', String(res.metrics.controlledMinusIFidelity)],
            ['Bell Hoeffding Shots', `${res.metrics.bellTotalShots} (${res.metrics.bellShotsPerBasis}/basis)`],
            ['GHZ 144-shot 95% LB', res.metrics.ghz144LowerBound95.toFixed(10)],
          ];
      metricsEl.innerHTML = rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');
    } catch (err) {
      badge.textContent = `Eshkol WASM error: ${err.message}`;
      badge.className = 'tag v-rejected';
    }
  }

  async function init() {
    const desc = await fetch('/api/describe').then((r) => r.json());
    state.fixtures = desc.fixtures || [];
    const sel = $('fixture-select');
    sel.innerHTML = state.fixtures.map((f) => `<option value="${esc(f.id)}">${esc(f.title)}</option>`).join('');
    // Default to the most memorable "Same Circuit?" surprise: Z vs I
    if (state.fixtures.some((f) => f.id === 'z_vs_identity')) sel.value = 'z_vs_identity';
    renderPreview(sel.value);
    sel.addEventListener('change', () => renderPreview(sel.value));
    refreshWorkbenchWallStatus();
  }

  $('run-check-btn').addEventListener('click', async () => {
    const fixtureId = $('fixture-select').value;
    const pred = document.querySelector('input[name="prediction"]:checked')?.value;
    const runRes = await fetch('/api/run', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fixtureId }),
    });
    const card = await runRes.json();
    if (runRes.status === 401 || runRes.status === 403) {
      openWallModal(card.error || 'Unlock with a Q-Veil Pass Key or Invite Code to run server compute.');
      return;
    }
    const verifyRes = await fetch('/api/verify', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ card }),
    }).then((r) => r.json());
    renderCard(card, verifyRes, pred);
  });

  $('fork-controlled-btn').addEventListener('click', async () => {
    if (!state.activeCard) return;
    const card = await fetch('/api/fork', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ card: state.activeCard, specPatch: { equivalenceMode: 'controlled_context' } }),
    }).then((r) => r.json());
    const verifyRes = await fetch('/api/verify', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ card }),
    }).then((r) => r.json());
    renderCard(card, verifyRes, null);
  });

  $('load-puc-example-btn').addEventListener('click', async () => {
    const res = await fetch('/api/examples/puc-card');
    if (!res.ok) return alert('PUC example card not found on server.');
    const card = await res.json();
    const verifyRes = await fetch('/api/verify', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ card }),
    }).then((r) => r.json());
    renderCard(card, verifyRes, null);
  });

  $('download-intoto-btn').addEventListener('click', async () => {
    if (!state.activeCard) return;
    const res = await fetch('/api/export-intoto', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ card: state.activeCard }),
    });
    const bundle = await res.json();
    if (!res.ok) return alert('DSSE export error: ' + (bundle.error || 'Failed'));
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${state.activeCard.jobId}.dsse.intoto.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  $('download-card-btn').addEventListener('click', () => {
    if (!state.activeCard) return;
    const blob = new Blob([JSON.stringify(state.activeCard, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${state.activeCard.jobId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  $('upload-verify-input').addEventListener('change', (ev) => {
    const file = ev.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = async () => {
      try {
        const card = JSON.parse(String(reader.result || '{}'));
        const verifyRes = await fetch('/api/verify', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ card }),
        }).then((r) => r.json());
        renderCard(card, verifyRes, null);
      } catch (err) {
        alert('Invalid card JSON: ' + err.message);
      }
    };
    reader.readAsText(file);
  });

  $('run-qasm-btn').addEventListener('click', async () => {
    const res = await fetch('/api/run-qasm', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        referenceQasm: $('qasm-ref').value,
        candidateQasm: $('qasm-cand').value,
        equivalenceMode: $('qasm-mode').value,
      }),
    });
    const card = await res.json();
    if (!res.ok) return alert('OpenQASM error: ' + (card.error || 'Parse failed'));
    const verifyRes = await fetch('/api/verify', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ card }),
    }).then((r) => r.json());
    renderCard(card, verifyRes, null);
  });

  $('run-eshkol-wasm-btn').addEventListener('click', () => {
    const jt = state.activeCard?.job?.jobType || 'quantum_preflight/v1';
    runClientEshkolWasm(jt);
  });

  $('run-qip01-wasm-btn').addEventListener('click', async () => {
    const badge = $('eshkol-wasm-badge');
    const metricsEl = $('eshkol-wasm-metrics');
    if (!window.Qip01Browser) {
      badge.textContent = 'QIP-01 browser runtime not loaded';
      badge.className = 'tag v-rejected';
      return;
    }
    badge.textContent = 'Running Q-Veil Moonlab 69 KB WASM handshake + SPQR ratchet + 2-hop Veiled route...';
    badge.className = 'tag tag-sim';
    try {
      const res = await window.Qip01Browser.runBrowserQip01SelfTest('/wasm/moonlab_pqc.wasm');
      badge.textContent = res.passed
        ? `✓ Q-Veil Browser PASS (${res.elapsedMs} ms, 0 server calls)`
        : '✕ Q-Veil Browser Self-Test FAILED';
      badge.className = `tag ${res.passed ? 'v-accepted' : 'v-rejected'}`;
      const rows = [
        ['PQ Engine', res.engine],
        ['Handshake + Ratchet + 2-Hop Q-Veil', `${res.elapsedMs} ms (in-browser)`],
        ['Active SPQR Epoch', String(res.epochAfterRatchet)],
        ['Q-Veil Hops Traversed', `${res.hopsTraversed} (Guard -> Overlay-Exit -> Dest)`],
        ['Transcript Hash', `${res.transcriptHashPrefix}...`],
      ];
      metricsEl.innerHTML = rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');
    } catch (err) {
      badge.textContent = `QIP-01 Browser error: ${err.message}`;
      badge.className = 'tag v-rejected';
    }
  });

  let qveilClient = null;
  function appendQveilLog(line) {
    const el = $('qveil-room-log');
    if (el) {
      el.textContent += `\n${line}`;
      el.scrollTop = el.scrollHeight;
    }
  }

  async function joinQveilRoom(role) {
    if (!window.MoonlabPqcWasm || !window.QVeilLiveRoom) return;
    if (qveilClient) qveilClient.stop();
    const roomId = ($('qveil-room-id')?.value || '').trim();
    const statusEl = $('qveil-room-status');
    statusEl.textContent = `Loading 69 KB Moonlab WASM (${role})...`;
    statusEl.className = 'tag tag-sim';
    try {
      const pqc = await window.MoonlabPqcWasm.loadMoonlabPqcWasm('/wasm/moonlab_pqc.wasm');
      qveilClient = new window.QVeilLiveRoom.QVeilRoomClient({
        baseUrl: '',
        roomId,
        role,
        pqc,
        onStatus: (st) => {
          if (st.state === 'connected') {
            statusEl.textContent = `✓ Q-Veil PQ-E2E Connected (SAS: ${st.sas})`;
            statusEl.className = 'tag v-accepted';
            $('qveil-msg-input').disabled = false;
            $('qveil-send-msg-btn').disabled = false;
            $('qveil-send-card-btn').disabled = !state.activeCard;
            appendQveilLog(`[connected] Mutual ML-KEM-1024 + X25519 + ML-DSA-87 handshake complete! SAS=${st.sas}`);
          } else {
            statusEl.textContent = `Q-Veil ${st.role}: ${st.state}...`;
            statusEl.className = 'tag tag-sim';
            appendQveilLog(`[${st.role}] ${st.state} in room "${st.roomId}"`);
          }
        },
        onMessage: async (msg) => {
          if (msg.type === 'card' && msg.card) {
            appendQveilLog(`[peer -> card] Received PQ-encrypted Runnable Card ${msg.card.jobId}; verifying offline...`);
            const verifyRes = await fetch('/api/verify', {
              method: 'POST', headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ card: msg.card }),
            }).then((r) => r.json());
            renderCard(msg.card, verifyRes, null);
          } else {
            appendQveilLog(`[peer] ${msg.text || JSON.stringify(msg)}`);
          }
        },
      });
      await qveilClient.start({ pollIntervalMs: 800 });
    } catch (err) {
      statusEl.textContent = `Q-Veil error: ${err.message}`;
      statusEl.className = 'tag v-rejected';
    }
  }

  $('qveil-join-init-btn')?.addEventListener('click', () => joinQveilRoom('initiator'));
  $('qveil-join-resp-btn')?.addEventListener('click', () => joinQveilRoom('responder'));
  $('qveil-send-msg-btn')?.addEventListener('click', async () => {
    if (!qveilClient) return;
    const input = $('qveil-msg-input');
    const text = input.value.trim();
    if (!text) return;
    await qveilClient.sendEncrypted({ type: 'chat', text });
    appendQveilLog(`[you] ${text}`);
    input.value = '';
  });
  $('qveil-send-card-btn')?.addEventListener('click', async () => {
    if (!qveilClient || !state.activeCard) return;
    await qveilClient.sendEncrypted({ type: 'card', card: state.activeCard });
    appendQveilLog(`[you -> card] Sent PQ-encrypted Runnable Card ${state.activeCard.jobId}`);
  });

  $('run-hqc256-bench-btn')?.addEventListener('click', async () => {
    const out = $('hqc256-bench-out');
    if (!out || !window.MoonlabPqcWasm) return;
    out.style.display = 'block';
    out.textContent = 'Loading 87 KB Moonlab PQC WASM (ML-KEM-1024 + ML-DSA-87 + HQC-256 + SHA3-256)...';
    try {
      const t0 = performance.now();
      const pqc = await window.MoonlabPqcWasm.loadMoonlabPqcWasm('/wasm/moonlab_pqc.wasm');

      const tKem = performance.now();
      const k = pqc.mlkem1024Keygen();
      const ke = pqc.mlkem1024Encaps(k.publicKey);
      const kd = pqc.mlkem1024Decaps(ke.ciphertext, k.secretKey);
      const kemMs = (performance.now() - tKem).toFixed(2);
      const kemOk = ke.sharedSecret.every((b, i) => b === kd[i]);

      const tDsa = performance.now();
      const d = pqc.mldsa87Keygen();
      const msg = new TextEncoder().encode('Q-Veil Triple-Hybrid Browser Verification');
      const sig = pqc.mldsa87Sign(d.secretKey, msg);
      const dsaOk = pqc.mldsa87Verify(d.publicKey, msg, sig);
      const dsaMs = (performance.now() - tDsa).toFixed(2);

      const tHqc = performance.now();
      const h = pqc.hqc256Keygen();
      const he = pqc.hqc256Encaps(h.publicKey);
      const hd = pqc.hqc256Decaps(he.ciphertext, h.secretKey);
      const hqcMs = (performance.now() - tHqc).toFixed(2);
      const hqcOk = he.sharedSecret.every((b, i) => b === hd[i]);

      const tSlh = performance.now();
      const s = pqc.slhdsaShake128fKeygen();
      const sSig = pqc.slhdsaShake128fSign(s.secretKey, msg);
      const slhOk = pqc.slhdsaShake128fVerify(s.publicKey, msg, sSig);
      const slhMs = (performance.now() - tSlh).toFixed(2);

      const totalMs = (performance.now() - t0).toFixed(2);
      out.textContent = [
        `[LIVE 99 KB BROWSER WASM — ZERO SERVER CALLS — TOTAL ${totalMs} ms]`,
        `1. NIST FIPS-205 SLH-DSA-128f (Hash-Based, ZERO Lattice): pk=${s.publicKey.length} B, sig=${sSig.length} B -> ${slhOk ? 'VERIFY PASS' : 'FAIL'} (${slhMs} ms)`,
        `2. NIST IR 8545  HQC-256      (Code-Based, ZERO Lattice): pk=${h.publicKey.length} B, ct=${he.ciphertext.length} B, ss=32 B -> ${hqcOk ? 'MATCH PASS' : 'FAIL'} (${hqcMs} ms)`,
        `3. NIST FIPS-203 ML-KEM-1024  (Lattice Defense-in-Depth): pk=${k.publicKey.length} B, ct=${ke.ciphertext.length} B, ss=32 B -> ${kemOk ? 'MATCH PASS' : 'FAIL'} (${kemMs} ms)`,
        `4. NIST FIPS-204 ML-DSA-87    (Lattice Defense-in-Depth): pk=${d.publicKey.length} B, sig=${sig.length} B -> ${dsaOk ? 'VERIFY PASS' : 'FAIL'} (${dsaMs} ms)`,
      ].join('\n');
    } catch (err) {
      out.textContent = `Benchmark error: ${err.message}`;
    }
  });

  init();
})();
