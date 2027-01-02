(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);

  function setStatus(el, msg, cls) {
    if (!el) return;
    el.className = cls ? `status ${cls}` : 'status';
    el.textContent = msg || '';
  }

  function wireCopy(buttonId, getText) {
    const btn = $(buttonId);
    if (!btn) return;
    btn.addEventListener('click', async () => {
      const value = getText();
      if (!value) return;
      const orig = btn.textContent;
      try {
        await navigator.clipboard.writeText(value);
        btn.textContent = 'Copied';
        setTimeout(() => { btn.textContent = orig; }, 1400);
      } catch {
        btn.textContent = 'Copy Failed';
        setTimeout(() => { btn.textContent = orig; }, 1400);
      }
    });
  }

  const registerForm = $('register-form');
  if (registerForm) {
    registerForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const statusEl = $('register-status');
      const submitBtn = $('register-submit');
      const payload = {
        handle: $('partner-handle') ? $('partner-handle').value.trim() : '',
        payoutMethod: $('partner-payout-method') ? $('partner-payout-method').value : 'usdc_solana',
        payoutDest: $('partner-payout-dest') ? $('partner-payout-dest').value.trim() : '',
        channelUrl: $('partner-channel-url') ? $('partner-channel-url').value.trim() : '',
      };
      if (!payload.handle) {
        setStatus(statusEl, 'Enter a partner handle (3-24 characters).', 'err');
        return;
      }
      if (submitBtn) submitBtn.disabled = true;
      setStatus(statusEl, 'Registering handle and generating hashed QVP token...', '');
      try {
        const resp = await fetch('/api/partners/register', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
          setStatus(statusEl, data.error || `Registration failed (HTTP ${resp.status})`, 'err');
          return;
        }
        if ($('out-token')) $('out-token').textContent = data.partnerToken;
        if ($('out-vpn-url')) $('out-vpn-url').textContent = data.referralUrl;
        if ($('out-drop-url')) $('out-drop-url').textContent = data.dropReferralUrl;
        if ($('out-cast-url')) $('out-cast-url').textContent = data.castReferralUrl;
        if ($('out-embed')) $('out-embed').value = data.embedWidgetHtml;
        if ($('register-result')) $('register-result').classList.add('visible');
        if ($('stats-handle')) $('stats-handle').value = data.refCode;
        if ($('stats-token')) $('stats-token').value = data.partnerToken;
        setStatus(statusEl, `Registered "${data.refCode}" (${data.revSharePercent}% recurring rev-share, ${data.viewerDiscountPercent}% viewer discount).`, 'ok');
      } catch (err) {
        setStatus(statusEl, err && err.message ? err.message : 'Network error', 'err');
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  }

  wireCopy('copy-token-btn', () => ($('out-token') ? $('out-token').textContent : ''));
  wireCopy('copy-vpn-btn', () => ($('out-vpn-url') ? $('out-vpn-url').textContent : ''));
  wireCopy('copy-embed-btn', () => ($('out-embed') ? $('out-embed').value : ''));

  const statsForm = $('stats-form');
  if (statsForm) {
    statsForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const statusEl = $('stats-status');
      const submitBtn = $('stats-submit');
      const handle = $('stats-handle') ? $('stats-handle').value.trim() : '';
      const token = $('stats-token') ? $('stats-token').value.trim() : '';
      if (!handle || !token) {
        setStatus(statusEl, 'Both handle and QVP partner token are required.', 'err');
        return;
      }
      if (submitBtn) submitBtn.disabled = true;
      setStatus(statusEl, 'Verifying SHA-256 token hash...', '');
      try {
        const resp = await fetch(`/api/partners/stats?handle=${encodeURIComponent(handle)}`, {
          method: 'GET',
          headers: { 'X-QVeil-Partner-Token': token },
        });
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
          setStatus(statusEl, data.error || `Lookup failed (HTTP ${resp.status})`, 'err');
          if ($('stats-result')) $('stats-result').classList.remove('visible');
          return;
        }
        if ($('stats-summary')) {
          $('stats-summary').textContent = [
            `Handle: ${data.refCode}`,
            `Payout: ${data.payoutMethod} (${data.payoutDestMasked || 'n/a'})`,
            `Split: ${data.revSharePercent}% recurring / ${data.viewerDiscountPercent}% viewer discount`,
            `Referral URL: ${data.referralUrl}`,
          ].join('\n');
        }
        if ($('stats-metrics')) {
          const m = data.metrics || {};
          $('stats-metrics').textContent = [
            `Referrals: ${m.referralsCount || 0}`,
            `Active Subscribers: ${m.activeSubscribers || 0}`,
            `Pending Payout: $${((m.pendingPayoutCents || 0) / 100).toFixed(2)}`,
            `Lifetime Payout: $${((m.lifetimePayoutCents || 0) / 100).toFixed(2)}`,
          ].join('\n');
        }
        if ($('stats-result')) $('stats-result').classList.add('visible');
        setStatus(statusEl, `Loaded verified stats for "${data.refCode}".`, 'ok');
      } catch (err) {
        setStatus(statusEl, err && err.message ? err.message : 'Network error', 'err');
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  }
})();
