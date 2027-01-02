(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);

  function setStatus(el, msg, cls) {
    if (!el) return;
    el.className = cls ? `status ${cls}` : 'status';
    el.textContent = msg || '';
  }

  function renderAnswer(data) {
    const box = $('answer-box');
    const meta = $('answer-meta');
    const textEl = $('answer-text');
    const cmdWrap = $('answer-commands');
    const linkWrap = $('answer-links');
    const diagEl = $('answer-diag');
    if (!box || !textEl) return;

    box.classList.add('visible');
    const parts = [`Topic: ${data.topic || 'general'}`, `Engine: ${data.source || 'deterministic_kb'}`];
    if (data.redactedSecretCount > 0) {
      parts.push(`Redacted ${data.redactedSecretCount} secret(s)`);
    }
    if (meta) meta.textContent = parts.join(' · ');
    textEl.textContent = data.answer || '';

    if (cmdWrap) {
      cmdWrap.textContent = '';
      const commands = Array.isArray(data.commands) ? data.commands : [];
      for (const cmd of commands) {
        const row = document.createElement('div');
        row.className = 'cmd-item';
        const code = document.createElement('code');
        code.textContent = cmd;
        const copyBtn = document.createElement('button');
        copyBtn.type = 'button';
        copyBtn.className = 'ghost sm';
        copyBtn.textContent = 'Copy';
        copyBtn.addEventListener('click', async () => {
          try {
            await navigator.clipboard.writeText(cmd);
            copyBtn.textContent = 'Copied';
            setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1400);
          } catch {
            copyBtn.textContent = 'Select';
          }
        });
        row.appendChild(code);
        row.appendChild(copyBtn);
        cmdWrap.appendChild(row);
      }
    }

    if (linkWrap) {
      linkWrap.textContent = '';
      const links = Array.isArray(data.links) ? data.links : [];
      for (const item of links) {
        if (!item || typeof item.url !== 'string' || !/^https?:\/\//i.test(item.url)) continue;
        const a = document.createElement('a');
        a.href = item.url;
        a.textContent = item.label || item.url;
        a.rel = 'noopener noreferrer';
        linkWrap.appendChild(a);
      }
    }

    if (diagEl) {
      if (data.liveStatus) {
        diagEl.style.display = 'block';
        diagEl.textContent = `Live Diagnostics:\n${JSON.stringify(data.liveStatus, null, 2)}`;
      } else {
        diagEl.style.display = 'none';
        diagEl.textContent = '';
      }
    }
  }

  async function askConcierge(question) {
    const statusEl = $('ask-status');
    const submitBtn = $('ask-submit');
    const includeLiveStatus = Boolean($('ask-live-status') && $('ask-live-status').checked);
    if (!question.trim()) {
      setStatus(statusEl, 'Enter a question first.', 'err');
      return;
    }
    if (submitBtn) submitBtn.disabled = true;
    setStatus(statusEl, 'Checking deterministic knowledgebase and diagnostics...', '');
    try {
      const resp = await fetch('/api/support/ask', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question, includeLiveStatus }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.ok) {
        setStatus(statusEl, data.error || `Request failed (HTTP ${resp.status})`, 'err');
        return;
      }
      setStatus(statusEl, 'Answer ready.', 'ok');
      renderAnswer(data);
    } catch (err) {
      setStatus(statusEl, err && err.message ? err.message : 'Network error', 'err');
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  }

  const askForm = $('ask-form');
  if (askForm) {
    askForm.addEventListener('submit', (ev) => {
      ev.preventDefault();
      askConcierge($('ask-input') ? $('ask-input').value : '');
    });
  }

  const clearBtn = $('ask-clear');
  if (clearBtn) {
    clearBtn.addEventListener('click', () => {
      if ($('ask-input')) $('ask-input').value = '';
      if ($('answer-box')) $('answer-box').classList.remove('visible');
      setStatus($('ask-status'), '', '');
    });
  }

  const quickTopics = $('quick-topics');
  if (quickTopics) {
    quickTopics.addEventListener('click', (ev) => {
      const btn = ev.target && ev.target.closest('button[data-q]');
      if (!btn) return;
      const q = btn.getAttribute('data-q') || '';
      if ($('ask-input')) $('ask-input').value = q;
      askConcierge(q);
    });
  }

  const msgEl = $('ticket-message');
  const counterEl = $('ticket-counter');
  if (msgEl && counterEl) {
    msgEl.addEventListener('input', () => {
      counterEl.textContent = `${msgEl.value.length} / 2000`;
    });
  }

  const ticketForm = $('ticket-form');
  if (ticketForm) {
    ticketForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const statusEl = $('ticket-status');
      const submitBtn = $('ticket-submit');
      const payload = {
        category: $('ticket-category') ? $('ticket-category').value : 'general',
        stripeSessionId: $('ticket-session') ? $('ticket-session').value.trim() : '',
        contactRef: $('ticket-contact') ? $('ticket-contact').value.trim() : '',
        message: $('ticket-message') ? $('ticket-message').value.trim() : '',
      };
      if (!payload.message) {
        setStatus(statusEl, 'Please enter ticket details.', 'err');
        return;
      }
      if (submitBtn) submitBtn.disabled = true;
      setStatus(statusEl, 'Redacting sensitive secrets and queuing ticket...', '');
      try {
        const resp = await fetch('/api/support/ticket', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
          setStatus(statusEl, data.error || `Ticket rejected (HTTP ${resp.status})`, 'err');
          return;
        }
        const t = data.ticket;
        const redactedNote = t.redactedSecretCount > 0
          ? ` (${t.redactedSecretCount} secret(s) stripped before storage)`
          : '';
        setStatus(statusEl, `Queued ${t.ticketId} [${t.category}]${redactedNote}. Save this reference ID.`, 'ok');
        if ($('ticket-message')) $('ticket-message').value = '';
        if (counterEl) counterEl.textContent = '0 / 2000';
      } catch (err) {
        setStatus(statusEl, err && err.message ? err.message : 'Network error', 'err');
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  }
})();
