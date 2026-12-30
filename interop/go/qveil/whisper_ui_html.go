package qveil

// WhisperDashboardHTML exports the self-contained 3-pane Q-Veil Whisper UI for standalone callers.
const WhisperDashboardHTML = whisperDashboardHTML

const whisperDashboardHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta name="color-scheme" content="dark" />
<title>Q-Veil Whisper — Post-Quantum Messenger</title>
<style>
  :root {
    --bg-0: #06090f;
    --bg-1: #0b101a;
    --bg-2: #111827;
    --bg-3: #172033;
    --bg-hover: rgba(148, 163, 184, 0.08);
    --bg-active: rgba(34, 211, 238, 0.11);
    --border: rgba(148, 163, 184, 0.14);
    --border-strong: rgba(148, 163, 184, 0.24);
    --fg: #f1f5f9;
    --fg-2: #cbd5e1;
    --muted: #8492a6;
    --accent: #22d3ee;
    --accent-dim: rgba(34, 211, 238, 0.14);
    --ok: #10b981;
    --ok-dim: rgba(16, 185, 129, 0.14);
    --warn: #f59e0b;
    --warn-dim: rgba(245, 158, 11, 0.14);
    --err: #ef4444;
    --err-dim: rgba(239, 68, 68, 0.14);
    --bubble-out: #0e2e3d;
    --bubble-out-border: rgba(34, 211, 238, 0.28);
    --bubble-in: #131b2b;
    --bubble-in-border: rgba(148, 163, 184, 0.16);
    --radius-sm: 8px;
    --radius-md: 12px;
    --radius-lg: 16px;
    --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    --font-mono: ui-monospace, "SF Mono", SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --shadow-lg: 0 24px 64px rgba(0, 0, 0, 0.55);
  }

  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    height: 100%;
    background: var(--bg-0);
    color: var(--fg);
    font-family: var(--font-sans);
    font-size: 13.5px;
    line-height: 1.45;
    -webkit-font-smoothing: antialiased;
    overflow: hidden;
  }

  button, input, select, textarea {
    font-family: inherit;
    font-size: inherit;
    color: inherit;
  }

  button {
    cursor: pointer;
    border: 1px solid transparent;
    background: transparent;
    transition: background 140ms ease, border-color 140ms ease, color 140ms ease, opacity 140ms ease;
  }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible {
    outline: 2px solid rgba(34, 211, 238, 0.55);
    outline-offset: 1px;
  }

  .app {
    display: grid;
    grid-template-rows: 56px 1fr;
    height: 100vh;
    width: 100vw;
    overflow: hidden;
  }

  /* ===== Top Bar ===== */
  .topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 0 14px;
    background: var(--bg-1);
    border-bottom: 1px solid var(--border);
    z-index: 30;
    min-width: 0;
  }
  .topbar-left, .topbar-right {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 9px;
    flex-shrink: 0;
  }
  .brand-mark {
    width: 28px;
    height: 28px;
    border-radius: 8px;
    display: grid;
    place-items: center;
    background: linear-gradient(145deg, rgba(34, 211, 238, 0.22), rgba(16, 185, 129, 0.16));
    border: 1px solid rgba(34, 211, 238, 0.35);
    color: var(--accent);
  }
  .brand-title {
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 0.06em;
    color: var(--fg);
    white-space: nowrap;
  }
  .pq-badge {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 9px;
    border-radius: 999px;
    background: var(--bg-2);
    border: 1px solid var(--border);
    color: var(--accent);
    font-family: var(--font-mono);
    font-size: 10.5px;
    font-weight: 600;
    letter-spacing: 0.02em;
    white-space: nowrap;
  }

  /* VPN Shield Pill */
  .vpn-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 5px 4px 10px;
    border-radius: 999px;
    background: var(--bg-2);
    border: 1px solid var(--border);
    min-width: 0;
    transition: border-color 160ms ease, background 160ms ease;
  }
  .vpn-pill.connected {
    background: rgba(16, 185, 129, 0.08);
    border-color: rgba(16, 185, 129, 0.38);
  }
  .vpn-pill.busy {
    border-color: rgba(245, 158, 11, 0.42);
  }
  .status-dot {
    width: 7px;
    height: 7px;
    border-radius: 999px;
    background: var(--muted);
    flex-shrink: 0;
  }
  .status-dot.ok { background: var(--ok); box-shadow: 0 0 8px rgba(16, 185, 129, 0.7); }
  .status-dot.warn { background: var(--warn); box-shadow: 0 0 8px rgba(245, 158, 11, 0.65); }
  .status-dot.err { background: var(--err); }
  .vpn-label {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--fg-2);
    white-space: nowrap;
  }
  .vpn-pill.connected .vpn-label { color: var(--ok); }
  .vpn-exit-ip {
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--muted);
    padding: 0 4px;
    border-left: 1px solid var(--border);
    white-space: nowrap;
    max-width: 150px;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .vpn-city {
    background: var(--bg-1);
    color: var(--fg-2);
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 3px 8px;
    font-size: 11.5px;
    font-weight: 500;
    max-width: 138px;
  }
  .vpn-toggle-btn {
    border-radius: 999px;
    padding: 4px 11px;
    font-size: 11.5px;
    font-weight: 600;
    background: var(--accent-dim);
    border-color: rgba(34, 211, 238, 0.34);
    color: var(--accent);
    white-space: nowrap;
  }
  .vpn-toggle-btn:hover { background: rgba(34, 211, 238, 0.22); }
  .vpn-pill.connected .vpn-toggle-btn {
    background: var(--bg-1);
    border-color: rgba(239, 68, 68, 0.34);
    color: #fca5a5;
  }
  .vpn-pill.connected .vpn-toggle-btn:hover { background: var(--err-dim); }

  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 6px 11px;
    border-radius: var(--radius-sm);
    font-size: 12px;
    font-weight: 600;
    white-space: nowrap;
  }
  .btn-ghost {
    background: var(--bg-2);
    border-color: var(--border);
    color: var(--fg-2);
  }
  .btn-ghost:hover { background: var(--bg-3); border-color: var(--border-strong); color: var(--fg); }
  .btn-primary {
    background: var(--accent);
    color: #041e26;
    font-weight: 700;
  }
  .btn-primary:hover { filter: brightness(1.08); }
  .btn-ok {
    background: var(--ok-dim);
    border-color: rgba(16, 185, 129, 0.38);
    color: #6ee7b7;
  }
  .btn-ok:hover { background: rgba(16, 185, 129, 0.22); }
  .btn-icon {
    width: 30px;
    height: 30px;
    padding: 0;
    border-radius: var(--radius-sm);
    color: var(--muted);
    background: transparent;
    border: 1px solid transparent;
  }
  .btn-icon:hover { background: var(--bg-hover); color: var(--fg); }
  .mobile-only { display: none; }

  /* ===== 3-Pane Workspace ===== */
  .workspace {
    display: grid;
    grid-template-columns: 296px minmax(0, 1fr) 288px;
    min-height: 0;
    height: 100%;
    overflow: hidden;
    position: relative;
  }
  .workspace.inspector-closed {
    grid-template-columns: 296px minmax(0, 1fr);
  }
  .workspace.inspector-closed .inspector { display: none; }

  /* Left Sidebar */
  .sidebar {
    display: flex;
    flex-direction: column;
    min-height: 0;
    background: var(--bg-1);
    border-right: 1px solid var(--border);
    overflow: hidden;
  }
  .me-card {
    padding: 12px 14px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    gap: 10px;
    background: rgba(17, 24, 39, 0.45);
  }
  .avatar {
    width: 34px;
    height: 34px;
    border-radius: 10px;
    display: grid;
    place-items: center;
    font-size: 12px;
    font-weight: 700;
    color: #f8fafc;
    flex-shrink: 0;
    border: 1px solid rgba(255, 255, 255, 0.12);
    text-transform: uppercase;
  }
  .avatar.sm { width: 30px; height: 30px; border-radius: 9px; font-size: 11px; }
  .me-meta { min-width: 0; flex: 1; }
  .me-name { font-size: 13px; font-weight: 650; color: var(--fg); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .me-id { font-family: var(--font-mono); font-size: 10.5px; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

  .sidebar-controls {
    padding: 10px 12px 8px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    border-bottom: 1px solid var(--border);
  }
  .search-input {
    width: 100%;
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 7px 10px;
    font-size: 12.5px;
    color: var(--fg);
  }
  .search-input::placeholder { color: var(--muted); }
  .sidebar-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 2px;
  }
  .section-label {
    font-size: 10.5px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
  }
  .contact-list {
    flex: 1;
    overflow-y: auto;
    padding: 8px;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .contact-item {
    width: 100%;
    text-align: left;
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 9px 10px;
    border-radius: 10px;
    border: 1px solid transparent;
    background: transparent;
  }
  .contact-item:hover { background: var(--bg-hover); }
  .contact-item.active {
    background: var(--bg-active);
    border-color: rgba(34, 211, 238, 0.28);
  }
  .contact-info { min-width: 0; flex: 1; }
  .contact-top { display: flex; align-items: center; gap: 5px; }
  .contact-name {
    font-size: 13px;
    font-weight: 600;
    color: var(--fg);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .verified-ico { color: var(--ok); flex-shrink: 0; display: inline-flex; }
  .unverified-ico { color: var(--muted); opacity: 0.55; flex-shrink: 0; display: inline-flex; }
  .contact-sub {
    font-family: var(--font-mono);
    font-size: 10.5px;
    color: var(--muted);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    margin-top: 1px;
  }
  .empty-contacts {
    padding: 28px 14px;
    text-align: center;
    color: var(--muted);
    font-size: 12.5px;
  }
  .sidebar-footer {
    padding: 10px 12px;
    border-top: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    background: var(--bg-1);
  }
  .live-indicator {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    color: var(--muted);
    font-family: var(--font-mono);
    min-width: 0;
  }

  /* Center Chat Pane */
  .chat-pane {
    display: flex;
    flex-direction: column;
    min-width: 0;
    min-height: 0;
    background:
      radial-gradient(ellipse 80% 50% at 50% 0%, rgba(34, 211, 238, 0.045), transparent 60%),
      var(--bg-0);
    overflow: hidden;
  }
  .chat-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 18px;
    background: rgba(11, 16, 26, 0.82);
    border-bottom: 1px solid var(--border);
    min-height: 58px;
  }
  .chat-peer {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
  }
  .chat-peer-name {
    font-size: 14px;
    font-weight: 650;
    color: var(--fg);
    display: flex;
    align-items: center;
    gap: 6px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .chat-peer-meta {
    font-family: var(--font-mono);
    font-size: 10.5px;
    color: var(--muted);
  }
  .chat-header-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }

  /* Safety Number Verification Bar */
  .safety-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 8px 18px;
    border-bottom: 1px solid var(--border);
    background: rgba(245, 158, 11, 0.06);
    flex-wrap: wrap;
  }
  .safety-bar.verified {
    background: rgba(16, 185, 129, 0.055);
  }
  .safety-bar-left {
    display: flex;
    align-items: center;
    gap: 9px;
    min-width: 0;
    flex: 1;
  }
  .safety-title {
    font-size: 11.5px;
    font-weight: 650;
    color: var(--warn);
    white-space: nowrap;
  }
  .safety-bar.verified .safety-title { color: var(--ok); }
  .safety-code {
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--fg-2);
    letter-spacing: 0.04em;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* Message Stream */
  .messages {
    flex: 1;
    overflow-y: auto;
    padding: 20px 22px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-height: 0;
  }
  .empty-state {
    margin: auto;
    max-width: 420px;
    text-align: center;
    padding: 32px 20px;
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    background: rgba(11, 16, 26, 0.65);
  }
  .empty-state-icon {
    width: 46px;
    height: 46px;
    margin: 0 auto 14px;
    border-radius: 14px;
    display: grid;
    place-items: center;
    background: var(--accent-dim);
    border: 1px solid rgba(34, 211, 238, 0.28);
    color: var(--accent);
  }
  .empty-state h2 { margin: 0 0 6px; font-size: 15.5px; font-weight: 650; }
  .empty-state p { margin: 0 0 16px; color: var(--muted); font-size: 12.5px; }
  .empty-chips { display: flex; flex-wrap: wrap; gap: 6px; justify-content: center; margin-bottom: 16px; }
  .chip {
    padding: 3px 8px;
    border-radius: 999px;
    font-family: var(--font-mono);
    font-size: 10.5px;
    background: var(--bg-2);
    border: 1px solid var(--border);
    color: var(--fg-2);
  }

  .msg-row {
    display: flex;
    flex-direction: column;
    max-width: min(76%, 640px);
  }
  .msg-row.out { align-self: flex-end; align-items: flex-end; }
  .msg-row.in { align-self: flex-start; align-items: flex-start; }
  .msg-bubble {
    padding: 9px 13px;
    border-radius: 14px;
    border: 1px solid var(--bubble-in-border);
    background: var(--bubble-in);
    color: var(--fg);
    font-size: 13.5px;
    line-height: 1.48;
    white-space: pre-wrap;
    word-break: break-word;
    box-shadow: 0 2px 10px rgba(0, 0, 0, 0.2);
  }
  .msg-row.out .msg-bubble {
    background: var(--bubble-out);
    border-color: var(--bubble-out-border);
    border-bottom-right-radius: 4px;
  }
  .msg-row.in .msg-bubble {
    border-bottom-left-radius: 4px;
  }
  .msg-meta {
    display: flex;
    align-items: center;
    gap: 7px;
    margin-top: 3px;
    padding: 0 4px;
    font-family: var(--font-mono);
    font-size: 10px;
    color: var(--muted);
  }
  .ttl-pill {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    color: var(--warn);
    background: var(--warn-dim);
    border: 1px solid rgba(245, 158, 11, 0.28);
    border-radius: 999px;
    padding: 0 6px;
    line-height: 1.5;
  }

  /* Composer */
  .composer-wrap {
    padding: 12px 18px 14px;
    background: var(--bg-1);
    border-top: 1px solid var(--border);
  }
  .composer-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 8px;
    flex-wrap: wrap;
  }
  .composer-opts {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .inline-ctrl {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-2);
    border: 1px solid var(--border);
    font-size: 11.5px;
    color: var(--fg-2);
  }
  .inline-ctrl select {
    background: transparent;
    border: 0;
    color: var(--fg);
    font-size: 11.5px;
    font-weight: 600;
    padding: 0 2px;
    cursor: pointer;
  }
  .inline-ctrl select option { background: var(--bg-2); color: var(--fg); }
  .ratchet-toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-2);
    border: 1px solid var(--border);
    font-size: 11.5px;
    color: var(--muted);
    cursor: pointer;
    user-select: none;
  }
  .ratchet-toggle input { accent-color: var(--accent); margin: 0; cursor: pointer; }
  .ratchet-toggle.on {
    border-color: rgba(34, 211, 238, 0.38);
    background: var(--accent-dim);
    color: var(--accent);
  }
  .byte-meter {
    font-family: var(--font-mono);
    font-size: 10.5px;
    color: var(--muted);
  }
  .byte-meter.over { color: var(--err); }
  .composer-row {
    display: flex;
    align-items: flex-end;
    gap: 10px;
    background: var(--bg-0);
    border: 1px solid var(--border-strong);
    border-radius: 12px;
    padding: 8px 8px 8px 12px;
  }
  .composer-row:focus-within {
    border-color: rgba(34, 211, 238, 0.55);
    box-shadow: 0 0 0 3px rgba(34, 211, 238, 0.10);
  }
  .composer-input {
    flex: 1;
    border: 0;
    background: transparent;
    color: var(--fg);
    resize: none;
    min-height: 24px;
    max-height: 140px;
    padding: 3px 0;
    line-height: 1.45;
    outline: none;
  }
  .composer-input::placeholder { color: var(--muted); }
  .composer-row .composer-input:focus-visible { outline: none; }
  .send-btn {
    padding: 7px 14px;
    border-radius: 9px;
    background: var(--accent);
    color: #031f27;
    font-weight: 700;
    font-size: 12.5px;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }
  .send-btn:hover:not(:disabled) { filter: brightness(1.08); }

  /* Right Inspector Pane */
  .inspector {
    display: flex;
    flex-direction: column;
    min-height: 0;
    background: var(--bg-1);
    border-left: 1px solid var(--border);
    overflow-y: auto;
    padding: 14px;
    gap: 12px;
  }
  .panel {
    background: var(--bg-2);
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    padding: 12px;
  }
  .panel-title {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 10.5px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    margin-bottom: 9px;
  }
  .safety-grid {
    font-family: var(--font-mono);
    font-size: 11.5px;
    line-height: 1.65;
    letter-spacing: 0.06em;
    color: var(--fg);
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 9px 10px;
    word-break: break-all;
    margin-bottom: 9px;
  }
  .kv-list { display: flex; flex-direction: column; gap: 6px; }
  .kv { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; font-size: 11.5px; }
  .kv .k { color: var(--muted); white-space: nowrap; }
  .kv .v { color: var(--fg-2); font-family: var(--font-mono); font-size: 11px; text-align: right; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .kv .v.ok { color: var(--ok); }
  .kv .v.warn { color: var(--warn); }
  .kv .v.accent { color: var(--accent); }
  .full-width { width: 100%; }

  /* Modal & Toast */
  .modal-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(2, 6, 14, 0.72);
    backdrop-filter: blur(6px);
    display: none;
    align-items: center;
    justify-content: center;
    padding: 16px;
    z-index: 60;
  }
  .modal-backdrop.open { display: flex; }
  .modal {
    width: 100%;
    max-width: 500px;
    background: var(--bg-1);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-lg);
    padding: 20px;
    box-shadow: var(--shadow-lg);
  }
  .modal-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 14px;
  }
  .modal-head h3 { margin: 0; font-size: 15px; font-weight: 650; }
  .field { margin-bottom: 12px; }
  .field label {
    display: block;
    font-size: 11.5px;
    font-weight: 600;
    color: var(--fg-2);
    margin-bottom: 5px;
  }
  .field input, .field textarea {
    width: 100%;
    background: var(--bg-0);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-sm);
    padding: 9px 11px;
    color: var(--fg);
  }
  .field textarea {
    font-family: var(--font-mono);
    font-size: 11.5px;
    min-height: 112px;
    resize: vertical;
  }
  .field-hint { font-size: 11px; color: var(--muted); margin-top: 4px; }
  .modal-err {
    display: none;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--err-dim);
    border: 1px solid rgba(239, 68, 68, 0.35);
    color: #fca5a5;
    font-size: 12px;
    margin-bottom: 12px;
  }
  .modal-err.show { display: block; }
  .modal-actions { display: flex; justify-content: flex-end; gap: 8px; }

  .toast {
    position: fixed;
    bottom: 18px;
    left: 50%;
    transform: translateX(-50%) translateY(16px);
    padding: 8px 14px;
    border-radius: 999px;
    background: var(--bg-3);
    border: 1px solid var(--border-strong);
    color: var(--fg);
    font-size: 12px;
    font-weight: 500;
    box-shadow: var(--shadow-lg);
    opacity: 0;
    pointer-events: none;
    transition: opacity 160ms ease, transform 160ms ease;
    z-index: 80;
  }
  .toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }
  .toast.ok { border-color: rgba(16, 185, 129, 0.45); color: #6ee7b7; }
  .toast.err { border-color: rgba(239, 68, 68, 0.45); color: #fca5a5; }

  .sidebar-scrim { display: none; }

  /* Responsive */
  @media (max-width: 1180px) {
    .workspace { grid-template-columns: 272px minmax(0, 1fr); }
    .inspector {
      position: absolute;
      top: 0; right: 0; bottom: 0;
      width: min(300px, 90vw);
      z-index: 40;
      box-shadow: var(--shadow-lg);
      display: none;
    }
    .workspace.inspector-open-overlay .inspector { display: flex; }
  }
  @media (max-width: 900px) {
    .mobile-only { display: inline-flex; }
    .pq-badge { display: none; }
    .vpn-exit-ip { display: none; }
    .workspace, .workspace.inspector-closed { grid-template-columns: minmax(0, 1fr); }
    .sidebar {
      position: absolute;
      top: 0; left: 0; bottom: 0;
      width: min(300px, 88vw);
      z-index: 45;
      transform: translateX(-100%);
      transition: transform 180ms ease;
      box-shadow: var(--shadow-lg);
    }
    .workspace.sidebar-open .sidebar { transform: translateX(0); }
    .workspace.sidebar-open .sidebar-scrim {
      display: block;
      position: absolute;
      inset: 0;
      background: rgba(2, 6, 14, 0.62);
      z-index: 42;
    }
    .topbar { padding: 0 10px; gap: 6px; }
    .brand-title { font-size: 12px; }
    .vpn-city { max-width: 108px; }
    .copy-invite-text { display: none; }
  }
  @media (max-width: 560px) {
    .vpn-label { display: none; }
    .msg-row { max-width: 90%; }
    .messages { padding: 14px; }
    .composer-wrap { padding: 10px 12px 12px; }
  }
</style>
</head>
<body>
<div class="app">
  <header class="topbar">
    <div class="topbar-left">
      <button id="btn-sidebar-toggle" class="btn-icon mobile-only" title="Contacts" aria-label="Toggle contacts">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
      </button>
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linejoin="round"><path d="M12 2L4 5v6.1c0 5 3.4 9.6 8 10.9 4.6-1.3 8-5.9 8-10.9V5l-8-3z"/><path d="M9.2 12.2l1.9 1.9 3.8-4.1" stroke-linecap="round"/></svg>
        </div>
        <span class="brand-title">Q-VEIL WHISPER</span>
      </div>
      <span class="pq-badge">ML-KEM-1024 + HQC-256 + SLH-DSA</span>
    </div>

    <div class="topbar-right">
      <div id="vpn-pill" class="vpn-pill">
        <span id="vpn-dot" class="status-dot"></span>
        <span id="vpn-label" class="vpn-label">VPN Off</span>
        <span id="vpn-exit-ip" class="vpn-exit-ip" hidden></span>
        <select id="vpn-city" class="vpn-city" aria-label="VPN Exit City">
          <option value="|">Fastest Auto</option>
          <option value="SE|US-NY">New York</option>
          <option value="SE|US-WEST">San Jose</option>
          <option value="US-WEST|SE">Stockholm</option>
          <option value="SE|CH">Z&#252;rich</option>
          <option value="US-WEST|NL">Amsterdam</option>
          <option value="US-WEST|CA">Montr&#233;al</option>
          <option value="US-WEST|JP">Tokyo</option>
        </select>
        <button id="btn-vpn-toggle" class="vpn-toggle-btn">Connect</button>
      </div>

      <button id="btn-copy-invite" class="btn btn-ghost" title="Copy your post-quantum invite card JSON">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
        <span class="copy-invite-text">Copy My PQ Invite Card</span>
      </button>

      <button id="btn-inspector-toggle" class="btn-icon" title="Toggle security inspector" aria-label="Toggle security inspector">
        <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/><line x1="15" y1="4" x2="15" y2="20"/></svg>
      </button>
    </div>
  </header>

  <main id="workspace" class="workspace">
    <div id="sidebar-scrim" class="sidebar-scrim"></div>

    <!-- Left Pane: Contacts -->
    <aside class="sidebar">
      <div class="me-card">
        <div id="me-avatar" class="avatar">QW</div>
        <div class="me-meta">
          <div id="me-name" class="me-name">Loading identity...</div>
          <div id="me-id" class="me-id">ID: —</div>
        </div>
      </div>

      <div class="sidebar-controls">
        <div class="sidebar-head">
          <span class="section-label">Contacts</span>
          <button id="btn-add-contact" class="btn btn-ghost" style="padding:4px 9px;font-size:11.5px;">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
            Add Contact
          </button>
        </div>
        <input id="contact-search" class="search-input" type="search" placeholder="Filter contacts or ID..." autocomplete="off" />
      </div>

      <div id="contact-list" class="contact-list">
        <div class="empty-contacts">Loading encrypted contacts...</div>
      </div>

      <div class="sidebar-footer">
        <div class="live-indicator">
          <span id="sse-dot" class="status-dot warn"></span>
          <span id="sse-text">Connecting...</span>
        </div>
        <button id="btn-poll" class="btn btn-ghost" style="padding:4px 9px;font-size:11px;">
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.6-6.4L21 8"/><polyline points="21 3 21 8 16 8"/></svg>
          Sync
        </button>
      </div>
    </aside>

    <!-- Center Pane: Chat -->
    <section class="chat-pane">
      <div id="chat-header" class="chat-header" hidden>
        <div class="chat-peer">
          <div id="peer-avatar" class="avatar sm">--</div>
          <div style="min-width:0;">
            <div class="chat-peer-name">
              <span id="peer-name">—</span>
              <span id="peer-verified-badge" class="verified-ico" hidden title="Safety number verified">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linejoin="round"><path d="M12 2L4 5v6.1c0 5 3.4 9.6 8 10.9 4.6-1.3 8-5.9 8-10.9V5l-8-3z"/><path d="M9 12l2 2 4-4" stroke-linecap="round"/></svg>
              </span>
            </div>
            <div id="peer-id-meta" class="chat-peer-meta">—</div>
          </div>
        </div>
        <div class="chat-header-actions">
          <span id="peer-crypto-chip" class="chip">4112B uniform cell</span>
        </div>
      </div>

      <div id="safety-bar" class="safety-bar" hidden>
        <div class="safety-bar-left">
          <span id="safety-title" class="safety-title">Unverified Safety Number</span>
          <span id="safety-code" class="safety-code">—</span>
        </div>
        <button id="btn-verify-peer" class="btn btn-ok" style="padding:4px 10px;font-size:11.5px;">Verify</button>
      </div>

      <div id="message-stream" class="messages">
        <div class="empty-state">
          <div class="empty-state-icon">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linejoin="round"><path d="M12 2L4 5v6.1c0 5 3.4 9.6 8 10.9 4.6-1.3 8-5.9 8-10.9V5l-8-3z"/><path d="M9 12l2 2 4-4" stroke-linecap="round"/></svg>
          </div>
          <h2>Zero-Metadata Post-Quantum Messaging</h2>
          <p>Share your PQ Invite Card out-of-band, add a peer, and exchange uniform 4112-byte encrypted envelopes over RAM-only blinded dead-drops.</p>
          <div class="empty-chips">
            <span class="chip">X25519 + HQC-256 + ML-KEM-1024</span>
            <span class="chip">No phone number</span>
            <span class="chip">Burn-on-fetch</span>
          </div>
          <div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap;">
            <button id="btn-empty-add" class="btn btn-primary">Add Contact</button>
            <button id="btn-empty-copy" class="btn btn-ghost">Copy My PQ Invite Card</button>
          </div>
        </div>
      </div>

      <div id="composer-wrap" class="composer-wrap" hidden>
        <div class="composer-toolbar">
          <div class="composer-opts">
            <label class="inline-ctrl" title="Disappearing message TTL">
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 14"/></svg>
              <span>Disappear</span>
              <select id="ttl-select">
                <option value="0">Off</option>
                <option value="300">5m</option>
                <option value="3600">1h</option>
                <option value="86400">24h</option>
              </select>
            </label>
            <label id="ratchet-wrap" class="ratchet-toggle" title="Force a fresh X25519 + HQC-256 + ML-KEM-1024 SPQR ratchet step on send">
              <input id="force-ratchet" type="checkbox" />
              <span>Force PQ Ratchet</span>
            </label>
          </div>
          <span id="byte-meter" class="byte-meter">0 / 4092 B</span>
        </div>
        <div class="composer-row">
          <textarea id="msg-input" class="composer-input" rows="1" placeholder="Write an encrypted message... (Enter to send, Shift+Enter for newline)"></textarea>
          <button id="btn-send" class="send-btn" disabled>
            <span>Send</span>
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>
          </button>
        </div>
      </div>
    </section>

    <!-- Right Pane: PQ Security & VPN Inspector -->
    <aside class="inspector">
      <div id="inspector-peer-panel" class="panel" hidden>
        <div class="panel-title">
          <span>Safety Number</span>
          <span id="insp-verified-pill" class="chip" style="font-size:9.5px;padding:1px 6px;">Unverified</span>
        </div>
        <div id="insp-safety-grid" class="safety-grid">—</div>
        <button id="btn-insp-verify" class="btn btn-ok full-width">Mark Contact Verified</button>
      </div>

      <div class="panel">
        <div class="panel-title"><span>PQ Crypto Posture</span></div>
        <div class="kv-list">
          <div class="kv"><span class="k">KEM Suite</span><span class="v accent">X25519+HQC+ML-KEM</span></div>
          <div class="kv"><span class="k">Identity</span><span class="v">Ed25519+SLH+ML-DSA</span></div>
          <div class="kv"><span class="k">Envelope</span><span class="v ok">4112B uniform</span></div>
          <div class="kv"><span class="k">Mailbox</span><span class="v" id="insp-mailbox">—</span></div>
          <div class="kv"><span class="k">Relay</span><span class="v" id="insp-relay">—</span></div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-title">
          <span>VPN Shield Audit</span>
          <button id="btn-audit" class="btn btn-ghost" style="padding:2px 7px;font-size:10.5px;">Audit</button>
        </div>
        <div class="kv-list">
          <div class="kv"><span class="k">Tunnel</span><span class="v" id="insp-vpn-state">Disconnected</span></div>
          <div class="kv"><span class="k">Route</span><span class="v" id="insp-vpn-route">—</span></div>
          <div class="kv"><span class="k">Exit IP</span><span class="v" id="insp-vpn-ip">—</span></div>
          <div class="kv"><span class="k">IPv6 Leak</span><span class="v" id="insp-vpn-ipv6">—</span></div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-title"><span>Your Invite Card</span></div>
        <div class="kv-list" style="margin-bottom:9px;">
          <div class="kv"><span class="k">Name</span><span class="v" id="insp-me-name">—</span></div>
          <div class="kv"><span class="k">Identity</span><span class="v" id="insp-me-id">—</span></div>
        </div>
        <div style="display:flex;flex-direction:column;gap:6px;">
          <button id="btn-insp-copy-card" class="btn btn-ghost full-width">Copy PQ Invite Card</button>
          <button id="btn-insp-copy-bundle" class="btn btn-ghost full-width" style="font-size:11px;">Copy Raw PreKey Bundle</button>
        </div>
      </div>
    </aside>
  </main>
</div>

<!-- Add Contact Modal -->
<div id="add-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="add-modal-title">
  <div class="modal">
    <div class="modal-head">
      <h3 id="add-modal-title">Add Post-Quantum Contact</h3>
      <button id="btn-modal-close" class="btn-icon" aria-label="Close">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <div id="modal-err" class="modal-err"></div>
    <div class="field">
      <label for="add-display-name">Display Name</label>
      <input id="add-display-name" type="text" placeholder="e.g. Alice" maxlength="64" />
    </div>
    <div class="field">
      <label for="add-bundle-json">Peer's PQ Invite Card / PreKey Bundle JSON</label>
      <textarea id="add-bundle-json" placeholder='{"displayName":"Alice","bundle":{...}}'></textarea>
      <div class="field-hint">Accepts either a full PQ Invite Card JSON or a raw signed PreKey Bundle JSON.</div>
    </div>
    <div class="modal-actions">
      <button id="btn-modal-cancel" class="btn btn-ghost">Cancel</button>
      <button id="btn-modal-submit" class="btn btn-primary">Add Contact</button>
    </div>
  </div>
</div>

<div id="toast" class="toast" role="status" aria-live="polite"></div>

<script>
(() => {
  'use strict';
  const QVEIL_TOKEN = '__QVEIL_CSRF_TOKEN__';
  const MAX_PLAINTEXT_BYTES = 4092;
  const encoder = new TextEncoder();

  const state = {
    profile: null,
    contacts: [],
    selectedPeer: '',
    messages: [],
    vpnConnected: false,
    vpnBusy: false,
    vpnExitIp: '',
    vpnRoute: '',
    auditInFlight: false,
    eventSource: null,
    toastTimer: null,
    pollInFlight: false,
    inspectorClosed: false,
  };

  const $ = (id) => document.getElementById(id);

  function showToast(text, kind) {
    const el = $('toast');
    el.textContent = text;
    el.className = 'toast show' + (kind ? ' ' + kind : '');
    if (state.toastTimer) clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => { el.className = 'toast'; }, 2800);
  }

  async function apiGet(path) {
    const res = await fetch(path, { headers: { 'Accept': 'application/json' }, cache: 'no-store' });
    if (!res.ok) throw new Error(await res.text() || ('HTTP ' + res.status));
    return res.json();
  }

  async function apiPost(path, body) {
    const res = await fetch(path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-QVeil-Token': QVEIL_TOKEN,
      },
      body: JSON.stringify(body || {}),
    });
    if (!res.ok) throw new Error(await res.text() || ('HTTP ' + res.status));
    const ct = res.headers.get('content-type') || '';
    return ct.includes('application/json') ? res.json() : {};
  }

  function avatarColor(seed) {
    const s = String(seed || 'q');
    let h = 0;
    for (let i = 0; i < s.length; i++) h = ((h * 31) + s.charCodeAt(i)) >>> 0;
    const hue = h % 360;
    return 'linear-gradient(145deg, hsl(' + hue + ', 52%, 34%), hsl(' + ((hue + 28) % 360) + ', 48%, 22%))';
  }

  function initials(name, fallback) {
    const parts = String(name || '').trim().split(/\s+/).filter(Boolean);
    if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
    if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
    return String(fallback || 'QW').slice(0, 2).toUpperCase();
  }

  function shortHex(h, n) {
    const s = String(h || '');
    const k = n || 12;
    return s.length > k ? s.slice(0, k) + '\u2026' : (s || '\u2014');
  }

  function normUnixSec(ts) {
    const n = Number(ts || 0);
    if (!Number.isFinite(n) || n <= 0) return 0;
    return n > 1e12 ? Math.floor(n / 1000) : Math.floor(n);
  }

  function formatClock(unixSec) {
    if (!unixSec) return '';
    const d = new Date(unixSec * 1000);
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  function formatRemaining(expiresSec) {
    if (!expiresSec) return '';
    const left = expiresSec - Math.floor(Date.now() / 1000);
    if (left <= 0) return 'expiring';
    if (left < 60) return left + 's';
    if (left < 3600) return Math.floor(left / 60) + 'm ' + (left % 60) + 's';
    const h = Math.floor(left / 3600);
    const m = Math.floor((left % 3600) / 60);
    return h + 'h ' + m + 'm';
  }

  function formatSafetyNumber(sn) {
    const raw = String(sn || '').trim();
    if (!raw) return 'Pending key exchange';
    if (raw.includes(' ') || raw.includes('-')) return raw;
    return raw.replace(/(.{5})/g, '$1 ').trim();
  }

  function makeShieldSvg(size) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('width', String(size));
    svg.setAttribute('height', String(size));
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2.2');
    svg.setAttribute('stroke-linejoin', 'round');
    const p1 = document.createElementNS(ns, 'path');
    p1.setAttribute('d', 'M12 2L4 5v6.1c0 5 3.4 9.6 8 10.9 4.6-1.3 8-5.9 8-10.9V5l-8-3z');
    svg.appendChild(p1);
    const p2 = document.createElementNS(ns, 'path');
    p2.setAttribute('d', 'M9 12l2 2 4-4');
    p2.setAttribute('stroke-linecap', 'round');
    svg.appendChild(p2);
    return svg;
  }

  async function copyText(text, label) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        showToast(label + ' copied', 'ok');
        return;
      }
    } catch (_) {}
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      showToast(label + ' copied', 'ok');
    } catch (_) {
      showToast('Clipboard unavailable', 'err');
    } finally {
      ta.remove();
    }
  }

  function getSelectedContact() {
    return state.contacts.find((c) => c.idHex === state.selectedPeer) || null;
  }

  function renderProfile() {
    const p = state.profile;
    if (!p) return;
    const name = p.displayName || 'Q-Veil User';
    $('me-name').textContent = name;
    $('me-id').textContent = 'ID ' + shortHex(p.idHex, 16);
    $('me-avatar').textContent = initials(name, p.idHex);
    $('me-avatar').style.background = avatarColor(p.idHex);
    $('insp-me-name').textContent = name;
    $('insp-me-id').textContent = shortHex(p.idHex, 14);
    $('insp-mailbox').textContent = shortHex(p.mailboxTag, 12);
    let relayLabel = p.requireVpn ? 'VPN required' : 'Auto (dead-drop)';
    if (p.relayUrl) {
      try { relayLabel = new URL(p.relayUrl).host; } catch (_) { relayLabel = p.relayUrl; }
    }
    $('insp-relay').textContent = relayLabel;
    if (p.vpnConnected && !state.vpnConnected) {
      updateVpnUi({ connected: true });
    }
  }

  function renderContacts() {
    const list = $('contact-list');
    const q = $('contact-search').value.trim().toLowerCase();
    const filtered = state.contacts.filter((c) => {
      if (!q) return true;
      return String(c.displayName || '').toLowerCase().includes(q) ||
             String(c.idHex || '').toLowerCase().includes(q);
    });
    list.replaceChildren();
    if (!filtered.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-contacts';
      empty.textContent = state.contacts.length
        ? 'No matching contacts.'
        : 'No contacts yet. Click "Add Contact" and paste a peer PQ Invite Card.';
      list.appendChild(empty);
      return;
    }
    for (const c of filtered) {
      const btn = document.createElement('button');
      btn.className = 'contact-item' + (c.idHex === state.selectedPeer ? ' active' : '');
      btn.type = 'button';

      const av = document.createElement('div');
      av.className = 'avatar sm';
      av.textContent = initials(c.displayName, c.idHex);
      av.style.background = avatarColor(c.idHex);

      const info = document.createElement('div');
      info.className = 'contact-info';

      const top = document.createElement('div');
      top.className = 'contact-top';
      const nm = document.createElement('span');
      nm.className = 'contact-name';
      nm.textContent = c.displayName || shortHex(c.idHex, 12);
      top.appendChild(nm);

      const ico = document.createElement('span');
      ico.className = c.verified ? 'verified-ico' : 'unverified-ico';
      ico.title = c.verified ? 'Verified Safety Number' : 'Unverified';
      ico.appendChild(makeShieldSvg(13));
      top.appendChild(ico);

      const sub = document.createElement('div');
      sub.className = 'contact-sub';
      sub.textContent = shortHex(c.idHex, 16) + (c.verified ? ' \u00b7 verified' : '');

      info.appendChild(top);
      info.appendChild(sub);
      btn.appendChild(av);
      btn.appendChild(info);
      btn.addEventListener('click', () => selectPeer(c.idHex));
      list.appendChild(btn);
    }
  }

  function renderPeerChrome() {
    const peer = getSelectedContact();
    const hasPeer = !!peer;
    $('chat-header').hidden = !hasPeer;
    $('safety-bar').hidden = !hasPeer;
    $('composer-wrap').hidden = !hasPeer;
    $('inspector-peer-panel').hidden = !hasPeer;
    if (!peer) return;

    $('peer-avatar').textContent = initials(peer.displayName, peer.idHex);
    $('peer-avatar').style.background = avatarColor(peer.idHex);
    $('peer-name').textContent = peer.displayName || shortHex(peer.idHex, 12);
    $('peer-id-meta').textContent = 'ID ' + shortHex(peer.idHex, 24);
    $('peer-verified-badge').hidden = !peer.verified;

    const sn = formatSafetyNumber(peer.safetyNumber);
    $('safety-bar').className = 'safety-bar' + (peer.verified ? ' verified' : '');
    $('safety-title').textContent = peer.verified ? 'Verified Safety Number' : 'Verify Safety Number';
    $('safety-code').textContent = sn;
    $('insp-safety-grid').textContent = sn;

    const vBtn = $('btn-verify-peer');
    const iBtn = $('btn-insp-verify');
    const vPill = $('insp-verified-pill');
    if (peer.verified) {
      vBtn.textContent = 'Verified';
      vBtn.disabled = true;
      iBtn.textContent = 'Safety Number Verified';
      iBtn.disabled = true;
      vPill.textContent = 'Verified';
      vPill.style.color = 'var(--ok)';
      vPill.style.borderColor = 'rgba(16,185,129,0.4)';
    } else {
      vBtn.textContent = 'Verify';
      vBtn.disabled = false;
      iBtn.textContent = 'Mark Contact Verified';
      iBtn.disabled = false;
      vPill.textContent = 'Unverified';
      vPill.style.color = 'var(--warn)';
      vPill.style.borderColor = 'rgba(245,158,11,0.4)';
    }
  }

  function renderMessages(forceScroll) {
    const stream = $('message-stream');
    if (!getSelectedContact()) return;
    const nearBottom = (stream.scrollHeight - stream.scrollTop - stream.clientHeight) < 84;
    const nowSec = Math.floor(Date.now() / 1000);
    const activeMsgs = state.messages.filter((m) => {
      const exp = normUnixSec(m.expiresAtUnix);
      return !exp || exp > nowSec;
    });

    stream.replaceChildren();
    if (!activeMsgs.length) {
      const box = document.createElement('div');
      box.className = 'empty-state';
      const h = document.createElement('h2');
      h.textContent = 'Encrypted channel ready';
      const p = document.createElement('p');
      p.textContent = 'Messages are padded to 4112 bytes and protected by X25519 + HQC-256 + ML-KEM-1024.';
      box.appendChild(h);
      box.appendChild(p);
      stream.appendChild(box);
      return;
    }

    for (const m of activeMsgs) {
      const dir = String(m.direction || '').toLowerCase();
      const isOut = dir === 'out' || dir === 'sent' || dir === 'outgoing';
      const row = document.createElement('div');
      row.className = 'msg-row ' + (isOut ? 'out' : 'in');

      const bubble = document.createElement('div');
      bubble.className = 'msg-bubble';
      bubble.textContent = String(m.body || '');

      const meta = document.createElement('div');
      meta.className = 'msg-meta';
      const bits = [];
      const ts = normUnixSec(m.timestampUnix);
      if (ts) bits.push(formatClock(ts));
      if (typeof m.epoch === 'number') bits.push('E' + m.epoch);
      if (typeof m.msgNum === 'number') bits.push('#' + m.msgNum);
      meta.textContent = bits.join(' \u00b7 ');

      const exp = normUnixSec(m.expiresAtUnix);
      if (exp > 0) {
        const ttl = document.createElement('span');
        ttl.className = 'ttl-pill';
        ttl.textContent = formatRemaining(exp);
        meta.appendChild(ttl);
      }

      row.appendChild(bubble);
      row.appendChild(meta);
      stream.appendChild(row);
    }

    if (forceScroll || nearBottom) {
      stream.scrollTop = stream.scrollHeight;
    }
  }

  function updateVpnUi(s) {
    const connected = !!s.connected;
    const reconnecting = !!s.reconnecting;
    state.vpnConnected = connected;
    const pill = $('vpn-pill');
    const dot = $('vpn-dot');
    const lbl = $('vpn-label');
    const btn = $('btn-vpn-toggle');
    const ipEl = $('vpn-exit-ip');

    pill.className = 'vpn-pill' + (connected ? ' connected' : (state.vpnBusy || reconnecting ? ' busy' : ''));
    dot.className = 'status-dot' + (connected ? ' ok' : (state.vpnBusy || reconnecting ? ' warn' : ''));
    lbl.textContent = connected ? 'VPN On' : (state.vpnBusy ? 'Connecting\u2026' : (reconnecting ? 'Reconnecting' : 'VPN Off'));
    btn.textContent = connected ? 'Disconnect' : (state.vpnBusy ? '\u2026' : 'Connect');
    btn.disabled = state.vpnBusy;

    if (s.guard && s.exit) {
      state.vpnRoute = (s.guard.jurisdiction || 'Guard') + ' \u2192 ' + (s.exit.jurisdiction || 'Exit');
    } else if (!connected) {
      state.vpnRoute = '';
      state.vpnExitIp = '';
    }

    if (connected && state.vpnExitIp) {
      ipEl.hidden = false;
      ipEl.textContent = state.vpnExitIp;
    } else if (connected && state.vpnRoute) {
      ipEl.hidden = false;
      ipEl.textContent = state.vpnRoute;
    } else {
      ipEl.hidden = true;
      ipEl.textContent = '';
    }

    const stEl = $('insp-vpn-state');
    stEl.textContent = connected ? 'Protected' : (reconnecting ? 'Reconnecting' : 'Disconnected');
    stEl.className = 'v ' + (connected ? 'ok' : (reconnecting ? 'warn' : ''));
    $('insp-vpn-route').textContent = state.vpnRoute || (connected ? 'Auto (QUIC)' : '\u2014');
    $('insp-vpn-ip').textContent = state.vpnExitIp || '\u2014';
  }

  async function refreshVpnStatus(probeAudit) {
    try {
      const s = await apiGet('/api/status');
      updateVpnUi(s);
      if (s.connected && (probeAudit || !state.vpnExitIp)) {
        runVpnAudit();
      }
    } catch (_) {}
  }

  async function runVpnAudit() {
    if (state.auditInFlight) return;
    state.auditInFlight = true;
    try {
      const a = await apiGet('/api/audit');
      if (a.connected && a.exitIp) {
        state.vpnExitIp = a.exitIp;
      } else if (!a.connected) {
        state.vpnExitIp = '';
      }
      const ipv6El = $('insp-vpn-ipv6');
      if (!a.connected) {
        ipv6El.textContent = '\u2014';
        ipv6El.className = 'v';
      } else if (a.ipv6Leak) {
        ipv6El.textContent = 'Leak detected';
        ipv6El.className = 'v warn';
      } else {
        ipv6El.textContent = 'Protected (0)';
        ipv6El.className = 'v ok';
      }
      updateVpnUi({ connected: state.vpnConnected });
    } catch (_) {
    } finally {
      state.auditInFlight = false;
    }
  }

  async function toggleVpn() {
    if (state.vpnBusy) return;
    state.vpnBusy = true;
    updateVpnUi({ connected: state.vpnConnected });
    try {
      if (state.vpnConnected) {
        const s = await apiPost('/api/disconnect', {});
        state.vpnExitIp = '';
        state.vpnRoute = '';
        state.vpnBusy = false;
        updateVpnUi(s);
        showToast('VPN Shield disconnected', '');
      } else {
        const parts = $('vpn-city').value.split('|');
        const req = {
          mode: 'auto',
          preferGuard: parts[0] || '',
          preferExit: parts[1] || '',
          padCells: true,
        };
        const s = await apiPost('/api/connect', req);
        state.vpnBusy = false;
        updateVpnUi(s);
        showToast('VPN Shield connected', 'ok');
        runVpnAudit();
      }
    } catch (e) {
      state.vpnBusy = false;
      updateVpnUi({ connected: state.vpnConnected });
      showToast('VPN: ' + e.message, 'err');
    }
  }

  async function loadProfile() {
    try {
      state.profile = await apiGet('/api/whisper/profile');
      renderProfile();
    } catch (e) {
      $('me-name').textContent = 'Profile unavailable';
      showToast('Profile error: ' + e.message, 'err');
    }
  }

  async function loadContacts() {
    try {
      const data = await apiGet('/api/whisper/contacts');
      state.contacts = Array.isArray(data.contacts) ? data.contacts : [];
      if (!state.selectedPeer && state.contacts.length > 0) {
        state.selectedPeer = state.contacts[0].idHex;
      } else if (state.selectedPeer && !state.contacts.some((c) => c.idHex === state.selectedPeer)) {
        state.selectedPeer = state.contacts.length ? state.contacts[0].idHex : '';
      }
      renderContacts();
      renderPeerChrome();
      if (state.selectedPeer) await loadMessages(state.selectedPeer, false);
    } catch (e) {
      showToast('Contacts error: ' + e.message, 'err');
    }
  }

  async function loadMessages(peerId, forceScroll) {
    if (!peerId) return;
    try {
      const data = await apiGet('/api/whisper/messages?peer=' + encodeURIComponent(peerId));
      if (state.selectedPeer !== peerId) return;
      state.messages = Array.isArray(data.messages) ? data.messages : [];
      renderMessages(forceScroll);
    } catch (_) {}
  }

  async function selectPeer(peerId) {
    state.selectedPeer = peerId;
    $('workspace').classList.remove('sidebar-open');
    renderContacts();
    renderPeerChrome();
    await loadMessages(peerId, true);
    $('msg-input').focus();
  }

  async function verifyCurrentPeer() {
    const peer = getSelectedContact();
    if (!peer || peer.verified) return;
    try {
      await apiPost('/api/whisper/contacts/verify', { peerIdHex: peer.idHex, verified: true });
      peer.verified = true;
      renderContacts();
      renderPeerChrome();
      showToast('Safety number verified for ' + (peer.displayName || 'contact'), 'ok');
    } catch (e) {
      showToast('Verify failed: ' + e.message, 'err');
    }
  }

  function wirePayloadBytes(text) {
    const ttl = parseInt($('ttl-select').value, 10) || 0;
    const wire = {
      v: 2,
      id: '0'.repeat(32),
      body: text,
      ts: Math.floor(Date.now() / 1000),
    };
    if (ttl > 0) wire.ttl = ttl;
    return encoder.encode(JSON.stringify(wire)).length;
  }

  async function sendMessage() {
    const peer = getSelectedContact();
    const input = $('msg-input');
    const text = input.value;
    if (!peer || !text.trim()) return;
    if (wirePayloadBytes(text) > MAX_PLAINTEXT_BYTES) {
      showToast('Message exceeds 4092-byte uniform cell limit', 'err');
      return;
    }
    const btn = $('btn-send');
    btn.disabled = true;
    try {
      await apiPost('/api/whisper/send', {
        peerIdHex: peer.idHex,
        body: text,
        ratchet: $('force-ratchet').checked,
        expiresInSeconds: parseInt($('ttl-select').value, 10) || 0,
      });
      input.value = '';
      resizeComposer();
      $('force-ratchet').checked = false;
      $('ratchet-wrap').classList.remove('on');
      await loadMessages(peer.idHex, true);
    } catch (e) {
      showToast('Send failed: ' + e.message, 'err');
    } finally {
      updateSendState();
    }
  }

  async function pollInbox(manual) {
    if (state.pollInFlight) return;
    state.pollInFlight = true;
    try {
      await apiPost('/api/whisper/poll', {});
      await loadContacts();
      if (manual) showToast('Dead-drop inbox synced', 'ok');
    } catch (e) {
      if (manual) showToast('Sync failed: ' + e.message, 'err');
    } finally {
      state.pollInFlight = false;
    }
  }

  function resizeComposer() {
    const el = $('msg-input');
    el.style.height = 'auto';
    el.style.height = Math.min(el.scrollHeight, 140) + 'px';
    updateSendState();
  }

  function updateSendState() {
    const text = $('msg-input').value;
    const bytes = text ? wirePayloadBytes(text) : 0;
    const meter = $('byte-meter');
    meter.textContent = bytes + ' / ' + MAX_PLAINTEXT_BYTES + ' B';
    meter.className = 'byte-meter' + (bytes > MAX_PLAINTEXT_BYTES ? ' over' : '');
    $('btn-send').disabled = !getSelectedContact() || !text.trim() || bytes > MAX_PLAINTEXT_BYTES;
  }

  function openAddModal() {
    $('modal-err').className = 'modal-err';
    $('modal-err').textContent = '';
    $('add-display-name').value = '';
    $('add-bundle-json').value = '';
    $('add-modal').classList.add('open');
    $('add-display-name').focus();
  }

  function closeAddModal() {
    $('add-modal').classList.remove('open');
  }

  async function submitAddContact() {
    const errEl = $('modal-err');
    errEl.className = 'modal-err';
    let parsed;
    const raw = $('add-bundle-json').value.trim();
    if (!raw) {
      errEl.textContent = 'Paste a PQ Invite Card or PreKey Bundle JSON.';
      errEl.className = 'modal-err show';
      return;
    }
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      errEl.textContent = 'Invalid JSON: ' + e.message;
      errEl.className = 'modal-err show';
      return;
    }
    let displayName = $('add-display-name').value.trim();
    let bundle = parsed;
    if (parsed && typeof parsed === 'object' && parsed.bundle && typeof parsed.bundle === 'object') {
      bundle = parsed.bundle;
      if (!displayName && typeof parsed.displayName === 'string') {
        displayName = parsed.displayName.trim();
      }
    }
    if (!displayName) {
      errEl.textContent = 'Please provide a display name for this contact.';
      errEl.className = 'modal-err show';
      return;
    }
    const submitBtn = $('btn-modal-submit');
    submitBtn.disabled = true;
    try {
      const res = await apiPost('/api/whisper/contacts', { displayName, bundle });
      closeAddModal();
      const targetId = (res && (res.idHex || (res.contact && res.contact.idHex))) ||
                       (bundle && bundle.identity && bundle.identity.idHex) || '';
      await loadContacts();
      if (targetId && state.contacts.some((c) => c.idHex === targetId)) {
        await selectPeer(targetId);
      }
      showToast('Added contact ' + displayName, 'ok');
    } catch (e) {
      errEl.textContent = e.message;
      errEl.className = 'modal-err show';
    } finally {
      submitBtn.disabled = false;
    }
  }

  function copyMyInviteCard(rawBundleOnly) {
    if (!state.profile || !state.profile.bundle) {
      showToast('Identity still loading', 'err');
      return;
    }
    if (rawBundleOnly) {
      copyText(JSON.stringify(state.profile.bundle), 'Raw PreKey Bundle');
      return;
    }
    const card = {
      displayName: state.profile.displayName || 'Q-Veil User',
      idHex: state.profile.idHex,
      bundle: state.profile.bundle,
    };
    if (state.profile.relayUrl) card.relayUrl = state.profile.relayUrl;
    copyText(JSON.stringify(card, null, 2), 'PQ Invite Card');
  }

  function connectEvents() {
    if (state.eventSource) {
      try { state.eventSource.close(); } catch (_) {}
    }
    const dot = $('sse-dot');
    const txt = $('sse-text');
    let es;
    try {
      es = new EventSource('/api/whisper/events');
    } catch (_) {
      dot.className = 'status-dot err';
      txt.textContent = 'Polling mode';
      return;
    }
    state.eventSource = es;
    const handleStreamEvent = () => {
      loadContacts();
      if (state.selectedPeer) loadMessages(state.selectedPeer, false);
    };
    es.onopen = () => {
      dot.className = 'status-dot ok';
      txt.textContent = 'Live SSE';
    };
    es.onmessage = handleStreamEvent;
    for (const evName of ['message', 'messages', 'contact', 'contacts', 'contact_verified', 'verified', 'pruned', 'poll', 'update']) {
      es.addEventListener(evName, handleStreamEvent);
    }
    const handleVpnEvent = (ev) => {
      try {
        const data = JSON.parse(ev.data || '{}');
        if (typeof data.vpnConnected === 'boolean') {
          updateVpnUi({ connected: data.vpnConnected });
        }
      } catch (_) {}
      refreshVpnStatus(true);
    };
    es.addEventListener('vpn_status', handleVpnEvent);
    es.addEventListener('vpn', handleVpnEvent);
    es.onerror = () => {
      dot.className = 'status-dot warn';
      txt.textContent = 'Reconnecting';
    };
  }

  function bindEvents() {
    $('btn-vpn-toggle').addEventListener('click', toggleVpn);
    $('btn-copy-invite').addEventListener('click', () => copyMyInviteCard(false));
    $('btn-empty-copy').addEventListener('click', () => copyMyInviteCard(false));
    $('btn-insp-copy-card').addEventListener('click', () => copyMyInviteCard(false));
    $('btn-insp-copy-bundle').addEventListener('click', () => copyMyInviteCard(true));
    $('btn-add-contact').addEventListener('click', openAddModal);
    $('btn-empty-add').addEventListener('click', openAddModal);
    $('btn-modal-close').addEventListener('click', closeAddModal);
    $('btn-modal-cancel').addEventListener('click', closeAddModal);
    $('btn-modal-submit').addEventListener('click', submitAddContact);
    $('add-modal').addEventListener('click', (ev) => {
      if (ev.target === $('add-modal')) closeAddModal();
    });
    $('btn-poll').addEventListener('click', () => pollInbox(true));
    $('btn-verify-peer').addEventListener('click', verifyCurrentPeer);
    $('btn-insp-verify').addEventListener('click', verifyCurrentPeer);
    $('btn-audit').addEventListener('click', runVpnAudit);
    $('btn-send').addEventListener('click', sendMessage);
    $('contact-search').addEventListener('input', renderContacts);
    $('msg-input').addEventListener('input', resizeComposer);
    $('ttl-select').addEventListener('change', updateSendState);
    $('msg-input').addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' && !ev.shiftKey) {
        ev.preventDefault();
        sendMessage();
      }
    });
    $('force-ratchet').addEventListener('change', (ev) => {
      $('ratchet-wrap').classList.toggle('on', ev.target.checked);
    });
    $('btn-sidebar-toggle').addEventListener('click', () => {
      $('workspace').classList.toggle('sidebar-open');
    });
    $('sidebar-scrim').addEventListener('click', () => {
      $('workspace').classList.remove('sidebar-open');
    });
    $('btn-inspector-toggle').addEventListener('click', () => {
      const ws = $('workspace');
      if (window.innerWidth <= 1180) {
        ws.classList.toggle('inspector-open-overlay');
      } else {
        state.inspectorClosed = !state.inspectorClosed;
        ws.classList.toggle('inspector-closed', state.inspectorClosed);
      }
    });
    document.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape') {
        closeAddModal();
        $('workspace').classList.remove('sidebar-open', 'inspector-open-overlay');
      }
    });
  }

  async function init() {
    bindEvents();
    await Promise.all([loadProfile(), loadContacts(), refreshVpnStatus(true)]);
    connectEvents();
    setInterval(() => {
      if (!document.hidden) pollInbox(false);
    }, 15000);
    setInterval(() => {
      if (!document.hidden) refreshVpnStatus(false);
    }, 6000);
    setInterval(() => {
      if (!document.hidden && state.messages.some((m) => normUnixSec(m.expiresAtUnix) > 0)) {
        renderMessages(false);
      }
    }, 5000);
  }

  init();
})();
</script>
</body>
</html>`
