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

  /* Wave 102B Telegram + Signal Parity Styles */
  .transport-badge {
    display: inline-flex; align-items: center; gap: 4px;
    padding: 2px 8px; border-radius: 999px;
    font-family: var(--font-mono); font-size: 10.5px; font-weight: 600;
    background: var(--bg-2); border: 1px solid var(--border); color: var(--fg-2);
    white-space: nowrap;
  }
  .transport-badge.direct { background: rgba(16,185,129,0.12); border-color: rgba(16,185,129,0.38); color: #6ee7b7; }
  .transport-badge.onion { background: rgba(168,85,247,0.14); border-color: rgba(168,85,247,0.38); color: #d8b4fe; }
  .typing-indicator { font-size: 11px; color: var(--accent); font-style: italic; margin-left: 6px; }
  .sidebar-section-bar {
    display: flex; align-items: center; justify-content: space-between;
    padding: 8px 12px 4px; border-top: 1px solid var(--border);
  }
  .group-list { padding: 4px 8px 8px; display: flex; flex-direction: column; gap: 2px; max-height: 170px; overflow-y: auto; }
  .search-results { padding: 6px 8px; border-bottom: 1px solid var(--border); background: rgba(6,9,15,0.6); max-height: 180px; overflow-y: auto; }
  .search-hit {
    width: 100%; text-align: left; padding: 6px 8px; border-radius: 8px;
    display: flex; flex-direction: column; gap: 2px; font-size: 11.5px;
  }
  .search-hit:hover { background: var(--bg-hover); }
  .search-hit-body { color: var(--fg); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .search-hit-meta { color: var(--muted); font-family: var(--font-mono); font-size: 10px; }

  .msg-row { position: relative; }
  .msg-sender { font-size: 10.5px; font-weight: 600; color: var(--accent); margin-bottom: 2px; padding: 0 4px; }
  .reply-quote {
    font-size: 11.5px; color: var(--fg-2); padding: 4px 8px; margin-bottom: 5px;
    border-left: 2px solid var(--accent); background: rgba(34,211,238,0.07);
    border-radius: 4px; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  }
  .msg-bubble.deleted { font-style: italic; color: var(--muted); opacity: 0.78; }
  .msg-actions {
    display: none; align-items: center; gap: 2px; margin-top: 3px;
    background: var(--bg-2); border: 1px solid var(--border); border-radius: 999px; padding: 2px 5px;
  }
  .msg-row:hover .msg-actions { display: inline-flex; }
  .msg-act-btn {
    padding: 2px 5px; border-radius: 999px; font-size: 11.5px; color: var(--fg-2);
  }
  .msg-act-btn:hover { background: var(--bg-3); color: var(--fg); }
  .reactions-row { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }
  .reaction-pill {
    display: inline-flex; align-items: center; gap: 3px;
    padding: 1px 7px; border-radius: 999px; font-size: 11px;
    background: var(--bg-2); border: 1px solid var(--border); color: var(--fg-2);
  }
  .reaction-pill.mine { border-color: rgba(34,211,238,0.45); background: var(--accent-dim); color: var(--accent); }
  .tick { font-weight: 700; margin-left: 2px; }
  .tick.read { color: var(--accent); }
  .att-card {
    margin-top: 6px; padding: 7px 9px; border-radius: 8px;
    background: rgba(6,9,15,0.45); border: 1px solid var(--border);
    display: flex; flex-direction: column; gap: 6px; max-width: 320px;
  }
  .att-img { max-width: 280px; max-height: 220px; border-radius: 6px; display: block; object-fit: cover; }
  .att-audio { width: 240px; height: 32px; }
  .att-link { color: var(--accent); text-decoration: none; font-size: 12px; font-family: var(--font-mono); word-break: break-all; }
  .att-link:hover { text-decoration: underline; }
  .composer-banner {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    padding: 6px 10px; margin-bottom: 8px; border-radius: 8px;
    background: var(--bg-2); border-left: 3px solid var(--accent); font-size: 12px; color: var(--fg-2);
  }
  .voice-btn.recording { background: var(--err-dim); border-color: rgba(239,68,68,0.5); color: #fca5a5; }
  .device-list { display: flex; flex-direction: column; gap: 6px; margin-bottom: 12px; max-height: 180px; overflow-y: auto; }
  .device-row {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    padding: 8px 10px; border-radius: 8px; background: var(--bg-0); border: 1px solid var(--border);
  }
  .device-meta { min-width: 0; }
  .device-name { font-size: 12.5px; font-weight: 600; color: var(--fg); }
  .device-sub { font-size: 10.5px; font-family: var(--font-mono); color: var(--muted); }
  .modal-tabs { display: flex; gap: 6px; margin-bottom: 12px; border-bottom: 1px solid var(--border); padding-bottom: 8px; }
  .modal-tab { padding: 5px 10px; border-radius: 6px; font-size: 12px; font-weight: 600; color: var(--muted); }
  .modal-tab.active { background: var(--accent-dim); color: var(--accent); border-color: rgba(34,211,238,0.35); }
  .member-pick-list { display: flex; flex-direction: column; gap: 4px; max-height: 160px; overflow-y: auto; padding: 6px; background: var(--bg-0); border: 1px solid var(--border); border-radius: 8px; }
  .member-pick { display: flex; align-items: center; gap: 8px; font-size: 12.5px; padding: 4px 6px; border-radius: 6px; cursor: pointer; }
  .member-pick:hover { background: var(--bg-hover); }

  /* Wave 124C: Auto-Update Banner, Offline QR Codes, Notifications & PQ Call Overlay */
  .update-pill {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 3px 6px 3px 10px; border-radius: 999px;
    background: rgba(34, 211, 238, 0.14);
    border: 1px solid rgba(34, 211, 238, 0.42);
    color: var(--accent); font-size: 11.5px; font-weight: 600;
    white-space: nowrap;
  }
  .update-pill a { color: var(--accent); text-decoration: none; }
  .update-pill a:hover { text-decoration: underline; }
  .update-dismiss {
    width: 18px; height: 18px; border-radius: 999px;
    display: inline-grid; place-items: center; padding: 0;
    color: var(--fg-2); font-size: 13px; line-height: 1;
  }
  .update-dismiss:hover { background: rgba(148, 163, 184, 0.2); color: var(--fg); }

  .qr-card {
    display: flex; flex-direction: column; align-items: center; gap: 10px;
    padding: 14px; border-radius: var(--radius-md);
    background: var(--bg-0); border: 1px solid var(--border);
    margin-bottom: 12px;
  }
  .qr-frame {
    background: #ffffff; padding: 10px; border-radius: 10px;
    display: inline-flex; align-items: center; justify-content: center;
    box-shadow: 0 6px 24px rgba(0, 0, 0, 0.35);
  }
  .qr-frame svg { display: block; max-width: 240px; max-height: 240px; width: 210px; height: 210px; }
  .qr-caption { font-size: 11px; color: var(--muted); text-align: center; }
  .qr-uri-box {
    width: 100%; font-family: var(--font-mono); font-size: 11px; color: var(--fg-2);
    background: var(--bg-2); border: 1px solid var(--border); border-radius: var(--radius-sm);
    padding: 7px 9px; word-break: break-all; user-select: all;
  }
  .pref-toggle {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    font-size: 11.5px; color: var(--fg-2); cursor: pointer;
  }
  .pref-toggle input { accent-color: var(--accent); cursor: pointer; }

  .call-modal {
    width: 100%; max-width: 580px;
    background: var(--bg-1); border: 1px solid rgba(34, 211, 238, 0.35);
    border-radius: var(--radius-lg); padding: 18px;
    box-shadow: var(--shadow-lg); display: flex; flex-direction: column; gap: 12px;
  }
  .call-head {
    display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
  }
  .call-peer-title { font-size: 15.5px; font-weight: 700; color: var(--fg); }
  .call-status-text { font-size: 12px; color: var(--accent); font-family: var(--font-mono); }
  .call-hud-row {
    display: flex; align-items: center; gap: 7px; flex-wrap: wrap;
  }
  .call-hud-badge {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 3px 9px; border-radius: 999px;
    font-family: var(--font-mono); font-size: 10.5px; font-weight: 600;
    background: var(--bg-2); border: 1px solid var(--border); color: var(--fg-2);
  }
  .call-hud-badge.e2ee {
    background: rgba(16, 185, 129, 0.14);
    border-color: rgba(16, 185, 129, 0.42);
    color: #6ee7b7;
  }
  .call-hud-badge.srtp {
    background: rgba(34, 211, 238, 0.12);
    border-color: rgba(34, 211, 238, 0.36);
    color: var(--accent);
  }
  .call-sas-pill {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 3px 9px; border-radius: 999px;
    background: rgba(245, 158, 11, 0.12);
    border: 1px solid rgba(245, 158, 11, 0.36);
    color: #fcd34d; font-family: var(--font-mono); font-size: 11px; font-weight: 700;
  }
  .call-stage {
    position: relative; width: 100%; min-height: 240px; max-height: 360px;
    border-radius: var(--radius-md); overflow: hidden;
    background: radial-gradient(circle at 50% 35%, rgba(34, 211, 238, 0.10), var(--bg-0) 70%);
    border: 1px solid var(--border);
    display: flex; align-items: center; justify-content: center;
  }
  .call-remote-video {
    width: 100%; height: 100%; max-height: 360px; object-fit: cover; display: block;
    background: #02050b;
  }
  .call-local-pip {
    position: absolute; right: 12px; bottom: 12px;
    width: 136px; height: 96px; border-radius: 10px;
    object-fit: cover; background: #0b101a;
    border: 1.5px solid rgba(34, 211, 238, 0.55);
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.55);
  }
  .call-audio-placeholder {
    display: flex; flex-direction: column; align-items: center; gap: 10px; padding: 24px;
  }
  .call-audio-avatar {
    width: 74px; height: 74px; border-radius: 22px;
    display: grid; place-items: center; font-size: 24px; font-weight: 800; color: #fff;
    border: 2px solid rgba(34, 211, 238, 0.45);
  }
  .call-timer {
    font-family: var(--font-mono); font-size: 16px; font-weight: 700; color: var(--fg);
  }
  .call-controls {
    display: flex; align-items: center; justify-content: center; gap: 10px; flex-wrap: wrap;
  }
  .call-btn {
    padding: 8px 15px; border-radius: 999px; font-size: 12.5px; font-weight: 650;
    display: inline-flex; align-items: center; gap: 6px;
  }
  .call-btn.accept { background: var(--ok); color: #031e14; }
  .call-btn.hangup { background: var(--err); color: #fff; }
  .call-btn.muted { background: var(--warn-dim); border-color: rgba(245, 158, 11, 0.45); color: #fcd34d; }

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
      <div id="update-pill" class="update-pill" hidden>
        <a id="update-link" href="#" target="_blank" rel="noopener noreferrer">Update available</a>
        <button id="btn-update-dismiss" class="update-dismiss" type="button" aria-label="Dismiss update">&times;</button>
      </div>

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

      <button id="btn-share-qr" class="btn btn-ghost" title="Show my offline Whisper QR code &amp; invite card">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><path d="M14 14h3v3h-3zM18 18h3v3h-3zM14 20h2"/></svg>
        <span class="copy-invite-text">Share QR</span>
      </button>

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
      <div id="me-card" class="me-card" style="cursor:pointer;" title="Click to open My Profile / Share Contact QR">
        <div id="me-avatar" class="avatar">QW</div>
        <div class="me-meta">
          <div id="me-name" class="me-name">Loading identity...</div>
          <div id="me-id" class="me-id">ID: —</div>
        </div>
      </div>

      <div class="sidebar-controls">
        <div class="sidebar-head">
          <span class="section-label">Chats</span>
          <button id="btn-add-contact" class="btn btn-ghost" style="padding:4px 9px;font-size:11.5px;">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
            Add Contact
          </button>
        </div>
        <input id="contact-search" class="search-input" type="search" placeholder="Search contacts, groups, messages..." autocomplete="off" />
      </div>

      <div id="search-results" class="search-results" hidden></div>

      <div id="contact-list" class="contact-list">
        <div class="empty-contacts">Loading encrypted contacts...</div>
      </div>

      <div class="sidebar-section-bar">
        <span class="section-label">Groups</span>
        <button id="btn-new-group" class="btn btn-ghost" style="padding:3px 8px;font-size:11px;">+ New Group</button>
      </div>
      <div id="group-list" class="group-list">
        <div class="empty-contacts" style="padding:10px 8px;">No groups yet.</div>
      </div>

      <div class="sidebar-footer">
        <div class="live-indicator">
          <span id="sse-dot" class="status-dot warn"></span>
          <span id="sse-text">Connecting...</span>
        </div>
        <div style="display:flex;gap:5px;">
          <button id="btn-devices" class="btn btn-ghost" style="padding:4px 8px;font-size:11px;" title="Linked Devices &amp; Multi-Device Sync">Devices</button>
          <button id="btn-poll" class="btn btn-ghost" style="padding:4px 8px;font-size:11px;">Sync</button>
        </div>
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
              <span id="typing-indicator" class="typing-indicator" hidden>typing...</span>
            </div>
            <div id="peer-id-meta" class="chat-peer-meta">—</div>
          </div>
        </div>
        <div class="chat-header-actions">
          <button id="btn-call-audio" class="btn btn-ghost" style="padding:4px 9px;font-size:11.5px;" title="Start PQ-encrypted 1:1 voice call">&#128222; Call</button>
          <button id="btn-call-video" class="btn btn-ghost" style="padding:4px 9px;font-size:11.5px;" title="Start PQ-encrypted 1:1 video call">&#128249; Video</button>
          <span id="transport-badge" class="transport-badge">Dead-Drop Relay</span>
          <button id="btn-header-safety" class="btn btn-ghost" style="padding:4px 8px;font-size:11px;" title="Verify 60-digit Safety Number &amp; QR">Safety #</button>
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
        <div id="composer-banner" class="composer-banner" hidden>
          <span id="composer-banner-text"></span>
          <button id="btn-cancel-banner" class="btn-icon" style="width:22px;height:22px;" title="Cancel">&#10005;</button>
        </div>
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
              <span>SPQR Ratchet</span>
            </label>
            <button id="btn-attach" class="btn btn-ghost" style="padding:4px 8px;font-size:11.5px;" title="Attach encrypted file or image">&#128206; Attach</button>
            <input id="file-input" type="file" hidden />
            <button id="btn-voice" class="btn btn-ghost voice-btn" style="padding:4px 8px;font-size:11.5px;" title="Record voice note">&#127908; Voice</button>
          </div>
          <span id="byte-meter" class="byte-meter">0 / 4092 B</span>
        </div>
        <div class="composer-row">
          <textarea id="msg-input" class="composer-input" rows="1" placeholder="Write an encrypted message... (Enter to send, Shift+Enter for newline)"></textarea>
          <button id="btn-send" class="send-btn" disabled>
            <span id="btn-send-label">Send</span>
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
        <div style="display:flex;flex-direction:column;gap:6px;">
          <button id="btn-insp-verify" class="btn btn-ok full-width">Mark Contact Verified</button>
          <button id="btn-insp-safety-qr" class="btn btn-ghost full-width" style="font-size:11px;">Show 60-Digit Safety QR</button>
        </div>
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
          <button id="btn-insp-share-qr" class="btn btn-primary full-width">Show Share Contact QR</button>
          <button id="btn-insp-copy-card" class="btn btn-ghost full-width">Copy PQ Invite Card</button>
          <button id="btn-insp-copy-bundle" class="btn btn-ghost full-width" style="font-size:11px;">Copy Raw PreKey Bundle</button>
        </div>
      </div>

      <div class="panel">
        <div class="panel-title"><span>Notifications &amp; Call Privacy</span></div>
        <div style="display:flex;flex-direction:column;gap:8px;">
          <label class="pref-toggle" title="Hide message text in OS notifications by default">
            <span>Notification message previews</span>
            <input id="pref-notif-previews" type="checkbox" />
          </label>
          <label class="pref-toggle" title="Scrub reflexive/host ICE leaks when routing privately">
            <span>Strict ICE privacy scrubber</span>
            <input id="pref-ice-privacy" type="checkbox" checked />
          </label>
        </div>
      </div>

      <div class="panel" id="drop-receiver-panel">
        <div class="panel-title">
          <span>Background File Drop</span>
          <span class="chip" style="font-size:9.5px;padding:1px 6px;">No Tab Needed</span>
        </div>
        <div style="font-size:11px;color:var(--muted);margin-bottom:8px;">
          Paste any <code>/drop#async=...</code> link to decrypt &amp; save directly to <code>~/Downloads</code> in the background.
        </div>
        <div style="display:flex;flex-direction:column;gap:6px;">
          <input id="drop-url-input" class="search-input" type="text" placeholder="https://workbench.tsotchke.net/drop#async=..." aria-label="Q-Veil Async File Drop URL" />
          <input id="drop-pin-input" class="search-input" type="text" inputmode="numeric" maxlength="32" placeholder="6-digit PIN (if required)" aria-label="Optional Pairing PIN" />
          <button id="btn-drop-receive" class="btn btn-primary full-width" type="button">Download to ~/Downloads</button>
        </div>
        <div id="drop-jobs-list" style="display:flex;flex-direction:column;gap:6px;margin-top:8px;"></div>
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

<!-- New Group Modal -->
<div id="group-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="group-modal-title">
  <div class="modal">
    <div class="modal-head">
      <h3 id="group-modal-title">Create Post-Quantum Group</h3>
      <button id="btn-group-close" class="btn-icon" aria-label="Close">&#10005;</button>
    </div>
    <div id="group-err" class="modal-err"></div>
    <div class="field">
      <label for="group-name-input">Group Name</label>
      <input id="group-name-input" type="text" placeholder="e.g. Quantum Ops" maxlength="64" />
    </div>
    <div class="field">
      <label>Select Members</label>
      <div id="group-member-picks" class="member-pick-list"></div>
    </div>
    <div class="modal-actions">
      <button id="btn-group-cancel" class="btn btn-ghost">Cancel</button>
      <button id="btn-group-submit" class="btn btn-primary">Create Group</button>
    </div>
  </div>
</div>

<!-- Linked Devices Modal -->
<div id="devices-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="devices-modal-title">
  <div class="modal" style="max-width:560px;">
    <div class="modal-head">
      <h3 id="devices-modal-title">Linked Devices &amp; Multi-Device Sync</h3>
      <button id="btn-devices-close" class="btn-icon" aria-label="Close">&#10005;</button>
    </div>
    <div class="kv-list" style="margin-bottom:12px;padding:10px;background:var(--bg-0);border:1px solid var(--border);border-radius:8px;">
      <div class="kv"><span class="k">Account ID</span><span class="v" id="dev-account-id">—</span></div>
      <div class="kv"><span class="k">Sync Epoch</span><span class="v accent" id="dev-sync-epoch">0</span></div>
      <div class="kv"><span class="k">Sync Mailbox</span><span class="v" id="dev-mailbox-id">—</span></div>
    </div>
    <div class="modal-tabs">
      <button id="tab-dev-list" class="modal-tab active" type="button">Devices</button>
      <button id="tab-dev-link" class="modal-tab" type="button">Link New Device</button>
      <button id="tab-dev-import" class="modal-tab" type="button">Import Existing Account</button>
    </div>
    <div id="devices-err" class="modal-err"></div>

    <div id="pane-dev-list">
      <div id="device-list" class="device-list"></div>
    </div>

    <div id="pane-dev-link" hidden>
      <div class="field">
        <label for="link-pin-input">6-Digit Pairing PIN</label>
        <input id="link-pin-input" type="password" placeholder="Enter 6+ digit pairing PIN" minlength="6" />
        <div class="field-hint">Protects the QVEIL-LINK-V1 bundle with Argon2id + XChaCha20-Poly1305.</div>
      </div>
      <button id="btn-gen-link" class="btn btn-primary" style="margin-bottom:10px;">Generate &amp; Copy Link Bundle</button>
      <div id="link-qr-wrap" class="qr-card" hidden>
        <div id="link-qr-slot" class="qr-frame"></div>
        <div id="link-qr-caption" class="qr-caption">Scan this 1-time PQ device-linking QR on your phone or second laptop.</div>
      </div>
      <div class="field" id="link-bundle-out-wrap" hidden>
        <label for="link-bundle-out">QVEIL-LINK-V1 Bundle</label>
        <textarea id="link-bundle-out" readonly></textarea>
      </div>
    </div>

    <div id="pane-dev-import" hidden>
      <div class="field">
        <label for="redeem-bundle-input">Paste QVEIL-LINK-V1 Bundle</label>
        <textarea id="redeem-bundle-input" placeholder="QVEIL-LINK-V1:..."></textarea>
      </div>
      <div class="field">
        <label for="redeem-pin-input">Pairing PIN</label>
        <input id="redeem-pin-input" type="password" placeholder="Enter the 6-digit PIN from primary device" />
      </div>
      <div class="field">
        <label for="redeem-name-input">This Device Name</label>
        <input id="redeem-name-input" type="text" placeholder="e.g. MacBook Pro" />
      </div>
      <button id="btn-redeem-link" class="btn btn-primary">Import Account &amp; History</button>
    </div>
  </div>
</div>

<!-- My Profile / Share Contact QR Modal -->
<div id="share-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="share-modal-title">
  <div class="modal">
    <div class="modal-head">
      <h3 id="share-modal-title">Share Contact &amp; Offline QR</h3>
      <button id="btn-share-close" class="btn-icon" aria-label="Close">&#10005;</button>
    </div>
    <div class="qr-card">
      <div id="share-qr-slot" class="qr-frame"></div>
      <div class="qr-caption">Offline SVG QR encoding your compact Whisper invite URI (zero external CDN).</div>
      <div id="share-uri-text" class="qr-uri-box">—</div>
    </div>
    <div style="display:flex;flex-wrap:wrap;gap:8px;justify-content:flex-end;">
      <button id="btn-share-copy-uri" class="btn btn-ghost" type="button">Copy Invite URI</button>
      <button id="btn-share-copy-bundle" class="btn btn-ghost" type="button">Copy Raw Bundle</button>
      <button id="btn-share-copy-card" class="btn btn-primary" type="button">Copy Full PQ Bundle</button>
    </div>
  </div>
</div>

<!-- Contact Safety Number Verify Modal -->
<div id="safety-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="safety-modal-title">
  <div class="modal">
    <div class="modal-head">
      <h3 id="safety-modal-title">Verify 60-Digit Safety Number</h3>
      <button id="btn-safety-close" class="btn-icon" aria-label="Close">&#10005;</button>
    </div>
    <div class="qr-card">
      <div id="safety-qr-slot" class="qr-frame"></div>
      <div id="safety-modal-peer" class="qr-caption">Compare this 60-digit safety number or scan QR in person.</div>
    </div>
    <div id="safety-modal-code" class="safety-grid" style="text-align:center;font-size:12.5px;">—</div>
    <div class="modal-actions">
      <button id="btn-safety-copy" class="btn btn-ghost" type="button">Copy Safety #</button>
      <button id="btn-safety-verify" class="btn btn-ok" type="button">Mark Contact Verified</button>
    </div>
  </div>
</div>

<!-- 1:1 PQ-Encrypted Voice & Video Call Overlay Modal -->
<div id="call-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="call-peer-title">
  <div class="call-modal">
    <div class="call-head">
      <div>
        <div id="call-peer-title" class="call-peer-title">Encrypted Call</div>
        <div id="call-status-text" class="call-status-text">Initializing PQ call…</div>
      </div>
      <div id="call-timer" class="call-timer" hidden>00:00</div>
    </div>
    <div class="call-hud-row">
      <span id="call-crypto-badge" class="call-hud-badge srtp">DTLS-SRTP + PQ Ratchet Signaling</span>
      <span id="call-sas-pill" class="call-sas-pill" hidden>PQ Call Code: <span id="call-sas-code">----</span></span>
      <span id="call-ice-badge" class="call-hud-badge">Zero-STUN (iceServers: [])</span>
    </div>
    <div class="call-stage">
      <video id="call-remote-video" class="call-remote-video" autoplay playsinline hidden></video>
      <audio id="call-remote-audio" autoplay></audio>
      <div id="call-audio-placeholder" class="call-audio-placeholder">
        <div id="call-avatar" class="call-audio-avatar">QW</div>
        <div id="call-stage-note" style="font-size:12px;color:var(--muted);">Triple-Family PQ Ratchet Signaling</div>
      </div>
      <video id="call-local-video" class="call-local-pip" autoplay muted playsinline hidden></video>
    </div>
    <div class="call-controls">
      <button id="btn-call-accept-audio" class="call-btn accept" type="button" hidden>&#128222; Accept Audio</button>
      <button id="btn-call-accept-video" class="call-btn accept" type="button" hidden>&#128249; Accept Video</button>
      <button id="btn-call-decline" class="call-btn hangup" type="button" hidden>&#10005; Decline</button>
      <button id="btn-call-mute" class="call-btn btn-ghost" type="button" hidden>&#127908; Mute Mic</button>
      <button id="btn-call-cam" class="call-btn btn-ghost" type="button" hidden>&#128249; Camera Off</button>
      <button id="btn-call-hangup" class="call-btn hangup" type="button">&#128222; Hang Up</button>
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
    groups: [],
    p2pStatus: {},
    selectedPeer: '',
    selectedKind: 'contact', // 'contact' | 'group'
    messages: [],
    replyTo: null, // {id, body}
    editingMsg: null, // {id, body}
    typingTimers: {},
    lastTypingSent: 0,
    mediaRecorder: null,
    voiceChunks: [],
    searchTimer: null,
    devicesInfo: null,
    vpnConnected: false,
    vpnBusy: false,
    vpnExitIp: '',
    vpnRoute: '',
    auditInFlight: false,
    eventSource: null,
    toastTimer: null,
    pollInFlight: false,
    inspectorClosed: false,
    showMessagePreviews: false,
    call: {
      active: false,
      direction: '', // 'out' | 'in'
      state: 'idle', // 'idle' | 'outgoing' | 'incoming' | 'active'
      callId: '',
      peerId: '',
      mediaMode: 'audio',
      pc: null,
      localStream: null,
      remoteStream: null,
      pendingOffer: null,
      pendingIce: [],
      pqCallKeyBytes: null,
      pqCallKeyB64: '',
      sasCode: '',
      sframeActive: false,
      sframeWorker: null,
      sframeWorkerUrl: '',
      micMuted: false,
      camOff: false,
      startedAtMs: 0,
      timerHandle: null,
    },
  };

  // ============================================================================
  // Offline Pure-JS ISO/IEC 18004 QR Code Byte-Mode SVG Encoder (Versions 1-30)
  // Zero external CDN, zero network calls, crisp <svg> with <rect> modules.
  // ============================================================================
  const QR_GF_EXP = new Uint8Array(512);
  const QR_GF_LOG = new Uint8Array(256);
  (() => {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      QR_GF_EXP[i] = x;
      QR_GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) QR_GF_EXP[i] = QR_GF_EXP[i - 255];
  })();

  // ISO/IEC 18004 Table 9 [ecCodewordsPerBlock, totalBlocks] for versions 1..30.
  const QR_ECC_L = [
    null,
    [7,1],[10,1],[15,1],[20,1],[26,1],[18,2],[20,2],[24,2],[30,2],[18,4],
    [20,4],[24,4],[26,4],[30,4],[22,6],[24,6],[28,6],[30,6],[28,7],[28,8],
    [28,8],[28,9],[30,9],[30,10],[26,12],[28,12],[30,12],[30,13],[30,14],[30,15]
  ];
  const QR_ECC_M = [
    null,
    [10,1],[16,1],[26,1],[18,2],[24,2],[16,4],[18,4],[22,4],[22,5],[26,5],
    [30,5],[22,8],[22,9],[24,9],[24,10],[28,10],[28,11],[26,13],[26,14],[26,16],
    [26,17],[28,17],[28,18],[28,20],[28,21],[28,23],[28,25],[28,26],[28,28],[28,29]
  ];

  function qrAlignCoords(ver) {
    if (ver === 1) return [];
    const numAlign = Math.floor(ver / 7) + 2;
    const step = (ver === 32) ? 26 : Math.ceil((ver * 4 + 4) / (numAlign * 2 - 2)) * 2;
    const res = [6];
    for (let pos = ver * 4 + 10; res.length < numAlign; pos -= step) {
      res.splice(1, 0, pos);
    }
    return res;
  }

  function qrTotalCodewords(ver) {
    const size = ver * 4 + 17;
    let rawBits = size * size - 192 - 2 * (size - 16) - 31;
    if (ver >= 7) rawBits -= 36;
    if (ver >= 2) {
      const k = Math.floor(ver / 7) + 2;
      rawBits -= (k * k - 3) * 25 - 2 * (k - 2) * 5;
    }
    return Math.floor(rawBits / 8);
  }

  function qrRsGenerator(deg) {
    let poly = new Uint8Array([1]);
    for (let i = 0; i < deg; i++) {
      const next = new Uint8Array(poly.length + 1);
      const factor = QR_GF_EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        if (poly[j] !== 0) {
          next[j + 1] ^= QR_GF_EXP[QR_GF_LOG[poly[j]] + QR_GF_LOG[factor]];
        }
      }
      poly = next;
    }
    return poly;
  }

  function qrRsRemainder(data, ecLen) {
    const gen = qrRsGenerator(ecLen);
    const rem = new Uint8Array(ecLen);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ rem[0];
      rem.copyWithin(0, 1);
      rem[ecLen - 1] = 0;
      if (factor !== 0) {
        const logF = QR_GF_LOG[factor];
        for (let j = 0; j < ecLen; j++) {
          if (gen[j + 1] !== 0) {
            rem[j] ^= QR_GF_EXP[QR_GF_LOG[gen[j + 1]] + logF];
          }
        }
      }
    }
    return rem;
  }

  function qrFormatBits(ecFormatCode, mask) {
    const data = (ecFormatCode << 3) | mask;
    let rem = data;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    return ((data << 10) | rem) ^ 0x5412;
  }

  function qrVersionBits(ver) {
    let rem = ver;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    return (ver << 12) | rem;
  }

  function qrEncodeMatrix(text, eccLevel) {
    const bytes = encoder.encode(String(text || ''));
    const useM = (eccLevel || 'M') === 'M';
    let eccTable = useM ? QR_ECC_M : QR_ECC_L;
    let ecFormatCode = useM ? 0 : 1; // M=00, L=01

    function pickVersion(tbl) {
      for (let v = 1; v < tbl.length; v++) {
        const totalCW = qrTotalCodewords(v);
        const [ecPerBlk, numBlks] = tbl[v];
        const dataCW = totalCW - ecPerBlk * numBlks;
        const ccBits = v < 10 ? 8 : 16;
        const capBytes = Math.floor((dataCW * 8 - 4 - ccBits) / 8);
        if (bytes.length <= capBytes) return v;
      }
      return -1;
    }

    let ver = pickVersion(eccTable);
    if (ver < 0 && useM) {
      eccTable = QR_ECC_L;
      ecFormatCode = 1;
      ver = pickVersion(eccTable);
    }
    if (ver < 0) return null;

    const totalCW = qrTotalCodewords(ver);
    const [ecPerBlk, numBlks] = eccTable[ver];
    const dataCW = totalCW - ecPerBlk * numBlks;

    // Build byte-mode bit stream
    const bits = [];
    const pushBits = (val, len) => {
      for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    };
    pushBits(0b0100, 4); // Byte mode indicator
    pushBits(bytes.length, ver < 10 ? 8 : 16);
    for (let i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);
    const maxDataBits = dataCW * 8;
    const termLen = Math.min(4, maxDataBits - bits.length);
    for (let i = 0; i < termLen; i++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);
    const dataBytes = new Uint8Array(dataCW);
    for (let i = 0; i < bits.length; i += 8) {
      let b = 0;
      for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
      dataBytes[i >>> 3] = b;
    }
    for (let idx = bits.length >>> 3, padIdx = 0; idx < dataCW; idx++, padIdx++) {
      dataBytes[idx] = (padIdx & 1) === 0 ? 0xec : 0x11;
    }

    // Split into RS blocks and interleave
    const numLong = totalCW % numBlks;
    const numShort = numBlks - numLong;
    const shortDataLen = Math.floor(dataCW / numBlks);
    const blocks = [];
    const ecs = [];
    let offset = 0;
    for (let b = 0; b < numBlks; b++) {
      const dLen = shortDataLen + (b >= numShort ? 1 : 0);
      const blk = dataBytes.subarray(offset, offset + dLen);
      offset += dLen;
      blocks.push(blk);
      ecs.push(qrRsRemainder(blk, ecPerBlk));
    }

    const codewords = new Uint8Array(totalCW);
    let cwIdx = 0;
    const maxBlockLen = shortDataLen + (numLong > 0 ? 1 : 0);
    for (let i = 0; i < maxBlockLen; i++) {
      for (let b = 0; b < numBlks; b++) {
        if (i < blocks[b].length) codewords[cwIdx++] = blocks[b][i];
      }
    }
    for (let i = 0; i < ecPerBlk; i++) {
      for (let b = 0; b < numBlks; b++) {
        codewords[cwIdx++] = ecs[b][i];
      }
    }

    // Allocate matrix & function-module mask
    const size = ver * 4 + 17;
    const base = new Uint8Array(size * size);
    const isFunc = new Uint8Array(size * size);
    const setFunc = (r, c, dark) => {
      if (r < 0 || r >= size || c < 0 || c >= size) return;
      base[r * size + c] = dark ? 1 : 0;
      isFunc[r * size + c] = 1;
    };

    // Timing patterns
    for (let i = 0; i < size; i++) {
      setFunc(6, i, (i & 1) === 0);
      setFunc(i, 6, (i & 1) === 0);
    }

    // Finder patterns + white separators
    const drawFinder = (cr, cc) => {
      for (let dr = -4; dr <= 4; dr++) {
        for (let dc = -4; dc <= 4; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(cr + dr, cc + dc, dist !== 2 && dist !== 4);
        }
      }
    };
    drawFinder(3, 3);
    drawFinder(3, size - 4);
    drawFinder(size - 4, 3);

    // Alignment patterns
    const aligns = qrAlignCoords(ver);
    for (let i = 0; i < aligns.length; i++) {
      for (let j = 0; j < aligns.length; j++) {
        if ((i === 0 && j === 0) || (i === 0 && j === aligns.length - 1) || (i === aligns.length - 1 && j === 0)) {
          continue;
        }
        const cr = aligns[i], cc = aligns[j];
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            setFunc(cr + dr, cc + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
          }
        }
      }
    }

    // Reserve format info + dark module
    const drawFormat = (mat, mask) => {
      const fb = qrFormatBits(ecFormatCode, mask);
      for (let i = 0; i <= 5; i++) mat[i * size + 8] = (fb >>> i) & 1;
      mat[7 * size + 8] = (fb >>> 6) & 1;
      mat[8 * size + 8] = (fb >>> 7) & 1;
      mat[8 * size + 7] = (fb >>> 8) & 1;
      for (let i = 9; i < 15; i++) mat[8 * size + (14 - i)] = (fb >>> i) & 1;
      for (let i = 0; i < 8; i++) mat[8 * size + (size - 1 - i)] = (fb >>> i) & 1;
      for (let i = 8; i < 15; i++) mat[(size - 15 + i) * size + 8] = (fb >>> i) & 1;
      mat[(size - 8) * size + 8] = 1; // Dark module
    };
    for (let i = 0; i <= 8; i++) {
      isFunc[i * size + 8] = 1;
      isFunc[8 * size + i] = 1;
    }
    for (let i = 0; i < 8; i++) {
      isFunc[8 * size + (size - 1 - i)] = 1;
      isFunc[(size - 8 + i) * size + 8] = 1;
    }

    // Version info for V >= 7
    if (ver >= 7) {
      const vb = qrVersionBits(ver);
      for (let i = 0; i < 18; i++) {
        const bit = (vb >>> i) & 1;
        const a = size - 11 + (i % 3);
        const b = Math.floor(i / 3);
        setFunc(a, b, bit === 1);
        setFunc(b, a, bit === 1);
      }
    }

    // Place data codewords in zig-zag columns
    let bitIdx = 0;
    const totalBits = codewords.length * 8;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let vert = 0; vert < size; vert++) {
        const r = (((right + 1) & 2) === 0) ? (size - 1 - vert) : vert;
        for (let j = 0; j < 2; j++) {
          const c = right - j;
          const idx = r * size + c;
          if (!isFunc[idx]) {
            let dark = 0;
            if (bitIdx < totalBits) {
              dark = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
              bitIdx++;
            }
            base[idx] = dark;
          }
        }
      }
    }

    const maskFn = (m, r, c) => {
      switch (m) {
        case 0: return ((r + c) & 1) === 0;
        case 1: return (r & 1) === 0;
        case 2: return (c % 3) === 0;
        case 3: return ((r + c) % 3) === 0;
        case 4: return (((Math.floor(r / 2) + Math.floor(c / 3)) & 1) === 0);
        case 5: return ((r * c) % 2 + (r * c) % 3) === 0;
        case 6: return ((((r * c) % 2 + (r * c) % 3) & 1) === 0);
        case 7: return ((((r + c) % 2 + (r * c) % 3) & 1) === 0);
        default: return false;
      }
    };

    const penaltyScore = (mat) => {
      let pen = 0;
      let darkCount = 0;
      // N1: horizontal & vertical runs >= 5
      for (let r = 0; r < size; r++) {
        let runColor = mat[r * size], runLen = 1;
        darkCount += runColor;
        for (let c = 1; c < size; c++) {
          const v = mat[r * size + c];
          darkCount += v;
          if (v === runColor) {
            runLen++;
            if (runLen === 5) pen += 3;
            else if (runLen > 5) pen += 1;
          } else {
            runColor = v;
            runLen = 1;
          }
        }
      }
      for (let c = 0; c < size; c++) {
        let runColor = mat[c], runLen = 1;
        for (let r = 1; r < size; r++) {
          const v = mat[r * size + c];
          if (v === runColor) {
            runLen++;
            if (runLen === 5) pen += 3;
            else if (runLen > 5) pen += 1;
          } else {
            runColor = v;
            runLen = 1;
          }
        }
      }
      // N2: 2x2 blocks
      for (let r = 0; r < size - 1; r++) {
        for (let c = 0; c < size - 1; c++) {
          const v = mat[r * size + c];
          if (v === mat[r * size + c + 1] && v === mat[(r + 1) * size + c] && v === mat[(r + 1) * size + c + 1]) {
            pen += 3;
          }
        }
      }
      // N3: finder-like 1:1:3:1:1 patterns with 4 light modules on either side
      const checkN3 = (get) => {
        for (let i = 0; i <= size - 11; i++) {
          const b0 = get(i), b1 = get(i+1), b2 = get(i+2), b3 = get(i+3), b4 = get(i+4),
                b5 = get(i+5), b6 = get(i+6), b7 = get(i+7), b8 = get(i+8), b9 = get(i+9), b10 = get(i+10);
          if ((b0 && !b1 && b2 && b3 && b4 && !b5 && b6 && !b7 && !b8 && !b9 && !b10) ||
              (!b0 && !b1 && !b2 && !b3 && b4 && !b5 && b6 && b7 && b8 && !b9 && b10)) {
            pen += 40;
          }
        }
      };
      for (let r = 0; r < size; r++) checkN3((i) => mat[r * size + i]);
      for (let c = 0; c < size; c++) checkN3((i) => mat[i * size + c]);
      // N4: dark ratio balance
      const pct = Math.abs(darkCount * 20 - size * size * 10);
      pen += Math.floor(pct / (size * size)) * 10;
      return pen;
    };

    let bestMat = null;
    let bestPen = Infinity;
    for (let m = 0; m < 8; m++) {
      const cand = new Uint8Array(base);
      for (let r = 0; r < size; r++) {
        for (let c = 0; c < size; c++) {
          const idx = r * size + c;
          if (!isFunc[idx] && maskFn(m, r, c)) cand[idx] ^= 1;
        }
      }
      drawFormat(cand, m);
      const p = penaltyScore(cand);
      if (p < bestPen) {
        bestPen = p;
        bestMat = cand;
      }
    }
    return { version: ver, size, modules: bestMat };
  }

  function renderQrSvg(text, opts) {
    const o = opts || {};
    const ecc = o.ecc || 'M';
    const quiet = typeof o.quiet === 'number' ? o.quiet : 4;
    const qr = qrEncodeMatrix(text, ecc);
    if (!qr) return null;

    const ns = 'http://www.w3.org/2000/svg';
    const dim = qr.size + quiet * 2;
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 ' + dim + ' ' + dim);
    svg.setAttribute('shape-rendering', 'crispEdges');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', o.label || 'Whisper QR Code');

    const bg = document.createElementNS(ns, 'rect');
    bg.setAttribute('x', '0');
    bg.setAttribute('y', '0');
    bg.setAttribute('width', String(dim));
    bg.setAttribute('height', String(dim));
    bg.setAttribute('fill', '#ffffff');
    svg.appendChild(bg);

    for (let r = 0; r < qr.size; r++) {
      let c = 0;
      while (c < qr.size) {
        if (qr.modules[r * qr.size + c]) {
          let run = 1;
          while (c + run < qr.size && qr.modules[r * qr.size + c + run]) run++;
          const rect = document.createElementNS(ns, 'rect');
          rect.setAttribute('x', String(c + quiet));
          rect.setAttribute('y', String(r + quiet));
          rect.setAttribute('width', String(run));
          rect.setAttribute('height', '1');
          rect.setAttribute('fill', '#06090f');
          svg.appendChild(rect);
          c += run;
        } else {
          c++;
        }
      }
    }
    return svg;
  }

  function buildMyWhisperInviteUri() {
    const p = state.profile;
    if (!p || !p.idHex) return '';
    const params = [
      'id=' + encodeURIComponent(p.idHex),
      'name=' + encodeURIComponent(p.displayName || 'Q-Veil User'),
    ];
    if (p.relayUrl) params.push('relay=' + encodeURIComponent(p.relayUrl));
    return 'qveil-whisper://add?' + params.join('&');
  }

  function openShareModal() {
    if (!state.profile || !state.profile.idHex) {
      showToast('Identity still loading', 'err');
      return;
    }
    const uri = buildMyWhisperInviteUri();
    $('share-uri-text').textContent = uri;
    const slot = $('share-qr-slot');
    slot.replaceChildren();
    const svg = renderQrSvg(uri, { ecc: 'M', label: 'Whisper Contact Invite QR' });
    if (svg) slot.appendChild(svg);
    $('share-modal').classList.add('open');
  }

  function closeShareModal() { $('share-modal').classList.remove('open'); }

  function openSafetyModal() {
    const peer = getSelectedContact();
    if (!peer) return;
    const formatted = formatSafetyNumber(peer.safetyNumber);
    const digits = String(peer.safetyNumber || '').replace(/\s+/g, '');
    $('safety-modal-peer').textContent = (peer.displayName || shortHex(peer.idHex, 12)) + (peer.verified ? ' (Verified)' : ' (Unverified)');
    $('safety-modal-code').textContent = formatted;
    const slot = $('safety-qr-slot');
    slot.replaceChildren();
    const svg = renderQrSvg(digits || formatted, { ecc: 'M', label: '60-digit Safety Number QR' });
    if (svg) slot.appendChild(svg);
    const vBtn = $('btn-safety-verify');
    vBtn.disabled = !!peer.verified;
    vBtn.textContent = peer.verified ? 'Safety Number Verified' : 'Mark Contact Verified';
    $('safety-modal').classList.add('open');
  }

  function closeSafetyModal() { $('safety-modal').classList.remove('open'); }

  // ============================================================================
  // Native Background Notification Bridge (macOS WKWebView, Linux WebKitGTK, Web)
  // ============================================================================
  function dispatchNativeNotification(payload) {
    if (!payload) return;
    const isCall = !!payload.isCall;
    if (!document.hidden && !isCall) return;
    const title = isCall
      ? ('Incoming Whisper Call \u2014 ' + (payload.senderName || 'Contact'))
      : (payload.senderName || 'Q-Veil Whisper');
    const body = payload.preview || (isCall ? 'Incoming encrypted Whisper call' : 'New encrypted Whisper message');
    const msg = {
      title,
      body,
      senderId: String(payload.senderId || ''),
      senderName: String(payload.senderName || ''),
      isCall,
      timestamp: Number(payload.timestamp || Math.floor(Date.now() / 1000)),
    };
    try {
      if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.qveilNotify) {
        window.webkit.messageHandlers.qveilNotify.postMessage(msg);
        return;
      }
    } catch (_) {}
    if (typeof Notification !== 'undefined' && Notification.permission === 'granted') {
      try {
        const n = new Notification(title, {
          body,
          tag: isCall ? 'qveil-whisper-call' : ('qveil-whisper-msg-' + (msg.senderId || 'in')),
        });
        n.onclick = () => { try { window.focus(); } catch (_) {} n.close(); };
      } catch (_) {}
    }
  }

  // ============================================================================
  // 1:1 PQ-Encrypted Voice & Video Calling (Zero-STUN + PQ-SFrame E2EE)
  // ============================================================================
  function bytesToB64(u8) {
    let bin = '';
    for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
    return btoa(bin);
  }

  function b64ToBytes(b64) {
    const bin = atob(String(b64 || ''));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function derivePqCallSasCode(keyBytes) {
    try {
      if (window.crypto && window.crypto.subtle) {
        const digest = new Uint8Array(await window.crypto.subtle.digest('SHA-256', keyBytes));
        const a = ((digest[0] << 8) | digest[1]).toString(16).padStart(4, '0').toUpperCase();
        const b = ((digest[2] << 8) | digest[3]).toString(16).padStart(4, '0').toUpperCase();
        return a + '-' + b;
      }
    } catch (_) {}
    let h1 = 0x811c9dc5, h2 = 0x01000193;
    for (let i = 0; i < keyBytes.length; i++) {
      h1 = Math.imul(h1 ^ keyBytes[i], 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ (keyBytes[i] + i), 0x85ebca6b) >>> 0;
    }
    return (h1 & 0xffff).toString(16).padStart(4, '0').toUpperCase() + '-' +
           (h2 & 0xffff).toString(16).padStart(4, '0').toUpperCase();
  }

  function shouldAllowIceCandidate(candStr) {
    if (!candStr) return false;
    const strictPrivacy = $('pref-ice-privacy') ? $('pref-ice-privacy').checked : true;
    if (!strictPrivacy || !state.vpnConnected) return true;
    // In privacy mode with VPN Shield active, scrub server-reflexive/peer-reflexive candidates
    // so non-tunnel WAN IPs are never leaked in ICE signaling.
    const lower = String(candStr).toLowerCase();
    if (lower.includes(' typ srflx') || lower.includes(' typ prflx')) {
      return false;
    }
    return true;
  }

  function createPqSFrameWorker() {
    const src = [
      "'use strict';",
      'let aesKeyPromise = null;',
      'let frameCounter = 1;',
      'function importKey(raw) {',
      '  if (!aesKeyPromise) {',
      '    aesKeyPromise = crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);',
      '  }',
      '  return aesKeyPromise;',
      '}',
      'async function transformFrame(op, keyBytes, frame, controller) {',
      '  try {',
      '    const key = await importKey(keyBytes);',
      '    const raw = new Uint8Array(frame.data);',
      '    if (raw.byteLength === 0) { controller.enqueue(frame); return; }',
      '    if (op === "encrypt") {',
      '      const hdrLen = raw.byteLength > 2 ? 1 : 0;',
      '      const iv = new Uint8Array(12);',
      '      crypto.getRandomValues(iv.subarray(0, 8));',
      '      const c = frameCounter++;',
      '      iv[8] = (c >>> 24) & 0xff; iv[9] = (c >>> 16) & 0xff; iv[10] = (c >>> 8) & 0xff; iv[11] = c & 0xff;',
      '      const pt = raw.subarray(hdrLen);',
      '      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: raw.subarray(0, hdrLen) }, key, pt));',
      '      const out = new Uint8Array(hdrLen + 2 + 12 + ct.byteLength);',
      '      if (hdrLen) out.set(raw.subarray(0, hdrLen), 0);',
      '      out[hdrLen] = 0x51; out[hdrLen + 1] = 0x56;',
      '      out.set(iv, hdrLen + 2);',
      '      out.set(ct, hdrLen + 14);',
      '      frame.data = out.buffer;',
      '      controller.enqueue(frame);',
      '    } else {',
      '      const hdrLen = (raw.byteLength >= 31 && raw[1] === 0x51 && raw[2] === 0x56) ? 1 : ((raw.byteLength >= 30 && raw[0] === 0x51 && raw[1] === 0x56) ? 0 : -1);',
      '      if (hdrLen < 0) return;',
      '      const iv = raw.subarray(hdrLen + 2, hdrLen + 14);',
      '      const ct = raw.subarray(hdrLen + 14);',
      '      const pt = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: raw.subarray(0, hdrLen) }, key, ct));',
      '      const out = new Uint8Array(hdrLen + pt.byteLength);',
      '      if (hdrLen) out.set(raw.subarray(0, hdrLen), 0);',
      '      out.set(pt, hdrLen);',
      '      frame.data = out.buffer;',
      '      controller.enqueue(frame);',
      '    }',
      '  } catch (_) {}',
      '}',
      'self.onrtctransform = (ev) => {',
      '  const tr = ev.transformer;',
      '  const op = tr.options && tr.options.operation;',
      '  const keyBytes = tr.options && tr.options.keyBytes;',
      '  if (!op || !keyBytes) return;',
      '  const stream = new TransformStream({ transform: (frame, ctrl) => transformFrame(op, keyBytes, frame, ctrl) });',
      '  tr.readable.pipeThrough(stream).pipeTo(tr.writable).catch(() => {});',
      '};',
    ].join('\n');
    const blob = new Blob([src], { type: 'application/javascript' });
    const url = URL.createObjectURL(blob);
    const worker = new Worker(url);
    return { worker, url };
  }

  function attachEncodedTransform(transceiverOrEndpoint, op, keyBytes) {
    if (!keyBytes || keyBytes.length !== 32) return false;
    try {
      if (typeof RTCRtpScriptTransform !== 'undefined' && typeof Worker !== 'undefined') {
        if (!state.call.sframeWorker) {
          const w = createPqSFrameWorker();
          state.call.sframeWorker = w.worker;
          state.call.sframeWorkerUrl = w.url;
        }
        transceiverOrEndpoint.transform = new RTCRtpScriptTransform(state.call.sframeWorker, {
          operation: op,
          keyBytes: new Uint8Array(keyBytes),
        });
        return true;
      }
    } catch (_) {}

    try {
      if (typeof transceiverOrEndpoint.createEncodedStreams === 'function' && window.crypto && window.crypto.subtle) {
        const streams = transceiverOrEndpoint.createEncodedStreams();
        const keyPromise = window.crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
        let counter = 1;
        const ts = new TransformStream({
          async transform(frame, controller) {
            try {
              const key = await keyPromise;
              const raw = new Uint8Array(frame.data);
              if (raw.byteLength === 0) { controller.enqueue(frame); return; }
              if (op === 'encrypt') {
                const hdrLen = raw.byteLength > 2 ? 1 : 0;
                const iv = new Uint8Array(12);
                window.crypto.getRandomValues(iv.subarray(0, 8));
                const c = counter++;
                iv[8] = (c >>> 24) & 0xff; iv[9] = (c >>> 16) & 0xff; iv[10] = (c >>> 8) & 0xff; iv[11] = c & 0xff;
                const ct = new Uint8Array(await window.crypto.subtle.encrypt(
                  { name: 'AES-GCM', iv, additionalData: raw.subarray(0, hdrLen) },
                  key,
                  raw.subarray(hdrLen)
                ));
                const out = new Uint8Array(hdrLen + 2 + 12 + ct.byteLength);
                if (hdrLen) out.set(raw.subarray(0, hdrLen), 0);
                out[hdrLen] = 0x51; out[hdrLen + 1] = 0x56;
                out.set(iv, hdrLen + 2);
                out.set(ct, hdrLen + 14);
                frame.data = out.buffer;
                controller.enqueue(frame);
              } else {
                const hdrLen = (raw.byteLength >= 31 && raw[1] === 0x51 && raw[2] === 0x56) ? 1
                  : ((raw.byteLength >= 30 && raw[0] === 0x51 && raw[1] === 0x56) ? 0 : -1);
                if (hdrLen < 0) return;
                const iv = raw.subarray(hdrLen + 2, hdrLen + 14);
                const ct = raw.subarray(hdrLen + 14);
                const pt = new Uint8Array(await window.crypto.subtle.decrypt(
                  { name: 'AES-GCM', iv, additionalData: raw.subarray(0, hdrLen) },
                  key,
                  ct
                ));
                const out = new Uint8Array(hdrLen + pt.byteLength);
                if (hdrLen) out.set(raw.subarray(0, hdrLen), 0);
                out.set(pt, hdrLen);
                frame.data = out.buffer;
                controller.enqueue(frame);
              }
            } catch (_) {}
          },
        });
        streams.readable.pipeThrough(ts).pipeTo(streams.writable).catch(() => {});
        return true;
      }
    } catch (_) {}

    return false;
  }

  function updateCallHud() {
    const c = state.call;
    const modal = $('call-modal');
    if (!c.active) {
      modal.classList.remove('open');
      return;
    }
    modal.classList.add('open');
    const peerName = contactNameById(c.peerId);
    $('call-peer-title').textContent = (c.mediaMode === 'video' ? '\ud83d\udcf9 ' : '\ud83d\udcde ') + peerName;
    $('call-avatar').textContent = initials(peerName, c.peerId);
    $('call-avatar').style.background = avatarColor(c.peerId);

    const stLabel = c.state === 'outgoing'
      ? 'Ringing (PQ Ratchet Signaling)\u2026'
      : (c.state === 'incoming' ? ('Incoming Encrypted ' + (c.mediaMode === 'video' ? 'Video' : 'Voice') + ' Call')
        : 'Connected \u00b7 Live Encrypted Call');
    $('call-status-text').textContent = stLabel;

    // Truthful media encryption HUD badge (NEVER fake PQ-SFrame if browser lacks Encoded Transform!)
    const cryptoBadge = $('call-crypto-badge');
    if (c.sframeActive) {
      cryptoBadge.className = 'call-hud-badge e2ee';
      cryptoBadge.textContent = 'PQ-SFrame Media E2EE';
    } else {
      cryptoBadge.className = 'call-hud-badge srtp';
      cryptoBadge.textContent = 'DTLS-SRTP + PQ Ratchet Signaling';
    }

    if (c.sasCode) {
      $('call-sas-pill').hidden = false;
      $('call-sas-code').textContent = c.sasCode;
    } else {
      $('call-sas-pill').hidden = true;
    }

    const isIncoming = c.state === 'incoming';
    const isActive = c.state === 'active';
    $('btn-call-accept-audio').hidden = !isIncoming;
    $('btn-call-accept-video').hidden = !(isIncoming && c.mediaMode === 'video');
    $('btn-call-decline').hidden = !isIncoming;
    $('btn-call-hangup').hidden = isIncoming;
    $('btn-call-mute').hidden = isIncoming;
    $('btn-call-cam').hidden = isIncoming || c.mediaMode !== 'video';
    $('call-timer').hidden = !isActive;

    const muteBtn = $('btn-call-mute');
    muteBtn.classList.toggle('muted', c.micMuted);
    muteBtn.textContent = c.micMuted ? '\ud83d\udd07 Unmute' : '\ud83c\udfa4 Mute Mic';

    const camBtn = $('btn-call-cam');
    camBtn.classList.toggle('muted', c.camOff);
    camBtn.textContent = c.camOff ? '\ud83d\udcf7 Camera On' : '\ud83d\udcf9 Camera Off';

    const hasRemoteVideo = !!(c.remoteStream && c.remoteStream.getVideoTracks().some((t) => t.readyState === 'live'));
    $('call-remote-video').hidden = !hasRemoteVideo;
    $('call-audio-placeholder').hidden = hasRemoteVideo;

    const hasLocalVideo = !!(c.localStream && c.localStream.getVideoTracks().some((t) => t.enabled && t.readyState === 'live'));
    $('call-local-video').hidden = !hasLocalVideo;
  }

  function startCallTimer() {
    if (state.call.timerHandle) clearInterval(state.call.timerHandle);
    state.call.startedAtMs = Date.now();
    const tick = () => {
      const sec = Math.max(0, Math.floor((Date.now() - state.call.startedAtMs) / 1000));
      const mm = String(Math.floor(sec / 60)).padStart(2, '0');
      const ss = String(sec % 60).padStart(2, '0');
      $('call-timer').textContent = mm + ':' + ss;
    };
    tick();
    state.call.timerHandle = setInterval(tick, 1000);
  }

  function cleanupCallState() {
    const c = state.call;
    if (c.timerHandle) { clearInterval(c.timerHandle); c.timerHandle = null; }
    if (c.pc) { try { c.pc.close(); } catch (_) {} c.pc = null; }
    if (c.localStream) {
      c.localStream.getTracks().forEach((t) => { try { t.stop(); } catch (_) {} });
      c.localStream = null;
    }
    if (c.sframeWorker) { try { c.sframeWorker.terminate(); } catch (_) {} c.sframeWorker = null; }
    if (c.sframeWorkerUrl) { try { URL.revokeObjectURL(c.sframeWorkerUrl); } catch (_) {} c.sframeWorkerUrl = ''; }
    $('call-remote-video').srcObject = null;
    $('call-remote-audio').srcObject = null;
    $('call-local-video').srcObject = null;
    c.active = false;
    c.direction = '';
    c.state = 'idle';
    c.callId = '';
    c.peerId = '';
    c.remoteStream = null;
    c.pendingOffer = null;
    c.pendingIce = [];
    c.pqCallKeyBytes = null;
    c.pqCallKeyB64 = '';
    c.sasCode = '';
    c.sframeActive = false;
    c.micMuted = false;
    c.camOff = false;
    updateCallHud();
  }

  async function sendCallSignal(payload) {
    return apiPost('/api/whisper/call/signal', payload);
  }

  function createCallPeerConnection(peerId, callId, keyBytes) {
    const useInsertable = typeof RTCRtpScriptTransform === 'undefined' &&
      typeof RTCRtpSender !== 'undefined' &&
      typeof RTCRtpSender.prototype.createEncodedStreams === 'function';
    // ZERO third-party STUN/TURN servers (strict zero-leak privacy!)
    const rtcCfg = useInsertable
      ? { iceServers: [], encodedInsertableStreams: true }
      : { iceServers: [] };
    const pc = new RTCPeerConnection(rtcCfg);
    const remoteStream = new MediaStream();
    state.call.remoteStream = remoteStream;
    $('call-remote-video').srcObject = remoteStream;
    $('call-remote-audio').srcObject = remoteStream;

    pc.onicecandidate = (ev) => {
      if (!ev.candidate || !ev.candidate.candidate) return;
      if (!shouldAllowIceCandidate(ev.candidate.candidate)) return;
      sendCallSignal({
        peerIdHex: peerId,
        kind: 'call_ice',
        callId,
        candidate: JSON.stringify(ev.candidate),
      }).catch(() => {});
    };

    pc.ontrack = (ev) => {
      if (ev.receiver && keyBytes) {
        if (attachEncodedTransform(ev.receiver, 'decrypt', keyBytes)) {
          state.call.sframeActive = true;
        }
      }
      if (ev.track) {
        remoteStream.addTrack(ev.track);
        ev.track.onunmute = () => updateCallHud();
      }
      updateCallHud();
    };

    pc.onconnectionstatechange = () => {
      if (pc.connectionState === 'connected' && state.call.state !== 'active') {
        state.call.state = 'active';
        startCallTimer();
        updateCallHud();
      } else if (pc.connectionState === 'failed' || pc.connectionState === 'closed') {
        if (state.call.active) {
          showToast('Call disconnected', '');
          cleanupCallState();
        }
      }
    };
    return pc;
  }

  async function flushPendingIce(pc) {
    const queued = state.call.pendingIce.slice();
    state.call.pendingIce = [];
    for (const raw of queued) {
      try {
        const cand = JSON.parse(raw);
        await pc.addIceCandidate(new RTCIceCandidate(cand));
      } catch (_) {}
    }
  }

  async function startOutgoingCall(mediaMode) {
    const peer = getSelectedContact();
    if (!peer) return;
    if (state.call.active) {
      showToast('A call is already active', 'err');
      return;
    }
    if (typeof RTCPeerConnection === 'undefined' || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      showToast('WebRTC calling unavailable in this browser', 'err');
      return;
    }
    try {
      const mode = mediaMode === 'video' ? 'video' : 'audio';
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: mode === 'video' });
      const keyBytes = new Uint8Array(32);
      window.crypto.getRandomValues(keyBytes);
      const keyB64 = bytesToB64(keyBytes);
      const sas = await derivePqCallSasCode(keyBytes);
      const callId = 'call-' + Date.now().toString(36) + '-' + bytesToB64(window.crypto.getRandomValues(new Uint8Array(6))).replace(/[^a-zA-Z0-9]/g, '');

      state.call.active = true;
      state.call.direction = 'out';
      state.call.state = 'outgoing';
      state.call.callId = callId;
      state.call.peerId = peer.idHex;
      state.call.mediaMode = mode;
      state.call.localStream = stream;
      state.call.pqCallKeyBytes = keyBytes;
      state.call.pqCallKeyB64 = keyB64;
      state.call.sasCode = sas;
      state.call.sframeActive = false;
      $('call-local-video').srcObject = stream;

      const pc = createCallPeerConnection(peer.idHex, callId, keyBytes);
      state.call.pc = pc;
      let anyTransform = false;
      for (const track of stream.getTracks()) {
        const sender = pc.addTrack(track, stream);
        if (attachEncodedTransform(sender, 'encrypt', keyBytes)) anyTransform = true;
      }
      state.call.sframeActive = anyTransform;
      updateCallHud();

      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      await sendCallSignal({
        peerIdHex: peer.idHex,
        kind: 'call_offer',
        callId,
        mediaMode: mode,
        sdp: offer.sdp || '',
        pqCallKeyB64: keyB64,
        sasCode: sas,
      });
    } catch (e) {
      cleanupCallState();
      showToast('Call failed: ' + e.message, 'err');
    }
  }

  async function acceptIncomingCall(answerMode) {
    const c = state.call;
    if (!c.active || c.state !== 'incoming' || !c.pendingOffer) return;
    try {
      const mode = answerMode === 'video' ? 'video' : 'audio';
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: mode === 'video' });
      c.mediaMode = mode;
      c.localStream = stream;
      $('call-local-video').srcObject = stream;

      const pc = createCallPeerConnection(c.peerId, c.callId, c.pqCallKeyBytes);
      c.pc = pc;
      await pc.setRemoteDescription(new RTCSessionDescription({ type: 'offer', sdp: c.pendingOffer.sdp }));
      let anyTransform = false;
      for (const track of stream.getTracks()) {
        const sender = pc.addTrack(track, stream);
        if (c.pqCallKeyBytes && attachEncodedTransform(sender, 'encrypt', c.pqCallKeyBytes)) anyTransform = true;
      }
      if (anyTransform) c.sframeActive = true;
      await flushPendingIce(pc);

      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      c.state = 'active';
      startCallTimer();
      updateCallHud();

      await sendCallSignal({
        peerIdHex: c.peerId,
        kind: 'call_answer',
        callId: c.callId,
        mediaMode: mode,
        sdp: answer.sdp || '',
        sasCode: c.sasCode,
      });
    } catch (e) {
      await hangupCall(true);
      showToast('Accept call failed: ' + e.message, 'err');
    }
  }

  async function hangupCall(isReject) {
    const peerId = state.call.peerId;
    const callId = state.call.callId;
    const kind = isReject ? 'call_reject' : 'call_hangup';
    cleanupCallState();
    if (peerId && callId) {
      sendCallSignal({ peerIdHex: peerId, kind, callId }).catch(() => {});
    }
  }

  async function handleIncomingCallSignal(sig) {
    if (!sig || !sig.kind || !sig.callId) return;
    const kind = sig.kind;
    const peerId = String(sig.peerIdHex || '').toLowerCase();

    if (kind === 'call_offer') {
      if (state.call.active) {
        sendCallSignal({ peerIdHex: peerId, kind: 'call_reject', callId: sig.callId }).catch(() => {});
        return;
      }
      let keyBytes = null;
      let sas = sig.sasCode || '';
      if (sig.pqCallKeyB64) {
        try {
          keyBytes = b64ToBytes(sig.pqCallKeyB64);
          if (keyBytes.length === 32) {
            sas = await derivePqCallSasCode(keyBytes);
          } else {
            keyBytes = null;
          }
        } catch (_) { keyBytes = null; }
      }
      state.call.active = true;
      state.call.direction = 'in';
      state.call.state = 'incoming';
      state.call.callId = sig.callId;
      state.call.peerId = peerId;
      state.call.mediaMode = sig.mediaMode === 'video' ? 'video' : 'audio';
      state.call.pendingOffer = sig;
      state.call.pendingIce = [];
      state.call.pqCallKeyBytes = keyBytes;
      state.call.pqCallKeyB64 = sig.pqCallKeyB64 || '';
      state.call.sasCode = sas;
      state.call.sframeActive = false;
      updateCallHud();
      return;
    }

    if (!state.call.active || state.call.callId !== sig.callId || (state.call.peerId && peerId !== state.call.peerId)) return;

    if (kind === 'call_answer' && state.call.pc && sig.sdp) {
      try {
        await state.call.pc.setRemoteDescription(new RTCSessionDescription({ type: 'answer', sdp: sig.sdp }));
        await flushPendingIce(state.call.pc);
        state.call.state = 'active';
        startCallTimer();
        updateCallHud();
      } catch (e) {
        showToast('Call answer error: ' + e.message, 'err');
        cleanupCallState();
      }
    } else if (kind === 'call_ice' && sig.candidate) {
      if (state.call.pc && state.call.pc.remoteDescription) {
        try {
          await state.call.pc.addIceCandidate(new RTCIceCandidate(JSON.parse(sig.candidate)));
        } catch (_) {}
      } else {
        state.call.pendingIce.push(sig.candidate);
      }
    } else if (kind === 'call_hangup' || kind === 'call_reject') {
      cleanupCallState();
      showToast(kind === 'call_reject' ? 'Call declined' : 'Call ended', '');
    }
  }

  // ============================================================================
  // In-App Auto-Update Banner Check
  // ============================================================================
  async function checkForAppUpdate() {
    try {
      const res = await apiGet('/api/whisper/update-check');
      if (!res || res.updateAvailable !== true || !res.latestVersion) return;
      const latest = String(res.latestVersion).trim();
      try {
        if (sessionStorage.getItem('qveil_dismissed_update') === latest) return;
      } catch (_) {}
      const releaseUrl = String(res.releaseUrl || '').trim();
      const safeUrl = releaseUrl.startsWith('https://')
        ? releaseUrl
        : 'https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/latest';
      const link = $('update-link');
      link.textContent = 'Update available: ' + latest;
      link.href = safeUrl;
      $('update-pill').dataset.version = latest;
      $('update-pill').hidden = false;
    } catch (_) {
      // Offline / unreachable: stay silently hidden.
    }
  }

  const $ = (id) => document.getElementById(id);

  function showToast(text, kind) {
    const el = $('toast');
    el.textContent = text;
    el.className = 'toast show' + (kind ? ' ' + kind : '');
    if (state.toastTimer) clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => { el.className = 'toast'; }, 2800);
  }

  async function apiGet(path) {
    const headers = { 'Accept': 'application/json' };
    if (QVEIL_TOKEN && QVEIL_TOKEN !== '__QVEIL_CSRF_TOKEN__') {
      headers['X-QVeil-Token'] = QVEIL_TOKEN;
    }
    const res = await fetch(path, { credentials: 'same-origin', headers, cache: 'no-store' });
    if (!res.ok) throw new Error(await res.text() || ('HTTP ' + res.status));
    return res.json();
  }

  async function apiPost(path, body) {
    const headers = { 'Content-Type': 'application/json' };
    if (QVEIL_TOKEN && QVEIL_TOKEN !== '__QVEIL_CSRF_TOKEN__') {
      headers['X-QVeil-Token'] = QVEIL_TOKEN;
    }
    const res = await fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      headers,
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
    if (state.selectedKind !== 'contact') return null;
    return state.contacts.find((c) => c.idHex === state.selectedPeer) || null;
  }

  function getSelectedGroup() {
    if (state.selectedKind !== 'group') return null;
    return state.groups.find((g) => g.groupId === state.selectedPeer) || null;
  }

  function hasActiveThread() {
    return !!(getSelectedContact() || getSelectedGroup());
  }

  function contactNameById(idHex) {
    if (!idHex) return 'Peer';
    if (state.profile && state.profile.idHex && state.profile.idHex.toLowerCase() === idHex.toLowerCase()) {
      return state.profile.displayName || 'You';
    }
    const c = state.contacts.find((x) => x.idHex.toLowerCase() === idHex.toLowerCase());
    return c ? (c.displayName || shortHex(idHex, 10)) : shortHex(idHex, 10);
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
    state.showMessagePreviews = !!p.showMessagePreviews;
    if ($('pref-notif-previews')) $('pref-notif-previews').checked = state.showMessagePreviews;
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

  function renderGroups() {
    const list = $('group-list');
    const q = $('contact-search').value.trim().toLowerCase();
    const filtered = state.groups.filter((g) => {
      if (!q) return true;
      return String(g.name || '').toLowerCase().includes(q) ||
             String(g.groupId || '').toLowerCase().includes(q);
    });
    list.replaceChildren();
    if (!filtered.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-contacts';
      empty.style.padding = '10px 8px';
      empty.textContent = state.groups.length ? 'No matching groups.' : 'No groups yet.';
      list.appendChild(empty);
      return;
    }
    for (const g of filtered) {
      const btn = document.createElement('button');
      const isAct = state.selectedKind === 'group' && g.groupId === state.selectedPeer;
      btn.className = 'contact-item' + (isAct ? ' active' : '');
      btn.type = 'button';

      const av = document.createElement('div');
      av.className = 'avatar sm';
      av.textContent = initials(g.name, 'GR');
      av.style.background = avatarColor(g.groupId);

      const info = document.createElement('div');
      info.className = 'contact-info';
      const nm = document.createElement('div');
      nm.className = 'contact-name';
      nm.textContent = '# ' + (g.name || g.groupId);
      const sub = document.createElement('div');
      sub.className = 'contact-sub';
      sub.textContent = (Array.isArray(g.members) ? g.members.length : 0) + ' members \u00b7 E' + (g.epoch || 1);

      info.appendChild(nm);
      info.appendChild(sub);
      btn.appendChild(av);
      btn.appendChild(info);
      btn.addEventListener('click', () => selectGroup(g.groupId));
      list.appendChild(btn);
    }
  }

  function updateTransportBadge() {
    const badge = $('transport-badge');
    if (state.selectedKind === 'group') {
      badge.className = 'transport-badge direct';
      badge.textContent = 'P2P Group \u26a1';
      return;
    }
    const peer = getSelectedContact();
    if (!peer) return;
    const pInfo = state.p2pStatus[peer.idHex];
    let mode = (pInfo && pInfo.status) || '';
    if (!mode || mode === 'relay') {
      const last = state.messages.length ? state.messages[state.messages.length - 1] : null;
      if (last && last.transport) mode = last.transport;
    }
    if (mode === 'p2p_onion') {
      badge.className = 'transport-badge onion';
      badge.textContent = 'P2P Onion \ud83e\uddc5';
    } else if (mode === 'p2p_direct' || peer.p2pAddr) {
      badge.className = 'transport-badge direct';
      badge.textContent = 'P2P Direct \u26a1';
    } else {
      badge.className = 'transport-badge';
      badge.textContent = 'Dead-Drop Relay';
    }
  }

  function renderPeerChrome() {
    const peer = getSelectedContact();
    const grp = getSelectedGroup();
    const hasThread = !!(peer || grp);
    $('chat-header').hidden = !hasThread;
    $('composer-wrap').hidden = !hasThread;
    $('safety-bar').hidden = !peer;
    $('inspector-peer-panel').hidden = !peer;
    $('btn-header-safety').hidden = !peer;
    $('btn-call-audio').hidden = !peer;
    $('btn-call-video').hidden = !peer;
    if (!hasThread) return;

    updateTransportBadge();
    if (grp) {
      $('peer-avatar').textContent = initials(grp.name, 'GR');
      $('peer-avatar').style.background = avatarColor(grp.groupId);
      $('peer-name').textContent = '# ' + (grp.name || grp.groupId);
      $('peer-id-meta').textContent = (Array.isArray(grp.members) ? grp.members.length : 0) + ' members \u00b7 Group ' + grp.groupId;
      $('peer-verified-badge').hidden = true;
      return;
    }

    $('peer-avatar').textContent = initials(peer.displayName, peer.idHex);
    $('peer-avatar').style.background = avatarColor(peer.idHex);
    $('peer-name').textContent = peer.displayName || shortHex(peer.idHex, 12);
    $('peer-id-meta').textContent = 'ID ' + shortHex(peer.idHex, 24) + (peer.p2pAddr ? ' \u00b7 ' + peer.p2pAddr : '');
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

  function renderComposerBanner() {
    const banner = $('composer-banner');
    const txt = $('composer-banner-text');
    if (state.editingMsg) {
      banner.hidden = false;
      txt.textContent = 'Editing: ' + String(state.editingMsg.body || '').slice(0, 72);
      $('btn-send-label').textContent = 'Save';
    } else if (state.replyTo) {
      banner.hidden = false;
      txt.textContent = 'Replying to: ' + String(state.replyTo.body || '').slice(0, 72);
      $('btn-send-label').textContent = 'Send';
    } else {
      banner.hidden = true;
      txt.textContent = '';
      $('btn-send-label').textContent = 'Send';
    }
  }

  function clearComposerBanner() {
    state.replyTo = null;
    state.editingMsg = null;
    renderComposerBanner();
  }

  function renderMessages(forceScroll) {
    const stream = $('message-stream');
    if (!hasActiveThread()) return;
    const nearBottom = (stream.scrollHeight - stream.scrollTop - stream.clientHeight) < 84;
    const nowSec = Math.floor(Date.now() / 1000);
    const activeMsgs = state.messages.filter((m) => {
      const exp = normUnixSec(m.expiresAtUnix);
      return !exp || exp > nowSec;
    });
    const byId = {};
    for (const m of activeMsgs) byId[m.id] = m;
    const selfId = state.profile ? String(state.profile.idHex || '').toLowerCase() : '';

    stream.replaceChildren();
    if (!activeMsgs.length) {
      const box = document.createElement('div');
      box.className = 'empty-state';
      const h = document.createElement('h2');
      h.textContent = 'Encrypted channel ready';
      const p = document.createElement('p');
      p.textContent = 'Messages are protected by X25519 + HQC-256 + ML-KEM-1024 over direct P2P or blinded dead-drop relays.';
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

      if (state.selectedKind === 'group' && !isOut && m.senderIdHex) {
        const sender = document.createElement('div');
        sender.className = 'msg-sender';
        sender.textContent = contactNameById(m.senderIdHex);
        row.appendChild(sender);
      }

      const bubble = document.createElement('div');
      bubble.className = 'msg-bubble' + (m.deleted ? ' deleted' : '');

      if (!m.deleted && m.replyToId && byId[m.replyToId]) {
        const q = document.createElement('div');
        q.className = 'reply-quote';
        q.textContent = byId[m.replyToId].deleted ? 'Deleted message' : String(byId[m.replyToId].body || '');
        bubble.appendChild(q);
      }

      const bodySpan = document.createElement('span');
      bodySpan.textContent = m.deleted ? 'Message deleted for everyone' : String(m.body || '');
      bubble.appendChild(bodySpan);

      if (!m.deleted && m.attachment && m.attachment.fileId) {
        const att = m.attachment;
        const card = document.createElement('div');
        card.className = 'att-card';
        const url = '/api/whisper/media/' + encodeURIComponent(att.fileId);
        const mime = String(att.mimeType || '').toLowerCase();
        if (mime.startsWith('image/')) {
          const img = document.createElement('img');
          img.className = 'att-img';
          img.src = url;
          img.alt = att.name || 'image';
          card.appendChild(img);
        } else if (mime.startsWith('audio/')) {
          const aud = document.createElement('audio');
          aud.className = 'att-audio';
          aud.controls = true;
          aud.src = url;
          card.appendChild(aud);
        }
        const lnk = document.createElement('a');
        lnk.className = 'att-link';
        lnk.href = url;
        lnk.download = att.name || 'file';
        lnk.textContent = '\ud83d\udcce ' + (att.name || 'attachment') + (att.size ? ' (' + Math.ceil(att.size / 1024) + ' KB)' : '');
        card.appendChild(lnk);
        bubble.appendChild(card);
      }

      row.appendChild(bubble);

      if (!m.deleted && m.reactions && Object.keys(m.reactions).length > 0) {
        const rRow = document.createElement('div');
        rRow.className = 'reactions-row';
        for (const [emoji, senders] of Object.entries(m.reactions)) {
          if (!Array.isArray(senders) || !senders.length) continue;
          const pill = document.createElement('button');
          pill.type = 'button';
          const mine = selfId && senders.includes(selfId);
          pill.className = 'reaction-pill' + (mine ? ' mine' : '');
          pill.textContent = emoji + ' ' + senders.length;
          pill.addEventListener('click', () => toggleReaction(m.id, emoji));
          rRow.appendChild(pill);
        }
        row.appendChild(rRow);
      }

      if (!m.deleted) {
        const acts = document.createElement('div');
        acts.className = 'msg-actions';
        for (const em of ['\ud83d\udc4d', '\u2764\ufe0f', '\ud83d\ude02', '\ud83d\udd25']) {
          const eb = document.createElement('button');
          eb.type = 'button';
          eb.className = 'msg-act-btn';
          eb.textContent = em;
          eb.title = 'React ' + em;
          eb.addEventListener('click', () => toggleReaction(m.id, em));
          acts.appendChild(eb);
        }
        const repBtn = document.createElement('button');
        repBtn.type = 'button';
        repBtn.className = 'msg-act-btn';
        repBtn.textContent = '\u21a9';
        repBtn.title = 'Reply';
        repBtn.addEventListener('click', () => {
          state.editingMsg = null;
          state.replyTo = { id: m.id, body: m.body };
          renderComposerBanner();
          $('msg-input').focus();
        });
        acts.appendChild(repBtn);

        if (isOut) {
          const editBtn = document.createElement('button');
          editBtn.type = 'button';
          editBtn.className = 'msg-act-btn';
          editBtn.textContent = '\u270e';
          editBtn.title = 'Edit message';
          editBtn.addEventListener('click', () => {
            state.replyTo = null;
            state.editingMsg = { id: m.id, body: m.body };
            $('msg-input').value = m.body || '';
            resizeComposer();
            renderComposerBanner();
            $('msg-input').focus();
          });
          acts.appendChild(editBtn);

          const delBtn = document.createElement('button');
          delBtn.type = 'button';
          delBtn.className = 'msg-act-btn';
          delBtn.textContent = '\ud83d\uddd1';
          delBtn.title = 'Delete for everyone';
          delBtn.addEventListener('click', () => deleteMessage(m.id));
          acts.appendChild(delBtn);
        }
        row.appendChild(acts);
      }

      const meta = document.createElement('div');
      meta.className = 'msg-meta';
      const bits = [];
      const ts = normUnixSec(m.timestampUnix);
      if (ts) bits.push(formatClock(ts));
      if (m.editedAt && !m.deleted) bits.push('edited');
      if (typeof m.epoch === 'number' && m.epoch > 0) bits.push('E' + m.epoch);
      if (m.transport === 'p2p_direct') bits.push('P2P');
      else if (m.transport === 'p2p_onion') bits.push('Onion');
      meta.textContent = bits.join(' \u00b7 ');

      if (isOut && !m.deleted) {
        const tick = document.createElement('span');
        const ds = m.deliveryState || 'sent';
        tick.className = 'tick' + (ds === 'read' ? ' read' : '');
        tick.textContent = (ds === 'read' || ds === 'delivered') ? '\u2713\u2713' : '\u2713';
        tick.title = ds;
        meta.appendChild(tick);
      }

      const exp = normUnixSec(m.expiresAtUnix);
      if (exp > 0) {
        const ttl = document.createElement('span');
        ttl.className = 'ttl-pill';
        ttl.textContent = formatRemaining(exp);
        meta.appendChild(ttl);
      }

      row.appendChild(meta);
      stream.appendChild(row);
    }

    if (forceScroll || nearBottom) {
      stream.scrollTop = stream.scrollHeight;
    }
    updateTransportBadge();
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
          socksListen: '127.0.0.1:0',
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

  async function loadGroups() {
    try {
      const data = await apiGet('/api/whisper/groups');
      state.groups = Array.isArray(data.groups) ? data.groups : [];
      renderGroups();
    } catch (_) {}
  }

  async function loadP2PStatus() {
    try {
      const data = await apiGet('/api/whisper/p2p/status');
      state.p2pStatus = data.contacts || {};
      updateTransportBadge();
    } catch (_) {}
  }

  async function selectPeer(peerId) {
    state.selectedKind = 'contact';
    state.selectedPeer = peerId;
    clearComposerBanner();
    $('workspace').classList.remove('sidebar-open');
    renderContacts();
    renderGroups();
    renderPeerChrome();
    await loadMessages(peerId, true);
    apiPost('/api/whisper/read', { peerIdHex: peerId }).catch(() => {});
    $('msg-input').focus();
  }

  async function selectGroup(groupId) {
    state.selectedKind = 'group';
    state.selectedPeer = groupId;
    clearComposerBanner();
    $('workspace').classList.remove('sidebar-open');
    renderContacts();
    renderGroups();
    renderPeerChrome();
    await loadMessages(groupId, true);
    $('msg-input').focus();
  }

  async function toggleReaction(msgId, emoji) {
    if (!state.selectedPeer) return;
    try {
      const payload = state.selectedKind === 'group'
        ? { groupId: state.selectedPeer, msgId, emoji }
        : { peerIdHex: state.selectedPeer, msgId, emoji };
      await apiPost('/api/whisper/react', payload);
      await loadMessages(state.selectedPeer, false);
    } catch (e) {
      showToast('React failed: ' + e.message, 'err');
    }
  }

  async function deleteMessage(msgId) {
    if (!state.selectedPeer) return;
    try {
      const payload = state.selectedKind === 'group'
        ? { groupId: state.selectedPeer, msgId }
        : { peerIdHex: state.selectedPeer, msgId };
      await apiPost('/api/whisper/delete', payload);
      await loadMessages(state.selectedPeer, false);
      showToast('Deleted for everyone', 'ok');
    } catch (e) {
      showToast('Delete failed: ' + e.message, 'err');
    }
  }

  async function sendMessage() {
    const input = $('msg-input');
    const text = input.value;
    if (!hasActiveThread() || !text.trim()) return;
    if (wirePayloadBytes(text) > MAX_PLAINTEXT_BYTES) {
      showToast('Message exceeds 4092-byte uniform cell limit', 'err');
      return;
    }
    const btn = $('btn-send');
    btn.disabled = true;
    try {
      if (state.editingMsg) {
        const payload = state.selectedKind === 'group'
          ? { groupId: state.selectedPeer, msgId: state.editingMsg.id, body: text }
          : { peerIdHex: state.selectedPeer, msgId: state.editingMsg.id, body: text };
        await apiPost('/api/whisper/edit', payload);
        clearComposerBanner();
      } else if (state.selectedKind === 'group') {
        await apiPost('/api/whisper/groups/send', {
          groupId: state.selectedPeer,
          body: text,
          replyToId: state.replyTo ? state.replyTo.id : '',
        });
        clearComposerBanner();
      } else {
        await apiPost('/api/whisper/send', {
          peerIdHex: state.selectedPeer,
          body: text,
          replyToId: state.replyTo ? state.replyTo.id : '',
          ratchet: $('force-ratchet').checked,
          expiresInSeconds: parseInt($('ttl-select').value, 10) || 0,
        });
        clearComposerBanner();
      }
      input.value = '';
      resizeComposer();
      $('force-ratchet').checked = false;
      $('ratchet-wrap').classList.remove('on');
      await loadMessages(state.selectedPeer, true);
    } catch (e) {
      showToast('Send failed: ' + e.message, 'err');
    } finally {
      updateSendState();
    }
  }

  async function uploadFileBlob(file, nameOverride, mimeOverride) {
    if (!state.selectedPeer) return;
    const fd = new FormData();
    if (state.selectedKind === 'group') {
      fd.append('groupId', state.selectedPeer);
    } else {
      fd.append('peerIdHex', state.selectedPeer);
    }
    if (state.replyTo) fd.append('replyToId', state.replyTo.id);
    if (mimeOverride) fd.append('mimeType', mimeOverride);
    fd.append('file', file, nameOverride || file.name || 'attachment.bin');
    try {
      const headers = {};
      if (QVEIL_TOKEN && QVEIL_TOKEN !== '__QVEIL_CSRF_TOKEN__') {
        headers['X-QVeil-Token'] = QVEIL_TOKEN;
      }
      const res = await fetch('/api/whisper/upload', {
        method: 'POST',
        credentials: 'same-origin',
        headers,
        body: fd,
      });
      const ct = res.headers.get('content-type') || '';
      const data = ct.includes('application/json') ? await res.json().catch(() => ({})) : {};
      if (!res.ok) {
        if (data && data.delivery === 'queued_offline') {
          clearComposerBanner();
          await loadMessages(state.selectedPeer, true);
          showToast('Offline: encrypted file queued for retry', 'warn');
          return;
        }
        throw new Error((data && data.error) || ('HTTP ' + res.status));
      }
      clearComposerBanner();
      await loadMessages(state.selectedPeer, true);
      showToast(data && data.delivered === false ? 'Partially delivered (offline peers queued)' : 'Encrypted file sent', data && data.delivered === false ? 'warn' : 'ok');
    } catch (e) {
      showToast('Upload failed: ' + e.message, 'err');
    }
  }

  async function toggleVoiceRecord() {
    const btn = $('btn-voice');
    if (state.mediaRecorder && state.mediaRecorder.state === 'recording') {
      state.mediaRecorder.stop();
      btn.classList.remove('recording');
      btn.textContent = '\ud83c\udfa4 Voice';
      return;
    }
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || typeof MediaRecorder === 'undefined') {
      showToast('Voice recording unavailable in this browser', 'err');
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      const candidates = [
        'audio/webm;codecs=opus',
        'audio/webm',
        'audio/mp4;codecs=mp4a.40.2',
        'audio/mp4',
        'audio/ogg;codecs=opus',
      ];
      let chosenMime = '';
      if (typeof MediaRecorder.isTypeSupported === 'function') {
        for (const candidate of candidates) {
          if (MediaRecorder.isTypeSupported(candidate)) {
            chosenMime = candidate;
            break;
          }
        }
      }
      const rec = chosenMime ? new MediaRecorder(stream, { mimeType: chosenMime }) : new MediaRecorder(stream, {});
      state.voiceChunks = [];
      rec.ondataavailable = (ev) => { if (ev.data && ev.data.size > 0) state.voiceChunks.push(ev.data); };
      rec.onstop = async () => {
        stream.getTracks().forEach((t) => t.stop());
        const rawType = (rec.mimeType || chosenMime || 'audio/mp4').toLowerCase();
        const baseMime = rawType.split(';')[0].trim() || 'audio/mp4';
        let ext = '.webm';
        if (baseMime.includes('mp4') || baseMime.includes('aac') || baseMime.includes('m4a')) {
          ext = '.m4a';
        } else if (baseMime.includes('ogg')) {
          ext = '.ogg';
        }
        const blob = new Blob(state.voiceChunks, { type: baseMime });
        state.voiceChunks = [];
        if (blob.size > 0) {
          await uploadFileBlob(blob, 'voice-note-' + Date.now() + ext, baseMime);
        }
      };
      state.mediaRecorder = rec;
      rec.start();
      btn.classList.add('recording');
      btn.textContent = '\u23f9 Stop';
    } catch (e) {
      showToast('Mic error: ' + e.message, 'err');
    }
  }

  function triggerSearch() {
    renderContacts();
    renderGroups();
    const q = $('contact-search').value.trim();
    const box = $('search-results');
    if (state.searchTimer) clearTimeout(state.searchTimer);
    if (q.length < 2) {
      box.hidden = true;
      box.replaceChildren();
      return;
    }
    state.searchTimer = setTimeout(async () => {
      try {
        const res = await apiGet('/api/whisper/search?q=' + encodeURIComponent(q));
        const hits = Array.isArray(res.messages) ? res.messages.slice(0, 8) : [];
        box.replaceChildren();
        if (!hits.length) {
          box.hidden = true;
          return;
        }
        box.hidden = false;
        for (const h of hits) {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'search-hit';
          const b = document.createElement('div');
          b.className = 'search-hit-body';
          b.textContent = h.body || h.attachmentName || '';
          const m = document.createElement('div');
          m.className = 'search-hit-meta';
          m.textContent = contactNameById(h.peerIdHex) + ' \u00b7 ' + formatClock(normUnixSec(h.timestampUnix));
          btn.appendChild(b);
          btn.appendChild(m);
          btn.addEventListener('click', () => {
            const isGrp = state.groups.some((g) => g.groupId.toLowerCase() === String(h.peerIdHex || '').toLowerCase());
            if (isGrp) selectGroup(h.peerIdHex);
            else selectPeer(h.peerIdHex);
            box.hidden = true;
          });
          box.appendChild(btn);
        }
      } catch (_) {}
    }, 180);
  }

  function openGroupModal() {
    $('group-err').className = 'modal-err';
    $('group-name-input').value = '';
    const picks = $('group-member-picks');
    picks.replaceChildren();
    if (!state.contacts.length) {
      picks.textContent = 'Add contacts first to invite them to a group.';
    } else {
      for (const c of state.contacts) {
        const lbl = document.createElement('label');
        lbl.className = 'member-pick';
        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.value = c.idHex;
        const sp = document.createElement('span');
        sp.textContent = (c.displayName || shortHex(c.idHex, 10)) + ' (' + shortHex(c.idHex, 8) + ')';
        lbl.appendChild(cb);
        lbl.appendChild(sp);
        picks.appendChild(lbl);
      }
    }
    $('group-modal').classList.add('open');
    $('group-name-input').focus();
  }

  function closeGroupModal() { $('group-modal').classList.remove('open'); }

  async function submitNewGroup() {
    const errEl = $('group-err');
    errEl.className = 'modal-err';
    const name = $('group-name-input').value.trim();
    if (!name) {
      errEl.textContent = 'Group name is required.';
      errEl.className = 'modal-err show';
      return;
    }
    const members = Array.from($('group-member-picks').querySelectorAll('input:checked')).map((x) => x.value);
    try {
      const res = await apiPost('/api/whisper/groups', { name, members });
      closeGroupModal();
      await loadGroups();
      if (res && res.group && res.group.groupId) await selectGroup(res.group.groupId);
      showToast('Created group ' + name, 'ok');
    } catch (e) {
      errEl.textContent = e.message;
      errEl.className = 'modal-err show';
    }
  }

  function switchDeviceTab(tab) {
    $('tab-dev-list').classList.toggle('active', tab === 'list');
    $('tab-dev-link').classList.toggle('active', tab === 'link');
    $('tab-dev-import').classList.toggle('active', tab === 'import');
    $('pane-dev-list').hidden = tab !== 'list';
    $('pane-dev-link').hidden = tab !== 'link';
    $('pane-dev-import').hidden = tab !== 'import';
    $('devices-err').className = 'modal-err';
  }

  async function loadDevicesModal() {
    try {
      const d = await apiGet('/api/whisper/devices');
      state.devicesInfo = d;
      $('dev-account-id').textContent = shortHex(d.accountId, 20);
      $('dev-sync-epoch').textContent = String(d.syncEpoch || 0);
      $('dev-mailbox-id').textContent = shortHex(d.syncMailboxId, 20);
      const list = $('device-list');
      list.replaceChildren();
      const devs = Array.isArray(d.devices) ? d.devices : [];
      for (const dev of devs) {
        const row = document.createElement('div');
        row.className = 'device-row';
        const meta = document.createElement('div');
        meta.className = 'device-meta';
        const nm = document.createElement('div');
        nm.className = 'device-name';
        nm.textContent = dev.name + (dev.deviceId === d.deviceId ? ' (This device)' : '');
        const sub = document.createElement('div');
        sub.className = 'device-sub';
        sub.textContent = dev.platform + ' \u00b7 ' + dev.deviceId + (dev.revoked ? ' \u00b7 REVOKED' : '');
        meta.appendChild(nm);
        meta.appendChild(sub);
        row.appendChild(meta);
        if (!dev.revoked && dev.deviceId !== d.deviceId) {
          const revBtn = document.createElement('button');
          revBtn.type = 'button';
          revBtn.className = 'btn btn-ghost';
          revBtn.style.color = '#fca5a5';
          revBtn.style.padding = '3px 8px';
          revBtn.style.fontSize = '11px';
          revBtn.textContent = 'Revoke';
          revBtn.addEventListener('click', async () => {
            try {
              await apiPost('/api/whisper/devices/revoke', { deviceId: dev.deviceId });
              await loadDevicesModal();
              showToast('Device revoked & SyncEpoch ratcheted', 'ok');
            } catch (e) {
              $('devices-err').textContent = e.message;
              $('devices-err').className = 'modal-err show';
            }
          });
          row.appendChild(revBtn);
        }
        list.appendChild(row);
      }
    } catch (e) {
      $('devices-err').textContent = e.message;
      $('devices-err').className = 'modal-err show';
    }
  }

  async function openDevicesModal() {
    switchDeviceTab('list');
    $('link-qr-wrap').hidden = true;
    $('link-qr-slot').replaceChildren();
    $('link-bundle-out-wrap').hidden = true;
    $('link-pin-input').value = '';
    $('redeem-bundle-input').value = '';
    $('redeem-pin-input').value = '';
    $('devices-modal').classList.add('open');
    await loadDevicesModal();
  }

  function closeDevicesModal() { $('devices-modal').classList.remove('open'); }

  async function generateLinkBundle() {
    const errEl = $('devices-err');
    errEl.className = 'modal-err';
    const passcode = $('link-pin-input').value.trim();
    if (passcode.length < 6) {
      errEl.textContent = 'Pairing PIN must be at least 6 characters.';
      errEl.className = 'modal-err show';
      return;
    }
    try {
      const res = await apiPost('/api/whisper/devices/link', { passcode });
      const bundle = res.linkBundle || '';
      const qrToken = res.qrLinkBundle || bundle;
      $('link-bundle-out').value = bundle;
      $('link-bundle-out-wrap').hidden = false;

      const qrSlot = $('link-qr-slot');
      qrSlot.replaceChildren();
      let svg = qrToken ? renderQrSvg(qrToken, { ecc: 'L', label: 'PQ Device Linking Token QR' }) : null;
      if (!svg && res.accountId) {
        const fallbackUri = 'qveil-whisper://link?acc=' + encodeURIComponent(res.accountId) +
          '&epoch=' + encodeURIComponent(String(res.syncEpoch || 0)) +
          (res.syncMailboxId ? ('&mb=' + encodeURIComponent(res.syncMailboxId)) : '');
        svg = renderQrSvg(fallbackUri, { ecc: 'M', label: 'PQ Device Link Metadata QR' });
        $('link-qr-caption').textContent = 'Snapshot large: use the copied QVEIL-LINK-V1 bundle to transfer full history.';
      } else {
        $('link-qr-caption').textContent = 'Scan this 1-time PQ device-linking QR on your phone or second laptop.';
      }
      if (svg) {
        qrSlot.appendChild(svg);
        $('link-qr-wrap').hidden = false;
      }
      copyText(bundle, 'QVEIL-LINK-V1 bundle');
    } catch (e) {
      errEl.textContent = e.message;
      errEl.className = 'modal-err show';
    }
  }

  async function redeemLinkBundle() {
    const errEl = $('devices-err');
    errEl.className = 'modal-err';
    const linkBundle = $('redeem-bundle-input').value.trim();
    const passcode = $('redeem-pin-input').value.trim();
    const deviceName = $('redeem-name-input').value.trim();
    if (!linkBundle || passcode.length < 6) {
      errEl.textContent = 'Provide a QVEIL-LINK-V1 bundle and 6+ digit PIN.';
      errEl.className = 'modal-err show';
      return;
    }
    try {
      await apiPost('/api/whisper/devices/redeem', { linkBundle, passcode, deviceName });
      await Promise.all([loadContacts(), loadGroups(), loadP2PStatus(), loadDevicesModal()]);
      switchDeviceTab('list');
      showToast('Account & history imported!', 'ok');
    } catch (e) {
      errEl.textContent = e.message;
      errEl.className = 'modal-err show';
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

  function updateSendState() {
    const text = $('msg-input').value;
    const bytes = text ? wirePayloadBytes(text) : 0;
    const meter = $('byte-meter');
    meter.textContent = bytes + ' / ' + MAX_PLAINTEXT_BYTES + ' B';
    meter.className = 'byte-meter' + (bytes > MAX_PLAINTEXT_BYTES ? ' over' : '');
    $('btn-send').disabled = !hasActiveThread() || !text.trim() || bytes > MAX_PLAINTEXT_BYTES;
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
    if (raw.startsWith('qveil-whisper://add')) {
      try {
        const u = new URL(raw);
        const nm = u.searchParams.get('name') || '';
        if (nm && !$('add-display-name').value.trim()) $('add-display-name').value = nm;
      } catch (_) {}
      errEl.textContent = 'Whisper QR URI parsed! Now paste the peer\'s full signed PQ Invite Card JSON to verify their ML-KEM-1024 + HQC-256 + SLH-DSA keys.';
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
    let p2pAddr = '';
    let bundle = parsed;
    if (parsed && typeof parsed === 'object' && parsed.bundle && typeof parsed.bundle === 'object') {
      bundle = parsed.bundle;
      if (!displayName && typeof parsed.displayName === 'string') {
        displayName = parsed.displayName.trim();
      }
      if (typeof parsed.p2pAddr === 'string') {
        p2pAddr = parsed.p2pAddr.trim();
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
      const res = await apiPost('/api/whisper/contacts', { displayName, p2pAddr, bundle });
      closeAddModal();
      const targetId = (res && (res.idHex || (res.contact && res.contact.idHex))) ||
                       (bundle && bundle.identity && bundle.identity.idHex) || '';
      await Promise.all([loadContacts(), loadP2PStatus()]);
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
      p2pAddr: state.profile.p2pAddr || '',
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
      es = new EventSource('/api/whisper/events', { withCredentials: true });
    } catch (_) {
      dot.className = 'status-dot err';
      txt.textContent = 'Polling mode';
      return;
    }
    state.eventSource = es;
    const handleStreamEvent = () => {
      loadContacts();
      loadGroups();
      loadP2PStatus();
      if (state.selectedPeer) loadMessages(state.selectedPeer, false);
    };
    es.onopen = () => {
      dot.className = 'status-dot ok';
      txt.textContent = 'Live SSE';
    };
    es.onmessage = handleStreamEvent;
    for (const evName of ['message', 'messages', 'contact', 'contacts', 'contact_verified', 'verified', 'pruned', 'poll', 'update', 'receipt', 'reaction', 'edit', 'delete', 'group', 'devices']) {
      es.addEventListener(evName, handleStreamEvent);
    }
    es.addEventListener('typing', (ev) => {
      try {
        const data = JSON.parse(ev.data || '{}');
        const target = data.groupId || data.peerIdHex || '';
        if (target && (target === state.selectedPeer || data.peerIdHex === state.selectedPeer)) {
          const el = $('typing-indicator');
          el.hidden = false;
          if (state.typingTimers[target]) clearTimeout(state.typingTimers[target]);
          state.typingTimers[target] = setTimeout(() => { el.hidden = true; }, 3500);
        }
      } catch (_) {}
    });
    es.addEventListener('call_signal', (ev) => {
      try {
        const data = JSON.parse(ev.data || '{}');
        if (data && data.callSignal) handleIncomingCallSignal(data.callSignal);
      } catch (_) {}
    });
    es.addEventListener('notification', (ev) => {
      try {
        const data = JSON.parse(ev.data || '{}');
        dispatchNativeNotification(data);
      } catch (_) {}
      loadDropJobs();
    });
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
    $('btn-update-dismiss').addEventListener('click', () => {
      const ver = $('update-pill').dataset.version || '';
      if (ver) { try { sessionStorage.setItem('qveil_dismissed_update', ver); } catch (_) {} }
      $('update-pill').hidden = true;
    });
    $('btn-share-qr').addEventListener('click', openShareModal);
    $('btn-insp-share-qr').addEventListener('click', openShareModal);
    $('me-card').addEventListener('click', openShareModal);
    $('btn-share-close').addEventListener('click', closeShareModal);
    $('share-modal').addEventListener('click', (ev) => { if (ev.target === $('share-modal')) closeShareModal(); });
    $('btn-share-copy-uri').addEventListener('click', () => copyText(buildMyWhisperInviteUri(), 'Whisper Invite URI'));
    $('btn-share-copy-bundle').addEventListener('click', () => copyMyInviteCard(true));
    $('btn-share-copy-card').addEventListener('click', () => copyMyInviteCard(false));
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
    $('btn-insp-safety-qr').addEventListener('click', openSafetyModal);
    $('btn-header-safety').addEventListener('click', openSafetyModal);
    $('btn-safety-close').addEventListener('click', closeSafetyModal);
    $('safety-modal').addEventListener('click', (ev) => { if (ev.target === $('safety-modal')) closeSafetyModal(); });
    $('btn-safety-copy').addEventListener('click', () => {
      const peer = getSelectedContact();
      if (peer) copyText(formatSafetyNumber(peer.safetyNumber), 'Safety Number');
    });
    $('btn-safety-verify').addEventListener('click', async () => {
      await verifyCurrentPeer();
      openSafetyModal();
    });
    $('btn-call-audio').addEventListener('click', () => startOutgoingCall('audio'));
    $('btn-call-video').addEventListener('click', () => startOutgoingCall('video'));
    $('btn-call-accept-audio').addEventListener('click', () => acceptIncomingCall('audio'));
    $('btn-call-accept-video').addEventListener('click', () => acceptIncomingCall('video'));
    $('btn-call-decline').addEventListener('click', () => hangupCall(true));
    $('btn-call-hangup').addEventListener('click', () => hangupCall(false));
    $('btn-call-mute').addEventListener('click', () => {
      if (!state.call.localStream) return;
      state.call.micMuted = !state.call.micMuted;
      state.call.localStream.getAudioTracks().forEach((t) => { t.enabled = !state.call.micMuted; });
      updateCallHud();
    });
    $('btn-call-cam').addEventListener('click', () => {
      if (!state.call.localStream) return;
      state.call.camOff = !state.call.camOff;
      state.call.localStream.getVideoTracks().forEach((t) => { t.enabled = !state.call.camOff; });
      updateCallHud();
    });
    $('pref-notif-previews').addEventListener('change', async (ev) => {
      const enabled = !!ev.target.checked;
      state.showMessagePreviews = enabled;
      if (typeof Notification !== 'undefined' && Notification.permission === 'default') {
        try { Notification.requestPermission(); } catch (_) {}
      }
      try {
        await apiPost('/api/whisper/preferences', { showMessagePreviews: enabled });
        showToast(enabled ? 'Notification previews enabled' : 'Notification previews hidden', 'ok');
      } catch (e) {
        showToast('Preference error: ' + e.message, 'err');
      }
    });
    $('btn-audit').addEventListener('click', runVpnAudit);
    if ($('btn-drop-receive')) {
      $('btn-drop-receive').addEventListener('click', submitDropReceive);
    }
    if ($('drop-url-input')) {
      $('drop-url-input').addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          submitDropReceive();
        }
      });
    }
    $('btn-send').addEventListener('click', sendMessage);
    $('btn-cancel-banner').addEventListener('click', () => {
      if (state.editingMsg) { $('msg-input').value = ''; resizeComposer(); }
      clearComposerBanner();
    });
    $('btn-attach').addEventListener('click', () => $('file-input').click());
    $('file-input').addEventListener('change', async (ev) => {
      const f = ev.target.files && ev.target.files[0];
      if (f) await uploadFileBlob(f);
      ev.target.value = '';
    });
    $('btn-voice').addEventListener('click', toggleVoiceRecord);
    $('btn-new-group').addEventListener('click', openGroupModal);
    $('btn-group-close').addEventListener('click', closeGroupModal);
    $('btn-group-cancel').addEventListener('click', closeGroupModal);
    $('btn-group-submit').addEventListener('click', submitNewGroup);
    $('group-modal').addEventListener('click', (ev) => { if (ev.target === $('group-modal')) closeGroupModal(); });
    $('btn-devices').addEventListener('click', openDevicesModal);
    $('btn-devices-close').addEventListener('click', closeDevicesModal);
    $('devices-modal').addEventListener('click', (ev) => { if (ev.target === $('devices-modal')) closeDevicesModal(); });
    $('tab-dev-list').addEventListener('click', () => switchDeviceTab('list'));
    $('tab-dev-link').addEventListener('click', () => switchDeviceTab('link'));
    $('tab-dev-import').addEventListener('click', () => switchDeviceTab('import'));
    $('btn-gen-link').addEventListener('click', generateLinkBundle);
    $('btn-redeem-link').addEventListener('click', redeemLinkBundle);
    $('contact-search').addEventListener('input', triggerSearch);
    $('msg-input').addEventListener('input', () => {
      resizeComposer();
      const now = Date.now();
      if (state.selectedPeer && now - state.lastTypingSent > 2500) {
        state.lastTypingSent = now;
        const payload = state.selectedKind === 'group'
          ? { groupId: state.selectedPeer }
          : { peerIdHex: state.selectedPeer };
        apiPost('/api/whisper/typing', payload).catch(() => {});
      }
    });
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
        closeGroupModal();
        closeDevicesModal();
        closeShareModal();
        closeSafetyModal();
        $('workspace').classList.remove('sidebar-open', 'inspector-open-overlay');
      }
    });
  }

  let dropJobsPollTimer = null;

  function formatDropBytes(n) {
    const v = Number(n) || 0;
    if (v >= 1024 * 1024 * 1024) return (v / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
    if (v >= 1024 * 1024) return (v / (1024 * 1024)).toFixed(1) + ' MB';
    if (v >= 1024) return (v / 1024).toFixed(1) + ' KB';
    return v + ' B';
  }

  function renderDropJobs(jobs) {
    const container = $('drop-jobs-list');
    if (!container) return;
    container.innerHTML = '';
    const list = Array.isArray(jobs) ? jobs.slice(0, 6) : [];
    for (const j of list) {
      const card = document.createElement('div');
      card.style.cssText = 'background:var(--bg-0);border:1px solid var(--border);border-radius:8px;padding:7px 8px;font-size:11px;';
      const title = document.createElement('div');
      title.style.cssText = 'font-weight:600;color:var(--fg);word-break:break-word;';
      title.textContent = j.filename || j.dropId || 'Encrypted File Drop';
      const detail = document.createElement('div');
      detail.style.cssText = 'color:var(--muted);font-family:var(--font-mono);font-size:10px;margin-top:2px;word-break:break-word;';
      if (j.status === 'completed') {
        detail.style.color = 'var(--ok)';
        detail.textContent = 'Saved (' + formatDropBytes(j.totalBytes) + '): ' + (j.savedPath || '~/Downloads');
      } else if (j.status === 'failed') {
        detail.style.color = 'var(--err)';
        detail.textContent = 'Failed: ' + (j.error || 'download error');
      } else {
        const pct = j.totalChunks > 0 ? Math.round((j.doneChunks / j.totalChunks) * 100) : 0;
        detail.textContent = 'Downloading ' + (j.doneChunks || 0) + '/' + (j.totalChunks || '?') + ' chunks (' + pct + '% · ' + formatDropBytes(j.bytesDone) + ')';
      }
      card.appendChild(title);
      card.appendChild(detail);
      container.appendChild(card);
    }
  }

  async function loadDropJobs() {
    try {
      const data = await apiGet('/api/whisper/drop/jobs');
      const jobs = (data && Array.isArray(data.jobs)) ? data.jobs : [];
      renderDropJobs(jobs);
      const anyRunning = jobs.some((j) => j.status === 'running');
      if (anyRunning && !dropJobsPollTimer) {
        dropJobsPollTimer = setInterval(() => {
          loadDropJobs().catch(() => {});
        }, 1200);
      } else if (!anyRunning && dropJobsPollTimer) {
        clearInterval(dropJobsPollTimer);
        dropJobsPollTimer = null;
      }
    } catch (_) {}
  }

  async function submitDropReceive() {
    const urlInput = $('drop-url-input');
    const pinInput = $('drop-pin-input');
    const btn = $('btn-drop-receive');
    const dropUrl = urlInput ? urlInput.value.trim() : '';
    const pin = pinInput ? pinInput.value.trim() : '';
    if (!dropUrl) {
      showToast('Paste a /drop#async=... link first', 'err');
      return;
    }
    if (btn) btn.disabled = true;
    try {
      await apiPost('/api/whisper/drop/receive', { url: dropUrl, pin });
      if (urlInput) urlInput.value = '';
      if (pinInput) pinInput.value = '';
      showToast('Background download started -> ~/Downloads', 'ok');
      await loadDropJobs();
    } catch (e) {
      showToast('Drop receive error: ' + e.message, 'err');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function handleNativeQrScanned(ev) {
    const detail = (ev && ev.detail) || {};
    const payload = String(detail.payload || '').trim();
    const kind = String(detail.kind || '').trim().toLowerCase();
    const normalized = String(detail.normalized || payload).trim();
    if (!payload) return;

    if (kind === 'file_drop' || kind === 'drop_link' || /\/(drop|filedrop)#/i.test(payload)) {
      if (/\/(drop|filedrop)#[^#]*\basync=qd-[0-9a-f]{24}\b/i.test(payload)) {
        const urlInput = $('drop-url-input');
        const pinInput = $('drop-pin-input');
        if (urlInput) urlInput.value = payload;
        if (/[&#]pin=1\b/i.test(payload)) {
          if (pinInput) pinInput.focus();
          showToast('Scanned Async File Drop link — enter 6-digit PIN and tap Download', 'ok');
        } else {
          submitDropReceive().catch(() => {});
        }
      } else {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          navigator.clipboard.writeText(payload).catch(() => {});
        }
        showToast('Live Q-Veil Drop room link copied — open it in your browser to join live', 'ok');
      }
      return;
    }

    if (kind === 'safety_number' || /^\d{60}$/.test(normalized.replace(/\D/g, ''))) {
      const scannedDigits = normalized.replace(/\D/g, '');
      const currentCode = ($('safety-modal-code') && $('safety-modal-code').textContent || $('safety-code') && $('safety-code').textContent || '').replace(/\D/g, '');
      if (currentCode && currentCode.length === 60) {
        if (scannedDigits === currentCode) {
          showToast('60-digit Safety Number MATCHED!', 'ok');
        } else {
          showToast('WARNING: 60-digit Safety Number MISMATCH!', 'err');
        }
      } else {
        showToast('Scanned 60-digit Safety Number: ' + normalized, 'ok');
      }
      return;
    }

    if (kind === 'device_link' || payload.indexOf('QVEIL-LINK-V1:') === 0 || /^qveil(-whisper)?:\/\/link\b/i.test(payload)) {
      const modal = $('devices-modal');
      const tabImport = $('tab-dev-import');
      const bundleInput = $('redeem-bundle-input');
      if (modal) modal.classList.add('open');
      if (tabImport) tabImport.click();
      if (bundleInput) bundleInput.value = normalized || payload;
      const pinEl = $('redeem-pin-input');
      if (pinEl) pinEl.focus();
      showToast('Scanned Device Link QR — enter 6-digit Pairing PIN to import', 'ok');
      return;
    }

    // Default: contact invite / PQ PreKey bundle QR
    const addModal = $('add-modal');
    const bundleEl = $('add-bundle-json');
    if (addModal) addModal.classList.add('open');
    if (bundleEl) bundleEl.value = normalized || payload;
    const nameEl = $('add-display-name');
    if (nameEl) nameEl.focus();
    showToast('Scanned PQ Contact QR — enter a display name and tap Add Contact', 'ok');
  }

  window.addEventListener('qveil-qr-scanned', handleNativeQrScanned);

  async function init() {
    bindEvents();
    await Promise.all([loadProfile(), loadContacts(), loadGroups(), loadP2PStatus(), refreshVpnStatus(true), loadDropJobs()]);
    connectEvents();
    checkForAppUpdate();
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
