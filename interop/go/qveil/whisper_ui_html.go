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
          <span id="transport-badge" class="transport-badge">Dead-Drop Relay</span>
          <button id="btn-header-safety" class="btn btn-ghost" style="padding:4px 8px;font-size:11px;" title="Safety Number">Safety #</button>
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
      $('link-bundle-out').value = res.linkBundle || '';
      $('link-bundle-out-wrap').hidden = false;
      copyText(res.linkBundle || '', 'QVEIL-LINK-V1 bundle');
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
    $('btn-header-safety').addEventListener('click', () => {
      const ws = $('workspace');
      if (window.innerWidth <= 1180) ws.classList.add('inspector-open-overlay');
      else { state.inspectorClosed = false; ws.classList.remove('inspector-closed'); }
    });
    $('btn-audit').addEventListener('click', runVpnAudit);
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
        $('workspace').classList.remove('sidebar-open', 'inspector-open-overlay');
      }
    });
  }

  async function init() {
    bindEvents();
    await Promise.all([loadProfile(), loadContacts(), loadGroups(), loadP2PStatus(), refreshVpnStatus(true)]);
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
