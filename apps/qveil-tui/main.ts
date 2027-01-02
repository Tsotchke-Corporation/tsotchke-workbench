#!/usr/bin/env -S deno run --allow-net=127.0.0.1,::1,localhost --allow-env
// qveil-tui — Flagship Post-Quantum IRC + Q-Veil Onion Control Terminal Client
// Designed for Tsotchke-Corporation/exotui (Exotui 0.12.0 / Exomux) with native ANSI fallback.

import {
  QVeilIrcClient,
  type IrcChannelEntry,
  type IrcChatLine,
  sanitizeTerminalText,
  translateSlashCommand,
} from "./irc_client.ts";
export { sanitizeTerminalText };
import {
  QVeilControlClient,
  type ByoServerProfile,
  type HopMode,
  type QVeilStatus,
  type VirtualDnsEntry,
} from "./qveil_api.ts";

export type ActivePane = "chat" | "vdns" | "byo";

export interface TuiAppState {
  nick: string;
  ircEndpoint: string;
  ircConnected: boolean;
  apiUrl: string;
  activePane: ActivePane;
  activeChannel: string;
  hopMode: HopMode;
  vpnStatus: QVeilStatus;
  channels: IrcChannelEntry[];
  messages: IrcChatLine[];
  vdnsEntries: VirtualDnsEntry[];
  byoProfiles: ByoServerProfile[];
  inputLine: string;
  statusBanner: string;
  hostRuntime: "exotui-0.12.0" | "ansi-fallback";
}

export interface ExoTuiSurfaceFrame {
  protocol: "exotui/0.12.0";
  cols: number;
  rows: number;
  title: string;
  lines: string[];
}

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  cyan: "\x1b[36m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  red: "\x1b[31m",
  magenta: "\x1b[35m",
  bgBar: "\x1b[48;5;235m",
  clearHome: "\x1b[2J\x1b[H",
  altOn: "\x1b[?1049h",
  altOff: "\x1b[?1049l",
};

export function createInitialState(opts: {
  nick?: string;
  ircEndpoint?: string;
  apiUrl?: string;
  exotuiMode?: boolean;
} = {}): TuiAppState {
  return {
    nick: opts.nick ?? "qveil-user",
    ircEndpoint: opts.ircEndpoint ?? "127.0.0.1:6667",
    ircConnected: false,
    apiUrl: opts.apiUrl ?? "http://127.0.0.1:8787",
    activePane: "chat",
    activeChannel: "#secops",
    hopMode: "2-hop",
    vpnStatus: {
      connected: false,
      mode: "disconnected",
      protocol: "QIP-01/QVEIL-GO-V1",
      socks5: "127.0.0.1:1080",
      dnsStub: "127.0.0.1:5353",
      dnsQueriesProtected: 0,
      spqrRekeys: 0,
      uptimeSeconds: 0,
      hopMode: "2-hop",
      guard: {},
      exit: {},
    },
    channels: [
      { name: "#secops", pqEnabled: false, pqEpoch: 0, isWhisper: false, unread: 0 },
      { name: "#whisper/alpha", pqEnabled: false, pqEpoch: 0, isWhisper: true, unread: 0 },
      { name: "QVEIL", pqEnabled: false, pqEpoch: 0, isWhisper: false, unread: 0 },
    ],
    messages: [
      {
        timestamp: "00:00:00",
        channel: "#secops",
        sender: "QVEIL",
        text: "Commands: /join #ch · /qveil encrypt #ch <pin> · /qveil rotate #ch · /qveil drop <target> · /3hop · /vdns · /byo",
        security: "system",
        badge: "[SYS]",
      },
    ],
    vdnsEntries: [],
    byoProfiles: [],
    inputLine: "",
    statusBanner: "Loopback fail-closed · Ready",
    hostRuntime: opts.exotuiMode ? "exotui-0.12.0" : "ansi-fallback",
  };
}

function fitWidth(text: string, width: number): string {
  if (width <= 0) return "";
  if (text.length === width) return text;
  if (text.length > width) {
    return width > 1 ? text.slice(0, width - 1) + "…" : text.slice(0, width);
  }
  return text + " ".repeat(width - text.length);
}

export function renderTuiFrame(
  state: TuiAppState,
  cols = 100,
  rows = 28,
  color = true,
): ExoTuiSurfaceFrame {
  const safeCols = Math.max(60, cols);
  const safeRows = Math.max(14, rows);
  const sidebarW = Math.min(28, Math.max(22, Math.floor(safeCols * 0.27)));
  const mainW = safeCols - sidebarW - 3;
  const bodyRows = safeRows - 5;

  const paint = (code: string, s: string): string => (color ? `${code}${s}${ANSI.reset}` : s);

  const safeActiveChannel = sanitizeTerminalText(state.activeChannel);
  const safeNick = sanitizeTerminalText(state.nick);
  const safeInputLine = sanitizeTerminalText(state.inputLine);
  const safeStatusBanner = sanitizeTerminalText(state.statusBanner);

  const vpnBadge = state.vpnStatus.connected ? "VPN:ON" : "VPN:OFF";
  const hopLabel = state.hopMode === "3-hop" ? "3-HOP ONION" : "2-HOP PQ";
  const activeChObj = state.channels.find(
    (c) => sanitizeTerminalText(c.name).toLowerCase() === safeActiveChannel.toLowerCase(),
  );
  const lockBadge = activeChObj?.pqEnabled
    ? `[PQ e${activeChObj.pqEpoch}]`
    : activeChObj?.isWhisper
      ? "[WHISPER]"
      : "[PLAIN]";

  const headerText = fitWidth(
    ` Q-VEIL (${state.hostRuntime}) | ${vpnBadge} | ${hopLabel} | SPQR:${state.vpnStatus.spqrRekeys} | ${safeActiveChannel} ${lockBadge} `,
    safeCols,
  );
  const topBorder = "┌" + "─".repeat(sidebarW) + "┬" + "─".repeat(mainW) + "┐";
  const midBorder = "├" + "─".repeat(sidebarW) + "┴" + "─".repeat(mainW) + "┤";
  const botBorder = "└" + "─".repeat(safeCols - 2) + "┘";

  // Build sidebar lines (all untrusted dynamic names sanitized against ANSI/OSC injection)
  const sideLines: string[] = [
    " CHANNELS",
    ...state.channels.map((ch) => {
      const safeChName = sanitizeTerminalText(ch.name);
      const activeMark = safeChName.toLowerCase() === safeActiveChannel.toLowerCase() ? ">" : " ";
      const tag = ch.pqEnabled ? ` [PQ:e${ch.pqEpoch}]` : ch.isWhisper ? " [W]" : "";
      return `${activeMark}${safeChName}${tag}`;
    }),
    "",
    " Q-VEIL CONTROL",
    ` Route : ${hopLabel}`,
    ` SOCKS : ${sanitizeTerminalText(state.vpnStatus.socks5 || "-")}`,
    ` Guard : ${sanitizeTerminalText(state.vpnStatus.guard.addr || state.vpnStatus.guard.address || "auto")}`,
    ` Exit  : ${sanitizeTerminalText(state.vpnStatus.exit.addr || state.vpnStatus.exit.address || "auto")}`,
    ` DNS   : ${state.vpnStatus.dnsQueriesProtected} q`,
    ` .qveil: ${state.vdnsEntries.length} mapped`,
    ` BYO   : ${state.byoProfiles.length} profiles`,
    "",
    " KEYS / COMMANDS",
    " /3hop   Toggle 2/3-hop",
    " /rekey  SPQR PQ rekey",
    " /vdns   .qveil DNS table",
    " /byo    Custom servers",
    " /quit   Exit cleanly",
  ];

  // Build main pane lines
  const mainLines: string[] = [];
  if (state.activePane === "vdns") {
    mainLines.push(" .QVEIL VIRTUAL DNS TABLE (10.88.64.0/18 <-> <64-hex>.qveil)");
    mainLines.push(" " + "─".repeat(Math.max(10, mainW - 2)));
    if (state.vdnsEntries.length === 0) {
      mainLines.push(" (no .qveil services resolved yet)");
    } else {
      for (const e of state.vdnsEntries) {
        mainLines.push(` ${sanitizeTerminalText(e.virtualIp).padEnd(15)} -> ${sanitizeTerminalText(e.domain)}`);
      }
    }
  } else if (state.activePane === "byo") {
    mainLines.push(" CUSTOM BYO Q-VEIL SERVER PROFILES");
    mainLines.push(" " + "─".repeat(Math.max(10, mainW - 2)));
    if (state.byoProfiles.length === 0) {
      mainLines.push(" (no BYO profiles configured; use /byo or qveil-ui)");
    } else {
      for (const p of state.byoProfiles) {
        const safeGuard = sanitizeTerminalText(p.guardAddr);
        const safeExit = sanitizeTerminalText(p.exitAddr);
        const hops = p.middleAddr
          ? `${safeGuard} -> ${sanitizeTerminalText(p.middleAddr)} -> ${safeExit}`
          : `${safeGuard} -> ${safeExit}`;
        mainLines.push(` [${sanitizeTerminalText(p.name)}] ${hops}`);
      }
    }
  } else {
    const channelMsgs = state.messages.filter(
      (m) =>
        sanitizeTerminalText(m.channel).toLowerCase() === safeActiveChannel.toLowerCase() ||
        sanitizeTerminalText(m.sender) === "QVEIL",
    );
    const slice = channelMsgs.slice(-bodyRows);
    for (const m of slice) {
      const safeTimestamp = sanitizeTerminalText(m.timestamp);
      const safeBadge = sanitizeTerminalText(m.badge);
      const safeSender = sanitizeTerminalText(m.sender);
      const safeText = sanitizeTerminalText(m.text);
      const badgePart = safeBadge ? `${safeBadge} ` : "";
      const raw = ` ${safeTimestamp} ${badgePart}<${safeSender}> ${safeText}`;
      const fitted = fitWidth(raw, mainW);
      if (m.security === "pq-verified") {
        mainLines.push(paint(ANSI.green, fitted));
      } else if (m.security === "pq-warning") {
        mainLines.push(paint(ANSI.red + ANSI.bold, fitted));
      } else if (m.security === "whisper") {
        mainLines.push(paint(ANSI.magenta, fitted));
      } else if (m.security === "system") {
        mainLines.push(paint(ANSI.cyan, fitted));
      } else {
        mainLines.push(fitted);
      }
    }
  }

  const lines: string[] = [];
  lines.push(paint(ANSI.bgBar + ANSI.bold + ANSI.cyan, headerText));
  lines.push(topBorder);

  for (let i = 0; i < bodyRows; i++) {
    const left = fitWidth(sideLines[i] ?? "", sidebarW);
    const rightRaw = mainLines[i] ?? "";
    // Preserve our own trusted ANSI colored lines verbatim; pad uncolored lines to mainW.
    const right = color && rightRaw.includes("\x1b[") ? rightRaw : fitWidth(rightRaw, mainW);
    lines.push(`│${left}│${right}│`);
  }

  lines.push(midBorder);
  const promptText = fitWidth(
    ` [${safeNick}@${safeActiveChannel}] > ${safeInputLine}  (${safeStatusBanner})`,
    safeCols - 2,
  );
  lines.push(`│${promptText}│`);
  lines.push(botBorder);

  return {
    protocol: "exotui/0.12.0",
    cols: safeCols,
    rows: safeRows,
    title: `qveil-tui (${safeActiveChannel} ${lockBadge})`,
    lines,
  };
}

// Adapter exposing clean lifecycle hooks when hosted inside Tsotchke-Corporation/exotui / Exomux
// while falling back cleanly to native ANSI terminal rendering under standalone Deno or Node.
export class ExoTuiHostAdapter {
  public readonly compatVersion = "0.12.0";
  private readonly exotuiMode: boolean;

  constructor(exotuiMode: boolean) {
    this.exotuiMode = exotuiMode;
  }

  present(frame: ExoTuiSurfaceFrame, writeOut: (s: string) => void): void {
    if (this.exotuiMode && typeof (globalThis as Record<string, unknown>).__EXOTUI_PRESENT__ === "function") {
      const hook = (globalThis as Record<string, unknown>).__EXOTUI_PRESENT__ as (f: ExoTuiSurfaceFrame) => void;
      hook(frame);
      return;
    }
    writeOut(ANSI.clearHome + frame.lines.join("\n") + "\n");
  }
}

function parseCliFlags(argv: string[]): Record<string, string | boolean> {
  const out: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) continue;
    const eq = a.indexOf("=");
    if (eq >= 0) {
      out[a.slice(2, eq)] = a.slice(eq + 1);
    } else if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
      out[a.slice(2)] = argv[++i];
    } else {
      out[a.slice(2)] = true;
    }
  }
  return out;
}

function printHelp(): void {
  console.log(`qveil-tui — Post-Quantum IRC + Q-Veil Onion Control Client (ExoTui 0.12.0 / Exomux)

Usage:
  deno run --allow-net=127.0.0.1,::1,localhost --allow-env main.ts [options]
  node main.ts [options]

Options:
  --irc <host:port>   Loopback qveil-ircd address (default: 127.0.0.1:6667)
  --api <url>         Loopback qveil-ui API base URL (default: http://127.0.0.1:8787)
  --token <hex>       X-QVeil-Token CSRF header for qveil-ui mutating calls
  --nick <name>       IRC nickname (default: qveil-user)
  --exotui            Prefer ExoTui 0.12.0 / Exomux host surface adapter
  --snapshot          Render one non-interactive frame to stdout and exit 0
  --help              Show this help message
`);
}

async function runCli(): Promise<void> {
  const g = globalThis as Record<string, unknown>;
  const denoObj = g.Deno as { args?: string[]; env?: { get(k: string): string | undefined }; stdout?: { writeSync(b: Uint8Array): number } } | undefined;
  const procObj = g.process as { argv?: string[]; env?: Record<string, string | undefined>; stdout?: { write(s: string): void; columns?: number; rows?: number }; stdin?: { setEncoding(e: string): void; on(ev: string, cb: (d: string) => void): void } } | undefined;

  const argv = denoObj?.args ?? (procObj?.argv ? procObj.argv.slice(2) : []);
  const flags = parseCliFlags(argv);
  if (flags.help) {
    printHelp();
    return;
  }

  const ircEndpoint = String(flags.irc ?? "127.0.0.1:6667");
  const apiUrl = String(flags.api ?? "http://127.0.0.1:8787");
  const token = String(flags.token ?? denoObj?.env?.get("QVEIL_AUTH_TOKEN") ?? procObj?.env?.QVEIL_AUTH_TOKEN ?? "");
  const nick = String(flags.nick ?? "qveil-user");
  const exotuiMode = Boolean(flags.exotui);

  const state = createInitialState({ nick, ircEndpoint, apiUrl, exotuiMode });
  const api = new QVeilControlClient({ baseUrl: apiUrl, authToken: token });

  if (flags.snapshot) {
    const frame = renderTuiFrame(state, 100, 26, false);
    console.log(frame.lines.join("\n"));
    return;
  }

  const hostPortIdx = ircEndpoint.lastIndexOf(":");
  const ircHost = hostPortIdx > 0 ? ircEndpoint.slice(0, hostPortIdx) : "127.0.0.1";
  const ircPort = hostPortIdx > 0 ? Number(ircEndpoint.slice(hostPortIdx + 1)) : 6667;

  const encoder = new TextEncoder();
  const writeOut = (s: string): void => {
    if (denoObj?.stdout) {
      denoObj.stdout.writeSync(encoder.encode(s));
    } else {
      procObj?.stdout?.write(s);
    }
  };
  const adapter = new ExoTuiHostAdapter(exotuiMode);

  const render = (): void => {
    const cols = procObj?.stdout?.columns ?? 100;
    const rows = procObj?.stdout?.rows ?? 28;
    const frame = renderTuiFrame(state, cols, rows, true);
    adapter.present(frame, writeOut);
  };

  // Initial non-blocking VPN status poll
  try {
    state.vpnStatus = await api.getStatus();
    state.hopMode = state.vpnStatus.hopMode;
    state.statusBanner = state.vpnStatus.connected ? "Connected to qveil-ui" : "qveil-ui reachable (VPN idle)";
  } catch {
    state.statusBanner = "qveil-ui offline (IRC-only mode)";
  }

  const irc = new QVeilIrcClient({
    host: ircHost,
    port: ircPort,
    nick,
    onChatLine: (line) => {
      state.messages.push(line);
      if (state.messages.length > 500) state.messages.shift();
      state.channels = Array.from(irc.channels.values());
      render();
    },
    onError: (err) => {
      state.statusBanner = `IRC error: ${err.message}`;
      render();
    },
    onClose: () => {
      state.ircConnected = false;
      state.statusBanner = "IRC disconnected";
      render();
    },
  });

  try {
    await irc.connect();
    state.ircConnected = true;
    state.statusBanner = `Connected to qveil-ircd (${ircEndpoint})`;
  } catch (err) {
    state.statusBanner = `qveil-ircd offline (${err instanceof Error ? err.message : String(err)})`;
  }

  render();

  if (procObj?.stdin) {
    procObj.stdin.setEncoding("utf8");
    procObj.stdin.on("data", async (chunk: string) => {
      for (const rawLine of chunk.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line) continue;
        const res = translateSlashCommand(line, state.activeChannel);
        if (res.switchChannel) {
          state.activeChannel = res.switchChannel;
          state.activePane = "chat";
        }
        if (res.localAction === "toggle-hop") {
          state.hopMode = state.hopMode === "2-hop" ? "3-hop" : "2-hop";
          state.statusBanner = `Hop mode toggled -> ${state.hopMode}`;
        } else if (res.localAction === "show-vdns") {
          state.activePane = state.activePane === "vdns" ? "chat" : "vdns";
          state.vdnsEntries = api.vdns.list();
        } else if (res.localAction === "show-byo") {
          state.activePane = state.activePane === "byo" ? "chat" : "byo";
          state.byoProfiles = [...api.byoProfiles];
        } else if (res.localAction === "rekey") {
          try {
            await api.rekey();
            state.statusBanner = "SPQR HQC-256 + ML-KEM-1024 rekey triggered";
          } catch (e) {
            state.statusBanner = `Rekey error: ${e instanceof Error ? e.message : String(e)}`;
          }
        } else if (res.localAction === "quit") {
          irc.close();
          return;
        }
        if (res.wireLines.length > 0 && state.ircConnected) {
          for (const w of res.wireLines) {
            await irc.sendRaw(w);
          }
        }
        render();
      }
    });
  }
}

const isMainModule = (() => {
  const g = globalThis as Record<string, unknown>;
  if (typeof (import.meta as { main?: boolean }).main === "boolean") {
    return Boolean((import.meta as { main?: boolean }).main);
  }
  const proc = g.process as { argv?: string[] } | undefined;
  return Boolean(proc?.argv?.[1]?.endsWith("main.ts"));
})();

if (isMainModule) {
  void runCli();
}
