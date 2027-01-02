// RFC 1459 + IRCv3 async line parser, +QV1 PQ badge classifier, and loopback TCP client
// for qveil-ircd (default 127.0.0.1:6667). Works under both Deno and Node 24+ natively.

export interface IrcMessage {
  tags: Record<string, string>;
  rawTags: string;
  prefix: string;
  nick: string;
  command: string;
  params: string[];
  trailing: string;
}

export interface Qv1FrameMeta {
  epoch: number;
  seq: number;
  part: number;
  total: number;
  payloadLength: number;
}

export type MessageSecurityState =
  | "pq-verified"
  | "pq-warning"
  | "pq-ciphertext"
  | "whisper"
  | "plaintext"
  | "system";

export interface ClassifiedDisplayMessage {
  security: MessageSecurityState;
  badge: string;
  cleanText: string;
  qv1: Qv1FrameMeta | null;
}

export interface SlashCommandResult {
  wireLines: string[];
  localNotice?: string;
  localAction?: "quit" | "toggle-hop" | "rekey" | "show-vdns" | "show-byo" | "status-vpn";
  switchChannel?: string;
}

export interface IrcChannelEntry {
  name: string;
  pqEnabled: boolean;
  pqEpoch: number;
  isWhisper: boolean;
  unread: number;
}

export interface IrcChatLine {
  timestamp: string;
  channel: string;
  sender: string;
  text: string;
  security: MessageSecurityState;
  badge: string;
}

export interface IrcClientOptions {
  host?: string;
  port?: number;
  nick: string;
  user?: string;
  realName?: string;
  pass?: string;
  allowNonLoopback?: boolean;
  onMessage?: (msg: IrcMessage) => void;
  onChatLine?: (line: IrcChatLine) => void;
  onError?: (err: Error) => void;
  onClose?: () => void;
}

const QV1_HEADER_RE = /^\+QV1:(\d+):(\d+):(\d+)\/(\d+):([A-Za-z0-9_-]+)$/;
const IRC_CMD_RE = /^(?:[A-Za-z]+|[0-9]{3})$/;
const RFC1459_NICK_RE = /^[A-Za-z\[\]\\`_\^{}|][A-Za-z0-9\[\]\\`_\^{}|-]{0,63}$/;
const RFC1459_CHANNEL_RE = /^[#&][\x21-\x2b\x2d-\x39\x3b-\x7e]{1,199}$/;

// L2: Strip ANSI CSI, OSC (e.g. OSC 52 clipboard), DCS/APC/PM/SOS, 2-byte ESC, and all C0/C1 control characters.
const ANSI_OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x9d[^\x07\x9c]*(?:\x07|\x9c)?/g;
const ANSI_STR_RE = /\x1b[PX^_][^\x1b]*(?:\x1b\\)?/g;
const ANSI_CSI_RE = /(?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]/g;
const ANSI_ESC2_RE = /\x1b[ -/]*[@-~]/g;
const CTRL_C0_C1_RE = /[\x00-\x1f\x7f-\x9f]/g;

export function sanitizeTerminalText(s: string): string {
  if (!s) return "";
  return s
    .replace(ANSI_OSC_RE, "")
    .replace(ANSI_STR_RE, "")
    .replace(ANSI_CSI_RE, "")
    .replace(ANSI_ESC2_RE, "")
    .replace(CTRL_C0_C1_RE, "");
}

export function isValidIrcNick(nick: string): boolean {
  return RFC1459_NICK_RE.test(nick);
}

export function isValidIrcChannel(channel: string): boolean {
  return RFC1459_CHANNEL_RE.test(channel);
}

export function isValidIrcTarget(target: string): boolean {
  if (!target) return false;
  if (target.startsWith("#") || target.startsWith("&")) {
    return isValidIrcChannel(target);
  }
  return isValidIrcNick(target);
}

export function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (normalized === "127.0.0.1" || normalized === "::1" || normalized === "localhost") {
    return true;
  }
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(normalized);
}

export function extractNickFromPrefix(prefix: string): string {
  if (!prefix) return "";
  let p = prefix;
  const bang = p.indexOf("!");
  if (bang >= 0) p = p.slice(0, bang);
  const at = p.indexOf("@");
  if (at >= 0) p = p.slice(0, at);
  return p;
}

export function parseIrcTags(rawTags: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (!rawTags) return out;
  for (const part of rawTags.split(";")) {
    if (!part) continue;
    const eq = part.indexOf("=");
    if (eq < 0) {
      out[part] = "";
    } else {
      out[part.slice(0, eq)] = part.slice(eq + 1);
    }
  }
  return out;
}

export function parseIrcLine(rawLine: string): IrcMessage | null {
  let line = rawLine;
  if (line.endsWith("\r\n")) {
    line = line.slice(0, -2);
  } else if (line.endsWith("\n")) {
    line = line.slice(0, -1);
  }
  // H2: Fail-closed on bare CR, embedded LF, or NUL bytes.
  if (/[\r\n\x00]/.test(line)) return null;
  if (!line.trim()) return null;

  let rest = line;
  let rawTags = "";
  let prefix = "";

  if (rest.startsWith("@")) {
    const sp = rest.indexOf(" ");
    if (sp <= 1) return null;
    rawTags = rest.slice(1, sp);
    rest = rest.slice(sp + 1).trimStart();
  }

  if (rest.startsWith(":")) {
    const sp = rest.indexOf(" ");
    if (sp <= 1) return null;
    prefix = rest.slice(1, sp);
    rest = rest.slice(sp + 1).trimStart();
  }

  if (!rest) return null;

  let command = "";
  const sp = rest.indexOf(" ");
  if (sp < 0) {
    command = rest.toUpperCase();
    rest = "";
  } else {
    command = rest.slice(0, sp).toUpperCase();
    rest = rest.slice(sp + 1).trimStart();
  }
  if (!IRC_CMD_RE.test(command)) return null;

  const params: string[] = [];
  while (rest.length > 0) {
    if (rest.startsWith(":")) {
      params.push(rest.slice(1));
      break;
    }
    const nextSp = rest.indexOf(" ");
    if (nextSp < 0) {
      params.push(rest);
      break;
    }
    params.push(rest.slice(0, nextSp));
    rest = rest.slice(nextSp + 1).trimStart();
  }

  return {
    tags: parseIrcTags(rawTags),
    rawTags,
    prefix,
    nick: extractNickFromPrefix(prefix),
    command,
    params,
    trailing: params.length > 0 ? params[params.length - 1] : "",
  };
}

export function formatIrcLine(
  command: string,
  params: string[] = [],
  opts: { prefix?: string; rawTags?: string; forceTrailing?: boolean } = {},
): string {
  const cmd = command.toUpperCase();
  if (!IRC_CMD_RE.test(cmd)) {
    throw new Error(`FAIL-CLOSED: invalid IRC command ${JSON.stringify(command)}`);
  }
  if (opts.rawTags && /[\r\n\x00 \t]/.test(opts.rawTags)) {
    throw new Error("FAIL-CLOSED: IRCv3 tags contain forbidden CR, LF, NUL, or whitespace");
  }
  if (opts.prefix && /[\r\n\x00 \t]/.test(opts.prefix)) {
    throw new Error("FAIL-CLOSED: IRC prefix contains forbidden CR, LF, NUL, or whitespace");
  }
  for (let i = 0; i < params.length; i++) {
    const p = params[i];
    if (/[\r\n\x00]/.test(p)) {
      throw new Error("FAIL-CLOSED: IRC parameter contains forbidden CR, LF, or NUL byte");
    }
    const isLast = i === params.length - 1;
    if (!isLast && (/[ \t\x00-\x1f\x7f]/.test(p) || p.startsWith(":"))) {
      throw new Error(`FAIL-CLOSED: non-trailing IRC parameter ${JSON.stringify(p)} contains forbidden characters`);
    }
  }

  // H2: Strict RFC 1459 nick & channel name enforcement.
  if (cmd === "NICK" && params.length >= 1) {
    if (!isValidIrcNick(params[0])) {
      throw new Error(`FAIL-CLOSED: invalid RFC 1459 nickname ${JSON.stringify(params[0])}`);
    }
  } else if ((cmd === "JOIN" || cmd === "PART" || cmd === "NAMES") && params.length >= 1) {
    if (!isValidIrcChannel(params[0])) {
      throw new Error(`FAIL-CLOSED: invalid RFC 1459 channel name ${JSON.stringify(params[0])}`);
    }
  } else if ((cmd === "PRIVMSG" || cmd === "NOTICE" || cmd === "WHO") && params.length >= 1) {
    if (!isValidIrcTarget(params[0])) {
      throw new Error(`FAIL-CLOSED: invalid RFC 1459 IRC target ${JSON.stringify(params[0])}`);
    }
  }

  const parts: string[] = [];
  if (opts.rawTags) parts.push("@" + opts.rawTags);
  if (opts.prefix) parts.push(":" + opts.prefix);
  parts.push(cmd);

  for (let i = 0; i < params.length; i++) {
    const p = params[i];
    const isLast = i === params.length - 1;
    if (isLast && (opts.forceTrailing || p === "" || p.includes(" ") || p.startsWith(":"))) {
      parts.push(":" + p);
    } else {
      parts.push(p);
    }
  }
  return parts.join(" ") + "\r\n";
}

export function parseQv1FrameHeader(text: string): Qv1FrameMeta | null {
  const m = QV1_HEADER_RE.exec(text.trim());
  if (!m) return null;
  const epoch = Number(m[1]);
  const seq = Number(m[2]);
  const part = Number(m[3]);
  const total = Number(m[4]);
  if (!Number.isSafeInteger(epoch) || epoch <= 0) return null;
  if (!Number.isSafeInteger(seq) || seq <= 0) return null;
  if (!Number.isSafeInteger(part) || !Number.isSafeInteger(total) || part < 1 || part > total) {
    return null;
  }
  return {
    epoch,
    seq,
    part,
    total,
    payloadLength: m[5].length,
  };
}

export function classifyIrcDisplayMessage(target: string, text: string): ClassifiedDisplayMessage {
  if (text.startsWith("[PQ-SECURITY-WARNING]")) {
    return {
      security: "pq-warning",
      badge: "[!PQ!]",
      cleanText: sanitizeTerminalText(text.replace(/^\[PQ-SECURITY-WARNING\]\s*/, "")),
      qv1: null,
    };
  }
  if (text.startsWith("[PQ] ")) {
    return {
      security: "pq-verified",
      badge: "[PQ]",
      cleanText: sanitizeTerminalText(text.slice(5)),
      qv1: null,
    };
  }
  const qv1 = parseQv1FrameHeader(text);
  if (qv1) {
    return {
      security: "pq-ciphertext",
      badge: `[+QV1 e${qv1.epoch} ${qv1.part}/${qv1.total}]`,
      cleanText: sanitizeTerminalText(text),
      qv1,
    };
  }
  if (target.toLowerCase().startsWith("#whisper/")) {
    return {
      security: "whisper",
      badge: "[W]",
      cleanText: sanitizeTerminalText(text),
      qv1: null,
    };
  }
  return {
    security: "plaintext",
    badge: "",
    cleanText: sanitizeTerminalText(text),
    qv1: null,
  };
}

export function translateSlashCommand(input: string, activeChannel: string): SlashCommandResult {
  if (/[\r\n\x00]/.test(input)) {
    return { wireLines: [], localNotice: "Blocked IRC input containing forbidden CR, LF, or NUL bytes." };
  }
  const trimmed = input.trim();
  if (!trimmed) return { wireLines: [] };

  try {
    if (!trimmed.startsWith("/")) {
      if (!activeChannel) {
        return { wireLines: [], localNotice: "Join a channel first (/join #secops or /join #whisper/alpha)." };
      }
      return {
        wireLines: [formatIrcLine("PRIVMSG", [activeChannel, trimmed], { forceTrailing: true })],
      };
    }

    const spaceIdx = trimmed.indexOf(" ");
    const cmd = (spaceIdx < 0 ? trimmed.slice(1) : trimmed.slice(1, spaceIdx)).toLowerCase();
    const argStr = spaceIdx < 0 ? "" : trimmed.slice(spaceIdx + 1).trim();
    const args = argStr ? argStr.split(/\s+/) : [];

    switch (cmd) {
      case "join": {
        if (args.length < 1) {
          return { wireLines: [], localNotice: "Usage: /join <#channel>" };
        }
        const ch = args[0];
        return {
          wireLines: [formatIrcLine("JOIN", [ch])],
          switchChannel: ch,
        };
      }
      case "part": {
        const ch = args[0] || activeChannel;
        if (!ch) return { wireLines: [], localNotice: "Usage: /part <#channel>" };
        return { wireLines: [formatIrcLine("PART", [ch])] };
      }
      case "nick": {
        if (args.length < 1) return { wireLines: [], localNotice: "Usage: /nick <nickname>" };
        return { wireLines: [formatIrcLine("NICK", [args[0]])] };
      }
      case "msg":
      case "privmsg": {
        if (args.length < 2) return { wireLines: [], localNotice: "Usage: /msg <target> <message>" };
        const target = args[0];
        const body = argStr.slice(target.length).trimStart();
        return { wireLines: [formatIrcLine("PRIVMSG", [target, body], { forceTrailing: true })] };
      }
      case "qveil": {
        if (!argStr) {
          return {
            wireLines: [],
            localNotice: "Usage: /qveil encrypt <#ch> <pin> | rotate <#ch> | decrypt-off <#ch> | status | drop <target>",
          };
        }
        return {
          wireLines: [formatIrcLine("PRIVMSG", ["QVEIL", argStr], { forceTrailing: true })],
        };
      }
      case "who": {
        const target = args[0] || activeChannel;
        return { wireLines: target ? [formatIrcLine("WHO", [target])] : [] };
      }
      case "names": {
        const target = args[0] || activeChannel;
        return { wireLines: target ? [formatIrcLine("NAMES", [target])] : [] };
      }
      case "3hop":
      case "hop":
        return { wireLines: [], localAction: "toggle-hop" };
      case "rekey":
        return { wireLines: [], localAction: "rekey" };
      case "vdns":
        return { wireLines: [], localAction: "show-vdns" };
      case "byo":
        return { wireLines: [], localAction: "show-byo" };
      case "vpn":
        return { wireLines: [], localAction: "status-vpn" };
      case "quit":
        return {
          wireLines: [formatIrcLine("QUIT", [argStr || "Leaving Q-Veil TUI"], { forceTrailing: true })],
          localAction: "quit",
        };
      default:
        return { wireLines: [], localNotice: `Unknown command /${cmd}` };
    }
  } catch (err) {
    return {
      wireLines: [],
      localNotice: err instanceof Error ? err.message : String(err),
    };
  }
}

interface TransportConn {
  write(data: Uint8Array): Promise<void>;
  close(): void;
}

interface DenoLikeNamespace {
  connect(opts: { hostname: string; port: number }): Promise<{
    read(p: Uint8Array): Promise<number | null>;
    write(p: Uint8Array): Promise<number>;
    close(): void;
  }>;
}

function getDeno(): DenoLikeNamespace | null {
  const g = globalThis as Record<string, unknown>;
  if (typeof g.Deno === "object" && g.Deno !== null) {
    return g.Deno as DenoLikeNamespace;
  }
  return null;
}

export class QVeilIrcClient {
  private readonly host: string;
  private readonly port: number;
  private readonly options: IrcClientOptions;
  private readonly encoder = new TextEncoder();
  private readonly decoder = new TextDecoder();
  private conn: TransportConn | null = null;
  private readBuf = "";
  private closed = false;
  public connected = false;
  public nick: string;
  public readonly channels = new Map<string, IrcChannelEntry>();

  constructor(options: IrcClientOptions) {
    this.host = options.host ?? "127.0.0.1";
    this.port = options.port ?? 6667;
    if (!options.allowNonLoopback && !isLoopbackHost(this.host)) {
      throw new Error(
        `FAIL-CLOSED: qveil-tui IRC client connects only to loopback qveil-ircd (got ${this.host})`,
      );
    }
    if (!isValidIrcNick(options.nick)) {
      throw new Error(`FAIL-CLOSED: invalid RFC 1459 nickname ${JSON.stringify(options.nick)}`);
    }
    this.options = options;
    this.nick = options.nick;
  }

  async connect(): Promise<void> {
    this.closed = false;
    const deno = getDeno();
    if (deno) {
      const dConn = await deno.connect({ hostname: this.host, port: this.port });
      this.conn = {
        write: async (data: Uint8Array) => {
          let offset = 0;
          while (offset < data.length) {
            const n = await dConn.write(data.subarray(offset));
            if (n <= 0) throw new Error("IRC socket closed during write");
            offset += n;
          }
        },
        close: () => {
          try {
            dConn.close();
          } catch {
            // ignore
          }
        },
      };
      this.connected = true;
      await this.sendRegistration();
      void this.readLoopDeno(dConn);
      return;
    }

    // Node 24+ runtime fallback using node:net
    const netMod = await import("node:net");
    await new Promise<void>((resolve, reject) => {
      const sock = netMod.createConnection({ host: this.host, port: this.port }, () => {
        this.conn = {
          write: (data: Uint8Array) =>
            new Promise<void>((res, rej) => {
              sock.write(data, (err?: Error | null) => (err ? rej(err) : res()));
            }),
          close: () => {
            sock.destroy();
          },
        };
        this.connected = true;
        resolve();
      });
      sock.on("data", (chunk: Uint8Array) => {
        this.ingestBytes(chunk);
      });
      sock.on("error", (err: Error) => {
        if (!this.connected) {
          reject(err);
        } else {
          this.options.onError?.(err);
        }
      });
      sock.on("close", () => {
        this.connected = false;
        this.options.onClose?.();
      });
    });
    await this.sendRegistration();
  }

  private async sendRegistration(): Promise<void> {
    await this.sendRaw(formatIrcLine("CAP", ["LS", "302"]));
    if (this.options.pass) {
      await this.sendRaw(formatIrcLine("PASS", [this.options.pass], { forceTrailing: true }));
    }
    await this.sendRaw(formatIrcLine("NICK", [this.nick]));
    await this.sendRaw(
      formatIrcLine("USER", [this.options.user ?? this.nick, "0", "*", this.options.realName ?? "Q-Veil TUI"], {
        forceTrailing: true,
      }),
    );
    await this.sendRaw(formatIrcLine("CAP", ["END"]));
  }

  async sendRaw(wireLine: string): Promise<void> {
    if (!this.conn) throw new Error("Not connected to qveil-ircd");
    let body = wireLine;
    if (body.endsWith("\r\n")) {
      body = body.slice(0, -2);
    } else if (body.endsWith("\n")) {
      body = body.slice(0, -1);
    }
    if (/[\r\n\x00]/.test(body)) {
      throw new Error("FAIL-CLOSED: refused to send IRC line containing embedded CR, LF, or NUL");
    }
    if (!body.trim()) {
      throw new Error("FAIL-CLOSED: refused to send empty IRC line");
    }
    await this.conn.write(this.encoder.encode(body + "\r\n"));
  }

  async sendUserInput(input: string, activeChannel: string): Promise<SlashCommandResult> {
    const res = translateSlashCommand(input, activeChannel);
    for (const line of res.wireLines) {
      await this.sendRaw(line);
    }
    return res;
  }

  close(): void {
    this.closed = true;
    this.connected = false;
    this.conn?.close();
    this.conn = null;
  }

  private async readLoopDeno(dConn: {
    read(p: Uint8Array): Promise<number | null>;
    close(): void;
  }): Promise<void> {
    const buf = new Uint8Array(8192);
    try {
      while (!this.closed) {
        const n = await dConn.read(buf);
        if (n === null) break;
        this.ingestBytes(buf.subarray(0, n));
      }
    } catch (err) {
      if (!this.closed) {
        this.options.onError?.(err instanceof Error ? err : new Error(String(err)));
      }
    } finally {
      this.connected = false;
      this.options.onClose?.();
    }
  }

  private ingestBytes(chunk: Uint8Array): void {
    this.readBuf += this.decoder.decode(chunk, { stream: true });
    if (this.readBuf.length > 16384 && !this.readBuf.includes("\n")) {
      this.readBuf = "";
      this.options.onError?.(new Error("FAIL-CLOSED: inbound IRC line exceeded 16384-byte bound"));
      this.close();
      return;
    }
    let idx = this.readBuf.indexOf("\n");
    while (idx >= 0) {
      const raw = this.readBuf.slice(0, idx + 1);
      this.readBuf = this.readBuf.slice(idx + 1);
      if (raw.length <= 16386) {
        const msg = parseIrcLine(raw);
        if (msg) {
          this.handleIncoming(msg);
        }
      }
      idx = this.readBuf.indexOf("\n");
    }
  }

  private handleIncoming(msg: IrcMessage): void {
    if (msg.command === "PING") {
      void this.sendRaw(formatIrcLine("PONG", [msg.trailing], { forceTrailing: true }));
    }

    if (msg.command === "JOIN" && msg.params.length >= 1) {
      const ch = sanitizeTerminalText(msg.params[0]);
      const key = ch.toLowerCase();
      if (ch && !this.channels.has(key)) {
        this.channels.set(key, {
          name: ch,
          pqEnabled: false,
          pqEpoch: 0,
          isWhisper: key.startsWith("#whisper/"),
          unread: 0,
        });
      }
    } else if (msg.command === "PART" && msg.params.length >= 1 && msg.nick.toLowerCase() === this.nick.toLowerCase()) {
      this.channels.delete(sanitizeTerminalText(msg.params[0]).toLowerCase());
    } else if (msg.command === "NOTICE" && msg.nick.toUpperCase() === "QVEIL") {
      this.updatePqStateFromQveilNotice(msg.trailing);
    }

    this.options.onMessage?.(msg);

    if ((msg.command === "PRIVMSG" || msg.command === "NOTICE") && msg.params.length >= 2) {
      const target = sanitizeTerminalText(msg.params[0]);
      const sender = sanitizeTerminalText(msg.nick || "server");
      const text = msg.params[1];
      const cls = classifyIrcDisplayMessage(target, text);
      this.options.onChatLine?.({
        timestamp: new Date().toISOString().slice(11, 19),
        channel: target.startsWith("#") || target.startsWith("&") ? target : sender || "QVEIL",
        sender: sender || "server",
        text: sanitizeTerminalText(cls.cleanText),
        security: cls.security,
        badge: sanitizeTerminalText(cls.badge),
      });
    }
  }

  private updatePqStateFromQveilNotice(text: string): void {
    const enableMatch = /Enabled AES-256-GCM.* on (\S+) \(epoch=(\d+)\)/i.exec(text);
    if (enableMatch) {
      const ch = enableMatch[1];
      const epoch = Number(enableMatch[2]);
      const key = ch.toLowerCase();
      const existing = this.channels.get(key) ?? {
        name: ch,
        pqEnabled: true,
        pqEpoch: epoch,
        isWhisper: key.startsWith("#whisper/"),
        unread: 0,
      };
      existing.pqEnabled = true;
      existing.pqEpoch = epoch;
      this.channels.set(key, existing);
      return;
    }

    const ratchetMatch = /(?:Ratcheted|Channel) (\S+).*epoch (\d+)/i.exec(text);
    if (ratchetMatch) {
      const ch = ratchetMatch[1];
      const epoch = Number(ratchetMatch[2]);
      const existing = this.channels.get(ch.toLowerCase());
      if (existing) {
        existing.pqEnabled = true;
        existing.pqEpoch = epoch;
      }
      return;
    }

    const offMatch = /Disabled E2EE on (\S+)/i.exec(text);
    if (offMatch) {
      const existing = this.channels.get(offMatch[1].toLowerCase());
      if (existing) {
        existing.pqEnabled = false;
        existing.pqEpoch = 0;
      }
    }
  }
}
