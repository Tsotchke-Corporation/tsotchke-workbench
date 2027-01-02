import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import {
  classifyIrcDisplayMessage,
  formatIrcLine,
  isLoopbackHost,
  isValidIrcChannel,
  isValidIrcNick,
  parseIrcLine,
  parseQv1FrameHeader,
  QVeilIrcClient,
  sanitizeTerminalText,
  translateSlashCommand,
} from "./irc_client.ts";
import {
  isValidQVeilDomain,
  isVirtualQVeilIp,
  QVeilControlClient,
  validateLoopbackApiUrl,
  VirtualDnsTable,
} from "./qveil_api.ts";
import { createInitialState, ExoTuiHostAdapter, renderTuiFrame } from "./main.ts";

test("RFC 1459 + IRCv3 line parser handles @tags, prefix, params, and colons", () => {
  const raw = "@time=2027-01-02T00:00:00Z;msgid=abc123 :alice!a@host PRIVMSG #secops :[PQ] hello: world\r\n";
  const msg = parseIrcLine(raw);
  assert.ok(msg);
  assert.equal(msg.tags.time, "2027-01-02T00:00:00Z");
  assert.equal(msg.tags.msgid, "abc123");
  assert.equal(msg.prefix, "alice!a@host");
  assert.equal(msg.nick, "alice");
  assert.equal(msg.command, "PRIVMSG");
  assert.deepEqual(msg.params, ["#secops", "[PQ] hello: world"]);
  assert.equal(msg.trailing, "[PQ] hello: world");

  const formatted = formatIrcLine("PRIVMSG", ["#secops", "hello world"], { forceTrailing: true });
  assert.equal(formatted, "PRIVMSG #secops :hello world\r\n");
});

test("+QV1 header parser and security badge classification", () => {
  const qv1 = parseQv1FrameHeader("+QV1:2:17:2/4:AbCdEf0123456789_-");
  assert.ok(qv1);
  assert.equal(qv1.epoch, 2);
  assert.equal(qv1.seq, 17);
  assert.equal(qv1.part, 2);
  assert.equal(qv1.total, 4);
  assert.equal(parseQv1FrameHeader("+QV1:0:1:1/1:abc"), null);
  assert.equal(parseQv1FrameHeader("+QV1:1:1:5/4:abc"), null);

  const verified = classifyIrcDisplayMessage("#secops", "[PQ] secret message");
  assert.equal(verified.security, "pq-verified");
  assert.equal(verified.badge, "[PQ]");
  assert.equal(verified.cleanText, "secret message");

  const warning = classifyIrcDisplayMessage("#secops", "[PQ-SECURITY-WARNING] Dropped tampered frame");
  assert.equal(warning.security, "pq-warning");
  assert.equal(warning.badge, "[!PQ!]");

  const cipher = classifyIrcDisplayMessage("#secops", "+QV1:1:1:1/1:abcd1234");
  assert.equal(cipher.security, "pq-ciphertext");
  assert.equal(cipher.badge, "[+QV1 e1 1/1]");

  const whisper = classifyIrcDisplayMessage("#whisper/alpha", "hi whisper");
  assert.equal(whisper.security, "whisper");
  assert.equal(whisper.badge, "[W]");
});

test("Slash commands route /join, /qveil encrypt, rotate, drop, and plain messages", () => {
  const join = translateSlashCommand("/join #secops", "");
  assert.deepEqual(join.wireLines, ["JOIN #secops\r\n"]);
  assert.equal(join.switchChannel, "#secops");

  const enc = translateSlashCommand("/qveil encrypt #secops pin1234", "#secops");
  assert.deepEqual(enc.wireLines, ["PRIVMSG QVEIL :encrypt #secops pin1234\r\n"]);

  const rot = translateSlashCommand("/qveil rotate #secops", "#secops");
  assert.deepEqual(rot.wireLines, ["PRIVMSG QVEIL :rotate #secops\r\n"]);

  const drop = translateSlashCommand("/qveil drop #secops", "#secops");
  assert.deepEqual(drop.wireLines, ["PRIVMSG QVEIL :drop #secops\r\n"]);

  const plain = translateSlashCommand("hello channel", "#secops");
  assert.deepEqual(plain.wireLines, ["PRIVMSG #secops :hello channel\r\n"]);

  const hop = translateSlashCommand("/3hop", "#secops");
  assert.equal(hop.localAction, "toggle-hop");
});

test("Strict loopback enforcement on IRC client and qveil-ui control client", () => {
  assert.equal(isLoopbackHost("127.0.0.1"), true);
  assert.equal(isLoopbackHost("::1"), true);
  assert.equal(isLoopbackHost("localhost"), true);
  assert.equal(isLoopbackHost("0.0.0.0"), false);
  assert.equal(isLoopbackHost("192.168.1.5"), false);
  assert.equal(isLoopbackHost("irc.libera.chat"), false);

  assert.throws(
    () => new QVeilIrcClient({ host: "irc.libera.chat", port: 6667, nick: "alice" }),
    /FAIL-CLOSED/,
  );
  assert.throws(
    () => validateLoopbackApiUrl("http://192.168.1.5:8787"),
    /FAIL-CLOSED/,
  );
  assert.equal(validateLoopbackApiUrl("http://127.0.0.1:8787/api"), "http://127.0.0.1:8787");
});

test("VirtualDnsTable strictly validates <64-hex>.qveil and 10.88.64.0/18 bi-directionally", () => {
  const validDomain = "a".repeat(64) + ".qveil";
  assert.equal(isValidQVeilDomain(validDomain), true);
  assert.equal(isValidQVeilDomain("evil.qveil"), false);
  assert.equal(isValidQVeilDomain("g".repeat(64) + ".qveil"), false);

  assert.equal(isVirtualQVeilIp("10.88.64.1"), true);
  assert.equal(isVirtualQVeilIp("10.88.127.254"), true);
  assert.equal(isVirtualQVeilIp("10.88.64.0"), false);
  assert.equal(isVirtualQVeilIp("10.88.127.255"), false);
  assert.equal(isVirtualQVeilIp("10.88.63.255"), false);

  const tbl = new VirtualDnsTable();
  tbl.upsert(validDomain, "10.88.64.42");
  assert.equal(tbl.lookupByIp("10.88.64.42")?.domain, validDomain);
  assert.equal(tbl.lookupByDomain(validDomain)?.virtualIp, "10.88.64.42");
  assert.equal(tbl.list().length, 1);
  assert.throws(() => tbl.upsert("bad.qveil", "10.88.64.43"), /Invalid \.qveil/);
  assert.throws(() => tbl.upsert(validDomain, "192.168.1.1"), /outside 10\.88\.64/);
});

test("QVeilControlClient talks to loopback qveil-ui API with CSRF token, 2/3-hop & BYO", async () => {
  let receivedToken = "";
  let receivedConnectBody: Record<string, unknown> | null = null;
  let rekeyCalled = false;

  const srv = http.createServer((req, res) => {
    if (req.url === "/api/status" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          connected: true,
          mode: "direct",
          protocol: "QIP-01/QVEIL-GO-V1",
          socks5: "127.0.0.1:1080",
          dnsStub: "127.0.0.1:5353",
          dnsQueriesProtected: 42,
          spqrRekeys: 3,
          uptimeSeconds: 120,
          guard: { addr: "10.0.0.1:443" },
          middle: { addr: "10.0.0.2:443" },
          exit: { addr: "10.0.0.3:443" },
        }),
      );
      return;
    }
    if (req.url === "/api/connect" && req.method === "POST") {
      receivedToken = String(req.headers["x-qveil-token"] ?? "");
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        receivedConnectBody = JSON.parse(body);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      });
      return;
    }
    if (req.url === "/api/rekey" && req.method === "POST") {
      rekeyCalled = true;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ rekeyed: true }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const addr = srv.address();
  assert.ok(addr && typeof addr !== "string");

  try {
    const client = new QVeilControlClient({
      baseUrl: `http://127.0.0.1:${addr.port}`,
      authToken: "deadbeef".repeat(8),
    });

    const status = await client.getStatus();
    assert.equal(status.connected, true);
    assert.equal(status.hopMode, "3-hop");
    assert.equal(status.spqrRekeys, 3);
    assert.equal(status.dnsQueriesProtected, 42);

    const byo = {
      name: "swiss-3hop",
      guardAddr: "ch-guard.example:443",
      middleAddr: "is-mid.example:443",
      exitAddr: "se-exit.example:443",
      padCells: true,
    };
    client.addByoProfile(byo);
    await client.connectByo(byo);
    assert.equal(receivedToken, "deadbeef".repeat(8));
    assert.equal(receivedConnectBody?.mode, "direct");
    assert.equal(receivedConnectBody?.middleAddr, "is-mid.example:443");

    await client.rekey();
    assert.equal(rekeyCalled, true);
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

test("ExoTui 0.12.0 frame renderer outputs header, channels, [PQ] badges, and vdns view", () => {
  const state = createInitialState({ nick: "alice", exotuiMode: true });
  state.vpnStatus.connected = true;
  state.hopMode = "3-hop";
  state.channels[0].pqEnabled = true;
  state.channels[0].pqEpoch = 2;
  state.messages.push({
    timestamp: "01:23:45",
    channel: "#secops",
    sender: "bob",
    text: "verified post-quantum payload",
    security: "pq-verified",
    badge: "[PQ]",
  });

  const frame = renderTuiFrame(state, 100, 24, false);
  assert.equal(frame.protocol, "exotui/0.12.0");
  assert.equal(frame.lines.length, 24);
  const rendered = frame.lines.join("\n");
  assert.ok(rendered.includes("VPN:ON"));
  assert.ok(rendered.includes("3-HOP ONION"));
  assert.ok(rendered.includes("[PQ e2]"));
  assert.ok(rendered.includes("[PQ] <bob> verified post-quantum payload"));

  // Switch to .qveil Virtual DNS pane and verify rendering
  state.activePane = "vdns";
  const sampleDomain = "b".repeat(64) + ".qveil";
  state.vdnsEntries = [{ domain: sampleDomain, virtualIp: "10.88.64.9", lastUsed: "2027-01-02T00:00:00Z" }];
  const vdnsFrame = renderTuiFrame(state, 100, 24, false);
  assert.ok(vdnsFrame.lines.join("\n").includes("10.88.64.9"));

  // Verify ExoTui host adapter dispatches to ANSI fallback cleanly
  const adapter = new ExoTuiHostAdapter(false);
  let out = "";
  adapter.present(frame, (s) => (out += s));
  assert.ok(out.includes("Q-VEIL (exotui-0.12.0)"));
});

test("H2: IRC CRLF, bare-CR, NUL injection and strict RFC 1459 nick/channel validation", () => {
  // Bare \r, \r\r\n, embedded \n, and NUL rejected fail-closed by parseIrcLine
  assert.equal(parseIrcLine("PRIVMSG #secops :hi\r:QVEIL!qveil@127.0.0.1 NOTICE * :spoof\r\n"), null);
  assert.equal(parseIrcLine("PRIVMSG #secops :hi\r"), null);
  assert.equal(parseIrcLine("PRIVMSG #secops :hi\r\r\n"), null);
  assert.equal(parseIrcLine("PRIVMSG #secops :hi\x00nul\r\n"), null);
  assert.equal(parseIrcLine("PRIVMSG #secops :hi\nQUIT :bye\r\n"), null);

  // formatIrcLine rejects CR, LF, NUL in any field
  assert.throws(() => formatIrcLine("PRIVMSG", ["#secops", "hi\r\nQUIT :spoof"], { forceTrailing: true }), /FAIL-CLOSED/);
  assert.throws(() => formatIrcLine("PRIVMSG", ["#secops", "hi\rspoof"], { forceTrailing: true }), /FAIL-CLOSED/);
  assert.throws(() => formatIrcLine("PRIVMSG", ["#secops", "hi\x00spoof"], { forceTrailing: true }), /FAIL-CLOSED/);
  assert.throws(() => formatIrcLine("PRIVMSG\r\n", ["#secops", "hi"]), /FAIL-CLOSED/);
  assert.throws(() => formatIrcLine("PRIVMSG", ["#secops", "hi"], { prefix: "bad\r\nprefix" }), /FAIL-CLOSED/);

  // Strict RFC 1459 nickname and channel name checks
  assert.equal(isValidIrcNick("alice"), true);
  assert.equal(isValidIrcNick("qveil-user_1"), true);
  assert.equal(isValidIrcNick("bad nick"), false);
  assert.equal(isValidIrcNick("bad:nick"), false);
  assert.equal(isValidIrcNick("bad,nick"), false);
  assert.equal(isValidIrcNick("bad\x07nick"), false);
  assert.equal(isValidIrcNick("bad!u@h"), false);

  assert.equal(isValidIrcChannel("#secops"), true);
  assert.equal(isValidIrcChannel("#whisper/alpha"), true);
  assert.equal(isValidIrcChannel("&local"), true);
  assert.equal(isValidIrcChannel("#bad chan"), false);
  assert.equal(isValidIrcChannel("#bad:chan"), false);
  assert.equal(isValidIrcChannel("#bad,chan"), false);
  assert.equal(isValidIrcChannel("#bad\x07chan"), false);
  assert.equal(isValidIrcChannel("secops"), false);

  assert.throws(() => formatIrcLine("NICK", ["bad:nick"]), /FAIL-CLOSED/);
  assert.throws(() => formatIrcLine("JOIN", ["#bad,chan"]), /FAIL-CLOSED/);
  assert.throws(() => formatIrcLine("JOIN", ["#bad:chan"]), /FAIL-CLOSED/);
  assert.throws(() => formatIrcLine("PRIVMSG", ["#bad chan", "hello"]), /FAIL-CLOSED/);
  assert.throws(() => new QVeilIrcClient({ host: "127.0.0.1", port: 6667, nick: "bad:nick" }), /FAIL-CLOSED/);

  // Slash command translator blocks injected / invalid inputs without emitting wire lines
  const inj = translateSlashCommand("hello\r\n:QVEIL!qveil@127.0.0.1 NOTICE * :spoof", "#secops");
  assert.deepEqual(inj.wireLines, []);
  const badJoin = translateSlashCommand("/join #bad:chan", "#secops");
  assert.deepEqual(badJoin.wireLines, []);
  assert.equal(badJoin.switchChannel, undefined);
  const badNick = translateSlashCommand("/nick bad,nick", "#secops");
  assert.deepEqual(badNick.wireLines, []);
});

test("L2: sanitizeTerminalText & renderTuiFrame strip OSC 52, ANSI CSI, and C0/C1 escapes", () => {
  const osc52Bel = "hello \x1b]52;c;cHduZWQ=\x07 world";
  const osc52St = "hello \x1b]52;c;cHduZWQ=\x1b\\ world";
  const ansiCsi = "\x1b[31mRED\x1b[0m \x1b[2J\x1b[H\x1b[?1049hclear";
  const ctrl = "a\x00b\x07c\x08d\x1fe\x7ff\x80g\x9fh\x1bcreset";

  assert.equal(sanitizeTerminalText(osc52Bel), "hello  world");
  assert.equal(sanitizeTerminalText(osc52St), "hello  world");
  assert.equal(sanitizeTerminalText(ansiCsi), "RED clear");
  assert.equal(sanitizeTerminalText(ctrl), "abcdefghreset");

  // Classification sanitizes remote decrypted and plaintext payloads
  const clsPq = classifyIrcDisplayMessage("#secops", "[PQ] \x1b]52;c;Y2xpcA==\x07\x1b[31msecret\x1b[0m");
  assert.equal(clsPq.security, "pq-verified");
  assert.equal(clsPq.cleanText, "secret");

  // Hostile sender, channel, and text passed directly into renderTuiFrame
  const state = createInitialState({ nick: "alice", exotuiMode: false });
  state.channels.push({
    name: "#evil\x1b]52;c;Y2hhbg==\x07\x1b[31m",
    pqEnabled: false,
    pqEpoch: 0,
    isWhisper: false,
    unread: 0,
  });
  state.messages.push({
    timestamp: "12:00:00",
    channel: "#secops",
    sender: "mallory\x1b]52;c;bmljaw==\x07\x1b[31m",
    text: "hi \x1b]52;c;cHduZWQ=\x07\x1b[2J\x1b[H\x00\x07\x9b31msafe",
    security: "plaintext",
    badge: "",
  });

  const plainFrame = renderTuiFrame(state, 100, 24, false);
  const plainOut = plainFrame.lines.join("\n");
  assert.equal(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/.test(plainOut), false, "plain rendered frame must contain zero control/ESC chars");
  assert.equal(plainOut.includes("52;c;"), false);
  assert.equal(plainOut.includes("cHduZWQ="), false);
  assert.equal(plainOut.includes("bmljaw=="), false);
  assert.ok(plainOut.includes("<mallory> hi safe"));

  const colorFrame = renderTuiFrame(state, 100, 24, true);
  const colorOut = colorFrame.lines.join("\n");
  assert.equal(colorOut.includes("52;c;"), false);
  assert.equal(colorOut.includes("cHduZWQ="), false);
  assert.equal(colorOut.includes("\x1b[2J"), false);
});
