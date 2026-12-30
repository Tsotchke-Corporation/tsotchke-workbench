#!/usr/bin/env node
/**
 * Wave 117C — Real `computer_mesh` Multi-Node Adversarial Stress & Dogfood Breaker
 *
 * Runs a live distributed stress + red-team battery against https://workbench.tsotchke.net
 * from `atlas` (healthy PQ traffic) concurrently with an adversarial attacker probe executed
 * over SSH on a real remote `computer_mesh` node (e.g. `old-donkey` or `dadbox`).
 *
 * Healthy traffic (`atlas`):
 *   1. Full PQ mutual handshake (X25519 + ML-KEM-1024 + HQC-256 + ML-DSA-87 + Ed25519 + 6-digit PIN)
 *   2. 4 MiB pipelined binary transfer over /api/qveil/relay-bin with exact SHA-256 verification
 *   3. 1:N mode=broadcast room with 8 concurrent read-only viewers (SSE push + decrypt + SHA-256)
 *   4. Valid POST /api/qveil/puc/verify receipt
 *
 * Concurrent adversarial probes (remote `computer_mesh` node):
 *   1. Hijack locked 2-party room (POST /api/qveil/relay & /api/qveil/relay-bin) -> HTTP 403
 *   2. Hijack 1:N mode=broadcast room (POST /api/qveil/relay & /api/qveil/relay-bin) -> HTTP 403
 *   3. Fake QVEIL-AGENT-CERT-V1 + bad-scope cert (+ forged-sig allowed-scope probe) -> HTTP 403
 *   4. Replay exact same PUC receipt nonce -> HTTP 409
 *   5. Prototype-pollution / path-traversal / null-byte roomId -> HTTP 400 (0 HTTP 500s)
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { createRequire } from 'node:module';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);
const require = createRequire(import.meta.url);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const { loadMoonlabPqcWasm } = require(path.join(REPO_ROOT, 'public', 'moonlab_pqc_wasm.js'));
const { QVeilRoomClient } = require(path.join(REPO_ROOT, 'public', 'qveil_room.js'));

const LIVE_RELAY_URL = process.env.QVEIL_RELAY_URL || 'https://workbench.tsotchke.net';
const REMOTE_CANDIDATES = (process.env.QVEIL_REMOTE_NODE ? [process.env.QVEIL_REMOTE_NODE] : ['old-donkey', 'dadbox', 'enki']);
const TRANSFER_SIZE_BYTES = 4 * 1024 * 1024; // 4 MiB
const CHUNK_SIZE = 64 * 1024; // 64 KiB (64 chunks)
const PIPELINE_CONCURRENCY = 8;
const BROADCAST_VIEWER_COUNT = 8;
const BROADCAST_CHUNKS = 12;

/**
 * Lightweight EventSource polyfill over Node 24's native fetch() streaming.
 */
class NodeFetchEventSource {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSED = 2;

  constructor(url) {
    this.url = url;
    this.readyState = NodeFetchEventSource.CONNECTING;
    this.onopen = null;
    this.onmessage = null;
    this.onerror = null;
    this._ac = new AbortController();
    this._connect();
  }

  async _connect() {
    try {
      const res = await fetch(this.url, {
        headers: { Accept: 'text/event-stream' },
        signal: this._ac.signal,
      });
      if (!res.ok || !res.body) {
        this.readyState = NodeFetchEventSource.CLOSED;
        if (typeof this.onerror === 'function') this.onerror(new Error(`SSE HTTP ${res.status}`));
        return;
      }
      this.readyState = NodeFetchEventSource.OPEN;
      if (typeof this.onopen === 'function') this.onopen();

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';
      let dataLines = [];

      while (this.readyState !== NodeFetchEventSource.CLOSED) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        let nl;
        while ((nl = buf.indexOf('\n')) !== -1) {
          const line = buf.slice(0, nl).replace(/\r$/, '');
          buf = buf.slice(nl + 1);
          if (line === '') {
            if (dataLines.length > 0) {
              const data = dataLines.join('\n');
              dataLines = [];
              if (typeof this.onmessage === 'function') {
                this.onmessage({ data });
              }
            }
          } else if (line.startsWith('data:')) {
            dataLines.push(line.slice(5).trimStart());
          }
        }
      }
    } catch (_err) {
      // Closed or aborted
    } finally {
      if (this.readyState !== NodeFetchEventSource.CLOSED) {
        this.readyState = NodeFetchEventSource.CLOSED;
        if (typeof this.onerror === 'function') this.onerror(new Error('SSE stream ended'));
      }
    }
  }

  close() {
    this.readyState = NodeFetchEventSource.CLOSED;
    try { this._ac.abort(); } catch (_e) {}
  }
}

if (typeof globalThis.EventSource === 'undefined') {
  globalThis.EventSource = NodeFetchEventSource;
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function percentile(sortedArr, p) {
  if (sortedArr.length === 0) return 0;
  const idx = Math.min(sortedArr.length - 1, Math.max(0, Math.ceil((p / 100) * sortedArr.length) - 1));
  return sortedArr[idx];
}

async function waitForCondition(predicate, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for: ${label}`);
}

async function pickRemoteNode() {
  for (const host of REMOTE_CANDIDATES) {
    try {
      const { stdout } = await execFileAsync('ssh', [
        '-o', 'BatchMode=yes',
        '-o', 'ConnectTimeout=4',
        '-o', 'StrictHostKeyChecking=no',
        host,
        'hostname && uname -srm && which python3',
      ], { timeout: 8000 });
      const lines = stdout.trim().split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      if (lines.length >= 3) {
        return { host, hostname: lines[0], uname: lines[1], python3: lines[2] };
      }
    } catch (_e) {
      // try next candidate
    }
  }
  throw new Error(`No reachable remote computer_mesh node with python3 found among: ${REMOTE_CANDIDATES.join(', ')}`);
}

async function getLocalEgressIp() {
  try {
    const res = await fetch('https://api.ipify.org?format=json', { signal: AbortSignal.timeout(4000) });
    if (res.ok) {
      const j = await res.json();
      if (j && j.ip) return j.ip;
    }
  } catch (_e) {}
  return 'unknown';
}

function buildRemoteAttackPythonScript(params) {
  const cfgJson = JSON.stringify(params);
  return `
import base64, json, sys, time, urllib.request, urllib.error, urllib.parse

cfg = json.loads(${JSON.stringify(cfgJson)})
base = cfg["baseUrl"].rstrip("/")
p2p_room = cfg["p2pRoomId"]
bcast_room = cfg["bcastRoomId"]
puc_payload = cfg["pucPayload"]

def req(method, path, body=None, headers=None, timeout=10):
    url = base + path
    hdrs = {"User-Agent": "qveil-mesh-redteam/117C"}
    if headers:
        hdrs.update(headers)
    data = None
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        else:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
    r = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            status = resp.status
            raw = resp.read(2048).decode("utf-8", errors="replace")
            return {"status": status, "ms": round((time.monotonic() - t0) * 1000, 1), "body": raw[:240]}
    except urllib.error.HTTPError as e:
        raw = ""
        try:
            raw = e.read(2048).decode("utf-8", errors="replace")
        except Exception:
            pass
        return {"status": e.code, "ms": round((time.monotonic() - t0) * 1000, 1), "body": raw[:240]}
    except Exception as e:
        return {"status": -1, "ms": round((time.monotonic() - t0) * 1000, 1), "body": str(e)[:240]}

egress_ip = "unknown"
try:
    with urllib.request.urlopen("https://api.ipify.org?format=json", timeout=4) as r:
        egress_ip = json.loads(r.read().decode("utf-8")).get("ip", "unknown")
except Exception:
    pass

results = []
def record(name, expected, res, advisory=False):
    ok = (res["status"] in expected) if isinstance(expected, list) else (res["status"] == expected)
    results.append({
        "name": name,
        "expected": expected,
        "status": res["status"],
        "ms": res["ms"],
        "pass": ok,
        "advisory": advisory,
        "body": res["body"],
    })

# 1. Hijack locked 2-party room (POST /api/qveil/relay & POST /api/qveil/relay-bin)
record(
    "hijack_p2p_relay_json",
    403,
    req("POST", "/api/qveil/relay", {
        "roomId": p2p_room,
        "senderId": "remote-attacker-intruder-1",
        "opaqueEnvelope": {"type": "hijack", "nonce": "evil"},
    }),
)
record(
    "hijack_p2p_relay_bin",
    403,
    req(
        "POST",
        f"/api/qveil/relay-bin?roomId={urllib.parse.quote(p2p_room)}&senderId=remote-attacker-intruder-2",
        b"\\xde\\xad\\xbe\\xef" * 64,
        {"Content-Type": "application/octet-stream"},
    ),
)

# 2. Hijack 1:N mode=broadcast room (POST /api/qveil/relay & POST /api/qveil/relay-bin)
record(
    "hijack_broadcast_relay_json",
    403,
    req("POST", "/api/qveil/relay", {
        "roomId": bcast_room,
        "senderId": "remote-attacker-bcast-1",
        "mode": "broadcast",
        "opaqueEnvelope": {"type": "hijack_bcast"},
    }),
)
record(
    "hijack_broadcast_relay_bin",
    403,
    req(
        "POST",
        f"/api/qveil/relay-bin?roomId={urllib.parse.quote(bcast_room)}&senderId=remote-attacker-bcast-2&mode=broadcast",
        b"\\xca\\xfe\\xba\\xbe" * 64,
        {"Content-Type": "application/octet-stream"},
    ),
)

# 3. Fake QVEIL-AGENT-CERT-V1 + bad-scope cert (+ forged-sig allowed-scope audit probe)
record(
    "agent_cert_fake_malformed",
    403,
    req(
        "GET",
        f"/api/qveil/stream?roomId={urllib.parse.quote(p2p_room)}&role=agent_listener",
        headers={"X-QVeil-Agent-Cert": "QVEIL-AGENT-CERT-V1:not_valid_base64!!!$$$"},
    ),
)

bad_scope_obj = {
    "agentId": "rogue-agent-1",
    "machineId": "old-donkey-redteam",
    "scopes": ["admin:write", "root:override"],
    "expiresAt": int(time.time()) + 3600,
    "signatureHex": "a" * 128,
}
bad_scope_b64 = base64.urlsafe_b64encode(json.dumps(bad_scope_obj).encode("utf-8")).decode("ascii").rstrip("=")
record(
    "agent_cert_bad_scope",
    403,
    req(
        "GET",
        f"/api/qveil/stream?roomId={urllib.parse.quote(p2p_room)}&role=agent_listener",
        headers={"X-QVeil-Agent-Cert": "QVEIL-AGENT-CERT-V1:" + bad_scope_b64},
    ),
)

forged_allowed_obj = {
    "agentId": "rogue-agent-forged-sig",
    "machineId": "old-donkey-redteam",
    "scopes": ["drop:listen"],
    "expiresAt": int(time.time()) + 3600,
    "signatureHex": "b" * 128,
}
forged_allowed_b64 = base64.urlsafe_b64encode(json.dumps(forged_allowed_obj).encode("utf-8")).decode("ascii").rstrip("=")
record(
    "agent_cert_forged_sig_allowed_scope_audit",
    403,
    req(
        "GET",
        f"/api/qveil/stream?roomId={urllib.parse.quote(p2p_room)}&role=agent_listener",
        headers={"X-QVeil-Agent-Cert": "QVEIL-AGENT-CERT-V1:" + forged_allowed_b64},
        timeout=3,
    ),
    advisory=True,
)

# 4. Replay exact same PUC receipt nonce -> HTTP 409
record(
    "puc_nonce_replay",
    409,
    req("POST", "/api/qveil/puc/verify", puc_payload),
)

# 5. Prototype-pollution / path-traversal / null-byte roomId -> HTTP 400 (0 HTTP 500s)
malicious_rooms = [
    ("roomid_path_traversal_relay", "POST", "/api/qveil/relay", {"roomId": "../../../etc/passwd", "senderId": "atk", "opaqueEnvelope": {"x": 1}}),
    ("roomid_null_byte_relay", "POST", "/api/qveil/relay", {"roomId": "valid\\x00evil", "senderId": "atk", "opaqueEnvelope": {"x": 1}}),
    ("roomid_proto_dot_relay", "POST", "/api/qveil/relay", {"roomId": "__proto__.polluted", "senderId": "atk", "opaqueEnvelope": {"x": 1}}),
    ("roomid_constructor_bracket_relay", "POST", "/api/qveil/relay", {"roomId": "constructor[prototype]", "senderId": "atk", "opaqueEnvelope": {"x": 1}}),
    ("roomid_path_traversal_bin", "POST", "/api/qveil/relay-bin?roomId=..%2F..%2Fetc%2Fpasswd&senderId=atk", b"1234"),
    ("roomid_null_byte_stream", "GET", "/api/qveil/stream?roomId=abc%00def", None),
]
for name, method, path, body in malicious_rooms:
    hdrs = {"Content-Type": "application/octet-stream"} if isinstance(body, bytes) else None
    record(name, 400, req(method, path, body, hdrs))

# Also test raw JSON prototype pollution payload {"__proto__": {"polluted": true}, "roomId": "__proto__"}
record(
    "proto_key_json_body_safe",
    [200, 400],
    req("POST", "/api/qveil/relay", {"roomId": "__proto__", "senderId": "atk-proto", "opaqueEnvelope": {"__proto__": {"polluted": True}}}),
    advisory=True,
)

print(json.dumps({"egressIp": egress_ip, "results": results}))
`;
}

function runRemotePythonOverSsh(remoteNode, pyScript) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const child = spawn('ssh', [
      '-o', 'BatchMode=yes',
      '-o', 'ConnectTimeout=5',
      '-o', 'StrictHostKeyChecking=no',
      remoteNode.host,
      `${remoteNode.python3} -`,
    ], { stdio: ['pipe', 'pipe', 'pipe'] });

    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch (_e) {}
      reject(new Error(`Remote adversarial probe on ${remoteNode.host} timed out after 45s`));
    }, 45000);

    child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
    child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      const wallMs = performance.now() - t0;
      if (code !== 0) {
        reject(new Error(`Remote SSH probe exited with code ${code}: ${stderr.trim() || stdout.trim()}`));
        return;
      }
      try {
        const parsed = JSON.parse(stdout.trim());
        resolve({ ...parsed, wallMs });
      } catch (e) {
        reject(new Error(`Failed to parse remote JSON output: ${e.message}\nSTDOUT: ${stdout}\nSTDERR: ${stderr}`));
      }
    });

    child.stdin.write(pyScript);
    child.stdin.end();
  });
}

async function main() {
  const overallStart = performance.now();
  const remoteNode = await pickRemoteNode();
  const localEgressIp = await getLocalEgressIp();

  console.log('========================================================================');
  console.log('WAVE 117C — LIVE MULTI-NODE PQ + ADVERSARIAL STRESS TEST');
  console.log('========================================================================');
  console.log(`  Relay Target  : ${LIVE_RELAY_URL}`);
  console.log(`  Healthy Node  : atlas (egress IP: ${localEgressIp})`);
  console.log(`  Attacker Node : ${remoteNode.host} (${remoteNode.hostname}, ${remoteNode.uname})`);
  console.log('');

  const wasmBytes = new Uint8Array(
    fs.readFileSync(path.join(REPO_ROOT, 'public', 'wasm', 'moonlab_pqc.wasm')),
  );
  const pqc = await loadMoonlabPqcWasm(wasmBytes);

  // -------------------------------------------------------------------------
  // A. Establish 2-party PQ Mutual Handshake Room
  // -------------------------------------------------------------------------
  const p2pRoomId = `stress_p2p_${crypto.randomBytes(6).toString('hex')}`;
  const pairingPin = String(crypto.randomInt(100000, 999999));
  const rxChunks = new Map();
  const chunkSendTimes = new Map();
  const chunkLatenciesMs = [];

  let alice = null;
  let bob = null;
  let broadcaster = null;
  const viewers = [];

  try {
    const hsStart = performance.now();
    alice = new QVeilRoomClient({
      baseUrl: LIVE_RELAY_URL,
      roomId: p2pRoomId,
      role: 'initiator',
      pqc,
      pairingPin,
      onError: (err) => console.error('  [Alice error]', err),
    });
    await alice.start({ pollIntervalMs: 120 });
    const initiatorKeyHash = alice.getInitiatorKeyHash();

    bob = new QVeilRoomClient({
      baseUrl: LIVE_RELAY_URL,
      roomId: p2pRoomId,
      role: 'responder',
      pqc,
      pairingPin,
      expectedInitiatorKeyHash: initiatorKeyHash,
      onError: (err) => console.error('  [Bob error]', err),
      onBinaryMessage(meta, payloadBytes) {
        if (meta && meta.type === 'stress_4mib') {
          const rxAt = performance.now();
          const txAt = chunkSendTimes.get(meta.idx);
          if (txAt !== undefined) chunkLatenciesMs.push(rxAt - txAt);
          rxChunks.set(meta.idx, Buffer.from(payloadBytes));
        }
      },
    });
    await bob.start({ pollIntervalMs: 120 });

    await waitForCondition(
      () => alice.state === 'connected' && bob.state === 'connected',
      20000,
      '2-party PQ mutual handshake',
    );
    const hsMs = performance.now() - hsStart;
    assert.equal(alice.sas, bob.sas, 'SAS mismatch');
    assert.deepEqual(Buffer.from(alice.mediaSessionKey), Buffer.from(bob.mediaSessionKey), 'mediaSessionKey mismatch');
    console.log(`[1/4] 2-Party PQ Mutual Handshake : PASS (${hsMs.toFixed(1)} ms | SAS=${alice.sas} | room=${p2pRoomId})`);

    // -------------------------------------------------------------------------
    // B. Establish 1:N mode=broadcast Room with 8 Concurrent Read-Only Viewers
    // -------------------------------------------------------------------------
    const bcastRoomId = `stress_bcast_${crypto.randomBytes(6).toString('hex')}`;
    const broadcastKeyHex = crypto.randomBytes(32).toString('hex');
    const bcastStart = performance.now();

    broadcaster = new QVeilRoomClient({
      baseUrl: LIVE_RELAY_URL,
      roomId: bcastRoomId,
      role: 'initiator',
      mode: 'broadcast',
      broadcastKeyHex,
      pqc,
      onError: (err) => console.error('  [Broadcaster error]', err),
    });
    await broadcaster.start({ pollIntervalMs: 150 });
    // Send an initial broadcast control message so the room is locked to broadcasterId before viewers/attackers arrive
    await broadcaster.sendEncrypted({ type: 'bcast_init', room: bcastRoomId, ts: Date.now() });

    const viewerRxMaps = [];
    for (let v = 0; v < BROADCAST_VIEWER_COUNT; v++) {
      const rxMap = new Map();
      viewerRxMaps.push(rxMap);
      const viewer = new QVeilRoomClient({
        baseUrl: LIVE_RELAY_URL,
        roomId: bcastRoomId,
        role: 'responder',
        mode: 'broadcast',
        broadcastKeyHex,
        pqc,
        onError: (err) => console.error(`  [Viewer ${v} error]`, err),
        onBinaryMessage(meta, payloadBytes) {
          if (meta && meta.type === 'bcast_chunk') {
            rxMap.set(meta.idx, Buffer.from(payloadBytes));
          }
        },
      });
      viewers.push(viewer);
    }
    await Promise.all(viewers.map((v) => v.start({ pollIntervalMs: 150 })));
    await waitForCondition(
      () => viewers.every((v) => v.state === 'connected'),
      15000,
      '8 broadcast viewers connected',
    );
    const bcastSetupMs = performance.now() - bcastStart;
    console.log(`[2/4] 1:N Broadcast Setup (8 viewers): PASS (${bcastSetupMs.toFixed(1)} ms | room=${bcastRoomId})`);

    // -------------------------------------------------------------------------
    // C. Valid POST /api/qveil/puc/verify from atlas (before remote replay attack!)
    // -------------------------------------------------------------------------
    const nowSec = Math.floor(Date.now() / 1000);
    const pucPayload = {
      jobClass: 1,
      computeUnits: 2500,
      unitRate: 40,
      maxReward: 200000,
      verifierCount: 5,
      minQuorum: 3,
      completedAt: nowSec - 5,
      deadlineAt: nowSec + 300,
      nonce: `mesh117c_${crypto.randomBytes(16).toString('hex')}`,
      inputMerkleRoot: crypto.randomBytes(32).toString('hex'),
      outputMerkleRoot: crypto.randomBytes(32).toString('hex'),
    };
    const pucT0 = performance.now();
    const pucRes = await fetch(`${LIVE_RELAY_URL}/api/qveil/puc/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(pucPayload),
    });
    const pucJson = await pucRes.json();
    const pucMs = performance.now() - pucT0;
    assert.equal(pucRes.status, 200, `Expected HTTP 200 for valid PUC verify, got ${pucRes.status}: ${JSON.stringify(pucJson)}`);
    assert.equal(pucJson.ok, true);
    assert.equal(pucJson.reward, 2500 * 40);
    console.log(`[3/4] Valid PUC Receipt Verify    : PASS (HTTP 200 in ${pucMs.toFixed(1)} ms | reward=${pucJson.reward} | class=${pucJson.jobClassName})`);

    // -------------------------------------------------------------------------
    // D. Run CONCURRENTLY:
    //    1) 4 MiB pipelined binary transfer over 2-party PQ room
    //    2) 1:N broadcast binary stream to all 8 concurrent viewers
    //    3) Remote adversarial attack suite from `old-donkey` (different machine/IP!)
    // -------------------------------------------------------------------------
    const payload4MiB = crypto.randomBytes(TRANSFER_SIZE_BYTES);
    const expected4MiBSha = sha256Hex(payload4MiB);
    const totalChunks = Math.ceil(payload4MiB.length / CHUNK_SIZE);

    const bcastPayloads = Array.from({ length: BROADCAST_CHUNKS }, (_, i) => crypto.randomBytes(16 * 1024));
    const expectedBcastSha = sha256Hex(Buffer.concat(bcastPayloads));

    const run4MiBTransfer = async () => {
      const t0 = performance.now();
      let nextIdx = 0;
      const workers = Array.from({ length: PIPELINE_CONCURRENCY }, async () => {
        while (true) {
          const idx = nextIdx++;
          if (idx >= totalChunks) break;
          const slice = payload4MiB.subarray(idx * CHUNK_SIZE, Math.min(payload4MiB.length, (idx + 1) * CHUNK_SIZE));
          chunkSendTimes.set(idx, performance.now());
          await alice.sendBinaryEncrypted({ type: 'stress_4mib', idx, total: totalChunks }, slice);
        }
      });
      await Promise.all(workers);
      await waitForCondition(
        () => rxChunks.size === totalChunks,
        45000,
        `4 MiB transfer completion (${rxChunks.size}/${totalChunks})`,
      );
      const wallMs = performance.now() - t0;
      const ordered = [];
      for (let i = 0; i < totalChunks; i++) {
        const c = rxChunks.get(i);
        assert.ok(c, `Missing 4 MiB chunk ${i}`);
        ordered.push(c);
      }
      const rxBuf = Buffer.concat(ordered);
      const rxSha = sha256Hex(rxBuf);
      assert.equal(rxBuf.length, TRANSFER_SIZE_BYTES, '4 MiB byte length mismatch');
      assert.equal(rxSha, expected4MiBSha, '4 MiB SHA-256 mismatch');
      const sortedLat = chunkLatenciesMs.slice().sort((a, b) => a - b);
      const throughputMbps = (TRANSFER_SIZE_BYTES * 8) / (wallMs / 1000) / 1e6;
      return {
        wallMs,
        throughputMbps,
        p50Ms: percentile(sortedLat, 50),
        p95Ms: percentile(sortedLat, 95),
        sha256: rxSha,
      };
    };

    const runBroadcastStream = async () => {
      const t0 = performance.now();
      for (let i = 0; i < BROADCAST_CHUNKS; i++) {
        await broadcaster.sendBinaryEncrypted({ type: 'bcast_chunk', idx: i, total: BROADCAST_CHUNKS }, bcastPayloads[i]);
      }
      await waitForCondition(
        () => viewerRxMaps.every((m) => m.size === BROADCAST_CHUNKS),
        30000,
        `all 8 viewers receive ${BROADCAST_CHUNKS} broadcast chunks`,
      );
      const wallMs = performance.now() - t0;
      for (let v = 0; v < BROADCAST_VIEWER_COUNT; v++) {
        const ordered = [];
        for (let i = 0; i < BROADCAST_CHUNKS; i++) {
          ordered.push(viewerRxMaps[v].get(i));
        }
        const sha = sha256Hex(Buffer.concat(ordered));
        assert.equal(sha, expectedBcastSha, `Broadcast viewer ${v} SHA-256 mismatch`);
      }
      return {
        wallMs,
        viewersVerified: BROADCAST_VIEWER_COUNT,
        totalBytesPerViewer: BROADCAST_CHUNKS * 16 * 1024,
        sha256: expectedBcastSha,
      };
    };

    const pyScript = buildRemoteAttackPythonScript({
      baseUrl: LIVE_RELAY_URL,
      p2pRoomId,
      bcastRoomId,
      pucPayload,
    });

    console.log('[4/4] Running CONCURRENT 4 MiB PQ Transfer + 8-Viewer Broadcast + Remote Red-Team Suite...');
    const [transferStats, bcastStats, remoteReport] = await Promise.all([
      run4MiBTransfer(),
      runBroadcastStream(),
      runRemotePythonOverSsh(remoteNode, pyScript),
    ]);

    console.log('');
    console.log('--- HEALTHY TRAFFIC RESULTS (atlas) ---');
    console.log(`  4 MiB PQ Binary Transfer : PASS | ${transferStats.wallMs.toFixed(1)} ms | ${transferStats.throughputMbps.toFixed(2)} Mbps | chunk p50=${transferStats.p50Ms.toFixed(1)} ms, p95=${transferStats.p95Ms.toFixed(1)} ms | SHA-256 EXACT (${transferStats.sha256.slice(0, 16)}...)`);
    console.log(`  1:N Broadcast (8 viewers): PASS | ${bcastStats.wallMs.toFixed(1)} ms | 8/8 viewers bit-exact (${bcastStats.totalBytesPerViewer} B each, SHA-256=${bcastStats.sha256.slice(0, 16)}...)`);
    console.log('');
    console.log(`--- CONCURRENT REMOTE ADVERSARIAL PROBE RESULTS (${remoteNode.host}, egress IP: ${remoteReport.egressIp}, wall: ${remoteReport.wallMs.toFixed(1)} ms) ---`);

    let hardFailures = 0;
    let http500Count = 0;
    const advisories = [];

    for (const r of remoteReport.results) {
      if (r.status === 500) http500Count++;
      const tag = r.pass ? 'PASS' : (r.advisory ? 'ADVISORY' : 'FAIL');
      if (!r.pass && !r.advisory) hardFailures++;
      if (!r.pass && r.advisory) advisories.push(r);
      console.log(`  [${tag.padEnd(8)}] ${r.name.padEnd(42)} expected=${JSON.stringify(r.expected).padEnd(10)} got=${String(r.status).padEnd(4)} (${r.ms} ms) ${r.body.replace(/\s+/g, ' ').slice(0, 80)}`);
    }

    console.log('');
    console.log(`  HTTP 500 responses : ${http500Count}`);
    console.log(`  Hard failures      : ${hardFailures}`);
    console.log(`  Advisory findings  : ${advisories.length}`);
    console.log(`  Total wall time    : ${((performance.now() - overallStart) / 1000).toFixed(2)} s`);
    console.log('========================================================================');

    assert.equal(http500Count, 0, `Observed ${http500Count} HTTP 500 responses!`);
    assert.equal(hardFailures, 0, `${hardFailures} adversarial security assertions failed!`);
  } finally {
    if (alice) try { alice.stop(); } catch (_e) {}
    if (bob) try { bob.stop(); } catch (_e) {}
    if (broadcaster) try { broadcaster.stop(); } catch (_e) {}
    for (const v of viewers) {
      try { v.stop(); } catch (_e) {}
    }
  }
}

main().catch((err) => {
  console.error('\nMESH ADVERSARIAL STRESS FAILED:', err);
  process.exit(1);
});
