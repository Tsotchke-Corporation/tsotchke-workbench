#!/usr/bin/env node
/**
 * Wave 107B — Live Q-Veil VPN & Mesh Real-Video Streaming Dogfood Benchmark & Verification
 *
 * 1. Checks local Q-Veil VPN status (http://127.0.0.1:9099/api/status) and egress IP.
 * 2. Encodes real 6s 720p30 video + 48kHz audio via ffmpeg in 4 streaming codecs:
 *    AV1 fMP4, HEVC/H.265 fMP4, VP9 WebM, and H.264 fMP4, and prints bandwidth comparison.
 * 3. Streams the real AV1 fMP4 & HEVC fMP4 files live over https://workbench.tsotchke.net
 *    through two QVeilRoomClient + QVeilLivestreamController peers with:
 *    - Full PQ mutual handshake (X25519 + ML-KEM-1024 + HQC-256 + ML-DSA-87 + Ed25519) + 6-digit PIN + SAS check
 *    - 64 KiB streaming chunks via /api/qveil/relay-bin -> SSE/poll -> decryptMediaFrame
 *    - Mid-stream PQ media key ratchet (epoch 0 -> epoch 1)
 *    - Bit-exact SHA-256 verification + ffmpeg decode (0 errors) + ffprobe frame-count verification
 *    - Real wall-clock throughput (Mbps) and p50/p95/p99 frame latency (ms)
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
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
const { QVeilLivestreamController } = require(path.join(REPO_ROOT, 'public', 'qveil_livestream.js'));

const LIVE_RELAY_URL = process.env.QVEIL_RELAY_URL || 'https://workbench.tsotchke.net';
const DURATION_SEC = 6;
const CHUNK_SIZE = 64 * 1024; // 64 KiB

/**
 * Lightweight EventSource polyfill over Node 24's native fetch() streaming
 * so QVeilRoomClient natively uses live SSE push from /api/qveil/stream.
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

function padRight(s, n) {
  const str = String(s);
  return str.length >= n ? str : str + ' '.repeat(n - str.length);
}

function padLeft(s, n) {
  const str = String(s);
  return str.length >= n ? str : ' '.repeat(n - str.length) + str;
}

async function fetchJsonWithTimeout(url, timeoutMs = 4000) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ac.signal });
    if (!res.ok) return { ok: false, status: res.status };
    const text = await res.text();
    try {
      return { ok: true, json: JSON.parse(text), text };
    } catch {
      return { ok: true, json: null, text };
    }
  } catch (err) {
    return { ok: false, error: err && err.message ? err.message : String(err) };
  } finally {
    clearTimeout(t);
  }
}

async function checkVpnStatus() {
  console.log('========================================================================');
  console.log('1. LOCAL Q-VEIL VPN STATUS & EGRESS IP CHECK');
  console.log('========================================================================');

  let vpnStatus = null;
  let endpointUsed = null;
  for (const url of ['http://127.0.0.1:9099/api/status', 'http://127.0.0.1:9099/status']) {
    const r = await fetchJsonWithTimeout(url, 2500);
    if (r.ok && r.json && typeof r.json === 'object') {
      vpnStatus = r.json;
      endpointUsed = url;
      break;
    }
  }

  if (vpnStatus) {
    const exitInfo = vpnStatus.exit || {};
    const guardInfo = vpnStatus.guard || {};
    const exitLabel = [exitInfo.region, exitInfo.jurisdiction].filter(Boolean).join(', ') || 'none';
    const guardLabel = [guardInfo.region, guardInfo.jurisdiction].filter(Boolean).join(', ') || 'none';
    console.log(`  Q-Veil VPN API : REACHABLE (${endpointUsed})`);
    console.log(`  Connected      : ${vpnStatus.connected ? 'YES (PROTECTED)' : 'NO (DISCONNECTED)'}`);
    console.log(`  Protocol       : ${vpnStatus.protocol || 'unknown'} (mode=${vpnStatus.mode || 'n/a'})`);
    console.log(`  Guard Relay    : ${guardLabel} (ASN ${guardInfo.asn || 'n/a'}, id=${guardInfo.idPrefix || 'n/a'})`);
    console.log(`  Exit Relay     : ${exitLabel} (ASN ${exitInfo.asn || 'n/a'}, id=${exitInfo.idPrefix || 'n/a'})`);
    console.log(`  SOCKS5 Proxy   : ${vpnStatus.socks5 || 'n/a'} | SPQR Rekeys: ${vpnStatus.spqrRekeys ?? 'n/a'} | Uptime: ${vpnStatus.uptimeSeconds ?? 'n/a'}s`);
  } else {
    console.log('  Q-Veil VPN API : UNREACHABLE on 127.0.0.1:9099 (Q-Veil VPN.app not running)');
  }

  let egressIp = 'unavailable';
  const ipRes = await fetchJsonWithTimeout('https://api.ipify.org?format=json', 4000);
  if (ipRes.ok && ipRes.json && ipRes.json.ip) {
    egressIp = ipRes.json.ip;
  } else {
    const ipRes2 = await fetchJsonWithTimeout('https://ifconfig.me/ip', 4000);
    if (ipRes2.ok && ipRes2.text) egressIp = ipRes2.text.trim();
  }
  console.log(`  Egress IP      : ${egressIp}`);
  console.log(`  Live Relay URL : ${LIVE_RELAY_URL}`);
  console.log('');
  return { vpnStatus, egressIp };
}

async function encodeAllCodecs(tmpDir) {
  console.log('========================================================================');
  console.log(`2. ENCODING REAL ${DURATION_SEC}s 720p30 VIDEO + 48kHz AUDIO IN 4 STREAMING CODECS`);
  console.log('========================================================================');

  const specs = [
    {
      id: 'av1',
      label: 'AV1 fMP4',
      filename: 'test_av1.mp4',
      mimeType: 'video/mp4;codecs="av01.0.04M.08,mp4a.40.2"',
      expectedVideoCodec: 'av1',
      expectedAudioCodec: 'aac',
      args: [
        '-y', '-v', 'error',
        '-f', 'lavfi', '-i', `testsrc2=size=1280x720:rate=30:duration=${DURATION_SEC}`,
        '-f', 'lavfi', '-i', `sine=frequency=440:sample_rate=48000:duration=${DURATION_SEC}`,
        '-c:v', 'libsvtav1', '-preset', '8', '-crf', '34', '-pix_fmt', 'yuv420p', '-g', '30',
        '-c:a', 'aac', '-b:a', '64k',
        '-movflags', 'frag_keyframe+empty_moov+default_base_moof',
      ],
    },
    {
      id: 'hevc',
      label: 'HEVC/H.265 fMP4',
      filename: 'test_hevc.mp4',
      mimeType: 'video/mp4;codecs="hvc1.1.6.L93.B0,mp4a.40.2"',
      expectedVideoCodec: 'hevc',
      expectedAudioCodec: 'aac',
      args: [
        '-y', '-v', 'error',
        '-f', 'lavfi', '-i', `testsrc2=size=1280x720:rate=30:duration=${DURATION_SEC}`,
        '-f', 'lavfi', '-i', `sine=frequency=440:sample_rate=48000:duration=${DURATION_SEC}`,
        '-c:v', 'hevc_videotoolbox', '-b:v', '900k', '-tag:v', 'hvc1', '-pix_fmt', 'yuv420p', '-g', '30',
        '-c:a', 'aac', '-b:a', '64k',
        '-movflags', 'frag_keyframe+empty_moov+default_base_moof',
      ],
    },
    {
      id: 'vp9',
      label: 'VP9 WebM',
      filename: 'test_vp9.webm',
      mimeType: 'video/webm;codecs="vp9,opus"',
      expectedVideoCodec: 'vp9',
      expectedAudioCodec: 'opus',
      args: [
        '-y', '-v', 'error',
        '-f', 'lavfi', '-i', `testsrc2=size=1280x720:rate=30:duration=${DURATION_SEC}`,
        '-f', 'lavfi', '-i', `sine=frequency=440:sample_rate=48000:duration=${DURATION_SEC}`,
        '-c:v', 'libvpx-vp9', '-b:v', '900k', '-deadline', 'realtime', '-cpu-used', '6', '-pix_fmt', 'yuv420p', '-g', '30',
        '-c:a', 'libopus', '-b:a', '64k',
      ],
    },
    {
      id: 'h264',
      label: 'H.264 fMP4',
      filename: 'test_h264.mp4',
      mimeType: 'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
      expectedVideoCodec: 'h264',
      expectedAudioCodec: 'aac',
      args: [
        '-y', '-v', 'error',
        '-f', 'lavfi', '-i', `testsrc2=size=1280x720:rate=30:duration=${DURATION_SEC}`,
        '-f', 'lavfi', '-i', `sine=frequency=440:sample_rate=48000:duration=${DURATION_SEC}`,
        '-c:v', 'h264_videotoolbox', '-b:v', '1200k', '-pix_fmt', 'yuv420p', '-g', '30',
        '-c:a', 'aac', '-b:a', '64k',
        '-movflags', 'frag_keyframe+empty_moov+default_base_moof',
      ],
    },
  ];

  const results = [];
  for (const spec of specs) {
    const outPath = path.join(tmpDir, spec.filename);
    const t0 = performance.now();
    await execFileAsync('ffmpeg', [...spec.args, outPath], { maxBuffer: 10 * 1024 * 1024 });
    const encodeMs = performance.now() - t0;
    const bytes = fs.readFileSync(outPath);
    const sizeBytes = bytes.length;
    const avgKbps = (sizeBytes * 8) / DURATION_SEC / 1000;
    results.push({
      ...spec,
      filePath: outPath,
      bytes,
      sizeBytes,
      avgKbps,
      encodeMs,
      sha256: sha256Hex(bytes),
    });
  }

  const h264Ref = results.find((r) => r.id === 'h264');
  console.log(
    `  ${padRight('Codec / Container', 18)} | ${padLeft('Size (bytes)', 12)} | ${padLeft('Size (KiB)', 10)} | ${padLeft('Avg kbps', 9)} | ${padLeft('vs H.264', 10)} | ${padLeft('Encode (s)', 10)}`
  );
  console.log('  ' + '-'.repeat(84));
  for (const r of results) {
    const savingsPct = ((h264Ref.sizeBytes - r.sizeBytes) / h264Ref.sizeBytes) * 100;
    const savingsStr = r.id === 'h264'
      ? 'baseline'
      : `${savingsPct >= 0 ? '-' : '+'}${Math.abs(savingsPct).toFixed(1)}%`;
    console.log(
      `  ${padRight(r.label, 18)} | ${padLeft(r.sizeBytes.toLocaleString('en-US'), 12)} | ${padLeft((r.sizeBytes / 1024).toFixed(1), 10)} | ${padLeft(r.avgKbps.toFixed(1), 9)} | ${padLeft(savingsStr, 10)} | ${padLeft((r.encodeMs / 1000).toFixed(2), 10)}`
    );
  }
  console.log('');
  return results;
}

async function waitForCondition(predicate, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for: ${label}`);
}

async function verifyVideoWithFfmpeg(filePath, expectedVideoCodec, expectedAudioCodec) {
  // 1. Full decode check (0 errors)
  const { stderr } = await execFileAsync('ffmpeg', ['-v', 'error', '-i', filePath, '-f', 'null', '-'], {
    maxBuffer: 10 * 1024 * 1024,
  });
  const decodeErrors = stderr.trim();
  assert.equal(decodeErrors, '', `ffmpeg reported decode errors for ${filePath}: ${decodeErrors}`);

  // 2. Exact stream & frame count probe
  const { stdout } = await execFileAsync('ffprobe', [
    '-v', 'error',
    '-count_frames',
    '-show_entries', 'stream=codec_name,codec_type,width,height,nb_read_frames,r_frame_rate,duration',
    '-show_entries', 'format=duration,size,bit_rate',
    '-of', 'json',
    filePath,
  ], { maxBuffer: 10 * 1024 * 1024 });

  const probe = JSON.parse(stdout);
  const vStream = (probe.streams || []).find((s) => s.codec_type === 'video');
  const aStream = (probe.streams || []).find((s) => s.codec_type === 'audio');
  assert.ok(vStream, 'Missing video stream in ffprobe output');
  assert.ok(aStream, 'Missing audio stream in ffprobe output');
  assert.equal(vStream.codec_name, expectedVideoCodec, `Expected video codec ${expectedVideoCodec}, got ${vStream.codec_name}`);
  assert.equal(aStream.codec_name, expectedAudioCodec, `Expected audio codec ${expectedAudioCodec}, got ${aStream.codec_name}`);
  assert.equal(Number(vStream.width), 1280, 'Expected width 1280');
  assert.equal(Number(vStream.height), 720, 'Expected height 720');
  const videoFrames = Number(vStream.nb_read_frames);
  assert.equal(videoFrames, DURATION_SEC * 30, `Expected ${DURATION_SEC * 30} video frames, got ${videoFrames}`);

  return {
    videoCodec: vStream.codec_name,
    audioCodec: aStream.codec_name,
    resolution: `${vStream.width}x${vStream.height}`,
    videoFrames,
    audioFrames: Number(aStream.nb_read_frames),
    durationSec: Number(probe.format?.duration || vStream.duration || 0),
    decodeErrorCount: 0,
  };
}

async function streamVideoOverLiveRelay(alice, bob, videoSpec, tmpDir, bobHandlers) {
  const plainBuf = videoSpec.bytes;
  const totalChunks = Math.ceil(plainBuf.length / CHUNK_SIZE);
  const ratchetAtChunk = Math.floor(totalChunks / 2);

  const sendTimes = new Map();
  const latenciesMs = [];
  const rxFrames = new Map();
  let remoteStopped = false;
  let rxEpochSeen = new Set();

  const aliceLive = new QVeilLivestreamController({
    roomClient: alice,
    epochRotationMs: 0,
  });
  const bobLive = new QVeilLivestreamController({
    roomClient: bob,
    epochRotationMs: 0,
    onEvent: (ev) => {
      if (ev && ev.type === 'remote_stopped') remoteStopped = true;
    },
    onDecryptedFrame: (frame) => {
      const rxTime = performance.now();
      const txTime = sendTimes.get(frame.seq);
      if (txTime !== undefined) {
        latenciesMs.push(rxTime - txTime);
      }
      rxEpochSeen.add(frame.epoch);
      rxFrames.set(frame.seq, frame);
    },
  });

  bobHandlers.activeLive = bobLive;

  const streamStart = performance.now();
  let epoch0Count = 0;
  let epoch1Count = 0;

  for (let i = 0; i < totalChunks; i++) {
    if (i === ratchetAtChunk) {
      const newEpoch = await aliceLive.ratchetNow();
      assert.equal(newEpoch, 1, 'Mid-stream PQ ratchet must advance epoch 0 -> 1');
    }
    const start = i * CHUNK_SIZE;
    const end = Math.min(plainBuf.length, start + CHUNK_SIZE);
    const slice = plainBuf.subarray(start, end);

    sendTimes.set(i, performance.now());
    const sent = await aliceLive.sendLiveChunk(slice, {
      isInit: i === 0,
      mimeType: videoSpec.mimeType,
      mode: 'camera',
    });
    if (sent.meta.epoch === 0) epoch0Count += 1;
    else if (sent.meta.epoch === 1) epoch1Count += 1;
  }

  // Wait until Bob receives & decrypts all chunks via live SSE/poll
  await waitForCondition(
    () => rxFrames.size === totalChunks,
    30000,
    `${videoSpec.label} all ${totalChunks} chunks received (got ${rxFrames.size})`
  );
  const streamWallMs = performance.now() - streamStart;
  const capturedStreamId = aliceLive.streamId || bobLive.rxStreamId;

  await aliceLive.stop();
  await waitForCondition(() => remoteStopped || bobLive.state === 'idle', 8000, 'live_stop propagation');

  // Reassemble in exact frame sequence order
  const ordered = [];
  for (let i = 0; i < totalChunks; i++) {
    const f = rxFrames.get(i);
    assert.ok(f, `Missing decrypted frame seq=${i}`);
    ordered.push(Buffer.from(f.plainBytes));
  }
  const receivedBuf = Buffer.concat(ordered);
  const receivedPath = path.join(tmpDir, `received_${videoSpec.filename}`);
  fs.writeFileSync(receivedPath, receivedBuf);

  const rxSha256 = sha256Hex(receivedBuf);
  assert.equal(receivedBuf.length, plainBuf.length, 'Received byte length mismatch');
  assert.equal(rxSha256, videoSpec.sha256, 'Received SHA-256 mismatch with original encoded file');
  assert.equal(bobLive.droppedRxFrames, 0, 'Expected 0 dropped RX frames');
  assert.ok(rxEpochSeen.has(0) && rxEpochSeen.has(1), `Expected both epochs 0 and 1 on receiver, saw ${[...rxEpochSeen]}`);

  const ffVerify = await verifyVideoWithFfmpeg(
    receivedPath,
    videoSpec.expectedVideoCodec,
    videoSpec.expectedAudioCodec
  );

  const sortedLat = latenciesMs.slice().sort((a, b) => a - b);
  const throughputMbps = (plainBuf.length * 8) / (streamWallMs / 1000) / 1e6;

  console.log(`  --- ${videoSpec.label} Live E2EE Stream Results ---`);
  console.log(`  Stream ID       : ${capturedStreamId}`);
  console.log(`  Payload Size    : ${plainBuf.length.toLocaleString('en-US')} bytes (${totalChunks} chunks @ 64 KiB)`);
  console.log(`  PQ Key Ratchet  : Epoch 0 (${epoch0Count} chunks) -> Epoch 1 (${epoch1Count} chunks) [VERIFIED]`);
  console.log(`  Wall Time       : ${streamWallMs.toFixed(1)} ms | Throughput: ${throughputMbps.toFixed(2)} Mbps`);
  console.log(`  Frame Latency   : p50=${percentile(sortedLat, 50).toFixed(1)} ms | p95=${percentile(sortedLat, 95).toFixed(1)} ms | p99=${percentile(sortedLat, 99).toFixed(1)} ms`);
  console.log(`  Dropped Frames  : ${bobLive.droppedRxFrames} (0 dropped)`);
  console.log(`  SHA-256 Match   : EXACT (${rxSha256})`);
  console.log(`  FFmpeg Decode   : 0 errors | ffprobe: ${ffVerify.videoCodec}+${ffVerify.audioCodec} ${ffVerify.resolution}, ${ffVerify.videoFrames} video frames, ${ffVerify.audioFrames} audio frames, ${ffVerify.durationSec.toFixed(2)}s`);
  console.log('');

  return {
    label: videoSpec.label,
    sizeBytes: plainBuf.length,
    totalChunks,
    epoch0Count,
    epoch1Count,
    streamWallMs,
    throughputMbps,
    p50Ms: percentile(sortedLat, 50),
    p95Ms: percentile(sortedLat, 95),
    p99Ms: percentile(sortedLat, 99),
    droppedFrames: bobLive.droppedRxFrames,
    sha256Match: rxSha256 === videoSpec.sha256,
    ffVerify,
  };
}

async function main() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qveil-dogfood-video-'));
  let alice = null;
  let bob = null;

  try {
    await checkVpnStatus();
    const encoded = await encodeAllCodecs(tmpDir);

    console.log('========================================================================');
    console.log(`3. LIVE PQ-E2EE VIDEO STREAMING OVER ${LIVE_RELAY_URL}`);
    console.log('========================================================================');

    const wasmBytes = new Uint8Array(
      fs.readFileSync(path.join(REPO_ROOT, 'public', 'wasm', 'moonlab_pqc.wasm'))
    );
    const pqc = await loadMoonlabPqcWasm(wasmBytes);

    const roomId = `dogfood_vid_${crypto.randomBytes(6).toString('hex')}`;
    const pairingPin = String(crypto.randomInt(100000, 999999));
    const bobHandlers = { activeLive: null };

    const hsStart = performance.now();
    alice = new QVeilRoomClient({
      baseUrl: LIVE_RELAY_URL,
      roomId,
      role: 'initiator',
      pqc,
      pairingPin,
      onError: (err) => console.error('  [Alice error]', err),
    });

    await alice.start({ pollIntervalMs: 150 });
    const initiatorKeyHash = alice.getInitiatorKeyHash();

    bob = new QVeilRoomClient({
      baseUrl: LIVE_RELAY_URL,
      roomId,
      role: 'responder',
      pqc,
      pairingPin,
      expectedInitiatorKeyHash: initiatorKeyHash,
      onError: (err) => console.error('  [Bob error]', err),
      async onBinaryMessage(meta, payloadBytes) {
        if (meta && meta.type === 'live_media' && bobHandlers.activeLive) {
          await bobHandlers.activeLive.handleBinaryMessage(meta, payloadBytes);
        }
      },
      async onMessage(msg) {
        if (msg && (msg.type === 'live_stop' || msg.type === 'live_ratchet' || msg.type === 'live_start') && bobHandlers.activeLive) {
          await bobHandlers.activeLive.handleControlMessage(msg);
        }
      },
    });

    await bob.start({ pollIntervalMs: 150 });

    await waitForCondition(
      () => alice.state === 'connected' && bob.state === 'connected',
      20000,
      'PQ mutual handshake completion'
    );
    const hsMs = performance.now() - hsStart;

    assert.equal(alice.sas, bob.sas, 'SAS mismatch between Initiator and Responder');
    assert.ok(alice.mediaSessionKey instanceof Uint8Array && alice.mediaSessionKey.length === 32);
    assert.deepEqual(Buffer.from(alice.mediaSessionKey), Buffer.from(bob.mediaSessionKey));

    console.log(`  Room ID         : ${roomId}`);
    console.log(`  Pairing PIN     : ${pairingPin} (PIN-bound HKDF-SHA3-256)`);
    console.log(`  Crypto Suite    : X25519 + ML-KEM-1024 + HQC-256 + ML-DSA-87 + Ed25519`);
    console.log(`  Handshake Time  : ${hsMs.toFixed(1)} ms`);
    console.log(`  SAS Code        : ${alice.sas} === ${bob.sas} [MATCH]`);
    console.log(`  Media Key       : 256-bit PQ mediaSessionKey established & matched`);
    console.log('');

    const av1Spec = encoded.find((e) => e.id === 'av1');
    const hevcSpec = encoded.find((e) => e.id === 'hevc');

    await streamVideoOverLiveRelay(alice, bob, av1Spec, tmpDir, bobHandlers);
    await streamVideoOverLiveRelay(alice, bob, hevcSpec, tmpDir, bobHandlers);

    console.log('========================================================================');
    console.log('ALL DOGFOOD CHECKS PASSED: AV1 & HEVC LIVE PQ-E2EE STREAMING VERIFIED');
    console.log('========================================================================');
  } finally {
    if (alice) try { alice.stop(); } catch (_e) {}
    if (bob) try { bob.stop(); } catch (_e) {}
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('\nDOGFOOD FAILED:', err);
  process.exit(1);
});
