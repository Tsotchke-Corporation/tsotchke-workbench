'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn, execFileSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { loadQVeilPqc } = require('../sdk/qveil-sdk');

const ROOT = path.resolve(__dirname, '..');
const GO_DIR = path.join(ROOT, 'interop', 'go');
const PY_SDK_DIR = path.join(ROOT, 'sdk', 'qveil-python');

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

async function waitForHttp(url, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 80));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

function signStripeReceipt(secret, sessionId, quota) {
  const payload = `stripe:${sessionId}:${quota}`;
  const mac = crypto.createHmac('sha256', secret).update(payload).digest('hex');
  return `${payload}:${mac}`;
}

test('Heterogeneous 3-Language Chaos (Go qveil-issuer + Python ZK Gateway + Node/Moonlab C->WASM): Cross-Language Double-Spend Race, SIGKILL WAL Recovery, Header Stripping & SSE Injection', async (t) => {
  try {
    execFileSync('go', ['version'], { stdio: 'ignore' });
    execFileSync('python3', ['--version'], { stdio: 'ignore' });
  } catch {
    t.skip('go or python3 not installed');
    return;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qveil-hetero-chaos-'));
  const issuerBin = path.join(tmpDir, 'qveil-issuer');
  const mintBin = path.join(tmpDir, 'qveil-voucher-mint');
  const issuerKey = path.join(tmpDir, 'issuer_rsa.pem');
  const authKey = path.join(tmpDir, 'authority.key');
  const nullifierDir = path.join(tmpDir, 'wal');
  const stripeSecret = 'heterogeneous-chaos-stripe-secret-2026';

  // 1. Compile real Go qveil-issuer & qveil-voucher-mint binaries
  execFileSync('go', ['build', '-o', issuerBin, './cmd/qveil-issuer'], { cwd: GO_DIR, stdio: 'pipe' });
  execFileSync('go', ['build', '-o', mintBin, './cmd/qveil-voucher-mint'], { cwd: GO_DIR, stdio: 'pipe' });

  const issuerPort = await getFreePort();
  const pyPort = await getFreePort();
  const issuerUrl = `http://127.0.0.1:${issuerPort}`;
  const pyUrl = `http://127.0.0.1:${pyPort}`;

  const spawnIssuer = () => spawn(issuerBin, [
    '-listen', `127.0.0.1:${issuerPort}`,
    '-epoch', '2026-12',
    '-stripe-secret', stripeSecret,
    '-issuer-key', issuerKey,
    '-authority-key', authKey,
    '-nullifier-dir', nullifierDir,
  ], { stdio: 'pipe' });

  let goProc = spawnIssuer();

  // 2. Spawn real Python HTTP ZK Inference Gateway importing qveil_zk_middleware.py
  const pyScript = `
import http.server, json, sys
sys.path.insert(0, ${JSON.stringify(PY_SDK_DIR)})
from qveil_zk_middleware import verify_qveil_voucher, sanitize_headers_for_zk_inference, pad_sse_chunk

ISSUER_URL = ${JSON.stringify(issuerUrl)}

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        if self.path == '/healthz':
            self.send_response(200); self.end_headers(); self.wfile.write(b'ok'); return
        self.send_response(404); self.end_headers()
    def do_POST(self):
        hdr = self.headers.get('X-QVeil-Voucher', '')
        res = verify_qveil_voucher(ISSUER_URL, hdr, timeout=5.0)
        if not res.valid:
            self.send_response(403); self.end_headers(); self.wfile.write(res.error.encode()); return
        clean = sanitize_headers_for_zk_inference(dict(self.headers.items()))
        if self.path == '/sse-inject':
            chunk = pad_sse_chunk('data: {"tok":"🚀"}\\n\\ndata: {"injected":true}')
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.end_headers()
            self.wfile.write(chunk)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({'ok': True, 'epoch': res.epoch, 'nullifierHash': res.nullifier_hash, 'headers': clean}).encode())

class HighBacklogServer(http.server.ThreadingHTTPServer):
    request_queue_size = 128

HighBacklogServer(('127.0.0.1', ${pyPort}), Handler).serve_forever()
`;
  const pyProc = spawn('python3', ['-c', pyScript], { stdio: 'pipe' });

  try {
    await waitForHttp(`${issuerUrl}/healthz`);
    await waitForHttp(`${pyUrl}/healthz`);

    // 3. Mint 3 real RFC 9474 blind vouchers against the live Go qveil-issuer via Stripe HMAC rail (exhausting full quota=3)
    const receipt = signStripeReceipt(stripeSecret, 'cs_hetero_001', 3);
    const vouchersJson = execFileSync(mintBin, [
      '-issuer', issuerUrl,
      '-receipt', receipt,
      '-count', '3',
    ], { stdio: 'pipe' }).toString();
    const vouchers = JSON.parse(vouchersJson);
    assert.equal(vouchers.length, 3);
    const [v1, v2, v3] = vouchers;
    const v1B64 = Buffer.from(JSON.stringify(v1)).toString('base64');
    const v2B64 = Buffer.from(JSON.stringify(v2)).toString('base64');
    const v3B64 = Buffer.from(JSON.stringify(v3)).toString('base64');

    // 4. 30-WAY CROSS-LANGUAGE DOUBLE-SPEND RACE (15 Node -> Go + 15 Node -> Python -> Go) on VOUCHER #1!
    const raceCalls = [];
    for (let i = 0; i < 15; i++) {
      raceCalls.push(
        fetch(`${issuerUrl}/v1/vouchers/verify`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(v1),
        }).then((r) => r.status)
      );
      raceCalls.push(
        fetch(`${pyUrl}/v1/chat/completions`, {
          method: 'POST', headers: { 'X-QVeil-Voucher': v1B64 },
        }).then((r) => r.status)
      );
    }
    const statuses = await Promise.all(raceCalls);
    const wins = statuses.filter((s) => s === 200).length;
    assert.equal(wins, 1, `CRITICAL: cross-language double-spend race expected strictly 1/30 wins, got ${wins}`);

    // 5. VIOLENTLY SIGKILL (kill -9) Go qveil-issuer mid-flight, then cold-restart on same keystore + WAL!
    goProc.kill('SIGKILL');
    await new Promise((resolve) => goProc.once('exit', resolve));

    goProc = spawnIssuer();
    await waitForHttp(`${issuerUrl}/healthz`);

    // 5a. Replay pre-SIGKILL spent Voucher #1 through Python -> MUST BE 403 FORBIDDEN!
    const replayAfterKill = await fetch(`${pyUrl}/v1/chat/completions`, {
      method: 'POST', headers: { 'X-QVeil-Voucher': v1B64 },
    });
    assert.equal(replayAfterKill.status, 403, 'CRITICAL: spent voucher was double-spent after SIGKILL restart!');

    // 5b. Replay pre-SIGKILL spent Stripe payment receipt -> MUST FAIL (409 Conflict)!
    let receiptReplayFailed = false;
    try {
      execFileSync(mintBin, ['-issuer', issuerUrl, '-receipt', receipt, '-count', '1'], { stdio: 'pipe' });
    } catch (err) {
      receiptReplayFailed = String(err.stderr || err.message).includes('409');
    }
    assert.equal(receiptReplayFailed, true, 'CRITICAL: Stripe receipt was replayed after SIGKILL restart!');

    // 5c. Pre-SIGKILL UNSPENT Voucher #2 MUST STILL SUCCEED through Python + strip ALL evil headers!
    const legitAfterKill = await fetch(`${pyUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        'X-QVeil-Voucher': v2B64,
        'X-Forwarded-For': '203.0.113.66',
        'Authorization': 'Bearer sk-secret-user-key',
        'Cookie': 'session=leakme',
        'User-Agent': 'EvilTracker/1.0',
        'X-QVeil-ZK-Verified': 'spoofed',
      },
    });
    assert.equal(legitAfterKill.status, 200);
    const legitData = await legitAfterKill.json();
    assert.equal(legitData.ok, true);
    const lowerKeys = Object.keys(legitData.headers).map((k) => k.toLowerCase());
    for (const forbidden of ['x-forwarded-for', 'authorization', 'cookie', 'user-agent', 'x-qveil-voucher']) {
      assert.ok(!lowerKeys.includes(forbidden), `Header ${forbidden} leaked through Python ZK gateway!`);
    }
    assert.equal(legitData.headers['X-QVeil-ZK-Verified'], 'true');

    // 5d. Pre-SIGKILL Voucher #3 through Python SSE \n\n injection endpoint -> exact 256 B, single \n\n!
    const sseResp = await fetch(`${pyUrl}/sse-inject`, {
      method: 'POST', headers: { 'X-QVeil-Voucher': v3B64 },
    });
    assert.equal(sseResp.status, 200);
    const sseBytes = Buffer.from(await sseResp.arrayBuffer());
    assert.equal(sseBytes.length % 256, 0, `SSE chunk not 256-byte aligned: ${sseBytes.length}`);
    const sseText = sseBytes.toString('utf8');
    assert.equal(sseText.split('\n\n').length - 1, 1, 'SSE event-splitting injection broke single-frame invariant!');

    // 6. Moonlab 99 KB C->WASM Zero-Lattice-SPOF Pathology (Code-Based HQC-256 + Hash-Based SLH-DSA bit-flip)
    const pqc = await loadQVeilPqc();
    const hqcKp = pqc.hqc256Keygen();
    const hqcEnc = pqc.hqc256Encaps(hqcKp.publicKey);
    const hqcDecOk = pqc.hqc256Decaps(hqcEnc.ciphertext, hqcKp.secretKey);
    assert.deepEqual(hqcDecOk, hqcEnc.sharedSecret);
    const badCt = new Uint8Array(hqcEnc.ciphertext);
    badCt[42] ^= 0x01;
    const hqcDecBad = pqc.hqc256Decaps(badCt, hqcKp.secretKey);
    assert.notDeepEqual(hqcDecBad, hqcEnc.sharedSecret, 'CRITICAL: 1-bit flipped HQC-256 ciphertext produced same shared secret!');

    const slhKp = pqc.slhdsaShake128fKeygen();
    const msg = new TextEncoder().encode('tsotchke-heterogeneous-chaos-2026');
    const slhSig = pqc.slhdsaShake128fSign(slhKp.secretKey, msg);
    assert.equal(pqc.slhdsaShake128fVerify(slhKp.publicKey, msg, slhSig), true);
    const badSig = new Uint8Array(slhSig);
    badSig[17] ^= 0x80;
    assert.equal(pqc.slhdsaShake128fVerify(slhKp.publicKey, msg, badSig), false, 'CRITICAL: 1-bit flipped SLH-DSA signature verified!');
  } finally {
    try { goProc.kill('SIGKILL'); } catch {}
    try { pyProc.kill('SIGKILL'); } catch {}
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
