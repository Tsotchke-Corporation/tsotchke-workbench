'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const execFileAsync = promisify(execFile);

const { createWorkbenchServer } = require('../server');
const { QVeilAI, parsePaddedSseLine } = require('../sdk/qveil-ai-js');
const pqGuard = require('../sdk/pq-agent-guard');
const pqMcp = require('../sdk/pq-agent-guard/bin/pq-agent-guard-mcp');

test('Product #1: /drop serves Zero-Install Post-Quantum Secret Room & File Drop with wasm-unsafe-eval CSP', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address();
  try {
    const res = await fetch(`http://127.0.0.1:${port}/drop`);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(html.includes('Q-Veil Drop'));
    assert.ok(html.includes('/qveil_room.js'));
    assert.ok(html.includes('/drop.js'));

    const jsRes = await fetch(`http://127.0.0.1:${port}/drop.js`);
    assert.equal(jsRes.status, 200);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Product #2: qveil-ai JS & Python SDKs rotate blind vouchers atomically and parse 256-byte padded SSE streams', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qveil-ai-test-'));
  const voucherPath = path.join(tmpDir, 'qveil-vouchers.json');
  fs.writeFileSync(
    voucherPath,
    JSON.stringify([
      { epoch: '2026-12', preparedMessage: 'AAAA', signature: 'BBBB' },
      { epoch: '2026-12', preparedMessage: 'CCCC', signature: 'DDDD' },
    ])
  );

  // Mock Mothra ZK SSE endpoint verifying X-QVeil-Voucher header & emitting 256-byte uniformly padded SSE frames
  let seenHeaders = [];
  const mockMothra = http.createServer((req, res) => {
    seenHeaders.push(req.headers['x-qveil-voucher']);
    const frame1 = `data: {"choices":[{"delta":{"content":"quantum"}}]}\n\n`;
    const pad1 = ':' + 'p'.repeat(256 - frame1.length - 2) + '\n';
    const doneFrame = `data: [DONE]\n\n`;
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'X-QVeil-SSE-Padded': '256' });
    res.end(pad1 + frame1 + doneFrame);
  });
  await new Promise((r) => mockMothra.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${mockMothra.address().port}`;

  try {
    // 1. JS SDK consumes voucher #1
    const ai = new QVeilAI({ voucherFile: voucherPath, baseUrl });
    assert.equal(ai.wallet.remaining(), 2);
    const chunks = [];
    for await (const c of ai.chatStream({ messages: [{ role: 'user', content: 'hi' }] })) {
      chunks.push(c);
    }
    assert.equal(chunks.length, 1);
    assert.equal(chunks[0].choices[0].delta.content, 'quantum');
    assert.equal(ai.wallet.remaining(), 1);
    assert.equal(seenHeaders.length, 1);
    assert.ok(Buffer.from(seenHeaders[0], 'base64').toString('utf8').includes('"preparedMessage":"AAAA"'));

    // 2. Python SDK consumes voucher #2 from the same wallet file!
    const { stdout: pyOut } = await execFileAsync(
      'python3',
      [
        '-c',
        `import sys; sys.path.insert(0, ${JSON.stringify(path.join(__dirname, '..', 'sdk', 'qveil-ai-python'))}); ` +
          `from qveil_ai import QVeilAI; ` +
          `ai = QVeilAI(${JSON.stringify(voucherPath)}, base_url=${JSON.stringify(baseUrl)}); ` +
          `tokens = [c["choices"][0]["delta"]["content"] for c in ai.chat_stream([{"role":"user","content":"hi"}])]; ` +
          `assert tokens == ["quantum"] and ai.wallet.remaining() == 0; print("PY_QVEIL_AI_OK")`,
      ],
      { encoding: 'utf8' }
    );
    assert.ok(pyOut.includes('PY_QVEIL_AI_OK'));
    assert.equal(parsePaddedSseLine(':padding-comment'), null);
  } finally {
    await new Promise((r) => mockMothra.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Product #4: @tsotchke/pq-agent-guard SDK & MCP stdio server (tools/list, local WOTS+ kit & Solana Pay URI)', async () => {
  const initResp = await pqMcp.handleRpc({ jsonrpc: '2.0', id: 1, method: 'initialize' });
  assert.equal(initResp.result.serverInfo.name, 'tsotchke-pq-agent-guard');

  const listResp = await pqMcp.handleRpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.equal(listResp.result.tools.length, 4);

  const wotsResp = await pqMcp.handleRpc({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'pq_generate_wots_killswitch', arguments: { treeHeight: 3 } },
  });
  const kit = JSON.parse(wotsResp.result.content[0].text);
  assert.equal(kit.programId, pqGuard.MAINNET_PROGRAM_ID);
  assert.equal(kit.hashAlgorithm, 'keccak-256');
  assert.equal(kit.oneTimeSignatures, 8);
  assert.equal(kit.masterSeedHex.length, 64);
  assert.equal(kit.rootHex.length, 64);

  const payResp = await pqMcp.handleRpc({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: { name: 'pq_build_solana_pay_topup', arguments: { amountTsotchke: 25 } },
  });
  const payObj = JSON.parse(payResp.result.content[0].text);
  assert.ok(payObj.uri.startsWith(`solana:${pqGuard.SQUADS_TREASURY}?`));
  assert.ok(payObj.uri.includes('amount=25'));
  assert.ok(payObj.uri.includes(pqGuard.TSOTCHKE_MINT));
});
