'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createWorkbenchServer } = require('../server');
const { verifyDsseInTotoEnvelope } = require('../src/dsse_intoto');

function rawRequest(port, method, pathStr, headers, bodyStr) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path: pathStr, headers }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on('error', reject);
    if (bodyStr) req.write(bodyStr);
    req.end();
  });
}

test('TTDD Nuclear Torture: Workbench HTTP server survives oversized bombs, malformed Host, proto pollution, QASM DoS, relay flood & 50x concurrency', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    // 1. Oversized 5 MB JSON bomb (> 4 MiB PQ relay body cap) MUST return clean HTTP 413 (NEVER reset socket / 502!)
    const bomb = JSON.stringify({ roomId: 'bomb-room', opaqueEnvelope: { data: 'A'.repeat(5 * 1024 * 1024) } });
    const bombRes = await rawRequest(port, 'POST', '/api/qveil/relay', {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(bomb),
    }, bomb);
    assert.equal(bombRes.status, 413, `Expected clean 413 Payload Too Large, got ${bombRes.status}: ${bombRes.body}`);

    // 2. Malformed Host header MUST NOT crash server (must return 200/400 cleanly)
    const badHostRes = await rawRequest(port, 'GET', '/api/describe', { Host: 'bad host:999999' });
    assert.equal(badHostRes.status, 200);

    // 3. Prototype pollution fixtureId ("constructor", "__proto__", "toString") MUST return 400, NOT crash!
    for (const evilId of ['constructor', '__proto__', 'toString', 'hasOwnProperty']) {
      const r = await fetch(`${base}/api/run`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fixtureId: evilId }),
      });
      assert.equal(r.status, 400, `fixtureId=${evilId} should return 400, got ${r.status}`);
    }

    // 4. Path traversal & null bytes MUST return 404
    for (const p of ['/..%2fpackage.json', '/../server.js', '/wasm/../../server.js', '/index.html%00.js']) {
      const r = await fetch(`${base}${p}`);
      assert.equal(r.status, 404, `path ${p} should return 404, got ${r.status}`);
    }

    // 5a. Out-of-scope DoS circuits (50 qubits, 500 gates) MUST return unsupported_out_of_scope (NEVER allocate 2^50!)
    for (const oosQasm of [
      'OPENQASM 2.0; qreg q[50]; h q[0];',
      'OPENQASM 2.0; qreg q[2]; ' + 'h q[0]; '.repeat(500),
    ]) {
      const r = await fetch(`${base}/api/run-qasm`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ referenceQasm: oosQasm, candidateQasm: oosQasm }),
      });
      if (r.status === 200) {
        const card = await r.json();
        const status = card.verifierVerdict && card.verifierVerdict.status;
        assert.equal(status, 'unsupported', `Expected unsupported, got ${status}`);
      } else {
        assert.equal(r.status, 400);
      }
    }

    // 5b. Malformed / prototype-pollution / non-unitary QASM MUST return 400 cleanly
    const evilQasms = [
      'OPENQASM 2.0; qreg q[1]; constructor q[0];',
      'OPENQASM 2.0; qreg q[1]; rz(NaN) q[0];',
      'OPENQASM 2.0; qreg q[1]; measure q[0] -> c[0];',
      'NOT VALID QASM AT ALL \x00\xff',
      '',
    ];
    for (const q of evilQasms) {
      const r = await fetch(`${base}/api/run-qasm`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ referenceQasm: q, candidateQasm: q }),
      });
      assert.equal(r.status, 400, `evil QASM ${JSON.stringify(q)} should return 400, got ${r.status}`);
    }

    // 6. Q-Veil Relay RAM flood (160 distinct rooms > 128 cap fails closed with 503 without evicting active rooms) + NaN since poll
    let okRooms = 0;
    let capRejects = 0;
    for (let i = 0; i < 160; i++) {
      const r = await fetch(`${base}/api/qveil/relay`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ roomId: `ttdd-room-${i}`, senderId: 'ttdd-sender', opaqueEnvelope: { i, ct: 'xxxx' } }),
      });
      if (r.status === 200) okRooms++;
      else if (r.status === 503) capRejects++;
      else assert.fail(`Unexpected status ${r.status} on room ${i}`);
    }
    assert.ok(okRooms > 0 && okRooms <= 128, `Expected bounded active rooms <= 128, got ${okRooms}`);
    assert.ok(capRejects > 0, `Expected fail-closed 503 rejects past room capacity, got ${capRejects}`);
    const nanPoll = await fetch(`${base}/api/qveil/poll?roomId=ttdd-room-0&since=NaN`);
    assert.equal(nanPoll.status, 200);
    const nanData = await nanPoll.json();
    assert.equal(nanData.messages.length, 1, 'since=NaN should safely default to 0, not drop messages');

    // 7. 50x concurrent burst on /api/describe + /api/run (all 4 profiles) + /wasm/moonlab_pqc.wasm
    const burstFixtures = ['swap_with_manifest', 'ghz3_144_shots', 'qgt_gauge_invariance', 'handoff_full_tier_s'];
    const burst = await Promise.all(Array.from({ length: 50 }, (_, idx) => {
      if (idx % 3 === 0) return fetch(`${base}/api/describe`).then((r) => r.status);
      if (idx % 3 === 1) return fetch(`${base}/wasm/moonlab_pqc.wasm`).then((r) => r.status);
      return fetch(`${base}/api/run`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fixtureId: burstFixtures[idx % burstFixtures.length] }),
      }).then((r) => r.status);
    }));
    assert.ok(burst.every((s) => s === 200), `Expected 50/50 200 OK under burst, got: ${burst.filter((s) => s !== 200)}`);

    // 8. Tampered DSSE envelope torture (mismatched payloadType, corrupt base64, empty signatures)
    for (const badEnv of [
      null,
      {},
      { payloadType: 'wrong', payload: 'e30=', signatures: [] },
      { payloadType: 'application/vnd.in-toto+json', payload: '!!!not-base64!!!', signatures: [{ keyid: 'k', sig: 'AA==' }] },
    ]) {
      const v = verifyDsseInTotoEnvelope(badEnv, {});
      assert.equal(v.artifactIntegrityStatus, 'failed');
      assert.equal(v.inTotoSchemaValid, false);
    }
  } finally {
    await new Promise((r) => srv.close(r));
  }
});
