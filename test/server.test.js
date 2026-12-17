'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createWorkbenchServer } = require('../server');

test('Same Circuit? Workbench HTTP server serves zero-wallet HTML, describe, run, fork, verify & PUC card', async () => {
  const srv = createWorkbenchServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const html = await fetch(`${base}/`).then((r) => r.text());
    assert.ok(html.includes('Same Circuit?'));
    assert.ok(html.includes('No Login / No Wallet'));

    const desc = await fetch(`${base}/api/describe`).then((r) => r.json());
    assert.equal(desc.walletRequired, false);
    assert.ok(desc.fixtures.length >= 10);

    const card = await fetch(`${base}/api/run`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fixtureId: 'global_phase_standalone' }),
    }).then((r) => r.json());
    assert.equal(card.verifierVerdict.status, 'accepted');

    const forked = await fetch(`${base}/api/fork`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ card, specPatch: { equivalenceMode: 'controlled_context' } }),
    }).then((r) => r.json());
    assert.equal(forked.verifierVerdict.status, 'rejected');
    assert.equal(forked.parentJobId, card.jobId);

    const verified = await fetch(`${base}/api/verify`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ card: forked }),
    }).then((r) => r.json());
    assert.equal(verified.valid, true);
    assert.equal(verified.verdictStatus, 'rejected');

    const pucRes = await fetch(`${base}/api/examples/puc-card`);
    assert.equal(pucRes.status, 200);
    const pucCard = await pucRes.json();
    const pucVer = await fetch(`${base}/api/verify`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ card: pucCard }),
    }).then((r) => r.json());
    assert.equal(pucVer.valid, true);
  } finally {
    srv.close();
  }
});
