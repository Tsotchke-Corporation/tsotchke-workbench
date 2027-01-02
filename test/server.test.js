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

    // Pure open-source mode exposes zero proprietary commercial routes
    for (const removedRoute of ['/cast', '/partners', '/support', '/api/qveil/wall/status']) {
      const r = await fetch(`${base}${removedRoute}`);
      assert.equal(r.status, 404, `Expected 404 for removed commercial route ${removedRoute}`);
    }
  } finally {
    srv.close();
  }
});

test('createWorkbenchServer supports optional pluggable options.beforeRoute hook (no-op when unset)', async () => {
  const srv = createWorkbenchServer({
    beforeRoute: async (req, res, ctx) => {
      if (req.method === 'GET' && ctx.pathname === '/api/custom-hook') {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: true, pathname: ctx.pathname, loopback: ctx.loopback }));
        return true;
      }
      return false;
    },
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const custom = await fetch(`${base}/api/custom-hook`).then((r) => r.json());
    assert.equal(custom.ok, true);
    assert.equal(custom.pathname, '/api/custom-hook');
    assert.equal(custom.loopback, true);

    // Unhandled routes fall through cleanly to core workbench handlers
    const desc = await fetch(`${base}/api/describe`).then((r) => r.json());
    assert.equal(desc.service, 'tsotchke-workbench');
  } finally {
    srv.close();
  }
});
