'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { getPqc, Qip01NetNode, sendLiveQip01Rpc } = require('../src/qip01_net');
const { generateScopedIdentity } = require('../public/qip01_browser');
const { planJob, executeAndBuildCard, verifyCardOffline } = require('../src/card');

test('QIP-01 Live Multi-Socket Network: Real TCP Direct, Lane 1 Blind Relay & Lane 2 2-Hop PQ-Onion carrying verifiable Workbench jobs', async () => {
  const pqc = await getPqc();
  const clientIdentity = await generateScopedIdentity(pqc, 'ephemeral_client');

  const guardRelay = new Qip01NetNode({ role: 'relay' });
  const exitRelay = new Qip01NetNode({ role: 'relay' });
  const providerPeer = new Qip01NetNode({
    role: 'provider',
    onAppMessage: async (req) => {
      const planned = planJob(req.jobInput);
      const card = executeAndBuildCard(planned);
      return { card };
    },
  });

  await guardRelay.start(0);
  await exitRelay.start(0);
  await providerPeer.start(0);

  const jobInput = {
    jobType: 'quantum_preflight/v1',
    title: 'QIP-01 Live TCP PQ-Onion Verifiable Job',
    spec: {
      equivalenceMode: 'controlled_context',
      tolerance: 1e-6,
      referenceCircuit: { numQubits: 1, ops: [{ gate: 'I', qubits: [0] }] },
      candidateCircuit: { numQubits: 1, ops: [{ gate: 'GLOBAL_PHASE', qubits: [0], param: Math.PI }] },
    },
  };

  try {
    // 1. Lane 0: Direct live TCP
    const r0 = await sendLiveQip01Rpc({
      lane: 'direct',
      clientIdentity,
      destNode: providerPeer,
      payload: { jobInput },
    });
    assert.equal(r0.hops, 0);
    assert.equal(r0.result.card.verifierVerdict.status, 'rejected');
    assert.equal(verifyCardOffline(r0.result.card).valid, true);

    // 2. Lane 1: 1-Hop Blind Relay over real TCP sockets
    const r1 = await sendLiveQip01Rpc({
      lane: 'relay_1hop',
      clientIdentity,
      destNode: providerPeer,
      relayNodes: [guardRelay],
      payload: { jobInput },
    });
    assert.equal(r1.hops, 1);
    assert.equal(r1.result.card.verifierVerdict.status, 'rejected');
    assert.equal(verifyCardOffline(r1.result.card).valid, true);

    // 3. Lane 2: 2-Hop Layered ML-KEM-1024 PQ-Onion over 3 real TCP sockets (Guard -> ExitOverlay -> Provider)
    const r2 = await sendLiveQip01Rpc({
      lane: 'onion_2hop',
      clientIdentity,
      destNode: providerPeer,
      relayNodes: [guardRelay, exitRelay],
      payload: { jobInput },
    });
    assert.equal(r2.hops, 2);
    assert.equal(r2.result.card.verifierVerdict.status, 'rejected');
    assert.equal(verifyCardOffline(r2.result.card).valid, true);

    // Verify relay hop isolation on real sockets:
    // Guard ONLY saw ExitRelay's TCP port (NOT Provider's port!)
    const guardOnion = guardRelay.observedRelays.find((x) => x.lane === 'onion_2hop');
    const exitOnion = exitRelay.observedRelays.find((x) => x.lane === 'onion_2hop');
    assert.equal(guardOnion.nextHopPort, exitRelay.port);
    assert.notEqual(guardOnion.nextHopPort, providerPeer.port);
    assert.equal(exitOnion.nextHopPort, providerPeer.port);
    assert.equal(guardOnion.sawPlaintext, false);
    assert.equal(exitOnion.sawPlaintext, false);

    // 4. Fail-closed check: <2 distinct relays must reject onion_2hop
    await assert.rejects(
      () => sendLiveQip01Rpc({ lane: 'onion_2hop', clientIdentity, destNode: providerPeer, relayNodes: [guardRelay], payload: { jobInput } }),
      /FAIL-CLOSED/,
    );

    console.log(
      `[MEASURED LOOPBACK TCP] Lane 0 Direct: ${r0.elapsedMs}ms | Lane 1 Blind Relay: ${r1.elapsedMs}ms | Lane 2 2-Hop PQ-Onion: ${r2.elapsedMs}ms`,
    );
  } finally {
    await guardRelay.stop();
    await exitRelay.stop();
    await providerPeer.stop();
  }
});
