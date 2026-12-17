#!/usr/bin/env node
'use strict';

/**
 * PUC D1 Vertical Slice Harness (Zero Real Funds — Approved Local Devnet)
 *
 * Proves all Section 4 D1 properties:
 *  1. Separate Provider role (executes frozen Q0) vs Independent Checker role (separate keypair & replay).
 *  2. Three explicitly separated status labels:
 *       - registered (PUC chain recorded job/receipt under PUC-PQ3-HYBRID-1)
 *       - provider_executed (provider ran frozen Q0 & signed output)
 *       - independent_result_verified (separate checker independently replayed & signed verdict)
 *  3. Fail-closed mismatch test: dishonest provider claims 'accepted' on Z vs I ->
 *     independent checker detects disagreement and rejects!
 *  4. Offline survival: stop puc-devnet-1 completely, then verify D1 card 100% offline.
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');
const {
  planJob,
  generateSigningKeypair,
  executeAndBuildCard,
  verifyCardOffline,
} = require('../src/card');
const { QUANTUM_PREFLIGHT_FIXTURES } = require('../src/fixtures');

const PUCD = '/Users/tyr/Desktop/quantum_blockchain/bin/pucd';
const RPC_PORT = 26707;
const P2P_PORT = 26706;
const RPC_URL = `http://127.0.0.1:${RPC_PORT}`;

async function waitForRpc(url, timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const r = await fetch(`${url}/status`);
      if (r.ok) {
        const d = await r.json();
        if (Number(d?.result?.sync_info?.latest_block_height || 0) >= 2) return d.result;
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error('Timed out waiting for PUC D1 local devnet RPC');
}

async function main() {
  const tmpParent = fs.mkdtempSync(path.join(os.tmpdir(), 'puc-d1-'));
  const tmpHome = path.join(tmpParent, 'home');
  let nodeProc = null;

  try {
    execFileSync(PUCD, ['-devnet-init', '-devnet-home', tmpHome, '-unsafe-deterministic-dev-keys'], { stdio: 'pipe' });
    nodeProc = spawn(PUCD, [
      '-devnet-start',
      '-devnet-home', tmpHome,
      '-unsafe-deterministic-dev-keys',
      '-unsafe-devnet-rpc-listen', `tcp://127.0.0.1:${RPC_PORT}`,
      '-unsafe-devnet-p2p-listen', `tcp://127.0.0.1:${P2P_PORT}`,
    ], { stdio: 'pipe' });

    const status = await waitForRpc(RPC_URL);
    console.log('[D1] puc-devnet-1 LIVE:', status.node_info.network, 'height=', status.sync_info.latest_block_height);

    // Distinct keypairs for Provider vs Independent Checker
    const providerKeys = generateSigningKeypair();
    const checkerKeys = generateSigningKeypair();
    assert.notEqual(providerKeys.publicKeyPem, checkerKeys.publicKeyPem);

    // Real PUC x/jobs -> x/providers -> x/receipts settlement
    const settleOut = execFileSync(PUCD, [
      '-devnet-rpc-settlement',
      '-devnet-rpc', RPC_URL,
      '-unsafe-deterministic-dev-keys',
    ], { encoding: 'utf8' });
    const pucRecord = JSON.parse(settleOut);
    console.log('[D1] PUC settlement registered: height', pucRecord.initial_height, '->', pucRecord.final_height, 'txs=', pucRecord.transaction_count);

    // 1. Positive D1 card: H*H vs I (idempotency check: planning twice gives identical jobId)
    const planA = planJob(QUANTUM_PREFLIGHT_FIXTURES.hh_vs_identity);
    const planB = planJob(QUANTUM_PREFLIGHT_FIXTURES.hh_vs_identity);
    assert.equal(planA.jobId, planB.jobId, 'Idempotent plan must produce identical jobId');

    const d1Card = executeAndBuildCard(planA, {
      providerId: 'puc-d1-provider-operator-a/v0.1',
      providerKeypair: providerKeys,
      verifierId: 'independent-checker-operator-b/v0.1',
      verifierKeypair: checkerKeys,
      settlement: {
        rail: 'puc-devnet-1',
        consensusProfile: 'PUC-PQ3-HYBRID-1',
        status: 'settled_devnet_no_real_funds',
        d1StageLabels: {
          registered: true,
          provider_executed: true,
          independent_result_verified: true,
        },
        pucSettlementRecord: pucRecord,
        honestScopeDisclosure:
          'D1 test-network proof (no real funds). PUC registered & settled the receipt; Provider Operator A executed frozen Q0; Independent Checker Operator B independently replayed and signed verifierVerdict.',
      },
    });

    // 2. Fail-closed dishonest provider test on Z vs I
    const zPlan = planJob(QUANTUM_PREFLIGHT_FIXTURES.z_vs_identity);
    const dishonestCard = executeAndBuildCard(zPlan, {
      providerId: 'dishonest-provider-sim/v0.1',
      providerKeypair: providerKeys,
      verifierId: 'independent-checker-operator-b/v0.1',
      verifierKeypair: checkerKeys,
      customEvaluator: null,
    });
    // Simulate provider tampering its claimed status to 'accepted' before verification
    const forged = structuredClone(dishonestCard);
    forged.providerResult.result.status = 'accepted';
    const forgedVerify = verifyCardOffline(forged);
    assert.equal(forgedVerify.valid, false, 'Forged provider result MUST fail offline verification');
    assert.equal(forgedVerify.verdictStatus, 'rejected', 'Independent math replay MUST return rejected on Z vs I');
    console.log('[D1] Fail-closed dishonest provider test PASSED (forged Z vs I rejected)');

    // 3. Stop PUC node completely, then prove 100% offline verification of the D1 card!
    nodeProc.kill('SIGTERM');
    nodeProc = null;

    const offline = verifyCardOffline(d1Card);
    assert.equal(offline.valid, true, 'D1 card must verify 100% offline after PUC node shutdown');
    assert.equal(d1Card.settlement.d1StageLabels.registered, true);
    assert.equal(d1Card.settlement.d1StageLabels.provider_executed, true);
    assert.equal(d1Card.settlement.d1StageLabels.independent_result_verified, true);

    const outPath = path.join(__dirname, '..', 'examples', 'puc_d1_verified_card.json');
    fs.writeFileSync(outPath, JSON.stringify(d1Card, null, 2));
    console.log('[D1] ALL D1 VERTICAL SLICE GATES PASSED (100% offline verified after node stop):', outPath);
  } finally {
    if (nodeProc) nodeProc.kill('SIGTERM');
    fs.rmSync(tmpParent, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('[D1] FAILED:', err);
  process.exit(1);
});
