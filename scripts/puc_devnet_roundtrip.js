#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');
const { planJob, executeAndBuildCard, verifyCardOffline } = require('../src/card');
const { QUANTUM_PREFLIGHT_FIXTURES } = require('../src/fixtures');

const PUCD = '/Users/tyr/Desktop/quantum_blockchain/bin/pucd';
const RPC_PORT = 26697;
const P2P_PORT = 26696;
const RPC_URL = `http://127.0.0.1:${RPC_PORT}`;

async function waitForRpc(url, timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const r = await fetch(`${url}/status`);
      if (r.ok) {
        const d = await r.json();
        const h = Number(d?.result?.sync_info?.latest_block_height || 0);
        if (h >= 2) return d.result;
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error('Timed out waiting for PUC local devnet RPC');
}

async function main() {
  const tmpParent = fs.mkdtempSync(path.join(os.tmpdir(), 'puc-workbench-'));
  const tmpHome = path.join(tmpParent, 'devnet-home');
  let nodeProc = null;
  try {
    // 1. Initialize loopback-only PUC devnet home
    execFileSync(PUCD, ['-devnet-init', '-devnet-home', tmpHome, '-unsafe-deterministic-dev-keys'], {
      stdio: 'pipe',
    });

    // 2. Start loopback PUC devnet node (PUC-PQ3-HYBRID-1 consensus)
    nodeProc = spawn(PUCD, [
      '-devnet-start',
      '-devnet-home', tmpHome,
      '-unsafe-deterministic-dev-keys',
      '-unsafe-devnet-rpc-listen', `tcp://127.0.0.1:${RPC_PORT}`,
      '-unsafe-devnet-p2p-listen', `tcp://127.0.0.1:${P2P_PORT}`,
    ], { stdio: 'pipe' });

    const status = await waitForRpc(RPC_URL);
    console.log('PUC local devnet LIVE:', status.node_info.network, 'height=', status.sync_info.latest_block_height);

    // 3. Execute real PUC x/jobs -> x/providers -> x/receipts devnet settlement
    const settleOut = execFileSync(PUCD, [
      '-devnet-rpc-settlement',
      '-devnet-rpc', RPC_URL,
      '-unsafe-deterministic-dev-keys',
    ], { encoding: 'utf8' });
    const pucSettlement = JSON.parse(settleOut);
    console.log('PUC devnet settlement CONFIRMED:', JSON.stringify(pucSettlement).slice(0, 220));

    // 4. Build the Quantum Preflight Runnable Card with separated jobId, executionId,
    //    providerResult, verifierVerdict, and PUC devnet settlement record!
    const planned = planJob(QUANTUM_PREFLIGHT_FIXTURES.hh_vs_identity);
    const card = executeAndBuildCard(planned, {
      providerId: 'puc-devnet-provider/v0.1',
      settlement: {
        rail: 'puc-devnet-1',
        consensusProfile: 'PUC-PQ3-HYBRID-1 (Composite Ed25519 + ML-DSA-65)',
        status: 'settled_devnet_no_real_funds',
        pucSettlementRecord: pucSettlement,
        honestScopeDisclosure:
          'PUC recorded and settled this devnet execution receipt under composite PQ consensus. ' +
          'PUC validators do NOT execute or verify quantum circuit equivalence; mathematical equivalence is verified independently offline by verifierVerdict.',
      },
    });

    // 5. Independent 100% offline verification (stop PUC node FIRST to prove zero server dependency!)
    nodeProc.kill('SIGTERM');
    nodeProc = null;

    const verifyRes = verifyCardOffline(card);
    if (!verifyRes.valid) {
      throw new Error('Offline verification failed: ' + JSON.stringify(verifyRes));
    }

    const outDir = path.join(__dirname, '..', 'examples');
    fs.mkdirSync(outDir, { recursive: true });
    const outPath = path.join(outDir, 'quantum_preflight_puc_verified_card.json');
    fs.writeFileSync(outPath, JSON.stringify(card, null, 2));
    console.log('\nOFFLINE VERIFICATION PASSED (with PUC node STOPPED):');
    console.log('  jobId:', verifyRes.jobId);
    console.log('  executionId:', verifyRes.executionId);
    console.log('  verdict:', verifyRes.verdictStatus);
    console.log('  saved card:', outPath);
  } finally {
    if (nodeProc) nodeProc.kill('SIGTERM');
    fs.rmSync(tmpParent, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
