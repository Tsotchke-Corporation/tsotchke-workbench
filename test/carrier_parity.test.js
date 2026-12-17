'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { createWorkbenchServer } = require('../server');
const { canonicalJson, verifyCardOffline } = require('../src/card');
const { verifyDsseInTotoEnvelope } = require('../src/dsse_intoto');
const { generateHybridPqPeerIdentity } = require('../src/pq_peer_channel');
const { buildArtifactDescriptor, dispatchEncryptedPeerComputeJob } = require('../src/peercompute_adapter');

test('Carrier parity: HTTP route vs PeerCompute 2-peer route preserve identical offline verification & DSSE in-toto digest', async () => {
  const srv = createWorkbenchServer();
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Carrier A: HTTP baseline + DSSE in-toto export
    const httpCard = await fetch(`${baseUrl}/api/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fixtureId: 'qgt_gauge_invariance' }),
    }).then((r) => r.json());

    const dsseBundle = await fetch(`${baseUrl}/api/export-intoto`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ card: httpCard }),
    }).then((r) => r.json());

    const cardBytes = Buffer.from(canonicalJson(httpCard), 'utf8');
    // Unpinned check must NOT be green 'trusted'
    assert.equal(dsseBundle.unpinnedCheck.attestationTrustStatus, 'unpinned_trust_policy');
    // Pinned check with exported ephemeral public key verifies exact raw PAE bytes
    const pinnedCheck = verifyDsseInTotoEnvelope(dsseBundle.dsseEnvelope, {
      expectedCardBytes: cardBytes,
      trustPolicy: { trustedKeys: { 'ephemeral-server-key': dsseBundle.ephemeralPublicKeyPem } },
    });
    assert.equal(pinnedCheck.artifactIntegrityStatus, 'verified');
    assert.equal(pinnedCheck.attestationTrustStatus, 'trusted');

    // 2. Carrier B: 2-peer PeerCompute delivery carrying the exact same card artifact
    const cardArtifact = buildArtifactDescriptor(cardBytes, 'application/vnd.tsotchke.card+json');
    const coord = generateHybridPqPeerIdentity('carrier-coord');
    const peers = [
      { identity: generateHybridPqPeerIdentity('carrier-peer-1'), hardwareFingerprint: 'hw-1', runtimeFingerprint: 'node24' },
      { identity: generateHybridPqPeerIdentity('carrier-peer-2'), hardwareFingerprint: 'hw-2', runtimeFingerprint: 'node24' },
    ];
    const meshRun = await dispatchEncryptedPeerComputeJob({
      coordinatorIdentity: coord,
      peers,
      plannedJob: { jobId: httpCard.jobId, jobType: httpCard.job.jobType, spec: httpCard.job.spec },
      wasmArtifact: cardArtifact,
      executeOnPeer: async () => {
        const offline = verifyCardOffline(httpCard);
        return {
          valid: offline.valid,
          verdictStatus: offline.verdictStatus,
          cardSha256: cardArtifact.sha256,
        };
      },
    });

    assert.equal(meshRun.quorumReport.accepted, true);
    assert.equal(meshRun.replicas[0].output.valid, true);
    assert.equal(meshRun.replicas[0].output.verdictStatus, httpCard.verifierVerdict.status);
    assert.equal(
      meshRun.replicas[0].output.cardSha256,
      pinnedCheck.statement.subject[0].digest.sha256,
    );
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});

test('PyTorch H0 CLI: --smoke --json and --inspect distinguish Tier S ready vs Tier W only checkpoints', () => {
  const cliPath = path.join(__dirname, '..', 'bin', 'handoff_drill.py');

  // 1. --smoke --json
  const smokeOut = JSON.parse(execFileSync('python3', [cliPath, '--smoke', '--json'], { encoding: 'utf8', timeout: 15000 }));
  assert.equal(smokeOut.status, 'passed');
  assert.equal(smokeOut.matchedContinuationSteps, 3);
  assert.equal(smokeOut.negativeControls.length, 5);

  // 2. --inspect on a real full checkpoint vs weights-only checkpoint
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'h0-cli-test-'));
  try {
    const fullPath = path.join(tmpDir, 'full.pt');
    const weightsPath = path.join(tmpDir, 'weights.pt');
    execFileSync('python3', ['-c', `
import sys, torch
sys.path.insert(0, ${JSON.stringify(path.join(__dirname, '..', 'fixtures'))})
import h0_resume_smoke as s
lane = s.create()
s.update(lane, 0)
open(${JSON.stringify(fullPath)}, 'wb').write(s.checkpoint(lane, 1))
torch.save(lane[0].state_dict(), ${JSON.stringify(weightsPath)})
`]);

    const fullInspect = JSON.parse(execFileSync('python3', [cliPath, '--inspect', fullPath, '--json'], { encoding: 'utf8' }));
    assert.equal(fullInspect.tierWReady, true);
    assert.equal(fullInspect.tierSReady, true);
    assert.equal(fullInspect.tierSBlockers.length, 0);
    assert.ok(fullInspect.identicalPayloadGroups.some((g) => g.includes('shared') && g.includes('twin')));

    const weightsInspect = JSON.parse(execFileSync('python3', [cliPath, '--inspect', weightsPath, '--json'], { encoding: 'utf8' }));
    assert.equal(weightsInspect.tierWReady, true);
    assert.equal(weightsInspect.tierSReady, false);
    assert.ok(weightsInspect.tierSBlockers.includes('missing_optimizer_state'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
