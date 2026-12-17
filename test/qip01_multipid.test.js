'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { getPqc, generateWireIdentity, sendMultiPidPqShellRpc, SHELL_CELL_BYTES } = require('../src/qip01_wire_daemon');
const { verifyCardOffline } = require('../src/card');

function spawnQip01Node(role) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path.join(__dirname, '..', 'bin', 'qip01_node.js'), '--role', role, '--port', '0'], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stderr = '';
    child.stderr.on('data', (d) => { stderr += d.toString(); });
    child.stdout.once('data', (d) => {
      try {
        const info = JSON.parse(d.toString().trim().split('\n')[0]);
        resolve({ child, info });
      } catch (err) {
        child.kill('SIGTERM');
        reject(new Error(`Failed to parse qip01_node ready line: ${err.message} (stderr=${stderr})`));
      }
    });
    child.once('error', reject);
  });
}

test('QIP-01 True Multi-PID Zero-Shared-Memory E2E: 3 Separate OS Processes (Guard -> Exit-Overlay -> Provider) + Uniform 16KB PQ-Shell', async () => {
  const [guardProc, exitProc, providerProc] = await Promise.all([
    spawnQip01Node('relay'),
    spawnQip01Node('relay'),
    spawnQip01Node('provider'),
  ]);

  try {
    // Prove all 4 processes (test client + guard + exit + provider) have completely distinct OS PIDs!
    const pids = new Set([process.pid, guardProc.info.pid, exitProc.info.pid, providerProc.info.pid]);
    assert.equal(pids.size, 4, 'Expected 4 distinct OS PIDs (zero shared memory)');

    const pqc = await getPqc();
    const clientIdentity = await generateWireIdentity(pqc, 'ephemeral_client');

    const res = await sendMultiPidPqShellRpc({
      clientIdentity,
      guardAddr: { host: guardProc.info.host, port: guardProc.info.port },
      exitAddr: { host: exitProc.info.host, port: exitProc.info.port },
      destAddr: { host: providerProc.info.host, port: providerProc.info.port },
      payload: {
        jobInput: {
          jobType: 'quantum_preflight/v1',
          title: 'Multi-PID PQ-Shell Verifiable Compute Job',
          spec: {
            equivalenceMode: 'standalone_global_phase',
            tolerance: 1e-6,
            referenceCircuit: { numQubits: 1, ops: [{ gate: 'H', qubits: [0] }, { gate: 'H', qubits: [0] }] },
            candidateCircuit: { numQubits: 1, ops: [{ gate: 'I', qubits: [0] }] },
          },
        },
      },
    });

    // 1. Uniform constant-size PQ-Shell padding verified (16,384 B plaintext + 16 B GCM tag = 16,400 B)
    assert.equal(res.innerShellCiphertextBytes, SHELL_CELL_BYTES + 16);

    // 2. Job genuinely executed inside the isolated Provider OS PID!
    assert.equal(res.result.providerPid, providerProc.info.pid);
    assert.notEqual(res.result.providerPid, process.pid);

    // 3. Returned Runnable Card passes 100% offline verification + exact Clifford Tableau!
    const offline = verifyCardOffline(res.result.card);
    assert.equal(offline.valid, true);
    assert.equal(res.result.card.verifierVerdict.status, 'accepted');

    console.log(
      `[MEASURED 4-PID ZERO-SHARED-MEMORY PQ-SHELL] 3 over-the-wire ML-KEM-1024+ML-DSA-87 handshakes + 16,400B padded 2-hop PQ-Shell + remote execution + offline verify: ${res.elapsedMs}ms`,
    );
  } finally {
    guardProc.child.kill('SIGTERM');
    exitProc.child.kill('SIGTERM');
    providerProc.child.kill('SIGTERM');
  }
});
