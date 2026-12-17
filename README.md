# Tsotchke Workbench

> **"Here is what ran. Here is exactly what we checked. Run the check yourself—no wallet, no API key, and no trust in our server required."**

Zero-dependency, offline-verifiable scientific compute cards for **Quantum Preflight (`Q0`)**, **Bell & GHZ3 Observable Witnesses (`Q1`)**, **Quantum Geometric Tensor Gauge/Coordinate Invariance (`Q2`)**, and **ML Model Handoff Drills (`H0`)**—with an independent exact Clifford signed-Pauli tableau checker, a native **Eshkol v1.4.0** compiled automatic-differentiation QGT verifier, a **PUC (`PUC-PQ3-HYBRID-1`)** devnet D1 harness, and a drop-in GitHub Action.

## Quickstart (Zero Wallet, Zero API Key, Zero Network)

```bash
# 1. Inspect supported profiles and limits
node bin/cli.js describe

# 2. Verify a PUC devnet-settled card 100% offline (even with the PUC node stopped!)
node bin/cli.js verify examples/puc_d1_verified_card.json

# 3. Run & fork a Quantum Preflight card locally
node bin/cli.js run global_phase_standalone /tmp/card.json
node bin/cli.js fork /tmp/card.json '{"equivalenceMode":"controlled_context"}'

# 4. Start the zero-wallet interactive 'Same Circuit?' web UI
node server.js
# Open http://localhost:3000

# 5. Run the full verification test suite
npm test
```

## Independent Verifiers (No Shared-Engine Circularity)
- **Exact Clifford Signed-Pauli Tableau (`src/clifford_verifier.js`):** Zero floating-point arithmetic; tracks all `2n` Pauli generator conjugations identically for Clifford `Q0` circuits.
- **Native Eshkol v1.4.0 AD Verifier (`verifiers/eshkol_qgt_ad.esk`):** Compiles via `eshkol-run` using forward-mode automatic differentiation to verify `Q2` QGT coordinate transforms (`Q_uu=1, Q_vv=2.25, Q_uv=-1.5i, Ω_uv=+3`) and pure phase gauge invariance.

## Scope & Honest Disclosures
- `Q0` is bounded to `<=4` qubits, `<=200` ops, closed unitary gate allowlist, explicit little-endian wire order + optional `terminalPermutation`.
- Signatures authenticate bytes under declared key roles; timestamps (RFC 3161 / ML-DSA-87 PQ-TSA) attest evidence existence only—never mathematical correctness.
- PUC devnet records (`puc-devnet-1`, `PUC-PQ3-HYBRID-1`) are test-network settlement receipts with no real funds; PUC validators do not execute or verify quantum circuits.
