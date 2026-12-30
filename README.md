# Tsotchke Workbench (`Same Circuit?`) & `QIP-01` / `Q-Veil`

[![CI](https://github.com/Tsotchke-Corporation/tsotchke-workbench/actions/workflows/ci.yml/badge.svg)](https://github.com/Tsotchke-Corporation/tsotchke-workbench/actions/workflows/ci.yml)

**Live App (Zero Wallet · Zero Login):** [https://workbench.tsotchke.net](https://workbench.tsotchke.net)

Run, check, fork, and independently verify bounded quantum circuit equivalence (Q0–Q2 via `src/quantum_preflight.js`, `src/ghz_witness.js`, `src/qgt_witness.js`), PyTorch training checkpoint handoffs (H0 via `src/model_handoff.js` and `bin/handoff_drill.py`), exact-byte DSSE + in-toto v1 provenance envelopes (`src/dsse_intoto.js`), and client-side WebAssembly post-quantum Q-Veil encrypted channels (`src/qip01_protocol.js`, `src/qip01_router.js`)—completely offline, without trusting our server.

---

## Quickstarts (Zero `npm install` Required)

### 1. Offline-Verifiable Quantum Preflight (`Q0–Q2`)
```bash
git clone https://github.com/Tsotchke-Corporation/tsotchke-workbench.git
cd tsotchke-workbench

# Run a circuit comparison and verify the resulting Runnable Card 100% offline
node bin/cli.js run z_vs_identity card.json
node bin/cli.js verify card.json

# Export and verify an exact-byte DSSE + in-toto v1 statement
node bin/cli.js export-intoto card.json card.dsse.json
node bin/cli.js verify-intoto card.dsse.json card.json
```

### 2. PyTorch `H0` Model Handoff Drill (CPU CI Gate, <2 s)
Catches weights-only export traps, split tied parameters, silent PyTorch positional optimizer-group order swaps, and stale data cursors:
```bash
# Built-in 3-step + 5-negative-control CPU smoke fixture
python3 bin/handoff_drill.py --smoke --json

# Inspect your own PyTorch checkpoint for Tier W / Tier S readiness
python3 bin/handoff_drill.py --inspect path/to/checkpoint.pt --json
```

### 3. Client-Side Compiled WebAssembly Engines
Served directly from the static WASM mount in `server.js` with `Content-Type: application/wasm` and wasm-unsafe-eval CSP, loaded via `public/eshkol_wasm_runner.js` and `public/moonlab_pqc_wasm.js`, and verified by `test/eshkol_wasm.test.js`, `test/moonlab_pqc_wasm.test.js`, and `tests/wave122_puc_verify_wasm.test.mjs`:

| Engine Binary (under `public/wasm`) | Size (KB) | Source & Role |
| :--- | ---: | :--- |
| eshkol_qgt_ad.wasm | 361 | Eshkol 1.4.0 forward-mode dual AD for Q2 QGT verification (`verifiers/eshkol_qgt_wasm.esk`) |
| eshkol_quantum_witness.wasm | 345 | Eshkol 1.4.0 Q0 + Q1 witness verifier (`verifiers/eshkol_quantum_witness.esk`) |
| eshkol_qveil_puc_verify.wasm | 354 | Eshkol Proof-of-Useful-Compute (PUC) verifier (`eshkol/qveil_puc_verify.esk`) backing the PUC verify route in `server.js` |
| eshkol_qveil_auth_stream.wasm | 415 | Compiled Eshkol stream-auth policy engine (`eshkol/qveil_auth_stream.esk`) |
| eshkol_qveil_agent_auth.wasm | 377 | Compiled Eshkol agent-auth policy engine (`eshkol/qveil_agent_auth.esk`) |
| eshkol_qveil_policy.wasm | 322 | Compiled Eshkol Q-Veil policy engine (`verifiers/eshkol_qveil_policy.esk`) |
| eshkol_cptp_channel.wasm | 337 | Compiled Eshkol CPTP channel engine (`verifiers/eshkol_cptp_channel.esk`) |
| eshkol_routing_oracle.wasm | 325 | Compiled Eshkol routing oracle (`verifiers/eshkol_routing_oracle.esk`) |
| eshkol_circuit_optimizer.wasm | 301 | Compiled Eshkol circuit optimizer (`verifiers/eshkol_circuit_optimizer.esk`) |
| moonlab_pqc.wasm | 101 | Moonlab C FIPS-203 ML-KEM-1024, FIPS-204 ML-DSA-87, NIST IR 8545 HQC-256, and FIPS-202 SHA3-256 (`verifiers/moonlab_pqc_wasm_shim.c`), verified bit-for-bit against Go (`interop/go/go.mod`) |

### 4. `QIP-01` & `Q-Veil` (`v1.6.8`) Post-Quantum VPN, Whisper & Broadcast Stack
- **Wire Spec:** [`docs/QIP-01.md`](docs/QIP-01.md) and [`docs/draft-tsotchke-qip01-00.md`](docs/draft-tsotchke-qip01-00.md) (mutual ephemeral X25519 + ML-KEM-1024 + HQC-256, dual Ed25519 + SLH-DSA + ML-DSA-87, SPQR epoch ratchet in `interop/go/qveil/crypto.go`, optional ETSI GS QKD 014 combiner slot, 3 fail-closed overlay lanes in `src/qip01_router.js`).
- **Whisper v3 Post-Quantum Messenger (v1.6.8):** Persistent encrypted local identity and ratchet store (`interop/go/qveil/whisper_store.go`, `interop/go/qveil/whisper_service.go`), zero-knowledge relay fallback, multi-device sync (`interop/go/qveil/whisper_sync.go`), and native desktop/mobile shells for macOS (`apps/desktop/macos/QVeilWhisperMacApp.swift`), Linux (`apps/desktop/linux/build-whisper-deb.sh`, `apps/desktop/linux/qveil-whisper-gtk.c`), Windows (`apps/desktop/windows/qveil-setup.iss`), and unified Android APK (`apps/android/QVeilVPN/app/src/main/java/net/tsotchke/qveil/QVeilVpnService.kt`).
- **1:N Broadcast & Cross-Browser Media:** Host-pinned 1:N encrypted Broadcast rooms with Reed-Solomon FEC (`test/wave109_webcodecs_fec.test.js`, `tests/wave121_broadcast_safari_fec.test.mjs`), iOS Safari ManagedMediaSource live playback, and a dedicated Safari OPFS Web Worker (`public/qveil_opfs_worker.js`) for large encrypted transfers.
- **HTTP/3 WebTransport UFT v2:** Rotating 13-day WebTransport certificates with fail-closed SHA-256 certificate-hash pinning and multiplexed UFT v2 streams/datagrams (`interop/go/qveil/uft_webtransport.go`, `interop/go/qveil/uft_v2.go`, `tests/wave124_webtransport_browser_discovery.test.mjs`).
- **Signed PQ-MLS & SFrame Anti-Replay:** Dual-signed (ML-DSA-87 + Ed25519) PQ-MLS group commits/welcomes with explicit epoch-secret zeroization (`interop/go/qveil/pq_mls.go`) and 1024-bit sliding SFrame anti-replay windows in both Go (`interop/go/qveil/wave122_pqmls_sframe_test.go`) and browser JS (`public/qveil_sframe.js`, `tests/wave122_sframe_replay.test.mjs`).
- **Proof-of-Useful-Compute (PUC) & L1 Bridge:** Real compiled Eshkol WASM (`eshkol/qveil_puc_verify.esk`) paired with post-quantum PUC verification in `server.js`, write-ahead-log anti-replay (`createPucNonceWAL`), and a canonical L1 settlement bridge (`interop/go/qveil/puc_l1_anchor_bridge.go`).
- **Live 2-Device Browser Room:** Open [https://workbench.tsotchke.net](https://workbench.tsotchke.net) on two devices/tabs, enter the same room code, and connect as **Initiator** and **Responder** over the zero-knowledge opaque relay implemented in `server.js`.
- **Standalone Multi-Process Daemon:** Run `node bin/qip01_node.js --role relay --port 0` (implemented in `bin/qip01_node.js` and `src/qip01_wire_daemon.js`).
- **Deterministic Wire Test Vectors & Go Interop:** Generated by `scripts/generate_qip01_vectors.js` and verified by `test/qip01_vectors_and_relay.test.js` + `interop/go/qip01_vectors_test.go`.
- **Formal Security Proofs:**
  - `formal/qip01_qveil.pv` — INRIA **ProVerif 2.05** Applied Pi-Calculus secrecy & mutual authentication proof.
  - `formal/qip01_qveil_z3_proof.smt2` — **Z3** SMT-LIB2 proofs (16/16 unsat theorems covering Theorems 1A–12C, verified by `test/formal_z3.test.js`).

---

## Documentation & Specifications

- **Security Policy & Vulnerability Reporting:** [`SECURITY.md`](SECURITY.md)
- **Security Knowledgebase, Audit Readiness & Rust C-ABI Reference:** [`docs/SECURITY_KNOWLEDGEBASE.md`](docs/SECURITY_KNOWLEDGEBASE.md)
- **QIP-01 Protocol Specification:** [`docs/QIP-01.md`](docs/QIP-01.md)
- **QIP-01 Internet-Draft (Zero-Lattice-SPOF & Mixnet):** [`docs/draft-tsotchke-qip01-00.md`](docs/draft-tsotchke-qip01-00.md)
- **P2P Overlay Mesh Specification:** [`docs/QVEIL_P2P_OVERLAY_MESH.md`](docs/QVEIL_P2P_OVERLAY_MESH.md)
- **Institutional Security & Reproducible-Build Audit Packet:** [`docs/SECURITY_AUDIT_PACKET.md`](docs/SECURITY_AUDIT_PACKET.md)
- **Historical v1.5.0 External Security Audit Package:** [`docs/AUDIT_PACKAGE_V15.md`](docs/AUDIT_PACKAGE_V15.md)
- **Public Security Bug Bounty:** [`docs/SECURITY_BUG_BOUNTY.md`](docs/SECURITY_BUG_BOUNTY.md)
- **Docker & Self-Hosted Packaging Guide:** [`deploy/docker/README.md`](deploy/docker/README.md)
- **SDK Packages:** [`sdk/qveil-sdk/README.md`](sdk/qveil-sdk/README.md), [`sdk/qveil-ai-js/README.md`](sdk/qveil-ai-js/README.md), [`sdk/qveil-ai-python/README.md`](sdk/qveil-ai-python/README.md), [`sdk/pq-agent-guard/README.md`](sdk/pq-agent-guard/README.md)

---

## Honest Scope & Limits
- **Bounded simulation (`src/quantum_preflight.js`, `src/ghz_witness.js`, `src/qgt_witness.js`, `src/model_handoff.js`):** Q0 (≤4 qubits, ≤200 ops), Q1 (3-qubit GHZ/Bell witnesses), Q2 (analytic QGT), and H0 (CPU PyTorch fixture). No QPU hardware or quantum advantage claim.
- **Cryptographic disclosures (`docs/QIP-01.md`, `SECURITY.md`):** QIP-01/Q-Veil over IP/TCP/WebRTC provides computational post-quantum security (not optical QKD and not FIPS 140-3 CMVP certified). Signatures authenticate bytes under pinned keys; timestamps attest existence only—never mathematical correctness.

## Contribution & Security Policy
- This repository is published for transparency, independent security auditing, and reproducible builds, and does not accept external pull requests.
- Automated dependency updates are monitored strictly as an internal advisory radar and are never merged directly.
- For vulnerability disclosures and security inquiries, please see [`SECURITY.md`](SECURITY.md).

## License
MIT
