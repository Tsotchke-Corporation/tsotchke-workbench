# Tsotchke Workbench (`Same Circuit?`) & `QIP-01` / `Q-Veil`

[![CI](https://github.com/Tsotchke-Corporation/tsotchke-workbench/actions/workflows/ci.yml/badge.svg)](https://github.com/Tsotchke-Corporation/tsotchke-workbench/actions/workflows/ci.yml)

**Live App (Zero Wallet · Zero Login):** [https://workbench.tsotchke.net](https://workbench.tsotchke.net)

Run, check, fork, and independently verify bounded quantum circuit equivalence (`Q0–Q2`), PyTorch training checkpoint handoffs (`H0`), exact-byte `DSSE` + `in-toto` v1 provenance envelopes, and client-side WebAssembly post-quantum `Q-Veil` encrypted channels—completely offline, without trusting our server.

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
Served directly from `/wasm/` with `Content-Type: application/wasm` and `wasm-unsafe-eval` CSP:
- `public/wasm/eshkol_qgt_ad.wasm` (361 KB) — Eshkol v1.4.0 forward-mode dual AD for `Q2` QGT verification.
- `public/wasm/eshkol_quantum_witness.wasm` (345 KB) — Eshkol v1.4.0 `Q0` + `Q1` witness verifier.
- `public/wasm/eshkol_qveil_puc_verify.wasm` (354 KB) — Eshkol Proof-of-Useful-Compute (`PUC`) verifier backing `/api/qveil/puc/verify`.
- `public/wasm/eshkol_qveil_auth_stream.wasm` (415 KB), `eshkol_qveil_agent_auth.wasm` (377 KB), `eshkol_qveil_policy.wasm` (322 KB), `eshkol_cptp_channel.wasm` (337 KB), `eshkol_routing_oracle.wasm` (325 KB), `eshkol_circuit_optimizer.wasm` (301 KB) — compiled Eshkol policy, stream-auth, channel, routing, and circuit-optimization engines.
- `public/wasm/moonlab_pqc.wasm` (**101 KB**) — Moonlab C **FIPS-203 `ML-KEM-1024`** + **FIPS-204 `ML-DSA-87`** + **FIPS-202 `SHA3-256`** verified bit-for-bit against Go (`github.com/cloudflare/circl`).

### 4. `QIP-01` & `Q-Veil` (`v1.6.7`) Post-Quantum VPN, Whisper & Broadcast Stack
- **Wire Spec:** [`docs/QIP-01.md`](docs/QIP-01.md) (mutual ephemeral `X25519 + ML-KEM-1024 + HQC-256`, dual `Ed25519 + ML-DSA-87`, SPQR epoch ratchet, optional ETSI GS QKD 014 combiner slot, 3 fail-closed overlay lanes).
- **Whisper v3 Post-Quantum Messenger (`v1.6.7`):** Persistent encrypted local identity and ratchet store (`0600`), zero-knowledge relay fallback, multi-device sync, and native desktop/mobile shells for macOS (`.app`), Linux (`.deb` + GTK3/WebKit2GTK), Windows (Inno Setup), and unified Android APK.
- **1:N Broadcast & Cross-Browser Media:** Host-pinned 1:N encrypted Broadcast rooms with Reed-Solomon FEC, iOS Safari `ManagedMediaSource` live playback, and a dedicated Safari OPFS Web Worker (`public/qveil_opfs_worker.js`) for large encrypted transfers.
- **HTTP/3 WebTransport UFT v2:** Rotating 13-day WebTransport certificates with fail-closed SHA-256 `serverCertificateHashes` pinning and multiplexed UFT v2 streams/datagrams.
- **Signed PQ-MLS & SFrame Anti-Replay:** Dual-signed (`ML-DSA-87 + Ed25519`) PQ-MLS group commits/welcomes with explicit `epochSecrets` zeroization and 1024-bit sliding SFrame anti-replay windows in both Go and browser JS.
- **Proof-of-Useful-Compute (`PUC`) & L1 Bridge:** Real compiled Eshkol WASM (`eshkol_qveil_puc_verify.wasm`) paired with post-quantum `/api/qveil/puc/verify` verification, write-ahead-log anti-replay, and a canonical L1 settlement bridge.
- **Live 2-Device Browser Room:** Open [https://workbench.tsotchke.net](https://workbench.tsotchke.net) on two devices/tabs, enter the same room code, and connect as **Initiator** and **Responder** over the zero-knowledge opaque relay (`/api/qveil/relay` & `/poll`).
- **Standalone Multi-Process Daemon:** `node bin/qip01_node.js --role relay|provider --port 0`
- **Deterministic Wire Test Vectors & Go Interop:** `vectors/qip01_test_vectors.json` + `interop/go/qip01_vectors_test.go`
- **Formal Security Proofs:**
  - `formal/qip01_qveil.pv` — INRIA **ProVerif 2.05** Applied Pi-Calculus secrecy & mutual authentication proof.
  - `formal/qip01_qveil_z3_proof.smt2` — **Z3** SMT-LIB2 proofs (5/5 `unsat` theorems).

---

## Honest Scope & Limits
- **Bounded simulation:** `Q0` (≤4 qubits, ≤200 ops), `Q1` (3-qubit GHZ/Bell witnesses), `Q2` (analytic QGT), `H0` (CPU PyTorch fixture). No QPU hardware or quantum advantage claim.
- **Cryptographic disclosures:** `QIP-01`/`Q-Veil` over IP/TCP/WebRTC provides computational post-quantum security (not optical QKD and not FIPS 140-3 CMVP certified). Signatures authenticate bytes under pinned keys; timestamps attest existence only—never mathematical correctness.

## License
MIT
