# Tsotchke Post-Quantum Stack — Institutional Security & Reproducible-Build Audit Packet

**Initial Date:** 2026-12-20 (updated 2026-12-30 for **v1.6.8** verification alignment)  
**Scope:** Solana Mainnet $TSOTCHKE Compute Stake (program 3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP in [QuantumFluxSolana](https://github.com/Tsotchke-Corporation/QuantumFluxSolana)), PQ-AEGIS Mainnet Vaults (program 3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu), Q-Veil Post-Quantum VPN & Whisper P2P Messenger (`interop/go/qveil/crypto.go`, `interop/go/cmd/qveil-issuer/main.go`, `interop/go/cmd/qveil-whisper/main.go`), and Eshkol 1.4.0 LLVM→WASM formal invariants (`verifiers/eshkol_routing_oracle.esk`, `eshkol/qveil_puc_verify.esk`).

---

## 1. Cryptographic Architecture (Zero-Lattice-SPOF)

Every security-critical layer combines independent post-quantum mathematical families so no single cryptanalytic breakthrough compromises confidentiality or authenticity:

| Layer | Primitives | NIST / IETF Reference |
| :--- | :--- | :--- |
| **Transport & Whisper KEM (Default)** | `X25519 + HQC-256 + ML-KEM-1024` (`interop/go/qveil/crypto.go`, `hybrid_kem.go`) | RFC 7748 + NIST IR 8545 (Code-Based) + FIPS-203 (Lattice) |
| **Transport KEM (Pure Non-Lattice Opt-In)** | `HQC-256` only (`HandshakeInitiatorPureNonLattice` in `interop/go/qveil/crypto.go`) | NIST IR 8545 (100% lattice-free, ECC-free) |
| **Directory, Identity & PreKey Signatures** | `Ed25519 + SLH-DSA + ML-DSA-87` (or `SLH-DSA` only in Pure Non-Lattice mode) | RFC 8032 + FIPS-205 (Hash-Based) + FIPS-204 (Lattice) |
| **Symmetric Framing & Padding** | `XChaCha20-Poly1305` + uniform `4096 B` cells | Exact `d(wire_len)/d(payload_len) == 0` |
| **Anonymous Billing (Standard)** | `RSABSSA-SHA384-PSS-Randomized` | RFC 9474 (client-side blinding; issuer never sees nullifier) |
| **Anonymous Billing (Zero-RSA PQ)** | `SHA3-256` Merkle Commitments + `SLH-DSA + ML-DSA-87` | `/v1/pq-vouchers/mint` & `/v1/pq-vouchers/verify` |
| **On-Chain Solana PQ Vault Recovery** | `Keccak-256` WOTS+ Merkle Tree | `3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu` |

---

## 2. Live Solana Mainnet-Beta Bytecode & Zero-Backdoor Audit

### `tsotchke_compute_stake` (Standalone Non-Custodial Staking Vault)
- **Mainnet Program ID:** 3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP (status endpoint: [https://pq.tsotchke.net/api/treasury/status](https://pq.tsotchke.net/api/treasury/status))
- **Hardened Upgrade Tx:** WwqU2s5LUqZM8thpi2wmPCEYneHpBVvwEDfxhBJiR6aE9cexYwhhMbxBxz7XY8K1hfNcf8g6aKyBPkCfpUzQwf5
- **Live Dogfood Stake Tx (100 $TSOTCHKE, 7-day lock):** DmVGJtRdhwMLE571V6BPH6qkUtQwb5ijBH3P1CwErmZY7E4onycQFHcvhM3HJ7n4pfJgUYBFzhHi6gfNLUruWf5
- **Binary Size:** 66,064 bytes (pure solana-program Rust crate, zero Anchor, zero external crates)
- **Compiled SBF Binary SHA-256:** `SHA-256 = 354afa6cbb8b550d0d212ae1710f5b1e13580dd0a48d63bb9ab8f0cff1792710`
- **Pinned Mainnet $TSOTCHKE Mint:** 4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump (hardcoded in bytecode; verified by `interop/go/qveil/stake_verifier.go`)

**Zero-Backdoor Security Invariants (Verified in [QuantumFluxSolana](https://github.com/Tsotchke-Corporation/QuantumFluxSolana) & `interop/go/qveil/stake_verifier_test.go`):**
1. **Zero Admin Authority:** Only two instructions exist (stake and unstake); there is no admin withdraw, seize, freeze, or config-override instruction.
2. **1-Lamport PDA Griefing DoS Defense:** Initializes any system-program-owned PDA cleanly via deficit lamport transfer, allocate, and assign.
3. **Canonical ATA Enforcement ([QuantumFluxSolana](https://github.com/Tsotchke-Corporation/QuantumFluxSolana), `interop/go/qveil/stake_verifier.go`):** On-chain canonical ATA derivation prevents vault splitting and enforces `delegate == None && close_authority == None && state == Initialized`.
4. **Checks-Effects-Interactions:** The staked amount is debited prior to PDA-signed SPL Token transfer during unstake execution.
5. **Immutable Freeze Procedure:** Once live 7-day unstake verification is complete, permanently freeze upgrade authority via `solana program set-upgrade-authority 3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP --final --url mainnet-beta` and verify at [https://pq.tsotchke.net/api/treasury/status](https://pq.tsotchke.net/api/treasury/status).

---

## 3. Formal Verification Artifacts

| Proof Engine | Artifact | Result |
| :--- | :--- | :--- |
| **ProVerif 2.05** | `formal/qip01_qveil.pv` | Verified secrecy & mutual authentication under Dolev-Yao adversary |
| **Z3 SMT Solver** | `formal/qip01_qveil_z3_proof.smt2` | **16/16 UNSAT** (Theorems 1A–12C, verified by `test/formal_z3.test.js`) |
| **Eshkol 1.4.0 LLVM→WASM (Stake Invariants)** | `pq-tsotchke-net` (`verifiers/eshkol_stake_invariants.esk` in [pq-tsotchke-net](https://github.com/Tsotchke-Corporation/pq-tsotchke-net), `SHA-256 = f608d3165fd916742b0f8643ffba3f3c682272e2e196c0692ce9a7c82608939a`) | **5/5 Dual-Number AD proofs PASS** in browser (`d(admin)/d(stake) == 0`, `d(link)/d(spend) == 0`, lock bounds, voucher math, burn conservation) |
| **Eshkol 1.4.0 Routing Oracle & PUC Verifier** | `verifiers/eshkol_routing_oracle.esk`, `eshkol/qveil_puc_verify.esk`, `public/eshkol_wasm_runner.js` | Proves `d(wire_bytes)/d(payload) == 0`, strict 3-hop anti-correlation, and PUC receipt verification (`test/eshkol_wasm.test.js`, `tests/wave122_puc_verify_wasm.test.mjs`) |

---

## 4. Reproducible Build Instructions

```bash
# 1. Solana Mainnet Compute Stake (.so)
cd tsotchke_compute_stake
cargo test
cargo build-sbf
shasum -a 256 target/deploy/tsotchke_compute_stake.so

# 2. Q-Veil Go Suite (zero-CGO, deterministic -trimpath)
cd interop/go
go test -race ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" ./cmd/qveild
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" ./cmd/qveil-ui
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" ./cmd/qveil-chat
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" ./cmd/qveil-ai-proxy
```
