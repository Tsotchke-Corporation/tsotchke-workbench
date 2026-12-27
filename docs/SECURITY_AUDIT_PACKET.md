# Tsotchke Post-Quantum Stack — Institutional Security & Reproducible-Build Audit Packet

**Date:** 2026-12-20  
**Scope:** Solana Mainnet `$TSOTCHKE` Compute Stake (`3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP`), PQ-AEGIS Mainnet Vaults (`3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu`), Q-Veil Post-Quantum VPN & Whisper P2P Messenger (`QIP-01`), `qveil-issuer`, and Eshkol v1.4.0 LLVM→WASM Formal Invariants.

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
- **Mainnet Program ID:** `3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP`
- **Hardened Upgrade Tx:** `WwqU2s5LUqZM8thpi2wmPCEYneHpBVvwEDfxhBJiR6aE9cexYwhhMbxBxz7XY8K1hfNcf8g6aKyBPkCfpUzQwf5`
- **Live Dogfood Stake Tx (100 `$TSOTCHKE`, 7-day lock):** `DmVGJtRdhwMLE571V6BPH6qkUtQwb5ijBH3P1CwErmZY7E4onycQFHcvhM3HJ7n4pfJgUYBFzhHi6gfNLUruWf5`
- **Binary Size:** `66,064` bytes (pure `solana-program`, zero Anchor, zero external crates)
- **Compiled `.so` SHA-256:** `354afa6cbb8b550d0d212ae1710f5b1e13580dd0a48d63bb9ab8f0cff1792710`
- **Pinned Mainnet `$TSOTCHKE` Mint:** `4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump` (hardcoded in bytecode)

**Zero-Backdoor Security Invariants (Verified by Unit + Clock-Warp Runtime Tests):**
1. **Zero Admin Authority:** Only two instructions exist (`stake_tsotchke_compute`, `unstake_tsotchke_compute`). There is no admin withdraw, seize, freeze, or config-override instruction.
2. **1-Lamport PDA Griefing DoS Defense:** Initializes any `system_program`-owned PDA cleanly via `transfer` (deficit top-up) + `allocate` + `assign`.
3. **Canonical ATA Enforcement:** On-chain `derive_canonical_ata` prevents vault splitting and enforces `delegate == None && close_authority == None && state == Initialized`.
4. **Checks-Effects-Interactions:** `staked_amount` is debited prior to PDA-signed SPL Token transfer in `unstake_tsotchke_compute`.
5. **Immutable Freeze Ready:** After live 7-day unstake verification on `2026-12-27`, freeze permanently via:
   `solana program set-upgrade-authority 3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP --final --url mainnet-beta`

---

## 3. Formal Verification Artifacts

| Proof Engine | Artifact | Result |
| :--- | :--- | :--- |
| **ProVerif 2.05** | `formal/qip01_qveil.pv` | Verified secrecy & mutual authentication under Dolev-Yao adversary |
| **Z3 SMT Solver** | `formal/qip01_qveil_z3_proof.smt2` | **5/5 UNSAT** (security invariants hold for all states) |
| **Eshkol v1.4.0 LLVM→WASM** | `eshkol_stake_invariants.wasm` (`SHA-256: f608d3165fd916742b0f8643ffba3f3c682272e2e196c0692ce9a7c82608939a`) | **5/5 Dual-Number AD proofs PASS** in browser (`d(admin)/d(stake) == 0`, `d(link)/d(spend) == 0`, lock bounds, voucher math, burn conservation) |
| **Eshkol v1.4.0 Routing Oracle** | `public/wasm/eshkol_routing_oracle.wasm` | Proves `d(wire_bytes)/d(payload) == 0` & strict 3-hop anti-correlation |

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
