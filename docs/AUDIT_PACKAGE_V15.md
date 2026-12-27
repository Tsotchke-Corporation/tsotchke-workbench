# Q-Veil VPN v1.5.0 & Tsotchke PQC Stack — External Security Audit Package

**Release Tag:** `v1.5.0`
**Repositories in Scope:**
1. `Tsotchke-Corporation/tsotchke-workbench` (Q-Veil VPN `QIP-01`, `qveild`, `qveil-issuer`, `qveil-ui`, `qveil-zk-proxy`, `qveil-killswitch`, Android `QVeilVPN`)
2. `Tsotchke-Corporation/pq-tsotchke-net` (`pq.tsotchke.net` Treasury Proof-of-Reserves, PQ-Aegis WOTS+ Vault UI, Solana tx builders)
3. `Tsotchke-Corporation/QuantumFluxSolana` (`pq_aegis` `3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu` & `tsotchke_compute_stake` `3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP`)

---

## 1. One-Command Reproducible Build & Formal Verification

```bash
cd tsotchke-workbench
bash scripts/verify_reproducible_builds.sh
```

This verifies:
1. **Pinned `moonlab_pqc.wasm` integrity:** `SHA-256 = 65f31e2f6ae020c3c0e9e4df93214f38bf12afe556e9e6a148a43eb502f1c2f8`
2. **Full Go race-detector suite:** `go test -race ./...` across `interop/go`, `interop/go/qveil`, and `interop/go/mobile`
3. **Deterministic zero-CGO builds:** `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid="` matching `SHA256SUMS.txt` on GitHub Release `v1.5.0`
4. **Formal Verification Artifacts:**
   - Z3 SMT proofs (`formal/qip01_proof.smt2`): Theorems `1A` (PQ secrecy if X25519 broken), `1B` (classical fallback if ML-KEM broken), `2` (forward secrecy under static key compromise), `3` (SPQR post-compromise security), `4` (2-hop single-relay isolation) — all proved `unsat`.
   - ProVerif symbolic model (`formal/qip01_qveil.pv`).

### `moonlab_pqc.wasm` Source Provenance (Auditor NDA / Rebuild)
- Public WASM export shim: `verifiers/moonlab_pqc_wasm_shim.c` (explicitly passes all entropy seeds from Go `crypto/rand` / WebCrypto; zero internal RNG).
- Underlying C cryptographic primitives (`mlkem/mlkem.h`, `pqc/hqc_spec.h`, `pqc/slhdsa_spec.h`, `sha3/sha3.h`) are maintained in Tsotchke Corporation's sterile scientific Moonlab repository and are provided to external audit firms under standard audit NDA with the exact Clang/WASM deterministic rebuild recipe to reproduce `65f31e2f…` bit-for-bit.

---

## 2. Cryptographic & Protocol Invariants Under Audit

| Component | Invariant | Implementation |
|---|---|---|
| **QIP-01 Triple-Hybrid Handshake** | `X25519 + HQC-256 + ML-KEM-1024` KEMs + `Ed25519 + SLH-DSA-SHAKE-128f + ML-DSA-87` auth | `interop/go/qveil/crypto.go`, `hybrid_kem.go` |
| **Pure Non-Lattice Mode** | `QIP-01/PURE-NON-LATTICE-HQC256-SLHDSA-V1` (zero lattice assumptions; wire-size equalized) | `interop/go/qveil/crypto.go`, `pure_non_lattice_test.go` |
| **RFC 9474 Blind Access Passes** | `RSABSSA-SHA384-PSS-Randomized` unlinkable passes; rolling 12-month epoch keys; atomic SHA3-256 nullifier WAL/Postgres | `interop/go/qveil/voucher.go`, `keystore.go`, `issuer_http.go` |
| **P2P Overlay Mesh** | Blind-pass membership (`VerifySignatureOnly`); middle-relay only (`ErrClearnetExitForbidden`) | `interop/go/qveil/overlay_node.go`, `docs/QVEIL_P2P_OVERLAY_MESH.md` |
| **Layer-3 TUN & Fail-Closed IPv6** | Zero-CGO RFC 793 IPv4/TCP NAT; IPv6 dropped fail-closed on both client TUN and exit relay | `interop/go/qveil/l3_client_tun.go`, `l3_nat.go`, `l3_tcp_stack.go` |
| **OS Kill-Switch Helper** | Strict `net.ParseIP` validation; minimal privileged Unix-socket daemon (`0660`) | `interop/go/qveil/killswitch_apply.go`, `cmd/qveil-killswitch/main.go` |
| **Treasury Proof-of-Reserves** | Live fail-closed `ProtocolConfig` pinning, BPFLoaderUpgradeable `authority_change_log`, SHA3-256 attestation digest, per-signer nonce replay guard | `pq-tsotchke-net/server.js` (`/api/treasury/status`) |

---

## 3. Native Go Fuzzing Suite

Run all untrusted-input fuzz targets:
```bash
cd interop/go/qveil
go test -fuzz='^FuzzLengthPrefixedPacketConnRead$' -fuzztime=60s .
go test -fuzz='^FuzzOpenVoucherVault$' -fuzztime=60s .
go test -fuzz='^FuzzBuildKillSwitchPlan$' -fuzztime=60s .
go test -fuzz='^FuzzL3PacketParsersAndChecksums$' -fuzztime=60s .
```

---

## 4. Solana Program Authority Hardening Checklist

Once the 7-day dogfood lock (`GQp2wYqQxFoz4XxFHwUa52QVNqPjFsG27a5oCSXCemav`, `unlockTs = 1798358847`) completes live unstake verification:

```bash
# Option A: Transfer upgrade authority to Squads v4 Multisig (3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc)
solana program set-upgrade-authority 3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP \
  --new-upgrade-authority 3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc --url mainnet-beta

# Option B: Permanently freeze upgrade authority (irreversible)
solana program set-upgrade-authority 3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP --final --url mainnet-beta
```

Live verification of immutability / multisig authority is automatically reflected in `GET https://pq.tsotchke.net/api/treasury/status` (`checks.programAuthorities.computeStake.status = "IMMUTABLE_FROZEN"`).

---

## 5. Bug Bounty & Responsible Disclosure
See [`docs/SECURITY_BUG_BOUNTY.md`](./SECURITY_BUG_BOUNTY.md) (up to $25,000 USD / `$TSOTCHKE` for critical cryptographic or deanonymization findings).


---

## Wave 21–28 Deep Adversarial Audit & Hardening Addendum (2026-12-27)

### Cryptographic Parameter Precision
- **KEM:** X25519 (classical) + **HQC-256** (NIST Round-4 code-based, **Category 5**, zero-lattice) + **ML-KEM-1024** (FIPS-203 lattice, **Category 5**).
- **Signatures:** Ed25519 (classical) + **SLH-DSA-SHA2-128f** (FIPS-205 pure hash-based, **Category 1**, zero-lattice) + **ML-DSA-87** (FIPS-204 lattice, **Category 5**).
- **Pin Binding (C1):** `PublicIdentity.Validate()` recomputes `SHA3-256("qveil-id:" || role || edPub || slhPub || dsaPub)` inside both `DualVerify` and `SLHVerify` — mathematically eliminating forged `IDHex` pin spoofing (proved in Z3 Theorem 7).
- **Per-Hop Unlinkability (C2):** 2-hop and 3-hop circuits sample independent ephemeral client identities per hop (proved in Z3 Theorem 8).

### Transport, Billing, On-Chain Privacy & OS Hardening Summary
- **Zero Silent Stream Corruption & Protocol v2 Flow Control (C4, C5, Wave 26):** Mutex-serialized `asyncStreamWriter` (zero send-on-closed-channel panics, zero silent drops, paused banner-first ordering) + `StreamCreditWindow` (`MsgStreamWindow = 0x15`, 512 KiB initial window, 64 KiB replenish) across both TCP & QUIC; 3-hop `[4096, 4050, 4008]` nested cell alignment (1 outer cell = 4,134 wire bytes).
- **On-Chain Payment Privacy (Wave 23A–B, Layer 4):** One-time deterministic Solana stealth deposit addresses (`POST /v1/billing/stealth-invoice` + off-chain `stealthclaim:` SHA-256 preimage), anti-clustering multi-input sweeper (`MinBatchSize >= 3`, fresh change-hop, rotated fee payers, Poisson delay), crash-safe stealth invoice JSONL journal, zero-IP tunneled claiming (`MintVouchersViaTunnel`), and PUC L1 Post-Quantum Shielded Note Pool (`PQShieldedPool` with mandatory block maturity).
- **Economic & OS Lockdown (C3, C6, C7, C8, C9, C10):** Transactional `EntitlementLedger` (remaining quota + `Idempotency-Key` retry), encrypted `DurableVoucherWallet` (`/api/wallet/*`), offline oracle fail-closed tier guard, unified RSA+PQ canonical receipt key, challenge-only PoW receipt key, hardened macOS/Linux/Windows kill-switch, fail-closed Android IPv4+IPv6 TUN, iOS IPv6 + `includeAllNetworks`, and `-require-voucher` + `-nullifier-wal` paid Guard admission in `qveild`.
