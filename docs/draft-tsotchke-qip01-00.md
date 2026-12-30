# Internet-Draft: Quantum Internet Protocol 01 (QIP-01 / Q-Veil)
## Zero-Lattice-SPOF Hybrid Post-Quantum Transport, Anti-DPI Stealth, Hidden Services & Unlinkable Billing

```
Network Working Group                                  Tsotchke Corporation
Internet-Draft                                             December 18, 2026
Intended status: Standards Track
Document: draft-tsotchke-qip01-00
```

---

## Abstract

This specification defines **QIP-01 (Q-Veil)**, a post-quantum, metadata-resistant transport, anonymous overlay, and unlinkable access-voucher protocol implemented in `interop/go/qveil/crypto.go` and `src/qip01_protocol.js`. QIP-01 eliminates single-family cryptographic failure modes (**Zero-Lattice-SPOF**) by combining **Code-Based (HQC-256)**, **Hash-Based (SLH-DSA)**, **Lattice-Based (ML-KEM-1024, ML-DSA-87)**, and **Classical (X25519, Ed25519)** primitives inside a 3-message mutual ephemeral Noise-XX-style handshake with **SPQR post-compromise epoch ratcheting**, optional **ETSI GS QKD 014** physical quantum key injection, **4096-byte uniform cells with DAITA cover traffic** (`interop/go/qveil/daita_machine.go`), **uTLS TLS 1.3 Anti-DPI Stealth** (`interop/go/qveil/stealth_transport.go`), self-authenticating **hidden services** (`interop/go/qveil/hidden_service.go`), **PQ-Sphinx Mixnet routing** (`interop/go/qveil/mixnet.go`), and **m-of-n Federated RFC 9474 Blind Vouchers** (`interop/go/qveil/federated_issuer.go`).

---

## 1. Cryptographic Combiner & Zero-Lattice-SPOF Guarantee

A compliant QIP-01 session (`interop/go/qveil/crypto.go`, `interop/go/qveil/hybrid_kem.go`) MUST derive its root traffic secret from **three mathematically independent hardness assumptions** (plus optional physical QKD entropy):

```
IKM = X25519_SS || HQC256_SS || MLKEM1024_SS [|| ETSI_QKD_KEY]
PRK = SHA3-256("QIP01-V1-HYBRID-KEY:" || transcript_hash || IKM)
```

Authentication (`interop/go/qveil/crypto.go`) binds **three independent signature families** over the handshake transcript:

```
DualSig = (Ed25519_Sig, SLH_DSA_SHA2_128f_Sig, ML_DSA_87_Sig)
```

**Security Theorem (Zero-Lattice-SPOF, proved in `formal/qip01_qveil_z3_proof.smt2` Theorem 5):** Even under an adversary possessing both a Cryptographically Relevant Quantum Computer (breaking X25519 & Ed25519) AND a future algebraic break of Module-LWE/Module-SIS lattices (breaking ML-KEM-1024 & ML-DSA-87), confidentiality holds under Code-Based **HQC-256 (NIST IR 8545, 256-bit security)** and authentication holds under Hash-Based **SLH-DSA (FIPS-205)**.

---

## 2. Wire Framing & Side-Channel Immunity

1. **Uniform Padded Cells (`interop/go/qveil/crypto.go`):** All tunnel frames are padded to exact **4096-byte** cells with ChaCha20-Poly1305 AEAD and monotonic 64-bit sequence numbers (zero nonce reuse, strict replay rejection).
2. **DAITA Constant-Rate Cover Traffic (`interop/go/qveil/daita_machine.go`):** Clients and relays emit indistinguishable dummy cells on a configurable cadence so `d(wire_bytes)/d(payload_bytes) == 0` and `d(tx_rate)/d(app_burst) == 0`.
3. **Zero-Knowledge LLM SSE Padding (`interop/go/qveil/zk_inference_proxy.go`):** Streaming inference responses are padded to uniform **256-byte** SSE blocks (`X-QVeil-SSE-Padded: 256`), defeating token-length inference attacks.
4. **SPQR Post-Compromise Ratcheting (`InitiateRekey` in `interop/go/qveil/crypto.go`):** Either peer initiates an in-band SPQR rekey carrying fresh (X25519, HQC-256, ML-KEM-1024) ephemeral encapsulations; both peers atomically advance `epoch = epoch + 1`, erasing prior epoch keys (self-healing forward and backward secrecy).

---

## 3. Anti-DPI Stealth Transport (uTLS + Zero-Oracle Decoy)

To resist active-probing state firewalls (GFW, TSPU), `interop/go/qveil/stealth_transport.go` and `interop/go/qveil/reality_transport.go` implement:
- Outer transport over **real TLS 1.3 on port 443** with browser-profile **uTLS JA3/JA4 ClientHello mimicry** (Chrome, Firefox, Safari, iOS, and Edge profiles) and randomized 512–2048 B outer record jitter.
- Authorized clients embed a single-use, 30-second-bucketed HMAC-SHA3-256 stealth knock inside an ordinary `Cookie: __Host-sid=<nonce>.<bucket>.<mac>` header on an HTTP/1.1 WebSocket Upgrade.
- Any unauthenticated prober, malformed knock, or **replayed captured knock** silently falls back to an authentic `HTTP/1.1 200 OK` decoy website (zero error oracle).

---

## 4. Multi-Hop Anti-Correlation, Hidden Services & PQ-Sphinx Mixnet

1. **2-Hop & 3-Hop Circuits (`SelectTwoHopCircuit` in `interop/go/qveil/directory.go`, `SelectThreeHopCircuit` in `interop/go/qveil/multihop.go`):** Relay selection strictly enforces pairwise distinct relay identity, ISO-3166-1 jurisdiction, and autonomous system number across Guard, Middle, and Exit hops.
2. **Hidden Services (`interop/go/qveil/hidden_service.go`):** Self-authenticating 64-hex .qveil addresses connect outbound-only through a RAM-only rendezvous server; Client and Service Host execute a direct E2E Zero-Lattice-SPOF PQ handshake inside the blind pipe with strict fail-closed identity pinning.
3. **Zero-Lattice-SPOF PQ-Sphinx Mixnet (`interop/go/qveil/mixnet.go`, `interop/go/qveil/mixnet_loopix.go`):** Constant **65536-byte** layered X25519 + HQC-256 + ML-KEM-1024 packets with 30-minute epoch-bound constant-memory SHA3-256 replay barriers and cryptographically random exponential Poisson delays for Global Passive Adversary defense.

---

## 5. Unlinkable Access Vouchers (Zero-RSA PQ Merkle Vouchers & m-of-n Federated RFC 9474)

QIP-01 supports two unlinkable voucher rails:
1. **Zero-RSA Post-Quantum Anonymous Merkle Vouchers (`interop/go/qveil/pq_voucher.go`):** Clients commit locally to `Leaf = SHA3-256("qveil-pq-voucher-leaf-v1:" || epoch || 0x00 || Salt || Nullifier)`; the issuer signs a batch Merkle root (`B >= MinAnonymitySet`, CVE-2012-2459 odd-tail hardened) using **Ed25519 + SLH-DSA + ML-DSA-87**. Zero RSA, 100% quantum-resistant and Zero-Lattice-SPOF.
2. **m-of-n Federated RFC 9474 Blind Vouchers (`interop/go/qveil/federated_issuer.go`):** Requires at least 2 distinct pinned issuers to blind-sign the same 64-byte prepared message (`MintFederatedVoucherLocally`), eliminating single-issuer trust. Double-spending is blocked atomically across replicas using opaque 64-hex SHA3-256 nullifier digests (WAL or PostgreSQL `ON CONFLICT DO NOTHING` in `interop/go/qveil/pg_nullifier_store.go`).

---

## 6. Formal Verification & Deterministic Test Artifacts

All protocol invariants are continuously verified in CI (`.github/workflows/ci.yml`):
- **Symbolic Security Proof:** `formal/qip01_qveil.pv` (**ProVerif 2.05**)
- **SMT Security & Anti-Correlation Proof:** `formal/qip01_qveil_z3_proof.smt2` (**Z3 16/16 UNSAT**, verified by `test/formal_z3.test.js`)
- **Compiled Eshkol 1.4.0 LLVM→WASM Verifiers (9 engines):** Built from `verifiers/eshkol_qgt_wasm.esk`, `verifiers/eshkol_quantum_witness.esk`, `verifiers/eshkol_qveil_policy.esk`, `verifiers/eshkol_cptp_channel.esk`, `verifiers/eshkol_routing_oracle.esk`, `verifiers/eshkol_circuit_optimizer.esk`, `eshkol/qveil_puc_verify.esk`, `eshkol/qveil_auth_stream.esk`, and `eshkol/qveil_agent_auth.esk` (loaded via `public/eshkol_wasm_runner.js`, tested by `test/eshkol_wasm.test.js` and `tests/wave122_puc_verify_wasm.test.mjs`).
- **Cross-Language Chaos & Torture Suites:** Go `-race` (`interop/go/qveil/torture_test.go`, `interop/go/qveil/pathological_chaos_test.go`), Python (`bin/handoff_drill.py`, `deploy/test_multiasn_provisioner.py`), and Node/Moonlab C→WASM (`test/ttdd_heterogeneous_chaos.test.js`, `test/ttdd_nuclear_torture.test.js`).
