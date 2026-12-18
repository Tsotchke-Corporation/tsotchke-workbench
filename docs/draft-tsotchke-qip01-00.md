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

This specification defines **QIP-01 (Q-Veil)**, a post-quantum, metadata-resistant transport, anonymous overlay, and unlinkable access-voucher protocol. QIP-01 eliminates single-family cryptographic failure modes (**Zero-Lattice-SPOF**) by combining **Code-Based (HQC-256)**, **Hash-Based (SLH-DSA)**, **Lattice-Based (ML-KEM-1024, ML-DSA-87)**, and **Classical (X25519, Ed25519)** primitives inside a 3-message mutual ephemeral Noise-XX-style handshake with **SPQR post-compromise epoch ratcheting**, optional **ETSI GS QKD 014** physical quantum key injection, **4096-byte uniform cells with DAITA cover traffic**, **uTLS TLS 1.3 Anti-DPI Stealth**, self-authenticating **`.qveil` Hidden Services**, **PQ-Sphinx 8192-byte Mixnet routing**, and **$m$-of-$n$ Federated RFC 9474 Blind Vouchers**.

---

## 1. Cryptographic Combiner & Zero-Lattice-SPOF Guarantee

A compliant QIP-01 session MUST derive its root traffic secret from **three mathematically independent hardness assumptions** (plus optional physical QKD entropy):

```
IKM = X25519_SS || HQC256_SS || MLKEM1024_SS [|| ETSI_QKD_KEY]
PRK = SHA3-256("QIP01-V1-HYBRID-KEY:" || transcript_hash || IKM)
```

Authentication binds **three independent signature families** over the handshake transcript:

```
DualSig = (Ed25519_Sig, SLH_DSA_SHA2_128f_Sig, ML_DSA_87_Sig)
```

**Security Theorem (Zero-Lattice-SPOF):** Even under an adversary possessing both a Cryptographically Relevant Quantum Computer (breaking X25519 & Ed25519) AND a future algebraic break of Module-LWE/Module-SIS lattices (breaking ML-KEM-1024 & ML-DSA-87), confidentiality holds under Code-Based **HQC-256 (NIST IR 8545, 256-bit security)** and authentication holds under Hash-Based **SLH-DSA (FIPS-205)**.

---

## 2. Wire Framing & Side-Channel Immunity

1. **Uniform Padded Cells:** All tunnel frames are padded to exact **4096-byte** cells (`MsgCell`) with ChaCha20-Poly1305 AEAD and monotonic 64-bit sequence numbers (zero nonce reuse, strict replay rejection).
2. **DAITA Constant-Rate Cover Traffic:** Clients and relays emit indistinguishable dummy cells on a configurable cadence so `d(wire_bytes)/d(payload_bytes) == 0` and `d(tx_rate)/d(app_burst) == 0`.
3. **Zero-Knowledge LLM SSE Padding:** Streaming inference responses are padded to uniform **256-byte** SSE blocks (`X-QVeil-SSE-Padded: 256`), defeating token-length inference attacks.
4. **SPQR Post-Compromise Ratcheting:** Either peer initiates `MsgRekeyInit` carrying fresh `(X25519, HQC-256, ML-KEM-1024)` ephemeral encapsulations; both peers atomically advance `epoch -> epoch + 1`, erasing prior epoch keys (self-healing forward and backward secrecy).

---

## 3. Anti-DPI Stealth Transport (`uTLS` + Zero-Oracle Decoy)

To resist active-probing state firewalls (GFW, TSPU):
- Outer transport uses **real TLS 1.3 on port 443** with browser-profile **uTLS JA3/JA4 ClientHello mimicry** (`chrome`, `firefox`, `safari`, `ios`, `edge`) and randomized `[512..2048 B]` outer record jitter.
- Authorized clients embed a single-use, 30-second-bucketed `HMAC-SHA3-256` stealth knock inside an ordinary `Cookie: __Host-sid=<nonce>.<bucket>.<mac>` header on an HTTP/1.1 WebSocket Upgrade.
- Any unauthenticated prober, malformed knock, or **replayed captured knock** silently falls back to an authentic `HTTP/1.1 200 OK` decoy website (zero error oracle).

---

## 4. Multi-Hop Anti-Correlation, `.qveil` Hidden Services & PQ-Sphinx Mixnet

1. **2-Hop & 3-Hop Circuits:** Relay selection strictly enforces pairwise distinct `NodeID`, `Jurisdiction` (ISO-3166-1), and `ASN` across `(Guard, Middle, Exit)`.
2. **`.qveil` Hidden Services:** Self-authenticating `<64-hex-id>.qveil` addresses connect outbound-only through a RAM-only `RendezvousServer`; Client and Service Host execute a direct E2E Zero-Lattice-SPOF PQ handshake inside the blind pipe with strict fail-closed pinning of `idHex`.
3. **PQ-Sphinx Mixnet:** Constant **8192-byte** layered `ML-KEM-1024 + X25519` packets with per-hop SHA3-256 replay barriers and cryptographically random exponential Poisson delays `Exp(lambda)` for Global Passive Adversary defense.

---

## 5. Unlinkable Access Vouchers ($m$-of-$n$ Federated RFC 9474)

Access vouchers use **RFC 9474 (`RSABSSA-SHA384-PSS-Randomized`)** blinded locally in the client/browser. To eliminate single-issuer trust, verifiers support **$m$-of-$n$ Federated Vouchers** requiring $M \ge 2$ distinct pinned issuers to blind-sign the same 64-byte `PreparedMessage`. Double-spending is blocked atomically across replicas using opaque 64-hex `SHA3-256` nullifier digests (WAL or PostgreSQL `ON CONFLICT DO NOTHING`) with zero user identity stored.

---

## 6. Formal Verification & Deterministic Test Artifacts

All protocol invariants are continuously verified in CI (`Tsotchke-Corporation/tsotchke-workbench`):
- **Symbolic Security Proof:** `formal/qip01_qveil.pv` (**ProVerif 2.05**)
- **SMT Security & Anti-Correlation Proof:** `formal/qip01_qveil_z3_proof.smt2` (**Z3 5/5 UNSAT**)
- **Compiled Eshkol v1.4.0 LLVM→WASM Verifiers (5 engines):** `eshkol_qgt_ad.wasm`, `eshkol_quantum_witness.wasm`, `eshkol_qveil_policy.wasm`, `eshkol_cptp_channel.wasm`, `eshkol_routing_oracle.wasm`
- **Cross-Language Chaos & Torture Suites:** Go (`-race`), Python (`openai_gateway_v1.py`), Node/Moonlab C→WASM (`test/ttdd_heterogeneous_chaos.test.js`)
