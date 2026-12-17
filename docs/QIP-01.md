# QIP-01: Mutual Ephemeral Hybrid Post-Quantum P2P Session & 3-Lane Overlay Specification

**Status:** Draft Specification v0.1 (`QIP-01/HYBRID-PQ-XX-RATCHET-V1`)  
**Reference Implementation:** `src/qip01_protocol.js`, `src/qip01_router.js`  
**License:** MIT (open, zero-wallet, zero-token wire protocol)

---

## 1. Scope & Honest Cryptographic Boundaries

`QIP-01` specifies a peer-to-peer session and overlay routing layer combining:
1. **Mutual Ephemeral Hybrid Key Exchange:** Classical `X25519` (RFC 7748) + Post-Quantum **FIPS-203 `ML-KEM-1024`** (`1,568 B` public key, `1,568 B` ciphertext).
2. **Scoped Dual Authentication:** Classical `Ed25519` (RFC 8032) + Post-Quantum **FIPS-204 `ML-DSA-87`** (`2,592 B` public key, `4,627 B` signature). Total raw FIPS 203+204 object sizes across one instance of each = **10,355 B** before framing or classical contributions.
3. **SPQR-Style Epoch Ratcheting:** Periodic fresh ephemeral `X25519 + ML-KEM-1024` rekeying for Post-Compromise Security (PCS), with stale-epoch frame rejection.
4. **Optional ETSI GS QKD 014 Key-Combiner Hook:** When two endpoints share a co-located/link-delivered QKD key, it may be mixed into `HKDF-SHA3-256` alongside `X25519` and `ML-KEM-1024`.
5. **Three Fail-Closed Overlay Lanes (Overlay-Only, No Clearnet Exit Nodes):**
   - `Lane 0 (direct)`: 0-hop E2E encrypted session.
   - `Lane 1 (relay_1hop)`: 1-hop opaque-ciphertext relay (relay cannot read E2E payload, but observes endpoints, timing, and volume).
   - `Lane 2 (q_veil_2hop)`: 2-hop nested post-quantum **Q-Veil** routing over distinct Guard and Overlay-Exit relays (uniform `16,400 B` padded cells).

### Explicit Non-Claims (What QIP-01 Does NOT Claim)
- **Not optical QKD over classical IP:** Running `QIP-01` over IP/QUIC/WebRTC provides computational Post-Quantum security, not physical quantum key distribution.
- **Not information-theoretic OTP confidentiality:** Even when an ideal QKD key is mixed into `HKDF-SHA3-256`, encrypting payload bytes with `AES-256-GCM` provides computational AEAD security with defense-in-depth key establishment.
- **Not immune to global passive traffic correlation:** Two-hop Q-Veil routing hides endpoints from individual relays, not from a global adversary performing end-to-end timing correlation.
- **Not formally audited yet:** External cryptographic review and symbolic verification (ProVerif/Tamarin) are required before recommending `QIP-01` for high-risk or life-safety communications.

---

## 2. Scoped Identity Model (No Single Permanent Global Identifier)

Implementations **MUST NOT** reuse one permanent public identifier across unrelated privacy modes. Each identity is bound to a `scopeRole` (`provider`, `relay`, `ephemeral_client`):

```text
scopedIdHex = SHA3-256("qip01-id:" || scopeRole || ":" || ed25519PublicPem || mldsa87PublicPem)
```

---

## 3. Three-Message Mutual Ephemeral Handshake

1. **`Msg 1` (Initiator → Responder):** Fresh ephemeral `X25519` public key, fresh ephemeral `ML-KEM-1024` public key, and 32-byte random `initiatorNonce`.
2. **`Msg 2` (Responder → Initiator):** Fresh ephemeral `X25519` public key, `ML-KEM-1024` ciphertext encapsulated to Initiator's ephemeral `ML-KEM-1024` key, 32-byte `responderNonce`, Responder's `publicIdentity`, and Responder's dual `(Ed25519, ML-DSA-87)` signature over `T12 = SHA3-256(Msg1 || Msg2Body)`.
3. **`Msg 3` (Initiator → Responder):** Initiator's `publicIdentity` and dual `(Ed25519, ML-DSA-87)` signature over `T123 = SHA3-256(T12 || Msg3Body)`.

Both peers derive Epoch 0 directional `AES-256-GCM` keys and 4-byte nonce prefixes from:
```text
ikm = 0x00^32 || X25519_shared || ML-KEM-1024_shared [|| "QKD-ETSI-014-MIX:" || qkdKey]
chainKey_0, i2rKey_0, r2iKey_0, i2rPrefix_0, r2iPrefix_0 = HKDF-SHA3-256(ikm, salt=T123, info=...)
```
Ephemeral `ML-KEM-1024` and `X25519` private keys are discarded upon handshake completion, guaranteeing **Post-Quantum Forward Secrecy**.

---

## 4. Fail-Closed Exposure Policy

If a caller selects `relay_1hop` or `onion_2hop` and the required distinct relays are unavailable, the router **MUST fail closed** and raise an explicit error. Silent downgrade to `direct` delivery is forbidden.
