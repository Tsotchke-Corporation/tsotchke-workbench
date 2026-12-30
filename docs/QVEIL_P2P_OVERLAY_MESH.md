# Q-Veil P2P Overlay Mesh — Client-as-Overlay-Node Specification

**Status:** Reference Implementation Live (`interop/go/qveil/overlay_node.go`)  
**Goal:** Combine decentralized P2P network distribution (clients acting as opt-in overlay middle relays & PUC compute peers) with **RFC 9474 blind-signed membership passes** for zero-identity Sybil resistance — **without** exposing home users to clearnet exit liability.

---

## 1. Core Architectural Invariant (Zero Clearnet Exit Risk)

| Node Role | Who Runs It | What It Sees | Clearnet Exit Allowed? |
|---|---|---|---|
| **Overlay Middle / `.qveil` / PUC Peer** | Opt-in desktop/server clients (`OverlayNode`) | Only opaque `4096 B` encrypted QIP-01 frames | **NEVER** (`ErrClearnetExitForbidden`) |
| **Clearnet Exit Node** | Dedicated privacy-transit VPS or `$TSOTCHKE`-bonded DePIN operator (`role == 1`) | Clearnet TCP/DNS (never client IP) | **YES** (isolated ASNs, port 25 blocked) |

Every `OverlayNode` (`interop/go/qveil/overlay_node.go`) enforces an explicit next-hop allowlist (`UpdateAllowedNextHops`) populated solely from the k-of-n post-quantum signed directory (`interop/go/qveil/threshold_directory.go`, `interop/go/qveil/directory.go`). Any request to dial an unlisted or clearnet host is rejected fail-closed (`ErrClearnetExitForbidden` in `interop/go/qveil/overlay_node.go`).

---

## 2. Privacy-Preserving Membership Policy (Blind-Pass Sybil Resistance)

1. A peer obtains an unlinkable **RFC 9474 blind pass** (via Stripe, Solana $TSOTCHKE, or server-signed PoW challenges in `interop/go/qveil/pow_verifier.go` and `interop/go/qveil/issuer_http.go`) — or a Zero-RSA **PQ Merkle Voucher** (`interop/go/qveil/pq_voucher.go`).
2. On connecting to an `OverlayNode`, the peer completes a mutual ephemeral QIP-01 handshake (default Triple-Hybrid X25519 + HQC-256 + ML-KEM-1024 or Pure Non-Lattice HQC-256 + SLH-DSA in `interop/go/qveil/crypto.go`) and presents its membership voucher (`interop/go/qveil/overlay_node.go`).
3. The `OverlayNode` (`verifyAdmission` in `interop/go/qveil/overlay_node.go`) verifies the issuer's blind signature via `VerifySignatureOnly` against the rolling 12-month `MultiEpochVoucherVerifier` ring (`interop/go/qveil/voucher.go`) — proving valid network membership **without ever learning who the peer is** and without burning the user's pass on intermediate hops.

---

## 3. Open Integration Surface for P2P Distribution Partners
- **Peer Discovery / DHT / Gossip (`interop/go/qveil/overlay_gossip.go`, `interop/go/qveil/nat_traversal.go`):** Publish signed `RelayDescriptor` advertisements (`interop/go/qveil/directory.go`) alongside NAT hole-punching coordinates (QUIC / STUN / rendezvous fallback for CGNAT residential peers).
- **Anti-Eclipse Weighting (`interop/go/qveil/multihop.go`):** Pair blind-pass membership with proof-of-bandwidth / uptime proofs and strict distinct-ASN + distinct-Jurisdiction 3-hop reservoir sampling (`SelectThreeHopCircuit` in `interop/go/qveil/multihop.go`).
- **PUC Compute Overlay (`interop/go/qveil/compute_marketplace.go`, `interop/go/qveil/compute_verification.go`):** Route Q0/Q1/Q2/H0 & Track Z Freivalds verifiable-compute tasks over the exact same QIP-01 overlay mesh.
