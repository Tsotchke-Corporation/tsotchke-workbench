# Q-Veil VPN — Security Knowledgebase & Audit Readiness

Aligned with the [OSTIF & LeastAuthority Security Best Practices Guide](https://github.com/ostif-org/best-practices-guide).

## 1. Private Reporting Pipeline & Designated Handler
- **Primary Channel:** GitHub Private Vulnerability Reporting (enabled on [Tsotchke-Corporation/tsotchke-workbench](https://github.com/Tsotchke-Corporation/tsotchke-workbench/security/advisories/new) under **Security -> Advisories**).
- **Direct Email:** tsotchkele@gmail.com (see [`SECURITY.md`](../SECURITY.md)).
- **Designated Security Handler:** Tyrell Edward Umbach (Maintainer, Tsotchke Corporation).

## 2. Internal Vulnerability Response Policy
Governed jointly by [`SECURITY.md`](../SECURITY.md), `.github/workflows/ci.yml`, and `.github/workflows/release-qveil.yml`:
1. **Acknowledge (<= 48h):** Confirm receipt privately via GHSA or email (`SECURITY.md`); assign an internal severity (P0 Critical, P1 High, P2 Medium, P3 Low).
2. **Triage & Reproduce (<= 5 business days):** Reproduce with a minimal isolated test case using Go `-race` tests (`.github/workflows/ci.yml`), Rust `cargo test`, or a local loopback harness.
3. **Fix & Regression Gate:**
   - Every P0/P1 fix MUST ship with a permanent automated regression test (`go test -race ./...` / `cargo test` in `.github/workflows/ci.yml`).
   - Relay-side fixes are rolled out and gated by `deploy/canary-smoke.sh` and `deploy/fleet-health-watchdog.sh`.
4. **Coordinated Disclosure & CVE Assignment:**
   - Request a CVE via GitHub Security Advisories for P0/P1 issues affecting released versions (`SECURITY.md`).
   - Publish a signed release with checksum manifests and SLSA Level 3 provenance attestation via `.github/workflows/release-qveil.yml` and `interop/go/scripts/build-release.sh` once users have an upgrade path.
5. **Post-Mortem:** Record root cause, affected versions, and invariant added in the Security Effort Log below.

## 3. Development, Build & Supply-Chain Controls
- **Automated Testing:** Full Go `-race` test suite + Rust `cargo test` (`interop/rust/qveil-tun/src/lib.rs`, `interop/rust/qveil-stark-prover/src/lib.rs`) on every push/PR (`.github/workflows/ci.yml`).
- **Automated CVE Scanning:** Vulnerability checks in `.github/workflows/vuln-scan.yml` and weekly Dependabot updates (`.github/dependabot.yml`) across Go, Cargo, Gradle, and GitHub Actions.
- **Reproducible Builds & Provenance:** `interop/go/scripts/build-release.sh` compiles static binaries with `CGO_ENABLED=0 -buildvcs=false -trimpath -ldflags="-s -w -buildid="` and `.github/workflows/release-qveil.yml` attaches **SLSA Level 3 Build Provenance Attestations** and release checksum manifests.
- **OpenSSF Scorecard:** Weekly & push-triggered `.github/workflows/scorecard.yml` published to [api.securityscorecards.dev](https://api.securityscorecards.dev).

## 4. Access Privilege & Key Custody Matrix

| Asset / System | Access Scope | Storage & Protection | Rotation / Hygiene |
| :--- | :--- | :--- | :--- |
| **Relay Fleet SSH (7 independent privacy-transit nodes)** | Maintainer only (dedicated ed25519 key) | Local hardware-encrypted disk; never committed or transmitted | `PasswordAuthentication no`, `PermitRootLogin prohibit-password` verified by `fleet-health-watchdog.sh` |
| **Relay Runtime State & Logs** | Automated systemd units (`qveil-guard`, `qveil-exit`) | 100% RAM-only (`systemd-journald Storage=volatile`, `RuntimeMaxUse=32M`, `rsyslog` disabled, swap off) | Verified across all 7 nodes by `fleet-health-watchdog.sh` |
| **Issuer Signing Keys (`qveil-issuer`)** | Railway production service (`vpn.tsotchke.net`) | Encrypted Railway environment & persistent WAL volume | Monthly RSA blind-sign epoch rotation (`YYYY-MM`); 24h RAM pruning of cached idempotency signatures |
| **Android Release Keystore** | Maintainer only | Offline local encrypted keystore (`~/.tsotchke/qveil-release.env`, never in git) | Used exclusively for signed APK releases |
| **Stripe Live Billing & Webhook** | Railway production service | Secret env vars (`STRIPE_SECRET_KEY`, `QVEIL_STRIPE_WEBHOOK_SECRET`, `QVEIL_STRIPE_SECRET`) | Unlinkable to VPN traffic via RFC 9474 blind signatures |
| **GitHub Repository & Releases** | Maintainer only | GitHub 2FA + SLSA OIDC token in Actions | Signed/attested release artifacts |

## 5. High-Priority External Audit Scope (For Auditors)
1. **Hybrid Post-Quantum Handshake & SPQR 5-Min Ratchet** (`interop/go/qveil/crypto.go`, `interop/go/qveil/hybrid_kem.go`, `interop/go/qveil/tunnel.go`) — domain separation, transcript binding, downgrade resistance, out-of-order UDP replay bounds.
2. **RFC 9474 Blind-Pass Issuer & Entitlement WAL** (`interop/go/qveil/issuer_http.go`, `interop/go/qveil/entitlement_ledger.go`, `interop/go/qveil/stripe_checkout.go`) — unlinkability, double-spend prevention, crash recovery, epoch rollover.
3. **Exit Kernel TUN & Raw-UDP Fast-Path** (`interop/go/qveil/exit_kernel_tun.go`, `interop/go/qveil/udp_fastpath.go`) — IPv4 header/fragment validation, SSRF/lateral-movement barrier, Guard-Client HMAC-SHA256 roaming MAC.
4. **Rust L3 UDP Data Plane** (`interop/rust/qveil-tun/src/lib.rs`, `interop/rust/qveil-tun/include/qveil_tun.h`, `interop/go/qveil/rust_tun_ffi.go`) — ChaCha20-Poly1305 AEAD, header obfuscation, memory zeroization, 64-packet sliding anti-replay window.
5. **Client Leak & Kill-Switch Surfaces** (`apps/android/QVeilVPN/app/src/main/java/net/tsotchke/qveil/QVeilVpnService.kt`, `interop/go/qveil/desktop_l3_routes.go`, `interop/go/qveil/killswitch_apply.go`, `interop/go/qveil/ui_controller.go`).

## 6. Security Effort & Red-Team Log
- **Wave 88 (2026-12-29):** Native Desktop L3 TUN routing (`interop/go/qveil/desktop_l3_routes.go`) with fail-closed IPv6 blackhole routes.
- **Wave 89 (2026-12-29):** Exit TUN SSRF/port-25/peer-isolation firewall rules across all exits (`interop/go/qveil/exit_kernel_tun.go`), health handler RLock deadlock fix, controller Stripe SSRF/redirect hardening (`interop/go/qveil/ui_controller.go`), and atomic egress IP rotation (`deploy/qveil-egress-rotator.sh`).
- **Wave 90 (2026-12-29):** Full adversarial red-team audit (`interop/go/qveil/exit_kernel_tun.go`, `interop/go/qveil/ui_controller.go`, `interop/go/qveil/issuer_http.go`, `apps/android/QVeilVPN/app/src/main/java/net/tsotchke/qveil/QVeilVpnService.kt`): Android IPv6 capture, strict Exit TUN header/fragment rejection, local controller DNS-rebinding & SSRF fixes, fleet-wide SSH key-only & RAM-only journald enforcement (`deploy/fleet-health-watchdog.sh`), and issuer billing rate limits & bounded webhook dedup map.
- **Wave 91 (2026-12-29):** Cryptographic 32-byte Guard-Client HMAC-SHA256 roaming MAC on raw-UDP fast-path (`interop/go/qveil/wave91_bombproof_hardening_test.go`), macOS multi-interface DNS snapshot/restore + crash-proof L3 route recovery (`interop/go/qveil/desktop_l3_routes.go`), 24h `EntitlementLedger` RAM pruning (`interop/go/qveil/entitlement_ledger.go`), reproducible build flags (`interop/go/scripts/build-release.sh`), and full fleet consolidation onto independent RAM-only privacy-transit relays.
- **Waves 115–124 (2026-12-29 to 2026-12-30, v1.6.8):** Dual-signed PQ-MLS commits/welcomes with explicit epoch-secret zeroization (`interop/go/qveil/pq_mls.go`, `interop/go/qveil/wave122_pqmls_sframe_test.go`), 1024-bit SFrame sliding anti-replay windows (`public/qveil_sframe.js`, `tests/wave122_sframe_replay.test.mjs`), rotating 13-day HTTP/3 WebTransport UFT v2 certificate-hash pinning (`interop/go/qveil/uft_webtransport.go`, `interop/go/qveil/wave122_webtransport_hardening_test.go`, `interop/go/qveil/wave124_uft_discovery_test.go`), Eshkol WASM PUC verification with WAL anti-replay (`eshkol/qveil_puc_verify.esk`, `tests/wave122_puc_verify_wasm.test.mjs`), and encrypted 0600 Whisper v3 identity/ratchet storage (`interop/go/qveil/whisper_store.go`, `interop/go/qveil/wave124_whisper_parity_test.go`).
- **External Audit Applications:** Submitted to NLnet Open Call (2027-01-372, requesting Radically Open Security audit) and prepared for OTF Red Team Lab.

## 7. Security Milestones & Escalation Triggers
| Milestone | Triggered Security Investment |
| :--- | :--- |
| **v1.6.8 Public Release (Current)** | OpenSSF Scorecard, SLSA L3 provenance, `govulncheck`/Dependabot, 100% RAM-only independent privacy-transit fleet, NLnet + OTF audit applications |
| **1,000+ Active Users / NLnet Award** | First full independent third-party cryptographic & protocol audit (Radically Open Security / OTF Red Team Lab) with 100% public report; Apple Developer ID notarization & SignPath Windows code signing; F-Droid reproducible builds |
| **10,000+ Active Users / Multi-Region Scale** | Annual recurring third-party infrastructure & no-logs audit, HSM/threshold issuer key custody across independent operators, and funded public bug bounty program |

## 8. Rust L3 UDP Dataplane C-ABI Reference
Public C-ABI Foreign Function Interface exported by `interop/rust/qveil-tun/include/qveil_tun.h` (ABI 0x00020002, consumed by `interop/go/qveil/rust_tun_ffi.go`, iOS Swift, and Android JNI):

`interop/rust/qveil-tun/include/qveil_tun.h`

| Symbol | Line | Declared as | Purpose |
| :--- | ---: | :--- | :--- |
| `QVEIL_TUN_H` | 21 | `#define QVEIL_TUN_H...` | Header include guard macro for the `libqveil_tun` C-ABI |
| `QVeilUdpPeer` | 43 | `typedef struct QVeilUdpPeer QVeilUdpPeer;...` | Opaque thread-safe per-peer Rust L3 UDP dataplane handle |
| `qveil_tun_abi_version` | 55 | `uint32_t qveil_tun_abi_version(void);` | Returns packed 32-bit C-ABI version (`0x00020002`) |
| `qveil_tun_peer_new` | 77 | `QVeilUdpPeer* qveil_tun_peer_new(...` | Allocates and initializes a `QVeilUdpPeer` at PSK epoch 1 |
| `qveil_tun_peer_free` | 98 | `void qveil_tun_peer_free(QVeilUdpPeer* peer);` | Destroys a `QVeilUdpPeer` and zeroizes current/previous PSKs |
| `qveil_tun_peer_rotate_psk` | 115 | `uint64_t qveil_tun_peer_rotate_psk(...` | Atomically rotates the 32-byte AEAD PSK with zero packet drop |
| `qveil_tun_peer_seal` | 142 | `ssize_t qveil_tun_peer_seal(...` | Encrypts, authenticates, and header-protects one raw L3 packet |
| `qveil_tun_peer_open` | 172 | `ssize_t qveil_tun_peer_open(...` | Unmasks, authenticates, anti-replay checks, and decrypts one UDP datagram |
