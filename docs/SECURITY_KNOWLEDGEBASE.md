# Q-Veil VPN — Security Knowledgebase & Audit Readiness

Aligned with the [OSTIF & LeastAuthority Security Best Practices Guide](https://github.com/ostif-org/best-practices-guide).

## 1. Private Reporting Pipeline & Designated Handler
- **Primary Channel:** GitHub Private Vulnerability Reporting (enabled on `Tsotchke-Corporation/tsotchke-workbench` under **Security -> Advisories**).
- **Direct Email:** `tsotchkele@gmail.com` (see [SECURITY.md](../SECURITY.md)).
- **Designated Security Handler:** Tyrell Edward Umbach (Maintainer, Tsotchke Corporation).

## 2. Internal Vulnerability Response Policy
1. **Acknowledge (<= 48h):** Confirm receipt privately via GHSA or email; assign an internal severity (`P0 Critical`, `P1 High`, `P2 Medium`, `P3 Low`).
2. **Triage & Reproduce (<= 5 business days):** Reproduce with a minimal isolated test case (Go `-race` test, Rust `cargo test`, or local loopback harness).
3. **Fix & Regression Gate:**
   - Every `P0`/`P1` fix MUST ship with a permanent automated regression test (`go test -race ./...` / `cargo test`).
   - Relay-side fixes are rolled out and gated by `deploy/canary-smoke.sh` and `deploy/fleet-health-watchdog.sh`.
4. **Coordinated Disclosure & CVE Assignment:**
   - Request a CVE via GitHub Security Advisories for `P0`/`P1` issues affecting released versions.
   - Publish a signed release (`SHA256SUMS.txt` + SLSA Level 3 provenance attestation) and publish the advisory once users have an upgrade path.
5. **Post-Mortem:** Record root cause, affected versions, and invariant added in the Security Effort Log below.

## 3. Development, Build & Supply-Chain Controls
- **Automated Testing:** Full Go `-race` test suite + Rust `cargo test` (`qveil-tun`, `qveil-stark-prover`) on every push/PR (`.github/workflows/ci.yml`).
- **Automated CVE Scanning:** `govulncheck` + `cargo-audit` (`.github/workflows/vuln-scan.yml`) and weekly Dependabot updates (`.github/dependabot.yml`) across Go, Cargo, Gradle, and GitHub Actions.
- **Reproducible Builds & Provenance:** `interop/go/scripts/build-release.sh` compiles static binaries with `CGO_ENABLED=0 -buildvcs=false -trimpath -ldflags="-s -w -buildid="` and `.github/workflows/release-qveil.yml` attaches **SLSA Level 3 Build Provenance Attestations** (`actions/attest-build-provenance@v2`) + `SHA256SUMS.txt`.
- **OpenSSF Scorecard:** Weekly & push-triggered `.github/workflows/scorecard.yml` published to `api.securityscorecards.dev`.

## 4. Access Privilege & Key Custody Matrix

| Asset / System | Access Scope | Storage & Protection | Rotation / Hygiene |
| :--- | :--- | :--- | :--- |
| **Relay Fleet SSH (`7` non-GCP nodes)** | Maintainer only (`id_ed25519_qveil`) | Local hardware-encrypted disk; never committed or transmitted | `PasswordAuthentication no`, `PermitRootLogin prohibit-password` verified by `fleet-health-watchdog.sh` |
| **Relay Runtime State & Logs** | Automated systemd units (`qveil-guard`, `qveil-exit`) | 100% RAM-only (`systemd-journald Storage=volatile`, `RuntimeMaxUse=32M`, `rsyslog` disabled, swap off) | Verified across all 7 nodes by `fleet-health-watchdog.sh` |
| **Issuer Signing Keys (`qveil-issuer`)** | Railway production service (`vpn.tsotchke.net`) | Encrypted Railway environment & persistent WAL volume | Monthly RSA blind-sign epoch rotation (`YYYY-MM`); 24h RAM pruning of cached idempotency signatures |
| **Android Release Keystore** | Maintainer only | Offline local encrypted keystore (`~/.tsotchke/qveil-release.env`, never in git) | Used exclusively for signed APK releases |
| **Stripe Live Billing & Webhook** | Railway production service | Secret env vars (`STRIPE_SECRET_KEY`, `QVEIL_STRIPE_WEBHOOK_SECRET`, `QVEIL_STRIPE_SECRET`) | Unlinkable to VPN traffic via RFC 9474 blind signatures |
| **GitHub Repository & Releases** | Maintainer only | GitHub 2FA + SLSA OIDC token in Actions | Signed/attested release artifacts |

## 5. High-Priority External Audit Scope (For Auditors)
1. **Hybrid Post-Quantum Handshake & SPQR 5-Min Ratchet** (`interop/go/qveil/handshake.go`, `tunnel.go`, `spqr_ratchet.go`) — domain separation, transcript binding, downgrade resistance, out-of-order UDP replay bounds.
2. **RFC 9474 Blind-Pass Issuer & Entitlement WAL** (`interop/go/qveil/issuer_http.go`, `entitlement_ledger.go`, `stripe_checkout.go`) — unlinkability, double-spend prevention, crash recovery, epoch rollover.
3. **Exit Kernel TUN & Raw-UDP Fast-Path** (`interop/go/qveil/exit_kernel_tun.go`, `udp_fastpath.go`) — IPv4 header/fragment validation, SSRF/lateral-movement barrier, Guard-Client HMAC-SHA256 roaming MAC.
4. **Rust Data Plane** (`interop/rust/qveil-tun/src/`) — ChaCha20-Poly1305 AEAD, header obfuscation, memory zeroization, replay window.
5. **Client Leak & Kill-Switch Surfaces** (`apps/android/QVeilVPN/.../QVeilVpnService.kt`, `interop/go/qveil/desktop_l3_routes.go`, `ui_controller.go`).

## 6. Security Effort & Red-Team Log
- **Wave 88 (2026-12-29):** Native Desktop L3 TUN routing (`utun` / `qveil0` / Wintun) with fail-closed IPv6 blackhole routes.
- **Wave 89 (2026-12-29):** Exit TUN SSRF/port-25/peer-isolation firewall rules across all exits, `handleHealth` RLock deadlock fix, controller Stripe SSRF/redirect hardening, atomic `flock` egress IP rotation.
- **Wave 90 (2026-12-29):** Full adversarial red-team audit (`wave90_astra_redteam_test.go`): Android IPv6 capture (`fd77::2/128`, `::/0`), strict Exit TUN `IHL==20`/fragment rejection, local controller DNS-rebinding (`example.com` removed) & SSRF fixes, fleet-wide SSH key-only & RAM-only journald enforcement, issuer billing rate limits & bounded webhook dedup map.
- **Wave 91 (2026-12-29):** Cryptographic 32-byte Guard-Client HMAC-SHA256 roaming MAC on raw-UDP fast-path (`wave91_bombproof_hardening_test.go`), macOS multi-interface DNS snapshot/restore + crash-proof L3 route recovery, 24h `EntitlementLedger` RAM pruning, reproducible build flags, and 100% GCP decommission.
- **External Audit Applications:** Submitted to NLnet Open Call (`2027-01-372`, requesting Radically Open Security audit) and prepared for OTF Red Team Lab.

## 7. Security Milestones & Escalation Triggers
| Milestone | Triggered Security Investment |
| :--- | :--- |
| **v1.6.1 Public Launch (Current)** | OpenSSF Scorecard, SLSA L3 provenance, `govulncheck`/Dependabot, 100% non-GCP RAM-only fleet, NLnet + OTF audit applications |
| **1,000+ Active Users / NLnet Award** | First full independent third-party cryptographic & protocol audit (Radically Open Security / OTF Red Team Lab) with 100% public report; Apple Developer ID notarization & SignPath Windows code signing; F-Droid reproducible builds |
| **10,000+ Active Users / Multi-Region Scale** | Annual recurring third-party infrastructure & no-logs audit, HSM/threshold issuer key custody across independent operators, and funded public bug bounty program |
