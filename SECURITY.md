# Security Policy — Q-Veil VPN & Tsotchke Workbench

Tsotchke Corporation welcomes independent security audits, cryptographic review, fuzzing, and responsible vulnerability disclosure across the entire Q-Veil stack (`interop/go/qveil/crypto.go`, `interop/rust/qveil-tun/src/lib.rs`, `apps/android/QVeilVPN/app/src/main/java/net/tsotchke/qveil/QVeilVpnService.kt`, `apps/desktop/macos/QVeilMacApp.swift`, `apps/desktop/macos/QVeilWhisperMacApp.swift`, `apps/desktop/linux/build-whisper-deb.sh`, `apps/desktop/windows/qveil-setup.iss`, `apps/ios/QVeilVPN/QVeilVPNApp.swift`, and `deploy/canary-smoke.sh`).

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `v1.6.8` (`v1.6.x` / `main`) | Yes (active security patches & live mainnet relays) |
| `< v1.6.0` | Upgrade to latest `v1.6.x` release |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for unpatched security vulnerabilities.

Instead, report privately via either:
1. **GitHub Private Vulnerability Reporting** (preferred): Use the **"Report a vulnerability"** button under the **Security** tab of [Tsotchke-Corporation/tsotchke-workbench](https://github.com/Tsotchke-Corporation/tsotchke-workbench/security/advisories/new).
2. **Email:** tsotchkele@gmail.com (include reproduction steps, affected component/commit, and impact assessment; see [`docs/SECURITY_KNOWLEDGEBASE.md`](docs/SECURITY_KNOWLEDGEBASE.md)).

### Response Commitments
Per our internal vulnerability response workflow in [`docs/SECURITY_KNOWLEDGEBASE.md`](docs/SECURITY_KNOWLEDGEBASE.md) and automated CI gates in `.github/workflows/ci.yml`:
- **Acknowledgment:** Within **48 hours**.
- **Triage & Severity Assessment:** Within **5 business days**.
- **Fix & Coordinated Disclosure:** Critical/High protocol, cryptographic, or leak bugs are patched immediately and released with a public security advisory and regression test under `go test -race ./...` and `cargo test`.

## Active Security Controls (`v1.6.8`)
- **Whisper Local Control-Plane Auth:** Native desktop/mobile launchers (`apps/desktop/macos/QVeilWhisperMacApp.swift`, `apps/desktop/linux/qveil-whisper-desktop.sh`) bind the Whisper service (`interop/go/cmd/qveil-whisper/main.go`, `interop/go/qveil/whisper_service.go`) on an ephemeral loopback port with a fresh 256-bit random token; the HTTP server enforces `HttpOnly; SameSite=Strict` session cookies and local token authentication across all GET and POST API routes.
- **Encrypted Whisper Identity & Ratchet Storage:** Persistent Whisper v3 identity keys and ratchet states are stored encrypted on disk with strict 0600 file permissions (`interop/go/qveil/whisper_store.go`).
- **Rotating WebTransport Certificates:** HTTP/3 WebTransport UFT v2 endpoints rotate 13-day ephemeral TLS certificates with fail-closed SHA-256 certificate-hash pinning on the browser client (`interop/go/qveil/uft_webtransport.go`, `tests/wave124_webtransport_browser_discovery.test.mjs`).
- **Dual-Signed PQ-MLS Group Security:** PQ-MLS group commits and welcomes carry dual ML-DSA-87 + Ed25519 signatures and explicitly zeroize epoch secrets after epoch transition or teardown (`interop/go/qveil/pq_mls.go`, `interop/go/qveil/wave122_pqmls_sframe_test.go`).
- **SFrame Anti-Replay Windows:** Both Go (`interop/go/qveil/wave122_pqmls_sframe_test.go`) and browser JS (`public/qveil_sframe.js`, `tests/wave122_sframe_replay.test.mjs`) enforce 1024-bit sliding anti-replay windows on authenticated SFrame media frames.
- **Post-Quantum PUC Verification:** The PUC verification handler in `server.js` executes the compiled Eshkol WASM verifier (`eshkol/qveil_puc_verify.esk`, tested in `tests/wave122_puc_verify_wasm.test.mjs`) alongside post-quantum signature checks and write-ahead-log (WAL) anti-replay protection (`createPucNonceWAL`) before canonical L1 settlement (`interop/go/qveil/puc_l1_anchor_bridge.go`).
- **Android 15 Foreground Service Hardening:** `apps/android/QVeilVPN/app/src/main/java/net/tsotchke/qveil/QVeilVpnService.kt` and `apps/android/QVeilVPN/app/src/main/AndroidManifest.xml` declare systemExempted|specialUse foreground service types for reliable background VPN and Whisper daemon lifecycle enforcement on Android 15+.

## Scope & High-Value Targets
- Post-quantum hybrid KEM handshake, SPQR 5-minute epoch ratchet, PQ-MLS group state/zeroization, and RFC 9474 blind-signed anonymous voucher issuance/redemption (`interop/go/qveil/crypto.go`, `interop/go/qveil/pq_mls.go`, `interop/go/qveil/voucher.go`, `interop/go/qveil/issuer_http.go`).
- Raw-UDP L3 fast-path AEAD framing, replay window, and Rust L3 dataplane ChaCha20 header protection (`interop/go/qveil/udp_fastpath.go`, `interop/rust/qveil-tun/src/lib.rs`, `interop/rust/qveil-tun/include/qveil_tun.h`).
- Whisper local authentication, encrypted 0600 store integrity, and SFrame 1024-bit replay defenses (`interop/go/qveil/whisper_service.go`, `interop/go/qveil/whisper_store.go`, `interop/go/qveil/whisper_sync.go`, `public/qveil_sframe.js`, `public/whisper.js`).
- WebTransport UFT v2 certificate pinning and PUC WAL anti-replay invariants (`interop/go/qveil/uft_webtransport.go`, `server.js`, `eshkol/qveil_puc_verify.esk`).
- Traffic-leak or kill-switch bypasses on Android (`apps/android/QVeilVPN/app/src/main/java/net/tsotchke/qveil/QVeilVpnService.kt`), macOS (`interop/go/qveil/killswitch_apply.go`), Linux (`interop/go/qveil/desktop_l3_routes.go`), Windows Firewall (`apps/desktop/windows/qveil-setup.iss`), and iOS (`apps/ios/QVeilVPN/QVeilVPNApp.swift`).
- Active-probe fingerprinting or censorship-evasion weaknesses on port 443 HTTP/3 / TLS 1.3 REALITY stealth (`interop/go/qveil/stealth_transport.go`, `interop/go/qveil/reality_transport.go`).
- Formal verification counterexamples against our Z3 SMT-LIB2 (`formal/qip01_qveil_z3_proof.smt2`) and ProVerif (`formal/qip01_qveil.pv`) models.

## Safe Harbor & Hall of Fame
Good-faith security research conducted against local testnets or public source code is explicitly authorized; we will not pursue legal action for responsible disclosure. Do not conduct DDoS or destructive attacks against live mainnet relays. Researchers who report valid vulnerabilities may opt in to public credit in our Security Hall of Fame and release advisories.
