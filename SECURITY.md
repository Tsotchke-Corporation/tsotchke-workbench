# Security Policy — Q-Veil VPN & Tsotchke Workbench

Tsotchke Corporation welcomes independent security audits, cryptographic review, fuzzing, and responsible vulnerability disclosure across the entire Q-Veil stack (`interop/go`, `interop/rust/qveil-tun`, `apps/android/QVeilVPN`, `apps/desktop/macos/QVeilMacApp.swift`, `apps/desktop/macos/QVeilWhisperMacApp.swift`, `apps/desktop/linux`, `apps/desktop/windows`, `apps/ios/QVeilVPN`, and `deploy/`).

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `v1.6.7` (`v1.6.x` / `main`) | Yes (active security patches & live mainnet relays) |
| `< v1.6.0` | Upgrade to latest `v1.6.x` release |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for unpatched security vulnerabilities.

Instead, report privately via either:
1. **GitHub Private Vulnerability Reporting** (preferred): Use the **"Report a vulnerability"** button under the **Security** tab of `Tsotchke-Corporation/tsotchke-workbench`.
2. **Email:** `tsotchkele@gmail.com` (include reproduction steps, affected component/commit, and impact assessment).

### Response Commitments
- **Acknowledgment:** Within **48 hours**.
- **Triage & Severity Assessment:** Within **5 business days**.
- **Fix & Coordinated Disclosure:** Critical/High protocol, cryptographic, or leak bugs are patched immediately and released with a public security advisory and regression test under `go test -race` / `cargo test`.

## Active Security Controls (`v1.6.7`)
- **Whisper Local Control-Plane Auth:** Native desktop/mobile launchers bind `qveil-whisper` on an ephemeral loopback port with a fresh 256-bit random token; the HTTP server enforces `HttpOnly; SameSite=Strict` session cookies and `X-QVeil-Token` local authentication across all GET and POST API routes.
- **Encrypted Whisper Identity & Ratchet Storage:** Persistent Whisper v3 identity keys and ratchet states are stored encrypted on disk with strict `0600` file permissions.
- **Rotating WebTransport Certificates:** HTTP/3 WebTransport UFT v2 endpoints rotate 13-day ephemeral TLS certificates with fail-closed SHA-256 `serverCertificateHashes` pinning on the browser client.
- **Dual-Signed PQ-MLS Group Security:** PQ-MLS group commits and welcomes carry dual `ML-DSA-87 + Ed25519` signatures and explicitly zeroize `epochSecrets` after epoch transition or teardown.
- **SFrame Anti-Replay Windows:** Both Go and browser JS (`public/qveil_sframe.js`) enforce 1024-bit sliding anti-replay windows on authenticated SFrame media frames.
- **Post-Quantum PUC Verification:** `/api/qveil/puc/verify` executes the compiled Eshkol WASM verifier (`public/wasm/eshkol_qveil_puc_verify.wasm`) alongside post-quantum signature checks and write-ahead-log (WAL) anti-replay protection before canonical L1 settlement.
- **Android 15 Foreground Service Hardening:** `QVeilVpnService` declares `systemExempted|specialUse` foreground service types for reliable background VPN and Whisper daemon lifecycle enforcement on Android 15+.

## Scope & High-Value Targets
- Post-quantum hybrid KEM handshake, SPQR 5-minute epoch ratchet, PQ-MLS group state/zeroization, and RFC 9474 blind-signed anonymous voucher issuance/redemption (`interop/go/qveil/`).
- Raw-UDP L3 fast-path AEAD framing, replay window, and Rust `qveil-tun` ChaCha20 header protection (`interop/rust/qveil-tun/`).
- Whisper local authentication, encrypted `0600` store integrity, and SFrame 1024-bit replay defenses (`interop/go/qveil/whisper_*.go`, `public/qveil_sframe.js`, `public/whisper.js`).
- WebTransport UFT v2 certificate pinning and `/api/qveil/puc/verify` WAL anti-replay invariants (`interop/go/qveil/uft_webtransport.go`, `server.js`, `public/wasm/eshkol_qveil_puc_verify.wasm`).
- Traffic-leak or kill-switch bypasses on Android (`tun0`, `systemExempted|specialUse` FGS), macOS (`pf`), Linux (`nftables`), Windows Firewall, and iOS (`NEPacketTunnelProvider`).
- Active-probe fingerprinting or censorship-evasion weaknesses on `:443` HTTP/3 / TLS 1.3 REALITY stealth.
- Formal verification counterexamples against our Z3 SMT-LIB2 and ProVerif models.

## Safe Harbor & Hall of Fame
Good-faith security research conducted against local testnets or public source code is explicitly authorized; we will not pursue legal action for responsible disclosure. Do not conduct DDoS or destructive attacks against live mainnet relays. Researchers who report valid vulnerabilities may opt in to public credit in our Security Hall of Fame and release advisories.
