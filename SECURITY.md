# Security Policy — Q-Veil VPN & Tsotchke Workbench

Tsotchke Corporation welcomes independent security audits, cryptographic review, fuzzing, and responsible vulnerability disclosure across the entire Q-Veil stack (`interop/go`, `interop/rust/qveil-tun`, `apps/android/QVeilVPN`, `apps/macos/QVeilMac`, `apps/ios/QVeilVPN`, and `deploy/`).

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `v1.6.x` (`main`) | Yes (active security patches & live mainnet relays) |
| `< v1.6.0` | Upgrade to latest `v1.6.x` release |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for unpatched security vulnerabilities.

Instead, report privately via either:
1. **GitHub Private Vulnerability Reporting** (preferred): Use the **"Report a vulnerability"** button under the **Security** tab of `Tsotchke-Corporation/tsotchke-workbench`.
2. **Email:** `security@tsotchke.net` (include reproduction steps, affected component/commit, and impact assessment).

### Response Commitments
- **Acknowledgment:** Within **48 hours**.
- **Triage & Severity Assessment:** Within **5 business days**.
- **Fix & Coordinated Disclosure:** Critical/High protocol, cryptographic, or leak bugs are patched immediately and released with a public security advisory and regression test under `go test -race` / `cargo test`.

## Scope & High-Value Targets
- Post-quantum hybrid KEM handshake, SPQR 5-minute epoch ratchet, and RFC 9474 blind-signed anonymous voucher issuance/redemption (`interop/go/qveil/`).
- Raw-UDP L3 fast-path AEAD framing, replay window, and Rust `qveil-tun` ChaCha20 header protection (`interop/rust/qveil-tun/`).
- Traffic-leak or kill-switch bypasses on Android (`tun0`), macOS (`pf`), Linux (`nftables`), Windows Firewall, and iOS (`NEPacketTunnelProvider`).
- Active-probe fingerprinting or censorship-evasion weaknesses on `:443` HTTP/3 / TLS 1.3 REALITY stealth.
- Formal verification counterexamples against our Z3 SMT-LIB2 and ProVerif models.

## Safe Harbor & Hall of Fame
Good-faith security research conducted against local testnets or public source code is explicitly authorized; we will not pursue legal action for responsible disclosure. Do not conduct DDoS or destructive attacks against live mainnet relays. Researchers who report valid vulnerabilities may opt in to public credit in our Security Hall of Fame and release advisories.
