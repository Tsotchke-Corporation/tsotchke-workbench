# Q-Veil VPN & Tsotchke Post-Quantum Stack — Public Security Bug Bounty

**Status:** Active (Pre-External-Audit Hardening Window, current release **v1.6.8**)  
**Scope:**
- **Q-Veil VPN / QIP-01 Protocol:** [Tsotchke-Corporation/tsotchke-workbench](https://github.com/Tsotchke-Corporation/tsotchke-workbench) (`interop/go/qveil/crypto.go`, `formal/qip01_qveil.pv`, `formal/qip01_qveil_z3_proof.smt2`, `apps/android/QVeilVPN/app/src/main/java/net/tsotchke/qveil/QVeilVpnService.kt`)
- **Live Issuer & Portal:** [https://vpn.tsotchke.net](https://vpn.tsotchke.net) (excluding DoS/volumetric flooding of hosted infrastructure)
- **Solana Mainnet Contracts:** Compute Stake (3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP) & PQ-AEGIS (3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu)
- **PUC Sovereign PQ L1:** Quantum Blockchain PUC-PQ3-HYBRID-1 (Genesis Alpha)

---

## High-Priority Targets & Payout Tiers (Paid in USDC, SOL, or `$TSOTCHKE`)

| Severity | Examples | Reward Range |
|---|---|---|
| **Critical** | Cryptographic break of QIP-01 Triple-Hybrid or Pure Non-Lattice (`HQC-256 + SLH-DSA`) handshake; RFC 9474 blind-pass forgery or double-spend bypass; Guard/Exit SSRF to cloud metadata or local network; Solana vault unauthorized drain | **$2,500 – $10,000** |
| **High** | OverlayNode clearnet-exit bypass (`interop/go/qveil/overlay_node.go`); Mixnet replay bypass; Admin portal auth bypass; Stealth/REALITY active-probe error oracle | **$500 – $2,500** |
| **Medium** | Traffic-analysis side channel bypassing 4096B cell or 256B SSE padding; DoS / OOM crash on relays; DNS/IPv6 leak in native apps | **$150 – $500** |

---

## Independent Verification (Run Before Reporting)
```bash
git clone https://github.com/Tsotchke-Corporation/tsotchke-workbench
cd tsotchke-workbench
./scripts/verify_reproducible_builds.sh
```
Responsible disclosure: report privately via [GitHub Security Advisories](https://github.com/Tsotchke-Corporation/tsotchke-workbench/security/advisories/new) or the reporting channels in [`SECURITY.md`](../SECURITY.md) with a minimal reproduction test case.
