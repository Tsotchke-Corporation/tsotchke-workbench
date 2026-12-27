# Q-Veil VPN & Tsotchke Post-Quantum Stack — Public Security Bug Bounty

**Status:** Active (Pre-External-Audit Hardening Window)  
**Scope:**
- **Q-Veil VPN / QIP-01 Protocol:** `Tsotchke-Corporation/tsotchke-workbench` (`interop/go/qveil/`, `formal/`, `apps/`)
- **Live Issuer & Portal:** `https://vpn.tsotchke.net` (excluding DoS/volumetric flooding of Railway)
- **Solana Mainnet Contracts:** `tsotchke_compute_stake` (`3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP`) & PQ-AEGIS (`3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu`)
- **PUC Sovereign PQ L1:** `quantum_blockchain` (`PUC-PQ3-HYBRID-1`, experimental Genesis Alpha)

---

## High-Priority Targets & Payout Tiers (Paid in USDC, SOL, or `$TSOTCHKE`)

| Severity | Examples | Reward Range |
|---|---|---|
| **Critical** | Cryptographic break of QIP-01 Triple-Hybrid or Pure Non-Lattice (`HQC-256 + SLH-DSA`) handshake; RFC 9474 blind-pass forgery or double-spend bypass; Guard/Exit SSRF to cloud metadata or local network; Solana vault unauthorized drain | **$2,500 – $10,000** |
| **High** | OverlayNode clearnet-exit bypass (`overlay_node.go`); Mixnet replay bypass; Admin portal auth bypass; Stealth/REALITY active-probe error oracle | **$500 – $2,500** |
| **Medium** | Traffic-analysis side channel bypassing 4096B cell or 256B SSE padding; DoS / OOM crash on relays; DNS/IPv6 leak in native apps | **$150 – $500** |

---

## Independent Verification (Run Before Reporting)
```bash
git clone https://github.com/Tsotchke-Corporation/tsotchke-workbench
cd tsotchke-workbench
./scripts/verify_reproducible_builds.sh
```
Responsible disclosure: report via GitHub Security Advisories on `Tsotchke-Corporation/tsotchke-workbench` or DM `@tsotchke` on X with a minimal reproduction test case.
