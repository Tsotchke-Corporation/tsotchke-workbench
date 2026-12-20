# @tsotchke/pq-agent-guard — Post-Quantum AI Agent Spending Vault & MCP Server

Non-custodial Solana Mainnet WOTS+ (`Keccak-256`) Merkle spending guardrails and Model Context Protocol (MCP) stdio server for autonomous AI agents.

- **On-Chain Mainnet Program:** `3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu`
- **Post-Quantum Kill-Switch:** Instant WOTS+ Merkle signature freezes compromised agent session keys and sweeps SOL/SPL vaults even if Ed25519 is broken.
- **MCP Tools Included:** `pq_vault_inspect`, `pq_agent_policy_check`, `pq_wots_generate_kit`, `pq_wots_sign_killswitch`.

## Quickstart (MCP stdio)

```bash
npx @tsotchke/pq-agent-guard
```
