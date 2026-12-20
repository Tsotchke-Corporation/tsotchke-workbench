#!/usr/bin/env node
'use strict';

/**
 * @tsotchke/pq-agent-guard — Model Context Protocol (MCP) stdio Server
 *
 * Exposes Tsotchke's Solana Mainnet-Beta PQ-AEGIS security tools (3TKLCyov...)
 * directly to Claude, Cursor, ElizaOS, and autonomous AI agent runtimes.
 */

const readline = require('node:readline');
const guard = require('../index');

const TOOLS = [
  {
    name: 'pq_audit_wallet',
    description: 'Audit any Solana Mainnet wallet or Squads PDA for Ed25519 quantum exposure, $TSOTCHKE balance, and Moonlab Shor-ECDLP qubit estimates.',
    inputSchema: {
      type: 'object',
      properties: { address: { type: 'string', description: 'Solana base58 wallet or PDA address' } },
      required: ['address'],
    },
  },
  {
    name: 'pq_check_agent_policy',
    description: 'Inspect live on-chain PQ-AgentVault & 24h SOL spending guardrails on Solana Mainnet-Beta (3TKLCyov...).',
    inputSchema: {
      type: 'object',
      properties: {
        ownerAddress: { type: 'string', description: 'Vault owner Solana base58 address' },
        network: { type: 'string', enum: ['mainnet', 'devnet'] },
      },
      required: ['ownerAddress'],
    },
  },
  {
    name: 'pq_generate_wots_killswitch',
    description: 'Generate a host-local 256-bit WOTS+ post-quantum recovery kit (seed never leaves local host).',
    inputSchema: {
      type: 'object',
      properties: { treeHeight: { type: 'integer', minimum: 2, maximum: 8, default: 6 } },
    },
  },
  {
    name: 'pq_build_solana_pay_topup',
    description: 'Build a verified 6-decimal $TSOTCHKE Solana Pay URI for funding PQ-AEGIS vaults or Q-Veil blind vouchers.',
    inputSchema: {
      type: 'object',
      properties: {
        amountTsotchke: { type: 'number', default: 10 },
        memo: { type: 'string', default: 'pq-agent-guard' },
      },
    },
  },
];

async function handleRpc(req) {
  const { id, method, params } = req;
  try {
    if (method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2024-11-05',
          serverInfo: { name: 'tsotchke-pq-agent-guard', version: '1.0.0' },
          capabilities: { tools: {} },
        },
      };
    }
    if (method === 'tools/list') {
      return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
    }
    if (method === 'tools/call') {
      const name = params && params.name;
      const args = (params && params.arguments) || {};
      let out;
      if (name === 'pq_audit_wallet') {
        out = await guard.auditWallet(args.address);
      } else if (name === 'pq_check_agent_policy') {
        out = await guard.checkAgentPolicy(args.ownerAddress, { network: args.network || 'mainnet' });
      } else if (name === 'pq_generate_wots_killswitch') {
        out = guard.generateLocalWotsRecoveryKit({ treeHeight: args.treeHeight || 6 });
      } else if (name === 'pq_build_solana_pay_topup') {
        out = { uri: guard.buildTsotchkeSolanaPayUri({ amountTsotchke: args.amountTsotchke || 10, memo: args.memo }) };
      } else {
        throw new Error(`Unknown tool: ${name}`);
      }
      return {
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }] },
      };
    }
    return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
  } catch (err) {
    return { jsonrpc: '2.0', id, error: { code: -32000, message: err.message } };
  }
}

if (require.main === module) {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (_e) {
      return;
    }
    if (parsed.id === undefined) return; // notification
    const resp = await handleRpc(parsed);
    process.stdout.write(JSON.stringify(resp) + '\n');
  });
}

module.exports = { handleRpc, TOOLS };
