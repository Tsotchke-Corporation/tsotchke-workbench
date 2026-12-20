'use strict';

const crypto = require('node:crypto');
const wots = require('./wots');

const MAINNET_PROGRAM_ID = '3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu';
const TSOTCHKE_MINT = '4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump';
const SQUADS_TREASURY = '3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc';
const DEFAULT_PQ_API = 'https://pq.tsotchke.net';

const BASE58_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

function assertSolanaAddr(addr, label) {
  const s = String(addr || '').trim();
  if (!BASE58_RE.test(s)) {
    throw new Error(`Invalid Solana ${label || 'address'}: ${s}`);
  }
  return s;
}

/**
 * Queries live Solana Mainnet quantum exposure (Ed25519 key exposure, SOL/$TSOTCHKE balance,
 * and Moonlab Shor-ECDLP physical-qubit resource estimate) via pq.tsotchke.net.
 */
async function auditWallet(address, { apiBase = DEFAULT_PQ_API } = {}) {
  const addr = assertSolanaAddr(address, 'wallet address');
  const res = await fetch(`${apiBase.replace(/\/+$/, '')}/api/scan/${encodeURIComponent(addr)}`);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `Audit failed: HTTP ${res.status}`);
  return data;
}

/**
 * Queries live on-chain PqVault & AgentPolicy spending guardrails for an owner address.
 */
async function checkAgentPolicy(ownerAddress, { apiBase = DEFAULT_PQ_API, network = 'mainnet' } = {}) {
  const addr = assertSolanaAddr(ownerAddress, 'owner address');
  const path = network === 'devnet' ? `/api/devnet/vault/${encodeURIComponent(addr)}` : `/api/mainnet/vault/${encodeURIComponent(addr)}`;
  const res = await fetch(`${apiBase.replace(/\/+$/, '')}${path}`);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `Vault inspect failed: HTTP ${res.status}`);
  return data;
}

/**
 * Generates a host-local 256-bit WOTS+ seed & exact on-chain Solana Keccak-256 WOTS+ Merkle root
 * matching `solana_program::keccak::hashv` (seed NEVER leaves the host machine!).
 */
function generateLocalWotsRecoveryKit({ treeHeight = 4 } = {}) {
  if (!Number.isInteger(treeHeight) || treeHeight < 2 || treeHeight > 6) {
    throw new Error('treeHeight must be an integer between 2 and 6');
  }
  const masterSeed = new Uint8Array(crypto.randomBytes(32));
  const vaultSalt = new Uint8Array(crypto.randomBytes(32));
  const tree = wots.buildWotsMerkleTree(masterSeed, vaultSalt, treeHeight);
  return {
    protocol: 'TSOTCHKE-PQ-AGENTVAULT-WOTS-KECCAK256-V1',
    programId: MAINNET_PROGRAM_ID,
    hashAlgorithm: 'keccak-256',
    treeHeight,
    oneTimeSignatures: 1 << treeHeight,
    masterSeedHex: wots.toHex(masterSeed),
    vaultSaltHex: wots.toHex(vaultSalt),
    rootHex: tree.rootHex,
    warning: 'KEEP masterSeedHex OFFLINE. Never upload to any server.',
  };
}

/**
 * Builds a verified 6-decimal $TSOTCHKE Solana Pay URI to fund PQ-AEGIS vaults or API credits.
 */
function buildTsotchkeSolanaPayUri({
  amountTsotchke = 10,
  recipient = SQUADS_TREASURY,
  memo = 'pq-agent-guard',
  label = 'Tsotchke PQ-AEGIS',
} = {}) {
  const to = assertSolanaAddr(recipient, 'recipient');
  if (!(Number(amountTsotchke) > 0)) throw new Error('amountTsotchke must be > 0');
  const params = new URLSearchParams({
    amount: String(amountTsotchke),
    'spl-token': TSOTCHKE_MINT,
    label,
    memo,
  });
  return `solana:${to}?${params.toString()}`;
}

module.exports = {
  MAINNET_PROGRAM_ID,
  TSOTCHKE_MINT,
  SQUADS_TREASURY,
  DEFAULT_PQ_API,
  auditWallet,
  checkAgentPolicy,
  generateLocalWotsRecoveryKit,
  buildTsotchkeSolanaPayUri,
};
