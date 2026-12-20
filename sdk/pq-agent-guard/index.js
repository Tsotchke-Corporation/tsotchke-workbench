'use strict';

const crypto = require('node:crypto');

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
 * Generates a host-local 256-bit WOTS+ seed & domain-separated SHA3-256 recovery commitment
 * (seed NEVER leaves the host machine!).
 */
function generateLocalWotsRecoveryKit({ treeHeight = 6 } = {}) {
  if (!Number.isInteger(treeHeight) || treeHeight < 2 || treeHeight > 8) {
    throw new Error('treeHeight must be an integer between 2 and 8');
  }
  const masterSeed = crypto.randomBytes(32);
  const vaultSalt = crypto.randomBytes(32);
  const leafCount = 1 << treeHeight;
  const commitment = crypto
    .createHash('sha3-256')
    .update('tsotchke-wots-kit-v1:')
    .update(masterSeed)
    .update(vaultSalt)
    .digest('hex');
  return {
    protocol: 'TSOTCHKE-PQ-AGENTVAULT-WOTS-V1',
    programId: MAINNET_PROGRAM_ID,
    treeHeight,
    oneTimeSignatures: leafCount,
    masterSeedHex: masterSeed.toString('hex'),
    vaultSaltHex: vaultSalt.toString('hex'),
    commitmentHex: commitment,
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
