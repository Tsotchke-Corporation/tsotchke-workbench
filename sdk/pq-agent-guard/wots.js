/* Pure-JS Keccak-256 + Tsotchke WOTS+ (N=16, W=16, CHAINS=35) + Merkle Tree
 * Matches SolanaQuantumFlux/sdk/src/wots.ts & on-chain solana_program::keccak::hashv bit-for-bit.
 * Private master seeds never leave the browser.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.TsotchkeWots = api;
})(typeof globalThis !== 'undefined' ? globalThis : window, function () {
  'use strict';

  const WOTS_N = 16;
  const WOTS_W = 16;
  const WOTS_MAX_STEP = 15;
  const WOTS_LEN1 = 32;
  const WOTS_LEN2 = 3;
  const WOTS_CHAINS = 35;

  const enc = new TextEncoder();
  const DOMAIN_MSG = enc.encode('TSOTCHKE-PQ-VAULT-MSG-V1');
  const DOMAIN_KILL_MSG = enc.encode('TSOTCHKE-PQ-AGENT-KILL-V1');
  const DOMAIN_CHAIN = enc.encode('TSOTCHKE-WOTS-CHAIN-V1');
  const DOMAIN_LEAF = enc.encode('TSOTCHKE-WOTS-LEAF-V1');
  const DOMAIN_NODE = enc.encode('TSOTCHKE-WOTS-NODE-V1');
  const DOMAIN_SK = enc.encode('TSOTCHKE-WOTS-SK-V1');

  // --- Keccak-256 (standard padding 0x01, rate 136 bytes / 1088 bits) ---
  const RC_LO = new Uint32Array([
    0x00000001, 0x00008082, 0x0000808a, 0x80008000, 0x0000808b, 0x80000001,
    0x80008081, 0x00008009, 0x0000008a, 0x00000088, 0x80008009, 0x8000000a,
    0x8000808b, 0x0000008b, 0x00008089, 0x00008003, 0x00008002, 0x00000080,
    0x0000800a, 0x8000000a, 0x80008081, 0x00008080, 0x80000001, 0x80008008,
  ]);
  const RC_HI = new Uint32Array([
    0x00000000, 0x00000000, 0x80000000, 0x80000000, 0x00000000, 0x00000000,
    0x80000000, 0x80000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x80000000, 0x80000000, 0x80000000, 0x80000000, 0x80000000,
    0x00000000, 0x80000000, 0x80000000, 0x80000000, 0x00000000, 0x80000000,
  ]);
  const ROTC = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
  ];
  const PILN = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
  ];

  function keccakF1600(lo, hi) {
    const bcLo = new Uint32Array(5);
    const bcHi = new Uint32Array(5);
    for (let r = 0; r < 24; r++) {
      // Theta
      for (let i = 0; i < 5; i++) {
        bcLo[i] = lo[i] ^ lo[i + 5] ^ lo[i + 10] ^ lo[i + 15] ^ lo[i + 20];
        bcHi[i] = hi[i] ^ hi[i + 5] ^ hi[i + 10] ^ hi[i + 15] ^ hi[i + 20];
      }
      for (let i = 0; i < 5; i++) {
        const i1 = (i + 4) % 5;
        const i2 = (i + 1) % 5;
        const tLo = bcLo[i1] ^ ((bcLo[i2] << 1) | (bcHi[i2] >>> 31));
        const tHi = bcHi[i1] ^ ((bcHi[i2] << 1) | (bcLo[i2] >>> 31));
        for (let j = 0; j < 25; j += 5) {
          lo[j + i] ^= tLo;
          hi[j + i] ^= tHi;
        }
      }
      // Rho & Pi
      let tLo = lo[1];
      let tHi = hi[1];
      for (let i = 0; i < 24; i++) {
        const j = PILN[i];
        const nextLo = lo[j];
        const nextHi = hi[j];
        const s = ROTC[i];
        if (s < 32) {
          lo[j] = (tLo << s) | (tHi >>> (32 - s));
          hi[j] = (tHi << s) | (tLo >>> (32 - s));
        } else {
          const s2 = s - 32;
          lo[j] = (tHi << s2) | (tLo >>> (32 - s2));
          hi[j] = (tLo << s2) | (tHi >>> (32 - s2));
        }
        tLo = nextLo;
        tHi = nextHi;
      }
      // Chi
      for (let j = 0; j < 25; j += 5) {
        for (let i = 0; i < 5; i++) {
          bcLo[i] = lo[j + i];
          bcHi[i] = hi[j + i];
        }
        for (let i = 0; i < 5; i++) {
          lo[j + i] ^= ~bcLo[(i + 1) % 5] & bcLo[(i + 2) % 5];
          hi[j + i] ^= ~bcHi[(i + 1) % 5] & bcHi[(i + 2) % 5];
        }
      }
      // Iota
      lo[0] ^= RC_LO[r];
      hi[0] ^= RC_HI[r];
    }
  }

  function keccak256(input) {
    const rate = 136;
    const lo = new Uint32Array(25);
    const hi = new Uint32Array(25);
    const block = new Uint8Array(rate);
    let offset = 0;
    while (offset + rate <= input.length) {
      for (let i = 0; i < 17; i++) {
        const b = offset + i * 8;
        lo[i] ^= input[b] | (input[b + 1] << 8) | (input[b + 2] << 16) | (input[b + 3] << 24);
        hi[i] ^= input[b + 4] | (input[b + 5] << 8) | (input[b + 6] << 16) | (input[b + 7] << 24);
      }
      keccakF1600(lo, hi);
      offset += rate;
    }
    const rem = input.length - offset;
    block.set(input.subarray(offset), 0);
    block[rem] = 0x01;
    block[rate - 1] |= 0x80;
    for (let i = 0; i < 17; i++) {
      const b = i * 8;
      lo[i] ^= block[b] | (block[b + 1] << 8) | (block[b + 2] << 16) | (block[b + 3] << 24);
      hi[i] ^= block[b + 4] | (block[b + 5] << 8) | (block[b + 6] << 16) | (block[b + 7] << 24);
    }
    keccakF1600(lo, hi);
    const out = new Uint8Array(32);
    for (let i = 0; i < 4; i++) {
      const b = i * 8;
      out[b] = lo[i] & 0xff;
      out[b + 1] = (lo[i] >>> 8) & 0xff;
      out[b + 2] = (lo[i] >>> 16) & 0xff;
      out[b + 3] = (lo[i] >>> 24) & 0xff;
      out[b + 4] = hi[i] & 0xff;
      out[b + 5] = (hi[i] >>> 8) & 0xff;
      out[b + 6] = (hi[i] >>> 16) & 0xff;
      out[b + 7] = (hi[i] >>> 24) & 0xff;
    }
    return out;
  }

  function keccakv(parts) {
    let total = 0;
    for (const p of parts) total += p.length;
    const buf = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
      buf.set(p, off);
      off += p.length;
    }
    return keccak256(buf);
  }

  function toHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function fromHex(hex) {
    const clean = hex.replace(/^0x/i, '');
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function u64LeBytes(v) {
    const out = new Uint8Array(8);
    const view = new DataView(out.buffer);
    view.setBigUint64(0, BigInt(v), true);
    return out;
  }

  function msgToBaseWWithChecksum(msg) {
    const digits = new Uint8Array(WOTS_CHAINS);
    let checksum = 0;
    for (let i = 0; i < WOTS_N; i++) {
      const hi = (msg[i] >> 4) & 0x0f;
      const lo = msg[i] & 0x0f;
      digits[2 * i] = hi;
      digits[2 * i + 1] = lo;
      checksum += WOTS_MAX_STEP - hi;
      checksum += WOTS_MAX_STEP - lo;
    }
    digits[WOTS_LEN1] = (checksum >> 8) & 0x0f;
    digits[WOTS_LEN1 + 1] = (checksum >> 4) & 0x0f;
    digits[WOTS_LEN1 + 2] = checksum & 0x0f;
    return digits;
  }

  function chainHash(input, vaultSalt, leafIndex, chainIndex, startStep, steps) {
    let cur = new Uint8Array(input);
    for (let offset = 0; offset < steps; offset++) {
      const h = keccakv([
        DOMAIN_CHAIN,
        vaultSalt,
        new Uint8Array([leafIndex & 0xff, chainIndex & 0xff, (startStep + offset) & 0xff]),
        cur,
      ]);
      cur = h.slice(0, WOTS_N);
    }
    return cur;
  }

  function deriveWotsLeafSecret(masterSeed, vaultSalt, leafIndex) {
    const sk = [];
    for (let c = 0; c < WOTS_CHAINS; c++) {
      const h = keccakv([DOMAIN_SK, masterSeed, vaultSalt, new Uint8Array([leafIndex & 0xff, c & 0xff])]);
      sk.push(h.slice(0, WOTS_N));
    }
    return sk;
  }

  function hashWotsLeaf(vaultSalt, leafIndex, pkChains) {
    const buf = new Uint8Array(WOTS_CHAINS * WOTS_N);
    for (let i = 0; i < WOTS_CHAINS; i++) buf.set(pkChains[i], i * WOTS_N);
    return keccakv([DOMAIN_LEAF, vaultSalt, new Uint8Array([leafIndex & 0xff]), buf]);
  }

  function buildWotsMerkleTree(masterSeed, vaultSalt, treeHeight) {
    const numLeaves = 1 << treeHeight;
    const levels = [];
    const leaves = [];
    for (let leafIdx = 0; leafIdx < numLeaves; leafIdx++) {
      const sk = deriveWotsLeafSecret(masterSeed, vaultSalt, leafIdx);
      const pk = [];
      for (let c = 0; c < WOTS_CHAINS; c++) {
        pk.push(chainHash(sk[c], vaultSalt, leafIdx, c, 0, WOTS_MAX_STEP));
      }
      leaves.push(hashWotsLeaf(vaultSalt, leafIdx, pk));
    }
    levels.push(leaves);
    let cur = leaves;
    while (cur.length > 1) {
      const next = [];
      for (let i = 0; i < cur.length; i += 2) {
        next.push(keccakv([DOMAIN_NODE, cur[i], cur[i + 1]]));
      }
      levels.push(next);
      cur = next;
    }
    return {
      root: cur[0],
      rootHex: toHex(cur[0]),
      treeHeight,
      numLeaves,
      vaultSalt,
      vaultSaltHex: toHex(vaultSalt),
      levels,
    };
  }

  function signKillSwitch(masterSeed, tree, leafIndex, vaultPubkeyBytes, newAgentSignerBytes, freeze, nonce) {
    const msg = keccakv([
      DOMAIN_KILL_MSG,
      vaultPubkeyBytes,
      newAgentSignerBytes,
      new Uint8Array([freeze ? 1 : 0]),
      u64LeBytes(nonce),
    ]).slice(0, WOTS_N);
    const digits = msgToBaseWWithChecksum(msg);
    const sk = deriveWotsLeafSecret(masterSeed, tree.vaultSalt, leafIndex);
    const sigFlat = new Uint8Array(WOTS_CHAINS * WOTS_N);
    for (let c = 0; c < WOTS_CHAINS; c++) {
      const s = chainHash(sk[c], tree.vaultSalt, leafIndex, c, 0, digits[c]);
      sigFlat.set(s, c * WOTS_N);
    }
    const proof = [];
    let idx = leafIndex;
    for (let lvl = 0; lvl < tree.treeHeight; lvl++) {
      proof.push(toHex(tree.levels[lvl][idx ^ 1]));
      idx >>= 1;
    }
    return { wotsSigHex: toHex(sigFlat), merkleProofHex: proof, leafIndex };
  }

  function signRecoverySol(masterSeed, tree, leafIndex, vaultPubkeyBytes, destinationPubkeyBytes, nonce, amountLamports) {
    const msg = keccakv([
      DOMAIN_MSG,
      vaultPubkeyBytes,
      destinationPubkeyBytes,
      u64LeBytes(nonce),
      u64LeBytes(amountLamports),
    ]).slice(0, WOTS_N);
    const digits = msgToBaseWWithChecksum(msg);
    const sk = deriveWotsLeafSecret(masterSeed, tree.vaultSalt, leafIndex);
    const sigFlat = new Uint8Array(WOTS_CHAINS * WOTS_N);
    for (let c = 0; c < WOTS_CHAINS; c++) {
      const s = chainHash(sk[c], tree.vaultSalt, leafIndex, c, 0, digits[c]);
      sigFlat.set(s, c * WOTS_N);
    }
    const proof = [];
    let idx = leafIndex;
    for (let lvl = 0; lvl < tree.treeHeight; lvl++) {
      proof.push(toHex(tree.levels[lvl][idx ^ 1]));
      idx >>= 1;
    }
    return { wotsSigHex: toHex(sigFlat), merkleProofHex: proof, leafIndex };
  }

  return {
    WOTS_N,
    WOTS_W,
    WOTS_CHAINS,
    keccak256,
    toHex,
    fromHex,
    buildWotsMerkleTree,
    signKillSwitch,
    signRecoverySol,
  };
});
