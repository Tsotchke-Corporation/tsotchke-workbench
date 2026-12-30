(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.QVeilFec = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const GF_PRIM_POLY = 0x11d; // x^8 + x^4 + x^3 + x^2 + 1
  const MAX_DATA_SHARDS = 64;
  const MAX_PARITY_SHARDS = 32;
  const FEC_MAGIC = 0x58; // 'X'
  const FEC_HEADER_BYTES = 12; // [0x58][blockId:4][shardIdx:1][dataCount:1][parityCount:1][origLen:4]

  // Precomputed GF(256) exponential, logarithm, and full 256x256 multiplication tables
  const EXP = new Uint8Array(512);
  const LOG = new Uint8Array(256);
  const MUL_TABLE = new Uint8Array(65536);

  (function initGF256Tables() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      EXP[i] = x;
      LOG[x] = i;
      x <<= 1;
      if (x & 0x100) {
        x ^= GF_PRIM_POLY;
      }
    }
    for (let i = 255; i < 512; i++) {
      EXP[i] = EXP[i - 255];
    }

    for (let a = 1; a < 256; a++) {
      const logA = LOG[a];
      const rowOffset = a << 8;
      for (let b = 1; b < 256; b++) {
        MUL_TABLE[rowOffset | b] = EXP[logA + LOG[b]];
      }
    }
  })();

  function gfAdd(a, b) {
    return (a ^ b) & 0xff;
  }

  function gfSub(a, b) {
    return (a ^ b) & 0xff;
  }

  function gfMul(a, b) {
    return MUL_TABLE[((a & 0xff) << 8) | (b & 0xff)];
  }

  function gfDiv(a, b) {
    const bb = b & 0xff;
    if (bb === 0) {
      throw new RangeError('GF(256) division by zero');
    }
    const aa = a & 0xff;
    if (aa === 0) {
      return 0;
    }
    return EXP[LOG[aa] + 255 - LOG[bb]];
  }

  function gfInv(a) {
    const aa = a & 0xff;
    if (aa === 0) {
      throw new RangeError('GF(256) inverse of zero');
    }
    return EXP[255 - LOG[aa]];
  }

  function gfPow(a, n) {
    if (n === 0) return 1;
    const aa = a & 0xff;
    if (aa === 0) return 0;
    const exp = ((LOG[aa] * n) % 255 + 255) % 255;
    return EXP[exp];
  }

  function toUint8Array(input) {
    if (input instanceof Uint8Array) {
      return input;
    }
    if (input instanceof ArrayBuffer) {
      return new Uint8Array(input);
    }
    if (ArrayBuffer.isView(input)) {
      return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }
    throw new TypeError('Expected Uint8Array, ArrayBuffer, or TypedArray');
  }

  /**
   * Returns entry (row, col) of the systematic (k + m) x k Cauchy generator matrix over GF(256).
   * - Top k x k block is the identity matrix I_k (systematic: original data shards untouched).
   * - Bottom m x k block is Cauchy matrix C[i][j] = 1 / ((k + i) ^ j), guaranteeing every
   *   k x k submatrix of G is invertible over GF(256) for all k + m <= 256.
   */
  function generatorEntry(row, col, dataCount) {
    if (row < dataCount) {
      return row === col ? 1 : 0;
    }
    return gfInv(row ^ col);
  }

  /**
   * Inverts a k x k matrix over GF(256) using Gauss-Jordan elimination.
   * Matrix is represented as a flat Uint8Array of length k * k (row-major).
   */
  function invertMatrixGF256(matrix, k) {
    const aug = new Uint8Array(k * k * 2);
    const stride = k * 2;
    for (let r = 0; r < k; r++) {
      const srcOff = r * k;
      const dstOff = r * stride;
      for (let c = 0; c < k; c++) {
        aug[dstOff + c] = matrix[srcOff + c];
      }
      aug[dstOff + k + r] = 1;
    }

    for (let col = 0; col < k; col++) {
      let pivotRow = -1;
      for (let r = col; r < k; r++) {
        if (aug[r * stride + col] !== 0) {
          pivotRow = r;
          break;
        }
      }
      if (pivotRow === -1) {
        throw new Error('GF(256) decoding matrix is singular');
      }

      if (pivotRow !== col) {
        const aOff = col * stride;
        const bOff = pivotRow * stride;
        for (let c = 0; c < stride; c++) {
          const tmp = aug[aOff + c];
          aug[aOff + c] = aug[bOff + c];
          aug[bOff + c] = tmp;
        }
      }

      const pivOff = col * stride;
      const pivVal = aug[pivOff + col];
      if (pivVal !== 1) {
        const invPiv = gfInv(pivVal);
        const mulRow = invPiv << 8;
        for (let c = col; c < stride; c++) {
          aug[pivOff + c] = MUL_TABLE[mulRow | aug[pivOff + c]];
        }
      }

      for (let r = 0; r < k; r++) {
        if (r === col) continue;
        const rOff = r * stride;
        const factor = aug[rOff + col];
        if (factor === 0) continue;
        const mulRow = factor << 8;
        for (let c = col; c < stride; c++) {
          aug[rOff + c] ^= MUL_TABLE[mulRow | aug[pivOff + c]];
        }
      }
    }

    const inv = new Uint8Array(k * k);
    for (let r = 0; r < k; r++) {
      const srcOff = r * stride + k;
      const dstOff = r * k;
      for (let c = 0; c < k; c++) {
        inv[dstOff + c] = aug[srcOff + c];
      }
    }
    return inv;
  }

  /**
   * Encodes `k` data shards into `k + m` equal-length Uint8Array shards using
   * systematic GF(256) Cauchy Reed-Solomon coding.
   *
   * @param {Array<Uint8Array|ArrayBuffer>} dataShards - 1..64 data shards
   * @param {number} parityCount - 1..32 parity shards
   * @returns {Uint8Array[]} Array of `k + m` equal-length Uint8Array shards
   */
  function encodeBlock(dataShards, parityCount) {
    if (!Array.isArray(dataShards)) {
      throw new TypeError('dataShards must be an Array');
    }
    const k = dataShards.length;
    if (k < 1 || k > MAX_DATA_SHARDS) {
      throw new RangeError(`dataShards length must be between 1 and ${MAX_DATA_SHARDS}`);
    }
    if (!Number.isInteger(parityCount) || parityCount < 1 || parityCount > MAX_PARITY_SHARDS) {
      throw new RangeError(`parityCount must be an integer between 1 and ${MAX_PARITY_SHARDS}`);
    }

    const rawShards = new Array(k);
    let shardLen = 0;
    for (let i = 0; i < k; i++) {
      const s = toUint8Array(dataShards[i]);
      rawShards[i] = s;
      if (s.byteLength > shardLen) {
        shardLen = s.byteLength;
      }
    }

    const out = new Array(k + parityCount);
    for (let i = 0; i < k; i++) {
      const copy = new Uint8Array(shardLen);
      copy.set(rawShards[i], 0);
      out[i] = copy;
    }

    for (let p = 0; p < parityCount; p++) {
      const parity = new Uint8Array(shardLen);
      const row = k + p;
      for (let j = 0; j < k; j++) {
        const coeff = generatorEntry(row, j, k);
        if (coeff === 0) continue;
        const mulOffset = coeff << 8;
        const src = out[j];
        for (let b = 0; b < shardLen; b++) {
          parity[b] ^= MUL_TABLE[mulOffset | src[b]];
        }
      }
      out[k + p] = parity;
    }

    return out;
  }

  /**
   * Decodes `k` original data shards from an array of `k + m` shards where up to `m`
   * entries are `null` or `undefined`.
   *
   * @param {Array<Uint8Array|ArrayBuffer|null|undefined>} shards
   * @param {number} dataCount - `k` (1..64)
   * @returns {Uint8Array[]} Reconstructed `k` original data shards
   */
  function decodeBlock(shards, dataCount) {
    if (!Array.isArray(shards)) {
      throw new TypeError('shards must be an Array');
    }
    if (!Number.isInteger(dataCount) || dataCount < 1 || dataCount > MAX_DATA_SHARDS) {
      throw new RangeError(`dataCount must be an integer between 1 and ${MAX_DATA_SHARDS}`);
    }
    const totalShards = shards.length;
    if (totalShards < dataCount || totalShards - dataCount > MAX_PARITY_SHARDS) {
      throw new RangeError(`Invalid total shard count ${totalShards} for dataCount=${dataCount}`);
    }

    const presentIndices = [];
    const presentShards = [];
    let shardLen = -1;

    for (let i = 0; i < totalShards; i++) {
      const entry = shards[i];
      if (entry === null || entry === undefined) {
        continue;
      }
      const bytes = toUint8Array(entry);
      if (shardLen === -1) {
        shardLen = bytes.byteLength;
      } else if (bytes.byteLength !== shardLen) {
        throw new Error(`Shard length mismatch at index ${i}: expected ${shardLen}, got ${bytes.byteLength}`);
      }
      presentIndices.push(i);
      presentShards.push(bytes);
    }

    if (presentIndices.length < dataCount) {
      throw new Error(
        `Insufficient shards for RS decode: received ${presentIndices.length}, need at least ${dataCount}`
      );
    }

    // Fast path: all k original data shards are intact
    let allDataIntact = true;
    for (let i = 0; i < dataCount; i++) {
      if (shards[i] === null || shards[i] === undefined) {
        allDataIntact = false;
        break;
      }
    }
    if (allDataIntact) {
      const intact = new Array(dataCount);
      for (let i = 0; i < dataCount; i++) {
        const src = toUint8Array(shards[i]);
        const copy = new Uint8Array(shardLen);
        copy.set(src);
        intact[i] = copy;
      }
      return intact;
    }

    // Select the first k surviving shards (all intact data shards first, then parity shards)
    const selectedIndices = presentIndices.slice(0, dataCount);
    const selectedShards = presentShards.slice(0, dataCount);

    // Build k x k submatrix of G for the selected rows and invert over GF(256)
    const subMatrix = new Uint8Array(dataCount * dataCount);
    for (let r = 0; r < dataCount; r++) {
      const origRow = selectedIndices[r];
      const rowOff = r * dataCount;
      for (let c = 0; c < dataCount; c++) {
        subMatrix[rowOff + c] = generatorEntry(origRow, c, dataCount);
      }
    }

    const invMatrix = invertMatrixGF256(subMatrix, dataCount);

    // Reconstruct all k data shards (copying intact ones directly and computing lost ones)
    const recovered = new Array(dataCount);
    for (let r = 0; r < dataCount; r++) {
      if (shards[r] !== null && shards[r] !== undefined) {
        const copy = new Uint8Array(shardLen);
        copy.set(toUint8Array(shards[r]));
        recovered[r] = copy;
        continue;
      }

      const outShard = new Uint8Array(shardLen);
      const rowOff = r * dataCount;
      for (let c = 0; c < dataCount; c++) {
        const coeff = invMatrix[rowOff + c];
        if (coeff === 0) continue;
        const mulOffset = coeff << 8;
        const src = selectedShards[c];
        for (let b = 0; b < shardLen; b++) {
          outShard[b] ^= MUL_TABLE[mulOffset | src[b]];
        }
      }
      recovered[r] = outShard;
    }

    return recovered;
  }

  /**
   * Compact 12-byte FEC packetizer & receiver-side reassembler for large video keyframes.
   * Wire header layout (12 bytes):
   *   [0]     magic       = 0x58 ('X')
   *   [1..4]  blockId     = uint32 BE
   *   [5]     shardIdx    = uint8 (0 .. dataCount + parityCount - 1)
   *   [6]     dataCount   = uint8 (1 .. 64)
   *   [7]     parityCount = uint8 (1 .. 32)
   *   [8..11] origLen     = uint32 BE (original unpadded frame byte length)
   */
  class FecFramePacketizer {
    constructor(options = {}) {
      this.defaultDataCount = options.dataCount ?? 12;
      this.defaultParityCount = options.parityCount ?? 4;
      this.maxPendingBlocks = options.maxPendingBlocks ?? 64;
      this.maxBlockAgeMs = options.maxBlockAgeMs ?? 5_000;
      this.pruneIntervalMs = options.pruneIntervalMs ?? 2_000;
      this._clock = typeof options.clock === 'function' ? options.clock : () => Date.now();
      this._nextBlockId = (options.initialBlockId ?? 1) >>> 0;
      this._rxBlocks = new Map();
      this._lastPruneAt = this._clock();
      this._pruneTimer = null;
      this.prunedBlocksCount = 0;
      if (options.autoPrune === true) {
        this.startAutoPrune(this.pruneIntervalMs, this.maxBlockAgeMs);
      }
    }

    get pendingBlockCount() {
      return this._rxBlocks.size;
    }

    startAutoPrune(intervalMs = this.pruneIntervalMs, maxAgeMs = this.maxBlockAgeMs) {
      this.stopAutoPrune();
      const effectiveInterval = Number.isFinite(intervalMs) && intervalMs > 0 ? intervalMs : 2_000;
      this._pruneTimer = setInterval(() => {
        this.pruneStaleBlocks(maxAgeMs);
      }, effectiveInterval);
      if (typeof this._pruneTimer.unref === 'function') {
        this._pruneTimer.unref();
      }
    }

    stopAutoPrune() {
      if (this._pruneTimer) {
        clearInterval(this._pruneTimer);
        this._pruneTimer = null;
      }
    }

    static parseHeader(packet) {
      const bytes = toUint8Array(packet);
      if (bytes.byteLength < FEC_HEADER_BYTES) {
        throw new Error(`FEC packet too short: ${bytes.byteLength} < ${FEC_HEADER_BYTES}`);
      }
      if (bytes[0] !== FEC_MAGIC) {
        throw new Error(`Invalid FEC magic: expected 0x58, got 0x${bytes[0].toString(16)}`);
      }
      const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      const blockId = view.getUint32(1, false);
      const shardIdx = bytes[5];
      const dataCount = bytes[6];
      const parityCount = bytes[7];
      const origLen = view.getUint32(8, false);
      const totalShards = dataCount + parityCount;

      if (dataCount < 1 || dataCount > MAX_DATA_SHARDS) {
        throw new RangeError(`Invalid FEC dataCount: ${dataCount}`);
      }
      if (parityCount < 1 || parityCount > MAX_PARITY_SHARDS) {
        throw new RangeError(`Invalid FEC parityCount: ${parityCount}`);
      }
      if (shardIdx >= totalShards) {
        throw new RangeError(`Invalid FEC shardIdx ${shardIdx} >= ${totalShards}`);
      }

      const payload = bytes.subarray(FEC_HEADER_BYTES);
      if (payload.byteLength === 0) {
        throw new Error('FEC packet has empty shard payload');
      }
      if (origLen > dataCount * payload.byteLength) {
        throw new RangeError(
          `Invalid FEC origLen ${origLen} exceeds max block capacity ${dataCount * payload.byteLength}`
        );
      }
      return {
        magic: FEC_MAGIC,
        blockId,
        shardIdx,
        dataCount,
        parityCount,
        origLen,
        payload,
      };
    }

    packetize(frameBytes, options = {}) {
      const raw = toUint8Array(frameBytes);
      const dataCount = options.dataCount ?? this.defaultDataCount;
      const parityCount = options.parityCount ?? this.defaultParityCount;
      const blockId = (options.blockId !== undefined ? options.blockId : this._nextBlockId++) >>> 0;
      const origLen = raw.byteLength;

      if (!Number.isInteger(dataCount) || dataCount < 1 || dataCount > MAX_DATA_SHARDS) {
        throw new RangeError(`dataCount must be 1..${MAX_DATA_SHARDS}`);
      }
      if (!Number.isInteger(parityCount) || parityCount < 1 || parityCount > MAX_PARITY_SHARDS) {
        throw new RangeError(`parityCount must be 1..${MAX_PARITY_SHARDS}`);
      }

      const shardSize = Math.max(1, Math.ceil(origLen / dataCount));
      const dataShards = new Array(dataCount);
      for (let i = 0; i < dataCount; i++) {
        const shard = new Uint8Array(shardSize);
        const start = i * shardSize;
        if (start < origLen) {
          const end = Math.min(origLen, start + shardSize);
          shard.set(raw.subarray(start, end), 0);
        }
        dataShards[i] = shard;
      }

      const encoded = encodeBlock(dataShards, parityCount);
      const packets = new Array(encoded.length);

      for (let idx = 0; idx < encoded.length; idx++) {
        const shard = encoded[idx];
        const pkt = new Uint8Array(FEC_HEADER_BYTES + shard.byteLength);
        const view = new DataView(pkt.buffer, pkt.byteOffset, pkt.byteLength);
        pkt[0] = FEC_MAGIC;
        view.setUint32(1, blockId, false);
        pkt[5] = idx;
        pkt[6] = dataCount;
        pkt[7] = parityCount;
        view.setUint32(8, origLen, false);
        pkt.set(shard, FEC_HEADER_BYTES);
        packets[idx] = pkt;
      }

      return packets;
    }

    receivePacket(packet) {
      const parsed = FecFramePacketizer.parseHeader(packet);
      const { blockId, shardIdx, dataCount, parityCount, origLen, payload } = parsed;
      const now = this._clock();

      // Periodically / opportunistically prune stale incomplete blocks on packet arrival
      if (this._rxBlocks.size > 0) {
        const oldest = this._rxBlocks.values().next().value;
        if (
          (oldest && now - oldest.createdAt > this.maxBlockAgeMs) ||
          now - this._lastPruneAt >= this.pruneIntervalMs
        ) {
          this.pruneStaleBlocks(this.maxBlockAgeMs);
        }
      }

      let state = this._rxBlocks.get(blockId);
      if (!state) {
        if (this._rxBlocks.size >= this.maxPendingBlocks) {
          this.pruneStaleBlocks(this.maxBlockAgeMs);
        }
        if (this._rxBlocks.size >= this.maxPendingBlocks) {
          const oldestKey = this._rxBlocks.keys().next().value;
          this._rxBlocks.delete(oldestKey);
        }
        state = {
          blockId,
          dataCount,
          parityCount,
          origLen,
          shardSize: payload.byteLength,
          shards: new Array(dataCount + parityCount).fill(null),
          receivedCount: 0,
          completed: false,
          createdAt: now,
          completedAt: 0,
        };
        this._rxBlocks.set(blockId, state);
      }

      if (state.completed) {
        return null;
      }

      if (
        state.dataCount !== dataCount ||
        state.parityCount !== parityCount ||
        state.origLen !== origLen ||
        state.shardSize !== payload.byteLength
      ) {
        throw new Error(`Inconsistent FEC header metadata for block ${blockId}`);
      }

      if (state.shards[shardIdx] === null) {
        const copy = new Uint8Array(payload.byteLength);
        copy.set(payload);
        state.shards[shardIdx] = copy;
        state.receivedCount++;
      }

      if (state.receivedCount < state.dataCount) {
        return null;
      }

      let recoveredFromParity = false;
      for (let i = 0; i < state.dataCount; i++) {
        if (state.shards[i] === null) {
          recoveredFromParity = true;
          break;
        }
      }

      const dataShards = decodeBlock(state.shards, state.dataCount);
      const assembled = new Uint8Array(state.origLen);
      let offset = 0;
      for (let i = 0; i < dataShards.length && offset < state.origLen; i++) {
        const take = Math.min(dataShards[i].byteLength, state.origLen - offset);
        assembled.set(dataShards[i].subarray(0, take), offset);
        offset += take;
      }

      state.completed = true;
      state.completedAt = now;
      state.shards = null;

      return {
        blockId,
        data: assembled,
        payload: assembled,
        origLen: state.origLen,
        dataCount: state.dataCount,
        parityCount: state.parityCount,
        recoveredFromParity,
      };
    }

    reassemble(packets) {
      if (!Array.isArray(packets) || packets.length === 0) {
        throw new Error('No FEC packets provided for reassembly');
      }
      for (let i = 0; i < packets.length; i++) {
        if (packets[i] === null || packets[i] === undefined) continue;
        const result = this.receivePacket(packets[i]);
        if (result !== null) {
          return result.data;
        }
      }
      throw new Error('Insufficient FEC packets to reassemble frame');
    }

    pruneStaleBlocks(maxAgeMs = this.maxBlockAgeMs) {
      const now = this._clock();
      this._lastPruneAt = now;
      const effectiveAge = Number.isFinite(maxAgeMs) && maxAgeMs >= 0 ? maxAgeMs : this.maxBlockAgeMs;
      const cutoff = now - effectiveAge;
      let removed = 0;
      for (const [id, state] of this._rxBlocks.entries()) {
        const ts = state.completed ? (state.completedAt || state.createdAt) : state.createdAt;
        if (ts < cutoff) {
          this._rxBlocks.delete(id);
          removed++;
        }
      }
      this.prunedBlocksCount += removed;
      return removed;
    }

    clear() {
      this._rxBlocks.clear();
    }

    destroy() {
      this.stopAutoPrune();
      this._rxBlocks.clear();
    }
  }

  return {
    GF_PRIM_POLY,
    MAX_DATA_SHARDS,
    MAX_PARITY_SHARDS,
    FEC_MAGIC,
    FEC_HEADER_BYTES,
    EXP,
    LOG,
    gfAdd,
    gfSub,
    gfMul,
    gfDiv,
    gfInv,
    gfPow,
    encodeBlock,
    decodeBlock,
    FecFramePacketizer,
  };
});
