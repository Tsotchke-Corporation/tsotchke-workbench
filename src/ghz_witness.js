'use strict';

/**
 * Tsotchke Workbench — Profile Q1: Three Qubits, Two Questions (GHZ3 Witness)
 *
 * Commuting projectors on 3 qubits:
 *  - PZ: joint +1 pass projector for Z0Z1 and Z1Z2 (bitstrings 000 or 111)
 *  - PX: +1 pass projector for X0X1X2 (even X-basis parity)
 *  - Fidelity bounds: max(0, 1 - pZ - pX) <= F <= min(1 - pZ, 1 - pX)
 *  - Exact 144-shot (72/basis) all-pass one-sided binomial 95% lower bound:
 *      perBasisUpper = 1 - 0.025^(1/72) => F_lower = max(0, 1 - 2*perBasisUpper) ~= 0.9001118
 */

const KNOWN_GHZ_STATES = {
  'GHZ+': { pZ: 0, pX: 0, exactFidelity: 1.0, zBitstrings: ['000', '111'] },
  'GHZ-': { pZ: 0, pX: 1, exactFidelity: 0.0, zBitstrings: ['000', '111'] },
  'GHZ(i)': { pZ: 0, pX: 0.5, exactFidelity: 0.5, zBitstrings: ['000', '111'] },
  '|000>': { pZ: 0, pX: 0.5, exactFidelity: 0.5, zBitstrings: ['000'] },
  '|001>': { pZ: 1, pX: 0.5, exactFidelity: 0.0, zBitstrings: ['001'] },
};

/**
 * Exact one-sided Clopper-Pearson upper bound on failure probability for k failures in n shots
 * at one-sided tail alpha. For k === 0: 1 - alpha^(1/n).
 */
function exactBinomialUpper(failures, shots, alphaOneSided) {
  if (shots <= 0) return 1;
  if (failures === 0) return 1 - Math.pow(alphaOneSided, 1 / shots);
  if (failures >= shots) return 1;
  // Binary search for p in (0,1) where P(Bin(n, p) <= k) = alphaOneSided
  const logFact = new Float64Array(shots + 1);
  for (let i = 1; i <= shots; i++) logFact[i] = logFact[i - 1] + Math.log(i);
  const cdf = (p) => {
    let sum = 0;
    const lp = Math.log(p), lq = Math.log(1 - p);
    for (let i = 0; i <= failures; i++) {
      sum += Math.exp(logFact[shots] - logFact[i] - logFact[shots - i] + i * lp + (shots - i) * lq);
    }
    return sum;
  };
  let lo = failures / shots, hi = 1 - 1e-12;
  for (let iter = 0; iter < 60; iter++) {
    const mid = (lo + hi) / 2;
    if (cdf(mid) > alphaOneSided) lo = mid;
    else hi = mid;
  }
  return (lo + hi) / 2;
}

function evaluateGhzWitness(spec) {
  const targetThreshold = typeof spec.targetFidelity === 'number' ? spec.targetFidelity : 0.9;
  const alpha = typeof spec.alpha === 'number' && spec.alpha > 0 && spec.alpha < 1 ? spec.alpha : 0.05;

  // Mode A: Analytic named state comparison
  if (spec.mode === 'analytic' && spec.stateLabel) {
    const st = KNOWN_GHZ_STATES[spec.stateLabel];
    if (!st) {
      return { status: 'unsupported', reason: `Unknown analytic GHZ state '${spec.stateLabel}'.` };
    }
    // Check explicit ordering sentinel if reportedBitstring provided
    if (spec.reportedBitstring && !st.zBitstrings.includes(spec.reportedBitstring)) {
      return {
        status: 'rejected',
        reason: `Bitstring ordering sentinel mismatch: expected one of [${st.zBitstrings.join(', ')}] for ${spec.stateLabel}, got '${spec.reportedBitstring}'.`,
        stateLabel: spec.stateLabel,
      };
    }
    const fLower = Math.max(0, 1 - st.pZ - st.pX);
    const fUpper = Math.min(1 - st.pZ, 1 - st.pX);
    const status = fLower >= targetThreshold ? 'accepted' : fUpper < targetThreshold ? 'rejected' : 'inconclusive';
    return {
      status,
      mode: 'analytic',
      stateLabel: spec.stateLabel,
      pZ: st.pZ,
      pX: st.pX,
      fidelityLowerBound: fLower,
      fidelityUpperBound: fUpper,
      exactFidelity: st.exactFidelity,
      targetFidelity: targetThreshold,
      reason: status === 'accepted'
        ? `${spec.stateLabel} meets GHZ+ fidelity threshold (${fLower.toFixed(4)} >= ${targetThreshold}).`
        : `${spec.stateLabel} fails GHZ+ fidelity threshold (pZ=${st.pZ}, pX=${st.pX}, F in [${fLower}, ${fUpper}] < ${targetThreshold}).`,
    };
  }

  // Mode B: Finite-shot statistical witness (two one-sided bounds, alpha/2 each)
  const nZ = Number(spec.zShots || 0);
  const fZ = Number(spec.zFailures || 0);
  const nX = Number(spec.xShots || 0);
  const fX = Number(spec.xFailures || 0);
  if (!Number.isInteger(nZ) || !Number.isInteger(nX) || nZ <= 0 || nX <= 0 || fZ < 0 || fX < 0 || fZ > nZ || fX > nX) {
    return { status: 'inconclusive', reason: 'Zero-data or invalid shot counts cannot certify GHZ+ fidelity.' };
  }

  const pZUpper = exactBinomialUpper(fZ, nZ, alpha / 2);
  const pXUpper = exactBinomialUpper(fX, nX, alpha / 2);
  const fLower95 = Math.max(0, 1 - pZUpper - pXUpper);
  const empiricalLower = Math.max(0, 1 - fZ / nZ - fX / nX);
  const empiricalUpper = Math.min(1 - fZ / nZ, 1 - fX / nX);

  const status = fLower95 >= targetThreshold
    ? 'accepted'
    : empiricalUpper < targetThreshold * 0.85
      ? 'rejected'
      : 'inconclusive';

  return {
    status,
    mode: 'finite_shots',
    zShots: nZ,
    zFailures: fZ,
    xShots: nX,
    xFailures: fX,
    totalShots: nZ + nX,
    alpha,
    pZUpper,
    pXUpper,
    conservativeLowerFidelity: fLower95,
    empiricalBounds: [empiricalLower, empiricalUpper],
    targetFidelity: targetThreshold,
    assumptions: 'iid within each basis, common-state or matched-ensemble, trusted readout (no device/QPU claim).',
    reason: status === 'accepted'
      ? `Conservative ${(100 * (1 - alpha)).toFixed(0)}% lower fidelity ${fLower95.toFixed(7)} >= target ${targetThreshold} (${nZ + nX} total shots).`
      : status === 'rejected'
        ? `Observed failures exclude target fidelity ${targetThreshold} (empirical upper ${empiricalUpper.toFixed(4)}).`
        : `Conservative lower fidelity ${fLower95.toFixed(7)} does not yet clear target ${targetThreshold}; inconclusive with ${nZ + nX} shots.`,
  };
}

module.exports = {
  KNOWN_GHZ_STATES,
  exactBinomialUpper,
  evaluateGhzWitness,
};
