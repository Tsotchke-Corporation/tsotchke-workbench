'use strict';

/**
 * Tsotchke Workbench — Bounded Deterministic Quantum Preflight Engine
 *
 * Contract:
 *  - Max qubits: 4 (dimension d <= 16)
 *  - Max operations per circuit: 200
 *  - Closed unitary gate allowlist (no measurements, noise, or mid-circuit control)
 *  - Explicit qubit endianness: little-endian (qubit 0 = LSB)
 *  - Two equivalence scopes:
 *      1. 'standalone_global_phase': min_theta ||U - e^{i*theta} V||_F / sqrt(d)
 *      2. 'controlled_context':      ||U - V||_F / sqrt(d) + explicit |+> control witness
 *  - Explicit guard band around tolerance -> returns 'inconclusive' near threshold
 *  - Bell witness mode: H = -XX - ZZ with exact Hoeffding union-bound shot count
 */

const MAX_QUBITS = 4;
const MAX_OPS = 200;
const ALLOWED_GATES = new Set([
  'I', 'X', 'Y', 'Z', 'H', 'S', 'SDG', 'T', 'TDG',
  'RX', 'RY', 'RZ', 'PHASE', 'GLOBAL_PHASE',
  'CX', 'CZ', 'SWAP',
]);

// Complex arithmetic helpers [re, im]
const cAdd = (a, b) => [a[0] + b[0], a[1] + b[1]];
const cSub = (a, b) => [a[0] - b[0], a[1] - b[1]];
const cMul = (a, b) => [a[0] * b[0] - a[1] * b[1], a[0] * b[1] + a[1] * b[0]];
const cConj = (a) => [a[0], -a[1]];
const cAbs2 = (a) => a[0] * a[0] + a[1] * a[1];

function singleQubitMatrix(gate, param) {
  const s2 = Math.SQRT1_2;
  switch (gate) {
    case 'I': return [[[1, 0], [0, 0]], [[0, 0], [1, 0]]];
    case 'X': return [[[0, 0], [1, 0]], [[1, 0], [0, 0]]];
    case 'Y': return [[[0, 0], [0, -1]], [[0, 1], [0, 0]]];
    case 'Z': return [[[1, 0], [0, 0]], [[0, 0], [-1, 0]]];
    case 'H': return [[[s2, 0], [s2, 0]], [[s2, 0], [-s2, 0]]];
    case 'S': return [[[1, 0], [0, 0]], [[0, 0], [0, 1]]];
    case 'SDG': return [[[1, 0], [0, 0]], [[0, 0], [0, -1]]];
    case 'T': return [[[1, 0], [0, 0]], [[0, 0], [s2, s2]]];
    case 'TDG': return [[[1, 0], [0, 0]], [[0, 0], [s2, -s2]]];
    case 'RX': {
      const c = Math.cos(param / 2), s = Math.sin(param / 2);
      return [[[c, 0], [0, -s]], [[0, -s], [c, 0]]];
    }
    case 'RY': {
      const c = Math.cos(param / 2), s = Math.sin(param / 2);
      return [[[c, 0], [-s, 0]], [[s, 0], [c, 0]]];
    }
    case 'RZ': {
      const c = Math.cos(param / 2), s = Math.sin(param / 2);
      return [[[c, -s], [0, 0]], [[0, 0], [c, s]]];
    }
    case 'PHASE': {
      return [[[1, 0], [0, 0]], [[0, 0], [Math.cos(param), Math.sin(param)]]];
    }
    case 'GLOBAL_PHASE': {
      const p = [Math.cos(param), Math.sin(param)];
      return [[p, [0, 0]], [[0, 0], p]];
    }
    default:
      throw new Error(`Unsupported single-qubit gate: ${gate}`);
  }
}

function validateCircuit(circuit, label = 'circuit') {
  if (!circuit || typeof circuit !== 'object') {
    return { ok: false, reason: `${label} must be an object` };
  }
  const numQubits = circuit.numQubits;
  if (!Number.isInteger(numQubits) || numQubits < 1 || numQubits > MAX_QUBITS) {
    return { ok: false, reason: `${label}.numQubits must be an integer in 1..${MAX_QUBITS}` };
  }
  if (!Array.isArray(circuit.ops) || circuit.ops.length > MAX_OPS) {
    return { ok: false, reason: `${label}.ops must be an array of at most ${MAX_OPS} operations` };
  }
  for (let i = 0; i < circuit.ops.length; i++) {
    const op = circuit.ops[i];
    if (!op || typeof op.gate !== 'string' || !ALLOWED_GATES.has(op.gate)) {
      return { ok: false, reason: `${label}.ops[${i}] has unsupported gate '${op?.gate}'` };
    }
    const qs = op.qubits;
    if (!Array.isArray(qs)) {
      return { ok: false, reason: `${label}.ops[${i}].qubits must be an array` };
    }
    const isTwoQ = op.gate === 'CX' || op.gate === 'CZ' || op.gate === 'SWAP';
    const expectedLen = isTwoQ ? 2 : 1;
    if (qs.length !== expectedLen) {
      return { ok: false, reason: `${label}.ops[${i}] (${op.gate}) requires ${expectedLen} qubit(s)` };
    }
    for (const q of qs) {
      if (!Number.isInteger(q) || q < 0 || q >= numQubits) {
        return { ok: false, reason: `${label}.ops[${i}] qubit index ${q} out of range 0..${numQubits - 1}` };
      }
    }
    if (isTwoQ && qs[0] === qs[1]) {
      return { ok: false, reason: `${label}.ops[${i}] two-qubit gate requires distinct qubits` };
    }
    if (['RX', 'RY', 'RZ', 'PHASE', 'GLOBAL_PHASE'].includes(op.gate)) {
      if (typeof op.param !== 'number' || !Number.isFinite(op.param)) {
        return { ok: false, reason: `${label}.ops[${i}] (${op.gate}) requires finite numeric param` };
      }
    }
  }
  return { ok: true };
}

function circuitToUnitary(circuit) {
  const n = circuit.numQubits;
  const d = 1 << n;
  // Start with identity matrix d x d (row-major flat array of [re, im])
  const mat = new Array(d * d);
  for (let r = 0; r < d; r++) {
    for (let c = 0; c < d; c++) {
      mat[r * d + c] = r === c ? [1, 0] : [0, 0];
    }
  }

  // Apply each op to every column vector of mat: mat <- G * mat
  for (const op of circuit.ops) {
    if (op.gate === 'CX' || op.gate === 'CZ' || op.gate === 'SWAP') {
      const [q0, q1] = op.qubits;
      const m0 = 1 << q0;
      const m1 = 1 << q1;
      for (let col = 0; col < d; col++) {
        if (op.gate === 'CX') {
          for (let row = 0; row < d; row++) {
            if ((row & m0) !== 0 && (row & m1) === 0) {
              const r1 = row | m1;
              const tmp = mat[row * d + col];
              mat[row * d + col] = mat[r1 * d + col];
              mat[r1 * d + col] = tmp;
            }
          }
        } else if (op.gate === 'CZ') {
          for (let row = 0; row < d; row++) {
            if ((row & m0) !== 0 && (row & m1) !== 0) {
              const v = mat[row * d + col];
              mat[row * d + col] = [-v[0], -v[1]];
            }
          }
        } else if (op.gate === 'SWAP') {
          for (let row = 0; row < d; row++) {
            const b0 = (row & m0) !== 0;
            const b1 = (row & m1) !== 0;
            if (b0 && !b1) {
              const rSwap = (row ^ m0) | m1;
              const tmp = mat[row * d + col];
              mat[row * d + col] = mat[rSwap * d + col];
              mat[rSwap * d + col] = tmp;
            }
          }
        }
      }
    } else {
      const q = op.qubits[0];
      const mask = 1 << q;
      const g = singleQubitMatrix(op.gate, op.param || 0);
      for (let col = 0; col < d; col++) {
        for (let row = 0; row < d; row++) {
          if ((row & mask) === 0) {
            const r1 = row | mask;
            const a0 = mat[row * d + col];
            const a1 = mat[r1 * d + col];
            mat[row * d + col] = cAdd(cMul(g[0][0], a0), cMul(g[0][1], a1));
            mat[r1 * d + col] = cAdd(cMul(g[1][0], a0), cMul(g[1][1], a1));
          }
        }
      }
    }
  }
  return { d, mat };
}

function compareUnitaries(uObj, vObj) {
  const d = uObj.d;
  // tr(U^\dagger V) = sum_{r,c} conj(U_{r,c}) * V_{r,c}
  let tr = [0, 0];
  let directFrob2 = 0;
  for (let i = 0; i < d * d; i++) {
    tr = cAdd(tr, cMul(cConj(uObj.mat[i]), vObj.mat[i]));
    directFrob2 += cAbs2(cSub(uObj.mat[i], vObj.mat[i]));
  }
  const absTr = Math.sqrt(cAbs2(tr));
  const phaseAngleRad = Math.atan2(tr[1], tr[0]);
  // min_theta ||U - e^{i*theta} V||_F / sqrt(d)
  // Also compute direct phase-aligned norm for numerical accuracy near 0
  const eMinusITheta = [Math.cos(-phaseAngleRad), Math.sin(-phaseAngleRad)];
  let alignedFrob2 = 0;
  for (let i = 0; i < d * d; i++) {
    const vAligned = cMul(eMinusITheta, vObj.mat[i]);
    alignedFrob2 += cAbs2(cSub(uObj.mat[i], vAligned));
  }
  const globalPhaseDistance = Math.sqrt(alignedFrob2 / d);
  const directDistance = Math.sqrt(directFrob2 / d);
  const closedFormDistance = Math.sqrt(Math.max(0, 2 - (2 * absTr) / d));

  // Computational basis Z-distribution difference on |0...0> (to expose basis-only blindspots like Z vs I)
  let basisZeroMaxDiff = 0;
  for (let r = 0; r < d; r++) {
    const pU = cAbs2(uObj.mat[r * d + 0]);
    const pV = cAbs2(vObj.mat[r * d + 0]);
    basisZeroMaxDiff = Math.max(basisZeroMaxDiff, Math.abs(pU - pV));
  }

  // Explicit |+> control-qubit witness for controlled-U vs controlled-V:
  // If ctrl = |+> and target = |0>, controlled-U gives (|0,0> + |1, U|0>)/sqrt(2).
  // Overlap <cU|cV> = (1 + <0|U^\dagger V|0>) / 2. For I vs -I, overlap = 0 (Z on control!).
  let targetOverlap = [0, 0];
  for (let r = 0; r < d; r++) {
    targetOverlap = cAdd(targetOverlap, cMul(cConj(uObj.mat[r * d + 0]), vObj.mat[r * d + 0]));
  }
  const ctrlStateOverlap = [(1 + targetOverlap[0]) / 2, targetOverlap[1] / 2];
  const controlledPlusFidelity = cAbs2(ctrlStateOverlap);

  return {
    dimension: d,
    globalPhaseDistance,
    closedFormGlobalPhaseDistance: closedFormDistance,
    directUnitaryDistance: directDistance,
    inferredGlobalPhaseRad: phaseAngleRad,
    basisZeroMaxProbDiff: basisZeroMaxDiff,
    controlledPlusWitnessFidelity: controlledPlusFidelity,
  };
}

/**
 * Exact Hoeffding union-bound shot calculation for H = -XX - ZZ:
 * Split total error eps into eps/2 per basis; P(|E_hat - E| >= eps) <= 4 * exp(-N * eps^2 / 8).
 * Returns shotsPerBasis and totalShots.
 */
function computeBellShotPlan({ epsilon = 0.15, failureProbability = 0.05 } = {}) {
  if (!(epsilon > 0 && epsilon < 2) || !(failureProbability > 0 && failureProbability < 1)) {
    throw new Error('epsilon must be in (0,2) and failureProbability in (0,1)');
  }
  const shotsPerBasis = Math.ceil((8 / (epsilon * epsilon)) * Math.log(4 / failureProbability));
  return {
    hamiltonian: 'H = -XX - ZZ',
    epsilon,
    failureProbability,
    shotsPerBasis,
    totalShots: shotsPerBasis * 2,
    idealExpectations: {
      phiPlus: -2.0,
      phiMinus: 0.0,
      zeroZero: -1.0,
      separableUpperBound: -1.0,
    },
    assumptions: 'Bounded iid +-1 observations on matched ensemble; real noisy QPU requires separate calibration assumptions.',
  };
}

function applyTerminalPermutation(uObj, perm) {
  // perm[logicalQubit] = physicalQubit: reorder output basis index from physical to logical
  const d = uObj.d;
  const n = Math.round(Math.log2(d));
  if (!Array.isArray(perm) || perm.length !== n) {
    throw new Error(`terminalPermutation must be a permutation of 0..${n - 1}`);
  }
  const seen = new Set(perm);
  if (seen.size !== n || perm.some((q) => !Number.isInteger(q) || q < 0 || q >= n)) {
    throw new Error(`terminalPermutation is not a valid permutation of 0..${n - 1}`);
  }
  const out = new Array(d * d);
  for (let logRow = 0; logRow < d; logRow++) {
    let physRow = 0;
    for (let lq = 0; lq < n; lq++) {
      if ((logRow >> lq) & 1) physRow |= (1 << perm[lq]);
    }
    for (let col = 0; col < d; col++) {
      out[logRow * d + col] = uObj.mat[physRow * d + col];
    }
  }
  return { d, mat: out };
}

/**
 * Evaluate a Quantum Preflight job deterministically.
 */
function evaluateQuantumPreflight(jobSpec) {
  const mode = jobSpec.equivalenceMode || 'standalone_global_phase';
  const programScope = jobSpec.programScope || 'reusable_gate_body';
  if (mode !== 'standalone_global_phase' && mode !== 'controlled_context') {
    return {
      status: 'unsupported',
      reason: `Unsupported equivalenceMode '${mode}'. Expected 'standalone_global_phase' or 'controlled_context'.`,
    };
  }
  if (programScope !== 'reusable_gate_body' && programScope !== 'full_program_reset_zero') {
    return {
      status: 'unsupported',
      reason: `Unsupported programScope '${programScope}'. Expected 'reusable_gate_body' or 'full_program_reset_zero'.`,
    };
  }
  const vRef = validateCircuit(jobSpec.referenceCircuit, 'referenceCircuit');
  if (!vRef.ok) return { status: 'unsupported', reason: vRef.reason };
  const vCand = validateCircuit(jobSpec.candidateCircuit, 'candidateCircuit');
  if (!vCand.ok) return { status: 'unsupported', reason: vCand.reason };
  if (jobSpec.referenceCircuit.numQubits !== jobSpec.candidateCircuit.numQubits) {
    return { status: 'rejected', reason: 'Qubit count mismatch between reference and candidate circuits.' };
  }

  const tol = typeof jobSpec.tolerance === 'number' && jobSpec.tolerance > 0 ? jobSpec.tolerance : 1e-6;
  const guardFactor = typeof jobSpec.guardBandFactor === 'number' && jobSpec.guardBandFactor > 0
    ? jobSpec.guardBandFactor
    : 0.5;
  const lowerGuard = tol * (1 - guardFactor);
  const upperGuard = tol * (1 + guardFactor);

  const uRef = circuitToUnitary(jobSpec.referenceCircuit);
  let uCand = circuitToUnitary(jobSpec.candidateCircuit);
  if (jobSpec.terminalPermutation) {
    try {
      uCand = applyTerminalPermutation(uCand, jobSpec.terminalPermutation);
    } catch (err) {
      return { status: 'unsupported', reason: err.message };
    }
  }
  const metrics = compareUnitaries(uRef, uCand);

  // Full-program reset-to-|0...0> channel scope (Dot's reset counterexample):
  // If both circuits explicitly begin with a full-register reset to |0...0>,
  // compare prepared output states U|0...0> vs V|0...0> rather than reusable gate bodies!
  if (programScope === 'full_program_reset_zero') {
    const d = uRef.d;
    let overlap = [0, 0];
    let diff2 = 0;
    for (let r = 0; r < d; r++) {
      const a = uRef.mat[r * d + 0];
      const b = uCand.mat[r * d + 0];
      overlap = cAdd(overlap, cMul(cConj(a), b));
      diff2 += cAbs2(cSub(a, b));
    }
    const stateFid = cAbs2(overlap);
    const stateDist = mode === 'controlled_context'
      ? Math.sqrt(diff2)
      : Math.sqrt(Math.max(0, 2 - 2 * Math.sqrt(stateFid)));
    const status = stateDist <= lowerGuard ? 'accepted' : stateDist >= upperGuard ? 'rejected' : 'inconclusive';
    return {
      status,
      programScope,
      equivalenceMode: mode,
      score: stateDist,
      tolerance: tol,
      guardBand: [lowerGuard, upperGuard],
      metrics: {
        ...metrics,
        preparedZeroStateFidelity: stateFid,
        preparedZeroStateDistance: stateDist,
        reusableGateBodyDistance: metrics.globalPhaseDistance,
      },
      reason:
        status === 'accepted'
          ? `Full-program reset-to-|0> channels agree (state distance ${stateDist.toExponential(3)} <= ${lowerGuard.toExponential(3)}); note reusable gate-body unitary distance is ${metrics.globalPhaseDistance.toExponential(3)}.`
          : `Full-program reset-to-|0> channels differ (state distance ${stateDist.toExponential(3)}).`,
      declaredScope:
        'Bounded exact full-program channel check with explicit initial reset to |0...0>. Does NOT imply reusable gate-body unitary equivalence on arbitrary inputs like |+>.',
    };
  }

  const score = mode === 'controlled_context'
    ? metrics.directUnitaryDistance
    : metrics.globalPhaseDistance;

  let status;
  let reason;
  if (score < lowerGuard) {
    status = 'accepted';
    reason = mode === 'controlled_context'
      ? `Circuits agree in controlled context (direct Frobenius distance ${score.toExponential(3)} < lower guard ${lowerGuard.toExponential(3)}).`
      : `Circuits agree up to global phase (Frobenius distance ${score.toExponential(3)} < lower guard ${lowerGuard.toExponential(3)}). Note: global-phase equivalence does NOT imply controlled-subroutine interchangeability.`;
  } else if (score > upperGuard) {
    status = 'rejected';
    reason = mode === 'controlled_context' && metrics.globalPhaseDistance < lowerGuard
      ? `Global phase difference (${metrics.inferredGlobalPhaseRad.toFixed(4)} rad) detected! Identical standalone channel, but controlled-context |+> witness fidelity is ${metrics.controlledPlusWitnessFidelity.toFixed(4)} (Z-error on control).`
      : `Circuits are NOT equivalent under '${mode}' (distance ${score.toExponential(3)} > upper guard ${upperGuard.toExponential(3)}).`;
  } else {
    status = 'inconclusive';
    reason = `Distance ${score.toExponential(3)} falls inside numerical guard band [${lowerGuard.toExponential(3)}, ${upperGuard.toExponential(3)}]; escalate to higher-precision or symbolic check.`;
  }

  return {
    status,
    equivalenceMode: mode,
    score,
    tolerance: tol,
    guardBand: [lowerGuard, upperGuard],
    reason,
    metrics,
    circuitStats: {
      numQubits: jobSpec.referenceCircuit.numQubits,
      referenceOps: jobSpec.referenceCircuit.ops.length,
      candidateOps: jobSpec.candidateCircuit.ops.length,
      opsDelta: jobSpec.candidateCircuit.ops.length - jobSpec.referenceCircuit.ops.length,
    },
    bellShotPlan: jobSpec.includeBellShotPlan ? computeBellShotPlan(jobSpec.bellShotParams || {}) : null,
  };
}

module.exports = {
  MAX_QUBITS,
  MAX_OPS,
  ALLOWED_GATES: Array.from(ALLOWED_GATES),
  validateCircuit,
  circuitToUnitary,
  compareUnitaries,
  computeBellShotPlan,
  evaluateQuantumPreflight,
};
