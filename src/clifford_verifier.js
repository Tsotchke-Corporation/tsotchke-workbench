'use strict';

/**
 * Genuinely Independent Second Verifier: Exact Signed-Pauli Clifford Tableau Checker
 *
 * ZERO floating-point arithmetic, ZERO shared matrix code with quantum_preflight.js!
 * For Clifford circuits (I, X, Y, Z, H, S, SDG, CX, CZ, SWAP, GLOBAL_PHASE(k*pi/2)):
 * Two unitaries U, V are equivalent modulo a single global phase IF AND ONLY IF
 * U P U^\dagger == V P V^\dagger (including exact +-1 sign!) for all 2n single-qubit
 * Pauli generators P in {X_0..X_{n-1}, Z_0..Z_{n-1}}.
 */

const CLIFFORD_GATES = new Set(['I', 'X', 'Y', 'Z', 'H', 'S', 'SDG', 'CX', 'CZ', 'SWAP', 'GLOBAL_PHASE']);

function isCliffordCircuit(circuit) {
  if (!circuit || !Array.isArray(circuit.ops)) return false;
  return circuit.ops.every((op) => CLIFFORD_GATES.has(op.gate));
}

// Represent a signed n-qubit Pauli string as { x: Uint8Array(n), z: Uint8Array(n), phase: 0|1|2|3 }
// where phase represents i^phase (0 -> +1, 1 -> +i, 2 -> -1, 3 -> -i),
// and each qubit has X^{x[q]} Z^{z[q]} (so x=1,z=1 is X*Z = -i*Y; we track phase exactly!).
function conjugatePauliByGate(p, op) {
  const { x, z } = p;
  let ph = p.phase;
  const q0 = op.qubits[0];

  switch (op.gate) {
    case 'I':
    case 'GLOBAL_PHASE':
      // Global phase commutes with all Pauli operators!
      break;
    case 'X':
      // X (X^a Z^b) X = (-1)^b X^a Z^b
      if (z[q0]) ph = (ph + 2) & 3;
      break;
    case 'Z':
      // Z (X^a Z^b) Z = (-1)^a X^a Z^b
      if (x[q0]) ph = (ph + 2) & 3;
      break;
    case 'Y':
      // Y (X^a Z^b) Y = (-1)^(a+b) X^a Z^b
      if (x[q0] ^ z[q0]) ph = (ph + 2) & 3;
      break;
    case 'H': {
      // H X H = Z, H Z H = X; H (X Z) H = Z X = -X Z
      const a = x[q0], b = z[q0];
      if (a && b) ph = (ph + 2) & 3;
      x[q0] = b;
      z[q0] = a;
      break;
    }
    case 'S': {
      // S X S^\dagger = Y = i X Z, S Z S^\dagger = Z
      // S (X^a Z^b) S^\dagger = (i X Z)^a Z^b = i^a X^a Z^{a xor b} (note Z^2 = I)
      if (x[q0]) {
        ph = (ph + 1) & 3;
        z[q0] ^= 1;
      }
      break;
    }
    case 'SDG': {
      // S^\dagger X S = -Y = -i X Z = i^3 X Z
      if (x[q0]) {
        ph = (ph + 3) & 3;
        z[q0] ^= 1;
      }
      break;
    }
    case 'CX': {
      const q1 = op.qubits[1];
      // CX (X_c) CX = X_c X_t; CX (Z_t) CX = Z_c Z_t
      // For X_c Z_t: (X_c X_t)(Z_c Z_t) = X_c Z_c X_t Z_t (no extra sign since [X_t, Z_c]=0)
      // Wait: check X_c^a Z_c^b X_t^c Z_t^d ->
      // CX X_c^a Z_c^b X_t^c Z_t^d CX = (X_c X_t)^a Z_c^b X_t^c (Z_c Z_t)^d
      // Commuting Z_c^d past X_c^a: (-1)^{a*d} ? No, Z_c^b already after X_c^a; moving Z_c^d left past X_t^c is free,
      // moving X_t^a right past Z_c^b is free, moving X_t^a past X_t^c is free -> NO extra sign!
      // Wait: if a=1 and d=1, (X_c X_t)(Z_c Z_t) = X_c Z_c X_t Z_t, which IS canonical X^a Z^b order!
      // Double check with a=1, b=1, c=0, d=1: (X_c X_t) Z_c (Z_c Z_t) = X_c Z_c^2 X_t Z_t = X_c X_t Z_t -> canonical!
      x[q1] ^= x[q0];
      z[q0] ^= z[q1];
      break;
    }
    case 'CZ': {
      const q1 = op.qubits[1];
      // CZ X_0 CZ = X_0 Z_1, CZ X_1 CZ = Z_0 X_1
      // For X_0 X_1: (X_0 Z_1)(Z_0 X_1) = X_0 Z_0 Z_1 X_1 = - X_0 Z_0 X_1 Z_1 (phase +2!)
      if (x[q0] && x[q1]) ph = (ph + 2) & 3;
      z[q1] ^= x[q0];
      z[q0] ^= x[q1];
      break;
    }
    case 'SWAP': {
      const q1 = op.qubits[1];
      const tx = x[q0]; x[q0] = x[q1]; x[q1] = tx;
      const tz = z[q0]; z[q0] = z[q1]; z[q1] = tz;
      break;
    }
    default:
      throw new Error(`Non-Clifford gate: ${op.gate}`);
  }
  p.phase = ph;
}

function computeCliffordTableau(circuit, terminalPermutation = null) {
  const n = circuit.numQubits;
  const generators = [];
  for (let type = 0; type < 2; type++) {
    for (let q = 0; q < n; q++) {
      const x = new Uint8Array(n);
      const z = new Uint8Array(n);
      if (type === 0) x[q] = 1;
      else z[q] = 1;
      const p = { x, z, phase: 0 };
      for (const op of circuit.ops) {
        conjugatePauliByGate(p, op);
      }
      if (terminalPermutation) {
        const nx = new Uint8Array(n);
        const nz = new Uint8Array(n);
        for (let lq = 0; lq < n; lq++) {
          nx[lq] = p.x[terminalPermutation[lq]];
          nz[lq] = p.z[terminalPermutation[lq]];
        }
        p.x = nx;
        p.z = nz;
      }
      generators.push({
        label: (type === 0 ? 'X' : 'Z') + q,
        x: Array.from(p.x),
        z: Array.from(p.z),
        phase: p.phase,
      });
    }
  }
  return generators;
}

/**
 * Independent exact Clifford equivalence check (modulo global phase).
 * Returns { applicable, status, mismatches, verifierId }
 */
function verifyCliffordExact(spec) {
  if (spec.equivalenceMode === 'controlled_context') {
    return {
      applicable: false,
      verifierId: 'exact-clifford-pauli-tableau/v0.1',
      reason: 'Signed Pauli conjugation checks equivalence modulo global phase only; controlled_context requires phase-sensitive verifier.',
    };
  }
  if (!isCliffordCircuit(spec.referenceCircuit) || !isCliffordCircuit(spec.candidateCircuit)) {
    return {
      applicable: false,
      verifierId: 'exact-clifford-pauli-tableau/v0.1',
      reason: 'Contains non-Clifford gates (e.g., T/RX/RY/RZ/PHASE); exact Clifford tableau not applicable.',
    };
  }
  const tRef = computeCliffordTableau(spec.referenceCircuit, null);
  const tCand = computeCliffordTableau(spec.candidateCircuit, spec.terminalPermutation || null);
  const mismatches = [];
  for (let i = 0; i < tRef.length; i++) {
    const a = tRef[i], b = tCand[i];
    if (a.phase !== b.phase || a.x.join(',') !== b.x.join(',') || a.z.join(',') !== b.z.join(',')) {
      mismatches.push({ generator: a.label, reference: a, candidate: b });
    }
  }
  return {
    applicable: true,
    verifierId: 'exact-clifford-pauli-tableau/v0.1',
    exactArithmetic: true,
    status: mismatches.length === 0 ? 'accepted' : 'rejected',
    mismatches,
    reason: mismatches.length === 0
      ? 'Exact Clifford signed-Pauli tableau verified all 2n generator conjugations identically (zero floating-point error).'
      : `Exact Clifford tableau found ${mismatches.length} generator mismatch(es) (first: ${mismatches[0].generator}).`,
  };
}

module.exports = { isCliffordCircuit, computeCliffordTableau, verifyCliffordExact };
