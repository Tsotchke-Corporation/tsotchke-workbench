'use strict';

/**
 * Frozen public Quantum Preflight fixtures for independent offline verification.
 */
const QUANTUM_PREFLIGHT_FIXTURES = {
  hh_vs_identity: {
    jobType: 'quantum_preflight/v1',
    title: 'H*H optimization to Identity (passes standalone & controlled)',
    spec: {
      equivalenceMode: 'controlled_context',
      tolerance: 1e-6,
      referenceCircuit: { numQubits: 1, ops: [{ gate: 'H', qubits: [0] }, { gate: 'H', qubits: [0] }] },
      candidateCircuit: { numQubits: 1, ops: [{ gate: 'I', qubits: [0] }] },
    },
  },
  z_vs_identity: {
    jobType: 'quantum_preflight/v1',
    title: 'Z vs Identity (rejected even though |0> basis samples match)',
    spec: {
      equivalenceMode: 'standalone_global_phase',
      tolerance: 1e-6,
      referenceCircuit: { numQubits: 1, ops: [{ gate: 'Z', qubits: [0] }] },
      candidateCircuit: { numQubits: 1, ops: [{ gate: 'I', qubits: [0] }] },
    },
  },
  global_phase_standalone: {
    jobType: 'quantum_preflight/v1',
    title: 'I vs -I in standalone mode (accepted up to global phase)',
    spec: {
      equivalenceMode: 'standalone_global_phase',
      tolerance: 1e-6,
      referenceCircuit: { numQubits: 1, ops: [{ gate: 'I', qubits: [0] }] },
      candidateCircuit: { numQubits: 1, ops: [{ gate: 'GLOBAL_PHASE', qubits: [0], param: Math.PI }] },
    },
  },
  global_phase_controlled: {
    jobType: 'quantum_preflight/v1',
    title: 'I vs -I in controlled context (rejected: Z error on |+> control)',
    spec: {
      equivalenceMode: 'controlled_context',
      tolerance: 1e-6,
      referenceCircuit: { numQubits: 1, ops: [{ gate: 'I', qubits: [0] }] },
      candidateCircuit: { numQubits: 1, ops: [{ gate: 'GLOBAL_PHASE', qubits: [0], param: Math.PI }] },
    },
  },
  near_boundary_inconclusive: {
    jobType: 'quantum_preflight/v1',
    title: 'Near-boundary RZ perturbation (returns inconclusive inside guard band)',
    spec: {
      equivalenceMode: 'controlled_context',
      tolerance: 1e-4,
      guardBandFactor: 0.5,
      referenceCircuit: { numQubits: 1, ops: [{ gate: 'I', qubits: [0] }] },
      candidateCircuit: { numQubits: 1, ops: [{ gate: 'RZ', qubits: [0], param: 2e-4 }] },
    },
  },
  bell_phi_plus_vs_minus: {
    jobType: 'quantum_preflight/v1',
    title: 'Bell Phi+ vs Phi- with H = -XX - ZZ shot plan (3,118 shots)',
    spec: {
      equivalenceMode: 'standalone_global_phase',
      tolerance: 1e-6,
      includeBellShotPlan: true,
      bellShotParams: { epsilon: 0.15, failureProbability: 0.05 },
      referenceCircuit: { numQubits: 2, ops: [{ gate: 'H', qubits: [0] }, { gate: 'CX', qubits: [0, 1] }] },
      candidateCircuit: { numQubits: 2, ops: [{ gate: 'X', qubits: [0] }, { gate: 'H', qubits: [0] }, { gate: 'CX', qubits: [0, 1] }] },
    },
  },
};

module.exports = { QUANTUM_PREFLIGHT_FIXTURES };
