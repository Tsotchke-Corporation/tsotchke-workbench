'use strict';

/**
 * Bounded OpenQASM 2.0 / 3.0 Subset Parser for Tsotchke Workbench (Q0 Profile)
 * Supports: qreg q[n]; qubit[n] q; and closed unitary gate allowlist:
 *   id/i, x, y, z, h, s, sdg, t, tdg, rx(p), ry(p), rz(p), p(p)/phase(p), gphase(p), cx, cz, swap
 * Rejects measurements, reset, barrier/dynamic control cleanly as unsupported.
 */

const GATE_ALIASES = {
  i: 'I', id: 'I',
  x: 'X', y: 'Y', z: 'Z', h: 'H',
  s: 'S', sdg: 'SDG', t: 'T', tdg: 'TDG',
  rx: 'RX', ry: 'RY', rz: 'RZ',
  p: 'PHASE', phase: 'PHASE', u1: 'PHASE',
  gphase: 'GLOBAL_PHASE', global_phase: 'GLOBAL_PHASE',
  cx: 'CX', cnot: 'CX', cz: 'CZ', swap: 'SWAP',
};

function evalAngleExpr(expr) {
  const clean = expr.replace(/\s+/g, '').toLowerCase();
  // Safe finite expression parser for pi multiples & decimals: e.g. pi, -pi/2, 2*pi/3, 0.0002, 1e-4
  if (!/^[0-9eE.+\-*/()pi]+$/.test(clean)) {
    throw new Error(`Unsupported angle expression: '${expr}'`);
  }
  const replaced = clean.replace(/pi/g, `(${Math.PI})`);
  // Safe evaluation via restricted Function only after strict charset allowlist
  const val = Function(`"use strict"; return (${replaced});`)();
  if (typeof val !== 'number' || !Number.isFinite(val)) {
    throw new Error(`Non-finite angle expression: '${expr}'`);
  }
  return val;
}

function parseOpenQasm(qasmText) {
  if (typeof qasmText !== 'string' || !qasmText.trim()) {
    throw new Error('OpenQASM source must be a non-empty string');
  }
  const stripped = qasmText
    .replace(/\/\/[^\n]*/g, '')
    .replace(/\/\*[\s\S]*?\*\//g, '');
  const stmts = stripped.split(';').map((s) => s.trim()).filter(Boolean);

  let numQubits = null;
  let regName = 'q';
  const ops = [];

  for (const stmt of stmts) {
    if (/^OPENQASM\s+/i.test(stmt) || /^include\s+/i.test(stmt) || /^creg\s+/i.test(stmt) || /^bit\[/i.test(stmt)) {
      continue;
    }
    if (/^(measure|reset|if\s*\(|barrier)\b/i.test(stmt)) {
      throw new Error(`Unsupported non-unitary or dynamic statement in Q0 profile: '${stmt}'`);
    }
    const qregMatch = stmt.match(/^qreg\s+([A-Za-z_]\w*)\[(\d+)\]$/i) || stmt.match(/^qubit\[(\d+)\]\s+([A-Za-z_]\w*)$/i);
    if (qregMatch) {
      if (stmt.toLowerCase().startsWith('qreg')) {
        regName = qregMatch[1];
        numQubits = Number(qregMatch[2]);
      } else {
        numQubits = Number(qregMatch[1]);
        regName = qregMatch[2];
      }
      continue;
    }

    // Gate call: gateName(optionalParam) q[0], q[1]  OR  gphase(pi)
    const gateMatch = stmt.match(/^([A-Za-z_]\w*)(?:\(([^)]*)\))?(?:\s+(.+))?$/);
    if (!gateMatch) {
      throw new Error(`Cannot parse OpenQASM statement: '${stmt}'`);
    }
    const rawGate = gateMatch[1].toLowerCase();
    const gate = Object.hasOwn(GATE_ALIASES, rawGate) ? GATE_ALIASES[rawGate] : null;
    if (!gate) {
      throw new Error(`Gate '${gateMatch[1]}' is outside the Q0 closed unitary allowlist`);
    }
    const paramStr = gateMatch[2];
    const argsStr = (gateMatch[3] || '').trim();
    const qubits = [];
    if (argsStr) {
      for (const arg of argsStr.split(',').map((a) => a.trim()).filter(Boolean)) {
        const m = arg.match(/^([A-Za-z_]\w*)\[(\d+)\]$/);
        if (!m) throw new Error(`Invalid qubit reference '${arg}' in '${stmt}'`);
        qubits.push(Number(m[2]));
      }
    } else if (gate === 'GLOBAL_PHASE') {
      qubits.push(0);
    }

    const op = { gate, qubits };
    if (paramStr !== undefined) {
      op.param = evalAngleExpr(paramStr);
    }
    ops.push(op);
  }

  if (numQubits === null) {
    const maxQ = ops.reduce((mx, o) => Math.max(mx, ...o.qubits), -1);
    numQubits = maxQ >= 0 ? maxQ + 1 : 1;
  }
  return { numQubits, registerName: regName, ops };
}

function circuitToOpenQasm(circuit) {
  const lines = ['OPENQASM 2.0;', `qreg q[${circuit.numQubits}];`];
  for (const op of circuit.ops) {
    const g = op.gate.toLowerCase();
    const qArgs = op.qubits.map((q) => `q[${q}]`).join(', ');
    if (op.param !== undefined) {
      const pName = g === 'global_phase' ? 'gphase' : g === 'phase' ? 'p' : g;
      lines.push(g === 'global_phase' ? `${pName}(${op.param});` : `${pName}(${op.param}) ${qArgs};`);
    } else {
      lines.push(`${g} ${qArgs};`);
    }
  }
  return lines.join('\n');
}

module.exports = { parseOpenQasm, circuitToOpenQasm };
