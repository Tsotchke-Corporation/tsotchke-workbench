#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const { MAX_QUBITS, MAX_OPS, ALLOWED_GATES } = require('../src/quantum_preflight');
const { SCHEMA_VERSION, planJob, executeAndBuildCard, verifyCardOffline, forkCard } = require('../src/card');
const { QUANTUM_PREFLIGHT_FIXTURES } = require('../src/fixtures');

const [, , cmd, arg1, arg2] = process.argv;

if (cmd === 'describe') {
  console.log(JSON.stringify({
    service: 'tsotchke-workbench',
    schemaVersion: SCHEMA_VERSION,
    walletRequired: false,
    apiKeyRequired: false,
    jobTypes: ['quantum_preflight/v1', 'model_handoff_drill/v1'],
    quantumPreflightLimits: { maxQubits: MAX_QUBITS, maxOps: MAX_OPS, allowedGates: ALLOWED_GATES },
    fixtures: Object.keys(QUANTUM_PREFLIGHT_FIXTURES),
  }, null, 2));
} else if (cmd === 'run') {
  const fixture = QUANTUM_PREFLIGHT_FIXTURES[arg1];
  const specObj = fixture || JSON.parse(fs.readFileSync(arg1, 'utf8'));
  const planned = planJob(specObj);
  const card = executeAndBuildCard(planned);
  if (arg2) {
    fs.writeFileSync(arg2, JSON.stringify(card, null, 2));
    console.log(`Wrote runnable card (${card.verifierVerdict.status}) to ${arg2}`);
  } else {
    console.log(JSON.stringify(card, null, 2));
  }
} else if (cmd === 'verify') {
  const card = JSON.parse(fs.readFileSync(arg1, 'utf8'));
  const res = verifyCardOffline(card);
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.valid ? 0 : 1);
} else if (cmd === 'fork') {
  const orig = JSON.parse(fs.readFileSync(arg1, 'utf8'));
  const patch = JSON.parse(arg2 || '{}');
  const forkedPlan = forkCard(orig, patch);
  const forkedCard = executeAndBuildCard(forkedPlan);
  console.log(JSON.stringify(forkedCard, null, 2));
} else {
  console.error('Usage: tsotchke-workbench <describe|run <fixture|file.json> [out.json]|verify <card.json>|fork <card.json> <patchJson>>');
  process.exit(1);
}
