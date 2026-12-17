#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const crypto = require('node:crypto');
const { MAX_QUBITS, MAX_OPS, ALLOWED_GATES } = require('../src/quantum_preflight');
const { SCHEMA_VERSION, canonicalJson, planJob, executeAndBuildCard, verifyCardOffline, forkCard } = require('../src/card');
const { QUANTUM_PREFLIGHT_FIXTURES } = require('../src/fixtures');
const {
  buildInTotoStatementForCard,
  signDsseInTotoEnvelope,
  verifyDsseInTotoEnvelope,
} = require('../src/dsse_intoto');

const [, , cmd, arg1, arg2, arg3] = process.argv;

if (cmd === 'describe') {
  console.log(JSON.stringify({
    service: 'tsotchke-workbench',
    schemaVersion: SCHEMA_VERSION,
    walletRequired: false,
    apiKeyRequired: false,
    jobTypes: ['quantum_preflight/v1', 'ghz_witness/v1', 'qgt_witness/v1', 'model_handoff_drill/v1'],
    provenanceFormat: 'DSSE + in-toto Statement v1',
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
} else if (cmd === 'export-intoto') {
  const card = JSON.parse(fs.readFileSync(arg1, 'utf8'));
  const stmt = buildInTotoStatementForCard(card);
  const kp = crypto.generateKeyPairSync('ed25519');
  const envelope = signDsseInTotoEnvelope(stmt, {
    keyId: 'local-ephemeral-ed25519',
    privateKey: kp.privateKey,
  });
  const bundle = {
    dsseEnvelope: envelope,
    ephemeralPublicKeyPem: kp.publicKey.export({ type: 'spki', format: 'pem' }),
    note: 'Ephemeral signing key exported separately; verifier requires explicit pinned trustPolicy to mark trusted.',
  };
  if (arg2) {
    fs.writeFileSync(arg2, JSON.stringify(bundle, null, 2));
    console.log(`Wrote DSSE + in-toto v1 envelope to ${arg2}`);
  } else {
    console.log(JSON.stringify(bundle, null, 2));
  }
} else if (cmd === 'verify-intoto') {
  const raw = JSON.parse(fs.readFileSync(arg1, 'utf8'));
  const envelope = raw.dsseEnvelope || raw;
  const card = arg2 ? JSON.parse(fs.readFileSync(arg2, 'utf8')) : null;
  const trustPolicy = arg3 ? JSON.parse(fs.readFileSync(arg3, 'utf8')) : null;
  const res = verifyDsseInTotoEnvelope(envelope, {
    expectedCardBytes: card ? Buffer.from(canonicalJson(card), 'utf8') : null,
    trustPolicy,
  });
  console.log(JSON.stringify(res, null, 2));
  const ok = res.envelopeSyntaxValid && res.inTotoSchemaValid && res.artifactIntegrityStatus !== 'mismatch';
  process.exit(ok ? 0 : 1);
} else {
  console.error('Usage: tsotchke-workbench <describe|run <fixture|file.json> [out.json]|verify <card.json>|fork <card.json> <patchJson>|export-intoto <card.json> [out.dsse.json]|verify-intoto <envelope.json> [card.json] [trustPolicy.json]>');
  process.exit(1);
}
