#!/usr/bin/env node
'use strict';

/**
 * Separate-Process Provider Worker for Tsotchke Workbench (D1 Role Isolation)
 * Reads a planned job JSON from stdin, executes it in an isolated process with
 * its own Ed25519 provider keypair, and prints the signed providerResult to stdout.
 */

const fs = require('node:fs');
const { evaluateQuantumPreflight } = require('../src/quantum_preflight');
const { evaluateGhzWitness } = require('../src/ghz_witness');
const { evaluateQgtWitness } = require('../src/qgt_witness');
const { evaluateModelHandoff } = require('../src/model_handoff');
const { generateSigningKeypair, canonicalJson, sha256Hex } = require('../src/card');
const crypto = require('node:crypto');

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const executionId = `exec_${crypto.randomBytes(8).toString('hex')}`;

let result;
if (input.jobType === 'quantum_preflight/v1') result = evaluateQuantumPreflight(input.spec);
else if (input.jobType === 'ghz_witness/v1') result = evaluateGhzWitness(input.spec);
else if (input.jobType === 'qgt_witness/v1') result = evaluateQgtWitness(input.spec);
else if (input.jobType === 'model_handoff_drill/v1') result = evaluateModelHandoff(input.spec);
else result = { status: 'unsupported', reason: `Unsupported jobType '${input.jobType}'` };

const providerResult = {
  executionId,
  jobId: input.jobId,
  providerId: process.env.WORKBENCH_PROVIDER_ID || 'isolated-provider-worker/v0.1',
  workerPid: process.pid,
  executedAt: new Date().toISOString(),
  inputCommitmentSha256: input.inputCommitmentSha256,
  result,
};

const keys = generateSigningKeypair();
const canonical = `TSOTCHKE-WORKBENCH-PROVIDER-V1\n${canonicalJson(providerResult)}`;
const sig = crypto.sign(null, Buffer.from(canonical, 'utf8'), keys.privateKeyPem);

process.stdout.write(JSON.stringify({
  providerResult,
  providerSignature: {
    algorithm: 'Ed25519',
    publicKeyPem: keys.publicKeyPem,
    domain: 'TSOTCHKE-WORKBENCH-PROVIDER-V1',
    digestSha256: sha256Hex(canonical),
    signatureHex: sig.toString('hex'),
  },
}));
