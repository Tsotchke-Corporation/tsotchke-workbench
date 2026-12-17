'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { planJob, executeAndBuildCard, verifyCardOffline } = require('../src/card');
const { createInitialGoldenState, stepGoldenTrainer, evaluateModelHandoff } = require('../src/model_handoff');

// Produce a realistic mid-training checkpoint at step 5
const refCheckpoint = stepGoldenTrainer(createInitialGoldenState(), 5);

test('Model Handoff Drill: weights-only export PASSES Tier W and FAILS Tier S', () => {
  const weightsOnly = {
    trainerVersion: refCheckpoint.trainerVersion,
    weights: structuredClone(refCheckpoint.weights),
    declaredTies: structuredClone(refCheckpoint.declaredTies),
  };

  // Tier W passes
  const cardW = executeAndBuildCard(
    planJob({
      jobType: 'model_handoff_drill/v1',
      title: 'Weights-only export evaluated at Tier W',
      spec: { targetTier: 'W', referenceCheckpoint: refCheckpoint, exportedCheckpoint: weightsOnly },
    }),
    { customEvaluator: evaluateModelHandoff }
  );
  assert.equal(cardW.verifierVerdict.status, 'accepted');
  assert.equal(verifyCardOffline(cardW, { customEvaluator: evaluateModelHandoff }).valid, true);

  // Tier S fails cleanly (no silent downgrade to W!)
  const cardS = executeAndBuildCard(
    planJob({
      jobType: 'model_handoff_drill/v1',
      title: 'Weights-only export evaluated at Tier S (must reject)',
      spec: { targetTier: 'S', referenceCheckpoint: refCheckpoint, exportedCheckpoint: weightsOnly, continuationSteps: 3 },
    }),
    { customEvaluator: evaluateModelHandoff }
  );
  assert.equal(cardS.verifierVerdict.status, 'rejected');
  assert.equal(cardS.providerResult.result.tierWPassed, true);
  assert.equal(cardS.providerResult.result.tierSPassed, false);
  assert.equal(verifyCardOffline(cardS, { customEvaluator: evaluateModelHandoff }).valid, true);
});

test('Model Handoff Drill: complete checkpoint PASSES Tier S bit-exact over 3 continuation steps', () => {
  const fullExport = structuredClone(refCheckpoint);
  const card = executeAndBuildCard(
    planJob({
      jobType: 'model_handoff_drill/v1',
      title: 'Full checkpoint Tier S continuation drill',
      spec: { targetTier: 'S', referenceCheckpoint: refCheckpoint, exportedCheckpoint: fullExport, continuationSteps: 3 },
    }),
    { customEvaluator: evaluateModelHandoff }
  );
  assert.equal(card.verifierVerdict.status, 'accepted');
  assert.equal(card.providerResult.result.maxPostStepParamDiff, 0);
  assert.equal(verifyCardOffline(card, { customEvaluator: evaluateModelHandoff }).valid, true);
});

test('Model Handoff Drill: negative cases (wrong data cursor & split tied weight) are REJECTED', () => {
  // 1. Wrong data cursor (valid weight & optimizer bytes, wrong batch cursor)
  const wrongCursor = structuredClone(refCheckpoint);
  wrongCursor.datasetCursor = 0; // should be 5!
  const cardCursor = executeAndBuildCard(
    planJob({
      jobType: 'model_handoff_drill/v1',
      title: 'Wrong data cursor negative test',
      spec: { targetTier: 'S', referenceCheckpoint: refCheckpoint, exportedCheckpoint: wrongCursor, continuationSteps: 3 },
    }),
    { customEvaluator: evaluateModelHandoff }
  );
  assert.equal(cardCursor.verifierVerdict.status, 'rejected');
  assert.ok(cardCursor.providerResult.result.maxPostStepParamDiff > 0);

  // 2. Tied parameter accidentally split
  const splitTie = structuredClone(refCheckpoint);
  splitTie.declaredTies = [];
  const cardTie = executeAndBuildCard(
    planJob({
      jobType: 'model_handoff_drill/v1',
      title: 'Split tied parameter negative test',
      spec: { targetTier: 'W', referenceCheckpoint: refCheckpoint, exportedCheckpoint: splitTie },
    }),
    { customEvaluator: evaluateModelHandoff }
  );
  assert.equal(cardTie.verifierVerdict.status, 'rejected');
});
