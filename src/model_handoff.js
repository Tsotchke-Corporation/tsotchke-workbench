'use strict';

/**
 * Tsotchke Workbench — Job Type #2: Model Handoff Drill (CPU Golden Fixture)
 *
 * Reuses the EXACT same Workbench card/receipt/verifier contract, with separate
 * ML-handoff acceptance rules across 3 explicit tiers:
 *  - Tier W ('W'): Exact reconstructable weights, shapes, dtypes & declared ties (no resume claim)
 *  - Tier S ('S'): Same-stack training continuation — optimizer slots, groups, scheduler,
 *                  data cursor & bit-exact next-K parameter delta
 *  - Tier M ('M'): Cross-environment migration — logical identity + declared divergence tolerance
 */

function createDeterministicBatch(cursor) {
  // Deterministic 4-element input & target derived purely from integer cursor
  const x = [0.25 * (cursor + 1), -0.5 * (cursor + 2), 0.125 * (cursor + 3), 0.75 * (cursor + 1)];
  const y = [0.5, -0.25, 0.75, -0.125];
  return { cursor, x, y };
}

function createInitialGoldenState() {
  // Tied parameter: embed_weight and lm_head_weight share tieGroup 'tie_embed_lm'
  // Two equal-valued but UNTIED parameters: layer0_bias and layer1_bias
  return {
    trainerVersion: 'tsotchke-golden-cpu-trainer/1.0',
    weights: {
      embed_weight: [0.5, -0.25, 0.75, 0.125],
      lm_head_weight: [0.5, -0.25, 0.75, 0.125],
      layer0_bias: [0.1, 0.1, 0.1, 0.1],
      layer1_bias: [0.1, 0.1, 0.1, 0.1],
    },
    declaredTies: [['embed_weight', 'lm_head_weight']],
    optimizer: {
      type: 'sgd_momentum',
      groups: [
        { name: 'tied_group', params: ['embed_weight'], lr: 0.05, momentum: 0.9 },
        { name: 'bias_group', params: ['layer0_bias', 'layer1_bias'], lr: 0.01, momentum: 0.5 },
      ],
      slots: {
        embed_weight: { velocity: [0, 0, 0, 0], step: 0 },
        layer0_bias: { velocity: [0, 0, 0, 0], step: 0 },
        layer1_bias: { velocity: [0, 0, 0, 0], step: 0 },
      },
    },
    scheduler: { type: 'linear_decay', step: 0, scale: 1.0 },
    datasetCursor: 0,
  };
}

function stepGoldenTrainer(state, steps = 1) {
  const s = structuredClone(state);
  for (let k = 0; k < steps; k++) {
    const batch = createDeterministicBatch(s.datasetCursor);
    const lrScale = s.scheduler.scale;

    // Simple deterministic MSE gradient: pred_i = (embed_i + layer0_i + layer1_i) * x_i
    const gradEmbed = [];
    const gradB0 = [];
    const gradB1 = [];
    for (let i = 0; i < 4; i++) {
      const pred = (s.weights.embed_weight[i] + s.weights.layer0_bias[i] + s.weights.layer1_bias[i]) * batch.x[i];
      const err = pred - batch.y[i];
      gradEmbed.push(2 * err * batch.x[i]);
      gradB0.push(err * batch.x[i]);
      gradB1.push(0.5 * err * batch.x[i]);
    }

    const updateParam = (name, grad, group) => {
      const slot = s.optimizer.slots[name];
      const lr = group.lr * lrScale;
      for (let i = 0; i < 4; i++) {
        slot.velocity[i] = group.momentum * slot.velocity[i] + grad[i];
        s.weights[name][i] -= lr * slot.velocity[i];
      }
      slot.step += 1;
    };

    updateParam('embed_weight', gradEmbed, s.optimizer.groups[0]);
    // Maintain declared tie if intact
    const isTied = (s.declaredTies || []).some(
      (pair) => pair.includes('embed_weight') && pair.includes('lm_head_weight')
    );
    if (isTied) {
      s.weights.lm_head_weight = [...s.weights.embed_weight];
    }
    updateParam('layer0_bias', gradB0, s.optimizer.groups[1]);
    updateParam('layer1_bias', gradB1, s.optimizer.groups[1]);

    s.scheduler.step += 1;
    s.scheduler.scale = Math.max(0.1, 1.0 - 0.01 * s.scheduler.step);
    s.datasetCursor += 1;
  }
  return s;
}

function maxAbsDiff(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return Infinity;
  let m = 0;
  for (let i = 0; i < a.length; i++) m = Math.max(m, Math.abs(a[i] - b[i]));
  return m;
}

/**
 * Evaluate a Model Handoff Drill job across Tier W, S, or M.
 */
function evaluateModelHandoff(spec) {
  const tier = spec.targetTier || 'S';
  if (!['W', 'S', 'M'].includes(tier)) {
    return { status: 'unsupported', reason: `Unsupported targetTier '${tier}'. Expected 'W', 'S', or 'M'.` };
  }

  const refCheckpoint = spec.referenceCheckpoint;
  const exported = spec.exportedCheckpoint;
  const continuationSteps = Number(spec.continuationSteps || 3);
  const tolerance = tier === 'M' ? Number(spec.migrationTolerance || 1e-6) : 0;

  // --- Tier W checks (Weights & Declared Ties) ---
  const tierWChecks = [];
  const paramNames = Object.keys(refCheckpoint.weights);
  let weightsExact = true;
  for (const name of paramNames) {
    const diff = maxAbsDiff(refCheckpoint.weights[name], exported?.weights?.[name]);
    const ok = diff === 0;
    if (!ok) weightsExact = false;
    tierWChecks.push({ param: name, maxDiff: diff, ok });
  }
  // Check declared ties preserved
  let tiesPreserved = true;
  for (const [pA, pB] of refCheckpoint.declaredTies || []) {
    const declaredInExport = (exported?.declaredTies || []).some(
      (pair) => pair.includes(pA) && pair.includes(pB)
    );
    const valuesEqual = maxAbsDiff(exported?.weights?.[pA], exported?.weights?.[pB]) === 0;
    if (!declaredInExport || !valuesEqual) tiesPreserved = false;
  }

  const tierWPassed = weightsExact && tiesPreserved;
  if (tier === 'W') {
    return {
      status: tierWPassed ? 'accepted' : 'rejected',
      tier: 'W',
      tierWPassed,
      resumabilityClaimed: false,
      reason: tierWPassed
        ? 'Tier W PASSED: exact weight bit-patterns and declared ties verified. No training resumability claimed.'
        : `Tier W REJECTED: weightsExact=${weightsExact}, tiesPreserved=${tiesPreserved}.`,
      tierWChecks,
    };
  }

  if (!tierWPassed) {
    return {
      status: 'rejected',
      tier,
      tierWPassed: false,
      tierSPassed: false,
      reason: `Tier ${tier} REJECTED at Tier W gate (weightsExact=${weightsExact}, tiesPreserved=${tiesPreserved}).`,
      tierWChecks,
    };
  }

  // --- Tier S / M checks (Optimizer, Scheduler, Data Cursor, Next-K Step Continuation) ---
  const missingState = [];
  if (!exported.optimizer || !exported.optimizer.slots || !exported.optimizer.groups) missingState.push('optimizer');
  if (!exported.scheduler || typeof exported.scheduler.step !== 'number') missingState.push('scheduler');
  if (typeof exported.datasetCursor !== 'number') missingState.push('datasetCursor');

  if (missingState.length > 0) {
    return {
      status: 'rejected',
      tier,
      tierWPassed: true,
      tierSPassed: false,
      reason: `Tier W passed, but Tier ${tier} REJECTED: weights-only or incomplete export missing [${missingState.join(', ')}].`,
      missingState,
    };
  }

  // Verify optimizer slots present for every trained param
  for (const p of Object.keys(refCheckpoint.optimizer.slots)) {
    if (!exported.optimizer.slots[p]) {
      return {
        status: 'rejected',
        tier,
        tierWPassed: true,
        tierSPassed: false,
        reason: `Tier ${tier} REJECTED: missing optimizer slot for '${p}'.`,
      };
    }
  }

  // Advance BOTH reference and restored checkpoint K steps independently
  const refAfter = stepGoldenTrainer(refCheckpoint, continuationSteps);
  const expAfter = stepGoldenTrainer(exported, continuationSteps);

  let maxDeltaDiff = 0;
  for (const name of paramNames) {
    maxDeltaDiff = Math.max(maxDeltaDiff, maxAbsDiff(refAfter.weights[name], expAfter.weights[name]));
  }

  const passed = maxDeltaDiff <= tolerance;
  return {
    status: passed ? 'accepted' : 'rejected',
    tier,
    tierWPassed: true,
    tierSPassed: tier === 'S' ? passed : undefined,
    tierMPassed: tier === 'M' ? passed : undefined,
    continuationSteps,
    maxPostStepParamDiff: maxDeltaDiff,
    tolerance,
    reason: passed
      ? `Tier ${tier} PASSED: cold restore matched reference over ${continuationSteps} training steps (max parameter diff ${maxDeltaDiff.toExponential(3)} <= ${tolerance.toExponential(3)}).`
      : `Tier ${tier} REJECTED: post-restore continuation diverged after ${continuationSteps} steps (max parameter diff ${maxDeltaDiff.toExponential(3)} > ${tolerance.toExponential(3)}).`,
  };
}

module.exports = {
  createInitialGoldenState,
  stepGoldenTrainer,
  evaluateModelHandoff,
};
