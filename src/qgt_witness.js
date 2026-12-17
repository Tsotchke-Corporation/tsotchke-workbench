'use strict';

/**
 * Tsotchke Workbench — Profile Q2: Quantum Geometric Tensor (Coordinate vs Gauge Invariance)
 *
 * Analytic two-level state: psi(theta, phi) = (cos(theta/2), e^{i*phi} sin(theta/2))
 * Q_ij = <d_i psi | (I - |psi><psi|) | d_j psi>
 * At (theta=pi/2, phi=0): Q_tt = 1/4, Q_pp = 1/4, Q_tp = i/4 (Omega = -2 Im Q = -1/2)
 * Under theta = a*u, phi = b*v (default a=2, b=-3):
 *   Q_uu = a^2 * 1/4 = 1, Q_vv = b^2 * 1/4 = 9/4, Q_uv = a*b*(i/4) = -3i/2, Omega_uv = -2 Im(Q_uv) = +3.
 * Pure gauge phase e^{i(c1*u + c2*v)} is projected out by (I - |psi><psi|).
 * Conjugation bug preserves Re(Q) (metric) and flips Im(Q) / Omega sign!
 * Singularity sentinel: theta == 0 -> phi direction is null (refuses metric inversion).
 */

function computeAnalyticQgt({ theta = Math.PI / 2, a = 2, b = -3, gaugeAlpha = 0, gaugeBeta = 0 } = {}) {
  const sinT = Math.sin(theta);
  const sin2 = sinT * sinT;
  const isSingular = Math.abs(sinT) < 1e-12;

  // Base (theta, phi) components: Q_tt = 1/4, Q_pp = sin^2(theta)/4, Q_tp = i*sin(theta)/4
  // Under Jacobian J = diag(a, b): Q_uu = a^2/4, Q_vv = b^2*sin^2(theta)/4, Q_uv = i*a*b*sin(theta)/4
  // Pure phase gauge e^{i*(gaugeAlpha*u + gaugeBeta*v)} contributes 0 after (I - |psi><psi|) projection!
  const qUU = (a * a) / 4;
  const qVV = (b * b * sin2) / 4;
  const qUVRe = 0;
  const qUVIm = (a * b * sinT) / 4;
  const omegaUV = -2 * qUVIm;

  return {
    theta,
    jacobian: { a, b },
    gaugePhaseApplied: { uCoeff: gaugeAlpha, vCoeff: gaugeBeta },
    isSingular,
    Q_uu: [qUU, 0],
    Q_vv: [qVV, 0],
    Q_uv: [qUVRe, qUVIm],
    berryCurvatureOmegaUV: omegaUV,
  };
}

function evaluateQgtWitness(spec) {
  const theta = typeof spec.theta === 'number' ? spec.theta : Math.PI / 2;
  const a = typeof spec.a === 'number' ? spec.a : 2;
  const b = typeof spec.b === 'number' ? spec.b : -3;
  const tol = typeof spec.tolerance === 'number' && spec.tolerance > 0 ? spec.tolerance : 1e-9;

  const expected = computeAnalyticQgt({
    theta,
    a,
    b,
    gaugeAlpha: Number(spec.gaugeAlpha || 0),
    gaugeBeta: Number(spec.gaugeBeta || 0),
  });

  if (spec.requireMetricInversion && expected.isSingular) {
    return {
      status: 'unsupported',
      reason: `Coordinate singularity at theta=${theta}: phi direction is null (det g = 0); refusing indiscriminate metric inversion.`,
      expected,
    };
  }

  const cand = spec.candidateQgt;
  if (!cand || typeof cand !== 'object') {
    return {
      status: 'accepted',
      reason: 'Analytic QGT reference computed (no candidate submitted to challenge).',
      expected,
    };
  }

  const dUU = Math.abs((cand.Q_uu?.[0] ?? NaN) - expected.Q_uu[0]);
  const dVV = Math.abs((cand.Q_vv?.[0] ?? NaN) - expected.Q_vv[0]);
  const dUVRe = Math.abs((cand.Q_uv?.[0] ?? NaN) - expected.Q_uv[0]);
  const dUVIm = Math.abs((cand.Q_uv?.[1] ?? NaN) - expected.Q_uv[1]);
  const dOmega = Math.abs((cand.berryCurvatureOmegaUV ?? NaN) - expected.berryCurvatureOmegaUV);
  const maxErr = Math.max(dUU, dVV, dUVRe, dUVIm, dOmega);

  const conjugationBugDetected =
    dUU <= tol &&
    dVV <= tol &&
    dUVRe <= tol &&
    Math.abs((cand.Q_uv?.[1] ?? NaN) + expected.Q_uv[1]) <= tol &&
    Math.abs(expected.Q_uv[1]) > tol;

  if (maxErr <= tol) {
    return {
      status: 'accepted',
      maxErr,
      expected,
      reason: `Candidate QGT matches analytic coordinate & gauge transform within ${tol.toExponential(1)} (Omega_uv=${expected.berryCurvatureOmegaUV}).`,
    };
  }
  return {
    status: 'rejected',
    maxErr,
    conjugationBugDetected,
    expected,
    reason: conjugationBugDetected
      ? `Conjugation bug detected: real metric matches (Q_uu=${expected.Q_uu[0]}, Q_vv=${expected.Q_vv[0]}), but Berry curvature Omega_uv sign is flipped (got ${cand.berryCurvatureOmegaUV}, expected ${expected.berryCurvatureOmegaUV}).`
      : `Candidate QGT diverges from analytic transform (max error ${maxErr.toExponential(3)} > ${tol.toExponential(1)}).`,
  };
}

module.exports = {
  computeAnalyticQgt,
  evaluateQgtWitness,
};
