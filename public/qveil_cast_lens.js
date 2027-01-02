/* Q-Veil Cast On-Device Curved-Geometry Feed Lens (UMD: Browser + Node.js) */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.QVeilCastLens = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const MAX_BALL_NORM = 0.99; // Strictly inside open unit Poincaré ball B^d (1 - ||x||^2 >= 0.0199)
  const MAX_VECTOR_DIM = 64;
  const MAX_FEED_ITEMS = 2048;
  const TOPIC_DIMENSIONS = Object.freeze(['musicCraft', 'techScience', 'trustedPeers', 'serendipity']);

  const DEFAULT_LENS_WEIGHTS = Object.freeze({
    chronological: 0.45,
    musicCraft: 0.50,
    techScience: 0.65,
    trustedPeers: 0.70,
    serendipity: 0.25,
  });

  const MUSIC_CRAFT_TAGS = new Set([
    'music', 'synth', 'modular', 'live-set', 'craft', 'woodwork', 'film', 'art', 'audio', 'vinyl', 'design', 'indie',
  ]);
  const TECH_SCIENCE_TAGS = new Set([
    'tech', 'science', 'quantum', 'crypto', 'pqc', 'physics', 'math', 'systems', 'code', 'linux', 'hardware', 'dsp', 'compiler', 'open-source',
  ]);

  function clamp01(v, fallback = 0.5) {
    const n = Number(v);
    if (!Number.isFinite(n)) return fallback;
    if (n <= 0) return 0;
    if (n >= 1) return 1;
    return n;
  }

  /**
   * Projects any R^d vector safely inside the open Poincaré ball { x : ||x|| <= MAX_BALL_NORM }.
   * Scales coordinates by maxAbs before squaring so large floats (e.g. 1e200) preserve exact direction
   * without squaring overflow to Infinity. Caps vector dimension to MAX_VECTOR_DIM.
   */
  function projectToPoincareBall(vec, maxNorm = MAX_BALL_NORM) {
    const cap = Number.isFinite(maxNorm) && maxNorm > 0 && maxNorm < 1 ? maxNorm : MAX_BALL_NORM;
    const arr = Array.isArray(vec) ? vec : [];
    const dim = Math.min(arr.length, MAX_VECTOR_DIM);
    const out = new Array(dim);
    let maxAbs = 0;
    for (let i = 0; i < dim; i++) {
      const val = Number(arr[i]);
      const clean = Number.isFinite(val) ? val : 0;
      out[i] = clean;
      const abs = Math.abs(clean);
      if (abs > maxAbs) maxAbs = abs;
    }
    if (maxAbs === 0) return out;
    let scaledSqSum = 0;
    for (let i = 0; i < dim; i++) {
      const s = out[i] / maxAbs;
      scaledSqSum += s * s;
    }
    const scaledNorm = Math.sqrt(scaledSqSum);
    if (scaledNorm > 0 && maxAbs > cap / scaledNorm) {
      const factor = cap / scaledNorm;
      for (let i = 0; i < dim; i++) {
        out[i] = (out[i] / maxAbs) * factor;
      }
    }
    return out;
  }

  /**
   * Computes Poincaré-ball hyperbolic distance:
   *   d_B(u, v) = arcosh(1 + 2 * ||u - v||^2 / ((1 - ||u||^2) * (1 - ||v||^2)))
   */
  function hyperbolicDistance(rawU, rawV) {
    const a = Array.isArray(rawU) ? rawU : [];
    const b = Array.isArray(rawV) ? rawV : [];
    const dim = Math.min(Math.max(a.length, b.length), MAX_VECTOR_DIM);
    if (dim === 0) return 0;
    const uPad = new Array(dim);
    const vPad = new Array(dim);
    for (let i = 0; i < dim; i++) {
      uPad[i] = i < a.length ? a[i] : 0;
      vPad[i] = i < b.length ? b[i] : 0;
    }
    const u = projectToPoincareBall(uPad);
    const v = projectToPoincareBall(vPad);

    let normU2 = 0;
    let normV2 = 0;
    let diff2 = 0;
    for (let i = 0; i < dim; i++) {
      normU2 += u[i] * u[i];
      normV2 += v[i] * v[i];
      const d = u[i] - v[i];
      diff2 += d * d;
    }
    if (diff2 === 0) return 0;
    const denom = Math.max(1e-12, (1 - normU2) * (1 - normV2));
    const arg = 1 + (2 * diff2) / denom;
    return Math.acosh(Math.max(1, arg));
  }

  function deterministicUnitHash(str, seed = 0) {
    const s = String(str || '') + ':' + String(seed || 0);
    let h = 2166136261 >>> 0;
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619) >>> 0;
    }
    return (h >>> 0) / 4294967295;
  }

  function buildUserLensVector(prefs = {}) {
    const musicCraft = clamp01(prefs.musicCraft, DEFAULT_LENS_WEIGHTS.musicCraft);
    const techScience = clamp01(prefs.techScience, DEFAULT_LENS_WEIGHTS.techScience);
    const trustedPeers = clamp01(prefs.trustedPeers, DEFAULT_LENS_WEIGHTS.trustedPeers);
    const serendipity = clamp01(prefs.serendipity, DEFAULT_LENS_WEIGHTS.serendipity);
    // Map [0, 1] slider preferences into signed Poincaré coordinates inside radius <= 0.85
    const raw = [
      (musicCraft - 0.5) * 1.1,
      (techScience - 0.5) * 1.1,
      (trustedPeers - 0.5) * 0.9,
      (serendipity - 0.5) * 0.8,
    ];
    return projectToPoincareBall(raw, 0.85);
  }

  function deriveItemTopicVector(item) {
    if (item && Array.isArray(item.topicVector) && item.topicVector.length > 0) {
      return projectToPoincareBall(item.topicVector, MAX_BALL_NORM);
    }
    const rawTags = Array.isArray(item && item.tags) ? item.tags.slice(0, MAX_VECTOR_DIM) : [];
    const tags = rawTags.map((t) => String(t).toLowerCase());
    let musicHits = 0;
    let techHits = 0;
    for (const t of tags) {
      if (MUSIC_CRAFT_TAGS.has(t)) musicHits += 1;
      if (TECH_SCIENCE_TAGS.has(t)) techHits += 1;
    }
    const musicCoord = musicHits > 0 ? Math.min(0.65, 0.25 + musicHits * 0.2) : -0.25;
    const techCoord = techHits > 0 ? Math.min(0.65, 0.25 + techHits * 0.2) : -0.25;
    const verified = Boolean(
      (item && item.trustedPeer) ||
      (item && item.provenance && item.provenance.verified) ||
      (item && item.provenanceVerified)
    );
    const trustCoord = verified ? 0.45 : -0.3;
    const idStr = String((item && (item.channelId || item.id)) || '');
    const noveltyCoord = (deterministicUnitHash(idStr, 17) - 0.5) * 0.7;
    return projectToPoincareBall([musicCoord, techCoord, trustCoord, noveltyCoord], 0.85);
  }

  /**
   * Ranks feed items purely on-device using Poincaré-ball hyperbolic geometry + transparent breakdown.
   * Zero server tracking, 100% deterministic ordering and tie-breaking.
   */
  function rankFeedHyperbolic(items, lensPrefs = {}, opts = {}) {
    const rawList = Array.isArray(items) ? items : [];
    const list = rawList.length > MAX_FEED_ITEMS ? rawList.slice(0, MAX_FEED_ITEMS) : rawList;
    const chronological = clamp01(lensPrefs.chronological, DEFAULT_LENS_WEIGHTS.chronological);
    const musicCraft = clamp01(lensPrefs.musicCraft, DEFAULT_LENS_WEIGHTS.musicCraft);
    const techScience = clamp01(lensPrefs.techScience, DEFAULT_LENS_WEIGHTS.techScience);
    const trustedPeers = clamp01(lensPrefs.trustedPeers, DEFAULT_LENS_WEIGHTS.trustedPeers);
    const serendipity = clamp01(lensPrefs.serendipity, DEFAULT_LENS_WEIGHTS.serendipity);

    const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
    const seed = Number.isFinite(opts.seed) ? opts.seed : 42;
    const userVec = buildUserLensVector({ musicCraft, techScience, trustedPeers, serendipity });

    const scored = list.map((item, idx) => {
      const id = String((item && (item.channelId || item.id)) || `item-${idx}`);
      const itemVec = deriveItemTopicVector(item);
      const hDist = hyperbolicDistance(userVec, itemVec);

      // Curvature attenuation: higher serendipity widens the hyperbolic neighborhood
      const decaySlope = 1.25 - 0.65 * serendipity;
      const geometryScore = 1 / (1 + hDist * decaySlope);

      const createdAt = Number.isFinite(item && item.createdAt) ? item.createdAt : nowMs;
      const ageHours = Math.max(0, (nowMs - createdAt) / (3600 * 1000));
      const halfLifeHours = 4 + 20 * (1 - chronological);
      const recencyScore = Math.exp(-ageHours / halfLifeHours);

      const isTrusted = Boolean(
        (item && item.trustedPeer) ||
        (item && item.provenance && item.provenance.verified) ||
        (item && item.provenanceVerified)
      );
      const trustScore = isTrusted ? 1 : 0;
      const exploreScore = deterministicUnitHash(id, seed);

      // Convex weighted combination plus explicit transparent components
      const geoWeight = 0.50 * (1 - 0.45 * chronological);
      const recWeight = 0.15 + 0.45 * chronological;
      const trustWeight = 0.25 * trustedPeers;
      const exploreWeight = 0.22 * serendipity;
      const totalWeight = geoWeight + recWeight + trustWeight + exploreWeight || 1;

      const rawScore = (
        geoWeight * geometryScore +
        recWeight * recencyScore +
        trustWeight * trustScore +
        exploreWeight * exploreScore
      ) / totalWeight;

      const score = Math.round(rawScore * 1e9) / 1e9;

      const reasons = [];
      reasons.push(`Poincare d=${hDist.toFixed(2)}`);
      if (recencyScore >= 0.7 && chronological >= 0.4) reasons.push('recent');
      if (isTrusted && trustedPeers >= 0.4) reasons.push('verified provenance');
      if (serendipity >= 0.5 && exploreScore >= 0.6) reasons.push('serendipity pick');

      return {
        item,
        id,
        createdAt,
        score,
        hyperbolicDistance: Math.round(hDist * 1e6) / 1e6,
        userVector: userVec,
        itemVector: itemVec,
        breakdown: {
          geometryScore: Math.round(geometryScore * 1000) / 1000,
          recencyScore: Math.round(recencyScore * 1000) / 1000,
          trustScore,
          serendipityScore: Math.round(exploreScore * 1000) / 1000,
          whyYouSeeThis: reasons.join(' · '),
        },
      };
    });

    scored.sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      if (b.createdAt !== a.createdAt) return b.createdAt - a.createdAt;
      return a.id < b.id ? -1 : (a.id > b.id ? 1 : 0);
    });

    return scored;
  }

  return {
    MAX_BALL_NORM,
    MAX_VECTOR_DIM,
    MAX_FEED_ITEMS,
    TOPIC_DIMENSIONS,
    DEFAULT_LENS_WEIGHTS,
    projectToPoincareBall,
    hyperbolicDistance,
    buildUserLensVector,
    deriveItemTopicVector,
    rankFeedHyperbolic,
  };
});
