'use strict';

/**
 * Standard DSSE (Dead Simple Signing Envelope) + in-toto Statement v1 support.
 *
 * Security invariants (strictly enforced):
 *  1. Signatures bind exact DSSE PAE bytes over `payloadType` and the exact raw decoded
 *     `payload` bytes — NEVER reserialized JSON.
 *  2. in-toto `_type`, `predicateType`, and `subject[].digest.sha256` are checked separately.
 *  3. `sig.keyid` NEVER confers trust. Verification requires a caller-supplied pinned
 *     `trustPolicy` (`trustedKeys` map + optional `expiresAt` freshness check).
 *  4. Missing or stale trust evidence produces an explicit non-green status
 *     (`unpinned_trust_policy` or `stale_trust_policy`), never a green pass.
 */

const crypto = require('node:crypto');
const { canonicalJson, sha256Hex } = require('./card');

const IN_TOTO_STATEMENT_V1 = 'https://in-toto.io/Statement/v1';
const DSSE_PAYLOAD_TYPE_IN_TOTO = 'application/vnd.in-toto+json';
const WORKBENCH_PREDICATE_TYPE_V1 = 'https://tsotchke.org/workbench/verifiable-check/v1';

/**
 * DSSE Pre-Authentication Encoding (PAE):
 *   "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body
 */
function dssePae(payloadType, payloadBytes) {
  const typeBuf = Buffer.from(String(payloadType), 'utf8');
  const bodyBuf = Buffer.isBuffer(payloadBytes) ? payloadBytes : Buffer.from(payloadBytes);
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${typeBuf.length} `, 'ascii'),
    typeBuf,
    Buffer.from(` ${bodyBuf.length} `, 'ascii'),
    bodyBuf,
  ]);
}

function buildInTotoStatementForCard(card) {
  if (!card || !card.jobId || !card.verifierVerdict) {
    throw new Error('Valid Tsotchke Workbench Runnable Card required');
  }
  const canonicalCardBytes = Buffer.from(canonicalJson(card), 'utf8');
  const cardSha256 = sha256Hex(canonicalCardBytes);

  return {
    _type: IN_TOTO_STATEMENT_V1,
    subject: [
      {
        name: `${card.jobId}.json`,
        digest: { sha256: cardSha256 },
      },
    ],
    predicateType: WORKBENCH_PREDICATE_TYPE_V1,
    predicate: {
      schemaVersion: card.schemaVersion,
      jobId: card.jobId,
      executionId: card.executionId,
      parentJobId: card.parentJobId || null,
      jobType: card.job?.jobType,
      programScope: card.job?.spec?.programScope || 'reusable_gate_body',
      providerId: card.providerResult?.providerId,
      verifierId: card.verifierVerdict?.verifierId,
      verdictStatus: card.verifierVerdict?.status,
      declaredScope: card.verifierVerdict?.declaredScope,
      settlementRail: card.settlement?.rail || 'none',
      settlementStatus: card.settlement?.status || 'no_payment_required',
      attestationType: card.attestation?.type || 'none',
      honestLimits: {
        signatureEstablishes: 'byte_authenticity_under_pinned_key_only',
        timestampEstablishes: 'existence_at_time_not_mathematical_correctness',
        offlineRevocationStatus: 'unknown_without_fresh_trusted_snapshot',
      },
    },
  };
}

function signDsseInTotoEnvelope(statement, { keyId, privateKey }) {
  const payloadBytes = Buffer.from(JSON.stringify(statement, null, 2), 'utf8');
  const pae = dssePae(DSSE_PAYLOAD_TYPE_IN_TOTO, payloadBytes);
  const sigBuf = crypto.sign(null, pae, privateKey);
  return {
    payloadType: DSSE_PAYLOAD_TYPE_IN_TOTO,
    payload: payloadBytes.toString('base64'),
    signatures: [
      {
        keyid: String(keyId || ''),
        sig: sigBuf.toString('base64'),
      },
    ],
  };
}

/**
 * Verifies a DSSE + in-toto v1 envelope strictly against exact raw payload bytes
 * and a caller-supplied pinned trustPolicy.
 */
function verifyDsseInTotoEnvelope(envelope, { expectedCardBytes, trustPolicy, evaluationTime } = {}) {
  const result = {
    envelopeSyntaxValid: false,
    artifactIntegrityStatus: 'failed',
    attestationTrustStatus: 'unpinned_trust_policy',
    inTotoSchemaValid: false,
    cannotEstablish: [
      'offline_revocation_status_without_fresh_snapshot',
      'mathematical_correctness_from_signature_or_timestamp_alone',
    ],
    checks: [],
    statement: null,
  };

  if (!envelope || typeof envelope !== 'object' || typeof envelope.payload !== 'string' || !Array.isArray(envelope.signatures)) {
    result.checks.push({ name: 'dsse_envelope_syntax', passed: false, detail: 'Missing payload or signatures array' });
    return result;
  }

  if (envelope.payloadType !== DSSE_PAYLOAD_TYPE_IN_TOTO) {
    result.checks.push({ name: 'dsse_payload_type', passed: false, detail: `Unexpected payloadType: ${envelope.payloadType}` });
    return result;
  }

  // Decode EXACT raw bytes — NEVER reserialize JSON before signature check!
  const rawPayloadBytes = Buffer.from(envelope.payload, 'base64');
  let statement;
  try {
    statement = JSON.parse(rawPayloadBytes.toString('utf8'));
  } catch {
    result.checks.push({ name: 'in_toto_json_parse', passed: false, detail: 'Decoded payload is not valid JSON' });
    return result;
  }

  result.envelopeSyntaxValid = true;
  result.statement = statement;
  result.checks.push({ name: 'dsse_envelope_syntax', passed: true });

  // Separate in-toto v1 statementType, predicateType, and subject digest checks
  const typeOk = statement._type === IN_TOTO_STATEMENT_V1;
  const predOk = statement.predicateType === WORKBENCH_PREDICATE_TYPE_V1;
  const hasSubject = Array.isArray(statement.subject) && statement.subject.length > 0 && typeof statement.subject[0]?.digest?.sha256 === 'string';
  result.inTotoSchemaValid = typeOk && predOk && hasSubject;
  result.checks.push({ name: 'in_toto_statement_type', passed: typeOk, detail: statement._type });
  result.checks.push({ name: 'in_toto_predicate_type', passed: predOk, detail: statement.predicateType });
  result.checks.push({ name: 'in_toto_subject_present', passed: hasSubject });

  // 1. Artifact Integrity check (against expectedCardBytes if supplied)
  if (expectedCardBytes != null && hasSubject) {
    const actualSha = sha256Hex(Buffer.isBuffer(expectedCardBytes) ? expectedCardBytes : Buffer.from(expectedCardBytes));
    const digestOk = actualSha === statement.subject[0].digest.sha256;
    result.artifactIntegrityStatus = digestOk ? 'verified' : 'mismatch';
    result.checks.push({ name: 'subject_sha256_matches_card', passed: digestOk });
  } else if (hasSubject) {
    result.artifactIntegrityStatus = 'digest_declared_not_cross_checked';
    result.cannotEstablish.push('card_bytes_not_supplied_for_subject_digest_comparison');
  }

  // 2. Execution Attestation Trust check (NEVER let envelope keyid confer trust!)
  const trustedKeys = trustPolicy && trustPolicy.trustedKeys && typeof trustPolicy.trustedKeys === 'object'
    ? Object.entries(trustPolicy.trustedKeys)
    : [];

  if (trustedKeys.length === 0) {
    result.attestationTrustStatus = 'unpinned_trust_policy';
    result.checks.push({
      name: 'trust_policy_pinned',
      passed: false,
      detail: 'No pinned trustedKeys supplied; envelope keyid never confers trust',
    });
    return result;
  }

  // Freshness check on trustPolicy
  const nowMs = evaluationTime ? Date.parse(evaluationTime) : Date.now();
  if (trustPolicy.expiresAt && Number.isFinite(Date.parse(trustPolicy.expiresAt)) && nowMs > Date.parse(trustPolicy.expiresAt)) {
    result.attestationTrustStatus = 'stale_trust_policy';
    result.checks.push({
      name: 'trust_policy_freshness',
      passed: false,
      detail: `Trust policy expired at ${trustPolicy.expiresAt}`,
    });
    return result;
  }

  // Verify exact raw PAE bytes against pinned keys (ignoring untrusted keyid hints for trust)
  const pae = dssePae(envelope.payloadType, rawPayloadBytes);
  let matchedPinnedKeyName = null;
  for (const sigEntry of envelope.signatures) {
    if (!sigEntry || typeof sigEntry.sig !== 'string') continue;
    const sigBuf = Buffer.from(sigEntry.sig, 'base64');
    for (const [pinnedName, pubKeyPemOrObj] of trustedKeys) {
      try {
        const pubKey = typeof pubKeyPemOrObj === 'string'
          ? crypto.createPublicKey(pubKeyPemOrObj)
          : pubKeyPemOrObj;
        if (crypto.verify(null, pae, pubKey, sigBuf)) {
          matchedPinnedKeyName = pinnedName;
          break;
        }
      } catch {
        // continue checking other pinned keys
      }
    }
    if (matchedPinnedKeyName) break;
  }

  if (matchedPinnedKeyName) {
    result.attestationTrustStatus = 'trusted';
    result.matchedPinnedKey = matchedPinnedKeyName;
    result.checks.push({ name: 'dsse_pae_signature_verified', passed: true, detail: `Verified by pinned key: ${matchedPinnedKeyName}` });
  } else {
    result.attestationTrustStatus = 'signature_invalid_or_untrusted_key';
    result.checks.push({ name: 'dsse_pae_signature_verified', passed: false, detail: 'No pinned key verified exact PAE bytes' });
  }

  return result;
}

module.exports = {
  IN_TOTO_STATEMENT_V1,
  DSSE_PAYLOAD_TYPE_IN_TOTO,
  WORKBENCH_PREDICATE_TYPE_V1,
  dssePae,
  buildInTotoStatementForCard,
  signDsseInTotoEnvelope,
  verifyDsseInTotoEnvelope,
};
