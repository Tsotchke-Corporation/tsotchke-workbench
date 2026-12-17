'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {
  QIP01_PROTOCOL_ID,
  generateScopedIdentity,
  qip01InitiatorHello,
  qip01ResponderAccept,
  qip01InitiatorFinish,
  establishQip01SessionPair,
} = require('../src/qip01_protocol');
const { Qip01RelayNode, routeQip01Payload } = require('../src/qip01_router');

test('QIP-01: 3-message mutual ephemeral PQ-Noise XX handshake + SPQR epoch ratchet + ETSI QKD key combiner', () => {
  const alice = generateScopedIdentity('ephemeral_client');
  const bob = generateScopedIdentity('provider');
  assert.notEqual(alice.scopedIdHex, bob.scopedIdHex);

  // 1. Mutual ephemeral handshake with optional ETSI GS QKD 014 key material
  const qkdKey0 = crypto.randomBytes(32);
  const { initiatorSession: aSess, responderSession: bSess } = establishQip01SessionPair(alice, bob, { qkdKey: qkdKey0 });
  assert.equal(aSess.protocol, QIP01_PROTOCOL_ID);
  assert.equal(aSess.transcriptHashHex, bSess.transcriptHashHex);
  assert.equal(aSess.qkdMixed, true);
  assert.equal(bSess.qkdMixed, true);

  // 2. Epoch 0 bidirectional encryption & replay rejection
  const f0 = aSess.encrypt({ msg: 'epoch-0-hello', step: 1 });
  assert.deepEqual(bSess.decrypt(f0), { msg: 'epoch-0-hello', step: 1 });
  assert.throws(() => bSess.decrypt(f0), /replay rejected/);

  // 3. SPQR-style epoch ratchet (Epoch 0 -> Epoch 1) with fresh ephemeral X25519 + ML-KEM-1024 + fresh QKD key
  const qkdKey1 = crypto.randomBytes(32);
  const offerFrame = aSess.initiateRekeyOffer();
  const commitFrame = bSess.acceptRekeyOfferAndCommit(offerFrame, { qkdKey: qkdKey1 });
  const fin = aSess.finalizeRekeyCommit(commitFrame, { qkdKey: qkdKey1 });
  assert.equal(fin.epoch, 1);
  assert.equal(bSess.epoch, 1);

  // 4. Epoch 1 traffic succeeds; stale Epoch 0 frame is rejected!
  const f1 = aSess.encrypt({ msg: 'epoch-1-ratcheted' });
  assert.equal(f1.epoch, 1);
  assert.deepEqual(bSess.decrypt(f1), { msg: 'epoch-1-ratcheted' });
  assert.throws(() => bSess.decrypt(f0), /stale or mismatched epoch/);

  // 5. Tampered responder ML-DSA-87 signature fails handshake closed
  const { state: iState, msg1 } = qip01InitiatorHello();
  const { msg2 } = qip01ResponderAccept(bob, msg1);
  const badSig = Buffer.from(msg2.responderSigs.mldsa87SigB64, 'base64');
  badSig[0] ^= 0xff;
  assert.throws(
    () => qip01InitiatorFinish(iState, alice, { ...msg2, responderSigs: { ...msg2.responderSigs, mldsa87SigB64: badSig.toString('base64') } }),
    /ML-DSA-87/,
  );
});

test('QIP-01 3-Lane Router: Direct, Lane 1 Blind Relay, Lane 2 2-Hop PQ-Onion & strict fail-closed exposure policy', () => {
  const client = generateScopedIdentity('ephemeral_client');
  const dest = generateScopedIdentity('provider');
  const guard = new Qip01RelayNode(generateScopedIdentity('relay'));
  const exitOverlay = new Qip01RelayNode(generateScopedIdentity('relay'));

  // 1. Lane 0: Direct
  const r0 = routeQip01Payload({
    lane: 'direct',
    initiatorIdentity: client,
    destinationIdentity: dest,
    payload: { job: 'Q0-direct', v: 1 },
  });
  assert.equal(r0.hopsTraversed, 0);
  assert.deepEqual(r0.deliveredPayload, { job: 'Q0-direct', v: 1 });

  // 2. Lane 1: Blind Relay (relay forwards opaque ciphertext, never sees plaintext)
  const r1 = routeQip01Payload({
    lane: 'relay_1hop',
    initiatorIdentity: client,
    destinationIdentity: dest,
    relays: [guard],
    payload: { job: 'Q1-relay', v: 2 },
  });
  assert.equal(r1.hopsTraversed, 1);
  assert.deepEqual(r1.deliveredPayload, { job: 'Q1-relay', v: 2 });
  assert.equal(guard.observedHops[0].sawPlaintext, false);

  // 3. Lane 2: 2-Hop PQ-Onion (Guard sees only exitOverlay; exitOverlay sees only dest; neither sees plaintext)
  const r2 = routeQip01Payload({
    lane: 'onion_2hop',
    initiatorIdentity: client,
    destinationIdentity: dest,
    relays: [guard, exitOverlay],
    payload: { job: 'Q2-onion', secret: 'pq-layered' },
  });
  assert.equal(r2.hopsTraversed, 2);
  assert.deepEqual(r2.deliveredPayload, { job: 'Q2-onion', secret: 'pq-layered' });
  const guardOnionObs = guard.observedHops.find((h) => h.lane === 'onion_2hop');
  const exitOnionObs = exitOverlay.observedHops.find((h) => h.lane === 'onion_2hop');
  assert.equal(guardOnionObs.nextHopId, exitOverlay.id);
  assert.equal(exitOnionObs.nextHopId, dest.scopedIdHex);
  assert.equal(guardOnionObs.sawPlaintext, false);
  assert.equal(exitOnionObs.sawPlaintext, false);

  // 4. FAIL-CLOSED: requesting onion_2hop with <2 distinct relays MUST throw (no silent downgrade!)
  assert.throws(
    () => routeQip01Payload({ lane: 'onion_2hop', initiatorIdentity: client, destinationIdentity: dest, relays: [guard], payload: {} }),
    /FAIL-CLOSED/,
  );
  assert.throws(
    () => routeQip01Payload({ lane: 'onion_2hop', initiatorIdentity: client, destinationIdentity: dest, relays: [guard, guard], payload: {} }),
    /FAIL-CLOSED/,
  );
  assert.throws(
    () => routeQip01Payload({ lane: 'relay_1hop', initiatorIdentity: client, destinationIdentity: dest, relays: [], payload: {} }),
    /FAIL-CLOSED/,
  );
});
