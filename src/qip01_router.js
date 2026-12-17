'use strict';

/**
 * QIP-01 Three-Lane Overlay Router (Overlay-Only — No Clearnet Exit Nodes)
 *
 * Lanes:
 *   - Lane 0 ('direct'):     0-hop direct QIP-01 E2E session (lowest latency; remote sees peer address).
 *   - Lane 1 ('relay_1hop'): 1-hop overlay relay forwarding opaque QIP-01 ciphertext by nextHopId
 *                            (relay cannot read E2E payload, but observes connection metadata/timing).
 *   - Lane 2 ('onion_2hop'): 2-hop layered PQ-Onion over distinct Guard + Overlay-Exit relays
 *                            (Guard sees initiator + Relay2; Relay2 sees Guard + Destination;
 *                             neither relay sees both endpoints or E2E plaintext).
 *
 * Strict Fail-Closed Exposure Policy:
 *   Selecting a stricter lane NEVER silently downgrades to direct delivery if relays are unavailable.
 */

const { establishQip01SessionPair } = require('./qip01_protocol');

class Qip01RelayNode {
  constructor(relayIdentity) {
    this.identity = relayIdentity;
    this.id = relayIdentity.scopedIdHex;
    this.observedHops = [];
  }

  /**
   * Lane 1: Forwards an opaque E2E frame to nextHopId without decrypting it.
   */
  forwardOpaque(envelope) {
    if (!envelope || !envelope.nextHopId || !envelope.opaqueFrame) {
      throw new Error('Invalid Lane 1 relay envelope');
    }
    this.observedHops.push({
      lane: 'relay_1hop',
      nextHopId: envelope.nextHopId,
      ciphertextBytes: Buffer.from(envelope.opaqueFrame.ciphertextB64, 'base64').length,
      sawPlaintext: false,
    });
    return { nextHopId: envelope.nextHopId, frame: envelope.opaqueFrame };
  }

  /**
   * Lane 2: Peels exactly ONE PQ-Onion layer using this relay's QIP-01 hop session.
   */
  peelOnionLayer(relayHopSession, onionFrame) {
    const peeled = relayHopSession.decrypt(onionFrame);
    if (!peeled || !peeled.nextHopId || !peeled.innerFrame) {
      throw new Error('Malformed QIP-01 onion layer');
    }
    this.observedHops.push({
      lane: 'onion_2hop',
      nextHopId: peeled.nextHopId,
      sawPlaintext: false,
    });
    return peeled;
  }
}

/**
 * Routes a payload strictly under the requested exposure policy ('direct', 'relay_1hop', 'onion_2hop').
 * Fails closed if the requested lane's relay requirements are not met.
 */
function routeQip01Payload({
  lane,
  initiatorIdentity,
  destinationIdentity,
  relays = [],
  payload,
  qkdKey = null,
}) {
  if (!['direct', 'relay_1hop', 'onion_2hop'].includes(lane)) {
    throw new Error(`Unsupported QIP-01 lane '${lane}'`);
  }

  // Establish E2E mutual ephemeral QIP-01 session between Initiator and Destination
  const { initiatorSession: e2eInit, responderSession: e2eDest } = establishQip01SessionPair(
    initiatorIdentity,
    destinationIdentity,
    { qkdKey },
  );
  const e2eFrame = e2eInit.encrypt(payload, { lane });

  if (lane === 'direct') {
    const delivered = e2eDest.decrypt(e2eFrame);
    return {
      lane: 'direct',
      hopsTraversed: 0,
      deliveredPayload: delivered,
      e2eTranscriptHashHex: e2eInit.transcriptHashHex,
      qkdMixed: e2eInit.qkdMixed,
    };
  }

  if (lane === 'relay_1hop') {
    if (!Array.isArray(relays) || relays.length < 1 || !(relays[0] instanceof Qip01RelayNode)) {
      throw new Error('FAIL-CLOSED: Lane 1 (relay_1hop) requires at least 1 Qip01RelayNode; refusing silent downgrade to direct.');
    }
    const relay = relays[0];
    const forwarded = relay.forwardOpaque({
      nextHopId: destinationIdentity.scopedIdHex,
      opaqueFrame: e2eFrame,
    });
    if (forwarded.nextHopId !== destinationIdentity.scopedIdHex) {
      throw new Error('Relay routing mismatch');
    }
    const delivered = e2eDest.decrypt(forwarded.frame);
    return {
      lane: 'relay_1hop',
      hopsTraversed: 1,
      relayId: relay.id,
      deliveredPayload: delivered,
      e2eTranscriptHashHex: e2eInit.transcriptHashHex,
      qkdMixed: e2eInit.qkdMixed,
    };
  }

  // Lane 2: 2-Hop Layered PQ-Onion (Guard + Overlay-Exit)
  if (!Array.isArray(relays) || relays.length < 2) {
    throw new Error('FAIL-CLOSED: Lane 2 (onion_2hop) requires 2 distinct Qip01RelayNodes; refusing silent downgrade.');
  }
  const [guardRelay, exitRelay] = relays;
  if (!(guardRelay instanceof Qip01RelayNode) || !(exitRelay instanceof Qip01RelayNode) || guardRelay.id === exitRelay.id) {
    throw new Error('FAIL-CLOSED: Lane 2 (onion_2hop) requires 2 distinct valid Qip01RelayNodes.');
  }

  // Separate ephemeral QIP-01 hop sessions to Guard and Overlay-Exit relays
  const { initiatorSession: toGuard, responderSession: guardHopSession } = establishQip01SessionPair(
    initiatorIdentity,
    guardRelay.identity,
  );
  const { initiatorSession: toExit, responderSession: exitHopSession } = establishQip01SessionPair(
    initiatorIdentity,
    exitRelay.identity,
  );

  // Wrap inner onion layer for Overlay-Exit relay (points only to Destination)
  const exitOnionFrame = toExit.encrypt(
    { nextHopId: destinationIdentity.scopedIdHex, innerFrame: e2eFrame },
    { hop: 'exit_overlay' },
  );

  // Wrap outer onion layer for Guard relay (points only to Overlay-Exit relay)
  const guardOnionFrame = toGuard.encrypt(
    { nextHopId: exitRelay.id, innerFrame: exitOnionFrame },
    { hop: 'guard' },
  );

  // Hop 1: Guard peels outer layer -> sees ONLY exitRelay.id
  const afterGuard = guardRelay.peelOnionLayer(guardHopSession, guardOnionFrame);
  if (afterGuard.nextHopId !== exitRelay.id) throw new Error('Guard onion routing error');

  // Hop 2: Overlay-Exit peels inner layer -> sees ONLY destinationIdentity.scopedIdHex
  const afterExit = exitRelay.peelOnionLayer(exitHopSession, afterGuard.innerFrame);
  if (afterExit.nextHopId !== destinationIdentity.scopedIdHex) throw new Error('Exit-overlay onion routing error');

  // Destination decrypts E2E QIP-01 payload
  const delivered = e2eDest.decrypt(afterExit.innerFrame);

  return {
    lane: 'onion_2hop',
    hopsTraversed: 2,
    guardRelayId: guardRelay.id,
    exitRelayId: exitRelay.id,
    deliveredPayload: delivered,
    e2eTranscriptHashHex: e2eInit.transcriptHashHex,
    qkdMixed: e2eInit.qkdMixed,
  };
}

module.exports = {
  Qip01RelayNode,
  routeQip01Payload,
};
