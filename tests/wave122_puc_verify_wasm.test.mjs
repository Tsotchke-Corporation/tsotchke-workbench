import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const {
  createWorkbenchServer,
  blake2b256,
  computePucReceiptDigest,
  executeEshkolPucPolicyWasm,
} = require('../server.js');
const { loadMoonlabPqcWasm } = require('../public/moonlab_pqc_wasm.js');

const PQC_WASM_BYTES = new Uint8Array(
  fs.readFileSync(path.join(REPO_ROOT, 'public', 'wasm', 'moonlab_pqc.wasm'))
);
const pqcPromise = loadMoonlabPqcWasm(PQC_WASM_BYTES);

function extractRawEd25519Pub(publicKey) {
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  return spki.subarray(spki.length - 32);
}

async function generateJsPqIdentity(role = 'puc_worker', includeSlhShake = false) {
  const pqc = await pqcPromise;
  const ed = crypto.generateKeyPairSync('ed25519');
  const edPub = extractRawEd25519Pub(ed.publicKey);
  const dsa = pqc.mldsa87Keygen();
  const slh = includeSlhShake ? pqc.slhdsaShake128fKeygen() : null;
  const slhPub = slh ? Buffer.from(slh.publicKey) : Buffer.alloc(0);

  const idHex = crypto.createHash('sha3-256')
    .update(`qveil-id:${role}:`)
    .update(edPub)
    .update(slhPub)
    .update(Buffer.from(dsa.publicKey))
    .digest('hex');

  return {
    role,
    idHex,
    edPriv: ed.privateKey,
    edPub,
    dsaPriv: dsa.secretKey,
    dsaPub: Buffer.from(dsa.publicKey),
    slhPriv: slh ? slh.secretKey : null,
    slhPub,
    slhAlg: includeSlhShake ? 'slh-dsa-shake-128f' : '',
    publicIdentity() {
      const pub = {
        role,
        idHex,
        edPub: edPub.toString('base64'),
        dsaPub: Buffer.from(dsa.publicKey).toString('base64'),
      };
      if (slh) {
        pub.slhPub = slhPub.toString('base64');
        pub.slhAlg = 'slh-dsa-shake-128f';
      }
      return pub;
    },
    async sign(digestBuf) {
      const edSig = crypto.sign(null, digestBuf, ed.privateKey);
      const dsaSig = Buffer.from(pqc.mldsa87Sign(dsa.secretKey, new Uint8Array(digestBuf)));
      const out = {
        edSig: edSig.toString('base64'),
        dsaSig: dsaSig.toString('base64'),
      };
      if (slh) {
        const slhSig = Buffer.from(pqc.slhdsaShake128fSign(slh.secretKey, new Uint8Array(digestBuf)));
        out.slhSig = slhSig.toString('base64');
        out.slhAlg = 'slh-dsa-shake-128f';
      }
      return out;
    },
  };
}

async function buildSignedJsReceipt(worker, overrides = {}) {
  const nowSec = Math.floor(Date.now() / 1000);
  const inputMerkleRoot = overrides.inputMerkleRoot || crypto.randomBytes(32).toString('hex');
  const outputMerkleRoot = overrides.outputMerkleRoot || crypto.randomBytes(32).toString('hex');
  const nonceHex = (overrides.nonceHex || overrides.nonce || crypto.randomBytes(16).toString('hex')).toLowerCase();
  const base = {
    jobId: overrides.jobId || `job-js-${crypto.randomBytes(6).toString('hex')}`,
    workerId: overrides.workerId || worker.idHex,
    jobClass: overrides.jobClass ?? 0,
    computeUnits: overrides.computeUnits ?? 100,
    unitRate: overrides.unitRate ?? 25,
    maxReward: overrides.maxReward ?? 10000,
    verifierCount: overrides.verifierCount ?? 2,
    minQuorum: overrides.minQuorum ?? 2,
    completedAtUnix: overrides.completedAtUnix ?? overrides.completedAt ?? nowSec - 5,
    deadlineUnix: overrides.deadlineUnix ?? overrides.deadlineAt ?? nowSec + 3600,
    nonceHex,
    inputMerkleRoot,
    outputMerkleRoot,
  };
  const digest = computePucReceiptDigest({
    jobId: base.jobId,
    workerId: base.workerId,
    jobClass: base.jobClass,
    inputMerkleRootBuf: Buffer.from(base.inputMerkleRoot, 'hex'),
    outputMerkleRootBuf: Buffer.from(base.outputMerkleRoot, 'hex'),
    computeUnits: base.computeUnits,
    completedAt: base.completedAtUnix,
    deadlineAt: base.deadlineUnix,
    normNonce: base.nonceHex,
  });
  const workerSig = await worker.sign(digest);
  return {
    receipt: {
      ...base,
      workerPub: worker.publicIdentity(),
      workerSig,
    },
    digest,
  };
}

function makeTempWalPath(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wave122-puc-wal-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return path.join(dir, 'puc_nonces.wal.jsonl');
}

async function startServer(options) {
  const srv = createWorkbenchServer(options);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${srv.address().port}`;
  return {
    srv,
    base,
    close: () => new Promise((resolve) => srv.close(resolve)),
  };
}

async function postVerify(base, payload) {
  const res = await fetch(`${base}/api/qveil/puc/verify`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const json = await res.json();
  return { status: res.status, headers: res.headers, json };
}

test('Wave 122C #1: Valid signed PUC receipt executes REAL Eshkol WASM + verifies Ed25519 + ML-DSA-87 + SLH-DSA-SHAKE-128f -> HTTP 200, replay -> HTTP 409, persists across server restart via WAL', async (t) => {
  const walPath = makeTempWalPath(t);
  const worker = await generateJsPqIdentity('puc_worker', true);

  // Direct check that Eshkol WASM verifier executes and passes all 4 witness lines.
  const directWasm = await executeEshkolPucPolicyWasm();
  assert.equal(directWasm.passed, true);
  assert.deepEqual(directWasm.witnessLines, [1, 1, 1, 1]);

  // Instance 1
  const s1 = await startServer({ pucNonceWalPath: walPath });
  const { receipt, digest } = await buildSignedJsReceipt(worker, {
    jobClass: 1,
    computeUnits: 100,
    unitRate: 25,
    maxReward: 10000,
  });

  try {
    const r1 = await postVerify(s1.base, receipt);
    assert.equal(r1.status, 200, `expected 200, got ${r1.status}: ${JSON.stringify(r1.json)}`);
    assert.equal(r1.json.ok, true);
    assert.equal(r1.json.reward, 2500);
    assert.equal(r1.json.jobClassName, 'georefine_quant');
    assert.equal(r1.json.wasmPolicyModule, '/wasm/eshkol_qveil_puc_verify.wasm');
    assert.equal(r1.json.wasmWitnessPassed, true);
    assert.equal(r1.json.digestHex, digest.toString('hex'));
    assert.deepEqual(r1.json.verifiedAlgorithms, ['ed25519', 'ml-dsa-87', 'slh-dsa-shake-128f']);

    // Immediate replay of same receipt -> HTTP 409
    const rReplay = await postVerify(s1.base, receipt);
    assert.equal(rReplay.status, 409);
    assert.equal(rReplay.json.ok, false);
    assert.match(rReplay.json.error, /replay/i);

    // Anti-CPU-DoS check: replay with CORRUPTED signatures MUST STILL return HTTP 409
    // (proving replay lookup happens BEFORE expensive WASM / PQ signature verification!)
    const badReplay = structuredClone(receipt);
    badReplay.workerSig.dsaSig = Buffer.alloc(4627, 0xff).toString('base64');
    badReplay.workerSig.edSig = Buffer.alloc(64, 0xaa).toString('base64');
    const rFastReplay = await postVerify(s1.base, badReplay);
    assert.equal(rFastReplay.status, 409);
    assert.equal(rFastReplay.json.ok, false);
  } finally {
    await s1.close();
  }

  // Confirm durable WAL file on disk recorded the nonce.
  assert.ok(fs.existsSync(walPath), 'WAL file must exist after accepting a receipt');
  const walContent = fs.readFileSync(walPath, 'utf8');
  assert.ok(walContent.includes(receipt.nonceHex), 'WAL file must contain accepted nonceHex');

  // Instance 2: restart server with the SAME WAL path -> replay MUST STILL return HTTP 409!
  const s2 = await startServer({ pucNonceWalPath: walPath });
  try {
    const rRestartReplay = await postVerify(s2.base, receipt);
    assert.equal(rRestartReplay.status, 409, `expected 409 after server restart with same WAL, got ${rRestartReplay.status}`);
    assert.equal(rRestartReplay.json.ok, false);
  } finally {
    await s2.close();
  }
});

test('Wave 122C #2: Real Go SignPUCReceipt (Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-128f) + 2 Go Verifier Attestations verify 100% bit-exact on POST /api/qveil/puc/verify', async (t) => {
  const walPath = makeTempWalPath(t);
  const tmpGoDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wave122-go-sign-'));
  t.after(() => fs.rmSync(tmpGoDir, { recursive: true, force: true }));

  fs.writeFileSync(path.join(tmpGoDir, 'main.go'), `package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

func main() {
	worker, err := qveil.GenerateScopedIdentity("puc_worker")
	if err != nil { panic(err) }
	v1, err := qveil.GenerateScopedIdentity("puc_verifier")
	if err != nil { panic(err) }
	v2, err := qveil.GenerateScopedIdentity("puc_verifier")
	if err != nil { panic(err) }

	var inRoot, outRoot [32]byte
	for i := range inRoot {
		inRoot[i] = byte(i + 3)
		outRoot[i] = byte(250 - i)
	}
	now := time.Now().UTC().Unix()
	r := &qveil.PUCJobReceipt{
		JobID:            "job-go-interop-wave122",
		WorkerID:         worker.IDHex,
		JobClass:         qveil.PUCJobClassGeoRefineQuant,
		InputMerkleRoot:  inRoot,
		OutputMerkleRoot: outRoot,
		ComputeUnits:     256,
		CompletedAtUnix:  now - 10,
		DeadlineUnix:     now + 3600,
		NonceHex:         "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
	}
	if err := qveil.SignPUCReceipt(worker, r); err != nil { panic(err) }
	att1, err := qveil.SignPUCVerifierAttestation(v1, r)
	if err != nil { panic(err) }
	att2, err := qveil.SignPUCVerifierAttestation(v2, r)
	if err != nil { panic(err) }
	dig, err := qveil.PUCReceiptDigest(r)
	if err != nil { panic(err) }

	raw, err := json.Marshal(map[string]any{
		"goDigestHex":  hex.EncodeToString(dig[:]),
		"receipt":      r,
		"attestations": []qveil.PUCVerifierAttestation{att1, att2},
		"unitRate":     10,
		"maxReward":    100000,
		"minQuorum":    2,
		"trustedIds":   []string{v1.IDHex, v2.IDHex},
	})
	if err != nil { panic(err) }
	fmt.Println(string(raw))
}
`, 'utf8');

  const goOut = execFileSync('go', ['run', path.join(tmpGoDir, 'main.go')], {
    cwd: path.join(REPO_ROOT, 'interop', 'go'),
    encoding: 'utf8',
    maxBuffer: 10 * 1024 * 1024,
  }).trim();
  const fixture = JSON.parse(goOut);

  // Confirm Node blake2b256 matches Go blake2b.New256 bit-for-bit.
  const s = await startServer({
    pucNonceWalPath: walPath,
    pucTrustedVerifiers: fixture.trustedIds,
  });

  try {
    // 1. Tampered Go SLH-DSA-SHA2-128f signature (1-bit flip) MUST be rejected with HTTP 403!
    const badSlhPayload = structuredClone(fixture);
    const slhBytes = Buffer.from(badSlhPayload.receipt.workerSig.slhSig, 'base64');
    slhBytes[42] ^= 0x01;
    badSlhPayload.receipt.workerSig.slhSig = slhBytes.toString('base64');
    const rBadSlh = await postVerify(s.base, badSlhPayload);
    assert.equal(rBadSlh.status, 403, `expected 403 on forged Go SLH-DSA-SHA2-128f sig, got ${rBadSlh.status}: ${JSON.stringify(rBadSlh.json)}`);

    // 2. Genuine Go-signed Triple-Family PQ receipt + 2 independent Go verifier attestations -> HTTP 200!
    const rOk = await postVerify(s.base, fixture);
    assert.equal(rOk.status, 200, `expected 200 for genuine Go SignPUCReceipt, got ${rOk.status}: ${JSON.stringify(rOk.json)}`);
    assert.equal(rOk.json.ok, true);
    assert.equal(rOk.json.reward, 2560);
    assert.equal(rOk.json.jobClassName, 'georefine_quant');
    assert.equal(rOk.json.digestHex, fixture.goDigestHex, 'Node BLAKE2b-256 digest MUST match Go PUCReceiptDigest bit-for-bit');
    assert.deepEqual(rOk.json.verifiedAlgorithms, ['ed25519', 'ml-dsa-87', 'slh-dsa-sha2-128f']);
    assert.equal(rOk.json.verifiedAttestations, 2);

    // 3. Replaying the exact Go receipt -> HTTP 409!
    const rDup = await postVerify(s.base, fixture);
    assert.equal(rDup.status, 409);
  } finally {
    await s.close();
  }
});

test('Wave 122C #3: Tampered payload, unsigned receipt, forged Ed25519, forged ML-DSA-87, forged SLH-DSA, and spoofed workerId all rejected with HTTP 403 without consuming nonce', async (t) => {
  const walPath = makeTempWalPath(t);
  const worker = await generateJsPqIdentity('puc_worker', true);
  const s = await startServer({ pucNonceWalPath: walPath });

  const { receipt } = await buildSignedJsReceipt(worker, {
    jobClass: 2,
    computeUnits: 50,
    unitRate: 20,
    maxReward: 5000,
  });

  try {
    // 1. Missing signatures completely (legacy unsigned payload) -> HTTP 403
    const unsigned = structuredClone(receipt);
    delete unsigned.workerPub;
    delete unsigned.workerSig;
    const rUnsigned = await postVerify(s.base, unsigned);
    assert.equal(rUnsigned.status, 403);
    assert.equal(rUnsigned.json.ok, false);

    // 2. Tampered computeUnits (100 instead of signed 50) -> HTTP 403
    const tamperedUnits = structuredClone(receipt);
    tamperedUnits.computeUnits = 100;
    const rTamperUnits = await postVerify(s.base, tamperedUnits);
    assert.equal(rTamperUnits.status, 403);

    // 3. Tampered outputMerkleRoot (1-bit flip) -> HTTP 403
    const tamperedRoot = structuredClone(receipt);
    const rootBytes = Buffer.from(tamperedRoot.outputMerkleRoot, 'hex');
    rootBytes[0] ^= 0x01;
    tamperedRoot.outputMerkleRoot = rootBytes.toString('hex');
    const rTamperRoot = await postVerify(s.base, tamperedRoot);
    assert.equal(rTamperRoot.status, 403);

    // 4. Forged Ed25519 signature -> HTTP 403
    const forgedEd = structuredClone(receipt);
    const edBuf = Buffer.from(forgedEd.workerSig.edSig, 'base64');
    edBuf[0] ^= 0x80;
    forgedEd.workerSig.edSig = edBuf.toString('base64');
    const rForgedEd = await postVerify(s.base, forgedEd);
    assert.equal(rForgedEd.status, 403);
    assert.match(rForgedEd.json.error, /Ed25519/i);

    // 5. Forged ML-DSA-87 signature -> HTTP 403
    const forgedDsa = structuredClone(receipt);
    const dsaBuf = Buffer.from(forgedDsa.workerSig.dsaSig, 'base64');
    dsaBuf[10] ^= 0x40;
    forgedDsa.workerSig.dsaSig = dsaBuf.toString('base64');
    const rForgedDsa = await postVerify(s.base, forgedDsa);
    assert.equal(rForgedDsa.status, 403);
    assert.match(rForgedDsa.json.error, /ML-DSA-87/i);

    // 6. Forged SLH-DSA-SHAKE-128f signature -> HTTP 403
    const forgedSlh = structuredClone(receipt);
    const slhBuf = Buffer.from(forgedSlh.workerSig.slhSig, 'base64');
    slhBuf[100] ^= 0x01;
    forgedSlh.workerSig.slhSig = slhBuf.toString('base64');
    const rForgedSlh = await postVerify(s.base, forgedSlh);
    assert.equal(rForgedSlh.status, 403);
    assert.match(rForgedSlh.json.error, /SLH-DSA/i);

    // 7. Spoofed workerPub.idHex pin -> HTTP 403
    const spoofedPin = structuredClone(receipt);
    spoofedPin.workerPub.idHex = 'f'.repeat(64);
    spoofedPin.workerId = 'f'.repeat(64);
    const rSpoof = await postVerify(s.base, spoofedPin);
    assert.equal(rSpoof.status, 403);

    // 8. None of the 7 rejected attacks consumed the nonce — legitimate signed receipt still succeeds!
    const rValid = await postVerify(s.base, receipt);
    assert.equal(rValid.status, 200);
    assert.equal(rValid.json.ok, true);
    assert.equal(rValid.json.reward, 1000);
  } finally {
    await s.close();
  }
});

test('Wave 122C #4: Expired timestamp (>24h old), far-future timestamp (>24h ahead), and deadline violation rejected cleanly', async (t) => {
  const walPath = makeTempWalPath(t);
  const worker = await generateJsPqIdentity('puc_worker', false);
  const nowSec = Math.floor(Date.now() / 1000);
  const s = await startServer({ pucNonceWalPath: walPath, pucNowSec: () => nowSec });

  try {
    // 1. 25 hours old (> 24h window) -> HTTP 400
    const { receipt: oldReceipt } = await buildSignedJsReceipt(worker, {
      completedAtUnix: nowSec - 25 * 3600,
      deadlineUnix: nowSec + 3600,
    });
    const rOld = await postVerify(s.base, oldReceipt);
    assert.equal(rOld.status, 400);
    assert.equal(rOld.json.ok, false);
    assert.match(rOld.json.error, /freshness window/i);

    // 2. 25 hours in future (> 24h window) -> HTTP 400
    const { receipt: futureReceipt } = await buildSignedJsReceipt(worker, {
      completedAtUnix: nowSec + 25 * 3600,
      deadlineUnix: nowSec + 26 * 3600,
    });
    const rFuture = await postVerify(s.base, futureReceipt);
    assert.equal(rFuture.status, 400);
    assert.equal(rFuture.json.ok, false);

    // 3. completedAt > deadlineAt -> HTTP 400
    const { receipt: pastDeadline } = await buildSignedJsReceipt(worker, {
      completedAtUnix: nowSec,
      deadlineUnix: nowSec - 1,
    });
    const rDeadline = await postVerify(s.base, pastDeadline);
    assert.equal(rDeadline.status, 400);
    assert.equal(rDeadline.json.ok, false);
  } finally {
    await s.close();
  }
});

test('Wave 122C #5: Eshkol WASM verifier fails CLOSED (HTTP 503) if WASM binary is missing or corrupt', async (t) => {
  const walPath = makeTempWalPath(t);
  const worker = await generateJsPqIdentity('puc_worker', false);
  const { receipt } = await buildSignedJsReceipt(worker);

  // 1. Missing WASM binary -> HTTP 503 fail-closed
  const sMissing = await startServer({
    pucNonceWalPath: walPath,
    pucWasmPath: path.join(os.tmpdir(), 'does-not-exist-eshkol-puc.wasm'),
  });
  try {
    const r = await postVerify(sMissing.base, receipt);
    assert.equal(r.status, 503);
    assert.equal(r.json.ok, false);
    assert.match(r.json.error, /fail-closed/i);
  } finally {
    await sMissing.close();
  }

  // 2. Corrupt WASM binary -> HTTP 503 fail-closed
  const corruptWasm = path.join(path.dirname(walPath), 'corrupt.wasm');
  fs.writeFileSync(corruptWasm, Buffer.from('NOT_VALID_WASM_BINARY'));
  const sCorrupt = await startServer({
    pucNonceWalPath: walPath,
    pucWasmPath: corruptWasm,
  });
  try {
    const r = await postVerify(sCorrupt.base, receipt);
    assert.equal(r.status, 503);
    assert.equal(r.json.ok, false);
  } finally {
    await sCorrupt.close();
  }

  // Confirm BLAKE2b-256 RFC 7693 test vector ("abc") is exact
  assert.equal(
    blake2b256(Buffer.from('abc', 'utf8')).toString('hex'),
    'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319'
  );
});

test('Wave 122C #6: Verifier quorum enforces non-self, unique, trusted PQ attestations and handles 16x concurrent replay race atomically', async (t) => {
  const walPath = makeTempWalPath(t);
  const worker = await generateJsPqIdentity('puc_worker', false);
  const v1 = await generateJsPqIdentity('puc_verifier', false);
  const v2 = await generateJsPqIdentity('puc_verifier', false);
  const rogue = await generateJsPqIdentity('puc_verifier', false);

  const makeAttestDigest = (receiptDigestBuf, verifierId) => {
    const idUtf8 = Buffer.from(verifierId, 'utf8');
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32BE(idUtf8.length, 0);
    return blake2b256(Buffer.concat([
      Buffer.from('qveil-puc-verifier-attest-v1:', 'utf8'),
      receiptDigestBuf,
      lenBuf,
      idUtf8,
    ]));
  };
  const signAtt = async (verifier, digestBuf) => ({
    verifierId: verifier.idHex,
    verifierPub: verifier.publicIdentity(),
    signature: await verifier.sign(makeAttestDigest(digestBuf, verifier.idHex)),
  });

  const { receipt, digest } = await buildSignedJsReceipt(worker, {
    jobClass: 3,
    computeUnits: 80,
    unitRate: 50,
    maxReward: 10000,
    minQuorum: 2,
    verifierCount: 2,
  });

  const selfAtt = await signAtt(worker, digest);
  const att1 = await signAtt(v1, digest);
  const att2 = await signAtt(v2, digest);
  const rogueAtt = await signAtt(rogue, digest);

  const s = await startServer({
    pucNonceWalPath: walPath,
    pucTrustedVerifiers: [v1.idHex, v2.idHex],
  });

  try {
    // 1. Self-attestation + 1 trusted verifier -> HTTP 403
    const rSelf = await postVerify(s.base, { ...receipt, attestations: [selfAtt, att1] });
    assert.equal(rSelf.status, 403);

    // 2. Duplicate verifier attestation (v1 + v1) -> HTTP 403
    const rDupAtt = await postVerify(s.base, { ...receipt, attestations: [att1, att1] });
    assert.equal(rDupAtt.status, 403);

    // 3. Untrusted rogue verifier + 1 trusted verifier -> HTTP 403
    const rRogue = await postVerify(s.base, { ...receipt, attestations: [att1, rogueAtt] });
    assert.equal(rRogue.status, 403);

    // 4. 16x concurrent submissions of the valid 2-of-2 trusted quorum receipt:
    //    EXACTLY 1 succeeds (HTTP 200) and 15 fail closed as replay (HTTP 409)!
    const validPayload = { ...receipt, attestations: [att1, att2] };
    const results = await Promise.all(
      Array.from({ length: 16 }, () => postVerify(s.base, validPayload))
    );
    const okCount = results.filter((r) => r.status === 200).length;
    const replayCount = results.filter((r) => r.status === 409).length;
    assert.equal(okCount, 1, `expected exactly 1 HTTP 200 under 16x race, got ${okCount}`);
    assert.equal(replayCount, 15, `expected 15 HTTP 409 replays under 16x race, got ${replayCount}`);
  } finally {
    await s.close();
  }
});

test('Wave 122C #7 (PUC-1 + PUC-2): Fail-closed production mode (503), strict parseTrustedVerifierSet, mandatory attestations, server-enforced quorum/reward bounds, & WAL expired skip + atomic compaction', async (t) => {
  const { parseTrustedVerifierSet, createPucNonceWAL } = require('../server.js');
  const worker = await generateJsPqIdentity('puc_worker', false);
  const v1 = await generateJsPqIdentity('puc_verifier', false);
  const v2 = await generateJsPqIdentity('puc_verifier', false);

  const makeAttestDigest = (receiptDigestBuf, verifierId) => {
    const idUtf8 = Buffer.from(verifierId, 'utf8');
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32BE(idUtf8.length, 0);
    return blake2b256(Buffer.concat([
      Buffer.from('qveil-puc-verifier-attest-v1:', 'utf8'),
      receiptDigestBuf,
      lenBuf,
      idUtf8,
    ]));
  };
  const signAtt = async (verifier, digestBuf) => ({
    verifierId: verifier.idHex,
    verifierPub: verifier.publicIdentity(),
    signature: await verifier.sign(makeAttestDigest(digestBuf, verifier.idHex)),
  });

  // 1. parseTrustedVerifierSet MUST throw on malformed env/options tokens (never silently ignore!)
  assert.throws(() => parseTrustedVerifierSet(['not-a-valid-hex-id']), /Malformed trusted PUC verifier ID/i);
  assert.throws(() => parseTrustedVerifierSet([v1.idHex, 'deadbeef']), /Malformed trusted PUC verifier ID/i);
  const prevEnvTrusted = process.env.QVEIL_PUC_TRUSTED_VERIFIERS;
  try {
    process.env.QVEIL_PUC_TRUSTED_VERIFIERS = 'malformed-token-123';
    assert.throws(() => parseTrustedVerifierSet(undefined), /Malformed trusted PUC verifier ID/i);
    process.env.QVEIL_PUC_TRUSTED_VERIFIERS = `${v1.idHex},`;
    assert.throws(() => parseTrustedVerifierSet(undefined), /empty comma-separated/i);
    process.env.QVEIL_PUC_TRUSTED_VERIFIERS = `${v1.idHex},${v2.idHex}`;
    const parsed = parseTrustedVerifierSet(undefined);
    assert.equal(parsed.size, 2);
  } finally {
    if (prevEnvTrusted === undefined) delete process.env.QVEIL_PUC_TRUSTED_VERIFIERS;
    else process.env.QVEIL_PUC_TRUSTED_VERIFIERS = prevEnvTrusted;
  }

  // 2. Production mode with empty pucTrustedVerifiers MUST fail closed with HTTP 503!
  const walProdEmpty = makeTempWalPath(t);
  const prevNodeEnv = process.env.NODE_ENV;
  const sProdEmpty = await startServer({ pucNonceWalPath: walProdEmpty, pucTrustedVerifiers: [] });
  try {
    process.env.NODE_ENV = 'production';
    const { receipt } = await buildSignedJsReceipt(worker);
    const r503 = await postVerify(sProdEmpty.base, receipt);
    assert.equal(r503.status, 503, `Expected HTTP 503 in production without trusted verifiers, got ${r503.status}`);
    assert.equal(r503.json.ok, false);
    assert.match(r503.json.error, /fail-closed/i);
  } finally {
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
    await sProdEmpty.close();
  }

  // 3. Configured trusted verifiers: ALWAYS require attestations (no unattested verifierCount bypass),
  //    enforce quorum floor (>= Math.min(2, trusted.size)), and enforce server unitRate/maxReward caps!
  const walBounded = makeTempWalPath(t);
  const sBounded = await startServer({
    pucNonceWalPath: walBounded,
    pucTrustedVerifiers: [v1.idHex, v2.idHex],
    pucMaxUnitRate: 100,
    pucMaxReward: 50_000,
  });
  try {
    // 3a. Missing attestations array (spoofing verifierCount=5) -> HTTP 403!
    const { receipt: rNoAtt } = await buildSignedJsReceipt(worker, { verifierCount: 5, minQuorum: 2 });
    const resNoAtt = await postVerify(sBounded.base, rNoAtt);
    assert.equal(resNoAtt.status, 403);
    assert.match(resNoAtt.json.error, /attestations/i);

    // 3b. Explicit attestations: null -> HTTP 403!
    const resNullAtt = await postVerify(sBounded.base, { ...rNoAtt, attestations: null });
    assert.equal(resNullAtt.status, 403);

    // 3c. Quorum downgrade (minQuorum: 1 < server floor 2) -> HTTP 400!
    const { receipt: rDowngrade, digest: dDowngrade } = await buildSignedJsReceipt(worker, { minQuorum: 1, verifierCount: 1 });
    const attDowngrade = await signAtt(v1, dDowngrade);
    const resDowngrade = await postVerify(sBounded.base, { ...rDowngrade, attestations: [attDowngrade] });
    assert.equal(resDowngrade.status, 400);
    assert.match(resDowngrade.json.error, /floor/i);

    // 3d. Reward inflation (unitRate = MAX_SAFE_INTEGER or > cap; maxReward = MAX_SAFE_INTEGER or > cap) -> HTTP 400!
    const { receipt: rInflateRate, digest: dInflateRate } = await buildSignedJsReceipt(worker, {
      computeUnits: 1,
      unitRate: 9007199254740991,
      maxReward: 9007199254740991,
      minQuorum: 2,
    });
    const resInflateRate = await postVerify(sBounded.base, {
      ...rInflateRate,
      attestations: [await signAtt(v1, dInflateRate), await signAtt(v2, dInflateRate)],
    });
    assert.equal(resInflateRate.status, 400);
    assert.match(resInflateRate.json.error, /unitRate exceeds/i);

    const { receipt: rInflateCap, digest: dInflateCap } = await buildSignedJsReceipt(worker, {
      computeUnits: 10,
      unitRate: 100,
      maxReward: 9007199254740991,
      minQuorum: 2,
    });
    const resInflateCap = await postVerify(sBounded.base, {
      ...rInflateCap,
      attestations: [await signAtt(v1, dInflateCap), await signAtt(v2, dInflateCap)],
    });
    assert.equal(resInflateCap.status, 400);
    assert.match(resInflateCap.json.error, /maxReward exceeds/i);

    // 3e. Valid bounded receipt with 2 trusted attestations still passes -> HTTP 200!
    const { receipt: rOk, digest: dOk } = await buildSignedJsReceipt(worker, {
      computeUnits: 100,
      unitRate: 100,
      maxReward: 50_000,
      minQuorum: 2,
    });
    const resOk = await postVerify(sBounded.base, {
      ...rOk,
      attestations: [await signAtt(v1, dOk), await signAtt(v2, dOk)],
    });
    assert.equal(resOk.status, 200);
    assert.equal(resOk.json.reward, 10_000);
  } finally {
    await sBounded.close();
  }

  // 4. PUC-2: createPucNonceWAL skips expired entries on startup replay & compacts atomically (temp + rename)
  const walCompactPath = makeTempWalPath(t);
  const walDir = path.dirname(walCompactPath);
  const baseNow = 1_750_000_000;
  const windowSec = 3600;
  // Seed WAL with 3 expired entries and 1 live entry
  const seededLines = [
    JSON.stringify({ nonce: 'aa'.repeat(16), completedAt: baseNow - 7200, jobId: 'old-1', recordedAt: baseNow - 7200 }),
    JSON.stringify({ nonce: 'bb'.repeat(16), completedAt: baseNow - 5000, jobId: 'old-2', recordedAt: baseNow - 5000 }),
    JSON.stringify({ nonce: 'cc'.repeat(16), completedAt: baseNow - 3601, jobId: 'old-3', recordedAt: baseNow - 3601 }),
    JSON.stringify({ nonce: 'dd'.repeat(16), completedAt: baseNow - 100, jobId: 'live-1', recordedAt: baseNow - 100 }),
  ];
  fs.writeFileSync(walCompactPath, seededLines.join('\n') + '\n', 'utf8');

  const wal1 = createPucNonceWAL(walCompactPath, windowSec, null, () => baseNow, 2);
  assert.equal(wal1.size(), 1, 'Startup replay MUST skip all 3 expired entries and retain only 1 live entry');
  assert.equal(wal1.has('aa'.repeat(16)), false);
  assert.equal(wal1.has('dd'.repeat(16)), true);

  // Verify startup compacted the WAL file on disk atomically with zero lingering .tmp files
  const diskLinesAfterStartup = fs.readFileSync(walCompactPath, 'utf8').trim().split('\n').filter(Boolean);
  assert.equal(diskLinesAfterStartup.length, 1, 'WAL file must be compacted to 1 live entry on startup');
  assert.ok(diskLinesAfterStartup[0].includes('dd'.repeat(16)));
  assert.equal(fs.readdirSync(walDir).some((f) => f.includes('.tmp')), false, 'No temp compaction files may remain');

  // Commit 2 more entries, then advance clock past windowSec -> pruneExpired atomically compacts WAL on disk!
  wal1.commit('ee'.repeat(16), baseNow + 10, 'live-2', baseNow + 10);
  wal1.commit('ff'.repeat(16), baseNow + 4000, 'future-live', baseNow + 4000);
  assert.equal(wal1.size(), 3);
  const prunedCount = wal1.pruneExpired(baseNow + 4000); // cutoff = baseNow + 400 -> prunes dd and ee (2 >= compactThreshold)
  assert.equal(prunedCount, 2);
  assert.equal(wal1.size(), 1);
  assert.equal(wal1.has('ff'.repeat(16)), true);
  const diskLinesAfterPrune = fs.readFileSync(walCompactPath, 'utf8').trim().split('\n').filter(Boolean);
  assert.equal(diskLinesAfterPrune.length, 1, 'WAL file must be atomically compacted after expired entries accumulate');
  assert.ok(diskLinesAfterPrune[0].includes('ff'.repeat(16)));
  assert.equal(fs.readdirSync(walDir).some((f) => f.includes('.tmp')), false);
});

