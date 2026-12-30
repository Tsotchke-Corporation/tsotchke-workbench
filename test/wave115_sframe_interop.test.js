'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { execFileSync } = require('node:child_process');

const QVeilSFrame = require('../public/qveil_sframe.js');

const {
  UFTv2,
  UFT_V2_VERSION,
  STREAM_CLASS_LIVE_VIDEO,
  STREAM_CLASS_WHISPER_V3,
  STREAM_CLASS_FILE_DROP,
  STREAM_CLASS_AI_WEIGHT_DAG,
  FLAG_KEYFRAME,
  FLAG_COVER,
  FLAG_FEC,
  FLAG_MERKLE_LEAF,
  UFT_V2_AAD_HEADER_SIZE,
  UFT_V2_WIRE_HEADER_SIZE,
  marshalUFTv2Header,
  unmarshalUFTv2Header,
  marshalUFTv2Frame,
  unmarshalUFTv2Frame,
  encodeSFrameHeader,
  deriveSFrameNonce,
  buildSFrameAAD,
  sframeEncrypt,
  sframeDecrypt,
  sealUFTv2Frame,
  openUFTv2Frame,
  BlindSvcFilter,
} = QVeilSFrame;

function hexToBytes(hex) {
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

function bytesToHex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

function makePatternBytes(len, seed) {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = (seed + i * 31) & 0xff;
  }
  return out;
}

test('UMD browser global export exposes window.QVeilSFrame with zero dependencies', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'public', 'qveil_sframe.js'), 'utf8');
  const sandbox = {
    window: {},
    crypto: globalThis.crypto,
    Uint8Array,
    ArrayBuffer,
    DataView,
    BigInt,
    Set,
    Object,
    Number,
    String,
    Error,
    TypeError,
    RangeError,
  };
  sandbox.globalThis = sandbox.window;
  sandbox.window.crypto = globalThis.crypto;
  vm.runInNewContext(src, sandbox);

  assert.ok(sandbox.window.QVeilSFrame, 'window.QVeilSFrame should be defined');
  assert.equal(sandbox.window.QVeilSFrame.UFT_V2_VERSION, 2);
  assert.equal(sandbox.window.QVeilSFrame.STREAM_CLASS_LIVE_VIDEO, 0x01);
  assert.equal(sandbox.window.QVeilSFrame.STREAM_CLASS_WHISPER_V3, 0x02);
  assert.equal(sandbox.window.QVeilSFrame.STREAM_CLASS_FILE_DROP, 0x03);
  assert.equal(sandbox.window.QVeilSFrame.STREAM_CLASS_AI_WEIGHT_DAG, 0x04);
  assert.equal(typeof sandbox.window.QVeilSFrame.sframeEncrypt, 'function');
  assert.equal(typeof sandbox.window.QVeilSFrame.sframeDecrypt, 'function');
  assert.equal(typeof sandbox.window.QVeilSFrame.marshalUFTv2Header, 'function');
  assert.equal(typeof sandbox.window.QVeilSFrame.unmarshalUFTv2Header, 'function');
  assert.equal(typeof sandbox.window.QVeilSFrame.marshalUFTv2Frame, 'function');
  assert.equal(typeof sandbox.window.QVeilSFrame.unmarshalUFTv2Frame, 'function');
  assert.equal(typeof sandbox.window.QVeilSFrame.BlindSvcFilter, 'function');
});

test('Test #1: Pure JS round-trip across all 4 stream classes + 1-bit tamper fails closed', async () => {
  const key32 = makePatternBytes(32, 0x11);
  const salt12 = makePatternBytes(12, 0xa5);

  const cases = [
    {
      name: 'LIVE_VIDEO',
      hdr: {
        version: UFT_V2_VERSION,
        streamClass: STREAM_CLASS_LIVE_VIDEO,
        epoch: 7,
        senderKID: 0x01020304,
        seq: 0x0102030405060708n, // > 53-bit uint64 to verify full 64-bit BE fidelity
        spatialLayer: 2,
        temporalLayer: 1,
        flags: FLAG_KEYFRAME | FLAG_FEC,
      },
      plaintext: Buffer.from('AV1-SVC-keyframe-payload-wave115'),
    },
    {
      name: 'WHISPER_V3',
      hdr: {
        version: UFT_V2_VERSION,
        streamClass: STREAM_CLASS_WHISPER_V3,
        epoch: 19,
        senderKID: 0xdeadbeef,
        seq: 42n,
        spatialLayer: 0,
        temporalLayer: 0,
        flags: FLAG_COVER,
      },
      plaintext: Buffer.from('whisper-v3-e2ee-message-ciphertext'),
    },
    {
      name: 'FILE_DROP',
      hdr: {
        version: UFT_V2_VERSION,
        streamClass: STREAM_CLASS_FILE_DROP,
        epoch: 1024,
        senderKID: 0x778899aa,
        seq: 9007199254740991n,
        spatialLayer: 0,
        temporalLayer: 0,
        flags: FLAG_FEC,
      },
      plaintext: makePatternBytes(256, 0x33),
    },
    {
      name: 'AI_WEIGHT_DAG',
      hdr: {
        version: UFT_V2_VERSION,
        streamClass: STREAM_CLASS_AI_WEIGHT_DAG,
        epoch: 0xffffffff,
        senderKID: 0xcafebabe,
        seq: 0xfffffffffffffffen,
        spatialLayer: 1,
        temporalLayer: 3,
        flags: FLAG_MERKLE_LEAF,
      },
      plaintext: makePatternBytes(64, 0x99),
    },
  ];

  // Verify UFTv2 constants namespace matches flat exports
  assert.equal(UFTv2.UFT_V2_VERSION, 2);
  assert.equal(UFTv2.FLAGS.KEYFRAME, 1);
  assert.equal(UFTv2.FLAGS.COVER, 2);
  assert.equal(UFTv2.FLAGS.FEC, 4);
  assert.equal(UFTv2.FLAGS.MERKLE_LEAF, 8);

  for (const tc of cases) {
    const aadHeader = marshalUFTv2Header(tc.hdr);
    assert.equal(aadHeader.byteLength, UFT_V2_AAD_HEADER_SIZE);

    const parsedHdr = unmarshalUFTv2Header(aadHeader);
    assert.deepEqual(parsedHdr, tc.hdr, `${tc.name}: header round-trip mismatch`);

    const ct = await sframeEncrypt(
      key32,
      salt12,
      tc.hdr.senderKID,
      tc.hdr.seq,
      aadHeader,
      tc.plaintext
    );
    assert.equal(ct.byteLength, tc.plaintext.byteLength + 16);

    const wire = marshalUFTv2Frame(tc.hdr, ct);
    assert.equal(wire.byteLength, UFT_V2_WIRE_HEADER_SIZE + ct.byteLength);

    const unmarshaled = unmarshalUFTv2Frame(wire);
    assert.deepEqual(unmarshaled.header, tc.hdr);
    assert.deepEqual(unmarshaled.ciphertext, ct);

    // Decrypt via 6-arg Go-style signature
    const plain6 = await sframeDecrypt(
      key32,
      salt12,
      unmarshaled.header.senderKID,
      unmarshaled.header.seq,
      marshalUFTv2Header(unmarshaled.header),
      unmarshaled.ciphertext
    );
    assert.deepEqual(plain6, new Uint8Array(tc.plaintext), `${tc.name}: 6-arg decrypt mismatch`);

    // Decrypt via 4-arg raw UFTv2 frame signature
    const plain4Frame = await sframeDecrypt(key32, salt12, null, wire);
    assert.deepEqual(plain4Frame, new Uint8Array(tc.plaintext), `${tc.name}: 4-arg wire decrypt mismatch`);

    // Decrypt via 4-arg object frame signature
    const plain4Obj = await sframeDecrypt(key32, salt12, aadHeader, {
      kid: tc.hdr.senderKID,
      ctr: tc.hdr.seq,
      ciphertext: ct,
    });
    assert.deepEqual(plain4Obj, new Uint8Array(tc.plaintext), `${tc.name}: 4-arg object decrypt mismatch`);

    // High-level sealUFTv2Frame / openUFTv2Frame produces byte-identical wire frame
    const sealed = await sealUFTv2Frame(key32, salt12, tc.hdr, tc.plaintext);
    assert.deepEqual(sealed, wire);
    const opened = await openUFTv2Frame(key32, salt12, sealed);
    assert.deepEqual(opened.header, tc.hdr);
    assert.deepEqual(opened.plaintext, new Uint8Array(tc.plaintext));
  }

  // Empty plaintext round-trip
  const emptyHdr = {
    version: UFT_V2_VERSION,
    streamClass: STREAM_CLASS_WHISPER_V3,
    epoch: 1,
    senderKID: 1,
    seq: 0n,
    spatialLayer: 0,
    temporalLayer: 0,
    flags: 0,
  };
  const emptyWire = await sealUFTv2Frame(key32, salt12, emptyHdr, new Uint8Array(0));
  const emptyOpened = await openUFTv2Frame(key32, salt12, emptyWire);
  assert.equal(emptyOpened.plaintext.byteLength, 0);

  // --- 1-bit tamper tests (ALL MUST FAIL CLOSED) ---
  const baseHdr = cases[0].hdr;
  const basePlain = cases[0].plaintext;
  const baseAAD = marshalUFTv2Header(baseHdr);
  const baseCt = await sframeEncrypt(key32, salt12, baseHdr.senderKID, baseHdr.seq, baseAAD, basePlain);
  const baseWire = marshalUFTv2Frame(baseHdr, baseCt);

  // (a) 1-bit tamper on UFTv2Header (AAD): flip 1 bit in epoch (byte 5), spatialLayer (byte 18), flags (byte 20)
  for (const offset of [5, 18, 19, 20]) {
    const tamperedWire = baseWire.slice();
    tamperedWire[offset] ^= 0x01;
    await assert.rejects(
      () => openUFTv2Frame(key32, salt12, tamperedWire),
      /authentication failed/,
      `1-bit tamper on UFTv2Header byte ${offset} must fail closed`
    );
  }

  // (b) 1-bit tamper on SFrame header (kid and ctr bound into AAD + nonce)
  await assert.rejects(
    () => sframeDecrypt(key32, salt12, baseHdr.senderKID ^ 1, baseHdr.seq, baseAAD, baseCt),
    /authentication failed/,
    '1-bit tamper on SFrame header KID must fail closed'
  );
  await assert.rejects(
    () => sframeDecrypt(key32, salt12, baseHdr.senderKID, baseHdr.seq ^ 1n, baseAAD, baseCt),
    /authentication failed/,
    '1-bit tamper on SFrame header CTR must fail closed'
  );

  // Verify SFrame header encoding & AAD layout directly
  const sfHdr = encodeSFrameHeader(baseHdr.senderKID, baseHdr.seq);
  assert.equal(sfHdr.byteLength, 16);
  const sfAAD = buildSFrameAAD(baseHdr.senderKID, baseHdr.seq, baseAAD);
  assert.equal(sfAAD.byteLength, 16 + UFT_V2_AAD_HEADER_SIZE);
  assert.deepEqual(sfAAD.subarray(0, 16), sfHdr);
  assert.deepEqual(sfAAD.subarray(16), baseAAD);

  // Verify nonce XOR formula: salt12 XOR bigEndian12(ctr)
  const nonce = deriveSFrameNonce(salt12, baseHdr.seq);
  assert.deepEqual(nonce.subarray(0, 4), salt12.subarray(0, 4));

  // (c) 1-bit tamper on ciphertext body (first byte after 25-byte wire header)
  {
    const tamperedWire = baseWire.slice();
    tamperedWire[UFT_V2_WIRE_HEADER_SIZE] ^= 0x01;
    await assert.rejects(
      () => openUFTv2Frame(key32, salt12, tamperedWire),
      /authentication failed/,
      '1-bit tamper on ciphertext body must fail closed'
    );
  }

  // (d) 1-bit tamper on GCM authentication tag (last byte of wire frame)
  {
    const tamperedWire = baseWire.slice();
    tamperedWire[tamperedWire.length - 1] ^= 0x80;
    await assert.rejects(
      () => openUFTv2Frame(key32, salt12, tamperedWire),
      /authentication failed/,
      '1-bit tamper on GCM tag must fail closed'
    );
  }

  // (e) Structural validation fails closed
  assert.throws(() => marshalUFTv2Header({ ...baseHdr, version: 1 }), /unsupported version/);
  assert.throws(() => marshalUFTv2Header({ ...baseHdr, streamClass: 0x05 }), /unsupported stream class/);
  assert.throws(() => unmarshalUFTv2Frame(baseWire.subarray(0, 24)), /truncated frame/);
  assert.throws(() => unmarshalUFTv2Frame(baseWire.subarray(0, baseWire.length - 1)), /length mismatch/);
});

test('BlindSvcFilter matches BlindMeshRelay spatial/temporal pruning without keys', async () => {
  const key32 = makePatternBytes(32, 0x55);
  const salt12 = makePatternBytes(12, 0x22);
  const filter = new BlindSvcFilter({ maxSpatial: 1, maxTemporal: 2 });

  const matrix = [
    { s: 0, t: 0, expected: true },
    { s: 1, t: 2, expected: true },
    { s: 2, t: 0, expected: false }, // spatial > maxSpatial
    { s: 0, t: 3, expected: false }, // temporal > maxTemporal
    { s: 2, t: 3, expected: false }, // both > max
  ];

  for (let i = 0; i < matrix.length; i++) {
    const m = matrix[i];
    const hdr = {
      version: UFT_V2_VERSION,
      streamClass: STREAM_CLASS_LIVE_VIDEO,
      epoch: 3,
      senderKID: 0x1234,
      seq: BigInt(i + 1),
      spatialLayer: m.s,
      temporalLayer: m.t,
      flags: m.s === 0 && m.t === 0 ? FLAG_KEYFRAME : 0,
    };
    assert.equal(BlindSvcFilter.shouldForward(hdr, 1, 2), m.expected);
    assert.equal(filter.shouldForward(hdr), m.expected);

    // Inspect raw encrypted UFTv2Frame bytes directly (zero-knowledge relay mode)
    const rawFrame = await sealUFTv2Frame(key32, salt12, hdr, Buffer.from(`frame-${i}`));
    assert.equal(filter.shouldForward(rawFrame), m.expected);
    assert.equal(BlindSvcFilter.shouldForward(rawFrame, 1, 2), m.expected);
  }
});

test('Test #2: REAL Go <-> Browser JS Cross-Language Bit-Exact Interop (pq_mls.go + uft_v2.go)', async () => {
  const goDir = path.join(__dirname, '..', 'interop', 'go');
  const qveilSrcDir = path.join(goDir, 'qveil');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wave115-sframe-interop-'));
  const tmpQveilDir = path.join(tmpDir, 'qveil');
  fs.mkdirSync(tmpQveilDir, { recursive: true });
  const goDriverPath = path.join(tmpDir, 'main.go');

  // Build deterministic vectors in JS across all 4 stream classes
  const jsVectors = [
    {
      name: 'live-video-svc-64bit-seq',
      keyHex: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
      saltHex: 'a0a1a2a3a4a5a6a7a8a9aaab',
      header: {
        version: UFT_V2_VERSION,
        streamClass: STREAM_CLASS_LIVE_VIDEO,
        epoch: 5,
        senderKID: 0x11223344,
        seq: 0x1122334455667788n,
        spatialLayer: 2,
        temporalLayer: 1,
        flags: FLAG_KEYFRAME | FLAG_FEC,
      },
      plaintextHex: Buffer.from('QVEIL-UFTv2 Live Video SFrame payload — Go<->JS bit-exact!').toString('hex'),
    },
    {
      name: 'whisper-v3-cover',
      keyHex: 'ffeeddccbbaa9988776655443322110000112233445566778899aabbccddeeff',
      saltHex: '0f1e2d3c4b5a69788796a5b4',
      header: {
        version: UFT_V2_VERSION,
        streamClass: STREAM_CLASS_WHISPER_V3,
        epoch: 42,
        senderKID: 0xdeadbeef,
        seq: 1337n,
        spatialLayer: 0,
        temporalLayer: 0,
        flags: FLAG_COVER,
      },
      plaintextHex: Buffer.from('Whisper v3 PQ-MLS SFrame message').toString('hex'),
    },
    {
      name: 'file-drop-fec',
      keyHex: '4242424242424242424242424242424224242424242424242424242424242424',
      saltHex: '000000000000000000000000',
      header: {
        version: UFT_V2_VERSION,
        streamClass: STREAM_CLASS_FILE_DROP,
        epoch: 0,
        senderKID: 0,
        seq: 0n,
        spatialLayer: 0,
        temporalLayer: 0,
        flags: FLAG_FEC,
      },
      plaintextHex: bytesToHex(makePatternBytes(128, 0x7a)),
    },
    {
      name: 'ai-weight-dag-merkle-leaf',
      keyHex: '89abcdef0123456789abcdef012345670123456789abcdef0123456789abcdef',
      saltHex: 'ffffffffffffffffffffffff',
      header: {
        version: UFT_V2_VERSION,
        streamClass: STREAM_CLASS_AI_WEIGHT_DAG,
        epoch: 0xffffffff,
        senderKID: 0xffffffff,
        seq: 0xffffffffffffffffn,
        spatialLayer: 3,
        temporalLayer: 7,
        flags: FLAG_MERKLE_LEAF,
      },
      plaintextHex: bytesToHex(makePatternBytes(96, 0x05)),
    },
  ];

  // Encrypt every vector in JS
  const payloadForGo = [];
  for (const v of jsVectors) {
    const key32 = hexToBytes(v.keyHex);
    const salt12 = hexToBytes(v.saltHex);
    const plaintext = hexToBytes(v.plaintextHex);
    const headerBytes = marshalUFTv2Header(v.header);
    const ct = await sframeEncrypt(
      key32,
      salt12,
      v.header.senderKID,
      v.header.seq,
      headerBytes,
      plaintext
    );
    const wireFrame = marshalUFTv2Frame(v.header, ct);

    payloadForGo.push({
      name: v.name,
      keyHex: v.keyHex,
      saltHex: v.saltHex,
      version: v.header.version,
      streamClass: v.header.streamClass,
      epoch: v.header.epoch,
      senderKID: v.header.senderKID,
      seq: v.header.seq.toString(),
      spatialLayer: v.header.spatialLayer,
      temporalLayer: v.header.temporalLayer,
      flags: v.header.flags,
      plaintextHex: v.plaintextHex,
      jsHeaderHex: bytesToHex(headerBytes),
      jsCiphertextHex: bytesToHex(ct),
      jsWireFrameHex: bytesToHex(wireFrame),
    });
  }

  // Write temporary Go interop harness that imports the real interop/go/qveil package
  const goProgram = `package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"wave115interop/qveil"
)

type VectorIn struct {
	Name            string ` + '`json:"name"`' + `
	KeyHex          string ` + '`json:"keyHex"`' + `
	SaltHex         string ` + '`json:"saltHex"`' + `
	Version         uint8  ` + '`json:"version"`' + `
	StreamClass     uint8  ` + '`json:"streamClass"`' + `
	Epoch           uint32 ` + '`json:"epoch"`' + `
	SenderKID       uint32 ` + '`json:"senderKID"`' + `
	Seq             string ` + '`json:"seq"`' + `
	SpatialLayer    uint8  ` + '`json:"spatialLayer"`' + `
	TemporalLayer   uint8  ` + '`json:"temporalLayer"`' + `
	Flags           uint8  ` + '`json:"flags"`' + `
	PlaintextHex    string ` + '`json:"plaintextHex"`' + `
	JSHeaderHex     string ` + '`json:"jsHeaderHex"`' + `
	JSCiphertextHex string ` + '`json:"jsCiphertextHex"`' + `
	JSWireFrameHex  string ` + '`json:"jsWireFrameHex"`' + `
}

type VectorOut struct {
	Name            string ` + '`json:"name"`' + `
	GoHeaderHex     string ` + '`json:"goHeaderHex"`' + `
	GoCiphertextHex string ` + '`json:"goCiphertextHex"`' + `
	GoWireFrameHex  string ` + '`json:"goWireFrameHex"`' + `
	DecryptedJSHex  string ` + '`json:"decryptedJsHex"`' + `
}

type GoOriginated struct {
	Name          string ` + '`json:"name"`' + `
	KeyHex        string ` + '`json:"keyHex"`' + `
	SaltHex       string ` + '`json:"saltHex"`' + `
	PlaintextHex  string ` + '`json:"plaintextHex"`' + `
	WireFrameHex  string ` + '`json:"wireFrameHex"`' + `
	StreamClass   uint8  ` + '`json:"streamClass"`' + `
	Epoch         uint32 ` + '`json:"epoch"`' + `
	SenderKID     uint32 ` + '`json:"senderKID"`' + `
	Seq           string ` + '`json:"seq"`' + `
	SpatialLayer  uint8  ` + '`json:"spatialLayer"`' + `
	TemporalLayer uint8  ` + '`json:"temporalLayer"`' + `
	Flags         uint8  ` + '`json:"flags"`' + `
}

type InteropResult struct {
	Verified     []VectorOut    ` + '`json:"verified"`' + `
	GoOriginated []GoOriginated ` + '`json:"goOriginated"`' + `
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func main() {
	var inputs []VectorIn
	if err := json.NewDecoder(os.Stdin).Decode(&inputs); err != nil {
		fmt.Fprintf(os.Stderr, "decode stdin: %v\\n", err)
		os.Exit(1)
	}

	var res InteropResult
	for _, in := range inputs {
		seq, err := strconv.ParseUint(in.Seq, 10, 64)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: parse seq: %v\\n", in.Name, err)
			os.Exit(1)
		}
		var key [32]byte
		var salt [12]byte
		copy(key[:], mustHex(in.KeyHex))
		copy(salt[:], mustHex(in.SaltHex))
		plain := mustHex(in.PlaintextHex)

		hdr := qveil.UFTv2Header{
			Version:       in.Version,
			StreamClass:   in.StreamClass,
			Epoch:         in.Epoch,
			SenderKID:     in.SenderKID,
			Seq:           seq,
			SpatialLayer:  in.SpatialLayer,
			TemporalLayer: in.TemporalLayer,
			Flags:         in.Flags,
		}
		goHeader := hdr.MarshalAAD()
		goCt, err := qveil.SFrameEncrypt(key, salt, uint64(hdr.SenderKID), hdr.Seq, goHeader, plain)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: Go SFrameEncrypt failed: %v\\n", in.Name, err)
			os.Exit(1)
		}
		goWire, err := qveil.MarshalUFTv2Frame(hdr, goCt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: Go MarshalUFTv2Frame failed: %v\\n", in.Name, err)
			os.Exit(1)
		}

		// Verify JS -> Go decryption using real qveil.UnmarshalUFTv2Frame + qveil.SFrameDecrypt
		jsWire := mustHex(in.JSWireFrameHex)
		decHdr, decCt, err := qveil.UnmarshalUFTv2Frame(jsWire)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: Go UnmarshalUFTv2Frame(JS) failed: %v\\n", in.Name, err)
			os.Exit(1)
		}
		decPlain, err := qveil.SFrameDecrypt(key, salt, uint64(decHdr.SenderKID), decHdr.Seq, decHdr.MarshalAAD(), decCt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: Go SFrameDecrypt(JS) failed: %v\\n", in.Name, err)
			os.Exit(1)
		}
		if !bytes.Equal(decPlain, plain) {
			fmt.Fprintf(os.Stderr, "%s: Go decrypted plaintext mismatch\\n", in.Name)
			os.Exit(1)
		}

		res.Verified = append(res.Verified, VectorOut{
			Name:            in.Name,
			GoHeaderHex:     hex.EncodeToString(goHeader),
			GoCiphertextHex: hex.EncodeToString(goCt),
			GoWireFrameHex:  hex.EncodeToString(goWire),
			DecryptedJSHex:  hex.EncodeToString(decPlain),
		})
	}

	// Produce fresh Go-encrypted frames for JS to decrypt
	goOriginSpecs := []struct {
		name string
		hdr  qveil.UFTv2Header
		msg  string
		k    byte
		s    byte
	}{
		{
			name: "go-to-js-live-video",
			hdr: qveil.UFTv2Header{
				Version:       qveil.UFTv2Version,
				StreamClass:   qveil.UFTv2ClassLiveVideo,
				Epoch:         88,
				SenderKID:     0x55667788,
				Seq:           999999999999,
				SpatialLayer:  1,
				TemporalLayer: 2,
				Flags:         qveil.UFTv2FlagKeyframe,
			},
			msg: "Encrypted in Go pq_mls.go+uft_v2.go, decrypted in Browser JS!",
			k:   0x3c,
			s:   0x91,
		},
		{
			name: "go-to-js-ai-weight-dag",
			hdr: qveil.UFTv2Header{
				Version:       qveil.UFTv2Version,
				StreamClass:   qveil.UFTv2ClassAIWeightDAG,
				Epoch:         2026,
				SenderKID:     0xabcdef01,
				Seq:           0x8000000000000001,
				SpatialLayer:  0,
				TemporalLayer: 0,
				Flags:         qveil.UFTv2FlagMerkleLeaf | qveil.UFTv2FlagFEC,
			},
			msg: "QVEIL AI Weight DAG shard leaf payload",
			k:   0x7e,
			s:   0x14,
		},
	}

	for _, sp := range goOriginSpecs {
		var key [32]byte
		var salt [12]byte
		for i := range key {
			key[i] = sp.k + byte(i*7)
		}
		for i := range salt {
			salt[i] = sp.s + byte(i*13)
		}
		plain := []byte(sp.msg)
		ct, err := qveil.SFrameEncrypt(key, salt, uint64(sp.hdr.SenderKID), sp.hdr.Seq, sp.hdr.MarshalAAD(), plain)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: Go SFrameEncrypt: %v\\n", sp.name, err)
			os.Exit(1)
		}
		wire, err := qveil.MarshalUFTv2Frame(sp.hdr, ct)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: Go MarshalUFTv2Frame: %v\\n", sp.name, err)
			os.Exit(1)
		}
		res.GoOriginated = append(res.GoOriginated, GoOriginated{
			Name:          sp.name,
			KeyHex:        hex.EncodeToString(key[:]),
			SaltHex:       hex.EncodeToString(salt[:]),
			PlaintextHex:  hex.EncodeToString(plain),
			WireFrameHex:  hex.EncodeToString(wire),
			StreamClass:   sp.hdr.StreamClass,
			Epoch:         sp.hdr.Epoch,
			SenderKID:     sp.hdr.SenderKID,
			Seq:           strconv.FormatUint(sp.hdr.Seq, 10),
			SpatialLayer:  sp.hdr.SpatialLayer,
			TemporalLayer: sp.hdr.TemporalLayer,
			Flags:         sp.hdr.Flags,
		})
	}

	if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
		fmt.Fprintf(os.Stderr, "encode stdout: %v\\n", err)
		os.Exit(1)
	}
}
`;

  let stdout;
  try {
    // Copy the exact verbatim pq_mls.go and uft_v2.go from interop/go/qveil/ into an isolated
    // module so the interop check compiles and runs the real Go implementations directly,
    // without being affected by unrelated WIP files in interop/go/qveil/.
    fs.copyFileSync(path.join(qveilSrcDir, 'pq_mls.go'), path.join(tmpQveilDir, 'pq_mls.go'));
    fs.copyFileSync(path.join(qveilSrcDir, 'uft_v2.go'), path.join(tmpQveilDir, 'uft_v2.go'));
    fs.writeFileSync(
      path.join(tmpQveilDir, 'interop_shims.go'),
      `package qveil

const MaxWireFrame = 4 * 1024 * 1024

func zeroBytes(b []byte) {
	clear(b)
}

func hkdfSha3(ikm, salt []byte, info string, n int) []byte {
	return make([]byte, n)
}
`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpDir, 'go.mod'),
      `module wave115interop

go 1.26.0

require github.com/cloudflare/circl v1.6.5

require golang.org/x/sys v0.51.0 // indirect
`,
      'utf8'
    );
    fs.copyFileSync(path.join(goDir, 'go.sum'), path.join(tmpDir, 'go.sum'));
    fs.writeFileSync(goDriverPath, goProgram, 'utf8');
    stdout = execFileSync('go', ['run', '.'], {
      cwd: tmpDir,
      input: JSON.stringify(payloadForGo),
      encoding: 'utf8',
      maxBuffer: 10 * 1024 * 1024,
    });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const goResult = JSON.parse(stdout);
  assert.equal(goResult.verified.length, payloadForGo.length);

  // 1. Assert BIT-FOR-BIT IDENTICAL header, SFrame ciphertext+tag, and full UFTv2Frame wire bytes!
  for (let i = 0; i < payloadForGo.length; i++) {
    const jsIn = payloadForGo[i];
    const goOut = goResult.verified[i];
    assert.equal(goOut.name, jsIn.name);
    assert.equal(
      goOut.goHeaderHex,
      jsIn.jsHeaderHex,
      `${jsIn.name}: UFTv2Header 21-byte AAD must be byte-for-byte identical between Go and JS`
    );
    assert.equal(
      goOut.goCiphertextHex,
      jsIn.jsCiphertextHex,
      `${jsIn.name}: SFrame ciphertext+GCM tag must be byte-for-byte identical between Go and JS`
    );
    assert.equal(
      goOut.goWireFrameHex,
      jsIn.jsWireFrameHex,
      `${jsIn.name}: Full UFTv2Frame wire packet must be byte-for-byte identical between Go and JS`
    );
    assert.equal(
      goOut.decryptedJsHex,
      jsIn.plaintextHex,
      `${jsIn.name}: Go must cleanly decrypt JS-encrypted frame`
    );
  }

  // 2. Assert Go-originated frames decrypt cleanly in JS!
  assert.ok(goResult.goOriginated.length >= 2);
  for (const g of goResult.goOriginated) {
    const key32 = hexToBytes(g.keyHex);
    const salt12 = hexToBytes(g.saltHex);
    const wireFrame = hexToBytes(g.wireFrameHex);
    const expectedPlain = hexToBytes(g.plaintextHex);

    const { header, plaintext } = await openUFTv2Frame(key32, salt12, wireFrame);
    assert.equal(header.version, UFT_V2_VERSION);
    assert.equal(header.streamClass, g.streamClass);
    assert.equal(header.epoch, g.epoch);
    assert.equal(header.senderKID, g.senderKID);
    assert.equal(header.seq, BigInt(g.seq));
    assert.equal(header.spatialLayer, g.spatialLayer);
    assert.equal(header.temporalLayer, g.temporalLayer);
    assert.equal(header.flags, g.flags);
    assert.deepEqual(plaintext, expectedPlain, `${g.name}: JS must cleanly decrypt Go-encrypted frame`);

    // Also verify 4-arg sframeDecrypt directly on the Go wire frame
    const plain4 = await sframeDecrypt(key32, salt12, null, wireFrame);
    assert.deepEqual(plain4, expectedPlain, `${g.name}: 4-arg sframeDecrypt must decrypt Go wire frame`);

    // Flip 1 bit in Go wire frame -> JS must fail closed
    const tampered = wireFrame.slice();
    tampered[tampered.length - 1] ^= 0x01;
    await assert.rejects(
      () => openUFTv2Frame(key32, salt12, tampered),
      /authentication failed/,
      `${g.name}: 1-bit tampered Go frame must fail closed in JS`
    );
  }
});
