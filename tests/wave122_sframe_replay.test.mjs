import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const QVeilSFrame = require('../public/qveil_sframe.js');

const {
  UFT_V2_VERSION,
  STREAM_CLASS_LIVE_VIDEO,
  STREAM_CLASS_AI_WEIGHT_DAG,
  FLAG_KEYFRAME,
  FLAG_MERKLE_LEAF,
  SFRAME_REPLAY_WINDOW_SIZE,
  SFrameReplayError,
  SFrameReplayWindow,
  SFrameContext,
  createSFrameContext,
  sframeEncrypt,
  sframeDecrypt,
  sealUFTv2Frame,
  openUFTv2Frame,
} = QVeilSFrame;

function makeKeyAndSalt(seed = 0x11) {
  const key32 = new Uint8Array(32);
  const salt12 = new Uint8Array(12);
  for (let i = 0; i < 32; i++) key32[i] = (seed + i * 17) & 0xff;
  for (let i = 0; i < 12; i++) salt12[i] = (seed ^ 0xa5) + i * 13;
  return { key32, salt12 };
}

function makeHeader(epoch, senderKID, seq, streamClass = STREAM_CLASS_LIVE_VIDEO) {
  return {
    version: UFT_V2_VERSION,
    streamClass,
    epoch,
    senderKID,
    seq: BigInt(seq),
    spatialLayer: 0,
    temporalLayer: 0,
    flags: streamClass === STREAM_CLASS_AI_WEIGHT_DAG ? FLAG_MERKLE_LEAF : FLAG_KEYFRAME,
  };
}

test('SFrameContext enables 1024-bit sliding anti-replay by default and rejects exact replays', async () => {
  assert.equal(SFRAME_REPLAY_WINDOW_SIZE, 1024);

  const ctx = new SFrameContext();
  assert.equal(ctx.replayProtection, true, 'replayProtection MUST default to true');

  const { key32, salt12 } = makeKeyAndSalt(0x21);
  const epoch = 7;
  const kid = 0x1220001;

  const frames = new Map();
  for (let seq = 0; seq <= 5; seq++) {
    const plain = new TextEncoder().encode(`frame-${seq}`);
    const wire = await ctx.sealUFTv2Frame(key32, salt12, makeHeader(epoch, kid, seq), plain);
    frames.set(seq, { wire, plain });

    const opened = await ctx.openUFTv2Frame(key32, salt12, wire);
    assert.deepEqual(opened.plaintext, plain);
    assert.equal(opened.header.seq, BigInt(seq));
  }

  assert.deepEqual(ctx.getWindowState(epoch, kid), { initialized: true, maxCounter: 5n });

  // Exact replay of frame 3 MUST fail closed with SFrameReplayError
  await assert.rejects(
    () => ctx.openUFTv2Frame(key32, salt12, frames.get(3).wire),
    (err) => {
      assert.ok(err instanceof SFrameReplayError, `expected SFrameReplayError, got ${err}`);
      assert.equal(err.code, 'ERR_SFRAME_REPLAY');
      assert.equal(err.epoch, BigInt(epoch));
      assert.equal(err.kid, BigInt(kid));
      assert.equal(err.counter, 3n);
      return true;
    }
  );

  // Also test openUFTv2Frame(..., { context: ctx }) delegation rejects replay of frame 0
  await assert.rejects(
    () => openUFTv2Frame(key32, salt12, frames.get(0).wire, { context: ctx }),
    SFrameReplayError
  );
});

test('1024-bit sliding window accepts out-of-order within [max-1023, max] and rejects <= max-1024', async () => {
  const ctx = createSFrameContext();
  const { key32, salt12 } = makeKeyAndSalt(0x33);
  const epoch = 11;
  const kid = 0xdeadbeef;

  // Jump maxCounter directly to 2000
  const plain2000 = new TextEncoder().encode('pkt-2000');
  const wire2000 = await sealUFTv2Frame(key32, salt12, makeHeader(epoch, kid, 2000), plain2000);
  const res2000 = await ctx.openUFTv2Frame(key32, salt12, wire2000);
  assert.deepEqual(res2000.plaintext, plain2000);
  assert.deepEqual(ctx.getWindowState(epoch, kid), { initialized: true, maxCounter: 2000n });

  // Out-of-order packets within 1024 of maxCounter (including exact lower boundary 2000 - 1023 = 977) MUST succeed
  const validOutOfOrder = [1999, 1936, 1935, 1500, 1024, 978, 977];
  for (const seq of validOutOfOrder) {
    const plain = new TextEncoder().encode(`ooo-${seq}`);
    const wire = await sealUFTv2Frame(key32, salt12, makeHeader(epoch, kid, seq), plain);
    const opened = await ctx.openUFTv2Frame(key32, salt12, wire);
    assert.deepEqual(opened.plaintext, plain, `out-of-order seq=${seq} (delta=${2000 - seq}) must succeed`);

    // Exact replay of every accepted out-of-order frame (including exact bit 1023 at seq=977) MUST fail!
    await assert.rejects(
      () => ctx.openUFTv2Frame(key32, salt12, wire),
      SFrameReplayError,
      `replay of out-of-order seq=${seq} must be rejected`
    );
  }

  // Exact out-of-window boundary: counter + 1024 <= maxCounter (976 + 1024 = 2000 <= 2000) MUST fail!
  for (const staleSeq of [976, 975, 500, 1, 0]) {
    const plain = new TextEncoder().encode(`stale-${staleSeq}`);
    const wire = await sealUFTv2Frame(key32, salt12, makeHeader(epoch, kid, staleSeq), plain);
    await assert.rejects(
      () => ctx.openUFTv2Frame(key32, salt12, wire),
      SFrameReplayError,
      `stale seq=${staleSeq} (max=2000) must be rejected with SFrameReplayError`
    );
  }
});

test('Forged high-counter ciphertext MUST fail AEAD and MUST NOT poison or advance replay window', async () => {
  const ctx = new SFrameContext();
  const { key32, salt12 } = makeKeyAndSalt(0x44);
  const epoch = 3;
  const kid = 0x55667788;

  // Accept legitimate frames 0..5
  for (let seq = 0; seq <= 5; seq++) {
    const wire = await sealUFTv2Frame(
      key32,
      salt12,
      makeHeader(epoch, kid, seq),
      new TextEncoder().encode(`ok-${seq}`)
    );
    await ctx.openUFTv2Frame(key32, salt12, wire);
  }
  assert.deepEqual(ctx.getWindowState(epoch, kid), { initialized: true, maxCounter: 5n });

  // Craft forged high-counter packet with ctr = 999999 (flip 1 bit in GCM tag)
  const forgedWire = await sealUFTv2Frame(
    key32,
    salt12,
    makeHeader(epoch, kid, 999999),
    new TextEncoder().encode('forged-dos-attempt')
  );
  forgedWire[forgedWire.length - 1] ^= 0x01;

  await assert.rejects(
    () => ctx.openUFTv2Frame(key32, salt12, forgedWire),
    /authentication failed/,
    'forged high-counter packet must fail AES-GCM authentication'
  );

  // CRITICAL: maxCounter MUST STILL BE 5n (NOT 999999n!)
  assert.deepEqual(
    ctx.getWindowState(epoch, kid),
    { initialized: true, maxCounter: 5n },
    'forged high-counter ciphertext MUST NOT advance maxCounter!'
  );

  // Legitimate next frame ctr=6 MUST still succeed cleanly!
  const plain6 = new TextEncoder().encode('legit-6');
  const wire6 = await sealUFTv2Frame(key32, salt12, makeHeader(epoch, kid, 6), plain6);
  const opened6 = await ctx.openUFTv2Frame(key32, salt12, wire6);
  assert.deepEqual(opened6.plaintext, plain6);
  assert.deepEqual(ctx.getWindowState(epoch, kid), { initialized: true, maxCounter: 6n });

  // Also test 6-arg ctx.decrypt() with forged high counter
  const meta = new TextEncoder().encode('meta-6arg');
  const forgedCt = await sframeEncrypt(key32, salt12, kid, 8888888n, meta, new TextEncoder().encode('bad'));
  forgedCt[0] ^= 0x80;
  await assert.rejects(
    () => ctx.decrypt(key32, salt12, kid, 8888888n, meta, forgedCt, { epoch }),
    /authentication failed/
  );
  assert.deepEqual(ctx.getWindowState(epoch, kid), { initialized: true, maxCounter: 6n });

  // Anti-memory-DoS: forged packet on unseen (epoch, kid) MUST NOT allocate/initialize a window
  const forgedUnseen = await sealUFTv2Frame(
    key32,
    salt12,
    makeHeader(999, 0xabcdef01, 42),
    new TextEncoder().encode('unseen-forged')
  );
  forgedUnseen[forgedUnseen.length - 1] ^= 0x04;
  await assert.rejects(() => ctx.openUFTv2Frame(key32, salt12, forgedUnseen), /authentication failed/);
  assert.deepEqual(ctx.getWindowState(999, 0xabcdef01), { initialized: false, maxCounter: null });
});

test('1024-bit window handles 64-bit word shifts, MaxUint64 edges, per-(epoch, kid) isolation, and pruning', async () => {
  // Word-boundary shift verification
  const win = new SFrameReplayWindow();
  win.mark(0n);
  win.mark(64n);
  assert.throws(() => win.check(0n), SFrameReplayError);
  assert.throws(() => win.check(64n), SFrameReplayError);
  assert.equal(win.check(63n), true);

  win.mark(1023n);
  assert.throws(() => win.check(0n), SFrameReplayError, 'ctr=0 at exact bit 1023 must remain marked');
  assert.throws(() => win.check(64n), SFrameReplayError, 'ctr=64 must remain marked after shift to 1023');
  assert.equal(win.check(1n), true, 'unseen ctr=1 must remain valid at max=1023');

  win.mark(1024n);
  assert.throws(() => win.check(0n), SFrameReplayError, 'ctr=0 must fall outside window at max=1024');
  assert.equal(win.check(1n), true, 'unseen ctr=1 is at exact bit 1023 when max=1024');
  win.mark(1n);
  assert.throws(() => win.check(1n), SFrameReplayError);

  // MaxUint64 overflow safety
  const maxWin = new SFrameReplayWindow();
  const MAX_U64 = 0xffffffffffffffffn;
  maxWin.mark(MAX_U64);
  assert.equal(maxWin.check(MAX_U64 - 1023n), true);
  maxWin.mark(MAX_U64 - 1023n);
  assert.throws(() => maxWin.check(MAX_U64 - 1023n), SFrameReplayError);
  assert.throws(() => maxWin.check(MAX_U64 - 1024n), SFrameReplayError);

  // Per-(epoch, kid) isolation + pruneEpochsBelow
  const ctx = new SFrameContext();
  const { key32, salt12 } = makeKeyAndSalt(0x77);
  const p = new TextEncoder().encode('iso-payload');

  const wEp1KidA = await sealUFTv2Frame(key32, salt12, makeHeader(1, 0x100, 50), p);
  const wEp1KidB = await sealUFTv2Frame(key32, salt12, makeHeader(1, 0x200, 50), p);
  const wEp2KidA = await sealUFTv2Frame(key32, salt12, makeHeader(2, 0x100, 50, STREAM_CLASS_AI_WEIGHT_DAG), p);

  assert.deepEqual((await ctx.openUFTv2Frame(key32, salt12, wEp1KidA)).plaintext, p);
  assert.deepEqual((await ctx.openUFTv2Frame(key32, salt12, wEp1KidB)).plaintext, p);
  assert.deepEqual((await ctx.openUFTv2Frame(key32, salt12, wEp2KidA)).plaintext, p);

  await assert.rejects(() => ctx.openUFTv2Frame(key32, salt12, wEp1KidA), SFrameReplayError);
  await assert.rejects(() => ctx.openUFTv2Frame(key32, salt12, wEp2KidA), SFrameReplayError);

  ctx.pruneEpochsBelow(2);
  assert.deepEqual(ctx.getWindowState(1, 0x100), { initialized: false, maxCounter: null });
  assert.deepEqual(ctx.getWindowState(1, 0x200), { initialized: false, maxCounter: null });
  assert.deepEqual(ctx.getWindowState(2, 0x100), { initialized: true, maxCounter: 50n });
});

test('Concurrent async duplicate decrypt accepts once and rejects second with SFrameReplayError; stateless opt-out works only when explicit', async () => {
  const ctx = new SFrameContext();
  const { key32, salt12 } = makeKeyAndSalt(0x88);
  const plain = new TextEncoder().encode('concurrent-dup-test');
  const wire = await sealUFTv2Frame(key32, salt12, makeHeader(5, 0x42, 77), plain);

  const settled = await Promise.allSettled([
    ctx.openUFTv2Frame(key32, salt12, wire),
    ctx.openUFTv2Frame(key32, salt12, wire),
  ]);
  const fulfilled = settled.filter((r) => r.status === 'fulfilled');
  const rejected = settled.filter((r) => r.status === 'rejected');
  assert.equal(fulfilled.length, 1, 'exactly one concurrent decrypt must succeed');
  assert.equal(rejected.length, 1, 'second concurrent decrypt must fail with replay error');
  assert.ok(rejected[0].reason instanceof SFrameReplayError);

  // Explicit per-call stateless opt-out allows re-decrypt without mutating replay state
  const statelessRes = await ctx.openUFTv2Frame(key32, salt12, wire, { stateless: true });
  assert.deepEqual(statelessRes.plaintext, plain);

  // Explicit context-level opt-out allows repeated decrypts, while default context forbids them
  const statelessCtx = new SFrameContext({ replayProtection: false });
  assert.deepEqual((await statelessCtx.openUFTv2Frame(key32, salt12, wire)).plaintext, plain);
  assert.deepEqual((await statelessCtx.openUFTv2Frame(key32, salt12, wire)).plaintext, plain);

  // Also test sframeDecrypt(..., { context }) 6-arg + 4-arg delegation
  const meta = new TextEncoder().encode('ctx-delegate');
  const ct = await sframeEncrypt(key32, salt12, 0x99n, 10n, meta, plain);
  const dec1 = await sframeDecrypt(key32, salt12, 0x99n, 10n, meta, ct, { context: ctx, epoch: 5 });
  assert.deepEqual(dec1, plain);
  await assert.rejects(
    () => sframeDecrypt(key32, salt12, 0x99n, 10n, meta, ct, { context: ctx, epoch: 5 }),
    SFrameReplayError
  );

  // Also test 4-arg raw wire frame via ctx.decrypt(key32, salt12, null, wire)
  const wire2 = await sealUFTv2Frame(key32, salt12, makeHeader(5, 0x42, 78), plain);
  const dec4 = await ctx.decrypt(key32, salt12, null, wire2);
  assert.deepEqual(dec4, plain);
  await assert.rejects(() => ctx.decrypt(key32, salt12, null, wire2), SFrameReplayError);
});

