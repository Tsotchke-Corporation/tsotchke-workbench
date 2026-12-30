package qveil

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

//go:embed moonlab_pqc.wasm
var moonlabPqcWasmBytes []byte

// Pinned SHA-256 of the embedded Moonlab HQC-256 WASM artifact (fail-closed supply-chain verification).
const expectedMoonlabPqcWasmSHA256 = "65f31e2f6ae020c3c0e9e4df93214f38bf12afe556e9e6a148a43eb502f1c2f8"

const (
	HQC256PKBytes = 7245
	HQC256CTBytes = 14421
	HQC256SSBytes = 32
)

type hqcWasmInstance struct {
	mod      api.Module
	allocFn  api.Function
	freeFn   api.Function
	skSizeFn api.Function
	keygenFn api.Function
	encapsFn api.Function
	decapsFn api.Function
	skSize   uint32
}

var (
	hqcInitOnce sync.Once
	hqcRuntime  wazero.Runtime
	hqcCompiled wazero.CompiledModule
	hqcInitErr  error

	hqcPoolOnce           sync.Once
	hqcPool               chan *hqcWasmInstance
	hqcPoolInstantiations atomic.Uint64
	hqcPoolReuses         atomic.Uint64
)

const (
	hqcMaxPooledInstances  = 32
	hqcMaxRetainedMemBytes = 16 * 1024 * 1024
)

func initHQCPool() {
	hqcPoolOnce.Do(func() {
		hqcPool = make(chan *hqcWasmInstance, hqcMaxPooledInstances)
	})
}

func acquireHQCInstance() (*hqcWasmInstance, error) {
	initHQCPool()
	select {
	case inst := <-hqcPool:
		hqcPoolReuses.Add(1)
		return inst, nil
	default:
		inst, err := newIsolatedHQCInstance()
		if err != nil {
			return nil, err
		}
		hqcPoolInstantiations.Add(1)
		return inst, nil
	}
}

func releaseHQCInstance(inst *hqcWasmInstance, healthy bool) {
	if inst == nil {
		return
	}
	mem := inst.mod.Memory()
	if !healthy || mem == nil || mem.Size() > hqcMaxRetainedMemBytes {
		_ = inst.mod.Close(context.Background())
		return
	}
	select {
	case hqcPool <- inst:
	default:
		_ = inst.mod.Close(context.Background())
	}
}

func initHQCEngine() error {
	hqcInitOnce.Do(func() {
		sum := sha256.Sum256(moonlabPqcWasmBytes)
		if hex.EncodeToString(sum[:]) != expectedMoonlabPqcWasmSHA256 {
			hqcInitErr = fmt.Errorf("FAIL-CLOSED: moonlab_pqc.wasm SHA-256 mismatch (got %x)", sum)
			return
		}
		ctx := context.Background()
		r := wazero.NewRuntime(ctx)
		// Provide the single Emscripten memory growth notification stub expected by STANDALONE_WASM
		_, err := r.NewHostModuleBuilder("env").
			NewFunctionBuilder().
			WithFunc(func(uint32) {}).
			Export("emscripten_notify_memory_growth").
			Instantiate(ctx)
		if err != nil {
			hqcInitErr = fmt.Errorf("wazero host env init: %w", err)
			return
		}
		compiled, err := r.CompileModule(ctx, moonlabPqcWasmBytes)
		if err != nil {
			hqcInitErr = fmt.Errorf("wazero compile moonlab_pqc.wasm: %w", err)
			return
		}
		hqcRuntime = r
		hqcCompiled = compiled
	})
	return hqcInitErr
}

// newIsolatedHQCInstance instantiates a fresh, single-use wazero module from the pre-compiled
// moonlab_pqc.wasm artifact so zero WASM heap/allocator state ever persists across callers.
func newIsolatedHQCInstance() (*hqcWasmInstance, error) {
	if err := initHQCEngine(); err != nil {
		return nil, err
	}
	ctx := context.Background()
	mod, err := hqcRuntime.InstantiateModule(ctx, hqcCompiled, wazero.NewModuleConfig().WithName(""))
	if err != nil {
		return nil, fmt.Errorf("wazero instantiate moonlab_pqc.wasm: %w", err)
	}
	if initFn := mod.ExportedFunction("_initialize"); initFn != nil {
		_, _ = initFn.Call(ctx)
	}
	skRes, err := mod.ExportedFunction("wasm_hqc256_sk_size").Call(ctx)
	if err != nil || len(skRes) == 0 {
		_ = mod.Close(ctx)
		return nil, errors.New("moonlab_pqc.wasm missing wasm_hqc256_sk_size")
	}
	return &hqcWasmInstance{
		mod:      mod,
		allocFn:  mod.ExportedFunction("wasm_alloc"),
		freeFn:   mod.ExportedFunction("wasm_free"),
		skSizeFn: mod.ExportedFunction("wasm_hqc256_sk_size"),
		keygenFn: mod.ExportedFunction("wasm_hqc256_keygen"),
		encapsFn: mod.ExportedFunction("wasm_hqc256_encaps"),
		decapsFn: mod.ExportedFunction("wasm_hqc256_decaps"),
		skSize:   uint32(skRes[0]),
	}, nil
}

func (h *hqcWasmInstance) alloc(n uint32) (uint32, error) {
	res, err := h.allocFn.Call(context.Background(), uint64(n))
	if err != nil || len(res) == 0 || res[0] == 0 {
		return 0, fmt.Errorf("wasm_alloc(%d) failed: %v", n, err)
	}
	return uint32(res[0]), nil
}

func (h *hqcWasmInstance) freeZero(ptr, n uint32) {
	if ptr == 0 {
		return
	}
	if buf, ok := h.mod.Memory().Read(ptr, n); ok {
		zeroBytes(buf)
	}
	_, _ = h.freeFn.Call(context.Background(), uint64(ptr))
}

// HQC256Keygen generates a NIST IR 8545 HQC-256 (Category 5 Code-Based KEM — ZERO lattice assumptions) keypair.
func HQC256Keygen() (pk []byte, sk []byte, err error) {
	inst, err := acquireHQCInstance()
	if err != nil {
		return nil, nil, err
	}
	healthy := false
	defer func() { releaseHQCInstance(inst, healthy) }()

	var seed [40]byte
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		healthy = true
		return nil, nil, err
	}
	defer zeroBytes(seed[:])

	seedPtr, err := inst.alloc(40)
	if err != nil {
		return nil, nil, err
	}
	defer inst.freeZero(seedPtr, 40)
	pkPtr, err := inst.alloc(HQC256PKBytes)
	if err != nil {
		return nil, nil, err
	}
	defer inst.freeZero(pkPtr, HQC256PKBytes)
	skPtr, err := inst.alloc(inst.skSize)
	if err != nil {
		return nil, nil, err
	}
	defer inst.freeZero(skPtr, inst.skSize)

	if !inst.mod.Memory().Write(seedPtr, seed[:]) {
		return nil, nil, errors.New("HQC-256 write seed failed")
	}
	res, err := inst.keygenFn.Call(context.Background(), uint64(seedPtr), uint64(pkPtr), uint64(skPtr))
	if err != nil || len(res) == 0 || int32(res[0]) != 0 {
		return nil, nil, fmt.Errorf("HQC-256 keygen failed: err=%v rc=%v", err, res)
	}
	pkView, ok := inst.mod.Memory().Read(pkPtr, HQC256PKBytes)
	if !ok {
		return nil, nil, errors.New("HQC-256 read pk failed")
	}
	skView, ok := inst.mod.Memory().Read(skPtr, inst.skSize)
	if !ok {
		return nil, nil, errors.New("HQC-256 read sk failed")
	}
	pk = append([]byte(nil), pkView...)
	sk = append([]byte(nil), skView...)
	healthy = true
	return pk, sk, nil
}

// HQC256Encaps encapsulates a 32-byte shared secret to an HQC-256 public key (7,245 B -> 14,421 B ct).
func HQC256Encaps(pk []byte) (ct []byte, ss []byte, err error) {
	if len(pk) != HQC256PKBytes {
		return nil, nil, fmt.Errorf("invalid HQC-256 pk length: %d", len(pk))
	}
	inst, err := acquireHQCInstance()
	if err != nil {
		return nil, nil, err
	}
	healthy := false
	defer func() { releaseHQCInstance(inst, healthy) }()

	var coins [48]byte
	if _, err := io.ReadFull(rand.Reader, coins[:]); err != nil {
		healthy = true
		return nil, nil, err
	}
	defer zeroBytes(coins[:])

	pkPtr, err := inst.alloc(HQC256PKBytes)
	if err != nil {
		return nil, nil, err
	}
	defer inst.freeZero(pkPtr, HQC256PKBytes)
	coinsPtr, err := inst.alloc(48)
	if err != nil {
		return nil, nil, err
	}
	defer inst.freeZero(coinsPtr, 48)
	ctPtr, err := inst.alloc(HQC256CTBytes)
	if err != nil {
		return nil, nil, err
	}
	defer inst.freeZero(ctPtr, HQC256CTBytes)
	ssPtr, err := inst.alloc(HQC256SSBytes)
	if err != nil {
		return nil, nil, err
	}
	defer inst.freeZero(ssPtr, HQC256SSBytes)

	if !inst.mod.Memory().Write(pkPtr, pk) || !inst.mod.Memory().Write(coinsPtr, coins[:]) {
		return nil, nil, errors.New("HQC-256 write encaps inputs failed")
	}
	res, err := inst.encapsFn.Call(context.Background(), uint64(pkPtr), uint64(coinsPtr), uint64(ctPtr), uint64(ssPtr))
	if err != nil || len(res) == 0 || int32(res[0]) != 0 {
		return nil, nil, fmt.Errorf("HQC-256 encaps failed: err=%v rc=%v", err, res)
	}
	ctView, ok := inst.mod.Memory().Read(ctPtr, HQC256CTBytes)
	if !ok {
		return nil, nil, errors.New("HQC-256 read ct failed")
	}
	ssView, ok := inst.mod.Memory().Read(ssPtr, HQC256SSBytes)
	if !ok {
		return nil, nil, errors.New("HQC-256 read ss failed")
	}
	ct = append([]byte(nil), ctView...)
	ss = append([]byte(nil), ssView...)
	healthy = true
	return ct, ss, nil
}

// HQC256Decaps decapsulates an HQC-256 ciphertext with constant-time Fujisaki-Okamoto implicit rejection.
func HQC256Decaps(ct, sk []byte) (ss []byte, err error) {
	if len(ct) != HQC256CTBytes {
		return nil, fmt.Errorf("invalid HQC-256 ct length: %d", len(ct))
	}
	inst, err := acquireHQCInstance()
	if err != nil {
		return nil, err
	}
	healthy := false
	defer func() { releaseHQCInstance(inst, healthy) }()
	if uint32(len(sk)) != inst.skSize {
		healthy = true
		return nil, fmt.Errorf("invalid HQC-256 sk length: %d", len(sk))
	}

	skPtr, err := inst.alloc(inst.skSize)
	if err != nil {
		return nil, err
	}
	defer inst.freeZero(skPtr, inst.skSize)
	ctPtr, err := inst.alloc(HQC256CTBytes)
	if err != nil {
		return nil, err
	}
	defer inst.freeZero(ctPtr, HQC256CTBytes)
	ssPtr, err := inst.alloc(HQC256SSBytes)
	if err != nil {
		return nil, err
	}
	defer inst.freeZero(ssPtr, HQC256SSBytes)

	if !inst.mod.Memory().Write(skPtr, sk) || !inst.mod.Memory().Write(ctPtr, ct) {
		return nil, errors.New("HQC-256 write decaps inputs failed")
	}
	res, err := inst.decapsFn.Call(context.Background(), uint64(skPtr), uint64(ctPtr), uint64(ssPtr))
	if err != nil || len(res) == 0 || int32(res[0]) != 0 {
		return nil, fmt.Errorf("HQC-256 decaps failed: err=%v rc=%v", err, res)
	}
	ssView, ok := inst.mod.Memory().Read(ssPtr, HQC256SSBytes)
	if !ok {
		return nil, errors.New("HQC-256 read ss failed")
	}
	ss = append([]byte(nil), ssView...)
	healthy = true
	return ss, nil
}
