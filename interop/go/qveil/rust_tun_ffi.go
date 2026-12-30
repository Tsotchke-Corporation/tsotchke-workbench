//go:build qveil_rust_tun && cgo

package qveil

/*
#cgo CFLAGS: -I${SRCDIR}/../../rust/qveil-tun/include
#cgo darwin LDFLAGS: ${SRCDIR}/../../rust/qveil-tun/target/release/libqveil_tun.a -lm -ldl
#cgo linux LDFLAGS: ${SRCDIR}/../../rust/qveil-tun/target/release/libqveil_tun.a -lm -ldl -lpthread
#include "qveil_tun.h"
*/
import "C"

import (
	"errors"
	"runtime"
	"sync"
	"unsafe"
)

const (
	// rustTunMaxOverhead bounds HeaderProtector (8B nonce + 1B padlen + <=24B pad + 16B hdr)
	// plus Poly1305 tag (16B) = 65 bytes, rounded up generously for safety.
	rustTunMaxOverhead = 128
)

var (
	ErrRustTunUnavailable  = errors.New("qveil: rust tun dataplane not compiled in (build with CGO_ENABLED=1 -tags qveil_rust_tun)")
	ErrRustTunClosed       = errors.New("qveil: rust tun peer is closed")
	ErrRustTunAuthFailed   = errors.New("qveil: rust tun authentication or replay check failed")
	ErrRustTunInvalidInput = errors.New("qveil: rust tun invalid input")
)

// RustTunAvailable reports whether the native Rust qveil-tun C-ABI dataplane is linked.
func RustTunAvailable() bool {
	return true
}

// RustTunABIVersion returns the linked libqveil_tun C-ABI version (0x00020002).
func RustTunABIVersion() uint32 {
	return uint32(C.qveil_tun_abi_version())
}

// RustTunPeer wraps an opaque Rust QVeilUdpPeer handle for zero-GC-pause L3
// ChaCha20-Poly1305 + AmneziaWG HeaderProtector + zero-drop PQ PSK rotation.
type RustTunPeer struct {
	mu  sync.RWMutex
	ptr *C.QVeilUdpPeer
}

// NewRustTunPeer allocates a native Rust QVeilUdpPeer with the initial 32-byte
// PQ PSK (ML-KEM-1024 + HQC-256) and 32-byte HeaderProtector key.
func NewRustTunPeer(localIndex, remoteIndex uint32, psk, headerKey [32]byte) (*RustTunPeer, error) {
	ptr := C.qveil_tun_peer_new(
		C.uint32_t(localIndex),
		C.uint32_t(remoteIndex),
		(*C.uint8_t)(unsafe.Pointer(&psk[0])),
		(*C.uint8_t)(unsafe.Pointer(&headerKey[0])),
	)
	if ptr == nil {
		return nil, errors.New("qveil: qveil_tun_peer_new returned nil")
	}
	p := &RustTunPeer{ptr: ptr}
	runtime.SetFinalizer(p, func(peer *RustTunPeer) {
		_ = peer.Close()
	})
	return p, nil
}

// Seal encrypts and header-protects one raw L3 IPv4/IPv6 packet via the Rust dataplane.
func (p *RustTunPeer) Seal(plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, ErrRustTunInvalidInput
	}
	out := make([]byte, len(plaintext)+rustTunMaxOverhead)
	return p.SealInto(out, plaintext)
}

// SealInto seals plaintext into dst (which must have capacity >= len(plaintext)+128)
// without allocating, returning the populated subslice of dst.
func (p *RustTunPeer) SealInto(dst, plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, ErrRustTunInvalidInput
	}
	needed := len(plaintext) + rustTunMaxOverhead
	if cap(dst) < needed {
		dst = make([]byte, needed)
	} else {
		dst = dst[:cap(dst)]
	}

	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.ptr == nil {
		return nil, ErrRustTunClosed
	}

	n := C.qveil_tun_peer_seal(
		p.ptr,
		(*C.uint8_t)(unsafe.Pointer(&plaintext[0])),
		C.size_t(len(plaintext)),
		(*C.uint8_t)(unsafe.Pointer(&dst[0])),
		C.size_t(len(dst)),
	)
	if n < 0 {
		return nil, errors.New("qveil: rust tun seal failed")
	}
	return dst[:int(n)], nil
}

// Open unprotects, authenticates (supporting current and previous PQ PSK epochs),
// and anti-replay checks one incoming wire datagram via the Rust dataplane.
func (p *RustTunPeer) Open(wire []byte) ([]byte, error) {
	if len(wire) == 0 {
		return nil, ErrRustTunInvalidInput
	}
	out := make([]byte, len(wire))
	return p.OpenInto(out, wire)
}

// OpenInto opens wire into dst without allocating when cap(dst) >= len(wire).
func (p *RustTunPeer) OpenInto(dst, wire []byte) ([]byte, error) {
	if len(wire) == 0 {
		return nil, ErrRustTunInvalidInput
	}
	if cap(dst) < len(wire) {
		dst = make([]byte, len(wire))
	} else {
		dst = dst[:cap(dst)]
	}

	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.ptr == nil {
		return nil, ErrRustTunClosed
	}

	n := C.qveil_tun_peer_open(
		p.ptr,
		(*C.uint8_t)(unsafe.Pointer(&wire[0])),
		C.size_t(len(wire)),
		(*C.uint8_t)(unsafe.Pointer(&dst[0])),
		C.size_t(len(dst)),
	)
	if n < 0 {
		return nil, ErrRustTunAuthFailed
	}
	return dst[:int(n)], nil
}

// RotatePQPSK atomically installs a fresh 32-byte PQ PSK while retaining the
// previous epoch key for in-flight UDP packets (zero packet drop during rekey).
// Returns the new epoch number.
func (p *RustTunPeer) RotatePQPSK(nextPSK [32]byte) (uint64, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.ptr == nil {
		return 0, ErrRustTunClosed
	}
	epoch := C.qveil_tun_peer_rotate_psk(
		p.ptr,
		(*C.uint8_t)(unsafe.Pointer(&nextPSK[0])),
	)
	if epoch == 0 {
		return 0, errors.New("qveil: rust tun rotate_psk failed")
	}
	return uint64(epoch), nil
}

// Close releases the underlying Rust QVeilUdpPeer handle (zeroizing PSK memory on Drop).
// Safe to call multiple times.
func (p *RustTunPeer) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ptr != nil {
		C.qveil_tun_peer_free(p.ptr)
		p.ptr = nil
		runtime.SetFinalizer(p, nil)
	}
	return nil
}
