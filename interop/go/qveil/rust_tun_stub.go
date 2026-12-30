//go:build !qveil_rust_tun || !cgo

package qveil

import "errors"

var (
	ErrRustTunUnavailable  = errors.New("qveil: rust tun dataplane not compiled in (build with CGO_ENABLED=1 -tags qveil_rust_tun)")
	ErrRustTunClosed       = errors.New("qveil: rust tun peer is closed")
	ErrRustTunAuthFailed   = errors.New("qveil: rust tun authentication or replay check failed")
	ErrRustTunInvalidInput = errors.New("qveil: rust tun invalid input")
)

// RustTunAvailable reports whether the native Rust qveil-tun C-ABI dataplane is linked.
func RustTunAvailable() bool {
	return false
}

// RustTunABIVersion returns 0 when built without the native Rust qveil-tun FFI.
func RustTunABIVersion() uint32 {
	return 0
}

// RustTunPeer is a stub when built without `qveil_rust_tun && cgo` so default
// CGO_ENABLED=0 pure-Go static cross-compiles succeed with zero CGo requirement.
type RustTunPeer struct{}

// NewRustTunPeer returns ErrRustTunUnavailable in pure-Go builds.
func NewRustTunPeer(localIndex, remoteIndex uint32, psk, headerKey [32]byte) (*RustTunPeer, error) {
	return nil, ErrRustTunUnavailable
}

func (p *RustTunPeer) Seal(plaintext []byte) ([]byte, error) {
	return nil, ErrRustTunUnavailable
}

func (p *RustTunPeer) SealInto(dst, plaintext []byte) ([]byte, error) {
	return nil, ErrRustTunUnavailable
}

func (p *RustTunPeer) Open(wire []byte) ([]byte, error) {
	return nil, ErrRustTunUnavailable
}

func (p *RustTunPeer) OpenInto(dst, wire []byte) ([]byte, error) {
	return nil, ErrRustTunUnavailable
}

func (p *RustTunPeer) RotatePQPSK(nextPSK [32]byte) (uint64, error) {
	return 0, ErrRustTunUnavailable
}

func (p *RustTunPeer) Close() error {
	return nil
}
