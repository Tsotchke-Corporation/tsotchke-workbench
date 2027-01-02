//go:build js && wasm

package qveil

import "errors"

var errOSTunUnsupportedWasm = errors.New("OS Layer-3 TUN devices are unsupported in WebAssembly")

// OSTunDevice stub for js/wasm browser builds (crypto/protocol APIs remain fully available).
type OSTunDevice struct {
	name string
	mtu  int
}

// OpenOSTunDevice fails closed in WebAssembly environments where kernel TUN interfaces do not exist.
func OpenOSTunDevice(name string, mtu int) (*OSTunDevice, error) {
	return nil, errOSTunUnsupportedWasm
}

func (d *OSTunDevice) Name() string               { return d.name }
func (d *OSTunDevice) MTU() int                   { return d.mtu }
func (d *OSTunDevice) Close() error               { return nil }
func (d *OSTunDevice) ReadPacket([]byte) (int, error)  { return 0, errOSTunUnsupportedWasm }
func (d *OSTunDevice) WritePacket([]byte) (int, error) { return 0, errOSTunUnsupportedWasm }
func (d *OSTunDevice) ReadPacketsBatch(func([]byte)) error { return errOSTunUnsupportedWasm }
