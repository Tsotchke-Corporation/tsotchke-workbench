package qveil

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

const (
	// UFTv2Version is the wire protocol version for QVEIL-UFT v2.
	UFTv2Version uint8 = 2

	// QVEIL-UFT v2 Stream Classes
	UFTv2ClassLiveVideo   uint8 = 0x01
	UFTv2ClassWhisperV3   uint8 = 0x02
	UFTv2ClassFileDrop    uint8 = 0x03
	UFTv2ClassAIWeightDAG uint8 = 0x04

	// QVEIL-UFT v2 Header Flags
	UFTv2FlagKeyframe   uint8 = 1 << 0
	UFTv2FlagCover      uint8 = 1 << 1
	UFTv2FlagFEC        uint8 = 1 << 2
	UFTv2FlagMerkleLeaf uint8 = 1 << 3

	// UFTv2AADHeaderSize is the fixed 21-byte unencrypted routing header bound as SFrame AAD.
	UFTv2AADHeaderSize = 21
	// UFTv2WireHeaderSize is the 21-byte routing header + 4-byte payload length prefix.
	UFTv2WireHeaderSize = 25
)

// UFTv2Header is the unencrypted, SFrame-AAD-bound routing header for QVEIL-UFT v2.
// Relays inspect this header for blind SVC temporal/spatial pruning without possessing any keys.
type UFTv2Header struct {
	Version       uint8
	StreamClass   uint8
	Epoch         uint32
	SenderKID     uint32
	Seq           uint64
	SpatialLayer  uint8
	TemporalLayer uint8
	Flags         uint8
}

// Validate checks that the UFTv2Header carries a supported version and stream class.
func (h UFTv2Header) Validate() error {
	if h.Version != UFTv2Version {
		return fmt.Errorf("uftv2: unsupported version %d (want %d)", h.Version, UFTv2Version)
	}
	switch h.StreamClass {
	case UFTv2ClassLiveVideo, UFTv2ClassWhisperV3, UFTv2ClassFileDrop, UFTv2ClassAIWeightDAG:
		return nil
	default:
		return fmt.Errorf("uftv2: unsupported stream class 0x%02x", h.StreamClass)
	}
}

// MarshalAAD serializes the canonical 21-byte routing header for use as SFrame AAD metadata.
func (h UFTv2Header) MarshalAAD() []byte {
	var buf [UFTv2AADHeaderSize]byte
	buf[0] = h.Version
	buf[1] = h.StreamClass
	binary.BigEndian.PutUint32(buf[2:6], h.Epoch)
	binary.BigEndian.PutUint32(buf[6:10], h.SenderKID)
	binary.BigEndian.PutUint64(buf[10:18], h.Seq)
	buf[18] = h.SpatialLayer
	buf[19] = h.TemporalLayer
	buf[20] = h.Flags
	return buf[:]
}

// MarshalUFTv2Frame encodes a UFTv2Header and an SFrame ciphertext into a framed wire packet.
func MarshalUFTv2Frame(hdr UFTv2Header, sframeCiphertext []byte) ([]byte, error) {
	if err := hdr.Validate(); err != nil {
		return nil, err
	}
	if len(sframeCiphertext) > MaxWireFrame {
		return nil, fmt.Errorf("uftv2: ciphertext length %d exceeds MaxWireFrame (%d)", len(sframeCiphertext), MaxWireFrame)
	}
	out := make([]byte, UFTv2WireHeaderSize+len(sframeCiphertext))
	copy(out[:UFTv2AADHeaderSize], hdr.MarshalAAD())
	binary.BigEndian.PutUint32(out[UFTv2AADHeaderSize:UFTv2WireHeaderSize], uint32(len(sframeCiphertext)))
	copy(out[UFTv2WireHeaderSize:], sframeCiphertext)
	return out, nil
}

// UnmarshalUFTv2Frame decodes a QVEIL-UFT v2 wire packet into its routing header and SFrame ciphertext.
func UnmarshalUFTv2Frame(raw []byte) (UFTv2Header, []byte, error) {
	if len(raw) < UFTv2WireHeaderSize {
		return UFTv2Header{}, nil, fmt.Errorf("uftv2: truncated frame (%d bytes < %d)", len(raw), UFTv2WireHeaderSize)
	}
	hdr := UFTv2Header{
		Version:       raw[0],
		StreamClass:   raw[1],
		Epoch:         binary.BigEndian.Uint32(raw[2:6]),
		SenderKID:     binary.BigEndian.Uint32(raw[6:10]),
		Seq:           binary.BigEndian.Uint64(raw[10:18]),
		SpatialLayer:  raw[18],
		TemporalLayer: raw[19],
		Flags:         raw[20],
	}
	if err := hdr.Validate(); err != nil {
		return UFTv2Header{}, nil, err
	}
	payloadLen := int(binary.BigEndian.Uint32(raw[UFTv2AADHeaderSize:UFTv2WireHeaderSize]))
	if payloadLen > MaxWireFrame {
		return UFTv2Header{}, nil, fmt.Errorf("uftv2: payload length %d exceeds MaxWireFrame", payloadLen)
	}
	if len(raw) != UFTv2WireHeaderSize+payloadLen {
		return UFTv2Header{}, nil, fmt.Errorf("uftv2: frame length mismatch: got %d, want %d", len(raw), UFTv2WireHeaderSize+payloadLen)
	}
	ct := make([]byte, payloadLen)
	copy(ct, raw[UFTv2WireHeaderSize:])
	return hdr, ct, nil
}

// BlindViewerSubscription configures a single viewer's SVC layer ceiling on a BlindMeshRelay.
type BlindViewerSubscription struct {
	ViewerID         string
	MaxTemporalLayer uint8
	MaxSpatialLayer  uint8
	Ch               chan []byte
}

// BlindMeshRelay is a zero-knowledge 1:N SVC fan-out router.
// It holds NO cryptographic keys and forwards/prunes QVEIL-UFT v2 frames solely by inspecting
// the unencrypted AAD-bound UFTv2Header.
type BlindMeshRelay struct {
	mu      sync.RWMutex
	viewers map[string]*BlindViewerSubscription
}

// NewBlindMeshRelay creates a new blind 1:N UFTv2 SVC mesh relay.
func NewBlindMeshRelay() *BlindMeshRelay {
	return &BlindMeshRelay{
		viewers: make(map[string]*BlindViewerSubscription),
	}
}

// Subscribe registers a viewer with its maximum accepted TemporalLayer and SpatialLayer.
func (r *BlindMeshRelay) Subscribe(viewerID string, maxTemporalLayer uint8, maxSpatialLayer uint8, bufSize int) (<-chan []byte, error) {
	if viewerID == "" {
		return nil, errors.New("uftv2 relay: viewerID must not be empty")
	}
	if bufSize <= 0 {
		bufSize = 64
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.viewers[viewerID]; exists {
		return nil, fmt.Errorf("uftv2 relay: viewer %q already subscribed", viewerID)
	}
	ch := make(chan []byte, bufSize)
	r.viewers[viewerID] = &BlindViewerSubscription{
		ViewerID:         viewerID,
		MaxTemporalLayer: maxTemporalLayer,
		MaxSpatialLayer:  maxSpatialLayer,
		Ch:               ch,
	}
	return ch, nil
}

// Unsubscribe removes a viewer and closes its delivery channel.
func (r *BlindMeshRelay) Unsubscribe(viewerID string) {
	r.mu.Lock()
	sub, ok := r.viewers[viewerID]
	if ok {
		delete(r.viewers, viewerID)
		close(sub.Ch)
	}
	r.mu.Unlock()
}

// FanOut inspects only the unencrypted UFTv2Header and fans out the raw frame to all subscribed
// viewers whose SVC ceilings permit it, automatically pruning frames with
// TemporalLayer > viewer.MaxTemporalLayer or SpatialLayer > viewer.MaxSpatialLayer.
func (r *BlindMeshRelay) FanOut(rawFrame []byte) (delivered int, pruned int, err error) {
	hdr, _, err := UnmarshalUFTv2Frame(rawFrame)
	if err != nil {
		return 0, 0, err
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	for _, sub := range r.viewers {
		if hdr.TemporalLayer > sub.MaxTemporalLayer || hdr.SpatialLayer > sub.MaxSpatialLayer {
			pruned++
			continue
		}
		frameCopy := append([]byte(nil), rawFrame...)
		select {
		case sub.Ch <- frameCopy:
			delivered++
		default:
			// Backpressure drop if viewer buffer is full
			pruned++
		}
	}
	return delivered, pruned, nil
}
