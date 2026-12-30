package qveil

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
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

	// DefaultBlindMeshRoom is the default room ID used by legacy non-room-qualified callers.
	DefaultBlindMeshRoom = "default"

	// DefaultUFTMaxDatagramBytes is the safe UDP/QUIC datagram payload threshold (~1150 B).
	// Frames larger than this (e.g. 16 KiB AI weight leaves or 64 KiB video keyframes)
	// are automatically transmitted over length-prefixed unidirectional streams.
	DefaultUFTMaxDatagramBytes = 1150

	// DefaultMaxConcurrentSessions caps total concurrent QUIC/WebTransport sessions per server.
	DefaultMaxConcurrentSessions = 512
	// DefaultMaxRooms caps distinct active rooms tracked in a BlindMeshRelay.
	DefaultMaxRooms = 256
	// DefaultMaxViewersPerRoom caps concurrent subscribed viewers inside a single room.
	DefaultMaxViewersPerRoom = 128
	// DefaultMaxFrameBytes caps any single UFT v2 wire frame (4 MiB) for DoS defense.
	DefaultMaxFrameBytes = 4 << 20
	// MaxRoomIDLen bounds room identifier length to prevent header/path memory abuse.
	MaxRoomIDLen = 128
)

var (
	// ErrRoomLimitExceeded is returned when creating a new room would exceed MaxRooms.
	ErrRoomLimitExceeded = errors.New("uftv2 relay: max rooms limit exceeded")
	// ErrViewerLimitExceeded is returned when subscribing would exceed MaxViewersPerRoom.
	ErrViewerLimitExceeded = errors.New("uftv2 relay: max viewers per room limit exceeded")
	// ErrSessionLimitExceeded is returned when a new session would exceed MaxConcurrentSessions.
	ErrSessionLimitExceeded = errors.New("uftv2: max concurrent sessions limit exceeded")
	// ErrFrameTooLarge is returned when a UFT v2 wire frame exceeds MaxFrameBytes.
	ErrFrameTooLarge = errors.New("uftv2: frame length exceeds maxFrameBytes")
	// ErrInvalidRoomID is returned when a room identifier fails strict sanitization.
	ErrInvalidRoomID = errors.New("uftv2: invalid room ID")
)

// ValidateRoomID checks that roomID is non-empty, within MaxRoomIDLen, and contains only
// safe ASCII identifier characters [A-Za-z0-9._-] without path traversal ("..").
func ValidateRoomID(roomID string) error {
	if roomID == "" || len(roomID) > MaxRoomIDLen {
		return fmt.Errorf("%w: length %d out of range [1,%d]", ErrInvalidRoomID, len(roomID), MaxRoomIDLen)
	}
	if strings.Contains(roomID, "..") {
		return fmt.Errorf("%w: path traversal sequence not permitted", ErrInvalidRoomID)
	}
	for i := 0; i < len(roomID); i++ {
		c := roomID[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.'
		if !ok {
			return fmt.Errorf("%w: disallowed character %q", ErrInvalidRoomID, c)
		}
	}
	return nil
}

// NormalizeRoomID resolves an empty roomID to DefaultBlindMeshRoom and validates non-empty IDs.
func NormalizeRoomID(roomID string) (string, error) {
	roomID = strings.TrimSpace(roomID)
	if roomID == "" {
		return DefaultBlindMeshRoom, nil
	}
	if err := ValidateRoomID(roomID); err != nil {
		return "", err
	}
	return roomID, nil
}

// writeUFTLengthPrefixedFrame writes a single length-prefixed UFT v2 frame:
// [uint32 big-endian length][raw UFT v2 frame bytes].
func writeUFTLengthPrefixedFrame(w io.Writer, raw []byte, maxFrameBytes int) error {
	if maxFrameBytes <= 0 {
		maxFrameBytes = DefaultMaxFrameBytes
	}
	if len(raw) == 0 {
		return errors.New("uftv2: cannot write empty stream frame")
	}
	if len(raw) > maxFrameBytes {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(raw), maxFrameBytes)
	}
	buf := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(raw)))
	copy(buf[4:], raw)
	_, err := w.Write(buf)
	return err
}

// readUFTLengthPrefixedFrame reads one [uint32 BE len][raw] frame from r while enforcing
// maxFrameBytes BEFORE allocating the payload buffer (OOM DoS defense).
// Returns io.EOF cleanly when the stream ends on a frame boundary.
func readUFTLengthPrefixedFrame(r io.Reader, maxFrameBytes int) ([]byte, error) {
	if maxFrameBytes <= 0 {
		maxFrameBytes = DefaultMaxFrameBytes
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	frameLen := binary.BigEndian.Uint32(lenBuf[:])
	if frameLen == 0 {
		return nil, errors.New("uftv2: zero-length stream frame")
	}
	if uint64(frameLen) > uint64(maxFrameBytes) {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, frameLen, maxFrameBytes)
	}
	buf := make([]byte, frameLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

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
	RoomID           string
	MaxTemporalLayer uint8
	MaxSpatialLayer  uint8
	Ch               chan []byte
}

// BlindMeshRelayConfig configures DoS bounds for a room-scoped BlindMeshRelay.
type BlindMeshRelayConfig struct {
	MaxRooms          int
	MaxViewersPerRoom int
	MaxFrameBytes     int
}

func (c BlindMeshRelayConfig) withDefaults() BlindMeshRelayConfig {
	if c.MaxRooms <= 0 {
		c.MaxRooms = DefaultMaxRooms
	}
	if c.MaxViewersPerRoom <= 0 {
		c.MaxViewersPerRoom = DefaultMaxViewersPerRoom
	}
	if c.MaxFrameBytes <= 0 {
		c.MaxFrameBytes = DefaultMaxFrameBytes
	}
	return c
}

// BlindMeshRelay is a zero-knowledge, room-scoped 1:N SVC fan-out router.
// It holds NO cryptographic keys and forwards/prunes QVEIL-UFT v2 frames solely by inspecting
// the unencrypted AAD-bound UFTv2Header, strictly isolating frames per roomID.
type BlindMeshRelay struct {
	mu                sync.RWMutex
	rooms             map[string]map[string]*BlindViewerSubscription
	maxRooms          int
	maxViewersPerRoom int
	maxFrameBytes     int
}

// NewBlindMeshRelay creates a new blind 1:N UFTv2 SVC mesh relay with default DoS caps.
func NewBlindMeshRelay() *BlindMeshRelay {
	return NewBlindMeshRelayWithConfig(BlindMeshRelayConfig{})
}

// NewBlindMeshRelayWithConfig creates a new room-scoped BlindMeshRelay with explicit DoS bounds.
func NewBlindMeshRelayWithConfig(cfg BlindMeshRelayConfig) *BlindMeshRelay {
	resolved := cfg.withDefaults()
	return &BlindMeshRelay{
		rooms:             make(map[string]map[string]*BlindViewerSubscription),
		maxRooms:          resolved.MaxRooms,
		maxViewersPerRoom: resolved.MaxViewersPerRoom,
		maxFrameBytes:     resolved.MaxFrameBytes,
	}
}

// ConfigureLimits updates non-zero DoS caps on an existing BlindMeshRelay safely at runtime.
func (r *BlindMeshRelay) ConfigureLimits(cfg BlindMeshRelayConfig) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cfg.MaxRooms > 0 {
		r.maxRooms = cfg.MaxRooms
	}
	if cfg.MaxViewersPerRoom > 0 {
		r.maxViewersPerRoom = cfg.MaxViewersPerRoom
	}
	if cfg.MaxFrameBytes > 0 {
		r.maxFrameBytes = cfg.MaxFrameBytes
	}
}

// MaxRooms returns the active room count cap for this relay.
func (r *BlindMeshRelay) MaxRooms() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.maxRooms <= 0 {
		return DefaultMaxRooms
	}
	return r.maxRooms
}

// MaxViewersPerRoom returns the per-room viewer cap for this relay.
func (r *BlindMeshRelay) MaxViewersPerRoom() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.maxViewersPerRoom <= 0 {
		return DefaultMaxViewersPerRoom
	}
	return r.maxViewersPerRoom
}

// MaxFrameBytes returns the maximum wire frame size accepted by this relay.
func (r *BlindMeshRelay) MaxFrameBytes() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.maxFrameBytes <= 0 {
		return DefaultMaxFrameBytes
	}
	return r.maxFrameBytes
}

// RoomCount returns the number of active rooms with at least one subscribed viewer.
func (r *BlindMeshRelay) RoomCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.rooms)
}

// RoomViewerCount returns the number of subscribed viewers in roomID (default room if empty).
func (r *BlindMeshRelay) RoomViewerCount(roomID string) int {
	norm, err := NormalizeRoomID(roomID)
	if err != nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.rooms[norm])
}

// TotalViewerCount returns the total number of subscribed viewers across all rooms.
func (r *BlindMeshRelay) TotalViewerCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	total := 0
	for _, room := range r.rooms {
		total += len(room)
	}
	return total
}

// Subscribe registers a viewer in the default room with its maximum accepted TemporalLayer and SpatialLayer.
func (r *BlindMeshRelay) Subscribe(viewerID string, maxTemporalLayer uint8, maxSpatialLayer uint8, bufSize int) (<-chan []byte, error) {
	return r.SubscribeRoom(DefaultBlindMeshRoom, viewerID, maxTemporalLayer, maxSpatialLayer, bufSize)
}

// SubscribeRoom registers a viewer strictly scoped to roomID, enforcing MaxRooms and MaxViewersPerRoom.
func (r *BlindMeshRelay) SubscribeRoom(roomID string, viewerID string, maxTemporalLayer uint8, maxSpatialLayer uint8, bufSize int) (<-chan []byte, error) {
	normRoom, err := NormalizeRoomID(roomID)
	if err != nil {
		return nil, err
	}
	if viewerID == "" {
		return nil, errors.New("uftv2 relay: viewerID must not be empty")
	}
	if bufSize <= 0 {
		bufSize = 64
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rooms == nil {
		r.rooms = make(map[string]map[string]*BlindViewerSubscription)
	}
	maxRooms := r.maxRooms
	if maxRooms <= 0 {
		maxRooms = DefaultMaxRooms
	}
	maxViewers := r.maxViewersPerRoom
	if maxViewers <= 0 {
		maxViewers = DefaultMaxViewersPerRoom
	}

	room := r.rooms[normRoom]
	if room == nil {
		if len(r.rooms) >= maxRooms {
			return nil, fmt.Errorf("%w (%d)", ErrRoomLimitExceeded, maxRooms)
		}
		room = make(map[string]*BlindViewerSubscription)
		r.rooms[normRoom] = room
	}
	if _, exists := room[viewerID]; exists {
		return nil, fmt.Errorf("uftv2 relay: viewer %q already subscribed in room %q", viewerID, normRoom)
	}
	if len(room) >= maxViewers {
		return nil, fmt.Errorf("%w (%d in room %q)", ErrViewerLimitExceeded, maxViewers, normRoom)
	}

	ch := make(chan []byte, bufSize)
	room[viewerID] = &BlindViewerSubscription{
		ViewerID:         viewerID,
		RoomID:           normRoom,
		MaxTemporalLayer: maxTemporalLayer,
		MaxSpatialLayer:  maxSpatialLayer,
		Ch:               ch,
	}
	return ch, nil
}

// Unsubscribe removes a viewer from the default room (or any room holding viewerID) and closes its channel.
func (r *BlindMeshRelay) Unsubscribe(viewerID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if room := r.rooms[DefaultBlindMeshRoom]; room != nil {
		if sub, ok := room[viewerID]; ok {
			delete(room, viewerID)
			close(sub.Ch)
			if len(room) == 0 {
				delete(r.rooms, DefaultBlindMeshRoom)
			}
			return
		}
	}
	for roomID, room := range r.rooms {
		if sub, ok := room[viewerID]; ok {
			delete(room, viewerID)
			close(sub.Ch)
			if len(room) == 0 {
				delete(r.rooms, roomID)
			}
			return
		}
	}
}

// UnsubscribeRoom removes viewerID from roomID, closes its delivery channel, and evicts empty rooms.
func (r *BlindMeshRelay) UnsubscribeRoom(roomID string, viewerID string) {
	normRoom, err := NormalizeRoomID(roomID)
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	room := r.rooms[normRoom]
	if room == nil {
		return
	}
	if sub, ok := room[viewerID]; ok {
		delete(room, viewerID)
		close(sub.Ch)
		if len(room) == 0 {
			delete(r.rooms, normRoom)
		}
	}
}

// FanOut inspects only the unencrypted UFTv2Header and fans out rawFrame to all subscribed
// viewers in the default room whose SVC ceilings permit it.
func (r *BlindMeshRelay) FanOut(rawFrame []byte) (delivered int, pruned int, err error) {
	return r.FanOutRoom(DefaultBlindMeshRoom, rawFrame)
}

// FanOutRoom inspects only the unencrypted UFTv2Header and fans out rawFrame strictly to
// viewers subscribed to roomID (NEVER leaking across rooms), enforcing MaxFrameBytes and SVC ceilings.
func (r *BlindMeshRelay) FanOutRoom(roomID string, rawFrame []byte) (delivered int, pruned int, err error) {
	normRoom, err := NormalizeRoomID(roomID)
	if err != nil {
		return 0, 0, err
	}

	r.mu.RLock()
	maxFrame := r.maxFrameBytes
	if maxFrame <= 0 {
		maxFrame = DefaultMaxFrameBytes
	}
	if len(rawFrame) > maxFrame {
		r.mu.RUnlock()
		return 0, 0, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(rawFrame), maxFrame)
	}
	hdr, _, err := UnmarshalUFTv2Frame(rawFrame)
	if err != nil {
		r.mu.RUnlock()
		return 0, 0, err
	}

	room := r.rooms[normRoom]
	for _, sub := range room {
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
	r.mu.RUnlock()
	return delivered, pruned, nil
}
