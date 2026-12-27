package qveil

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
)

// ============================================================================
// PROTOCOL V2 PER-STREAM CUMULATIVE BYTE-CREDIT FLOW CONTROL (WINDOW_UPDATE)
//
// Prevents fast download/upload streams from overflowing receiver buffers OR
// head-of-line blocking concurrent small requests:
//   - Each stream starts with DefaultStreamInitialWindow (512 KiB) send credit.
//   - Receiver's asyncStreamWriter invokes onConsumed after writing to the
//     destination socket; every 64 KiB delivered emits MsgStreamWindow (0x15).
//   - Sender's WaitConsume pauses ONLY that stream when credit reaches 0,
//     resuming the instant MsgStreamWindow replenishes credit!
// ============================================================================

const (
	DefaultStreamInitialWindow      uint32 = 512 * 1024 // 512 KiB initial per-stream credit
	DefaultWindowReplenishThreshold uint32 = 64 * 1024  // Emit MsgStreamWindow every 64 KiB written
	MaxStreamWindowCredit           uint32 = 4 * 1024 * 1024
)

// EncodeStreamWindow encodes a uint32 byte credit increment for MsgStreamWindow (0x15).
func EncodeStreamWindow(delta uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], delta)
	return b[:]
}

// DecodeStreamWindow decodes a MsgStreamWindow (0x15) payload.
func DecodeStreamWindow(payload []byte) (uint32, bool) {
	if len(payload) != 4 {
		return 0, false
	}
	v := binary.BigEndian.Uint32(payload)
	if v == 0 || v > MaxStreamWindowCredit {
		return 0, false
	}
	return v, true
}

// StreamCreditWindow tracks per-stream outbound byte credit with zero busy-waiting.
type StreamCreditWindow struct {
	mu     sync.Mutex
	credit int64
	notify chan struct{}
	closed bool
}

func NewStreamCreditWindow(initial uint32) *StreamCreditWindow {
	if initial == 0 {
		initial = DefaultStreamInitialWindow
	}
	return &StreamCreditWindow{
		credit: int64(initial),
		notify: make(chan struct{}, 1),
	}
}

// AddCredit replenishes outbound send credit when MsgStreamWindow arrives from the peer.
func (w *StreamCreditWindow) AddCredit(delta uint32) {
	if delta == 0 {
		return
	}
	w.mu.Lock()
	if !w.closed {
		w.credit += int64(delta)
		if w.credit > int64(MaxStreamWindowCredit) {
			w.credit = int64(MaxStreamWindowCredit)
		}
		select {
		case w.notify <- struct{}{}:
		default:
		}
	}
	w.mu.Unlock()
}

// Close wakes any blocked WaitConsume immediately.
func (w *StreamCreditWindow) Close() {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.notify)
	}
	w.mu.Unlock()
}

// WaitConsume debits `n` bytes from the stream's send window, blocking ONLY this stream
// if credit is exhausted until MsgStreamWindow arrives or `stop` / `w` closes.
func (w *StreamCreditWindow) WaitConsume(n uint32, stop <-chan struct{}) bool {
	need := int64(n)
	for {
		w.mu.Lock()
		if w.closed {
			w.mu.Unlock()
			return false
		}
		if w.credit >= need {
			w.credit -= need
			w.mu.Unlock()
			return true
		}
		ch := w.notify
		w.mu.Unlock()

		select {
		case _, ok := <-ch:
			if !ok {
				return false
			}
		case <-stop:
			return false
		}
	}
}

// NewWindowReplenisher returns an asyncStreamWriter.onConsumed callback that sends
// MsgStreamWindow every `threshold` bytes successfully delivered to the destination socket.
func NewWindowReplenisher(sess *Session, streamID uint32, threshold uint32) func(uint32) {
	if threshold == 0 {
		threshold = DefaultWindowReplenishThreshold
	}
	var acc atomic.Uint64
	return func(n uint32) {
		total := acc.Add(uint64(n))
		if total >= uint64(threshold) {
			if acc.CompareAndSwap(total, 0) {
				_ = sess.SendFrame(MsgStreamWindow, streamID, EncodeStreamWindow(uint32(total)))
			}
		}
	}
}
