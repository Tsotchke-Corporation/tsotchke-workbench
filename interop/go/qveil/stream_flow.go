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
	// Start every stream at 512 KiB so older v1.5.8 clients (256-frame buffer) NEVER overflow
	// when talking to v1.6.0+ relays. Newer v1.6.0+ clients immediately grant ExpandedStreamWindowBoost
	// (+3.5 MiB = 4 MiB active window) upon stream open for full high-BDP video/HLS throughput.
	DefaultStreamInitialWindow      uint32 = 512 * 1024
	ExpandedStreamWindowBoost       uint32 = 3584 * 1024
	DefaultWindowReplenishThreshold uint32 = 128 * 1024 // Emit MsgStreamWindow every 128 KiB written
	MaxStreamWindowCredit           uint32 = 8 * 1024 * 1024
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

// ============================================================================
// DEFICIT ROUND-ROBIN (DRR) FAIR STREAM SCHEDULER + CIRCUIT BYTE BUDGET
//
// Shreedhar-Varghese Deficit Round-Robin scheduler with a strict circuit-wide
// byte budget. Guarantees interactive streams (DNS, SSH, small HTTPS requests)
// are NEVER head-of-line starved behind concurrent bulk downloads/uploads,
// while bounding total queued memory per circuit.
// ============================================================================

const (
	DefaultDRRQuantum       uint32 = 64 * 1024        // 64 KiB quantum (~16 Q-Veil cells) per round
	DefaultDRRCircuitBudget int64  = 16 * 1024 * 1024 // 16 MiB max queued bytes across all streams
)

type drrFrame struct {
	msgType byte
	payload []byte
}

type drrStreamQueue struct {
	streamID uint32
	deficit  int64
	frames   []drrFrame
	inActive bool
}

// DRRScheduler fairly multiplexes outbound frames across concurrent streams.
type DRRScheduler struct {
	mu            sync.Mutex
	quantum       int64
	circuitBudget int64
	queuedBytes   int64
	streams       map[uint32]*drrStreamQueue
	activeOrder   []uint32
	notify        chan struct{}
	spaceNotify   chan struct{}
	closed        bool
}

func NewDRRScheduler(quantum uint32, circuitBudget int64) *DRRScheduler {
	if quantum == 0 {
		quantum = DefaultDRRQuantum
	}
	if circuitBudget <= 0 {
		circuitBudget = DefaultDRRCircuitBudget
	}
	return &DRRScheduler{
		quantum:       int64(quantum),
		circuitBudget: circuitBudget,
		streams:       make(map[uint32]*drrStreamQueue),
		notify:        make(chan struct{}, 1),
		spaceNotify:   make(chan struct{}, 1),
	}
}

// Enqueue adds a MsgStreamData frame copy for `streamID`. Returns false if closed or circuit byte budget is full.
func (d *DRRScheduler) Enqueue(streamID uint32, payload []byte) bool {
	return d.EnqueueFrame(streamID, MsgStreamData, payload)
}

// EnqueueFrame adds a typed frame (e.g. MsgStreamData or MsgStreamClose) for `streamID`.
func (d *DRRScheduler) EnqueueFrame(streamID uint32, msgType byte, payload []byte) bool {
	frameLen := int64(len(payload))
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || (frameLen > 0 && d.queuedBytes+frameLen > d.circuitBudget) {
		return false
	}
	var cp []byte
	if len(payload) > 0 {
		cp = make([]byte, len(payload))
		copy(cp, payload)
	}
	q, ok := d.streams[streamID]
	if !ok {
		q = &drrStreamQueue{streamID: streamID}
		d.streams[streamID] = q
	}
	q.frames = append(q.frames, drrFrame{msgType: msgType, payload: cp})
	d.queuedBytes += frameLen
	if !q.inActive {
		q.inActive = true
		d.activeOrder = append(d.activeOrder, streamID)
	}
	select {
	case d.notify <- struct{}{}:
	default:
	}
	return true
}

// EnqueueFrameWait enqueues a typed frame, smoothly backpressuring if the circuit byte budget is full.
func (d *DRRScheduler) EnqueueFrameWait(streamID uint32, msgType byte, payload []byte, stop <-chan struct{}) bool {
	for {
		if d.EnqueueFrame(streamID, msgType, payload) {
			return true
		}
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			return false
		}
		ch := d.spaceNotify
		d.mu.Unlock()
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

// RemoveStream drops all queued frames for `streamID` and refunds its circuit byte budget.
func (d *DRRScheduler) RemoveStream(streamID uint32) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if q, ok := d.streams[streamID]; ok {
		for _, f := range q.frames {
			d.queuedBytes -= int64(len(f.payload))
		}
		if d.queuedBytes < 0 {
			d.queuedBytes = 0
		}
		delete(d.streams, streamID)
		if !d.closed {
			select {
			case d.spaceNotify <- struct{}{}:
			default:
			}
		}
	}
}

// QueuedBytes returns the current total bytes buffered across all streams.
func (d *DRRScheduler) QueuedBytes() int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.queuedBytes
}

// Close shuts down the scheduler and wakes any waiting Dequeue or EnqueueFrameWait caller.
func (d *DRRScheduler) Close() {
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.notify)
		close(d.spaceNotify)
	}
	d.mu.Unlock()
}

// Dequeue pops the next fair-scheduled MsgStreamData payload using Deficit Round-Robin.
func (d *DRRScheduler) Dequeue(stop <-chan struct{}) (uint32, []byte, bool) {
	sid, _, payload, ok := d.DequeueFrame(stop)
	return sid, payload, ok
}

// DequeueFrame pops the next fair-scheduled typed frame using Deficit Round-Robin.
func (d *DRRScheduler) DequeueFrame(stop <-chan struct{}) (uint32, byte, []byte, bool) {
	for {
		d.mu.Lock()
		for len(d.activeOrder) > 0 {
			sid := d.activeOrder[0]
			d.activeOrder = d.activeOrder[1:]
			q, ok := d.streams[sid]
			if !ok || len(q.frames) == 0 {
				if ok {
					q.inActive = false
					q.deficit = 0
				}
				continue
			}
			q.deficit += d.quantum
			head := q.frames[0]
			headLen := int64(len(head.payload))
			if headLen <= q.deficit {
				q.deficit -= headLen
				q.frames = q.frames[1:]
				d.queuedBytes -= headLen
				if len(q.frames) > 0 {
					d.activeOrder = append(d.activeOrder, sid)
				} else {
					q.inActive = false
					q.deficit = 0
					delete(d.streams, sid)
				}
				if !d.closed {
					select {
					case d.spaceNotify <- struct{}{}:
					default:
					}
				}
				d.mu.Unlock()
				return sid, head.msgType, head.payload, true
			}
			// Frame larger than remaining deficit: rotate to back and try next active stream
			d.activeOrder = append(d.activeOrder, sid)
		}
		if d.closed {
			d.mu.Unlock()
			return 0, 0, nil, false
		}
		ch := d.notify
		d.mu.Unlock()

		select {
		case _, ok := <-ch:
			if !ok {
				return 0, 0, nil, false
			}
		case <-stop:
			return 0, 0, nil, false
		}
	}
}
