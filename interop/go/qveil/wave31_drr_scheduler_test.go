package qveil

import (
	"bytes"
	"testing"
)

func TestWave31DRRFairnessInteractiveBeatsBulkFlood(t *testing.T) {
	// 8 KiB quantum, 1 MiB circuit budget
	sched := NewDRRScheduler(8192, 1024*1024)
	defer sched.Close()

	bulkChunk := bytes.Repeat([]byte("B"), 4096)
	smallReq := bytes.Repeat([]byte("I"), 128)

	// Flood 100 bulk chunks (400 KiB) on stream 1 BEFORE interactive stream 2 arrives
	for i := 0; i < 100; i++ {
		if !sched.Enqueue(1, bulkChunk) {
			t.Fatalf("bulk enqueue %d unexpectedly rejected", i)
		}
	}
	// Enqueue 3 tiny interactive frames on stream 2
	for i := 0; i < 3; i++ {
		if !sched.Enqueue(2, smallReq) {
			t.Fatalf("interactive enqueue %d unexpectedly rejected", i)
		}
	}

	stop := make(chan struct{})
	// First dequeue serves stream 1 (front of active queue), then stream 1 rotates to back
	// and stream 2 MUST be served immediately on the 2nd dequeue (zero head-of-line starvation!)
	sid1, _, ok := sched.Dequeue(stop)
	if !ok || sid1 != 1 {
		t.Fatalf("expected first dequeue from stream 1, got sid=%d ok=%v", sid1, ok)
	}
	sid2, payload2, ok := sched.Dequeue(stop)
	if !ok || sid2 != 2 || len(payload2) != 128 {
		t.Fatalf("HEAD-OF-LINE STARVATION: expected interactive stream 2 on 2nd dequeue, got sid=%d len=%d", sid2, len(payload2))
	}

	// Verify circuit byte budget strictly bounds total memory
	tinyBudget := NewDRRScheduler(4096, 8192)
	defer tinyBudget.Close()
	if !tinyBudget.Enqueue(10, bulkChunk) || !tinyBudget.Enqueue(10, bulkChunk) {
		t.Fatalf("expected 8192 bytes to fit within 8192-byte circuit budget")
	}
	if tinyBudget.Enqueue(10, []byte("overflow")) {
		t.Fatalf("SECURITY FAILURE: DRR scheduler exceeded circuit byte budget!")
	}
	// Removing stream 10 must refund the entire 8192-byte budget immediately
	tinyBudget.RemoveStream(10)
	if tinyBudget.QueuedBytes() != 0 {
		t.Fatalf("expected 0 queued bytes after RemoveStream, got %d", tinyBudget.QueuedBytes())
	}
	if !tinyBudget.Enqueue(11, bulkChunk) {
		t.Fatalf("expected enqueue to succeed after RemoveStream refunded circuit budget")
	}
}
