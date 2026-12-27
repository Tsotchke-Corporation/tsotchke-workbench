package qveil

import (
	"crypto/rand"
	"encoding/binary"
	"math"
	"sync/atomic"
	"time"
)

// ============================================================================
// LOOPIX-STYLE CONSTANT-RATE POISSON COVER TRAFFIC ENGINE (GPA DEFENSE)
//
// Defeats Global Passive Adversaries (GPA) performing end-to-end flow timing
// correlation by emitting cryptographically random Exp(lambda)-spaced 64 KiB
// PQ-Sphinx loop cover packets whenever real traffic is idle, so the client's
// uplink packet rate follows a stationary Poisson process independent of user
// browsing or private AI activity.
// ============================================================================

// SampleExponentialDelay draws a cryptographically random Exp(1/mean) duration from crypto/rand.
func SampleExponentialDelay(mean time.Duration) time.Duration {
	if mean <= 0 {
		return 0
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	// Map uint64 into open interval (0, 1] to avoid ln(0)
	u := (float64(binary.BigEndian.Uint64(b[:])) + 1.0) / (float64(^uint64(0)) + 1.0)
	d := time.Duration(-math.Log(u) * float64(mean))
	if d < time.Millisecond {
		d = time.Millisecond
	}
	if d > 10*mean {
		d = 10 * mean
	}
	return d
}

// LoopixCoverEngine drives continuous Poisson-distributed cover traffic over a callback.
type LoopixCoverEngine struct {
	MeanInterval time.Duration
	EmitCover    func() error

	CoverSent atomic.Uint64
	stopCh    chan struct{}
	doneCh    chan struct{}
}

func StartLoopixCoverEngine(meanInterval time.Duration, emitCover func() error) *LoopixCoverEngine {
	if meanInterval <= 0 {
		meanInterval = 250 * time.Millisecond
	}
	eng := &LoopixCoverEngine{
		MeanInterval: meanInterval,
		EmitCover:    emitCover,
		stopCh:       make(chan struct{}),
		doneCh:       make(chan struct{}),
	}
	go eng.loop()
	return eng
}

func (e *LoopixCoverEngine) loop() {
	defer close(e.doneCh)
	for {
		delay := SampleExponentialDelay(e.MeanInterval)
		timer := time.NewTimer(delay)
		select {
		case <-e.stopCh:
			timer.Stop()
			return
		case <-timer.C:
			if e.EmitCover != nil {
				if err := e.EmitCover(); err == nil {
					e.CoverSent.Add(1)
				}
			}
		}
	}
}

func (e *LoopixCoverEngine) Stop() {
	select {
	case <-e.stopCh:
	default:
		close(e.stopCh)
	}
	<-e.doneCh
}
