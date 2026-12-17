package qveil

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// CircuitDialer dials a fresh 2-hop ClientVPN circuit (used by FailoverSupervisor on reconnect/failover).
type CircuitDialer func(ctx context.Context) (*ClientVPN, error)

// FailoverSupervisor maintains a resilient, fail-closed Q-Veil VPN circuit.
// If the active Guard or Exit relay drops, all in-flight streams are immediately closed (zero cleartext leak),
// and the supervisor automatically reconnects with exponential backoff and increments ReconnectCount.
type FailoverSupervisor struct {
	dial           CircuitDialer
	initialBackoff time.Duration
	maxBackoff     time.Duration

	mu             sync.RWMutex
	active         *ClientVPN
	reconnectCount atomic.Uint64
	cancel         context.CancelFunc
	done           chan struct{}
}

// StartFailoverSupervisor establishes the initial circuit synchronously and launches the fail-closed watchdog.
func StartFailoverSupervisor(ctx context.Context, dial CircuitDialer, initialBackoff, maxBackoff time.Duration) (*FailoverSupervisor, error) {
	if dial == nil {
		return nil, errors.New("dial function is required")
	}
	if initialBackoff <= 0 {
		initialBackoff = 100 * time.Millisecond
	}
	if maxBackoff < initialBackoff {
		maxBackoff = 10 * time.Second
	}
	first, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	sCtx, cancel := context.WithCancel(ctx)
	sup := &FailoverSupervisor{
		dial:           dial,
		initialBackoff: initialBackoff,
		maxBackoff:     maxBackoff,
		active:         first,
		cancel:         cancel,
		done:           make(chan struct{}),
	}
	go sup.watchLoop(sCtx)
	return sup, nil
}

func (s *FailoverSupervisor) Active() *ClientVPN {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.active
}

func (s *FailoverSupervisor) ReconnectCount() uint64 {
	return s.reconnectCount.Load()
}

// Dial opens a multiplexed stream through the currently healthy 2-hop circuit (fails closed if reconnecting).
func (s *FailoverSupervisor) Dial(target string) (net.Conn, error) {
	c := s.Active()
	if c == nil || !c.alive.Load() {
		return nil, errors.New("FAIL-CLOSED: Q-Veil circuit reconnecting")
	}
	return c.Dial(target)
}

func (s *FailoverSupervisor) Close() error {
	s.cancel()
	<-s.done
	s.mu.Lock()
	c := s.active
	s.active = nil
	s.mu.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}

func (s *FailoverSupervisor) watchLoop(ctx context.Context) {
	defer close(s.done)
	checkInterval := s.initialBackoff / 2
	if checkInterval < 20*time.Millisecond {
		checkInterval = 20 * time.Millisecond
	}
	if checkInterval > 500*time.Millisecond {
		checkInterval = 500 * time.Millisecond
	}

	backoff := s.initialBackoff
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkInterval):
		}

		c := s.Active()
		if c != nil && c.alive.Load() {
			backoff = s.initialBackoff
			continue
		}

		// Active circuit dropped -> close cleanly and reconnect with exponential backoff
		if c != nil {
			_ = c.Close()
		}
		next, err := s.dial(ctx)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > s.maxBackoff {
				backoff = s.maxBackoff
			}
			continue
		}

		s.mu.Lock()
		s.active = next
		s.mu.Unlock()
		s.reconnectCount.Add(1)
		backoff = s.initialBackoff
	}
}
