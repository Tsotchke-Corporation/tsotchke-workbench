package qveil

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// WAVE 49: MAYBENOT / DAITA v2 ADAPTIVE COVER-TRAFFIC STATE MACHINE (CLIFF #4)
//
// Defends against passive Website Fingerprinting (WF) and burst-correlation
// attacks on Q-Veil circuits by pairing:
//   1. FRONT-style early-burst obfuscation: when real traffic arrives, transitions
//      Idle -> BurstCover and emits a CSPRNG-randomized burst of MsgPadding decoy
//      cells with heavy-tailed (Pareto/Rayleigh-like) inter-arrival jitter.
//   2. Bounded overhead budget (`MaxOverheadRatio`): enforces a strict battery &
//      bandwidth cap so mobile/Android clients never drown their link in decoys.
//   3. Cooldown hysteresis: avoids predictable lock-step 1:1 padding ratios.
// ============================================================================

type DAITAState int32

const (
	DAITAStateIdle       DAITAState = 0
	DAITAStateBurstCover DAITAState = 1
	DAITAStateCooldown   DAITAState = 2
)

type DAITAMachineConfig struct {
	IdleMeanInterval  time.Duration // Mean Poisson background interval (default 400ms)
	BurstMinDelay     time.Duration // Min delay between burst decoys (default 8ms)
	BurstMaxDelay     time.Duration // Max delay between burst decoys (default 65ms)
	MinBurstCells     int           // Min decoys per burst (default 2)
	MaxBurstCells     int           // Max decoys per burst (default 7)
	CooldownDuration  time.Duration // Cooldown after burst before next burst (default 150ms)
	MaxOverheadRatio  float64       // Max decoy/real ratio once active (default 0.35; 0 = unlimited)
	MinDecoyAllowance uint64        // Initial decoy allowance before ratio cap engages (default 16)
}

func DefaultDAITAMachineConfig() DAITAMachineConfig {
	return DAITAMachineConfig{
		IdleMeanInterval:  400 * time.Millisecond,
		BurstMinDelay:     8 * time.Millisecond,
		BurstMaxDelay:     65 * time.Millisecond,
		MinBurstCells:     2,
		MaxBurstCells:     7,
		CooldownDuration:  150 * time.Millisecond,
		MaxOverheadRatio:  0.35,
		MinDecoyAllowance: 16,
	}
}

type DAITACoverMachine struct {
	cfg              DAITAMachineConfig
	state            atomic.Int32
	realCells        atomic.Uint64
	dummyCells       atomic.Uint64
	burstTransitions atomic.Uint64
	burstTriggerCh   chan struct{}
	stopOnce         sync.Once
	stopCh           chan struct{}
}

func NewDAITACoverMachine(cfg DAITAMachineConfig) *DAITACoverMachine {
	def := DefaultDAITAMachineConfig()
	if cfg.IdleMeanInterval <= 0 {
		cfg.IdleMeanInterval = def.IdleMeanInterval
	}
	if cfg.BurstMinDelay <= 0 {
		cfg.BurstMinDelay = def.BurstMinDelay
	}
	if cfg.BurstMaxDelay < cfg.BurstMinDelay {
		cfg.BurstMaxDelay = def.BurstMaxDelay
	}
	if cfg.MinBurstCells <= 0 {
		cfg.MinBurstCells = def.MinBurstCells
	}
	if cfg.MaxBurstCells < cfg.MinBurstCells {
		cfg.MaxBurstCells = def.MaxBurstCells
	}
	if cfg.CooldownDuration <= 0 {
		cfg.CooldownDuration = def.CooldownDuration
	}
	if cfg.MinDecoyAllowance == 0 {
		cfg.MinDecoyAllowance = def.MinDecoyAllowance
	}
	return &DAITACoverMachine{
		cfg:            cfg,
		burstTriggerCh: make(chan struct{}, 1),
		stopCh:         make(chan struct{}),
	}
}

// NotifyRealTraffic signals that `cells` real data cells were transmitted,
// potentially triggering an Idle -> BurstCover state transition.
func (m *DAITACoverMachine) NotifyRealTraffic(cells uint64) {
	if cells == 0 {
		cells = 1
	}
	m.realCells.Add(cells)
	if DAITAState(m.state.Load()) == DAITAStateIdle {
		select {
		case m.burstTriggerCh <- struct{}{}:
		default:
		}
	}
}

func (m *DAITACoverMachine) withinBudget() bool {
	if m.cfg.MaxOverheadRatio <= 0 {
		return true
	}
	dummies := m.dummyCells.Load()
	if dummies < m.cfg.MinDecoyAllowance {
		return true
	}
	reals := m.realCells.Load()
	if reals == 0 {
		return false
	}
	return float64(dummies)/float64(reals) < m.cfg.MaxOverheadRatio
}

func csprngUniform01() float64 {
	var b [8]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	// Use top 53 bits for uniform float64 in (0, 1)
	u := binary.LittleEndian.Uint64(b[:]) >> 11
	return (float64(u) + 0.5) / float64(uint64(1)<<53)
}

func csprngIntRange(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	span := hi - lo + 1
	var b [4]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	return lo + int(binary.LittleEndian.Uint32(b[:])%uint32(span))
}

func (m *DAITACoverMachine) sampleFrontBurstDelay() time.Duration {
	// Rayleigh-like front-loaded jitter between BurstMinDelay and BurstMaxDelay
	u := csprngUniform01()
	frac := math.Sqrt(-2.0*math.Log(1.0-0.63*u)) / 1.5
	if frac > 1.0 {
		frac = 1.0
	}
	span := float64(m.cfg.BurstMaxDelay - m.cfg.BurstMinDelay)
	return m.cfg.BurstMinDelay + time.Duration(frac*span)
}

// Start launches the adaptive cover-traffic goroutine on `sess`. Call Stop() to terminate.
func (m *DAITACoverMachine) Start(sess *Session) {
	if sess == nil {
		return
	}
	go func() {
		decoy := make([]byte, 64)
		sendOne := func() bool {
			if !m.withinBudget() {
				return true
			}
			_, _ = io.ReadFull(rand.Reader, decoy)
			if err := sess.SendFrame(MsgPadding, 0, decoy); err != nil {
				return false
			}
			sess.daitaTxCells.Add(1)
			m.dummyCells.Add(1)
			return true
		}

		meanMs := float64(m.cfg.IdleMeanInterval.Milliseconds())
		if meanMs < 1 {
			meanMs = 1
		}

		for {
			m.state.Store(int32(DAITAStateIdle))
			delayMs := SamplePoissonDelayMs(meanMs)
			if delayMs < 1 {
				delayMs = 1
			}
			timer := time.NewTimer(time.Duration(delayMs) * time.Millisecond)
			select {
			case <-m.stopCh:
				timer.Stop()
				return
			case <-timer.C:
				if !sendOne() {
					return
				}
			case <-m.burstTriggerCh:
				timer.Stop()
				m.state.Store(int32(DAITAStateBurstCover))
				m.burstTransitions.Add(1)
				burstCount := csprngIntRange(m.cfg.MinBurstCells, m.cfg.MaxBurstCells)
				for i := 0; i < burstCount; i++ {
					wait := m.sampleFrontBurstDelay()
					select {
					case <-m.stopCh:
						return
					case <-time.After(wait):
						if !sendOne() {
							return
						}
					}
				}
				m.state.Store(int32(DAITAStateCooldown))
				select {
				case <-m.stopCh:
					return
				case <-time.After(m.cfg.CooldownDuration):
				}
			}
		}
	}()
}

func (m *DAITACoverMachine) Stop() {
	m.stopOnce.Do(func() { close(m.stopCh) })
}

type DAITAMachineStats struct {
	State            DAITAState `json:"state"`
	RealCells        uint64     `json:"realCells"`
	DummyCells       uint64     `json:"dummyCells"`
	BurstTransitions uint64     `json:"burstTransitions"`
}

func (m *DAITACoverMachine) Stats() DAITAMachineStats {
	return DAITAMachineStats{
		State:            DAITAState(m.state.Load()),
		RealCells:        m.realCells.Load(),
		DummyCells:       m.dummyCells.Load(),
		BurstTransitions: m.burstTransitions.Load(),
	}
}
