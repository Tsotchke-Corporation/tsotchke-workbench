package qveil

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// ============================================================================
// QUANTUM PREFLIGHT QUOTE & SIMULATED-FALLBACK BILLING GUARD (ASTRA FINDING #5)
//
// Prevents surprise $250-$400 Braket IonQ bills and guarantees that a local
// simulation fallback (e.g. QGTL D-Wave fallback) can NEVER bill at hardware
// QPU rates:
//   1. ComputeQuantumPreflightQuote produces a deterministic firm quote + hash.
//   2. Hardware jobs exceeding $1.00 (1,000,000 microcredits) require explicit
//      user approval of QuoteHash before dispatch.
//   3. ValidateQuantumBillingReceipt rejects any receipt where Simulated==true
//      attempts to bill above local simulation rates.
// ============================================================================

type QuantumBackendKind string

const (
	BackendMoonlabSim     QuantumBackendKind = "moonlab_sim"
	BackendIBMQPU         QuantumBackendKind = "ibm_qpu"
	BackendIonQForte      QuantumBackendKind = "ionq_forte"
	BackendRigettiAnkaa   QuantumBackendKind = "rigetti_ankaa"
	BackendDWaveAdvantage QuantumBackendKind = "dwave_advantage"
)

type QuantumPreflightQuote struct {
	Backend             QuantumBackendKind `json:"backend"`
	NumQubits           int                `json:"numQubits"`
	NumShots            uint64             `json:"numShots"`
	TaskFeeMicros       uint64             `json:"taskFeeMicrocredits"`
	PerShotMicros       uint64             `json:"perShotMicrocredits"`
	TotalMicros         uint64             `json:"totalMicrocredits"`
	RequiresApproval    bool               `json:"requiresExplicitApproval"`
	QuoteHash           string             `json:"quoteHash"`
}

// ComputeQuantumPreflightQuote returns a firm, content-addressed microcredit quote
// (1,000,000 microcredits = $1.00 USD) before any QPU job is dispatched.
func ComputeQuantumPreflightQuote(backend QuantumBackendKind, numQubits int, numShots uint64) (*QuantumPreflightQuote, error) {
	if numQubits <= 0 || numQubits > 1000 || numShots == 0 {
		return nil, errors.New("qveil/quantum: invalid numQubits or numShots")
	}
	var taskFee, perShot uint64
	switch backend {
	case BackendMoonlabSim:
		taskFee = 10_000 // $0.01
		perShot = 5      // $0.000005/shot
	case BackendIonQForte:
		taskFee = 300_000 // $0.30 Braket task fee
		perShot = 80_000  // $0.08/shot (~$250 for 3,118 shots)
	case BackendIBMQPU:
		taskFee = 100_000 // $0.10
		perShot = 1_500   // $0.0015/shot
	case BackendRigettiAnkaa:
		taskFee = 300_000 // $0.30
		perShot = 900     // $0.0009/shot
	case BackendDWaveAdvantage:
		taskFee = 300_000 // $0.30
		perShot = 190     // $0.00019/shot
	default:
		return nil, fmt.Errorf("qveil/quantum: unsupported backend %q", backend)
	}
	total := taskFee + numShots*perShot
	q := &QuantumPreflightQuote{
		Backend:          backend,
		NumQubits:        numQubits,
		NumShots:         numShots,
		TaskFeeMicros:    taskFee,
		PerShotMicros:    perShot,
		TotalMicros:      total,
		RequiresApproval: backend != BackendMoonlabSim && total > MicrocreditsPerDollar,
	}
	raw, _ := json.Marshal(q)
	sum := sha256.Sum256(raw)
	q.QuoteHash = hex.EncodeToString(sum[:])
	return q, nil
}

// ValidateQuantumBillingReceipt enforces two hard billing safety invariants:
//   1. If Simulated==true, billedMicros MUST NOT exceed the Moonlab local simulation quote.
//   2. If quote.RequiresApproval, approvedQuoteHash MUST equal quote.QuoteHash.
func ValidateQuantumBillingReceipt(quote *QuantumPreflightQuote, approvedQuoteHash string, simulated bool, billedMicros uint64) error {
	if quote == nil {
		return errors.New("qveil/quantum: quote required")
	}
	if quote.RequiresApproval && approvedQuoteHash != quote.QuoteHash {
		return fmt.Errorf("qveil/quantum: hardware job ($%.2f) requires explicit approval of quote %s",
			float64(quote.TotalMicros)/float64(MicrocreditsPerDollar), quote.QuoteHash)
	}
	if simulated {
		simQuote, err := ComputeQuantumPreflightQuote(BackendMoonlabSim, quote.NumQubits, quote.NumShots)
		if err != nil {
			return err
		}
		if billedMicros > simQuote.TotalMicros {
			return fmt.Errorf("qveil/quantum: FAIL-CLOSED simulated fallback attempted to bill %d uC (max sim rate %d uC)",
				billedMicros, simQuote.TotalMicros)
		}
		return nil
	}
	if billedMicros > quote.TotalMicros {
		return fmt.Errorf("qveil/quantum: billed %d uC exceeds firm quote %d uC", billedMicros, quote.TotalMicros)
	}
	return nil
}
