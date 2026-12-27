package qveil

import (
	"crypto/sha3"
	"errors"
	"fmt"
	"math"
	"sort"
)

// ============================================================================
// CLIFF #2 & #4: SUB-LINEAR FREIVALDS O(n^2) VERIFICATION & BYZANTINE-ROBUST
// COORDINATE-WISE TRIMMED MEAN AGGREGATION FOR HETEROGENEOUS WAN COMPUTE
// ============================================================================

// ReducerDiLoCoByzantineTrimmed aggregates worker deltas using coordinate-wise
// trimmed mean so up to f < N/2 Byzantine workers submitting poisoned deltas
// (e.g. -100 * honest) cannot corrupt theta_anchor.
const ReducerDiLoCoByzantineTrimmed ReducerKind = "diloco_byzantine_trimmed"

// VerifyMatMulFreivalds verifies C == A * B (A is m x k, B is k x n, C is m x n)
// in O(rounds * (m*k + k*n + m*n)) instead of O(m*k*n) using Fiat-Shamir SHAKE256
// Rademacher (+1/-1) challenge vectors.
//
// Soundness: any single-entry forgery in C is detected with probability >= 1 - 2^(-rounds)
// (for rounds=20, false-accept < 10^-6) while tolerating cross-architecture FP32 ULP drift
// (Metal vs CUDA vs WebGPU) via `relTol`.
func VerifyMatMulFreivalds(
	A, B, C []float64,
	m, k, n int,
	rounds int,
	relTol float64,
	seed []byte,
) (ok bool, maxRelErr float64, err error) {
	if m <= 0 || k <= 0 || n <= 0 {
		return false, 0, errors.New("freivalds: dimensions must be positive")
	}
	if len(A) != m*k || len(B) != k*n || len(C) != m*n {
		return false, 0, errors.New("freivalds: matrix buffer size mismatch")
	}
	if rounds <= 0 {
		rounds = 20
	}
	if relTol <= 0 {
		relTol = 1e-4
	}

	xof := sha3.NewSHAKE256()
	_, _ = xof.Write([]byte("qveil-freivalds-v1:"))
	_, _ = xof.Write(seed)

	rVec := make([]float64, n)
	br := make([]float64, k)
	abr := make([]float64, m)
	cr := make([]float64, m)
	randBytes := make([]byte, (n+7)/8)

	for round := 0; round < rounds; round++ {
		_, _ = xof.Read(randBytes)
		for j := 0; j < n; j++ {
			if (randBytes[j/8]>>(uint(j)%8))&1 == 1 {
				rVec[j] = 1.0
			} else {
				rVec[j] = -1.0
			}
		}

		// 1. br = B * r  (k x n) * (n x 1) -> O(k*n)
		for i := 0; i < k; i++ {
			row := B[i*n : (i+1)*n]
			var sum float64
			for j := 0; j < n; j++ {
				sum += row[j] * rVec[j]
			}
			br[i] = sum
		}

		// 2. abr = A * br  (m x k) * (k x 1) -> O(m*k)
		for i := 0; i < m; i++ {
			row := A[i*k : (i+1)*k]
			var sum float64
			for j := 0; j < k; j++ {
				sum += row[j] * br[j]
			}
			abr[i] = sum
		}

		// 3. cr = C * r  (m x n) * (n x 1) -> O(m*n)
		for i := 0; i < m; i++ {
			row := C[i*n : (i+1)*n]
			var sum float64
			for j := 0; j < n; j++ {
				sum += row[j] * rVec[j]
			}
			cr[i] = sum
		}

		// Compare ||A(Br) - Cr||_inf against relative scale
		var diffMax, refMax float64
		for i := 0; i < m; i++ {
			if math.IsNaN(cr[i]) || math.IsInf(cr[i], 0) {
				return false, math.Inf(1), nil
			}
			d := math.Abs(abr[i] - cr[i])
			if d > diffMax {
				diffMax = d
			}
			a := math.Abs(abr[i])
			if a > refMax {
				refMax = a
			}
		}
		denom := math.Max(1.0, refMax)
		rel := diffMax / denom
		if rel > maxRelErr {
			maxRelErr = rel
		}
		if rel > relTol {
			return false, maxRelErr, nil
		}
	}
	return true, maxRelErr, nil
}

// ComputeByzantineTrimmedMean computes the coordinate-wise trimmed weighted mean
// across worker delta vectors, dropping the highest `trimCount` and lowest `trimCount`
// values per coordinate. Requires len(deltas) > 2*trimCount.
func ComputeByzantineTrimmedMean(deltas [][]float64, weights []float64, trimCount int) ([]float64, error) {
	nWorkers := len(deltas)
	if nWorkers == 0 || len(weights) != nWorkers {
		return nil, errors.New("trimmed mean: invalid worker inputs")
	}
	dim := len(deltas[0])
	if dim == 0 {
		return nil, errors.New("trimmed mean: empty delta vector")
	}
	for i := 1; i < nWorkers; i++ {
		if len(deltas[i]) != dim {
			return nil, fmt.Errorf("trimmed mean: worker %d dim %d != %d", i, len(deltas[i]), dim)
		}
	}
	if trimCount < 0 {
		trimCount = 0
	}
	if 2*trimCount >= nWorkers {
		trimCount = (nWorkers - 1) / 2
	}

	type valWeight struct {
		v float64
		w float64
	}
	buf := make([]valWeight, nWorkers)
	out := make([]float64, dim)

	for d := 0; d < dim; d++ {
		for i := 0; i < nWorkers; i++ {
			buf[i] = valWeight{v: deltas[i][d], w: weights[i]}
		}
		sort.Slice(buf, func(i, j int) bool { return buf[i].v < buf[j].v })
		var acc, wSum float64
		for i := trimCount; i < nWorkers-trimCount; i++ {
			acc += buf[i].v * buf[i].w
			wSum += buf[i].w
		}
		if wSum <= 0 {
			return nil, errors.New("trimmed mean: non-positive remaining weight")
		}
		out[d] = acc / wSum
	}
	return out, nil
}
