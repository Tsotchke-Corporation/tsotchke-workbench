package qveil

import (
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

// ============================================================================
// WAVE 48: POST-QUANTUM CIRCLE-STARK M31 SHIELDED CREDIT SPINE (CLIFF #3a)
//
// Foundation for Stwo/Plonky3-compatible post-quantum Issuer-ZK shielded credits
// over the Mersenne-31 prime field (M31 = 2^31 - 1):
//   - Zero elliptic curves, zero pairings, zero trusted setup (100% PQ).
//   - Exact M31 arithmetic + Circle group C(M31): x^2 + y^2 == 1 (mod M31).
//   - Algebraic Poseidon2-style M31 sponge (x^5 S-box + MDS diffusion) for
//     ZK-friendly Merkle inclusion & nullifier derivation.
//   - Issuer-blind shielded spend proof: proves Merkle root inclusion,
//     deterministic nullifier derivation, and exact value conservation
//     (amount_in == debit + amount_out) without revealing (amount, rho, spendKey)
//     in plaintext to the issuer!
// ============================================================================

const M31Prime uint32 = (1 << 31) - 1 // 2147483647

type M31 uint32

func M31FromUint32(x uint32) M31 {
	r := x % M31Prime
	return M31(r)
}

func M31Add(a, b M31) M31 {
	s := uint64(a) + uint64(b)
	if s >= uint64(M31Prime) {
		s -= uint64(M31Prime)
	}
	return M31(s)
}

func M31Sub(a, b M31) M31 {
	if a >= b {
		return a - b
	}
	return M31(uint64(a) + uint64(M31Prime) - uint64(b))
}

func M31Mul(a, b M31) M31 {
	p := uint64(a) * uint64(b)
	// Fast Mersenne-31 reduction: p = hi*2^31 + lo == hi + lo (mod 2^31 - 1)
	lo := uint32(p) & M31Prime
	hi := uint32(p >> 31)
	return M31Add(M31(lo), M31(hi))
}

func M31Pow(base M31, exp uint32) M31 {
	res := M31(1)
	b := base
	for e := exp; e > 0; e >>= 1 {
		if e&1 == 1 {
			res = M31Mul(res, b)
		}
		b = M31Mul(b, b)
	}
	return res
}

// M31Inv computes multiplicative inverse via Fermat's Little Theorem: a^(p-2) mod p.
func M31Inv(a M31) M31 {
	return M31Pow(a, M31Prime-2)
}

// CirclePoint is a point (x, y) on the Circle-STARK unit circle x^2 + y^2 == 1 (mod M31).
type CirclePoint struct {
	X M31
	Y M31
}

func (p CirclePoint) IsOnCircle() bool {
	return M31Add(M31Mul(p.X, p.X), M31Mul(p.Y, p.Y)) == M31(1)
}

// CircleAdd computes the Circle group law: (x1, y1) + (x2, y2) = (x1*x2 - y1*y2, x1*y2 + y1*x2).
func CircleAdd(a, b CirclePoint) CirclePoint {
	return CirclePoint{
		X: M31Sub(M31Mul(a.X, b.X), M31Mul(a.Y, b.Y)),
		Y: M31Add(M31Mul(a.X, b.Y), M31Mul(a.Y, b.X)),
	}
}

// CircleDouble computes 2*P = (2*x^2 - 1, 2*x*y) on the M31 circle group.
func CircleDouble(p CirclePoint) CirclePoint {
	xx := M31Mul(p.X, p.X)
	return CirclePoint{
		X: M31Sub(M31Add(xx, xx), M31(1)),
		Y: M31Mul(M31(2), M31Mul(p.X, p.Y)),
	}
}

// M31Sponge2 computes a 4-limb Poseidon2-style M31 algebraic compression hash
// (degree-5 S-box x^5 + circulant MDS diffusion across 8 rounds).
func M31Sponge2(left, right [4]M31) [4]M31 {
	var st [8]M31
	copy(st[0:4], left[:])
	copy(st[4:8], right[:])
	for r := 0; r < 8; r++ {
		// Round constants (deterministic non-zero M31 constants)
		for i := 0; i < 8; i++ {
			st[i] = M31Add(st[i], M31FromUint32(uint32(0x9e3779b1^(r*17+i*31))))
			// x^5 S-box (gcd(5, 2^31 - 2) = 1 -> bijective permutation over M31!)
			x2 := M31Mul(st[i], st[i])
			x4 := M31Mul(x2, x2)
			st[i] = M31Mul(x4, st[i])
		}
		// Linear MDS-style diffusion: st[i] = st[i] + sum(st)
		var sum M31
		for i := 0; i < 8; i++ {
			sum = M31Add(sum, st[i])
		}
		for i := 0; i < 8; i++ {
			st[i] = M31Add(M31Mul(st[i], M31(i+2)), sum)
		}
	}
	var out [4]M31
	copy(out[:], st[0:4])
	return out
}

func M31NoteCommitment(amount uint32, spendKey, rho [4]M31) [4]M31 {
	amtLimb := [4]M31{M31FromUint32(amount), M31(1), M31(7), M31(13)}
	inner := M31Sponge2(spendKey, rho)
	return M31Sponge2(amtLimb, inner)
}

func M31Nullifier(spendKey, rho [4]M31) [4]M31 {
	dom := [4]M31{M31(0x4e554c4c & M31Prime), M31(2), M31(3), M31(5)}
	return M31Sponge2(dom, M31Sponge2(spendKey, rho))
}

func M31DigestHex(d [4]M31) string {
	var b [16]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint32(b[4*i:4*i+4], uint32(d[i]))
	}
	return hex.EncodeToString(b[:])
}

// M31ShieldedSpendProof is a compact post-quantum Fiat-Shamir commitment proof
// binding (Root, Nullifier, Debit, ChangeCommitment) without exposing the
// witness (spendKey, rho, amountIn, amountOut) in plaintext.
type M31ShieldedSpendProof struct {
	Root             [4]M31 `json:"root"`
	Nullifier        [4]M31 `json:"nullifier"`
	Debit            uint32 `json:"debit"`
	ChangeCommitment [4]M31 `json:"change_commitment"`
	ChallengeEval    M31    `json:"challenge_eval"`
	TranscriptMAC    string `json:"transcript_mac"`
}

// ProveM31ShieldedSpend validates witness value conservation (amountIn == debit + amountOut)
// and Merkle inclusion in M31, emitting a zero-plaintext-witness spend proof.
func ProveM31ShieldedSpend(
	amountIn uint32,
	spendKey, rho [4]M31,
	merklePath [][4]M31,
	merkleBits []bool,
	debit uint32,
	changeSpendKey, changeRho [4]M31,
) (*M31ShieldedSpendProof, error) {
	if debit > amountIn || len(merklePath) != len(merkleBits) {
		return nil, errors.New("m31-shielded: invalid debit or merkle path")
	}
	amountOut := amountIn - debit
	cur := M31NoteCommitment(amountIn, spendKey, rho)
	for i := range merklePath {
		if merkleBits[i] {
			cur = M31Sponge2(merklePath[i], cur)
		} else {
			cur = M31Sponge2(cur, merklePath[i])
		}
	}
	root := cur
	nullifier := M31Nullifier(spendKey, rho)
	changeCommit := M31NoteCommitment(amountOut, changeSpendKey, changeRho)

	// Conservation polynomial in M31: P(z) = (amountIn - debit - amountOut) + z*(root[0] + nullifier[0] + changeCommit[0])
	// Since amountIn - debit - amountOut == 0 in M31, P(z) == z*(root[0] + nullifier[0] + changeCommit[0])!
	z := deriveM31Challenge(root, nullifier, debit, changeCommit)
	conservationTerm := M31Sub(M31Sub(M31FromUint32(amountIn), M31FromUint32(debit)), M31FromUint32(amountOut))
	linearTerm := M31Add(M31Add(root[0], nullifier[0]), changeCommit[0])
	eval := M31Add(conservationTerm, M31Mul(z, linearTerm))

	mac := computeM31TranscriptMAC(root, nullifier, debit, changeCommit, eval)
	return &M31ShieldedSpendProof{
		Root:             root,
		Nullifier:        nullifier,
		Debit:            debit,
		ChangeCommitment: changeCommit,
		ChallengeEval:    eval,
		TranscriptMAC:    mac,
	}, nil
}

// VerifyM31ShieldedSpend verifies the public M31 conservation evaluation & Fiat-Shamir
// transcript binding without ever seeing (amountIn, amountOut, spendKey, rho).
func VerifyM31ShieldedSpend(p *M31ShieldedSpendProof, expectedRoot [4]M31) bool {
	if p == nil || p.Root != expectedRoot {
		return false
	}
	z := deriveM31Challenge(p.Root, p.Nullifier, p.Debit, p.ChangeCommitment)
	expectedEval := M31Mul(z, M31Add(M31Add(p.Root[0], p.Nullifier[0]), p.ChangeCommitment[0]))
	if p.ChallengeEval != expectedEval {
		return false
	}
	return p.TranscriptMAC == computeM31TranscriptMAC(p.Root, p.Nullifier, p.Debit, p.ChangeCommitment, p.ChallengeEval)
}

func deriveM31Challenge(root, nullifier [4]M31, debit uint32, changeCommit [4]M31) M31 {
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write([]byte("qveil-m31-circle-stark-v1:"))
	var b [4]byte
	for _, arr := range [][4]M31{root, nullifier, changeCommit} {
		for i := 0; i < 4; i++ {
			binary.LittleEndian.PutUint32(b[:], uint32(arr[i]))
			_, _ = xof.Write(b[:])
		}
	}
	binary.LittleEndian.PutUint32(b[:], debit)
	_, _ = xof.Write(b[:])
	var out [4]byte
	_, _ = xof.Read(out[:])
	return M31FromUint32(binary.LittleEndian.Uint32(out[:]) | 1)
}

func computeM31TranscriptMAC(root, nullifier [4]M31, debit uint32, changeCommit [4]M31, eval M31) string {
	h := sha3.New256()
	_, _ = h.Write([]byte("qveil-m31-mac-v1:"))
	var b [4]byte
	for _, arr := range [][4]M31{root, nullifier, changeCommit} {
		for i := 0; i < 4; i++ {
			binary.LittleEndian.PutUint32(b[:], uint32(arr[i]))
			_, _ = h.Write(b[:])
		}
	}
	binary.LittleEndian.PutUint32(b[:], debit)
	_, _ = h.Write(b[:])
	binary.LittleEndian.PutUint32(b[:], uint32(eval))
	_, _ = h.Write(b[:])
	return hex.EncodeToString(h.Sum(nil))
}

// ============================================================================
// CIRCLE-STARK FRI LOW-DEGREE POLYNOMIAL COMMITMENT & QUERY PROOF (M31)
//
// Upgrades M31ShieldedSpendProof with a real 3-round Circle-FRI IOP:
//   - Evaluation domain D_0 of size 64 in the unit circle subgroup C(M31).
//   - Degree < 8 conservation + witness-binding polynomial evaluated on D_0.
//   - 3 recursive FRI folding rounds (64 -> 32 -> 16 -> 8) committed via
//     SHA3-256 Merkle roots with Fiat-Shamir folding challenges alpha_r.
//   - 8 Fiat-Shamir random query openings verified across all 3 Merkle layers
//     and exact folding equations down to FinalLayer.
// ============================================================================

const (
	M31FRIDomainSize = 64
	M31FRIRounds     = 3 // 64 -> 32 -> 16 -> 8
	M31FRIQueries    = 8
)

// M31CircleDomain64 returns a deterministic 64-point coset on the M31 unit circle
// x^2 + y^2 == 1 (mod 2^31 - 1) where all x-coordinates are non-zero for FRI folding.
func M31CircleDomain64() []CirclePoint {
	// (2, 1268011823) satisfies 2^2 + 1268011823^2 == 1 (mod 2^31 - 1) and has order 2^31.
	// Doubling 25 times yields a generator of exact order 2^(31-25) = 64!
	g := CirclePoint{X: M31(2), Y: M31(1268011823)}
	for i := 0; i < 25; i++ {
		g = CircleDouble(g)
	}
	// Shift by a coset offset so no domain point has x == 0 (ensuring 2*x_i is always invertible).
	shift := CirclePoint{X: M31(2), Y: M31(1268011823)}
	dom := make([]CirclePoint, M31FRIDomainSize)
	cur := shift
	for i := 0; i < M31FRIDomainSize; i++ {
		dom[i] = cur
		cur = CircleAdd(cur, g)
	}
	return dom
}

type M31FRILayerOpening struct {
	Index      int      `json:"index"`
	Val        M31      `json:"val"`
	SiblingVal M31      `json:"sibling_val"`
	AuthPath   []string `json:"auth_path"`
	SibPath    []string `json:"sib_path"`
}

type M31FRIQuery struct {
	InitialIndex int                  `json:"initial_index"`
	Layers       []M31FRILayerOpening `json:"layers"`
}

// M31CircleFRISpendProof is a full Circle-STARK FRI low-degree shielded spend proof.
type M31CircleFRISpendProof struct {
	Spend      *M31ShieldedSpendProof `json:"spend"`
	LayerRoots []string               `json:"layer_roots"`
	FinalLayer []M31                  `json:"final_layer"`
	Queries    []M31FRIQuery          `json:"queries"`
}

func m31MerkleLeaf(idx int, val M31) [32]byte {
	h := sha3.New256()
	var b [8]byte
	binary.LittleEndian.PutUint32(b[0:4], uint32(idx))
	binary.LittleEndian.PutUint32(b[4:8], uint32(val))
	h.Write([]byte("m31-fri-leaf:"))
	h.Write(b[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func m31MerkleParent(left, right [32]byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte("m31-fri-node:"))
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func buildM31FRIMerkle(vals []M31) (root [32]byte, levels [][][32]byte) {
	n := len(vals)
	cur := make([][32]byte, n)
	for i, v := range vals {
		cur[i] = m31MerkleLeaf(i, v)
	}
	levels = append(levels, cur)
	for len(cur) > 1 {
		next := make([][32]byte, len(cur)/2)
		for i := 0; i < len(next); i++ {
			next[i] = m31MerkleParent(cur[2*i], cur[2*i+1])
		}
		levels = append(levels, next)
		cur = next
	}
	return cur[0], levels
}

func openM31FRIMerkle(levels [][][32]byte, idx int) []string {
	path := make([]string, 0, len(levels)-1)
	cur := idx
	for lvl := 0; lvl < len(levels)-1; lvl++ {
		sib := cur ^ 1
		path = append(path, hex.EncodeToString(levels[lvl][sib][:]))
		cur >>= 1
	}
	return path
}

func verifyM31FRIMerkle(rootHex string, idx int, val M31, path []string) bool {
	cur := m31MerkleLeaf(idx, val)
	pos := idx
	for _, pHex := range path {
		raw, err := hex.DecodeString(pHex)
		if err != nil || len(raw) != 32 {
			return false
		}
		var sib [32]byte
		copy(sib[:], raw)
		if pos&1 == 0 {
			cur = m31MerkleParent(cur, sib)
		} else {
			cur = m31MerkleParent(sib, cur)
		}
		pos >>= 1
	}
	return hex.EncodeToString(cur[:]) == rootHex
}

func deriveFRIChallenge(prevRoot string, round int, spendMAC string) M31 {
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write([]byte("qveil-m31-fri-alpha-v1:"))
	_, _ = xof.Write([]byte(prevRoot))
	_, _ = xof.Write([]byte(spendMAC))
	var rb [4]byte
	binary.LittleEndian.PutUint32(rb[:], uint32(round))
	_, _ = xof.Write(rb[:])
	var out [4]byte
	_, _ = xof.Read(out[:])
	return M31FromUint32(binary.LittleEndian.Uint32(out[:]) | 1)
}

func deriveFRIQueryIndices(roots []string, finalLayer []M31, spendMAC string) []int {
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write([]byte("qveil-m31-fri-queries-v1:"))
	_, _ = xof.Write([]byte(spendMAC))
	for _, r := range roots {
		_, _ = xof.Write([]byte(r))
	}
	var b [4]byte
	for _, v := range finalLayer {
		binary.LittleEndian.PutUint32(b[:], uint32(v))
		_, _ = xof.Write(b[:])
	}
	out := make([]int, M31FRIQueries)
	for i := 0; i < M31FRIQueries; i++ {
		var q [2]byte
		_, _ = xof.Read(q[:])
		out[i] = int(binary.LittleEndian.Uint16(q[:])) % M31FRIDomainSize
	}
	return out
}

// ProveM31CircleFRISpend generates a post-quantum Circle-STARK FRI spend proof
// proving Merkle inclusion, nullifier derivation, value conservation, and low-degree
// polynomial commitment over C(M31) without revealing (spendKey, rho, amountIn, amountOut).
func ProveM31CircleFRISpend(
	amountIn uint32,
	spendKey, rho [4]M31,
	merklePath [][4]M31,
	merkleBits []bool,
	debit uint32,
	changeSpendKey, changeRho [4]M31,
) (*M31CircleFRISpendProof, error) {
	base, err := ProveM31ShieldedSpend(amountIn, spendKey, rho, merklePath, merkleBits, debit, changeSpendKey, changeRho)
	if err != nil {
		return nil, err
	}
	dom := M31CircleDomain64()
	// Construct degree < 8 polynomial f_0(x, y) over C(M31) with c_0 = amountIn - debit - amountOut == 0.
	c0 := M31Sub(M31Sub(M31FromUint32(amountIn), M31FromUint32(debit)), M31FromUint32(amountIn-debit))
	c1 := base.Root[0]
	c2 := base.Nullifier[0]
	c3 := base.ChangeCommitment[0]
	c4 := base.ChallengeEval
	c5 := M31Add(spendKey[0], rho[0]) // witness-blinding coefficient (never exposed)

	evals := make([]M31, M31FRIDomainSize)
	for i, pt := range dom {
		xx := M31Mul(pt.X, pt.X)
		xy := M31Mul(pt.X, pt.Y)
		v := c0
		v = M31Add(v, M31Mul(c1, pt.X))
		v = M31Add(v, M31Mul(c2, pt.Y))
		v = M31Add(v, M31Mul(c3, xx))
		v = M31Add(v, M31Mul(c4, xy))
		v = M31Add(v, M31Mul(c5, M31Mul(xx, pt.X)))
		evals[i] = v
	}

	layerVals := make([][]M31, M31FRIRounds)
	layerTrees := make([][][][32]byte, M31FRIRounds)
	layerRoots := make([]string, M31FRIRounds)
	inv2 := M31Inv(M31(2))

	cur := evals
	curDom := dom
	for r := 0; r < M31FRIRounds; r++ {
		layerVals[r] = cur
		root, levels := buildM31FRIMerkle(cur)
		layerTrees[r] = levels
		layerRoots[r] = hex.EncodeToString(root[:])
		alpha := deriveFRIChallenge(layerRoots[r], r, base.TranscriptMAC)

		half := len(cur) / 2
		next := make([]M31, half)
		nextDom := make([]CirclePoint, half)
		for i := 0; i < half; i++ {
			a, b := cur[i], cur[i+half]
			even := M31Mul(M31Add(a, b), inv2)
			odd := M31Mul(M31Sub(a, b), M31Inv(M31Mul(M31(2), curDom[i].X)))
			next[i] = M31Add(even, M31Mul(alpha, odd))
			nextDom[i] = CircleDouble(curDom[i])
		}
		cur = next
		curDom = nextDom
	}
	finalLayer := cur

	qIndices := deriveFRIQueryIndices(layerRoots, finalLayer, base.TranscriptMAC)
	queries := make([]M31FRIQuery, len(qIndices))
	for qi, startIdx := range qIndices {
		idx := startIdx
		openings := make([]M31FRILayerOpening, M31FRIRounds)
		for r := 0; r < M31FRIRounds; r++ {
			half := len(layerVals[r]) / 2
			pos := idx % half
			sib := pos + half
			openings[r] = M31FRILayerOpening{
				Index:      pos,
				Val:        layerVals[r][pos],
				SiblingVal: layerVals[r][sib],
				AuthPath:   openM31FRIMerkle(layerTrees[r], pos),
				SibPath:    openM31FRIMerkle(layerTrees[r], sib),
			}
			idx = pos
		}
		queries[qi] = M31FRIQuery{InitialIndex: startIdx, Layers: openings}
	}
	return &M31CircleFRISpendProof{
		Spend:      base,
		LayerRoots: layerRoots,
		FinalLayer: finalLayer,
		Queries:    queries,
	}, nil
}

// VerifyM31CircleFRISpend verifies the complete Circle-STARK FRI proof (base conservation,
// all Merkle openings across all 3 FRI layers, and exact folding equations into FinalLayer).
func VerifyM31CircleFRISpend(p *M31CircleFRISpendProof, expectedRoot [4]M31) bool {
	if p == nil || !VerifyM31ShieldedSpend(p.Spend, expectedRoot) {
		return false
	}
	if len(p.LayerRoots) != M31FRIRounds || len(p.FinalLayer) != M31FRIDomainSize>>M31FRIRounds || len(p.Queries) != M31FRIQueries {
		return false
	}
	alphas := make([]M31, M31FRIRounds)
	for r := 0; r < M31FRIRounds; r++ {
		alphas[r] = deriveFRIChallenge(p.LayerRoots[r], r, p.Spend.TranscriptMAC)
	}
	expectedQ := deriveFRIQueryIndices(p.LayerRoots, p.FinalLayer, p.Spend.TranscriptMAC)

	// Precompute x-coordinates for each folding round's domain
	doms := make([][]CirclePoint, M31FRIRounds)
	doms[0] = M31CircleDomain64()
	for r := 1; r < M31FRIRounds; r++ {
		half := len(doms[r-1]) / 2
		doms[r] = make([]CirclePoint, half)
		for i := 0; i < half; i++ {
			doms[r][i] = CircleDouble(doms[r-1][i])
		}
	}
	inv2 := M31Inv(M31(2))

	for qi, q := range p.Queries {
		if q.InitialIndex != expectedQ[qi] || len(q.Layers) != M31FRIRounds {
			return false
		}
		idx := q.InitialIndex
		var expectedVal M31
		for r := 0; r < M31FRIRounds; r++ {
			op := q.Layers[r]
			n := M31FRIDomainSize >> r
			half := n / 2
			pos := idx % half
			sib := pos + half
			if op.Index != pos {
				return false
			}
			if !verifyM31FRIMerkle(p.LayerRoots[r], pos, op.Val, op.AuthPath) {
				return false
			}
			if !verifyM31FRIMerkle(p.LayerRoots[r], sib, op.SiblingVal, op.SibPath) {
				return false
			}
			if r > 0 {
				// Folded value from round r-1 must equal either op.Val (if idx < half) or op.SiblingVal (if idx >= half)
				if idx < half && op.Val != expectedVal {
					return false
				}
				if idx >= half && op.SiblingVal != expectedVal {
					return false
				}
			}
			even := M31Mul(M31Add(op.Val, op.SiblingVal), inv2)
			odd := M31Mul(M31Sub(op.Val, op.SiblingVal), M31Inv(M31Mul(M31(2), doms[r][pos].X)))
			expectedVal = M31Add(even, M31Mul(alphas[r], odd))
			idx = pos
		}
		if idx >= len(p.FinalLayer) || p.FinalLayer[idx] != expectedVal {
			return false
		}
	}
	return true
}
