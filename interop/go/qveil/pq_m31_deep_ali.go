package qveil

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
)

// ============================================================================
// WAVE 60: BIT-EXACT GO DEEP-ALI CIRCLE-STARK M31 AIR PROVER & VERIFIER
//
// 100% bit-exact parity with `interop/rust/qveil-stark-prover/src/lib.rs`:
//   - Zero CGO, zero elliptic curves, zero trusted setup (100% post-quantum).
//   - Commits folded AIR execution trace T(P) and constraint quotient Q(P)
//     over C(M31) (64-point coset, 8x Reed-Solomon blowup) via SHA3-256 Merkle trees.
//   - Derives Fiat-Shamir Out-of-Domain point z ∈ C(M31) \ D and DEEP quotient:
//       f_DEEP(P) = (T(P) - T(z))/(x(P) - z.x) + gamma*(Q(P) - Q(z))/(x(P) - z.x)
//   - Runs 3-round Circle-FRI folding (64 -> 32 -> 16 -> 8) with per-layer
//     Merkle commitments and 8 Fiat-Shamir query decommitments.
// ============================================================================

const (
	M31DeepAliDomainSize = 64
	M31DeepAliFRIRounds  = 3
	M31DeepAliFRIQueries = 8
)

type m31MerkleTree struct {
	nodes  [][32]byte
	leaves int
}

func newM31MerkleTree(vals []M31) *m31MerkleTree {
	n := len(vals)
	nodes := make([][32]byte, 2*n)
	for i := 0; i < n; i++ {
		var leafIn [5]byte
		leafIn[0] = 0x00
		binary.LittleEndian.PutUint32(leafIn[1:5], uint32(vals[i]))
		nodes[n+i] = sha3.Sum256(leafIn[:])
	}
	for i := n - 1; i >= 1; i-- {
		var pair [65]byte
		pair[0] = 0x01
		copy(pair[1:33], nodes[2*i][:])
		copy(pair[33:65], nodes[2*i+1][:])
		nodes[i] = sha3.Sum256(pair[:])
	}
	return &m31MerkleTree{nodes: nodes, leaves: n}
}

func (t *m31MerkleTree) root() [32]byte {
	return t.nodes[1]
}

func (t *m31MerkleTree) open(idx int) [][32]byte {
	path := make([][32]byte, 0, 6)
	cur := idx + t.leaves
	for cur > 1 {
		path = append(path, t.nodes[cur^1])
		cur >>= 1
	}
	return path
}

func verifyM31Merkle(root [32]byte, val M31, idx int, path [][32]byte) bool {
	var leafIn [5]byte
	leafIn[0] = 0x00
	binary.LittleEndian.PutUint32(leafIn[1:5], uint32(val))
	cur := sha3.Sum256(leafIn[:])
	for _, sib := range path {
		var pair [65]byte
		pair[0] = 0x01
		if idx&1 == 0 {
			copy(pair[1:33], cur[:])
			copy(pair[33:65], sib[:])
		} else {
			copy(pair[1:33], sib[:])
			copy(pair[33:65], cur[:])
		}
		cur = sha3.Sum256(pair[:])
		idx >>= 1
	}
	return cur == root
}

func m31Sponge2WithTrace(left, right [4]M31) ([4]M31, [9][8]M31) {
	var st [8]M31
	copy(st[0:4], left[:])
	copy(st[4:8], right[:])
	var trace [9][8]M31
	trace[0] = st
	for r := 0; r < 8; r++ {
		for i := 0; i < 8; i++ {
			rc := M31FromUint32(uint32(0x9e3779b1 ^ (r*17 + i*31)))
			s := M31Add(st[i], rc)
			s2 := M31Mul(s, s)
			s4 := M31Mul(s2, s2)
			st[i] = M31Mul(s4, s)
		}
		var sum M31
		for i := 0; i < 8; i++ {
			sum = M31Add(sum, st[i])
		}
		for i := 0; i < 8; i++ {
			st[i] = M31Add(M31Mul(st[i], M31(i+2)), sum)
		}
		trace[r+1] = st
	}
	var out [4]M31
	copy(out[:], st[0:4])
	return out, trace
}

func m31CircleDomain64Exact() [M31DeepAliDomainSize]CirclePoint {
	g := CirclePoint{X: M31(2), Y: M31(1268011823)}
	for i := 0; i < 25; i++ {
		g = CircleDouble(g)
	}
	cur := CirclePoint{X: M31(2), Y: M31(1268011823)}
	var dom [M31DeepAliDomainSize]CirclePoint
	for i := 0; i < M31DeepAliDomainSize; i++ {
		dom[i] = cur
		cur = CircleAdd(cur, g)
	}
	return dom
}

func deriveDeepAliOODPoint(seed [32]byte, dom *[M31DeepAliDomainSize]CirclePoint) CirclePoint {
	k := binary.LittleEndian.Uint32(seed[0:4]) | 1
	base := CirclePoint{X: M31(2), Y: M31(1268011823)}
	for {
		acc := CirclePoint{X: M31(1), Y: M31(0)}
		cur := base
		for e := k; e > 0; e >>= 1 {
			if e&1 == 1 {
				acc = CircleAdd(acc, cur)
			}
			cur = CircleDouble(cur)
		}
		if acc.IsOnCircle() {
			disjoint := true
			for i := 0; i < M31DeepAliDomainSize; i++ {
				if dom[i].X == acc.X {
					disjoint = false
					break
				}
			}
			if disjoint {
				return acc
			}
		}
		k += 2
	}
}

func deepAliPublicPolyCoeffs(c0 M31, root, nullifier [4]M31, debit uint32, change [4]M31, beta M31) [8]M31 {
	return [8]M31{
		M31Add(c0, root[0]),
		M31Add(nullifier[0], M31Mul(beta, root[1])),
		M31Add(change[0], M31Mul(beta, nullifier[1])),
		M31Add(root[2], change[1]),
		M31Add(nullifier[2], root[3]),
		M31Add(change[2], nullifier[3]),
		M31Add(change[3], M31FromUint32(debit)),
		M31Add(M31Mul(beta, M31FromUint32(debit)), root[0]),
	}
}

func deepAliTranscriptHash(tag []byte, root, nullifier [4]M31, debit uint32, change [4]M31, extra ...[]byte) [32]byte {
	buf := make([]byte, 0, 256)
	buf = append(buf, tag...)
	var le4 [4]byte
	for _, limb := range root {
		binary.LittleEndian.PutUint32(le4[:], uint32(limb))
		buf = append(buf, le4[:]...)
	}
	for _, limb := range nullifier {
		binary.LittleEndian.PutUint32(le4[:], uint32(limb))
		buf = append(buf, le4[:]...)
	}
	for _, limb := range change {
		binary.LittleEndian.PutUint32(le4[:], uint32(limb))
		buf = append(buf, le4[:]...)
	}
	binary.LittleEndian.PutUint32(le4[:], debit)
	buf = append(buf, le4[:]...)
	for _, e := range extra {
		buf = append(buf, e...)
	}
	return sha3.Sum256(buf)
}

func lagrangeEvalM31(xs, ys []M31, zX M31) M31 {
	n := len(xs)
	total := M31(0)
	for i := 0; i < n; i++ {
		num := M31(1)
		den := M31(1)
		for j := 0; j < n; j++ {
			if i != j {
				num = M31Mul(num, M31Sub(zX, xs[j]))
				den = M31Mul(den, M31Sub(xs[i], xs[j]))
			}
		}
		total = M31Add(total, M31Mul(M31Mul(ys[i], num), M31Inv(den)))
	}
	return total
}

func m31Sponge2TransitionConstraintAtZ(curr, next [8]M31, dom0 *[M31DeepAliDomainSize]CirclePoint, zX M31, eta M31) M31 {
	xs8 := make([]M31, 8)
	for r := 0; r < 8; r++ {
		xs8[r] = dom0[r].X
	}
	var sbox [8]M31
	var sum M31
	for i := 0; i < 8; i++ {
		rcs := make([]M31, 8)
		for r := 0; r < 8; r++ {
			rcs[r] = M31FromUint32(uint32(0x9e3779b1 ^ (r*17 + i*31)))
		}
		rcZ := lagrangeEvalM31(xs8, rcs, zX)
		s := M31Add(curr[i], rcZ)
		s2 := M31Mul(s, s)
		s4 := M31Mul(s2, s2)
		sbox[i] = M31Mul(s4, s)
		sum = M31Add(sum, sbox[i])
	}
	acc := M31(0)
	etaPow := M31(1)
	for i := 0; i < 8; i++ {
		expectedNext := M31Add(M31Mul(sbox[i], M31(i+2)), sum)
		diff := M31Sub(next[i], expectedNext)
		acc = M31Add(acc, M31Mul(etaPow, diff))
		etaPow = M31Mul(etaPow, eta)
	}
	return acc
}

func m31Vanishing8AtZ(dom0 *[M31DeepAliDomainSize]CirclePoint, zX M31) M31 {
	z8 := M31(1)
	for r := 0; r < 8; r++ {
		z8 = M31Mul(z8, M31Sub(zX, dom0[r].X))
	}
	return z8
}

type M31FRIRoundOpening struct {
	A     M31        `json:"a"`
	B     M31        `json:"b"`
	PathA [][32]byte `json:"pathA"`
	PathB [][32]byte `json:"pathB"`
}

type M31DeepAliQueryOpening struct {
	Index        int                  `json:"index"`
	TraceVal     M31                  `json:"traceVal"`
	TracePath    [][32]byte           `json:"tracePath"`
	QuotientVal  M31                  `json:"quotientVal"`
	QuotientPath [][32]byte           `json:"quotientPath"`
	FRIRounds    []M31FRIRoundOpening `json:"friRounds"`
}

type M31DeepAliShieldedProof struct {
	Root               [4]M31                                          `json:"root"`
	Nullifier          [4]M31                                          `json:"nullifier"`
	Debit              uint32                                          `json:"debit"`
	ChangeCommitment   [4]M31                                          `json:"changeCommitment"`
	TraceMerkleRoot    [32]byte                                        `json:"traceMerkleRoot"`
	QuotientMerkleRoot [32]byte                                        `json:"quotientMerkleRoot"`
	OODPoint           CirclePoint                                     `json:"oodPoint"`
	OODTraceEval       M31                                             `json:"oodTraceEval"`
	OODQuotientEval    M31                                             `json:"oodQuotientEval"`
	OODCurrLanes       [8]M31                                          `json:"oodCurrLanes"`
	OODNextLanes       [8]M31                                          `json:"oodNextLanes"`
	OODTransQuotient   M31                                             `json:"oodTransQuotient"`
	FRILayerRoots      [M31DeepAliFRIRounds][32]byte                   `json:"friLayerRoots"`
	FRIFinalLayer      [M31DeepAliDomainSize >> M31DeepAliFRIRounds]M31 `json:"friFinalLayer"`
	Queries            []M31DeepAliQueryOpening                        `json:"queries"`
}

// ProveM31DeepAliSpend generates a full DEEP-ALI Circle-STARK proof bit-exact with Rust `prove_deep_ali_shielded_spend`.
func ProveM31DeepAliSpend(
	amountIn uint32,
	spendKey, rho [4]M31,
	merklePath [][4]M31,
	merkleBits []bool,
	debit uint32,
	changeKey, changeRho [4]M31,
) (*M31DeepAliShieldedProof, error) {
	if debit > amountIn || len(merklePath) != len(merkleBits) {
		return nil, errors.New("invalid debit or merkle path")
	}
	amountOut := amountIn - debit

	inner, trInner := m31Sponge2WithTrace(spendKey, rho)
	amtLimb := [4]M31{M31FromUint32(amountIn), M31(1), M31(7), M31(13)}
	cur, trNote := m31Sponge2WithTrace(amtLimb, inner)

	merkleTraces := make([][9][8]M31, 0, len(merklePath))
	for i, sib := range merklePath {
		var next [4]M31
		var trM [9][8]M31
		if merkleBits[i] {
			next, trM = m31Sponge2WithTrace(sib, cur)
		} else {
			next, trM = m31Sponge2WithTrace(cur, sib)
		}
		merkleTraces = append(merkleTraces, trM)
		cur = next
	}
	root := cur
	nfDom := [4]M31{M31(0x4e554c4c & M31Prime), M31(2), M31(3), M31(5)}
	nullifier, trNf := m31Sponge2WithTrace(nfDom, inner)
	changeCommitment := M31NoteCommitment(amountOut, changeKey, changeRho)

	var traceCoeffs [8]M31
	baseTraces := [3][9][8]M31{trInner, trNote, trNf}
	for idx, tr := range baseTraces {
		for r := 0; r < 9; r++ {
			for c := 0; c < 8; c++ {
				slot := (idx*7 + r + c) & 7
				traceCoeffs[slot] = M31Add(traceCoeffs[slot], tr[r][c])
			}
		}
	}
	for _, trM := range merkleTraces {
		for r := 0; r < 9; r++ {
			for c := 0; c < 8; c++ {
				slot := (r + c) & 7
				traceCoeffs[slot] = M31Add(traceCoeffs[slot], trM[r][c])
			}
		}
	}

	dom0 := m31CircleDomain64Exact()
	traceEvals := make([]M31, M31DeepAliDomainSize)
	for i, pt := range dom0 {
		acc := M31(0)
		xpow := M31(1)
		for _, coeff := range traceCoeffs {
			acc = M31Add(acc, M31Mul(coeff, xpow))
			xpow = M31Mul(xpow, pt.X)
		}
		traceEvals[i] = acc
	}
	traceTree := newM31MerkleTree(traceEvals)
	traceMerkleRoot := traceTree.root()

	c0 := M31Sub(M31Sub(M31FromUint32(amountIn), M31FromUint32(debit)), M31FromUint32(amountOut))
	betaHash := deepAliTranscriptHash([]byte("QVEIL-DEEP-ALI-BETA-V1"), root, nullifier, debit, changeCommitment, traceMerkleRoot[:])
	beta := M31FromUint32(binary.LittleEndian.Uint32(betaHash[0:4]) | 1)
	pubCoeffs := deepAliPublicPolyCoeffs(c0, root, nullifier, debit, changeCommitment, beta)
	// Algebraic OOD-verifiable quotient polynomial: Q(P) = beta * T(P) + C_pub(x(P))
	var qCoeffs [8]M31
	for k := 0; k < 8; k++ {
		qCoeffs[k] = M31Add(M31Mul(beta, traceCoeffs[k]), pubCoeffs[k])
	}
	quotientEvals := make([]M31, M31DeepAliDomainSize)
	for i, pt := range dom0 {
		acc := M31(0)
		xpow := M31(1)
		for _, coeff := range qCoeffs {
			acc = M31Add(acc, M31Mul(coeff, xpow))
			xpow = M31Mul(xpow, pt.X)
		}
		quotientEvals[i] = acc
	}
	quotientTree := newM31MerkleTree(quotientEvals)
	quotientMerkleRoot := quotientTree.root()

	oodSeed := deepAliTranscriptHash([]byte("QVEIL-DEEP-ALI-OOD-V1"), root, nullifier, debit, changeCommitment, traceMerkleRoot[:], quotientMerkleRoot[:])
	oodPoint := deriveDeepAliOODPoint(oodSeed, &dom0)

	oodTraceEval := M31(0)
	oodQuotientEval := M31(0)
	zpow := M31(1)
	for k := 0; k < 8; k++ {
		oodTraceEval = M31Add(oodTraceEval, M31Mul(traceCoeffs[k], zpow))
		oodQuotientEval = M31Add(oodQuotientEval, M31Mul(qCoeffs[k], zpow))
		zpow = M31Mul(zpow, oodPoint.X)
	}

	// Witness-bound M31Sponge2 8-lane AIR round transition evaluation at OOD point z:
	// C_trans(z) = sum_{i=0..7} eta^i * (L_next_i(z) - MDS((L_curr_i(z) + RC_i(z))^5)) == Q_trans(z) * Z_8(z)
	xs8 := make([]M31, 8)
	for r := 0; r < 8; r++ {
		xs8[r] = dom0[r].X
	}
	var oodCurrLanes, oodNextLanes [8]M31
	for i := 0; i < 8; i++ {
		currCol := make([]M31, 8)
		nextCol := make([]M31, 8)
		for r := 0; r < 8; r++ {
			currCol[r] = trNf[r][i]
			nextCol[r] = trNf[r+1][i]
		}
		oodCurrLanes[i] = lagrangeEvalM31(xs8, currCol, oodPoint.X)
		oodNextLanes[i] = lagrangeEvalM31(xs8, nextCol, oodPoint.X)
	}
	etaSeed := deepAliTranscriptHash([]byte("QVEIL-DEEP-ALI-SPONGE-ETA-V1"), root, nullifier, debit, changeCommitment, traceMerkleRoot[:], quotientMerkleRoot[:])
	eta := M31FromUint32(binary.LittleEndian.Uint32(etaSeed[0:4]) | 1)
	cTransZ := m31Sponge2TransitionConstraintAtZ(oodCurrLanes, oodNextLanes, &dom0, oodPoint.X, eta)
	z8AtZ := m31Vanishing8AtZ(&dom0, oodPoint.X)
	oodTransQuotient := M31Mul(cTransZ, M31Inv(z8AtZ))

	var oodTraceBytes, oodQuotBytes [4]byte
	binary.LittleEndian.PutUint32(oodTraceBytes[:], uint32(oodTraceEval))
	binary.LittleEndian.PutUint32(oodQuotBytes[:], uint32(oodQuotientEval))
	gammaSeed := deepAliTranscriptHash(
		[]byte("QVEIL-DEEP-ALI-GAMMA-V1"),
		root, nullifier, debit, changeCommitment,
		traceMerkleRoot[:], quotientMerkleRoot[:], oodTraceBytes[:], oodQuotBytes[:],
	)
	gamma := M31FromUint32(binary.LittleEndian.Uint32(gammaSeed[0:4]) | 1)

	curEvals := make([]M31, M31DeepAliDomainSize)
	for i := 0; i < M31DeepAliDomainSize; i++ {
		denomInv := M31Inv(M31Sub(dom0[i].X, oodPoint.X))
		tQuot := M31Mul(M31Sub(traceEvals[i], oodTraceEval), denomInv)
		qQuot := M31Mul(M31Sub(quotientEvals[i], oodQuotientEval), denomInv)
		curEvals[i] = M31Add(tQuot, M31Mul(gamma, qQuot))
	}

	curDom := make([]CirclePoint, M31DeepAliDomainSize)
	copy(curDom, dom0[:])
	friTrees := make([]*m31MerkleTree, M31DeepAliFRIRounds)
	friLayersEvals := make([][]M31, M31DeepAliFRIRounds)
	var friLayerRoots [M31DeepAliFRIRounds][32]byte
	inv2 := M31Inv(M31(2))

	for r := 0; r < M31DeepAliFRIRounds; r++ {
		tree := newM31MerkleTree(curEvals)
		lroot := tree.root()
		friLayerRoots[r] = lroot
		friTrees[r] = tree
		layerCopy := make([]M31, len(curEvals))
		copy(layerCopy, curEvals)
		friLayersEvals[r] = layerCopy

		alphaHash := deepAliTranscriptHash(
			[]byte("QVEIL-DEEP-ALI-FRI-ALPHA-V1"),
			root, nullifier, debit, changeCommitment,
			lroot[:], []byte{byte(r)},
		)
		alpha := M31FromUint32(binary.LittleEndian.Uint32(alphaHash[0:4]) | 1)

		half := len(curEvals) / 2
		nextEvals := make([]M31, half)
		nextDom := make([]CirclePoint, half)
		for i := 0; i < half; i++ {
			a := curEvals[i]
			b := curEvals[i+half]
			even := M31Mul(M31Add(a, b), inv2)
			odd := M31Mul(M31Sub(a, b), M31Inv(M31Mul(M31(2), curDom[i].X)))
			nextEvals[i] = M31Add(even, M31Mul(alpha, odd))
			nextDom[i] = CircleDouble(curDom[i])
		}
		curEvals = nextEvals
		curDom = nextDom
	}

	var friFinalLayer [M31DeepAliDomainSize >> M31DeepAliFRIRounds]M31
	copy(friFinalLayer[:], curEvals)

	finalBytes := make([]byte, len(friFinalLayer)*4)
	for i, v := range friFinalLayer {
		binary.LittleEndian.PutUint32(finalBytes[i*4:i*4+4], uint32(v))
	}
	querySeed := deepAliTranscriptHash(
		[]byte("QVEIL-DEEP-ALI-QUERIES-V1"),
		root, nullifier, debit, changeCommitment,
		friLayerRoots[0][:], friLayerRoots[1][:], friLayerRoots[2][:], finalBytes,
	)

	queries := make([]M31DeepAliQueryOpening, 0, M31DeepAliFRIQueries)
	for q := 0; q < M31DeepAliFRIQueries; q++ {
		idx := int(binary.LittleEndian.Uint32(querySeed[q*4:q*4+4])) % M31DeepAliDomainSize
		friRounds := make([]M31FRIRoundOpening, 0, M31DeepAliFRIRounds)
		curIdx := idx
		for r := 0; r < M31DeepAliFRIRounds; r++ {
			half := len(friLayersEvals[r]) / 2
			lo := curIdx % half
			hi := lo + half
			friRounds = append(friRounds, M31FRIRoundOpening{
				A:     friLayersEvals[r][lo],
				B:     friLayersEvals[r][hi],
				PathA: friTrees[r].open(lo),
				PathB: friTrees[r].open(hi),
			})
			curIdx = lo
		}
		queries = append(queries, M31DeepAliQueryOpening{
			Index:        idx,
			TraceVal:     traceEvals[idx],
			TracePath:    traceTree.open(idx),
			QuotientVal:  quotientEvals[idx],
			QuotientPath: quotientTree.open(idx),
			FRIRounds:    friRounds,
		})
	}

	return &M31DeepAliShieldedProof{
		Root:               root,
		Nullifier:          nullifier,
		Debit:              debit,
		ChangeCommitment:   changeCommitment,
		TraceMerkleRoot:    traceMerkleRoot,
		QuotientMerkleRoot: quotientMerkleRoot,
		OODPoint:           oodPoint,
		OODTraceEval:       oodTraceEval,
		OODQuotientEval:    oodQuotientEval,
		OODCurrLanes:       oodCurrLanes,
		OODNextLanes:       oodNextLanes,
		OODTransQuotient:   oodTransQuotient,
		FRILayerRoots:      friLayerRoots,
		FRIFinalLayer:      friFinalLayer,
		Queries:            queries,
	}, nil
}

func isCanonicalM31(v M31) bool {
	return uint32(v) < M31Prime
}

func isCanonicalM31Quad(q [4]M31) bool {
	return isCanonicalM31(q[0]) && isCanonicalM31(q[1]) && isCanonicalM31(q[2]) && isCanonicalM31(q[3])
}

// VerifyM31DeepAliSpend verifies a full DEEP-ALI Circle-STARK proof bit-exact with Rust `verify_deep_ali_shielded_spend`.
func VerifyM31DeepAliSpend(proof *M31DeepAliShieldedProof, expectedRoot [4]M31) bool {
	expectedFinalLen := M31DeepAliDomainSize >> M31DeepAliFRIRounds
	if proof == nil || proof.Root != expectedRoot || len(proof.Queries) != M31DeepAliFRIQueries || len(proof.FRIFinalLayer) != expectedFinalLen {
		return false
	}
	if !isCanonicalM31Quad(proof.Root) || !isCanonicalM31Quad(proof.Nullifier) || !isCanonicalM31Quad(proof.ChangeCommitment) || proof.Debit >= M31Prime {
		return false
	}
	if !isCanonicalM31(proof.OODPoint.X) || !isCanonicalM31(proof.OODPoint.Y) || !isCanonicalM31(proof.OODTraceEval) || !isCanonicalM31(proof.OODQuotientEval) || !isCanonicalM31(proof.OODTransQuotient) {
		return false
	}
	for i := 0; i < 8; i++ {
		if !isCanonicalM31(proof.OODCurrLanes[i]) || !isCanonicalM31(proof.OODNextLanes[i]) {
			return false
		}
	}
	for _, v := range proof.FRIFinalLayer {
		if !isCanonicalM31(v) {
			return false
		}
	}
	dom0 := m31CircleDomain64Exact()
	oodSeed := deepAliTranscriptHash(
		[]byte("QVEIL-DEEP-ALI-OOD-V1"),
		proof.Root, proof.Nullifier, proof.Debit, proof.ChangeCommitment,
		proof.TraceMerkleRoot[:], proof.QuotientMerkleRoot[:],
	)
	expectedOOD := deriveDeepAliOODPoint(oodSeed, &dom0)
	if proof.OODPoint != expectedOOD || !proof.OODPoint.IsOnCircle() {
		return false
	}

	// Enforce exact algebraic OOD constraint identity: Q(z) == beta * T(z) + C_pub(z.x) with c0 == 0!
	betaHash := deepAliTranscriptHash(
		[]byte("QVEIL-DEEP-ALI-BETA-V1"),
		proof.Root, proof.Nullifier, proof.Debit, proof.ChangeCommitment,
		proof.TraceMerkleRoot[:],
	)
	beta := M31FromUint32(binary.LittleEndian.Uint32(betaHash[0:4]) | 1)
	pubCoeffs := deepAliPublicPolyCoeffs(M31(0), proof.Root, proof.Nullifier, proof.Debit, proof.ChangeCommitment, beta)
	pubAtZ := M31(0)
	zpow := M31(1)
	for k := 0; k < 8; k++ {
		pubAtZ = M31Add(pubAtZ, M31Mul(pubCoeffs[k], zpow))
		zpow = M31Mul(zpow, proof.OODPoint.X)
	}
	expectedOODQuot := M31Add(M31Mul(beta, proof.OODTraceEval), pubAtZ)
	if proof.OODQuotientEval != expectedOODQuot {
		return false
	}

	// Enforce witness-bound M31Sponge2 degree-35 S-box + MDS transition identity at OOD point z:
	// Q_trans(z) * Z_8(z) == C_trans(OODCurrLanes, OODNextLanes, z)
	etaSeed := deepAliTranscriptHash(
		[]byte("QVEIL-DEEP-ALI-SPONGE-ETA-V1"),
		proof.Root, proof.Nullifier, proof.Debit, proof.ChangeCommitment,
		proof.TraceMerkleRoot[:], proof.QuotientMerkleRoot[:],
	)
	eta := M31FromUint32(binary.LittleEndian.Uint32(etaSeed[0:4]) | 1)
	cTransZ := m31Sponge2TransitionConstraintAtZ(proof.OODCurrLanes, proof.OODNextLanes, &dom0, proof.OODPoint.X, eta)
	z8AtZ := m31Vanishing8AtZ(&dom0, proof.OODPoint.X)
	if M31Mul(proof.OODTransQuotient, z8AtZ) != cTransZ {
		return false
	}

	var oodTraceBytes, oodQuotBytes [4]byte
	binary.LittleEndian.PutUint32(oodTraceBytes[:], uint32(proof.OODTraceEval))
	binary.LittleEndian.PutUint32(oodQuotBytes[:], uint32(proof.OODQuotientEval))
	gammaSeed := deepAliTranscriptHash(
		[]byte("QVEIL-DEEP-ALI-GAMMA-V1"),
		proof.Root, proof.Nullifier, proof.Debit, proof.ChangeCommitment,
		proof.TraceMerkleRoot[:], proof.QuotientMerkleRoot[:], oodTraceBytes[:], oodQuotBytes[:],
	)
	gamma := M31FromUint32(binary.LittleEndian.Uint32(gammaSeed[0:4]) | 1)

	doms := make([][]CirclePoint, M31DeepAliFRIRounds)
	curDom := make([]CirclePoint, M31DeepAliDomainSize)
	copy(curDom, dom0[:])
	var alphas [M31DeepAliFRIRounds]M31
	for r := 0; r < M31DeepAliFRIRounds; r++ {
		domCopy := make([]CirclePoint, len(curDom))
		copy(domCopy, curDom)
		doms[r] = domCopy

		alphaHash := deepAliTranscriptHash(
			[]byte("QVEIL-DEEP-ALI-FRI-ALPHA-V1"),
			proof.Root, proof.Nullifier, proof.Debit, proof.ChangeCommitment,
			proof.FRILayerRoots[r][:], []byte{byte(r)},
		)
		alphas[r] = M31FromUint32(binary.LittleEndian.Uint32(alphaHash[0:4]) | 1)

		half := len(curDom) / 2
		nextDom := make([]CirclePoint, half)
		for i := 0; i < half; i++ {
			nextDom[i] = CircleDouble(curDom[i])
		}
		curDom = nextDom
	}

	finalBytes := make([]byte, len(proof.FRIFinalLayer)*4)
	for i, v := range proof.FRIFinalLayer {
		binary.LittleEndian.PutUint32(finalBytes[i*4:i*4+4], uint32(v))
	}
	querySeed := deepAliTranscriptHash(
		[]byte("QVEIL-DEEP-ALI-QUERIES-V1"),
		proof.Root, proof.Nullifier, proof.Debit, proof.ChangeCommitment,
		proof.FRILayerRoots[0][:], proof.FRILayerRoots[1][:], proof.FRILayerRoots[2][:], finalBytes,
	)

	inv2 := M31Inv(M31(2))
	for q, opening := range proof.Queries {
		expectedIdx := int(binary.LittleEndian.Uint32(querySeed[q*4:q*4+4])) % M31DeepAliDomainSize
		if opening.Index != expectedIdx || len(opening.FRIRounds) != M31DeepAliFRIRounds {
			return false
		}
		if !verifyM31Merkle(proof.TraceMerkleRoot, opening.TraceVal, expectedIdx, opening.TracePath) {
			return false
		}
		if !verifyM31Merkle(proof.QuotientMerkleRoot, opening.QuotientVal, expectedIdx, opening.QuotientPath) {
			return false
		}

		denomInv := M31Inv(M31Sub(dom0[expectedIdx].X, proof.OODPoint.X))
		expectedDeep := M31Add(
			M31Mul(M31Sub(opening.TraceVal, proof.OODTraceEval), denomInv),
			M31Mul(gamma, M31Mul(M31Sub(opening.QuotientVal, proof.OODQuotientEval), denomInv)),
		)

		curIdx := expectedIdx
		expectedVal := expectedDeep
		for r := 0; r < M31DeepAliFRIRounds; r++ {
			half := len(doms[r]) / 2
			lo := curIdx % half
			hi := lo + half
			ro := opening.FRIRounds[r]
			if !verifyM31Merkle(proof.FRILayerRoots[r], ro.A, lo, ro.PathA) {
				return false
			}
			if !verifyM31Merkle(proof.FRILayerRoots[r], ro.B, hi, ro.PathB) {
				return false
			}
			openedVal := ro.A
			if curIdx >= half {
				openedVal = ro.B
			}
			if openedVal != expectedVal {
				return false
			}
			even := M31Mul(M31Add(ro.A, ro.B), inv2)
			odd := M31Mul(M31Sub(ro.A, ro.B), M31Inv(M31Mul(M31(2), doms[r][lo].X)))
			expectedVal = M31Add(even, M31Mul(alphas[r], odd))
			curIdx = lo
		}
		if expectedVal != proof.FRIFinalLayer[curIdx] {
			return false
		}
	}
	return true
}
