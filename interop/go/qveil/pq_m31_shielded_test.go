package qveil

import (
	"testing"
)

func TestWave48M31CircleGroupAndShieldedSpendProof(t *testing.T) {
	// 1. Verify M31 field arithmetic & multiplicative inverse
	a := M31FromUint32(123456789)
	inv := M31Inv(a)
	if M31Mul(a, inv) != M31(1) {
		t.Fatalf("M31 inverse failed: %d * %d != 1", a, inv)
	}

	// 2. Verify Circle group C(M31): x^2 + y^2 == 1 (mod 2^31 - 1) closure under Add & Double
	// Stereographic point from t=3: x = (1 - t^2)/(1 + t^2), y = 2t/(1 + t^2)
	tVal := M31(3)
	t2 := M31Mul(tVal, tVal)
	denomInv := M31Inv(M31Add(M31(1), t2))
	gen := CirclePoint{
		X: M31Mul(M31Sub(M31(1), t2), denomInv),
		Y: M31Mul(M31Mul(M31(2), tVal), denomInv),
	}
	if !gen.IsOnCircle() {
		t.Fatalf("generator not on M31 circle: %+v", gen)
	}
	p2 := CircleDouble(gen)
	p3 := CircleAdd(p2, gen)
	if !p2.IsOnCircle() || !p3.IsOnCircle() {
		t.Fatalf("circle group law left unit circle: p2=%+v p3=%+v", p2, p3)
	}

	// 3. Verify M31 shielded credit spend proof (0 plaintext witness exposed)
	sk := [4]M31{11, 22, 33, 44}
	rho := [4]M31{55, 66, 77, 88}
	chSk := [4]M31{99, 101, 103, 107}
	chRho := [4]M31{109, 113, 127, 131}
	sibling := [4]M31{7, 8, 9, 10}

	proof, err := ProveM31ShieldedSpend(1_000_000, sk, rho, [][4]M31{sibling}, []bool{false}, 400_000, chSk, chRho)
	if err != nil {
		t.Fatalf("ProveM31ShieldedSpend: %v", err)
	}
	if !VerifyM31ShieldedSpend(proof, proof.Root) {
		t.Fatalf("valid M31 shielded spend proof rejected!")
	}
	// Forged debit MUST fail verification!
	forged := *proof
	forged.Debit = 100_000
	if VerifyM31ShieldedSpend(&forged, proof.Root) {
		t.Fatalf("CRITICAL: forged debit accepted by M31 verifier!")
	}
}
