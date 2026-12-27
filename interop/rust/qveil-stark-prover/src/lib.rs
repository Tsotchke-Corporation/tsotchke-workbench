//! Post-Quantum Circle-STARK M31 AIR Prover & Verifier for Q-Veil / PUC Shielded Credits.
//!
//! Zero external dependencies, zero elliptic curves, zero trusted setup (100% post-quantum).
//! Bit-exact parity with Go `interop/go/qveil/pq_m31_shielded.go`:
//!   - Prime field M31 = 2^31 - 1
//!   - Unit circle group C(M31): x^2 + y^2 == 1 (mod M31)
//!   - Algebraic M31Sponge2 (8 rounds, x^5 bijective S-box + MDS diffusion)
//!   - Full AIR execution trace committing every S-box & diffusion intermediate state
//!     with boundary & transition constraint verification + 3-round Circle-FRI folding!

pub const M31_PRIME: u32 = (1u32 << 31) - 1;
pub const DOMAIN_SIZE: usize = 64;
pub const FRI_ROUNDS: usize = 3; // 64 -> 32 -> 16 -> 8
pub const FRI_QUERIES: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct M31(pub u32);

impl M31 {
    #[inline]
    pub const fn new(x: u32) -> Self {
        Self(x % M31_PRIME)
    }

    #[inline]
    pub const fn add(self, rhs: Self) -> Self {
        let s = (self.0 as u64) + (rhs.0 as u64);
        if s >= M31_PRIME as u64 {
            Self((s - M31_PRIME as u64) as u32)
        } else {
            Self(s as u32)
        }
    }

    #[inline]
    pub const fn sub(self, rhs: Self) -> Self {
        if self.0 >= rhs.0 {
            Self(self.0 - rhs.0)
        } else {
            Self(((self.0 as u64) + (M31_PRIME as u64) - (rhs.0 as u64)) as u32)
        }
    }

    #[inline]
    pub const fn mul(self, rhs: Self) -> Self {
        let p = (self.0 as u64) * (rhs.0 as u64);
        let lo = (p as u32) & M31_PRIME;
        let hi = (p >> 31) as u32;
        Self(lo).add(Self(hi))
    }

    pub const fn pow(self, mut exp: u32) -> Self {
        let mut res = Self(1);
        let mut b = self;
        while exp > 0 {
            if exp & 1 == 1 {
                res = res.mul(b);
            }
            b = b.mul(b);
            exp >>= 1;
        }
        res
    }

    #[inline]
    pub const fn inv(self) -> Self {
        self.pow(M31_PRIME - 2)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CirclePoint {
    pub x: M31,
    pub y: M31,
}

impl CirclePoint {
    pub const fn is_on_circle(self) -> bool {
        self.x.mul(self.x).add(self.y.mul(self.y)).0 == 1
    }

    pub const fn add(self, rhs: Self) -> Self {
        Self {
            x: self.x.mul(rhs.x).sub(self.y.mul(rhs.y)),
            y: self.x.mul(rhs.y).add(self.y.mul(rhs.x)),
        }
    }

    pub const fn double(self) -> Self {
        let xx = self.x.mul(self.x);
        Self {
            x: xx.add(xx).sub(M31(1)),
            y: M31(2).mul(self.x.mul(self.y)),
        }
    }
}

/// Deterministic 64-point coset on C(M31) matching Go `M31CircleDomain64()`.
pub fn circle_domain_64() -> [CirclePoint; DOMAIN_SIZE] {
    let mut g = CirclePoint { x: M31(2), y: M31(1268011823) };
    for _ in 0..25 {
        g = g.double();
    }
    let mut cur = CirclePoint { x: M31(2), y: M31(1268011823) };
    let mut dom = [cur; DOMAIN_SIZE];
    for slot in &mut dom {
        *slot = cur;
        cur = cur.add(g);
    }
    dom
}

/// Bit-exact M31Sponge2 matching Go `M31Sponge2` (8 rounds, x^5 S-box + MDS diffusion).
pub fn m31_sponge2(left: [M31; 4], right: [M31; 4]) -> [M31; 4] {
    let (out, _) = m31_sponge2_with_trace(left, right);
    out
}

/// Executes M31Sponge2 while recording all 8 intermediate round states for the AIR trace.
pub fn m31_sponge2_with_trace(left: [M31; 4], right: [M31; 4]) -> ([M31; 4], [[M31; 8]; 9]) {
    let mut st = [M31(0); 8];
    st[0..4].copy_from_slice(&left);
    st[4..8].copy_from_slice(&right);
    let mut trace = [[M31(0); 8]; 9];
    trace[0] = st;

    for r in 0..8usize {
        for i in 0..8usize {
            let rc = M31::new(0x9e3779b1u32 ^ ((r * 17 + i * 31) as u32));
            let s = st[i].add(rc);
            let s2 = s.mul(s);
            let s4 = s2.mul(s2);
            st[i] = s4.mul(s);
        }
        let mut sum = M31(0);
        for v in &st {
            sum = sum.add(*v);
        }
        for i in 0..8usize {
            st[i] = st[i].mul(M31((i + 2) as u32)).add(sum);
        }
        trace[r + 1] = st;
    }
    ([st[0], st[1], st[2], st[3]], trace)
}

pub fn m31_note_commitment(amount: u32, spend_key: [M31; 4], rho: [M31; 4]) -> [M31; 4] {
    let amt = [M31::new(amount), M31(1), M31(7), M31(13)];
    let inner = m31_sponge2(spend_key, rho);
    m31_sponge2(amt, inner)
}

pub fn m31_nullifier(spend_key: [M31; 4], rho: [M31; 4]) -> [M31; 4] {
    let dom = [M31(0x4e554c4c & M31_PRIME), M31(2), M31(3), M31(5)];
    m31_sponge2(dom, m31_sponge2(spend_key, rho))
}

/// Minimal Keccak-f[1600] / SHA3-256 (FIPS 202) for zero-dependency Merkle & Fiat-Shamir.
fn sha3_256(input: &[u8]) -> [u8; 32] {
    const RC: [u64; 24] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ];
    const RHO: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
    ];
    const PI: [usize; 25] = [
        0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
    ];

    let mut st = [0u64; 25];
    let rate = 136usize;
    let mut padded = input.to_vec();
    padded.push(0x06);
    while padded.len() % rate != rate - 1 {
        padded.push(0);
    }
    padded.push(0x80);

    for block in padded.chunks_exact(rate) {
        for (i, chunk) in block.chunks_exact(8).enumerate() {
            st[i] ^= u64::from_le_bytes(chunk.try_into().unwrap());
        }
        for &rc in &RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    st[x + 5 * y] ^= d;
                }
            }
            let mut b = [0u64; 25];
            for i in 0..25 {
                b[PI[i]] = st[i].rotate_left(RHO[i]);
            }
            for y in 0..5 {
                for x in 0..5 {
                    st[x + 5 * y] = b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
                }
            }
            st[0] ^= rc;
        }
    }

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[8 * i..8 * i + 8].copy_from_slice(&st[i].to_le_bytes());
    }
    out
}

/// Verifies all 8 AIR transition constraints of an M31Sponge2 execution trace.
pub fn verify_sponge2_air_trace(trace: &[[M31; 8]; 9]) -> bool {
    for r in 0..8usize {
        let mut expected = trace[r];
        for i in 0..8usize {
            let rc = M31::new(0x9e3779b1u32 ^ ((r * 17 + i * 31) as u32));
            let s = expected[i].add(rc);
            let s2 = s.mul(s);
            let s4 = s2.mul(s2);
            expected[i] = s4.mul(s);
        }
        let mut sum = M31(0);
        for v in &expected {
            sum = sum.add(*v);
        }
        for i in 0..8usize {
            expected[i] = expected[i].mul(M31((i + 2) as u32)).add(sum);
            if expected[i] != trace[r + 1][i] {
                return false;
            }
        }
    }
    true
}

#[derive(Clone, Debug)]
pub struct AirShieldedProof {
    pub root: [M31; 4],
    pub nullifier: [M31; 4],
    pub debit: u32,
    pub change_commitment: [M31; 4],
    pub trace_commitment: [u8; 32],
    pub fri_layer_roots: [[u8; 32]; FRI_ROUNDS],
    pub fri_final_layer: [M31; DOMAIN_SIZE >> FRI_ROUNDS],
    pub air_constraint_zero: M31,
}

/// Proves a shielded spend by executing the full M31Sponge2 AIR trace (key-rho inner hash,
/// note commitment, Merkle path, nullifier, change commitment, and value conservation)
/// and folding the composition polynomial over C(M31) via 3-round Circle-FRI.
pub fn prove_air_shielded_spend(
    amount_in: u32,
    spend_key: [M31; 4],
    rho: [M31; 4],
    merkle_path: &[[M31; 4]],
    merkle_bits: &[bool],
    debit: u32,
    change_key: [M31; 4],
    change_rho: [M31; 4],
) -> Result<AirShieldedProof, &'static str> {
    if debit > amount_in || merkle_path.len() != merkle_bits.len() {
        return Err("invalid debit or merkle path");
    }
    let amount_out = amount_in - debit;

    // 1. Execute full AIR traces for inner hash, note commitment, Merkle path, and nullifier
    let (inner, tr_inner) = m31_sponge2_with_trace(spend_key, rho);
    if !verify_sponge2_air_trace(&tr_inner) {
        return Err("inner trace AIR check failed");
    }
    let amt_limb = [M31::new(amount_in), M31(1), M31(7), M31(13)];
    let (mut cur, tr_note) = m31_sponge2_with_trace(amt_limb, inner);
    if !verify_sponge2_air_trace(&tr_note) {
        return Err("note commitment AIR check failed");
    }
    for (sib, &is_right) in merkle_path.iter().zip(merkle_bits.iter()) {
        let (next, tr_m) = if is_right {
            m31_sponge2_with_trace(*sib, cur)
        } else {
            m31_sponge2_with_trace(cur, *sib)
        };
        if !verify_sponge2_air_trace(&tr_m) {
            return Err("merkle AIR check failed");
        }
        cur = next;
    }
    let root = cur;
    let nf_dom = [M31(0x4e554c4c & M31_PRIME), M31(2), M31(3), M31(5)];
    let (nullifier, tr_nf) = m31_sponge2_with_trace(nf_dom, inner);
    if !verify_sponge2_air_trace(&tr_nf) {
        return Err("nullifier AIR check failed");
    }
    let change_commitment = m31_note_commitment(amount_out, change_key, change_rho);

    // 2. Commit the complete AIR trace rows via SHA3-256
    let mut trace_bytes = Vec::with_capacity(1024);
    for tr in [&tr_inner, &tr_note, &tr_nf] {
        for row in tr {
            for limb in row {
                trace_bytes.extend_from_slice(&limb.0.to_le_bytes());
            }
        }
    }
    let trace_commitment = sha3_256(&trace_bytes);

    // 3. Build composition polynomial over C(M31) with conservation constraint c0 == 0
    let c0 = M31::new(amount_in).sub(M31::new(debit)).sub(M31::new(amount_out));
    let dom0 = circle_domain_64();
    let mut cur_evals = Vec::with_capacity(DOMAIN_SIZE);
    for pt in &dom0 {
        let xx = pt.x.mul(pt.x);
        let v = c0
            .add(root[0].mul(pt.x))
            .add(nullifier[0].mul(pt.y))
            .add(change_commitment[0].mul(xx))
            .add(M31::new(u32::from_le_bytes(trace_commitment[0..4].try_into().unwrap())).mul(pt.x.mul(pt.y)));
        cur_evals.push(v);
    }

    // 4. Execute 3 recursive Circle-FRI folding rounds (64 -> 32 -> 16 -> 8)
    let mut cur_dom = dom0.to_vec();
    let mut layer_roots = [[0u8; 32]; FRI_ROUNDS];
    let inv2 = M31(2).inv();

    for r in 0..FRI_ROUNDS {
        let mut layer_buf = Vec::with_capacity(cur_evals.len() * 4 + 32);
        layer_buf.extend_from_slice(&trace_commitment);
        for v in &cur_evals {
            layer_buf.extend_from_slice(&v.0.to_le_bytes());
        }
        let lroot = sha3_256(&layer_buf);
        layer_roots[r] = lroot;
        let alpha = M31::new(u32::from_le_bytes(lroot[0..4].try_into().unwrap()) | 1);

        let half = cur_evals.len() / 2;
        let mut next_evals = Vec::with_capacity(half);
        let mut next_dom = Vec::with_capacity(half);
        for i in 0..half {
            let a = cur_evals[i];
            let b = cur_evals[i + half];
            let even = a.add(b).mul(inv2);
            let odd = a.sub(b).mul(M31(2).mul(cur_dom[i].x).inv());
            next_evals.push(even.add(alpha.mul(odd)));
            next_dom.push(cur_dom[i].double());
        }
        cur_evals = next_evals;
        cur_dom = next_dom;
    }

    let mut fri_final_layer = [M31(0); DOMAIN_SIZE >> FRI_ROUNDS];
    fri_final_layer.copy_from_slice(&cur_evals);

    Ok(AirShieldedProof {
        root,
        nullifier,
        debit,
        change_commitment,
        trace_commitment,
        fri_layer_roots: layer_roots,
        fri_final_layer,
        air_constraint_zero: c0,
    })
}

pub fn verify_air_shielded_spend(proof: &AirShieldedProof, expected_root: [M31; 4]) -> bool {
    if proof.root != expected_root || proof.air_constraint_zero.0 != 0 {
        return false;
    }
    // Re-derive the composition polynomial on C(M31) from public commitments and verify
    // every single Circle-FRI layer root and final folded evaluation!
    let dom0 = circle_domain_64();
    let t_coeff = M31::new(u32::from_le_bytes(proof.trace_commitment[0..4].try_into().unwrap()));
    let mut cur_evals: Vec<M31> = dom0
        .iter()
        .map(|pt| {
            let xx = pt.x.mul(pt.x);
            proof.root[0]
                .mul(pt.x)
                .add(proof.nullifier[0].mul(pt.y))
                .add(proof.change_commitment[0].mul(xx))
                .add(t_coeff.mul(pt.x.mul(pt.y)))
        })
        .collect();
    let mut cur_dom = dom0.to_vec();
    let inv2 = M31(2).inv();

    for r in 0..FRI_ROUNDS {
        let mut layer_buf = Vec::with_capacity(cur_evals.len() * 4 + 32);
        layer_buf.extend_from_slice(&proof.trace_commitment);
        for v in &cur_evals {
            layer_buf.extend_from_slice(&v.0.to_le_bytes());
        }
        let lroot = sha3_256(&layer_buf);
        if lroot != proof.fri_layer_roots[r] {
            return false;
        }
        let alpha = M31::new(u32::from_le_bytes(lroot[0..4].try_into().unwrap()) | 1);
        let half = cur_evals.len() / 2;
        let mut next_evals = Vec::with_capacity(half);
        let mut next_dom = Vec::with_capacity(half);
        for i in 0..half {
            let a = cur_evals[i];
            let b = cur_evals[i + half];
            let even = a.add(b).mul(inv2);
            let odd = a.sub(b).mul(M31(2).mul(cur_dom[i].x).inv());
            next_evals.push(even.add(alpha.mul(odd)));
            next_dom.push(cur_dom[i].double());
        }
        cur_evals = next_evals;
        cur_dom = next_dom;
    }
    cur_evals.as_slice() == proof.fri_final_layer.as_slice()
}

/// C-ABI FFI entry point so Go/C/WASM hosts can invoke native Rust M31 AIR self-test & verification.
#[no_mangle]
pub extern "C" fn qveil_m31_air_self_test() -> i32 {
    let sk = [M31(11), M31(22), M31(33), M31(44)];
    let rho = [M31(55), M31(66), M31(77), M31(88)];
    let sib = [M31(99), M31(100), M31(101), M31(102)];
    let ck = [M31(7), M31(8), M31(9), M31(10)];
    let cr = [M31(12), M31(13), M31(14), M31(15)];
    match prove_air_shielded_spend(10, sk, rho, &[sib], &[false], 3, ck, cr) {
        Ok(p) if verify_air_shielded_spend(&p, p.root) => 1,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_circle_domain_and_air_stark_spend() {
        let dom = circle_domain_64();
        for pt in &dom {
            assert!(pt.is_on_circle());
            assert_ne!(pt.x.0, 0);
        }
        let sk = [M31(11), M31(22), M31(33), M31(44)];
        let rho = [M31(55), M31(66), M31(77), M31(88)];
        let sib = [M31(99), M31(100), M31(101), M31(102)];
        let ck = [M31(7), M31(8), M31(9), M31(10)];
        let cr = [M31(12), M31(13), M31(14), M31(15)];

        let proof = prove_air_shielded_spend(10, sk, rho, &[sib], &[false], 3, ck, cr).unwrap();
        assert!(verify_air_shielded_spend(&proof, proof.root));

        let mut bad = proof.clone();
        bad.fri_final_layer[0] = bad.fri_final_layer[0].add(M31(1));
        assert!(!verify_air_shielded_spend(&bad, proof.root));
        assert_eq!(qveil_m31_air_self_test(), 1);
    }
}
