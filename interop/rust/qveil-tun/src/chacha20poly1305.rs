//! Pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD + 64-packet sliding-window replay filter.
//! Zero external crate dependencies, constant-time tag comparison, zero heap allocations.

/// RFC 8439 quarter round.
#[inline(always)]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

pub(crate) fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
    }
    state[12] = counter;
    state[13] = u32::from_le_bytes(nonce[0..4].try_into().unwrap());
    state[14] = u32::from_le_bytes(nonce[4..8].try_into().unwrap());
    state[15] = u32::from_le_bytes(nonce[8..12].try_into().unwrap());

    let mut w = state;
    for _ in 0..10 {
        qr(&mut w, 0, 4, 8, 12);
        qr(&mut w, 1, 5, 9, 13);
        qr(&mut w, 2, 6, 10, 14);
        qr(&mut w, 3, 7, 11, 15);
        qr(&mut w, 0, 5, 10, 15);
        qr(&mut w, 1, 6, 11, 12);
        qr(&mut w, 2, 7, 8, 13);
        qr(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = w[i].wrapping_add(state[i]).to_le_bytes();
        out[4 * i..4 * i + 4].copy_from_slice(&v);
    }
    out
}

fn chacha20_xor(key: &[u8; 32], mut counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut off = 0;
    while off < data.len() {
        let block = chacha20_block(key, counter, nonce);
        counter = counter.wrapping_add(1);
        let n = (data.len() - off).min(64);
        for i in 0..n {
            data[off + i] ^= block[i];
        }
        off += n;
    }
}

/// RFC 8439 Poly1305 authenticator using 26-bit limbs (no overflow, constant-time).
struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    h: [u32; 5],
}

impl Poly1305 {
    fn new(otk: &[u8; 32]) -> Self {
        let t0 = u32::from_le_bytes(otk[0..4].try_into().unwrap());
        let t1 = u32::from_le_bytes(otk[4..8].try_into().unwrap());
        let t2 = u32::from_le_bytes(otk[8..12].try_into().unwrap());
        let t3 = u32::from_le_bytes(otk[12..16].try_into().unwrap());
        let r = [
            t0 & 0x03ff_ffff,
            ((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03,
            ((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff,
            ((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff,
            (t3 >> 8) & 0x000f_ffff,
        ];
        let s = [
            u32::from_le_bytes(otk[16..20].try_into().unwrap()),
            u32::from_le_bytes(otk[20..24].try_into().unwrap()),
            u32::from_le_bytes(otk[24..28].try_into().unwrap()),
            u32::from_le_bytes(otk[28..32].try_into().unwrap()),
        ];
        Self { r, s, h: [0; 5] }
    }

    fn update_block(&mut self, block: &[u8], full: bool) {
        let mut buf = [0u8; 17];
        buf[..block.len()].copy_from_slice(block);
        if full {
            buf[16] = 1;
        } else {
            buf[block.len()] = 1;
        }
        let t0 = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let t1 = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        let t2 = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        let t3 = u32::from_le_bytes(buf[12..16].try_into().unwrap());
        let hibit = (buf[16] as u32) << 24;

        let mut h0 = self.h[0] + (t0 & 0x03ff_ffff);
        let mut h1 = self.h[1] + (((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff);
        let mut h2 = self.h[2] + (((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff);
        let mut h3 = self.h[3] + (((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff);
        let mut h4 = self.h[4] + ((t3 >> 8) | hibit);

        let r0 = self.r[0] as u64;
        let r1 = self.r[1] as u64;
        let r2 = self.r[2] as u64;
        let r3 = self.r[3] as u64;
        let r4 = self.r[4] as u64;
        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let d0 = (h0 as u64) * r0 + (h1 as u64) * s4 + (h2 as u64) * s3 + (h3 as u64) * s2 + (h4 as u64) * s1;
        let mut d1 = (h0 as u64) * r1 + (h1 as u64) * r0 + (h2 as u64) * s4 + (h3 as u64) * s3 + (h4 as u64) * s2;
        let mut d2 = (h0 as u64) * r2 + (h1 as u64) * r1 + (h2 as u64) * r0 + (h3 as u64) * s4 + (h4 as u64) * s3;
        let mut d3 = (h0 as u64) * r3 + (h1 as u64) * r2 + (h2 as u64) * r1 + (h3 as u64) * r0 + (h4 as u64) * s4;
        let mut d4 = (h0 as u64) * r4 + (h1 as u64) * r3 + (h2 as u64) * r2 + (h3 as u64) * r1 + (h4 as u64) * r0;

        let mut c = (d0 >> 26) as u32;
        h0 = (d0 as u32) & 0x03ff_ffff;
        d1 += c as u64;
        c = (d1 >> 26) as u32;
        h1 = (d1 as u32) & 0x03ff_ffff;
        d2 += c as u64;
        c = (d2 >> 26) as u32;
        h2 = (d2 as u32) & 0x03ff_ffff;
        d3 += c as u64;
        c = (d3 >> 26) as u32;
        h3 = (d3 as u32) & 0x03ff_ffff;
        d4 += c as u64;
        c = (d4 >> 26) as u32;
        h4 = (d4 as u32) & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        self.h = [h0, h1, h2, h3, h4];
    }

    fn update(&mut self, data: &[u8]) {
        for chunk in data.chunks(16) {
            self.update_block(chunk, chunk.len() == 16);
        }
    }

    fn update_padded(&mut self, data: &[u8]) {
        for chunk in data.chunks(16) {
            if chunk.len() == 16 {
                self.update_block(chunk, true);
            } else {
                let mut padded = [0u8; 16];
                padded[..chunk.len()].copy_from_slice(chunk);
                self.update_block(&padded, true);
            }
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        let mut c = self.h[1] >> 26;
        self.h[1] &= 0x03ff_ffff;
        self.h[2] += c;
        c = self.h[2] >> 26;
        self.h[2] &= 0x03ff_ffff;
        self.h[3] += c;
        c = self.h[3] >> 26;
        self.h[3] &= 0x03ff_ffff;
        self.h[4] += c;
        c = self.h[4] >> 26;
        self.h[4] &= 0x03ff_ffff;
        self.h[0] += c * 5;
        c = self.h[0] >> 26;
        self.h[0] &= 0x03ff_ffff;
        self.h[1] += c;

        let mut g0 = self.h[0].wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = self.h[1].wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = self.h[2].wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = self.h[3].wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = self.h[4].wrapping_add(c).wrapping_sub(1 << 26);

        let mut mask = (g4 >> 31).wrapping_sub(1);
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        let g4_m = g4 & mask;
        mask = !mask;
        let h0 = (self.h[0] & mask) | g0;
        let h1 = (self.h[1] & mask) | g1;
        let h2 = (self.h[2] & mask) | g2;
        let h3 = (self.h[3] & mask) | g3;
        let h4 = (self.h[4] & mask) | g4_m;

        let f0 = ((h0) | (h1 << 26)) as u64 + self.s[0] as u64;
        let f1 = ((h1 >> 6) | (h2 << 20)) as u64 + self.s[1] as u64 + (f0 >> 32);
        let f2 = ((h2 >> 12) | (h3 << 14)) as u64 + self.s[2] as u64 + (f1 >> 32);
        let f3 = ((h3 >> 18) | (h4 << 8)) as u64 + self.s[3] as u64 + (f2 >> 32);

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
        tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
        tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
        tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
        tag
    }
}

fn poly1305_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let block0 = chacha20_block(key, 0, nonce);
    let otk: [u8; 32] = block0[..32].try_into().unwrap();
    let mut mac = Poly1305::new(&otk);
    if !aad.is_empty() {
        mac.update_padded(aad);
    }
    if !ct.is_empty() {
        mac.update_padded(ct);
    }
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    mac.update(&lens);
    mac.finalize()
}

/// Seal plaintext into `out` (appends ciphertext || 16-byte Poly1305 tag).
pub fn seal_in_place(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], buf: &mut Vec<u8>) {
    chacha20_xor(key, 1, nonce, buf.as_mut_slice());
    let tag = poly1305_aead_tag(key, nonce, aad, buf.as_slice());
    buf.extend_from_slice(&tag);
}

/// Open `ct || tag` in place, returning `true` iff Poly1305 tag matches in constant time.
pub fn open_in_place(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], buf: &mut Vec<u8>) -> bool {
    if buf.len() < 16 {
        return false;
    }
    let ct_len = buf.len() - 16;
    let expected = poly1305_aead_tag(key, nonce, aad, &buf[..ct_len]);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected[i] ^ buf[ct_len + i];
    }
    if diff != 0 {
        return false;
    }
    buf.truncate(ct_len);
    chacha20_xor(key, 1, nonce, buf.as_mut_slice());
    true
}

/// 64-packet sliding-window anti-replay filter (RFC 6479 / WireGuard style).
#[derive(Default)]
pub struct ReplayWindow {
    max_seq: u64,
    bitmap: u64,
}

impl ReplayWindow {
    pub fn check_and_mark(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.max_seq = seq;
            return true;
        }
        let delta = self.max_seq - seq;
        if delta >= 64 {
            return false;
        }
        let bit = 1u64 << delta;
        if (self.bitmap & bit) != 0 {
            return false;
        }
        self.bitmap |= bit;
        true
    }
}
