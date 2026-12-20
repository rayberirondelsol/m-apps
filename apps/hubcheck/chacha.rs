// SPDX-License-Identifier: MIT
//! ChaCha20-Poly1305 (RFC 8439), TLS 1.3's TLS_CHACHA20_POLY1305_SHA256: in software, with no AES unit to lean on,
//! the cheapest of its ciphers. Poly1305 in 26-bit limbs, as poly1305-donna's 32-bit version has it.

use crate::p384::mul32;

fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

pub fn block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        init[4 + i] = le32(&key[4 * i..]);
    }
    init[12] = counter;
    for i in 0..3 {
        init[13 + i] = le32(&nonce[4 * i..]);
    }
    let mut s = init;
    for _ in 0..10 {
        quarter(&mut s, 0, 4, 8, 12);
        quarter(&mut s, 1, 5, 9, 13);
        quarter(&mut s, 2, 6, 10, 14);
        quarter(&mut s, 3, 7, 11, 15);
        quarter(&mut s, 0, 5, 10, 15);
        quarter(&mut s, 1, 6, 11, 12);
        quarter(&mut s, 2, 7, 8, 13);
        quarter(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&s[i].wrapping_add(init[i]).to_le_bytes());
    }
    out
}

/// XORs the key stream from block `counter` on into data.
pub fn xor(key: &[u8; 32], mut counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    for chunk in data.chunks_mut(64) {
        let ks = block(key, counter, nonce);
        for (d, k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= k;
        }
        counter = counter.wrapping_add(1);
    }
}

pub struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    h: [u32; 5],
    buf: [u8; 16],
    n: usize,
}

const M26: u32 = 0x3ff_ffff;

impl Poly1305 {
    pub fn new(key: &[u8; 32]) -> Self {
        Poly1305 {
            r: [
                le32(&key[0..]) & 0x3ff_ffff,
                (le32(&key[3..]) >> 2) & 0x3ff_ff03,
                (le32(&key[6..]) >> 4) & 0x3ff_c0ff,
                (le32(&key[9..]) >> 6) & 0x3f0_3fff,
                (le32(&key[12..]) >> 8) & 0x00f_ffff,
            ],
            s: [le32(&key[16..]), le32(&key[20..]), le32(&key[24..]), le32(&key[28..])],
            h: [0; 5],
            buf: [0; 16],
            n: 0,
        }
    }

    fn block(&mut self, m: &[u8; 16], hibit: u32) {
        let [r0, r1, r2, r3, r4] = self.r;
        let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
        let mm = mul32;
        let h = &mut self.h;
        h[0] += le32(&m[0..]) & M26;
        h[1] += (le32(&m[3..]) >> 2) & M26;
        h[2] += (le32(&m[6..]) >> 4) & M26;
        h[3] += (le32(&m[9..]) >> 6) & M26;
        h[4] += (le32(&m[12..]) >> 8) | hibit;
        let [h0, h1, h2, h3, h4] = *h;
        let d0 = mm(h0, r0) + mm(h1, s4) + mm(h2, s3) + mm(h3, s2) + mm(h4, s1);
        let mut d1 = mm(h0, r1) + mm(h1, r0) + mm(h2, s4) + mm(h3, s3) + mm(h4, s2);
        let mut d2 = mm(h0, r2) + mm(h1, r1) + mm(h2, r0) + mm(h3, s4) + mm(h4, s3);
        let mut d3 = mm(h0, r3) + mm(h1, r2) + mm(h2, r1) + mm(h3, r0) + mm(h4, s4);
        let mut d4 = mm(h0, r4) + mm(h1, r3) + mm(h2, r2) + mm(h3, r1) + mm(h4, r0);
        let mut c = d0 >> 26;
        h[0] = d0 as u32 & M26;
        d1 += c;
        c = d1 >> 26;
        h[1] = d1 as u32 & M26;
        d2 += c;
        c = d2 >> 26;
        h[2] = d2 as u32 & M26;
        d3 += c;
        c = d3 >> 26;
        h[3] = d3 as u32 & M26;
        d4 += c;
        c = d4 >> 26;
        h[4] = d4 as u32 & M26;
        h[0] += c as u32 * 5;
        let c = h[0] >> 26;
        h[0] &= M26;
        h[1] += c;
    }

    pub fn update(&mut self, mut d: &[u8]) {
        while !d.is_empty() {
            let k = (16 - self.n).min(d.len());
            self.buf[self.n..self.n + k].copy_from_slice(&d[..k]);
            self.n += k;
            d = &d[k..];
            if self.n == 16 {
                let b = self.buf;
                self.block(&b, 1 << 24);
                self.n = 0;
            }
        }
    }

    /// Zeros up to the next 16 bytes, as the AEAD pads each part.
    pub fn pad(&mut self) {
        if self.n != 0 {
            self.buf[self.n..].fill(0);
            let b = self.buf;
            self.block(&b, 1 << 24);
            self.n = 0;
        }
    }

    pub fn finish(mut self) -> [u8; 16] {
        if self.n != 0 {
            self.buf[self.n] = 1;
            self.buf[self.n + 1..].fill(0);
            let b = self.buf;
            self.block(&b, 0);
        }
        let h = &mut self.h;
        let mut c = h[1] >> 26;
        h[1] &= M26;
        h[2] += c;
        c = h[2] >> 26;
        h[2] &= M26;
        h[3] += c;
        c = h[3] >> 26;
        h[3] &= M26;
        h[4] += c;
        c = h[4] >> 26;
        h[4] &= M26;
        h[0] += c * 5;
        c = h[0] >> 26;
        h[0] &= M26;
        h[1] += c;
        // h - p, kept if it didn't go below 0
        let mut g = [0u32; 5];
        g[0] = h[0] + 5;
        c = g[0] >> 26;
        g[0] &= M26;
        for i in 1..4 {
            g[i] = h[i] + c;
            c = g[i] >> 26;
            g[i] &= M26;
        }
        g[4] = (h[4] + c).wrapping_sub(1 << 26);
        let keep_g = (g[4] >> 31).wrapping_sub(1);
        for i in 0..5 {
            h[i] = (h[i] & !keep_g) | (g[i] & keep_g);
        }
        let w = [
            h[0] | (h[1] << 26),
            (h[1] >> 6) | (h[2] << 20),
            (h[2] >> 12) | (h[3] << 14),
            (h[3] >> 18) | (h[4] << 8),
        ];
        let mut out = [0u8; 16];
        let mut f = 0u64;
        for i in 0..4 {
            f = u64::from(w[i]) + u64::from(self.s[i]) + (f >> 32);
            out[4 * i..4 * i + 4].copy_from_slice(&(f as u32).to_le_bytes());
        }
        out
    }
}

fn mac(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let b0 = block(key, 0, nonce);
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&b0[..32]);
    let mut p = Poly1305::new(&pk);
    p.update(aad);
    p.pad();
    p.update(ct);
    p.pad();
    p.update(&(aad.len() as u64).to_le_bytes());
    p.update(&(ct.len() as u64).to_le_bytes());
    p.finish()
}

pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    xor(key, 1, nonce, data);
    mac(key, nonce, aad, data)
}

/// Checks the tag first, and only then decrypts.
pub fn open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8]) -> bool {
    let t = mac(key, nonce, aad, data);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= t[i] ^ tag[i];
    }
    if diff != 0 {
        return false;
    }
    xor(key, 1, nonce, data);
    true
}
