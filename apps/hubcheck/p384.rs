// SPDX-License-Identifier: MIT
//! ECDSA verification on P-384 (FIPS 186-5, SEC 1): the curve of every key in the hub's certificate chain and of its
//! roots. Only public values pass through here, so it needn't run in constant time. Numbers are twelve 32-bit limbs,
//! least significant first, in Montgomery form for the field and the group order alike.

pub type N = [u32; 12];

/// a * b to 64 bits, out of line: an inlined 64-bit multiply among loads can corrupt a register on the AC79
/// (felucca-bsp docs/CPU.md), so every wide multiply in hubcheck's crypto comes through here.
#[inline(never)]
pub fn mul32(a: u32, b: u32) -> u64 {
    u64::from(a) * u64::from(b)
}

struct Modulus {
    m: N,
    /// -m^-1 mod 2^32
    inv: u32,
    /// 2^768 mod m
    r2: N,
}

const P: N = be_words([
    0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xfffffffe, 0xffffffff, 0x00000000,
    0x00000000, 0xffffffff,
]);
const ORDER: N = be_words([
    0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xc7634d81, 0xf4372ddf, 0x581a0db2, 0x48b0a77a,
    0xecec196a, 0xccc52973,
]);
const B: N = be_words([
    0xb3312fa7, 0xe23ee7e4, 0x988e056b, 0xe3f82d19, 0x181d9c6e, 0xfe814112, 0x0314088f, 0x5013875a, 0xc656398d, 0x8a2ed19d,
    0x2a85c8ed, 0xd3ec2aef,
]);
const GX: N = be_words([
    0xaa87ca22, 0xbe8b0537, 0x8eb1c71e, 0xf320ad74, 0x6e1d3b62, 0x8ba79b98, 0x59f741e0, 0x82542a38, 0x5502f25d, 0xbf55296c,
    0x3a545e38, 0x72760ab7,
]);
const GY: N = be_words([
    0x3617de4a, 0x96262c6f, 0x5d9e98bf, 0x9292dc29, 0xf8f41dbd, 0x289a147c, 0xe9da3113, 0xb5f0b8c0, 0x0a60b1ce, 0x1d7e819d,
    0x7a431d7c, 0x90ea0e5f,
]);

const fn be_words(w: [u32; 12]) -> N {
    let mut o = [0u32; 12];
    let mut i = 0;
    while i < 12 {
        o[i] = w[11 - i];
        i += 1;
    }
    o
}

pub fn from_be(b: &[u8]) -> N {
    let mut o = [0u32; 12];
    for i in 0..12 {
        let j = 48 - 4 * (i + 1);
        o[i] = u32::from_be_bytes([b[j], b[j + 1], b[j + 2], b[j + 3]]);
    }
    o
}

fn ge(a: &N, b: &N) -> bool {
    for i in (0..12).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn is_zero(a: &N) -> bool {
    a.iter().all(|&x| x == 0)
}

/// a - b, and the borrow out.
fn sub_raw(a: &N, b: &N) -> (N, bool) {
    let mut o = [0u32; 12];
    let mut borrow = 0u64;
    for i in 0..12 {
        let d = u64::from(a[i]).wrapping_sub(u64::from(b[i])).wrapping_sub(borrow);
        o[i] = d as u32;
        borrow = (d >> 63) & 1;
    }
    (o, borrow != 0)
}

fn add_raw(a: &N, b: &N) -> (N, bool) {
    let mut o = [0u32; 12];
    let mut c = 0u64;
    for i in 0..12 {
        let s = u64::from(a[i]) + u64::from(b[i]) + c;
        o[i] = s as u32;
        c = s >> 32;
    }
    (o, c != 0)
}

impl Modulus {
    fn new(m: N) -> Self {
        let mut x = 1u32;
        for _ in 0..5 {
            x = x.wrapping_mul(2u32.wrapping_sub(m[0].wrapping_mul(x)));
        }
        // 2^384 mod m is 2^384 - m (m is over 2^383), then doubled 384 times
        let mut r = sub_raw(&[0; 12], &m).0;
        let mut md = Modulus { m, inv: x.wrapping_neg(), r2: [0; 12] };
        for _ in 0..384 {
            r = md.add(&r, &r);
        }
        md.r2 = r;
        md
    }

    fn add(&self, a: &N, b: &N) -> N {
        let (s, c) = add_raw(a, b);
        if c || ge(&s, &self.m) { sub_raw(&s, &self.m).0 } else { s }
    }

    fn sub(&self, a: &N, b: &N) -> N {
        let (d, borrow) = sub_raw(a, b);
        if borrow { add_raw(&d, &self.m).0 } else { d }
    }

    fn mul(&self, a: &N, b: &N) -> N {
        let m = &self.m;
        let mut t = [0u32; 14];
        for i in 0..12 {
            let mut c = 0u64;
            for j in 0..12 {
                let s = u64::from(t[j]) + mul32(a[j], b[i]) + c;
                t[j] = s as u32;
                c = s >> 32;
            }
            let s = u64::from(t[12]) + c;
            t[12] = s as u32;
            t[13] = (s >> 32) as u32;
            let q = t[0].wrapping_mul(self.inv);
            let mut c = (u64::from(t[0]) + mul32(q, m[0])) >> 32;
            for j in 1..12 {
                let s = u64::from(t[j]) + mul32(q, m[j]) + c;
                t[j - 1] = s as u32;
                c = s >> 32;
            }
            let s = u64::from(t[12]) + c;
            t[11] = s as u32;
            t[12] = t[13] + (s >> 32) as u32;
            t[13] = 0;
        }
        let mut o = [0u32; 12];
        o.copy_from_slice(&t[..12]);
        if t[12] != 0 || ge(&o, m) { sub_raw(&o, m).0 } else { o }
    }

    fn to(&self, a: &N) -> N {
        self.mul(a, &self.r2)
    }

    fn from(&self, a: &N) -> N {
        let mut one = [0u32; 12];
        one[0] = 1;
        self.mul(a, &one)
    }

    /// a^(m-2), a's inverse for a prime m, in Montgomery form.
    fn inv(&self, a: &N) -> N {
        let mut two = [0u32; 12];
        two[0] = 2;
        let e = sub_raw(&self.m, &two).0;
        let mut r = self.to(&{
            let mut one = [0u32; 12];
            one[0] = 1;
            one
        });
        for i in (0..384).rev() {
            r = self.mul(&r, &r);
            if (e[i / 32] >> (i % 32)) & 1 != 0 {
                r = self.mul(&r, a);
            }
        }
        r
    }
}

/// A point in Jacobian coordinates, Montgomery form; z = 0 is the point at infinity.
#[derive(Clone, Copy)]
struct Pt {
    x: N,
    y: N,
    z: N,
}

struct Curve {
    f: Modulus,
    n: Modulus,
}

impl Curve {
    fn new() -> Self {
        Curve { f: Modulus::new(P), n: Modulus::new(ORDER) }
    }

    fn double(&self, p: &Pt) -> Pt {
        let f = &self.f;
        if is_zero(&p.z) || is_zero(&p.y) {
            return Pt { x: [0; 12], y: [0; 12], z: [0; 12] };
        }
        let delta = f.mul(&p.z, &p.z);
        let gamma = f.mul(&p.y, &p.y);
        let beta = f.mul(&p.x, &gamma);
        let t = f.mul(&f.sub(&p.x, &delta), &f.add(&p.x, &delta));
        let alpha = f.add(&f.add(&t, &t), &t);
        let b2 = f.add(&beta, &beta);
        let b4 = f.add(&b2, &b2);
        let b8 = f.add(&b4, &b4);
        let x3 = f.sub(&f.mul(&alpha, &alpha), &b8);
        let yz = f.add(&p.y, &p.z);
        let z3 = f.sub(&f.sub(&f.mul(&yz, &yz), &gamma), &delta);
        let g2 = f.mul(&gamma, &gamma);
        let g4 = f.add(&g2, &g2);
        let g8 = f.add(&g4, &g4);
        let g16 = f.add(&g8, &g8);
        let y3 = f.sub(&f.mul(&alpha, &f.sub(&b4, &x3)), &g16);
        Pt { x: x3, y: y3, z: z3 }
    }

    fn add(&self, p: &Pt, q: &Pt) -> Pt {
        let f = &self.f;
        if is_zero(&p.z) {
            return *q;
        }
        if is_zero(&q.z) {
            return *p;
        }
        let z1z1 = f.mul(&p.z, &p.z);
        let z2z2 = f.mul(&q.z, &q.z);
        let u1 = f.mul(&p.x, &z2z2);
        let u2 = f.mul(&q.x, &z1z1);
        let s1 = f.mul(&f.mul(&p.y, &q.z), &z2z2);
        let s2 = f.mul(&f.mul(&q.y, &p.z), &z1z1);
        let h = f.sub(&u2, &u1);
        let r = f.sub(&s2, &s1);
        if is_zero(&h) {
            return if is_zero(&r) { self.double(p) } else { Pt { x: [0; 12], y: [0; 12], z: [0; 12] } };
        }
        let hh = f.mul(&h, &h);
        let hhh = f.mul(&h, &hh);
        let v = f.mul(&u1, &hh);
        let x3 = f.sub(&f.sub(&f.mul(&r, &r), &hhh), &f.add(&v, &v));
        let y3 = f.sub(&f.mul(&r, &f.sub(&v, &x3)), &f.mul(&s1, &hhh));
        let z3 = f.mul(&f.mul(&p.z, &q.z), &h);
        Pt { x: x3, y: y3, z: z3 }
    }

    /// y^2 = x^3 - 3x + b, for x and y below p, given as plain numbers.
    fn on_curve(&self, x: &N, y: &N) -> bool {
        let f = &self.f;
        if ge(x, &f.m) || ge(y, &f.m) {
            return false;
        }
        let (xm, ym) = (f.to(x), f.to(y));
        let x3 = f.mul(&f.mul(&xm, &xm), &xm);
        let three_x = f.add(&f.add(&xm, &xm), &xm);
        let rhs = f.add(&f.sub(&x3, &three_x), &f.to(&B));
        f.mul(&ym, &ym) == rhs
    }
}

/// Checks an ECDSA signature (r, s, each 48 bytes big-endian) over the SHA-384 `hash` with the key `key` (the
/// uncompressed point, 0x04 then x and y).
pub fn verify(key: &[u8], hash: &[u8; 48], r: &[u8; 48], s: &[u8; 48]) -> bool {
    if key.len() != 97 || key[0] != 4 {
        return false;
    }
    let c = Curve::new();
    let (qx, qy) = (from_be(&key[1..49]), from_be(&key[49..97]));
    if !c.on_curve(&qx, &qy) {
        return false;
    }
    let (r, s) = (from_be(r), from_be(s));
    if is_zero(&r) || is_zero(&s) || ge(&r, &ORDER) || ge(&s, &ORDER) {
        return false;
    }
    let mut e = from_be(hash);
    if ge(&e, &ORDER) {
        e = sub_raw(&e, &ORDER).0;
    }
    let n = &c.n;
    let w = n.inv(&n.to(&s));
    let u1 = n.from(&n.mul(&n.to(&e), &w));
    let u2 = n.from(&n.mul(&n.to(&r), &w));
    let f = &c.f;
    let mut one = [0u32; 12];
    one[0] = 1;
    let g = Pt { x: f.to(&GX), y: f.to(&GY), z: f.to(&one) };
    let q = Pt { x: f.to(&qx), y: f.to(&qy), z: g.z };
    let gq = c.add(&g, &q);
    let mut acc = Pt { x: [0; 12], y: [0; 12], z: [0; 12] };
    for i in (0..384).rev() {
        #[cfg(target_arch = "pi32v2")]
        if i % 32 == 0 {
            kit::app::feed(); // seconds of work on the unit
        }
        acc = c.double(&acc);
        let b1 = (u1[i / 32] >> (i % 32)) & 1 != 0;
        let b2 = (u2[i / 32] >> (i % 32)) & 1 != 0;
        acc = match (b1, b2) {
            (true, true) => c.add(&acc, &gq),
            (true, false) => c.add(&acc, &g),
            (false, true) => c.add(&acc, &q),
            (false, false) => acc,
        };
    }
    if is_zero(&acc.z) {
        return false;
    }
    let zi = f.inv(&acc.z);
    let mut x = f.from(&f.mul(&acc.x, &f.mul(&zi, &zi)));
    if ge(&x, &ORDER) {
        x = sub_raw(&x, &ORDER).0;
    }
    x == r
}
