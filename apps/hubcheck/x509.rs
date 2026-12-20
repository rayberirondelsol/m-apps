// SPDX-License-Identifier: MIT
//! The server's certificate chain (RFC 5280), checked as far as trusting it needs: each certificate signed by the
//! next, which has to be a CA, up to one signed by a root built in here, and the first one naming the host. Only
//! ecdsa-with-SHA384 over P-384 keys, as the hub's chain (Let's Encrypt's YE line) and its roots all are.
//!
//! ponytail: no dates are checked, as the unit has no clock; an expired or revoked certificate under a built-in root
//! passes. Add a time from the server (HTTP Date) or NTP if that ever matters.
use crate::p384;
use crate::sha2::Sha384;

pub type Error = &'static str;

struct Root {
    subject: &'static [u8],
    key: &'static [u8],
}

/// ISRG Root YE (Let's Encrypt's ECDSA line from 2026), ISRG Root X2 (which signs it), GTS Root R4 (Google's, which
/// Cloudflare also uses). Each its subject, as DER, and its P-384 key.
const ROOTS: [Root; 3] = [
    Root {
        subject: b"302e310b3009060355040613025553310d300b060355040a1304495352473110300e06035504031307526f6f74205945",
        key: b"043c12ffabe1adc56a71b068fb081d2377f09fdc7b0cd249398fe54ceb62d2f930b9137ced18448531f5ec4ed7c858d6b0f62120fb7fc333aac537766fee1924dcbd203d38632c05f54e736ac0d5c8648d12b54db73f2e4868798b35bcee3efb19",
    },
    Root {
        subject: b"304f310b300906035504061302555331293027060355040a1320496e7465726e65742053656375726974792052657365617263682047726f7570311530130603550403130c4953524720526f6f74205832",
        key: b"04cd9bd59f80830aec094af3164a3e5ccf77acde67050d1d07b6dc16fb5a8b14dbe27160c4ba459511898eea06dff72a161ca4b9c5c532e003e01e8218388bd745d80a6a6ee60077fb02517d22d80a6e9a5b77dff0fa41ec39dc75ca68070c1fea",
    },
    Root {
        subject: b"3047310b300906035504061302555331223020060355040a1319476f6f676c65205472757374205365727669636573204c4c43311430120603550403130b47545320526f6f74205234",
        key: b"04f37473a7688b60ae43b835c581307b4b499dfbc161cee6de46bd6bd5611835ae40dd73f78991305aeb3cee857ca240763ba9c6b847d82ae792916a73e9b172399f299fa298d35f5e5886650fa1846506d1dc8bc9c773c88c6a2fe5c4abd11d8a",
    },
];

fn nib(c: u8) -> u8 {
    if c <= b'9' { c - b'0' } else { c - b'a' + 10 }
}

fn hex_eq(raw: &[u8], hex: &[u8]) -> bool {
    raw.len() * 2 == hex.len() && raw.iter().enumerate().all(|(i, &b)| b == nib(hex[2 * i]) << 4 | nib(hex[2 * i + 1]))
}

fn unhex97(hex: &[u8]) -> [u8; 97] {
    core::array::from_fn(|i| nib(hex[2 * i]) << 4 | nib(hex[2 * i + 1]))
}

const ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const SAN: &[u8] = &[0x55, 0x1d, 0x11];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

const BAD: Error = "BAD CERTIFICATE";

/// One DER element: its tag, its contents, and all of it.
#[derive(Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub body: &'a [u8],
    pub all: &'a [u8],
}

/// The element at the start of b, and what follows it.
pub fn tlv(b: &[u8]) -> Result<(Tlv<'_>, &[u8]), Error> {
    if b.len() < 2 {
        return Err(BAD);
    }
    let mut len = usize::from(b[1]);
    let mut at = 2;
    if len & 0x80 != 0 {
        let n = len & 0x7f;
        if n == 0 || n > 3 || b.len() < 2 + n {
            return Err(BAD);
        }
        len = 0;
        for &x in &b[2..2 + n] {
            len = len << 8 | usize::from(x);
        }
        at += n;
    }
    if b.len() - at < len {
        return Err(BAD);
    }
    Ok((Tlv { tag: b[0], body: &b[at..at + len], all: &b[..at + len] }, &b[at + len..]))
}

fn expect(b: &[u8], tag: u8) -> Result<(Tlv<'_>, &[u8]), Error> {
    let (t, rest) = tlv(b)?;
    if t.tag != tag { Err(BAD) } else { Ok((t, rest)) }
}

pub struct Cert<'a> {
    tbs: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    pub key: &'a [u8],
    sig_alg: &'a [u8],
    sig: &'a [u8],
    ca: bool,
    san: &'a [u8],
}

fn oid_of(alg: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let (seq, _) = expect(alg, 0x30)?;
    let (oid, rest) = expect(seq.body, 0x06)?;
    Ok((oid.body, rest))
}

impl<'a> Cert<'a> {
    pub fn parse(der: &'a [u8]) -> Result<Cert<'a>, Error> {
        let (cert, _) = expect(der, 0x30)?;
        let (tbs, rest) = expect(cert.body, 0x30)?;
        let (sig_alg, rest) = expect(rest, 0x30)?;
        let (sig, _) = expect(rest, 0x03)?;
        let mut f = tbs.body;
        if f.first() == Some(&0xa0) {
            f = tlv(f)?.1;
        }
        let (_serial, f) = expect(f, 0x02)?;
        let (_alg, f) = expect(f, 0x30)?;
        let (issuer, f) = expect(f, 0x30)?;
        let (_validity, f) = expect(f, 0x30)?;
        let (subject, f) = expect(f, 0x30)?;
        let (spki, mut f) = expect(f, 0x30)?;
        let (key_alg, rest) = expect(spki.body, 0x30)?;
        let (key_oid, curve) = expect(key_alg.body, 0x06)?;
        let (curve, _) = expect(curve, 0x06)?;
        if key_oid.body != EC_PUBLIC_KEY || curve.body != SECP384R1 {
            return Err("NOT A P-384 KEY");
        }
        let (key, _) = expect(rest, 0x03)?;
        let key = key.body.get(1..).ok_or(BAD)?;
        let (sig_oid, _) = oid_of(sig_alg.all)?;
        let mut c = Cert { tbs: tbs.all, issuer: issuer.all, subject: subject.all, key, sig_alg: sig_oid, sig: sig.body, ca: false, san: &[] };
        while !f.is_empty() {
            let (t, rest) = tlv(f)?;
            f = rest;
            if t.tag != 0xa3 {
                continue;
            }
            let (exts, _) = expect(t.body, 0x30)?;
            let mut e = exts.body;
            while !e.is_empty() {
                let (ext, rest) = expect(e, 0x30)?;
                e = rest;
                let (oid, mut v) = expect(ext.body, 0x06)?;
                if v.first() == Some(&0x01) {
                    v = tlv(v)?.1; // critical
                }
                let (val, _) = expect(v, 0x04)?;
                if oid.body == SAN {
                    c.san = expect(val.body, 0x30)?.0.body;
                } else if oid.body == BASIC_CONSTRAINTS {
                    let (bc, _) = expect(val.body, 0x30)?;
                    if let Ok((ca, _)) = expect(bc.body, 0x01) {
                        c.ca = ca.body == [0xff];
                    }
                }
            }
        }
        Ok(c)
    }

    /// Whether `key` signed this certificate.
    fn signed_by(&self, key: &[u8]) -> bool {
        if self.sig_alg != ECDSA_SHA384 {
            return false;
        }
        match self.sig.split_first() {
            Some((0, sig)) => match signature(sig) {
                Some((r, s)) => p384::verify(key, &Sha384::digest(self.tbs), &r, &s),
                None => false,
            },
            _ => false,
        }
    }

    /// Whether one of the subjectAltName's DNS names is `host`, or a wildcard for one label of it.
    pub fn names(&self, host: &[u8]) -> bool {
        let mut s = self.san;
        while let Ok((t, rest)) = tlv(s) {
            s = rest;
            if t.tag != 0x82 {
                continue;
            }
            let n = t.body;
            if n.eq_ignore_ascii_case(host) {
                return true;
            }
            if n.starts_with(b"*.") {
                if let Some(dot) = host.iter().position(|&c| c == b'.') {
                    if host[dot..].eq_ignore_ascii_case(&n[1..]) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

/// An ECDSA signature as DER (SEQUENCE of r and s) to r and s as 48 bytes each.
pub fn signature(der: &[u8]) -> Option<([u8; 48], [u8; 48])> {
    let (seq, _) = expect(der, 0x30).ok()?;
    let (r, rest) = expect(seq.body, 0x02).ok()?;
    let (s, _) = expect(rest, 0x02).ok()?;
    Some((int48(r.body)?, int48(s.body)?))
}

fn int48(mut b: &[u8]) -> Option<[u8; 48]> {
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    if b.len() > 48 {
        return None;
    }
    let mut o = [0u8; 48];
    o[48 - b.len()..].copy_from_slice(b);
    Some(o)
}

/// Checks the chain as the server sent it, the host's certificate first: each signed by the next, a CA, until one is
/// signed by a built-in root. Gives the host certificate's key, for its CertificateVerify.
pub fn check_chain<'a>(certs: &[&'a [u8]], host: &[u8]) -> Result<&'a [u8], Error> {
    let leaf = Cert::parse(certs.first().ok_or(BAD)?)?;
    if !leaf.names(host) {
        return Err("CERTIFICATE NOT FOR HOST");
    }
    let mut cur = leaf;
    for i in 0..certs.len() {
        for root in &ROOTS {
            if hex_eq(cur.issuer, root.subject) && cur.signed_by(&unhex97(root.key)) {
                return Ok(Cert::parse(certs[0])?.key);
            }
        }
        let Some(next) = certs.get(i + 1) else { break };
        let next = Cert::parse(next)?;
        if !next.ca || next.subject != cur.issuer || !cur.signed_by(next.key) {
            return Err("CERTIFICATE CHAIN BROKEN");
        }
        cur = next;
    }
    Err("NO TRUSTED ROOT")
}
