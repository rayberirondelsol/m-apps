// SPDX-License-Identifier: MIT
//! A TLS 1.3 client (RFC 8446), only as much as reading a file from one HTTPS server takes: one cipher suite
//! (TLS_CHACHA20_POLY1305_SHA256), one group (X25519), one signature scheme (ecdsa_secp384r1_sha384), the server's
//! chain checked against the roots in x509.rs, no resumption, no client certificate, no HelloRetryRequest. A server
//! that wants anything else gets the handshake ended. The connection is the caller's ([`Io`]), sent to and read from
//! as the handshake goes.
use crate::chacha;
use crate::sha2::{Sha256, Sha384, expand_label, hkdf_extract, hmac};
use crate::x25519;
use crate::x509::{self, Error};

pub trait Io {
    /// Sends all of d; false when the connection's gone.
    fn send(&mut self, d: &[u8]) -> bool;
    /// Reads at least a byte into buf, waiting for it; 0 when the connection's closed or quiet too long.
    fn recv(&mut self, buf: &mut [u8]) -> usize;
    fn random(&mut self, out: &mut [u8]);
}

const MAX_RECORD: usize = 16384 + 256;
const MAX_HANDSHAKE: usize = 8192;
const MOST_CERTS: usize = 6;
const WRITE_MOST: usize = 1024;

const HANDSHAKE: u8 = 22;
const APP_DATA: u8 = 23;
const ALERT: u8 = 21;
const CHANGE_CIPHER_SPEC: u8 = 20;

const LOST: Error = "CONNECTION LOST";
const PROTOCOL: Error = "TLS PROTOCOL ERROR";

const HRR: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16,
    0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Clone, Copy, Default)]
struct Keys {
    key: [u8; 32],
    iv: [u8; 12],
    seq: u64,
}

impl Keys {
    fn from(secret: &[u8; 32]) -> Keys {
        let mut k = Keys::default();
        expand_label(secret, b"key", &[], &mut k.key);
        expand_label(secret, b"iv", &[], &mut k.iv);
        k
    }

    fn nonce(&mut self) -> [u8; 12] {
        let mut n = self.iv;
        for (a, b) in n[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *a ^= b;
        }
        self.seq += 1;
        n
    }
}

pub struct Tls {
    rx: [u8; 5 + MAX_RECORD],
    /// rx holds raw bytes up to `filled`; the record being read ends at `rec_end`, and its plaintext not yet taken is
    /// `pos..pt_end`.
    filled: usize,
    rec_end: usize,
    pos: usize,
    pt_end: usize,
    hs: [u8; MAX_HANDSHAKE],
    hs_len: usize,
    tx: [u8; 5 + WRITE_MOST + 1 + 16],
    rd: Option<Keys>,
    wr: Option<Keys>,
    closed: bool,
}

/// What the handshake has got to.
struct Hs {
    transcript: Sha256,
    secret: [u8; 32],
    c_hs: [u8; 32],
    s_hs: [u8; 32],
    key: [u8; 97],
    step: u8,
}

const STEP_HELLO: u8 = 0;
const STEP_EXTENSIONS: u8 = 1;
const STEP_CERTIFICATE: u8 = 2;
const STEP_VERIFY: u8 = 3;
const STEP_FINISHED: u8 = 4;
const STEP_DONE: u8 = 5;

fn u16be(b: &[u8]) -> usize {
    usize::from(b[0]) << 8 | usize::from(b[1])
}

fn u24be(b: &[u8]) -> usize {
    usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2])
}

/// The first n bytes of b, and the rest, or a protocol error if b is shorter.
fn take(b: &[u8], n: usize) -> Result<(&[u8], &[u8]), Error> {
    if b.len() < n { Err(PROTOCOL) } else { Ok(b.split_at(n)) }
}

impl Tls {
    pub const fn new() -> Tls {
        Tls {
            rx: [0; 5 + MAX_RECORD],
            filled: 0,
            rec_end: 0,
            pos: 0,
            pt_end: 0,
            hs: [0; MAX_HANDSHAKE],
            hs_len: 0,
            tx: [0; 5 + WRITE_MOST + 1 + 16],
            rd: None,
            wr: None,
            closed: false,
        }
    }

    fn fill(&mut self, io: &mut dyn Io, want: usize) -> Result<(), Error> {
        while self.filled < want {
            let n = io.recv(&mut self.rx[self.filled..]);
            if n == 0 {
                return Err(LOST);
            }
            self.filled += n;
        }
        Ok(())
    }

    /// The next record, decrypted in place: its content type, with its plaintext at pos..pt_end.
    fn record(&mut self, io: &mut dyn Io) -> Result<u8, Error> {
        if self.rec_end != 0 {
            self.rx.copy_within(self.rec_end..self.filled, 0);
            self.filled -= self.rec_end;
            self.rec_end = 0;
        }
        self.fill(io, 5)?;
        let len = u16be(&self.rx[3..5]);
        if len > MAX_RECORD {
            return Err(PROTOCOL);
        }
        self.fill(io, 5 + len)?;
        self.rec_end = 5 + len;
        let mut ty = self.rx[0];
        self.pos = 5;
        self.pt_end = 5 + len;
        if ty == CHANGE_CIPHER_SPEC {
            return Ok(ty);
        }
        if let Some(k) = self.rd.as_mut() {
            if ty != APP_DATA || len < 17 {
                return Err(PROTOCOL);
            }
            let mut header = [0u8; 5];
            header.copy_from_slice(&self.rx[..5]);
            let nonce = k.nonce();
            let (body, tag) = self.rx[5..5 + len].split_at_mut(len - 16);
            if !chacha::open(&k.key, &nonce, &header, body, tag) {
                return Err("TLS RECORD FORGED");
            }
            let mut end = 5 + len - 16;
            while end > 5 && self.rx[end - 1] == 0 {
                end -= 1;
            }
            if end == 5 {
                return Err(PROTOCOL);
            }
            ty = self.rx[end - 1];
            self.pt_end = end - 1;
        }
        Ok(ty)
    }

    fn send_record(&mut self, io: &mut dyn Io, ty: u8, data: &[u8]) -> Result<(), Error> {
        let n = data.len();
        let total = match self.wr {
            Some(_) => n + 1 + 16,
            None => n,
        };
        self.tx[0] = if self.wr.is_some() { APP_DATA } else { ty };
        self.tx[1..3].copy_from_slice(&[3, if self.wr.is_some() { 3 } else { 1 }]);
        self.tx[3..5].copy_from_slice(&(total as u16).to_be_bytes());
        self.tx[5..5 + n].copy_from_slice(data);
        if let Some(k) = self.wr.as_mut() {
            self.tx[5 + n] = ty;
            let mut header = [0u8; 5];
            header.copy_from_slice(&self.tx[..5]);
            let nonce = k.nonce();
            let tag = chacha::seal(&k.key, &nonce, &header, &mut self.tx[5..5 + n + 1]);
            self.tx[5 + n + 1..5 + total].copy_from_slice(&tag);
        }
        if io.send(&self.tx[..5 + total]) { Ok(()) } else { Err(LOST) }
    }

    /// The handshake, on a connection just made to `host`.
    pub fn connect(&mut self, io: &mut dyn Io, host: &[u8]) -> Result<(), Error> {
        (self.filled, self.rec_end, self.pos, self.pt_end, self.hs_len) = (0, 0, 0, 0, 0);
        (self.rd, self.wr, self.closed) = (None, None, false);
        let mut random = [0u8; 32];
        let mut secret = [0u8; 32];
        io.random(&mut random);
        io.random(&mut secret);
        let public = x25519::public(&secret);

        let mut ch = [0u8; 512];
        let mut n = 4;
        let mut put = |b: &[u8]| {
            ch[n..n + b.len()].copy_from_slice(b);
            n += b.len();
        };
        put(&[3, 3]);
        put(&random);
        put(&[0, 0, 2, 0x13, 0x03, 1, 0]);
        let ext_len = 9 + host.len() + 8 + 8 + 7 + 42;
        put(&(ext_len as u16).to_be_bytes());
        put(&[0, 0]);
        put(&((host.len() + 5) as u16).to_be_bytes());
        put(&((host.len() + 3) as u16).to_be_bytes());
        put(&[0]);
        put(&(host.len() as u16).to_be_bytes());
        put(host);
        put(&[0, 0x0a, 0, 4, 0, 2, 0, 0x1d]);
        put(&[0, 0x0d, 0, 4, 0, 2, 5, 3]);
        put(&[0, 0x2b, 0, 3, 2, 3, 4]);
        put(&[0, 0x33, 0, 0x26, 0, 0x24, 0, 0x1d, 0, 0x20]);
        put(&public);
        ch[0] = 1;
        ch[1..4].copy_from_slice(&((n - 4) as u32).to_be_bytes()[1..]);
        let mut hs = Hs { transcript: Sha256::new(), secret, c_hs: [0; 32], s_hs: [0; 32], key: [0; 97], step: STEP_HELLO };
        hs.transcript.update(&ch[..n]);
        self.send_record(io, HANDSHAKE, &ch[..n])?;

        while hs.step != STEP_DONE {
            match self.record(io)? {
                CHANGE_CIPHER_SPEC => continue,
                ALERT => return Err("SERVER ENDED HANDSHAKE"),
                HANDSHAKE => {}
                _ => return Err(PROTOCOL),
            }
            let (pos, end) = (self.pos, self.pt_end);
            if self.hs_len + (end - pos) > MAX_HANDSHAKE {
                return Err(PROTOCOL);
            }
            self.hs[self.hs_len..self.hs_len + end - pos].copy_from_slice(&self.rx[pos..end]);
            self.hs_len += end - pos;
            self.pos = end;
            let mut at = 0;
            while self.hs_len - at >= 4 {
                let len = u24be(&self.hs[at + 1..]);
                if self.hs_len - at < 4 + len {
                    break;
                }
                self.message(io, &mut hs, host, at, 4 + len)?;
                at += 4 + len;
                if hs.step == STEP_DONE {
                    break;
                }
            }
            self.hs.copy_within(at..self.hs_len, 0);
            self.hs_len -= at;
        }
        Ok(())
    }

    /// One handshake message, at hs[at..at + len].
    fn message(&mut self, io: &mut dyn Io, h: &mut Hs, host: &[u8], at: usize, len: usize) -> Result<(), Error> {
        let msg = &self.hs[at..at + len];
        let (ty, body) = (msg[0], &msg[4..]);
        match (h.step, ty) {
            (STEP_HELLO, 2) => {
                let (version, b) = take(body, 2)?;
                let (random, b) = take(b, 32)?;
                if version != [3, 3] || random == HRR {
                    return Err("SERVER WANTS ANOTHER HELLO");
                }
                let (sid, b) = take(b, 1)?;
                let (_, b) = take(b, usize::from(sid[0]))?;
                let (suite, b) = take(b, 3)?;
                if suite != [0x13, 0x03, 0] {
                    return Err(PROTOCOL);
                }
                let (n, b) = take(b, 2)?;
                let (mut exts, _) = take(b, u16be(n))?;
                let mut shared = None;
                let mut tls13 = false;
                while !exts.is_empty() {
                    let (head, rest) = take(exts, 4)?;
                    let (data, rest) = take(rest, u16be(&head[2..]))?;
                    exts = rest;
                    match u16be(head) {
                        0x2b => tls13 = data == [3, 4],
                        0x33 if data.len() == 36 && data[..4] == [0, 0x1d, 0, 0x20] => {
                            let mut peer = [0u8; 32];
                            peer.copy_from_slice(&data[4..]);
                            shared = Some(x25519::scalarmult(&h.secret, &peer));
                        }
                        _ => {}
                    }
                }
                let (Some(shared), true) = (shared, tls13) else { return Err(PROTOCOL) };
                h.transcript.update(msg);
                let empty = Sha256::digest(&[]);
                let early = hkdf_extract(&[], &[0; 32]);
                let mut derived = [0u8; 32];
                expand_label(&early, b"derived", &empty, &mut derived);
                let hs_secret = hkdf_extract(&derived, &shared);
                let th = h.transcript.clone().finish();
                expand_label(&hs_secret, b"c hs traffic", &th, &mut h.c_hs);
                expand_label(&hs_secret, b"s hs traffic", &th, &mut h.s_hs);
                expand_label(&hs_secret, b"derived", &empty, &mut derived);
                h.secret = hkdf_extract(&derived, &[0; 32]); // the master secret from here on
                self.rd = Some(Keys::from(&h.s_hs));
                h.step = STEP_EXTENSIONS;
            }
            (STEP_EXTENSIONS, 8) => {
                h.transcript.update(msg);
                h.step = STEP_CERTIFICATE;
            }
            (STEP_CERTIFICATE, 11) => {
                let (ctx, b) = take(body, 1)?;
                let (_, b) = take(b, usize::from(ctx[0]))?;
                let (n, b) = take(b, 3)?;
                let (mut list, _) = take(b, u24be(n))?;
                let mut certs: [&[u8]; MOST_CERTS] = [&[]; MOST_CERTS];
                let mut count = 0;
                while !list.is_empty() && count < MOST_CERTS {
                    let (n, rest) = take(list, 3)?;
                    let (der, rest) = take(rest, u24be(n))?;
                    let (n, rest) = take(rest, 2)?;
                    let (_, rest) = take(rest, u16be(n))?;
                    certs[count] = der;
                    count += 1;
                    list = rest;
                }
                let key = x509::check_chain(&certs[..count], host)?;
                if key.len() != 97 {
                    return Err("NOT A P-384 KEY");
                }
                h.key.copy_from_slice(key);
                h.transcript.update(msg);
                h.step = STEP_VERIFY;
            }
            (STEP_VERIFY, 15) => {
                let (scheme, b) = take(body, 2)?;
                let (n, b) = take(b, 2)?;
                let (sig, _) = take(b, u16be(n))?;
                if scheme != [5, 3] {
                    return Err(PROTOCOL);
                }
                let (r, s) = x509::signature(sig).ok_or(PROTOCOL)?;
                let mut content = Sha384::new();
                content.update(&[0x20; 64]);
                content.update(b"TLS 1.3, server CertificateVerify\0");
                content.update(&h.transcript.clone().finish());
                if !crate::p384::verify(&h.key, &content.finish(), &r, &s) {
                    return Err("SERVER KEY CHECK FAILED");
                }
                h.transcript.update(msg);
                h.step = STEP_FINISHED;
            }
            (STEP_FINISHED, 20) => {
                let mut fk = [0u8; 32];
                expand_label(&h.s_hs, b"finished", &[], &mut fk);
                if hmac(&fk, &[&h.transcript.clone().finish()]) != body {
                    return Err("SERVER FINISHED WRONG");
                }
                h.transcript.update(msg);
                let th = h.transcript.clone().finish();
                let (mut c_ap, mut s_ap) = ([0u8; 32], [0u8; 32]);
                expand_label(&h.secret, b"c ap traffic", &th, &mut c_ap);
                expand_label(&h.secret, b"s ap traffic", &th, &mut s_ap);
                expand_label(&h.c_hs, b"finished", &[], &mut fk);
                let mut fin = [0u8; 36];
                fin[0] = 20;
                fin[3] = 32;
                fin[4..].copy_from_slice(&hmac(&fk, &[&th]));
                self.wr = Some(Keys::from(&h.c_hs));
                self.send_record(io, HANDSHAKE, &fin)?;
                self.wr = Some(Keys::from(&c_ap));
                self.rd = Some(Keys::from(&s_ap));
                h.step = STEP_DONE;
            }
            _ => return Err(PROTOCOL),
        }
        Ok(())
    }

    pub fn write(&mut self, io: &mut dyn Io, mut data: &[u8]) -> Result<(), Error> {
        while !data.is_empty() {
            let n = data.len().min(WRITE_MOST);
            self.send_record(io, APP_DATA, &data[..n])?;
            data = &data[n..];
        }
        Ok(())
    }

    /// Plaintext into out: how much, 0 once the server has closed.
    pub fn read(&mut self, io: &mut dyn Io, out: &mut [u8]) -> Result<usize, Error> {
        loop {
            if self.pos < self.pt_end {
                let n = (self.pt_end - self.pos).min(out.len());
                out[..n].copy_from_slice(&self.rx[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.closed {
                return Ok(0);
            }
            match self.record(io)? {
                APP_DATA => {}
                HANDSHAKE => self.pos = self.pt_end, // NewSessionTicket: not used
                ALERT => {
                    self.closed = true;
                    if self.pt_end - self.pos == 2 && self.rx[self.pos + 1] == 0 {
                        self.pos = self.pt_end;
                        return Ok(0);
                    }
                    return Err("SERVER SENT AN ALERT");
                }
                _ => return Err(PROTOCOL),
            }
        }
    }
}
