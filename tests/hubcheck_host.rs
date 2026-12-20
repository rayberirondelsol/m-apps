// SPDX-License-Identifier: MIT
//! apps/hubcheck's crypto and TLS on a computer: the RFCs' test vectors, a tampered signature refused, and, with
//! HUBCHECK_LIVE=1, the hub's catalog read over a real connection; HTTP's framings, and the catalog's entries found for
//! slots' names in a copy of it (build/host/catalog.json, saved by the live run), fed in pieces of every size.
#[allow(dead_code)]
#[path = "../apps/hubcheck/catalog.rs"]
mod catalog;
#[allow(dead_code)]
#[path = "../apps/hubcheck/chacha.rs"]
mod chacha;
#[allow(dead_code)]
#[path = "../apps/hubcheck/dns.rs"]
mod dns;
#[allow(dead_code)]
#[path = "../apps/hubcheck/http.rs"]
mod http;
#[allow(dead_code)]
#[path = "../apps/hubcheck/p384.rs"]
mod p384;
#[allow(dead_code)]
#[path = "../apps/hubcheck/sha2.rs"]
mod sha2;
#[allow(dead_code)]
#[path = "../apps/hubcheck/tls.rs"]
mod tls;
#[allow(dead_code)]
#[path = "../apps/hubcheck/x25519.rs"]
mod x25519;
#[allow(dead_code)]
#[path = "../apps/hubcheck/x509.rs"]
mod x509;

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};

static FAILED: AtomicBool = AtomicBool::new(false);

macro_rules! check {
    ($x:expr) => {
        if !($x) {
            println!("{}:{}: {}", file!(), line!(), stringify!($x));
            FAILED.store(true, Ordering::Relaxed);
        }
    };
}

fn h(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn vectors() {
    check!(sha2::Sha256::digest(b"abc").to_vec() == h("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    check!(
        sha2::Sha256::digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_vec()
            == h("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    );
    check!(
        sha2::Sha384::digest(b"abc").to_vec()
            == h("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7")
    );
    let long = vec![b'a'; 1000];
    let mut s = sha2::Sha384::new();
    for _ in 0..1000 {
        s.update(&long);
    }
    check!(
        s.finish().to_vec()
            == h("9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985")
    );
    // RFC 5869 test case 1
    let prk = sha2::hkdf_extract(&h("000102030405060708090a0b0c"), &[0x0b; 22]);
    check!(prk.to_vec() == h("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"));
    // RFC 8439 2.3.2, 2.5.2
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let nonce: [u8; 12] = h("000000090000004a00000000").try_into().unwrap();
    check!(chacha::block(&key, 1, &nonce)[..16].to_vec() == h("10f1e7e4d13b5915500fdd1fa32071c4"));
    let pk: [u8; 32] = h("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b").try_into().unwrap();
    let mut p = chacha::Poly1305::new(&pk);
    p.update(b"Cryptographic Forum Research Group");
    check!(p.finish().to_vec() == h("a8061dc1305136c6c22b8baf0c0127a9"));
    // RFC 8439 2.8.2
    let key: [u8; 32] = h("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").try_into().unwrap();
    let nonce: [u8; 12] = h("070000004041424344454647").try_into().unwrap();
    let aad = h("50515253c0c1c2c3c4c5c6c7");
    let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let mut data = plain.to_vec();
    let tag = chacha::seal(&key, &nonce, &aad, &mut data);
    check!(tag.to_vec() == h("1ae10b594f09e26a7e902ecbd0600691"));
    check!(data[..8].to_vec() == h("d31a8d34648e60db"));
    check!(chacha::open(&key, &nonce, &aad, &mut data, &tag) && data == plain);
    let mut bad = tag;
    bad[0] ^= 1;
    check!(!chacha::open(&key, &nonce, &aad, &mut data.clone(), &bad));
    // RFC 7748 6.1
    let alice: [u8; 32] = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").try_into().unwrap();
    let bob: [u8; 32] = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb").try_into().unwrap();
    check!(x25519::public(&alice).to_vec() == h("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    let shared = x25519::scalarmult(&alice, &x25519::public(&bob));
    check!(shared.to_vec() == h("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));
}

struct Net(std::net::TcpStream);

impl tls::Io for Net {
    fn send(&mut self, d: &[u8]) -> bool {
        self.0.write_all(d).is_ok()
    }
    fn recv(&mut self, buf: &mut [u8]) -> usize {
        self.0.read(buf).unwrap_or(0)
    }
    fn random(&mut self, out: &mut [u8]) {
        std::fs::File::open("/dev/urandom").unwrap().read_exact(out).unwrap();
    }
}

fn live() {
    let host = "thefirmwarehub.com";
    let t = std::time::Instant::now();
    let mut net = Net(std::net::TcpStream::connect((host, 443)).unwrap());
    net.0.set_read_timeout(Some(std::time::Duration::from_secs(20))).unwrap();
    let mut c = Box::new(tls::Tls::new());
    match c.connect(&mut net, host.as_bytes()) {
        Ok(()) => println!("handshake ok in {} ms", t.elapsed().as_millis()),
        Err(e) => {
            println!("handshake: {e}");
            FAILED.store(true, Ordering::Relaxed);
            return;
        }
    }
    let req = format!("GET /catalog.json HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    check!(c.write(&mut net, req.as_bytes()).is_ok());
    let mut all = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match c.read(&mut net, &mut buf) {
            Ok(0) => break,
            Ok(n) => all.extend_from_slice(&buf[..n]),
            Err(e) => {
                println!("read: {e} after {} bytes", all.len());
                break;
            }
        }
    }
    std::fs::write("build/host/catalog_http.bin", &all).unwrap();
    let text = String::from_utf8_lossy(&all);
    println!("{} bytes in {} ms; {}", all.len(), t.elapsed().as_millis(), text.lines().next().unwrap_or(""));
    check!(text.starts_with("HTTP/1.1 200"));
    check!(text.contains("\"id\": \"sloop\"") || text.contains("\"id\":\"sloop\""));
}

fn chain_refused() {
    // The live chain, saved by tests/hubcheck_test.py: refused once a byte of the leaf's signature is changed.
    let Ok(pem) = std::fs::read_to_string("build/host/hub_chain.pem") else { return };
    let mut ders: Vec<Vec<u8>> = Vec::new();
    for block in pem.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let b64: String = block.split("-----END").next().unwrap().chars().filter(|c| !c.is_whitespace()).collect();
        ders.push(b64d(&b64));
    }
    let refs: Vec<&[u8]> = ders.iter().map(|d| d.as_slice()).collect();
    check!(x509::check_chain(&refs, b"thefirmwarehub.com").is_ok());
    check!(x509::check_chain(&refs, b"example.com").is_err());
    let mut bad = ders[0].clone();
    let n = bad.len();
    bad[n - 10] ^= 1;
    let mut refs2 = refs.clone();
    refs2[0] = &bad;
    check!(x509::check_chain(&refs2, b"thefirmwarehub.com").is_err());
    check!(x509::check_chain(&refs[..1], b"thefirmwarehub.com").is_err());
}

fn b64d(s: &str) -> Vec<u8> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        _ => 63,
    };
    let b: Vec<u8> = s.bytes().filter(|&c| c != b'=').collect();
    let mut out = Vec::new();
    for ch in b.chunks(4) {
        let mut acc = 0u32;
        for (i, &c) in ch.iter().enumerate() {
            acc |= u32::from(val(c)) << (18 - 6 * i);
        }
        for i in 0..ch.len() - 1 {
            out.push((acc >> (16 - 8 * i)) as u8);
        }
    }
    out
}

const SLOTS: [&str; 11] =
    ["amb 1", "coral flower", "grimm", "h1", "jiantFM", "mutable dreams", "obervave", "rainbow", "sloop", "x0x", "nothing"];

/// The response saved by live(), through Response and Scan in pieces of `piece` bytes.
fn scan(raw: &[u8], piece: usize) -> (u16, u32, Vec<catalog::Found>, u32) {
    let slots: Vec<catalog::Text<40>> = SLOTS.iter().map(|n| catalog::norm(n.as_bytes())).collect();
    let mut found = vec![catalog::Found::new(); slots.len()];
    let mut r = http::Response::new();
    let entries;
    {
        let mut sc = catalog::Scan::new(&slots, &mut found);
        for p in raw.chunks(piece) {
            r.feed(p, &mut |b| sc.feed(b));
        }
        entries = sc.entries;
    }
    (r.status, r.body, found, entries)
}

fn http_framings() {
    let body = br#"{"x":[{"id":"q"}],"firmwares":[{"id":"sloop","name":"SLOOP","devices":["m-vave-fm-1"],"hid":{"id":"no"},"version":"2.8.5","date":"2026-11-04","chip":"new","pkg":"fw/sloop-2.8.5.fwsc","size":610076,"sha256":"b0446effb840740a3aa5c386ce004e79334e4f833d48d82a9eb5edbfde92ae67"},{"id":"x0x","devices":["other"],"version":"9"}]}"#;
    let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for p in body.chunks(37) {
        chunked.extend_from_slice(format!("{:x};x=y\r\n", p.len()).as_bytes());
        chunked.extend_from_slice(p);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\ngarbage");
    let mut plain = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    plain.extend_from_slice(body);
    plain.extend_from_slice(b"garbage");
    for raw in [&chunked, &plain] {
        for piece in [1, 2, 7, 64, 4096] {
            let (status, n, found, entries) = scan(raw, piece);
            check!(status == 200 && n as usize == body.len() && entries == 2);
            check!(found[8].hit && found[8].version.get() == b"2.8.5" && found[8].chip.get() == b"new");
            check!(found[8].name.get() == b"SLOOP" && found[8].date.get() == b"2026-11-04");
            check!(found[8].pkg.get() == b"fw/sloop-2.8.5.fwsc" && found[8].sha256.n == 64);
            check!(!found[9].hit && !found[10].hit); // x0x isn't for the FM-1 here
        }
    }
    let (status, ..) = scan(b"HTTP/1.1 404 Not Found\r\n\r\n", 3);
    check!(status == 404);
}

fn real_catalog() {
    let Ok(raw) = std::fs::read("build/host/catalog_http.bin") else { return };
    let (status, body, found, entries) = scan(&raw, 1460);
    println!("catalog: {status}, {body} bytes, {entries} entries");
    check!(status == 200 && entries > 400);
    for (n, f) in SLOTS.iter().zip(&found) {
        println!("  {n:15} {} {} {} {} {}", f.hit, String::from_utf8_lossy(f.name.get()), String::from_utf8_lossy(f.version.get()),
            String::from_utf8_lossy(f.date.get()), String::from_utf8_lossy(f.chip.get()));
        println!("    pkg {} sha {}", String::from_utf8_lossy(f.pkg.get()), f.sha256.n);
    }
    check!(found[..10].iter().all(|f| f.hit) && !found[10].hit);
    check!(found[..10].iter().all(|f| catalog::pkg_file(f.pkg.get()).is_some() && catalog::hex32(f.sha256.get()).is_some()));
    let (_, _, again, _) = scan(&raw, 1);
    check!(again.iter().zip(&found).all(|(a, b)| a.version.get() == b.version.get()));
}

fn package_names() {
    check!(catalog::pkg_file(b"fw/sloop-2.8.5.fwsc") == Some(&b"sloop-2.8.5.fwsc"[..]));
    check!(catalog::pkg_file(b"fw/Amb_1.FWSC").is_some());
    for bad in [&b"sloop.fwsc"[..], b"fw/../x.fwsc", b"fw/a/b.fwsc", b"fw/.fwsc", b"fw/x.bin", b"fw/a b.fwsc", b"/fw/x.fwsc"] {
        check!(catalog::pkg_file(bad).is_none());
    }
    let h = catalog::hex32(b"b0446effb840740a3aa5c386ce004e79334e4f833d48d82a9eb5edbfde92ae67").unwrap();
    check!(h[0] == 0xb0 && h[31] == 0x67);
    check!(catalog::hex32(b"b0446e").is_none() && catalog::hex32(&[b'g'; 64]).is_none());
}

fn dns_answer() {
    let mut q = [0u8; 64];
    let n = dns::query(b"thefirmwarehub.com", 0xBEEF, &mut q);
    let mut want = vec![0xBE, 0xEF, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 14];
    want.extend(b"thefirmwarehub\x03com\x00\x00\x01\x00\x01");
    check!(q[..n] == want[..]);
    // The answer: the question again, a CNAME (by a pointer to the name at 12), then the A record.
    let mut a = q[..n].to_vec();
    a[2..8].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 2]);
    a.extend([0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3, b'c', b'd', b'n', 0xC0, 12]);
    a.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 104, 21, 9, 7]);
    check!(dns::answer(&a, 0xBEEF) == Some(0x6815_0907));
    check!(dns::answer(&a, 0xBEEE).is_none());
    check!(dns::answer(&a[..a.len() - 2], 0xBEEF).is_none());
    a[3] = 0x83; // NXDOMAIN
    check!(dns::answer(&a, 0xBEEF).is_none());
}

fn main() {
    package_names();
    dns_answer();
    vectors();
    http_framings();
    chain_refused();
    if std::env::var("HUBCHECK_LIVE").as_deref() == Ok("1") {
        live();
    }
    real_catalog();
    if FAILED.load(Ordering::Relaxed) {
        std::process::exit(1);
    }
    println!("ok");
}
