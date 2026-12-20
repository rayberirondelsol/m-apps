// SPDX-License-Identifier: MIT
//! Hub Check: which of the card's firmware slots (/MBOOT/SLOTS/FM1, as Slots keeps them) have a new version on
//! thefirmwarehub.com. It joins the network /WIFI.TXT names, reads the hub's catalog over HTTPS and matches each slot by
//! its name to the hub's id or name. PLAY loads the new versions: each the hub's package (NAME.fwsc) into the slots'
//! folder, checked against the SHA-256 the catalog gives, where Slots lists it for a clean install. It writes nothing
//! else but /MBOOT/SLOTS/FM1/HUB.TXT, and never the flash.
//!
//! A slot doesn't say which version it holds (its flash is as the unit keeps it, enciphered), so HUB.TXT remembers the
//! version the hub had when a slot was first checked, or when PLAY marked them seen. A slot is new while the hub's
//! version differs from that. A version the hub marks for the old flash chip only is shown as such on a unit with the
//! new one (UC25HQ80, as the slot's header has it).
//!
//! The parts: the radio and IP layer are the WiFi app's (apps/wifi), TCP is Card Share's (apps/share, with an active
//! open), DNS, TLS 1.3 and its crypto, HTTP and the catalog are here.
#![no_std]
#![cfg_attr(target_arch = "pi32v2", feature(asm_experimental_arch))]
#![cfg_attr(target_arch = "pi32v2", feature(optimize_attribute))]

#[path = "../wifi/bsp"]
mod bsp {
    pub mod ble_rf_tables;
    pub mod fm1_ble;
    pub mod fm1_ble_rf;
    pub mod fm1_cc;
    pub mod fm1_irq;
    pub mod fm1_rf_cal;
    pub mod fm1_time;
    pub mod fm1_wifi;
    pub mod fm1_wifi_wlc;
}
#[allow(dead_code)]
#[path = "../wifi/frames.rs"]
mod frames;
#[allow(dead_code)]
#[path = "../wifi/net.rs"]
mod net;
#[allow(dead_code)]
#[path = "../wifi/network.rs"]
mod network;
#[path = "../wifi/sha1hw.rs"]
mod sha1hw;
#[path = "../wifi/wifi_crypto.rs"]
mod wifi_crypto;
#[allow(dead_code)]
#[path = "../wifi/wifi_ip.rs"]
mod wifi_ip;
#[path = "../wifi/wifi_sta.rs"]
mod wifi_sta;
#[allow(dead_code)]
#[path = "../wifi/wifilist.rs"]
mod wifilist;
#[allow(dead_code)]
#[path = "../share/tcp.rs"]
mod tcp;

mod catalog;
mod chacha;
mod dns;
mod http;
mod p384;
mod sha2;
mod tls;
mod x25519;
mod x509;

use bsp::fm1_ble::rng32;
use bsp::fm1_time;
use catalog::{Found, MOST_SLOTS, Scan, Text, hex32, norm, pkg_file};
use core::mem::MaybeUninit;
use kit::board::{KEY_NEXT, KEY_PREV, KEY_RECOVERY, KEY_SELECT, board_init, board_keys, board_restore};
use kit::display::{GREEN, GREY, RED, WHITE, YELLOW};
use kit::fat::files::{Fail, Files};
use kit::hw::{Reg, bit, sync_cpu};
use kit::platform::{hal_delay_us, hal_timer_clock};
use kit::{Global, app, card, display, log};
use net::{Radio, Segments};
use sha2::Sha256;
use network::Joined;
use tcp::Tcp;
use tls::Tls;
use wifilist::List;

kit::app!(main);

const HOST: &[u8] = b"thefirmwarehub.com";
/// A GET's request after its path.
const REQUEST_REST: &[u8] = b" HTTP/1.1\r\nHost: thefirmwarehub.com\r\nUser-Agent: m-apps-hubcheck/0.2\r\n\
Accept-Encoding: identity\r\nConnection: close\r\n\r\n";
const SLOTS: &str = "MBOOT/SLOTS/FM1";
const HUB_TXT: &str = "MBOOT/SLOTS/FM1/HUB.TXT";
/// A package as it comes, until it's whole and checked: a name Slots doesn't list.
const LOAD_TMP: &str = "MBOOT/SLOTS/FM1/HUBLOAD.TMP";
/// The new flash chip's JEDEC ID, as a slot's header has it.
const NEW_CHIP: u32 = 0x00B3_6014;
const DNS_PORT: u16 = 53;
const OUR_DNS_PORT: u16 = 49_153;
const DNS_TRIES: usize = 9;
const MSS: u16 = 1460;
const IP_MAX: usize = 1500;
/// Nothing heard for this long ends a step.
const QUIET_MS: u32 = 20_000;
const SHOW_WHY_MS: u32 = 120_000;
/// The slots' rows on the screen, between the title and the keys.
const ROWS: usize = 13;
const SEEN_MOST: usize = 2048;

static TCP: Global<Tcp> = Global::new(Tcp::new());
static TLS: Global<Tls> = Global::new(Tls::new());
static FOUND: Global<[Found; MOST_SLOTS]> = Global::new([Found::new(); MOST_SLOTS]);
// Outside the slot, as Card Share keeps them, and set by main: nothing clears them before it.
#[unsafe(link_section = ".dma")]
static LIST: Global<MaybeUninit<List>> = Global::new(MaybeUninit::uninit());
#[unsafe(link_section = ".dma")]
static TEXT: Global<[u8; 4096]> = Global::new([0; 4096]);
#[unsafe(link_section = ".dma")]
static FILES: Global<MaybeUninit<Files>> = Global::new(MaybeUninit::uninit());

/// The DNS answer, as udp_hook hands it over.
#[derive(Clone, Copy)]
struct Reply {
    n: u16,
    b: [u8; 512],
}
static REPLY: Global<Reply> = Global::new(Reply { n: 0, b: [0; 512] });
/// Datagrams to our port, from any port, for the screen when no answer comes.
static UDP_IN: Global<u32> = Global::new(0);

fn on_dns(_: usize, _: i64, _: u32, src_port: u16, _: u32, _: u16, payload: &[u8]) {
    UDP_IN.set(UDP_IN.read() + 1);
    if src_port == DNS_PORT && REPLY.read().n == 0 {
        let mut r = Reply { n: payload.len().min(512) as u16, b: [0; 512] };
        r.b[..usize::from(r.n)].copy_from_slice(&payload[..usize::from(r.n)]);
        REPLY.set(r);
    }
}

// ---- the clock (as the WiFi app's: 320 MHz from the card's 360, and back) ----

const CLK_CON: Reg = Reg::at::<0x1000c>();
const CLK_SEL: Reg = Reg::at::<0x10014>();

fn clock_set(byte: u32) {
    CLK_CON.clear(bit(8));
    sync_cpu();
    CLK_SEL.write((CLK_SEL.read() & !255) | byte);
    sync_cpu();
    CLK_CON.set(bit(8));
    sync_cpu();
}

// ---- the screen: 15 rows of 20 ----

struct Screen {
    on: bool,
}

impl Screen {
    fn row(&self, row: usize, colour: u16, parts: &[&[u8]]) {
        if !self.on {
            return;
        }
        let mut l = [b' '; 20];
        let mut at = 0;
        for p in parts {
            for &c in *p {
                if at < 20 {
                    l[at] = c.to_ascii_uppercase();
                    at += 1;
                }
            }
        }
        display::line(row as u32, colour, &l);
    }

    fn clear(&self) {
        for r in 0..15 {
            self.row(r, WHITE, &[]);
        }
    }

    fn status(&self, a: &[u8], b: &[u8]) {
        log!("step: ", a);
        self.row(0, YELLOW, &[b"HUB CHECK"]);
        self.row(6, WHITE, &[a]);
        self.row(7, GREY, &[b]);
    }

    /// Why it stopped, until REC or a while.
    fn fail(&self, why: &[u8]) {
        log!("failed: ", why);
        self.row(9, RED, &[why]);
        self.row(14, GREY, &[b"REC: LEAVE"]);
        for _ in 0..SHOW_WHY_MS / 10 {
            app::feed();
            hal_delay_us(10_000);
            if board_keys() & KEY_RECOVERY != 0 {
                break;
            }
        }
    }
}

/// An address as a.b.c.d.
fn dotted(ip: u32, out: &mut [u8; 16]) -> &[u8] {
    let mut n = 0;
    for (k, b) in ip.to_be_bytes().into_iter().enumerate() {
        let mut d = [0u8; 10];
        for &c in decimal(u32::from(b), &mut d) {
            out[n] = c;
            n += 1;
        }
        if k < 3 {
            out[n] = b'.';
            n += 1;
        }
    }
    &out[..n]
}

fn decimal(mut v: u32, out: &mut [u8; 10]) -> &[u8] {
    let mut n = 10;
    loop {
        n -= 1;
        out[n] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 || n == 0 {
            break;
        }
    }
    &out[n..]
}

// ---- the network ----

impl tcp::Wire for Segments<'_> {
    fn segment(&mut self, _dst: u32) -> Option<&mut [u8]> {
        Some(self.room(IP_MAX - 20))
    }
    fn send(&mut self, dst: u32, len: usize) {
        self.out(dst, len);
    }
}

/// The TCP connection to the hub, as TLS sends and reads, the radio served while it waits.
struct Link<'a> {
    radio: &'a mut Radio,
    tcp: &'a mut Tcp,
    i: usize,
}

impl Link<'_> {
    fn pump(&mut self) {
        let ms = self.radio.now_ms();
        let us = self.tcp.ip;
        let tcp = &mut *self.tcp;
        self.radio.serve(16, &mut |segs, src, seg| tcp.rx(segs, ms, src, us, seg), &mut |_, _, _, _| {});
        self.tcp.poll(&mut self.radio.segments(), ms);
        app::feed();
    }

    fn leaving() -> bool {
        board_keys() & KEY_RECOVERY != 0
    }
}

impl tls::Io for Link<'_> {
    fn send(&mut self, mut d: &[u8]) -> bool {
        let start = self.radio.now_ms();
        while !d.is_empty() {
            if self.tcp.conn(self.i) == 0 || self.radio.now_ms().wrapping_sub(start) > QUIET_MS || Self::leaving() {
                return false;
            }
            let n = self.tcp.write(self.i, d);
            d = &d[n..];
            self.pump();
        }
        true
    }

    fn recv(&mut self, buf: &mut [u8]) -> usize {
        let start = self.radio.now_ms();
        loop {
            let n = self.tcp.peek(self.i, 0, buf);
            if n > 0 {
                self.tcp.take(self.i, n);
                return n;
            }
            if self.tcp.conn(self.i) == 0 || self.tcp.eof(self.i) || Self::leaving()
                || self.radio.now_ms().wrapping_sub(start) > QUIET_MS
            {
                return 0;
            }
            self.pump();
        }
    }

    fn random(&mut self, out: &mut [u8]) {
        for c in out.chunks_mut(4) {
            let r = rng32().to_le_bytes();
            c.copy_from_slice(&r[..c.len()]);
        }
    }
}

// ---- the slots, and HUB.TXT ----

#[derive(Clone, Copy)]
struct Slot {
    name: Text<40>,
    chip: u32,
}

/// The version HUB.TXT has for a slot (`name=version` lines).
fn seen<'a>(text: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    for line in text.split(|&c| c == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(eq) = line.iter().position(|&c| c == b'=') {
            if &line[..eq] == name {
                return Some(&line[eq + 1..]);
            }
        }
    }
    None
}

/// HUB.TXT, each slot the hub has with the version already there, or the hub's where `mark` says so: its length.
fn hub_txt(slots: &[Slot], found: &[Found], old: &[u8], mark: &[bool], out: &mut [u8; SEEN_MOST]) -> usize {
    let mut n = 0;
    for ((s, f), &mark) in slots.iter().zip(found).zip(mark) {
        if !f.hit {
            continue;
        }
        let v = match seen(old, s.name.get()) {
            Some(v) if !mark => v,
            _ => f.version.get(),
        };
        let need = s.name.get().len() + 1 + v.len() + 1;
        if n + need > SEEN_MOST {
            break;
        }
        for part in [s.name.get(), b"=", v, b"\n"] {
            out[n..n + part.len()].copy_from_slice(part);
            n += part.len();
        }
    }
    n
}

/// data at offset in the file at path, which is made when it's missing.
fn put(files: &mut Files, path: &str, offset: u32, data: &[u8]) -> bool {
    match files.info(path) {
        Err(Fail::NotFound) => {
            if files.create(path, false).is_err() {
                return false;
            }
        }
        Err(_) => return false,
        Ok(_) => {}
    }
    files.write(path, offset, data).is_ok()
}

fn write_hub_txt(files: &mut Files, text: &[u8]) -> bool {
    put(files, HUB_TXT, 0, text) && files.truncate(HUB_TXT, text.len() as u32).is_ok() && files.flush().is_ok()
}

// ---- the hub ----

type Why = &'static [u8];

fn why(s: &'static [u8]) -> Why {
    s
}

/// Joined, the hub's address by DNS (the network's server, then public ones in turn: a lost datagram or a slow or
/// missing server doesn't end it), or why not, with what the network did on the screen.
fn find_hub(radio: &mut Radio, list: &List, screen: &Screen) -> Result<u32, Why> {
    let net = &list.net[list.in_use.min(list.count - 1)];
    screen.status(b"JOINING", net.ssid());
    let mut joined = Joined::default();
    if let Some(w) = radio.join(net.ssid(), net.pass(), |_| app::feed(), &mut joined) {
        return Err(w.as_bytes());
    }
    radio.take_tcp();
    screen.status(b"FINDING THE HUB", HOST);
    let router = radio.resolve_gateway();
    log!("router mac known: ", router as u32);
    if !radio.udp_hook(OUR_DNS_PORT, on_dns) {
        return Err(why(b"NO UDP PORT"));
    }
    let dns_server = radio.dns();
    let id = rng32() as u16;
    let mut q = [0u8; 64];
    let qn = dns::query(HOST, id, &mut q);
    let servers = [dns_server, 0x0101_0101, 0x0808_0808];
    for k in 0..DNS_TRIES {
        let server = servers[k % 3];
        if server == 0 {
            continue;
        }
        let mut d = [0u8; 10];
        screen.row(8, GREY, &[b"TRY ", decimal(k as u32 + 1, &mut d)]);
        log!("dns try ", k as u32 + 1, " to ", kit::log::Hex(server, 8));
        REPLY.set(Reply { n: 0, b: [0; 512] });
        radio.segments().udp(OUR_DNS_PORT, server, DNS_PORT, &q[..qn]);
        let start = radio.now_ms();
        while radio.now_ms().wrapping_sub(start) < 2500 {
            radio.serve(16, &mut |_, _, _| {}, &mut |_, _, _, _| {});
            app::feed();
            let r = REPLY.read();
            if r.n != 0
                && let Some(hub) = dns::answer(&r.b[..usize::from(r.n)], id)
            {
                log!("hub at ", kit::log::Hex(hub, 8));
                screen.row(8, GREY, &[]);
                return Ok(hub);
            }
        }
    }
    // What the network did, for a report.
    let (mut a, mut b, mut c) = ([0u8; 16], [0u8; 16], [0u8; 16]);
    screen.row(10, GREY, &[b"IP ", dotted(radio.address(), &mut a)]);
    screen.row(11, GREY, &[b"GW ", dotted(radio.gateway(), &mut b), if router { b" ARP OK" } else { b" NO ARP" }]);
    screen.row(12, GREY, &[b"DNS ", dotted(dns_server, &mut c)]);
    let n = radio.counts();
    let mut line = [b' '; 20];
    let mut at = 0;
    for v in [n[0], n[2], n[3], n[4], n[5], UDP_IN.read()] {
        let mut d = [0u8; 10];
        for &ch in decimal(v.min(999), &mut d) {
            if at < 20 {
                line[at] = ch;
                at += 1;
            }
        }
        at += 1;
    }
    screen.row(13, GREY, &[&line]);
    Err(why(b"HUB NOT FOUND"))
}

/// GET path from the hub, over a TCP and TLS connection of its own: the body to `body` (false from it stops it), the
/// response as it ended.
#[allow(clippy::too_many_arguments)]
fn get(radio: &mut Radio, tcp: &mut Tcp, tls: &mut Tls, hub: u32, path: &[u8], screen: &Screen, what: &[u8],
    body: &mut dyn FnMut(&[u8]) -> bool) -> Result<http::Response, Why> {
    let mut req = [0u8; 256];
    let mut n = 0;
    for part in [b"GET " as &[u8], path, REQUEST_REST] {
        if n + part.len() > req.len() {
            return Err(why(b"PATH TOO LONG"));
        }
        req[n..n + part.len()].copy_from_slice(part);
        n += part.len();
    }
    screen.status(b"CONNECTING", what);
    tcp.listen(OUR_DNS_PORT + 1 + (rng32() & 0x3fff) as u16, MSS, MSS);
    tcp.ip = radio.address();
    tcp.rand = Some(rng32);
    let now = radio.now_ms();
    let Some(i) = tcp.connect(&mut radio.segments(), now, hub, 443) else {
        return Err(why(b"NO CONNECTION"));
    };
    let mut link = Link { radio, tcp, i };
    let start = link.radio.now_ms();
    while link.tcp.conn(i) == 0 && link.tcp.c[i].state != tcp::State::Free
        && link.radio.now_ms().wrapping_sub(start) < QUIET_MS
    {
        link.pump();
    }
    if link.tcp.conn(i) == 0 {
        return Err(why(b"NO ANSWER FROM HUB"));
    }
    let r = exchange(&mut link, tls, &req[..n], screen, what, body);
    link.tcp.abort(&mut link.radio.segments(), i);
    r
}

fn exchange(link: &mut Link, tls: &mut Tls, req: &[u8], screen: &Screen, what: &[u8],
    body: &mut dyn FnMut(&[u8]) -> bool) -> Result<http::Response, Why> {
    screen.status(b"TLS 1.3", what);
    let started = link.radio.now_ms();
    tls.connect(link, HOST).map_err(str::as_bytes)?;
    log!("handshake: ", link.radio.now_ms().wrapping_sub(started), " ms");
    tls.write(link, req).map_err(str::as_bytes)?;
    let mut response = http::Response::new();
    let mut buf = [0u8; 2048];
    let mut shown = u32::MAX;
    let mut stopped = false;
    loop {
        let n = tls.read(link, &mut buf).map_err(str::as_bytes)?;
        if n == 0 {
            break;
        }
        response.feed(&buf[..n], &mut |b| {
            if !stopped {
                stopped = !body(b);
            }
        });
        if stopped {
            return Err(why(b"NOT WRITTEN TO CARD"));
        }
        if response.done() {
            break;
        }
        if response.body / 32768 != shown {
            shown = response.body / 32768;
            let mut d = [0u8; 10];
            screen.status(b"READING", what);
            screen.row(8, GREY, &[decimal(response.body / 1024, &mut d), b" KB"]);
        }
    }
    log!("got: ", response.status as u32, ", ", response.body, " B, done ", response.done() as u32);
    if response.status != 200 {
        return Err(why(b"THE HUB SAID NO"));
    }
    if !response.done() {
        return Err(why(b"CUT SHORT"));
    }
    Ok(response)
}

/// What became of a slot's new version this run.
#[derive(Clone, Copy, PartialEq)]
enum Got {
    No,
    Loaded,
    Failed,
}

/// The hub's package (pkg) into the Slots folder as file, a buffer at a time, then checked against its SHA-256: a
/// file that isn't whole, or isn't what the hub says, is removed.
#[allow(clippy::too_many_arguments)]
fn load_one(lsb: u32, radio: &mut Radio, tcp: &mut Tcp, tls: &mut Tls, hub: u32, files: &mut Files, buf: &mut [u8],
    screen: &Screen, pkg: &[u8], file: &[u8], sha: &[u8; 32]) -> Result<(), Why> {
    let mut p = [0u8; 64];
    let mut n = 0;
    for part in [SLOTS.as_bytes(), b"/", file] {
        p[n..n + part.len()].copy_from_slice(part);
        n += part.len();
    }
    let path = core::str::from_utf8(&p[..n]).map_err(|_| why(b"BAD NAME"))?;
    let mut url = [0u8; 64];
    url[0] = b'/';
    url[1..1 + pkg.len()].copy_from_slice(pkg);
    let mut hash = Sha256::new();
    let (mut at, mut fill) = (0u32, 0usize);
    let flush = |files: &mut Files, data: &[u8], at: u32| {
        card::open(lsb);
        card::fast(lsb);
        let ok = put(files, LOAD_TMP, at, data);
        card::close();
        ok
    };
    let r = get(radio, tcp, tls, hub, &url[..1 + pkg.len()], screen, file, &mut |mut b| {
        hash.update(b);
        while !b.is_empty() {
            let m = (buf.len() - fill).min(b.len());
            buf[fill..fill + m].copy_from_slice(&b[..m]);
            fill += m;
            b = &b[m..];
            if fill == buf.len() {
                if !flush(files, buf, at) {
                    return false;
                }
                at += fill as u32;
                fill = 0;
            }
        }
        true
    });
    let mut done = r.map(|_| ());
    if done.is_ok() && hash.finish() != *sha {
        done = Err(why(b"SHA256 WRONG"));
    }
    if done.is_ok() && !flush(files, &buf[..fill], at) {
        done = Err(why(b"NOT WRITTEN TO CARD"));
    }
    at += fill as u32;
    card::open(lsb);
    card::fast(lsb);
    // Whole and checked, it takes its name (one of that name before it goes); otherwise the part file goes.
    if done.is_ok() && files.truncate(LOAD_TMP, at).is_ok() && files.flush().is_ok() {
        if files.info(path).is_ok() {
            let _ = files.remove(path);
        }
        if files.rename(LOAD_TMP, path).is_err() {
            done = Err(why(b"NOT WRITTEN TO CARD"));
        }
    } else if done.is_ok() {
        done = Err(why(b"NOT WRITTEN TO CARD"));
    }
    if files.info(LOAD_TMP).is_ok() {
        let _ = files.remove(LOAD_TMP);
    }
    let _ = files.flush();
    card::close();
    log!(file, ": ", at, " B, ", if done.is_ok() { "saved" } else { "not saved" });
    done
}

/// What a slot's new version can be loaded as: the hub's package's file name and SHA-256, when it's for this unit's
/// chip.
fn loadable<'a>(s: &Slot, f: &'a Found) -> Option<(&'a [u8], [u8; 32])> {
    if s.chip == NEW_CHIP && f.chip.get() == b"old" {
        return None;
    }
    Some((pkg_file(f.pkg.get())?, hex32(f.sha256.get())?))
}

// ---- the whole of it ----

fn main(lsb_mhz: u32) -> i32 {
    let clock_byte = CLK_SEL.read() & 255;
    let lsb = if clock_byte == 6 {
        clock_set(2);
        hal_timer_clock(53);
        53
    } else {
        lsb_mhz
    };
    let r = run(lsb);
    if clock_byte == 6 {
        clock_set(6);
        hal_timer_clock(lsb_mhz);
    }
    r
}

fn run(lsb: u32) -> i32 {
    let board = app::board();
    let screen = Screen { on: board != 0 && display::init(board) };
    screen.clear();
    if board != 1 {
        screen.status(b"FOR THE FM-1 ONLY", b"");
        return 1;
    }
    fm1_time::init();
    board_init(false);
    let r = check(lsb, &screen);
    card::open(lsb);
    card::finish();
    card::close();
    board_restore();
    r
}

fn check(lsb: u32, screen: &Screen) -> i32 {
    // Safety: each is taken here once, the only reference to it.
    let (tcp, tls, files, list, text, found, mut radio) =
        unsafe { (TCP.get(), TLS.get(), FILES.get(), LIST.get(), TEXT.get(), FOUND.get(), Radio::claim()) };
    let files = files.write(Files::new());
    let list = list.write(List::new());
    screen.status(b"READING THE CARD", b"");

    // WIFI.TXT, the slots, HUB.TXT.
    card::open(lsb);
    let sectors = card::start_card(lsb);
    if sectors == 0 {
        card::close();
        screen.fail(b"NO CARD");
        return 1;
    }
    card::fast(lsb);
    if files.mount(sectors).is_err() {
        card::close();
        screen.fail(b"CARD NOT FAT");
        return 1;
    }
    let got = files.read("WIFI.TXT", 0, text).unwrap_or(0);
    list.read(&text[..got]);
    let mut slots = [Slot { name: Text::new(), chip: 0 }; MOST_SLOTS];
    let mut count = 0;
    let mut name = [0u8; 64];
    let mut index = 0;
    while let Ok(Some((n, info))) = files.list(SLOTS, index, &mut name) {
        index += 1;
        if info.folder || n < 5 || !name[n - 4..n].eq_ignore_ascii_case(b".slt") || count == MOST_SLOTS {
            continue;
        }
        slots[count].name.set(&name[..n - 4]);
        count += 1;
    }
    let mut path = [0u8; 128];
    for s in &mut slots[..count] {
        // The chip from the slot's header ("SLOT", ..., the JEDEC ID at 12).
        let p = [SLOTS.as_bytes(), b"/", s.name.get(), b".slt"];
        let mut n = 0;
        for part in p {
            path[n..n + part.len()].copy_from_slice(part);
            n += part.len();
        }
        let mut head = [0u8; 16];
        if let Ok(p) = core::str::from_utf8(&path[..n])
            && files.read(p, 0, &mut head) == Ok(16)
            && head[..4] == *b"SLOT"
        {
            s.chip = u32::from_le_bytes([head[12], head[13], head[14], head[15]]);
        }
    }
    let mut old = [0u8; SEEN_MOST];
    let mut old_n = files.read(HUB_TXT, 0, &mut old).unwrap_or(0);
    card::close();
    log!("slots: ", count as u32, ", HUB.TXT: ", old_n as u32, " B");
    if count == 0 {
        screen.fail(b"NO SLOTS ON THE CARD");
        return 1;
    }
    if list.count == 0 {
        screen.fail(b"NO NETWORK: WIFI APP");
        return 1;
    }

    // The catalog.
    let found = &mut found[..count];
    found.fill(Found::new());
    let names: [Text<40>; MOST_SLOTS] = core::array::from_fn(|k| norm(slots[k].name.get()));
    let catalog = find_hub(&mut radio, list, screen).and_then(|hub| {
        let mut scan = Scan::new(&names[..count], &mut *found);
        get(&mut radio, tcp, tls, hub, b"/catalog.json", screen, b"THE CATALOG", &mut |b| {
            scan.feed(b);
            true
        })?;
        log!("catalog: ", scan.entries, " entries");
        Ok(())
    });
    radio.off();
    if let Err(w) = catalog {
        screen.fail(w);
        return 1;
    }

    // HUB.TXT: slots checked for the first time remembered as they are now.
    let mut new_txt = [0u8; SEEN_MOST];
    let n = hub_txt(&slots[..count], found, &old[..old_n], &[false; MOST_SLOTS], &mut new_txt);
    let write = |files: &mut Files, t: &[u8]| {
        card::open(lsb);
        card::fast(lsb);
        let ok = write_hub_txt(files, t);
        card::close();
        ok
    };
    if new_txt[..n] != old[..old_n] && !write(files, &new_txt[..n]) {
        screen.fail(b"HUB.TXT NOT WRITTEN");
        return 1;
    }

    // What the hub has, until REC; PLAY loads the new ones into the Slots folder and marks them seen.
    let mut top = 0;
    let mut got = [Got::No; MOST_SLOTS];
    let mut was = board_keys();
    loop {
        let mut fresh = [false; MOST_SLOTS];
        let mut news = 0u32;
        screen.clear();
        for (k, (s, f)) in slots[..count].iter().zip(found.iter()).enumerate() {
            fresh[k] = f.hit && seen(&old[..old_n], s.name.get()).is_some_and(|v| v != f.version.get());
            news += fresh[k] as u32;
            if k < top || k >= top + ROWS {
                continue;
            }
            let row = 1 + k - top;
            let mut nm = [b' '; 10];
            let len = s.name.get().len().min(9);
            nm[..len].copy_from_slice(&s.name.get()[..len]);
            if !f.hit {
                screen.row(row, GREY, &[b" ", &nm, b"NOT ON HUB"]);
            } else if got[k] == Got::Loaded {
                screen.row(row, GREEN, &[b">", &nm, f.version.get()]);
            } else if got[k] == Got::Failed {
                screen.row(row, RED, &[b"?", &nm, b"FAILED"]);
            } else if s.chip == NEW_CHIP && f.chip.get() == b"old" {
                screen.row(row, RED, &[b"-", &nm, b"OLD CHIP"]);
            } else if fresh[k] {
                screen.row(row, GREEN, &[b"+", &nm, f.version.get()]);
            } else {
                screen.row(row, WHITE, &[b" ", &nm, f.version.get()]);
            }
        }
        let mut d = [0u8; 10];
        screen.row(0, YELLOW, &[b"HUB CHECK  ", decimal(news, &mut d), b" NEW"]);
        let loaded = got.contains(&Got::Loaded);
        screen.row(14, GREY, &[if news > 0 {
            b"PLAY:LOAD  REC:LEAVE" as &[u8]
        } else if loaded {
            b"IN SLOTS  REC:LEAVE"
        } else {
            b"REC: LEAVE"
        }]);
        // Keys, as they go down.
        let key = loop {
            app::feed();
            hal_delay_us(20_000);
            let now = board_keys();
            let down = now & !was;
            was = now;
            if down != 0 {
                break down;
            }
        };
        if key & KEY_RECOVERY != 0 {
            break;
        }
        if key & KEY_SELECT != 0 && news > 0 {
            screen.clear();
            match find_hub(&mut radio, list, screen) {
                Err(w) => {
                    radio.off();
                    screen.fail(w);
                }
                Ok(hub) => {
                    for k in 0..count {
                        let Some((file, sha)) = loadable(&slots[k], &found[k]).filter(|_| fresh[k]) else {
                            continue;
                        };
                        got[k] = match load_one(lsb, &mut radio, tcp, tls, hub, files, text, screen, found[k].pkg.get(),
                            file, &sha)
                        {
                            Ok(()) => Got::Loaded,
                            Err(w) => {
                                log!("not loaded: ", w);
                                screen.row(9, RED, &[w]);
                                Got::Failed
                            }
                        };
                    }
                    radio.off();
                }
            }
            // Seen: the new ones loaded, and those there's nothing to load of.
            let mut mark = [false; MOST_SLOTS];
            for k in 0..count {
                mark[k] = fresh[k] && (got[k] == Got::Loaded || loadable(&slots[k], &found[k]).is_none());
            }
            was = board_keys();
            let n = hub_txt(&slots[..count], found, &old[..old_n], &mark, &mut new_txt);
            if write(files, &new_txt[..n]) {
                old[..n].copy_from_slice(&new_txt[..n]);
                old_n = n;
            }
        }
        if key & KEY_NEXT != 0 && top + ROWS < count {
            top += 1;
        }
        if key & KEY_PREV != 0 && top > 0 {
            top -= 1;
        }
    }
    0
}
