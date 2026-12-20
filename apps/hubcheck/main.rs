// SPDX-License-Identifier: MIT
//! Hub Check: which of the card's firmware slots (/MBOOT/SLOTS/FM1, as Slots keeps them) have a new version on
//! thefirmwarehub.com. It joins the network /WIFI.TXT names, reads the hub's catalog over HTTPS and matches each slot by
//! its name to the hub's id or name. It writes nothing but /MBOOT/SLOTS/FM1/HUB.TXT, and never the flash.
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
use catalog::{Found, MOST_SLOTS, Scan, Text, norm};
use core::mem::MaybeUninit;
use kit::board::{KEY_NEXT, KEY_PREV, KEY_RECOVERY, KEY_SELECT, board_init, board_keys, board_restore};
use kit::display::{GREEN, GREY, RED, WHITE, YELLOW};
use kit::fat::files::{Fail, Files};
use kit::hw::{Reg, bit, sync_cpu};
use kit::platform::{hal_delay_us, hal_timer_clock};
use kit::{Global, app, card, display, log};
use net::{Radio, Segments};
use network::Joined;
use tcp::Tcp;
use tls::Tls;
use wifilist::List;

kit::app!(main);

const HOST: &[u8] = b"thefirmwarehub.com";
const REQUEST: &[u8] = b"GET /catalog.json HTTP/1.1\r\nHost: thefirmwarehub.com\r\nUser-Agent: m-apps-hubcheck/0.1\r\n\
Accept-Encoding: identity\r\nConnection: close\r\n\r\n";
const SLOTS: &str = "MBOOT/SLOTS/FM1";
const HUB_TXT: &str = "MBOOT/SLOTS/FM1/HUB.TXT";
/// The new flash chip's JEDEC ID, as a slot's header has it.
const NEW_CHIP: u32 = 0x00B3_6014;
const DNS_PORT: u16 = 53;
const OUR_DNS_PORT: u16 = 49_153;
const MSS: u16 = 1460;
const IP_MAX: usize = 1500;
/// Nothing heard for this long ends a step.
const QUIET_MS: u32 = 20_000;
const SHOW_WHY_MS: u32 = 10_000;
/// The slots' rows on the screen, between the title and the keys.
const ROWS: usize = 13;
const SEEN_MOST: usize = 2048;

static TCP: Global<Tcp> = Global::new(Tcp::new());
static TLS: Global<Tls> = Global::new(Tls::new());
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

fn on_dns(_: usize, _: i64, _: u32, src_port: u16, _: u32, _: u16, payload: &[u8]) {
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

/// HUB.TXT, each slot the hub has with the version already there, or the hub's (all the hub's when `all`): its length.
fn hub_txt(slots: &[Slot], found: &[Found], old: &[u8], all: bool, out: &mut [u8; SEEN_MOST]) -> usize {
    let mut n = 0;
    for (s, f) in slots.iter().zip(found) {
        if !f.hit {
            continue;
        }
        let v = match seen(old, s.name.get()) {
            Some(v) if !all => v,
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

fn write_hub_txt(files: &mut Files, text: &[u8]) -> bool {
    match files.info(HUB_TXT) {
        Err(Fail::NotFound) => {
            if files.create(HUB_TXT, false).is_err() {
                return false;
            }
        }
        Err(_) => return false,
        Ok(_) => {}
    }
    files.write(HUB_TXT, 0, text).is_ok() && files.truncate(HUB_TXT, text.len() as u32).is_ok() && files.flush().is_ok()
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
    let (tcp, tls, files, list, text, mut radio) =
        unsafe { (TCP.get(), TLS.get(), FILES.get(), LIST.get(), TEXT.get(), Radio::claim()) };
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
    let old_n = files.read(HUB_TXT, 0, &mut old).unwrap_or(0);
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

    // The network.
    let net = &list.net[list.in_use.min(list.count - 1)];
    screen.status(b"JOINING", net.ssid());
    let mut joined = Joined::default();
    if let Some(why) = radio.join(net.ssid(), net.pass(), |_| app::feed(), &mut joined) {
        radio.off();
        screen.fail(why.as_bytes());
        return 1;
    }
    radio.take_tcp();
    let (me, dns_server) = (radio.address(), radio.dns());
    let mut found = [Found::new(); MOST_SLOTS];
    let mut why: Option<&[u8]> = None;
    'net: {
        screen.status(b"FINDING THE HUB", HOST);
        if dns_server == 0 || !radio.udp_hook(OUR_DNS_PORT, on_dns) {
            why = Some(b"NO DNS SERVER");
            break 'net;
        }
        let id = rng32() as u16;
        let mut q = [0u8; 64];
        let qn = dns::query(HOST, id, &mut q);
        let mut hub = None;
        for _ in 0..4 {
            REPLY.set(Reply { n: 0, b: [0; 512] });
            radio.segments().udp(OUR_DNS_PORT, dns_server, DNS_PORT, &q[..qn]);
            let start = radio.now_ms();
            while hub.is_none() && radio.now_ms().wrapping_sub(start) < 2000 {
                radio.serve(16, &mut |_, _, _| {}, &mut |_, _, _, _| {});
                app::feed();
                let r = REPLY.read();
                if r.n != 0 {
                    hub = dns::answer(&r.b[..usize::from(r.n)], id);
                }
            }
            if hub.is_some() {
                break;
            }
        }
        let Some(hub) = hub else {
            why = Some(b"HUB NOT FOUND");
            break 'net;
        };
        log!("hub at ", kit::log::Hex(hub, 8));

        screen.status(b"CONNECTING", b"");
        tcp.listen(OUR_DNS_PORT + 1 + (rng32() & 0x3fff) as u16, MSS, MSS);
        tcp.ip = me;
        tcp.rand = Some(rng32);
        let now = radio.now_ms();
        let Some(i) = tcp.connect(&mut radio.segments(), now, hub, 443) else {
            why = Some(b"NO CONNECTION");
            break 'net;
        };
        let mut link = Link { radio: &mut radio, tcp, i };
        let start = link.radio.now_ms();
        while link.tcp.conn(i) == 0 && link.tcp.c[i].state != tcp::State::Free
            && link.radio.now_ms().wrapping_sub(start) < QUIET_MS
        {
            link.pump();
        }
        if link.tcp.conn(i) == 0 {
            why = Some(b"NO ANSWER FROM HUB");
            break 'net;
        }

        screen.status(b"CHECKING THE HUB", b"TLS 1.3");
        let started = link.radio.now_ms();
        if let Err(e) = tls.connect(&mut link, HOST) {
            why = Some(e.as_bytes());
            break 'net;
        }
        log!("handshake: ", link.radio.now_ms().wrapping_sub(started), " ms");
        if let Err(e) = tls.write(&mut link, REQUEST) {
            why = Some(e.as_bytes());
            break 'net;
        }
        let names: [Text<40>; MOST_SLOTS] = core::array::from_fn(|k| norm(slots[k].name.get()));
        let mut response = http::Response::new();
        let mut scan = Scan::new(&names[..count], &mut found[..count]);
        let mut buf = [0u8; 2048];
        let mut shown = 0;
        loop {
            match tls.read(&mut link, &mut buf) {
                Ok(0) => break,
                Ok(n) => response.feed(&buf[..n], &mut |b| scan.feed(b)),
                Err(e) => {
                    why = Some(e.as_bytes());
                    break 'net;
                }
            }
            if response.done() {
                break;
            }
            if response.body / 65536 != shown {
                shown = response.body / 65536;
                let mut d = [0u8; 10];
                screen.status(b"READING THE CATALOG", b"");
                screen.row(7, GREY, &[decimal(response.body / 1024, &mut d), b" KB"]);
            }
        }
        log!("catalog: ", response.status as u32, ", ", response.body, " B, ", scan.entries, " entries, done ",
            response.done() as u32);
        if response.status != 200 {
            why = Some(b"THE HUB SAID NO");
        } else if !response.done() {
            why = Some(b"THE CATALOG WAS CUT");
        }
        link.tcp.abort(&mut link.radio.segments(), i);
    }
    radio.off();
    if let Some(why) = why {
        screen.fail(why);
        return 1;
    }

    // HUB.TXT: slots checked for the first time remembered as they are now.
    let mut new_txt = [0u8; SEEN_MOST];
    let n = hub_txt(&slots[..count], &found[..count], &old[..old_n], false, &mut new_txt);
    let mut write = |t: &[u8]| {
        card::open(lsb);
        card::fast(lsb);
        let ok = write_hub_txt(files, t);
        card::close();
        ok
    };
    if new_txt[..n] != old[..old_n] && !write(&new_txt[..n]) {
        screen.fail(b"HUB.TXT NOT WRITTEN");
        return 1;
    }

    // What the hub has, until REC; PLAY marks them seen.
    let mut top = 0;
    let mut marked = false;
    let mut was = board_keys();
    loop {
        let mut news = 0u32;
        screen.clear();
        for (k, (s, f)) in slots[..count].iter().zip(&found[..count]).enumerate() {
            let fresh = f.hit && !marked && seen(&old[..old_n], s.name.get()).is_some_and(|v| v != f.version.get());
            news += fresh as u32;
            if k < top || k >= top + ROWS {
                continue;
            }
            let row = 1 + k - top;
            let mut nm = [b' '; 10];
            let len = s.name.get().len().min(9);
            nm[..len].copy_from_slice(&s.name.get()[..len]);
            if !f.hit {
                screen.row(row, GREY, &[b" ", &nm, b"NOT ON HUB"]);
            } else if s.chip == NEW_CHIP && f.chip.get() == b"old" {
                screen.row(row, RED, &[b"-", &nm, b"OLD CHIP"]);
            } else if fresh {
                screen.row(row, GREEN, &[b"+", &nm, f.version.get()]);
            } else {
                screen.row(row, WHITE, &[b" ", &nm, f.version.get()]);
            }
        }
        let mut d = [0u8; 10];
        screen.row(0, YELLOW, &[b"HUB CHECK  ", decimal(news, &mut d), b" NEW"]);
        screen.row(14, GREY, &[if news > 0 { b"PLAY:SEEN  REC:LEAVE" as &[u8] } else { b"REC: LEAVE" }]);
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
            let n = hub_txt(&slots[..count], &found[..count], &old[..old_n], true, &mut new_txt);
            if write(&new_txt[..n]) {
                marked = true;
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
