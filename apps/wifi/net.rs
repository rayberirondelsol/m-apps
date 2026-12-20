// SPDX-License-Identifier: MPL-2.0
//! WiFi for an app, polled: the radio (bsp/, from fm1-base), a scan, a WPA2-PSK join and DHCP (Optimist's own stack,
//! wifi_sta, wifi_crypto, wifi_ip). The join follows w0ts/fm1-base's device/wifi_own.c (GPL-3.0-only OR MPL-2.0, taken
//! here under MPL-2.0): Copyright (C) 2026 Henri David (hdavid), Optimist (github.com/w0ts/optimist).
//!
//! Open and WPA2-PSK networks can be joined (network.rs says what's heard), nothing else, WPA3-only among them.
use crate::bsp::fm1_ble::{self, rng32};
use crate::bsp::fm1_ble_rf::Rf;
use crate::bsp::fm1_cc::{rd, wr};
use crate::bsp::fm1_time::{self, TICKS_PER_US, ticks};
use crate::bsp::fm1_wifi::{self as wifi, Buf};
use crate::frames;
use crate::network::{
    Ap, Joined, OPEN, OTHER, STEP_ADDRESS, STEP_FINDING, STEP_JOINING, STEP_KEY, STEP_RADIO, STEPS, WRONG_PASSWORD,
};
use crate::sha1hw;
use crate::wifi_crypto::PmkJob;
use crate::wifi_ip::{TCP_AT, WifiIp};
use crate::wifi_sta::{self, Sta, State as Station};
use kit::hw::sync_cpu;
use kit::log::Hex;
use kit::platform::{flash_init, flash_uid, hal_fault, hal_fault_clear, p33_and, p33_or, p33_read, p33_write};
use kit::{Global, app, log};

const LISTEN_MS: u32 = 150;
const FIND_PASSES: u32 = 3;
const STEP_MS: u32 = 400;
const STEP_TRIES: u32 = 6;
const ATTEMPTS: u32 = 3;
const HANDSHAKE_MS: u32 = 6000;
const DHCP_MS: u32 = 15000;
const RX_MOST: u32 = 1600;

const RX_BYTES: usize = 4 * ((RX_MOST as usize + 8) / 4 + 1);
const TX_BYTES: usize = wifi::TX_HDR + 1600;
type Tx = Buf<TX_BYTES>;

/// The radio's DMA reaches only RAM below 0x01C20000: the kit's .dma region (kit/app.ld.S).
struct Dma {
    rx: Buf<RX_BYTES>,
    tx: Tx,
}

// ---- the supplies ----
// The radio's start raises the core supplies to what fm1-base sets (bsp/chip/fm1_sys.h, after V15's __hw_power_init,
// the same author's, MPL-2.0): VDC14 7 (1.60 V) and SYSVDD 15 (1.38 V). That is above what M-VAVE's firmware was
// measured running at (m-bootloader's docs/STOCK-V15-V16.md: 3 and 9) and above the boot loaders' 3 and 11, and it's
// what our clocks need: Card Share at 320 MHz crashed within a few card reads at 3 / 11, and lost many of the frames it
// sent. The always-on P33 keeps these through a software reset, so they stay set for every later app, the boot loader
// and a firmware started after a reset, until a power cycle. The I/O supply (ANA_CON5) is left as found: 3.5 V from
// power-on, as the stock firmware runs it.

/// P33: VDC14 [2:0], 1.25 V + 50 mV a level; SYSVDD [3:0], the core's and SRAM's, 0.93 V + 30 mV a level.
const ANA_CON6: u32 = 0x06;
const ANA_CON9: u32 = 0x09;
/// Bit 2 the 1.3 V supply's linear regulator, bit 3 its DC-DC, bit 7 the 250 kHz RC.
const ANA_CON0: u32 = 0x00;
const ANA_CON1: u32 = 0x01;
/// Bit 6: VDDOK_DIS.
const ANA_CON2: u32 = 0x02;
/// [2:0] VDDIOM, [5:4] VDDIOW: read for power_found only, never written.
const ANA_CON5: u32 = 0x05;
/// The DC-DC's bias, duty and oscillator; its V2I, current sense, comparator, zero and ramp.
const ANA_CON7: u32 = 0x07;
const ANA_CON8: u32 = 0x08;
const ANA_KEEP: u32 = 0x16;
/// The WiFi 1.2 V regulator: 0xC0 automatic.
const WLDO12_AUTO: u32 = 0x74;
const LDO13: u8 = 0x04;
const DCDC13: u8 = 0x08;

/// What the supplies were before power_up (ANA_CON0, 5, 6, 9, WLDO12_AUTO), for a test to see.
static POWER_FOUND: Global<[u8; 5]> = Global::new([0; 5]);

/// A rail up to `level`, a level each 100 us (never down). The register is read once: a read that timed out (0xff)
/// is never written back.
fn raise(address: u32, mask: u8, level: u8) {
    let found = p33_read(address);
    let (base, mut v) = (found & !mask, found & mask);
    while v < level {
        v += 1;
        p33_write(address, base | v);
        fm1_time::delay_us(100);
    }
}

/// The supplies for the radio: VDC14 7 and then SYSVDD 15; on an FM-1, the 1.3 V supply onto its DC-DC; the WiFi
/// regulator automatic. Left so after. Says in the log what didn't take.
fn power_up() {
    hal_fault_clear();
    POWER_FOUND.set([p33_read(ANA_CON0), p33_read(ANA_CON5), p33_read(ANA_CON6), p33_read(ANA_CON9),
        p33_read(WLDO12_AUTO)]);
    raise(ANA_CON6, 7, 7);
    raise(ANA_CON9, 15, 15);
    let (vdc14, sysvdd) = (p33_read(ANA_CON6) & 7, p33_read(ANA_CON9) & 15);
    if hal_fault() || vdc14 != 7 || sysvdd != 15 {
        log!("supplies: VDC14 ", vdc14, " SYSVDD ", sysvdd, " (wanted 7 and 15)");
    }
    // Said already; and app::board() may read the flash, which fails while a fault is set.
    hal_fault_clear();
    // The DC-DC needs its inductor, which an FM-1 has; an SMK-37 isn't known to, so it stays on the linear regulator.
    if app::board() == 1 {
        dcdc_on();
    }
    p33_or(ANA_CON0, 0x80);
    p33_and(ANA_KEEP, 0xC0);
    p33_or(ANA_CON2, 0x40);
    p33_write(WLDO12_AUTO, 0xC0);
    // A fault left set would fail every flash access after this, and the unit's address comes from the flash's ID.
    if hal_fault() {
        log!("supplies: a P33 access failed");
        hal_fault_clear();
    }
}

/// The 1.3 V supply from its linear regulator onto its DC-DC, as JieLi's power_set_mode does: the DC-DC tuned and
/// turned on with the regulator still on, 1 ms, then the regulator off. The tuning is written even when the DC-DC is
/// on already. The regulator goes off only once the DC-DC reads back on and no P33 access has failed; otherwise it's
/// left as it is. A switch a reset cut short (both on) is finished.
fn dcdc_on() {
    hal_fault_clear();
    let con0 = p33_read(ANA_CON0);
    if hal_fault() {
        log!("supplies: ANA_CON0 unreadable, the 1.3 V supply left as found");
        hal_fault_clear();
        return;
    }
    if con0 & DCDC13 == 0 {
        p33_or(ANA_CON0, LDO13);
        fm1_time::delay_us(1000);
    }
    // The tuning is written every time, also when the DC-DC is on already: a firmware may have left it on with other
    // tuning. After LOOM-8, Card Share read at 180 to 190 KB/s with that left as found, and 700 to 750 with it
    // written, with hundreds of segments sent again against none (FM-1, the same spot, 2026-12-18).
    // ANA_CON1 is the whole register, as the SDK writes it: this also clears the WiFi 0.6 V regulator and weak-load
    // bits.
    p33_write(ANA_CON1, 0x20);
    p33_write(ANA_CON7, 0xA5);
    p33_write(ANA_CON8, 0x96);
    if con0 & DCDC13 == 0 {
        p33_or(ANA_CON0, DCDC13);
        fm1_time::delay_us(1000);
    }
    let con0 = p33_read(ANA_CON0);
    if hal_fault() || con0 & DCDC13 == 0 {
        log!("supplies: the DC-DC not seen on, or a P33 access failed (ANA_CON0 ", Hex(con0 as u32, 2),
            "), the regulator left as it is");
        hal_fault_clear();
        return;
    }
    if con0 & LDO13 != 0 {
        p33_and(ANA_CON0, !LDO13);
        fm1_time::delay_us(1000);
    }
}

/// The rate unicast data goes out at, with the MAC's ACK (a TXWI word 0, wifi::txwi): 1 Mb/s until a server asks for
/// more (Radio::data_rate). The rest, as management frames, WPA2's keys and group frames, stays at 1 Mb/s.
static DATA_RATE: Global<u32> = Global::new(wifi::RATE_CCK1);
// Safety: a NOLOAD section of the slot's linker script, for buffers alone: nothing there is code or the kit's.
#[unsafe(link_section = ".dma")]
static DMA: Global<Dma> = Global::new(Dma { rx: Buf::new(), tx: Buf::new() });

/// The SDK board's constant records, as Optimist passes them; 187 is measured (cal_on).
static X106: [u8; 2] = [0x0B, 0x0B];
static X107: [u8; 7] = [1, 7, 4, 7, 11, 1, 7];
static X108: [u8; 20] = [0; 20];
static X187: [u8; 68] = [0; 68];

// What the radio's start-up changes outside the MAC, as it was found, for off(): the RF / BT enables (0x14000) and
// 0x14028, the Wi-Fi clock / reset block (0x14040-0x1405C) and the radio's analog settings (0x11900-0x11968).
const WL_EN: u32 = 0x14000;
const WL_28: u32 = 0x14028;
const WL_CLOCK: u32 = 0x14040;
const WL_CLOCK_N: usize = 8;
const WL_ANALOG: u32 = 0x11900;
const WL_ANALOG_N: usize = 27;

struct FoundRegs {
    en: u32,
    w28: u32,
    clock: [u32; WL_CLOCK_N],
    analog: [u32; WL_ANALOG_N],
}

/// What went in and out, for the log when an address doesn't come.
#[derive(Clone, Copy)]
struct Count {
    frames: u32,
    data: u32,
    ours: u32,
    ip: u32,
    sent: u32,
    send_errors: u32,
}

const NO_COUNT: Count = Count { frames: 0, data: 0, ours: 0, ip: 0, sent: 0, send_errors: 0 };

/// The station's state, all zeros until it starts.
pub struct State {
    ip: WifiIp,
    sta: Sta,
    job: PmkJob,
    pmk: [u8; 32],
    mac: [u8; 6],
    started: bool,
    joined: bool,
    open_net: bool,
    found_regs: FoundRegs,
    t_last: u32,
    t_us: i64,
    count: Count,
    rf: Rf,
    /// The network being joined, as heard.
    found: Ap,
    /// Probe responses naming it: whether asking by name is heard.
    answers: u32,
    probe_seq: u16,
    /// The access point told us to go (deauthentication, disassociation) while serving.
    #[allow(dead_code)] // (read by apps/share)
    lost: bool,
}

static STATE: Global<State> = Global::new(State {
    ip: WifiIp::new([0; 6], [0; 6], None),
    sta: Sta::new([0; 6], None),
    job: PmkJob::new(),
    pmk: [0; 32],
    mac: [0; 6],
    started: false,
    joined: false,
    open_net: false,
    found_regs: FoundRegs { en: 0, w28: 0, clock: [0; WL_CLOCK_N], analog: [0; WL_ANALOG_N] },
    t_last: 0,
    t_us: 0,
    count: NO_COUNT,
    rf: Rf::new(),
    found: Ap::new(),
    answers: 0,
    probe_seq: 0,
    lost: false,
});

/// The radio, which the app takes once.
pub struct Radio {
    s: &'static mut State,
    dma: &'static mut Dma,
}

impl State {
    fn now_us(&mut self) -> i64 {
        let d = ticks().wrapping_sub(self.t_last) / TICKS_PER_US;
        self.t_last = self.t_last.wrapping_add(d * TICKS_PER_US);
        self.t_us += i64::from(d);
        self.t_us
    }

    fn now_ms(&mut self) -> u32 {
        (self.now_us() / 1000) as u32
    }
}

fn rand_bytes(out: &mut [u8]) {
    for (i, o) in out.iter_mut().enumerate() {
        *o = (rng32() ^ ticks() >> (i & 7)) as u8;
    }
}

fn frame_out(tx: &mut Tx) -> &mut [u8] {
    &mut tx.0[wifi::TX_HDR..]
}

/// Whether a frame (802.11, from its header) is unicast data that isn't one of WPA2's key messages.
fn plain_data(f: &[u8]) -> bool {
    if f.len() < 2 || f[0] & 0x0C != 0x08 {
        return false;
    }
    let h = if f[0] & 0x80 != 0 { 26 } else { 24 };
    // The destination: address 3 when the frame goes to the AP (ToDS), else address 1. Group frames stay at 1 Mb/s.
    let da = if f[1] & 1 != 0 { 16 } else { 4 };
    if f.len() < h + 8 || f[da] & 1 != 0 {
        return false;
    }
    !(f[h + 6] == 0x88 && f[h + 7] == 0x8E)
}

/// The frame at frame_out(), len bytes, out; ack: the MAC waits for the receiver's ACK, and retries, each retry a rate
/// lower (the fallback tables, Radio::data_rate). At 1 Mb/s, or unicast data with an ACK at DATA_RATE.
#[cfg_attr(target_arch = "pi32v2", optimize(speed))]
fn transmit(count: &mut Count, tx: &mut Tx, len: u32, ack: u32) {
    if len == 0 {
        return;
    }
    let fast = ack != 0 && plain_data(&frame_out(tx)[..len as usize]);
    wifi::tx_prepare_rate(tx, len, 1, ack, if fast { DATA_RATE.read() } else { wifi::RATE_CCK1 });
    if wifi::tx(tx) == 0 {
        count.sent += 1;
    } else {
        count.send_errors += 1;
    }
}

fn send(count: &mut Count, tx: &mut Tx, len: u32) {
    transmit(count, tx, len, 1);
}

// ---- the networks heard ----

fn on_scan(list: &mut [Ap], scan_count: &mut usize, m: &[u8], rssi: i8) {
    let Some(h) = frames::beacon(m, wifi::channel()) else { return };
    let Some(ssid) = h.ssid else { return };
    if frames::hidden(ssid) {
        return;
    }
    let ap = match list[..*scan_count].iter().position(|a| a.ssid() == ssid) {
        Some(i) => &mut list[i],
        None => {
            if *scan_count == list.len() {
                return;
            }
            let ap = &mut list[*scan_count];
            *scan_count += 1;
            *ap = Ap::new();
            ap.ssid[..ssid.len()].copy_from_slice(ssid);
            ap.rssi = -128;
            ap
        }
    };
    if rssi > ap.rssi {
        ap.rssi = rssi;
        ap.bssid.copy_from_slice(h.bssid);
        ap.channel = h.channel as u8;
        ap.security = h.security;
    }
}

// ---- joining ----

fn on_find(s: &mut State, want: &[u8], m: &[u8], rssi: i8) {
    let Some(h) = frames::beacon(m, wifi::channel()) else { return };
    if h.ssid.unwrap_or(&[]) != want {
        return;
    }
    s.answers += u32::from(m[0] == 0x50);
    if rssi > s.found.rssi {
        s.found.rssi = rssi;
        s.found.bssid.copy_from_slice(h.bssid);
        s.found.channel = h.channel as u8;
        s.found.security = h.security;
    }
}

fn on_join(s: &mut State, tx: &mut Tx, f: &[u8]) {
    let mut tx_len = 0;
    // Joined too: the AP may ask for the handshake's last message again.
    if s.sta.rx_frame(f, frame_out(tx), &mut tx_len) == 1 && tx_len != 0 {
        send(&mut s.count, tx, tx_len);
    }
}

/// Whether a frame is the access point telling us to go (deauthentication, disassociation).
fn sent_away(s: &State, f: &[u8]) -> bool {
    f.len() >= 24 && (f[0] == 0xC0 || f[0] == 0xA0) && f[4..10] == s.mac && f[10..16] == s.found.bssid
}

fn on_data(s: &mut State, tx: &mut Tx, f: &[u8]) {
    let mut tx_len = 0;
    let len = f.len();
    if len < 32 || f[0] & 0x0C != 0x08 {
        return;
    }
    s.count.data += 1;
    let header = if f[0] & 0x80 != 0 { 26 } else { 24 };
    if len < header + 8 || !s.ip.early_filter(f) || !frames::lengths_fit(&f[header + 6..]) {
        return;
    }
    s.count.ours += 1;
    // EAPOL: a new group key.
    if f[header + 6] == 0x88 && f[header + 7] == 0x8E {
        if s.sta.rx_frame(f, frame_out(tx), &mut tx_len) == 1 {
            send(&mut s.count, tx, tx_len);
        }
        return;
    }
    let now = s.now_us();
    let got = s.ip.rx_frame(f, now, frame_out(tx), &mut tx_len);
    if got >= 0 {
        s.count.ip += 1;
    }
    if got == 1 {
        send(&mut s.count, tx, tx_len);
    }
}

fn build_auth(s: &mut State, b: &mut [u8]) -> u32 {
    s.sta.build_auth(b)
}

/// The station's association request, which is WPA2's: for an open network, without its RSN element, which it puts
/// last, and without the Privacy capability.
fn build_assoc(s: &mut State, b: &mut [u8]) -> u32 {
    let mut n = s.sta.build_assoc_req(b);
    if s.open_net && n >= 24 + 4 + 22 && b[n as usize - 22] == 0x30 {
        b[24] &= !0x10;
        n -= 22;
    }
    n
}

impl Radio {
    /// # Safety
    /// Called once: there's one radio, and this is the only reference to its state and its buffers.
    pub unsafe fn claim() -> Radio {
        // Safety: as the caller has said, these are the only references to them.
        unsafe { Radio { s: STATE.get(), dma: DMA.get() } }
    }

    /// Up to max frames waiting, each to f as its 802.11 frame, without the radio's header, with its RSSI.
    #[cfg_attr(target_arch = "pi32v2", optimize(speed))]
    fn receive(&mut self, max: u32, f: &mut dyn FnMut(&mut State, &mut Tx, &[u8], i8)) {
        let Dma { rx, tx } = &mut *self.dma;
        for _ in 0..max {
            let n = wifi::rx(rx, RX_MOST);
            if n <= 0 {
                return;
            }
            let fr = &rx.0[4..];
            let mpdu = wifi::rx_mpdu_len(fr) as usize;
            self.s.count.frames += 1;
            if mpdu + wifi::RXWI <= n as usize {
                f(self.s, tx, &fr[wifi::RXWI..wifi::RXWI + mpdu], wifi::rx_rssi(fr) as i8);
            }
        }
    }

    fn send(&mut self, build: impl FnOnce(&mut State, &mut [u8]) -> u32) {
        let len = build(self.s, frame_out(&mut self.dma.tx));
        send(&mut self.s.count, &mut self.dma.tx, len);
    }

    fn start(&mut self) {
        let s = &mut *self.s;
        if s.started {
            return;
        }
        fm1_time::init();
        s.t_last = ticks();
        power_up();
        // A locally administered address of the unit's own, from its flash's unique ID.
        let mut uid = [0u8; 8];
        if flash_init(1, 1) {
            flash_uid(&mut uid);
        }
        for i in 0..6 {
            s.mac[i] = uid[i] ^ uid[(i + 6) & 7] ^ 0x5a;
        }
        s.mac[0] = (s.mac[0] & 0xfc) | 0x02;
        s.found_regs.en = rd(WL_EN);
        s.found_regs.w28 = rd(WL_28);
        for (i, r) in s.found_regs.clock.iter_mut().enumerate() {
            *r = rd(WL_CLOCK + 4 * i as u32);
        }
        for (i, r) in s.found_regs.analog.iter_mut().enumerate() {
            *r = rd(WL_ANALOG + 4 * i as u32);
        }
        s.rf.cal_on = true;
        let t0 = ticks();
        fm1_ble::rf_init(&mut s.rf, &[&X106, &X107, &X108, &X187]);
        wifi::up();
        log!("radio up in ", ticks().wrapping_sub(t0) / TICKS_PER_US / 1000, " ms, calibration ", s.rf.scan_rc, " ",
            s.rf.trim_rc);
        s.started = true;
    }

    fn listen(&mut self, channel: u32, f: &mut dyn FnMut(&mut State, &mut Tx, &[u8], i8)) {
        wifi::set_channel(channel);
        let t0 = self.s.now_ms();
        while self.s.now_ms().wrapping_sub(t0) < LISTEN_MS {
            self.receive(24, f);
        }
        app::feed();
    }

    /// The networks heard on channels 1 to 13 into list, a name once (its strongest), strongest first, hidden ones
    /// left out: how many. progress is told after each channel, of 13. Starts the radio the first time.
    pub fn scan(&mut self, list: &mut [Ap], mut progress: impl FnMut(u32, u32)) -> usize {
        self.start();
        self.leave();
        wifi::mac_wr(wifi::RX_FILTER, wifi::RX_FILTER_ALL);
        let mut count = 0;
        for ch in 1..=13 {
            self.listen(ch, &mut |_, _, m, rssi| on_scan(list, &mut count, m, rssi));
            progress(ch, 13);
        }
        for i in 1..count {
            let mut j = i;
            while j != 0 && list[j].rssi > list[j - 1].rssi {
                list.swap(j, j - 1);
                j -= 1;
            }
        }
        log!("scan: ", count, " networks");
        count
    }

    /// A probe request naming the network: one that doesn't say its name in its beacons (a hidden one) answers it
    /// with a probe response that does. Broadcast, so nothing acknowledges it.
    fn probe(&mut self, ssid: &[u8]) {
        const RATES: [u8; 16] = [1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24, 50, 4, 0x30, 0x48, 0x60, 0x6c];
        let s = &mut *self.s;
        let b = frame_out(&mut self.dma.tx);
        b[..24].fill(0);
        b[0] = 0x40;
        b[4..10].fill(0xff);
        b[10..16].copy_from_slice(&s.mac);
        b[16..22].fill(0xff);
        b[22] = (s.probe_seq << 4) as u8;
        b[23] = (s.probe_seq >> 4) as u8;
        s.probe_seq = s.probe_seq.wrapping_add(1);
        let mut at = 24;
        b[at] = 0;
        b[at + 1] = ssid.len() as u8;
        at += 2;
        b[at..at + ssid.len()].copy_from_slice(ssid);
        at += ssid.len();
        b[at..at + RATES.len()].copy_from_slice(&RATES);
        transmit(&mut s.count, &mut self.dma.tx, (at + RATES.len()) as u32, 0);
    }

    /// Sends a request until the state moves on from state, a few times.
    fn step(&mut self, state: Station, build: fn(&mut State, &mut [u8]) -> u32) -> bool {
        self.send(build);
        let mut tries = 1;
        let mut t0 = self.s.now_ms();
        while self.s.sta.state == state {
            self.receive(24, &mut on_join_rx);
            if self.s.now_ms().wrapping_sub(t0) >= STEP_MS {
                let tried = tries;
                tries += 1;
                if tried >= STEP_TRIES {
                    return false;
                }
                t0 = self.s.now_ms();
                self.send(build);
            }
            app::feed();
        }
        true
    }

    /// None, or what failed.
    fn join_found(&mut self, want: &[u8]) -> Option<&'static str> {
        let mut why = "It didn't answer";
        self.s.count = NO_COUNT;
        for attempt in 1..=ATTEMPTS {
            let s = &mut *self.s;
            wifi_sta::set_mac_regs(&s.mac, &s.found.bssid, u32::from(s.found.channel));
            s.sta = Sta::new(s.mac, Some(rand_bytes));
            s.sta.set_pmk(&s.pmk, want);
            s.sta.set_ap(&s.found.bssid);
            s.sta.state = Station::Auth;
            self.send(|s, b| s.sta.build_deauth(b));
            let t0 = self.s.now_ms();
            while self.s.now_ms().wrapping_sub(t0) < 150 {
                self.receive(24, &mut |_, _, _, _| {});
            }
            if !self.step(Station::Auth, build_auth) || self.s.sta.state != Station::Assoc {
                let c = self.s.count;
                log!("no auth answer: ", c.frames, " frames heard, ", c.sent, " sent, ", c.send_errors, " send errors");
                continue;
            }
            if !self.step(Station::Assoc, build_assoc) || self.s.sta.state < Station::WaitM1 {
                why = "It turned the unit away";
                continue;
            }
            // Open: associated is joined. (The station now waits for WPA2's first key message, which won't come.)
            if self.s.open_net {
                return None;
            }
            let t0 = self.s.now_ms();
            while self.s.sta.state != Station::Connected
                && self.s.sta.state != Station::Failed
                && self.s.now_ms().wrapping_sub(t0) < HANDSHAKE_MS
            {
                self.receive(24, &mut on_join_rx);
                app::feed();
            }
            log!("join attempt ", attempt, ": state ", self.s.sta.state as u32);
            if self.s.sta.state == Station::Connected {
                return None;
            }
            // The AP checks our M2 with the key from the password: with the wrong one, it never sends M3.
            why = if self.s.sta.state == Station::WaitM3 { WRONG_PASSWORD } else { "It didn't start the handshake" };
        }
        // Associated, perhaps, but not joined: say so, rather than leave the router waiting.
        self.send(|s, b| s.sta.build_deauth(b));
        Some(why)
    }

    /// Joins and asks DHCP for an address: None, or why not, in words. status is told each step as it starts, and r
    /// says how far it got. Whether it's open or WPA2 is what the network says when heard; pass is ignored for an open
    /// one.
    pub fn join(&mut self, ssid: &[u8], pass: &[u8], mut status: impl FnMut(u8), r: &mut Joined) -> Option<&'static str> {
        *r = Joined::default();
        let mut at = |r: &mut Joined, step: u8| {
            r.step = step;
            status(step);
        };
        at(r, STEP_RADIO);
        self.start();
        self.leave();
        let began = self.s.now_ms();
        self.s.found = Ap::new();
        self.s.found.rssi = -128;
        self.s.answers = 0;
        at(r, STEP_FINDING);
        wifi::mac_wr(wifi::RX_FILTER, wifi::RX_FILTER_ALL);
        let mut pass_n = 0;
        while pass_n < FIND_PASSES && self.s.found.rssi == -128 {
            for ch in 1..=13 {
                wifi::set_channel(ch);
                self.probe(ssid);
                self.listen(ch, &mut |s, _, m, rssi| on_find(s, ssid, m, rssi));
            }
            pass_n += 1;
        }
        let found = self.s.found;
        if found.rssi == -128 {
            return Some("Not heard here");
        }
        r.rssi = found.rssi;
        r.channel = found.channel;
        log!(ssid, ": channel ", found.channel, ", ", i32::from(found.rssi), " dBm, security ", found.security, ", ",
            self.s.answers, " probe responses");
        if found.security == OTHER {
            return Some("Not WPA2: can't join it");
        }
        self.s.open_net = found.security == OPEN;
        if !self.s.open_net && pass.is_empty() {
            return Some("It needs a password");
        }
        wifi::set_channel(u32::from(found.channel));
        self.s.pmk = [0; 32];
        if !self.s.open_net {
            at(r, STEP_KEY);
            sha1hw::check();
            let t0 = self.s.now_ms();
            let s = &mut *self.s;
            s.job.begin(pass, ssid);
            while !s.job.step(256, &mut s.pmk) {
                app::feed();
            }
            log!("key made in ", self.s.now_ms().wrapping_sub(t0), " ms");
        }
        at(r, STEP_JOINING);
        wifi_sta::clear_hw_keys();
        if let Some(why) = self.join_found(ssid) {
            return Some(why);
        }
        self.s.joined = true;
        let t0 = self.s.now_ms();
        while self.s.now_ms().wrapping_sub(t0) < 300 {
            self.receive(24, &mut on_join_rx);
        }
        wifi::mac_wr(wifi::RX_FILTER, wifi::RX_FILTER_STA);
        at(r, STEP_ADDRESS);
        let s = &mut *self.s;
        s.ip = WifiIp::new(s.mac, found.bssid, Some(rand_bytes));
        s.ip.protect = !s.open_net;
        s.count = NO_COUNT;
        self.send(|s, b| s.ip.dhcp_start(b));
        self.s.ip.dhcp_t0 = self.s.now_us();
        let t0 = self.s.now_ms();
        let (mut offered, mut away) = (false, false);
        while self.s.ip.ip == 0 {
            self.receive(8, &mut |s, tx, f, _| {
                away |= sent_away(s, f);
                on_data(s, tx, f);
            });
            offered |= self.s.ip.dhcp_offered_ip != 0;
            self.send(|s, b| {
                let now = s.now_us();
                s.ip.poll(now, b)
            });
            if away || self.s.now_ms().wrapping_sub(t0) > DHCP_MS {
                let (c, ip) = (self.s.count, &self.s.ip);
                log!("no address", if away { " (sent away)" } else { "" }, ": ", c.frames, " frames, ", c.data, " data, ", c.ours, " ours, ", c.ip, " to IP; ", c.sent,
                    " sent, ", c.send_errors, " send errors; DHCP state ", ip.dhcp_state as u32, ", ", ip.dhcp_retries,
                    " tries");
                return Some(if away {
                    "Sent away by the router"
                } else if offered {
                    "Address offered, then lost"
                } else {
                    "No answer about an address"
                });
            }
            app::feed();
        }
        let ms = self.s.now_ms().wrapping_sub(began);
        let ip = &self.s.ip;
        (r.ip, r.gateway, r.dns, r.ms, r.step) = (ip.ip, ip.gw, ip.dns, ms, STEPS);
        log!("address ", Hex(ip.ip, 8), " gateway ", Hex(ip.gw, 8), " dns ", Hex(ip.dns, 8), ", ", ms, " ms");
        None
    }

    /// Leaves the network joined, if any.
    pub fn leave(&mut self) {
        if self.s.joined {
            self.send(|s, b| s.sta.build_deauth(b));
            wifi_sta::clear_hw_keys();
        }
        self.s.joined = false;
        // The next join starts at 1 Mb/s again: its DHCP, and retries that fall as far as 1 Mb/s.
        DATA_RATE.set(wifi::RATE_CCK1);
    }

    /// Leaves it, and turns the radio off as it was found: before an app returns, as what runs next doesn't expect it
    /// on. The next scan or join starts it again.
    pub fn off(&mut self) {
        if !self.s.started {
            return;
        }
        self.leave();
        let found = &self.s.found_regs;
        // The RF paths and BT off first, then the clock block and the analog settings as they were.
        wr(WL_EN, found.en);
        sync_cpu();
        wr(WL_28, found.w28);
        for (i, &v) in found.clock.iter().enumerate() {
            wr(WL_CLOCK + 4 * i as u32, v);
        }
        for (i, &v) in found.analog.iter().enumerate() {
            wr(WL_ANALOG + 4 * i as u32, v);
        }
        sync_cpu();
        self.s.started = false;
        log!("radio off");
    }
}

/// The way out for TCP's segments while serving (apps/share): their place in the transmit frame, and sending one.
/// (What follows is for an app serving on the network: the WiFi app itself doesn't use it.)
#[allow(dead_code)]
pub struct Segments<'a> {
    s: &'a mut State,
    tx: &'a mut Tx,
}

#[allow(dead_code)]
impl Segments<'_> {
    /// The segment's place in the frame, max bytes at most.
    pub fn room(&mut self, max: usize) -> &mut [u8] {
        let f = frame_out(self.tx);
        let end = (TCP_AT + max).min(f.len());
        &mut f[TCP_AT..end]
    }

    /// The segment at room(), len bytes, out to dst in its frame.
    pub fn out(&mut self, dst: u32, len: usize) {
        let n = self.s.ip.tcp_frame(dst, len, frame_out(self.tx));
        send(&mut self.s.count, self.tx, n);
    }

    /// A UDP datagram out (a multicast group's address goes to its MAC).
    pub fn udp(&mut self, src_port: u16, dst: u32, dst_port: u16, payload: &[u8]) {
        let n = self.s.ip.send_udp(src_port, dst, dst_port, payload, frame_out(self.tx));
        send(&mut self.s.count, self.tx, n);
    }
}

#[allow(dead_code)]
impl Radio {
    /// Our address, 0 with none.
    pub fn address(&self) -> u32 {
        self.s.ip.ip
    }

    /// The DNS server DHCP gave, 0 with none.
    pub fn dns(&self) -> u32 {
        self.s.ip.dns
    }

    /// The router DHCP gave, 0 with none.
    pub fn gateway(&self) -> u32 {
        self.s.ip.gw
    }

    /// Frames heard, data frames, ones for us, ones IP took, frames sent, send errors: since the address came.
    pub fn counts(&self) -> [u32; 6] {
        let c = self.s.count;
        [c.frames, c.data, c.ours, c.ip, c.sent, c.send_errors]
    }

    pub fn now_ms(&mut self) -> u32 {
        self.s.now_ms()
    }

    /// Unicast data at this rate from now on (a TXWI word 0: wifi::txwi), with the MAC's retries stepping down a rate
    /// each, to 1 Mb/s for CCK, by JieLi's fallback tables (Ralink's LG_FBK_CFG0 and 1: OFDM rate i to the one below,
    /// 6 Mb/s staying; CCK 11 to 5.5 to 2 to 1).
    pub fn data_rate(&mut self, w0: u32) {
        wifi::mac_wr(0x135C, 0xEDCB_A988);
        wifi::mac_wr(0x1360, (wifi::mac_rd(0x1360) & !0xFFFF) | 0x2100);
        DATA_RATE.set(w0);
    }

    /// What the supplies were before the radio's start set them (ANA_CON0, 5, 6, 9, WLDO12_AUTO).
    #[allow(dead_code)]
    pub fn power_found(&self) -> [u8; 5] {
        POWER_FOUND.read()
    }

    /// The radio's start-up, as numbers, for a test build to record: the ops run, BBP and RF-SPI poll timeouts, the VCO
    /// scan (found, band, comparator word), the calibration's results (scan, trim, mid bank, bank 121, RC codes, TX LO I
    /// and Q), and whether calibration was on.
    #[allow(dead_code)]
    pub fn figures(&self) -> [u32; 14] {
        let (st, c) = (&self.s.rf.stat, &self.s.rf.rfc);
        [st.ops, st.bbp_timeouts, st.spi_timeouts, u32::from(st.scan_found), u32::from(st.scan_band), st.scan_result,
            self.s.rf.scan_rc as u32, self.s.rf.trim_rc as u32, u32::from(c.mid), u32::from(c.bank121),
            u32::from(c.flt[0]) << 16 | u32::from(c.flt[1]) << 8 | u32::from(c.flt[2]), u32::from(c.txlo_i),
            u32::from(c.txlo_q), self.s.rf.cal_on as u32]
    }

    /// Once joined, for a server: TCP segments to our address let through, and mDNS.
    pub fn take_tcp(&mut self) {
        self.s.ip.tcp = true;
        self.s.ip.mdns = true;
        self.s.lost = false;
    }

    /// Datagrams to a UDP port of ours to hook, as serve() and joining hand frames on, for a client (apps/hubcheck's
    /// DNS): false with no port free.
    pub fn udp_hook(&mut self, port: u16, hook: crate::wifi_ip::UdpRx) -> bool {
        self.s.ip.udp_rx = Some(hook);
        self.s.ip.bind(port)
    }

    /// The router's MAC by ARP, asked up to 4 times, a second each: true once known. Without it, what goes off the
    /// network is sent to the access point's own address, which a router whose LAN address differs (a FRITZ!Box)
    /// drops. A server never needed it: its client's ARP request taught it. (apps/hubcheck's.)
    #[allow(dead_code)]
    pub fn resolve_gateway(&mut self) -> bool {
        let gw = self.s.ip.gw;
        if gw == 0 {
            return false;
        }
        for _ in 0..4 {
            if self.s.ip.knows(gw) {
                return true;
            }
            self.send(|s, b| s.ip.arp_request(gw, b));
            let t0 = self.s.now_ms();
            while !self.s.ip.knows(gw) && self.s.now_ms().wrapping_sub(t0) < 1000 {
                self.serve(16, &mut |_, _, _| {}, &mut |_, _, _, _| {});
                app::feed();
            }
        }
        self.s.ip.knows(gw)
    }

    /// Whether the access point told us to go since take_tcp().
    pub fn lost(&self) -> bool {
        self.s.lost
    }

    /// Serving, once joined: up to max frames waiting, each TCP segment to us to tcp (with the way out for what it
    /// sends), each mDNS datagram to mdns (its source address and port, its payload), the rest as joining does (ARP,
    /// DHCP, a new group key); then DHCP's timers (a lease renewed).
    #[cfg_attr(target_arch = "pi32v2", optimize(speed))]
    pub fn serve(&mut self, max: u32, tcp: &mut dyn FnMut(&mut Segments, u32, &[u8]),
        mdns: &mut dyn FnMut(&mut Segments, u32, u16, &[u8])) {
        self.receive(max, &mut |s, tx, f, _| {
            let len = f.len();
            if sent_away(s, f) {
                s.lost = true;
                return;
            }
            if len >= 32 && f[0] & 0x0C == 0x08 && s.ip.early_filter(f)
                && let Some((src, seg)) = s.ip.tcp_segment(f)
            {
                s.count.data += 1;
                tcp(&mut Segments { s, tx }, src, seg);
                return;
            }
            if len >= 32 && f[0] & 0x0C == 0x08 && s.ip.mdns
                && let Some((src, sport, _, crate::wifi_ip::MDNS_PORT, payload)) = s.ip.udp_datagram(f)
            {
                mdns(&mut Segments { s, tx }, src, sport, payload);
                return;
            }
            on_data(s, tx, f);
        });
        self.send(|s, b| {
            let now = s.now_us();
            s.ip.poll(now, b)
        });
    }

    /// The way out for TCP's segments, between frames (its timers, what the app wrote).
    pub fn segments(&mut self) -> Segments<'_> {
        Segments { s: self.s, tx: &mut self.dma.tx }
    }
}

/// on_join, as receive() hands frames on.
fn on_join_rx(s: &mut State, tx: &mut Tx, f: &[u8], _rssi: i8) {
    on_join(s, tx, f);
}
