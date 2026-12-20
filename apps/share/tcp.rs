// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Charles Vestal
//! A small TCP for the own IP layer (apps/wifi/wifi_ip.rs): one port listened on, up to CONNS connections, each with a
//! receive ring and a send ring of its own; or, for a client (apps/hubcheck), connections made from that port. Written from RFC 9293; ported from fm1-base's
//! wifi/wifi_tcp.c (the same author), which was tested against Linux's TCP with frames lost and on an FM-1.
//! - in: segments in order, and one block beyond a gap, kept in the receive ring's free part and told by SACK when the
//!   peer offers it; the window is the receive ring's free space; the MSS option read
//! - out: the send ring from its unacknowledged start, as much as the peer's window and MSS allow; a timeout sends again
//!   from the start (go-back-N, the timeout doubling: 250 ms to 4 s), so does a third duplicate ACK
//! - timestamps (RFC 7323) when the peer offers them, so it can time a segment sent again and keep its timeout short
//! - an active open ([`Tcp::connect`]), offering SACK and timestamps in its SYN, for a client
//! - not: window scaling, SACK's sending side, urgent data, TIME_WAIT
//!
//! No clock of its own: the caller says the time (ms) at each rx() and poll(). Segments go out through [`Wire`].

use kit::mem::copy;

pub const CONNS: usize = 2;
/// Each connection's receive ring and send ring (powers of two).
pub const RXB: usize = 32768;
pub const TXB: usize = 16384;

const F_FIN: u8 = 0x01;
const F_SYN: u8 = 0x02;
const F_RST: u8 = 0x04;
const F_PSH: u8 = 0x08;
const F_ACK: u8 = 0x10;

const RTO_FIRST: u32 = 250;
const RTO_MOST: u32 = 4000;
const RETRIES: u8 = 8;
const SYN_RETRIES: u8 = 5;
const IDLE_MS: u32 = 300_000;
const SEGS_A_PASS: u32 = 8;
/// With every slot taken, a new connection takes the one quiet longest, if it's been quiet this long (its client gets a
/// reset, and connects again when it needs to: macOS does).
const QUIET_MS: u32 = 2000;
const RXM: u32 = RXB as u32 - 1;
const TXM: u32 = TXB as u32 - 1;
const _: () = assert!(RXB.is_power_of_two() && TXB.is_power_of_two() && RXB <= 65535 * 2);

fn slt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
fn sgt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}
fn rd16(p: &[u8]) -> u32 {
    u32::from(p[0]) << 8 | u32::from(p[1])
}
fn rd32(p: &[u8]) -> u32 {
    u32::from_be_bytes([p[0], p[1], p[2], p[3]])
}
fn wr16(p: &mut [u8], v: u32) {
    p[..2].copy_from_slice(&(v as u16).to_be_bytes());
}
fn wr32(p: &mut [u8], v: u32) {
    p[..4].copy_from_slice(&v.to_be_bytes());
}

/// The one's-complement sum of the pseudo-header and the segment, folded.
#[cfg_attr(target_arch = "pi32v2", optimize(speed))]
fn tcp_sum(src: u32, dst: u32, seg: &[u8]) -> u32 {
    let mut s = (src >> 16) + (src & 0xFFFF) + (dst >> 16) + (dst & 0xFFFF) + 6 + seg.len() as u32;
    let mut pairs = seg.chunks_exact(2);
    for p in &mut pairs {
        s += u32::from(p[0]) << 8 | u32::from(p[1]);
    }
    if let [last] = pairs.remainder() {
        s += u32::from(*last) << 8;
    }
    while s >> 16 != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    s
}

/// Where segments go: room for one to dst (its TCP header's place, all of it writable; None: no way there now), then
/// it out, len bytes long.
pub trait Wire {
    fn segment(&mut self, dst: u32) -> Option<&mut [u8]>;
    fn send(&mut self, dst: u32, len: usize);
}

#[derive(Clone, Copy, PartialEq)]
pub enum State {
    Free,
    /// Our SYN sent (connect()).
    SynSent,
    SynRcvd,
    Established,
    /// The peer closed its side: what it sent can still be read.
    CloseWait,
    FinWait1,
    FinWait2,
    Closing,
    LastAck,
}

pub struct Conn {
    pub state: State,
    ack_due: bool,
    fin_queued: bool,
    retries: u8,
    dupacks: u8,
    ts_ok: bool,
    sack_ok: bool,
    rto_on: bool,
    pub rport: u16,
    mss: u16,
    pub rip: u32,
    pub num: u32,
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    snd_max: u32,
    snd_wnd: u32,
    fin_seq: u32,
    rcv_nxt: u32,
    adv: u32,
    ts_recent: u32,
    ooo_l: u32,
    ooo_r: u32,
    rto_ms: u32,
    rto_at: u32,
    heard: u32,
    rx_head: u32,
    rx_len: u32,
    tx_head: u32,
    tx_len: u32,
    rx: [u8; RXB],
    tx: [u8; TXB],
}

impl Conn {
    const fn new() -> Conn {
        Conn {
            state: State::Free, ack_due: false, fin_queued: false, retries: 0, dupacks: 0, ts_ok: false,
            sack_ok: false, rto_on: false, rport: 0, mss: 0, rip: 0, num: 0, iss: 0, snd_una: 0, snd_nxt: 0,
            snd_max: 0, snd_wnd: 0, fin_seq: 0, rcv_nxt: 0, adv: 0, ts_recent: 0, ooo_l: 0, ooo_r: 0, rto_ms: 0,
            rto_at: 0, heard: 0, rx_head: 0, rx_len: 0, tx_head: 0, tx_len: 0, rx: [0; RXB], tx: [0; TXB],
        }
    }

    fn wnd(&self) -> u32 {
        (RXB as u32 - self.rx_len).min(0xFFFF)
    }

    fn arm(&mut self, ms: u32) {
        self.rto_at = ms.wrapping_add(self.rto_ms);
        self.rto_on = true;
    }

    fn due(&self, ms: u32) -> bool {
        self.rto_on && ms.wrapping_sub(self.rto_at) as i32 >= 0
    }

    fn back_off(&mut self) {
        self.rto_ms = (self.rto_ms * 2).min(RTO_MOST);
    }

    /// Cleared for a new connection, the rings left as they are.
    fn clear(&mut self) {
        self.state = State::Free;
        self.ack_due = false;
        self.fin_queued = false;
        self.retries = 0;
        self.dupacks = 0;
        self.ts_ok = false;
        self.sack_ok = false;
        self.rto_on = false;
        self.ooo_l = 0;
        self.ooo_r = 0;
        self.rx_head = 0;
        self.rx_len = 0;
        self.tx_head = 0;
        self.tx_len = 0;
    }
}

#[derive(Clone, Copy, Default)]
pub struct Stats {
    pub seg_in: u32,
    pub seg_out: u32,
    pub bytes_in: u32,
    pub bytes_out: u32,
    pub retransmits: u32,
    pub timeouts: u32,
    pub fast: u32,
    pub dropped_order: u32,
    pub held: u32,
    pub bad_sum: u32,
    pub resets_out: u32,
    pub evicted: u32,
}

pub struct Tcp {
    /// The port listened on (0: none).
    pub port: u16,
    /// The MSS offered (what one received frame holds) and the most sent in a segment (what one sent frame holds).
    pub mss_in: u16,
    pub mss_out: u16,
    /// Our address (host order; 0: none, nothing taken).
    pub ip: u32,
    num: u32,
    /// The time, ms, for timestamps and timers: set by rx() and poll().
    ms: u32,
    pub rand: Option<fn() -> u32>,
    pub st: Stats,
    pub c: [Conn; CONNS],
}

/// One segment to send: its fields, and its data from a connection's send ring.
struct Seg {
    lport: u32,
    rip: u32,
    rport: u32,
    seq: u32,
    ack: u32,
    flags: u8,
    wnd: u32,
    syn_opts: bool,
}

impl Tcp {
    /// All zeros: a static of it takes no room in the app's file.
    pub const fn new() -> Tcp {
        Tcp {
            port: 0, mss_in: 0, mss_out: 0, ip: 0, num: 0, ms: 0, rand: None,
            st: Stats { seg_in: 0, seg_out: 0, bytes_in: 0, bytes_out: 0, retransmits: 0, timeouts: 0, fast: 0,
                dropped_order: 0, held: 0, bad_sum: 0, resets_out: 0, evicted: 0 },
            c: [const { Conn::new() }; CONNS],
        }
    }

    pub fn listen(&mut self, port: u16, mss_in: u16, mss_out: u16) {
        for c in &mut self.c {
            c.state = State::Free;
        }
        self.st = Stats::default();
        self.port = port;
        self.mss_in = mss_in;
        self.mss_out = mss_out;
    }

    /// One segment out: c's send ring from off (bytes after snd_una), len bytes. False if it couldn't go.
    #[cfg_attr(target_arch = "pi32v2", optimize(speed))]
    fn out(&mut self, w: &mut dyn Wire, s: &Seg, c: Option<usize>, off: u32, len: u32) -> bool {
        let (ms, mss_in, ip) = (self.ms, self.mss_in, self.ip);
        let conn = c.map(|i| &self.c[i]);
        let Some(p) = w.segment(s.rip) else { return false };
        let room = p.len() as u32;
        let mut o = [0u8; 40];
        let mut ol = 0usize;
        if s.syn_opts {
            o[..2].copy_from_slice(&[2, 4]);
            wr16(&mut o[2..], u32::from(mss_in));
            ol = 4;
            if conn.is_some_and(|c| c.sack_ok) {
                o[ol..ol + 4].copy_from_slice(&[1, 1, 4, 2]);
                ol += 4;
            }
        }
        if let Some(c) = conn {
            if c.ts_ok {
                o[ol..ol + 4].copy_from_slice(&[1, 1, 8, 10]);
                wr32(&mut o[ol + 4..], ms);
                wr32(&mut o[ol + 8..], c.ts_recent);
                ol += 12;
            }
            if c.sack_ok && !s.syn_opts && s.flags & F_ACK != 0 && c.ooo_r != c.ooo_l && 20 + ol as u32 + 12 + len <= room {
                o[ol..ol + 4].copy_from_slice(&[1, 1, 5, 10]);
                wr32(&mut o[ol + 4..], c.ooo_l);
                wr32(&mut o[ol + 8..], c.ooo_r);
                ol += 12;
            }
        }
        let hl = 20 + ol as u32;
        if room < hl || len > room - hl {
            return false;
        }
        wr16(&mut p[0..], s.lport);
        wr16(&mut p[2..], s.rport);
        wr32(&mut p[4..], s.seq);
        wr32(&mut p[8..], if s.flags & F_ACK != 0 { s.ack } else { 0 });
        p[12] = ((hl / 4) << 4) as u8;
        p[13] = s.flags;
        wr16(&mut p[14..], s.wnd);
        p[16..20].fill(0);
        p[20..hl as usize].copy_from_slice(&o[..ol]);
        if len != 0
            && let Some(c) = conn
        {
            let at = (c.tx_head + off) & TXM;
            let first = (TXB as u32 - at).min(len);
            let d = hl as usize;
            copy(&mut p[d..d + first as usize], &c.tx[at as usize..(at + first) as usize]);
            copy(&mut p[d + first as usize..d + len as usize], &c.tx[..(len - first) as usize]);
        }
        let sum = tcp_sum(ip, s.rip, &p[..(hl + len) as usize]);
        wr16(&mut p[16..], !sum & 0xFFFF);
        w.send(s.rip, (hl + len) as usize);
        self.st.seg_out += 1;
        if s.flags & F_RST != 0 {
            self.st.resets_out += 1;
        }
        true
    }

    fn seg(&self, i: usize, seq: u32, flags: u8) -> Seg {
        let c = &self.c[i];
        Seg { lport: u32::from(self.port), rip: c.rip, rport: u32::from(c.rport), seq, ack: c.rcv_nxt, flags,
            wnd: c.wnd(), syn_opts: false }
    }

    fn send_ack(&mut self, w: &mut dyn Wire, i: usize) {
        let s = self.seg(i, self.c[i].snd_nxt, F_ACK);
        if self.out(w, &s, Some(i), 0, 0) {
            let c = &mut self.c[i];
            c.adv = c.rcv_nxt.wrapping_add(s.wnd);
            c.ack_due = false;
        }
    }

    fn send_synack(&mut self, w: &mut dyn Wire, i: usize) {
        let mut s = self.seg(i, self.c[i].iss, F_SYN | F_ACK);
        s.syn_opts = true;
        if self.out(w, &s, Some(i), 0, 0) {
            let c = &mut self.c[i];
            c.adv = c.rcv_nxt.wrapping_add(s.wnd);
        }
    }

    fn send_syn(&mut self, w: &mut dyn Wire, i: usize) {
        let mut s = self.seg(i, self.c[i].iss, F_SYN);
        s.syn_opts = true;
        self.out(w, &s, Some(i), 0, 0);
    }

    /// An active open from our port (listen() set it, and the MSS) to rip:rport, at ms: the connection's slot, or None
    /// with every slot taken. It's Established once the peer answers; poll() sends the SYN again until then.
    #[allow(dead_code)] // apps/hubcheck's; Card Share only listens
    pub fn connect(&mut self, w: &mut dyn Wire, ms: u32, rip: u32, rport: u16) -> Option<usize> {
        let i = self.c.iter().position(|c| c.state == State::Free)?;
        self.ms = ms;
        self.num = self.num.wrapping_add(1).max(1);
        let iss = self.rand.map_or(0x1234_5678, |r| r());
        let num = self.num;
        let c = &mut self.c[i];
        c.clear();
        c.state = State::SynSent;
        c.rip = rip;
        c.rport = rport;
        c.num = num;
        c.iss = iss;
        c.snd_una = iss;
        c.snd_nxt = iss.wrapping_add(1);
        c.snd_max = c.snd_nxt;
        c.ts_ok = true; // offered in the SYN, kept if the peer offers them too
        c.sack_ok = true;
        c.rto_ms = RTO_FIRST;
        c.arm(ms);
        c.heard = ms;
        self.send_syn(w, i);
        Some(i)
    }

    /// A reset to the peer, the slot free.
    fn reset(&mut self, w: &mut dyn Wire, i: usize) {
        let mut s = self.seg(i, self.c[i].snd_nxt, F_RST | F_ACK);
        s.wnd = 0;
        self.out(w, &s, None, 0, 0);
        self.c[i].state = State::Free;
    }

    /// A reset answering a segment that belongs to nothing here.
    #[allow(clippy::too_many_arguments)]
    fn rst_reply(&mut self, w: &mut dyn Wire, lport: u32, rip: u32, rport: u32, seq: u32, ack: u32, flags: u8, len: u32) {
        if flags & F_RST != 0 {
            return;
        }
        let s = if flags & F_ACK != 0 {
            Seg { lport, rip, rport, seq: ack, ack: 0, flags: F_RST, wnd: 0, syn_opts: false }
        } else {
            let n = len + u32::from(flags & F_SYN != 0) + u32::from(flags & F_FIN != 0);
            Seg { lport, rip, rport, seq: 0, ack: seq.wrapping_add(n), flags: F_RST | F_ACK, wnd: 0, syn_opts: false }
        };
        self.out(w, &s, None, 0, 0);
    }

    /// A TCP segment to us (src -> dst, host order; seg: its header and data), at ms.
    #[cfg_attr(target_arch = "pi32v2", optimize(speed))]
    pub fn rx(&mut self, w: &mut dyn Wire, ms: u32, src: u32, dst: u32, seg: &[u8]) {
        let n = seg.len() as u32;
        if self.ip == 0 || dst != self.ip || n < 20 {
            return;
        }
        let hl = u32::from(seg[12] >> 4) * 4;
        if !(20..=n).contains(&hl) {
            return;
        }
        if tcp_sum(src, dst, seg) != 0xFFFF {
            self.st.bad_sum += 1;
            return;
        }
        self.ms = ms;
        self.st.seg_in += 1;
        let (sport, dport, seq, ack, flags, wnd) =
            (rd16(seg), rd16(&seg[2..]), rd32(&seg[4..]), rd32(&seg[8..]), seg[13], rd16(&seg[14..]));
        let data = &seg[hl as usize..];
        let dlen = data.len() as u32;
        let (mss, tsval, opt_ts, opt_sack) = parse_opts(&seg[..hl as usize]);

        let found = self.c.iter().position(|c| c.state != State::Free && c.rip == src && u32::from(c.rport) == sport);
        if self.port == 0 || dport != u32::from(self.port) {
            self.rst_reply(w, dport, src, sport, seq, ack, flags, dlen);
            return;
        }
        let Some(i) = found else {
            if flags & (F_SYN | F_ACK | F_RST) != F_SYN {
                self.rst_reply(w, dport, src, sport, seq, ack, flags, dlen);
                return;
            }
            let free = self.c.iter().position(|c| c.state == State::Free);
            let i = match free {
                Some(i) => i,
                None => {
                    let quiet = (0..CONNS).filter(|&k| self.c[k].tx_len == 0 && ms.wrapping_sub(self.c[k].heard) >= QUIET_MS)
                        .max_by_key(|&k| ms.wrapping_sub(self.c[k].heard));
                    let Some(k) = quiet else { return }; // (all busy: the client tries again)
                    self.reset(w, k);
                    self.st.evicted += 1;
                    k
                }
            };
            self.num = self.num.wrapping_add(1).max(1);
            let iss = self.rand.map_or(0x1234_5678, |r| r());
            let mss_out = u32::from(self.mss_out);
            let num = self.num;
            let c = &mut self.c[i];
            c.clear();
            c.state = State::SynRcvd;
            c.rip = src;
            c.rport = sport as u16;
            c.num = num;
            c.rcv_nxt = seq.wrapping_add(1);
            c.iss = iss;
            c.snd_una = iss;
            c.snd_nxt = iss.wrapping_add(1);
            c.snd_max = c.snd_nxt;
            c.snd_wnd = wnd;
            c.ts_ok = opt_ts;
            c.sack_ok = opt_sack;
            c.ts_recent = tsval;
            let m = mss.min(mss_out).saturating_sub(if opt_ts { 12 } else { 0 });
            c.mss = m.max(64) as u16;
            c.rto_ms = RTO_FIRST;
            c.arm(ms);
            c.heard = ms;
            self.send_synack(w, i);
            return;
        };

        {
            let c = &mut self.c[i];
            c.heard = ms;
            if c.ts_ok && opt_ts && !slt(tsval, c.ts_recent) && !sgt(seq, c.rcv_nxt) {
                c.ts_recent = tsval;
            }
        }
        if self.c[i].state == State::SynSent {
            let c = &mut self.c[i];
            if flags & F_ACK != 0 && ack != c.iss.wrapping_add(1) {
                if flags & F_RST == 0 {
                    self.rst_reply(w, dport, src, sport, seq, ack, flags, dlen);
                }
                return;
            }
            if flags & F_RST != 0 {
                if flags & F_ACK != 0 {
                    c.state = State::Free; // refused
                }
                return;
            }
            if flags & (F_SYN | F_ACK) != F_SYN | F_ACK {
                return; // (a simultaneous open isn't needed)
            }
            c.state = State::Established;
            c.rcv_nxt = seq.wrapping_add(1);
            c.snd_una = c.iss.wrapping_add(1);
            c.snd_wnd = wnd;
            c.ts_ok = opt_ts;
            c.sack_ok = opt_sack;
            c.ts_recent = tsval;
            let m = mss.min(u32::from(self.mss_out)).saturating_sub(if opt_ts { 12 } else { 0 });
            c.mss = m.max(64) as u16;
            c.rto_on = false;
            c.retries = 0;
            c.rto_ms = RTO_FIRST;
            self.send_ack(w, i);
            return;
        }
        if self.c[i].state == State::SynRcvd {
            if flags & F_RST != 0 {
                self.c[i].state = State::Free;
                return;
            }
            if flags & (F_SYN | F_ACK) == F_SYN {
                if seq.wrapping_add(1) == self.c[i].rcv_nxt {
                    self.send_synack(w, i); // our SYN-ACK was lost
                }
                return;
            }
            if flags & F_ACK == 0 {
                return;
            }
            if ack != self.c[i].iss.wrapping_add(1) {
                self.rst_reply(w, dport, src, sport, seq, ack, flags, dlen);
                return;
            }
            let c = &mut self.c[i];
            c.state = State::Established;
            c.snd_una = c.iss.wrapping_add(1);
            c.snd_wnd = wnd;
            c.rto_on = false;
            c.retries = 0;
            c.rto_ms = RTO_FIRST;
        }

        let c = &mut self.c[i];
        if flags & F_RST != 0 {
            let w_ = c.wnd().max(1);
            if !slt(seq, c.rcv_nxt) && slt(seq, c.rcv_nxt.wrapping_add(w_)) {
                c.state = State::Free;
            }
            return;
        }
        if flags & F_SYN != 0 {
            c.ack_due = true; // a SYN in a synchronized state: an ACK, nothing else
            return;
        }
        if flags & F_ACK == 0 {
            return;
        }

        // what the peer acknowledges
        if sgt(ack, c.snd_max) {
            c.ack_due = true;
            return;
        }
        if sgt(ack, c.snd_una) {
            let acked = ack.wrapping_sub(c.snd_una);
            let d = acked.min(c.tx_len);
            let fin_acked = c.fin_queued && sgt(ack, c.fin_seq);
            c.tx_head = (c.tx_head + d) & TXM;
            c.tx_len -= d;
            c.snd_una = ack;
            if slt(c.snd_nxt, c.snd_una) {
                c.snd_nxt = c.snd_una;
            }
            c.retries = 0;
            c.dupacks = 0;
            c.rto_ms = RTO_FIRST;
            if c.snd_una != c.snd_max {
                c.arm(ms);
            } else {
                c.rto_on = false;
            }
            c.snd_wnd = wnd;
            self.st.bytes_out = self.st.bytes_out.wrapping_add(d);
            if fin_acked {
                match c.state {
                    State::FinWait1 => c.state = State::FinWait2,
                    State::Closing | State::LastAck => {
                        c.state = State::Free;
                        return;
                    }
                    _ => {}
                }
            }
        } else if ack == c.snd_una {
            if dlen == 0 && flags & F_FIN == 0 && c.snd_una != c.snd_max && wnd == c.snd_wnd {
                c.dupacks += 1;
                if c.dupacks == 3 {
                    c.snd_nxt = c.snd_una; // fast retransmit
                    self.st.fast += 1;
                }
            }
            c.snd_wnd = wnd;
        }

        // what the peer sends
        if dlen == 0 && flags & F_FIN == 0 {
            return;
        }
        c.ack_due = true;
        if !matches!(c.state, State::Established | State::FinWait1 | State::FinWait2) {
            return;
        }
        let off = c.rcv_nxt.wrapping_sub(seq) as i32;
        if off < 0 {
            // beyond a gap: kept in the ring's free part, as one block
            let gap = off.unsigned_abs();
            let room = RXB as u32 - c.rx_len;
            if gap >= room || dlen == 0 {
                self.st.dropped_order += 1;
                return;
            }
            let take = dlen.min(room - gap);
            let (l, r) = (seq, seq.wrapping_add(take));
            if c.ooo_l != c.ooo_r && (sgt(l, c.ooo_r) || slt(r, c.ooo_l)) {
                self.st.dropped_order += 1; // a second block: not kept (the sender sends it again)
                return;
            }
            let at = (c.rx_head + c.rx_len + gap) & RXM;
            let first = (RXB as u32 - at).min(take);
            copy(&mut c.rx[at as usize..(at + first) as usize], &data[..first as usize]);
            copy(&mut c.rx[..(take - first) as usize], &data[first as usize..take as usize]);
            if c.ooo_l == c.ooo_r {
                (c.ooo_l, c.ooo_r) = (l, r);
            } else {
                if slt(l, c.ooo_l) {
                    c.ooo_l = l;
                }
                if sgt(r, c.ooo_r) {
                    c.ooo_r = r;
                }
            }
            self.st.held += 1;
            return;
        }
        let off = off as u32;
        if off > dlen {
            return;
        }
        let take = (dlen - off).min(RXB as u32 - c.rx_len);
        if take != 0 {
            let at = (c.rx_head + c.rx_len) & RXM;
            let first = (RXB as u32 - at).min(take);
            let src_ = &data[off as usize..(off + take) as usize];
            copy(&mut c.rx[at as usize..(at + first) as usize], &src_[..first as usize]);
            copy(&mut c.rx[..(take - first) as usize], &src_[first as usize..]);
            c.rx_len += take;
            c.rcv_nxt = c.rcv_nxt.wrapping_add(take);
            self.st.bytes_in = self.st.bytes_in.wrapping_add(take);
        }
        if c.ooo_l != c.ooo_r && !sgt(c.ooo_l, c.rcv_nxt) {
            // the gap filled: the block joins on
            if sgt(c.ooo_r, c.rcv_nxt) {
                let more = c.ooo_r.wrapping_sub(c.rcv_nxt);
                c.rx_len += more;
                c.rcv_nxt = c.rcv_nxt.wrapping_add(more);
                self.st.bytes_in = self.st.bytes_in.wrapping_add(more);
            }
            (c.ooo_l, c.ooo_r) = (0, 0);
        }
        if flags & F_FIN != 0 && off + take == dlen {
            c.rcv_nxt = c.rcv_nxt.wrapping_add(1);
            match c.state {
                State::Established => c.state = State::CloseWait,
                State::FinWait1 => c.state = State::Closing,
                State::FinWait2 => {
                    self.send_ack(w, i); // both sides done: no TIME_WAIT
                    self.c[i].state = State::Free;
                }
                _ => {}
            }
        }
    }

    /// The timers, and what's owed sent: once a main-loop pass, after the frames received.
    #[cfg_attr(target_arch = "pi32v2", optimize(speed))]
    pub fn poll(&mut self, w: &mut dyn Wire, ms: u32) {
        self.ms = ms;
        for i in 0..CONNS {
            let c = &mut self.c[i];
            if c.state == State::Free {
                continue;
            }
            if c.state == State::SynRcvd || c.state == State::SynSent {
                if c.due(ms) {
                    c.retries += 1;
                    if c.retries > SYN_RETRIES {
                        c.state = State::Free;
                        continue;
                    }
                    c.back_off();
                    c.arm(ms);
                    if c.state == State::SynSent {
                        self.send_syn(w, i);
                    } else {
                        self.send_synack(w, i);
                    }
                }
                continue;
            }
            if ms.wrapping_sub(c.heard) > IDLE_MS {
                self.reset(w, i);
                continue;
            }
            let mut probe = false;
            let sent0 = c.snd_nxt.wrapping_sub(c.snd_una).min(c.tx_len);
            let unsent = c.tx_len - sent0;
            if c.snd_una != c.snd_max {
                if c.due(ms) {
                    self.st.timeouts += 1;
                    c.retries += 1;
                    if c.retries > RETRIES {
                        self.reset(w, i);
                        continue;
                    }
                    c.back_off();
                    c.arm(ms);
                    c.snd_nxt = c.snd_una; // go back
                    probe = c.snd_wnd == 0;
                }
            } else if c.snd_wnd == 0 && unsent != 0 {
                // the peer's window shut with data waiting: probe it now and then
                if !c.rto_on {
                    c.arm(ms);
                } else if c.due(ms) {
                    probe = true;
                    c.back_off();
                    c.arm(ms);
                }
            } else {
                c.rto_on = false;
            }
            for _ in 0..SEGS_A_PASS {
                let c = &self.c[i];
                let sent = c.snd_nxt.wrapping_sub(c.snd_una);
                if sent < c.tx_len {
                    let win = c.snd_una.wrapping_add(c.snd_wnd).wrapping_sub(c.snd_nxt) as i32;
                    let mut wv = win.max(0) as u32;
                    if wv == 0 && probe {
                        wv = 1;
                        probe = false;
                    }
                    let n = (c.tx_len - sent).min(u32::from(c.mss)).min(wv);
                    if n == 0 {
                        break;
                    }
                    let flags = F_ACK | if sent + n == c.tx_len { F_PSH } else { 0 };
                    let s = self.seg(i, c.snd_nxt, flags);
                    if !self.out(w, &s, Some(i), sent, n) {
                        break;
                    }
                    let c = &mut self.c[i];
                    if slt(c.snd_nxt, c.snd_max) {
                        self.st.retransmits += 1;
                    }
                    c.adv = c.rcv_nxt.wrapping_add(s.wnd);
                    c.ack_due = false;
                    c.snd_nxt = c.snd_nxt.wrapping_add(n);
                    if sgt(c.snd_nxt, c.snd_max) {
                        c.snd_max = c.snd_nxt;
                    }
                    if !c.rto_on {
                        c.arm(ms);
                    }
                    continue;
                }
                if c.fin_queued && c.snd_nxt == c.fin_seq {
                    let s = self.seg(i, c.fin_seq, F_FIN | F_ACK);
                    if !self.out(w, &s, Some(i), 0, 0) {
                        break;
                    }
                    let c = &mut self.c[i];
                    c.adv = c.rcv_nxt.wrapping_add(s.wnd);
                    c.ack_due = false;
                    c.snd_nxt = c.fin_seq.wrapping_add(1);
                    if sgt(c.snd_nxt, c.snd_max) {
                        c.snd_max = c.snd_nxt;
                    }
                    match c.state {
                        State::Established => c.state = State::FinWait1,
                        State::CloseWait => c.state = State::LastAck,
                        _ => {}
                    }
                    if !c.rto_on {
                        c.arm(ms);
                    }
                }
                break;
            }
            if self.c[i].ack_due {
                self.send_ack(w, i);
            }
        }
    }

    /// Every connection dropped (the address gone), each peer told if it can be reached.
    pub fn reset_all(&mut self, w: &mut dyn Wire) {
        for i in 0..CONNS {
            if self.c[i].state != State::Free {
                self.reset(w, i);
            }
        }
    }

    /// Every connection forgotten at once, no one told (the radio gone).
    pub fn forget_all(&mut self) {
        for c in &mut self.c {
            c.state = State::Free;
        }
    }

    /// Connection i's number while it can be read or written, else 0.
    pub fn conn(&self, i: usize) -> u32 {
        let c = &self.c[i];
        if matches!(c.state, State::Established | State::CloseWait) { c.num } else { 0 }
    }

    /// The bytes waiting.
    pub fn avail(&self, i: usize) -> usize {
        let c = &self.c[i];
        if c.state == State::Free { 0 } else { c.rx_len as usize }
    }

    /// A copy of to.len() bytes from off on, left waiting: how many.
    pub fn peek(&self, i: usize, off: usize, to: &mut [u8]) -> usize {
        let c = &self.c[i];
        if c.state == State::Free || off >= c.rx_len as usize {
            return 0;
        }
        let n = to.len().min(c.rx_len as usize - off);
        let at = ((c.rx_head as usize) + off) & RXM as usize;
        let first = (RXB - at).min(n);
        copy(&mut to[..first], &c.rx[at..at + first]);
        copy(&mut to[first..n], &c.rx[..n - first]);
        n
    }

    /// n bytes done with.
    pub fn take(&mut self, i: usize, n: usize) {
        let mss_in = u32::from(self.mss_in);
        let c = &mut self.c[i];
        if c.state == State::Free {
            return;
        }
        let n = (n as u32).min(c.rx_len);
        c.rx_head = (c.rx_head + n) & RXM;
        c.rx_len -= n;
        let was = if sgt(c.adv, c.rcv_nxt) { c.adv.wrapping_sub(c.rcv_nxt) } else { 0 };
        if c.wnd() >= was + mss_in.min(RXB as u32 / 2) {
            c.ack_due = true; // the window opened by a segment or more: say so
        }
    }

    /// The peer closed its side, and everything it sent was taken.
    pub fn eof(&self, i: usize) -> bool {
        let c = &self.c[i];
        c.state == State::CloseWait && c.rx_len == 0
    }

    /// Room in the send ring.
    pub fn space(&self, i: usize) -> usize {
        let c = &self.c[i];
        if c.fin_queued || !matches!(c.state, State::Established | State::CloseWait) {
            return 0;
        }
        TXB - c.tx_len as usize
    }

    /// Bytes into the send ring: how many fit.
    pub fn write(&mut self, i: usize, from: &[u8]) -> usize {
        let n = from.len().min(self.space(i));
        let c = &mut self.c[i];
        if n == 0 {
            return 0;
        }
        let at = ((c.tx_head + c.tx_len) & TXM) as usize;
        let first = (TXB - at).min(n);
        copy(&mut c.tx[at..at + first], &from[..first]);
        copy(&mut c.tx[..n - first], &from[first..n]);
        c.tx_len += n as u32;
        n
    }

    /// A FIN after what was written.
    pub fn close(&mut self, w: &mut dyn Wire, i: usize) {
        let c = &mut self.c[i];
        match c.state {
            State::SynRcvd | State::SynSent => self.reset(w, i),
            State::Established | State::CloseWait if !c.fin_queued => {
                c.fin_queued = true;
                c.fin_seq = c.snd_una.wrapping_add(c.tx_len);
            }
            _ => {}
        }
    }

    /// A reset: the connection free at once.
    pub fn abort(&mut self, w: &mut dyn Wire, i: usize) {
        if self.c[i].state != State::Free {
            self.reset(w, i);
        }
    }
}

/// The options: the MSS (536 without one), the peer's timestamp and whether it sent one, whether it offers SACK.
fn parse_opts(h: &[u8]) -> (u32, u32, bool, bool) {
    let (mut mss, mut tsval, mut ts, mut sack) = (536, 0, false, false);
    let mut o = 20;
    while o < h.len() {
        let kind = h[o];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            o += 1;
            continue;
        }
        if o + 1 >= h.len() {
            break;
        }
        let l = usize::from(h[o + 1]);
        if l < 2 || o + l > h.len() {
            break;
        }
        match (kind, l) {
            (2, 4) => mss = rd16(&h[o + 2..]),
            (8, 10) => {
                tsval = rd32(&h[o + 2..]);
                ts = true;
            }
            (4, 2) => sack = true,
            _ => {}
        }
        o += l;
    }
    (mss, tsval, ts, sack)
}
