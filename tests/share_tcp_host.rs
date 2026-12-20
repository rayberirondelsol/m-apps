// SPDX-License-Identifier: MIT
//! apps/share/tcp.rs on a computer, against a small client written here: a simulated network that loses, delays and
//! reorders segments both ways, data echoed back through the server, and the edges (a closed port, a bad checksum, a
//! full table, a quiet connection pushed out, an idle one dropped, odd options), and the client's active open.
#[allow(dead_code)]
#[path = "../apps/share/tcp.rs"]
mod tcp;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use tcp::{CONNS, State, Tcp, Wire};

static FAILED: AtomicBool = AtomicBool::new(false);

macro_rules! check {
    ($x:expr) => {
        if !($x) {
            println!("{}:{}: {}", file!(), line!(), stringify!($x));
            FAILED.store(true, Ordering::Relaxed);
        }
    };
}

const US: u32 = 0xC0A8_0105;
const THEM: u32 = 0xC0A8_0109;
const PORT: u16 = 445;
const SYN: u8 = 0x02;
const FIN: u8 = 0x01;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

fn sum(src: u32, dst: u32, seg: &[u8]) -> u16 {
    let mut s = (src >> 16) + (src & 0xFFFF) + (dst >> 16) + (dst & 0xFFFF) + 6 + seg.len() as u32;
    for p in seg.chunks(2) {
        s += u32::from(p[0]) << 8 | u32::from(*p.get(1).unwrap_or(&0));
    }
    while s >> 16 != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    s as u16
}

/// A segment from the client's port to the server's, with options and data, its checksum in.
fn segment(sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, wnd: u16, opts: &[u8], data: &[u8]) -> Vec<u8> {
    let mut o = opts.to_vec();
    while o.len() % 4 != 0 {
        o.push(1);
    }
    let mut s = Vec::new();
    s.extend_from_slice(&sport.to_be_bytes());
    s.extend_from_slice(&dport.to_be_bytes());
    s.extend_from_slice(&seq.to_be_bytes());
    s.extend_from_slice(&ack.to_be_bytes());
    s.push((((20 + o.len()) / 4) << 4) as u8);
    s.push(flags);
    s.extend_from_slice(&wnd.to_be_bytes());
    s.extend_from_slice(&[0, 0, 0, 0]);
    s.extend_from_slice(&o);
    s.extend_from_slice(data);
    let c = !sum(THEM, US, &s);
    s[16..18].copy_from_slice(&c.to_be_bytes());
    s
}

/// A segment the server sent, read: its fields, options' timestamp and SACK block, data.
struct Got {
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    wnd: u32,
    mss: Option<u32>,
    sack_ok: bool,
    ts: Option<(u32, u32)>,
    sack: Option<(u32, u32)>,
    data: Vec<u8>,
}

fn read(s: &[u8]) -> Got {
    let r16 = |p: &[u8]| u32::from(p[0]) << 8 | u32::from(p[1]);
    let r32 = |p: &[u8]| u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
    check!(sum(US, THEM, s) == 0xFFFF);
    let hl = usize::from(s[12] >> 4) * 4;
    let mut g = Got { sport: r16(s) as u16, dport: r16(&s[2..]) as u16, seq: r32(&s[4..]), ack: r32(&s[8..]),
        flags: s[13], wnd: r16(&s[14..]), mss: None, sack_ok: false, ts: None, sack: None, data: s[hl..].to_vec() };
    let mut o = 20;
    while o < hl {
        match s[o] {
            0 => break,
            1 => o += 1,
            k => {
                let l = usize::from(s[o + 1]);
                match k {
                    2 => g.mss = Some(r16(&s[o + 2..])),
                    4 => g.sack_ok = true,
                    5 => g.sack = Some((r32(&s[o + 2..]), r32(&s[o + 6..]))),
                    8 => g.ts = Some((r32(&s[o + 2..]), r32(&s[o + 6..]))),
                    _ => {}
                }
                o += l.max(2);
            }
        }
    }
    g
}

/// The server's way out: what it sends lands in a queue, all of it kept.
struct Out {
    buf: [u8; 1600],
    sent: Vec<Vec<u8>>,
}

impl Wire for Out {
    fn segment(&mut self, dst: u32) -> Option<&mut [u8]> {
        check!(dst == THEM);
        Some(&mut self.buf[..1460 + 60])
    }
    fn send(&mut self, _dst: u32, len: usize) {
        self.sent.push(self.buf[..len].to_vec());
    }
}

fn out() -> Out {
    Out { buf: [0; 1600], sent: Vec::new() }
}

fn server() -> Box<Tcp> {
    let mut t = Box::new(Tcp::new());
    t.ip = US;
    t.listen(PORT, 1460, 1460);
    t
}

/// A deterministic random number.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) as u32
    }
    fn chance(&mut self, p: f64) -> bool {
        f64::from(self.next()) / f64::from(1u32 << 31) < p
    }
}

/// The client: one connection, sending `data` and reading back as much (in order only; out of order is dropped, so
/// the server's resending is what gets it through), go-back-N on a timeout, a FIN when all of it came back.
struct Client {
    port: u16,
    opts: bool,
    iss: u32,
    data: Vec<u8>,
    una: u32,
    nxt: u32,
    peer_wnd: u32,
    rcv_nxt: u32,
    got: Vec<u8>,
    established: bool,
    fin_sent: bool,
    fin_acked: bool,
    peer_fin: bool,
    reset: bool,
    timer: u32,
    ts_recent: u32,
    acks_due: bool,
}

impl Client {
    fn new(port: u16, opts: bool, data: Vec<u8>) -> Client {
        Client { port, opts, iss: 1000, data, una: 0, nxt: 0, peer_wnd: 0, rcv_nxt: 0, got: Vec::new(),
            established: false, fin_sent: false, fin_acked: false, peer_fin: false, reset: false, timer: 0,
            ts_recent: 0, acks_due: false }
    }

    fn opts(&self, ms: u32, syn: bool) -> Vec<u8> {
        let mut o = Vec::new();
        if syn {
            o.extend_from_slice(&[2, 4, 0x05, 0xB4]);
            if self.opts {
                o.extend_from_slice(&[4, 2]);
            }
        }
        if self.opts {
            o.extend_from_slice(&[1, 1, 8, 10]);
            o.extend_from_slice(&ms.to_be_bytes());
            o.extend_from_slice(&self.ts_recent.to_be_bytes());
        }
        o
    }

    /// What it sends now, at ms.
    fn send(&mut self, ms: u32, net: &mut Vec<Vec<u8>>) {
        if self.reset {
            return;
        }
        let ack = self.rcv_nxt;
        if !self.established {
            if ms >= self.timer {
                net.push(segment(self.port, PORT, self.iss, 0, SYN, 65535, &self.opts(ms, true), &[]));
                self.timer = ms + 300;
            }
            return;
        }
        let base = self.iss.wrapping_add(1);
        if self.una < self.nxt && ms >= self.timer {
            self.nxt = self.una; // go back
            self.timer = ms + 300;
        }
        let mut burst = 0;
        while (self.nxt as usize) < self.data.len() && burst < 8 {
            let win_end = self.una + self.peer_wnd;
            let n = (self.data.len() as u32 - self.nxt).min(1000).min(win_end.saturating_sub(self.nxt));
            if n == 0 {
                break;
            }
            let d = &self.data[self.nxt as usize..(self.nxt + n) as usize];
            net.push(segment(self.port, PORT, base.wrapping_add(self.nxt), ack, ACK, 65535, &self.opts(ms, false), d));
            if self.una == self.nxt {
                self.timer = ms + 300;
            }
            self.nxt += n;
            burst += 1;
            self.acks_due = false;
        }
        let done = self.una as usize == self.data.len() && self.got.len() == self.data.len();
        if done && (!self.fin_sent || (!self.fin_acked && ms >= self.timer)) {
            let seq = base.wrapping_add(self.data.len() as u32);
            net.push(segment(self.port, PORT, seq, ack, FIN | ACK, 65535, &self.opts(ms, false), &[]));
            self.fin_sent = true;
            self.timer = ms + 300;
            self.acks_due = false;
        }
        if self.acks_due {
            let seq = base.wrapping_add(self.nxt + u32::from(self.fin_sent));
            net.push(segment(self.port, PORT, seq, ack, ACK, 65535, &self.opts(ms, false), &[]));
            self.acks_due = false;
        }
    }

    fn receive(&mut self, s: &[u8]) {
        let g = read(s);
        check!(g.sport == PORT && g.dport == self.port);
        if let Some((tsval, _)) = g.ts {
            self.ts_recent = tsval;
        }
        if g.flags & RST != 0 {
            self.reset = true;
            return;
        }
        if g.flags & SYN != 0 {
            check!(g.flags & ACK != 0 && g.ack == self.iss.wrapping_add(1));
            check!(g.mss == Some(1460));
            check!(g.sack_ok == self.opts && g.ts.is_some() == self.opts);
            if !self.established {
                self.established = true;
                self.rcv_nxt = g.seq.wrapping_add(1);
                self.peer_wnd = g.wnd;
                self.timer = 0;
            }
            self.acks_due = true;
            return;
        }
        let base = self.iss.wrapping_add(1);
        let acked = g.ack.wrapping_sub(base);
        if acked as usize > self.data.len() {
            check!(self.fin_sent && acked as usize == self.data.len() + 1);
            self.fin_acked = true;
            self.una = self.data.len() as u32;
        } else if acked > self.una {
            self.una = acked;
            self.timer = self.timer.max(1); // progress: a new timeout from the next send
        }
        if self.nxt < self.una {
            self.nxt = self.una;
        }
        self.peer_wnd = g.wnd;
        // The MSS the server keeps to: ours (1460), less the timestamp option.
        check!(g.data.len() <= 1460 - if self.opts { 12 } else { 0 });
        if !g.data.is_empty() {
            if g.seq == self.rcv_nxt {
                self.got.extend_from_slice(&g.data);
                self.rcv_nxt = self.rcv_nxt.wrapping_add(g.data.len() as u32);
            }
            self.acks_due = true;
        }
        if g.flags & FIN != 0 && (self.peer_fin || g.seq.wrapping_add(g.data.len() as u32) == self.rcv_nxt) {
            if !self.peer_fin {
                self.peer_fin = true;
                self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            }
            self.acks_due = true;
        }
    }
}

/// The server's side: what each connection receives, echoed back; closed after the peer's FIN, once all of it is
/// written.
fn echo(t: &mut Tcp, w: &mut Out) {
    let mut buf = [0u8; 4096];
    for i in 0..CONNS {
        if t.conn(i) == 0 {
            continue;
        }
        let n = t.avail(i).min(t.space(i)).min(buf.len());
        if n > 0 {
            let got = t.peek(i, 0, &mut buf[..n]);
            check!(got == n);
            check!(t.write(i, &buf[..n]) == n);
            t.take(i, n);
        }
        if t.eof(i) && t.space(i) > 0 {
            t.close(w, i);
        }
    }
}

/// One run: the client's data echoed through the server, over a network losing `loss` of the segments each way and
/// delaying each by 1 to `jitter` ms (reordering them). How long it took, in simulated ms, or None if it didn't finish.
fn run(size: usize, loss: f64, jitter: u32, opts: bool, seed: u64) -> Option<u32> {
    let mut rng = Rng(seed);
    let mut t = server();
    t.rand = None;
    let data: Vec<u8> = (0..size).map(|_| rng.next() as u8).collect();
    let mut c = Client::new(40000 + (seed % 1000) as u16, opts, data);
    let mut w = out();
    let mut to_server: VecDeque<(u32, Vec<u8>)> = VecDeque::new();
    let mut to_client: VecDeque<(u32, Vec<u8>)> = VecDeque::new();
    for ms in 0..200_000u32 {
        let mut net = Vec::new();
        c.send(ms, &mut net);
        for s in net {
            if !rng.chance(loss) {
                to_server.push_back((ms + 1 + rng.next() % jitter, s));
            }
        }
        // delivered in the order they're due
        let mut due: Vec<(u32, Vec<u8>)> = Vec::new();
        to_server.retain(|(at, s)| if *at <= ms { due.push((*at, s.clone())); false } else { true });
        due.sort_by_key(|d| d.0);
        for (_, s) in due {
            t.rx(&mut w, ms, THEM, US, &s);
        }
        echo(&mut t, &mut w);
        t.poll(&mut w, ms);
        for s in w.sent.drain(..) {
            if !rng.chance(loss) {
                to_client.push_back((ms + 1 + rng.next() % jitter, s));
            }
        }
        let mut due: Vec<(u32, Vec<u8>)> = Vec::new();
        to_client.retain(|(at, s)| if *at <= ms { due.push((*at, s.clone())); false } else { true });
        due.sort_by_key(|d| d.0);
        for (_, s) in due {
            c.receive(&s);
        }
        check!(!c.reset);
        if c.reset {
            return None;
        }
        if c.fin_acked && c.peer_fin && t.c.iter().all(|k| k.state == State::Free) {
            check!(c.got == c.data);
            return Some(ms);
        }
    }
    println!("loss {loss} opts {opts}: unfinished, {} of {} back, server states {:?}", c.got.len(), c.data.len(),
        t.c.iter().map(|k| k.state as u8).collect::<Vec<_>>());
    None
}

fn transfers() {
    for &(loss, jitter) in &[(0.0, 1), (0.0, 6), (0.02, 3), (0.10, 3), (0.20, 4)] {
        for opts in [false, true] {
            for seed in 1..4u64 {
                let r = run(150_000, loss, jitter, opts, seed * 7919 + (loss * 1000.0) as u64);
                check!(r.is_some());
                if seed == 1 {
                    println!("  echo 150 KB, loss {:>2.0}%, jitter {jitter} ms, {}: {} ms", loss * 100.0,
                        if opts { "timestamps + SACK" } else { "no options     " }, r.unwrap_or(0));
                }
            }
        }
    }
    // A segment of a byte, and none at all, closing at once.
    check!(run(1, 0.0, 1, true, 5).is_some());
    check!(run(0, 0.0, 1, false, 6).is_some());
}

/// A SYN from port p, at ms: the server's answers.
fn syn(t: &mut Tcp, ms: u32, p: u16, dport: u16, opts: &[u8]) -> Vec<Got> {
    let mut w = out();
    t.rx(&mut w, ms, THEM, US, &segment(p, dport, 5000, 0, SYN, 65535, opts, &[]));
    w.sent.iter().map(|s| read(s)).collect()
}

/// Connection p established: SYN, SYN-ACK, ACK.
fn connect(t: &mut Tcp, ms: u32, p: u16) -> bool {
    let a = syn(t, ms, p, PORT, &[2, 4, 5, 0xB4]);
    let Some(g) = a.first() else { return false };
    if g.flags != SYN | ACK {
        return false;
    }
    let mut w = out();
    t.rx(&mut w, ms, THEM, US, &segment(p, PORT, 5001, g.seq.wrapping_add(1), ACK, 65535, &[], &[]));
    w.sent.is_empty()
}

fn edges() {
    // A closed port: a reset, acknowledging the SYN.
    let mut t = server();
    let a = syn(&mut t, 0, 50000, 80, &[]);
    check!(a.len() == 1 && a[0].flags == RST | ACK && a[0].sport == 80 && a[0].ack == 5001);
    // Data to nothing here: a reset at the ACK's place.
    let mut w = out();
    t.rx(&mut w, 0, THEM, US, &segment(50001, PORT, 7, 99, ACK, 1000, &[], b"x"));
    check!(w.sent.len() == 1 && read(&w.sent[0]).flags == RST && read(&w.sent[0]).seq == 99);
    // A reset is never answered.
    let mut w = out();
    t.rx(&mut w, 0, THEM, US, &segment(50001, PORT, 7, 99, RST, 0, &[], &[]));
    check!(w.sent.is_empty());
    // A bad checksum: counted, not answered.
    let mut s = segment(50002, PORT, 1, 0, SYN, 1000, &[], &[]);
    s[16] ^= 1;
    let mut w = out();
    t.rx(&mut w, 0, THEM, US, &s);
    check!(w.sent.is_empty() && t.st.bad_sum == 1);
    // Not ours, too short, a header length past the segment: ignored.
    let mut w = out();
    t.rx(&mut w, 0, THEM, US + 1, &segment(50003, PORT, 1, 0, SYN, 1000, &[], &[]));
    t.rx(&mut w, 0, THEM, US, &[0; 19]);
    let mut s = segment(50003, PORT, 1, 0, SYN, 1000, &[], &[]);
    s[12] = 0xF0;
    t.rx(&mut w, 0, THEM, US, &s);
    check!(w.sent.is_empty());

    // Odd options: an MSS of 0 and of 12 with timestamps, a zero-length option, one running past the header.
    for opts in [&[2u8, 4, 0, 0, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0][..], &[2, 4, 0, 12, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0],
        &[3, 0, 2, 4], &[2, 40, 5, 0xB4]]
    {
        let mut t = server();
        let a = syn(&mut t, 0, 50010, PORT, opts);
        check!(a.len() == 1 && a[0].flags == SYN | ACK);
    }

    // The table full: a third connection while both are busy is dropped, not answered (the client tries again).
    let mut t = server();
    check!(connect(&mut t, 0, 50100) && connect(&mut t, 0, 50101));
    check!(syn(&mut t, 1000, 50102, PORT, &[]).is_empty());
    check!(t.st.evicted == 0);
    // Two seconds on, both quiet: the one quiet longest makes way, its client reset.
    let mut w = out();
    t.rx(&mut w, 500, THEM, US, &segment(50101, PORT, 5001, 0x1234_5679, ACK, 65535, &[], &[]));
    let a = syn(&mut t, 2400, 50102, PORT, &[]);
    check!(a.len() == 2 && a[0].flags & RST != 0 && a[0].dport == 50100 && a[1].flags == SYN | ACK);
    check!(t.st.evicted == 1);
    // A connection with data still going out isn't pushed out.
    let mut t = server();
    check!(connect(&mut t, 0, 50200) && connect(&mut t, 0, 50201));
    let i = (0..CONNS).find(|&i| t.c[i].rport == 50200).unwrap_or(0);
    t.write(i, b"still sending");
    let a = syn(&mut t, 5000, 50202, PORT, &[]);
    check!(a.len() == 2 && a[0].dport == 50201);

    // Quiet for five minutes: dropped, with a reset.
    let mut t = server();
    check!(connect(&mut t, 0, 50300));
    let mut w = out();
    t.poll(&mut w, 299_000);
    check!(w.sent.is_empty() && t.c.iter().any(|k| k.state == State::Established));
    t.poll(&mut w, 301_000);
    check!(w.sent.len() == 1 && read(&w.sent[0]).flags & RST != 0);
    check!(t.c.iter().all(|k| k.state == State::Free));

    // A SYN-ACK unanswered: sent again with the timeout doubling, then given up.
    let mut t = server();
    check!(syn(&mut t, 0, 50400, PORT, &[]).len() == 1);
    let (mut sends, mut ms) = (Vec::new(), 0);
    while ms < 60_000 {
        let mut w = out();
        t.poll(&mut w, ms);
        if !w.sent.is_empty() {
            sends.push(ms);
        }
        ms += 10;
    }
    check!(sends.len() == 5 && t.c.iter().all(|k| k.state == State::Free));
    check!(sends.windows(2).all(|p| p[1] - p[0] >= 250));

    // Out of order: a segment beyond a gap is held and told by SACK; the gap filled, both are read at once.
    let mut t = server();
    let a = syn(&mut t, 0, 50500, PORT, &[2, 4, 5, 0xB4, 4, 2]);
    let iss = a[0].seq;
    let mut w = out();
    t.rx(&mut w, 0, THEM, US, &segment(50500, PORT, 5001, iss.wrapping_add(1), ACK, 65535, &[], &[]));
    t.rx(&mut w, 1, THEM, US, &segment(50500, PORT, 5101, iss.wrapping_add(1), ACK, 65535, &[], &[b'b'; 50]));
    t.poll(&mut w, 1);
    let g = read(w.sent.last().map_or(&[0u8; 20][..], |s| s));
    check!(g.ack == 5001 && g.sack == Some((5101, 5151)));
    let i = (0..CONNS).find(|&i| t.c[i].rport == 50500).unwrap_or(0);
    check!(t.avail(i) == 0 && t.st.held == 1);
    t.rx(&mut w, 2, THEM, US, &segment(50500, PORT, 5001, iss.wrapping_add(1), ACK, 65535, &[], &[b'a'; 100]));
    let mut buf = [0u8; 200];
    check!(t.avail(i) == 150 && t.peek(i, 0, &mut buf) == 150);
    check!(buf[..100].iter().all(|&b| b == b'a') && buf[100..150].iter().all(|&b| b == b'b'));
    // A second block beyond another gap isn't kept.
    t.rx(&mut w, 3, THEM, US, &segment(50500, PORT, 5301, iss.wrapping_add(1), ACK, 65535, &[], &[1; 10]));
    t.rx(&mut w, 3, THEM, US, &segment(50500, PORT, 5401, iss.wrapping_add(1), ACK, 65535, &[], &[2; 10]));
    check!(t.st.dropped_order == 1);

    // The receive ring full: the window closes, and what doesn't fit isn't taken.
    let mut t = server();
    let a = syn(&mut t, 0, 50600, PORT, &[]);
    let iss = a[0].seq;
    let mut w = out();
    t.rx(&mut w, 0, THEM, US, &segment(50600, PORT, 5001, iss.wrapping_add(1), ACK, 65535, &[], &[]));
    let mut seq = 5001u32;
    for _ in 0..40 {
        t.rx(&mut w, 1, THEM, US, &segment(50600, PORT, seq, iss.wrapping_add(1), ACK, 65535, &[], &[7; 1000]));
        seq += 1000;
    }
    let i = (0..CONNS).find(|&i| t.c[i].rport == 50600).unwrap_or(0);
    check!(t.avail(i) == tcp::RXB);
    w.sent.clear();
    t.poll(&mut w, 2);
    check!(w.sent.last().is_some_and(|s| read(s).wnd == 0 && read(s).ack == 5001 + tcp::RXB as u32));
    // Taken: the window opens again, and the server says so.
    t.take(i, tcp::RXB);
    w.sent.clear();
    t.poll(&mut w, 3);
    check!(w.sent.last().is_some_and(|s| read(s).wnd > 0));

    // reset_all tells every peer; forget_all tells none.
    let mut t = server();
    check!(connect(&mut t, 0, 50700) && connect(&mut t, 0, 50701));
    let mut w = out();
    t.reset_all(&mut w);
    check!(w.sent.len() == 2 && t.c.iter().all(|k| k.state == State::Free));
}

/// The client side (apps/hubcheck): a SYN offering MSS, SACK and timestamps, sent again when lost, the SYN-ACK
/// making it Established, data both ways; a reset refusing it, and no answer at all.
fn client() {
    let mut t = server();
    t.listen(49200, 1460, 1460);
    let mut w = out();
    let i = t.connect(&mut w, 0, THEM, 443).unwrap();
    check!(t.c[i].state == State::SynSent && w.sent.len() == 1);
    let g = read(&w.sent[0]);
    check!(g.flags == SYN && g.sport == 49200 && g.dport == 443 && g.mss == Some(1460) && g.sack_ok && g.ts.is_some());
    let mut w = out();
    t.poll(&mut w, 100);
    check!(w.sent.is_empty());
    t.poll(&mut w, 300);
    check!(w.sent.len() == 1 && read(&w.sent[0]).flags == SYN && read(&w.sent[0]).seq == g.seq);
    let mut w = out();
    t.rx(&mut w, 310, THEM, US, &segment(443, 49200, 9000, g.seq.wrapping_add(1), SYN | ACK, 65535, &[2, 4, 5, 0xB4], &[]));
    check!(t.c[i].state == State::Established);
    check!(w.sent.len() == 1 && read(&w.sent[0]).flags == ACK && read(&w.sent[0]).ack == 9001);
    check!(read(&w.sent[0]).ts.is_none()); // the peer didn't offer them
    check!(t.write(i, b"GET") == 3);
    let mut w = out();
    t.poll(&mut w, 320);
    check!(w.sent.len() == 1 && read(&w.sent[0]).data == b"GET" && read(&w.sent[0]).seq == g.seq.wrapping_add(1));
    let mut w = out();
    t.rx(&mut w, 330, THEM, US, &segment(443, 49200, 9001, g.seq.wrapping_add(4), ACK, 65535, &[], b"hello"));
    check!(t.avail(i) == 5);
    // A wrong ACK to our SYN: a reset, the connection waiting on.
    let mut t2 = server();
    t2.listen(49201, 1460, 1460);
    let mut w = out();
    let j = t2.connect(&mut w, 0, THEM, 443).unwrap();
    let g2 = read(&w.sent[0]);
    let mut w = out();
    t2.rx(&mut w, 1, THEM, US, &segment(443, 49201, 7, g2.seq.wrapping_add(9), SYN | ACK, 100, &[], &[]));
    check!(t2.c[j].state == State::SynSent && w.sent.len() == 1 && read(&w.sent[0]).flags == RST);
    // Refused.
    let mut w = out();
    t2.rx(&mut w, 2, THEM, US, &segment(443, 49201, 0, g2.seq.wrapping_add(1), RST | ACK, 0, &[], &[]));
    check!(t2.c[j].state == State::Free && w.sent.is_empty());
    // No answer: given up after its retries.
    let mut t3 = server();
    t3.listen(49202, 1460, 1460);
    let mut w = out();
    let k = t3.connect(&mut w, 0, THEM, 443).unwrap();
    for ms in (0..60_000).step_by(100) {
        t3.poll(&mut w, ms);
    }
    check!(t3.c[k].state == State::Free);
}

fn main() {
    client();
    edges();
    transfers();
    if FAILED.load(Ordering::Relaxed) {
        std::process::exit(1);
    }
    println!("share tcp OK");
}
