// SPDX-License-Identifier: MIT
//! apps/wifi/wifi_ip.rs on a computer: what a server needs from it (apps/share): TCP segments let through and picked
//! out only when `tcp` is on, mDNS only when `mdns` is on, a TCP segment framed with a right IPv4 header, and a
//! datagram to a multicast group sent to the group's MAC.
#[allow(dead_code)]
#[path = "../apps/wifi/wifi_ip.rs"]
mod wifi_ip;

use std::sync::atomic::{AtomicBool, Ordering};
use wifi_ip::{MDNS_GROUP, MDNS_PORT, TCP_AT, WifiIp};

static FAILED: AtomicBool = AtomicBool::new(false);

macro_rules! check {
    ($x:expr) => {
        if !($x) {
            println!("{}:{}: {}", file!(), line!(), stringify!($x));
            FAILED.store(true, Ordering::Relaxed);
        }
    };
}

const MAC: [u8; 6] = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
const PEER: [u8; 6] = [2, 0x66, 0x77, 0x88, 0x99, 0xAA];
const AP: [u8; 6] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
const US: u32 = 0xC0A8_0105;
const THEM: u32 = 0xC0A8_0109;

/// The ones' complement sum of b, folded: 0xFFFF when a checksum in b holds.
fn sum(b: &[u8]) -> u16 {
    let mut s = 0u32;
    for p in b.chunks(2) {
        s += u32::from(p[0]) << 8 | u32::from(*p.get(1).unwrap_or(&0));
    }
    while s >> 16 != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    s as u16
}

/// A data frame from the access point (FromDS), carrying an IPv4 packet with protocol proto from src to dst; qos for
/// a QoS data frame (a 26-byte header).
fn frame_in(proto: u8, src: u32, dst: u32, payload: &[u8], qos: bool) -> Vec<u8> {
    let mut f = vec![if qos { 0x88 } else { 0x08 }, 0x02, 0, 0];
    f.extend_from_slice(&MAC);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&PEER);
    f.extend_from_slice(&[0, 0]);
    if qos {
        f.extend_from_slice(&[0, 0]);
    }
    f.extend_from_slice(&[0xAA, 0xAA, 3, 0, 0, 0, 8, 0]);
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&(20 + payload.len() as u16).to_be_bytes());
    ip.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
    ip.extend_from_slice(&src.to_be_bytes());
    ip.extend_from_slice(&dst.to_be_bytes());
    let c = !sum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    f.extend_from_slice(&ip);
    f.extend_from_slice(payload);
    f
}

fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = sport.to_be_bytes().to_vec();
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&(8 + payload.len() as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    u
}

fn tcp_segments() {
    let mut ip = WifiIp::new(MAC, AP, None);
    ip.ip = US;
    let seg: Vec<u8> = (0..40u8).collect();
    for qos in [false, true] {
        let mut f = frame_in(6, THEM, US, &seg, qos);
        // Off by default: the filter drops TCP, and nothing else would take it.
        ip.tcp = false;
        check!(!ip.early_filter(&f));
        ip.tcp = true;
        check!(ip.early_filter(&f));
        let got = ip.tcp_segment(&f);
        check!(got.map(|(s, b)| (s, b.to_vec())) == Some((THEM, seg.clone())));
        // Padding after the packet (as short frames have) isn't part of the segment.
        f.extend_from_slice(&[0xEE; 6]);
        check!(ip.tcp_segment(&f).map(|(_, b)| b.len()) == Some(seg.len()));
    }
    // Not to us: dropped and not picked out.
    let f = frame_in(6, THEM, THEM, &seg, false);
    check!(!ip.early_filter(&f));
    check!(ip.tcp_segment(&f).is_none());
    // No address yet: nothing is ours.
    let mut none = WifiIp::new(MAC, AP, None);
    none.tcp = true;
    check!(!none.early_filter(&frame_in(6, THEM, 0, &seg, false)));
    check!(none.tcp_segment(&frame_in(6, THEM, 0, &seg, false)).is_none());
    // UDP isn't TCP, and a packet whose length runs past the frame is refused.
    check!(ip.tcp_segment(&frame_in(17, THEM, US, &seg, false)).is_none());
    let mut long = frame_in(6, THEM, US, &seg, false);
    long[24 + 8 + 2..24 + 8 + 4].copy_from_slice(&200u16.to_be_bytes());
    check!(ip.tcp_segment(&long).is_none());
    // Cut short anywhere: never a panic, never a segment past the end.
    let f = frame_in(6, THEM, US, &seg, false);
    for n in 0..f.len() {
        if let Some((_, b)) = ip.tcp_segment(&f[..n]) {
            check!(b.len() <= n);
        }
    }
}

fn tcp_out() {
    let mut ip = WifiIp::new(MAC, AP, None);
    ip.ip = US;
    // THEM's MAC, known from ARP; a segment with a nonzero length.
    let arp = {
        let mut f = vec![0x08, 0x02, 0, 0];
        f.extend_from_slice(&MAC);
        f.extend_from_slice(&AP);
        f.extend_from_slice(&PEER);
        f.extend_from_slice(&[0, 0, 0xAA, 0xAA, 3, 0, 0, 0, 8, 6, 0, 1, 8, 0, 6, 4, 0, 2]);
        f.extend_from_slice(&PEER);
        f.extend_from_slice(&THEM.to_be_bytes());
        f.extend_from_slice(&MAC);
        f.extend_from_slice(&US.to_be_bytes());
        f
    };
    let (mut tx, mut n) = (vec![0u8; 2048], 0u32);
    ip.rx_frame(&arp, 0, &mut tx, &mut n);
    let mut tx = vec![0u8; 2048];
    let seg: Vec<u8> = (0..33u8).map(|b| b ^ 0x5A).collect();
    tx[TCP_AT..TCP_AT + seg.len()].copy_from_slice(&seg);
    let len = ip.tcp_frame(THEM, seg.len(), &mut tx) as usize;
    check!(len == TCP_AT + seg.len());
    // To the access point, from us, for THEM's MAC; the segment where it was.
    check!(tx[0] == 0x08 && tx[1] & 3 == 1);
    check!(tx[4..10] == AP && tx[10..16] == MAC && tx[16..22] == PEER);
    check!(tx[TCP_AT..len] == seg[..]);
    let h = &tx[24 + 8..TCP_AT];
    check!(h[0] == 0x45 && h[9] == 6 && h[8] == 64);
    check!(u16::from_be_bytes([h[2], h[3]]) as usize == 20 + seg.len());
    check!(h[12..16] == US.to_be_bytes() && h[16..20] == THEM.to_be_bytes());
    check!(sum(h) == 0xFFFF);
    // THEM, reading it, finds the segment.
    let mut them = WifiIp::new(PEER, AP, None);
    them.ip = THEM;
    them.tcp = true;
    check!(them.tcp_segment(&tx[..len]).map(|(s, b)| (s, b.to_vec())) == Some((US, seg.clone())));
}

fn mdns() {
    let mut ip = WifiIp::new(MAC, AP, None);
    ip.ip = US;
    let q = b"a question";
    let group = frame_in(17, THEM, MDNS_GROUP, &udp(5353, MDNS_PORT, q), false);
    let direct = frame_in(17, THEM, US, &udp(51000, MDNS_PORT, q), true);
    let other = frame_in(17, THEM, 0xE000_00FC, &udp(5353, MDNS_PORT, q), false);
    check!(!ip.early_filter(&group) && !ip.early_filter(&direct));
    ip.mdns = true;
    check!(ip.early_filter(&group) && ip.early_filter(&direct));
    check!(!ip.early_filter(&other));
    check!(ip.udp_datagram(&group).map(|(s, sp, d, dp, p)| (s, sp, d, dp, p.to_vec()))
        == Some((THEM, 5353, MDNS_GROUP, MDNS_PORT, q.to_vec())));
    check!(ip.udp_datagram(&direct).map(|(_, sp, d, _, _)| (sp, d)) == Some((51000, US)));
    // A UDP length past the packet is refused; a shorter one gives that much.
    let mut bad = group.clone();
    let at = 24 + 8 + 20 + 4;
    bad[at..at + 2].copy_from_slice(&200u16.to_be_bytes());
    check!(ip.udp_datagram(&bad).is_none());
    bad[at..at + 2].copy_from_slice(&10u16.to_be_bytes());
    check!(ip.udp_datagram(&bad).map(|(.., p)| p.len()) == Some(2));
    bad[at..at + 2].copy_from_slice(&7u16.to_be_bytes());
    check!(ip.udp_datagram(&bad).is_none());
    for n in 0..group.len() {
        if let Some((.., p)) = ip.udp_datagram(&group[..n]) {
            check!(p.len() <= n);
        }
    }
    // An answer to the group goes to its MAC, 01:00:5E:00:00:FB.
    let mut tx = vec![0u8; 2048];
    let n = ip.send_udp(MDNS_PORT, MDNS_GROUP, MDNS_PORT, b"an answer", &mut tx) as usize;
    check!(tx[16..22] == [0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB]);
    check!(ip.udp_datagram(&tx[..n]).map(|(.., dp, p)| (dp, p.to_vec())) == Some((MDNS_PORT, b"an answer".to_vec())));
}

/// A client asks who the router is: a broadcast request from us for its address, whose reply teaches its MAC.
fn arp_request() {
    let mut ip = WifiIp::new(MAC, AP, None);
    ip.ip = US;
    let mut tx = vec![0u8; 2048];
    let n = ip.arp_request(THEM, &mut tx) as usize;
    check!(n == 32 + 28);
    check!(tx[4..10] == AP && tx[10..16] == MAC && tx[16..22] == [0xFF; 6] && tx[30..32] == [8, 6]);
    let a = &tx[32..n];
    check!(a[6..8] == [0, 1] && a[8..14] == MAC && a[14..18] == US.to_be_bytes() && a[24..28] == THEM.to_be_bytes());
    check!(!ip.knows(THEM));
    let mut f = vec![0x08, 0x02, 0, 0];
    f.extend_from_slice(&MAC);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&PEER);
    f.extend_from_slice(&[0, 0, 0xAA, 0xAA, 3, 0, 0, 0, 8, 6, 0, 1, 8, 0, 6, 4, 0, 2]);
    f.extend_from_slice(&PEER);
    f.extend_from_slice(&THEM.to_be_bytes());
    f.extend_from_slice(&MAC);
    f.extend_from_slice(&US.to_be_bytes());
    check!(ip.early_filter(&f));
    let mut m = 0u32;
    ip.rx_frame(&f, 0, &mut tx, &mut m);
    check!(ip.knows(THEM));
}

fn main() {
    tcp_segments();
    arp_request();
    tcp_out();
    mdns();
    if FAILED.load(Ordering::Relaxed) {
        std::process::exit(1);
    }
    println!("wifi ip OK");
}
