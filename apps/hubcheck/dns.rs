// SPDX-License-Identifier: MIT
//! A host's IPv4 address from the network's DNS server (RFC 1035): one query for its A record, and the first A record
//! in the answer (CNAMEs before it passed over, as servers answer them all at once).

/// The query for host's A record, with the id given, into out: its length.
pub fn query(host: &[u8], id: u16, out: &mut [u8]) -> usize {
    out[..12].copy_from_slice(&[(id >> 8) as u8, id as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let mut n = 12;
    for label in host.split(|&c| c == b'.') {
        out[n] = label.len() as u8;
        out[n + 1..n + 1 + label.len()].copy_from_slice(label);
        n += 1 + label.len();
    }
    out[n..n + 5].copy_from_slice(&[0, 0, 1, 0, 1]);
    n + 5
}

/// A name at b[at..] passed over (labels, or a pointer that ends it): where what follows starts.
fn skip_name(b: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let l = *b.get(at)?;
        if l == 0 {
            return Some(at + 1);
        }
        if l & 0xC0 == 0xC0 {
            return Some(at + 2);
        }
        at += 1 + usize::from(l);
    }
}

/// The address an answer to our query (its id) gives, host order.
pub fn answer(b: &[u8], id: u16) -> Option<u32> {
    if b.len() < 12 || u16::from_be_bytes([b[0], b[1]]) != id || b[2] & 0x80 == 0 || b[3] & 0x0F != 0 {
        return None;
    }
    let (qd, an) = (u16::from_be_bytes([b[4], b[5]]), u16::from_be_bytes([b[6], b[7]]));
    let mut at = 12;
    for _ in 0..qd {
        at = skip_name(b, at)? + 4;
    }
    for _ in 0..an {
        at = skip_name(b, at)?;
        let h = b.get(at..at + 10)?;
        let len = usize::from(u16::from_be_bytes([h[8], h[9]]));
        let data = b.get(at + 10..at + 10 + len)?;
        if h[..4] == [0, 1, 0, 1] && len == 4 {
            return Some(u32::from_be_bytes([data[0], data[1], data[2], data[3]]));
        }
        at += 10 + len;
    }
    None
}
