// SPDX-License-Identifier: MIT
//! An HTTP/1.1 response read as it comes in (RFC 9112): the status line and headers, then the body handed on, whole,
//! or out of its chunks (Transfer-Encoding: chunked), until Content-Length or the last chunk. Enough for one GET.

pub const HEADER_MOST: usize = 512;

#[derive(Clone, Copy, PartialEq)]
enum Part {
    Head,
    Body,
    /// Chunked: the size line, the data, the CRLF after it, the trailers after the last.
    Size,
    Data,
    DataEnd,
    Trailer,
    Done,
}

pub struct Response {
    part: Part,
    line: [u8; HEADER_MOST],
    line_n: usize,
    pub status: u16,
    chunked: bool,
    /// The body's bytes still to come (Content-Length, or the chunk's), when known.
    left: Option<u32>,
    size: u32,
    pub body: u32,
}

impl Response {
    pub const fn new() -> Self {
        Response { part: Part::Head, line: [0; HEADER_MOST], line_n: 0, status: 0, chunked: false, left: None, size: 0, body: 0 }
    }

    /// Whether the body is all there.
    pub fn done(&self) -> bool {
        self.part == Part::Done
    }

    /// Bytes as they come: the body's go to `out`.
    pub fn feed(&mut self, mut d: &[u8], out: &mut dyn FnMut(&[u8])) {
        while !d.is_empty() {
            match self.part {
                Part::Head | Part::Size | Part::Trailer => {
                    let c = d[0];
                    d = &d[1..];
                    if c == b'\n' {
                        let n = self.line_n;
                        self.line_n = 0;
                        let mut l = [0u8; HEADER_MOST];
                        l[..n].copy_from_slice(&self.line[..n]);
                        let line = trim(&l[..n]);
                        self.line_done(line);
                    } else if self.line_n < HEADER_MOST {
                        self.line[self.line_n] = c;
                        self.line_n += 1;
                    }
                }
                Part::Body | Part::Data => {
                    let n = match self.left {
                        Some(l) => (l as usize).min(d.len()),
                        None => d.len(),
                    };
                    out(&d[..n]);
                    self.body += n as u32;
                    d = &d[n..];
                    if let Some(l) = self.left.as_mut() {
                        *l -= n as u32;
                        if *l == 0 {
                            self.part = if self.part == Part::Data { Part::DataEnd } else { Part::Done };
                        }
                    }
                }
                Part::DataEnd => {
                    if d[0] == b'\n' {
                        self.part = Part::Size;
                    }
                    d = &d[1..];
                }
                Part::Done => return,
            }
        }
    }

    fn line_done(&mut self, line: &[u8]) {
        match self.part {
            Part::Head if self.status == 0 => {
                // HTTP/1.1 200 OK
                if line.len() >= 12 && line.starts_with(b"HTTP/1.") {
                    self.status = number(&line[9..12], 10).unwrap_or(0) as u16;
                }
                if self.status == 0 {
                    self.status = 1; // not HTTP
                }
            }
            Part::Head if line.is_empty() => {
                self.part = if self.chunked {
                    Part::Size
                } else if self.left == Some(0) {
                    Part::Done
                } else {
                    Part::Body
                };
            }
            Part::Head => {
                let Some(colon) = line.iter().position(|&c| c == b':') else { return };
                let (name, value) = (&line[..colon], trim(&line[colon + 1..]));
                if name.eq_ignore_ascii_case(b"content-length") {
                    self.left = number(value, 10);
                } else if name.eq_ignore_ascii_case(b"transfer-encoding") && value.eq_ignore_ascii_case(b"chunked") {
                    self.chunked = true;
                }
            }
            Part::Size => {
                let end = line.iter().position(|&c| c == b';').unwrap_or(line.len());
                match number(trim(&line[..end]), 16) {
                    Some(0) => self.part = Part::Trailer,
                    Some(n) => {
                        self.size = n;
                        self.left = Some(n);
                        self.part = Part::Data;
                    }
                    None => self.part = Part::Done, // broken: nothing more taken
                }
            }
            Part::Trailer if line.is_empty() => self.part = Part::Done,
            _ => {}
        }
    }
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t' | b'\r', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t' | b'\r'] = s {
        s = rest;
    }
    s
}

fn number(s: &[u8], radix: u32) -> Option<u32> {
    if s.is_empty() || s.len() > 8 {
        return None;
    }
    let mut v = 0u32;
    for &c in s {
        v = v * radix + char::from(c).to_digit(radix)?;
    }
    Some(v)
}
