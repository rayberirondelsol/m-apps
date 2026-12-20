// SPDX-License-Identifier: MIT
//! thefirmwarehub.com's catalog.json, read as it comes in, a piece at a time: it's 1.4 MB, far more than the RAM. Of
//! the entries in its "firmwares" list, only those for the FM-1 whose id or name is a slot's name (letters and digits
//! alone, case ignored) are kept, with their name, version, date, chip, and package (its path on the hub, its sha256).
//!
//! Only as much JSON as that needs: strings (escapes kept as written), objects and arrays nested to 31, and the rest
//! (numbers, true, false, null) passed over.

pub const MOST_SLOTS: usize = 40;
pub const DEVICE: &[u8] = b"m-vave-fm-1";

#[derive(Clone, Copy)]
pub struct Text<const N: usize> {
    pub b: [u8; N],
    pub n: u8,
}

impl<const N: usize> Text<N> {
    pub const fn new() -> Self {
        Text { b: [0; N], n: 0 }
    }
    pub fn get(&self) -> &[u8] {
        &self.b[..usize::from(self.n)]
    }
    pub fn set(&mut self, s: &[u8]) {
        let n = s.len().min(N);
        self.b[..n].copy_from_slice(&s[..n]);
        self.n = n as u8;
    }
    fn push(&mut self, c: u8) {
        if usize::from(self.n) < N {
            self.b[usize::from(self.n)] = c;
            self.n += 1;
        }
    }
}

/// A name with only its letters and digits, lower case.
pub fn norm<const N: usize>(s: &[u8]) -> Text<N> {
    let mut t = Text::new();
    for &c in s {
        if c.is_ascii_alphanumeric() {
            t.push(c.to_ascii_lowercase());
        }
    }
    t
}

/// What the hub has for a slot.
#[derive(Clone, Copy)]
pub struct Found {
    pub hit: bool,
    /// Its id matched, not only its name: such a match isn't replaced.
    by_id: bool,
    pub name: Text<24>,
    pub version: Text<24>,
    pub date: Text<10>,
    pub chip: Text<4>,
    /// The package's path on the hub ("fw/NAME.fwsc"), and its SHA-256 in hex: empty when the hub has none.
    pub pkg: Text<48>,
    pub sha256: Text<64>,
}

impl Found {
    pub const fn new() -> Self {
        Found {
            hit: false, by_id: false, name: Text::new(), version: Text::new(), date: Text::new(), chip: Text::new(),
            pkg: Text::new(), sha256: Text::new(),
        }
    }
}

/// The package's file name, from its path on the hub: "fw/" and a name of letters, digits, '.', '-', '_' and '+' ending in
/// ".fwsc", as Slots lists them. None for anything else (it's the network's word, and a path on the card).
pub fn pkg_file(pkg: &[u8]) -> Option<&[u8]> {
    let name = pkg.strip_prefix(b"fw/")?;
    let ok = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b'+');
    if name.len() < 6 || name.len() > 40 || name[0] == b'.' || !name.iter().all(ok)
        || !name[name.len() - 5..].eq_ignore_ascii_case(b".fwsc")
    {
        return None;
    }
    Some(name)
}

/// A SHA-256 as 64 hex digits, either case.
pub fn hex32(s: &[u8]) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = [0u8; 32];
    for (k, o) in out.iter_mut().enumerate() {
        *o = digit(s[2 * k])? << 4 | digit(s[2 * k + 1])?;
    }
    Some(out)
}

const ID: u8 = 1;
const NAME: u8 = 2;
const VERSION: u8 = 3;
const DATE: u8 = 4;
const CHIP: u8 = 5;
const DEVICES: u8 = 6;
const PKG: u8 = 7;
const SHA256: u8 = 8;

pub struct Scan<'a> {
    slots: &'a [Text<40>],
    pub found: &'a mut [Found],
    /// Containers open, and for each whether it's an array (bit = depth - 1).
    depth: u8,
    arrays: u32,
    in_string: bool,
    escape: bool,
    /// In an object, a ':' seen since the last key: the next string is a value.
    value_next: bool,
    is_key: bool,
    key: Text<16>,
    /// The root's member open (depth 1's key) is "firmwares"; depth 3's last key, as a field.
    in_firmwares: bool,
    field: u8,
    val: Text<64>,
    id: Text<40>,
    name: Text<40>,
    version: Text<24>,
    date: Text<10>,
    chip: Text<4>,
    pkg: Text<48>,
    sha256: Text<64>,
    fm1: bool,
    pub entries: u32,
}

impl<'a> Scan<'a> {
    /// slots: their names, as norm() gives them; found as many, filled in as entries match.
    pub fn new(slots: &'a [Text<40>], found: &'a mut [Found]) -> Self {
        Scan {
            slots, found, depth: 0, arrays: 0, in_string: false, escape: false, value_next: false, is_key: false,
            key: Text::new(), in_firmwares: false, field: 0, val: Text::new(), id: Text::new(), name: Text::new(),
            version: Text::new(), date: Text::new(), chip: Text::new(), pkg: Text::new(), sha256: Text::new(), fm1: false,
            entries: 0,
        }
    }

    fn in_array(&self) -> bool {
        self.depth > 0 && self.arrays >> (self.depth - 1) & 1 != 0
    }

    pub fn feed(&mut self, data: &[u8]) {
        for &c in data {
            if self.in_string {
                if self.escape {
                    self.escape = false;
                } else if c == b'\\' {
                    self.escape = true;
                    continue;
                } else if c == b'"' {
                    self.in_string = false;
                    self.string_done();
                    continue;
                }
                if self.is_key {
                    self.key.push(c);
                } else {
                    self.val.push(c);
                }
                continue;
            }
            match c {
                b'"' => {
                    self.in_string = true;
                    self.is_key = !self.in_array() && !self.value_next;
                    if self.is_key {
                        self.key.n = 0;
                    } else {
                        self.val.n = 0;
                    }
                }
                b':' => self.value_next = true,
                b',' => self.value_next = false,
                b'{' | b'[' => self.open(c == b'['),
                b'}' | b']' => self.close(),
                _ => {}
            }
        }
    }

    fn open(&mut self, array: bool) {
        if self.depth >= 31 {
            return;
        }
        if self.depth == 1 {
            self.in_firmwares = array && self.key.get() == b"firmwares";
        }
        if self.depth == 2 && !array && self.in_firmwares {
            self.id.n = 0;
            self.name.n = 0;
            self.version.n = 0;
            self.date.n = 0;
            self.chip.n = 0;
            self.pkg.n = 0;
            self.sha256.n = 0;
            self.fm1 = false;
        }
        if self.depth == 3 && array && self.in_firmwares {
            self.field = if self.key.get() == b"devices" { DEVICES } else { 0 };
        }
        self.arrays = if array { self.arrays | 1 << self.depth } else { self.arrays & !(1 << self.depth) };
        self.depth += 1;
        self.value_next = false;
    }

    fn close(&mut self) {
        if self.depth == 0 {
            return;
        }
        self.depth -= 1;
        self.value_next = false;
        if self.depth == 2 && self.in_firmwares && !self.in_array_at(2) {
            self.entry_done();
        }
        if self.depth == 1 {
            self.in_firmwares = false;
        }
    }

    fn in_array_at(&self, depth: u8) -> bool {
        self.arrays >> depth & 1 != 0
    }

    fn string_done(&mut self) {
        if self.is_key || !self.in_firmwares {
            return;
        }
        if self.depth == 3 {
            let field = match self.key.get() {
                b"id" => ID,
                b"name" => NAME,
                b"version" => VERSION,
                b"date" => DATE,
                b"chip" => CHIP,
                b"pkg" => PKG,
                b"sha256" => SHA256,
                _ => 0,
            };
            let v = self.val;
            match field {
                ID => self.id.set(v.get()),
                NAME => self.name.set(v.get()),
                VERSION => self.version.set(v.get()),
                DATE => self.date.set(v.get()),
                CHIP => self.chip.set(v.get()),
                PKG => self.pkg.set(v.get()),
                SHA256 => self.sha256.set(v.get()),
                _ => {}
            }
        } else if self.depth == 4 && self.field == DEVICES && self.val.get() == DEVICE {
            self.fm1 = true;
        }
    }

    fn entry_done(&mut self) {
        self.entries += 1;
        if !self.fm1 {
            return;
        }
        let (id, name) = (norm::<40>(self.id.get()), norm::<40>(self.name.get()));
        for (slot, f) in self.slots.iter().zip(self.found.iter_mut()) {
            let by_id = slot.n != 0 && slot.get() == id.get();
            let by_name = slot.n != 0 && slot.get() == name.get();
            if (by_id && !f.by_id) || (by_name && !f.hit) {
                f.hit = true;
                f.by_id = by_id;
                f.name.set(self.name.get());
                f.version.set(self.version.get());
                f.date.set(self.date.get());
                f.chip.set(self.chip.get());
                f.pkg.set(self.pkg.get());
                f.sha256.set(self.sha256.get());
            }
        }
    }
}
