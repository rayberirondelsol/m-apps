// SPDX-License-Identifier: MPL-2.0
//! The FM-1's VOL knob, polled: PB6 as SARADC channel 4, 10 bits. Taken from SloppyLoops' `kit/master.rs`
//! (https://github.com/sloppyloops/fm1-appstore), which follows felucca-bsp's `boards/fm1/fm1_adc.h`, Copyright (C)
//! 2026 Leo Kuroshita (@kurogedelic), Hügelton Instruments, and Charles Vestal. Both MPL-2.0 here. Changed: the names,
//! and the value is smoothed.
//!
//! FM-1 only: on the SMK-37, PB6 is the screen's clock, so ask `app::board()` first. Nothing else in the kit, the
//! launcher or m-bootloader uses PB6 or the SARADC on the FM-1. PB1, the battery's divider, isn't touched: holding it
//! low for 8 s resets the chip.
use crate::Global;
use crate::hw::{Reg, bit, gpio};

const CON: Reg = Reg::at::<0x13100>();
const RES: Reg = Reg::at::<0x13104>();
const WLA_CON0: Reg = Reg::at::<0x11900>();
const CHANNEL: u32 = 4;
/// felucca-bsp's FM1_ADC_CON_SDK: divider 6, start delay 15 (the SDK's clock settings).
const CON_SDK: u32 = 6 | 8 | 15 << 12;
/// How many polls without a result before a reading is started again.
const PATIENCE: u8 = 20;

struct State {
    reading: bool,
    waited: u8,
    /// Eight times the value, as a running average.
    value: Option<u16>,
    timeouts: u32,
}

static STATE: Global<State> = Global::new(State { reading: false, waited: 0, value: None, timeouts: 0 });

/// Makes PB6 an analogue input with no pulls.
pub fn start() {
    let m = bit(6);
    gpio(1, 0xc).clear(m);
    gpio(1, 0x10).clear(m);
    gpio(1, 0x14).clear(m);
    gpio(1, 8).set(m);
}

fn begin() {
    CON.write(0);
    // Bit 14 is the radio's: off only while the reading starts.
    let wla = WLA_CON0.read();
    if wla & bit(14) != 0 {
        WLA_CON0.write(wla & !bit(14));
    }
    CON.write((CON_SDK & 0xf00f) | 0x40 | CHANNEL << 8);
    CON.set(0x10);
    CON.set(0x40);
    if wla & bit(14) != 0 {
        WLA_CON0.set(bit(14));
    }
}

/// Takes the last reading if it's done and starts the next. Never waits, so call it often, such as with each half
/// buffer of sound.
pub fn poll() {
    // Safety: one core, polled.
    let s = unsafe { STATE.get() };
    if s.reading {
        if CON.read() & 0x80 == 0 {
            s.waited += 1;
            if s.waited < PATIENCE {
                return;
            }
            s.timeouts += 1;
        } else {
            let new = (RES.read() & 0x3ff) as u16;
            s.value = Some(s.value.map_or(8 * new, |old| old - old / 8 + new));
        }
        CON.write(0x40);
        CON.write(0);
    }
    begin();
    s.reading = true;
    s.waited = 0;
}

/// 0 (all the way down) to 1023, or None before the first reading.
pub fn value() -> Option<u16> {
    // Safety: only read.
    unsafe { STATE.get() }.value.map(|v| v / 8)
}

/// Readings that never finished, for the log.
pub fn timeouts() -> u32 {
    // Safety: only read.
    unsafe { STATE.get() }.timeouts
}

/// Stops the converter. PB6 stays an input, which nothing else drives.
pub fn stop() {
    CON.write(0x40);
    CON.write(0);
    // Safety: one core, polled.
    let s = unsafe { STATE.get() };
    s.reading = false;
    s.waited = 0;
}
