//! `smooth.c`: time smoothing. An offset applied to the cooked time makes it smooth
//! for the server's clients: accumulated offset and frequency are smoothed out in
//! three stages, the frequency changing at a constant rate (wander) up to a maximum,
//! staying there as long as needed, and coming back to zero. The integral of that
//! frequency is the smoothed offset.

use crate::local::{self, ChangeType, HandlerId};
use crate::msg::f;
use crate::util::{self, Timespec};
use crate::{conf, debug_log, log, reference};
use std::cell::RefCell;
use std::rc::Rc;

#[derive(Debug, Clone, Copy, Default)]
struct Stage {
    wander: f64,
    length: f64,
}

const NUM_STAGES: usize = 3;

/// Maximum skew/max_wander ratio to start updating offset and frequency.
const UNLOCK_SKEW_WANDER_RATIO: f64 = 10000.0;

struct State {
    stages: [Stage; NUM_STAGES],
    enabled: bool,
    /// Only leap seconds are smoothed out.
    leap_only_mode: bool,
    locked: bool,
    max_wander: f64,
    max_freq: f64,
    smooth_freq: f64,
    smooth_offset: f64,
    last_update: Timespec,
    handler: Option<HandlerId>,
}

thread_local! {
    static STATE: RefCell<State> = const {
        RefCell::new(State {
            stages: [Stage { wander: 0.0, length: 0.0 }; NUM_STAGES],
            enabled: false,
            leap_only_mode: false,
            locked: false,
            max_wander: 0.0,
            max_freq: 0.0,
            smooth_freq: 0.0,
            smooth_offset: 0.0,
            last_update: Timespec { tv_sec: 0, tv_nsec: 0 },
            handler: None,
        })
    };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// `RPT_SmoothingReport`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SmoothingReport {
    pub active: bool,
    pub leap_only: bool,
    pub offset: f64,
    pub freq_ppm: f64,
    pub wander_ppm: f64,
    pub last_update_ago: f64,
    pub remaining_time: f64,
}

/// `get_smoothing()`: the offset, frequency and wander at `now`.
fn get_smoothing(s: &State, now: &Timespec) -> (f64, f64, f64) {
    let mut elapsed = util::diff_timespecs_to_double(now, &s.last_update);
    let mut offset = s.smooth_offset;
    let mut freq = s.smooth_freq;
    let mut wander = 0.0;

    for stage in s.stages.iter() {
        if elapsed <= 0.0 {
            break;
        }
        let mut length = stage.length;
        if length >= elapsed {
            length = elapsed;
        }
        wander = stage.wander;
        offset -= length * (2.0 * freq + wander * length) / 2.0;
        freq += wander * length;
        elapsed -= length;
    }

    if elapsed > 0.0 {
        wander = 0.0;
        offset -= elapsed * freq;
    }

    (offset, freq, wander)
}

/// `update_stages()`: stages whose integral of the frequency offset is the offset to
/// smooth out.
fn update_stages(s: &mut State) {
    let max_wander = s.max_wander;
    let s1 = s.smooth_offset / max_wander;
    let s2 = (s.smooth_freq * s.smooth_freq) / (2.0 * (max_wander * max_wander));

    // The lengths of the 1st and 3rd stage without the frequency limit, in the
    // direction giving the smaller error
    let mut err = [0.0f64; 2];
    let mut l1t = [0.0f64; 2];
    let mut l3t = [0.0f64; 2];
    let mut dir: i32 = -1;
    for i in 0..2 {
        err[i] = 0.0;
        let mut sv = dir as f64 * s1 + s2;
        if sv < 0.0 {
            err[i] += -sv;
            sv = 0.0;
        }
        l3t[i] = sv.sqrt();
        l1t[i] = l3t[i] - dir as f64 * s.smooth_freq / max_wander;
        if l1t[i] < 0.0 {
            err[i] += l1t[i] * l1t[i];
            l1t[i] = 0.0;
        }
        dir += 2;
    }

    let (mut l1, mut l3);
    if err[0] < err[1] {
        l1 = l1t[0];
        l3 = l3t[0];
        dir = -1;
    } else {
        l1 = l1t[1];
        l3 = l3t[1];
        dir = 1;
    }

    let mut l2 = 0.0;

    // If the limit was reached, shorten 1st+3rd stages and set a 2nd stage
    let fl = dir as f64 * s.smooth_freq + l1 * max_wander - s.max_freq;
    if fl > 0.0 {
        let mut lc = fl / max_wander;
        let f2;

        // No 1st stage if the frequency is already above the maximum
        if lc > l1 {
            lc = l1;
            f2 = dir as f64 * s.smooth_freq;
        } else {
            f2 = s.max_freq;
        }

        l2 = lc * (2.0 + fl / f2);
        l1 -= lc;
        l3 -= lc;
    }

    s.stages[0] = Stage { wander: dir as f64 * max_wander, length: l1 };
    s.stages[1] = Stage { wander: 0.0, length: l2 };
    s.stages[2] = Stage { wander: -dir as f64 * max_wander, length: l3 };

    for (i, stage) in s.stages.iter().enumerate() {
        debug_log!("Smooth stage ", i + 1, " wander ", f(c"%e", stage.wander), " length ", f(c"%f", stage.length));
    }
}

/// `update_smoothing()`.
fn update_smoothing(now: &Timespec, offset: f64, freq: f64) {
    // Don't accept offset/frequency until the clock has stabilized
    let (locked, max_wander, leap_only_mode) = st(|s| (s.locked, s.max_wander, s.leap_only_mode));
    if locked {
        if reference::get_skew() / max_wander < UNLOCK_SKEW_WANDER_RATIO || leap_only_mode {
            activate(now);
        }
        return;
    }

    st(|s| {
        let (o, fr, _) = get_smoothing(s, now);
        s.smooth_offset = o + offset;
        s.smooth_freq = (fr - freq) / (1.0 - freq);
        s.last_update = *now;

        update_stages(s);

        debug_log!("Smooth offset ", f(c"%e", s.smooth_offset), " freq ", f(c"%e", s.smooth_freq));
    });
}

/// `handle_slew()`.
fn handle_slew(_raw: &Timespec, cooked: &Timespec, dfreq: f64, doffset: f64, change_type: ChangeType) {
    if change_type == ChangeType::Adjust {
        if st(|s| s.leap_only_mode) {
            update_smoothing(cooked, 0.0, 0.0);
        } else {
            update_smoothing(cooked, doffset, dfreq);
        }
    }

    st(|s| {
        if !util::is_zero_timespec(&s.last_update) {
            s.last_update = util::adjust_timespec(&s.last_update, cooked, dfreq, doffset).0;
        }
    });
}

/// `SMT_Initialise()`.
pub fn initialise() {
    let (max_freq, max_wander, leap_only) =
        conf::with(|c| (c.smooth_max_freq, c.smooth_max_wander, c.smooth_leap_only));
    st(|s| {
        s.max_freq = max_freq;
        s.max_wander = max_wander;
        s.leap_only_mode = leap_only != 0;
        s.enabled = false;
    });
    if max_freq <= 0.0 || max_wander <= 0.0 {
        return;
    }

    st(|s| {
        s.enabled = true;
        s.locked = true;

        // Convert from ppm
        s.max_freq *= 1e-6;
        s.max_wander *= 1e-6;

        util::zero_timespec(&mut s.last_update);
    });

    let id = local::add_parameter_change_handler(Rc::new(handle_slew));
    st(|s| s.handler = Some(id));
}

/// `SMT_Finalise()`.
pub fn finalise() {
    if let Some(id) = st(|s| s.handler.take()) {
        local::remove_parameter_change_handler(id);
    }
}

/// `SMT_IsEnabled()`.
pub fn is_enabled() -> bool {
    st(|s| s.enabled)
}

/// `SMT_GetOffset()`.
pub fn get_offset(now: &Timespec) -> f64 {
    st(|s| if s.enabled { get_smoothing(s, now).0 } else { 0.0 })
}

/// `SMT_Activate()`.
pub fn activate(now: &Timespec) {
    let (enabled, locked, leap_only_mode) = st(|s| (s.enabled, s.locked, s.leap_only_mode));
    if !enabled || !locked {
        return;
    }

    log!(Info, "Activated ", "time smoothing", if leap_only_mode { " (leap seconds only)" } else { "" });

    st(|s| {
        s.locked = false;
        s.last_update = *now;
    });
}

/// `SMT_Reset()`.
pub fn reset(now: &Timespec) {
    if !st(|s| s.enabled) {
        return;
    }

    st(|s| {
        s.smooth_offset = 0.0;
        s.smooth_freq = 0.0;
        s.last_update = *now;
        s.stages = [Stage::default(); NUM_STAGES];
    });

    log!(Info, "Reset ", "time smoothing");
}

/// `SMT_Leap()`.
pub fn leap(now: &Timespec, leap: i32) {
    // Without the leap-only mode, the leap second is accumulated in handle_slew()
    // as a normal offset
    if !st(|s| s.enabled && s.leap_only_mode) {
        return;
    }

    update_smoothing(now, leap as f64, 0.0);
}

/// `SMT_GetSmoothingReport()`.
pub fn get_smoothing_report(now: &Timespec) -> Option<SmoothingReport> {
    st(|s| {
        if !s.enabled {
            return None;
        }

        let (offset, freq, wander) = get_smoothing(s, now);
        let mut report = SmoothingReport {
            active: !s.locked,
            leap_only: s.leap_only_mode,
            offset,
            // Convert to ppm and negate (positive values mean faster/speeding up)
            freq_ppm: freq * -1.0e6,
            wander_ppm: wander * -1.0e6,
            last_update_ago: 0.0,
            remaining_time: 0.0,
        };

        let elapsed = util::diff_timespecs_to_double(now, &s.last_update);
        if !s.locked && elapsed >= 0.0 {
            let mut length = 0.0;
            for stage in s.stages.iter() {
                length += stage.length;
            }
            report.last_update_ago = elapsed;
            report.remaining_time = if elapsed < length { length - elapsed } else { 0.0 };
        }

        Some(report)
    })
}
