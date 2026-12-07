//! `sys_null.c`: the driver for `-x`, which leaves the system clock alone and keeps
//! the corrections to itself.

use crate::local::{self, Drivers};
use crate::msg::f;
use crate::util::{self, Timespec};
use crate::{debug_log, log};
use std::cell::RefCell;

/// Minimum interval between updates when frequency is constant.
const MIN_UPDATE_INTERVAL: f64 = 1000.0;

struct State {
    /// Current frequency offset of the system clock (ppm).
    freq: f64,
    /// Offset of the system clock at the last update.
    offset_register: f64,
    last_update: Timespec,
}

thread_local! {
    static STATE: RefCell<State> = const {
        RefCell::new(State { freq: 0.0, offset_register: 0.0, last_update: Timespec { tv_sec: 0, tv_nsec: 0 } })
    };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// `update_offset()`.
fn update_offset() {
    let now = local::read_raw_time();
    st(|s| {
        let duration = util::diff_timespecs_to_double(&now, &s.last_update);
        s.offset_register += 1.0e-6 * s.freq * duration;
        s.last_update = now;

        debug_log!("System clock offset=", f(c"%e", s.offset_register), " freq=", f(c"%f", s.freq));
    });
}

fn read_frequency() -> f64 {
    st(|s| s.freq)
}

fn set_frequency(freq_ppm: f64) -> f64 {
    update_offset();
    st(|s| {
        s.freq = freq_ppm;
        s.freq
    })
}

fn accrue_offset(offset: f64, _corr_rate: f64) {
    st(|s| s.offset_register += offset);
}

fn apply_step_offset(_offset: f64) -> bool {
    false
}

fn offset_convert(raw: &Timespec, _want_err: bool) -> (f64, f64) {
    let mut duration = st(|s| util::diff_timespecs_to_double(raw, &s.last_update));

    if duration > MIN_UPDATE_INTERVAL {
        update_offset();
        duration = 0.0;
    }

    st(|s| (-1.0e-6 * s.freq * duration - s.offset_register, 0.0))
}

/// `SYS_Null_Initialise()`.
pub fn initialise() {
    let now = local::read_raw_time();
    st(|s| {
        s.offset_register = 0.0;
        s.last_update = now;
    });

    local::register_system_drivers(Drivers {
        read_freq: read_frequency,
        set_freq: set_frequency,
        accrue_offset,
        apply_step_offset,
        offset_convert,
        set_leap: None,
        set_sync_status: None,
    });

    log!(Info, "Disabled control of system clock");
}

/// `SYS_Null_Finalise()`.
pub fn finalise() {}
