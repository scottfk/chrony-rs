//! `sys_generic.c`: a complete clock driver built on a driver that can only set the
//! frequency (and optionally slew fast): offsets are slewed out by changing the
//! frequency for a computed time.

use crate::local::{self, ChangeType, Drivers, HandlerId, OffsetCorrectionDriver};
use crate::msg::f;
use crate::util::{self, Timespec};
use crate::{conf, debug_log, sched, sys};
use std::cell::RefCell;
use std::rc::Rc;

/// What the system-specific driver provides.
#[derive(Debug, Clone, Copy)]
pub struct SystemDriver {
    /// Maximum frequency that can be set (ppm).
    pub max_set_freq_ppm: f64,
    /// Maximum expected delay in the actual frequency change.
    pub max_set_freq_delay: f64,
    pub read_freq: fn() -> f64,
    pub set_freq: fn(f64) -> f64,
    pub apply_step_offset: Option<fn(f64) -> bool>,
    pub min_fastslew_offset: f64,
    pub max_fastslew_rate: f64,
    pub accrue_offset: Option<fn(f64, f64)>,
    pub get_offset_correction: Option<OffsetCorrectionDriver>,
    pub set_leap: Option<fn(i32, i32)>,
    pub set_sync_status: Option<fn(bool, f64, f64)>,
}

/// Minimum offset to correct.
const MIN_OFFSET_CORRECTION: f64 = 1.0e-9;

/// Limits for the slew length.
const MIN_SLEW_DURATION: f64 = 1.0;
const MAX_SLEW_DURATION: f64 = 1.0e4;

const MAX_SLEW_EXCESS_DURATION: f64 = 100.0;
const MIN_SLEW_DURATION_EXCESS_RATIO: f64 = 5.0;
const SLEW_EXCESS_DURATION_DECAY: f64 = 0.9;

struct State {
    drv: Option<SystemDriver>,
    /// Frequency requested by the local module (ppm).
    base_freq: f64,
    max_freq: f64,
    max_freq_change_delay: f64,
    max_corr_freq: f64,
    offset_register: f64,
    /// Frequency offset between base_freq and the real frequency (not ppm).
    slew_freq: f64,
    /// Raw time of the last update of the slew.
    slew_start: Timespec,
    slew_timeout_id: sched::TimeoutId,
    slew_duration: f64,
    slew_excess_duration: f64,
    correction_rate: f64,
    slew_error: f64,
    fastslew_min_offset: f64,
    fastslew_max_rate: f64,
    fastslew_active: bool,
    handler: Option<HandlerId>,
}

thread_local! {
    static STATE: RefCell<State> = const {
        RefCell::new(State {
            drv: None,
            base_freq: 0.0,
            max_freq: 0.0,
            max_freq_change_delay: 0.0,
            max_corr_freq: 0.0,
            offset_register: 0.0,
            slew_freq: 0.0,
            slew_start: Timespec { tv_sec: 0, tv_nsec: 0 },
            slew_timeout_id: 0,
            slew_duration: 0.0,
            slew_excess_duration: 0.0,
            correction_rate: 0.0,
            slew_error: 0.0,
            fastslew_min_offset: 0.0,
            fastslew_max_rate: 0.0,
            fastslew_active: false,
            handler: None,
        })
    };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

fn drv() -> SystemDriver {
    st(|s| s.drv).expect("driver set")
}

/// `handle_step()`: adjust slew_start on clock step.
fn handle_step(_raw: &Timespec, _cooked: &Timespec, _dfreq: f64, doffset: f64, change_type: ChangeType) {
    if change_type == ChangeType::Step {
        st(|s| s.slew_start = util::add_double_to_timespec(&s.slew_start, -doffset));
    }
}

/// `start_fastslew()`.
fn start_fastslew() {
    let Some(accrue) = drv().accrue_offset else {
        return;
    };
    let offset_register = st(|s| s.offset_register);
    accrue(offset_register, 0.0);

    debug_log!("fastslew offset=", f(c"%e", offset_register));

    st(|s| {
        s.offset_register = 0.0;
        s.fastslew_active = true;
    });
}

/// `stop_fastslew()`.
fn stop_fastslew(now: &Timespec) {
    let d = drv();
    let Some(get_corr) = d.get_offset_correction else {
        return;
    };
    if !st(|s| s.fastslew_active) {
        return;
    }

    // Cancel the remaining offset
    let (corr, _) = get_corr(now, false);
    (d.accrue_offset.expect("fastslew driver"))(corr, 0.0);
    st(|s| s.offset_register -= corr);
}

/// `clamp_freq()`.
fn clamp_freq(max_freq: f64, freq: f64) -> f64 {
    if freq > max_freq {
        return max_freq;
    }
    if freq < -max_freq {
        return -max_freq;
    }
    freq
}

/// `update_slew()`: end the running slew and start a new one.
fn update_slew() {
    // Remove currently running timeout
    sched::remove_timeout(st(|s| s.slew_timeout_id));

    let now = local::read_raw_time();

    // Adjust the offset register by achieved slew
    let mut duration = st(|s| {
        let duration = util::diff_timespecs_to_double(&now, &s.slew_start);
        s.offset_register -= s.slew_freq * duration;
        duration
    });

    stop_fastslew(&now);

    let d = drv();
    let corr_freq = st(|s| {
        // Update the maximum excess duration, decaying even when the slew did not
        // time out, but add a small value to avoid denormals
        s.slew_excess_duration = (s.slew_excess_duration + 1.0e-9) * SLEW_EXCESS_DURATION_DECAY;
        let excess_duration = duration - s.slew_duration;
        if s.slew_excess_duration < excess_duration && excess_duration <= MAX_SLEW_EXCESS_DURATION {
            s.slew_excess_duration = excess_duration;
        }

        // The duration of the new slew, considering the current correction rate and
        // previous delays in stopping of the slew
        if s.offset_register.abs() < MIN_OFFSET_CORRECTION {
            duration = MAX_SLEW_DURATION;
        } else {
            duration = s.correction_rate / s.offset_register.abs();
            if duration < MIN_SLEW_DURATION {
                duration = MIN_SLEW_DURATION;
            }
            if duration < MIN_SLEW_DURATION_EXCESS_RATIO * s.slew_excess_duration {
                duration = MIN_SLEW_DURATION_EXCESS_RATIO * s.slew_excess_duration;
            }
        }

        // The frequency offset to slew the offset in the duration, clamped
        let mut corr_freq = s.offset_register / duration;
        if corr_freq < -s.max_corr_freq {
            corr_freq = -s.max_corr_freq;
        } else if corr_freq > s.max_corr_freq {
            corr_freq = s.max_corr_freq;
        }
        corr_freq
    });

    // Let the system driver slew if the frequency offset is too large for the
    // frequency driver
    let mut corr_freq = corr_freq;
    let (offset_register, fastslew_max_rate, fastslew_min_offset) =
        st(|s| (s.offset_register, s.fastslew_max_rate, s.fastslew_min_offset));
    if d.accrue_offset.is_some() && corr_freq.abs() >= fastslew_max_rate && offset_register.abs() > fastslew_min_offset
    {
        start_fastslew();
        corr_freq = 0.0;
    }

    // Get the new real frequency and clamp it
    let (base_freq, max_freq) = st(|s| (s.base_freq, s.max_freq));
    let mut total_freq = clamp_freq(max_freq, base_freq + corr_freq * (1.0e6 - base_freq));

    // Set the new frequency (the actual frequency may differ due to rounding)
    total_freq = (d.set_freq)(total_freq);

    // The slewing frequency is relative to the real frequency to make
    // offset_convert() cheaper
    let slew_error = st(|s| {
        let old_slew_freq = s.slew_freq;
        s.slew_freq = (total_freq - s.base_freq) / (1.0e6 - total_freq);

        // The dispersion introduced by changing the frequency
        s.slew_error = ((old_slew_freq - s.slew_freq) * s.max_freq_change_delay).abs();
        s.slew_error
    });
    if slew_error >= MIN_OFFSET_CORRECTION {
        local::invoke_dispersion_notify_handlers(slew_error);
    }

    // The duration of the slew, clamped. If the slewing frequency is zero or has
    // the wrong sign, use the maximum timeout and try again on the next update.
    let duration = st(|s| {
        if s.offset_register.abs() < MIN_OFFSET_CORRECTION || s.offset_register * s.slew_freq <= 0.0 {
            MAX_SLEW_DURATION
        } else {
            let d = s.offset_register / s.slew_freq;
            #[allow(clippy::manual_clamp)]
            if d < MIN_SLEW_DURATION {
                MIN_SLEW_DURATION
            } else if d > MAX_SLEW_DURATION {
                MAX_SLEW_DURATION
            } else {
                d
            }
        }
    });

    // Restart timer for the next update
    let end_of_slew = util::add_double_to_timespec(&now, duration);
    let id = sched::add_timeout(&end_of_slew, Box::new(handle_end_of_slew));
    st(|s| {
        s.slew_timeout_id = id;
        s.slew_start = now;
        s.slew_duration = duration;
    });

    st(|s| {
        debug_log!(
            "slew offset=",
            f(c"%e", s.offset_register),
            " corr_rate=",
            f(c"%e", s.correction_rate),
            " base_freq=",
            f(c"%f", s.base_freq),
            " total_freq=",
            f(c"%f", total_freq),
            " slew_freq=",
            f(c"%e", s.slew_freq),
            " duration=",
            f(c"%f", s.slew_duration),
            " excess=",
            f(c"%f", s.slew_excess_duration),
            " slew_error=",
            f(c"%e", s.slew_error)
        );
    });
}

/// `handle_end_of_slew()`.
fn handle_end_of_slew() {
    st(|s| s.slew_timeout_id = 0);
    update_slew();
}

/// `read_frequency()`.
fn read_frequency() -> f64 {
    st(|s| s.base_freq)
}

/// `set_frequency()`.
fn set_frequency(freq_ppm: f64) -> f64 {
    st(|s| s.base_freq = freq_ppm);
    update_slew();
    st(|s| s.base_freq)
}

/// `accrue_offset()`.
fn accrue_offset(offset: f64, corr_rate: f64) {
    st(|s| {
        s.offset_register += offset;
        s.correction_rate = corr_rate;
    });
    update_slew();
}

/// `offset_convert()`: the correction to cook a raw time, and its error.
fn offset_convert(raw: &Timespec, want_err: bool) -> (f64, f64) {
    let duration = st(|s| util::diff_timespecs_to_double(raw, &s.slew_start));

    let d = drv();
    let (fastslew_corr, fastslew_err) = match d.get_offset_correction {
        Some(get_corr) if st(|s| s.fastslew_active) => {
            let (c, e) = get_corr(raw, true);
            if c == 0.0 && e == 0.0 {
                st(|s| s.fastslew_active = false);
            }
            (c, e)
        }
        _ => (0.0, 0.0),
    };

    st(|s| {
        let corr = s.slew_freq * duration + fastslew_corr - s.offset_register;
        let mut err = 0.0;
        if want_err {
            err = fastslew_err;
            if duration.abs() <= s.max_freq_change_delay {
                err += s.slew_error;
            }
        }
        (corr, err)
    })
}

/// `apply_step_offset()`: positive means currently fast of true time, i.e. jump
/// backwards.
fn apply_step_offset(offset: f64) -> bool {
    let old_time = local::read_raw_time();
    let new_time = util::add_double_to_timespec(&old_time, -offset);
    if sys::clock_settime(sys::CLOCK_REALTIME, new_time.tv_sec, new_time.tv_nsec).is_err() {
        debug_log!("clock_settime() failed");
        return false;
    }

    let old_time = local::read_raw_time();
    let err = util::diff_timespecs_to_double(&old_time, &new_time);

    local::invoke_dispersion_notify_handlers(err.abs());

    true
}

/// `set_sync_status()`.
fn set_sync_status(synchronised: bool, mut est_error: f64, mut max_error: f64) {
    let offset = st(|s| s.offset_register.abs());
    if est_error < offset {
        est_error = offset;
    }
    max_error += offset;

    if let Some(f) = drv().set_sync_status {
        f(synchronised, est_error, max_error);
    }
}

/// `SYS_Generic_CompleteFreqDriver()`.
pub fn complete_freq_driver(d: SystemDriver) {
    let max_slew_rate = conf::with(|c| c.max_slew_rate);
    st(|s| {
        s.max_freq = d.max_set_freq_ppm;
        s.max_freq_change_delay = d.max_set_freq_delay * (1.0 + s.max_freq / 1.0e6);
        s.drv = Some(d);
    });
    let base_freq = (d.read_freq)();
    st(|s| {
        s.base_freq = base_freq;
        s.slew_freq = 0.0;
        s.offset_register = 0.0;
        s.slew_excess_duration = 0.0;
        s.max_corr_freq = max_slew_rate / 1.0e6;
        s.fastslew_min_offset = d.min_fastslew_offset;
        s.fastslew_max_rate = d.max_fastslew_rate / 1.0e6;
        s.fastslew_active = false;
    });

    local::register_system_drivers(Drivers {
        read_freq: read_frequency,
        set_freq: set_frequency,
        accrue_offset,
        apply_step_offset: d.apply_step_offset.unwrap_or(apply_step_offset),
        offset_convert,
        set_leap: d.set_leap,
        set_sync_status: Some(set_sync_status),
    });

    let id = local::add_parameter_change_handler(Rc::new(handle_step));
    st(|s| s.handler = Some(id));
}

/// `SYS_Generic_Finalise()`.
pub fn finalise() {
    // Must not leave a slew running: the clock could drift way off if the daemon is
    // not restarted
    sched::remove_timeout(st(|s| std::mem::take(&mut s.slew_timeout_id)));

    let (set_freq, max_freq, base_freq) = st(|s| (s.drv.expect("driver set").set_freq, s.max_freq, s.base_freq));
    set_freq(clamp_freq(max_freq, base_freq));

    let now = local::read_raw_time();
    stop_fastslew(&now);

    if let Some(id) = st(|s| s.handler.take()) {
        local::remove_parameter_change_handler(id);
    }
}
