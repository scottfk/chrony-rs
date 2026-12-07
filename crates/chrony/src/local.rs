//! `local.c`: the local clock as the rest of the daemon sees it. It keeps the
//! frequency, passes changes to the system driver (`sys_*`), and tells the registered
//! handlers about every change of the clock's parameters.
//!
//! C keys handlers by (function, argument) pairs; here a handler is a closure and
//! adding one returns a [`HandlerId`] to remove it by.

use crate::util::{self, Timespec};
use crate::{cconv, conf, debug_log, log, log_fatal, smooth, sys};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// `LCL_ChangeType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeType {
    Adjust,
    Step,
    UnknownStep,
}

/// `LCL_ParameterChangeHandler`: (raw, cooked, dfreq, doffset, change type).
pub type ParameterChangeHandler = Rc<dyn Fn(&Timespec, &Timespec, f64, f64, ChangeType)>;

/// `LCL_DispersionNotifyHandler`.
pub type DispersionNotifyHandler = Rc<dyn Fn(f64)>;

/// What identifies a registered handler.
pub type HandlerId = u64;

/// `lcl_OffsetCorrectionDriver`: the correction for a raw time and, if asked for
/// (C passes a non-null `err`), its error.
pub type OffsetCorrectionDriver = fn(&Timespec, bool) -> (f64, f64);

/// The system driver's functions (`lcl_RegisterSystemDrivers()`'s arguments).
#[derive(Debug, Clone, Copy)]
pub struct Drivers {
    pub read_freq: fn() -> f64,
    pub set_freq: fn(f64) -> f64,
    pub accrue_offset: fn(f64, f64),
    pub apply_step_offset: fn(f64) -> bool,
    /// The correction and, if asked for (C passes a non-null `err`), its error.
    pub offset_convert: fn(&Timespec, bool) -> (f64, f64),
    pub set_leap: Option<fn(i32, i32)>,
    pub set_sync_status: Option<fn(bool, f64, f64)>,
}

struct State {
    current_freq_ppm: f64,
    max_freq_ppm: f64,
    temp_comp_ppm: f64,
    drivers: Option<Drivers>,
    change_list: Vec<(HandlerId, ParameterChangeHandler)>,
    dispersion_notify_list: Vec<(HandlerId, DispersionNotifyHandler)>,
    precision_log: i32,
    precision_quantum: f64,
    max_clock_error: f64,
}

thread_local! {
    static STATE: RefCell<State> = const {
        RefCell::new(State {
            current_freq_ppm: 0.0,
            max_freq_ppm: 0.0,
            temp_comp_ppm: 0.0,
            drivers: None,
            change_list: Vec::new(),
            dispersion_notify_list: Vec::new(),
            precision_log: 0,
            precision_quantum: 0.0,
            max_clock_error: 0.0,
        })
    };
    static NEXT_HANDLER_ID: Cell<HandlerId> = const { Cell::new(1) };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

fn drivers() -> Drivers {
    st(|s| s.drivers).expect("system drivers registered")
}

const NSEC_PER_SEC: i32 = 1_000_000_000;

/// `get_clock_resolution()`: Linux's `clock_getres()` isn't usable.
fn get_clock_resolution() -> i32 {
    0
}

/// `NSEC_PER_SEC * (b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec)`, computed in
/// `long` and stored in an `int`, as C does.
fn interval_ns(a: &Timespec, b: &Timespec) -> i32 {
    (NSEC_PER_SEC as i64).wrapping_mul(b.tv_sec.wrapping_sub(a.tv_sec)).wrapping_add(b.tv_nsec.wrapping_sub(a.tv_nsec))
        as i32
}

const READINGS: usize = 64;

/// `measure_clock_resolution()`: the minimum change in intervals between readings of
/// the raw monotonic clock with varying busy work between them.
fn measure_clock_resolution() -> i32 {
    let Ok(start) = sys::clock_gettime(sys::CLOCK_MONOTONIC_RAW) else {
        return 0;
    };
    let start_ts = Timespec { tv_sec: start.0, tv_nsec: start.1 };
    let mut ts = [Timespec::default(); READINGS];
    let mut diffs = [0i32; READINGS - 1];
    let mut acc: u32 = 0;
    let mut busy: i32 = 1;
    while busy < 100000 {
        let mut b = busy * READINGS as i32;
        for t in ts.iter_mut() {
            let Ok(r) = sys::clock_gettime(sys::CLOCK_MONOTONIC_RAW) else {
                return 0;
            };
            *t = Timespec { tv_sec: r.0, tv_nsec: r.1 };
            for _ in 0..b {
                acc = std::hint::black_box(acc.wrapping_add((acc & 1).wrapping_add(t.tv_nsec as u32)));
            }
            b -= busy;
        }

        // Give up after 0.1 seconds
        if util::diff_timespecs_to_double(&ts[READINGS - 1], &start_ts) > 0.1 {
            debug_log!("Measurement too slow");
            return 0;
        }

        for i in 0..READINGS - 1 {
            diffs[i] = interval_ns(&ts[i], &ts[i + 1]);
            if diffs[i] <= 0 || diffs[i] > NSEC_PER_SEC {
                return 0;
            }
        }

        // Keep values unique within 1 ns from the first half of the sorted array
        diffs.sort_unstable();
        let mut j = 0;
        for i in 1..READINGS / 2 {
            if diffs[j] + 1 < diffs[i] {
                j += 1;
                diffs[j] = diffs[i];
            }
        }
        j += 1;

        busy = busy * 3 / 2 + 1;

        if j < 3 {
            continue;
        }

        let mut min = 0;
        for i in 1..j {
            let diff2 = diffs[i] - diffs[i - 1];
            if min == 0 || min > diff2 {
                min = diff2;
            }
        }
        if min == 0 {
            continue;
        }

        if acc == 0 {
            min += 1;
        }
        return min;
    }
    0
}

const NITERS: i32 = 100;

/// `measure_clock_read_delay()`: the shortest positive interval between readings.
fn measure_clock_read_delay() -> i32 {
    let mut old_ts = read_raw_time();
    let mut best = NSEC_PER_SEC;
    let mut iters = 0;
    while iters < NITERS {
        let ts = read_raw_time();
        let diff = interval_ns(&old_ts, &ts);
        old_ts = ts;
        if diff > 0 {
            if diff < best {
                best = diff;
            }
            iters += 1;
        }
    }
    assert!(best > 0);
    best
}

/// `measure_clock_precision()`.
fn measure_clock_precision() -> f64 {
    let mut res = get_clock_resolution();
    if res <= 0 {
        res = measure_clock_resolution();
    }
    let delay = measure_clock_read_delay();
    let prec = if res > 0 { res.min(delay) } else { delay };
    prec as f64 / 1.0e9
}

/// `LCL_Initialise()`.
pub fn initialise() {
    st(|s| {
        s.change_list.clear();
        s.dispersion_notify_list.clear();
        s.drivers = None;
        s.current_freq_ppm = 0.0;
        s.temp_comp_ppm = 0.0;
    });

    let mut precision_quantum = conf::with(|c| c.clock_precision);
    if precision_quantum <= 0.0 {
        precision_quantum = measure_clock_precision();
    }
    precision_quantum = cconv::clamp(1.0e-9, precision_quantum, 1.0);
    let precision_log = (precision_quantum.ln() / 2.0f64.ln()).round() as i32;
    // NTP code doesn't support smaller log than -30
    assert!(precision_log >= -30);

    debug_log!("Clock precision ", crate::msg::f(c"%.9f", precision_quantum), " (", precision_log, ")");

    let max_freq_ppm = cconv::clamp(0.0, conf::with(|c| c.max_drift), 100000.0);
    let max_clock_error = conf::with(|c| c.max_clock_error) * 1e-6;
    st(|s| {
        s.precision_quantum = precision_quantum;
        s.precision_log = precision_log;
        s.max_freq_ppm = max_freq_ppm;
        s.max_clock_error = max_clock_error;
    });
}

/// `LCL_Finalise()`.
pub fn finalise() {
    st(|s| {
        assert!(s.change_list.is_empty());
        assert!(s.dispersion_notify_list.is_empty());
    });
}

/// `LCL_GetSysPrecisionAsLog()`.
pub fn get_sys_precision_as_log() -> i32 {
    st(|s| s.precision_log)
}

/// `LCL_GetSysPrecisionAsQuantum()`.
pub fn get_sys_precision_as_quantum() -> f64 {
    st(|s| s.precision_quantum)
}

/// `LCL_GetMaxClockError()`.
pub fn get_max_clock_error() -> f64 {
    st(|s| s.max_clock_error)
}

fn new_handler_id() -> HandlerId {
    NEXT_HANDLER_ID.with(|n| {
        let id = n.get();
        n.set(id + 1);
        id
    })
}

/// `LCL_AddParameterChangeHandler()`. A handler must not remove itself.
pub fn add_parameter_change_handler(handler: ParameterChangeHandler) -> HandlerId {
    let id = new_handler_id();
    st(|s| s.change_list.push((id, handler)));
    id
}

/// `LCL_RemoveParameterChangeHandler()`.
pub fn remove_parameter_change_handler(id: HandlerId) {
    st(|s| {
        let i = s.change_list.iter().position(|(h, _)| *h == id).expect("registered handler");
        s.change_list.remove(i);
    });
}

/// `LCL_IsFirstParameterChangeHandler()`.
pub fn is_first_parameter_change_handler(id: HandlerId) -> bool {
    st(|s| s.change_list.first().is_some_and(|(h, _)| *h == id))
}

/// `invoke_parameter_change_handlers()`: in order of registration, as C walks its list
/// (a handler added by another during the walk is called too).
fn invoke_parameter_change_handlers(
    raw: &Timespec,
    cooked: &Timespec,
    dfreq: f64,
    doffset: f64,
    change_type: ChangeType,
) {
    let mut i = 0;
    while let Some(h) = st(|s| s.change_list.get(i).map(|(_, h)| h.clone())) {
        h(raw, cooked, dfreq, doffset, change_type);
        i += 1;
    }
}

/// `LCL_AddDispersionNotifyHandler()`.
pub fn add_dispersion_notify_handler(handler: DispersionNotifyHandler) -> HandlerId {
    let id = new_handler_id();
    st(|s| s.dispersion_notify_list.push((id, handler)));
    id
}

/// `LCL_RemoveDispersionNotifyHandler()`.
pub fn remove_dispersion_notify_handler(id: HandlerId) {
    st(|s| {
        let i = s.dispersion_notify_list.iter().position(|(h, _)| *h == id).expect("registered handler");
        s.dispersion_notify_list.remove(i);
    });
}

/// `lcl_InvokeDispersionNotifyHandlers()`.
pub fn invoke_dispersion_notify_handlers(dispersion: f64) {
    let mut i = 0;
    while let Some(h) = st(|s| s.dispersion_notify_list.get(i).map(|(_, h)| h.clone())) {
        h(dispersion);
        i += 1;
    }
}

/// `LCL_ReadRawTime()`.
pub fn read_raw_time() -> Timespec {
    match sys::clock_gettime(sys::CLOCK_REALTIME) {
        Ok((tv_sec, tv_nsec)) => Timespec { tv_sec, tv_nsec },
        Err(e) => log_fatal!("clock_gettime() failed : ", sys::strerror(e)),
    }
}

/// `LCL_ReadCookedTime()`: the cooked time and its error.
pub fn read_cooked_time() -> (Timespec, f64) {
    let raw = read_raw_time();
    cook_time(&raw, true)
}

/// `LCL_CookTime()`: the cooked time and, if `want_err` (C's non-null `err`), its
/// error.
pub fn cook_time(raw: &Timespec, want_err: bool) -> (Timespec, f64) {
    let (correction, err) = get_offset_correction(raw, want_err);
    (util::add_double_to_timespec(raw, correction), err)
}

/// `LCL_GetOffsetCorrection()`: the correction and, if `want_err`, its error.
pub fn get_offset_correction(raw: &Timespec, want_err: bool) -> (f64, f64) {
    (drivers().offset_convert)(raw, want_err)
}

/// `LCL_ReadAbsoluteFrequency()`.
pub fn read_absolute_frequency() -> f64 {
    st(|s| {
        let mut freq = s.current_freq_ppm;
        // Undo temperature compensation
        if s.temp_comp_ppm != 0.0 {
            freq = (freq + s.temp_comp_ppm) / (1.0 - 1.0e-6 * s.temp_comp_ppm);
        }
        freq
    })
}

/// `clamp_freq()`.
fn clamp_freq(freq: f64) -> f64 {
    let max_freq_ppm = st(|s| s.max_freq_ppm);
    if freq <= max_freq_ppm && freq >= -max_freq_ppm {
        return freq;
    }
    log!(Warn, "Frequency ", crate::msg::f(c"%.1f", freq), " ppm exceeds allowed maximum");
    cconv::clamp(-max_freq_ppm, freq, max_freq_ppm)
}

/// `check_offset()`.
fn check_offset(now: &Timespec, offset: f64) -> bool {
    // Check if the time will be still sane with accumulated offset
    if util::is_time_offset_sane(now, -offset) {
        return true;
    }
    log!(Warn, "Adjustment of ", crate::msg::f(c"%.1f", -offset), " seconds is invalid");
    false
}

/// `LCL_SetAbsoluteFrequency()`.
pub fn set_absolute_frequency(afreq_ppm: f64) {
    let mut afreq_ppm = clamp_freq(afreq_ppm);

    // Apply temperature compensation
    let temp_comp_ppm = st(|s| s.temp_comp_ppm);
    if temp_comp_ppm != 0.0 {
        afreq_ppm = afreq_ppm * (1.0 - 1.0e-6 * temp_comp_ppm) - temp_comp_ppm;
    }

    afreq_ppm = (drivers().set_freq)(afreq_ppm);

    let current_freq_ppm = st(|s| s.current_freq_ppm);
    let dfreq = (afreq_ppm - current_freq_ppm) / (1.0e6 - current_freq_ppm);

    let raw = read_raw_time();
    let (cooked, _) = cook_time(&raw, false);

    invoke_parameter_change_handlers(&raw, &cooked, dfreq, 0.0, ChangeType::Adjust);

    st(|s| s.current_freq_ppm = afreq_ppm);
}

/// `LCL_AccumulateDeltaFrequency()`.
pub fn accumulate_delta_frequency(dfreq: f64) {
    let old_freq_ppm = st(|s| s.current_freq_ppm);

    // dfreq is the gradient of the offset v local time function; the frequency is
    // in ppm
    let mut current_freq_ppm = old_freq_ppm + dfreq * (1.0e6 - old_freq_ppm);
    current_freq_ppm = clamp_freq(current_freq_ppm);
    current_freq_ppm = (drivers().set_freq)(current_freq_ppm);
    st(|s| s.current_freq_ppm = current_freq_ppm);

    let dfreq = (current_freq_ppm - old_freq_ppm) / (1.0e6 - old_freq_ppm);

    let raw = read_raw_time();
    let (cooked, _) = cook_time(&raw, false);

    invoke_parameter_change_handlers(&raw, &cooked, dfreq, 0.0, ChangeType::Adjust);
}

/// `LCL_AccumulateOffset()`.
pub fn accumulate_offset(offset: f64, corr_rate: f64) -> bool {
    // The handlers get the cooked time from before the change
    let raw = read_raw_time();
    let (cooked, _) = cook_time(&raw, false);

    if !check_offset(&cooked, offset) {
        return false;
    }

    (drivers().accrue_offset)(offset, corr_rate);

    invoke_parameter_change_handlers(&raw, &cooked, 0.0, offset, ChangeType::Adjust);
    true
}

/// `LCL_ApplyStepOffset()`.
pub fn apply_step_offset(offset: f64) -> bool {
    // The handlers get the cooked time from before the change
    let raw = read_raw_time();
    let (cooked, _) = cook_time(&raw, false);

    if !check_offset(&raw, offset) {
        return false;
    }

    if !(drivers().apply_step_offset)(offset) {
        log!(Err, "Could not step system clock");
        return false;
    }

    // Reset smoothing on all clock steps
    smooth::reset(&cooked);

    invoke_parameter_change_handlers(&raw, &cooked, 0.0, offset, ChangeType::Step);
    true
}

/// `LCL_NotifyExternalTimeStep()`.
pub fn notify_external_time_step(raw: &Timespec, cooked: &Timespec, offset: f64, dispersion: f64) {
    cancel_offset_correction();

    invoke_parameter_change_handlers(raw, cooked, 0.0, offset, ChangeType::UnknownStep);

    invoke_dispersion_notify_handlers(dispersion);
}

/// `LCL_NotifyLeap()`.
pub fn notify_leap(leap: i32) {
    let raw = read_raw_time();
    let (cooked, _) = cook_time(&raw, false);

    // Smooth the leap second out
    smooth::leap(&cooked, leap);

    // Dispatch to all handlers as if the clock was stepped
    invoke_parameter_change_handlers(&raw, &cooked, 0.0, -leap as f64, ChangeType::Step);
}

/// `LCL_AccumulateFrequencyAndOffset()`.
pub fn accumulate_frequency_and_offset(dfreq: f64, doffset: f64, corr_rate: f64) -> bool {
    let raw = read_raw_time();
    // The cooked time from before the change
    let (cooked, _) = cook_time(&raw, false);

    if !check_offset(&cooked, doffset) {
        return false;
    }

    let old_freq_ppm = st(|s| s.current_freq_ppm);

    let mut current_freq_ppm = old_freq_ppm + dfreq * (1.0e6 - old_freq_ppm);
    current_freq_ppm = clamp_freq(current_freq_ppm);

    debug_log!(
        "old_freq=",
        crate::msg::f(c"%.3f", old_freq_ppm),
        "ppm new_freq=",
        crate::msg::f(c"%.3f", current_freq_ppm),
        "ppm offset=",
        crate::msg::f(c"%.6f", doffset),
        "sec"
    );

    current_freq_ppm = (drivers().set_freq)(current_freq_ppm);
    st(|s| s.current_freq_ppm = current_freq_ppm);
    let dfreq = (current_freq_ppm - old_freq_ppm) / (1.0e6 - old_freq_ppm);

    (drivers().accrue_offset)(doffset, corr_rate);

    invoke_parameter_change_handlers(&raw, &cooked, dfreq, doffset, ChangeType::Adjust);
    true
}

/// `LCL_AccumulateFrequencyAndOffsetNoHandlers()`.
pub fn accumulate_frequency_and_offset_no_handlers(dfreq: f64, doffset: f64, corr_rate: f64) -> bool {
    let handlers = st(|s| std::mem::take(&mut s.change_list));
    let r = accumulate_frequency_and_offset(dfreq, doffset, corr_rate);
    st(|s| s.change_list = handlers);
    r
}

/// `lcl_RegisterSystemDrivers()`.
pub fn register_system_drivers(drivers: Drivers) {
    st(|s| s.drivers = Some(drivers));
    let freq = (drivers.read_freq)();
    st(|s| s.current_freq_ppm = freq);
    debug_log!("Local freq=", crate::msg::f(c"%.3f", freq), "ppm");
}

/// `LCL_MakeStep()`: step the clock by the outstanding correction.
pub fn make_step() -> bool {
    let raw = read_raw_time();
    let (correction, _) = get_offset_correction(&raw, false);

    if !check_offset(&raw, -correction) {
        return false;
    }

    // Cancel remaining slew and make the step
    accumulate_offset(correction, 0.0);
    if !apply_step_offset(-correction) {
        // Revert the correction
        accumulate_offset(-correction, 0.0);
        return false;
    }

    log!(Warn, "System clock was stepped by ", crate::msg::f(c"%.6f", correction), " seconds");
    true
}

/// `LCL_CancelOffsetCorrection()`.
pub fn cancel_offset_correction() {
    let raw = read_raw_time();
    let (correction, _) = get_offset_correction(&raw, false);
    accumulate_offset(correction, 0.0);
}

/// `LCL_CanSystemLeap()`.
pub fn can_system_leap() -> bool {
    st(|s| s.drivers.is_some_and(|d| d.set_leap.is_some()))
}

/// `LCL_SetSystemLeap()`.
pub fn set_system_leap(leap: i32, tai_offset: i32) {
    if let Some(f) = st(|s| s.drivers.and_then(|d| d.set_leap)) {
        f(leap, tai_offset);
    }
}

/// `LCL_SetTempComp()`: the compensation applied.
pub fn set_temp_comp(comp: f64) -> f64 {
    let (current, temp_comp_ppm) = st(|s| (s.current_freq_ppm, s.temp_comp_ppm));
    if temp_comp_ppm == comp {
        return comp;
    }

    // Undo previous compensation
    let mut current_freq_ppm = (current + temp_comp_ppm) / (1.0 - 1.0e-6 * temp_comp_ppm);
    let uncomp_freq_ppm = current_freq_ppm;

    // Apply new compensation
    current_freq_ppm = current_freq_ppm * (1.0 - 1.0e-6 * comp) - comp;
    st(|s| s.current_freq_ppm = current_freq_ppm);

    current_freq_ppm = (drivers().set_freq)(current_freq_ppm);

    let temp_comp_ppm = (uncomp_freq_ppm - current_freq_ppm) / (1.0e-6 * uncomp_freq_ppm + 1.0);
    st(|s| {
        s.current_freq_ppm = current_freq_ppm;
        s.temp_comp_ppm = temp_comp_ppm;
    });
    temp_comp_ppm
}

/// `LCL_SetSyncStatus()`.
pub fn set_sync_status(synchronised: bool, est_error: f64, max_error: f64) {
    if let Some(f) = st(|s| s.drivers.and_then(|d| d.set_sync_status)) {
        f(synchronised, est_error, max_error);
    }
}
