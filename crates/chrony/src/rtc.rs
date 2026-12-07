//! `rtc.c`: the real-time clock, through the Linux driver (`rtc_linux.c`) when an
//! `rtcfile` is configured. With `-s` it also sets the system time from the RTC, or
//! from the drift file's modification time if that is later.

use crate::util::Timespec;
use crate::{conf, local, log, log_fatal, rtc_linux, sys};
use std::cell::Cell;

thread_local! {
    static DRIVER_INITIALISED: Cell<bool> = const { Cell::new(false) };
    static DRIVER_PREINIT_OK: Cell<bool> = const { Cell::new(false) };
}

/// `RTC_ST_*`: what writing the RTC file came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtcStatus {
    Ok,
    NoDriver,
    BadFile,
}

/// `RPT_RTC_Report`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RtcReport {
    pub ref_time: Timespec,
    pub n_samples: i32,
    pub n_runs: i32,
    pub span_seconds: i64,
    pub rtc_seconds_fast: f64,
    pub rtc_gain_rate_ppm: f64,
}

/// `get_driftfile_time()`: the last modification time of the drift file, 0 if
/// unknown.
fn get_driftfile_time() -> i64 {
    let Some(drift_file) = conf::with(|c| c.drift_file.clone()) else {
        return 0;
    };

    sys::stat(&drift_file).map_or(0, |s| s.mtime)
}

/// `apply_driftfile_time()`: sets the system time to the drift file's time if that
/// is in the future.
fn apply_driftfile_time(t: i64) {
    let (now, _) = local::read_cooked_time();

    if now.tv_sec < t && local::apply_step_offset((now.tv_sec - t) as f64) {
        log!(Info, "System time restored from driftfile");
    }
}

/// `RTC_Initialise()`.
pub fn initialise(initial_set: bool) {
    // With -s, set the system time from the RTC, or to the drift file's
    // modification time (when chronyd was previously stopped) if that is in the
    // future, which brings the clock closer to the true time when the RTC is
    // broken (e.g. it has no battery) or missing
    if initial_set {
        let driftfile_time = get_driftfile_time();

        if rtc_linux::time_pre_init(driftfile_time) {
            DRIVER_PREINIT_OK.set(true);
        } else {
            DRIVER_PREINIT_OK.set(false);
            if driftfile_time != 0 {
                apply_driftfile_time(driftfile_time);
            }
        }
    }

    DRIVER_INITIALISED.set(false);

    // The RTC file is how the user asks for the driver
    let (rtc_file, rtc_sync) = conf::with(|c| (c.rtc_file.is_some(), c.rtc_sync != 0));
    if rtc_file {
        if rtc_sync {
            log_fatal!("rtcfile directive cannot be used with rtcsync");
        }

        if rtc_linux::initialise() {
            DRIVER_INITIALISED.set(true);
        } else {
            log!(Err, "RTC driver could not be initialised");
        }
    }
}

/// `RTC_Finalise()`.
pub fn finalise() {
    if DRIVER_INITIALISED.get() {
        rtc_linux::finalise();
    }
}

/// `RTC_TimeInit()`: trims the system time with a measurement of the RTC, from its
/// drift rate and its error when last set, then calls `after_hook`. If the
/// pre-initialization succeeded, the trim isn't too large.
pub fn time_init(after_hook: impl FnOnce() + 'static) {
    if DRIVER_INITIALISED.get() && DRIVER_PREINIT_OK.get() {
        rtc_linux::time_init(Box::new(after_hook));
    } else {
        after_hook();
    }
}

/// `RTC_StartMeasurements()`.
pub fn start_measurements() {
    if DRIVER_INITIALISED.get() {
        rtc_linux::start_measurements();
    }
}

/// `RTC_WriteParameters()`.
pub fn write_parameters() -> RtcStatus {
    if DRIVER_INITIALISED.get() { rtc_linux::write_parameters() } else { RtcStatus::NoDriver }
}

/// `RTC_GetReport()`.
pub fn get_report() -> Option<RtcReport> {
    DRIVER_INITIALISED.get().then(rtc_linux::get_report)
}

/// `RTC_Trim()`.
pub fn trim() -> bool {
    DRIVER_INITIALISED.get() && rtc_linux::trim()
}
