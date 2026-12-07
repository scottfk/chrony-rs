//! `rtc.c`: the real-time clock. The Linux RTC driver (`rtc_linux.c`) comes in a
//! later phase; without `rtcfile` and `-s` no driver is used, and these functions
//! do what C's do then.

use crate::{conf, log_fatal};

/// `RTC_Initialise()`.
pub fn initialise(initial_set: bool) {
    let (rtc_file, rtc_sync) = conf::with(|c| (c.rtc_file.is_some(), c.rtc_sync != 0));
    if rtc_file && rtc_sync {
        log_fatal!("rtcfile directive cannot be used with rtcsync");
    }
    if initial_set || rtc_file {
        log_fatal!("RTC driver not supported yet");
    }
}

/// `RTC_Finalise()`.
pub fn finalise() {}

/// `RTC_TimeInit()`: without a driver, the hook runs now.
pub fn time_init(after_hook: impl FnOnce()) {
    after_hook();
}

/// `RTC_StartMeasurements()`.
pub fn start_measurements() {}

/// `RTC_Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtcStatus {
    Ok,
    NoDriver,
    BadFile,
}

/// `RTC_WriteParameters()`.
pub fn write_parameters() -> RtcStatus {
    RtcStatus::NoDriver
}

/// `RTC_Trim()`.
pub fn trim() -> bool {
    false
}
