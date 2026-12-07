//! `sys_timex.c`: the clock driver over `adjtimex()` (frequency, leap seconds, the
//! kernel's synchronization status), completed by [`sys_generic`].

use crate::local::OffsetCorrectionDriver;
use crate::logging::{self, Severity};
use crate::sys_generic::{self, SystemDriver};
use crate::{cconv, conf, log, msg, sys};
use libc::{MOD_ESTERROR, MOD_FREQUENCY, MOD_MAXERROR, MOD_OFFSET, MOD_STATUS, MOD_TAI, MOD_TIMECONST};
use libc::{STA_DEL, STA_INS, STA_PLL, STA_UNSYNC, TIME_WAIT};
use std::cell::Cell;

/// Maximum frequency offset accepted by the kernel (in ppm).
const MAX_FREQ: f64 = 500.0;

/// Frequency scale to convert from ppm to the timex freq.
pub const FREQ_SCALE: f64 = (1 << 16) as f64;

/// Threshold for the timex maxerror when the kernel sets the UNSYNC flag.
const MAX_SYNC_ERROR: f64 = 16.0;

/// Minimum assumed rate at which the kernel updates the clock frequency.
const MIN_TICK_RATE: f64 = 100.0;

thread_local! {
    /// Saved timex status.
    static SYS_STATUS: Cell<i32> = const { Cell::new(0) };
    /// Saved TAI-UTC offset.
    static SYS_TAI_OFFSET: Cell<i32> = const { Cell::new(0) };
    /// `SYS_Timex_Adjust()`'s statics.
    static LAST: Cell<(i64, i64, i32)> = const { Cell::new((0, 0, -1)) };
}

/// `convert_timex_frequency()`.
fn convert_timex_frequency(txc: &sys::timex) -> f64 {
    let freq_ppm = txc.freq as f64 / FREQ_SCALE;
    -freq_ppm
}

/// `read_frequency()`.
fn read_frequency() -> f64 {
    let mut txc = sys::timex_zeroed();
    txc.modes = 0;
    adjust(&mut txc, false);
    convert_timex_frequency(&txc)
}

/// `set_frequency()`.
fn set_frequency(freq_ppm: f64) -> f64 {
    let mut txc = sys::timex_zeroed();
    txc.modes = MOD_FREQUENCY;
    txc.freq = cconv::f64_to_i64(freq_ppm * -FREQ_SCALE);
    adjust(&mut txc, false);
    convert_timex_frequency(&txc)
}

/// `set_leap()`.
fn set_leap(leap: i32, tai_offset: i32) {
    let mut txc = sys::timex_zeroed();
    txc.modes = 0;
    let applied = adjust(&mut txc, false) == TIME_WAIT;

    let prev_status = SYS_STATUS.get();
    let mut sys_status = prev_status & !(STA_INS | STA_DEL);

    if leap > 0 {
        sys_status |= STA_INS;
    } else if leap < 0 {
        sys_status |= STA_DEL;
    }
    SYS_STATUS.set(sys_status);

    txc.modes = MOD_STATUS;
    txc.status = sys_status;

    if tai_offset != 0 {
        txc.modes |= MOD_TAI;
        txc.constant = tai_offset as i64;

        if applied && sys_status & (STA_INS | STA_DEL) == 0 {
            SYS_TAI_OFFSET.set(SYS_TAI_OFFSET.get() + if prev_status & STA_INS != 0 { 1 } else { -1 });
        }

        if SYS_TAI_OFFSET.get() != tai_offset {
            SYS_TAI_OFFSET.set(tai_offset);
            log!(Info, "System clock TAI offset set to ", tai_offset, " seconds");
        }
    }

    adjust(&mut txc, false);

    if prev_status != sys_status {
        log!(
            Info,
            "System clock status ",
            if leap != 0 {
                if leap > 0 { "set to insert" } else { "set to delete" }
            } else if applied {
                "reset after"
            } else {
                "set to not insert/delete"
            },
            " leap second"
        );
    }
}

/// `set_sync_status()`.
fn set_sync_status(mut synchronised: bool, mut est_error: f64, mut max_error: f64) {
    if synchronised {
        if est_error > MAX_SYNC_ERROR {
            est_error = MAX_SYNC_ERROR;
        }
        if max_error >= MAX_SYNC_ERROR {
            max_error = MAX_SYNC_ERROR;
            synchronised = false;
        }
    } else {
        est_error = MAX_SYNC_ERROR;
        max_error = MAX_SYNC_ERROR;
    }

    // On Linux clear the UNSYNC flag only if rtcsync is enabled
    if conf::with(|c| c.rtc_sync) == 0 {
        synchronised = false;
    }

    let mut sys_status = SYS_STATUS.get();
    if synchronised {
        sys_status &= !STA_UNSYNC;
    } else {
        sys_status |= STA_UNSYNC;
    }
    SYS_STATUS.set(sys_status);

    let mut txc = sys::timex_zeroed();
    txc.modes = MOD_STATUS | MOD_ESTERROR | MOD_MAXERROR;
    txc.status = sys_status;
    txc.esterror = cconv::f64_to_i64(est_error * 1.0e6);
    txc.maxerror = cconv::f64_to_i64(max_error * 1.0e6);

    adjust(&mut txc, true);
}

/// `initialise_timex()`.
fn initialise_timex() {
    SYS_STATUS.set(STA_UNSYNC);
    SYS_TAI_OFFSET.set(0);

    // Reset PLL offset
    let mut txc = sys::timex_zeroed();
    txc.modes = MOD_OFFSET | MOD_STATUS;
    txc.status = STA_PLL | SYS_STATUS.get();
    txc.offset = 0;
    adjust(&mut txc, false);

    // Turn PLL off
    txc.modes = MOD_STATUS;
    txc.status = SYS_STATUS.get();
    adjust(&mut txc, false);
}

/// `SYS_Timex_Initialise()`.
pub fn initialise() {
    initialise_with_functions(MAX_FREQ, 1.0 / MIN_TICK_RATE, None, None, None, 0.0, 0.0, None, None);
}

/// `SYS_Timex_InitialiseWithFunctions()`.
#[allow(clippy::too_many_arguments)]
pub fn initialise_with_functions(
    max_set_freq_ppm: f64,
    max_set_freq_delay: f64,
    sys_read_freq: Option<fn() -> f64>,
    sys_set_freq: Option<fn(f64) -> f64>,
    sys_apply_step_offset: Option<fn(f64) -> bool>,
    min_fastslew_offset: f64,
    max_fastslew_rate: f64,
    sys_accrue_offset: Option<fn(f64, f64)>,
    sys_get_offset_correction: Option<OffsetCorrectionDriver>,
) {
    initialise_timex();

    sys_generic::complete_freq_driver(SystemDriver {
        max_set_freq_ppm,
        max_set_freq_delay,
        read_freq: sys_read_freq.unwrap_or(read_frequency),
        set_freq: sys_set_freq.unwrap_or(set_frequency),
        apply_step_offset: sys_apply_step_offset,
        min_fastslew_offset,
        max_fastslew_rate,
        accrue_offset: sys_accrue_offset,
        get_offset_correction: sys_get_offset_correction,
        set_leap: Some(set_leap),
        set_sync_status: Some(set_sync_status),
    });
}

/// `SYS_Timex_Finalise()`.
pub fn finalise() {
    sys_generic::finalise();
}

/// `SYS_Timex_Adjust()`: `adjtimex()`, fatal on failure unless `ignore_error`. It
/// warns if something else seems to be adjusting the clock.
pub fn adjust(txc: &mut sys::timex, ignore_error: bool) -> i32 {
    let (state, e) = sys::adjtimex(txc);
    if state < 0 {
        logging::message(
            if ignore_error { Severity::Debug } else { Severity::Fatal },
            msg!("adjtimex(0x", format!("{:x}", txc.modes), ") failed : ", sys::strerror(e)),
        );
        return state;
    }

    // A good place to verify that nothing else is touching the clock, without an
    // additional timex call
    let (last_constant, last_freq, last_status) = LAST.get();
    if last_status != -1
        && (((last_status ^ txc.status) & STA_PLL != 0 && txc.modes & MOD_STATUS == 0)
            || (last_constant != txc.constant && txc.modes & MOD_TIMECONST == 0)
            || (last_freq != txc.freq && txc.modes & MOD_FREQUENCY == 0))
    {
        log!(Warn, "System clock interference detected (another NTP client?)");
    }

    LAST.set((txc.constant, txc.freq, txc.status));

    state
}
