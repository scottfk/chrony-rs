//! `rtc_linux.c`: the Linux RTC driver. It measures how fast the RTC runs against
//! the system clock from the RTC's update interrupts, keeps the coefficients in the
//! `rtcfile`, sets the system time from the RTC at start (`-s`), and trims the RTC.

use crate::local::{self, ChangeType, HandlerId};
use crate::logging::{self, FileId};
use crate::msg::{self as m, f};
use crate::rtc::{RtcReport, RtcStatus};
use crate::sched::{self, TimeoutId};
use crate::sys::{self, rtc as sysrtc};
use crate::util::{self, Timespec};
use crate::{conf, debug_log, log, msg, reference, regress};
use std::cell::RefCell;
use std::rc::Rc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OperatingMode {
    Normal,
    Initial,
    AfterTrim,
}

const LOWEST_MEASUREMENT_PERIOD: i32 = 15;
const N_SAMPLES_PER_REGRESSION: i32 = 1;

/// Maximum number of samples held.
const MAX_SAMPLES: usize = 64;

/// Samples discarded from the start when the buffer is full.
const NEW_FIRST_WHEN_FULL: usize = 4;

struct State {
    operating_mode: OperatingMode,
    rtc_fd: i32,
    measurement_period: i32,
    timeout_id: TimeoutId,
    skip_interrupts: i32,

    /// Whether the sample buffers exist (C's non-null `rtc_sec`).
    allocated: bool,
    /// Real time clock samples, the seconds count as originally measured.
    rtc_sec: [i64; MAX_SAMPLES],
    /// Reference time, against which delta times on the RTC scale are measured.
    rtc_ref: i64,
    /// System clock samples associated with the above samples.
    system_times: [Timespec; MAX_SAMPLES],
    n_samples: usize,
    /// Number of new samples since last regression.
    n_samples_since_regression: i32,
    /// Number of runs of residuals in last regression (for logging).
    n_runs: i32,

    coefs_valid: bool,
    coef_ref_time: i64,
    /// Number of seconds by which RTC was fast of the system time at
    /// `coef_ref_time`.
    coef_seconds_fast: f64,
    /// Estimated number of seconds that RTC gains relative to system time for each
    /// second of ITS OWN time.
    coef_gain_rate: f64,
    /// Gain rate saved just before the RTC is stepped to correct it to the nearest
    /// second, so that a useful set of coefficients can be written to the RTC file
    /// once its offset is reacquired after the step.
    saved_coef_gain_rate: f64,
    /// Threshold for automatic RTC trimming in seconds, zero when disabled.
    autotrim_threshold: f64,
    coefs_file_name: Option<Vec<u8>>,

    // Coefficients read from the file at start of run
    tried_to_load_coefs: bool,
    /// fscanf()'s `%d`: nonzero if valid coefficients were read.
    valid_coefs_from_file: i32,
    file_ref_time: i64,
    file_ref_offset: f64,
    file_rate_ppm: f64,

    rtc_on_utc: bool,
    logfileid: FileId,
    after_init_hook: Option<Box<dyn FnOnce()>>,
    slew_handler: Option<HandlerId>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State {
        operating_mode: OperatingMode::Normal,
        rtc_fd: 0,
        measurement_period: LOWEST_MEASUREMENT_PERIOD,
        timeout_id: 0,
        skip_interrupts: 0,
        allocated: false,
        rtc_sec: [0; MAX_SAMPLES],
        rtc_ref: 0,
        system_times: [Timespec::default(); MAX_SAMPLES],
        n_samples: 0,
        n_samples_since_regression: 0,
        n_runs: 0,
        coefs_valid: false,
        coef_ref_time: 0,
        coef_seconds_fast: 0.0,
        coef_gain_rate: 0.0,
        saved_coef_gain_rate: 0.0,
        autotrim_threshold: 0.0,
        coefs_file_name: None,
        tried_to_load_coefs: false,
        valid_coefs_from_file: 0,
        file_ref_time: 0,
        file_ref_offset: 0.0,
        file_rate_ppm: 0.0,
        rtc_on_utc: false,
        logfileid: -1,
        after_init_hook: None,
        slew_handler: None,
    });
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

fn rtc_device() -> Vec<u8> {
    conf::with(|c| c.rtc_device.clone()).unwrap_or_default()
}

/// `discard_samples()`.
fn discard_samples(s: &mut State, new_first: usize) {
    assert!(new_first < s.n_samples);

    let n_to_save = s.n_samples - new_first;

    s.rtc_sec.copy_within(new_first..s.n_samples, 0);
    s.system_times.copy_within(new_first..s.n_samples, 0);

    s.n_samples = n_to_save;
}

/// `accumulate_sample()`.
fn accumulate_sample(s: &mut State, rtc: i64, sys: &Timespec) {
    if s.n_samples == MAX_SAMPLES {
        // Discard oldest samples
        discard_samples(s, NEW_FIRST_WHEN_FULL);
    }

    // Discard all samples if the RTC was stepped back (not our trim)
    if s.n_samples > 0 && s.rtc_sec[s.n_samples - 1] >= rtc {
        debug_log!("RTC samples discarded");
        s.n_samples = 0;
    }

    // Always use most recent sample as reference
    s.rtc_ref = rtc;
    s.rtc_sec[s.n_samples] = rtc;
    s.system_times[s.n_samples] = *sys;
    s.n_samples_since_regression += 1;
    s.n_samples += 1;
}

/// `run_regression()`: the reference time, how fast the RTC is and its slope, if
/// the regression succeeds (the existing coefficients are kept otherwise).
fn run_regression(s: &mut State) -> Option<(i64, f64, f64)> {
    if s.n_samples == 0 {
        return None;
    }

    let mut rtc_rel = [0.0; MAX_SAMPLES];
    let mut offsets = [0.0; MAX_SAMPLES];
    for i in 0..s.n_samples {
        rtc_rel[i] = (s.rtc_sec[i] - s.rtc_ref) as f64;
        offsets[i] =
            (s.rtc_ref - s.system_times[i].tv_sec) as f64 - (1.0e-9 * s.system_times[i].tv_nsec as f64) + rtc_rel[i];
    }

    let r = regress::find_best_robust_regression(&rtc_rel, &offsets, s.n_samples, 1.0e-9)?;
    s.n_runs = r.n_runs;

    if r.best_start > 0 {
        discard_samples(s, r.best_start);
    }

    // No error bounds processing is done on any of these
    Some((s.rtc_ref, r.b0, r.b1))
}

/// `run_regression()` into the current coefficients.
fn update_coefs(s: &mut State) {
    if let Some((ref_time, fast, slope)) = run_regression(s) {
        s.coefs_valid = true;
        s.coef_ref_time = ref_time;
        s.coef_seconds_fast = fast;
        s.coef_gain_rate = slope;
    }
}

/// `slew_samples()`.
fn slew_samples(cooked: &Timespec, dfreq: f64, doffset: f64, change_type: ChangeType) {
    st(|s| {
        if change_type == ChangeType::UnknownStep {
            // Drop all samples
            s.n_samples = 0;
        }

        for i in 0..s.n_samples {
            s.system_times[i] = util::adjust_timespec(&s.system_times[i], cooked, dfreq, doffset).0;
        }

        if s.coefs_valid {
            s.coef_seconds_fast += doffset;
            s.coef_gain_rate += dfreq * (1.0 - s.coef_gain_rate);
        }
    });
}

/// `rtc_from_t()`: a UTC time in the RTC's form, on UTC or the local time zone.
fn rtc_from_t(t: i64, utc: bool) -> Option<sysrtc::RtcTime> {
    let tm = if utc { sys::gmtime(t) } else { sys::localtime(t) };
    let Some(tm) = tm else {
        debug_log!("gmtime()/localtime() failed");
        return None;
    };
    Some(tm.to_rtc())
}

/// `t_from_rtc()`: the inverse of `rtc_from_t()`, through `mktime()` with
/// `tm_isdst` zero (which libcs handle reliably), corrected by the difference
/// that the time zone's daylight saving time makes at the time.
fn t_from_rtc(rtc_raw: &sysrtc::RtcTime, utc: bool) -> i64 {
    let mut rtc_tm = sys::Tm::zeroed();
    rtc_tm.set_date_time(rtc_raw);

    let mut temp1 = rtc_tm;
    temp1.set_isdst(0);

    let t1 = sys::mktime(&mut temp1);

    let tm = if utc { sys::gmtime(t1) } else { sys::localtime(t1) };
    let Some(tm) = tm else {
        debug_log!("gmtime()/localtime() failed");
        return -1;
    };

    let mut temp2 = tm;
    temp2.set_isdst(0);
    let t2 = sys::mktime(&mut temp2);
    let diff = t2 - t1;

    if t1 - diff == -1 {
        debug_log!("Could not convert RTC time");
    }

    t1 - diff
}

/// `read_hwclock_file()`: whether the RTC runs on UTC or local time, from the third
/// line of hwclock's adjtime file.
fn read_hwclock_file(hwclock_file: Option<&[u8]>) {
    let Some(hwclock_file) = hwclock_file.filter(|f| !f.is_empty()) else {
        return;
    };

    let Some(inp) = util::open_file(None, hwclock_file, None, b'r', 0) else {
        return;
    };

    // Read third line from the file
    let mut line = Vec::new();
    let mut i = 0;
    while i < 3 {
        match inp.gets(256) {
            Some(l) => line = l,
            None => break,
        }
        i += 1;
    }

    inp.close();

    if i == 3 && line.starts_with(b"LOCAL") {
        st(|s| s.rtc_on_utc = false);
    } else if i == 3 && line.starts_with(b"UTC") {
        st(|s| s.rtc_on_utc = true);
    } else {
        log!(Warn, "Could not read RTC LOCAL/UTC setting from ", hwclock_file);
    }
}

/// `setup_config()`.
fn setup_config() {
    let (rtc_on_utc, hwclock_file, autotrim) =
        conf::with(|c| (c.rtc_on_utc != 0, c.hwclock_file.clone(), c.rtc_autotrim_threshold));
    st(|s| s.rtc_on_utc = rtc_on_utc);

    read_hwclock_file(hwclock_file.as_deref());

    st(|s| s.autotrim_threshold = autotrim);
}

/// `read_coefs_from_file()`: once, the coefficients saved the last time the
/// program ran.
fn read_coefs_from_file() {
    if st(|s| s.tried_to_load_coefs) {
        return;
    }

    let name = st(|s| {
        // Only set true if reading succeeds
        s.valid_coefs_from_file = 0;
        s.tried_to_load_coefs = true;
        s.coefs_file_name.clone()
    });

    let Some(name) = name else { return };
    let Some(inp) = util::open_file(None, &name, None, b'r', 0) else { return };

    // QUIRK: fscanf() stores what it converts before a failure, so a file with a
    // nonzero first field and up to three fields keeps the coefficients counted as
    // valid, with the offset read (or zero), a zero rate and reference time
    let (n, (valid, ref_time, offset, rate)) =
        st(|s| inp.scan_int_double3((s.valid_coefs_from_file, 0.0, s.file_ref_offset, s.file_rate_ppm)));
    st(|s| {
        s.valid_coefs_from_file = valid;
        s.file_ref_offset = offset;
        s.file_rate_ppm = rate;
        if n == 4 {
            s.file_ref_time = ref_time as i64;
        }
    });
    if n != 4 {
        log!(Warn, "Could not read coefficients from ", &name);
    }
    inp.close();
}

/// `write_coefs_to_file()`.
fn write_coefs_to_file(valid: i32, ref_time: i64, offset: f64, rate: f64) -> RtcStatus {
    let name = st(|s| s.coefs_file_name.clone()).expect("an RTC file with the driver");

    // Create a temporary file with a '.tmp' extension
    let Some(out) = util::open_file(None, &name, Some(b".tmp"), b'w', 0o644) else {
        return RtcStatus::BadFile;
    };

    // Gain rate is written out in ppm
    out.write(&msg!(
        m::d(valid as i64, 1),
        " ",
        f(c"%.0f", ref_time as f64),
        " ",
        f(c"%.6f", offset),
        " ",
        f(c"%.3f", 1.0e6 * rate),
        "\n"
    ));
    out.close();

    // Rename the temporary file to the correct location
    if !util::rename_temp_file(None, &name, Some(b".tmp"), None) {
        return RtcStatus::BadFile;
    }

    RtcStatus::Ok
}

/// `RTC_Linux_SwitchInterrupt()`.
pub fn switch_interrupt(fd: i32, on: bool) -> bool {
    if let Err(e) = sysrtc::switch_interrupt(fd, on) {
        log!(Err, "Could not ", if on { "enable" } else { "disable" }, " RTC interrupt : ", sys::strerror(e));
        return false;
    }

    if on {
        st(|s| s.skip_interrupts = 1);
    }

    true
}

/// `RTC_Linux_Initialise()`: whether the driver could start.
pub fn initialise() -> bool {
    // Try to open the device
    let device = rtc_device();
    let fd = match sys::open(&device, libc::O_RDWR, 0) {
        Ok(fd) => fd,
        Err(e) => {
            log!(Err, "Could not open RTC device ", &device, " : ", sys::strerror(e));
            st(|s| s.rtc_fd = -1);
            return false;
        }
    };
    st(|s| s.rtc_fd = fd);

    // Make sure the RTC supports interrupts
    if !switch_interrupt(fd, true) || !switch_interrupt(fd, false) {
        sys::close(fd);
        return false;
    }

    // Close on exec
    util::fd_set_cloexec(fd);

    st(|s| s.allocated = true);

    // Setup details depending on configuration options
    setup_config();

    let rtc_file = conf::with(|c| c.rtc_file.clone());
    st(|s| {
        // In case it didn't get done by pre-init
        s.coefs_file_name = rtc_file;

        s.n_samples = 0;
        s.n_samples_since_regression = 0;
        s.n_runs = 0;
        s.coefs_valid = false;

        s.measurement_period = LOWEST_MEASUREMENT_PERIOD;

        s.operating_mode = OperatingMode::Normal;
    });

    // Register file handler
    sched::add_file_handler(fd, sched::FILE_INPUT, Rc::new(read_from_device));

    // Register slew handler
    let handler = local::add_parameter_change_handler(Rc::new(|_raw, cooked, dfreq, doffset, change_type| {
        slew_samples(cooked, dfreq, doffset, change_type)
    }));

    let logfileid = if conf::with(|c| c.do_log_rtc) != 0 {
        logging::file_open(b"rtc", b"   Date (UTC) Time   RTC fast (s) Val   Est fast (s)   Slope (ppm)  Ns  Nr Meas")
    } else {
        -1
    };
    st(|s| {
        s.slew_handler = Some(handler);
        s.logfileid = logfileid;
    });

    true
}

/// `RTC_Linux_Finalise()`.
pub fn finalise() {
    let timeout_id = st(|s| std::mem::take(&mut s.timeout_id));
    sched::remove_timeout(timeout_id);

    // Remove input file handler
    let fd = st(|s| s.rtc_fd);
    if fd >= 0 {
        sched::remove_file_handler(fd);
        switch_interrupt(fd, false);
        sys::close(fd);

        // Save the RTC data
        write_parameters();
    }

    if let Some(handler) = st(|s| s.slew_handler.take()) {
        local::remove_parameter_change_handler(handler);
    }
    st(|s| s.allocated = false);
}

/// `measurement_timeout()`.
fn measurement_timeout() {
    let fd = st(|s| {
        s.timeout_id = 0;
        s.rtc_fd
    });
    switch_interrupt(fd, true);
}

fn start_measurement_timeout() {
    let period = st(|s| s.measurement_period);
    let id = sched::add_timeout_by_delay(period as f64, Box::new(measurement_timeout));
    st(|s| s.timeout_id = id);
}

/// `set_rtc()`.
fn set_rtc(new_rtc_time: i64) {
    let (fd, utc) = st(|s| (s.rtc_fd, s.rtc_on_utc));
    let ok = match rtc_from_t(new_rtc_time, utc) {
        Some(rtc_raw) => sysrtc::set_time(fd, &rtc_raw).is_ok(),
        None => false,
    };
    if !ok {
        log!(Err, "Could not set RTC time");
    }
}

/// `handle_initial_trim()`: from samples at 1 second intervals, a robust
/// regression fixes the system clock's error relative to the RTC, and with the
/// interval since the reference time in the RTC file the system clock is corrected.
fn handle_initial_trim() {
    st(|s| {
        update_coefs(s);
        s.n_samples_since_regression = 0;
        s.n_samples = 0;
    });

    read_coefs_from_file();

    let correction = st(|s| {
        (s.valid_coefs_from_file != 0).then(|| {
            let delta_time = s.coef_ref_time - s.file_ref_time;
            let rate = 1.0e-6 * s.file_rate_ppm;
            let rtc_error_now = s.file_ref_offset + rate * delta_time as f64;

            // Positive if the system clock is fast
            rtc_error_now - s.coef_seconds_fast
        })
    });

    match correction {
        Some(sys_error_now) => {
            local::accumulate_offset(sys_error_now, 0.0);
            log!(Info, "System clock off from RTC by ", f(c"%f", sys_error_now), " seconds (slew)");
        }
        None => log!(Warn, "No valid rtcfile coefficients"),
    }

    let hook = st(|s| {
        s.coefs_valid = false;
        s.after_init_hook.take()
    });

    hook.expect("an initial trim after RTC_TimeInit()")();

    st(|s| s.operating_mode = OperatingMode::Normal);
}

/// `handle_relock_after_trim()`.
fn handle_relock_after_trim() {
    let (coefs, saved_rate) = st(|s| (run_regression(s), s.saved_coef_gain_rate));

    match coefs {
        Some((ref_time, fast, _)) => {
            write_coefs_to_file(1, ref_time, fast, saved_rate);
        }
        None => debug_log!("Could not do regression after trim"),
    }

    st(|s| {
        s.coefs_valid = false;
        s.n_samples = 0;
        s.n_samples_since_regression = 0;
        s.operating_mode = OperatingMode::Normal;
        s.measurement_period = LOWEST_MEASUREMENT_PERIOD;
    });
}

/// `maybe_autotrim()`: trims only in normal mode, when the coefficients are fresh,
/// the current offset is above the threshold and the system clock is synchronized.
fn maybe_autotrim() {
    let wanted = st(|s| {
        s.operating_mode == OperatingMode::Normal
            && s.coefs_valid
            && s.n_samples_since_regression == 0
            && s.autotrim_threshold > 0.0
            && s.coef_seconds_fast.abs() >= s.autotrim_threshold
    });
    if !wanted {
        return;
    }

    if reference::get_our_stratum() >= 16 {
        return;
    }

    trim();
}

/// `process_reading()`.
fn process_reading(rtc_time: i64, system_time: &Timespec) {
    let mode = st(|s| {
        accumulate_sample(s, rtc_time, system_time);
        s.operating_mode
    });

    match mode {
        OperatingMode::Normal => {
            let regress = st(|s| {
                if s.n_samples_since_regression >= N_SAMPLES_PER_REGRESSION {
                    update_coefs(s);
                    s.n_samples_since_regression = 0;
                    true
                } else {
                    false
                }
            });
            if regress {
                maybe_autotrim();
            }
        }
        OperatingMode::Initial => {
            if st(|s| s.n_samples_since_regression) >= 8 {
                handle_initial_trim();
            }
        }
        OperatingMode::AfterTrim => {
            if st(|s| s.n_samples_since_regression) >= 8 {
                handle_relock_after_trim();
            }
        }
    }

    let line = st(|s| {
        (s.logfileid != -1).then(|| {
            let rtc_fast = (rtc_time - system_time.tv_sec) as f64 - 1.0e-9 * system_time.tv_nsec as f64;
            (
                s.logfileid,
                msg!(
                    util::time_to_log_form(system_time.tv_sec),
                    " ",
                    f(c"%14.6f", rtc_fast),
                    " ",
                    m::d(s.coefs_valid as i64, 1),
                    "  ",
                    f(c"%14.6f", s.coef_seconds_fast),
                    "  ",
                    f(c"%12.3f", s.coef_gain_rate * 1.0e6),
                    "  ",
                    m::d(s.n_samples as i64, 2),
                    "  ",
                    m::d(s.n_runs as i64, 2),
                    " ",
                    m::d(s.measurement_period as i64, 4)
                ),
            )
        })
    });
    if let Some((id, line)) = line {
        logging::file_write(id, &line);
    }
}

/// `RTC_Linux_CheckInterrupt()`: -1 on an error, 1 for an update interrupt, 0
/// otherwise (an interrupt that may be bogus is skipped).
pub fn check_interrupt(fd: i32) -> i32 {
    let data = match sysrtc::read_data(fd) {
        Ok(data) => data,
        Err(e) => {
            // The descriptor was ready to read, but nothing could be read
            log!(Err, "Could not read flags ", rtc_device(), " : ", sys::strerror(e));
            return -1;
        }
    };

    let skip = st(|s| {
        if s.skip_interrupts > 0 {
            // Wait for the next interrupt, this one may be bogus
            s.skip_interrupts -= 1;
            true
        } else {
            false
        }
    });
    if skip {
        return 0;
    }

    // Update interrupt detected?
    (data & sysrtc::RTC_UF == sysrtc::RTC_UF) as i32
}

/// `RTC_Linux_ReadTimeAfterInterrupt()`: the RTC time (-1 on an error) and the
/// cooked and raw system times of the interrupt.
pub fn read_time_after_interrupt(fd: i32, utc: bool) -> (i64, Timespec, Timespec) {
    let (sys_time_cooked, _, sys_time_raw) = sched::get_last_event_time();

    match sysrtc::read_time(fd) {
        Ok(rtc_raw) => (t_from_rtc(&rtc_raw, utc), sys_time_cooked, sys_time_raw),
        Err(e) => {
            log!(Err, "Could not read time from ", rtc_device(), " : ", sys::strerror(e));
            (-1, sys_time_cooked, sys_time_raw)
        }
    }
}

/// `read_from_device()`.
fn read_from_device(_fd: i32, _event: i32) {
    let fd = st(|s| s.rtc_fd);
    let status = check_interrupt(fd);
    if status < 0 {
        sched::remove_file_handler(fd);
        // Likely to raise error too, but just to be sure...
        switch_interrupt(fd, false);
        sys::close(fd);
        st(|s| s.rtc_fd = -1);
        return;
    } else if status == 0 {
        // Wait for the next interrupt, this one may be bogus
        return;
    }

    let utc = st(|s| s.rtc_on_utc);
    let (rtc_t, sys_time, _) = read_time_after_interrupt(fd, utc);
    let error = rtc_t == -1;

    if !error {
        process_reading(rtc_t, &sys_time);

        st(|s| {
            s.measurement_period = LOWEST_MEASUREMENT_PERIOD
                << match s.n_samples {
                    0..4 => 0,
                    4..6 => 1,
                    6..10 => 2,
                    10..14 => 3,
                    _ => 4,
                };
        });
    }

    // The mode after the reading (an initial trim or relock ends in normal mode)
    let fd = st(|s| s.rtc_fd);
    match st(|s| s.operating_mode) {
        OperatingMode::Initial => {
            if error {
                debug_log!("Could not complete initial step due to errors");
                let hook = st(|s| {
                    s.operating_mode = OperatingMode::Normal;
                    s.after_init_hook.take()
                });
                hook.expect("an initial step after RTC_TimeInit()")();

                switch_interrupt(fd, false);
                start_measurement_timeout();
            }
        }
        OperatingMode::AfterTrim => {
            if error {
                debug_log!("Could not complete after trim relock due to errors");
                st(|s| s.operating_mode = OperatingMode::Normal);

                switch_interrupt(fd, false);
                start_measurement_timeout();
            }
        }
        OperatingMode::Normal => {
            switch_interrupt(fd, false);
            start_measurement_timeout();
        }
    }
}

/// `RTC_Linux_TimeInit()`: starts the initial measurements, which call `after_hook`
/// when done.
pub fn time_init(after_hook: Box<dyn FnOnce()>) {
    let fd = st(|s| {
        s.after_init_hook = Some(after_hook);
        s.operating_mode = OperatingMode::Initial;
        s.timeout_id = 0;
        s.rtc_fd
    });
    switch_interrupt(fd, true);
}

/// `RTC_Linux_StartMeasurements()`.
pub fn start_measurements() {
    measurement_timeout();
}

/// `RTC_Linux_WriteParameters()`.
pub fn write_parameters() -> RtcStatus {
    let (fd, coefs) =
        st(|s| (s.rtc_fd, s.coefs_valid.then_some((s.coef_ref_time, s.coef_seconds_fast, s.coef_gain_rate))));
    if fd < 0 {
        return RtcStatus::NoDriver;
    }

    match coefs {
        Some((ref_time, fast, rate)) => write_coefs_to_file(1, ref_time, fast, rate),
        // Don't change the existing file, it may not be 100% valid but is the
        // current best guess
        None => RtcStatus::Ok,
    }
}

/// `RTC_Linux_ReadTimeNow()`: the RTC time (-1 on an error), read until two
/// readings agree on the second (the RTC may update itself during the first), and
/// the system time after it, raw (`old_sys_raw`) or cooked (`old_sys_cooked`).
pub fn read_time_now(fd: i32, utc: bool, raw: bool) -> (i64, Timespec) {
    let rtc_raw = loop {
        let r = sysrtc::read_time(fd).and_then(|r1| sysrtc::read_time(fd).map(|r2| (r1, r2)));
        match r {
            Ok((r1, r2)) if r1.tm_sec != r2.tm_sec => continue,
            Ok((r1, _)) => break Some(r1),
            Err(_) => break None,
        }
    };

    // Read system clock
    let old_sys_time = if raw { local::read_raw_time() } else { local::read_cooked_time().0 };

    (rtc_raw.map_or(-1, |r| t_from_rtc(&r, utc)), old_sys_time)
}

/// `RTC_Linux_TimePreInit()`: sets the system clock from the RTC, as `hwclock -s`
/// would; whether the RTC could be read.
pub fn time_pre_init(driftfile_time: i64) -> bool {
    let rtc_file = conf::with(|c| c.rtc_file.clone());
    st(|s| s.coefs_file_name = rtc_file);

    setup_config();
    read_coefs_from_file();

    let Ok(fd) = sys::open(&rtc_device(), libc::O_RDONLY, 0) else {
        // Can't open it, and won't be able to later
        return false;
    };

    let utc = st(|s| s.rtc_on_utc);
    let (rtc_t, old_sys_time) = read_time_now(fd, utc, false);

    sys::close(fd);

    if rtc_t == -1 {
        return false;
    }

    // Work out approximation to correct time (to about the nearest second)
    let accumulated_error = st(|s| {
        if s.valid_coefs_from_file != 0 {
            s.file_ref_offset + (rtc_t - s.file_ref_time) as f64 * 1.0e-6 * s.file_rate_ppm
        } else {
            0.0
        }
    });

    // Average error in the RTC reading
    let new_sys_time =
        util::add_double_to_timespec(&Timespec { tv_sec: rtc_t, tv_nsec: 500000000 }, -accumulated_error);

    if new_sys_time.tv_sec < driftfile_time {
        log!(Warn, "RTC time before last driftfile modification (ignored)");
        return false;
    }

    let sys_offset = util::diff_timespecs_to_double(&old_sys_time, &new_sys_time);

    // Set system time only if the step is larger than 1 second
    if sys_offset.abs() >= 1.0 && local::apply_step_offset(sys_offset) {
        log!(Info, "System time set from RTC");
    }

    true
}

/// `RTC_Linux_GetReport()`.
pub fn get_report() -> RtcReport {
    st(|s| RtcReport {
        ref_time: Timespec { tv_sec: s.coef_ref_time, tv_nsec: 0 },
        n_samples: s.n_samples as i32,
        n_runs: s.n_runs,
        span_seconds: if s.n_samples > 1 { s.rtc_sec[s.n_samples - 1] - s.rtc_sec[0] } else { 0 },
        rtc_seconds_fast: s.coef_seconds_fast,
        rtc_gain_rate_ppm: 1.0e6 * s.coef_gain_rate,
    })
}

/// `RTC_Linux_Trim()`.
pub fn trim() -> bool {
    // Remember the slope coefficient, a good one can't be determined in a few
    // seconds when the new offset is
    let fast = st(|s| {
        s.saved_coef_gain_rate = s.coef_gain_rate;
        s.coef_seconds_fast
    });

    if fast.abs() > 1.0 {
        log!(Info, "RTC wrong by ", f(c"%.3f", fast), " seconds (step)");

        // If R is the value the RTC is set to, in 500ms the RTC ticks (R+1). If S
        // is the system time now, the error at the next RTC tick is E = (R+1) -
        // (S+0.5). |E| <= 0.5 implies R <= S <= R+1: R is the seconds part of S.
        let (now, _) = local::read_cooked_time();

        set_rtc(now.tv_sec);

        let (timeout_id, fd) = st(|s| {
            // All old samples will now look bogus under the new regime
            s.n_samples = 0;
            s.operating_mode = OperatingMode::AfterTrim;

            // Estimate the offset in case writertc is called or chronyd is
            // terminated during rapid sampling
            s.coef_seconds_fast = -now.tv_nsec as f64 / 1.0e9 + 0.5;
            s.coef_ref_time = now.tv_sec;

            (std::mem::take(&mut s.timeout_id), s.rtc_fd)
        });

        // And start rapid sampling, interrupts on now
        sched::remove_timeout(timeout_id);
        switch_interrupt(fd, true);
    }

    true
}
