//! `reference.c`: the daemon's reference, the state it serves to clients (stratum,
//! reference ID and time, root delay and dispersion, leap status), updated from the
//! selected sources, the local reference mode, leap seconds, the drift file and the
//! tracking log.

use crate::addressing::{IPADDR_INET4, IPADDR_UNSPEC, IpAddr};
use crate::local::{self, ChangeType, HandlerId};
use crate::logging::{self, FileId};
use crate::msg::{self as m, f};
use crate::ntp::{NTP_MAX_STRATUM, NTP_REFID_LOCAL, NTP_REFID_UNSYNC, NtpLeap};
use crate::util::{self, Timespec};
use crate::{cconv, conf, debug_log, leapdb, log, msg, sched, sys};
use std::cell::RefCell;
use std::rc::Rc;

/// The update interval of the reference in the local reference mode.
const LOCAL_REF_UPDATE_INTERVAL: f64 = 64.0;

/// Minimum allowed skew.
const MIN_SKEW: f64 = 1.0e-12;

/// `REF_Mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefMode {
    Normal,
    InitStepSlew,
    UpdateOnce,
    PrintOnce,
    Ignore,
}

/// `REF_LeapMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeapMode {
    System,
    Slew,
    Step,
    Ignore,
}

impl LeapMode {
    fn from_conf(m: i32) -> LeapMode {
        match m {
            conf::REF_LEAP_MODE_SYSTEM => LeapMode::System,
            conf::REF_LEAP_MODE_SLEW => LeapMode::Slew,
            conf::REF_LEAP_MODE_STEP => LeapMode::Step,
            _ => LeapMode::Ignore,
        }
    }
}

/// `REF_ModeEndHandler`: called with the result (success) of a special mode.
pub type ModeEndHandler = Rc<dyn Fn(bool)>;

/// What `REF_GetReferenceParams()` returns.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReferenceParams {
    pub is_synchronised: bool,
    pub leap_status: NtpLeap,
    pub stratum: i32,
    pub ref_id: u32,
    pub ref_time: Timespec,
    pub root_delay: f64,
    pub root_dispersion: f64,
}

/// `RPT_TrackingReport`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrackingReport {
    pub ref_id: u32,
    pub ip_addr: IpAddr,
    pub stratum: i32,
    pub leap_status: NtpLeap,
    pub ref_time: Timespec,
    pub current_correction: f64,
    pub last_offset: f64,
    pub rms_offset: f64,
    pub freq_ppm: f64,
    pub resid_freq_ppm: f64,
    pub skew_ppm: f64,
    pub root_delay: f64,
    pub root_dispersion: f64,
    pub last_update_interval: f64,
}

/// An exponential moving average of the absolute frequency, used as a fallback when
/// synchronization is lost.
#[derive(Debug, Clone, Copy, Default)]
struct FbDrift {
    freq: f64,
    secs: f64,
}

struct State {
    are_we_synchronised: bool,
    enable_local_stratum: bool,
    local_stratum: i32,
    local_orphan: bool,
    local_distance: f64,
    local_activate_ok: bool,
    local_activate: f64,
    local_wait_synced: f64,
    local_wait_unsynced: f64,
    local_ref_time: Timespec,
    our_leap_status: NtpLeap,
    our_leap_sec: i32,
    our_tai_offset: i32,
    our_stratum: i32,
    our_ref_id: u32,
    our_ref_ip: IpAddr,
    our_ref_time: Timespec,
    unsynchronised_since: f64,
    our_skew: f64,
    our_residual_freq: f64,
    our_root_delay: f64,
    our_root_dispersion: f64,
    our_offset_sd: f64,
    our_frequency_sd: f64,
    max_update_skew: f64,
    last_offset: f64,
    avg2_offset: f64,
    avg2_moving: bool,
    correction_time_ratio: f64,
    initialised: bool,
    mode: RefMode,
    make_step_limit: i32,
    make_step_threshold: f64,
    max_offset_delay: i32,
    max_offset_ignore: i32,
    max_offset: f64,
    log_change_threshold: f64,
    do_mail_change: bool,
    mail_change_threshold: f64,
    mail_change_user: Option<Vec<u8>>,
    mode_end_handler: Option<ModeEndHandler>,
    drift_file: Option<Vec<u8>>,
    drift_file_age: f64,
    drift_file_interval: i32,
    leap_mode: LeapMode,
    /// When the leap second is (the end of the day).
    leap_when: i64,
    leap_in_progress: bool,
    leap_timeout_id: sched::TimeoutId,
    logfileid: FileId,
    fb_drift_min: i32,
    fb_drift_max: i32,
    fb_drifts: Option<Vec<FbDrift>>,
    next_fb_drift: i32,
    fb_drift_timeout_id: sched::TimeoutId,
    last_ref_update: f64,
    last_ref_update_interval: f64,
    last_ref_adjustment: f64,
    ref_adjustments: i32,
    /// `write_log()`'s static.
    last_sys_offset: f64,
    handler: Option<HandlerId>,
}

const ZERO_TS: Timespec = Timespec { tv_sec: 0, tv_nsec: 0 };

thread_local! {
    static STATE: RefCell<State> = const {
        RefCell::new(State {
            are_we_synchronised: false,
            enable_local_stratum: false,
            local_stratum: 0,
            local_orphan: false,
            local_distance: 0.0,
            local_activate_ok: false,
            local_activate: 0.0,
            local_wait_synced: 0.0,
            local_wait_unsynced: 0.0,
            local_ref_time: ZERO_TS,
            our_leap_status: NtpLeap::Normal,
            our_leap_sec: 0,
            our_tai_offset: 0,
            our_stratum: 0,
            our_ref_id: 0,
            our_ref_ip: IpAddr { addr: [0; 16], family: IPADDR_UNSPEC, pad: 0 },
            our_ref_time: ZERO_TS,
            unsynchronised_since: 0.0,
            our_skew: 0.0,
            our_residual_freq: 0.0,
            our_root_delay: 0.0,
            our_root_dispersion: 0.0,
            our_offset_sd: 0.0,
            our_frequency_sd: 0.0,
            max_update_skew: 0.0,
            last_offset: 0.0,
            avg2_offset: 0.0,
            avg2_moving: false,
            correction_time_ratio: 0.0,
            initialised: false,
            mode: RefMode::Normal,
            make_step_limit: 0,
            make_step_threshold: 0.0,
            max_offset_delay: 0,
            max_offset_ignore: 0,
            max_offset: 0.0,
            log_change_threshold: 0.0,
            do_mail_change: false,
            mail_change_threshold: 0.0,
            mail_change_user: None,
            mode_end_handler: None,
            drift_file: None,
            drift_file_age: 0.0,
            drift_file_interval: 0,
            leap_mode: LeapMode::System,
            leap_when: 0,
            leap_in_progress: false,
            leap_timeout_id: 0,
            logfileid: -1,
            fb_drift_min: 0,
            fb_drift_max: 0,
            fb_drifts: None,
            next_fb_drift: 0,
            fb_drift_timeout_id: 0,
            last_ref_update: 0.0,
            last_ref_update_interval: 0.0,
            last_ref_adjustment: 0.0,
            ref_adjustments: 0,
            last_sys_offset: 0.0,
            handler: None,
        })
    };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// `handle_slew()`.
fn handle_slew(_raw: &Timespec, cooked: &Timespec, dfreq: f64, doffset: f64, change_type: ChangeType) {
    st(|s| {
        if !util::is_zero_timespec(&s.our_ref_time) {
            s.our_ref_time = util::adjust_timespec(&s.our_ref_time, cooked, dfreq, doffset).0;
        }
    });

    if change_type == ChangeType::UnknownStep {
        st(|s| s.last_ref_update = 0.0);
        set_unsynchronised();
    }

    // When the clock was stepped, check if that doesn't change our leap status and
    // also reset the leap timeout to undo the shift in the scheduler
    let (our_leap_sec, leap_in_progress, our_leap_status) =
        st(|s| (s.our_leap_sec, s.leap_in_progress, s.our_leap_status));
    if change_type != ChangeType::Adjust && our_leap_sec != 0 && !leap_in_progress {
        let now = local::read_raw_time();
        update_leap_status(our_leap_status, now.tv_sec, true);
    }
}

/// `REF_Initialise()`.
pub fn initialise() {
    let mut our_frequency_ppm = 0.0;
    st(|s| {
        s.mode = RefMode::Normal;
        s.are_we_synchronised = false;
        s.our_leap_status = NtpLeap::Unsynchronised;
        s.our_leap_sec = 0;
        s.our_tai_offset = 0;
        s.initialised = true;
        s.our_root_dispersion = 1.0;
        s.our_root_delay = 1.0;
        s.our_skew = 1.0; // i.e. rather bad
        s.our_residual_freq = 0.0;
        s.our_frequency_sd = 0.0;
        s.our_offset_sd = 0.0;
        s.drift_file_age = 0.0;
        s.local_activate_ok = false;
    });

    // Now see if we can get the drift file opened
    let (drift_file, drift_file_interval) = conf::with(|c| (c.drift_file.clone(), c.drift_file_interval));
    st(|s| {
        s.drift_file = drift_file.clone();
        s.drift_file_interval = drift_file_interval;
    });
    if let Some(drift_file) = &drift_file
        && let Some(inp) = util::open_file(None, drift_file, None, b'r', 0)
    {
        let (n, (file_freq_ppm, file_skew_ppm)) = inp.scan_two_doubles((0.0, 0.0));
        if n == 2 {
            // We have read valid data
            our_frequency_ppm = file_freq_ppm;
            st(|s| {
                s.our_skew = 1.0e-6 * file_skew_ppm;
                if s.our_skew < MIN_SKEW {
                    s.our_skew = MIN_SKEW;
                }
            });
            log!(
                Info,
                "Frequency ",
                f(c"%.3f", file_freq_ppm),
                " +/- ",
                f(c"%.3f", file_skew_ppm),
                " ppm read from ",
                drift_file
            );
            local::set_absolute_frequency(our_frequency_ppm);
        } else {
            log!(Warn, "Could not read valid frequency and skew from driftfile ", drift_file);
        }
        inp.close();
    }

    if our_frequency_ppm == 0.0 {
        our_frequency_ppm = local::read_absolute_frequency();
        if our_frequency_ppm != 0.0 {
            log!(Info, "Initial frequency ", f(c"%.3f", our_frequency_ppm), " ppm");
        }
    }

    let logfileid = if conf::with(|c| c.do_log_tracking) != 0 {
        logging::file_open(
            b"tracking",
            b"   Date (UTC) Time     IP Address   St   Freq ppm   Skew ppm     Offset L Co  Offset sd Rem. corr. Root delay Root disp. Max. error",
        )
    } else {
        -1
    };

    let (max_update_skew, correction_time_ratio, local, leapsec_mode) = conf::with(|c| {
        (c.max_update_skew, c.correction_time_ratio, (c.enable_local != 0).then_some(c.local), c.leapsec_mode)
    });
    let unsynchronised_since = sched::get_last_event_mono_time();
    let mut leap_mode = LeapMode::from_conf(leapsec_mode);

    // Switch to step mode if the system driver doesn't support leap
    if leap_mode == LeapMode::System && !local::can_system_leap() {
        leap_mode = LeapMode::Step;
    }

    let (
        make_step_limit,
        make_step_threshold,
        max_offset_delay,
        max_offset_ignore,
        max_offset,
        log_change_threshold,
        fb_min,
        fb_max,
    ) = conf::with(|c| {
        (
            c.make_step_limit,
            c.make_step_threshold,
            c.max_offset_delay,
            c.max_offset_ignore,
            c.max_offset,
            c.log_change_threshold,
            c.fb_drift_min,
            c.fb_drift_max,
        )
    });
    let (do_mail_change, mail_change_threshold, mail_change_user) = conf::get_mail_on_change();

    st(|s| {
        s.logfileid = logfileid;
        s.max_update_skew = max_update_skew.abs() * 1.0e-6;
        s.correction_time_ratio = correction_time_ratio;
        match local {
            Some(l) => {
                s.enable_local_stratum = true;
                s.local_stratum = l.stratum;
                s.local_orphan = l.orphan != 0;
                s.local_distance = l.distance;
                s.local_activate = l.activate;
                s.local_wait_synced = l.wait_synced;
                s.local_wait_unsynced = l.wait_unsynced;
            }
            None => s.enable_local_stratum = false,
        }
        util::zero_timespec(&mut s.local_ref_time);
        s.unsynchronised_since = unsynchronised_since;
        s.leap_when = 0;
        s.leap_timeout_id = 0;
        s.leap_in_progress = false;
        s.leap_mode = leap_mode;
        s.make_step_limit = make_step_limit;
        s.make_step_threshold = make_step_threshold;
        s.max_offset_delay = max_offset_delay;
        s.max_offset_ignore = max_offset_ignore;
        s.max_offset = max_offset;
        s.do_mail_change = do_mail_change;
        s.mail_change_threshold = mail_change_threshold;
        s.mail_change_user = mail_change_user;
        s.log_change_threshold = log_change_threshold;
        s.fb_drift_min = fb_min;
        s.fb_drift_max = fb_max;
        if fb_max >= fb_min && fb_min > 0 {
            s.fb_drifts = Some(vec![FbDrift::default(); (fb_max - fb_min + 1) as usize]);
            s.next_fb_drift = 0;
            s.fb_drift_timeout_id = 0;
        }
        util::zero_timespec(&mut s.our_ref_time);
        s.last_ref_update = 0.0;
        s.last_ref_update_interval = 0.0;
        s.last_ref_adjustment = 0.0;
        s.ref_adjustments = 0;
    });

    let id = local::add_parameter_change_handler(Rc::new(handle_slew));
    st(|s| s.handler = Some(id));

    // Make first entry in tracking log
    set_unsynchronised();
}

/// `REF_Finalise()`.
pub fn finalise() {
    update_leap_status(NtpLeap::Unsynchronised, 0, false);

    if st(|s| s.drift_file.is_some()) {
        update_drift_file(local::read_absolute_frequency(), st(|s| s.our_skew));
    }

    if let Some(id) = st(|s| s.handler.take()) {
        local::remove_parameter_change_handler(id);
    }

    st(|s| {
        s.fb_drifts = None;
        s.initialised = false;
    });
}

/// `REF_SetMode()`.
pub fn set_mode(new_mode: RefMode) {
    st(|s| s.mode = new_mode);
}

/// `REF_GetMode()`.
pub fn get_mode() -> RefMode {
    st(|s| s.mode)
}

/// `REF_SetModeEndHandler()`.
pub fn set_mode_end_handler(handler: Option<ModeEndHandler>) {
    st(|s| s.mode_end_handler = handler);
}

/// `REF_GetLeapMode()`.
pub fn get_leap_mode() -> LeapMode {
    st(|s| s.leap_mode)
}

/// `update_drift_file()`: write the frequency and skew in ppm.
fn update_drift_file(freq_ppm: f64, skew: f64) {
    let drift_file = st(|s| s.drift_file.clone()).expect("drift file");

    // Create a temporary file with a '.tmp' extension
    let Some(out) = util::open_file(None, &drift_file, Some(b".tmp"), b'w', 0o644) else {
        return;
    };

    out.write(&msg!(f(c"%20.6f", freq_ppm), " ", f(c"%20.6f", 1.0e6 * skew), "\n"));
    out.close();

    // Rename the temporary file to the correct location
    util::rename_temp_file(None, &drift_file, Some(b".tmp"), None);
}

/// `update_fb_drifts()`.
fn update_fb_drifts(freq_ppm: f64, update_interval: f64) {
    assert!(st(|s| s.are_we_synchronised));

    st(|s| {
        if s.next_fb_drift > 0 {
            s.next_fb_drift = 0;
        }
    });

    sched::remove_timeout(st(|s| std::mem::take(&mut s.fb_drift_timeout_id)));

    st(|s| {
        if update_interval < 1.0 || update_interval > s.last_ref_update_interval * 4.0 {
            return;
        }

        let fb_drift_min = s.fb_drift_min;
        let drifts = s.fb_drifts.as_mut().expect("fallback drifts");
        for (i, d) in drifts.iter_mut().enumerate() {
            let secs = 1i32 << (i as i32 + fb_drift_min);
            if d.secs < secs as f64 {
                // Calculate average over 2 * secs interval before switching to
                // exponential updating
                d.freq = (d.freq * d.secs + update_interval * 0.5 * freq_ppm) / (update_interval * 0.5 + d.secs);
                d.secs += update_interval * 0.5;
            } else {
                // Update exponential moving average. The smoothing factor for update
                // interval equal to secs is about 0.63, for half interval about 0.39,
                // for double interval about 0.86.
                d.freq += (1.0 - 1.0 / (update_interval / secs as f64).exp()) * (freq_ppm - d.freq);
            }

            debug_log!(
                "Fallback drift ",
                i as i32 + fb_drift_min,
                " updated: ",
                f(c"%f", d.freq),
                " ppm ",
                f(c"%f", d.secs),
                " seconds"
            );
        }
    });
}

/// `fb_drift_timeout()`.
fn fb_drift_timeout() {
    let freq = st(|s| {
        assert!(s.next_fb_drift >= s.fb_drift_min && s.next_fb_drift <= s.fb_drift_max);
        s.fb_drift_timeout_id = 0;
        let freq = s.fb_drifts.as_ref().expect("fallback drifts")[(s.next_fb_drift - s.fb_drift_min) as usize].freq;
        debug_log!("Fallback drift ", s.next_fb_drift, " active: ", f(c"%f", freq), " ppm");
        freq
    });

    local::set_absolute_frequency(freq);
    set_unsynchronised();
}

/// `schedule_fb_drift()`.
fn schedule_fb_drift() {
    if st(|s| s.fb_drift_timeout_id) != 0 {
        return; // already scheduled
    }

    let now = sched::get_last_event_mono_time();

    let (fb_min, fb_max, next_fb_drift, unsynchronised, drifts) = st(|s| {
        (
            s.fb_drift_min,
            s.fb_drift_max,
            s.next_fb_drift,
            now - s.last_ref_update,
            s.fb_drifts.clone().expect("fallback drifts"),
        )
    });

    let mut c = 0;
    let mut secs = 0;
    let mut i = fb_min;
    while i <= fb_max {
        secs = 1 << i;

        if drifts[(i - fb_min) as usize].secs < secs as f64 {
            i += 1;
            continue;
        }

        if unsynchronised < secs as f64 && i > next_fb_drift {
            break;
        }

        c = i;
        i += 1;
    }

    if c > next_fb_drift {
        local::set_absolute_frequency(drifts[(c - fb_min) as usize].freq);
        st(|s| s.next_fb_drift = c);
        debug_log!("Fallback drift ", c, " set");
    }

    if i <= fb_max {
        st(|s| s.next_fb_drift = i);
        let id = sched::add_timeout_by_delay(secs as f64 - unsynchronised, Box::new(fb_drift_timeout));
        st(|s| s.fb_drift_timeout_id = id);
        debug_log!("Fallback drift ", i, " scheduled");
    }
}

/// `end_ref_mode()`.
fn end_ref_mode(result: bool) {
    let handler = st(|s| {
        s.mode = RefMode::Ignore;
        s.mode_end_handler.clone()
    });

    // Dispatch the handler
    if let Some(h) = handler {
        h(result);
    }
}

const BUFLEN: usize = 255;

/// The mail program (`MAIL_PROGRAM` of the reference's configure).
const MAIL_PROGRAM: &[u8] = b"/usr/lib/sendmail";

/// `maybe_log_offset()`.
fn maybe_log_offset(offset: f64, now: i64) {
    let abs_offset = offset.abs();
    let (log_change_threshold, do_mail_change, mail_change_threshold, mail_change_user) =
        st(|s| (s.log_change_threshold, s.do_mail_change, s.mail_change_threshold, s.mail_change_user.clone()));

    if abs_offset > log_change_threshold {
        log!(Warn, "System clock wrong by ", f(c"%.6f", -offset), " seconds");
    }

    if do_mail_change && abs_offset > mail_change_threshold {
        let user = mail_change_user.unwrap_or_default();
        match sys::Pipe::open_write(&msg!(MAIL_PROGRAM, " -t")) {
            Some(p) => {
                let host = sys::gethostname(BUFLEN).unwrap_or_else(|| b"<UNKNOWN>".to_vec());
                p.write(&msg!("To: ", &user, "\n"));
                p.write(&msg!("Subject: chronyd reports change to system clock on node [", host, "]\n"));
                p.write(b"\n");
                if let Some(t) = sys::localtime_strftime(
                    now,
                    b"On %A, %d %B %Y\n  with the system clock reading %H:%M:%S (%Z)",
                    BUFLEN,
                ) {
                    p.write(&t);
                }
                // If offset < 0 the local clock is slow, so we are applying a positive
                // change to it to bring it into line, hence the negation of 'offset'
                p.write(&msg!(
                    "\n\nchronyd started to apply an adjustment of ",
                    f(c"%.3f", -offset),
                    " seconds to it,\n  which exceeded the reporting threshold of ",
                    f(c"%.3f", mail_change_threshold),
                    " seconds\n\n"
                ));
                p.close();
            }
            None => {
                log!(Err, "Could not send mail notification to user ", &user, "\n");
            }
        }
    }
}

/// `is_step_limit_reached()`.
fn is_step_limit_reached(offset: f64, offset_correction: f64) -> bool {
    st(|s| {
        if s.make_step_limit == 0 {
            return false;
        } else if s.make_step_limit > 0 {
            s.make_step_limit -= 1;
        }
        (offset - offset_correction).abs() > s.make_step_threshold
    })
}

/// `is_offset_ok()`.
fn is_offset_ok(offset: f64) -> bool {
    let (max_offset_delay, max_offset, max_offset_ignore) =
        st(|s| (s.max_offset_delay, s.max_offset, s.max_offset_ignore));
    if max_offset_delay < 0 {
        return true;
    }

    if max_offset_delay > 0 {
        st(|s| s.max_offset_delay -= 1);
        return true;
    }

    if offset.abs() > max_offset {
        log!(
            Warn,
            "Adjustment of ",
            f(c"%.3f", -offset),
            " seconds exceeds the allowed maximum of ",
            f(c"%.3f", max_offset),
            " seconds (",
            if max_offset_ignore == 0 { "exiting" } else { "ignored" },
            ") "
        );
        if max_offset_ignore == 0 {
            end_ref_mode(false);
        } else if max_offset_ignore > 0 {
            st(|s| s.max_offset_ignore -= 1);
        }
        return false;
    }
    true
}

/// `is_leap_second_day()`: the last day of June or December.
fn is_leap_second_day(when: i64) -> bool {
    let Some(stm) = sys::gmtime(when) else {
        return false;
    };
    (stm.mon() == 5 && stm.mday() == 30) || (stm.mon() == 11 && stm.mday() == 31)
}

/// `leap_end_timeout()`.
fn leap_end_timeout() {
    let (leap_mode, leap_sec, tai_offset) = st(|s| {
        s.leap_timeout_id = 0;
        s.leap_in_progress = false;
        if s.our_tai_offset != 0 {
            s.our_tai_offset += s.our_leap_sec;
        }
        s.our_leap_sec = 0;
        (s.leap_mode, s.our_leap_sec, s.our_tai_offset)
    });

    if leap_mode == LeapMode::System {
        local::set_system_leap(leap_sec, tai_offset);
    }

    st(|s| {
        if s.our_leap_status == NtpLeap::InsertSecond || s.our_leap_status == NtpLeap::DeleteSecond {
            s.our_leap_status = NtpLeap::Normal;
        }
    });
}

/// `leap_start_timeout()`.
fn leap_start_timeout() {
    let (leap_mode, leap_sec) = st(|s| {
        s.leap_in_progress = true;
        (s.leap_mode, s.our_leap_sec)
    });

    match leap_mode {
        LeapMode::System => {
            debug_log!("Waiting for system clock leap second correction");
        }
        LeapMode::Slew => {
            local::notify_leap(leap_sec);
            local::accumulate_offset(leap_sec as f64, 0.0);
            log!(Warn, "Adjusting system clock for leap second");
        }
        LeapMode::Step => {
            local::notify_leap(leap_sec);
            local::apply_step_offset(leap_sec as f64);
            log!(Warn, "System clock was stepped for leap second");
        }
        LeapMode::Ignore => {
            log!(Warn, "Ignoring leap second");
        }
    }

    // Wait until the leap second is over with some extra room to be safe
    let id = sched::add_timeout_by_delay(2.0, Box::new(leap_end_timeout));
    st(|s| s.leap_timeout_id = id);
}

/// `set_leap_timeout()`.
fn set_leap_timeout(now: i64) {
    // Stop old timer if there is one
    sched::remove_timeout(st(|s| s.leap_timeout_id));

    let (leap_sec, leap_mode) = st(|s| {
        s.leap_timeout_id = 0;
        s.leap_in_progress = false;
        (s.our_leap_sec, s.leap_mode)
    });

    if leap_sec == 0 {
        return;
    }

    let leap_when = (now / (24 * 3600) + 1) * (24 * 3600);
    st(|s| s.leap_when = leap_when);

    // Insert leap second at 0:00:00 UTC, delete at 23:59:59 UTC. If the clock will
    // be corrected by the system, timeout slightly sooner to be sure it will happen
    // before the system correction.
    let mut when = Timespec { tv_sec: leap_when, tv_nsec: 0 };
    if leap_sec < 0 {
        when.tv_sec -= 1;
    }
    if leap_mode == LeapMode::System {
        when.tv_sec -= 1;
        when.tv_nsec = 500000000;
    }

    let id = sched::add_timeout(&when, Box::new(leap_start_timeout));
    st(|s| s.leap_timeout_id = id);
}

/// `update_leap_status()`.
fn update_leap_status(mut leap: NtpLeap, now: i64, reset: bool) {
    let mut leap_sec = 0;
    let mut tai_offset = 0;

    if now != 0 {
        let (ldb_leap, t) = leapdb::get_leap(now);
        tai_offset = t;
        if leap == NtpLeap::Normal {
            leap = ldb_leap;
        }
    }

    if leap == NtpLeap::InsertSecond || leap == NtpLeap::DeleteSecond {
        // Check that leap second is allowed today
        if is_leap_second_day(now) {
            leap_sec = if leap == NtpLeap::InsertSecond { 1 } else { -1 };
        } else {
            leap = NtpLeap::Normal;
        }
    }

    let (our_leap_sec, our_tai_offset, leap_mode) = st(|s| (s.our_leap_sec, s.our_tai_offset, s.leap_mode));
    if (leap_sec != our_leap_sec || tai_offset != our_tai_offset) && !is_leap_second_close(None, 0.0) {
        st(|s| {
            s.our_leap_sec = leap_sec;
            s.our_tai_offset = tai_offset;
        });

        if leap_mode == LeapMode::System {
            local::set_system_leap(leap_sec, tai_offset);
        }
        set_leap_timeout(now);
    } else if reset {
        set_leap_timeout(now);
    }

    st(|s| s.our_leap_status = leap);
}

/// `get_root_dispersion()`.
fn get_root_dispersion(s: &State, ts: &Timespec) -> f64 {
    if util::is_zero_timespec(&s.our_ref_time) {
        return 1.0;
    }

    s.our_root_dispersion
        + util::diff_timespecs_to_double(ts, &s.our_ref_time).abs()
            * (s.our_skew + s.our_residual_freq.abs() + local::get_max_clock_error())
}

/// `update_sync_status()`.
fn update_sync_status(now: &Timespec) {
    let (sync, est, max) = st(|s| {
        let elapsed = util::diff_timespecs_to_double(now, &s.our_ref_time).abs();
        (
            s.are_we_synchronised,
            s.our_offset_sd + elapsed * s.our_frequency_sd,
            s.our_root_delay / 2.0 + get_root_dispersion(s, now),
        )
    });
    local::set_sync_status(sync, est, max);
}

/// `write_log()`.
fn write_log(
    now: &Timespec,
    combined_sources: i32,
    freq: f64,
    offset: f64,
    offset_sd: f64,
    uncorrected_offset: f64,
    orig_root_distance: f64,
) {
    const LEAP_CODES: [u8; 4] = *b"N+-?";

    let line = st(|s| {
        if s.logfileid == -1 {
            return None;
        }

        let max_error = orig_root_distance + s.last_sys_offset.abs();
        let root_dispersion = get_root_dispersion(s, now);
        s.last_sys_offset = offset - uncorrected_offset;

        let source = if s.our_ref_ip.family != IPADDR_UNSPEC {
            util::ip_to_string(&s.our_ref_ip)
        } else {
            util::refid_to_string(s.our_ref_id)
        };

        Some((
            s.logfileid,
            msg!(
                util::time_to_log_form(now.tv_sec),
                " ",
                m::pad(&source, -15),
                " ",
                m::d(s.our_stratum as i64, 2),
                " ",
                f(c"%10.3f", freq),
                " ",
                f(c"%10.3f", 1.0e6 * s.our_skew),
                " ",
                f(c"%10.3e", offset),
                " ",
                vec![LEAP_CODES[s.our_leap_status as usize]],
                " ",
                m::d(combined_sources as i64, 2),
                " ",
                f(c"%10.3e", offset_sd),
                " ",
                f(c"%10.3e", uncorrected_offset),
                " ",
                f(c"%10.3e", s.our_root_delay),
                " ",
                f(c"%10.3e", root_dispersion),
                " ",
                f(c"%10.3e", max_error)
            ),
        ))
    });

    if let Some((id, line)) = line {
        logging::file_write(id, &line);
    }
}

/// `special_mode_sync()`.
fn special_mode_sync(valid: bool, offset: f64) {
    match st(|s| s.mode) {
        RefMode::InitStepSlew => {
            if !valid {
                log!(Warn, "No suitable source for initstepslew");
                end_ref_mode(false);
                return;
            }

            let step = offset.abs() >= conf::with(|c| c.init_slew_threshold);

            log!(
                Info,
                "System's initial offset : ",
                f(c"%.6f", offset.abs()),
                " seconds ",
                if offset >= 0.0 { "fast" } else { "slow" },
                " of true (",
                if step { "step" } else { "slew" },
                ")"
            );

            if step {
                local::apply_step_offset(offset);
            } else {
                local::accumulate_offset(offset, 0.0);
            }

            end_ref_mode(true);
        }
        mode @ (RefMode::UpdateOnce | RefMode::PrintOnce) => {
            if !valid {
                log!(Warn, "No suitable source for synchronisation");
                end_ref_mode(false);
                return;
            }

            let step = mode == RefMode::UpdateOnce;

            log!(
                Info,
                "System clock wrong by ",
                f(c"%.6f", -offset),
                " seconds (",
                if step { "step" } else { "ignored" },
                ")"
            );

            if step {
                local::apply_step_offset(offset);
            }

            end_ref_mode(true);
        }
        RefMode::Ignore => {
            // Do nothing until the mode is changed
        }
        RefMode::Normal => unreachable!("special mode"),
    }
}

/// `get_clock_estimates()`: the estimated frequency and skew, and the residual
/// frequency.
fn get_clock_estimates(manual: bool, measured_freq: f64, measured_skew: f64) -> (f64, f64, f64) {
    let (our_skew, max_update_skew) = st(|s| (s.our_skew, s.max_update_skew));

    // The local clock is assumed to run at the previously determined value
    let expected_freq = 0.0;
    let expected_skew = our_skew;

    // Set new frequency based on weighted average of the expected and measured
    // skew. Disable updates based on totally unreliable frequency information
    // unless it is a manual reference.
    let mut gain;
    if manual {
        gain = 1.0;
    } else if measured_skew.abs() > max_update_skew {
        debug_log!("Skew ", f(c"%f", measured_skew), " too large to track");
        gain = 0.0;
    } else {
        gain = 3.0 * (expected_skew * expected_skew)
            / (3.0 * (expected_skew * expected_skew) + (measured_skew * measured_skew));
    }

    gain = cconv::clamp(0.0, gain, 1.0);

    let estimated_freq = expected_freq + gain * (measured_freq - expected_freq);
    let residual_freq = measured_freq - estimated_freq;

    let extra_skew = (((expected_freq - estimated_freq) * (expected_freq - estimated_freq)) * (1.0 - gain)
        + ((measured_freq - estimated_freq) * (measured_freq - estimated_freq)) * gain)
        .sqrt();

    let estimated_skew = expected_skew + gain * (measured_skew - expected_skew) + extra_skew;

    (estimated_freq, estimated_skew, residual_freq)
}

/// `fuzz_ref_time()`: add a random value from [-1.0, 0.0].
fn fuzz_ref_time(ts: &Timespec) -> Timespec {
    let mut b = [0u8; 4];
    util::get_random_bytes(&mut b);
    let rnd = u32::from_ne_bytes(b);
    util::add_double_to_timespec(ts, -(rnd as f64) / u32::MAX as f64)
}

/// `get_correction_rate()`: the rate that corrects an offset equal to the current
/// standard deviation in the update interval multiplied by the correction time ratio
/// (with a linear adjustment).
fn get_correction_rate(offset_sd: f64, update_interval: f64) -> f64 {
    st(|s| s.correction_time_ratio) * 0.5 * offset_sd * update_interval
}

/// `REF_SetReference()`.
#[allow(clippy::too_many_arguments)]
pub fn set_reference(
    stratum: i32,
    leap: NtpLeap,
    combined_sources: i32,
    ref_id: u32,
    ref_ip: Option<&IpAddr>,
    ref_time: &Timespec,
    offset: f64,
    offset_sd: f64,
    frequency: f64,
    frequency_sd: f64,
    skew: f64,
    root_delay: f64,
    root_dispersion: f64,
) {
    assert!(st(|s| s.initialised));

    // Special modes are implemented elsewhere
    if st(|s| s.mode) != RefMode::Normal {
        special_mode_sync(true, offset);
        return;
    }

    let manual = leap == NtpLeap::Unsynchronised;

    let mono_now = sched::get_last_event_mono_time();
    let raw_now = local::read_raw_time();
    let (uncorrected_offset, _) = local::get_offset_correction(&raw_now, false);
    let now = util::add_double_to_timespec(&raw_now, uncorrected_offset);

    let elapsed = util::diff_timespecs_to_double(&now, ref_time);
    let offset = offset + elapsed * frequency;

    let last_ref_update = st(|s| s.last_ref_update);
    let update_interval = if last_ref_update != 0.0 { mono_now - last_ref_update } else { 0.0 };

    // Get new estimates of the frequency and skew including the new data
    let (frequency, skew, residual_frequency) = get_clock_estimates(manual, frequency, skew);

    if !is_offset_ok(offset) {
        return;
    }

    let orig_root_distance = st(|s| {
        let d = s.our_root_delay / 2.0 + get_root_dispersion(s, &now);

        s.are_we_synchronised = leap != NtpLeap::Unsynchronised;
        s.our_stratum = stratum + 1;
        s.our_ref_id = ref_id;
        match ref_ip {
            Some(ip) => s.our_ref_ip = *ip,
            None => s.our_ref_ip.family = IPADDR_UNSPEC,
        }
        s.our_ref_time = *ref_time;
        s.our_skew = skew;
        s.our_residual_freq = residual_frequency;
        s.our_root_delay = root_delay;
        s.our_root_dispersion = root_dispersion;
        s.our_frequency_sd = frequency_sd;
        s.our_offset_sd = offset_sd;
        s.last_ref_update = mono_now;
        s.last_ref_update_interval = update_interval;
        s.last_offset = offset;
        d
    });

    // Check if the clock should be stepped
    let (accumulate_offset, step_offset) = if is_step_limit_reached(offset, uncorrected_offset) {
        // Cancel the uncorrected offset and correct the total offset by step
        (uncorrected_offset, offset - uncorrected_offset)
    } else {
        (offset, 0.0)
    };

    // Adjust the clock
    local::accumulate_frequency_and_offset(
        frequency,
        accumulate_offset,
        get_correction_rate(offset_sd, update_interval),
    );

    maybe_log_offset(offset, raw_now.tv_sec);

    if step_offset != 0.0 {
        if local::apply_step_offset(step_offset) {
            log!(Warn, "System clock was stepped by ", f(c"%.6f", -step_offset), " seconds");
        } else {
            local::accumulate_offset(step_offset, 0.0);
        }
    }

    update_leap_status(leap, raw_now.tv_sec, false);
    update_sync_status(&now);

    // Add a random error of up to one second to the reference time to make it less
    // useful when disclosed to NTP and cmdmon clients for estimating receive
    // timestamps in the interleaved symmetric NTP mode
    let fuzzed = fuzz_ref_time(&st(|s| s.our_ref_time));
    st(|s| s.our_ref_time = fuzzed);

    let local_abs_frequency = local::read_absolute_frequency();

    write_log(&now, combined_sources, local_abs_frequency, offset, offset_sd, uncorrected_offset, orig_root_distance);

    if st(|s| s.drift_file.is_some()) {
        // Update drift file at most once per hour
        let due = st(|s| {
            s.drift_file_age += update_interval;
            s.drift_file_age >= s.drift_file_interval as f64
        });
        if due {
            update_drift_file(local_abs_frequency, st(|s| s.our_skew));
            st(|s| s.drift_file_age = 0.0);
        }
    }

    // Update fallback drifts
    if st(|s| s.fb_drifts.is_some() && s.are_we_synchronised) {
        update_fb_drifts(local_abs_frequency, update_interval);
        schedule_fb_drift();
    }

    // Update the moving average of squares of offset, quickly on start
    st(|s| {
        if s.avg2_moving {
            s.avg2_offset += 0.1 * ((offset * offset) - s.avg2_offset);
        } else {
            if s.avg2_offset > 0.0 && s.avg2_offset < (offset * offset) {
                s.avg2_moving = true;
            }
            s.avg2_offset = offset * offset;
        }
        s.ref_adjustments = 0;
    });
}

/// `REF_AdjustReference()`.
pub fn adjust_reference(offset: f64, frequency: f64) -> bool {
    let mono_now = sched::get_last_event_mono_time();

    let (last_ref_adjustment, our_offset_sd, last_ref_update_interval, ref_adjustments) = st(|s| {
        s.ref_adjustments += 1;
        (s.last_ref_adjustment, s.our_offset_sd, s.last_ref_update_interval, s.ref_adjustments)
    });

    let adj_corr_rate = get_correction_rate(offset.abs(), mono_now - last_ref_adjustment);
    let ref_corr_rate = get_correction_rate(our_offset_sd, last_ref_update_interval) / ref_adjustments as f64;
    st(|s| s.last_ref_adjustment = mono_now);

    local::accumulate_frequency_and_offset_no_handlers(frequency, offset, cconv::max(adj_corr_rate, ref_corr_rate))
}

/// `REF_SetManualReference()`: logged as MANU, packets get `NTP_REFID_LOCAL`.
pub fn set_manual_reference(ref_time: &Timespec, offset: f64, frequency: f64, skew: f64) {
    set_reference(
        0,
        NtpLeap::Unsynchronised,
        1,
        0x4D414E55,
        None,
        ref_time,
        offset,
        0.0,
        frequency,
        skew,
        skew,
        0.0,
        0.0,
    );
}

/// `REF_SetUnsynchronised()`.
pub fn set_unsynchronised() {
    assert!(st(|s| s.initialised));

    // Special modes are implemented elsewhere
    if st(|s| s.mode) != RefMode::Normal {
        special_mode_sync(false, 0.0);
        return;
    }

    let now_raw = local::read_raw_time();
    let (uncorrected_offset, _) = local::get_offset_correction(&now_raw, false);
    let now = util::add_double_to_timespec(&now_raw, uncorrected_offset);

    if st(|s| s.fb_drifts.is_some()) {
        schedule_fb_drift();
    }

    update_leap_status(NtpLeap::Unsynchronised, 0, false);

    let mono = sched::get_last_event_mono_time();
    st(|s| {
        s.our_ref_ip.family = IPADDR_INET4;
        s.our_ref_ip.set_in4(0);
        s.our_stratum = 0;

        if s.are_we_synchronised {
            s.unsynchronised_since = mono;
        }

        s.are_we_synchronised = false;
    });

    local::set_sync_status(false, 0.0, 0.0);

    let freq = local::read_absolute_frequency();
    let dist = st(|s| s.our_root_delay / 2.0 + get_root_dispersion(s, &now));
    write_log(&now, 0, freq, 0.0, 0.0, uncorrected_offset, dist);
}

/// `REF_UpdateLeapStatus()`.
pub fn update_leap_status_from_sources(leap: NtpLeap) {
    // Wait for a full reference update if not already synchronised
    if !st(|s| s.are_we_synchronised) {
        return;
    }

    let (now, _, raw_now) = sched::get_last_event_time();

    update_leap_status(leap, raw_now.tv_sec, false);

    // Update also the synchronisation status
    update_sync_status(&now);
}

/// `REF_GetReferenceParams()`.
pub fn get_reference_params(local_time: &Timespec) -> ReferenceParams {
    assert!(st(|s| s.initialised));

    let mono = sched::get_last_event_mono_time();

    let (fuzz_local, params) = st(|s| {
        let (dispersion, wait_local_ok) = if s.are_we_synchronised {
            (
                get_root_dispersion(s, local_time),
                util::diff_timespecs_to_double(local_time, &s.our_ref_time) >= s.local_wait_synced,
            )
        } else {
            (0.0, mono - s.unsynchronised_since >= s.local_wait_unsynced)
        };

        let distance = s.our_root_delay / 2.0 + dispersion;

        if s.local_activate == 0.0 || (s.are_we_synchronised && distance < s.local_activate) {
            s.local_activate_ok = true;
        }

        // Local reference is active when enabled and the clock is not synchronised
        // or the root distance exceeds the threshold
        if s.are_we_synchronised
            && !(s.enable_local_stratum && s.local_activate_ok && wait_local_ok && distance > s.local_distance)
        {
            (
                false,
                ReferenceParams {
                    is_synchronised: true,
                    stratum: s.our_stratum,
                    leap_status: if !s.leap_in_progress { s.our_leap_status } else { NtpLeap::Unsynchronised },
                    ref_id: s.our_ref_id,
                    ref_time: s.our_ref_time,
                    root_delay: s.our_root_delay,
                    root_dispersion: dispersion,
                },
            )
        } else if s.enable_local_stratum && s.local_activate_ok && wait_local_ok {
            // Keep the reference timestamp up to date, before the transmit timestamp
            let delta = util::diff_timespecs_to_double(local_time, &s.local_ref_time);
            (
                delta > LOCAL_REF_UPDATE_INTERVAL || delta < 1.0,
                ReferenceParams {
                    is_synchronised: false,
                    stratum: s.local_stratum,
                    ref_id: NTP_REFID_LOCAL,
                    ref_time: s.local_ref_time,
                    // Not much else we can do for leap second bits
                    leap_status: NtpLeap::Normal,
                    root_delay: 0.0,
                    root_dispersion: 0.0,
                },
            )
        } else {
            (
                false,
                ReferenceParams {
                    is_synchronised: false,
                    leap_status: NtpLeap::Unsynchronised,
                    stratum: NTP_MAX_STRATUM,
                    ref_id: NTP_REFID_UNSYNC,
                    ref_time: Timespec::default(),
                    // Standard for a client; ignored as we don't claim to be synchronised
                    root_dispersion: 1.0,
                    root_delay: 1.0,
                },
            )
        }
    });

    if fuzz_local {
        let t = fuzz_ref_time(&util::add_double_to_timespec(local_time, -1.0));
        st(|s| s.local_ref_time = t);
        return ReferenceParams { ref_time: t, ..params };
    }
    params
}

/// `REF_GetOurStratum()`.
pub fn get_our_stratum() -> i32 {
    let (now_cooked, _, _) = sched::get_last_event_time();
    get_reference_params(&now_cooked).stratum
}

/// `REF_GetOrphanStratum()`.
pub fn get_orphan_stratum() -> i32 {
    st(|s| {
        if !s.enable_local_stratum || !s.local_orphan || s.mode != RefMode::Normal {
            return NTP_MAX_STRATUM;
        }
        s.local_stratum
    })
}

/// `REF_GetSkew()`.
pub fn get_skew() -> f64 {
    st(|s| s.our_skew)
}

/// `REF_ModifyMaxupdateskew()`.
pub fn modify_maxupdateskew(new_max_update_skew: f64) {
    st(|s| s.max_update_skew = new_max_update_skew * 1.0e-6);
    log!(Info, "New maxupdateskew ", f(c"%f", new_max_update_skew), " ppm");
}

/// `REF_ModifyMakestep()`.
pub fn modify_makestep(limit: i32, threshold: f64) {
    st(|s| {
        s.make_step_limit = limit;
        s.make_step_threshold = threshold;
    });
    log!(Info, "New makestep ", f(c"%f", threshold), " ", limit);
}

/// `REF_EnableLocal()`.
pub fn enable_local(stratum: i32, distance: f64, orphan: bool, activate: f64, wait_synced: f64, wait_unsynced: f64) {
    st(|s| {
        s.enable_local_stratum = true;
        s.local_stratum = stratum.clamp(1, NTP_MAX_STRATUM - 1);
        s.local_distance = distance;
        s.local_orphan = orphan;
        s.local_activate = activate;
        s.local_wait_synced = wait_synced;
        s.local_wait_unsynced = wait_unsynced;
    });
    log!(Info, "Enabled", " local reference mode");
}

/// `REF_DisableLocal()`.
pub fn disable_local() {
    st(|s| s.enable_local_stratum = false);
    log!(Info, "Disabled", " local reference mode");
}

const LEAP_SECOND_CLOSE: i64 = 5;

/// `is_leap_close()`.
fn is_leap_close(leap_when: i64, t: f64) -> bool {
    leap_when != 0 && t >= (leap_when - LEAP_SECOND_CLOSE) as f64 && t < (leap_when + LEAP_SECOND_CLOSE) as f64
}

/// `REF_IsLeapSecondClose()`.
pub fn is_leap_second_close(ts: Option<&Timespec>, offset: f64) -> bool {
    let (now, _, now_raw) = sched::get_last_event_time();
    let leap_when = st(|s| s.leap_when);

    if is_leap_close(leap_when, now.tv_sec as f64) || is_leap_close(leap_when, now_raw.tv_sec as f64) {
        return true;
    }

    if let Some(ts) = ts
        && (is_leap_close(leap_when, ts.tv_sec as f64) || is_leap_close(leap_when, ts.tv_sec as f64 + offset))
    {
        return true;
    }

    false
}

/// `REF_GetTaiOffset()`.
pub fn get_tai_offset(ts: &Timespec) -> i32 {
    leapdb::get_leap(ts.tv_sec).1
}

/// `REF_GetTrackingReport()`.
pub fn get_tracking_report() -> TrackingReport {
    let now_raw = local::read_raw_time();
    let (correction, _) = local::get_offset_correction(&now_raw, false);
    let now_cooked = util::add_double_to_timespec(&now_raw, correction);

    let p = get_reference_params(&now_cooked);

    let freq_ppm = local::read_absolute_frequency();

    st(|s| {
        let mut rep = TrackingReport {
            ref_id: p.ref_id,
            ip_addr: IpAddr::unspec(),
            stratum: if p.stratum == NTP_MAX_STRATUM && !p.is_synchronised { 0 } else { p.stratum },
            leap_status: p.leap_status,
            ref_time: p.ref_time,
            current_correction: correction,
            last_offset: s.last_offset,
            rms_offset: s.avg2_offset.sqrt(),
            freq_ppm,
            resid_freq_ppm: 0.0,
            skew_ppm: 0.0,
            root_delay: p.root_delay,
            root_dispersion: p.root_dispersion,
            last_update_interval: s.last_ref_update_interval,
        };

        if p.is_synchronised {
            rep.ip_addr = s.our_ref_ip;
            rep.resid_freq_ppm = 1.0e6 * s.our_residual_freq;
            rep.skew_ppm = 1.0e6 * s.our_skew;
        }

        rep
    })
}
