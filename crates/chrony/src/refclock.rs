//! `refclock.c`: reference clocks. A driver (`refclock_shm.c`, `refclock_sock.c`,
//! `refclock_phc.c`, `refclock_rtc.c`; the PPS and SENSOR drivers aren't compiled in
//! hydra's build) gives samples or pulses, which go through a median filter to the
//! refclock's source at each poll.
//!
//! Each refclock is an `Rc<RefCell<Instance>>`, shared with the timeout and the file
//! handlers of its driver. No borrow is held across a call into `sources`,
//! `reference` or `local`, which may call the parameter change handlers back.

use crate::local::{self, ChangeType, HandlerId};
use crate::logging::{self, FileId};
use crate::msg::f;
use crate::ntp::{NtpLeap, NtpSample};
use crate::samplefilt::SampleFilter;
use crate::sched::{self, TimeoutId};
use crate::sources::{self, SrcInstance, SrcType};
use crate::util::{self, Timespec};
use crate::{
    cmdmon, conf, debug_log, log, log_fatal, msg, refclock_phc, refclock_rtc, refclock_shm, refclock_sock, reference,
};
use std::cell::RefCell;
use std::rc::Rc;

/// Maximum offset of locked reference as a fraction of the PPS interval.
const PPS_LOCK_LIMIT: f64 = 0.4;

/// The drivers (`RCL_*_driver`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Driver {
    Shm,
    Sock,
    Pps,
    Phc,
    Rtc,
    Sensor,
}

impl Driver {
    /// Whether it has an `init` function. PPS (`FEAT_PPS`) and SENSOR
    /// (`FEAT_SENSOR`, OpenBSD) are the stubs of hydra's build, with none.
    fn has_init(self) -> bool {
        !matches!(self, Driver::Pps | Driver::Sensor)
    }

    /// Whether it has a `poll` function.
    fn has_poll(self) -> bool {
        matches!(self, Driver::Shm | Driver::Phc | Driver::Rtc)
    }
}

/// What a driver keeps (`RCL_SetDriverData()`).
#[derive(Debug)]
pub enum DriverData {
    None,
    Shm(crate::sys::shm::Segment),
    Sock(i32),
    Phc(refclock_phc::PhcInstance),
    Rtc(refclock_rtc::RefrtcInstance),
}

/// `struct RCL_Instance_Record`.
#[derive(Debug)]
pub struct Instance {
    driver: Driver,
    pub data: DriverData,
    /// The parameter, with each `:` replaced by a NUL: the path, then the options.
    driver_parameter: Vec<u8>,
    driver_poll: i32,
    driver_polled: i32,
    poll: i32,
    reached: i32,
    leap_status: NtpLeap,
    local: bool,
    pps_forced: bool,
    pps_rate: i32,
    pps_active: bool,
    max_lock_age: i32,
    stratum: i32,
    tai: bool,
    ref_id: u32,
    /// The reference ID to lock to until `RCL_StartRefclocks()`, then the index of
    /// that refclock or -1.
    lock_ref: i64,
    offset: f64,
    delay: f64,
    precision: f64,
    pulse_width: f64,
    filter: SampleFilter,
    timeout_id: TimeoutId,
    source: Option<SrcInstance>,
}

/// `RCL_Instance`.
pub type RclInstance = Rc<RefCell<Instance>>;

struct State {
    refclocks: Vec<RclInstance>,
    handlers: Option<(HandlerId, HandlerId)>,
    logfileid: FileId,
}

thread_local! {
    static STATE: RefCell<State> = const {
        RefCell::new(State { refclocks: Vec::new(), handlers: None, logfileid: -1 })
    };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// `get_refclock()`.
fn get_refclock(index: usize) -> RclInstance {
    st(|s| Rc::clone(&s.refclocks[index]))
}

fn n_refclocks() -> usize {
    st(|s| s.refclocks.len())
}

fn source(inst: &RclInstance) -> SrcInstance {
    inst.borrow().source.clone().expect("a source")
}

/// `RCL_Initialise()`.
pub fn initialise() {
    conf::add_refclocks(&mut cmdmon::DaemonConsumers);

    if n_refclocks() > 0 {
        let h1 = local::add_parameter_change_handler(Rc::new(slew_samples));
        let h2 = local::add_dispersion_notify_handler(Rc::new(add_dispersion));
        st(|s| s.handlers = Some((h1, h2)));
    }

    let logfileid = if conf::with(|c| c.do_log_refclocks != 0) {
        logging::file_open(
            b"refclocks",
            b"   Date (UTC) Time         Refid  DP L P  Raw offset   Cooked offset      Disp.",
        )
    } else {
        -1
    };
    st(|s| s.logfileid = logfileid);
}

/// `RCL_Finalise()`.
pub fn finalise() {
    for inst in st(|s| std::mem::take(&mut s.refclocks)) {
        let driver = inst.borrow().driver;
        driver_finalise(driver, &inst);

        let source = inst.borrow_mut().source.take();
        if let Some(source) = source {
            sources::destroy_instance(&source);
        }
    }

    if let Some((h1, h2)) = st(|s| s.handlers.take()) {
        local::remove_parameter_change_handler(h1);
        local::remove_dispersion_notify_handler(h2);
    }
}

fn driver_initialise(driver: Driver, inst: &RclInstance) -> bool {
    match driver {
        Driver::Shm => refclock_shm::initialise(inst),
        Driver::Sock => refclock_sock::initialise(inst),
        Driver::Phc => refclock_phc::initialise(inst),
        Driver::Rtc => refclock_rtc::initialise(inst),
        Driver::Pps | Driver::Sensor => unreachable!("no init"),
    }
}

fn driver_finalise(driver: Driver, inst: &RclInstance) {
    match driver {
        Driver::Shm => refclock_shm::finalise(inst),
        Driver::Sock => refclock_sock::finalise(inst),
        Driver::Phc => refclock_phc::finalise(inst),
        Driver::Rtc => refclock_rtc::finalise(inst),
        Driver::Pps | Driver::Sensor => {}
    }
}

fn driver_poll(driver: Driver, inst: &RclInstance) {
    match driver {
        Driver::Shm => refclock_shm::poll(inst),
        Driver::Phc => refclock_phc::poll(inst),
        Driver::Rtc => refclock_rtc::poll(inst),
        Driver::Sock | Driver::Pps | Driver::Sensor => unreachable!("no poll"),
    };
}

/// `RCL_AddRefclock()`: whether the refclock was added (a refclock that isn't
/// optional and can't be initialised is fatal).
pub fn add_refclock(params: &conf::RefclockParameters) -> bool {
    let driver = match &params.driver_name[..] {
        b"SHM" => Driver::Shm,
        b"SOCK" => Driver::Sock,
        b"PPS" => Driver::Pps,
        b"PHC" => Driver::Phc,
        b"RTC" => Driver::Rtc,
        b"SENSOR" => Driver::Sensor,
        _ => log_fatal!("unknown refclock driver ", &params.driver_name),
    };

    if !driver.has_init() && !driver.has_poll() {
        log_fatal!("refclock driver ", &params.driver_name, " is not compiled in");
    }

    if params.tai != 0 && conf::with(|c| c.leapsec_list.is_none() && c.leapsec_tz.is_none()) {
        log_fatal!("refclock tai option requires leapseclist or leapsectz");
    }

    let driver_parameter = params.driver_parameter.iter().map(|&c| if c == b':' { 0 } else { c }).collect();

    let ref_id = if params.ref_id != 0 {
        params.ref_id
    } else {
        // snprintf("%3.3s") of the driver name, then the index as the last digits
        let mut r = [0u8; 4];
        let n = params.driver_name.len().min(3);
        r[3 - n..3].copy_from_slice(&params.driver_name[..n]);
        if n < 3 {
            r[..3 - n].fill(b' ');
        }
        let index = n_refclocks();
        r[3] = (index % 10) as u8 + b'0';
        if index >= 10 {
            r[2] = ((index / 10) % 10) as u8 + b'0';
        }
        u32::from_be_bytes(r)
    };

    let mut inst = Instance {
        driver,
        data: DriverData::None,
        driver_parameter,
        driver_poll: params.driver_poll,
        driver_polled: 0,
        poll: params.poll,
        reached: 0,
        leap_status: NtpLeap::Normal,
        local: params.local != 0,
        pps_forced: params.pps_forced != 0,
        pps_rate: params.pps_rate.max(1),
        pps_active: false,
        max_lock_age: params.max_lock_age,
        stratum: params.stratum,
        tai: params.tai != 0,
        ref_id,
        lock_ref: params.lock_ref_id as i64,
        offset: params.offset,
        delay: params.delay,
        precision: local::get_sys_precision_as_quantum().max(params.precision),
        pulse_width: params.pulse_width,
        // Don't require more than one sample per poll and combine 60% of the
        // samples closest to the median offset
        filter: SampleFilter::new(1, params.filter_length, params.max_dispersion, 0.6),
        timeout_id: 0,
        source: None,
    };

    if inst.local {
        inst.pps_forced = true;
        inst.lock_ref = inst.ref_id as i64;
        inst.leap_status = NtpLeap::Unsynchronised;
        inst.max_lock_age = inst.max_lock_age.max(3);
    }

    if driver.has_poll() && inst.driver_poll > inst.poll {
        inst.driver_poll = inst.poll;
    }

    let inst = Rc::new(RefCell::new(inst));

    if driver.has_init() && !driver_initialise(driver, &inst) {
        let m = (&params.driver_name, &params.driver_parameter);
        if params.optional != 0 {
            log!(Err, "Could not initialise refclock ", m.0, " ", m.1);
        } else {
            log_fatal!("Could not initialise refclock ", m.0, " ", m.1);
        }
        return false;
    }

    let source = sources::create_new_instance(
        ref_id,
        SrcType::Refclock,
        false,
        params.sel_options,
        None,
        params.min_samples,
        params.max_samples,
        0.0,
        0.0,
        params.max_unreach,
    );

    {
        let mut i = inst.borrow_mut();
        i.source = Some(source);
        debug_log!(
            "refclock ",
            &params.driver_name,
            " refid=",
            util::refid_to_string(i.ref_id),
            " poll=",
            i.poll,
            " dpoll=",
            i.driver_poll,
            " filter=",
            params.filter_length
        );
    }

    st(|s| s.refclocks.push(inst));

    true
}

/// `RCL_StartRefclocks()`.
pub fn start_refclocks() {
    let n = n_refclocks();

    for i in 0..n {
        let inst = get_refclock(i);

        sources::set_active(&source(&inst));
        let inst2 = Rc::clone(&inst);
        let id = sched::add_timeout_by_delay(0.0, Box::new(move || poll_timeout(inst2)));
        inst.borrow_mut().timeout_id = id;

        // Replace lock refid with the refclock's index, or -1 if not valid

        let mut lock_index = -1;
        let mut inst = inst.borrow_mut();

        if inst.lock_ref != 0 {
            for j in 0..n {
                let inst2 = get_refclock(j);
                let (ref_id2, has_poll2, driver_poll2) = if i == j {
                    (inst.ref_id, inst.driver.has_poll(), inst.driver_poll)
                } else {
                    let i2 = inst2.borrow();
                    (i2.ref_id, i2.driver.has_poll(), i2.driver_poll)
                };

                if inst.lock_ref != ref_id2 as i64 {
                    continue;
                }

                if inst.driver.has_poll()
                    && has_poll2
                    && (inst.max_lock_age as f64 / inst.pps_rate as f64) < util::log2_to_double(driver_poll2)
                {
                    log!(
                        Warn,
                        util::refid_to_string(inst.ref_id),
                        " maxlockage too small for ",
                        util::refid_to_string(ref_id2)
                    );
                }

                lock_index = j as i64;
                break;
            }

            if lock_index == -1 || (lock_index == i as i64 && !inst.local) {
                log!(Warn, "Invalid lock refid ", util::refid_to_string(inst.lock_ref as u32));
            }
        }

        inst.lock_ref = lock_index;
    }
}

/// `RCL_ReportSource()`: the poll and mode of the refclock with the reference ID.
pub fn report_source(ref_id: u32) -> Option<(i32, i32)> {
    st(|s| {
        s.refclocks
            .iter()
            .find(|r| r.borrow().ref_id == ref_id)
            .map(|r| (r.borrow().poll, sources::RPT_LOCAL_REFERENCE))
    })
}

/// `RCL_ModifyOffset()`.
pub fn modify_offset(ref_id: u32, offset: f64) -> bool {
    let Some(inst) = st(|s| s.refclocks.iter().find(|r| r.borrow().ref_id == ref_id).cloned()) else {
        return false;
    };
    inst.borrow_mut().offset = offset;
    log!(Info, "Source ", util::refid_to_string(ref_id), " new offset ", f(c"%f", offset));
    true
}

/// `RCL_GetDriverParameter()`: the parameter up to the first option.
pub fn get_driver_parameter(inst: &RclInstance) -> Vec<u8> {
    let i = inst.borrow();
    i.driver_parameter.split(|&c| c == 0).next().unwrap_or_default().to_vec()
}

/// The options after the parameter (`get_next_driver_option()`): each `:` field,
/// except an empty one at the end.
fn driver_options(inst: &RclInstance) -> Vec<Vec<u8>> {
    let i = inst.borrow();
    let p = &i.driver_parameter;
    let mut options = Vec::new();
    let mut start = p.iter().position(|&c| c == 0).map_or(p.len(), |e| e + 1);
    while start < p.len() {
        let end = p[start..].iter().position(|&c| c == 0).map_or(p.len(), |e| start + e);
        options.push(p[start..end].to_vec());
        start = end + 1;
    }
    options
}

/// `RCL_CheckDriverOptions()`: fatal if an option isn't one of the names (alone or
/// with `=`).
pub fn check_driver_options(inst: &RclInstance, names: &[&[u8]]) {
    for option in driver_options(inst) {
        let known = names.iter().any(|n| option.starts_with(n) && (option.len() == n.len() || option[n.len()] == b'='));
        if !known {
            log_fatal!("Invalid refclock driver option ", &option);
        }
    }
}

/// `RCL_GetDriverOption()`: the value of the first option starting with the name,
/// empty if it has none.
pub fn get_driver_option(inst: &RclInstance, name: &[u8]) -> Option<Vec<u8>> {
    for option in driver_options(inst) {
        if option.starts_with(name) {
            if option.get(name.len()) == Some(&b'=') {
                return Some(option[name.len() + 1..].to_vec());
            }
            if option.len() == name.len() {
                return Some(Vec::new());
            }
        }
    }
    None
}

/// `convert_tai_offset()`.
fn convert_tai_offset(sample_time: &Timespec, offset: &mut f64) -> bool {
    // Get approximate TAI-UTC offset for the reference time in TAI
    let tai_ts = util::add_double_to_timespec(sample_time, *offset);
    let tai_offset = reference::get_tai_offset(&tai_ts);

    // Get TAI-UTC offset for the reference time in UTC +/- 1 second
    let utc_ts = util::add_double_to_timespec(&tai_ts, -tai_offset as f64);
    let tai_offset = reference::get_tai_offset(&utc_ts);

    if tai_offset == 0 {
        return false;
    }

    *offset -= tai_offset as f64;

    true
}

/// `accumulate_sample()`.
fn accumulate_sample(i: &mut Instance, sample_time: &Timespec, offset: f64, dispersion: f64, quality: i32) -> bool {
    i.reached += 1;

    // Don't accumulate the sample if the driver is suggesting it should be
    // dropped due to low quality.  The only reason it went so far was to update
    // the reachability.
    if quality < 1 {
        debug_log!("refclock sample ignored quality=", quality);
        return false;
    }

    let sample = NtpSample {
        time: *sample_time,
        offset,
        peer_delay: i.delay,
        root_delay: i.delay,
        peer_dispersion: dispersion,
        root_dispersion: dispersion,
    };

    i.filter.accumulate_sample(&sample)
}

/// `RCL_AddSample()`.
pub fn add_sample(inst: &RclInstance, sample_time: &Timespec, ref_time: &Timespec, leap: i32, quality: i32) -> bool {
    if inst.borrow().pps_forced {
        return add_pulse(inst, sample_time, 1.0e-9 * (sample_time.tv_nsec - ref_time.tv_nsec) as f64, quality);
    }

    let raw_offset = util::diff_timespecs_to_double(ref_time, sample_time);

    let (correction, mut dispersion) = local::get_offset_correction(sample_time, true);
    let cooked_time = util::add_double_to_timespec(sample_time, correction);
    dispersion += inst.borrow().precision;

    // Make sure the timestamp and offset provided by the driver are sane
    if !util::is_time_offset_sane(sample_time, raw_offset) || !valid_sample_time(inst, &cooked_time) {
        return false;
    }

    let mut i = inst.borrow_mut();

    i.leap_status = match leap {
        0 => NtpLeap::Normal,
        1 => NtpLeap::InsertSecond,
        2 => NtpLeap::DeleteSecond,
        _ => {
            debug_log!("refclock sample ignored bad leap ", leap);
            return false;
        }
    };

    // Calculate offset = raw_offset - correction + instance->offset
    // in parts to avoid loss of precision if there are large differences
    let mut offset = (ref_time.tv_sec - sample_time.tv_sec - correction as i64 + i.offset as i64) as f64;
    offset += 1.0e-9 * (ref_time.tv_nsec - sample_time.tv_nsec) as f64 - (correction - correction as i64 as f64)
        + (i.offset - i.offset as i64 as f64);

    if i.tai && !convert_tai_offset(sample_time, &mut offset) {
        debug_log!("refclock sample ignored unknown TAI offset");
        return false;
    }

    if !accumulate_sample(&mut i, &cooked_time, offset, dispersion, quality) {
        return false;
    }

    i.pps_active = false;

    log_sample(&i, &cooked_time, false, false, raw_offset, offset, dispersion);

    // for logging purposes
    if !i.driver.has_poll() {
        i.driver_polled += 1;
    }

    true
}

/// `RCL_AddPulse()`.
pub fn add_pulse(inst: &RclInstance, pulse_time: &Timespec, mut second: f64, quality: i32) -> bool {
    let (correction, dispersion) = local::get_offset_correction(pulse_time, true);
    let cooked_time = util::add_double_to_timespec(pulse_time, correction);
    second += correction;

    if !util::is_time_offset_sane(pulse_time, 0.0) {
        return false;
    }

    add_cooked_pulse(inst, &cooked_time, second, dispersion, correction, quality)
}

/// `check_pulse_edge()`.
fn check_pulse_edge(i: &Instance, offset: f64, distance: f64) -> bool {
    if i.pulse_width <= 0.0 {
        return true;
    }

    let mut max_error = 1.0 / i.pps_rate as f64 - i.pulse_width;
    max_error = i.pulse_width.min(max_error);
    max_error *= 0.5;

    if offset.abs() > max_error || distance > max_error {
        debug_log!(
            "refclock pulse ignored offset=",
            f(c"%.9f", offset),
            " distance=",
            f(c"%.9f", distance),
            " max_error=",
            f(c"%.9f", max_error)
        );
        return false;
    }

    true
}

/// `RCL_AddCookedPulse()`.
pub fn add_cooked_pulse(
    inst: &RclInstance,
    cooked_time: &Timespec,
    second: f64,
    mut dispersion: f64,
    raw_correction: f64,
    quality: i32,
) -> bool {
    if !util::is_time_offset_sane(cooked_time, second) || !valid_sample_time(inst, cooked_time) {
        return false;
    }

    let (rate, inst_offset, lock_ref, local) = {
        let i = inst.borrow();
        (i.pps_rate, i.offset, i.lock_ref, i.local)
    };
    let leap;
    dispersion += inst.borrow().precision;
    let rate_f = rate as f64;

    let mut offset = -second + inst_offset;

    // Adjust the offset to [-0.5/rate, 0.5/rate) interval
    offset -= (offset * rate_f) as i64 as f64 / rate_f;
    if offset < -0.5 / rate_f {
        offset += 1.0 / rate_f;
    } else if offset >= 0.5 / rate_f {
        offset -= 1.0 / rate_f;
    }

    if lock_ref != -1 {
        let lock_refclock = get_refclock(lock_ref as usize);

        let (last, avg_disp, lock_leap) = {
            let l = lock_refclock.borrow();
            (l.filter.get_last_sample(), l.filter.get_avg_sample_dispersion(), l.leap_status)
        };

        let mut ref_sample = match last {
            Some(s) => s,
            // Make the first sample in order to lock to itself
            None if local => NtpSample { time: *cooked_time, offset, ..Default::default() },
            None => {
                debug_log!("refclock pulse ignored no ref sample");
                return false;
            }
        };

        ref_sample.root_dispersion += avg_disp;

        let sample_diff = util::diff_timespecs_to_double(cooked_time, &ref_sample.time);
        if sample_diff.abs() >= inst.borrow().max_lock_age as f64 / rate_f {
            debug_log!("refclock pulse ignored samplediff=", f(c"%.9f", sample_diff));

            // Restart the local mode
            if local {
                log!(Warn, "Local refclock lost lock");
                inst.borrow_mut().filter.drop_all_samples();
                sources::reset_instance(&source(inst));
            }
            return false;
        }

        // Align the offset to the reference sample
        let shift = ((ref_sample.offset - offset) * rate_f).round() / rate_f;

        offset += shift;

        if (ref_sample.offset - offset).abs() + ref_sample.root_dispersion + dispersion > PPS_LOCK_LIMIT / rate_f {
            debug_log!(
                "refclock pulse ignored offdiff=",
                f(c"%.9f", ref_sample.offset - offset),
                " refdisp=",
                f(c"%.9f", ref_sample.root_dispersion),
                " disp=",
                f(c"%.9f", dispersion)
            );
            return false;
        }

        if !check_pulse_edge(&inst.borrow(), ref_sample.offset - offset, 0.0) {
            return false;
        }

        leap = lock_leap;

        debug_log!(
            "refclock pulse offset=",
            f(c"%.9f", offset),
            " offdiff=",
            f(c"%.9f", ref_sample.offset - offset),
            " samplediff=",
            f(c"%.9f", sample_diff)
        );
    } else {
        // Ignore the pulse if we are not well synchronized and the local
        // reference is not active

        let r = reference::get_reference_params(cooked_time);
        leap = r.leap_status;
        let distance = r.root_delay.abs() / 2.0 + r.root_dispersion;

        if leap == NtpLeap::Unsynchronised || distance >= 0.5 / rate_f {
            debug_log!(
                "refclock pulse ignored offset=",
                f(c"%.9f", offset),
                " sync=",
                (leap != NtpLeap::Unsynchronised) as i32,
                " dist=",
                f(c"%.9f", distance)
            );
            // Drop also all stored samples
            inst.borrow_mut().filter.drop_all_samples();
            return false;
        }

        if !check_pulse_edge(&inst.borrow(), offset, distance) {
            return false;
        }
    }

    let mut i = inst.borrow_mut();

    if !accumulate_sample(&mut i, cooked_time, offset, dispersion, quality) {
        return false;
    }

    i.leap_status = leap;
    i.pps_active = true;

    log_sample(&i, cooked_time, false, true, offset + raw_correction - i.offset, offset, dispersion);

    // for logging purposes
    if !i.driver.has_poll() {
        i.driver_polled += 1;
    }

    true
}

/// `RCL_GetPrecision()`.
pub fn get_precision(inst: &RclInstance) -> f64 {
    inst.borrow().precision
}

/// `RCL_GetDriverPoll()`.
pub fn get_driver_poll(inst: &RclInstance) -> i32 {
    inst.borrow().driver_poll
}

/// `valid_sample_time()`.
fn valid_sample_time(inst: &RclInstance, sample_time: &Timespec) -> bool {
    let (now, _) = local::read_cooked_time();
    let diff = util::diff_timespecs_to_double(&now, sample_time);
    let i = inst.borrow();

    if diff < 0.0 || diff > util::log2_to_double(i.poll + 1) {
        debug_log!(
            util::refid_to_string(i.ref_id),
            " refclock sample time ",
            util::timespec_to_string(sample_time),
            " not valid age=",
            f(c"%.6f", diff)
        );
        return false;
    }

    true
}

/// `pps_stratum()`.
fn pps_stratum(inst: &RclInstance, ts: &Timespec) -> i32 {
    let r = reference::get_reference_params(ts);

    // Don't change our stratum if the local reference is active
    // or this is the current source
    if r.ref_id == inst.borrow().ref_id || (!r.is_synchronised && r.leap_status != NtpLeap::Unsynchronised) {
        return r.stratum - 1;
    }

    // Or the current source is another PPS refclock
    for i in 0..n_refclocks() {
        let refclock = get_refclock(i);
        let rc = refclock.borrow();
        if rc.ref_id == r.ref_id && rc.pps_active && rc.lock_ref == -1 {
            return r.stratum - 1;
        }
    }

    0
}

/// `get_local_stats()`: the reference time (zero without enough samples), the
/// frequency and the offset of the refclock's source.
fn get_local_stats(inst: &RclInstance) -> (Timespec, f64, f64) {
    sources::with_sourcestats(&source(inst), |stats| {
        if stats.samples() < stats.get_min_samples() {
            return (Timespec::default(), 0.0, 0.0);
        }

        let t = stats.get_tracking_data();
        (t.ref_time, t.frequency, t.average_offset)
    })
}

/// `follow_local()`.
fn follow_local(inst: &RclInstance, prev_ref_time: &Timespec, prev_freq: f64, prev_offset: f64) {
    let (ref_time, freq, offset) = get_local_stats(inst);

    if util::is_zero_timespec(prev_ref_time) || util::is_zero_timespec(&ref_time) {
        return;
    }

    let dfreq = (freq - prev_freq) / (1.0 - prev_freq);
    let elapsed = util::diff_timespecs_to_double(&ref_time, prev_ref_time);
    let doffset = offset - elapsed * prev_freq - prev_offset;

    if !reference::adjust_reference(doffset, dfreq) {
        return;
    }

    let (now, _) = local::read_cooked_time();
    let src = source(inst);
    sources::with_sourcestats(&src, |stats| stats.slew_samples(&now, dfreq, doffset));
    inst.borrow_mut().filter.slew_samples(&now, dfreq, doffset);

    // Keep the offset close to zero to not lose precision
    if offset.abs() >= 1.0 {
        sources::with_sourcestats(&src, |stats| stats.correct_offset(-offset.round()));
        inst.borrow_mut().filter.correct_offset(-offset.round());
    }
}

/// `poll_timeout()`.
fn poll_timeout(inst: RclInstance) {
    let (driver, mut poll) = {
        let i = inst.borrow();
        (i.driver, i.poll)
    };

    if driver.has_poll() {
        poll = inst.borrow().driver_poll;
        driver_poll(driver, &inst);
        inst.borrow_mut().driver_polled += 1;
    }

    let (polled, inst_poll, dpoll) = {
        let i = inst.borrow();
        (i.driver_polled, i.poll, i.driver_poll)
    };

    if !(driver.has_poll() && polled < (1 << (inst_poll - dpoll))) {
        let (src, reached) = {
            let mut i = inst.borrow_mut();
            i.driver_polled = 0;
            (i.source.clone().expect("a source"), i.reached)
        };

        sources::update_reachability(&src, reached > 0);
        inst.borrow_mut().reached = 0;

        let filtered = inst.borrow_mut().filter.get_filtered_sample();
        if let Some(sample) = filtered {
            let (pps_active, lock_ref, local, inst_stratum) = {
                let i = inst.borrow();
                (i.pps_active, i.lock_ref, i.local, i.stratum)
            };

            // Handle special case when PPS is used with the local reference
            let stratum = if pps_active && lock_ref == -1 { pps_stratum(&inst, &sample.time) } else { inst_stratum };

            let mut local_stats = (Timespec::default(), 0.0, 0.0);
            if local {
                local_stats = get_local_stats(&inst);
                inst.borrow_mut().leap_status = NtpLeap::Unsynchronised;
            }

            let leap_status = inst.borrow().leap_status;
            sources::update_status(&src, stratum, leap_status);
            sources::accumulate_sample(&src, &sample);
            sources::select_source(Some(&src));

            if local {
                follow_local(&inst, &local_stats.0, local_stats.1, local_stats.2);
            }

            log_sample(&inst.borrow(), &sample.time, true, false, 0.0, sample.offset, sample.peer_dispersion);
        }
    }

    let inst2 = Rc::clone(&inst);
    let id = sched::add_timeout_by_delay(util::log2_to_double(poll), Box::new(move || poll_timeout(inst2)));
    inst.borrow_mut().timeout_id = id;
}

/// `slew_samples()`.
fn slew_samples(_raw: &Timespec, cooked: &Timespec, dfreq: f64, doffset: f64, change_type: ChangeType) {
    for i in 0..n_refclocks() {
        let inst = get_refclock(i);
        let mut inst = inst.borrow_mut();
        if change_type == ChangeType::UnknownStep {
            inst.filter.drop_all_samples();
        } else {
            inst.filter.slew_samples(cooked, dfreq, doffset);
        }
    }
}

/// `add_dispersion()`.
fn add_dispersion(dispersion: f64) {
    for i in 0..n_refclocks() {
        get_refclock(i).borrow_mut().filter.add_dispersion(dispersion);
    }
}

/// `log_sample()`.
fn log_sample(
    i: &Instance,
    sample_time: &Timespec,
    filtered: bool,
    pulse: bool,
    raw_offset: f64,
    cooked_offset: f64,
    dispersion: f64,
) {
    const SYNC_STATS: [u8; 4] = *b"N+-?";

    let logfileid = st(|s| s.logfileid);
    if logfileid == -1 {
        return;
    }

    let time =
        msg!(util::time_to_log_form(sample_time.tv_sec), ".", format!("{:06}", sample_time.tv_nsec as i32 / 1000));
    let refid = crate::msg::pad(&util::refid_to_string(i.ref_id), -5);
    let sync = vec![SYNC_STATS[i.leap_status as usize]];

    let line = if !filtered {
        msg!(
            time,
            " ",
            refid,
            " ",
            crate::msg::d(i.driver_polled as i64, 3),
            " ",
            sync,
            " ",
            pulse as i32,
            " ",
            f(c"%13.6e", raw_offset),
            " ",
            f(c"%13.6e", cooked_offset),
            " ",
            f(c"%10.3e", dispersion)
        )
    } else {
        msg!(
            time,
            " ",
            refid,
            "   - ",
            sync,
            " -       -       ",
            f(c"%13.6e", cooked_offset),
            " ",
            f(c"%10.3e", dispersion)
        )
    };
    logging::file_write(logfileid, &line);
}
