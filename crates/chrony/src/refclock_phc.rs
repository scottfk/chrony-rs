//! `refclock_phc.c`: the PHC driver, readings of a PTP hardware clock (such as a
//! NIC's), or with `extpps` the timestamps of pulses on one of its pins.

use crate::hwclock::HwClock;
use crate::refclock::{self, DriverData, RclInstance};
use crate::util::{self, Timespec};
use crate::{debug_log, local, log, msg, sched, sys, sys_linux};
use std::cell::RefCell;
use std::rc::Rc;

/// `struct phc_instance`.
#[derive(Debug)]
pub struct PhcInstance {
    fd: i32,
    dev_index: u32,
    mode: i32,
    nocrossts: bool,
    extpps: bool,
    pin: i32,
    channel: i32,
    last_extts: Timespec,
    clock: Rc<HwClock>,
}

thread_local! {
    /// `extts_phcs`: the refclocks with `extpps`.
    static EXTTS_PHCS: RefCell<Vec<RclInstance>> = const { RefCell::new(Vec::new()) };
}

const PHC_READINGS: i32 = 25;

/// `phc_initialise()`.
pub fn initialise(inst: &RclInstance) -> bool {
    refclock::check_driver_options(inst, &[b"nocrossts", b"extpps", b"pin", b"channel", b"clear"]);

    let path = refclock::get_driver_parameter(inst);

    let nocrossts = refclock::get_driver_option(inst, b"nocrossts").is_some();
    let extpps = refclock::get_driver_option(inst, b"extpps").is_some();

    let fd = sys_linux::open_phc(&path, if extpps { libc::O_RDWR } else { libc::O_RDONLY });
    if fd < 0 {
        return false;
    }

    let Some(dev_index) = sys::fstat_chr_minor(fd) else {
        log!(Err, "Could not get PHC index");
        sys::close(fd);
        return false;
    };

    let (pin, channel);

    if extpps {
        pin = refclock::get_driver_option(inst, b"pin").map_or(0, |s| sys::atoi(&s));
        channel = refclock::get_driver_option(inst, b"channel").map_or(0, |s| sys::atoi(&s));
        let rising_edge = refclock::get_driver_option(inst, b"clear").is_none();

        if !sys_linux::set_phc_ext_timestamping(fd, pin, channel, rising_edge, !rising_edge, true) {
            log!(Err, "Could not enable external PHC timestamping");
            sys::close(fd);
            return false;
        }

        let inst2 = Rc::clone(inst);
        sched::add_file_handler(fd, sched::FILE_INPUT, Rc::new(move |fd, _| read_ext_pulse(fd, &inst2)));

        EXTTS_PHCS.with(|e| e.borrow_mut().push(Rc::clone(inst)));
    } else {
        pin = 0;
        channel = 0;
    }

    let clock =
        HwClock::new(0, 16, util::log2_to_double(refclock::get_driver_poll(inst)), refclock::get_precision(inst));

    inst.borrow_mut().data = DriverData::Phc(PhcInstance {
        fd,
        dev_index,
        mode: 0,
        nocrossts,
        extpps,
        pin,
        channel,
        last_extts: Timespec::default(),
        clock: Rc::new(clock),
    });
    true
}

/// `phc_finalise()`.
pub fn finalise(inst: &RclInstance) {
    let DriverData::Phc(phc) = std::mem::replace(&mut inst.borrow_mut().data, DriverData::None) else {
        unreachable!("PHC data")
    };

    if phc.extpps {
        sched::remove_file_handler(phc.fd);
        sys_linux::set_phc_ext_timestamping(phc.fd, phc.pin, phc.channel, false, false, false);

        EXTTS_PHCS.with(|e| e.borrow_mut().retain(|i| !Rc::ptr_eq(i, inst)));
    }

    // HCL_DestroyInstance()
    drop(phc.clock);
    sys::close(phc.fd);
}

fn with_phc<R>(inst: &RclInstance, f: impl FnOnce(&mut PhcInstance) -> R) -> R {
    let DriverData::Phc(phc) = &mut inst.borrow_mut().data else { unreachable!("PHC data") };
    f(phc)
}

/// `process_ext_pulse()`.
fn process_ext_pulse(inst: &RclInstance, phc_ts: &Timespec) {
    let clock = with_phc(inst, |phc| {
        if util::compare_timespecs(&phc.last_extts, phc_ts) == 0 {
            return None;
        }
        phc.last_extts = *phc_ts;
        Some(Rc::clone(&phc.clock))
    });
    let Some(clock) = clock else {
        debug_log!("Ignoring duplicated PHC timestamp");
        return;
    };

    let Some((local_ts, local_err)) = clock.cook_time(phc_ts) else {
        return;
    };

    refclock::add_cooked_pulse(
        inst,
        &local_ts,
        1.0e-9 * local_ts.tv_nsec as f64,
        local_err,
        util::diff_timespecs_to_double(phc_ts, &local_ts),
        1,
    );
}

/// `read_ext_pulse()`.
fn read_ext_pulse(fd: i32, inst: &RclInstance) {
    let Some((phc_ts, channel)) = sys_linux::read_phc_ext_timestamp(fd) else {
        return;
    };

    let dev_index = with_phc(inst, |phc| phc.dev_index);

    // Linux versions before 6.7 had one shared queue of timestamps for all
    // descriptors of the same PHC.  Search for all refclocks that expect
    // the timestamp.

    for other in EXTTS_PHCS.with(|e| e.borrow().clone()) {
        let wanted = with_phc(&other, |phc2| phc2.extpps && phc2.dev_index == dev_index && phc2.channel == channel);
        if wanted {
            process_ext_pulse(&other, &phc_ts);
        }
    }
}

/// `phc_poll()`.
pub fn poll(inst: &RclInstance) -> bool {
    let (fd, nocrossts, mut mode, clock, extpps) =
        with_phc(inst, |phc| (phc.fd, phc.nocrossts, phc.mode, Rc::clone(&phc.clock), phc.extpps));

    let readings = sys_linux::get_phc_readings_in_mode(fd, nocrossts, &mut mode, PHC_READINGS);
    with_phc(inst, |phc| phc.mode = mode);
    if readings.is_empty() {
        return false;
    }

    let Some(r) = clock.process_readings(&readings) else {
        return false;
    };

    let (local_ts, local_err) = local::cook_time(&r.local_ts, true);
    if r.quality > 0 {
        clock.accumulate_sample(&r.hw_ts, &local_ts, r.err + local_err);
    }

    if extpps {
        return false;
    }

    debug_log!(
        "PHC offset: ",
        msg::f(c"%+.9f", util::diff_timespecs_to_double(&r.hw_ts, &r.local_ts)),
        " err: ",
        msg::f(c"%.9f", r.err)
    );

    refclock::add_sample(inst, &r.local_ts, &r.hw_ts, 0, r.quality)
}
