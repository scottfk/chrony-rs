//! `refclock_shm.c`: the SHM driver, samples from a System V shared memory segment
//! written by gpsd and other programs, in NTP's format.

use crate::refclock::{self, DriverData, RclInstance};
use crate::sys::{self, shm};
use crate::util::{self, Timespec, Timeval};
use crate::{debug_log, log};

/// `shm_initialise()`.
pub fn initialise(inst: &RclInstance) -> bool {
    refclock::check_driver_options(inst, &[b"perm"]);

    let param = sys::atoi(&refclock::get_driver_parameter(inst));
    let perm = match refclock::get_driver_option(inst, b"perm") {
        Some(s) => (sys::strtol(&s, 8).0 & 0o777) as i32,
        None => 0o600,
    };

    match shm::attach(shm::SHMKEY.wrapping_add(param), perm) {
        Ok(segment) => {
            inst.borrow_mut().data = DriverData::Shm(segment);
            true
        }
        Err((call, e)) => {
            log!(Err, call, "() failed : ", sys::strerror(e));
            false
        }
    }
}

/// `shm_finalise()`.
pub fn finalise(inst: &RclInstance) {
    if let DriverData::Shm(segment) = std::mem::replace(&mut inst.borrow_mut().data, DriverData::None) {
        segment.detach();
    }
}

/// `shm_poll()`.
pub fn poll(inst: &RclInstance) -> bool {
    let t = {
        let i = inst.borrow();
        let DriverData::Shm(shm) = &i.data else { unreachable!("SHM data") };

        let t = shm.read();

        if (t.mode == 1 && t.count != shm.count()) || !(t.mode == 0 || t.mode == 1) || t.valid == 0 {
            debug_log!("SHM sample ignored mode=", t.mode, " count=", t.count, " valid=", t.valid);
            return false;
        }

        shm.clear_valid();
        t
    };

    let (receive_ts, clock_ts);

    if t.clock_time_stamp_nsec / 1000 == t.clock_time_stamp_usec
        && t.receive_time_stamp_nsec / 1000 == t.receive_time_stamp_usec
    {
        receive_ts = Timespec { tv_sec: t.receive_time_stamp_sec, tv_nsec: t.receive_time_stamp_nsec as i64 };
        clock_ts = Timespec { tv_sec: t.clock_time_stamp_sec, tv_nsec: t.clock_time_stamp_nsec as i64 };

        if !util::is_timespec_normal(&receive_ts) || !util::is_timespec_normal(&clock_ts) {
            debug_log!("Invalid timestamp in SHM sample");
            return false;
        }
    } else {
        let receive_tv = Timeval { tv_sec: t.receive_time_stamp_sec, tv_usec: t.receive_time_stamp_usec as i64 };
        let clock_tv = Timeval { tv_sec: t.clock_time_stamp_sec, tv_usec: t.clock_time_stamp_usec as i64 };

        if !util::is_timeval_normal(&receive_tv) || !util::is_timeval_normal(&clock_tv) {
            debug_log!("Invalid timestamp in SHM sample");
            return false;
        }

        receive_ts = util::timeval_to_timespec(&receive_tv);
        clock_ts = util::timeval_to_timespec(&clock_tv);
    }

    refclock::add_sample(inst, &receive_ts, &clock_ts, t.leap, 1)
}
