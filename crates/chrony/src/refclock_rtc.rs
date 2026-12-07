//! `refclock_rtc.c`: the RTC driver, the real-time clock as a reference, by its
//! update interrupts or, without them, by polling.

use crate::refclock::{self, DriverData, RclInstance};
use crate::util::{self, Timespec};
use crate::{conf, log, log_fatal, rtc_linux, sched, sys};
use std::rc::Rc;

/// `struct refrtc_instance`.
#[derive(Debug)]
pub struct RefrtcInstance {
    fd: i32,
    polling: bool,
    utc: bool,
}

fn with_rtc<R>(inst: &RclInstance, f: impl FnOnce(&mut RefrtcInstance) -> R) -> R {
    let DriverData::Rtc(rtc) = &mut inst.borrow_mut().data else { unreachable!("RTC data") };
    f(rtc)
}

/// `refrtc_add_sample()`.
fn refrtc_add_sample(inst: &RclInstance, now: &Timespec, rtc_sec: i64, rtc_nsec: i64) -> bool {
    let rtc_ts = Timespec { tv_sec: rtc_sec, tv_nsec: rtc_nsec };

    refclock::add_sample(inst, now, &rtc_ts, 0, 1)
}

/// `refrtc_read_after_uie()`.
fn refrtc_read_after_uie(rtcfd: i32, inst: &RclInstance) {
    let status = rtc_linux::check_interrupt(rtcfd);
    if status < 0 {
        sched::remove_file_handler(rtcfd);
        // Likely to raise error too, but just to be sure...
        rtc_linux::switch_interrupt(rtcfd, false);
        sys::close(rtcfd);
        with_rtc(inst, |rtc| rtc.fd = -1);
        return;
    } else if status == 0 {
        // Wait for the next interrupt, this one may be bogus
        return;
    }

    let utc = with_rtc(inst, |rtc| rtc.utc);
    let (rtc_sec, _, now) = rtc_linux::read_time_after_interrupt(rtcfd, utc);
    if rtc_sec == -1 {
        return;
    }

    refrtc_add_sample(inst, &now, rtc_sec, 0);
}

/// `refrtc_initialise()`.
pub fn initialise(inst: &RclInstance) -> bool {
    refclock::check_driver_options(inst, &[b"utc"]);

    if conf::with(|c| c.rtc_sync != 0 || c.rtc_file.is_some()) {
        log_fatal!("RTC refclock cannot be used together with rtcsync or rtcfile");
    }

    let path = refclock::get_driver_parameter(inst);

    let rtcfd = match sys::open(&path, libc::O_RDONLY, 0) {
        Ok(fd) => fd,
        Err(e) => {
            log!(Err, "Could not open ", &path, " : ", sys::strerror(e));
            return false;
        }
    };

    // Close on exec
    util::fd_set_cloexec(rtcfd);

    let utc = refclock::get_driver_option(inst, b"utc").is_some();
    inst.borrow_mut().data = DriverData::Rtc(RefrtcInstance { fd: rtcfd, polling: false, utc });

    // Try to enable update interrupts
    if rtc_linux::switch_interrupt(rtcfd, true) {
        let inst2 = Rc::clone(inst);
        sched::add_file_handler(rtcfd, sched::FILE_INPUT, Rc::new(move |fd, _| refrtc_read_after_uie(fd, &inst2)));
        with_rtc(inst, |rtc| rtc.polling = false);
    } else {
        log!(Info, "Falling back to polling for ", &path);
        with_rtc(inst, |rtc| rtc.polling = true);
    }

    true
}

/// `refrtc_finalise()`.
pub fn finalise(inst: &RclInstance) {
    let DriverData::Rtc(rtc) = std::mem::replace(&mut inst.borrow_mut().data, DriverData::None) else {
        unreachable!("RTC data")
    };

    if rtc.fd >= 0 {
        if !rtc.polling {
            sched::remove_file_handler(rtc.fd);
            rtc_linux::switch_interrupt(rtc.fd, false);
        }

        sys::close(rtc.fd);
    }
}

/// `refrtc_poll()`.
pub fn poll(inst: &RclInstance) -> bool {
    let (polling, fd, utc) = with_rtc(inst, |rtc| (rtc.polling, rtc.fd, rtc.utc));

    if !polling {
        return false;
    }

    let (rtc_sec, now) = rtc_linux::read_time_now(fd, utc, true);
    if rtc_sec == -1 {
        return false;
    }

    // As the rtc has a resolution of 1s, only add half a second
    refrtc_add_sample(inst, &now, rtc_sec, 500000000)
}
