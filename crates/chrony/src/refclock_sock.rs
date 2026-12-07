//! `refclock_sock.c`: the SOCK driver, samples sent to a Unix datagram socket by
//! gpsd and other programs.

use crate::refclock::{self, DriverData, RclInstance};
use crate::util::{self, Timeval};
use crate::{debug_log, log, sched, socket, sys};
use std::rc::Rc;

/// `SOCK_MAGIC`.
const SOCK_MAGIC: u32 = 0x534f434b;

/// `sizeof (struct sock_sample)`: a timeval, the offset (double), then the pulse,
/// leap, padding and magic ints.
const SOCK_SAMPLE_SIZE: usize = 40;

/// `read_sample()`.
fn read_sample(sockfd: i32, inst: &RclInstance) {
    let mut buf = [0u8; SOCK_SAMPLE_SIZE + 16];

    let s = sys::recv(sockfd, &mut buf, 0);

    if s < 0 {
        debug_log!("Could not read SOCK sample : ", sys::strerror(sys::errno()));
        return;
    }

    if s as usize != SOCK_SAMPLE_SIZE {
        debug_log!("Unexpected length of SOCK sample : ", s, " != ", SOCK_SAMPLE_SIZE);
        return;
    }

    let int = |o: usize| i32::from_ne_bytes(buf[o..o + 4].try_into().expect("4 bytes"));
    let tv = Timeval {
        tv_sec: i64::from_ne_bytes(buf[0..8].try_into().expect("8 bytes")),
        tv_usec: i64::from_ne_bytes(buf[8..16].try_into().expect("8 bytes")),
    };
    let offset = f64::from_ne_bytes(buf[16..24].try_into().expect("8 bytes"));
    let (pulse, leap, magic) = (int(24), int(28), int(36) as u32);

    if magic != SOCK_MAGIC {
        debug_log!(
            "Unexpected magic number in SOCK sample : ",
            crate::msg::x(magic),
            " != ",
            crate::msg::x(SOCK_MAGIC)
        );
        return;
    }

    if !util::is_timeval_normal(&tv) {
        debug_log!("Invalid timestamp in SOCK sample");
        return;
    }

    let sys_ts = util::timeval_to_timespec(&tv);

    if !util::is_time_offset_sane(&sys_ts, offset) {
        return;
    }

    let ref_ts = util::add_double_to_timespec(&sys_ts, offset);

    if pulse != 0 {
        refclock::add_pulse(inst, &sys_ts, offset, 1);
    } else {
        refclock::add_sample(inst, &sys_ts, &ref_ts, leap, 1);
    }
}

/// `sock_initialise()`.
pub fn initialise(inst: &RclInstance) -> bool {
    refclock::check_driver_options(inst, &[]);

    let path = refclock::get_driver_parameter(inst);

    let sockfd = socket::open_unix_datagram_socket(None, Some(&path), 0);
    if sockfd < 0 {
        log!(Err, "Could not open socket ", &path);
        return false;
    }

    inst.borrow_mut().data = DriverData::Sock(sockfd);
    let inst = Rc::clone(inst);
    sched::add_file_handler(sockfd, sched::FILE_INPUT, Rc::new(move |fd, _| read_sample(fd, &inst)));
    true
}

/// `sock_finalise()`.
pub fn finalise(inst: &RclInstance) {
    let DriverData::Sock(sockfd) = inst.borrow().data else { unreachable!("SOCK data") };
    sched::remove_file_handler(sockfd);
    socket::remove_socket(sockfd);
    socket::close_socket(sockfd);
}
