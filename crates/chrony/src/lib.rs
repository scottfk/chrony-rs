//! chrony-rs: chrony 4.9's `chronyd` and `chronyc`, ported to Rust.
//!
//! The modules follow upstream's files of the same names (`conf` is `conf.c`, and so
//! on); [`sys`] holds every call into C. The programs are in `src/bin/`.

/// The program's entry point, as C's: `main()` is called by glibc directly, without
/// the Rust runtime's start-up, which would set SIGPIPE to ignored (inherited by the
/// processes chronyd runs, such as the mail program) and reopen closed standard
/// descriptors on `/dev/null`; C does neither. Use with
/// `#![cfg_attr(not(test), no_main)]`: `chrony::c_main!(main);`, where `main` takes
/// [`sys::Args`] and returns the exit status.
#[macro_export]
macro_rules! c_main {
    ($f:path) => {
        #[cfg(not(test))]
        #[unsafe(export_name = "main")]
        extern "C" fn c_main(argc: core::ffi::c_int, argv: *mut *mut core::ffi::c_char) -> core::ffi::c_int {
            $f($crate::sys::Args { argc, argv })
        }
    };
}

pub mod addressing;
pub mod addrfilt;
pub mod candm;
pub mod cconv;
pub mod clientlog;
pub mod cmac;
pub mod cmdmon;
pub mod cmdparse;
pub mod conf;
pub mod getdate;
pub mod hash;
pub mod hwclock;
pub mod keys;
pub mod leapdb;
pub mod local;
pub mod logging;
pub mod manual;
pub mod msg;
pub mod nameserv;
pub mod nameserv_async;
pub mod ntp;
pub mod ntp_auth;
pub mod ntp_core;
pub mod ntp_ext;
pub mod ntp_io;
pub mod ntp_io_linux;
pub mod ntp_sources;
pub mod nts_ke;
pub mod nts_ke_client;
pub mod nts_ke_server;
pub mod nts_ke_session;
pub mod nts_ntp_auth;
pub mod nts_ntp_client;
pub mod nts_ntp_server;
pub mod pktlength;
pub mod privops;
pub mod quantiles;
pub mod refclock;
pub mod refclock_phc;
pub mod refclock_rtc;
pub mod refclock_shm;
pub mod refclock_sock;
pub mod reference;
pub mod regress;
pub mod rtc;
pub mod rtc_linux;
pub mod samplefilt;
pub mod sched;
pub mod siv;
pub mod smooth;
pub mod socket;
pub mod sources;
pub mod sourcestats;
pub mod srcparams;
pub mod sys;
pub mod sys_generic;
pub mod sys_linux;
pub mod sys_null;
pub mod sys_timex;
pub mod system;
pub mod tempcomp;
pub mod tls;
pub mod util;
