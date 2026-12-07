//! `sys.c` and `sys_posix.c`: the choice of the clock driver (Linux's, or the null
//! driver of `-x`), dropping root, the scheduler priority and memory locking.

use crate::sys_linux::{self, ProcessContext};
use crate::{debug_log, log, log_fatal, sys, sys_null};
use std::cell::Cell;

thread_local! {
    static NULL_DRIVER: Cell<bool> = const { Cell::new(false) };
}

/// `SYS_Initialise()`.
pub fn initialise(clock_control: bool) {
    NULL_DRIVER.set(!clock_control);
    if !clock_control {
        sys_null::initialise();
        return;
    }
    sys_linux::initialise();
}

/// `SYS_Finalise()`.
pub fn finalise() {
    if NULL_DRIVER.get() {
        sys_null::finalise();
        return;
    }
    sys_linux::finalise();
}

/// `SYS_DropRoot()`.
pub fn drop_root(uid: libc::uid_t, gid: libc::gid_t, context: ProcessContext) {
    sys_linux::drop_root(uid, gid, context, !NULL_DRIVER.get());
}

/// `SYS_EnableSystemCallFilter()`.
pub fn enable_system_call_filter(_level: i32, _context: ProcessContext) {
    // Not ported yet (phase 5)
    log_fatal!("system call filter not supported");
}

/// `SYS_SetScheduler()` (`SYS_Posix_SetScheduler()`): SCHED_FIFO with the priority.
pub fn set_scheduler(priority: i32) {
    if !(1..=99).contains(&priority) {
        log_fatal!("Bad scheduler priority: ", priority);
    }
    match sys::set_fifo_scheduler(priority) {
        Ok(p) => debug_log!("Enabled SCHED_FIFO with priority ", p),
        Err(()) => log!(Err, "pthread_setschedparam() failed"),
    }
}

/// `SYS_LockMemory()` (`SYS_Posix_MemLockAll()`).
pub fn lock_memory() {
    if !sys::setrlimit_memlock_infinity() {
        log!(Err, "setrlimit() failed");
        return;
    }
    if !sys::mlockall() {
        log!(Err, "mlockall() failed");
    } else {
        debug_log!("Successfully locked into RAM");
    }
}
