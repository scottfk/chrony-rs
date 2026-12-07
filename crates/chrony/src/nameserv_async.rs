//! `nameserv_async.c`: a name resolved in a thread, which notifies the main thread
//! through a pipe (`USE_PTHREAD_ASYNCDNS`), with `PRV_Name2IPAddress()` (in the
//! privileged helper if it runs). With one resolving at a time, nothing else
//! needs C's lock.
//!
//! The thread is a plain pthread, as C's: `std::thread` makes system calls of its
//! own (`gettid()`) that the system call filter of level 1 (`-F 1`) doesn't allow.

use crate::addressing::{IPADDR_UNSPEC, IpAddr};
use crate::nameserv::{DNS_MAX_ADDRESSES, Status};
use crate::{log_fatal, sched, sys, util};
use std::cell::RefCell;
use std::rc::Rc;

/// `DNS_NameResolveHandler`: the status and the resolved addresses.
pub type NameResolveHandler = Box<dyn FnOnce(Status, &[IpAddr])>;

/// What the thread works on: the name, the pipe's write end, and its result.
struct Job {
    name: Vec<u8>,
    write_fd: i32,
    result: Option<(Status, Vec<IpAddr>)>,
}

/// `struct DNS_Async_Instance`.
struct Instance {
    thread: libc::pthread_t,
    /// The thread's job (from `Box::into_raw()`, the thread's until it's joined).
    job: *mut Job,
    pipe: (i32, i32),
    handler: NameResolveHandler,
}

/// `start_resolving()`: the thread.
extern "C" fn start_resolving(arg: *mut libc::c_void) -> *mut libc::c_void {
    // SAFETY: the job of name2ipaddress_async(), not touched by the main thread
    // until it joins this one.
    let job = unsafe { &mut *arg.cast::<Job>() };
    job.result = Some(crate::privops::name2ipaddress(&job.name, DNS_MAX_ADDRESSES));

    // Notify the main thread that the result is ready
    sys::write(job.write_fd, b"\0");

    std::ptr::null_mut()
}

/// `end_resolving()`.
fn end_resolving(inst: Instance) {
    // SAFETY: a thread created by name2ipaddress_async(), joined once.
    if unsafe { libc::pthread_join(inst.thread, std::ptr::null_mut()) } != 0 {
        log_fatal!("pthread_join() failed");
    }
    // SAFETY: from Box::into_raw(), and the thread has ended.
    let job = unsafe { Box::from_raw(inst.job) };
    let (status, addresses) = job.result.expect("resolving thread's result");

    sched::remove_file_handler(inst.pipe.0);
    sys::close(inst.pipe.0);
    sys::close(inst.pipe.1);

    let n = if status == Status::Success {
        addresses.iter().take(DNS_MAX_ADDRESSES).take_while(|a| a.family != IPADDR_UNSPEC).count()
    } else {
        0
    };

    (inst.handler)(status, &addresses[..n]);
}

/// `DNS_Name2IPAddressAsync()`.
pub fn name2ipaddress_async(name: &[u8], handler: NameResolveHandler) {
    let Ok(pipe) = sys::pipe() else {
        log_fatal!("pipe() failed");
    };

    util::fd_set_cloexec(pipe.0);
    util::fd_set_cloexec(pipe.1);

    let job = Box::into_raw(Box::new(Job { name: name.to_vec(), write_fd: pipe.1, result: None }));
    let mut thread: libc::pthread_t = 0;
    // SAFETY: the job stays valid until end_resolving() joins the thread.
    if unsafe { libc::pthread_create(&mut thread, std::ptr::null(), start_resolving, job.cast()) } != 0 {
        log_fatal!("pthread_create() failed");
    }

    let inst = Rc::new(RefCell::new(Some(Instance { thread, job, pipe, handler })));
    sched::add_file_handler(
        pipe.0,
        sched::FILE_INPUT,
        Rc::new(move |_fd, _event| {
            let taken = inst.borrow_mut().take();
            if let Some(inst) = taken {
                end_resolving(inst);
            }
        }),
    );
}
