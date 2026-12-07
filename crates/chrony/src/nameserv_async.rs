//! `nameserv_async.c`: a name resolved in a thread, which notifies the main thread
//! through a pipe (`USE_PTHREAD_ASYNCDNS`). Without a privileged helper,
//! `PRV_Name2IPAddress()` is `DNS_Name2IPAddress()`, and with one resolving at a
//! time, nothing else needs C's lock.

use crate::addressing::{IPADDR_UNSPEC, IpAddr};
use crate::nameserv::{self, DNS_MAX_ADDRESSES, Status};
use crate::{log_fatal, sched, sys, util};
use std::cell::RefCell;
use std::rc::Rc;
use std::thread::JoinHandle;

/// `DNS_NameResolveHandler`: the status and the resolved addresses.
pub type NameResolveHandler = Box<dyn FnOnce(Status, &[IpAddr])>;

/// `struct DNS_Async_Instance`.
struct Instance {
    thread: JoinHandle<(Status, Vec<IpAddr>)>,
    pipe: (i32, i32),
    handler: NameResolveHandler,
}

/// `end_resolving()`.
fn end_resolving(inst: Instance) {
    let Ok((status, addresses)) = inst.thread.join() else {
        log_fatal!("pthread_join() failed");
    };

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

    let name = name.to_vec();
    let write_fd = pipe.1;
    let Ok(thread) = std::thread::Builder::new().spawn(move || {
        let result = nameserv::name2ipaddress(&name, DNS_MAX_ADDRESSES);

        // Notify the main thread that the result is ready
        sys::write(write_fd, b"\0");

        result
    }) else {
        log_fatal!("pthread_create() failed");
    };

    let inst = Rc::new(RefCell::new(Some(Instance { thread, pipe, handler })));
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
