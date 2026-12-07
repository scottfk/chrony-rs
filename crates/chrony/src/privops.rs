//! `privops.c`: the privileged operations helper. On Linux it does only what
//! the seccomp filter of level 1 would make hard (`PRIVOPS_NAME2IPADDRESS`,
//! `PRIVOPS_RELOADDNS`): `getaddrinfo()`, whose system calls depend on the NSS
//! modules, and `res_init()`. It's a process forked before the filter is
//! loaded, answering requests over a Unix socket pair; without it, the main
//! process does them itself. Names are resolved in the resolving thread, so the
//! helper's socket is shared with it.

use std::sync::atomic::{AtomicI32, Ordering};

use crate::addressing::IpAddr;
use crate::nameserv::{self, DNS_MAX_ADDRESSES, Status};
use crate::socket::{self, AddressType, SCK_FLAG_BLOCK, SCK_FLAG_MSG_DESCRIPTOR};
use crate::sys_linux::ProcessContext;
use crate::{debug_log, log_fatal, sys, system, util};

/// `OP_NAME2IPADDRESS`.
const OP_NAME2IPADDRESS: i32 = 1028;
/// `OP_RELOADDNS`.
const OP_RELOADDNS: i32 = 1029;
/// `OP_QUIT`.
const OP_QUIT: i32 = 1099;

/// `sizeof (PrvRequest)`: the operation, padding, and the union of the requests
/// (a name of 256 bytes is the longest on Linux).
const REQUEST_SIZE: usize = 264;
/// The offset of the request's data.
const REQUEST_DATA: usize = 8;
/// `sizeof (ReqName2IPAddress)`.
const NAME_SIZE: usize = 256;

/// `sizeof (PrvResponse)`: `fatal_error`, `rc`, `res_errno`, padding, and the
/// union of the responses (16 `IPAddr`s of 20 bytes are the longest).
const RESPONSE_SIZE: usize = 336;
/// The offset of the response's data.
const RESPONSE_DATA: usize = 16;
/// `sizeof (IPAddr)`.
const IPADDR_SIZE: usize = 20;
/// `sizeof (ResFatalMsg)`.
const FATAL_MSG_SIZE: usize = 256;

static HELPER_FD: AtomicI32 = AtomicI32::new(-1);
static HELPER_PID: AtomicI32 = AtomicI32::new(0);
static SCFILTER_LEVEL: AtomicI32 = AtomicI32::new(0);

/// `have_helper()`.
fn have_helper() -> bool {
    HELPER_FD.load(Ordering::SeqCst) >= 0
}

fn i32_at(b: &[u8], o: usize) -> i32 {
    i32::from_ne_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// `res_fatal()`.
fn res_fatal(res: &mut [u8; RESPONSE_SIZE], message: &[u8]) {
    res[0..4].copy_from_slice(&1i32.to_ne_bytes());
    let n = message.len().min(FATAL_MSG_SIZE - 1);
    res[RESPONSE_DATA..RESPONSE_DATA + n].copy_from_slice(&message[..n]);
}

/// `receive_from_daemon()`: the request, unless reading failed or the input was
/// closed, or it came with a descriptor (only binding takes one, which this
/// helper doesn't do).
fn receive_from_daemon(fd: i32) -> Option<Vec<u8>> {
    let message = socket::receive_message(fd, SCK_FLAG_MSG_DESCRIPTOR)?;
    if message.length as usize != REQUEST_SIZE {
        return None;
    }

    if message.descriptor >= 0 {
        socket::close_socket(message.descriptor);
        return None;
    }

    Some(message.data)
}

/// `helper_main()`: answers requests until told to quit.
fn helper_main(fd: i32) -> ! {
    // Read error or closed input: we cannot recover, give up
    while let Some(req) = receive_from_daemon(fd) {
        let mut res = [0u8; RESPONSE_SIZE];

        match i32_at(&req, 0) {
            OP_NAME2IPADDRESS => {
                // do_name_to_ipaddress(): make sure the string is terminated
                let name = &req[REQUEST_DATA..REQUEST_DATA + NAME_SIZE - 1];
                let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];

                let (status, addresses) = nameserv::name2ipaddress(name, DNS_MAX_ADDRESSES);
                res[4..8].copy_from_slice(&(status as i32).to_ne_bytes());
                for (i, a) in addresses.iter().enumerate() {
                    let o = RESPONSE_DATA + i * IPADDR_SIZE;
                    res[o..o + 16].copy_from_slice(&a.addr);
                    res[o + 16..o + 18].copy_from_slice(&a.family.to_ne_bytes());
                    res[o + 18..o + 20].copy_from_slice(&a.pad.to_ne_bytes());
                }
            }
            OP_RELOADDNS => {
                // do_reload_dns()
                nameserv::reload();
            }
            OP_QUIT => break,
            op => res_fatal(&mut res, &crate::msg!("Unexpected operator ", op)),
        }

        // send_response()
        socket::send(fd, &res);
    }

    socket::close_socket(fd);
    sys::exit(0);
}

/// `receive_response()`.
fn receive_response() -> [u8; RESPONSE_SIZE] {
    let mut res = [0u8; RESPONSE_SIZE];

    let resp_len = socket::receive(HELPER_FD.load(Ordering::SeqCst), &mut res, 0);
    if resp_len < 0 {
        log_fatal!("Could not read from helper : ", sys::strerror(sys::errno()));
    }
    if resp_len as usize != RESPONSE_SIZE {
        log_fatal!("Invalid helper response");
    }

    if i32_at(&res, 0) != 0 {
        let m = &res[RESPONSE_DATA..RESPONSE_DATA + FATAL_MSG_SIZE];
        log_fatal!("Error in helper : ", &m[..m.iter().position(|&b| b == 0).unwrap_or(m.len())]);
    }

    debug_log!("Received response rc=", i32_at(&res, 4));

    // If the operation failed in the helper, set errno so the daemon can print a
    // log message
    let res_errno = i32_at(&res, 8);
    if res_errno != 0 {
        sys::set_errno(res_errno);
    }

    res
}

/// `send_request()`.
fn send_request(req: &[u8; REQUEST_SIZE]) {
    let mut message = socket::Message::new(AddressType::Unspec);
    message.data = req.to_vec();
    message.length = REQUEST_SIZE as i32;

    if !socket::send_message_to(HELPER_FD.load(Ordering::SeqCst), &message, 0) {
        // Don't try to send another request from exit()
        HELPER_FD.store(-1, Ordering::SeqCst);
        log_fatal!("Could not send to helper : ", sys::strerror(sys::errno()));
    }

    debug_log!("Sent request op=", i32_at(req, 0));
}

/// `submit_request()`.
fn submit_request(req: &[u8; REQUEST_SIZE]) -> [u8; RESPONSE_SIZE] {
    send_request(req);
    receive_response()
}

/// `stop_helper()`: tells the helper to exit and waits until it has.
extern "C" fn stop_helper() {
    if !have_helper() {
        return;
    }

    let mut req = [0u8; REQUEST_SIZE];
    req[0..4].copy_from_slice(&OP_QUIT.to_ne_bytes());
    send_request(&req);

    sys::waitpid(HELPER_PID.load(Ordering::SeqCst));
}

/// `PRV_Name2IPAddress()`: `DNS_Name2IPAddress()`, in the helper if it's running.
pub fn name2ipaddress(name: &[u8], max_addrs: usize) -> (Status, Vec<IpAddr>) {
    if !have_helper() {
        return nameserv::name2ipaddress(name, max_addrs);
    }

    let mut req = [0u8; REQUEST_SIZE];
    req[0..4].copy_from_slice(&OP_NAME2IPADDRESS.to_ne_bytes());
    // As snprintf() with "%s", a name ends at a NUL
    let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
    if name.len() >= NAME_SIZE {
        return (Status::Failure, vec![IpAddr::unspec(); max_addrs]);
    }
    req[REQUEST_DATA..REQUEST_DATA + name.len()].copy_from_slice(name);

    let res = submit_request(&req);

    let addresses = (0..max_addrs.min(DNS_MAX_ADDRESSES))
        .map(|i| {
            let o = RESPONSE_DATA + i * IPADDR_SIZE;
            let mut a = IpAddr::unspec();
            a.addr.copy_from_slice(&res[o..o + 16]);
            a.family = u16::from_ne_bytes([res[o + 16], res[o + 17]]);
            a.pad = u16::from_ne_bytes([res[o + 18], res[o + 19]]);
            a
        })
        .collect();

    let status = match i32_at(&res, 4) {
        0 => Status::Success,
        1 => Status::TryAgain,
        _ => Status::Failure,
    };

    (status, addresses)
}

/// `PRV_ReloadDNS()`.
pub fn reload_dns() {
    if !have_helper() {
        nameserv::reload();
        return;
    }

    let mut req = [0u8; REQUEST_SIZE];
    req[0..4].copy_from_slice(&OP_RELOADDNS.to_ne_bytes());

    let res = submit_request(&req);
    assert_eq!(i32_at(&res, 4), 0);
}

/// `PRV_Initialise()`.
pub fn initialise(level: i32) {
    HELPER_FD.store(-1, Ordering::SeqCst);
    SCFILTER_LEVEL.store(level, Ordering::SeqCst);
}

/// `PRV_StartHelper()`: must be called before privileges are dropped.
pub fn start_helper() {
    if have_helper() {
        log_fatal!("Helper already running");
    }

    let Some((sock_fd1, sock_fd2)) = socket::open_unix_socket_pair(SCK_FLAG_BLOCK) else {
        log_fatal!("Could not open socket pair");
    };

    let pid = sys::fork();
    if pid < 0 {
        log_fatal!("fork() failed : ", sys::strerror(sys::errno()));
    }

    if pid == 0 {
        // Child process
        socket::close_socket(sock_fd1);

        // Close other descriptors inherited from the parent process, except
        // stdin, stdout, and stderr
        for fd in libc::STDERR_FILENO + 1..1024 {
            if fd != sock_fd2 {
                sys::close(fd);
            }
        }

        util::reset_get_random_functions();

        // Ignore signals, the process will exit on OP_QUIT request
        util::ignore_quit_signals(true);

        let level = SCFILTER_LEVEL.load(Ordering::SeqCst);
        if level != 0 {
            system::enable_system_call_filter(level, ProcessContext::PrivopsHelper);
        }

        helper_main(sock_fd2);
    }

    // Parent process
    socket::close_socket(sock_fd2);
    HELPER_FD.store(sock_fd1, Ordering::SeqCst);
    HELPER_PID.store(pid, Ordering::SeqCst);

    // Stop the helper even when not exiting cleanly from the main function
    // SAFETY: stop_helper is an extern "C" fn taking nothing.
    unsafe { libc::atexit(stop_helper) };
}

/// `PRV_Finalise()`: graceful shutdown of the helper.
pub fn finalise() {
    if !have_helper() {
        return;
    }

    stop_helper();
    sys::close(HELPER_FD.load(Ordering::SeqCst));
    HELPER_FD.store(-1, Ordering::SeqCst);
}
