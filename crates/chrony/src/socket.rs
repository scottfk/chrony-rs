//! `socket.c`: the part `chronyc` uses (connected UDP and Unix datagram sockets).
//!
//! The daemon's part (message headers, timestamping, reusable sockets) comes with
//! the daemon. chrony is built without `DEBUG`, so the `DEBUG_LOG()` messages of the
//! error paths aren't in it, and aren't here.

use crate::addressing::{IPADDR_INET4, IPADDR_INET6, IPADDR_UNSPEC, IpSockAddr};
use crate::util;
use std::cell::Cell;
use std::ffi::c_int;

pub const INVALID_SOCK_FD: i32 = -4;

pub const SCK_FLAG_BLOCK: i32 = 1;
pub const SCK_FLAG_BROADCAST: i32 = 2;
pub const SCK_FLAG_RX_DEST_ADDR: i32 = 4;
pub const SCK_FLAG_ALL_PERMISSIONS: i32 = 8;
pub const SCK_FLAG_PRIV_BIND: i32 = 16;

thread_local! {
    static IP4_ENABLED: Cell<bool> = const { Cell::new(false) };
    static IP6_ENABLED: Cell<bool> = const { Cell::new(false) };
    static SUPPORTED_SOCKET_FLAGS: Cell<c_int> = const { Cell::new(0) };
}

fn errno() -> c_int {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn get_default_inet_domain() -> c_int {
    if !IP4_ENABLED.get() && IP6_ENABLED.get() { libc::AF_INET6 } else { libc::AF_INET }
}

/// `check_socket_flag()`.
fn check_socket_flag(sock_flag: c_int, fd_flag: c_int, fs_flag: c_int) -> bool {
    // SAFETY: plain syscalls on a socket opened and closed here.
    unsafe {
        let fd = libc::socket(get_default_inet_domain(), libc::SOCK_DGRAM | sock_flag, 0);
        if fd < 0 {
            return false;
        }
        let fd_flags = libc::fcntl(fd, libc::F_GETFD);
        let fs_flags = libc::fcntl(fd, libc::F_GETFL);
        libc::close(fd);
        !(fd_flags == -1 || (fd_flags & fd_flag) != fd_flag || fs_flags == -1 || (fs_flags & fs_flag) != fs_flag)
    }
}

/// `SCK_Initialise()`.
pub fn initialise(family: u16) {
    IP4_ENABLED.set(family == IPADDR_INET4 || family == IPADDR_UNSPEC);
    IP6_ENABLED.set(family == IPADDR_INET6 || family == IPADDR_UNSPEC);
    let mut flags = 0;
    if check_socket_flag(libc::SOCK_CLOEXEC, libc::FD_CLOEXEC, 0) {
        flags |= libc::SOCK_CLOEXEC;
    }
    if check_socket_flag(libc::SOCK_NONBLOCK, 0, libc::O_NONBLOCK) {
        flags |= libc::SOCK_NONBLOCK;
    }
    SUPPORTED_SOCKET_FLAGS.set(flags);
}

/// `SCK_Finalise()`.
pub fn finalise() {}

/// `set_socket_flags()` (chronyc has no reusable sockets).
fn set_socket_flags(fd: c_int, flags: i32) -> bool {
    let supported = SUPPORTED_SOCKET_FLAGS.get();
    if supported & libc::SOCK_CLOEXEC == 0 && !util::fd_set_cloexec(fd) {
        return false;
    }
    if flags & SCK_FLAG_BLOCK == 0 && supported & libc::SOCK_NONBLOCK == 0 {
        // SAFETY: fcntl on our socket.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return false;
        }
    }
    true
}

/// `open_socket()`.
fn open_socket(domain: c_int, type_: c_int, flags: i32) -> c_int {
    let mut open_flags = SUPPORTED_SOCKET_FLAGS.get();
    if flags & SCK_FLAG_BLOCK != 0 {
        open_flags &= !libc::SOCK_NONBLOCK;
    }
    // SAFETY: socket() takes no pointers.
    let fd = unsafe { libc::socket(domain, type_ | open_flags, 0) };
    if fd < 0 {
        return INVALID_SOCK_FD;
    }
    if !set_socket_flags(fd, flags) {
        // SAFETY: our fd.
        unsafe { libc::close(fd) };
        return INVALID_SOCK_FD;
    }
    fd
}

fn set_int_option(fd: c_int, level: c_int, name: c_int, value: c_int) -> bool {
    // SAFETY: the option value is an int that outlives the call.
    unsafe {
        libc::setsockopt(fd, level, name, (&value as *const c_int).cast(), size_of::<c_int>() as libc::socklen_t) >= 0
    }
}

/// `SCK_IPSockAddrToSockaddr()`: the address and its length (0 for none).
pub fn ip_sock_addr_to_sockaddr(sa: &IpSockAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: all zeros is a valid sockaddr_storage.
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match sa.ip_addr.family {
        IPADDR_INET4 => {
            // SAFETY: sockaddr_storage is big enough and aligned for any sockaddr.
            let sin = unsafe { &mut *(&mut ss as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_addr.s_addr = sa.ip_addr.in4().to_be();
            sin.sin_port = sa.port.to_be();
            size_of::<libc::sockaddr_in>()
        }
        IPADDR_INET6 => {
            // SAFETY: as above.
            let sin6 = unsafe { &mut *(&mut ss as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_addr.s6_addr = sa.ip_addr.in6();
            sin6.sin6_port = sa.port.to_be();
            size_of::<libc::sockaddr_in6>()
        }
        _ => 0,
    };
    (ss, len as libc::socklen_t)
}

/// `open_ip_socket()`, for a connected socket with no local address or interface.
fn open_ip_socket(remote: &IpSockAddr, type_: c_int, flags: i32) -> c_int {
    let family = remote.ip_addr.family;
    let domain = match family {
        IPADDR_INET4 if IP4_ENABLED.get() => libc::AF_INET,
        IPADDR_INET6 if IP6_ENABLED.get() => libc::AF_INET6,
        _ => return INVALID_SOCK_FD,
    };
    let fd = open_socket(domain, type_, flags);
    if fd < 0 {
        return INVALID_SOCK_FD;
    }
    // set_socket_options(): its failure is ignored.
    if flags & SCK_FLAG_BROADCAST != 0 {
        set_int_option(fd, libc::SOL_SOCKET, libc::SO_BROADCAST, 1);
    }
    // set_ip_options()
    let ok = (family != IPADDR_INET6 || set_int_option(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)) && {
        if flags & SCK_FLAG_RX_DEST_ADDR != 0 {
            if family == IPADDR_INET4 {
                set_int_option(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1);
            } else {
                set_int_option(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1);
            }
        }
        // connect_ip_address()
        let (ss, len) = ip_sock_addr_to_sockaddr(remote);
        len != 0 && {
            // SAFETY: ss holds a sockaddr of len bytes.
            let r = unsafe { libc::connect(fd, (&ss as *const libc::sockaddr_storage).cast(), len) };
            r >= 0 || errno() == libc::EINPROGRESS
        }
    };
    if !ok {
        close_socket(fd);
        return INVALID_SOCK_FD;
    }
    fd
}

/// `SCK_OpenUdpSocket()`, with a remote address only, as chronyc opens them.
pub fn open_udp_socket(remote: &IpSockAddr, flags: i32) -> c_int {
    open_ip_socket(remote, libc::SOCK_DGRAM, flags)
}

/// `set_unix_sockaddr()`.
fn set_unix_sockaddr(addr: &[u8]) -> Option<(libc::sockaddr_un, libc::socklen_t)> {
    // SAFETY: all zeros is a valid sockaddr_un.
    let mut sa: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if addr.len() + 1 > sa.sun_path.len() {
        return None;
    }
    sa.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (d, &s) in sa.sun_path.iter_mut().zip(addr) {
        *d = s as libc::c_char;
    }
    Some((sa, (std::mem::offset_of!(libc::sockaddr_un, sun_path) + addr.len() + 1) as libc::socklen_t))
}

fn cpath(p: &[u8]) -> std::ffi::CString {
    std::ffi::CString::new(p.split(|&c| c == 0).next().unwrap_or(&[])).unwrap()
}

/// `SCK_OpenUnixDatagramSocket()`.
pub fn open_unix_datagram_socket(remote: Option<&[u8]>, local: Option<&[u8]>, flags: i32) -> c_int {
    let fd = open_socket(libc::AF_UNIX, libc::SOCK_DGRAM, flags);
    if fd < 0 {
        return INVALID_SOCK_FD;
    }
    if flags & SCK_FLAG_BROADCAST != 0 {
        set_int_option(fd, libc::SOL_SOCKET, libc::SO_BROADCAST, 1);
    }
    let bind_ok = match local {
        None => true,
        Some(l) => match set_unix_sockaddr(l) {
            None => false,
            Some((sa, len)) => {
                let c = cpath(l);
                // SAFETY: c is a C string; sa is a sockaddr_un of len bytes.
                unsafe {
                    libc::unlink(c.as_ptr());
                    libc::bind(fd, (&sa as *const libc::sockaddr_un).cast(), len) >= 0
                }
            }
        },
    };
    let ok = bind_ok
        && match remote {
            None => true,
            Some(r) => match set_unix_sockaddr(r) {
                None => false,
                // SAFETY: sa is a sockaddr_un of len bytes.
                Some((sa, len)) => unsafe { libc::connect(fd, (&sa as *const libc::sockaddr_un).cast(), len) >= 0 },
            },
        };
    if !ok {
        remove_socket(fd);
        close_socket(fd);
        return INVALID_SOCK_FD;
    }
    fd
}

/// `SCK_Receive()`.
pub fn receive(fd: c_int, buf: &mut [u8]) -> isize {
    // SAFETY: buf is writable for its length.
    unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) }
}

/// `SCK_Send()`.
pub fn send(fd: c_int, buf: &[u8]) -> isize {
    // SAFETY: buf is readable for its length.
    unsafe { libc::send(fd, buf.as_ptr().cast(), buf.len(), 0) }
}

/// `SCK_RemoveSocket()`: remove a bound Unix socket's file.
pub fn remove_socket(fd: c_int) -> bool {
    // SAFETY: all zeros is a valid sockaddr_un.
    let mut sa: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::sockaddr_un>() as libc::socklen_t;
    // SAFETY: sa is writable for len bytes.
    if unsafe { libc::getsockname(fd, (&mut sa as *mut libc::sockaddr_un).cast(), &mut len) } < 0 {
        return false;
    }
    // union sockaddr_all is as big as sockaddr_un.
    if len as usize > size_of::<libc::sockaddr_un>()
        || len as usize <= size_of::<libc::sa_family_t>()
        || sa.sun_family != libc::AF_UNIX as libc::sa_family_t
    {
        return false;
    }
    // SAFETY: getsockname() returned a NUL-terminated path (the buffer is zeroed and
    // its length leaves room after the path's NUL as bound).
    unsafe { libc::unlink(sa.sun_path.as_ptr()) >= 0 }
}

/// `SCK_CloseSocket()`.
pub fn close_socket(fd: c_int) {
    // SAFETY: closing a descriptor we own.
    unsafe { libc::close(fd) };
}
