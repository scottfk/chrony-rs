//! `socket.c`: sockets for the daemon and `chronyc`: opening IP and Unix sockets
//! (with sockets passed by systemd reused), and messages with their addresses and
//! timestamps carried in control messages.
//!
//! chrony is built without `DEBUG`, so `log_message()` and the `DEBUG_LOG()`
//! messages of the error paths print nothing; they're kept where their arguments
//! have no side effects.

use crate::addressing::{IPADDR_INET4, IPADDR_INET6, IPADDR_UNSPEC, IpAddr, IpSockAddr};
use crate::util::{self, Timespec, Timeval};
use crate::{debug_log, log, log_fatal, sys};
use libc::{c_int, c_void, cmsghdr, msghdr, socklen_t};
use std::cell::RefCell;

pub const INVALID_SOCK_FD: i32 = -4;

/// `INVALID_IF_INDEX`.
pub const INVALID_IF_INDEX: i32 = -1;

pub const SCK_FLAG_BLOCK: i32 = 1;
pub const SCK_FLAG_BROADCAST: i32 = 2;
pub const SCK_FLAG_RX_DEST_ADDR: i32 = 4;
pub const SCK_FLAG_PRIV_BIND: i32 = 8;

pub const SCK_FLAG_MSG_ERRQUEUE: i32 = 1;
pub const SCK_FLAG_MSG_DESCRIPTOR: i32 = 2;

/// `SCK_AddressType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AddressType {
    #[default]
    Unspec,
    Ip,
    Unix,
}

/// A message's timestamps (`SCK_Message.timestamp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageTimestamp {
    pub kernel: Timespec,
    pub hw: Timespec,
    pub if_index: i32,
    pub l2_length: i32,
    pub tx_flags: i32,
    pub tx_id: u32,
}

/// `SCK_Message`: received messages carry a copy of their data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub data: Vec<u8>,
    pub length: i32,
    pub addr_type: AddressType,
    pub if_index: i32,
    /// `remote_addr.ip`.
    pub remote_ip: IpSockAddr,
    /// `remote_addr.path`.
    pub remote_path: Option<Vec<u8>>,
    /// `local_addr.ip`.
    pub local_ip: IpAddr,
    pub timestamp: MessageTimestamp,
    pub descriptor: i32,
}

impl Message {
    /// `SCK_InitMessage()`.
    pub fn new(addr_type: AddressType) -> Message {
        let mut m = Message {
            data: Vec::new(),
            length: 0,
            addr_type: AddressType::Unspec,
            if_index: INVALID_IF_INDEX,
            remote_ip: IpSockAddr::default(),
            remote_path: None,
            local_ip: IpAddr::unspec(),
            timestamp: MessageTimestamp {
                kernel: Timespec::default(),
                hw: Timespec::default(),
                if_index: INVALID_IF_INDEX,
                l2_length: 0,
                tx_flags: 0,
                tx_id: 0,
            },
            descriptor: INVALID_SOCK_FD,
        };
        init_message_addresses(&mut m, addr_type);
        init_message_nonaddress(&mut m);
        m
    }
}

/// `MAX_RECV_MESSAGES`.
const MAX_RECV_MESSAGES: usize = 16;

/// `sizeof (msg_buf)` in `struct Message`: 64 bytes of room for headers in error
/// queue messages and the largest message (PTP_NtpMessage, 1196 bytes).
const MSG_BUF_SIZE: usize = 1260;

/// `CMSG_BUF_SIZE`.
const CMSG_BUF_SIZE: usize = 256;

/// `sizeof (union sockaddr_all)`.
const SOCKADDR_ALL_SIZE: usize = 112;

/// `union sockaddr_all`.
#[repr(C)]
#[derive(Clone, Copy)]
union SockaddrAll {
    in4: libc::sockaddr_in,
    in6: libc::sockaddr_in6,
    un: libc::sockaddr_un,
    sa: libc::sockaddr,
}

/// `struct Message` (socket.c's receive buffer).
#[repr(C)]
struct RecvBuffer {
    name: SockaddrAll,
    iov: libc::iovec,
    msg_buf: [u8; MSG_BUF_SIZE],
    cmsg_buf: [cmsghdr; CMSG_BUF_SIZE / size_of::<cmsghdr>()],
}

struct State {
    initialised: bool,
    first_reusable_fd: i32,
    reusable_fds: i32,
    ip4_enabled: bool,
    ip6_enabled: bool,
    supported_socket_flags: c_int,
    recv_messages: Vec<RecvBuffer>,
    recv_headers: Vec<libc::mmsghdr>,
    received_messages: usize,
    priv_bind_function: Option<fn(c_int, &[u8]) -> c_int>,
}

thread_local! {
    static STATE: RefCell<State> = const {
        RefCell::new(State {
            initialised: false,
            first_reusable_fd: 0,
            reusable_fds: 0,
            ip4_enabled: false,
            ip6_enabled: false,
            supported_socket_flags: 0,
            recv_messages: Vec::new(),
            recv_headers: Vec::new(),
            received_messages: 0,
            priv_bind_function: None,
        })
    };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// `prepare_buffers()`: point the first `n` headers at their buffers.
fn prepare_buffers(s: &mut State, n: usize) {
    for i in 0..n {
        let msg = &mut s.recv_messages[i];
        msg.iov.iov_base = msg.msg_buf.as_mut_ptr().cast();
        msg.iov.iov_len = MSG_BUF_SIZE;
        let hdr = &mut s.recv_headers[i];
        hdr.msg_hdr.msg_name = (&mut msg.name as *mut SockaddrAll).cast();
        hdr.msg_hdr.msg_namelen = SOCKADDR_ALL_SIZE as socklen_t;
        hdr.msg_hdr.msg_iov = &mut msg.iov;
        hdr.msg_hdr.msg_iovlen = 1;
        hdr.msg_hdr.msg_control = msg.cmsg_buf.as_mut_ptr().cast();
        hdr.msg_hdr.msg_controllen = CMSG_BUF_SIZE;
        hdr.msg_hdr.msg_flags = 0;
        hdr.msg_len = 0;
    }
}

/// `domain_to_string()`.
fn domain_to_string(domain: c_int) -> &'static str {
    match domain {
        libc::AF_INET => "IPv4",
        libc::AF_INET6 => "IPv6",
        libc::AF_UNIX => "Unix",
        libc::AF_UNSPEC => "UNSPEC",
        _ => "?",
    }
}

fn getsockopt_int(fd: c_int, level: c_int, name: c_int) -> Option<(c_int, socklen_t)> {
    let mut v: c_int = 0;
    let mut l = size_of::<c_int>() as socklen_t;
    // SAFETY: v is an int of l bytes.
    if unsafe { libc::getsockopt(fd, level, name, (&mut v as *mut c_int).cast(), &mut l) } < 0 {
        return None;
    }
    Some((v, l))
}

fn getsockname_all(fd: c_int) -> Option<(SockaddrAll, socklen_t)> {
    // SAFETY: all zeros is a valid sockaddr union.
    let mut sa: SockaddrAll = unsafe { std::mem::zeroed() };
    let mut l = SOCKADDR_ALL_SIZE as socklen_t;
    // SAFETY: sa is writable for l bytes.
    if unsafe { libc::getsockname(fd, (&mut sa as *mut SockaddrAll).cast(), &mut l) } < 0 {
        return None;
    }
    Some((sa, l))
}

/// `get_reusable_socket()`: a socket passed by systemd matching the type and
/// address.
fn get_reusable_socket(type_: c_int, spec: Option<&IpSockAddr>) -> c_int {
    // Abort early if not an IPv4/IPv6 server socket
    let Some(spec) = spec else {
        return INVALID_SOCK_FD;
    };
    if spec.ip_addr.family == IPADDR_UNSPEC || spec.port == 0 {
        return INVALID_SOCK_FD;
    }

    let (first, n) = st(|s| (s.first_reusable_fd, s.reusable_fds));
    for sock_fd in first..first + n {
        // Check that types match
        match getsockopt_int(sock_fd, libc::SOL_SOCKET, libc::SO_TYPE) {
            Some((opt, l)) if l as usize == size_of::<c_int>() && opt == type_ => {}
            _ => continue,
        }

        // Get sockaddr for reusable socket
        let Some((sa, l)) = getsockname_all(sock_fd) else {
            continue;
        };
        if (l as usize) < size_of::<libc::sa_family_t>() {
            continue;
        }
        let ip_sa = sockaddr_to_ip_sock_addr(&sa, l as i32);

        // Check that reusable socket matches specification
        if ip_sa.port != spec.port || util::compare_ips(&ip_sa.ip_addr, &spec.ip_addr, None) != 0 {
            continue;
        }

        // Check that STREAM socket is listening
        if type_ == libc::SOCK_STREAM {
            match getsockopt_int(sock_fd, libc::SOL_SOCKET, libc::SO_ACCEPTCONN) {
                Some((opt, l)) if l as usize == size_of::<c_int>() && opt != 0 => {}
                _ => continue,
            }
        }

        if spec.ip_addr.family == IPADDR_INET6
            && get_int_option(sock_fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY) != Some(1)
        {
            log!(Warn, "Reusable IPv6 socket missing IPV6_V6ONLY option");
        }

        return sock_fd;
    }

    INVALID_SOCK_FD
}

/// `get_default_inet_domain()`.
fn get_default_inet_domain() -> c_int {
    if st(|s| !s.ip4_enabled && s.ip6_enabled) { libc::AF_INET6 } else { libc::AF_INET }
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

/// `set_socket_nonblock()`.
fn set_socket_nonblock(sock_fd: c_int) -> bool {
    // SAFETY: fcntl takes no pointers here.
    if unsafe { libc::fcntl(sock_fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        debug_log!("Could not set O_NONBLOCK : ", sys::strerror(sys::errno()));
        return false;
    }
    true
}

/// `get_open_flags()`.
fn get_open_flags(flags: i32) -> c_int {
    let mut r = st(|s| s.supported_socket_flags);
    if flags & SCK_FLAG_BLOCK != 0 {
        r &= !libc::SOCK_NONBLOCK;
    }
    r
}

/// `set_socket_flags()`.
fn set_socket_flags(sock_fd: c_int, flags: i32) -> bool {
    let supported = st(|s| s.supported_socket_flags);

    // Close the socket automatically on exec
    if !is_reusable(sock_fd) && supported & libc::SOCK_CLOEXEC == 0 && !util::fd_set_cloexec(sock_fd) {
        return false;
    }

    // Enable non-blocking mode
    if flags & SCK_FLAG_BLOCK == 0
        && (is_reusable(sock_fd) || supported & libc::SOCK_NONBLOCK == 0)
        && !set_socket_nonblock(sock_fd)
    {
        return false;
    }

    true
}

/// `open_socket()`.
fn open_socket(domain: c_int, type_: c_int, flags: i32) -> c_int {
    // SAFETY: socket() takes no pointers.
    let sock_fd = unsafe { libc::socket(domain, type_ | get_open_flags(flags), 0) };
    if sock_fd < 0 {
        debug_log!("Could not open ", domain_to_string(domain), " socket : ", sys::strerror(sys::errno()));
        return INVALID_SOCK_FD;
    }

    if !set_socket_flags(sock_fd, flags) {
        sys::close(sock_fd);
        return INVALID_SOCK_FD;
    }

    sock_fd
}

/// `open_socket_pair()`.
fn open_socket_pair(domain: c_int, type_: c_int, flags: i32) -> Option<(c_int, c_int)> {
    let mut fds = [0 as c_int; 2];
    // SAFETY: fds has room for two descriptors.
    if unsafe { libc::socketpair(domain, type_ | get_open_flags(flags), 0, fds.as_mut_ptr()) } < 0 {
        debug_log!("Could not open ", domain_to_string(domain), " socket : ", sys::strerror(sys::errno()));
        return None;
    }

    if !set_socket_flags(fds[0], flags) || !set_socket_flags(fds[1], flags) {
        sys::close(fds[0]);
        sys::close(fds[1]);
        return None;
    }

    Some((fds[0], fds[1]))
}

/// `get_ip_socket()`.
fn get_ip_socket(domain: c_int, type_: c_int, flags: i32, ip_sa: Option<&IpSockAddr>) -> c_int {
    // Check if there is a matching reusable socket
    let mut sock_fd = get_reusable_socket(type_, ip_sa);

    if sock_fd < 0 {
        sock_fd = open_socket(domain, type_, flags);

        // Unexpected, but make sure the new socket is not in the reusable range
        if is_reusable(sock_fd) {
            log_fatal!("Could not open ", domain_to_string(domain), " socket : file descriptor in reusable range");
        }
    } else {
        // Set socket flags on reusable socket
        if !set_socket_flags(sock_fd, flags) {
            return INVALID_SOCK_FD;
        }
    }

    sock_fd
}

/// `set_socket_options()`.
fn set_socket_options(sock_fd: c_int, flags: i32) -> bool {
    // Make the socket capable of sending broadcast packets if requested
    if flags & SCK_FLAG_BROADCAST != 0 {
        set_int_option(sock_fd, libc::SOL_SOCKET, libc::SO_BROADCAST, 1);
    }
    true
}

/// `set_ip_options()`.
fn set_ip_options(sock_fd: c_int, family: u16, flags: i32) -> bool {
    // Receive only IPv6 packets on an IPv6 socket, but do not attempt to set this
    // option on pre-initialised reuseable sockets
    if family == IPADDR_INET6
        && !is_reusable(sock_fd)
        && !set_int_option(sock_fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)
    {
        return false;
    }

    // Provide destination address of received packets if requested
    if flags & SCK_FLAG_RX_DEST_ADDR != 0 {
        if family == IPADDR_INET4 {
            set_int_option(sock_fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1);
        } else if family == IPADDR_INET6 {
            set_int_option(sock_fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1);
        }
    }

    true
}

/// `is_any_address()`.
fn is_any_address(addr: &IpAddr) -> bool {
    let any_addr = get_any_local_ip_address(addr.family);
    util::compare_ips(&any_addr, addr, None) == 0
}

/// `bind_device()`.
fn bind_device(sock_fd: c_int, iface: &[u8]) -> bool {
    let c = sys::cstring(iface);
    let len = c.as_bytes_with_nul().len();
    // SAFETY: c is valid for len bytes.
    if unsafe {
        libc::setsockopt(sock_fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, c.as_ptr().cast(), len as socklen_t)
    } < 0
    {
        debug_log!("Could not bind socket to ", iface, " : ", sys::strerror(sys::errno()));
        return false;
    }
    true
}

/// `bind_ip_address()`.
fn bind_ip_address(sock_fd: c_int, addr: &IpSockAddr, flags: i32) -> bool {
    // Make the socket capable of re-using an old address if binding to a specific
    // port
    if addr.port > 0 {
        set_int_option(sock_fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
    }

    // Allow multiple instances to bind to the same port in order to enable load
    // balancing
    if addr.port > 0 {
        set_int_option(sock_fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1);
    }

    // Allow binding to an address that doesn't exist yet
    set_int_option(sock_fd, libc::IPPROTO_IP, libc::IP_FREEBIND, 1);

    // Do not attempt to bind pre-initialised reusable socket
    if is_reusable(sock_fd) {
        return true;
    }

    let (saddr, saddr_len) = ip_sock_addr_to_sockaddr(addr);
    if saddr_len == 0 {
        return false;
    }

    let s = match st(|s| s.priv_bind_function) {
        Some(f) if flags & SCK_FLAG_PRIV_BIND != 0 => {
            // SAFETY: saddr holds saddr_len bytes.
            let bytes = unsafe {
                std::slice::from_raw_parts((&saddr as *const libc::sockaddr_storage).cast::<u8>(), saddr_len as usize)
            };
            f(sock_fd, bytes)
        }
        // SAFETY: saddr holds a sockaddr of saddr_len bytes.
        _ => unsafe { libc::bind(sock_fd, (&saddr as *const libc::sockaddr_storage).cast(), saddr_len) },
    };

    if s < 0 {
        debug_log!("Could not bind socket to ", util::ip_sock_addr_to_string(addr), " : ", sys::strerror(sys::errno()));
        return false;
    }

    true
}

/// `connect_ip_address()`.
fn connect_ip_address(sock_fd: c_int, addr: &IpSockAddr) -> bool {
    let (saddr, saddr_len) = ip_sock_addr_to_sockaddr(addr);
    if saddr_len == 0 {
        return false;
    }

    // SAFETY: saddr holds a sockaddr of saddr_len bytes.
    if unsafe { libc::connect(sock_fd, (&saddr as *const libc::sockaddr_storage).cast(), saddr_len) } < 0
        && sys::errno() != libc::EINPROGRESS
    {
        debug_log!(
            "Could not connect socket to ",
            util::ip_sock_addr_to_string(addr),
            " : ",
            sys::strerror(sys::errno())
        );
        return false;
    }

    true
}

/// `open_ip_socket()`.
fn open_ip_socket(
    remote_addr: Option<&IpSockAddr>,
    local_addr: Option<&IpSockAddr>,
    iface: Option<&[u8]>,
    type_: c_int,
    flags: i32,
) -> c_int {
    let (ip4_enabled, ip6_enabled) = st(|s| (s.ip4_enabled, s.ip6_enabled));
    let family = if let Some(l) = local_addr {
        l.ip_addr.family
    } else if let Some(r) = remote_addr {
        r.ip_addr.family
    } else if !ip4_enabled && ip6_enabled {
        IPADDR_INET6
    } else {
        IPADDR_INET4
    };

    let domain = match family {
        IPADDR_INET4 => {
            if !ip4_enabled {
                return INVALID_SOCK_FD;
            }
            libc::AF_INET
        }
        IPADDR_INET6 => {
            if !ip6_enabled {
                return INVALID_SOCK_FD;
            }
            libc::AF_INET6
        }
        _ => {
            debug_log!("Unspecified family");
            return INVALID_SOCK_FD;
        }
    };

    let sock_fd = get_ip_socket(domain, type_, flags, local_addr);
    if sock_fd < 0 {
        return INVALID_SOCK_FD;
    }

    let ok = set_socket_options(sock_fd, flags)
        && set_ip_options(sock_fd, family, flags)
        && iface.is_none_or(|i| bind_device(sock_fd, i))
        // Bind the socket if a non-any local address/port was specified
        && !local_addr.is_some_and(|l| {
            l.ip_addr.family != IPADDR_UNSPEC
                && (l.port != 0 || !is_any_address(&l.ip_addr))
                && !bind_ip_address(sock_fd, l, flags)
        })
        // Connect the socket if a remote address was specified
        && !remote_addr.is_some_and(|r| r.ip_addr.family != IPADDR_UNSPEC && !connect_ip_address(sock_fd, r));

    if !ok {
        close_socket(sock_fd);
        return INVALID_SOCK_FD;
    }

    sock_fd
}

/// `set_unix_sockaddr()`.
fn set_unix_sockaddr(addr: &[u8]) -> Option<(SockaddrAll, socklen_t)> {
    // SAFETY: all zeros is a valid sockaddr union.
    let mut sa: SockaddrAll = unsafe { std::mem::zeroed() };
    // SAFETY: the un member of a zeroed union.
    let un = unsafe { &mut sa.un };
    let len = addr.iter().position(|&c| c == 0).unwrap_or(addr.len());
    if len + 1 > un.sun_path.len() {
        debug_log!("Unix socket path ", addr, " too long");
        return None;
    }
    un.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (d, &s) in un.sun_path.iter_mut().zip(&addr[..len]) {
        *d = s as libc::c_char;
    }
    Some((sa, (std::mem::offset_of!(libc::sockaddr_un, sun_path) + len + 1) as socklen_t))
}

/// `bind_unix_address()`.
fn bind_unix_address(sock_fd: c_int, addr: &[u8]) -> bool {
    let Some((saddr, saddr_len)) = set_unix_sockaddr(addr) else {
        return false;
    };

    if sys::unlink(addr).is_err() {
        debug_log!("Could not remove ", addr, " : ", sys::strerror(sys::errno()));
    }

    // SAFETY: saddr holds a sockaddr_un of saddr_len bytes.
    if unsafe { libc::bind(sock_fd, (&saddr as *const SockaddrAll).cast(), saddr_len) } < 0 {
        debug_log!("Could not bind Unix socket to ", addr, " : ", sys::strerror(sys::errno()));
        return false;
    }

    true
}

/// `connect_unix_address()`.
fn connect_unix_address(sock_fd: c_int, addr: &[u8]) -> bool {
    let Some((saddr, saddr_len)) = set_unix_sockaddr(addr) else {
        return false;
    };

    // SAFETY: saddr holds a sockaddr_un of saddr_len bytes.
    if unsafe { libc::connect(sock_fd, (&saddr as *const SockaddrAll).cast(), saddr_len) } < 0 {
        debug_log!("Could not connect Unix socket to ", addr, " : ", sys::strerror(sys::errno()));
        return false;
    }

    true
}

/// `open_unix_socket()`.
fn open_unix_socket(remote_addr: Option<&[u8]>, local_addr: Option<&[u8]>, type_: c_int, flags: i32) -> c_int {
    let sock_fd = open_socket(libc::AF_UNIX, type_, flags);
    if sock_fd < 0 {
        return INVALID_SOCK_FD;
    }

    let ok = set_socket_options(sock_fd, flags)
        // Bind the socket if a local address was specified
        && local_addr.is_none_or(|l| bind_unix_address(sock_fd, l))
        // Connect the socket if a remote address was specified
        && remote_addr.is_none_or(|r| connect_unix_address(sock_fd, r));

    if !ok {
        remove_socket(sock_fd);
        close_socket(sock_fd);
        return INVALID_SOCK_FD;
    }

    sock_fd
}

/// `get_recv_flags()`.
fn get_recv_flags(flags: i32) -> c_int {
    let mut recv_flags = 0;
    if flags & SCK_FLAG_MSG_ERRQUEUE != 0 {
        recv_flags |= libc::MSG_ERRQUEUE;
    }
    recv_flags
}

/// `handle_recv_error()`.
fn handle_recv_error(sock_fd: c_int, flags: i32) {
    // If reading from the error queue failed, the select() exception should be for
    // a socket error. Clear the error to avoid a busy loop.
    if flags & SCK_FLAG_MSG_ERRQUEUE != 0
        && let Some(error) = get_int_option(sock_fd, libc::SOL_SOCKET, libc::SO_ERROR)
    {
        sys::set_errno(error);
    }

    debug_log!("Could not receive message fd=", sock_fd, " : ", sys::strerror(sys::errno()));
}

/// `init_message_addresses()`.
fn init_message_addresses(message: &mut Message, addr_type: AddressType) {
    message.addr_type = addr_type;

    match addr_type {
        AddressType::Unspec => {}
        AddressType::Ip => {
            message.remote_ip.ip_addr.family = IPADDR_UNSPEC;
            message.remote_ip.port = 0;
            message.local_ip.family = IPADDR_UNSPEC;
        }
        AddressType::Unix => message.remote_path = None,
    }
}

/// `init_message_nonaddress()`.
fn init_message_nonaddress(message: &mut Message) {
    message.data = Vec::new();
    message.length = 0;
    message.if_index = INVALID_IF_INDEX;

    util::zero_timespec(&mut message.timestamp.kernel);
    util::zero_timespec(&mut message.timestamp.hw);
    message.timestamp.if_index = INVALID_IF_INDEX;
    message.timestamp.l2_length = 0;
    message.timestamp.tx_flags = 0;
    message.timestamp.tx_id = 0;

    message.descriptor = INVALID_SOCK_FD;
}

/// `CMSG_LEN(length)`.
fn cmsg_len(length: usize) -> usize {
    // SAFETY: a pure computation.
    unsafe { libc::CMSG_LEN(length as u32) as usize }
}

/// `CMSG_SPACE(length)`.
fn cmsg_space(length: usize) -> usize {
    // SAFETY: a pure computation.
    unsafe { libc::CMSG_SPACE(length as u32) as usize }
}

/// `match_cmsg()`.
fn match_cmsg(cmsg: &cmsghdr, level: c_int, type_: c_int, length: usize) -> bool {
    cmsg.cmsg_type == type_ && cmsg.cmsg_level == level && (length == 0 || cmsg.cmsg_len == cmsg_len(length))
}

/// Copy a `T` out of a control message's data.
///
/// # Safety
///
/// `cmsg` is a control message in a buffer with at least `size_of::<T>()` bytes of
/// data after its header (as `match_cmsg()` with the length checks).
unsafe fn cmsg_read<T: Copy>(cmsg: *const cmsghdr) -> T {
    // SAFETY: per the contract; the data may be unaligned.
    unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<T>()) }
}

/// `sock_extended_err` of linux/errqueue.h.
#[repr(C)]
#[derive(Clone, Copy)]
struct SockExtendedErr {
    ee_errno: u32,
    ee_origin: u8,
    ee_type: u8,
    ee_code: u8,
    ee_pad: u8,
    ee_info: u32,
    ee_data: u32,
}

/// `struct scm_ts_pktinfo` of linux/net_tstamp.h.
#[repr(C)]
#[derive(Clone, Copy)]
struct ScmTsPktinfo {
    if_index: u32,
    pkt_length: u32,
    reserved: [u32; 2],
}

const SCM_TSTAMP_SND: u32 = 0;
const SO_EE_ORIGIN_TIMESTAMPING: u8 = 4;
const SCM_TIMESTAMPING_PKTINFO: c_int = 58;
const SCM_TS_OPT_ID: c_int = 81;

/// `process_header()`: the message of a received header, or `None` if it's to be
/// dropped.
fn process_header(msg: &msghdr, msg_length: u32, flags: i32) -> Option<Message> {
    let mut r = true;
    let mut message = Message::new(AddressType::Unspec);
    init_message_addresses(&mut message, AddressType::Unspec);

    let namelen = msg.msg_namelen as usize;
    if namelen <= SOCKADDR_ALL_SIZE && namelen > size_of::<libc::sa_family_t>() {
        // SAFETY: msg_name points to the header's SockaddrAll.
        let name = unsafe { &*(msg.msg_name as *const SockaddrAll) };
        // SAFETY: every member starts with the family.
        match unsafe { name.sa.sa_family } as c_int {
            libc::AF_INET | libc::AF_INET6 => {
                init_message_addresses(&mut message, AddressType::Ip);
                message.remote_ip = sockaddr_to_ip_sock_addr(name, namelen as i32);
            }
            libc::AF_UNIX => {
                // Make sure the path is terminated by '\0'
                // SAFETY: reading the un member's path bytes.
                let path = unsafe { &name.un.sun_path };
                let max_path_len = path.len();
                let path_len = path.iter().position(|&c| c == 0).unwrap_or(max_path_len);
                if path_len >= max_path_len {
                    debug_log!("Unterminated path");
                    r = false;
                } else {
                    init_message_addresses(&mut message, AddressType::Unix);
                    message.remote_path = Some(path[..path_len].iter().map(|&c| c as u8).collect());
                }
            }
            _ => {
                debug_log!("Unexpected address");
                r = false;
            }
        }
    } else if namelen > SOCKADDR_ALL_SIZE {
        debug_log!("Truncated source address");
        r = false;
    }

    init_message_nonaddress(&mut message);

    if msg.msg_iovlen == 1 {
        // SAFETY: the iovec points into the header's buffer, of which the kernel
        // filled msg_length bytes (at most the buffer's length).
        let iov = unsafe { &*msg.msg_iov };
        let n = (msg_length as usize).min(iov.iov_len);
        // SAFETY: as above.
        message.data = unsafe { std::slice::from_raw_parts(iov.iov_base as *const u8, n) }.to_vec();
        message.length = msg_length as i32;
    } else {
        debug_log!("Unexpected iovlen");
        r = false;
    }

    if msg.msg_flags & libc::MSG_TRUNC != 0 {
        r = false;
    }

    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        r = false;
    }

    // SAFETY: msg is a valid header filled by recvmmsg(); the macros walk its
    // control buffer within msg_controllen.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(msg) };
    while !cmsg.is_null() {
        // SAFETY: CMSG_FIRSTHDR/CMSG_NXTHDR return headers within the buffer.
        let c = unsafe { &*cmsg };
        if match_cmsg(c, libc::IPPROTO_IP, libc::IP_PKTINFO, size_of::<libc::in_pktinfo>()) {
            // SAFETY: match_cmsg() checked the data length.
            let ipi: libc::in_pktinfo = unsafe { cmsg_read(cmsg) };
            if message.addr_type != AddressType::Ip {
                init_message_addresses(&mut message, AddressType::Ip);
            }
            message.local_ip.set_in4(u32::from_be(ipi.ipi_addr.s_addr));
            message.local_ip.family = IPADDR_INET4;
            message.if_index = ipi.ipi_ifindex;
        } else if match_cmsg(c, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, size_of::<libc::in6_pktinfo>()) {
            // SAFETY: match_cmsg() checked the data length.
            let ipi: libc::in6_pktinfo = unsafe { cmsg_read(cmsg) };
            if message.addr_type != AddressType::Ip {
                init_message_addresses(&mut message, AddressType::Ip);
            }
            message.local_ip.addr = ipi.ipi6_addr.s6_addr;
            message.local_ip.family = IPADDR_INET6;
            message.if_index = ipi.ipi6_ifindex as i32;
        } else if match_cmsg(c, libc::SOL_SOCKET, libc::SCM_TIMESTAMP, size_of::<libc::timeval>()) {
            // SAFETY: match_cmsg() checked the data length.
            let tv: libc::timeval = unsafe { cmsg_read(cmsg) };
            message.timestamp.kernel = util::timeval_to_timespec(&Timeval { tv_sec: tv.tv_sec, tv_usec: tv.tv_usec });
        } else if match_cmsg(c, libc::SOL_SOCKET, libc::SCM_TIMESTAMPNS, size_of::<libc::timespec>()) {
            // SAFETY: match_cmsg() checked the data length.
            let ts: libc::timespec = unsafe { cmsg_read(cmsg) };
            message.timestamp.kernel = Timespec { tv_sec: ts.tv_sec, tv_nsec: ts.tv_nsec };
        } else if match_cmsg(c, libc::SOL_SOCKET, SCM_TIMESTAMPING_PKTINFO, size_of::<ScmTsPktinfo>()) {
            // SAFETY: match_cmsg() checked the data length.
            let p: ScmTsPktinfo = unsafe { cmsg_read(cmsg) };
            if p.if_index != 0 {
                message.timestamp.if_index = p.if_index as i32;
            }
            message.timestamp.l2_length = p.pkt_length as i32;
        } else if match_cmsg(c, libc::SOL_SOCKET, libc::SCM_TIMESTAMPING, size_of::<[libc::timespec; 3]>()) {
            // SAFETY: match_cmsg() checked the data length.
            let ts3: [libc::timespec; 3] = unsafe { cmsg_read(cmsg) };
            message.timestamp.kernel = Timespec { tv_sec: ts3[0].tv_sec, tv_nsec: ts3[0].tv_nsec };
            message.timestamp.hw = Timespec { tv_sec: ts3[2].tv_sec, tv_nsec: ts3[2].tv_nsec };
        } else if (match_cmsg(c, libc::SOL_IP, libc::IP_RECVERR, 0)
            || match_cmsg(c, libc::SOL_IPV6, libc::IPV6_RECVERR, 0))
            && c.cmsg_len >= cmsg_len(size_of::<SockExtendedErr>())
        {
            // SAFETY: match_cmsg() checked the data length.
            let err: SockExtendedErr = unsafe { cmsg_read(cmsg) };
            if err.ee_errno != libc::ENOMSG as u32
                || err.ee_info != SCM_TSTAMP_SND
                || err.ee_origin != SO_EE_ORIGIN_TIMESTAMPING
            {
                r = false;
            } else {
                message.timestamp.tx_id = err.ee_data;
            }
        } else if match_cmsg(c, libc::SOL_SOCKET, libc::SCM_RIGHTS, 0) {
            if flags & SCK_FLAG_MSG_DESCRIPTOR == 0 || c.cmsg_len != cmsg_len(size_of::<c_int>()) {
                debug_log!("Unexpected SCM_RIGHTS");
                let mut i = 0;
                while cmsg_len((i + 1) * size_of::<c_int>()) <= c.cmsg_len {
                    // SAFETY: the descriptor is within cmsg_len.
                    let fd: c_int =
                        unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).add(i * size_of::<c_int>()).cast()) };
                    sys::close(fd);
                    i += 1;
                }
                r = false;
            } else {
                // SAFETY: the length was checked above.
                message.descriptor = unsafe { cmsg_read(cmsg) };
            }
        } else {
            debug_log!(
                "Unexpected control message level=",
                c.cmsg_level,
                " type=",
                c.cmsg_type,
                " len=",
                c.cmsg_len as i32
            );
        }
        // SAFETY: as above.
        cmsg = unsafe { libc::CMSG_NXTHDR(msg, cmsg) };
    }

    if !r && message.descriptor != INVALID_SOCK_FD {
        sys::close(message.descriptor);
    }

    r.then_some(message)
}

/// `receive_messages()`.
fn receive_messages(sock_fd: c_int, flags: i32, max_messages: usize) -> Vec<Message> {
    let n = st(|s| {
        assert!(s.initialised);

        if max_messages < 1 {
            return 0;
        }

        // Prepare used buffers for new messages
        let used = s.received_messages;
        prepare_buffers(s, used);
        s.received_messages = 0;

        let n = s.recv_headers.len().min(max_messages);
        assert!((1..=MAX_RECV_MESSAGES).contains(&n));
        n
    });
    if n == 0 {
        return Vec::new();
    }

    let recv_flags = get_recv_flags(flags);

    let ret = st(|s| {
        // SAFETY: the headers point to buffers owned by the state, which stays
        // in place (the vectors aren't resized after initialisation).
        unsafe { libc::recvmmsg(sock_fd, s.recv_headers.as_mut_ptr(), n as u32, recv_flags, std::ptr::null_mut()) }
    });

    if ret < 0 {
        handle_recv_error(sock_fd, flags);
        return Vec::new();
    }

    let n = ret as usize;
    st(|s| {
        s.received_messages = n;
        let mut messages = Vec::new();
        for hdr in &s.recv_headers[..n] {
            if let Some(m) = process_header(&hdr.msg_hdr, hdr.msg_len, flags) {
                messages.push(m);
            }
        }
        messages
    })
}

/// `add_control_message()`: the data of a new control message in `buf`, or `None`
/// if it doesn't fit.
fn add_control_message<'a>(
    buf: &'a mut [u8; CMSG_BUF_SIZE],
    controllen: &mut usize,
    level: c_int,
    type_: c_int,
    length: usize,
) -> Option<&'a mut [u8]> {
    let space = cmsg_space(length);
    if length > CMSG_BUF_SIZE || *controllen + space > CMSG_BUF_SIZE {
        debug_log!("Could not add control message level=", level, " type=", type_);
        return None;
    }

    let start = *controllen;
    buf[start..start + space].fill(0);
    let hdr = cmsghdr { cmsg_len: cmsg_len(length), cmsg_level: level, cmsg_type: type_ };
    // SAFETY: the header fits at start (space >= its size); buf is aligned for
    // cmsghdr by the caller.
    unsafe { std::ptr::write_unaligned(buf.as_mut_ptr().add(start).cast::<cmsghdr>(), hdr) };
    *controllen += space;
    let data_off = cmsg_len(0);
    Some(&mut buf[start + data_off..start + data_off + length])
}

/// An aligned control message buffer.
#[repr(C, align(8))]
struct CmsgBuf([u8; CMSG_BUF_SIZE]);

/// `send_message()`.
fn send_message(sock_fd: c_int, message: &Message, flags: i32) -> bool {
    let (saddr, saddr_len): (Option<SockaddrAll>, socklen_t) = match message.addr_type {
        AddressType::Unspec => (None, 0),
        AddressType::Ip => {
            let (ss, len) = ip_sock_addr_to_sockaddr(&message.remote_ip);
            // SAFETY: sockaddr_storage is at least as big as the union.
            (Some(unsafe { std::ptr::read((&ss as *const libc::sockaddr_storage).cast::<SockaddrAll>()) }), len)
        }
        AddressType::Unix => match set_unix_sockaddr(message.remote_path.as_deref().unwrap_or_default()) {
            None => return false,
            Some((sa, len)) => (Some(sa), len),
        },
    };

    if message.length < 0 {
        debug_log!("Invalid length ", message.length);
        return false;
    }

    let mut cmsg_buf = CmsgBuf([0; CMSG_BUF_SIZE]);
    let mut controllen = 0usize;

    if message.addr_type == AddressType::Ip {
        if message.local_ip.family == IPADDR_INET4 {
            let Some(d) = add_control_message(
                &mut cmsg_buf.0,
                &mut controllen,
                libc::IPPROTO_IP,
                libc::IP_PKTINFO,
                size_of::<libc::in_pktinfo>(),
            ) else {
                return false;
            };
            // SAFETY: an in_pktinfo of zeros.
            let mut ipi: libc::in_pktinfo = unsafe { std::mem::zeroed() };
            ipi.ipi_spec_dst.s_addr = message.local_ip.in4().to_be();
            if message.if_index != INVALID_IF_INDEX {
                ipi.ipi_ifindex = message.if_index;
            }
            // SAFETY: d has room for an in_pktinfo.
            unsafe { std::ptr::write_unaligned(d.as_mut_ptr().cast(), ipi) };
        }

        if message.local_ip.family == IPADDR_INET6 {
            let Some(d) = add_control_message(
                &mut cmsg_buf.0,
                &mut controllen,
                libc::IPPROTO_IPV6,
                libc::IPV6_PKTINFO,
                size_of::<libc::in6_pktinfo>(),
            ) else {
                return false;
            };
            // SAFETY: an in6_pktinfo of zeros.
            let mut ipi: libc::in6_pktinfo = unsafe { std::mem::zeroed() };
            ipi.ipi6_addr.s6_addr = message.local_ip.in6();
            if message.if_index != INVALID_IF_INDEX {
                ipi.ipi6_ifindex = message.if_index as u32;
            }
            // SAFETY: d has room for an in6_pktinfo.
            unsafe { std::ptr::write_unaligned(d.as_mut_ptr().cast(), ipi) };
        }
    }

    if message.timestamp.tx_flags != 0 {
        // Set timestamping flags for this message
        let Some(d) = add_control_message(
            &mut cmsg_buf.0,
            &mut controllen,
            libc::SOL_SOCKET,
            libc::SO_TIMESTAMPING,
            size_of::<c_int>(),
        ) else {
            return false;
        };
        d.copy_from_slice(&message.timestamp.tx_flags.to_ne_bytes());
    }

    if message.timestamp.tx_id != 0 {
        let Some(d) =
            add_control_message(&mut cmsg_buf.0, &mut controllen, libc::SOL_SOCKET, SCM_TS_OPT_ID, size_of::<u32>())
        else {
            return false;
        };
        d.copy_from_slice(&message.timestamp.tx_id.to_ne_bytes());
    }

    if flags & SCK_FLAG_MSG_DESCRIPTOR != 0 {
        let Some(d) = add_control_message(
            &mut cmsg_buf.0,
            &mut controllen,
            libc::SOL_SOCKET,
            libc::SCM_RIGHTS,
            size_of::<c_int>(),
        ) else {
            return false;
        };
        d.copy_from_slice(&message.descriptor.to_ne_bytes());
    }

    let mut saddr = saddr;
    let mut iov = libc::iovec { iov_base: message.data.as_ptr() as *mut c_void, iov_len: message.length as usize };
    // SAFETY: a msghdr of zeros.
    let mut msg: msghdr = unsafe { std::mem::zeroed() };
    if saddr_len != 0 {
        msg.msg_name = saddr.as_mut().map_or(std::ptr::null_mut(), |s| (s as *mut SockaddrAll).cast());
        msg.msg_namelen = saddr_len;
    }
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    // This is apparently required on some systems
    msg.msg_control = if controllen == 0 { std::ptr::null_mut() } else { cmsg_buf.0.as_mut_ptr().cast() };
    msg.msg_controllen = controllen;
    msg.msg_flags = 0;

    assert!(message.length as usize <= message.data.len());
    // SAFETY: msg points to valid buffers for the call.
    unsafe { libc::sendmsg(sock_fd, &msg, 0) >= 0 }
}

/// `SCK_PreInitialise()`: sockets passed by systemd (`LISTEN_FDS`, starting at 3).
pub fn pre_initialise() {
    let mut reusable_fds = 0;
    if let Some(s) = sys::getenv(c"LISTEN_FDS") {
        let (v, used, e) = sys::strtol(&s, 10);
        reusable_fds = v as i32;
        if e != 0 || used != s.len() || reusable_fds < 0 {
            reusable_fds = 0;
        }
    }
    st(|s| {
        s.first_reusable_fd = 3;
        s.reusable_fds = reusable_fds;
    });
}

/// `SCK_Initialise()`.
pub fn initialise(family: u16) {
    st(|s| {
        s.ip4_enabled = family == IPADDR_INET4 || family == IPADDR_UNSPEC;
        s.ip6_enabled = family == IPADDR_INET6 || family == IPADDR_UNSPEC;

        // SAFETY: zeroed receive buffers and headers, pointed at each other by
        // prepare_buffers() before use.
        s.recv_messages = (0..MAX_RECV_MESSAGES).map(|_| unsafe { std::mem::zeroed() }).collect();
        // SAFETY: as above.
        s.recv_headers = (0..MAX_RECV_MESSAGES).map(|_| unsafe { std::mem::zeroed() }).collect();
        s.received_messages = MAX_RECV_MESSAGES;

        s.priv_bind_function = None;
        s.supported_socket_flags = 0;
    });

    let mut flags = 0;
    if check_socket_flag(libc::SOCK_CLOEXEC, libc::FD_CLOEXEC, 0) {
        flags |= libc::SOCK_CLOEXEC;
    }
    if check_socket_flag(libc::SOCK_NONBLOCK, 0, libc::O_NONBLOCK) {
        flags |= libc::SOCK_NONBLOCK;
    }

    let (first, n) = st(|s| {
        s.supported_socket_flags = flags;
        (s.first_reusable_fd, s.reusable_fds)
    });
    for fd in first..first + n {
        util::fd_set_cloexec(fd);
    }

    st(|s| s.initialised = true);
}

/// `SCK_Finalise()`.
pub fn finalise() {
    st(|s| {
        s.recv_headers.clear();
        s.recv_messages.clear();
    });
    close_reusable_sockets();
    st(|s| s.initialised = false);
}

/// `SCK_IsIpFamilyEnabled()`.
pub fn is_ip_family_enabled(family: u16) -> bool {
    st(|s| match family {
        IPADDR_INET4 => s.ip4_enabled,
        IPADDR_INET6 => s.ip6_enabled,
        _ => false,
    })
}

/// `SCK_GetAnyLocalIPAddress()`.
pub fn get_any_local_ip_address(family: u16) -> IpAddr {
    let mut a = IpAddr { family, ..IpAddr::unspec() };
    if family == IPADDR_INET4 {
        a.set_in4(libc::INADDR_ANY);
    }
    a
}

/// `SCK_GetLoopbackIPAddress()`.
pub fn get_loopback_ip_address(family: u16) -> IpAddr {
    let mut a = IpAddr { family, ..IpAddr::unspec() };
    match family {
        IPADDR_INET4 => a.set_in4(libc::INADDR_LOOPBACK),
        IPADDR_INET6 => a.addr[15] = 1,
        _ => {}
    }
    a
}

/// `SCK_IsLinkLocalIPAddress()`.
pub fn is_link_local_ip_address(addr: &IpAddr) -> bool {
    match addr.family {
        // 169.254.0.0/16
        IPADDR_INET4 => (addr.in4() & 0xffff0000) == 0xa9fe0000,
        // fe80::/10
        IPADDR_INET6 => addr.addr[0] == 0xfe && (addr.addr[1] & 0xc0) == 0x80,
        _ => false,
    }
}

/// `SCK_SetPrivBind()`: a function binding a socket to a sockaddr's bytes.
pub fn set_priv_bind(function: Option<fn(c_int, &[u8]) -> c_int>) {
    st(|s| s.priv_bind_function = function);
}

/// `SCK_OpenUdpSocket()`.
pub fn open_udp_socket(
    remote_addr: Option<&IpSockAddr>,
    local_addr: Option<&IpSockAddr>,
    iface: Option<&[u8]>,
    flags: i32,
) -> c_int {
    open_ip_socket(remote_addr, local_addr, iface, libc::SOCK_DGRAM, flags)
}

/// `SCK_OpenTcpSocket()`.
pub fn open_tcp_socket(
    remote_addr: Option<&IpSockAddr>,
    local_addr: Option<&IpSockAddr>,
    iface: Option<&[u8]>,
    flags: i32,
) -> c_int {
    open_ip_socket(remote_addr, local_addr, iface, libc::SOCK_STREAM, flags)
}

/// `SCK_OpenUnixDatagramSocket()`.
pub fn open_unix_datagram_socket(remote_addr: Option<&[u8]>, local_addr: Option<&[u8]>, flags: i32) -> c_int {
    open_unix_socket(remote_addr, local_addr, libc::SOCK_DGRAM, flags)
}

/// `SCK_OpenUnixStreamSocket()`.
pub fn open_unix_stream_socket(remote_addr: Option<&[u8]>, local_addr: Option<&[u8]>, flags: i32) -> c_int {
    open_unix_socket(remote_addr, local_addr, libc::SOCK_STREAM, flags)
}

/// `SCK_OpenUnixSocketPair()`: the two ends.
pub fn open_unix_socket_pair(flags: i32) -> Option<(c_int, c_int)> {
    // Prefer SEQPACKET sockets over DGRAM in order to receive a zero-length message
    // (end of file) when the other end is unexpectedly closed
    open_socket_pair(libc::AF_UNIX, libc::SOCK_SEQPACKET, flags)
        .or_else(|| open_socket_pair(libc::AF_UNIX, libc::SOCK_DGRAM, flags))
}

/// `SCK_IsReusable()`.
pub fn is_reusable(fd: c_int) -> bool {
    st(|s| fd >= s.first_reusable_fd && fd < s.first_reusable_fd + s.reusable_fds)
}

/// `SCK_CloseReusableSockets()`.
pub fn close_reusable_sockets() {
    let (first, n) = st(|s| (s.first_reusable_fd, s.reusable_fds));
    for fd in first..first + n {
        sys::close(fd);
    }
    st(|s| {
        s.reusable_fds = 0;
        s.first_reusable_fd = 0;
    });
}

/// `SCK_SetIntOption()`.
pub fn set_int_option(sock_fd: c_int, level: c_int, name: c_int, value: c_int) -> bool {
    // SAFETY: the option value is an int that outlives the call.
    if unsafe {
        libc::setsockopt(sock_fd, level, name, (&value as *const c_int).cast(), size_of::<c_int>() as socklen_t)
    } < 0
    {
        debug_log!(
            "setsockopt() failed fd=",
            sock_fd,
            " level=",
            level,
            " name=",
            name,
            " value=",
            value,
            " : ",
            sys::strerror(sys::errno())
        );
        return false;
    }
    true
}

/// `SCK_GetIntOption()`.
pub fn get_int_option(sock_fd: c_int, level: c_int, name: c_int) -> Option<c_int> {
    match getsockopt_int(sock_fd, level, name) {
        Some((v, _)) => Some(v),
        None => {
            debug_log!(
                "getsockopt() failed fd=",
                sock_fd,
                " level=",
                level,
                " name=",
                name,
                " : ",
                sys::strerror(sys::errno())
            );
            None
        }
    }
}

/// `SCK_EnableKernelRxTimestamping()`.
pub fn enable_kernel_rx_timestamping(sock_fd: c_int) -> bool {
    if set_int_option(sock_fd, libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, 1) {
        return true;
    }
    set_int_option(sock_fd, libc::SOL_SOCKET, libc::SO_TIMESTAMP, 1)
}

/// `SCK_ListenOnSocket()`.
pub fn listen_on_socket(sock_fd: c_int, backlog: c_int) -> bool {
    // SAFETY: listen() takes no pointers.
    if !is_reusable(sock_fd) && unsafe { libc::listen(sock_fd, backlog) } < 0 {
        debug_log!("listen() failed : ", sys::strerror(sys::errno()));
        return false;
    }
    true
}

/// `SCK_AcceptConnection()`: the connection and the remote address.
pub fn accept_connection(sock_fd: c_int) -> Option<(c_int, IpSockAddr)> {
    // SAFETY: all zeros is a valid sockaddr union.
    let mut saddr: SockaddrAll = unsafe { std::mem::zeroed() };
    let mut saddr_len = SOCKADDR_ALL_SIZE as socklen_t;
    // SAFETY: saddr is writable for saddr_len bytes.
    let conn_fd = unsafe { libc::accept(sock_fd, (&mut saddr as *mut SockaddrAll).cast(), &mut saddr_len) };
    if conn_fd < 0 {
        debug_log!("accept() failed : ", sys::strerror(sys::errno()));
        return None;
    }

    if !util::fd_set_cloexec(conn_fd) || !set_socket_nonblock(conn_fd) {
        sys::close(conn_fd);
        return None;
    }

    Some((conn_fd, sockaddr_to_ip_sock_addr(&saddr, saddr_len as i32)))
}

/// `SCK_ShutdownConnection()`.
pub fn shutdown_connection(sock_fd: c_int) -> bool {
    // SAFETY: shutdown() takes no pointers.
    if unsafe { libc::shutdown(sock_fd, libc::SHUT_RDWR) } < 0 {
        debug_log!("shutdown() failed : ", sys::strerror(sys::errno()));
        return false;
    }
    true
}

/// `SCK_Receive()`.
pub fn receive(sock_fd: c_int, buf: &mut [u8], flags: i32) -> isize {
    // SAFETY: buf is writable for its length.
    let r = unsafe { libc::recv(sock_fd, buf.as_mut_ptr().cast(), buf.len(), get_recv_flags(flags)) };
    if r < 0 {
        handle_recv_error(sock_fd, flags);
        return r;
    }
    debug_log!("Received data fd=", sock_fd, " len=", r);
    r
}

/// `SCK_Send()`.
pub fn send(sock_fd: c_int, buf: &[u8]) -> isize {
    // SAFETY: buf is readable for its length.
    let r = unsafe { libc::send(sock_fd, buf.as_ptr().cast(), buf.len(), 0) };
    if r < 0 {
        debug_log!("Could not send data fd=", sock_fd, " len=", buf.len(), " : ", sys::strerror(sys::errno()));
        return r;
    }
    debug_log!("Sent data fd=", sock_fd, " len=", r);
    r
}

/// `SCK_ReceiveMessage()`.
pub fn receive_message(sock_fd: c_int, flags: i32) -> Option<Message> {
    receive_messages(sock_fd, flags, 1).into_iter().next()
}

/// `SCK_ReceiveMessages()`.
pub fn receive_messages_all(sock_fd: c_int, flags: i32) -> Vec<Message> {
    receive_messages(sock_fd, flags, MAX_RECV_MESSAGES)
}

/// `SCK_SendMessage()`.
pub fn send_message_to(sock_fd: c_int, message: &Message, flags: i32) -> bool {
    send_message(sock_fd, message, flags)
}

/// `SCK_RemoveSocket()`: remove a bound Unix socket's file.
pub fn remove_socket(sock_fd: c_int) -> bool {
    let Some((saddr, saddr_len)) = getsockname_all(sock_fd) else {
        debug_log!("getsockname() failed : ", sys::strerror(sys::errno()));
        return false;
    };

    // SAFETY: reading the family, common to all members.
    let family = unsafe { saddr.sa.sa_family } as c_int;
    if saddr_len as usize > SOCKADDR_ALL_SIZE
        || saddr_len as usize <= size_of::<libc::sa_family_t>()
        || family != libc::AF_UNIX
    {
        return false;
    }

    // SAFETY: the un member; the zeroed buffer ends the path with a NUL.
    let path: Vec<u8> = unsafe { saddr.un.sun_path }.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    if sys::unlink(&path).is_err() {
        debug_log!("Could not remove ", &path, " : ", sys::strerror(sys::errno()));
        return false;
    }

    true
}

/// `SCK_CloseSocket()`: reusable sockets are closed in finalisation.
pub fn close_socket(sock_fd: c_int) {
    if is_reusable(sock_fd) {
        return;
    }
    sys::close(sock_fd);
}

/// `SCK_SockaddrToIPSockAddr()`.
fn sockaddr_to_ip_sock_addr(sa: &SockaddrAll, sa_length: i32) -> IpSockAddr {
    let mut ip_sa = IpSockAddr::default();
    ip_sa.ip_addr.family = IPADDR_UNSPEC;
    ip_sa.port = 0;

    // SAFETY: reading the member the family names, within the union.
    unsafe {
        match sa.sa.sa_family as c_int {
            libc::AF_INET => {
                if sa_length < size_of::<libc::sockaddr_in>() as i32 {
                    return ip_sa;
                }
                ip_sa.ip_addr.family = IPADDR_INET4;
                ip_sa.ip_addr.set_in4(u32::from_be(sa.in4.sin_addr.s_addr));
                ip_sa.port = u16::from_be(sa.in4.sin_port);
            }
            libc::AF_INET6 => {
                if sa_length < size_of::<libc::sockaddr_in6>() as i32 {
                    return ip_sa;
                }
                ip_sa.ip_addr.family = IPADDR_INET6;
                ip_sa.ip_addr.addr = sa.in6.sin6_addr.s6_addr;
                ip_sa.port = u16::from_be(sa.in6.sin6_port);
            }
            _ => {}
        }
    }
    ip_sa
}

/// `SCK_IPSockAddrToSockaddr()`: the address and its length (0 for none).
pub fn ip_sock_addr_to_sockaddr(sa: &IpSockAddr) -> (libc::sockaddr_storage, socklen_t) {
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
    (ss, len as socklen_t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffer_sizes_match_c() {
        assert_eq!(size_of::<SockaddrAll>(), SOCKADDR_ALL_SIZE);
        assert_eq!(size_of::<[cmsghdr; CMSG_BUF_SIZE / size_of::<cmsghdr>()]>(), CMSG_BUF_SIZE);
    }
}
