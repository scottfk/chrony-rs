//! `ntp_io.c`: the NTP sockets: server sockets (permanent or opened while needed),
//! shared or separate client sockets, NTP-over-PTP sockets with their message
//! wrapping, and the receiving and sending of packets.

use crate::addressing::{IPADDR_INET4, IPADDR_INET6, IpAddr, IpSockAddr, LocalAddress};
use crate::ntp::{NTP_HEADER_LENGTH, NTP_PACKET_SIZE, TimestampSource};
use crate::ntp_core::LocalTimestamp;
use crate::socket::{self, AddressType, Message};
use crate::util::{self, Timespec};
use crate::{conf, debug_log, log, log_fatal, msg, ntp_io_linux, ntp_sources, sched};
use std::cell::RefCell;
use std::rc::Rc;

const INVALID_SOCK_FD: i32 = -1;

const PTP_VERSION_2: u8 = 2;
const PTP_VERSION_2_1: u8 = 2 | (1 << 4);
const PTP_TYPE_SYNC: u8 = 0;
const PTP_TYPE_DELAY_REQ: u8 = 1;
const PTP_FLAG_UNICAST: u16 = 1 << (2 + 8);
const PTP_TLV_ORGEXT2: u16 = 0x0003;
const PTP_TLV_ORGEXT21: u16 = 0x8000;
const PTP_IANA_TLV_NTP_MSG: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x00, 0x01];

/// `PTP_NTP_PREFIX_LENGTH`: the PTP header, origin timestamp and TLV header
/// before the NTP message in a `PTP_NtpMessage`.
pub const PTP_NTP_PREFIX_LENGTH: usize = 56;

/// `sizeof (PTP_NtpMessage)`.
pub const PTP_NTP_MESSAGE_SIZE: usize = PTP_NTP_PREFIX_LENGTH + NTP_PACKET_SIZE;

struct State {
    /// The server/peer and client sockets for IPv4 and IPv6.
    server_sock_fd4: i32,
    server_sock_fd6: i32,
    client_sock_fd4: i32,
    client_sock_fd6: i32,
    /// Reference counters for server sockets to keep them open only when needed.
    server_sock_ref4: i32,
    server_sock_ref6: i32,
    /// Whether a new connected client socket is created for each server instead
    /// of sharing client_sock_fd4 and client_sock_fd6.
    separate_client_sockets: bool,
    /// Whether the server sockets are not created dynamically when needed, either
    /// to have a socket for client requests when separate client sockets are
    /// disabled and client port is equal to server port, or the server port is
    /// disabled.
    permanent_server_sockets: bool,
    /// Whether the server IPv4 socket is bound to an address.
    bound_server_sock_fd4: bool,
    /// PTP event port, or 0 if disabled.
    ptp_port: i32,
    /// Shared server/client sockets for NTP-over-PTP.
    ptp_sock_fd4: i32,
    ptp_sock_fd6: i32,
    /// Whether the buffer for transmitted NTP-over-PTP messages exists.
    ptp_message: bool,
    ptp_sequence_id: u16,
    initialised: bool,
}

thread_local! {
    static STATE: RefCell<State> = const {
        RefCell::new(State {
            server_sock_fd4: INVALID_SOCK_FD,
            server_sock_fd6: INVALID_SOCK_FD,
            client_sock_fd4: INVALID_SOCK_FD,
            client_sock_fd6: INVALID_SOCK_FD,
            server_sock_ref4: 0,
            server_sock_ref6: 0,
            separate_client_sockets: false,
            permanent_server_sockets: false,
            bound_server_sock_fd4: false,
            ptp_port: 0,
            ptp_sock_fd4: INVALID_SOCK_FD,
            ptp_sock_fd6: INVALID_SOCK_FD,
            ptp_message: false,
            ptp_sequence_id: 0,
            initialised: false,
        })
    };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// `CNF_GetBindAddress()` / `CNF_GetBindAcquisitionAddress()`.
fn bind_address(family: u16, acquisition: bool) -> IpAddr {
    conf::with(|c| match (family, acquisition) {
        (IPADDR_INET4, false) => c.bind_address4,
        (IPADDR_INET6, false) => c.bind_address6,
        (IPADDR_INET4, true) => c.bind_acq_address4,
        (IPADDR_INET6, true) => c.bind_acq_address6,
        _ => IpAddr::unspec(),
    })
}

/// `open_socket()`.
fn open_socket(family: u16, local_port: i32, client_only: bool, remote_addr: Option<&IpSockAddr>) -> i32 {
    let mut events = sched::FILE_INPUT;

    if !socket::is_ip_family_enabled(family) {
        return INVALID_SOCK_FD;
    }

    let (ip_addr, iface) = if !client_only {
        (bind_address(family, false), conf::with(|c| c.bind_ntp_iface.clone()))
    } else {
        (bind_address(family, true), conf::with(|c| c.bind_acq_iface.clone()))
    };
    let local_addr = IpSockAddr { ip_addr, port: local_port as u16 };

    let mut sock_flags = socket::SCK_FLAG_RX_DEST_ADDR | socket::SCK_FLAG_PRIV_BIND;
    if !client_only {
        sock_flags |= socket::SCK_FLAG_BROADCAST;
    }

    let sock_fd = socket::open_udp_socket(remote_addr, Some(&local_addr), iface.as_deref(), sock_flags);
    if sock_fd < 0 {
        if !client_only {
            log!(Err, "Could not open NTP socket on ", util::ip_sock_addr_to_string(&local_addr));
        }
        return INVALID_SOCK_FD;
    }

    let dscp = conf::with(|c| c.ntp_dscp);
    if dscp > 0 && dscp < 64 {
        if family == IPADDR_INET4 {
            socket::set_int_option(sock_fd, libc::IPPROTO_IP, libc::IP_TOS, dscp << 2);
        }
        if family == IPADDR_INET6 {
            socket::set_int_option(sock_fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, dscp << 2);
        }
    }

    if !client_only && family == IPADDR_INET4 && local_addr.port > 0 {
        let bound = local_addr.ip_addr.in4() != libc::INADDR_ANY;
        st(|s| s.bound_server_sock_fd4 = bound);
    }

    // Enable kernel/HW timestamping of packets
    if !ntp_io_linux::set_timestamp_socket_options(sock_fd, client_only, &mut events) {
        socket::enable_kernel_rx_timestamping(sock_fd);
    }

    // Register handler for read and possibly exception events on the socket
    sched::add_file_handler(sock_fd, events, Rc::new(read_from_socket));

    sock_fd
}

/// `open_separate_client_socket()`.
fn open_separate_client_socket(remote_addr: &IpSockAddr) -> i32 {
    open_socket(remote_addr.ip_addr.family, 0, true, Some(remote_addr))
}

/// `close_socket()`.
fn close_socket(sock_fd: i32) {
    if sock_fd == INVALID_SOCK_FD {
        return;
    }

    sched::remove_file_handler(sock_fd);
    socket::close_socket(sock_fd);
}

/// `NIO_Initialise()`.
pub fn initialise() {
    st(|s| {
        assert!(!s.initialised);
        s.initialised = true;
    });

    ntp_io_linux::initialise();

    let server_port = conf::with(|c| c.ntp_port);
    let mut client_port = conf::with(|c| c.acquisition_port);

    // Use separate connected sockets if client port is negative
    let separate_client_sockets = client_port < 0;
    if client_port < 0 {
        client_port = 0;
    }

    let permanent_server_sockets = server_port == 0 || (!separate_client_sockets && client_port == server_port);

    st(|s| {
        s.separate_client_sockets = separate_client_sockets;
        s.permanent_server_sockets = permanent_server_sockets;
        s.server_sock_fd4 = INVALID_SOCK_FD;
        s.server_sock_fd6 = INVALID_SOCK_FD;
        s.client_sock_fd4 = INVALID_SOCK_FD;
        s.client_sock_fd6 = INVALID_SOCK_FD;
        s.server_sock_ref4 = 0;
        s.server_sock_ref6 = 0;
    });

    if permanent_server_sockets && server_port != 0 {
        let fd4 = open_socket(IPADDR_INET4, server_port, false, None);
        st(|s| s.server_sock_fd4 = fd4);
        let fd6 = open_socket(IPADDR_INET6, server_port, false, None);
        st(|s| s.server_sock_fd6 = fd6);
    }

    if !separate_client_sockets {
        if client_port != server_port || server_port == 0 {
            let fd4 = open_socket(IPADDR_INET4, client_port, true, None);
            st(|s| s.client_sock_fd4 = fd4);
            let fd6 = open_socket(IPADDR_INET6, client_port, true, None);
            st(|s| s.client_sock_fd6 = fd6);
        } else {
            st(|s| {
                s.client_sock_fd4 = s.server_sock_fd4;
                s.client_sock_fd6 = s.server_sock_fd6;
            });
        }
    }

    let failed = st(|s| {
        (server_port != 0
            && permanent_server_sockets
            && s.server_sock_fd4 == INVALID_SOCK_FD
            && s.server_sock_fd6 == INVALID_SOCK_FD)
            || (!separate_client_sockets
                && s.client_sock_fd4 == INVALID_SOCK_FD
                && s.client_sock_fd6 == INVALID_SOCK_FD)
    });
    if failed {
        log_fatal!("Could not open NTP sockets");
    }

    let ptp_port = conf::with(|c| c.ptp_port);
    st(|s| {
        s.ptp_port = ptp_port;
        s.ptp_sock_fd4 = INVALID_SOCK_FD;
        s.ptp_sock_fd6 = INVALID_SOCK_FD;
        s.ptp_message = false;
    });

    if ptp_port > 0 {
        let fd4 = open_socket(IPADDR_INET4, ptp_port, false, None);
        st(|s| s.ptp_sock_fd4 = fd4);
        let fd6 = open_socket(IPADDR_INET6, ptp_port, false, None);
        st(|s| {
            s.ptp_sock_fd6 = fd6;
            s.ptp_message = true;
        });
    }
}

/// `NIO_Finalise()`.
pub fn finalise() {
    let (c4, s4) = st(|s| (s.client_sock_fd4, s.server_sock_fd4));
    if s4 != c4 {
        close_socket(c4);
    }
    close_socket(s4);
    let (c6, s6) = st(|s| {
        s.server_sock_fd4 = INVALID_SOCK_FD;
        s.client_sock_fd4 = INVALID_SOCK_FD;
        (s.client_sock_fd6, s.server_sock_fd6)
    });
    if s6 != c6 {
        close_socket(c6);
    }
    close_socket(s6);
    let (p4, p6) = st(|s| {
        s.server_sock_fd6 = INVALID_SOCK_FD;
        s.client_sock_fd6 = INVALID_SOCK_FD;
        (s.ptp_sock_fd4, s.ptp_sock_fd6)
    });
    close_socket(p4);
    close_socket(p6);
    st(|s| {
        s.ptp_sock_fd4 = INVALID_SOCK_FD;
        s.ptp_sock_fd6 = INVALID_SOCK_FD;
        s.ptp_message = false;
    });

    ntp_io_linux::finalise();

    st(|s| s.initialised = false);
}

/// `NIO_IsHwTsEnabled()`.
pub fn is_hw_ts_enabled() -> bool {
    ntp_io_linux::is_hw_ts_enabled()
}

/// `NIO_OpenClientSocket()`.
pub fn open_client_socket(remote_addr: &IpSockAddr) -> i32 {
    let (ptp_port, separate, p4, p6, c4, c6) = st(|s| {
        (s.ptp_port, s.separate_client_sockets, s.ptp_sock_fd4, s.ptp_sock_fd6, s.client_sock_fd4, s.client_sock_fd6)
    });
    let is_ptp = ptp_port > 0 && remote_addr.port as i32 == ptp_port;
    match remote_addr.ip_addr.family {
        IPADDR_INET4 if is_ptp => p4,
        IPADDR_INET6 if is_ptp => p6,
        IPADDR_INET4 | IPADDR_INET6 if separate => open_separate_client_socket(remote_addr),
        IPADDR_INET4 => c4,
        IPADDR_INET6 => c6,
        _ => INVALID_SOCK_FD,
    }
}

/// `NIO_OpenServerSocket()`.
pub fn open_server_socket(remote_addr: &IpSockAddr) -> i32 {
    let family = remote_addr.ip_addr.family;
    if family != IPADDR_INET4 && family != IPADDR_INET6 {
        return INVALID_SOCK_FD;
    }
    let v4 = family == IPADDR_INET4;

    let (ptp_port, permanent, ptp_fd, server_fd) = st(|s| {
        (
            s.ptp_port,
            s.permanent_server_sockets,
            if v4 { s.ptp_sock_fd4 } else { s.ptp_sock_fd6 },
            if v4 { s.server_sock_fd4 } else { s.server_sock_fd6 },
        )
    });

    if ptp_port > 0 && remote_addr.port as i32 == ptp_port {
        return ptp_fd;
    }
    if permanent {
        return server_fd;
    }

    let mut fd = server_fd;
    if fd == INVALID_SOCK_FD {
        fd = open_socket(family, conf::with(|c| c.ntp_port), false, None);
    }
    st(|s| {
        if v4 {
            s.server_sock_fd4 = fd;
            if fd != INVALID_SOCK_FD {
                s.server_sock_ref4 += 1;
            }
        } else {
            s.server_sock_fd6 = fd;
            if fd != INVALID_SOCK_FD {
                s.server_sock_ref6 += 1;
            }
        }
    });
    fd
}

/// `is_ptp_socket()`.
fn is_ptp_socket(sock_fd: i32) -> bool {
    st(|s| s.ptp_port > 0 && sock_fd != INVALID_SOCK_FD && (sock_fd == s.ptp_sock_fd4 || sock_fd == s.ptp_sock_fd6))
}

/// `NIO_CloseClientSocket()`.
pub fn close_client_socket(sock_fd: i32) {
    if is_ptp_socket(sock_fd) {
        return;
    }

    if st(|s| s.separate_client_sockets) {
        close_socket(sock_fd);
    }
}

/// `NIO_CloseServerSocket()`.
pub fn close_server_socket(sock_fd: i32) {
    if st(|s| s.permanent_server_sockets) || sock_fd == INVALID_SOCK_FD || is_ptp_socket(sock_fd) {
        return;
    }

    let to_close = st(|s| {
        if sock_fd == s.server_sock_fd4 {
            s.server_sock_ref4 -= 1;
            if s.server_sock_ref4 <= 0 {
                s.server_sock_fd4 = INVALID_SOCK_FD;
                return Some(sock_fd);
            }
        } else if sock_fd == s.server_sock_fd6 {
            s.server_sock_ref6 -= 1;
            if s.server_sock_ref6 <= 0 {
                s.server_sock_fd6 = INVALID_SOCK_FD;
                return Some(sock_fd);
            }
        } else {
            unreachable!();
        }
        None
    });
    if let Some(fd) = to_close {
        close_socket(fd);
    }
}

/// `NIO_IsServerSocket()`.
pub fn is_server_socket(sock_fd: i32) -> bool {
    sock_fd != INVALID_SOCK_FD
        && (st(|s| sock_fd == s.server_sock_fd4 || sock_fd == s.server_sock_fd6) || is_ptp_socket(sock_fd))
}

/// `NIO_IsServerSocketOpen()`.
pub fn is_server_socket_open() -> bool {
    st(|s| {
        s.server_sock_fd4 != INVALID_SOCK_FD
            || s.server_sock_fd6 != INVALID_SOCK_FD
            || s.ptp_sock_fd4 != INVALID_SOCK_FD
            || s.ptp_sock_fd6 != INVALID_SOCK_FD
    })
}

/// `NIO_IsServerConnectable()`.
pub fn is_server_connectable(remote_addr: &IpSockAddr) -> bool {
    let sock_fd = open_separate_client_socket(remote_addr);
    if sock_fd == INVALID_SOCK_FD {
        return false;
    }

    close_socket(sock_fd);
    true
}

/// `process_message()`.
fn process_message(message: &mut Message, sock_fd: i32, event: i32) {
    let (ts, err, _) = sched::get_last_event_time();
    let mut local_ts =
        LocalTimestamp { ts, err, source: TimestampSource::Daemon, rx_duration: 0.0, net_correction: 0.0 };
    let sched_ts: Timespec = local_ts.ts;

    if message.addr_type != AddressType::Ip {
        debug_log!("Unexpected address type");
        return;
    }

    let local_addr = LocalAddress { ip_addr: message.local_ip, if_index: message.if_index, sock_fd };

    if ntp_io_linux::process_message(message, &local_addr, &mut local_ts, event) {
        return;
    }

    if local_ts.source != TimestampSource::Daemon {
        debug_log!(
            "Updated RX timestamp delay=",
            msg::f(c"%.9f", util::diff_timespecs_to_double(&sched_ts, &local_ts.ts)),
            " tss=",
            local_ts.source as u32
        );
    }

    let mut net_correction = local_ts.net_correction;
    if !unwrap_message(message, sock_fd, &mut net_correction) {
        return;
    }
    local_ts.net_correction = net_correction;

    // Just ignore the packet if it's not of a recognized length
    if message.length < NTP_HEADER_LENGTH as i32 || message.length as usize > NTP_PACKET_SIZE {
        debug_log!("Unexpected length");
        return;
    }

    let remote = message.remote_ip;
    ntp_sources::process_rx(&remote, &local_addr, &local_ts, &message.data[..message.length as usize]);
}

/// `read_from_socket()`.
fn read_from_socket(sock_fd: i32, event: i32) {
    let mut flags = 0;

    if event == sched::FILE_EXCEPTION {
        flags |= socket::SCK_FLAG_MSG_ERRQUEUE;
    }

    let messages = socket::receive_messages_all(sock_fd, flags);
    for mut message in messages {
        process_message(&mut message, sock_fd, event);
    }
}

/// `NIO_UnwrapMessage()`: unwrap an NTP message received over PTP, adding the PTP
/// correction to the network correction if the RX duration is known.
pub fn unwrap_message(message: &mut Message, sock_fd: i32, net_correction: &mut f64) -> bool {
    if !is_ptp_socket(sock_fd) {
        return true;
    }

    if message.length as usize <= PTP_NTP_PREFIX_LENGTH {
        debug_log!("Unexpected length");
        return false;
    }

    let msg = &message.data;
    let be16 = |o: usize| u16::from_be_bytes([msg[o], msg[o + 1]]);
    let (type_, version, min_sdoid, domain) = (msg[0], msg[1], msg[5], msg[4]);
    if (type_ != PTP_TYPE_DELAY_REQ && type_ != PTP_TYPE_SYNC)
        || (version != PTP_VERSION_2 && (version != PTP_VERSION_2_1 || min_sdoid != 0))
        || be16(2) as i32 != message.length
        || domain as i32 != conf::with(|c| c.ptp_domain)
        || be16(6) != PTP_FLAG_UNICAST
        || (be16(44) != PTP_TLV_ORGEXT2 && be16(44) != PTP_TLV_ORGEXT21)
        || be16(46) as i32 != 8 + message.length - PTP_NTP_PREFIX_LENGTH as i32
        || msg[48..54] != PTP_IANA_TLV_NTP_MSG
    {
        debug_log!("Unexpected PTP message");
        return false;
    }

    let mut correction = [0u8; 8];
    correction.copy_from_slice(&msg[8..16]);
    let ptp_correction = u64::from_be_bytes(correction) as f64 / ((1 << 16) as f64 * 1.0e9);

    message.data.drain(..PTP_NTP_PREFIX_LENGTH);
    message.length -= PTP_NTP_PREFIX_LENGTH as i32;

    // Use the correction only if the RX duration is known (i.e. HW timestamp)
    if *net_correction > 0.0 {
        *net_correction += ptp_correction;
    }

    debug_log!("Unwrapped PTP->NTP len=", message.length, " corr=", msg::f(c"%.9f", ptp_correction));

    true
}

/// `wrap_message()`.
fn wrap_message(message: &mut Message, sock_fd: i32) -> bool {
    if !is_ptp_socket(sock_fd) {
        return true;
    }

    if !st(|s| s.ptp_message) {
        return false;
    }

    if message.length < NTP_HEADER_LENGTH as i32
        || message.length as usize + PTP_NTP_PREFIX_LENGTH > PTP_NTP_MESSAGE_SIZE
    {
        debug_log!("Unexpected length");
        return false;
    }

    let sequence_id = st(|s| {
        let id = s.ptp_sequence_id;
        s.ptp_sequence_id = id.wrapping_add(1);
        id
    });
    let length = message.length as usize;

    let mut ptp = vec![0u8; PTP_NTP_PREFIX_LENGTH + length];
    ptp[0] = PTP_TYPE_DELAY_REQ;
    ptp[1] = PTP_VERSION_2;
    ptp[2..4].copy_from_slice(&((PTP_NTP_PREFIX_LENGTH + length) as u16).to_be_bytes());
    ptp[4] = conf::with(|c| c.ptp_domain) as u8;
    ptp[6..8].copy_from_slice(&PTP_FLAG_UNICAST.to_be_bytes());
    ptp[30..32].copy_from_slice(&sequence_id.to_be_bytes());
    ptp[44..46].copy_from_slice(&PTP_TLV_ORGEXT2.to_be_bytes());
    ptp[46..48].copy_from_slice(&((8 + length) as u16).to_be_bytes());
    ptp[48..54].copy_from_slice(&PTP_IANA_TLV_NTP_MSG);
    ptp[PTP_NTP_PREFIX_LENGTH..].copy_from_slice(&message.data[..length]);

    message.data = ptp;
    message.length += PTP_NTP_PREFIX_LENGTH as i32;

    debug_log!("Wrapped NTP->PTP len=", message.length - PTP_NTP_PREFIX_LENGTH as i32);

    true
}

/// `NIO_SendPacket()`: send the first `length` bytes of `packet` to the remote
/// address from the local address.
pub fn send_packet(
    packet: &[u8],
    remote_addr: &IpSockAddr,
    local_addr: &LocalAddress,
    length: i32,
    process_tx: bool,
) -> bool {
    assert!(st(|s| s.initialised));

    if local_addr.sock_fd == INVALID_SOCK_FD {
        debug_log!("No socket to send to ", util::ip_sock_addr_to_string(remote_addr));
        return false;
    }

    let mut message = Message::new(AddressType::Ip);
    message.data = packet[..length as usize].to_vec();
    message.length = length;

    if !wrap_message(&mut message, local_addr.sock_fd) {
        return false;
    }

    // Specify remote address if the socket is not connected
    if is_server_socket(local_addr.sock_fd) || !st(|s| s.separate_client_sockets) {
        message.remote_ip.ip_addr = remote_addr.ip_addr;
        message.remote_ip.port = remote_addr.port;
    }

    message.local_ip = local_addr.ip_addr;

    // Don't require responses to non-link-local addresses to use the same
    // interface
    message.if_index = if socket::is_link_local_ip_address(&message.remote_ip.ip_addr) {
        local_addr.if_index
    } else {
        socket::INVALID_IF_INDEX
    };

    if process_tx {
        ntp_io_linux::request_tx_timestamp(&mut message, local_addr.sock_fd, remote_addr);
    }

    socket::send_message_to(local_addr.sock_fd, &message, 0)
}
