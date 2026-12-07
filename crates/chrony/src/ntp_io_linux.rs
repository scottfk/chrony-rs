//! `ntp_io_linux.c`: kernel and hardware timestamping of NTP packets on Linux:
//! the timestamping socket options, HW timestamping of interfaces with their PHCs
//! tracked by `hwclock`, the timestamps of received packets and of transmitted
//! packets looped back to the error queue (with saved copies of the messages
//! identified by transmit IDs).

use crate::addressing::{IPADDR_INET4, IPADDR_INET6, IpSockAddr, LocalAddress};
use crate::conf::{self, CNF_HWTS_RXFILTER_ANY, CNF_HWTS_RXFILTER_NONE, CNF_HWTS_RXFILTER_NTP, CNF_HWTS_RXFILTER_PTP};
use crate::hwclock::HwClock;
use crate::ntp::NTP_HEADER_LENGTH;
use crate::ntp::TimestampSource;
use crate::ntp_core::LocalTimestamp;
use crate::ntp_io::{self, PTP_NTP_MESSAGE_SIZE};
use crate::sched::{self, TimeoutClass, TimeoutId};
use crate::socket::{self, INVALID_IF_INDEX, Message};
use crate::sys::linux_ts::{self as ts, HwTstampConfig};
use crate::util::{self, Timespec};
use crate::{debug_log, local, log, log_fatal, msg, ntp_sources, sys, sys_linux};
use std::cell::RefCell;

struct Interface {
    name: Vec<u8>,
    if_index: i32,
    phc_fd: i32,
    phc_mode: i32,
    phc_nocrossts: bool,
    /// Link speed in mbit/s.
    link_speed: i32,
    /// Start of UDP data at layer 2 for IPv4 and IPv6.
    l2_udp4_ntp_start: i32,
    l2_udp6_ntp_start: i32,
    /// Compensation of errors in TX and RX timestamping.
    tx_comp: f64,
    rx_comp: f64,
    clock: HwClock,
    maxpoll: i32,
    poll_timeout_id: TimeoutId,
}

/// Number of PHC readings per HW clock sample.
const PHC_READINGS: i32 = 25;

/// Minimum and maximum interval between PHC readings.
const MIN_PHC_POLL: i32 = -6;
const MAX_PHC_POLL: i32 = 20;

/// Maximum acceptable offset between SW/HW and daemon timestamp.
const MAX_TS_DELAY: f64 = 1.0;

/// Transmit IDs start at a non-zero value to detect missing kernel support.
const MIN_SAVED_TX_ID: u32 = 0x1000;

const INVALID_SOCK_FD: i32 = -3;

#[derive(Clone)]
struct SavedTxMessage {
    tx_id: u32,
    length: i32,
    remote_addr: IpSockAddr,
    message: Vec<u8>,
}

struct State {
    interfaces: Vec<Interface>,
    /// RX/TX and TX-specific timestamping socket options.
    ts_flags: i32,
    ts_tx_flags: i32,
    /// Whether the socket options can't be changed in control messages.
    permanent_ts_options: bool,
    /// Unbound socket keeping the kernel RX timestamping permanently enabled in
    /// order to avoid a race between receiving a server response and the kernel
    /// starting to timestamp received packets after enabling the timestamping and
    /// sending a request.
    dummy_rxts_socket: i32,
    /// Ring buffer of transmitted messages providing data missing for processing
    /// of transmit timestamps.
    saved_tx_messages: Option<Vec<SavedTxMessage>>,
    last_saved_tx_id: u32,
    logged_small_buffers: bool,
}

thread_local! {
    static STATE: RefCell<State> = const {
        RefCell::new(State {
            interfaces: Vec::new(),
            ts_flags: 0,
            ts_tx_flags: 0,
            permanent_ts_options: false,
            dummy_rxts_socket: INVALID_SOCK_FD,
            saved_tx_messages: None,
            last_saved_tx_id: 0,
            logged_small_buffers: false,
        })
    };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// `add_interface()`.
fn add_interface(conf_iface: &conf::HwTsInterface) -> bool {
    // Check if the interface was not already added
    if st(|s| s.interfaces.iter().any(|i| i.name == conf_iface.name)) {
        return true;
    }

    let sock_fd = socket::open_udp_socket(None, None, None, 0);
    if sock_fd < 0 {
        return false;
    }

    let if_index = match ts::if_index(sock_fd, &conf_iface.name) {
        Ok(i) => i,
        Err(e) => {
            if let Some(e) = e {
                debug_log!("ioctl(", "SIOCGIFINDEX", ") failed : ", sys::strerror(e));
            }
            socket::close_socket(sock_fd);
            return false;
        }
    };

    let (ts_info, name) = match ts::ethtool_ts_info(sock_fd, &conf_iface.name) {
        Ok(r) => r,
        Err(e) => {
            if let Some(e) = e {
                debug_log!("ioctl(", "SIOCETHTOOL", ") failed : ", sys::strerror(e));
            }
            socket::close_socket(sock_fd);
            return false;
        }
    };

    let req_hwts_flags = (ts::SOF_TIMESTAMPING_RX_HARDWARE
        | ts::SOF_TIMESTAMPING_TX_HARDWARE
        | ts::SOF_TIMESTAMPING_RAW_HARDWARE) as u32;
    if (ts_info.so_timestamping & req_hwts_flags) != req_hwts_flags {
        debug_log!("HW timestamping not supported on ", &name[..]);
        socket::close_socket(sock_fd);
        return false;
    }

    if ts_info.phc_index < 0 {
        debug_log!("PHC missing on ", &name[..]);
        socket::close_socket(sock_fd);
        return false;
    }

    let has = |f: i32| ts_info.rx_filters & (1 << f) != 0;
    let rx_filter = match conf_iface.rxfilter {
        CNF_HWTS_RXFILTER_ANY => {
            if has(ts::HWTSTAMP_FILTER_NTP_ALL) {
                ts::HWTSTAMP_FILTER_NTP_ALL
            } else if has(ts::HWTSTAMP_FILTER_ALL) {
                ts::HWTSTAMP_FILTER_ALL
            } else {
                ts::HWTSTAMP_FILTER_NONE
            }
        }
        CNF_HWTS_RXFILTER_NONE => ts::HWTSTAMP_FILTER_NONE,
        CNF_HWTS_RXFILTER_NTP => ts::HWTSTAMP_FILTER_NTP_ALL,
        CNF_HWTS_RXFILTER_PTP => {
            if has(ts::HWTSTAMP_FILTER_PTP_V2_L4_EVENT) {
                ts::HWTSTAMP_FILTER_PTP_V2_L4_EVENT
            } else if has(ts::HWTSTAMP_FILTER_PTP_V2_EVENT) {
                ts::HWTSTAMP_FILTER_PTP_V2_EVENT
            } else {
                ts::HWTSTAMP_FILTER_NONE
            }
        }
        _ => ts::HWTSTAMP_FILTER_ALL,
    };

    let mut ts_config = HwTstampConfig { flags: 0, tx_type: ts::HWTSTAMP_TX_ON, rx_filter };

    if let Err(e) = ts::set_hwtstamp(sock_fd, &name, &mut ts_config) {
        let e = e.unwrap_or(0);
        if e == libc::EPERM {
            log!(Err, "ioctl(", "SIOCSHWTSTAMP", ") failed : ", sys::strerror(e));
        } else {
            log!(Debug, "ioctl(", "SIOCSHWTSTAMP", ") failed : ", sys::strerror(e));
        }

        // Check the current timestamping configuration in case this interface
        // allows only reading of the configuration and it was already configured
        // as requested
        if ts::get_hwtstamp(sock_fd, &name, &mut ts_config).is_err()
            || ts_config.tx_type != ts::HWTSTAMP_TX_ON
            || ts_config.rx_filter != rx_filter
        {
            socket::close_socket(sock_fd);
            return false;
        }
    }

    socket::close_socket(sock_fd);

    let phc_fd = sys_linux::open_phc(&name, libc::O_RDONLY);
    if phc_fd < 0 {
        return false;
    }

    let minpoll = conf_iface.minpoll.clamp(MIN_PHC_POLL, MAX_PHC_POLL);
    let iface = Interface {
        name: conf_iface.name.iter().take(ts::IF_NAMESIZE - 1).copied().collect(),
        if_index,
        phc_fd,
        phc_mode: 0,
        phc_nocrossts: conf_iface.nocrossts != 0,
        // Start with 1 gbit and no VLANs or IPv4/IPv6 options
        link_speed: 1000,
        l2_udp4_ntp_start: 42,
        l2_udp6_ntp_start: 62,
        tx_comp: conf_iface.tx_comp,
        rx_comp: conf_iface.rx_comp,
        clock: HwClock::new(
            conf_iface.min_samples,
            conf_iface.max_samples,
            util::log2_to_double(minpoll),
            conf_iface.precision,
        ),
        maxpoll: conf_iface.maxpoll.clamp(minpoll, MAX_PHC_POLL),
        // Do not schedule the first poll timeout here! Wait for the first HW
        // timestamp.
        poll_timeout_id: 0,
    };

    log!(
        Info,
        "Enabled HW timestamping ",
        if ts_config.rx_filter == ts::HWTSTAMP_FILTER_NONE { "(TX only) " } else { "" },
        "on ",
        &iface.name[..]
    );

    st(|s| s.interfaces.push(iface));

    true
}

/// `add_all_interfaces()`.
fn add_all_interfaces(conf_iface_all: &conf::HwTsInterface) -> bool {
    let Some(names) = sys::getifaddrs_names() else {
        debug_log!("getifaddrs() failed : ", sys::strerror(sys::errno()));
        return false;
    };

    let mut r = false;
    for name in names {
        let conf_iface = conf::HwTsInterface { name, ..conf_iface_all.clone() };
        if add_interface(&conf_iface) {
            r = true;
        }
    }

    // Return success if at least one interface was added
    r
}

/// `update_interface_speed()`.
fn update_interface_speed(idx: usize) {
    let sock_fd = socket::open_udp_socket(None, None, None, 0);
    if sock_fd < 0 {
        return;
    }

    let name = st(|s| s.interfaces[idx].name.clone());
    let r = ts::ethtool_speed(sock_fd, &name);
    socket::close_socket(sock_fd);
    let link_speed = match r {
        Ok(speed) => speed as i32,
        Err(e) => {
            debug_log!("ioctl(", "SIOCETHTOOL", ") failed : ", sys::strerror(e.unwrap_or(0)));
            return;
        }
    };

    // Ignore an unknown speed to keep the last known value
    if link_speed <= 0 {
        return;
    }

    st(|s| {
        let iface = &mut s.interfaces[idx];
        if iface.link_speed != link_speed {
            iface.link_speed = link_speed;
            debug_log!("Updated speed of ", &iface.name[..], " to ", link_speed, " Mb/s");
        }
    });
}

/// `check_timestamping_option()`.
fn check_timestamping_option(option: i32) -> bool {
    let sock_fd = socket::open_udp_socket(None, None, None, 0);
    if sock_fd < 0 {
        return false;
    }

    let r = socket::set_int_option(sock_fd, libc::SOL_SOCKET, libc::SO_TIMESTAMPING, option);
    socket::close_socket(sock_fd);
    r
}

/// `open_dummy_socket()`.
fn open_dummy_socket() -> i32 {
    let sock_fd = socket::open_udp_socket(None, None, None, 0);
    if sock_fd < 0 {
        return INVALID_SOCK_FD;
    }

    let mut events = 0;
    if !set_timestamp_socket_options(sock_fd, true, &mut events) {
        socket::close_socket(sock_fd);
        return INVALID_SOCK_FD;
    }

    sock_fd
}

/// `NIO_Linux_Initialise()`.
pub fn initialise() {
    st(|s| s.interfaces.clear());

    // Enable HW timestamping on specified interfaces. If "*" was specified, try
    // all interfaces. If no interface was specified, enable SW timestamping.
    let conf_ifaces = conf::with(|c| c.hwts_interfaces.clone());
    let mut hwts = false;
    for conf_iface in conf_ifaces.iter() {
        if conf_iface.name == b"*" {
            continue;
        }
        if !add_interface(conf_iface) {
            log_fatal!("Could not enable HW timestamping on ", &conf_iface.name[..]);
        }
        hwts = true;
    }

    if let Some(conf_iface) = conf_ifaces.iter().find(|i| i.name == b"*")
        && add_all_interfaces(conf_iface)
    {
        hwts = true;
    }

    let mut ts_flags = ts::SOF_TIMESTAMPING_SOFTWARE | ts::SOF_TIMESTAMPING_RX_SOFTWARE;
    let mut ts_tx_flags = ts::SOF_TIMESTAMPING_TX_SOFTWARE;

    if hwts {
        ts_flags |= ts::SOF_TIMESTAMPING_RAW_HARDWARE | ts::SOF_TIMESTAMPING_RX_HARDWARE;
        ts_tx_flags |= ts::SOF_TIMESTAMPING_TX_HARDWARE;
        if check_timestamping_option(ts::SOF_TIMESTAMPING_OPT_PKTINFO) {
            ts_flags |= ts::SOF_TIMESTAMPING_OPT_PKTINFO;
        }
        if check_timestamping_option(ts::SOF_TIMESTAMPING_OPT_TX_SWHW) {
            ts_flags |= ts::SOF_TIMESTAMPING_OPT_TX_SWHW;
        }
    }

    st(|s| {
        s.saved_tx_messages = None;
        s.last_saved_tx_id = 0;
    });

    let tx_buffers = conf::with(|c| c.max_tx_buffers);
    if tx_buffers > 0 {
        // Enable identification of packets looped back to the error queue using a
        // 32-bit integer and mapping of the IDs to saved messages to be able to
        // process TX timestamps of packets going out over tunnels or non-Ethernet
        // interfaces, where extract_udp_data() fails, or does not extract the NTP
        // message. If the SCM_TS_OPT_ID control message (setting the ID for given
        // packet) is not supported by the kernel, a zero ID will be received and
        // this functionality disabled in get_saved_tx_message().
        if check_timestamping_option(ts::SOF_TIMESTAMPING_OPT_ID) {
            ts_tx_flags |= ts::SOF_TIMESTAMPING_OPT_ID;
            let empty = SavedTxMessage { tx_id: 0, length: 0, remote_addr: IpSockAddr::default(), message: Vec::new() };
            st(|s| s.saved_tx_messages = Some(vec![empty; tx_buffers as usize]));
        } else {
            log!(Warn, "Transmit ID not supported");
        }
    }

    // Enable IP_PKTINFO in messages looped back to the error queue
    ts_flags |= ts::SOF_TIMESTAMPING_OPT_CMSG;

    // Kernels before 4.7 ignore timestamping flags set in control messages
    let permanent_ts_options = !sys_linux::check_kernel_version(4, 7);

    st(|s| {
        s.ts_flags = ts_flags;
        s.ts_tx_flags = ts_tx_flags;
        s.permanent_ts_options = permanent_ts_options;
        s.dummy_rxts_socket = INVALID_SOCK_FD;
    });
}

/// `NIO_Linux_Finalise()`.
pub fn finalise() {
    let (dummy, interfaces) = st(|s| {
        s.saved_tx_messages = None;
        (s.dummy_rxts_socket, std::mem::take(&mut s.interfaces))
    });

    if dummy != INVALID_SOCK_FD {
        socket::close_socket(dummy);
    }

    for iface in interfaces {
        sched::remove_timeout(iface.poll_timeout_id);
        let fd = iface.phc_fd;
        drop(iface.clock);
        sys::close(fd);
    }
}

/// `NIO_Linux_IsHwTsEnabled()`.
pub fn is_hw_ts_enabled() -> bool {
    st(|s| !s.interfaces.is_empty())
}

/// `NIO_Linux_SetTimestampSocketOptions()`: false if timestamping is disabled.
pub fn set_timestamp_socket_options(sock_fd: i32, client_only: bool, events: &mut i32) -> bool {
    let (ts_flags, ts_tx_flags, permanent) = st(|s| (s.ts_flags, s.ts_tx_flags, s.permanent_ts_options));
    if ts_flags == 0 {
        return false;
    }

    // Enable SCM_TIMESTAMPING control messages and the socket's error queue in
    // order to receive our transmitted packets with more accurate timestamps
    let mut flags = ts_flags;
    if client_only || permanent {
        flags |= ts_tx_flags;
    }

    if !socket::set_int_option(sock_fd, libc::SOL_SOCKET, ts::SO_SELECT_ERR_QUEUE, 1) {
        st(|s| s.ts_flags = 0);
        return false;
    }

    if !socket::set_int_option(sock_fd, libc::SOL_SOCKET, libc::SO_TIMESTAMPING, flags) {
        st(|s| s.ts_flags = 0);
        return false;
    }

    *events |= sched::FILE_EXCEPTION;
    true
}

/// `get_interface()`.
fn get_interface(if_index: i32) -> Option<usize> {
    st(|s| s.interfaces.iter().position(|i| i.if_index == if_index))
}

/// `poll_timeout()`.
fn poll_timeout(idx: usize) {
    st(|s| s.interfaces[idx].poll_timeout_id = 0);
    let now = sched::get_last_event_time().0;
    poll_phc(idx, &now);
}

/// `poll_phc()`.
fn poll_phc(idx: usize, now: &Timespec) {
    let (needs, fd, nocrossts, mut mode, old_id, maxpoll, n_ifaces) = st(|s| {
        let i = &s.interfaces[idx];
        (
            i.clock.needs_new_sample(now),
            i.phc_fd,
            i.phc_nocrossts,
            i.phc_mode,
            i.poll_timeout_id,
            i.maxpoll,
            s.interfaces.len(),
        )
    });
    if !needs {
        return;
    }

    debug_log!(
        "Polling PHC on ",
        st(|s| s.interfaces[idx].name.clone()),
        if old_id != 0 { " before timeout" } else { "" }
    );

    let readings = sys_linux::get_phc_readings_in_mode(fd, nocrossts, &mut mode, PHC_READINGS);
    st(|s| s.interfaces[idx].phc_mode = mode);

    // Add timeout for the next poll in case no HW timestamp will be captured
    // between the minpoll and maxpoll. Separate reading of different PHCs to avoid
    // long intervals between handling I/O events.
    sched::remove_timeout(old_id);
    let interval = util::log2_to_double(maxpoll);
    let id = sched::add_timeout_in_class(
        interval,
        interval / n_ifaces as f64 / 4.0,
        0.1,
        TimeoutClass::PhcPoll,
        Box::new(move || poll_timeout(idx)),
    );
    st(|s| s.interfaces[idx].poll_timeout_id = id);

    if readings.is_empty() {
        return;
    }

    let sample = st(|s| s.interfaces[idx].clock.process_readings(&readings));
    let Some(sample) = sample else {
        return;
    };
    if sample.quality <= 0 {
        return;
    }

    let (sample_local_ts, local_err) = local::cook_time(&sample.local_ts, true);
    st(|s| s.interfaces[idx].clock.accumulate_sample(&sample.hw_ts, &sample_local_ts, sample.err + local_err));

    update_interface_speed(idx);
}

/// `process_hw_timestamp()`.
fn process_hw_timestamp(
    idx: usize,
    hw_ts: &mut Timespec,
    local_ts: &mut LocalTimestamp,
    rx_ntp_length: i32,
    family: u16,
    mut l2_length: i32,
) {
    let mut rx_correction = 0.0;

    poll_phc(idx, &local_ts.ts);

    let (link_speed, l2_4, l2_6, tx_comp, rx_comp) = st(|s| {
        let i = &s.interfaces[idx];
        (i.link_speed, i.l2_udp4_ntp_start, i.l2_udp6_ntp_start, i.tx_comp, i.rx_comp)
    });

    // We need to transpose RX timestamps as hardware timestamps are normally
    // preamble timestamps and RX timestamps in NTP are supposed to be trailer
    // timestamps. If we don't know the length of the packet at layer 2, we make an
    // assumption that UDP data start at the same position as in the last
    // transmitted packet which had a HW TX timestamp.
    if rx_ntp_length != 0 && link_speed != 0 {
        if l2_length == 0 {
            l2_length = (if family == IPADDR_INET4 { l2_4 } else { l2_6 }) + rx_ntp_length;
        }

        // Include the frame check sequence (FCS)
        l2_length += 4;

        rx_correction = l2_length as f64 / (1.0e6 / 8.0 * link_speed as f64);

        *hw_ts = util::add_double_to_timespec(hw_ts, rx_correction);
    }

    let Some((mut ts, local_err)) = st(|s| s.interfaces[idx].clock.cook_time(hw_ts)) else {
        return;
    };

    if rx_ntp_length == 0 && tx_comp != 0.0 {
        ts = util::add_double_to_timespec(&ts, tx_comp);
    } else if rx_ntp_length != 0 && rx_comp != 0.0 {
        ts = util::add_double_to_timespec(&ts, -rx_comp);
    }

    let ts_delay = util::diff_timespecs_to_double(&local_ts.ts, &ts);

    if ts_delay.abs() > MAX_TS_DELAY {
        debug_log!("Unacceptable timestamp delay ", msg::f(c"%.9f", ts_delay));
        return;
    }

    local_ts.ts = ts;
    local_ts.err = local_err;
    local_ts.source = TimestampSource::Hardware;
    local_ts.rx_duration = rx_correction;
    // Network correction needs to include the RX duration to avoid asymmetric
    // correction with asymmetric link speeds
    local_ts.net_correction = rx_correction;
}

/// `process_sw_timestamp()`.
fn process_sw_timestamp(sw_ts: &Timespec, local_ts: &mut LocalTimestamp) {
    let (ts, local_err) = local::cook_time(sw_ts, true);
    let ts_delay = util::diff_timespecs_to_double(&local_ts.ts, &ts);

    if ts_delay.abs() > MAX_TS_DELAY {
        debug_log!("Unacceptable timestamp delay ", msg::f(c"%.9f", ts_delay));
        return;
    }

    local_ts.ts = ts;
    local_ts.err = local_err;
    local_ts.source = TimestampSource::Kernel;
}

/// `save_tx_message()`.
fn save_tx_message(message: &mut Message, remote_addr: &IpSockAddr) {
    st(|s| {
        let Some(saved) = s.saved_tx_messages.as_mut() else {
            return;
        };
        if saved.is_empty() || message.length as usize > PTP_NTP_MESSAGE_SIZE {
            return;
        }

        s.last_saved_tx_id = s.last_saved_tx_id.wrapping_add(1);
        if s.last_saved_tx_id < MIN_SAVED_TX_ID {
            s.last_saved_tx_id = MIN_SAVED_TX_ID;
        }

        let n = saved.len();
        let saved_msg = &mut saved[(s.last_saved_tx_id % n as u32) as usize];
        saved_msg.tx_id = s.last_saved_tx_id;
        saved_msg.length = message.length;
        saved_msg.remote_addr = *remote_addr;
        saved_msg.message = message.data[..message.length as usize].to_vec();

        message.timestamp.tx_id = saved_msg.tx_id;
    });
}

/// `get_saved_tx_message()`.
fn get_saved_tx_message(message: &mut Message) -> bool {
    enum R {
        NoBuffers,
        Unsupported,
        TooSmall,
        Found(SavedTxMessage),
    }
    let r = st(|s| {
        let Some(saved) = s.saved_tx_messages.as_ref() else {
            return R::NoBuffers;
        };
        if message.timestamp.tx_id < MIN_SAVED_TX_ID {
            s.saved_tx_messages = None;
            s.ts_tx_flags &= !ts::SOF_TIMESTAMPING_OPT_ID;
            return R::Unsupported;
        }
        let saved_msg = &saved[(message.timestamp.tx_id % saved.len() as u32) as usize];
        if message.timestamp.tx_id != saved_msg.tx_id {
            if s.logged_small_buffers {
                return R::NoBuffers;
            }
            s.logged_small_buffers = true;
            return R::TooSmall;
        }
        R::Found(saved_msg.clone())
    });

    match r {
        R::NoBuffers => false,
        R::Unsupported => {
            log!(Warn, "Transmit ID not supported");
            false
        }
        R::TooSmall => {
            log!(Warn, "maxtxbuffers too small");
            false
        }
        R::Found(saved) => {
            message.data = saved.message;
            message.length = saved.length;
            message.remote_ip = saved.remote_addr;
            true
        }
    }
}

/// `extract_udp_data()`: the UDP data of a layer-2 message (Ethernet with optional
/// VLAN tags) and its destination address and port.
fn extract_udp_data(message: &mut Message) -> bool {
    let data = &message.data;
    let mut len = message.length as usize;
    let mut off = 0usize;
    let remote_addr = &mut message.remote_ip;

    // Skip MACs
    if len < 12 {
        return false;
    }
    len -= 12;
    off += 12;

    // Skip VLAN tag(s) if present
    while len >= 4 && data[off] == 0x81 && data[off + 1] == 0x00 {
        len -= 4;
        off += 4;
    }

    // Skip IPv4 or IPv6 ethertype
    if len < 2 || !((data[off] == 0x08 && data[off + 1] == 0x00) || (data[off] == 0x86 && data[off + 1] == 0xdd)) {
        return false;
    }
    len -= 2;
    off += 2;

    let be16 = |o: usize| u16::from_be_bytes([data[o], data[o + 1]]);

    // Parse destination address and port from IPv4/IPv6 and UDP headers
    if len >= 20 && data[off] >> 4 == 4 {
        let ihl = ((data[off] & 0xf) * 4) as usize;

        if len < ihl + 8 || data[off + 9] != 17 {
            return false;
        }

        let addr = u32::from_be_bytes([data[off + 16], data[off + 17], data[off + 18], data[off + 19]]);
        remote_addr.ip_addr.set_in4(addr);
        remote_addr.port = be16(off + ihl + 2);
        remote_addr.ip_addr.family = IPADDR_INET4;
        len -= ihl + 8;
        off += ihl + 8;
    } else if len >= 48 && data[off] >> 4 == 6 {
        let mut next_header = data[off + 6];

        remote_addr.ip_addr.addr.copy_from_slice(&data[off + 24..off + 40]);
        len -= 40;
        off += 40;

        // Skip IPv6 extension headers if present
        while next_header != 17 {
            let eh_len = match next_header {
                // Fragment Header: process only the first fragment
                44 => {
                    if be16(off + 2) >> 3 != 0 {
                        return false;
                    }
                    8
                }
                // Hop-by-Hop Options, Routing Header, Destination Options, Mobility
                // Header
                0 | 43 | 60 | 135 => 8 * (data[off + 1] as usize + 1),
                // Authentication Header
                51 => 4 * (data[off + 1] as usize + 2),
                _ => return false,
            };

            if eh_len < 8 || len < eh_len + 8 {
                return false;
            }

            next_header = data[off];
            len -= eh_len;
            off += eh_len;
        }

        remote_addr.port = be16(off + 2);
        remote_addr.ip_addr.family = IPADDR_INET6;
        len -= 8;
        off += 8;
    } else {
        return false;
    }

    // Move the message to fix alignment of its fields
    message.data = message.data[off..off + len].to_vec();
    message.length = len as i32;

    true
}

/// `NIO_Linux_ProcessMessage()`: true if the message was consumed here (a
/// transmitted message from the error queue).
pub fn process_message(
    message: &mut Message,
    local_addr: &LocalAddress,
    local_ts: &mut LocalTimestamp,
    event: i32,
) -> bool {
    let is_tx = event == sched::FILE_EXCEPTION;
    let mut iface = None;

    let mut ts_if_index = message.timestamp.if_index;
    if ts_if_index == INVALID_IF_INDEX {
        ts_if_index = message.if_index;
    }
    let l2_length = message.timestamp.l2_length;

    if !util::is_zero_timespec(&message.timestamp.hw) {
        iface = get_interface(ts_if_index);
        if let Some(idx) = iface {
            let mut hw = message.timestamp.hw;
            process_hw_timestamp(
                idx,
                &mut hw,
                local_ts,
                if !is_tx { message.length } else { 0 },
                message.remote_ip.ip_addr.family,
                l2_length,
            );
            message.timestamp.hw = hw;
        } else {
            debug_log!("HW clock not found for interface ", ts_if_index);
        }
    }

    if local_ts.source == TimestampSource::Daemon
        && !util::is_zero_timespec(&message.timestamp.kernel)
        && (!is_tx || util::is_zero_timespec(&message.timestamp.hw))
    {
        process_sw_timestamp(&message.timestamp.kernel, local_ts);
    }

    // If the kernel is slow with enabling RX timestamping, open a dummy socket to
    // keep the kernel RX timestamping permanently enabled
    if !is_tx && local_ts.source == TimestampSource::Daemon && st(|s| s.ts_flags) != 0 {
        debug_log!("Missing kernel RX timestamp");
        if st(|s| s.dummy_rxts_socket) == INVALID_SOCK_FD {
            let fd = open_dummy_socket();
            st(|s| s.dummy_rxts_socket = fd);
        }
    }

    // Return the message if it's not received from the error queue
    if !is_tx {
        return false;
    }

    // The data from the error queue includes all layers up to UDP. We have to
    // extract the UDP data and also the destination address with port as there
    // currently doesn't seem to be a better way to get them both.
    let l2_length = message.length;

    if get_saved_tx_message(message) {
        debug_log!(
            "Found saved message for ",
            util::ip_sock_addr_to_string(&message.remote_ip),
            " fd=",
            local_addr.sock_fd,
            " len=",
            message.length
        );
    } else if extract_udp_data(message) {
        debug_log!(
            "Extracted message for ",
            util::ip_sock_addr_to_string(&message.remote_ip),
            " fd=",
            local_addr.sock_fd,
            " len=",
            message.length
        );
    } else {
        debug_log!("Could not extract message");
        return true;
    }

    // Update assumed position of UDP data at layer 2 for next received packet
    if let Some(idx) = iface
        && message.length != 0
    {
        st(|s| {
            let i = &mut s.interfaces[idx];
            if message.remote_ip.ip_addr.family == IPADDR_INET4 {
                i.l2_udp4_ntp_start = l2_length - message.length;
            } else if message.remote_ip.ip_addr.family == IPADDR_INET6 {
                i.l2_udp6_ntp_start = l2_length - message.length;
            }
        });
    }

    // Drop the message if it has no timestamp or its processing failed
    if local_ts.source == TimestampSource::Daemon {
        debug_log!("Missing TX timestamp");
        return true;
    }

    let mut c = 0.0;
    if !ntp_io::unwrap_message(message, local_addr.sock_fd, &mut c) {
        return true;
    }

    if message.length < NTP_HEADER_LENGTH as i32 || message.length as usize > crate::ntp::NTP_PACKET_SIZE {
        return true;
    }

    let remote = message.remote_ip;
    ntp_sources::process_tx(&remote, local_addr, local_ts, &message.data[..message.length as usize]);

    true
}

/// `NIO_Linux_RequestTxTimestamp()`.
pub fn request_tx_timestamp(message: &mut Message, sock_fd: i32, remote_addr: &IpSockAddr) {
    if st(|s| s.ts_flags) == 0 {
        return;
    }

    save_tx_message(message, remote_addr);

    // Check if TX timestamping is disabled on this socket
    if st(|s| s.permanent_ts_options) || !ntp_io::is_server_socket(sock_fd) {
        return;
    }

    message.timestamp.tx_flags = st(|s| s.ts_tx_flags);
}
