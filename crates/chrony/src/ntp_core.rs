//! `ntp_core.c`: the NTP protocol. This is its server side: parsing of packets,
//! responses to clients and symmetric peers that aren't our sources (with
//! authentication, extension fields, the interleaved mode, rate limiting and KoD
//! through `clientlog`), the access restrictions and the broadcast destinations.
//! The source instances (`NCR_Instance`) come with the client side in phase 4.

use crate::addressing::{
    INVALID_IF_INDEX, IPADDR_INET4, IPADDR_INET6, IPADDR_UNSPEC, IpAddr, IpSockAddr, LocalAddress,
};
use crate::addrfilt::AuthTable;
use crate::clientlog::{self, Limit, Service};
use crate::local::{self, ChangeType, HandlerId};
use crate::ntp::{
    self, MODE_ACTIVE, MODE_BROADCAST, MODE_CLIENT, MODE_PASSIVE, MODE_SERVER, MODE_UNDEFINED, NTP_EF_EXP_MONO_ROOT,
    NTP_EF_EXP_MONO_ROOT_MAGIC, NTP_EF_FLAG_EXP_MONO_ROOT, NTP_EF_FLAG_NET_CORRECTION, NTP_EF_NET_CORRECTION,
    NTP_EF_NTS_AUTH_AND_EEF, NTP_EF_NTS_COOKIE, NTP_EF_NTS_COOKIE_PLACEHOLDER, NTP_EF_NTS_UNIQUE_IDENTIFIER,
    NTP_HEADER_LENGTH, NTP_INVALID_STRATUM, NTP_MAX_STRATUM, NTP_MAX_V4_MAC_LENGTH, NTP_MIN_MAC_LENGTH, NTP_PORT,
    NTP_REFID_SMOOTH, NTP_VERSION, NtpAuthMode, NtpLeap, NtpPacket, PacketInfo, TimestampSource,
};
use crate::ntp_auth::{self, AuthInstance};
use crate::reference::{self, LeapMode};
use crate::sched::{self, TimeoutClass};
use crate::util::{self, NtpInt64, Timespec};
use crate::{cconv, conf, debug_log, log, logging, msg, ntp_ext, ntp_io, smooth};
use std::cell::RefCell;
use std::rc::Rc;

/// `NTP_Local_Timestamp`.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct LocalTimestamp {
    pub ts: Timespec,
    pub err: f64,
    pub source: TimestampSource,
    pub rx_duration: f64,
    pub net_correction: f64,
}

/// Spacing required between samples for any two servers/peers (to minimize
/// risk of network collisions) (in seconds).
const MIN_SAMPLING_SEPARATION: f64 = 0.002;
const MAX_SAMPLING_SEPARATION: f64 = 0.2;

/// Randomness added to spacing between samples for one server/peer.
const SAMPLING_RANDOMNESS: f64 = 0.02;

/// Compatible NTP protocol versions.
const NTP_MAX_COMPAT_VERSION: i32 = NTP_VERSION;
const NTP_MIN_COMPAT_VERSION: i32 = 1;

/// Maximum acceptable delay in transmission for timestamp correction.
const MAX_TX_DELAY: f64 = 1.0;

/// Minimum and maximum allowed poll interval.
pub const MIN_POLL: i32 = -7;
pub const MAX_POLL: i32 = 24;

/// Kiss-o'-Death codes.
const KOD_RATE: u32 = 0x52415445; // RATE

/// Invalid socket, different from the one in ntp_io.c.
const INVALID_SOCK_FD: i32 = -2;

/// The size of the `NTP_EFNetCorrection` and `NTP_EFExpMonoRoot` bodies.
const EF_NET_CORRECTION_SIZE: i32 = 24;
const EF_EXP_MONO_ROOT_SIZE: i32 = 24;

struct BroadcastDestination {
    addr: IpSockAddr,
    local_addr: LocalAddress,
    auth: AuthInstance,
    interval: i32,
}

struct State {
    logfileid: logging::FileId,
    log_raw_measurements: bool,
    /// Server IPv4/IPv6 sockets.
    server_sock_fd4: i32,
    server_sock_fd6: i32,
    access_auth_table: AuthTable,
    /// Current offset between monotonic and cooked time, and its epoch ID which
    /// is reset on clock steps.
    server_mono_offset: f64,
    server_mono_epoch: u32,
    broadcasts: Vec<BroadcastDestination>,
    handler: Option<HandlerId>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State {
        logfileid: -1,
        log_raw_measurements: false,
        server_sock_fd4: INVALID_SOCK_FD,
        server_sock_fd6: INVALID_SOCK_FD,
        access_auth_table: AuthTable::new(),
        server_mono_offset: 0.0,
        server_mono_epoch: 0,
        broadcasts: Vec::new(),
        handler: None,
    });
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// `do_time_checks()`.
fn do_time_checks() {
    let warning_advance: i64 = 3600 * 24 * 365 * 10; // 10 years

    // Check that time before NTP_ERA_SPLIT underflows correctly
    let ts1 = Timespec { tv_sec: util::NTP_ERA_SPLIT, tv_nsec: 1 };
    let ts2 = Timespec { tv_sec: util::NTP_ERA_SPLIT - 1, tv_nsec: 1 };
    let ts1 = util::ntp64_to_timespec(&util::timespec_to_ntp64(&ts1, None));
    let ts2 = util::ntp64_to_timespec(&util::timespec_to_ntp64(&ts2, None));
    assert!(ts1.tv_sec == util::NTP_ERA_SPLIT && ts1.tv_sec + (1i64 << 32) - 1 == ts2.tv_sec);

    let now = local::read_raw_time();
    if ts2.tv_sec - now.tv_sec < warning_advance {
        log!(Warn, "Assumed NTP time ends at ", util::time_to_log_form(ts2.tv_sec), "!");
    }
}

/// `zero_local_timestamp()`.
fn zero_local_timestamp() -> LocalTimestamp {
    LocalTimestamp::default()
}

/// `handle_slew()`.
fn handle_slew(_raw: &Timespec, _cooked: &Timespec, _dfreq: f64, doffset: f64, change_type: ChangeType) {
    if change_type == ChangeType::Adjust {
        st(|s| s.server_mono_offset += doffset);
    } else {
        let mut b = [0u8; 4];
        util::get_random_bytes(&mut b);
        st(|s| {
            s.server_mono_epoch = u32::from_ne_bytes(b);
            s.server_mono_offset = 0.0;
        });
    }
}

/// `NCR_Initialise()`.
pub fn initialise() {
    do_time_checks();

    let (log, raw) = conf::with(|c| (c.do_log_measurements != 0, c.raw_measurements != 0));
    let logfileid = if log {
        logging::file_open(
            b"measurements",
            b"   Date (UTC) Time     IP Address   L St 123 567 ABCD  LP RP Score    Offset  Peer del. Peer disp.  Root del. Root disp. Refid     MTxRx",
        )
    } else {
        -1
    };

    st(|s| {
        s.logfileid = logfileid;
        s.log_raw_measurements = raw;
        s.access_auth_table = AuthTable::new();
        s.broadcasts = Vec::new();

        // Server socket will be opened when access is allowed
        s.server_sock_fd4 = INVALID_SOCK_FD;
        s.server_sock_fd6 = INVALID_SOCK_FD;
    });

    let id = local::add_parameter_change_handler(Rc::new(handle_slew));
    st(|s| s.handler = Some(id));
    handle_slew(&Timespec::default(), &Timespec::default(), 0.0, 0.0, ChangeType::UnknownStep);
}

/// `NCR_Finalise()`.
pub fn finalise() {
    if let Some(id) = st(|s| s.handler.take()) {
        local::remove_parameter_change_handler(id);
    }

    let (fd4, fd6, broadcasts) = st(|s| (s.server_sock_fd4, s.server_sock_fd6, std::mem::take(&mut s.broadcasts)));
    if fd4 != INVALID_SOCK_FD {
        ntp_io::close_server_socket(fd4);
    }
    if fd6 != INVALID_SOCK_FD {
        ntp_io::close_server_socket(fd6);
    }

    for b in broadcasts {
        ntp_io::close_server_socket(b.local_addr.sock_fd);
    }

    st(|s| s.access_auth_table = AuthTable::new());
}

/// `get_separation()`.
fn get_separation(poll: i32) -> f64 {
    assert!((MIN_POLL..=MAX_POLL).contains(&poll));

    // Allow up to 8 sources using the same short interval to not be limited by
    // the separation
    let separation = util::log2_to_double(poll - 3);

    cconv::clamp(MIN_SAMPLING_SEPARATION, separation, MAX_SAMPLING_SEPARATION)
}

/// `add_ef_mono_root()`.
fn add_ef_mono_root(
    message: &mut NtpPacket,
    info: &mut PacketInfo,
    rx: Option<&Timespec>,
    root_delay: f64,
    root_dispersion: f64,
) -> bool {
    let mut ef = [0u8; EF_EXP_MONO_ROOT_SIZE as usize];
    ef[0..4].copy_from_slice(&NTP_EF_EXP_MONO_ROOT_MAGIC.to_be_bytes());

    if info.mode != MODE_CLIENT {
        let (mono_offset, mono_epoch) = st(|s| (s.server_mono_offset, s.server_mono_epoch));
        ef[4..8].copy_from_slice(&util::double_to_ntp32f28(root_delay).to_ne_bytes());
        ef[8..12].copy_from_slice(&util::double_to_ntp32f28(root_dispersion).to_ne_bytes());
        let mono_rx = match rx {
            Some(rx) => util::add_double_to_timespec(rx, mono_offset),
            None => Timespec::default(),
        };
        let ts_fuzz = util::get_ntp64_fuzz(message.precision() as i32);
        let ts = util::timespec_to_ntp64(&mono_rx, Some(&ts_fuzz));
        ef[12..16].copy_from_slice(&ts.hi.to_ne_bytes());
        ef[16..20].copy_from_slice(&ts.lo.to_ne_bytes());
        ef[20..24].copy_from_slice(&mono_epoch.to_be_bytes());
    }

    if !ntp_ext::add_field(message, info, NTP_EF_EXP_MONO_ROOT as i32, &ef) {
        debug_log!("Could not add EF");
        return false;
    }

    info.ext_field_flags |= NTP_EF_FLAG_EXP_MONO_ROOT;

    true
}

/// `add_ef_net_correction()`.
fn add_ef_net_correction(message: &mut NtpPacket, info: &mut PacketInfo, local_rx: &LocalTimestamp) -> bool {
    if conf::with(|c| c.ptp_port) == 0 {
        debug_log!("ptpport disabled");
        return true;
    }

    let mut ef = [0u8; EF_NET_CORRECTION_SIZE as usize];

    if info.mode != MODE_CLIENT && local_rx.net_correction > local_rx.rx_duration {
        let c = util::double_to_ntp64(local_rx.net_correction);
        ef[0..4].copy_from_slice(&c.hi.to_ne_bytes());
        ef[4..8].copy_from_slice(&c.lo.to_ne_bytes());
    }

    if !ntp_ext::add_field(message, info, NTP_EF_NET_CORRECTION as i32, &ef) {
        debug_log!("Could not add EF");
        return false;
    }

    info.ext_field_flags |= NTP_EF_FLAG_NET_CORRECTION;

    true
}

/// The received packet a response is for, or the authentication of a request.
#[derive(Debug)]
pub enum Authentication<'a> {
    Request(&'a AuthInstance),
    Response(&'a NtpPacket, &'a PacketInfo),
}

/// `transmit_packet()`.
///
/// `remote_ntp_rx`/`remote_ntp_tx` are the receive and transmit timestamps of the
/// received packet; `local_rx` is the RX time of the received packet; `local_tx`
/// the TX time of the previous packet (the result: of this packet);
/// `local_ntp_rx`/`local_ntp_tx` the receive and transmit timestamps of the
/// previous packet (the result: of this packet).
#[allow(clippy::too_many_arguments)]
pub fn transmit_packet(
    my_mode: i32,
    mut interleaved: bool,
    my_poll: i32,
    mut version: i32,
    kod: u32,
    ext_field_flags: i32,
    auth: Authentication,
    remote_ntp_rx: Option<&NtpInt64>,
    remote_ntp_tx: Option<&NtpInt64>,
    local_rx: &LocalTimestamp,
    local_tx: Option<&mut LocalTimestamp>,
    local_ntp_rx: Option<&mut NtpInt64>,
    local_ntp_tx: Option<&mut NtpInt64>,
    where_to: &IpSockAddr,
    from: &LocalAddress,
) -> bool {
    let mut message = NtpPacket::default();
    let mut smooth_time = false;
    let mut smooth_offset = 0.0;

    // Don't reply with version higher than ours
    if version > NTP_VERSION {
        version = NTP_VERSION;
    }

    // Check if the packet can be formed in the interleaved mode
    if interleaved && (remote_ntp_rx.is_none() || local_tx.as_ref().is_none_or(|t| util::is_zero_timespec(&t.ts))) {
        interleaved = false;
    }

    // Get an initial transmit timestamp. A more accurate timestamp will be taken
    // later in this function.
    let mut local_transmit = sched::get_last_event_time().0;
    let mut local_transmit_err = 0.0;

    let precision;
    let (mut leap_status, mut our_stratum, mut our_ref_id, mut our_ref_time, our_root_delay, our_root_dispersion);
    if my_mode == MODE_CLIENT {
        // Don't reveal local time or state of the clock in client packets
        precision = 32;
        leap_status = NtpLeap::Normal;
        our_stratum = 0;
        our_ref_id = 0;
        our_root_delay = 0.0;
        our_root_dispersion = 0.0;
        our_ref_time = Timespec::default();
    } else {
        let p = reference::get_reference_params(&local_transmit);
        leap_status = p.leap_status;
        our_stratum = p.stratum;
        our_ref_id = p.ref_id;
        our_ref_time = p.ref_time;
        our_root_delay = p.root_delay;
        our_root_dispersion = p.root_dispersion;

        // Get current smoothing offset when sending packet to a client
        if smooth::is_enabled() && (my_mode == MODE_SERVER || my_mode == MODE_BROADCAST) {
            smooth_offset = smooth::get_offset(&local_transmit);
            smooth_time = smooth_offset.abs() > local::get_sys_precision_as_quantum();

            // Suppress leap second when smoothing and slew mode are enabled
            if reference::get_leap_mode() == LeapMode::Slew
                && (leap_status == NtpLeap::InsertSecond || leap_status == NtpLeap::DeleteSecond)
            {
                leap_status = NtpLeap::Normal;
            }
        }

        precision = local::get_sys_precision_as_log();
    }

    let local_receive = if smooth_time && !util::is_zero_timespec(&local_rx.ts) {
        our_ref_id = NTP_REFID_SMOOTH;
        our_ref_time = util::add_double_to_timespec(&our_ref_time, smooth_offset);
        util::add_double_to_timespec(&local_rx.ts, smooth_offset)
    } else {
        local_rx.ts
    };

    if kod != 0 {
        leap_status = NtpLeap::Unsynchronised;
        our_stratum = NTP_INVALID_STRATUM;
        our_ref_id = kod;
    }

    // Generate transmit packet
    message.set_lvm(ntp::lvm(leap_status as i32, version, my_mode));
    // Stratum 16 and larger are invalid
    message.set_stratum(if our_stratum < NTP_MAX_STRATUM { our_stratum as u8 } else { NTP_INVALID_STRATUM as u8 });

    message.set_poll(my_poll as i8);
    message.set_precision(precision as i8);
    message.set_root_delay(util::double_to_ntp32(our_root_delay));
    message.set_root_dispersion(util::double_to_ntp32(our_root_dispersion));
    message.set_reference_id(our_ref_id.to_be());

    // Now fill in timestamps

    message.set_reference_ts(&util::timespec_to_ntp64(&our_ref_time, None));

    // Don't reveal timestamps which are not necessary for the protocol

    if my_mode != MODE_CLIENT || interleaved {
        // Originate - this comes from the last packet the source sent us
        let originate = *if interleaved { remote_ntp_rx } else { remote_ntp_tx }.expect("remote timestamps");
        message.set_originate_ts(&originate);

        loop {
            // Prepare random bits which will be added to the receive timestamp
            let ts_fuzz = util::get_ntp64_fuzz(precision);

            // Receive - this is when we received the last packet from the source.
            // This timestamp will have been adjusted so that it will now look to
            // the source like we have been running on our latest estimate of
            // frequency all along
            let rx = util::timespec_to_ntp64(&local_receive, Some(&ts_fuzz));
            message.set_receive_ts(&rx);

            // Do not send a packet with a non-zero receive timestamp equal to the
            // originate timestamp or previous receive timestamp
            if util::is_zero_ntp64(&rx)
                || !util::is_equal_any_ntp64(&rx, Some(&originate), local_ntp_rx.as_deref(), None)
            {
                break;
            }
        }
    } else {
        message.set_originate_ts(&NtpInt64::default());
        message.set_receive_ts(&NtpInt64::default());
    }

    let Some(mut info) = parse_packet(&message, NTP_HEADER_LENGTH as i32) else {
        return false;
    };

    if ext_field_flags != 0 {
        if ext_field_flags & NTP_EF_FLAG_NET_CORRECTION != 0
            && !add_ef_net_correction(&mut message, &mut info, local_rx)
        {
            return false;
        }
        if ext_field_flags & NTP_EF_FLAG_EXP_MONO_ROOT != 0
            && !add_ef_mono_root(
                &mut message,
                &mut info,
                if smooth_time { None } else { Some(&local_receive) },
                our_root_delay,
                our_root_dispersion,
            )
        {
            return false;
        }
    }

    loop {
        // Prepare random bits which will be added to the transmit timestamp
        let ts_fuzz = util::get_ntp64_fuzz(precision);

        // Get a more accurate transmit timestamp if it needs to be saved in the
        // packet (i.e. in the server, symmetric, and broadcast basic modes)
        if !interleaved && precision < 32 {
            (local_transmit, local_transmit_err) = local::read_cooked_time();
            if smooth_time {
                local_transmit = util::add_double_to_timespec(&local_transmit, smooth_offset);
            }
        }

        let tx_src = if interleaved { local_tx.as_ref().expect("interleaved").ts } else { local_transmit };
        let tx = util::timespec_to_ntp64(&tx_src, Some(&ts_fuzz));
        message.set_transmit_ts(&tx);

        // Do not send a packet with a non-zero transmit timestamp which is equal
        // to any of the following timestamps:
        // - receive (to allow reliable detection of the interleaved mode)
        // - originate (to prevent the packet from being its own valid response in
        //   the symmetric mode)
        // - previous transmit (to invalidate responses to the previous packet)
        // (the precision must be at least -30 to prevent an infinite loop!)
        if util::is_zero_ntp64(&tx)
            || !util::is_equal_any_ntp64(
                &tx,
                Some(&message.receive_ts()),
                Some(&message.originate_ts()),
                local_ntp_tx.as_deref(),
            )
        {
            break;
        }
    }

    // Encode in server timestamps a flag indicating RX timestamp to avoid saving
    // all RX timestamps for detection of interleaved requests
    if my_mode == MODE_SERVER || my_mode == MODE_PASSIVE {
        let mut rx = message.receive_ts();
        rx.lo |= 1u32.to_be();
        message.set_receive_ts(&rx);
        let mut tx = message.transmit_ts();
        tx.lo &= !1u32.to_be();
        message.set_transmit_ts(&tx);
    }

    // Generate the authentication data
    let request_length = match auth {
        Authentication::Request(auth) => {
            if !auth.generate_request_auth(&mut message, &mut info) {
                debug_log!("Could not generate request auth");
                return false;
            }
            None
        }
        Authentication::Response(request, request_info) => {
            if !ntp_auth::generate_response_auth(request, request_info, &mut message, &mut info, where_to, from, kod) {
                debug_log!("Could not generate response auth");
                return false;
            }
            Some(request_info.length)
        }
    };

    if let Some(request_length) = request_length
        && request_length < info.length
    {
        debug_log!("Response longer than request req_len=", request_length, " res_len=", info.length);
        return false;
    }

    // If the transmit timestamp will be saved, get an even more accurate daemon
    // timestamp closer to the transmission
    if local_tx.is_some() {
        (local_transmit, local_transmit_err) = local::read_cooked_time();
    }

    let ret = ntp_io::send_packet(&message.0, where_to, from, info.length, local_tx.is_some());

    if let Some(local_tx) = local_tx {
        if smooth_time {
            local_transmit = util::add_double_to_timespec(&local_transmit, smooth_offset);
        }
        local_tx.ts = local_transmit;
        local_tx.err = local_transmit_err;
        local_tx.source = TimestampSource::Daemon;
        local_tx.rx_duration = 0.0;
        local_tx.net_correction = 0.0;
    }

    if let Some(r) = local_ntp_rx {
        *r = message.receive_ts();
    }
    if let Some(t) = local_ntp_tx {
        *t = message.transmit_ts();
    }

    ret
}

/// `is_zero_data()`.
fn is_zero_data(data: &[u8]) -> bool {
    data.iter().all(|&b| b == 0)
}

/// `is_exp_ef()`.
fn is_exp_ef(packet: &NtpPacket, body: usize, body_length: i32, expected_body_length: i32, magic: u32) -> bool {
    body_length == expected_body_length && packet.be32_at(body) == magic
}

/// `parse_packet()`: the information of a packet of `length` bytes.
pub fn parse_packet(packet: &NtpPacket, length: i32) -> Option<PacketInfo> {
    if length < NTP_HEADER_LENGTH as i32 || !(length as u32).is_multiple_of(4) {
        debug_log!("NTP packet has invalid length ", length);
        return None;
    }

    let mut info = PacketInfo {
        length,
        version: ntp::lvm_to_version(packet.lvm()),
        mode: ntp::lvm_to_mode(packet.lvm()),
        ext_fields: 0,
        ext_field_flags: 0,
        auth_mode: NtpAuthMode::None,
        mac: Default::default(),
    };

    if info.version < NTP_MIN_COMPAT_VERSION || info.version > NTP_MAX_COMPAT_VERSION {
        debug_log!("NTP packet has invalid version ", info.version);
        return None;
    }

    let mut parsed = NTP_HEADER_LENGTH as i32;
    let mut remainder = info.length - parsed;

    // Check if this is a plain NTP packet with no extension fields or MAC
    if remainder <= 0 {
        return Some(info);
    }

    assert!(remainder % 4 == 0);

    // In NTPv3 and older packets don't have extension fields. Anything after the
    // header is assumed to be a MAC.
    if info.version <= 3 {
        info.auth_mode = NtpAuthMode::Symmetric;
        info.mac.start = parsed;
        info.mac.length = remainder;
        info.mac.key_id = packet.be32_at(parsed as usize);

        // Check if it is an MS-SNTP authenticator field or extended authenticator
        // field with zeroes as digest
        if info.version == 3 && info.mac.key_id != 0 {
            let p = parsed as usize;
            if remainder == 20 && is_zero_data(&packet.0[p + 4..p + remainder as usize]) {
                info.auth_mode = NtpAuthMode::Mssntp;
            } else if remainder == 72 && is_zero_data(&packet.0[p + 8..p + remainder as usize]) {
                info.auth_mode = NtpAuthMode::MssntpExt;
            }
        }

        return Some(info);
    }

    // Check for a crypto NAK
    if remainder == 4 && packet.be32_at(parsed as usize) == 0 {
        info.auth_mode = NtpAuthMode::Symmetric;
        info.mac.start = parsed;
        info.mac.length = remainder;
        info.mac.key_id = 0;
        return Some(info);
    }

    // Parse the rest of the NTPv4 packet

    while remainder > 0 {
        // Check if the remaining data is a MAC
        if remainder >= NTP_MIN_MAC_LENGTH as i32 && remainder <= NTP_MAX_V4_MAC_LENGTH as i32 {
            break;
        }

        // Check if this is a valid NTPv4 extension field and skip it
        let Some(ef) = ntp_ext::parse_field(packet, info.length, parsed) else {
            debug_log!("Invalid format");
            return None;
        };

        assert!(ef.length > 0 && ef.length % 4 == 0);

        match ef.type_ as u16 {
            NTP_EF_NTS_UNIQUE_IDENTIFIER
            | NTP_EF_NTS_COOKIE
            | NTP_EF_NTS_COOKIE_PLACEHOLDER
            | NTP_EF_NTS_AUTH_AND_EEF => {
                info.auth_mode = NtpAuthMode::Nts;
            }
            NTP_EF_NET_CORRECTION => {
                if ef.body_length == EF_NET_CORRECTION_SIZE {
                    info.ext_field_flags |= NTP_EF_FLAG_NET_CORRECTION;
                }
            }
            NTP_EF_EXP_MONO_ROOT => {
                if is_exp_ef(packet, ef.body, ef.body_length, EF_EXP_MONO_ROOT_SIZE, NTP_EF_EXP_MONO_ROOT_MAGIC) {
                    info.ext_field_flags |= NTP_EF_FLAG_EXP_MONO_ROOT;
                }
            }
            _ => debug_log!("Unknown extension field type=", msg::x(ef.type_ as u32)),
        }

        info.ext_fields += 1;
        parsed += ef.length;
        remainder = info.length - parsed;
    }

    if remainder == 0 {
        // No MAC
        return Some(info);
    } else if remainder >= NTP_MIN_MAC_LENGTH as i32 {
        info.auth_mode = NtpAuthMode::Symmetric;
        info.mac.start = parsed;
        info.mac.length = remainder;
        info.mac.key_id = packet.be32_at(parsed as usize);
        return Some(info);
    }

    debug_log!("Invalid format");
    None
}

/// `NCR_ProcessRxUnknown()`: a packet from an address that isn't our source.
pub fn process_rx_unknown(remote_addr: &IpSockAddr, local_addr: &LocalAddress, rx_ts: &LocalTimestamp, data: &[u8]) {
    // Ignore the packet if it wasn't received by server socket
    if !ntp_io::is_server_socket(local_addr.sock_fd) {
        debug_log!("NTP request packet received by client socket ", local_addr.sock_fd);
        return;
    }

    let message = NtpPacket::from_bytes(data);
    let Some(info) = parse_packet(&message, data.len() as i32) else {
        return;
    };

    if !st(|s| s.access_auth_table.is_allowed(&remote_addr.ip_addr)) {
        debug_log!("NTP packet received from unauthorised host ", util::ip_to_string(&remote_addr.ip_addr));
        return;
    }

    let my_mode = match info.mode {
        // We are symmetric passive, even though we don't ever lock to him
        MODE_ACTIVE => MODE_PASSIVE,
        // Reply with server packet
        MODE_CLIENT => MODE_SERVER,
        // Check if it is an NTPv1 client request (NTPv1 packets have a reserved
        // field instead of the mode field and the actual mode is determined from
        // the port numbers). Don't ever respond with a mode 0 packet!
        MODE_UNDEFINED if info.version == 1 && remote_addr.port as i32 != NTP_PORT => MODE_SERVER,
        _ => {
            debug_log!("NTP packet discarded mode=", info.mode);
            return;
        }
    };

    let log_index = clientlog::log_service_access(Service::Ntp, &remote_addr.ip_addr, &rx_ts.ts);

    // Don't reply to all requests if the rate is excessive
    let limit = if log_index >= 0 { clientlog::limit_service_rate(Service::Ntp, log_index) } else { Limit::Pass };
    if limit == Limit::Drop {
        debug_log!("NTP packet discarded to limit response rate");
        return;
    }

    // Check authentication
    let (auth_ok, mut kod) = ntp_auth::check_request_auth(&message, &info);
    if !auth_ok {
        debug_log!("NTP packet failed auth mode=", info.auth_mode as i32, " kod=", msg::x(kod));

        // Don't respond unless a non-zero KoD was returned
        if kod == 0 {
            return;
        }
    }

    if limit == Limit::Kod {
        // Don't respond if there is a conflict with the NTS NAK
        if kod != 0 {
            return;
        }
        kod = KOD_RATE;
    }

    let mut ntp_rx = NtpInt64::default();
    let mut local_tx = zero_local_timestamp();
    let mut have_tx_ts = false;
    let mut interleaved = false;

    // Handle requests formed in the interleaved mode. As an optimization to avoid
    // saving all receive timestamps, require that the origin timestamp has the
    // lowest bit equal to 1, which indicates it was set to one of our receive
    // timestamps instead of transmit timestamps or zero. Respond in the
    // interleaved mode if the receive timestamp is found and it has a non-zero
    // transmit timestamp (this is verified in transmit_packet()). For a new client
    // starting with a zero origin timestamp, the third response is the earliest
    // one that can be interleaved.
    if kod == 0
        && log_index >= 0
        && info.version == 4
        && message.originate_ts().lo & 1u32.to_be() != 0
        && util::compare_ntp64(&message.receive_ts(), &message.transmit_ts()) != 0
    {
        ntp_rx = message.originate_ts();
        have_tx_ts = true;
        if let Some((ts, source)) = clientlog::get_ntp_tx_timestamp(&ntp_rx) {
            local_tx.ts = ts;
            local_tx.source = source;
            interleaved = true;
        }

        if interleaved {
            clientlog::disable_ntp_timestamps(&ntp_rx);
        }
    }

    clientlog::update_ntp_stats(
        kod == 0 && info.auth_mode != NtpAuthMode::None && info.auth_mode != NtpAuthMode::Mssntp,
        rx_ts.source,
        if interleaved { local_tx.source } else { TimestampSource::Daemon },
    );

    // Suggest the client to increase its polling interval if it indicates the
    // interval is shorter than the rate limiting interval
    let poll = clientlog::get_ntp_min_poll().max(message.poll() as i32);

    // Respond with the same version
    let version = info.version;

    // Send a reply
    let (remote_rx, remote_tx) = (message.receive_ts(), message.transmit_ts());
    let sent = transmit_packet(
        my_mode,
        interleaved,
        poll,
        version,
        kod,
        info.ext_field_flags,
        Authentication::Response(&message, &info),
        Some(&remote_rx),
        Some(&remote_tx),
        rx_ts,
        if have_tx_ts { Some(&mut local_tx) } else { None },
        if have_tx_ts { Some(&mut ntp_rx) } else { None },
        None,
        remote_addr,
        local_addr,
    );
    if !sent {
        return;
    }

    if have_tx_ts {
        clientlog::save_ntp_timestamps(&ntp_rx, Some(&local_tx.ts), local_tx.source);
    }
}

/// `update_tx_timestamp()`.
fn update_tx_timestamp(
    tx_ts: &mut LocalTimestamp,
    new_tx_ts: &LocalTimestamp,
    local_ntp_rx: Option<&NtpInt64>,
    local_ntp_tx: Option<&NtpInt64>,
    message: &NtpPacket,
) {
    if util::is_zero_timespec(&tx_ts.ts) {
        debug_log!("Unexpected TX update");
        return;
    }

    // Check if this is the last packet that was sent
    if local_ntp_rx.is_some_and(|r| util::compare_ntp64(&message.receive_ts(), r) != 0)
        || local_ntp_tx.is_some_and(|t| util::compare_ntp64(&message.transmit_ts(), t) != 0)
    {
        debug_log!("RX/TX timestamp mismatch");
        return;
    }

    let delay = util::diff_timespecs_to_double(&new_tx_ts.ts, &tx_ts.ts);

    if !(0.0..=MAX_TX_DELAY).contains(&delay) {
        debug_log!("Unacceptable TX delay ", msg::f(c"%.9f", delay));
        return;
    }

    *tx_ts = *new_tx_ts;

    debug_log!("Updated TX timestamp delay=", msg::f(c"%.9f", delay));
}

/// `NCR_ProcessTxUnknown()`: the TX timestamp of a response to an address that
/// isn't our source.
pub fn process_tx_unknown(_remote_addr: &IpSockAddr, _local_addr: &LocalAddress, tx_ts: &LocalTimestamp, data: &[u8]) {
    let message = NtpPacket::from_bytes(data);
    let Some(info) = parse_packet(&message, data.len() as i32) else {
        return;
    };

    if info.mode == MODE_BROADCAST {
        return;
    }

    let mut tx_ts = *tx_ts;
    if smooth::is_enabled() && info.mode == MODE_SERVER {
        tx_ts.ts = util::add_double_to_timespec(&tx_ts.ts, smooth::get_offset(&tx_ts.ts));
    }

    let local_ntp_rx = message.receive_ts();
    let mut new_tx = tx_ts;

    let Some((ts, source)) = clientlog::get_ntp_tx_timestamp(&local_ntp_rx) else {
        return;
    };
    let mut old_tx = LocalTimestamp { ts, source, ..tx_ts };

    // Undo a clock adjustment between the RX and TX timestamps to minimize error
    // in the delay measured by the client
    clientlog::undo_ntp_tx_timestamp_slew(&local_ntp_rx, &mut new_tx.ts);

    update_tx_timestamp(&mut old_tx, &new_tx, Some(&local_ntp_rx), None, &message);

    clientlog::update_ntp_tx_timestamp(&local_ntp_rx, &new_tx.ts, new_tx.source);
}

/// `NCR_AddAccessRestriction()`.
pub fn add_access_restriction(ip_addr: &IpAddr, subnet_bits: i32, allow: bool, all: bool) -> bool {
    let status = st(|s| {
        let t = &mut s.access_auth_table;
        match (allow, all) {
            (true, true) => t.allow_all(ip_addr, subnet_bits),
            (true, false) => t.allow(ip_addr, subnet_bits),
            (false, true) => t.deny_all(ip_addr, subnet_bits),
            (false, false) => t.deny(ip_addr, subnet_bits),
        }
    });

    if status.is_err() {
        return false;
    }

    logging::message(
        logging::get_context_severity(logging::LOGC_COMMAND),
        msg!(
            if allow { "Allowed" } else { "Denied" },
            if all { " all" } else { "" },
            " ",
            "NTP",
            " access from ",
            util::ip_subnet_to_string(ip_addr, subnet_bits)
        ),
    );

    // Keep server sockets open only when an address allowed
    for family in [IPADDR_INET4, IPADDR_INET6] {
        let (fd, any) = st(|s| {
            (
                if family == IPADDR_INET4 { s.server_sock_fd4 } else { s.server_sock_fd6 },
                s.access_auth_table.is_any_allowed(family),
            )
        });
        let new_fd = if allow {
            if fd != INVALID_SOCK_FD || !any {
                continue;
            }
            let remote_addr = IpSockAddr { ip_addr: IpAddr { family, ..IpAddr::unspec() }, port: 0 };
            ntp_io::open_server_socket(&remote_addr)
        } else {
            if fd == INVALID_SOCK_FD || any {
                continue;
            }
            ntp_io::close_server_socket(fd);
            INVALID_SOCK_FD
        };
        st(|s| {
            if family == IPADDR_INET4 {
                s.server_sock_fd4 = new_fd;
            } else {
                s.server_sock_fd6 = new_fd;
            }
        });
    }

    true
}

/// `NCR_CheckAccessRestriction()`.
pub fn check_access_restriction(ip_addr: &IpAddr) -> bool {
    st(|s| s.access_auth_table.is_allowed(ip_addr))
}

/// `broadcast_timeout()`.
fn broadcast_timeout(index: usize) {
    let (addr, local_addr, auth, interval) = st(|s| {
        let d = &s.broadcasts[index];
        (d.addr, d.local_addr, d.auth.clone(), d.interval)
    });
    let poll = ((interval as f64).ln() / 2.0f64.ln()).round() as i32;

    let orig_ts = NtpInt64::default();
    let recv_ts = zero_local_timestamp();

    transmit_packet(
        MODE_BROADCAST,
        false,
        poll,
        NTP_VERSION,
        0,
        0,
        Authentication::Request(&auth),
        Some(&orig_ts),
        Some(&orig_ts),
        &recv_ts,
        None,
        None,
        None,
        &addr,
        &local_addr,
    );

    // Requeue timeout. We don't care if interval drifts gradually.
    sched::add_timeout_in_class(
        interval as f64,
        get_separation(poll),
        SAMPLING_RANDOMNESS,
        TimeoutClass::NtpBroadcast,
        Box::new(move || broadcast_timeout(index)),
    );
}

/// `NCR_AddBroadcastDestination()`.
pub fn add_broadcast_destination(addr: &IpSockAddr, interval: i32) {
    let sock_fd = ntp_io::open_server_socket(addr);
    let interval = interval.clamp(1, 1 << MAX_POLL);
    let index = st(|s| {
        s.broadcasts.push(BroadcastDestination {
            addr: *addr,
            local_addr: LocalAddress {
                ip_addr: IpAddr { family: IPADDR_UNSPEC, ..IpAddr::unspec() },
                if_index: INVALID_IF_INDEX,
                sock_fd,
            },
            auth: AuthInstance::none(),
            interval,
        });
        s.broadcasts.len() - 1
    });

    sched::add_timeout_in_class(
        interval as f64,
        MAX_SAMPLING_SEPARATION,
        SAMPLING_RANDOMNESS,
        TimeoutClass::NtpBroadcast,
        Box::new(move || broadcast_timeout(index)),
    );
}
