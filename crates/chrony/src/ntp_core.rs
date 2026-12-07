//! `ntp_core.c`: the NTP protocol: parsing of packets, responses to clients and
//! symmetric peers that aren't our sources (with authentication, extension fields,
//! the interleaved mode, rate limiting and KoD through `clientlog`), the access
//! restrictions, the broadcast destinations, and the source instances
//! (`NCR_Instance`): servers polled in client mode and symmetric peers, with their
//! polling, bursts, the packet tests and the samples they give `sources`.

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
    NTP_REFID_SMOOTH, NTP_VERSION, NtpAuthMode, NtpLeap, NtpPacket, NtpSample, PacketInfo, TimestampSource,
};
use crate::ntp_auth::{self, AuthInstance};
use crate::quantiles::Quantiles;
use crate::reference::{self, LeapMode, RefMode};
use crate::samplefilt::SampleFilter;
use crate::sched::{self, TimeoutClass, TimeoutHandler, TimeoutId};
use crate::sources::{self, SrcInstance, SrcType};
use crate::srcparams::{Connectivity, SRC_DEFAULT_MAXPOLL, SRC_DEFAULT_MINPOLL, SourceParameters};
use crate::util::{self, NtpInt64, Timespec};
use crate::{cconv, conf, debug_log, log, logging, msg, ntp_ext, ntp_io, ntp_sources, smooth};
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

// ================================================== //
// The source instances: client/server and symmetric peers

/// Initial delay period before first packet is transmitted (in seconds).
const INITIAL_DELAY: f64 = 0.2;

/// Adjustment of the peer polling interval.
const PEER_SAMPLING_ADJ: f64 = 1.1;

/// Maximum spacing between samples in the burst mode as an absolute value and
/// ratio to the normal polling interval.
const MAX_BURST_INTERVAL: f64 = 2.0;
const MAX_BURST_POLL_RATIO: f64 = 0.25;

/// Number of samples in initial burst.
const IBURST_GOOD_SAMPLES: i32 = 4;
const IBURST_TOTAL_SAMPLES: i32 = sources::SOURCE_REACH_BITS;

/// Number of samples in automatic burst.
const BURST_GOOD_SAMPLES: i32 = 1;
const MAX_BURST_TOTAL_SAMPLES: i32 = 4;

/// Time to wait after sending packet to 'warm up' link.
const WARM_UP_DELAY: f64 = 2.0;

/// Maximum allowed dispersion - as defined in RFC 5905 (16 seconds).
const NTP_MAX_DISPERSION: f64 = 16.0;

/// Maximum allowed time for server to process client packet.
const MAX_SERVER_INTERVAL: f64 = 4.0;

/// Maximum allowed values of maxdelay parameters.
const MAX_MAXDELAY: f64 = 1.0e3;
const MAX_MAXDELAYRATIO: f64 = 1.0e6;
const MAX_MAXDELAYDEVRATIO: f64 = 1.0e6;

/// Parameters for the peer delay quantile.
const DELAY_QUANT_Q: i32 = 100;
const DELAY_QUANT_LARGE_STEP_DELAY: i32 = 100;
const DELAY_QUANT_REPEAT: i32 = 7;

/// Enable sub-second polling intervals only when the peer delay is not longer
/// than 10 milliseconds to restrict them to local networks.
const MIN_NONLAN_POLL: i32 = 0;
const MAX_LAN_PEER_DELAY: f64 = 0.01;

/// Maximum number of missed responses to accept samples using old timestamps in
/// the interleaved client/server mode.
const MAX_CLIENT_INTERLEAVED_TX: u32 = 4;

/// Maximum ratio of local intervals in the timestamp selection of the
/// interleaved mode to prefer a sample using previous timestamps.
const MAX_INTERLEAVED_L2L_RATIO: f64 = 0.1;

/// Maximum acceptable change in server mono<->real offset.
const MAX_MONO_DOFFSET: f64 = 16.0;

/// Maximum assumed frequency error in network corrections.
const MAX_NET_CORRECTION_FREQ: f64 = 100.0e-6;

/// Characters for printing synchronization status and timestamping source.
const LEAP_CHARS: [u8; 4] = *b"N+-?";
const TSS_CHARS: [u8; 3] = *b"DKH";

/// `NTP_Source_Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtpSourceType {
    Server,
    Peer,
}

/// `OperatingMode`: whether we are sampling a source or not and in what way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpMode {
    /// No sampling at all.
    Offline,
    /// Normal sampling based on sampling interval.
    Online,
    /// Burst sampling, return to offline afterwards.
    BurstWasOffline,
    /// Burst sampling, return to online afterwards.
    BurstWasOnline,
}

/// `struct SavedResponse`: a response waiting to be processed when a late HW
/// transmit timestamp of the request is available, or a timeout is reached.
#[derive(Debug, Clone)]
struct SavedResponse {
    local_addr: LocalAddress,
    rx_ts: LocalTimestamp,
    message: NtpPacket,
    info: PacketInfo,
    timeout_id: TimeoutId,
}

/// `RPT_NTPReport`.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct NtpReport {
    pub remote_addr: IpAddr,
    pub local_addr: IpAddr,
    pub remote_port: u16,
    pub leap: u8,
    pub version: u8,
    pub mode: u8,
    pub stratum: u8,
    pub poll: i8,
    pub precision: i8,
    pub root_delay: f64,
    pub root_dispersion: f64,
    pub ref_id: u32,
    pub ref_time: Timespec,
    pub offset: f64,
    pub peer_delay: f64,
    pub peer_dispersion: f64,
    pub response_time: f64,
    pub jitter_asymmetry: f64,
    pub tests: u16,
    pub interleaved: bool,
    pub authenticated: bool,
    pub tx_tss_char: u8,
    pub rx_tss_char: u8,
    pub total_tx_count: u32,
    pub total_rx_count: u32,
    pub total_valid_count: u32,
    pub total_good_count: u32,
    pub total_kernel_tx_ts: u32,
    pub total_kernel_rx_ts: u32,
    pub total_hw_tx_ts: u32,
    pub total_hw_rx_ts: u32,
}

/// `struct NCR_Instance_Record`: a server's or peer's protocol machine.
#[derive(Debug)]
pub struct NcrRecord {
    /// Needed for routing transmit packets.
    remote_addr: IpSockAddr,
    /// Local address/socket used to send packets.
    local_addr: LocalAddress,
    /// The source's NTP mode (client/server or symmetric active peer).
    mode: i32,
    /// Enabling interleaved NTP mode.
    interleaved: bool,
    opmode: OpMode,
    /// Timeout ID for latest received response.
    rx_timeout_id: TimeoutId,
    /// Timeout ID for next transmission.
    tx_timeout_id: TimeoutId,
    /// We can't transmit yet.
    tx_suspended: bool,
    /// Initiate a burst when going online.
    auto_iburst: bool,
    /// Initiate a burst on each poll.
    auto_burst: bool,
    /// Automatically go offline when requests cannot be sent.
    auto_offline: bool,
    /// Log2 of polling interval at our end.
    local_poll: i32,
    /// Log2 of server/peer's polling interval (recovered from received packets).
    remote_poll: i32,
    /// Stratum of the server/peer (recovered from received packets).
    remote_stratum: i32,
    /// Root delay and dispersion from last valid packet.
    remote_root_delay: f64,
    remote_root_dispersion: f64,
    /// If the current polling interval is at least this, an extra client packet
    /// will be sent some time before normal transmit, so both ends have an ARP
    /// entry for each other ready.
    presend_minpoll: i32,
    /// The presend packet has been sent.
    presend_done: i32,
    /// Log2 of minimum and maximum defined polling interval.
    minpoll: i32,
    maxpoll: i32,
    /// Increase stratum in received packets to the minimum.
    min_stratum: i32,
    /// Suppressing own refid and stratum.
    copy: bool,
    /// Target number of sourcestats samples.
    poll_target: i32,
    /// Version set in packets for server/peer.
    version: i32,
    /// Score of current local poll.
    poll_score: f64,
    /// Maximum round-trip delay to the peer that we can tolerate and still use
    /// the sample for generating statistics from.
    max_delay: f64,
    /// Largest ratio of delay / min_delay_in_register that we can tolerate.
    max_delay_ratio: f64,
    /// Maximum ratio of increase in delay / stddev.
    max_delay_dev_ratio: f64,
    /// Correction applied to measured offset (e.g. for asymmetry in network
    /// delay).
    offset_correction: f64,
    /// Enabled extension fields.
    ext_field_flags: i32,
    /// ID of the source's monotonic scale.
    remote_mono_epoch: u32,
    /// Accumulated offset between source's real-time and monotonic scales.
    mono_doffset: f64,
    auth: AuthInstance,
    /// Count of transmitted packets since last valid response.
    tx_count: u32,
    /// A valid response was received since last request.
    valid_rx: bool,
    /// The timestamps below are from a valid packet and may be used for
    /// synchronization.
    valid_timestamps: bool,
    /// Receive and transmit timestamps from the last valid response.
    remote_ntp_monorx: NtpInt64,
    remote_ntp_rx: NtpInt64,
    remote_ntp_tx: NtpInt64,
    /// Local timestamp when the last valid response was received from the
    /// source (relative to the local clock, slewed with it).
    local_ntp_rx: NtpInt64,
    local_rx: LocalTimestamp,
    /// Local timestamp when we last transmitted a packet to the source: in NTP
    /// format to validate the next received packet, and relative to the local
    /// clock for the statistics.
    local_ntp_tx: NtpInt64,
    local_tx: LocalTimestamp,
    /// Previous values of some variables needed in interleaved mode.
    prev_local_tx: LocalTimestamp,
    prev_local_poll: i32,
    prev_tx_count: u32,
    /// The two timestamps below were updated since the last transmission.
    updated_init_timestamps: bool,
    /// Timestamps used for (re)starting the symmetric protocol, when we need to
    /// respond to a packet which is not a valid response.
    init_remote_ntp_tx: NtpInt64,
    init_local_rx: LocalTimestamp,
    /// The instance record in the main source management module.
    source: SrcInstance,
    /// Optional long-term quantile estimate of peer delay.
    delay_quant: Option<Quantiles>,
    /// Optional median filter for NTP measurements.
    filter: Option<SampleFilter>,
    filter_count: i32,
    /// Response waiting for a HW transmit timestamp of the request.
    saved_response: Option<SavedResponse>,
    burst_good_samples_to_go: i32,
    burst_total_samples_to_go: i32,
    /// Report from last valid response and packet/timestamp statistics.
    report: NtpReport,
}

/// `NCR_Instance`. The timeouts hold weak references: an instance's timeouts are
/// removed when it's destroyed, as in C.
pub type NcrInstance = Rc<RefCell<NcrRecord>>;

/// A timeout handler calling `f` with the instance.
fn instance_handler(inst: &NcrInstance, f: fn(&NcrInstance)) -> TimeoutHandler {
    let weak = Rc::downgrade(inst);
    Box::new(move || {
        if let Some(inst) = weak.upgrade() {
            f(&inst);
        }
    })
}

/// `restart_timeout()`.
fn restart_timeout(inst: &NcrInstance, delay: f64) {
    let (rx_id, tx_id, poll, mode) = {
        let mut i = inst.borrow_mut();

        // Check if we can transmit
        if i.tx_suspended {
            assert_eq!(i.tx_timeout_id, 0);
            return;
        }

        let r = (i.rx_timeout_id, i.tx_timeout_id, i.local_poll, i.mode);
        i.rx_timeout_id = 0;
        r
    };

    // Stop both rx and tx timers if running
    sched::remove_timeout(rx_id);
    sched::remove_timeout(tx_id);

    // Start new timer for transmission
    let class = if mode == MODE_CLIENT { TimeoutClass::NtpClient } else { TimeoutClass::NtpPeer };
    let id = sched::add_timeout_in_class(
        delay,
        get_separation(poll),
        SAMPLING_RANDOMNESS,
        class,
        instance_handler(inst, transmit_timeout),
    );
    inst.borrow_mut().tx_timeout_id = id;
}

/// `start_initial_timeout()`.
fn start_initial_timeout(inst: &NcrInstance) {
    let (tx_id, source, zero_tx) = {
        let i = inst.borrow();
        (i.tx_timeout_id, i.source.clone(), util::is_zero_timespec(&i.local_tx.ts))
    };

    if tx_id == 0 {
        // This will be the first transmission after mode change

        // Mark source active
        sources::set_active(&source);
    }

    // In case the offline period was too short, adjust the delay to keep the
    // interval between packets at least as long as the current polling interval
    let mut delay = if !zero_tx { get_transmit_delay(inst, false) } else { 0.0 };

    if delay < INITIAL_DELAY {
        delay = INITIAL_DELAY;
    }

    restart_timeout(inst, delay);
}

/// `has_saved_response()`.
fn has_saved_response(i: &NcrRecord) -> bool {
    i.saved_response.as_ref().is_some_and(|s| s.timeout_id > 0)
}

/// `close_client_socket()`.
fn close_client_socket(inst: &NcrInstance) {
    let (sock_fd, rx_id, saved_id) = {
        let mut i = inst.borrow_mut();
        let sock_fd = if i.mode == MODE_CLIENT && i.local_addr.sock_fd != INVALID_SOCK_FD {
            Some(std::mem::replace(&mut i.local_addr.sock_fd, INVALID_SOCK_FD))
        } else {
            None
        };
        let rx_id = std::mem::take(&mut i.rx_timeout_id);
        let saved_id = if has_saved_response(&i) {
            std::mem::take(&mut i.saved_response.as_mut().expect("a saved response").timeout_id)
        } else {
            0
        };
        (sock_fd, rx_id, saved_id)
    };

    if let Some(fd) = sock_fd {
        ntp_io::close_client_socket(fd);
    }
    sched::remove_timeout(rx_id);
    sched::remove_timeout(saved_id);
}

/// `take_offline()`.
fn take_offline(inst: &NcrInstance) {
    let (tx_id, source) = {
        let mut i = inst.borrow_mut();
        i.opmode = OpMode::Offline;
        (std::mem::take(&mut i.tx_timeout_id), i.source.clone())
    };

    sched::remove_timeout(tx_id);

    // Mark source unreachable
    sources::reset_reachability(&source);

    // And inactive
    sources::unset_active(&source);

    close_client_socket(inst);

    reset_instance(inst);
}

/// `reset_report()`.
fn reset_report(i: &mut NcrRecord) {
    i.report =
        NtpReport { remote_addr: i.remote_addr.ip_addr, remote_port: i.remote_addr.port, ..NtpReport::default() };
}

/// `NCR_CreateInstance()`.
pub fn create_instance(
    remote_addr: &IpSockAddr,
    type_: NtpSourceType,
    params: &SourceParameters,
    name: &[u8],
) -> NcrInstance {
    let (sock_fd, mode) = match type_ {
        // Client socket will be obtained when sending request
        NtpSourceType::Server => (INVALID_SOCK_FD, MODE_CLIENT),
        NtpSourceType::Peer => (ntp_io::open_server_socket(remote_addr), MODE_ACTIVE),
    };

    let mut minpoll = params.minpoll;
    if minpoll < MIN_POLL {
        minpoll = SRC_DEFAULT_MINPOLL;
    } else if minpoll > MAX_POLL {
        minpoll = MAX_POLL;
    }

    let mut maxpoll = params.maxpoll;
    if maxpoll < MIN_POLL {
        maxpoll = SRC_DEFAULT_MAXPOLL;
    } else if maxpoll > MAX_POLL {
        maxpoll = MAX_POLL;
    }
    if maxpoll < minpoll {
        maxpoll = minpoll;
    }

    let mut min_stratum = params.min_stratum;
    if min_stratum >= NTP_MAX_STRATUM {
        min_stratum = NTP_MAX_STRATUM - 1;
    }

    // Presend doesn't work in symmetric mode
    let mut presend_minpoll = params.presend_minpoll;
    if presend_minpoll <= MAX_POLL && mode != MODE_CLIENT {
        presend_minpoll = MAX_POLL + 1;
    }

    let interleaved = params.interleaved != 0;
    let ext_field_flags = params.ext_fields;

    let auth = if params.nts != 0 {
        if mode == MODE_ACTIVE {
            log!(Warn, "NTS not supported with peers");
        }

        let nts_address = IpSockAddr { ip_addr: remote_addr.ip_addr, port: params.nts_port as u16 };

        AuthInstance::nts(&nts_address, name, params.cert_set, remote_addr.port, params.max_nts_retry)
    } else if params.authkey != ntp_auth::INACTIVE_AUTHKEY {
        AuthInstance::symmetric(params.authkey)
    } else {
        AuthInstance::none()
    };

    let mut version = if ext_field_flags != 0 || interleaved { NTP_VERSION } else { auth.suggested_ntp_version() };

    if params.version != 0 {
        version = params.version.clamp(NTP_MIN_COMPAT_VERSION, NTP_VERSION);
    }

    // Create a source instance for this NTP source
    let source = sources::create_new_instance(
        util::ip_to_refid(&remote_addr.ip_addr),
        SrcType::Ntp,
        auth.is_auth_enabled(),
        params.sel_options,
        Some(remote_addr.ip_addr),
        params.min_samples,
        params.max_samples,
        params.min_delay,
        params.asymmetry,
        params.max_unreach,
    );

    let delay_quant = (params.max_delay_quant > 0.0).then(|| {
        let k = cconv::f64_to_i32((cconv::clamp(0.05, params.max_delay_quant, 0.95) * DELAY_QUANT_Q as f64).round());
        Quantiles::new(
            k,
            k,
            DELAY_QUANT_Q,
            DELAY_QUANT_REPEAT,
            DELAY_QUANT_LARGE_STEP_DELAY,
            local::get_sys_precision_as_quantum() / 2.0,
        )
    });

    let filter =
        (params.filter_length >= 1).then(|| SampleFilter::new(1, params.filter_length, NTP_MAX_DISPERSION, 0.0));

    let inst = Rc::new(RefCell::new(NcrRecord {
        remote_addr: *remote_addr,
        local_addr: LocalAddress {
            ip_addr: IpAddr { family: IPADDR_UNSPEC, ..IpAddr::unspec() },
            if_index: INVALID_IF_INDEX,
            sock_fd,
        },
        mode,
        interleaved,
        opmode: OpMode::Offline,
        rx_timeout_id: 0,
        tx_timeout_id: 0,
        tx_suspended: true,
        auto_iburst: params.iburst != 0,
        auto_burst: params.burst != 0,
        auto_offline: params.auto_offline != 0,
        local_poll: minpoll.max(MIN_NONLAN_POLL),
        remote_poll: 0,
        remote_stratum: 0,
        remote_root_delay: 0.0,
        remote_root_dispersion: 0.0,
        presend_minpoll,
        presend_done: 0,
        minpoll,
        maxpoll,
        min_stratum,
        copy: params.copy != 0 && mode == MODE_CLIENT,
        poll_target: params.poll_target.max(1),
        version,
        poll_score: 0.0,
        max_delay: cconv::clamp(0.0, params.max_delay, MAX_MAXDELAY),
        max_delay_ratio: cconv::clamp(0.0, params.max_delay_ratio, MAX_MAXDELAYRATIO),
        max_delay_dev_ratio: cconv::clamp(0.0, params.max_delay_dev_ratio, MAX_MAXDELAYDEVRATIO),
        offset_correction: params.offset,
        ext_field_flags,
        remote_mono_epoch: 0,
        mono_doffset: 0.0,
        auth,
        tx_count: 0,
        valid_rx: false,
        valid_timestamps: false,
        remote_ntp_monorx: NtpInt64::default(),
        remote_ntp_rx: NtpInt64::default(),
        remote_ntp_tx: NtpInt64::default(),
        local_ntp_rx: NtpInt64::default(),
        local_rx: zero_local_timestamp(),
        local_ntp_tx: NtpInt64::default(),
        local_tx: zero_local_timestamp(),
        prev_local_tx: zero_local_timestamp(),
        prev_local_poll: 0,
        prev_tx_count: 0,
        updated_init_timestamps: false,
        init_remote_ntp_tx: NtpInt64::default(),
        init_local_rx: zero_local_timestamp(),
        source,
        delay_quant,
        filter,
        filter_count: 0,
        saved_response: None,
        burst_good_samples_to_go: 0,
        burst_total_samples_to_go: 0,
        report: NtpReport::default(),
    }));

    reset_instance(&inst);

    apply_connectivity(&inst, params.connectivity);

    reset_report(&mut inst.borrow_mut());

    inst
}

/// `NCR_DestroyInstance()`.
pub fn destroy_instance(inst: &NcrInstance) {
    if inst.borrow().opmode != OpMode::Offline {
        take_offline(inst);
    }

    let (mode, sock_fd, source) = {
        let i = inst.borrow();
        (i.mode, i.local_addr.sock_fd, i.source.clone())
    };

    if mode == MODE_ACTIVE {
        ntp_io::close_server_socket(sock_fd);
    }

    let auth = inst.borrow().auth.clone();
    auth.destroy();

    // This will destroy the source instance inside the structure, which will
    // cause reselection if this was the synchronizing source etc.
    sources::destroy_instance(&source);
}

/// `NCR_StartInstance()`.
pub fn start_instance(inst: &NcrInstance) {
    let opmode = {
        let mut i = inst.borrow_mut();
        i.tx_suspended = false;
        i.opmode
    };
    if opmode != OpMode::Offline {
        start_initial_timeout(inst);
    }
}

/// `NCR_ResetInstance()`.
pub fn reset_instance(inst: &NcrInstance) {
    let mut i = inst.borrow_mut();

    i.tx_count = 0;
    i.presend_done = 0;

    i.remote_poll = 0;
    i.remote_stratum = 0;
    i.remote_root_delay = 0.0;
    i.remote_root_dispersion = 0.0;
    i.remote_mono_epoch = 0;
    i.mono_doffset = 0.0;

    i.valid_rx = false;
    i.valid_timestamps = false;
    i.remote_ntp_monorx = NtpInt64::default();
    i.remote_ntp_rx = NtpInt64::default();
    i.remote_ntp_tx = NtpInt64::default();
    i.local_ntp_rx = NtpInt64::default();
    i.local_ntp_tx = NtpInt64::default();
    i.local_rx = zero_local_timestamp();

    i.prev_local_tx = zero_local_timestamp();
    i.prev_local_poll = 0;
    i.prev_tx_count = 0;

    i.updated_init_timestamps = false;
    i.init_remote_ntp_tx = NtpInt64::default();
    i.init_local_rx = zero_local_timestamp();

    if let Some(q) = &mut i.delay_quant {
        q.reset();
    }
    if let Some(f) = &mut i.filter {
        f.drop_all_samples();
    }
    i.filter_count = 0;
}

/// `NCR_ResetPoll()`.
pub fn reset_poll(inst: &NcrInstance) {
    let restart = {
        let mut i = inst.borrow_mut();
        i.poll_score = 0.0;

        if i.local_poll != i.minpoll {
            i.local_poll = i.minpoll;

            // The timer was set with a longer poll interval, restart it
            i.tx_timeout_id != 0
        } else {
            false
        }
    };
    if restart {
        restart_timeout(inst, get_transmit_delay(inst, false));
    }
}

/// `NCR_ChangeRemoteAddress()`: `ntp_only` keeps the NTS-KE server's address.
pub fn change_remote_address(inst: &NcrInstance, remote_addr: &IpSockAddr, ntp_only: bool) {
    reset_instance(inst);

    if !ntp_only {
        let auth = inst.borrow().auth.clone();
        auth.change_address(&remote_addr.ip_addr);
    }

    let (mode, old_fd, source) = {
        let mut i = inst.borrow_mut();
        i.remote_addr = *remote_addr;
        (i.mode, i.local_addr.sock_fd, i.source.clone())
    };

    if mode == MODE_CLIENT {
        close_client_socket(inst);
    } else {
        ntp_io::close_server_socket(old_fd);
        let sock_fd = ntp_io::open_server_socket(remote_addr);
        let mut i = inst.borrow_mut();
        i.local_addr.ip_addr = IpAddr { family: IPADDR_UNSPEC, ..IpAddr::unspec() };
        i.local_addr.if_index = INVALID_IF_INDEX;
        i.local_addr.sock_fd = sock_fd;
    }

    // Reset the polling interval only if the source wasn't unreachable to avoid
    // increasing server/network load in case that is what caused the source to
    // be unreachable
    if sources::is_reachable(&source) {
        reset_poll(inst);
    }

    // Update the reference ID and reset the source/sourcestats instances
    sources::set_refid(&source, util::ip_to_refid(&remote_addr.ip_addr), Some(remote_addr.ip_addr));
    sources::reset_instance(&source);

    reset_report(&mut inst.borrow_mut());
}

/// `adjust_poll()`.
fn adjust_poll(inst: &NcrInstance, adj: f64) {
    let mut i = inst.borrow_mut();

    i.poll_score += adj;

    if i.poll_score >= 1.0 {
        let n = cconv::f64_to_i32(i.poll_score);
        i.local_poll += n;
        i.poll_score -= n as f64;
    }

    if i.poll_score < 0.0 {
        let n = cconv::f64_to_i32(i.poll_score - 1.0);
        i.local_poll += n;
        i.poll_score -= n as f64;
    }

    // Clamp polling interval to defined range
    if i.local_poll < i.minpoll {
        i.local_poll = i.minpoll;
        i.poll_score = 0.0;
    } else if i.local_poll > i.maxpoll {
        i.local_poll = i.maxpoll;
        i.poll_score = 1.0;
    }

    // Don't allow a sub-second polling interval if the source is not reachable
    // or it is not in a local network according to the measured delay
    if i.local_poll < MIN_NONLAN_POLL
        && (!sources::is_reachable(&i.source)
            || (sources::with_sourcestats(&i.source, |s| s.min_round_trip_delay()) > MAX_LAN_PEER_DELAY
                && i.filter
                    .as_ref()
                    .and_then(|f| f.get_last_sample())
                    .is_none_or(|last| last.peer_delay > MAX_LAN_PEER_DELAY)))
    {
        i.local_poll = MIN_NONLAN_POLL;
    }
}

/// `get_poll_adj()`.
fn get_poll_adj(inst: &NcrInstance, error_in_estimate: f64, peer_distance: f64) -> f64 {
    if error_in_estimate > peer_distance {
        // If the prediction is not even within +/- the peer distance of the peer,
        // we are clearly not tracking the peer at all well, so we back off the
        // sampling rate depending on just how bad the situation is
        -(error_in_estimate / peer_distance).ln() / std::f64::consts::LN_2
    } else {
        let (source, poll_target) = {
            let i = inst.borrow();
            (i.source.clone(), i.poll_target)
        };
        let samples = sources::with_sourcestats(&source, |s| s.samples());

        // Adjust polling interval so that the number of sourcestats samples
        // remains close to the target value
        let mut poll_adj = (samples as f64 / poll_target as f64 - 1.0) / poll_target as f64;

        // Make interval shortening quicker
        if samples < poll_target {
            poll_adj *= 2.0;
        }

        poll_adj
    }
}

/// `get_transmit_poll()`.
fn get_transmit_poll(i: &NcrRecord) -> i32 {
    let mut poll = i.local_poll;

    // In symmetric mode, if the peer is responding, use shorter of the local and
    // remote poll interval, but not shorter than the minimum
    if i.mode == MODE_ACTIVE && poll > i.remote_poll && sources::is_reachable(&i.source) {
        poll = i.remote_poll.max(i.minpoll);
    }

    poll
}

/// `get_transmit_delay()`.
fn get_transmit_delay(inst: &NcrInstance, on_tx: bool) -> f64 {
    let i = inst.borrow();

    // Calculate the interval since last transmission if known
    let last_tx = if !on_tx && !util::is_zero_timespec(&i.local_tx.ts) {
        let (now, _, _) = sched::get_last_event_time();
        util::diff_timespecs_to_double(&now, &i.local_tx.ts)
    } else {
        0.0
    };

    // If we're in burst mode, queue for immediate dispatch. In client/server
    // mode, queue the timeout for the poll interval hence. In symmetric mode, we
    // have to take account of the peer's wishes, otherwise his sampling regime
    // will fall to pieces.
    let poll_to_use = get_transmit_poll(&i);
    let mut delay_time = util::log2_to_double(poll_to_use);

    match i.opmode {
        OpMode::Offline => unreachable!(),
        OpMode::Online => match i.mode {
            MODE_CLIENT => {
                if i.presend_done != 0 {
                    delay_time = WARM_UP_DELAY;
                }
            }
            MODE_ACTIVE => {
                // If the remote stratum is higher than ours, wait a bit for the
                // next packet before responding in order to minimize the delay of
                // the measurement and its error for the peer which has higher
                // stratum. If the remote stratum is equal to ours, try to
                // interleave packets evenly with the peer.
                let stratum_diff = i.remote_stratum - reference::get_our_stratum();
                if (stratum_diff > 0 && last_tx * PEER_SAMPLING_ADJ < delay_time)
                    || (!on_tx && stratum_diff == 0 && last_tx / delay_time > PEER_SAMPLING_ADJ - 0.5)
                {
                    delay_time *= PEER_SAMPLING_ADJ;
                }
            }
            _ => unreachable!(),
        },
        OpMode::BurstWasOnline | OpMode::BurstWasOffline => {
            // Burst modes
            delay_time = cconv::min(MAX_BURST_INTERVAL, MAX_BURST_POLL_RATIO * delay_time);
        }
    }

    // Subtract elapsed time
    if last_tx > 0.0 {
        delay_time -= last_tx;
    }
    if delay_time < 0.0 {
        delay_time = 0.0;
    }

    delay_time
}

/// `receive_timeout()`: close the client socket when no acceptable reply can be
/// received from the server.
fn receive_timeout(inst: &NcrInstance) {
    debug_log!("Receive timeout for ", util::ip_sock_addr_to_string(&inst.borrow().remote_addr));

    inst.borrow_mut().rx_timeout_id = 0;
    close_client_socket(inst);
}

/// `transmit_timeout()`.
fn transmit_timeout(inst: &NcrInstance) {
    let saved = {
        let mut i = inst.borrow_mut();
        i.tx_timeout_id = 0;
        has_saved_response(&i)
    };

    if saved {
        process_saved_response(inst);

        // Wait for the new transmission timeout (if the response was still valid
        // and it did not cause switch to offline)
        if inst.borrow().tx_timeout_id != 0 {
            return;
        }
    }

    let (opmode, burst_total, auto_burst, local_poll, minpoll) = {
        let i = inst.borrow();
        (i.opmode, i.burst_total_samples_to_go, i.auto_burst, i.local_poll, i.minpoll)
    };
    match opmode {
        OpMode::BurstWasOnline => {
            // With online burst switch to online before last packet
            if burst_total <= 1 {
                inst.borrow_mut().opmode = OpMode::Online;
            }
        }
        OpMode::BurstWasOffline => {
            if burst_total <= 0 {
                take_offline(inst);
            }
        }
        OpMode::Online => {
            // Start a new burst if the burst option is enabled and the average
            // polling interval including the burst will not fall below the
            // minimum polling interval
            if auto_burst && local_poll > minpoll {
                initiate_sample_burst(
                    inst,
                    BURST_GOOD_SAMPLES,
                    1i32.wrapping_shl((local_poll - minpoll) as u32).min(MAX_BURST_TOTAL_SAMPLES),
                );
            }
        }
        OpMode::Offline => {}
    }

    if inst.borrow().opmode == OpMode::Offline {
        return;
    }

    debug_log!("Transmit timeout for ", util::ip_sock_addr_to_string(&inst.borrow().remote_addr));

    let (auth, source, mode) = {
        let i = inst.borrow();
        (i.auth.clone(), i.source.clone(), i.mode)
    };

    // Prepare authentication
    if !auth.prepare_request_auth() {
        sources::update_reachability(&source, false);
        restart_timeout(inst, get_transmit_delay(inst, true));
        // Count missing samples for the sample filter
        process_sample(inst, None);
        return;
    }

    // Open new client socket (NTS-KE may have just changed the address)
    if mode == MODE_CLIENT {
        close_client_socket(inst);
        assert_eq!(inst.borrow().local_addr.sock_fd, INVALID_SOCK_FD);
        let remote_addr = inst.borrow().remote_addr;
        let sock_fd = ntp_io::open_client_socket(&remote_addr);
        inst.borrow_mut().local_addr.sock_fd = sock_fd;
    }

    let (sent, tx_count) = {
        let mut guard = inst.borrow_mut();
        let i = &mut *guard;

        // Don't require the packet to be sent from the same address as before
        let local_addr = LocalAddress {
            ip_addr: IpAddr { family: IPADDR_UNSPEC, ..IpAddr::unspec() },
            if_index: INVALID_IF_INDEX,
            sock_fd: i.local_addr.sock_fd,
        };

        // In symmetric mode, don't send a packet in interleaved mode unless it is
        // the first response to the last valid request received from the peer and
        // there was just one response to the previous valid request. This
        // prevents the peer from matching the transmit timestamp with an older
        // response if it can't detect missed responses. In client mode, which has
        // at most one response per request, check how many responses are missing
        // to prevent the server from responding with a very old transmit
        // timestamp.
        let interleaved = i.interleaved
            && ((i.mode == MODE_CLIENT && i.tx_count < MAX_CLIENT_INTERLEAVED_TX)
                || (i.mode == MODE_ACTIVE && i.prev_tx_count == 1 && i.tx_count == 0));

        // In symmetric mode, if no valid response was received since the previous
        // transmission, respond to the last received packet even if it failed
        // some specific NTP tests. This is necessary for starting and restarting
        // the protocol, e.g. when a packet was lost.
        let initial = i.mode == MODE_ACTIVE && !i.valid_rx && !util::is_zero_ntp64(&i.init_remote_ntp_tx);

        // Prepare for the response
        i.valid_rx = false;
        i.updated_init_timestamps = false;
        if initial {
            i.valid_timestamps = false;
        }

        // Check whether we need to 'warm up' the link to the other end by sending
        // an NTP exchange to ensure both ends' ARP caches are primed or whether we
        // need to send two packets first to ensure a server in the interleaved
        // mode has a fresh timestamp for us.
        if i.presend_minpoll <= i.local_poll && i.presend_done == 0 && i.burst_total_samples_to_go == 0 {
            i.presend_done = if interleaved { 2 } else { 1 };
        } else if i.presend_done > 0 {
            i.presend_done -= 1;
        }

        // Send the request (which may also be a response in the symmetric mode)
        let sent = transmit_packet(
            i.mode,
            interleaved,
            i.local_poll,
            i.version,
            0,
            i.ext_field_flags,
            Authentication::Request(&i.auth),
            if initial { None } else { Some(&i.remote_ntp_rx) },
            Some(if initial { &i.init_remote_ntp_tx } else { &i.remote_ntp_tx }),
            if initial { &i.init_local_rx } else { &i.local_rx },
            Some(&mut i.local_tx),
            Some(&mut i.local_ntp_rx),
            Some(&mut i.local_ntp_tx),
            &i.remote_addr,
            &local_addr,
        );

        i.tx_count += 1;
        if sent {
            i.report.total_tx_count = i.report.total_tx_count.wrapping_add(1);
        }
        (sent, i.tx_count)
    };

    // If the source loses connectivity and our packets are still being sent,
    // back off the sampling rate to reduce the network traffic. If it's the
    // source to which we are currently locked, back off slowly.
    if tx_count >= 2 {
        // Implies we have missed at least one transmission

        if sent {
            adjust_poll(inst, if sources::is_sync_peer(&source) { 0.1 } else { 0.25 });
        }

        sources::update_reachability(&source, false);

        // Count missing samples for the sample filter
        process_sample(inst, None);
    }

    // With auto_offline take the source offline if sending failed
    if !sent && inst.borrow().auto_offline {
        set_connectivity(inst, Connectivity::Offline);
    }

    let opmode = inst.borrow().opmode;
    match opmode {
        OpMode::BurstWasOnline => {
            // When not reachable, don't stop online burst until sending succeeds
            if sent || sources::is_reachable(&source) {
                inst.borrow_mut().burst_total_samples_to_go -= 1;
            }
        }
        OpMode::BurstWasOffline => inst.borrow_mut().burst_total_samples_to_go -= 1,
        OpMode::Offline => return,
        OpMode::Online => {}
    }

    // Restart timer for this message
    restart_timeout(inst, get_transmit_delay(inst, true));

    // If a client packet was just sent, schedule a timeout to close the socket at
    // the time when all server replies would fail the delay test, so the socket
    // is not open for longer than necessary
    let (mode, max_delay) = {
        let i = inst.borrow();
        (i.mode, i.max_delay)
    };
    if mode == MODE_CLIENT {
        let id = sched::add_timeout_by_delay(max_delay + MAX_SERVER_INTERVAL, instance_handler(inst, receive_timeout));
        inst.borrow_mut().rx_timeout_id = id;
    }
}

/// `apply_net_correction()`.
fn apply_net_correction(sample: &mut NtpSample, rx: &LocalTimestamp, tx: &LocalTimestamp, precision: f64) {
    // Require some correction from transparent clocks to be present in both
    // directions (not just the local RX timestamp correction)
    if rx.net_correction <= rx.rx_duration || tx.net_correction <= 0.0 {
        return;
    }

    // With perfect corrections from PTP transparent clocks and short cables the
    // peer delay would be close to zero, or even negative if the server or
    // transparent clocks were running faster than client, which would invert the
    // sample weighting. Adjust the correction to get a delay corresponding to a
    // direct connection to the server. For simplicity, assume the TX and RX link
    // speeds are equal.
    let rx_correction = rx.net_correction - rx.rx_duration;
    let tx_correction = tx.net_correction - rx.rx_duration;

    // Use a slightly smaller value in the correction of delay to not
    // overcorrect if the transparent clocks run up to 100 ppm fast and keep a
    // part of the uncorrected delay for the sample weighting
    let low_delay_correction = (rx_correction + tx_correction) * (1.0 - MAX_NET_CORRECTION_FREQ);

    // Make sure the correction is sane. The values are not authenticated!
    if low_delay_correction < 0.0 || low_delay_correction > sample.peer_delay {
        debug_log!(
            "Invalid correction ",
            msg::f(c"%.9f", low_delay_correction),
            " peer_delay=",
            msg::f(c"%.9f", sample.peer_delay)
        );
        return;
    }

    // Correct the offset and peer delay, but not the root delay to not change
    // the estimated maximum error
    sample.offset += (rx_correction - tx_correction) / 2.0;
    sample.peer_delay -= low_delay_correction;
    if sample.peer_delay < precision {
        sample.peer_delay = precision;
    }

    debug_log!(
        "Applied correction rx=",
        msg::f(c"%.9f", rx.net_correction),
        " tx=",
        msg::f(c"%.9f", tx.net_correction),
        " dur=",
        msg::f(c"%.9f", rx.rx_duration)
    );
}

/// `check_delay_ratio()`.
fn check_delay_ratio(i: &NcrRecord, sample_time: &Timespec, delay: f64) -> bool {
    if i.max_delay_ratio < 1.0 {
        return true;
    }
    let Some(d) = sources::with_sourcestats(&i.source, |s| s.get_delay_test_data(sample_time)) else {
        return true;
    };

    let max_delay = d.min_delay * i.max_delay_ratio + d.last_sample_ago * (d.skew + local::get_max_clock_error());

    if delay <= max_delay {
        return true;
    }

    debug_log!("maxdelayratio: delay=", msg::f(c"%e", delay), " max_delay=", msg::f(c"%e", max_delay));
    false
}

/// `check_delay_quant()`.
fn check_delay_quant(q: &Quantiles, delay: f64) -> bool {
    let quant = q.quantile(q.min_k());

    if delay <= quant + q.min_step() / 2.0 {
        return true;
    }

    debug_log!("maxdelayquant: delay=", msg::f(c"%e", delay), " quant=", msg::f(c"%e", quant));
    false
}

/// `check_delay_dev_ratio()`.
fn check_delay_dev_ratio(i: &NcrRecord, sample_time: &Timespec, offset: f64, delay: f64) -> bool {
    let Some(d) = sources::with_sourcestats(&i.source, |s| s.get_delay_test_data(sample_time)) else {
        return true;
    };

    // Require that the ratio of the increase in delay from the minimum to the
    // standard deviation is less than max_delay_dev_ratio. In the allowed
    // increase in delay include also dispersion.
    let max_delta = d.std_dev * i.max_delay_dev_ratio + d.last_sample_ago * (d.skew + local::get_max_clock_error());
    let delta = (delay - d.min_delay) / 2.0;

    if delta <= max_delta {
        return true;
    }

    let error_in_estimate = offset + d.predicted_offset;

    // Before we decide to drop the sample, make sure the difference between
    // measured offset and predicted offset is not significantly larger than the
    // increase in delay
    if error_in_estimate.abs() - delta > max_delta {
        return true;
    }

    debug_log!(
        "maxdelaydevratio: error=",
        msg::f(c"%e", error_in_estimate),
        " delay=",
        msg::f(c"%e", delay),
        " delta=",
        msg::f(c"%e", delta),
        " max_delta=",
        msg::f(c"%e", max_delta)
    );
    false
}

/// `check_sync_loop()`.
fn check_sync_loop(remote_ip: &IpAddr, message: &NtpPacket, local_addr: &LocalAddress, local_ts: &Timespec) -> bool {
    // Check if a client or peer can be synchronized to us
    if !ntp_io::is_server_socket_open() || reference::get_mode() != RefMode::Normal {
        return true;
    }

    // Check if the source indicates that it is synchronized to our address
    // (assuming it uses the same address as the one from which we send requests
    // to the source)
    if message.stratum() > 1 && message.reference_id() == util::ip_to_refid(&local_addr.ip_addr).to_be() {
        return false;
    }

    // Compare our reference data with the source to make sure it is not us (e.g.
    // due to a misconfiguration)

    let p = reference::get_reference_params(local_ts);

    if message.stratum() as i32 == p.stratum
        && message.reference_id() == p.ref_id.to_be()
        && message.root_delay() == util::double_to_ntp32(p.root_delay)
        && !util::is_zero_ntp64(&message.reference_ts())
    {
        let ntp_ref_time = util::timespec_to_ntp64(&p.ref_time, None);
        if util::compare_ntp64(&message.reference_ts(), &ntp_ref_time) == 0 {
            debug_log!("Source ", util::ip_to_string(remote_ip), " is me");
            return false;
        }
    }

    true
}

/// `process_sample()`: `None` is a missing sample.
fn process_sample(inst: &NcrInstance, sample: Option<&NtpSample>) {
    let mut sample = sample.copied();

    {
        let mut guard = inst.borrow_mut();
        let i = &mut *guard;

        // Accumulate the sample to the median filter if enabled and wait for the
        // configured number of samples before processing
        if let Some(filter) = &mut i.filter {
            if let Some(s) = &sample {
                filter.accumulate_sample(s);
            }

            i.filter_count += 1;
            if i.filter_count < filter.get_max_samples() {
                return;
            }

            let Some(filtered) = filter.get_filtered_sample() else {
                return;
            };

            sample = Some(filtered);
            i.filter_count = 0;
        }
    }

    let Some(sample) = sample else {
        return;
    };

    let (source, mono_doffset) = {
        let i = inst.borrow();
        (i.source.clone(), i.mono_doffset)
    };

    // Get the estimated offset predicted from previous samples. The convention
    // here is that positive means local clock FAST of reference, i.e. backwards
    // to the way that 'offset' is defined.
    let estimated_offset = sources::with_sourcestats(&source, |s| s.predict_offset(&sample.time));

    let error_in_estimate = (-sample.offset - estimated_offset).abs();

    if mono_doffset != 0.0 && mono_doffset.abs() <= MAX_MONO_DOFFSET {
        debug_log!("Monotonic correction offset=", msg::f(c"%.9f", mono_doffset));
        sources::with_sourcestats(&source, |s| s.correct_offset(mono_doffset));
    }
    inst.borrow_mut().mono_doffset = 0.0;

    sources::accumulate_sample(&source, &sample);
    sources::select_source(Some(&source));

    let adj = get_poll_adj(inst, error_in_estimate, sample.peer_dispersion + 0.5 * sample.peer_delay);
    adjust_poll(inst, adj);
}

/// `process_saved_response()`.
fn process_saved_response(inst: &NcrInstance) {
    let (id, saved) = {
        let mut i = inst.borrow_mut();
        let s = i.saved_response.as_mut().expect("a saved response");
        (std::mem::take(&mut s.timeout_id), s.clone())
    };
    sched::remove_timeout(id);

    debug_log!("Processing saved response from ", util::ip_to_string(&inst.borrow().remote_addr.ip_addr));
    process_response(inst, true, &saved.local_addr, &saved.rx_ts, &saved.message, &saved.info);
}

/// `saved_response_timeout()`.
fn saved_response_timeout(inst: &NcrInstance) {
    inst.borrow_mut().saved_response.as_mut().expect("a saved response").timeout_id = 0;
    process_saved_response(inst);
}

/// `save_response()`.
fn save_response(
    inst: &NcrInstance,
    local_addr: &LocalAddress,
    rx_ts: &LocalTimestamp,
    message: &NtpPacket,
    info: &PacketInfo,
) -> bool {
    let timeout = conf::with(|c| c.hwts_timeout);

    if timeout <= 0.0 {
        return false;
    }

    // If another message is already saved, process both immediately
    if has_saved_response(&inst.borrow()) {
        process_saved_response(inst);
        return false;
    }

    let timeout_id = sched::add_timeout_by_delay(timeout, instance_handler(inst, saved_response_timeout));
    inst.borrow_mut().saved_response = Some(SavedResponse {
        local_addr: *local_addr,
        rx_ts: *rx_ts,
        message: message.clone(),
        info: *info,
        timeout_id,
    });
    debug_log!("Saved valid response for later processing");

    true
}

/// The 32-bit word at a byte offset of a packet, as stored (network order).
fn raw32_at(message: &NtpPacket, o: usize) -> u32 {
    u32::from_ne_bytes(message.0[o..o + 4].try_into().expect("4 bytes"))
}

/// The `NTP_int64` at a byte offset of a packet.
fn ntp64_at(message: &NtpPacket, o: usize) -> NtpInt64 {
    NtpInt64 { hi: raw32_at(message, o), lo: raw32_at(message, o + 4) }
}

/// `process_response()`: whether the response was good.
fn process_response(
    inst: &NcrInstance,
    saved: bool,
    local_addr: &LocalAddress,
    rx_ts: &LocalTimestamp,
    message: &NtpPacket,
    info: &PacketInfo,
) -> bool {
    let (source, inst_ef_flags) = {
        let i = inst.borrow();
        (i.source.clone(), i.ext_field_flags)
    };

    // The bodies of the requested non-authentication extension fields
    let mut ef_mono_root: Option<usize> = None;
    let mut ef_net_correction: Option<usize> = None;

    if inst_ef_flags & info.ext_field_flags != 0 {
        let mut parsed = NTP_HEADER_LENGTH as i32;
        while parsed < info.length {
            let Some(f) = ntp_ext::parse_field(message, info.length, parsed) else {
                break;
            };

            if f.type_ == NTP_EF_NET_CORRECTION as i32 {
                if inst_ef_flags & NTP_EF_FLAG_NET_CORRECTION != 0 && f.body_length == EF_NET_CORRECTION_SIZE {
                    ef_net_correction = Some(f.body);
                }
            } else if f.type_ == NTP_EF_EXP_MONO_ROOT as i32
                && inst_ef_flags & NTP_EF_FLAG_EXP_MONO_ROOT != 0
                && is_exp_ef(message, f.body, f.body_length, EF_EXP_MONO_ROOT_SIZE, NTP_EF_EXP_MONO_ROOT_MAGIC)
            {
                ef_mono_root = Some(f.body);
            }

            parsed += f.length;
        }
    }

    // The fields of NTP_EFExpMonoRoot
    let mono_receive_ts = ef_mono_root.map(|b| ntp64_at(message, b + 12));
    let mono_epoch = ef_mono_root.map(|b| u32::from_be(raw32_at(message, b + 20)));

    let pkt_leap = ntp::lvm_to_leap(message.lvm()) as i32;
    let pkt_version = ntp::lvm_to_version(message.lvm());
    let pkt_refid = u32::from_be(message.reference_id());
    let (pkt_root_delay, pkt_root_dispersion) = match ef_mono_root {
        Some(b) => {
            (util::ntp32f28_to_double(raw32_at(message, b + 4)), util::ntp32f28_to_double(raw32_at(message, b + 8)))
        }
        None => (util::ntp32_to_double(message.root_delay()), util::ntp32_to_double(message.root_dispersion())),
    };
    let pkt_stratum = message.stratum() as i32;

    // Check if the packet is valid per RFC 5905 (section 8) and RFC 9769. The
    // test values are true when passed and false when failed.
    let (test1, mut test2, mut test3, test5, test6, test7, interleaved_packet);
    let (mut valid_packet, mut synced_packet, valid_rx);
    {
        let i = inst.borrow();

        // Test 1 checks for duplicate packet
        test1 = util::compare_ntp64(&message.receive_ts(), &i.remote_ntp_rx) != 0
            || util::compare_ntp64(&message.transmit_ts(), &i.remote_ntp_tx) != 0;

        // Test 2 checks for bogus packet in the basic and interleaved modes. This
        // ensures the source is responding to the latest packet we sent to it.
        let test2n = util::compare_ntp64(&message.originate_ts(), &i.local_ntp_tx) == 0;
        let test2i = i.interleaved && util::compare_ntp64(&message.originate_ts(), &i.local_ntp_rx) == 0;
        test2 = test2n || test2i;
        interleaved_packet = !test2n && test2i;

        // Test 3 checks for invalid timestamps. This can happen when the
        // association if not properly 'up'.
        test3 = !util::is_zero_ntp64(&message.originate_ts())
            && !util::is_zero_ntp64(&message.receive_ts())
            && !util::is_zero_ntp64(&message.transmit_ts());

        // Test 4 would check for denied access. It would always pass as this
        // function is called only for known sources.

        // Test 5 checks for authentication failure. If it is a saved message,
        // which had to pass all these tests before, avoid authenticating it for
        // the second time (that is not allowed in the NTS code).
        test5 = saved || i.auth.check_response_auth(message, info);

        // Test 6 checks for unsynchronized server
        test6 = pkt_leap != NtpLeap::Unsynchronised as i32
            && pkt_stratum < NTP_MAX_STRATUM
            && pkt_stratum != NTP_INVALID_STRATUM;

        // Test 7 checks for bad data. The root distance must be smaller than a
        // defined maximum.
        test7 = pkt_root_delay / 2.0 + pkt_root_dispersion < NTP_MAX_DISPERSION;

        // The packet is considered valid if the tests 1-5 passed. The timestamps
        // can be used for synchronization if the tests 6 and 7 passed too.
        valid_packet = test1 && test2 && test3 && test5;
        synced_packet = valid_packet && test6 && test7;
        valid_rx = i.valid_rx;
    }

    // If the server is very close and/or the NIC hardware/driver is slow, it is
    // possible that a response from the server is received before the HW
    // transmit timestamp of the request. To avoid getting a less accurate offset
    // or failing one of the later tests, save the response and wait for the
    // transmit timestamp or timeout. Allow this only for the first valid response
    // to the request, when at least one good response has already been accepted
    // to avoid incorrectly confirming a tentative source.
    if valid_packet
        && synced_packet
        && !saved
        && !valid_rx
        && ntp_io::is_hw_ts_enabled()
        && {
            let i = inst.borrow();
            i.local_tx.source != TimestampSource::Hardware && i.report.total_good_count > 0
        }
        && save_response(inst, local_addr, rx_ts, message, info)
    {
        return true;
    }

    // Check for Kiss-o'-Death codes
    let kod_rate = test1
        && test2
        && test5
        && pkt_leap == NtpLeap::Unsynchronised as i32
        && pkt_stratum == NTP_INVALID_STRATUM
        && pkt_refid == KOD_RATE;

    let mut sample = NtpSample::default();
    let (remote_interval, local_interval, response_time, mono_doffset, net_correction);
    let (local_receive, local_transmit);
    let (test_a, test_b, test_c, test_d);

    {
        let i = inst.borrow();

        if synced_packet && (!interleaved_packet || i.valid_timestamps) {
            // If the remote monotonic timestamps are available and are from the
            // same epoch, calculate the change in the offset between the
            // monotonic and real-time clocks, i.e. separate the source's time
            // corrections from frequency corrections. The offset is accumulated
            // between measurements. It will correct old measurements kept in
            // sourcestats before accumulating the new sample. In the interleaved
            // mode, cancel the correction out in remote timestamps of the
            // previous request and response, which were captured before the
            // source accumulated the new time corrections.
            mono_doffset = match (mono_receive_ts, mono_epoch) {
                (Some(mono_rx), Some(epoch))
                    if i.remote_mono_epoch == epoch
                        && !util::is_zero_ntp64(&mono_rx)
                        && !util::is_zero_ntp64(&i.remote_ntp_monorx) =>
                {
                    let d = util::diff_ntp64_to_double(&mono_rx, &i.remote_ntp_monorx)
                        - util::diff_ntp64_to_double(&message.receive_ts(), &i.remote_ntp_rx);
                    if d.abs() > MAX_MONO_DOFFSET { 0.0 } else { d }
                }
                _ => 0.0,
            };

            net_correction = match ef_net_correction {
                Some(b) => util::ntp64_to_double(&ntp64_at(message, b)),
                None => 0.0,
            };

            // Select remote and local timestamps for the new sample
            let (remote_receive, remote_transmit, remote_request_receive, prev_remote_transmit);
            let mut lt;
            let (root_delay, root_dispersion);
            if interleaved_packet {
                // Prefer previous local TX and remote RX timestamps if it will
                // make the intervals significantly shorter in order to improve
                // the accuracy of the measured delay
                if !util::is_zero_timespec(&i.prev_local_tx.ts)
                    && MAX_INTERLEAVED_L2L_RATIO * util::diff_timespecs_to_double(&i.local_tx.ts, &i.local_rx.ts)
                        > util::diff_timespecs_to_double(&i.local_rx.ts, &i.prev_local_tx.ts)
                {
                    remote_receive =
                        util::add_double_to_timespec(&util::ntp64_to_timespec(&i.remote_ntp_rx), -mono_doffset);
                    remote_request_receive = remote_receive;
                    lt = i.prev_local_tx;
                    root_delay = i.remote_root_delay;
                    root_dispersion = i.remote_root_dispersion;
                } else {
                    remote_receive = util::ntp64_to_timespec(&message.receive_ts());
                    remote_request_receive = util::ntp64_to_timespec(&i.remote_ntp_rx);
                    lt = i.local_tx;
                    lt.net_correction = net_correction;
                    root_delay = cconv::max(pkt_root_delay, i.remote_root_delay);
                    root_dispersion = cconv::max(pkt_root_dispersion, i.remote_root_dispersion);
                }
                remote_transmit =
                    util::add_double_to_timespec(&util::ntp64_to_timespec(&message.transmit_ts()), -mono_doffset);
                prev_remote_transmit = util::ntp64_to_timespec(&i.remote_ntp_tx);
                local_receive = i.local_rx;
            } else {
                remote_receive = util::ntp64_to_timespec(&message.receive_ts());
                remote_transmit = util::ntp64_to_timespec(&message.transmit_ts());
                prev_remote_transmit = Timespec::default();
                remote_request_receive = remote_receive;
                local_receive = *rx_ts;
                lt = i.local_tx;
                lt.net_correction = net_correction;
                root_delay = pkt_root_delay;
                root_dispersion = pkt_root_dispersion;
            }
            local_transmit = lt;

            // Calculate intervals between remote and local timestamps
            let remote_average;
            (remote_average, remote_interval) = util::average_diff_timespecs(&remote_receive, &remote_transmit);
            let local_average;
            (local_average, local_interval) = util::average_diff_timespecs(&local_transmit.ts, &local_receive.ts);
            response_time = util::diff_timespecs_to_double(&remote_transmit, &remote_request_receive).abs();

            let precision = local::get_sys_precision_as_quantum() + util::log2_to_double(message.precision() as i32);

            // Calculate delay
            sample.peer_delay = (local_interval - remote_interval).abs();
            if sample.peer_delay < precision {
                sample.peer_delay = precision;
            }

            // Calculate offset. Following the NTP definition, this is negative if
            // we are fast of the remote source.
            sample.offset = util::diff_timespecs_to_double(&remote_average, &local_average);

            // Apply configured correction
            sample.offset += i.offset_correction;

            // We treat the time of the sample as being midway through the local
            // measurement period. An analysis assuming constant relative
            // frequency and zero network delay shows this is the only possible
            // choice to estimate the frequency difference correctly for every
            // sample pair.
            sample.time = local_average;

            let (source_freq_lo, source_freq_hi) = sources::with_sourcestats(&source, |s| s.get_frequency_range());

            // Calculate skew
            let skew = (source_freq_hi - source_freq_lo) / 2.0;

            // and then calculate peer dispersion and the rest of the sample
            sample.peer_dispersion =
                cconv::max(precision, cconv::max(local_transmit.err, local_receive.err)) + skew * local_interval.abs();
            sample.root_delay = root_delay + sample.peer_delay;
            sample.root_dispersion = root_dispersion + sample.peer_dispersion;

            // Apply corrections from PTP transparent clocks if available and sane
            apply_net_correction(&mut sample, &local_receive, &local_transmit, precision);

            // If the source is an active peer, this is the minimum assumed
            // interval between previous two transmissions (if not constrained by
            // minpoll)
            let prev_remote_poll_interval = util::log2_to_double(i.remote_poll.min(i.prev_local_poll));

            // Additional tests required to pass before accumulating the sample

            // Test A combines multiple tests to avoid changing the measurements
            // log format and ntpdata report. It requires that the minimum
            // estimate of the peer delay is not larger than the configured
            // maximum, it is not a response in the 'warm up' exchange, the
            // configured offset correction is within the supported NTP interval,
            // both client modes that the server processing time is sane, in
            // interleaved client/server mode that the previous response was not
            // in basic mode (which prevents using timestamps that minimize delay
            // error), and in interleaved symmetric mode that the measured delay
            // and intervals between remote timestamps don't indicate a missed
            // response
            test_a = sample.peer_delay - sample.peer_dispersion <= i.max_delay
                && precision <= i.max_delay
                && i.presend_done <= 0
                && util::is_time_offset_sane(&sample.time, sample.offset)
                && !(i.mode == MODE_CLIENT && response_time > MAX_SERVER_INTERVAL)
                && !(i.mode == MODE_CLIENT
                    && interleaved_packet
                    && util::is_zero_timespec(&i.prev_local_tx.ts)
                    && util::compare_timespecs(&local_transmit.ts, &i.local_tx.ts) == 0)
                && !(i.mode == MODE_ACTIVE
                    && interleaved_packet
                    && (sample.peer_delay > 0.5 * prev_remote_poll_interval
                        || util::compare_ntp64(&message.receive_ts(), &message.transmit_ts()) <= 0
                        || (i.remote_poll <= i.prev_local_poll
                            && util::diff_timespecs_to_double(&remote_transmit, &prev_remote_transmit)
                                > 1.5 * prev_remote_poll_interval)));

            // Test B requires in client mode that the ratio of the round trip
            // delay to the minimum one currently in the stats data register is
            // less than an administrator-defined value
            test_b = check_delay_ratio(&i, &sample.time, sample.peer_delay);

            // Test C either requires that the delay is less than an estimate of
            // an administrator-defined quantile, or (if the quantile is not
            // specified) it requires that the ratio of the increase in delay from
            // the minimum one in the stats data register to the standard
            // deviation of the offsets in the register is less than an
            // administrator-defined value or the difference between measured
            // offset and predicted offset is larger than the increase in delay
            test_c = match &i.delay_quant {
                Some(q) => check_delay_quant(q, sample.peer_delay),
                None => check_delay_dev_ratio(&i, &sample.time, sample.offset, sample.peer_delay),
            };

            // Test D requires that the source is not synchronized to us and is not
            // us to prevent a synchronization loop
            test_d = check_sync_loop(&i.remote_addr.ip_addr, message, local_addr, &rx_ts.ts);
        } else {
            remote_interval = 0.0;
            local_interval = 0.0;
            response_time = 0.0;
            sample.time = rx_ts.ts;
            mono_doffset = 0.0;
            net_correction = 0.0;
            local_receive = *rx_ts;
            local_transmit = i.local_tx;
            test_a = false;
            test_b = false;
            test_c = false;
            test_d = false;
        }
    }

    // The packet is considered good for synchronization if the additional tests
    // passed
    let mut good_packet = test_a && test_b && test_c && test_d;

    let updated_timestamps;
    {
        let mut i = inst.borrow_mut();

        // Update the NTP timestamps. If it's a valid packet from a synchronized
        // source, the timestamps may be used later when processing a packet in
        // the interleaved mode. Protect the timestamps against replay attacks in
        // client mode, and also in symmetric mode as long as the peers use the
        // same polling interval and never start with clocks in future or very
        // distant past. The authentication test (test5) is required to prevent
        // DoS attacks using unauthenticated packets on authenticated symmetric
        // associations.
        if (i.mode == MODE_CLIENT && valid_packet && !i.valid_rx)
            || (i.mode == MODE_ACTIVE
                && valid_packet
                && (!i.valid_rx || util::compare_ntp64(&i.remote_ntp_tx, &message.transmit_ts()) < 0))
        {
            i.remote_ntp_rx = message.receive_ts();
            i.remote_ntp_tx = message.transmit_ts();
            i.local_rx = *rx_ts;
            i.valid_timestamps = synced_packet;

            i.init_remote_ntp_tx = NtpInt64::default();
            i.init_local_rx = zero_local_timestamp();
            i.updated_init_timestamps = false;
            updated_timestamps = 2;

            // If available, update the monotonic timestamp and accumulate the
            // offset. This needs to be done here to not lose changes in
            // remote_ntp_rx in symmetric mode when there are multiple responses
            // per request.
            match (mono_receive_ts, mono_epoch) {
                (Some(mono_rx), Some(epoch)) if !util::is_zero_ntp64(&mono_rx) => {
                    i.remote_mono_epoch = epoch;
                    i.remote_ntp_monorx = mono_rx;
                    i.mono_doffset += mono_doffset;
                }
                _ => {
                    i.remote_mono_epoch = 0;
                    i.remote_ntp_monorx = NtpInt64::default();
                    i.mono_doffset = 0.0;
                }
            }

            i.local_tx.net_correction = net_correction;

            // Avoid reusing timestamps of an accumulated sample when switching
            // from basic mode to interleaved mode
            if interleaved_packet || !good_packet {
                i.prev_local_tx = i.local_tx;
            } else {
                i.prev_local_tx = zero_local_timestamp();
            }
        } else if i.mode == MODE_ACTIVE
            && test1
            && !util::is_zero_ntp64(&message.transmit_ts())
            && test5
            && (!i.updated_init_timestamps || util::compare_ntp64(&i.init_remote_ntp_tx, &message.transmit_ts()) < 0)
        {
            i.init_remote_ntp_tx = message.transmit_ts();
            i.init_local_rx = *rx_ts;
            i.updated_init_timestamps = true;
            updated_timestamps = 1;
        } else {
            updated_timestamps = 0;
        }

        // Accept at most one response per request. The NTP specification
        // recommends resetting local_ntp_tx to make the following packets fail
        // test2 or test3, but that would not allow the code above to make
        // multiple updates of the timestamps in symmetric mode.
        if i.valid_rx {
            test2 = false;
            test3 = false;
            valid_packet = false;
            synced_packet = false;
            good_packet = false;
        } else if valid_packet {
            i.valid_rx = true;
        }

        debug_log!(
            "NTP packet lvm=",
            format!("{:o}", message.lvm()),
            " stratum=",
            pkt_stratum,
            " poll=",
            message.poll() as i32,
            " prec=",
            message.precision() as i32,
            " root_delay=",
            msg::f(c"%.9f", pkt_root_delay),
            " root_disp=",
            msg::f(c"%.9f", pkt_root_dispersion),
            " refid=",
            format!("{pkt_refid:x}"),
            " [",
            if pkt_stratum == NTP_INVALID_STRATUM || pkt_stratum == 1 {
                util::refid_to_string(pkt_refid)
            } else {
                Vec::new()
            },
            "]"
        );
        debug_log!(
            "offset=",
            msg::f(c"%.9f", sample.offset),
            " delay=",
            msg::f(c"%.9f", sample.peer_delay),
            " dispersion=",
            msg::f(c"%f", sample.peer_dispersion),
            " remote_interval=",
            msg::f(c"%.9f", remote_interval),
            " local_interval=",
            msg::f(c"%.9f", local_interval),
            " response_time=",
            msg::f(c"%.9f", response_time),
            " mono_doffset=",
            msg::f(c"%.9f", mono_doffset)
        );
        debug_log!(
            "test123=",
            test1 as i32,
            test2 as i32,
            test3 as i32,
            " test567=",
            test5 as i32,
            test6 as i32,
            test7 as i32,
            " testABCD=",
            test_a as i32,
            test_b as i32,
            test_c as i32,
            test_d as i32,
            " kod_rate=",
            kod_rate as i32,
            " interleaved=",
            interleaved_packet as i32,
            " presend=",
            i.presend_done,
            " valid=",
            valid_packet as i32,
            " good=",
            good_packet as i32,
            " updated=",
            updated_timestamps
        );

        if valid_packet {
            i.remote_poll = message.poll() as i32;
            i.remote_stratum =
                if pkt_stratum != NTP_INVALID_STRATUM { pkt_stratum.min(NTP_MAX_STRATUM) } else { NTP_MAX_STRATUM };
            i.remote_root_delay = pkt_root_delay;
            i.remote_root_dispersion = pkt_root_dispersion;

            i.prev_local_poll = i.local_poll;
            i.prev_tx_count = i.tx_count;
            i.tx_count = 0;
        }
    }

    if valid_packet {
        sources::update_reachability(&source, synced_packet);

        let (copy, remote_ip) = {
            let i = inst.borrow();
            (i.copy, i.remote_addr.ip_addr)
        };
        if copy {
            // Assume the reference ID and stratum of the server
            let remote_stratum = inst.borrow().remote_stratum;
            if synced_packet && remote_stratum > 0 {
                inst.borrow_mut().remote_stratum -= 1;
                sources::set_refid(&source, pkt_refid, Some(remote_ip));
            } else {
                sources::reset_instance(&source);
            }
        }

        if synced_packet {
            let stratum = {
                let i = inst.borrow();
                i.remote_stratum.max(i.min_stratum)
            };
            sources::update_status(&source, stratum, NtpLeap::from_bits(pkt_leap as u8));

            if let Some(q) = &mut inst.borrow_mut().delay_quant {
                q.accumulate(sample.peer_delay);
            }
        }

        if good_packet {
            // Adjust the polling interval, accumulate the sample, etc.
            process_sample(inst, Some(&sample));

            // If we're in burst mode, check whether the burst is completed and
            // revert to the previous mode
            let opmode = inst.borrow().opmode;
            if matches!(opmode, OpMode::BurstWasOnline | OpMode::BurstWasOffline) {
                let done = {
                    let mut i = inst.borrow_mut();
                    i.burst_good_samples_to_go -= 1;
                    i.burst_good_samples_to_go <= 0
                };
                if done {
                    if opmode == OpMode::BurstWasOnline {
                        inst.borrow_mut().opmode = OpMode::Online;
                    } else {
                        take_offline(inst);
                    }
                }
            }
        } else {
            // Slowly increase the polling interval if we can't get a good
            // response
            adjust_poll(inst, if test_d { 0.02 } else { 0.1 });

            // Count missing samples for the sample filter
            process_sample(inst, None);
        }

        // If in client mode, no more packets are expected to be coming from the
        // server and the socket can be closed
        close_client_socket(inst);

        // Update the local address and interface
        let opmode = {
            let mut i = inst.borrow_mut();
            i.local_addr.ip_addr = local_addr.ip_addr;
            i.local_addr.if_index = local_addr.if_index;
            i.opmode
        };

        // And now, requeue the timer
        if opmode != OpMode::Offline {
            let mut delay_time = get_transmit_delay(inst, false);

            if kod_rate {
                log!(Warn, "Received KoD RATE from ", util::ip_to_string(&remote_ip));

                // Back off for a while and stop ongoing burst
                let mut i = inst.borrow_mut();
                delay_time += 4.0 * util::log2_to_double(i.local_poll);

                if matches!(i.opmode, OpMode::BurstWasOffline | OpMode::BurstWasOnline) {
                    i.burst_good_samples_to_go = 0;
                }
            }

            // Get rid of old timeout and start a new one
            if !saved {
                assert_ne!(inst.borrow().tx_timeout_id, 0);
            }
            restart_timeout(inst, delay_time);
        }

        // Update the NTP report
        let jitter_asymmetry = sources::with_sourcestats(&source, |s| s.get_jitter_asymmetry());
        let mut guard = inst.borrow_mut();
        let i = &mut *guard;
        let r = &mut i.report;
        r.local_addr = i.local_addr.ip_addr;
        r.leap = pkt_leap as u8;
        r.version = pkt_version as u8;
        r.mode = ntp::lvm_to_mode(message.lvm()) as u8;
        r.stratum = message.stratum();
        r.poll = message.poll();
        r.precision = message.precision();
        r.root_delay = pkt_root_delay;
        r.root_dispersion = pkt_root_dispersion;
        r.ref_id = pkt_refid;
        r.ref_time = util::ntp64_to_timespec(&message.reference_ts());
        r.offset = sample.offset;
        r.peer_delay = sample.peer_delay;
        r.peer_dispersion = sample.peer_dispersion;
        r.response_time = response_time;
        r.jitter_asymmetry = jitter_asymmetry;
        r.tests = [test1, test2, test3, test5, test6, test7, test_a, test_b, test_c, test_d]
            .iter()
            .fold(0u16, |t, &b| t << 1 | b as u16);
        r.interleaved = interleaved_packet;
        r.authenticated = i.auth.is_auth_enabled();
        r.tx_tss_char = TSS_CHARS[local_transmit.source as usize];
        r.rx_tss_char = TSS_CHARS[local_receive.source as usize];

        r.total_valid_count = r.total_valid_count.wrapping_add(1);
        if good_packet {
            r.total_good_count = r.total_good_count.wrapping_add(1);
        }
    }

    // Do measurement logging
    let (logfileid, log_raw) = st(|s| (s.logfileid, s.log_raw_measurements));
    if logfileid != -1 && (log_raw || synced_packet) {
        let bit = |b: bool| if b { "1" } else { "0" };
        let line = {
            let i = inst.borrow();
            msg!(
                util::time_to_log_form(sample.time.tv_sec),
                " ",
                msg::pad(&util::ip_to_string(&i.remote_addr.ip_addr), -15),
                " ",
                vec![LEAP_CHARS[pkt_leap as usize]],
                " ",
                msg::pad(pkt_stratum.to_string().as_bytes(), 2),
                " ",
                bit(test1),
                bit(test2),
                bit(test3),
                " ",
                bit(test5),
                bit(test6),
                bit(test7),
                " ",
                bit(test_a),
                bit(test_b),
                bit(test_c),
                bit(test_d),
                "  ",
                msg::pad(i.local_poll.to_string().as_bytes(), 2),
                " ",
                msg::pad((message.poll() as i32).to_string().as_bytes(), 2),
                " ",
                msg::f(c"%4.2f", i.poll_score),
                " ",
                msg::f(c"%10.3e", sample.offset),
                " ",
                msg::f(c"%10.3e", sample.peer_delay),
                " ",
                msg::f(c"%10.3e", sample.peer_dispersion),
                " ",
                msg::f(c"%10.3e", pkt_root_delay),
                " ",
                msg::f(c"%10.3e", pkt_root_dispersion),
                " ",
                format!("{pkt_refid:08X}"),
                " ",
                ntp::lvm_to_mode(message.lvm()),
                if interleaved_packet { "I" } else { "B" },
                " ",
                vec![TSS_CHARS[local_transmit.source as usize]],
                " ",
                vec![TSS_CHARS[local_receive.source as usize]]
            )
        };
        logging::file_write(logfileid, &line);
    }

    good_packet
}

/// `NCR_ProcessRxKnown()`: a packet from a source we have an ongoing protocol
/// exchange with; whether it was a good response to our request.
///
/// From RFC 5905, the standard handling of received packets, depending on the
/// mode of the packet and of the source (association mode 0 is
/// `process_rx_unknown()`; broadcast, manycast and ephemeral symmetric passive
/// associations are not supported):
///
/// | Association     | 1 (active) | 2 (passive) | 3 (client) | 4 (server) | 5 (bcast) |
/// |-----------------|------------|-------------|------------|------------|-----------|
/// | Symm. Active 1  | PROC       | PROC        | DSCRD      | DSCRD      | DSCRD     |
/// | Symm. Passive 2 | PROC       | ERR         | DSCRD      | DSCRD      | DSCRD     |
/// | Client 3        | DSCRD      | DSCRD       | DSCRD      | PROC       | DSCRD     |
pub fn process_rx_known(inst: &NcrInstance, local_addr: &LocalAddress, rx_ts: &LocalTimestamp, data: &[u8]) -> bool {
    let (inst_mode, remote_addr) = {
        let mut i = inst.borrow_mut();
        i.report.total_rx_count = i.report.total_rx_count.wrapping_add(1);
        match rx_ts.source {
            TimestampSource::Kernel => i.report.total_kernel_rx_ts = i.report.total_kernel_rx_ts.wrapping_add(1),
            TimestampSource::Hardware => i.report.total_hw_rx_ts = i.report.total_hw_rx_ts.wrapping_add(1),
            TimestampSource::Daemon => {}
        }
        (i.mode, i.remote_addr)
    };

    let message = NtpPacket::from_bytes(data);
    let Some(info) = parse_packet(&message, data.len() as i32) else {
        return false;
    };

    // Now, depending on the mode we decide what to do
    let (proc_packet, proc_as_unknown) = match info.mode {
        MODE_ACTIVE => match inst_mode {
            // Ordinary symmetric peering
            MODE_ACTIVE => (true, false),
            // This is where we have the remote configured as a server and he has
            // us configured as a peer, process as from an unknown source
            MODE_CLIENT => (false, true),
            // In this software MODE_PASSIVE should not arise, we don't support
            // unconfigured peers
            _ => (false, false),
        },
        // This would arise if we have the remote configured as a peer and he does
        // not have us configured
        MODE_PASSIVE => (inst_mode == MODE_ACTIVE, false),
        // If message is client mode, we just respond with a server mode packet,
        // regardless of what we think the remote machine is supposed to be.
        // However, even though this is a configured peer or server, we still
        // implement access restrictions on client mode operation.
        MODE_CLIENT => (false, true),
        // Standard case where he's a server and we're the client
        MODE_SERVER => (inst_mode == MODE_CLIENT, false),
        // Broadcast packets are just ignored, the others obviously
        _ => (false, false),
    };

    if proc_packet {
        {
            let i = inst.borrow();

            // Check if the reply was received by the socket that sent the request
            if local_addr.sock_fd != i.local_addr.sock_fd {
                debug_log!(
                    "Packet received by wrong socket ",
                    local_addr.sock_fd,
                    " (expected ",
                    i.local_addr.sock_fd,
                    ")"
                );
                return false;
            }

            // Ignore packets from offline sources
            if i.opmode == OpMode::Offline || i.tx_suspended {
                debug_log!("Packet from offline source");
                return false;
            }
        }

        process_response(inst, false, local_addr, rx_ts, &message, &info)
    } else if proc_as_unknown {
        process_rx_unknown(&remote_addr, local_addr, rx_ts, data);
        // It's not a reply to our request, don't return success
        false
    } else {
        debug_log!("NTP packet discarded mode=", info.mode, " our_mode=", inst_mode);
        false
    }
}

/// `NCR_ProcessTxKnown()`.
pub fn process_tx_known(inst: &NcrInstance, local_addr: &LocalAddress, tx_ts: &LocalTimestamp, data: &[u8]) {
    let message = NtpPacket::from_bytes(data);
    let Some(info) = parse_packet(&message, data.len() as i32) else {
        return;
    };

    // Server and passive mode packets are responses to unknown sources
    if info.mode != MODE_CLIENT && info.mode != MODE_ACTIVE {
        let remote_addr = inst.borrow().remote_addr;
        process_tx_unknown(&remote_addr, local_addr, tx_ts, data);
        return;
    }

    let process_saved = {
        let mut guard = inst.borrow_mut();
        let i = &mut *guard;
        update_tx_timestamp(&mut i.local_tx, tx_ts, Some(&i.local_ntp_rx), Some(&i.local_ntp_tx), &message);

        match tx_ts.source {
            TimestampSource::Hardware => {
                i.report.total_hw_tx_ts = i.report.total_hw_tx_ts.wrapping_add(1);
                has_saved_response(i)
            }
            TimestampSource::Kernel => {
                i.report.total_kernel_tx_ts = i.report.total_kernel_tx_ts.wrapping_add(1);
                false
            }
            TimestampSource::Daemon => false,
        }
    };
    if process_saved {
        process_saved_response(inst);
    }
}

/// `NCR_SlewTimes()`.
pub fn slew_times(inst: &NcrInstance, when: &Timespec, dfreq: f64, doffset: f64) {
    let mut guard = inst.borrow_mut();
    let i = &mut *guard;
    let adjust = |ts: &mut Timespec| {
        if !util::is_zero_timespec(ts) {
            *ts = util::adjust_timespec(ts, when, dfreq, doffset).0;
        }
    };

    adjust(&mut i.local_rx.ts);
    adjust(&mut i.local_tx.ts);
    adjust(&mut i.prev_local_tx.ts);
    adjust(&mut i.init_local_rx.ts);

    if let Some(f) = &mut i.filter {
        f.slew_samples(when, dfreq, doffset);
    }

    if has_saved_response(i)
        && let Some(s) = &mut i.saved_response
    {
        s.rx_ts.ts = util::adjust_timespec(&s.rx_ts.ts, when, dfreq, doffset).0;
    }
}

/// `set_connectivity()`.
fn apply_connectivity(inst: &NcrInstance, connectivity: Connectivity) {
    let connectivity = if connectivity == Connectivity::MaybeOnline {
        let remote_addr = inst.borrow().remote_addr;
        if ntp_io::is_server_connectable(&remote_addr) { Connectivity::Online } else { Connectivity::Offline }
    } else {
        connectivity
    };

    let opmode = inst.borrow().opmode;
    match connectivity {
        Connectivity::Online => match opmode {
            // Nothing to do
            OpMode::Online => {}
            OpMode::Offline => {
                inst.borrow_mut().opmode = OpMode::Online;
                reset_instance(inst);
                start_initial_timeout(inst);
                if inst.borrow().auto_iburst {
                    initiate_sample_burst(inst, IBURST_GOOD_SAMPLES, IBURST_TOTAL_SAMPLES);
                }
            }
            // Will revert
            OpMode::BurstWasOnline => {}
            OpMode::BurstWasOffline => inst.borrow_mut().opmode = OpMode::BurstWasOnline,
        },
        Connectivity::Offline => match opmode {
            OpMode::Online => take_offline(inst),
            OpMode::Offline | OpMode::BurstWasOffline => {}
            OpMode::BurstWasOnline => inst.borrow_mut().opmode = OpMode::BurstWasOffline,
        },
        Connectivity::MaybeOnline => unreachable!(),
    }
}

/// `NCR_SetConnectivity()`.
pub fn set_connectivity(inst: &NcrInstance, connectivity: Connectivity) {
    let prev_opmode = inst.borrow().opmode;

    apply_connectivity(inst, connectivity);

    // Report an important change
    let (opmode, ip) = {
        let i = inst.borrow();
        (i.opmode, i.remote_addr.ip_addr)
    };
    let was_online = matches!(prev_opmode, OpMode::Online | OpMode::BurstWasOnline);
    let is_online = matches!(opmode, OpMode::Online | OpMode::BurstWasOnline);
    if was_online != is_online {
        log!(Info, "Source ", util::ip_to_string(&ip), " ", if is_online { "online" } else { "offline" });
    }
}

/// `NCR_GetConnectivity()`.
pub fn get_connectivity(inst: &NcrInstance) -> Connectivity {
    match inst.borrow().opmode {
        OpMode::Online | OpMode::BurstWasOnline => Connectivity::Online,
        _ => Connectivity::Offline,
    }
}

/// `NCR_ModifyMinpoll()`.
pub fn modify_minpoll(inst: &NcrInstance, new_minpoll: i32) {
    if !(MIN_POLL..=MAX_POLL).contains(&new_minpoll) {
        return;
    }
    let (ip, maxpoll) = {
        let mut i = inst.borrow_mut();
        i.minpoll = new_minpoll;
        (i.remote_addr.ip_addr, i.maxpoll)
    };
    log!(Info, "Source ", util::ip_to_string(&ip), " new minpoll ", new_minpoll);
    if maxpoll < new_minpoll {
        modify_maxpoll(inst, new_minpoll);
    }
}

/// `NCR_ModifyMaxpoll()`.
pub fn modify_maxpoll(inst: &NcrInstance, new_maxpoll: i32) {
    if !(MIN_POLL..=MAX_POLL).contains(&new_maxpoll) {
        return;
    }
    let (ip, minpoll) = {
        let mut i = inst.borrow_mut();
        i.maxpoll = new_maxpoll;
        (i.remote_addr.ip_addr, i.minpoll)
    };
    log!(Info, "Source ", util::ip_to_string(&ip), " new maxpoll ", new_maxpoll);
    if minpoll > new_maxpoll {
        modify_minpoll(inst, new_maxpoll);
    }
}

/// `NCR_ModifyMaxdelay()`.
pub fn modify_maxdelay(inst: &NcrInstance, new_max_delay: f64) {
    let (ip, v) = {
        let mut i = inst.borrow_mut();
        i.max_delay = cconv::clamp(0.0, new_max_delay, MAX_MAXDELAY);
        (i.remote_addr.ip_addr, i.max_delay)
    };
    log!(Info, "Source ", util::ip_to_string(&ip), " new maxdelay ", msg::f(c"%f", v));
}

/// `NCR_ModifyMaxdelayratio()`.
pub fn modify_maxdelayratio(inst: &NcrInstance, new_max_delay_ratio: f64) {
    let (ip, v) = {
        let mut i = inst.borrow_mut();
        i.max_delay_ratio = cconv::clamp(0.0, new_max_delay_ratio, MAX_MAXDELAYRATIO);
        (i.remote_addr.ip_addr, i.max_delay_ratio)
    };
    log!(Info, "Source ", util::ip_to_string(&ip), " new maxdelayratio ", msg::f(c"%f", v));
}

/// `NCR_ModifyMaxdelaydevratio()`.
pub fn modify_maxdelaydevratio(inst: &NcrInstance, new_max_delay_dev_ratio: f64) {
    let (ip, v) = {
        let mut i = inst.borrow_mut();
        i.max_delay_dev_ratio = cconv::clamp(0.0, new_max_delay_dev_ratio, MAX_MAXDELAYDEVRATIO);
        (i.remote_addr.ip_addr, i.max_delay_dev_ratio)
    };
    log!(Info, "Source ", util::ip_to_string(&ip), " new maxdelaydevratio ", msg::f(c"%f", v));
}

/// `NCR_ModifyMinstratum()`.
pub fn modify_minstratum(inst: &NcrInstance, new_min_stratum: i32) {
    let ip = {
        let mut i = inst.borrow_mut();
        i.min_stratum = new_min_stratum;
        i.remote_addr.ip_addr
    };
    log!(Info, "Source ", util::ip_to_string(&ip), " new minstratum ", new_min_stratum);
}

/// `NCR_ModifyOffset()`.
pub fn modify_offset(inst: &NcrInstance, new_offset: f64) {
    let ip = {
        let mut i = inst.borrow_mut();
        i.offset_correction = new_offset;
        i.remote_addr.ip_addr
    };
    log!(Info, "Source ", util::ip_to_string(&ip), " new offset ", msg::f(c"%f", new_offset));
}

/// `NCR_ModifyPolltarget()`.
pub fn modify_polltarget(inst: &NcrInstance, new_poll_target: i32) {
    let ip = {
        let mut i = inst.borrow_mut();
        i.poll_target = new_poll_target.max(1);
        i.remote_addr.ip_addr
    };
    log!(Info, "Source ", util::ip_to_string(&ip), " new polltarget ", new_poll_target);
}

/// `NCR_InitiateSampleBurst()`.
pub fn initiate_sample_burst(inst: &NcrInstance, n_good_samples: i32, n_total_samples: i32) {
    // We want to prevent burst mode being used on symmetric active associations
    // - it will play havoc with the peer's sampling strategy. (This obviously
    // relies on us having the peer configured that way if he has us configured
    // symmetric active - but there's not much else we can do.)
    {
        let mut i = inst.borrow_mut();
        if i.mode != MODE_CLIENT {
            return;
        }

        match i.opmode {
            // If already burst sampling, don't start again
            OpMode::BurstWasOffline | OpMode::BurstWasOnline => return,
            OpMode::Online | OpMode::Offline => {
                i.opmode = if i.opmode == OpMode::Online { OpMode::BurstWasOnline } else { OpMode::BurstWasOffline };
                i.burst_good_samples_to_go = n_good_samples;
                i.burst_total_samples_to_go = n_total_samples;
            }
        }
    }
    start_initial_timeout(inst);
}

/// `NCR_ReportSource()`: the poll and the mode of the source report.
pub fn report_source(inst: &NcrInstance) -> (i32, i32) {
    let i = inst.borrow();
    let mode = match i.mode {
        MODE_CLIENT => sources::RPT_NTP_CLIENT,
        MODE_ACTIVE => sources::RPT_NTP_PEER,
        _ => unreachable!(),
    };
    (get_transmit_poll(&i), mode)
}

/// `NCR_GetAuthReport()`.
pub fn get_auth_report(inst: &NcrInstance) -> ntp_auth::AuthReport {
    let auth = inst.borrow().auth.clone();
    auth.report()
}

/// `NCR_DumpAuthData()`.
pub fn dump_auth_data(inst: &NcrInstance) {
    let auth = inst.borrow().auth.clone();
    auth.dump_data();
}

/// `NCR_GetNTPReport()`.
pub fn get_ntp_report(inst: &NcrInstance) -> NtpReport {
    inst.borrow().report
}

/// `NCR_IncrementActivityCounters()`.
pub fn increment_activity_counters(inst: &NcrInstance, report: &mut ntp_sources::ActivityReport) {
    match inst.borrow().opmode {
        OpMode::BurstWasOffline => report.burst_offline += 1,
        OpMode::BurstWasOnline => report.burst_online += 1,
        OpMode::Online => report.online += 1,
        OpMode::Offline => report.offline += 1,
    }
}

/// `NCR_GetRemoteAddress()`.
pub fn get_remote_address(inst: &NcrInstance) -> IpSockAddr {
    inst.borrow().remote_addr
}

/// `NCR_GetLocalRefid()`.
pub fn get_local_refid(inst: &NcrInstance) -> u32 {
    util::ip_to_refid(&inst.borrow().local_addr.ip_addr)
}

/// `NCR_IsSyncPeer()`.
pub fn is_sync_peer(inst: &NcrInstance) -> bool {
    let source = inst.borrow().source.clone();
    sources::is_sync_peer(&source)
}
