//! `cmdmon.c`: the command and monitoring server for chronyc.
//!
//! Every request is handled. Those about sources answer as C does with no
//! sources: phase 4 ports sources (`sources`, `ntp_sources`) and refclocks.
//! Adding a source isn't supported until then and is fatal.

use crate::addressing::{INVALID_IF_INDEX, IPADDR_INET4, IPADDR_INET6, IPADDR_UNSPEC, IpAddr, IpSockAddr};
use crate::addrfilt::AuthTable;
use crate::candm::*;
use crate::clientlog::{self, Limit, Service};
use crate::conf::{self, RefclockParameters};
use crate::socket::{self, AddressType, Message};
use crate::srcparams::SourceParameters;
use crate::util;
use crate::{
    debug_log, keys, local, log, log_fatal, logging, manual, msg, ntp_core, ntp_sources, nts_ke_server, pktlength,
    reference, rtc, sched, smooth, sources,
};
use std::cell::RefCell;
use std::rc::Rc;

const INVALID_SOCK_FD: i32 = -5;

struct State {
    /// File descriptors for command and monitoring sockets.
    sock_fdu: i32,
    sock_fd4: i32,
    sock_fd6: i32,
    /// This authorization table is used for checking whether particular machines
    /// are allowed to make command and monitoring requests.
    access_auth_table: AuthTable,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State {
        sock_fdu: INVALID_SOCK_FD,
        sock_fd4: INVALID_SOCK_FD,
        sock_fd6: INVALID_SOCK_FD,
        access_auth_table: AuthTable::new(),
    });
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// The modules the configuration's sources, broadcasts and access restrictions
/// go to (`CNF_AddSources()`, `CNF_SetupAccessRestrictions()`, ...).
#[derive(Debug, Default)]
pub struct DaemonConsumers;

impl conf::Consumers for DaemonConsumers {
    fn nsr_add_source(&mut self, _: &IpAddr, _: u16, _: i32, _: &SourceParameters, _: bool) -> (i32, u32) {
        log_fatal!("NTP sources not supported yet");
    }

    fn nsr_add_source_by_name(
        &mut self,
        _: &[u8],
        _: i32,
        _: i32,
        _: i32,
        _: i32,
        _: &SourceParameters,
        _: bool,
    ) -> (i32, u32) {
        log_fatal!("NTP sources not supported yet");
    }

    fn nsr_remove_sources_by_id(&mut self, _conf_id: u32) {}

    fn nsr_resolve_sources(&mut self) {
        ntp_sources::resolve_sources();
    }

    /// `NSR_StatusToString()`.
    fn nsr_status_to_string(&self, status: i32) -> &'static str {
        match status {
            0 => "Success",
            1 => "No such source",
            2 => "Already in use",
            3 => "Too many sources",
            4 => "Invalid address",
            5 => "Invalid name",
            6 => "Unresolved name",
            _ => "?",
        }
    }

    fn rcl_add_refclock(&mut self, _: &RefclockParameters) {
        log_fatal!("Reference clocks not supported yet");
    }

    fn ncr_add_broadcast_destination(&mut self, ip: &IpAddr, port: u16, interval: i32) {
        ntp_core::add_broadcast_destination(&IpSockAddr { ip_addr: *ip, port }, interval);
    }

    fn ncr_add_access_restriction(&mut self, ip: &IpAddr, subnet_bits: i32, allow: i32, all: i32) -> bool {
        ntp_core::add_access_restriction(ip, subnet_bits, allow != 0, all != 0)
    }

    fn cam_add_access_restriction(&mut self, ip: &IpAddr, subnet_bits: i32, allow: i32, all: i32) -> bool {
        add_access_restriction(ip, subnet_bits, allow != 0, all != 0)
    }
}

/// `open_socket()`.
fn open_socket(family: u16) -> i32 {
    let sock_fd = match family {
        IPADDR_INET4 | IPADDR_INET6 => {
            let port = conf::with(|c| c.cmd_port);
            if port == 0 || !socket::is_ip_family_enabled(family) {
                return INVALID_SOCK_FD;
            }

            let (ip_addr, iface) = conf::with(|c| {
                (
                    if family == IPADDR_INET4 { c.bind_cmd_address4 } else { c.bind_cmd_address6 },
                    c.bind_cmd_iface.clone(),
                )
            });
            let local_addr = IpSockAddr { ip_addr, port: port as u16 };

            let fd = socket::open_udp_socket(None, Some(&local_addr), iface.as_deref(), socket::SCK_FLAG_RX_DEST_ADDR);
            if fd < 0 {
                log!(Err, "Could not open command socket on ", util::ip_sock_addr_to_string(&local_addr));
                return INVALID_SOCK_FD;
            }
            fd
        }
        IPADDR_UNSPEC => {
            let local_path = conf::with(|c| c.bind_cmd_path.clone()).expect("bindcmdaddress path");

            let fd = socket::open_unix_datagram_socket(None, Some(&local_path), 0);
            if fd < 0 {
                log!(Err, "Could not open command socket on ", &local_path[..]);
                return INVALID_SOCK_FD;
            }
            fd
        }
        _ => unreachable!(),
    };

    // Register handler for read events on the socket
    sched::add_file_handler(sock_fd, sched::FILE_INPUT, Rc::new(read_from_cmd_socket));

    sock_fd
}

/// `do_size_checks()`.
fn do_size_checks() {
    const { assert!(REQ_HEADER_LENGTH == 20) };
    const { assert!(RPY_HEADER_LENGTH == 28) };

    let mut request = CmdRequest::zeroed();
    for i in 0..N_REQUEST_TYPES {
        request.version = PROTO_VERSION_NUMBER;
        request.command = i.to_be();
        let request_length = pktlength::command_length(&request);
        let padding_length = pktlength::command_padding_length(&request);
        assert!(
            padding_length <= MAX_PADDING_LENGTH as i32
                && padding_length <= request_length
                && request_length <= size_of::<CmdRequest>() as i32
                && (request_length == 0 || request_length >= REQ_HEADER_LENGTH as i32)
        );
    }

    let mut reply = CmdReply::zeroed();
    for i in 1..N_REPLY_TYPES {
        reply.reply = i.to_be();
        reply.status = STT_SUCCESS;
        let reply_length = pktlength::reply_length(&reply);
        assert!(
            (reply_length == 0 || reply_length >= RPY_HEADER_LENGTH as i32)
                && reply_length <= size_of::<CmdReply>() as i32
        );
    }
}

/// `CAM_Initialise()`.
pub fn initialise() {
    do_size_checks();

    let fd4 = open_socket(IPADDR_INET4);
    let fd6 = open_socket(IPADDR_INET6);
    st(|s| {
        s.sock_fdu = INVALID_SOCK_FD;
        s.sock_fd4 = fd4;
        s.sock_fd6 = fd6;
        s.access_auth_table = AuthTable::new();
    });
}

/// `CAM_Finalise()`.
pub fn finalise() {
    let (fdu, fd4, fd6) = st(|s| {
        let r = (s.sock_fdu, s.sock_fd4, s.sock_fd6);
        s.sock_fdu = INVALID_SOCK_FD;
        s.sock_fd4 = INVALID_SOCK_FD;
        s.sock_fd6 = INVALID_SOCK_FD;
        r
    });

    if fdu != INVALID_SOCK_FD {
        sched::remove_file_handler(fdu);
        socket::remove_socket(fdu);
        socket::close_socket(fdu);
    }
    for fd in [fd4, fd6] {
        if fd != INVALID_SOCK_FD {
            sched::remove_file_handler(fd);
            socket::close_socket(fd);
        }
    }

    st(|s| s.access_auth_table = AuthTable::new());
}

/// `CAM_OpenUnixSocket()`: separate from `initialise()` as it needs to be called
/// when the process has already dropped the root privileges.
pub fn open_unix_socket() {
    if conf::with(|c| c.bind_cmd_path.is_some()) {
        let fd = open_socket(IPADDR_UNSPEC);
        st(|s| s.sock_fdu = fd);
    }
}

/// `transmit_reply()`.
fn transmit_reply(sock_fd: i32, request_length: i32, message: &mut Message, reply: &CmdReply) {
    message.length = pktlength::reply_length(reply);

    if request_length < message.length {
        debug_log!("Response longer than request req_len=", request_length, " res_len=", message.length);
        return;
    }

    message.data = reply.as_bytes()[..message.length as usize].to_vec();

    // Don't require responses to non-link-local addresses to use the same
    // interface
    if message.addr_type == AddressType::Ip && !socket::is_link_local_ip_address(&message.remote_ip.ip_addr) {
        message.if_index = INVALID_IF_INDEX;
    }

    socket::send_message_to(sock_fd, message, 0);
}

fn ntohl(v: u32) -> u32 {
    u32::from_be(v)
}

fn ntohl_i(v: i32) -> i32 {
    u32::from_be(v as u32) as i32
}

fn htonl_i(v: i32) -> i32 {
    (v as u32).to_be() as i32
}

fn ip_from_wire(ip: WireIpAddr) -> IpAddr {
    util::ip_network_to_host(&IpAddr::from(ip))
}

fn ip_to_wire(ip: &IpAddr) -> WireIpAddr {
    WireIpAddr::from(util::ip_host_to_network(ip))
}

fn fl(v: f64) -> Float {
    util::float_host_to_network(v)
}

fn unfl(v: Float) -> f64 {
    util::float_network_to_host(v)
}

fn status(reply: &mut CmdReply, s: u16) {
    reply.status = s.to_be();
}

fn handle_dump() {
    sources::dump_sources();
    ntp_sources::dump_auth_data();
    nts_ke_server::dump_keys();
}

/// `handle_online()`, `handle_offline()` and `handle_onoffline()`: no source
/// matches the address (or any address).
fn handle_connectivity(reply: &mut CmdReply, offline: bool, report: bool) {
    if !ntp_sources::set_connectivity(offline) && report {
        status(reply, STT_NOSUCHSOURCE);
    }
}

fn handle_modify_maxupdateskew(request: &CmdRequest) {
    let r: ReqModifyMaxupdateskew = request.get();
    reference::modify_maxupdateskew(unfl(r.new_max_update_skew));
}

fn handle_modify_makestep(request: &CmdRequest) {
    let r: ReqModifyMakestep = request.get();
    reference::modify_makestep(ntohl_i(r.limit), unfl(r.threshold));
}

fn handle_settime(request: &CmdRequest, reply: &mut CmdReply) {
    let r: ReqSettime = request.get();
    let ts = util::timespec_network_to_host(&r.ts);

    if !manual::is_enabled() {
        status(reply, STT_NOTENABLED);
    } else if let Some((offset, dfreq_ppm, new_afreq_ppm)) = manual::accept_timestamp(&ts) {
        reply.reply = RPY_MANUAL_TIMESTAMP2.to_be();
        reply.set(&RpyManualTimestamp {
            offset: fl(offset),
            dfreq_ppm: fl(dfreq_ppm),
            new_afreq_ppm: fl(new_afreq_ppm),
            eor: 0,
        });
    } else {
        status(reply, STT_FAILED);
    }
}

fn handle_local(request: &CmdRequest) {
    let r: ReqLocal = request.get();
    if ntohl_i(r.on_off) != 0 {
        reference::enable_local(
            ntohl_i(r.stratum),
            unfl(r.distance),
            ntohl_i(r.orphan) != 0,
            unfl(r.activate),
            unfl(r.wait_synced),
            unfl(r.wait_unsynced),
        );
    } else {
        reference::disable_local();
    }
}

fn handle_manual(request: &CmdRequest, reply: &mut CmdReply) {
    let r: ReqManual = request.get();
    match ntohl_i(r.option) {
        0 => manual::disable(),
        1 => manual::enable(),
        2 => manual::reset(),
        _ => status(reply, STT_INVALID),
    }
}

fn handle_n_sources(reply: &mut CmdReply) {
    let n_sources = sources::read_number_of_sources();
    reply.reply = RPY_N_SOURCES.to_be();
    reply.set(&RpyNSources { n_sources: (n_sources as u32).to_be(), eor: 0 });
}

fn handle_rekey() {
    keys::reload();
    nts_ke_server::reload_keys();
}

fn handle_allowdeny(request: &CmdRequest, reply: &mut CmdReply, allow: bool, all: bool, cmd: bool) {
    let r: ReqAllowDeny = request.get();
    let ip = ip_from_wire(r.ip);
    let subnet_bits = ntohl_i(r.subnet_bits);
    let ok = if cmd {
        add_access_restriction(&ip, subnet_bits, allow, all)
    } else {
        ntp_core::add_access_restriction(&ip, subnet_bits, allow, all)
    };
    if !ok {
        status(reply, STT_BADSUBNET);
    }
}

fn handle_accheck(request: &CmdRequest, reply: &mut CmdReply, cmd: bool) {
    let r: ReqAcCheck = request.get();
    let ip = ip_from_wire(r.ip);
    let allowed = if cmd { check_access_restriction(&ip) } else { ntp_core::check_access_restriction(&ip) };
    status(reply, if allowed { STT_ACCESSALLOWED } else { STT_ACCESSDENIED });
}

fn handle_add_source(request: &CmdRequest, reply: &mut CmdReply) {
    let r: ReqNtpSource = request.get();
    match ntohl(r.type_) {
        REQ_ADDSRC_SERVER | REQ_ADDSRC_PEER | REQ_ADDSRC_POOL => {}
        _ => {
            status(reply, STT_INVALID);
            return;
        }
    }

    // Make sure the name is terminated
    if r.name[r.name.len() - 1] != 0 {
        status(reply, STT_INVALIDNAME);
        return;
    }

    log_fatal!("NTP sources not supported yet");
}

fn handle_del_source(reply: &mut CmdReply) {
    // NSR_RemoveSource(): NSR_NoSuchSource
    status(reply, STT_NOSUCHSOURCE);
}

fn handle_writertc(reply: &mut CmdReply) {
    match rtc::write_parameters() {
        rtc::RtcStatus::Ok => {}
        rtc::RtcStatus::NoDriver => status(reply, STT_NORTC),
        rtc::RtcStatus::BadFile => status(reply, STT_BADRTCFILE),
    }
}

fn handle_dfreq(request: &CmdRequest) {
    let r: ReqDfreq = request.get();
    let dfreq = unfl(r.dfreq);
    local::accumulate_delta_frequency(dfreq * 1.0e-6);
    log!(Info, "Accumulated delta freq of ", msg::f(c"%.3f", dfreq), "ppm");
}

fn handle_doffset(request: &CmdRequest, reply: &mut CmdReply) {
    let r: ReqDoffset = request.get();
    let doffset = unfl(r.doffset);
    if !local::accumulate_offset(doffset, 0.0) {
        status(reply, STT_FAILED);
    } else {
        log!(Info, "Accumulated delta offset of ", msg::f(c"%.6f", doffset), " seconds");
    }
}

fn handle_tracking(reply: &mut CmdReply) {
    let rpt = reference::get_tracking_report();
    reply.reply = RPY_TRACKING.to_be();
    reply.set(&RpyTracking {
        ref_id: rpt.ref_id.to_be(),
        ip_addr: ip_to_wire(&rpt.ip_addr),
        stratum: (rpt.stratum as u16).to_be(),
        leap_status: (rpt.leap_status as u16).to_be(),
        ref_time: util::timespec_host_to_network(&rpt.ref_time),
        current_correction: fl(rpt.current_correction),
        last_offset: fl(rpt.last_offset),
        rms_offset: fl(rpt.rms_offset),
        freq_ppm: fl(rpt.freq_ppm),
        resid_freq_ppm: fl(rpt.resid_freq_ppm),
        skew_ppm: fl(rpt.skew_ppm),
        root_delay: fl(rpt.root_delay),
        root_dispersion: fl(rpt.root_dispersion),
        last_update_interval: fl(rpt.last_update_interval),
        eor: 0,
    });
}

fn handle_smoothing(reply: &mut CmdReply) {
    let (now, _, _) = sched::get_last_event_time();
    let Some(report) = smooth::get_smoothing_report(&now) else {
        status(reply, STT_NOTENABLED);
        return;
    };

    reply.reply = RPY_SMOOTHING.to_be();
    reply.set(&RpySmoothing {
        flags: ((if report.active { RPY_SMT_FLAG_ACTIVE } else { 0 })
            | (if report.leap_only { RPY_SMT_FLAG_LEAPONLY } else { 0 }))
        .to_be(),
        offset: fl(report.offset),
        freq_ppm: fl(report.freq_ppm),
        wander_ppm: fl(report.wander_ppm),
        last_update_ago: fl(report.last_update_ago),
        remaining_time: fl(report.remaining_time),
        eor: 0,
    });
}

fn handle_smoothtime(request: &CmdRequest, reply: &mut CmdReply) {
    if !smooth::is_enabled() {
        status(reply, STT_NOTENABLED);
        return;
    }

    let r: ReqSmoothTime = request.get();
    let (now, _, _) = sched::get_last_event_time();

    match ntohl_i(r.option) {
        REQ_SMOOTHTIME_RESET => smooth::reset(&now),
        REQ_SMOOTHTIME_ACTIVATE => smooth::activate(&now),
        _ => status(reply, STT_INVALID),
    }
}

fn handle_rtcreport(reply: &mut CmdReply) {
    // RTC_GetReport() fails without a driver
    status(reply, STT_NORTC);
}

fn handle_trimrtc(reply: &mut CmdReply) {
    if !rtc::trim() {
        status(reply, STT_NORTC);
    }
}

fn handle_client_accesses_by_index(request: &CmdRequest, reply: &mut CmdReply) {
    let (now, _, _) = sched::get_last_event_time();
    let r: ReqClientAccessesByIndex = request.get();

    let req_first_index = ntohl(r.first_index);
    let req_n_clients = ntohl(r.n_clients).min(MAX_CLIENT_ACCESSES as u32);
    let req_min_hits = ntohl(r.min_hits);
    let req_reset = ntohl(r.reset);

    let n_indices = clientlog::get_number_of_indices();
    if n_indices < 0 {
        status(reply, STT_INACTIVE);
        return;
    }

    reply.reply = RPY_CLIENT_ACCESSES_BY_INDEX3.to_be();
    let mut rpy = RpyClientAccessesByIndex::zeroed();
    rpy.n_indices = (n_indices as u32).to_be();

    let mut i = req_first_index;
    let mut j = 0u32;
    while i < n_indices as u32 && j < req_n_clients {
        if let Some(report) = clientlog::get_client_access_report_by_index(i as i32, req_reset != 0, req_min_hits, &now)
        {
            rpy.clients[j as usize] = RpyClientAccessesClient {
                ip: ip_to_wire(&report.ip_addr),
                ntp_hits: report.ntp_hits.to_be(),
                nke_hits: report.nke_hits.to_be(),
                cmd_hits: report.cmd_hits.to_be(),
                ntp_drops: (report.ntp_drops as u32).to_be(),
                nke_drops: (report.nke_drops as u32).to_be(),
                cmd_drops: (report.cmd_drops as u32).to_be(),
                ntp_interval: report.ntp_interval,
                nke_interval: report.nke_interval,
                cmd_interval: report.cmd_interval,
                ntp_timeout_interval: report.ntp_timeout_interval,
                last_ntp_hit_ago: report.last_ntp_hit_ago.to_be(),
                last_nke_hit_ago: report.last_nke_hit_ago.to_be(),
                last_cmd_hit_ago: report.last_cmd_hit_ago.to_be(),
            };
            j += 1;
        }
        i += 1;
    }

    rpy.next_index = i.to_be();
    rpy.n_clients = j.to_be();
    reply.set(&rpy);
}

fn handle_manual_list(reply: &mut CmdReply) {
    reply.reply = RPY_MANUAL_LIST2.to_be();
    let report = manual::report_samples(MAX_MANUAL_LIST_SAMPLES);
    let mut rpy = RpyManualList::zeroed();
    rpy.n_samples = (report.len() as u32).to_be();
    for (sample, r) in rpy.samples.iter_mut().zip(&report) {
        *sample = RpyManualListSample {
            when: util::timespec_host_to_network(&r.when),
            slewed_offset: fl(r.slewed_offset),
            orig_offset: fl(r.orig_offset),
            residual: fl(r.residual),
        };
    }
    reply.set(&rpy);
}

fn handle_manual_delete(request: &CmdRequest, reply: &mut CmdReply) {
    let r: ReqManualDelete = request.get();
    if !manual::delete_sample(ntohl_i(r.index)) {
        status(reply, STT_BADSAMPLE);
    }
}

fn handle_make_step(reply: &mut CmdReply) {
    if !local::make_step() {
        status(reply, STT_FAILED);
    }
}

fn handle_activity(reply: &mut CmdReply) {
    let report = ntp_sources::get_activity_report();
    reply.set(&RpyActivity {
        online: htonl_i(report.online),
        offline: htonl_i(report.offline),
        burst_online: htonl_i(report.burst_online),
        burst_offline: htonl_i(report.burst_offline),
        unresolved: htonl_i(report.unresolved),
        eor: 0,
    });
    reply.reply = RPY_ACTIVITY.to_be();
}

fn handle_reselect_distance(request: &CmdRequest) {
    let r: ReqReselectDistance = request.get();
    sources::set_reselect_distance(unfl(r.distance));
}

fn handle_server_stats(reply: &mut CmdReply) {
    let report = clientlog::get_server_stats_report();
    let i = util::integer64_host_to_network;
    reply.reply = RPY_SERVER_STATS4.to_be();
    reply.set(&RpyServerStats {
        ntp_hits: i(report.ntp_hits),
        nke_hits: i(report.nke_hits),
        cmd_hits: i(report.cmd_hits),
        ntp_drops: i(report.ntp_drops),
        nke_drops: i(report.nke_drops),
        cmd_drops: i(report.cmd_drops),
        log_drops: i(report.log_drops),
        ntp_auth_hits: i(report.ntp_auth_hits),
        ntp_interleaved_hits: i(report.ntp_interleaved_hits),
        ntp_timestamps: i(report.ntp_timestamps),
        ntp_span_seconds: i(report.ntp_span_seconds),
        ntp_daemon_rx_timestamps: i(report.ntp_daemon_rx_timestamps),
        ntp_daemon_tx_timestamps: i(report.ntp_daemon_tx_timestamps),
        ntp_kernel_rx_timestamps: i(report.ntp_kernel_rx_timestamps),
        ntp_kernel_tx_timestamps: i(report.ntp_kernel_tx_timestamps),
        ntp_hw_rx_timestamps: i(report.ntp_hw_rx_timestamps),
        ntp_hw_tx_timestamps: i(report.ntp_hw_tx_timestamps),
        reserved: [util::Integer64 { high: 0xffffffff, low: 0xffffffff }; 4],
        eor: 0,
    });
}

fn handle_shutdown() {
    log!(Info, "Received shutdown command");
    sched::quit_program();
}

fn handle_reload_sources() {
    conf::reload_sources(&mut DaemonConsumers);
}

fn handle_reset_sources() {
    sources::reset_sources();
    let (cooked_now, _, now) = sched::get_last_event_time();
    local::notify_external_time_step(&now, &cooked_now, 0.0, 0.0);
}

fn handle_modify_selectopts(request: &CmdRequest, reply: &mut CmdReply) {
    let r: ReqModifySelectOpts = request.get();
    let ip_addr = ip_from_wire(r.address);
    let options = convert_addsrc_select_options(ntohl(r.options));
    if !sources::modify_select_options(&ip_addr, ntohl(r.ref_id), options, ntohl(r.mask) as i32) {
        status(reply, STT_NOSUCHSOURCE);
    }
}

/// `convert_addsrc_select_options()`.
fn convert_addsrc_select_options(flags: u32) -> i32 {
    use crate::srcparams::*;
    (if flags & REQ_ADDSRC_PREFER != 0 { SRC_SELECT_PREFER } else { 0 })
        | (if flags & REQ_ADDSRC_NOSELECT != 0 { SRC_SELECT_NOSELECT } else { 0 })
        | (if flags & REQ_ADDSRC_TRUST != 0 { SRC_SELECT_TRUST } else { 0 })
        | (if flags & REQ_ADDSRC_REQUIRE != 0 { SRC_SELECT_REQUIRE } else { 0 })
}

/// `handle_readwrite_commands()`.
fn handle_readwrite_commands(command: u16, request: &CmdRequest, reply: &mut CmdReply) -> bool {
    match command {
        REQ_ADD_SOURCE2 => handle_add_source(request, reply),
        REQ_ALLOW => handle_allowdeny(request, reply, true, false, false),
        REQ_ALLOWALL => handle_allowdeny(request, reply, true, true, false),
        // NSR_InitiateSampleBurst() finds no source
        REQ_BURST => status(reply, STT_NOSUCHSOURCE),
        REQ_CMDALLOW => handle_allowdeny(request, reply, true, false, true),
        REQ_CMDALLOWALL => handle_allowdeny(request, reply, true, true, true),
        REQ_CMDDENY => handle_allowdeny(request, reply, false, false, true),
        REQ_CMDDENYALL => handle_allowdeny(request, reply, false, true, true),
        REQ_CYCLELOGS => logging::cycle_log_files(),
        REQ_DEL_SOURCE => handle_del_source(reply),
        REQ_DENY => handle_allowdeny(request, reply, false, false, false),
        REQ_DENYALL => handle_allowdeny(request, reply, false, true, false),
        REQ_DFREQ => handle_dfreq(request),
        REQ_DOFFSET2 => handle_doffset(request, reply),
        REQ_DUMP => handle_dump(),
        REQ_LOCAL3 => handle_local(request),
        REQ_MAKESTEP => handle_make_step(reply),
        REQ_MANUAL => handle_manual(request, reply),
        REQ_MANUAL_DELETE => handle_manual_delete(request, reply),
        REQ_MODIFY_MAKESTEP => handle_modify_makestep(request),
        // The NSR_Modify*() functions find no source with the address
        REQ_MODIFY_MAXDELAY
        | REQ_MODIFY_MAXDELAYDEVRATIO
        | REQ_MODIFY_MAXDELAYRATIO
        | REQ_MODIFY_MAXPOLL
        | REQ_MODIFY_MINPOLL
        | REQ_MODIFY_MINSTRATUM
        | REQ_MODIFY_POLLTARGET => status(reply, STT_NOSUCHSOURCE),
        REQ_MODIFY_MAXUPDATESKEW => handle_modify_maxupdateskew(request),
        REQ_MODIFY_OFFSET => {
            // NSR_ModifyOffset() and RCL_ModifyOffset() find no source
            status(reply, STT_NOSUCHSOURCE)
        }
        REQ_MODIFY_SELECTOPTS => handle_modify_selectopts(request, reply),
        REQ_OFFLINE => handle_connectivity(reply, true, true),
        REQ_ONLINE => handle_connectivity(reply, false, true),
        REQ_ONOFFLINE => handle_connectivity(reply, false, false),
        REQ_REFRESH => ntp_sources::refresh_addresses(),
        REQ_REKEY => handle_rekey(),
        REQ_RELOAD_SOURCES => handle_reload_sources(),
        REQ_RESELECT => sources::reselect_source(),
        REQ_RESELECTDISTANCE => handle_reselect_distance(request),
        REQ_RESET_SOURCES => handle_reset_sources(),
        REQ_SETTIME => handle_settime(request, reply),
        REQ_SHUTDOWN => handle_shutdown(),
        REQ_SMOOTHTIME => handle_smoothtime(request, reply),
        REQ_TRIMRTC => handle_trimrtc(reply),
        REQ_WRITERTC => handle_writertc(reply),
        _ => return false,
    }
    true
}

/// `handle_readonly_commands()`.
fn handle_readonly_commands(command: u16, full_access: bool, request: &CmdRequest, reply: &mut CmdReply) -> bool {
    if !full_access && !conf::with(|c| c.open_commands.contains(&(command as i32))) {
        return false;
    }

    match command {
        REQ_ACCHECK => handle_accheck(request, reply, false),
        REQ_ACTIVITY => handle_activity(reply),
        REQ_CLIENT_ACCESSES_BY_INDEX3 => handle_client_accesses_by_index(request, reply),
        REQ_CMDACCHECK => handle_accheck(request, reply, true),
        REQ_MANUAL_LIST => handle_manual_list(reply),
        // NSR_GetAuthReport(), NSR_GetNTPReport() and NSR_GetName() find no
        // source with the address, SRC_ReportSource(), SRC_GetSelectReport()
        // and SRC_ReportSourcestats() no source with the index
        REQ_AUTH_DATA | REQ_NTP_DATA | REQ_NTP_SOURCE_NAME | REQ_SELECT_DATA | REQ_SOURCESTATS | REQ_SOURCE_DATA => {
            status(reply, STT_NOSUCHSOURCE)
        }
        REQ_N_SOURCES => handle_n_sources(reply),
        REQ_RTCREPORT => handle_rtcreport(reply),
        REQ_SERVER_STATS => handle_server_stats(reply),
        REQ_SMOOTHING => handle_smoothing(reply),
        REQ_TRACKING => handle_tracking(reply),
        _ => return false,
    }
    true
}

/// `read_from_cmd_socket()`: read a packet and process it.
fn read_from_cmd_socket(sock_fd: i32, _event: i32) {
    let Some(mut message) = socket::receive_message(sock_fd, 0) else {
        return;
    };

    let read_length = message.length;

    // Get current time cheaply
    let (cooked_now, _, _) = sched::get_last_event_time();

    let (fdu, fd4, fd6) = st(|s| (s.sock_fdu, s.sock_fd4, s.sock_fd6));

    // Check if the request came from the Unix domain socket, or network and
    // whether the address is allowed (127.0.0.1 and ::1 is always allowed)
    let (remote_ip, localhost, full_access);
    if (sock_fd == fd4 || sock_fd == fd6) && message.addr_type == AddressType::Ip {
        remote_ip = message.remote_ip.ip_addr;
        let loopback_addr = socket::get_loopback_ip_address(remote_ip.family);
        localhost = util::compare_ips(&remote_ip, &loopback_addr, None) == 0;

        if !localhost && !st(|s| s.access_auth_table.is_allowed(&remote_ip)) {
            debug_log!("Unauthorised host ", util::ip_sock_addr_to_string(&message.remote_ip));
            return;
        }

        full_access = false;
    } else if sock_fd == fdu && message.addr_type == AddressType::Unix {
        remote_ip = IpAddr { family: IPADDR_UNSPEC, ..IpAddr::unspec() };
        localhost = true;
        full_access = true;
    } else {
        debug_log!("Unexpected socket/address");
        return;
    }

    if (read_length as usize) < REQ_HEADER_LENGTH
        || (read_length as usize) < RPY_HEADER_LENGTH
        || read_length as usize > size_of::<CmdRequest>()
    {
        // We don't know how to process anything like this or an error reply
        // would be larger than the request
        debug_log!("Unexpected length");
        return;
    }

    let rx_message = CmdRequest::from_bytes(&message.data[..read_length as usize]);

    if rx_message.pkt_type != PKT_TYPE_CMD_REQUEST || rx_message.res1 != 0 || rx_message.res2 != 0 {
        debug_log!("Command packet dropped");
        return;
    }

    let log_index = clientlog::log_service_access(Service::Cmdmon, &remote_ip, &cooked_now);

    // Don't reply to all requests from hosts other than localhost if the rate
    // is excessive
    if !localhost && log_index >= 0 && clientlog::limit_service_rate(Service::Cmdmon, log_index) != Limit::Pass {
        debug_log!("Command packet discarded to limit response rate");
        return;
    }

    let expected_length = pktlength::command_length(&rx_message);
    let rx_command = u16::from_be(rx_message.command);

    let mut tx_message = CmdReply::zeroed();
    tx_message.version = PROTO_VERSION_NUMBER;
    tx_message.pkt_type = PKT_TYPE_CMD_REPLY;
    tx_message.command = rx_message.command;
    tx_message.reply = RPY_NULL.to_be();
    tx_message.status = STT_SUCCESS.to_be();
    tx_message.sequence = rx_message.sequence;

    if rx_message.version != PROTO_VERSION_NUMBER {
        debug_log!(
            "Command packet has invalid version (",
            rx_message.version as i32,
            " != ",
            PROTO_VERSION_NUMBER as i32,
            ")"
        );

        if rx_message.version >= PROTO_VERSION_MISMATCH_COMPAT_SERVER {
            status(&mut tx_message, STT_BADPKTVERSION);
            transmit_reply(sock_fd, read_length, &mut message, &tx_message);
        }
        return;
    }

    if rx_command >= N_REQUEST_TYPES || expected_length < REQ_HEADER_LENGTH as i32 {
        debug_log!("Command packet has invalid command ", rx_command as i32);

        status(&mut tx_message, STT_INVALID);
        transmit_reply(sock_fd, read_length, &mut message, &tx_message);
        return;
    }

    if read_length < expected_length {
        debug_log!("Command packet is too short (", read_length, " < ", expected_length, ")");

        status(&mut tx_message, STT_BADPKTLENGTH);
        transmit_reply(sock_fd, read_length, &mut message, &tx_message);
        return;
    }

    // OK, we have a valid message. Now dispatch on message type and process it.

    logging::set_context(logging::LOGC_COMMAND);

    let mut handled = full_access && handle_readwrite_commands(rx_command, &rx_message, &mut tx_message);

    if !handled {
        handled = handle_readonly_commands(rx_command, full_access, &rx_message, &mut tx_message);
    }

    if !handled {
        status(&mut tx_message, STT_UNAUTH);
    }

    logging::unset_context(logging::LOGC_COMMAND);

    // Transmit the response
    transmit_reply(sock_fd, read_length, &mut message, &tx_message);
}

/// `CAM_AddAccessRestriction()`.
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
            "command",
            " access from ",
            util::ip_subnet_to_string(ip_addr, subnet_bits)
        ),
    );
    true
}

/// `CAM_CheckAccessRestriction()`.
pub fn check_access_restriction(ip_addr: &IpAddr) -> bool {
    st(|s| s.access_auth_table.is_allowed(ip_addr))
}
