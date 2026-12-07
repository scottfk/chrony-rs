//! `cmdmon.c`: the command and monitoring server for chronyc.
//!
//! Every request is handled.

use crate::addressing::{INVALID_IF_INDEX, IPADDR_INET4, IPADDR_INET6, IPADDR_UNSPEC, IpAddr, IpSockAddr};
use crate::addrfilt::AuthTable;
use crate::candm::*;
use crate::clientlog::{self, Limit, Service};
use crate::conf::{self, RefclockParameters};
use crate::ntp::{NTP_EF_FLAG_EXP_MONO_ROOT, NTP_EF_FLAG_NET_CORRECTION, NtpAuthMode};
use crate::socket::{self, AddressType, Message};
use crate::sourcestats::SourcestatsReport;
use crate::srcparams::{Connectivity, SourceParameters};
use crate::util;
use crate::{
    debug_log, keys, local, log, logging, manual, msg, ntp_core, ntp_sources, nts_ke_server, pktlength, refclock,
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
    fn nsr_add_source(&mut self, ip: &IpAddr, port: u16, type_: i32, params: &SourceParameters, _: bool) -> (i32, u32) {
        let (status, conf_id) = ntp_sources::add_source_by_address(&IpSockAddr { ip_addr: *ip, port }, type_, params);
        (status as i32, conf_id)
    }

    fn nsr_add_source_by_name(
        &mut self,
        name: &[u8],
        family: i32,
        port: i32,
        pool: i32,
        type_: i32,
        params: &SourceParameters,
        _: bool,
    ) -> (i32, u32) {
        let (status, conf_id) =
            ntp_sources::add_source_by_name(name, family as u16, port as u16, pool != 0, type_, params);
        (status as i32, conf_id)
    }

    fn nsr_remove_sources_by_id(&mut self, conf_id: u32) {
        ntp_sources::remove_sources_by_id(conf_id);
    }

    fn nsr_resolve_sources(&mut self) {
        ntp_sources::resolve_sources();
    }

    fn nsr_status_to_string(&self, status: i32) -> &'static str {
        ntp_sources::status_to_string(status)
    }

    fn rcl_add_refclock(&mut self, params: &RefclockParameters) {
        refclock::add_refclock(params);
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

/// `handle_online()` and `handle_offline()`.
fn handle_connectivity(request: &CmdRequest, reply: &mut CmdReply, connectivity: Connectivity) {
    // The two requests have the same layout
    let r: ReqOnline = request.get();
    let mask = ip_from_wire(r.mask);
    let address = ip_from_wire(r.address);
    if !ntp_sources::set_connectivity(&mask, &address, connectivity) {
        status(reply, STT_NOSUCHSOURCE);
    }
}

fn handle_onoffline() {
    let unspec = IpAddr { family: IPADDR_UNSPEC, ..IpAddr::unspec() };
    ntp_sources::set_connectivity(&unspec, &unspec, Connectivity::MaybeOnline);
}

fn handle_burst(request: &CmdRequest, reply: &mut CmdReply) {
    let r: ReqBurst = request.get();
    let mask = ip_from_wire(r.mask);
    let address = ip_from_wire(r.address);
    if !ntp_sources::initiate_sample_burst(ntohl_i(r.n_good_samples), ntohl_i(r.n_total_samples), &mask, &address) {
        status(reply, STT_NOSUCHSOURCE);
    }
}

/// `handle_modify_minpoll()` and the other `handle_modify_*()` of NTP sources.
fn handle_modify(reply: &mut CmdReply, address: WireIpAddr, f: impl FnOnce(&ntp_core::NcrInstance)) {
    if !ntp_sources::modify(&ip_from_wire(address), f) {
        status(reply, STT_NOSUCHSOURCE);
    }
}

fn handle_modify_source(command: u16, request: &CmdRequest, reply: &mut CmdReply) {
    match command {
        REQ_MODIFY_MINPOLL => {
            let r: ReqModifyMinpoll = request.get();
            handle_modify(reply, r.address, |d| ntp_core::modify_minpoll(d, ntohl_i(r.new_minpoll)));
        }
        REQ_MODIFY_MAXPOLL => {
            // C reads the request as a minpoll request, of the same layout
            let r: ReqModifyMinpoll = request.get();
            handle_modify(reply, r.address, |d| ntp_core::modify_maxpoll(d, ntohl_i(r.new_minpoll)));
        }
        REQ_MODIFY_MAXDELAY => {
            let r: ReqModifyMaxdelay = request.get();
            handle_modify(reply, r.address, |d| ntp_core::modify_maxdelay(d, unfl(r.new_max_delay)));
        }
        REQ_MODIFY_MAXDELAYRATIO => {
            let r: ReqModifyMaxdelayratio = request.get();
            handle_modify(reply, r.address, |d| ntp_core::modify_maxdelayratio(d, unfl(r.new_max_delay_ratio)));
        }
        REQ_MODIFY_MAXDELAYDEVRATIO => {
            let r: ReqModifyMaxdelaydevratio = request.get();
            handle_modify(reply, r.address, |d| ntp_core::modify_maxdelaydevratio(d, unfl(r.new_max_delay_dev_ratio)));
        }
        REQ_MODIFY_MINSTRATUM => {
            let r: ReqModifyMinstratum = request.get();
            handle_modify(reply, r.address, |d| ntp_core::modify_minstratum(d, ntohl_i(r.new_min_stratum)));
        }
        REQ_MODIFY_POLLTARGET => {
            let r: ReqModifyPolltarget = request.get();
            handle_modify(reply, r.address, |d| ntp_core::modify_polltarget(d, ntohl_i(r.new_poll_target)));
        }
        _ => unreachable!(),
    }
}

fn handle_modify_offset(request: &CmdRequest, reply: &mut CmdReply) {
    let r: ReqModifyOffset = request.get();
    let ip_addr = ip_from_wire(r.address);
    let offset = unfl(r.new_offset);

    let ref_id = ntohl(r.ref_id);

    if (ip_addr.family != IPADDR_UNSPEC && !ntp_sources::modify(&ip_addr, |d| ntp_core::modify_offset(d, offset)))
        || (ip_addr.family == IPADDR_UNSPEC && !refclock::modify_offset(ref_id, offset))
    {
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

    let (type_, pool) = match ntohl(r.type_) {
        REQ_ADDSRC_SERVER => (0, false),
        REQ_ADDSRC_PEER => (1, false),
        _ => (0, true),
    };

    // Make sure the name is terminated
    if r.name[r.name.len() - 1] != 0 {
        status(reply, STT_INVALIDNAME);
        return;
    }
    let name = &r.name[..r.name.iter().position(|&c| c == 0).expect("a terminated name")];

    let flags = ntohl(r.flags);
    let family = if flags & REQ_ADDSRC_IPV4 != 0 {
        IPADDR_INET4
    } else if flags & REQ_ADDSRC_IPV6 != 0 {
        IPADDR_INET6
    } else {
        IPADDR_UNSPEC
    };
    let port = ntohl(r.port);
    let params = SourceParameters {
        minpoll: ntohl_i(r.minpoll),
        maxpoll: ntohl_i(r.maxpoll),
        presend_minpoll: ntohl_i(r.presend_minpoll),
        min_stratum: ntohl(r.min_stratum) as i32,
        poll_target: ntohl(r.poll_target) as i32,
        version: ntohl(r.version) as i32,
        max_sources: ntohl(r.max_sources) as i32,
        min_samples: ntohl_i(r.min_samples),
        max_samples: ntohl_i(r.max_samples),
        max_unreach: ntohl_i(r.max_unreach),
        filter_length: ntohl_i(r.filter_length),
        authkey: ntohl(r.authkey),
        nts_port: ntohl(r.nts_port) as i32,
        max_nts_retry: ntohl_i(r.max_nts_retry),
        cert_set: ntohl(r.cert_set),
        max_delay: unfl(r.max_delay),
        max_delay_ratio: unfl(r.max_delay_ratio),
        max_delay_dev_ratio: unfl(r.max_delay_dev_ratio),
        max_delay_quant: unfl(r.max_delay_quant),
        min_delay: unfl(r.min_delay),
        asymmetry: unfl(r.asymmetry),
        offset: unfl(r.offset),
        connectivity: if flags & REQ_ADDSRC_ONLINE != 0 { Connectivity::Online } else { Connectivity::Offline },
        auto_offline: (flags & REQ_ADDSRC_AUTOOFFLINE != 0) as i32,
        iburst: (flags & REQ_ADDSRC_IBURST != 0) as i32,
        interleaved: (flags & REQ_ADDSRC_INTERLEAVED != 0) as i32,
        burst: (flags & REQ_ADDSRC_BURST != 0) as i32,
        nts: (flags & REQ_ADDSRC_NTS != 0) as i32,
        copy: (flags & REQ_ADDSRC_COPY != 0) as i32,
        ext_fields: (if flags & REQ_ADDSRC_EF_EXP_MONO_ROOT != 0 { NTP_EF_FLAG_EXP_MONO_ROOT } else { 0 })
            | (if flags & REQ_ADDSRC_EF_NET_CORRECTION != 0 { NTP_EF_FLAG_NET_CORRECTION } else { 0 }),
        sel_options: convert_addsrc_select_options(flags),
    };

    match ntp_sources::add_source_by_name(name, family, port as u16, pool, type_, &params).0 {
        ntp_sources::Status::Success => {}
        // Try to resolve the name now
        ntp_sources::Status::UnresolvedName => ntp_sources::resolve_sources(),
        ntp_sources::Status::AlreadyInUse => status(reply, STT_SOURCEALREADYKNOWN),
        ntp_sources::Status::TooManySources => status(reply, STT_TOOMANYSOURCES),
        ntp_sources::Status::InvalidName => status(reply, STT_INVALIDNAME),
        ntp_sources::Status::InvalidAF => status(reply, STT_INVALIDAF),
        ntp_sources::Status::NoSuchSource => unreachable!(),
    }
}

fn handle_del_source(request: &CmdRequest, reply: &mut CmdReply) {
    let r: ReqDelSource = request.get();
    match ntp_sources::remove_source(&ip_from_wire(r.ip_addr)) {
        ntp_sources::Status::Success => {}
        ntp_sources::Status::NoSuchSource => status(reply, STT_NOSUCHSOURCE),
        _ => unreachable!(),
    }
}

fn handle_source_data(request: &CmdRequest, reply: &mut CmdReply) {
    let r: ReqSourceData = request.get();
    let index = ntohl_i(r.index);
    let (now, _, _) = sched::get_last_event_time();
    let mut report = sources::SourceReport::default();

    if !sources::report_source(index, &mut report, &now) {
        status(reply, STT_NOSUCHSOURCE);
        return;
    }

    match sources::get_type(index) {
        Some(sources::SrcType::Ntp) => {
            let Some((poll, mode)) = ntp_sources::report_source(&report.ip_addr) else { return };
            report.poll = poll;
            report.mode = mode;
        }
        Some(sources::SrcType::Refclock) => {
            if report.ip_addr.family != IPADDR_INET4 {
                return;
            }
            let Some((poll, mode)) = refclock::report_source(report.ip_addr.in4()) else { return };
            report.poll = poll;
            report.mode = mode;
        }
        _ => return,
    }

    let state = match report.state {
        sources::RPT_NONSELECTABLE => RPY_SD_ST_NONSELECTABLE,
        sources::RPT_FALSETICKER => RPY_SD_ST_FALSETICKER,
        sources::RPT_JITTERY => RPY_SD_ST_JITTERY,
        sources::RPT_SELECTABLE => RPY_SD_ST_SELECTABLE,
        sources::RPT_UNSELECTED => RPY_SD_ST_UNSELECTED,
        sources::RPT_SELECTED => RPY_SD_ST_SELECTED,
        _ => return,
    };
    let mode = match report.mode {
        sources::RPT_NTP_CLIENT => RPY_SD_MD_CLIENT,
        sources::RPT_NTP_PEER => RPY_SD_MD_PEER,
        sources::RPT_LOCAL_REFERENCE => RPY_SD_MD_REF,
        _ => return,
    };

    reply.set(&RpySourceData {
        ip_addr: ip_to_wire(&report.ip_addr),
        stratum: (report.stratum as u16).to_be(),
        poll: (report.poll as i16).to_be(),
        state: state.to_be(),
        mode: mode.to_be(),
        flags: 0,
        reachability: (report.reachability as u16).to_be(),
        since_sample: (report.latest_meas_ago as u32).to_be(),
        orig_latest_meas: fl(report.orig_latest_meas),
        latest_meas: fl(report.latest_meas),
        latest_meas_err: fl(report.latest_meas_err),
        eor: 0,
    });
    reply.reply = RPY_SOURCE_DATA.to_be();
}

fn handle_sourcestats(request: &CmdRequest, reply: &mut CmdReply) {
    let r: ReqSourcestats = request.get();
    let (now, _, _) = sched::get_last_event_time();
    let mut report = SourcestatsReport::default();

    if !sources::report_sourcestats(ntohl(r.index) as i32, &mut report, &now) {
        status(reply, STT_NOSUCHSOURCE);
        return;
    }

    reply.reply = RPY_SOURCESTATS.to_be();
    reply.set(&RpySourcestats {
        ref_id: report.ref_id.to_be(),
        ip_addr: ip_to_wire(&report.ip_addr),
        n_samples: (report.n_samples as u32).to_be(),
        n_runs: (report.n_runs as u32).to_be(),
        span_seconds: (report.span_seconds as u32).to_be(),
        resid_freq_ppm: fl(report.resid_freq_ppm),
        skew_ppm: fl(report.skew_ppm),
        sd: fl(report.sd),
        est_offset: fl(report.est_offset),
        est_offset_err: fl(report.est_offset_err),
        eor: 0,
    });
}

fn handle_ntp_data(request: &CmdRequest, reply: &mut CmdReply) {
    let r: ReqNtpData = request.get();
    let Some(report) = ntp_sources::get_ntp_report(&ip_from_wire(r.ip_addr)) else {
        status(reply, STT_NOSUCHSOURCE);
        return;
    };

    reply.reply = RPY_NTP_DATA2.to_be();
    reply.set(&RpyNtpData {
        remote_addr: ip_to_wire(&report.remote_addr),
        local_addr: ip_to_wire(&report.local_addr),
        remote_port: report.remote_port.to_be(),
        leap: report.leap,
        version: report.version,
        mode: report.mode,
        stratum: report.stratum,
        poll: report.poll,
        precision: report.precision,
        root_delay: fl(report.root_delay),
        root_dispersion: fl(report.root_dispersion),
        ref_id: report.ref_id.to_be(),
        ref_time: util::timespec_host_to_network(&report.ref_time),
        offset: fl(report.offset),
        peer_delay: fl(report.peer_delay),
        peer_dispersion: fl(report.peer_dispersion),
        response_time: fl(report.response_time),
        jitter_asymmetry: fl(report.jitter_asymmetry),
        flags: ((report.tests & RPY_NTP_FLAGS_TESTS)
            | if report.interleaved { RPY_NTP_FLAG_INTERLEAVED } else { 0 }
            | if report.authenticated { RPY_NTP_FLAG_AUTHENTICATED } else { 0 })
        .to_be(),
        tx_tss_char: report.tx_tss_char,
        rx_tss_char: report.rx_tss_char,
        total_tx_count: report.total_tx_count.to_be(),
        total_rx_count: report.total_rx_count.to_be(),
        total_valid_count: report.total_valid_count.to_be(),
        total_good_count: report.total_good_count.to_be(),
        total_kernel_tx_ts: report.total_kernel_tx_ts.to_be(),
        total_kernel_rx_ts: report.total_kernel_rx_ts.to_be(),
        total_hw_tx_ts: report.total_hw_tx_ts.to_be(),
        total_hw_rx_ts: report.total_hw_rx_ts.to_be(),
        reserved: [0xffffffff; 4],
        eor: 0,
    });
}

fn handle_ntp_source_name(request: &CmdRequest, reply: &mut CmdReply) {
    let r: ReqNtpSourceName = request.get();
    let Some(name) = ntp_sources::get_name(&ip_from_wire(r.ip_addr)) else {
        status(reply, STT_NOSUCHSOURCE);
        return;
    };

    reply.reply = RPY_NTP_SOURCE_NAME.to_be();

    // A name of the buffer's size or longer is copied without a terminator
    let mut rpy = RpyNtpSourceName { name: [0; 256], eor: 0 };
    let n = name.len().min(rpy.name.len());
    rpy.name[..n].copy_from_slice(&name[..n]);
    reply.set(&rpy);
}

fn handle_auth_data(request: &CmdRequest, reply: &mut CmdReply) {
    let r: ReqAuthData = request.get();
    let Some(report) = ntp_sources::get_auth_report(&ip_from_wire(r.ip_addr)) else {
        status(reply, STT_NOSUCHSOURCE);
        return;
    };

    reply.reply = RPY_AUTH_DATA.to_be();

    let mode = match report.mode {
        NtpAuthMode::None => RPY_AD_MD_NONE,
        NtpAuthMode::Symmetric => RPY_AD_MD_SYMMETRIC,
        NtpAuthMode::Nts => RPY_AD_MD_NTS,
        _ => 0,
    };
    reply.set(&RpyAuthData {
        mode: mode.to_be(),
        key_type: (report.key_type as u16).to_be(),
        key_id: report.key_id.to_be(),
        key_length: (report.key_length as u16).to_be(),
        ke_attempts: (report.ke_attempts as u16).to_be(),
        last_ke_ago: report.last_ke_ago.to_be(),
        cookies: (report.cookies as u16).to_be(),
        cookie_length: (report.cookie_length as u16).to_be(),
        nak: (report.nak as u16).to_be(),
        pad: 0,
        eor: 0,
    });
}

/// `convert_sd_sel_options()`.
fn convert_sd_sel_options(options: i32) -> u16 {
    use crate::srcparams::*;
    (if options & SRC_SELECT_PREFER != 0 { RPY_SD_OPTION_PREFER } else { 0 })
        | (if options & SRC_SELECT_NOSELECT != 0 { RPY_SD_OPTION_NOSELECT } else { 0 })
        | (if options & SRC_SELECT_TRUST != 0 { RPY_SD_OPTION_TRUST } else { 0 })
        | (if options & SRC_SELECT_REQUIRE != 0 { RPY_SD_OPTION_REQUIRE } else { 0 })
}

fn handle_select_data(request: &CmdRequest, reply: &mut CmdReply) {
    let r: ReqSelectData = request.get();
    let mut report = sources::SelectReport::default();
    if !sources::get_select_report(ntohl(r.index) as i32, &mut report) {
        status(reply, STT_NOSUCHSOURCE);
        return;
    }

    reply.reply = RPY_SELECT_DATA.to_be();
    reply.set(&RpySelectData {
        ref_id: report.ref_id.to_be(),
        ip_addr: ip_to_wire(&report.ip_addr),
        state_char: report.state_char,
        authentication: report.authentication as u8,
        leap: report.leap as u8,
        pad: 0,
        conf_options: convert_sd_sel_options(report.conf_options).to_be(),
        eff_options: convert_sd_sel_options(report.eff_options).to_be(),
        last_sample_ago: report.last_sample_ago.to_be(),
        score: fl(report.score),
        lo_limit: fl(report.lo_limit),
        hi_limit: fl(report.hi_limit),
        eor: 0,
    });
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
    let Some(report) = rtc::get_report() else {
        status(reply, STT_NORTC);
        return;
    };

    reply.reply = RPY_RTC.to_be();
    reply.set(&RpyRtc {
        ref_time: util::timespec_host_to_network(&report.ref_time),
        n_samples: (report.n_samples as u16).to_be(),
        n_runs: (report.n_runs as u16).to_be(),
        span_seconds: (report.span_seconds as u32).to_be(),
        rtc_seconds_fast: fl(report.rtc_seconds_fast),
        rtc_gain_rate_ppm: fl(report.rtc_gain_rate_ppm),
        eor: 0,
    });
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
        REQ_BURST => handle_burst(request, reply),
        REQ_CMDALLOW => handle_allowdeny(request, reply, true, false, true),
        REQ_CMDALLOWALL => handle_allowdeny(request, reply, true, true, true),
        REQ_CMDDENY => handle_allowdeny(request, reply, false, false, true),
        REQ_CMDDENYALL => handle_allowdeny(request, reply, false, true, true),
        REQ_CYCLELOGS => logging::cycle_log_files(),
        REQ_DEL_SOURCE => handle_del_source(request, reply),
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
        REQ_MODIFY_MAXDELAY
        | REQ_MODIFY_MAXDELAYDEVRATIO
        | REQ_MODIFY_MAXDELAYRATIO
        | REQ_MODIFY_MAXPOLL
        | REQ_MODIFY_MINPOLL
        | REQ_MODIFY_MINSTRATUM
        | REQ_MODIFY_POLLTARGET => handle_modify_source(command, request, reply),
        REQ_MODIFY_MAXUPDATESKEW => handle_modify_maxupdateskew(request),
        REQ_MODIFY_OFFSET => handle_modify_offset(request, reply),
        REQ_MODIFY_SELECTOPTS => handle_modify_selectopts(request, reply),
        REQ_OFFLINE => handle_connectivity(request, reply, Connectivity::Offline),
        REQ_ONLINE => handle_connectivity(request, reply, Connectivity::Online),
        REQ_ONOFFLINE => handle_onoffline(),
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
        REQ_AUTH_DATA => handle_auth_data(request, reply),
        REQ_NTP_DATA => handle_ntp_data(request, reply),
        REQ_NTP_SOURCE_NAME => handle_ntp_source_name(request, reply),
        REQ_SELECT_DATA => handle_select_data(request, reply),
        REQ_SOURCESTATS => handle_sourcestats(request, reply),
        REQ_SOURCE_DATA => handle_source_data(request, reply),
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
