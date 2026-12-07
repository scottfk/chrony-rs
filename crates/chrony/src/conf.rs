//! `conf.c`: reading and processing the configuration file.
//!
//! The configuration is one [`Config`] kept per thread (chronyd reads it in its main
//! thread only), with C's getters as functions. Parsing errors are fatal, with C's
//! messages: they name the directive as it was written, and the line and file.

use crate::addressing::{IPADDR_INET4, IPADDR_INET6, IpAddr};
use crate::cmdparse::{self, NTP_MAX_STRATUM, Status, eq_ic, split_word};
use crate::nameserv;
use crate::srcparams::*;
use crate::sys;
use crate::util;
use crate::{log, log_fatal, msg};
use std::cell::RefCell;

const MAX_LINE_LENGTH: usize = 2048;
const MAX_CONF_DIRS: usize = 10;
const MAX_INCLUDE_LEVEL: i32 = 10;

pub const DEFAULT_CONF_FILE: &[u8] = b"/etc/chrony/chrony.conf";
pub const DEFAULT_HWCLOCK_FILE: &[u8] = b"/etc/adjtime";
pub const DEFAULT_PID_FILE: &[u8] = b"/run/chrony/chronyd.pid";
pub const DEFAULT_RTC_DEVICE: &[u8] = b"/dev/rtc";
pub const DEFAULT_USER: &[u8] = b"root";
pub const DEFAULT_COMMAND_SOCKET: &[u8] = b"/run/chrony/chronyd.sock";

/// `NTP_PORT`.
pub const NTP_PORT: i32 = 123;
/// `DEFAULT_CANDM_PORT`.
pub const DEFAULT_CANDM_PORT: i32 = 323;
use crate::nts_ke::NKE_PORT;

// candm.h request codes the `opencommands` directive names.
pub const REQ_N_SOURCES: i32 = 14;
pub const REQ_SOURCE_DATA: i32 = 15;
pub const REQ_TRACKING: i32 = 33;
pub const REQ_SOURCESTATS: i32 = 34;
pub const REQ_RTCREPORT: i32 = 35;
pub const REQ_MANUAL_LIST: i32 = 41;
pub const REQ_ACTIVITY: i32 = 44;
pub const REQ_SMOOTHING: i32 = 51;
pub const REQ_SERVER_STATS: i32 = 54;
pub const REQ_NTP_DATA: i32 = 57;
pub const REQ_NTP_SOURCE_NAME: i32 = 65;
pub const REQ_AUTH_DATA: i32 = 67;
pub const REQ_CLIENT_ACCESSES_BY_INDEX3: i32 = 68;
pub const REQ_SELECT_DATA: i32 = 69;

const DEFAULT_OPEN_COMMANDS: &[u8] = b"activity manual rtcdata smoothing sourcename sources sourcestats tracking";
const DEFAULT_NTS_AEADS: &[u8] = b"30 15";

/// `SRC_AuthSelectMode`.
pub const SRC_AUTHSELECT_IGNORE: i32 = 0;
pub const SRC_AUTHSELECT_MIX: i32 = 1;
pub const SRC_AUTHSELECT_PREFER: i32 = 2;
pub const SRC_AUTHSELECT_REQUIRE: i32 = 3;

/// `REF_LeapMode`.
pub const REF_LEAP_MODE_SYSTEM: i32 = 0;
pub const REF_LEAP_MODE_SLEW: i32 = 1;
pub const REF_LEAP_MODE_STEP: i32 = 2;
pub const REF_LEAP_MODE_IGNORE: i32 = 3;

/// `CNF_HwTs_RxFilter`.
pub const CNF_HWTS_RXFILTER_ANY: i32 = 0;
pub const CNF_HWTS_RXFILTER_NONE: i32 = 1;
pub const CNF_HWTS_RXFILTER_NTP: i32 = 2;
pub const CNF_HWTS_RXFILTER_PTP: i32 = 3;
pub const CNF_HWTS_RXFILTER_ALL: i32 = 4;

/// `NTP_Source_Type`.
pub const NTP_SERVER: i32 = 0;
pub const NTP_PEER: i32 = 1;

/// `NSR_Status` values kept with configured sources.
pub const NSR_NO_SUCH_SOURCE: i32 = 1;

/// `CNF_HwTsInterface`.
#[derive(Debug, Clone, PartialEq)]
pub struct HwTsInterface {
    pub name: Vec<u8>,
    pub minpoll: i32,
    pub maxpoll: i32,
    pub min_samples: i32,
    pub max_samples: i32,
    pub nocrossts: i32,
    pub rxfilter: i32,
    pub precision: f64,
    pub tx_comp: f64,
    pub rx_comp: f64,
}

/// `NTP_Source` (a configured `server`, `pool` or `peer`).
#[derive(Debug, Clone, PartialEq)]
pub struct NtpSource {
    pub type_: i32,
    pub pool: i32,
    pub params: cmdparse::NtpSource,
    pub status: i32,
    pub conf_id: u32,
}

/// `RefclockParameters`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RefclockParameters {
    pub driver_name: Vec<u8>,
    pub driver_parameter: Vec<u8>,
    pub driver_poll: i32,
    pub poll: i32,
    pub optional: i32,
    pub filter_length: i32,
    pub local: i32,
    pub pps_forced: i32,
    pub pps_rate: i32,
    pub min_samples: i32,
    pub max_samples: i32,
    pub max_unreach: i32,
    pub sel_options: i32,
    pub max_lock_age: i32,
    pub stratum: i32,
    pub tai: i32,
    pub ref_id: u32,
    pub lock_ref_id: u32,
    pub offset: f64,
    pub delay: f64,
    pub precision: f64,
    pub max_dispersion: f64,
    pub pulse_width: f64,
}

/// `AllowDeny`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowDeny {
    pub ip: IpAddr,
    pub subnet_bits: i32,
    pub all: i32,
    pub allow: i32,
}

/// `NTP_Broadcast_Destination`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BroadcastDestination {
    pub ip: IpAddr,
    pub port: i32,
    pub interval: i32,
}

/// conf.c's configuration variables.
#[derive(Debug, Clone)]
pub struct Config {
    pub print_config: bool,
    pub restarted: bool,
    pub rtc_device: Option<Vec<u8>>,
    pub acquisition_port: i32,
    pub ntp_port: i32,
    pub keys_file: Option<Vec<u8>>,
    pub drift_file: Option<Vec<u8>>,
    pub drift_file_interval: i32,
    pub rtc_file: Option<Vec<u8>>,
    pub max_update_skew: f64,
    pub correction_time_ratio: f64,
    pub max_clock_error: f64,
    pub max_drift: f64,
    pub max_slew_rate: f64,
    pub clock_precision: f64,

    pub authselect_mode: i32,
    pub max_distance: f64,
    pub max_jitter: f64,
    pub max_stratum: i32,
    pub min_stratum: i32,
    pub reselect_distance: f64,
    pub stratum_weight: f64,
    pub combine_limit: f64,

    pub cmd_port: i32,

    pub raw_measurements: i32,
    pub do_log_measurements: i32,
    pub do_log_selection: i32,
    pub do_log_statistics: i32,
    pub do_log_tracking: i32,
    pub do_log_rtc: i32,
    pub do_log_refclocks: i32,
    pub do_log_tempcomp: i32,
    pub log_banner: i32,
    pub logdir: Option<Vec<u8>>,
    pub dumpdir: Option<Vec<u8>>,

    pub enable_local: i32,
    pub local: cmdparse::Local,

    pub init_slew_threshold: f64,
    pub init_sources: Vec<IpAddr>,

    pub enable_manual: i32,
    pub rtc_on_utc: i32,
    pub hwclock_file: Option<Vec<u8>>,
    pub rtc_sync: i32,
    pub make_step_limit: i32,
    pub make_step_threshold: f64,
    pub rtc_autotrim_threshold: f64,
    pub min_sources: i32,
    pub max_offset_delay: i32,
    pub max_offset_ignore: i32,
    pub max_offset: f64,
    pub max_samples: i32,
    pub min_samples: i32,
    pub log_change_threshold: f64,
    pub mail_user_on_change: Option<Vec<u8>>,
    pub mail_change_threshold: f64,
    pub no_client_log: i32,
    pub client_log_limit: u64,
    pub fb_drift_min: i32,
    pub fb_drift_max: i32,

    pub bind_address4: IpAddr,
    pub bind_address6: IpAddr,
    pub bind_acq_address4: IpAddr,
    pub bind_acq_address6: IpAddr,
    pub bind_cmd_address4: IpAddr,
    pub bind_cmd_address6: IpAddr,
    pub bind_ntp_iface: Option<Vec<u8>>,
    pub bind_acq_iface: Option<Vec<u8>>,
    pub bind_cmd_iface: Option<Vec<u8>>,
    pub bind_cmd_path: Option<Vec<u8>>,
    pub ntp_dscp: i32,
    pub ntp_signd_socket: Option<Vec<u8>>,
    pub pidfile: Option<Vec<u8>>,

    pub ntp_ratelimit_enabled: i32,
    pub ntp_ratelimit_interval: i32,
    pub ntp_ratelimit_burst: i32,
    pub ntp_ratelimit_leak: i32,
    pub ntp_ratelimit_kod: i32,
    pub nts_ratelimit_enabled: i32,
    pub nts_ratelimit_interval: i32,
    pub nts_ratelimit_burst: i32,
    pub nts_ratelimit_leak: i32,
    pub cmd_ratelimit_enabled: i32,
    pub cmd_ratelimit_interval: i32,
    pub cmd_ratelimit_burst: i32,
    pub cmd_ratelimit_leak: i32,

    pub smooth_max_freq: f64,
    pub smooth_max_wander: f64,
    pub smooth_leap_only: i32,

    pub tempcomp_sensor_file: Option<Vec<u8>>,
    pub tempcomp_point_file: Option<Vec<u8>>,
    pub tempcomp_interval: f64,
    pub tempcomp_t0: f64,
    pub tempcomp_k0: f64,
    pub tempcomp_k1: f64,
    pub tempcomp_k2: f64,

    pub sched_priority: i32,
    pub lock_memory: i32,
    pub leapsec_mode: i32,
    pub leapsec_tz: Option<Vec<u8>>,
    pub leapsec_list: Option<Vec<u8>>,
    pub user: Option<Vec<u8>>,
    pub refresh: i32,

    pub nts_aeads: Vec<i32>,
    pub nts_dump_dir: Option<Vec<u8>>,
    pub nts_ntp_server: Option<Vec<u8>>,
    pub nts_server_cert_files: Vec<Vec<u8>>,
    pub nts_server_key_files: Vec<Vec<u8>>,
    pub nts_server_port: i32,
    pub nts_server_processes: i32,
    pub nts_server_connections: i32,
    pub nts_refresh: i32,
    pub nts_rotate: i32,
    pub nts_trusted_certs_paths: Vec<Vec<u8>>,
    pub nts_trusted_certs_ids: Vec<u32>,
    pub no_cert_time_check: i32,
    pub no_system_cert: i32,

    pub hwts_interfaces: Vec<HwTsInterface>,
    pub hwts_timeout: f64,
    pub max_tx_buffers: i32,
    pub ptp_port: i32,
    pub ptp_domain: i32,

    pub ntp_sources: Vec<NtpSource>,
    pub ntp_source_dirs: Vec<Vec<u8>>,
    pub conf_ntp_sources_added: bool,
    pub refclock_sources: Vec<RefclockParameters>,
    pub ntp_restrictions: Vec<AllowDeny>,
    pub cmd_restrictions: Vec<AllowDeny>,
    pub open_commands: Vec<i32>,
    pub broadcasts: Vec<BroadcastDestination>,
}

impl Config {
    /// The variables' initial values in conf.c.
    const fn new() -> Config {
        Config {
            print_config: false,
            restarted: false,
            rtc_device: None,
            acquisition_port: -1,
            ntp_port: NTP_PORT,
            keys_file: None,
            drift_file: None,
            drift_file_interval: 3600,
            rtc_file: None,
            max_update_skew: 1000.0,
            correction_time_ratio: 3.0,
            max_clock_error: 1.0,
            max_drift: 100000.0,
            max_slew_rate: 1e6 / 12.0,
            clock_precision: 0.0,
            authselect_mode: SRC_AUTHSELECT_MIX,
            max_distance: 3.0,
            max_jitter: 1.0,
            max_stratum: NTP_MAX_STRATUM - 1,
            min_stratum: 0,
            reselect_distance: 1e-4,
            stratum_weight: 1e-3,
            combine_limit: 3.0,
            cmd_port: DEFAULT_CANDM_PORT,
            raw_measurements: 0,
            do_log_measurements: 0,
            do_log_selection: 0,
            do_log_statistics: 0,
            do_log_tracking: 0,
            do_log_rtc: 0,
            do_log_refclocks: 0,
            do_log_tempcomp: 0,
            log_banner: 32,
            logdir: None,
            dumpdir: None,
            enable_local: 0,
            local: cmdparse::Local {
                stratum: 0,
                orphan: 0,
                distance: 0.0,
                activate: 0.0,
                wait_synced: 0.0,
                wait_unsynced: 0.0,
            },
            init_slew_threshold: 0.0,
            init_sources: Vec::new(),
            enable_manual: 0,
            rtc_on_utc: 0,
            hwclock_file: None,
            rtc_sync: 0,
            make_step_limit: 0,
            make_step_threshold: 0.0,
            rtc_autotrim_threshold: 0.0,
            min_sources: 1,
            max_offset_delay: -1,
            max_offset_ignore: 0,
            max_offset: 0.0,
            max_samples: 0,
            min_samples: 6,
            log_change_threshold: 1.0,
            mail_user_on_change: None,
            mail_change_threshold: 0.0,
            no_client_log: 0,
            client_log_limit: 524288,
            fb_drift_min: 0,
            fb_drift_max: 0,
            bind_address4: IpAddr { addr: [0; 16], family: 0, pad: 0 },
            bind_address6: IpAddr { addr: [0; 16], family: 0, pad: 0 },
            bind_acq_address4: IpAddr { addr: [0; 16], family: 0, pad: 0 },
            bind_acq_address6: IpAddr { addr: [0; 16], family: 0, pad: 0 },
            bind_cmd_address4: IpAddr { addr: [0; 16], family: 0, pad: 0 },
            bind_cmd_address6: IpAddr { addr: [0; 16], family: 0, pad: 0 },
            bind_ntp_iface: None,
            bind_acq_iface: None,
            bind_cmd_iface: None,
            bind_cmd_path: None,
            ntp_dscp: 0,
            ntp_signd_socket: None,
            pidfile: None,
            ntp_ratelimit_enabled: 0,
            ntp_ratelimit_interval: 3,
            ntp_ratelimit_burst: 8,
            ntp_ratelimit_leak: 2,
            ntp_ratelimit_kod: 0,
            nts_ratelimit_enabled: 0,
            nts_ratelimit_interval: 6,
            nts_ratelimit_burst: 8,
            nts_ratelimit_leak: 2,
            cmd_ratelimit_enabled: 0,
            cmd_ratelimit_interval: -4,
            cmd_ratelimit_burst: 8,
            cmd_ratelimit_leak: 2,
            smooth_max_freq: 0.0,
            smooth_max_wander: 0.0,
            smooth_leap_only: 0,
            tempcomp_sensor_file: None,
            tempcomp_point_file: None,
            tempcomp_interval: 0.0,
            tempcomp_t0: 0.0,
            tempcomp_k0: 0.0,
            tempcomp_k1: 0.0,
            tempcomp_k2: 0.0,
            sched_priority: 0,
            lock_memory: 0,
            leapsec_mode: REF_LEAP_MODE_SYSTEM,
            leapsec_tz: None,
            leapsec_list: None,
            user: None,
            refresh: 1209600,
            nts_aeads: Vec::new(),
            nts_dump_dir: None,
            nts_ntp_server: None,
            nts_server_cert_files: Vec::new(),
            nts_server_key_files: Vec::new(),
            nts_server_port: NKE_PORT,
            nts_server_processes: 1,
            nts_server_connections: 100,
            nts_refresh: 2419200,
            nts_rotate: 604800,
            nts_trusted_certs_paths: Vec::new(),
            nts_trusted_certs_ids: Vec::new(),
            no_cert_time_check: 0,
            no_system_cert: 0,
            hwts_interfaces: Vec::new(),
            hwts_timeout: 0.001,
            max_tx_buffers: 0,
            ptp_port: 0,
            ptp_domain: 123,
            ntp_sources: Vec::new(),
            ntp_source_dirs: Vec::new(),
            conf_ntp_sources_added: false,
            refclock_sources: Vec::new(),
            ntp_restrictions: Vec::new(),
            cmd_restrictions: Vec::new(),
            open_commands: Vec::new(),
            broadcasts: Vec::new(),
        }
    }
}

/// Where parsing is, for error messages.
#[derive(Debug)]
struct Position {
    line_number: i32,
    processed_file: Option<Vec<u8>>,
    processed_command: Vec<u8>,
    include_level: i32,
}

thread_local! {
    static CONF: RefCell<Config> = const { RefCell::new(Config::new()) };
    static POS: RefCell<Position> = const {
        RefCell::new(Position { line_number: 0, processed_file: None, processed_command: Vec::new(), include_level: 0 })
    };
}

/// Run `f` on the configuration.
/// `CNF_GetBindAddress()` / `CNF_GetBindAcquisitionAddress()`.
pub fn get_bind_address(family: u16, acquisition: bool) -> IpAddr {
    with(|c| match (family, acquisition) {
        (IPADDR_INET4, false) => c.bind_address4,
        (IPADDR_INET6, false) => c.bind_address6,
        (IPADDR_INET4, true) => c.bind_acq_address4,
        (IPADDR_INET6, true) => c.bind_acq_address6,
        _ => IpAddr::unspec(),
    })
}

pub fn with<R>(f: impl FnOnce(&mut Config) -> R) -> R {
    CONF.with(|c| f(&mut c.borrow_mut()))
}

fn pos<R>(f: impl FnOnce(&mut Position) -> R) -> R {
    POS.with(|p| f(&mut p.borrow_mut()))
}

/// `" in file F"` after the line number, or nothing.
fn where_suffix() -> Vec<u8> {
    pos(|p| match &p.processed_file {
        Some(f) => msg!(" in file ", f),
        None => Vec::new(),
    })
}

/// `command_parse_error()`.
fn command_parse_error() -> ! {
    let (cmd, line) = pos(|p| (p.processed_command.clone(), p.line_number));
    log_fatal!("Could not parse ", cmd, " directive at line ", line, where_suffix());
}

/// `other_parse_error()`: the formatted text is cut as C's 256-byte buffer cuts it.
fn other_parse_error(text: Vec<u8>) -> ! {
    let line = pos(|p| p.line_number);
    log_fatal!(crate::msg::cut(text, 256), " at line ", line, where_suffix());
}

/// `get_number_of_args()` of a normalized line.
fn get_number_of_args(line: &[u8]) -> i32 {
    let mut l = line;
    // The line is normalized, between arguments is just one space
    if l.first() == Some(&b' ') {
        l = &l[1..];
    }
    let mut num = if l.is_empty() { 0 } else { 1 };
    num += l.iter().filter(|&&c| c == b' ').count() as i32;
    num
}

/// `check_number_of_args()`.
fn check_number_of_args(line: &[u8], num: i32) {
    let num = num - get_number_of_args(line);
    if num != 0 {
        let (cmd, l) = pos(|p| (p.processed_command.clone(), p.line_number));
        log_fatal!(
            if num > 0 { "Missing" } else { "Too many" },
            " arguments for ",
            cmd,
            " directive at line ",
            l,
            where_suffix()
        );
    }
}

/// `CNF_Initialise()`.
pub fn initialise(restarted: bool, client_only: bool) {
    with(|c| {
        c.restarted = restarted;
        c.hwts_interfaces.clear();
        c.init_sources.clear();
        c.ntp_sources.clear();
        c.ntp_source_dirs.clear();
        c.refclock_sources.clear();
        c.broadcasts.clear();
        c.ntp_restrictions.clear();
        c.cmd_restrictions.clear();
    });
    parse_open_commands(DEFAULT_OPEN_COMMANDS);
    let aeads = parse_ints(DEFAULT_NTS_AEADS, 0, i32::MAX);
    with(|c| {
        c.nts_aeads = aeads;
        c.nts_server_cert_files.clear();
        c.nts_server_key_files.clear();
        c.nts_trusted_certs_paths.clear();
        c.nts_trusted_certs_ids.clear();

        c.rtc_device = Some(DEFAULT_RTC_DEVICE.to_vec());
        c.hwclock_file = Some(DEFAULT_HWCLOCK_FILE.to_vec());
        c.user = Some(DEFAULT_USER.to_vec());

        if client_only {
            c.cmd_port = 0;
            c.ntp_port = 0;
        } else {
            c.bind_cmd_path = Some(DEFAULT_COMMAND_SOCKET.to_vec());
            c.pidfile = Some(DEFAULT_PID_FILE.to_vec());
        }

        // SCK_GetAnyLocalIPAddress() and SCK_GetLoopbackIPAddress()
        c.bind_address4 = IpAddr::v4(0);
        c.bind_address6 = IpAddr::v6([0; 16]);
        c.bind_acq_address4 = IpAddr::v4(0);
        c.bind_acq_address6 = IpAddr::v6([0; 16]);
        c.bind_cmd_address4 = IpAddr::v4(0x7f000001);
        let mut lo6 = [0u8; 16];
        lo6[15] = 1;
        c.bind_cmd_address6 = IpAddr::v6(lo6);
    });
}

/// `CNF_EnablePrint()`.
pub fn enable_print() {
    with(|c| c.print_config = true);
}

/// `CNF_ReadFile()`.
pub fn read_file(filename: &[u8]) {
    let level = pos(|p| {
        p.include_level += 1;
        p.include_level
    });
    if level > MAX_INCLUDE_LEVEL {
        log_fatal!("Maximum include level reached");
    }

    let f = util::open_file(None, filename, None, b'R', 0).expect("fatal on failure");

    let mut i = 1;
    while let Some(line) = f.gets(MAX_LINE_LENGTH + 1) {
        parse_line(Some(filename), i, &line);
        i += 1;
    }

    f.close();

    pos(|p| p.include_level -= 1);
}

/// `CNF_ParseLine()`.
pub fn parse_line(filename: Option<&[u8]>, number: i32, line: &[u8]) {
    // Set global variables used in error messages
    pos(|p| {
        p.processed_file = filename.map(|f| f.to_vec());
        p.line_number = number;
    });

    let line = &line[..line.iter().position(|&b| b == 0).unwrap_or(line.len())];

    // Detect truncated line
    if line.len() >= MAX_LINE_LENGTH {
        other_parse_error(b"String too long".to_vec());
    }

    // Remove extra white-space and comments
    let line = cmdparse::normalize_line(line);

    // Skip blank lines
    if line.is_empty() {
        pos(|p| p.processed_file = None);
        return;
    }

    // We have a real line, now try to match commands
    let (command, p) = split_word(&line);
    pos(|ps| ps.processed_command = command.to_vec());

    if with(|c| c.print_config) && !eq_ic(command, "include") && !eq_ic(command, "confdir") {
        sys::File::stdout().write(&msg!(command, if p.is_empty() { "" } else { " " }, p, "\n"));
    }

    let c = command;
    macro_rules! set_int {
        ($field:ident, $min:expr, $max:expr) => {{
            let v = parse_int(p, $min, $max);
            with(|c| c.$field = v);
        }};
    }
    macro_rules! set_double {
        ($field:ident) => {{
            let v = with(|c| c.$field);
            let v = parse_double(p, v);
            with(|c| c.$field = v);
        }};
    }
    macro_rules! set_string {
        ($field:ident) => {{
            let v = parse_string(p);
            with(|c| c.$field = Some(v));
        }};
    }
    macro_rules! set_null {
        ($field:ident) => {{
            parse_null(p);
            with(|c| c.$field = 1);
        }};
    }

    if eq_ic(c, "acquisitionport") {
        set_int!(acquisition_port, 0, 65535);
    } else if eq_ic(c, "allow") {
        parse_allow_deny(p, false, true);
    } else if eq_ic(c, "authselectmode") {
        parse_authselectmode(p);
    } else if eq_ic(c, "bindacqaddress") {
        parse_bindacqaddress(p);
    } else if eq_ic(c, "bindacqdevice") {
        set_string!(bind_acq_iface);
    } else if eq_ic(c, "bindaddress") {
        parse_bindaddress(p);
    } else if eq_ic(c, "bindcmdaddress") {
        parse_bindcmdaddress(p);
    } else if eq_ic(c, "bindcmddevice") {
        set_string!(bind_cmd_iface);
    } else if eq_ic(c, "binddevice") {
        set_string!(bind_ntp_iface);
    } else if eq_ic(c, "broadcast") {
        parse_broadcast(p);
    } else if eq_ic(c, "clientloglimit") {
        parse_clientloglimit(p);
    } else if eq_ic(c, "clockprecision") {
        set_double!(clock_precision);
    } else if eq_ic(c, "cmdallow") {
        parse_allow_deny(p, true, true);
    } else if eq_ic(c, "cmddeny") {
        parse_allow_deny(p, true, false);
    } else if eq_ic(c, "cmdport") {
        set_int!(cmd_port, 0, 65535);
    } else if eq_ic(c, "cmdratelimit") {
        let r = parse_ratelimit(
            p,
            with(|c| (c.cmd_ratelimit_interval, c.cmd_ratelimit_burst, c.cmd_ratelimit_leak, 0)),
            false,
        );
        with(|c| {
            c.cmd_ratelimit_enabled = 1;
            (c.cmd_ratelimit_interval, c.cmd_ratelimit_burst, c.cmd_ratelimit_leak) = (r.0, r.1, r.2);
        });
    } else if eq_ic(c, "combinelimit") {
        set_double!(combine_limit);
    } else if eq_ic(c, "confdir") {
        parse_confdir(p);
    } else if eq_ic(c, "corrtimeratio") {
        set_double!(correction_time_ratio);
    } else if eq_ic(c, "deny") {
        parse_allow_deny(p, false, false);
    } else if eq_ic(c, "driftfile") {
        parse_driftfile(p);
    } else if eq_ic(c, "dscp") {
        set_int!(ntp_dscp, 0, 63);
    } else if eq_ic(c, "dumpdir") {
        set_string!(dumpdir);
    } else if eq_ic(c, "dumponexit") {
        // Silently ignored
    } else if eq_ic(c, "fallbackdrift") {
        parse_fallbackdrift(p);
    } else if eq_ic(c, "hwclockfile") {
        set_string!(hwclock_file);
    } else if eq_ic(c, "hwtimestamp") {
        parse_hwtimestamp(p);
    } else if eq_ic(c, "hwtstimeout") {
        set_double!(hwts_timeout);
    } else if eq_ic(c, "include") {
        parse_include(p);
    } else if eq_ic(c, "initstepslew") {
        parse_initstepslew(p);
    } else if eq_ic(c, "keyfile") {
        set_string!(keys_file);
    } else if eq_ic(c, "leapsecmode") {
        parse_leapsecmode(p);
    } else if eq_ic(c, "leapsectz") {
        set_string!(leapsec_tz);
    } else if eq_ic(c, "leapseclist") {
        set_string!(leapsec_list);
    } else if eq_ic(c, "local") {
        parse_local(p);
    } else if eq_ic(c, "lock_all") {
        set_null!(lock_memory);
    } else if eq_ic(c, "log") {
        parse_log(p);
    } else if eq_ic(c, "logbanner") {
        set_int!(log_banner, 0, i32::MAX);
    } else if eq_ic(c, "logchange") {
        set_double!(log_change_threshold);
    } else if eq_ic(c, "logdir") {
        set_string!(logdir);
    } else if eq_ic(c, "mailonchange") {
        parse_mailonchange(p);
    } else if eq_ic(c, "makestep") {
        parse_makestep(p);
    } else if eq_ic(c, "manual") {
        set_null!(enable_manual);
    } else if eq_ic(c, "maxchange") {
        parse_maxchange(p);
    } else if eq_ic(c, "maxclockerror") {
        set_double!(max_clock_error);
    } else if eq_ic(c, "maxdistance") {
        set_double!(max_distance);
    } else if eq_ic(c, "maxdrift") {
        set_double!(max_drift);
    } else if eq_ic(c, "maxjitter") {
        set_double!(max_jitter);
    } else if eq_ic(c, "maxntsconnections") {
        set_int!(nts_server_connections, 1, i32::MAX);
    } else if eq_ic(c, "maxsamples") {
        set_int!(max_samples, 0, i32::MAX);
    } else if eq_ic(c, "maxslewrate") {
        set_double!(max_slew_rate);
    } else if eq_ic(c, "maxstratum") {
        set_int!(max_stratum, 0, i32::MAX);
    } else if eq_ic(c, "maxupdateskew") {
        set_double!(max_update_skew);
    } else if eq_ic(c, "maxtxbuffers") {
        set_int!(max_tx_buffers, 0, 1048576);
    } else if eq_ic(c, "minsamples") {
        set_int!(min_samples, 0, i32::MAX);
    } else if eq_ic(c, "minsources") {
        set_int!(min_sources, 1, i32::MAX);
    } else if eq_ic(c, "minstratum") {
        set_int!(min_stratum, 0, i32::MAX);
    } else if eq_ic(c, "nocerttimecheck") {
        set_int!(no_cert_time_check, 0, i32::MAX);
    } else if eq_ic(c, "noclientlog") {
        set_null!(no_client_log);
    } else if eq_ic(c, "nosystemcert") {
        set_null!(no_system_cert);
    } else if eq_ic(c, "ntpsigndsocket") {
        set_string!(ntp_signd_socket);
    } else if eq_ic(c, "ntsaeads") {
        let v = parse_ints(p, 0, i32::MAX);
        with(|c| c.nts_aeads = v);
    } else if eq_ic(c, "ntsratelimit") {
        let r = parse_ratelimit(
            p,
            with(|c| (c.nts_ratelimit_interval, c.nts_ratelimit_burst, c.nts_ratelimit_leak, 0)),
            false,
        );
        with(|c| {
            c.nts_ratelimit_enabled = 1;
            (c.nts_ratelimit_interval, c.nts_ratelimit_burst, c.nts_ratelimit_leak) = (r.0, r.1, r.2);
        });
    } else if eq_ic(c, "ntscachedir") || eq_ic(c, "ntsdumpdir") {
        set_string!(nts_dump_dir);
    } else if eq_ic(c, "ntsntpserver") {
        set_string!(nts_ntp_server);
    } else if eq_ic(c, "ntsport") {
        set_int!(nts_server_port, 0, 65535);
    } else if eq_ic(c, "ntsprocesses") {
        set_int!(nts_server_processes, 0, 1000);
    } else if eq_ic(c, "ntsrefresh") {
        set_int!(nts_refresh, 0, i32::MAX);
    } else if eq_ic(c, "ntsrotate") {
        set_int!(nts_rotate, 0, i32::MAX);
    } else if eq_ic(c, "ntsservercert") {
        let f = parse_string(p);
        with(|c| c.nts_server_cert_files.push(f));
    } else if eq_ic(c, "ntsserverkey") {
        let f = parse_string(p);
        with(|c| c.nts_server_key_files.push(f));
    } else if eq_ic(c, "ntstrustedcerts") {
        parse_ntstrustedcerts(p);
    } else if eq_ic(c, "opencommands") {
        parse_open_commands(p);
    } else if eq_ic(c, "peer") {
        parse_source(p, c, true);
    } else if eq_ic(c, "pidfile") {
        parse_pidfile(p);
    } else if eq_ic(c, "pool") {
        parse_source(p, c, true);
    } else if eq_ic(c, "port") {
        set_int!(ntp_port, 0, 65535);
    } else if eq_ic(c, "ptpdomain") {
        set_int!(ptp_domain, 0, 255);
    } else if eq_ic(c, "ptpport") {
        set_int!(ptp_port, 0, 65535);
    } else if eq_ic(c, "ratelimit") {
        let r = parse_ratelimit(
            p,
            with(|c| (c.ntp_ratelimit_interval, c.ntp_ratelimit_burst, c.ntp_ratelimit_leak, c.ntp_ratelimit_kod)),
            true,
        );
        with(|c| {
            c.ntp_ratelimit_enabled = 1;
            (c.ntp_ratelimit_interval, c.ntp_ratelimit_burst, c.ntp_ratelimit_leak, c.ntp_ratelimit_kod) = r;
        });
    } else if eq_ic(c, "refclock") {
        parse_refclock(p);
    } else if eq_ic(c, "refresh") {
        set_int!(refresh, 0, i32::MAX);
    } else if eq_ic(c, "reselectdist") {
        set_double!(reselect_distance);
    } else if eq_ic(c, "rtcautotrim") {
        set_double!(rtc_autotrim_threshold);
    } else if eq_ic(c, "rtcdevice") {
        set_string!(rtc_device);
    } else if eq_ic(c, "rtcfile") {
        set_string!(rtc_file);
    } else if eq_ic(c, "rtconutc") {
        set_null!(rtc_on_utc);
    } else if eq_ic(c, "rtcsync") {
        set_null!(rtc_sync);
    } else if eq_ic(c, "sched_priority") {
        set_int!(sched_priority, 0, 100);
    } else if eq_ic(c, "server") {
        parse_source(p, c, true);
    } else if eq_ic(c, "smoothtime") {
        parse_smoothtime(p);
    } else if eq_ic(c, "sourcedir") {
        let s = p.to_vec();
        with(|c| c.ntp_source_dirs.push(s));
    } else if eq_ic(c, "stratumweight") {
        set_double!(stratum_weight);
    } else if eq_ic(c, "tempcomp") {
        parse_tempcomp(p);
    } else if eq_ic(c, "user") {
        set_string!(user);
    } else if eq_ic(c, "commandkey")
        || eq_ic(c, "generatecommandkey")
        || eq_ic(c, "linux_freq_scale")
        || eq_ic(c, "linux_hz")
    {
        log!(Warn, c, " directive is no longer supported");
    } else {
        other_parse_error(msg!("Invalid directive ", c));
    }

    pos(|p| {
        p.processed_file = None;
        p.processed_command.clear();
    });
}

/// `parse_string()`.
fn parse_string(line: &[u8]) -> Vec<u8> {
    check_number_of_args(line, 1);
    line.to_vec()
}

/// `parse_int()`.
fn parse_int(line: &[u8], min: i32, max: i32) -> i32 {
    check_number_of_args(line, 1);
    let (r, used, e) = sys::strtol(line, 10);
    if e != 0 || used != line.len() {
        command_parse_error();
    }
    if r < min as i64 || r > max as i64 {
        let cmd = pos(|p| p.processed_command.clone());
        other_parse_error(msg!("Invalid value ", r, " in ", cmd, " directive (min ", min, ", max ", max, ")"));
    }
    r as i32
}

/// `parse_double()`: `old` stays if the scan fails (it's fatal then anyway).
fn parse_double(line: &[u8], old: f64) -> f64 {
    check_number_of_args(line, 1);
    match sys::scan_double_n(line) {
        Some((v, _)) => v,
        None => {
            let _ = old;
            command_parse_error()
        }
    }
}

/// `parse_null()`.
fn parse_null(line: &[u8]) {
    check_number_of_args(line, 0);
}

/// `parse_ints()`.
fn parse_ints(line: &[u8], min: i32, max: i32) -> Vec<i32> {
    let mut out = Vec::new();
    let mut line = line;
    while !line.is_empty() {
        let (s, rest) = split_word(line);
        line = rest;
        out.push(parse_int(s, min, max));
    }
    out
}

/// `parse_source()`: `kind` is the directive as written.
fn parse_source(line: &[u8], kind: &[u8], fatal: bool) {
    let (type_, pool) = if eq_ic(kind, "peer") {
        (NTP_PEER, 0)
    } else if eq_ic(kind, "pool") {
        (NTP_SERVER, 1)
    } else if eq_ic(kind, "server") {
        (NTP_SERVER, 0)
    } else {
        if fatal {
            command_parse_error();
        }
        return;
    };

    let mut params = cmdparse::NtpSource::default();
    let status = cmdparse::parse_ntp_source_add(line, &mut params);
    if status != Status::Success {
        if fatal {
            let what = match status {
                Status::InvalidOption => "option in",
                Status::InvalidValue => "value in",
                _ => "syntax for",
            };
            other_parse_error(msg!("Invalid ", what, " ", kind, " directive"));
        }
        return;
    }

    with(|c| c.ntp_sources.push(NtpSource { type_, pool, params, status: NSR_NO_SUCH_SOURCE, conf_id: 0 }));
}

/// `parse_ratelimit()`: the new (interval, burst, leak, kod), from the old ones;
/// `kod` is accepted only for `ratelimit`.
fn parse_ratelimit(line: &[u8], old: (i32, i32, i32, i32), kod: bool) -> (i32, i32, i32, i32) {
    let (mut interval, mut burst, mut leak, mut kod_v) = old;
    let mut line = line;
    while !line.is_empty() {
        let (opt, rest) = split_word(line);
        line = rest;
        let (val, n) = match sys::scan_int_n(line) {
            Some((v, n)) if (-32..=255).contains(&v) => (v, n),
            _ => command_parse_error(),
        };
        line = &line[n.min(line.len())..];
        if eq_ic(opt, "interval") {
            interval = val;
        } else if eq_ic(opt, "burst") {
            burst = val;
        } else if eq_ic(opt, "leak") {
            leak = val;
        } else if eq_ic(opt, "kod") && kod {
            kod_v = val;
        } else {
            command_parse_error();
        }
    }
    (interval, burst, leak, kod_v)
}

/// `parse_refclock()`.
fn parse_refclock(line: &[u8]) {
    let mut r = RefclockParameters {
        optional: 0,
        poll: 4,
        driver_poll: 0,
        filter_length: 64,
        local: 0,
        pps_forced: 0,
        pps_rate: 0,
        min_samples: SRC_DEFAULT_MINSAMPLES,
        max_samples: SRC_DEFAULT_MAXSAMPLES,
        max_unreach: SRC_DEFAULT_MAXUNREACH,
        sel_options: 0,
        offset: 0.0,
        delay: 1e-9,
        precision: 0.0,
        max_dispersion: 0.0,
        pulse_width: 0.0,
        ref_id: 0,
        max_lock_age: 2,
        lock_ref_id: 0,
        stratum: 0,
        tai: 0,
        ..RefclockParameters::default()
    };

    if line.is_empty() {
        command_parse_error();
    }
    let (name, line) = split_word(line);
    if line.is_empty() {
        command_parse_error();
    }
    r.driver_name = name.to_vec();
    let (param, mut line) = split_word(line);
    r.driver_parameter = param.to_vec();

    fn int_in(s: &[u8], x: &mut i32, n: &mut usize, min: i32, max: i32) -> bool {
        match sys::scan_int_n(s) {
            Some((v, used)) => {
                *x = v;
                *n = used;
                v >= min && v <= max
            }
            None => false,
        }
    }
    fn dbl(s: &[u8], x: &mut f64, n: &mut usize) -> bool {
        match sys::scan_double_n(s) {
            Some((v, used)) => {
                *x = v;
                *n = used;
                true
            }
            None => false,
        }
    }

    let mut cmd: &[u8] = line;
    while !cmd.is_empty() {
        let (word, rest) = split_word(line);
        cmd = word;
        line = rest;
        let mut n = 0usize;

        let ok = if eq_ic(cmd, "refid") {
            let (id, used) = cmdparse::parse_refid(line);
            r.ref_id = id;
            n = used;
            used != 0
        } else if eq_ic(cmd, "lock") {
            let (id, used) = cmdparse::parse_refid(line);
            r.lock_ref_id = id;
            n = used;
            used != 0
        } else if eq_ic(cmd, "poll") {
            int_in(line, &mut r.poll, &mut n, -32, 32)
        } else if eq_ic(cmd, "dpoll") {
            int_in(line, &mut r.driver_poll, &mut n, -32, 32)
        } else if eq_ic(cmd, "filter") {
            int_in(line, &mut r.filter_length, &mut n, 0, i32::MAX)
        } else if eq_ic(cmd, "local") {
            r.local = 1;
            true
        } else if eq_ic(cmd, "rate") {
            int_in(line, &mut r.pps_rate, &mut n, 1, i32::MAX)
        } else if eq_ic(cmd, "minsamples") {
            int_in(line, &mut r.min_samples, &mut n, 0, i32::MAX)
        } else if eq_ic(cmd, "maxlockage") {
            int_in(line, &mut r.max_lock_age, &mut n, 0, i32::MAX)
        } else if eq_ic(cmd, "maxsamples") {
            int_in(line, &mut r.max_samples, &mut n, 0, i32::MAX)
        } else if eq_ic(cmd, "maxunreach") {
            int_in(line, &mut r.max_unreach, &mut n, 0, i32::MAX)
        } else if eq_ic(cmd, "offset") {
            dbl(line, &mut r.offset, &mut n)
        } else if eq_ic(cmd, "optional") {
            r.optional = 1;
            true
        } else if eq_ic(cmd, "delay") {
            dbl(line, &mut r.delay, &mut n)
        } else if eq_ic(cmd, "pps") {
            r.pps_forced = 1;
            true
        } else if eq_ic(cmd, "precision") {
            dbl(line, &mut r.precision, &mut n)
        } else if eq_ic(cmd, "maxdispersion") {
            dbl(line, &mut r.max_dispersion, &mut n)
        } else if eq_ic(cmd, "stratum") {
            int_in(line, &mut r.stratum, &mut n, 0, NTP_MAX_STRATUM - 1)
        } else if eq_ic(cmd, "tai") {
            r.tai = 1;
            true
        } else if eq_ic(cmd, "width") {
            dbl(line, &mut r.pulse_width, &mut n)
        } else {
            let sel_option = cmdparse::get_select_option(cmd);
            if sel_option != 0 {
                r.sel_options |= sel_option;
                true
            } else {
                let c = pos(|p| p.processed_command.clone());
                other_parse_error(msg!("Invalid option in ", c, " directive"));
            }
        };
        if !ok {
            break;
        }
        line = &line[n.min(line.len())..];
        cmd = line;
    }

    if !cmd.is_empty() {
        let c = pos(|p| p.processed_command.clone());
        other_parse_error(msg!("Invalid value in ", c, " directive"));
    }

    with(|c| c.refclock_sources.push(r));
}

/// `parse_log()`.
fn parse_log(line: &[u8]) {
    let mut line = line;
    loop {
        let (log_name, rest) = split_word(line);
        line = rest;
        if log_name.is_empty() {
            break;
        }
        let ok = with(|c| {
            match log_name {
                b"rawmeasurements" => {
                    c.do_log_measurements = 1;
                    c.raw_measurements = 1;
                }
                b"measurements" => c.do_log_measurements = 1,
                b"selection" => c.do_log_selection = 1,
                b"statistics" => c.do_log_statistics = 1,
                b"tracking" => c.do_log_tracking = 1,
                b"rtc" => c.do_log_rtc = 1,
                b"refclocks" => c.do_log_refclocks = 1,
                b"tempcomp" => c.do_log_tempcomp = 1,
                _ => return false,
            }
            true
        });
        if !ok {
            other_parse_error(b"Invalid log parameter".to_vec());
        }
    }
}

/// `parse_local()`.
fn parse_local(line: &[u8]) {
    let (status, l) = cmdparse::parse_local(line);
    with(|c| c.local = l);
    if status != Status::Success {
        let what = if status == Status::InvalidOption { "option in" } else { "value in" };
        let cmd = pos(|p| p.processed_command.clone());
        other_parse_error(msg!("Invalid ", what, " ", cmd, " directive"));
    }
    with(|c| c.enable_local = 1);
}

/// `parse_initstepslew()`.
fn parse_initstepslew(line: &[u8]) {
    // Ignore the line if chronyd was started with -R.
    if with(|c| c.restarted) {
        return;
    }

    with(|c| c.init_sources.clear());
    let (first, mut p) = split_word(line);

    match sys::scan_double_n(first) {
        Some((v, _)) => with(|c| c.init_slew_threshold = v),
        None => command_parse_error(),
    }

    while !p.is_empty() {
        let (hostname, rest) = split_word(p);
        p = rest;
        if !hostname.is_empty() {
            match nameserv::name2ipaddress(hostname, 1) {
                (nameserv::Status::Success, a) => with(|c| c.init_sources.push(a[0])),
                _ => log!(Warn, "Could not resolve address of initstepslew server ", hostname),
            }
        }
    }
}

/// `parse_leapsecmode()`.
fn parse_leapsecmode(line: &[u8]) {
    let mode = if eq_ic(line, "system") {
        REF_LEAP_MODE_SYSTEM
    } else if eq_ic(line, "slew") {
        REF_LEAP_MODE_SLEW
    } else if eq_ic(line, "step") {
        REF_LEAP_MODE_STEP
    } else if eq_ic(line, "ignore") {
        REF_LEAP_MODE_IGNORE
    } else {
        command_parse_error()
    };
    with(|c| c.leapsec_mode = mode);
}

/// `parse_clientloglimit()`.
fn parse_clientloglimit(line: &[u8]) {
    check_number_of_args(line, 1);
    match sys::scan_ulong(line) {
        Some(v) => with(|c| c.client_log_limit = v),
        None => command_parse_error(),
    }
}

/// `parse_fallbackdrift()`.
fn parse_fallbackdrift(line: &[u8]) {
    check_number_of_args(line, 2);
    let (a, b) = with(|c| (c.fb_drift_min, c.fb_drift_max));
    let s = sys::scan_int_int(line, a, b);
    with(|c| (c.fb_drift_min, c.fb_drift_max) = s.values);
    if s.count != 2 {
        command_parse_error();
    }
}

/// `parse_makestep()`.
fn parse_makestep(line: &[u8]) {
    check_number_of_args(line, 2);
    let (t, l) = with(|c| (c.make_step_threshold, c.make_step_limit));
    let s = sys::scan_double_int(line, t, l);
    with(|c| (c.make_step_threshold, c.make_step_limit) = s.values);
    if s.count != 2 {
        with(|c| c.make_step_limit = 0);
        command_parse_error();
    }

    // Disable limited makestep if chronyd was started with -R.
    with(|c| {
        if c.restarted && c.make_step_limit > 0 {
            c.make_step_limit = 0;
        }
    });
}

/// `parse_maxchange()`.
fn parse_maxchange(line: &[u8]) {
    check_number_of_args(line, 3);
    let (o, d, i) = with(|c| (c.max_offset, c.max_offset_delay, c.max_offset_ignore));
    let s = sys::scan_double_int_int(line, o, d, i);
    with(|c| (c.max_offset, c.max_offset_delay, c.max_offset_ignore) = s.values);
    if s.count != 3 {
        with(|c| c.max_offset_delay = -1);
        command_parse_error();
    }
}

/// `parse_mailonchange()`.
fn parse_mailonchange(line: &[u8]) {
    check_number_of_args(line, 2);
    let (address, line) = split_word(line);
    match sys::scan_double_n(line) {
        Some((v, _)) => with(|c| {
            c.mail_change_threshold = v;
            c.mail_user_on_change = Some(address.to_vec());
        }),
        None => {
            with(|c| c.mail_user_on_change = None);
            command_parse_error();
        }
    }
}

/// `parse_ntstrustedcerts()`.
fn parse_ntstrustedcerts(line: &[u8]) {
    let (path, id) = if get_number_of_args(line) == 2 {
        let (first, path) = split_word(line);
        let id = match sys::scan_u32_n(first) {
            Some((id, _)) => id,
            None => command_parse_error(),
        };
        (path, id)
    } else {
        check_number_of_args(line, 1);
        (line, 0)
    };
    with(|c| {
        c.nts_trusted_certs_paths.push(path.to_vec());
        c.nts_trusted_certs_ids.push(id);
    });
}

/// `parse_open_commands()`.
fn parse_open_commands(line: &[u8]) {
    let mut cmds: Vec<i32> = Vec::new();
    let mut add = |command: i32| {
        // Avoid duplicates
        if !cmds.contains(&command) {
            cmds.push(command);
        }
    };
    let mut line = line;
    while !line.is_empty() {
        let (s, rest) = split_word(line);
        line = rest;
        if eq_ic(s, "activity") {
            add(REQ_ACTIVITY);
        } else if eq_ic(s, "authdata") {
            add(REQ_N_SOURCES);
            add(REQ_AUTH_DATA);
        } else if eq_ic(s, "clients") {
            add(REQ_CLIENT_ACCESSES_BY_INDEX3);
        } else if eq_ic(s, "manual") {
            add(REQ_MANUAL_LIST);
        } else if eq_ic(s, "ntpdata") {
            add(REQ_N_SOURCES);
            add(REQ_NTP_DATA);
        } else if eq_ic(s, "rtcdata") {
            add(REQ_RTCREPORT);
        } else if eq_ic(s, "selectdata") {
            add(REQ_N_SOURCES);
            add(REQ_SELECT_DATA);
        } else if eq_ic(s, "serverstats") {
            add(REQ_SERVER_STATS);
        } else if eq_ic(s, "smoothing") {
            add(REQ_SMOOTHING);
        } else if eq_ic(s, "sourcename") {
            add(REQ_NTP_SOURCE_NAME);
        } else if eq_ic(s, "sources") {
            add(REQ_N_SOURCES);
            add(REQ_SOURCE_DATA);
        } else if eq_ic(s, "sourcestats") {
            add(REQ_N_SOURCES);
            add(REQ_SOURCESTATS);
        } else if eq_ic(s, "tracking") {
            add(REQ_TRACKING);
        } else {
            command_parse_error();
        }
    }
    with(|c| c.open_commands = cmds);
}

/// `parse_allow_deny()`.
fn parse_allow_deny(line: &[u8], cmd: bool, allow: bool) {
    let Some(a) = cmdparse::parse_allow_deny(line) else { command_parse_error() };
    let node = AllowDeny { ip: a.ip, subnet_bits: a.subnet_bits, all: a.all as i32, allow: allow as i32 };
    with(|c| if cmd { c.cmd_restrictions.push(node) } else { c.ntp_restrictions.push(node) });
}

/// `parse_authselectmode()`.
fn parse_authselectmode(line: &[u8]) {
    let mode = if eq_ic(line, "require") {
        SRC_AUTHSELECT_REQUIRE
    } else if eq_ic(line, "prefer") {
        SRC_AUTHSELECT_PREFER
    } else if eq_ic(line, "mix") {
        SRC_AUTHSELECT_MIX
    } else if eq_ic(line, "ignore") {
        SRC_AUTHSELECT_IGNORE
    } else {
        command_parse_error()
    };
    with(|c| c.authselect_mode = mode);
}

/// `parse_bindacqaddress()`.
fn parse_bindacqaddress(line: &[u8]) {
    check_number_of_args(line, 1);
    match util::string_to_ip(line) {
        Some(ip) => with(|c| match ip.family {
            IPADDR_INET4 => c.bind_acq_address4 = ip,
            IPADDR_INET6 => c.bind_acq_address6 = ip,
            _ => {}
        }),
        None => command_parse_error(),
    }
}

/// `parse_bindaddress()`.
fn parse_bindaddress(line: &[u8]) {
    check_number_of_args(line, 1);
    match util::string_to_ip(line) {
        Some(ip) => with(|c| match ip.family {
            IPADDR_INET4 => c.bind_address4 = ip,
            IPADDR_INET6 => c.bind_address6 = ip,
            _ => {}
        }),
        None => command_parse_error(),
    }
}

/// `parse_bindcmdaddress()`.
fn parse_bindcmdaddress(line: &[u8]) {
    check_number_of_args(line, 1);

    // Address starting with / is for the Unix domain socket
    if line.first() == Some(&b'/') {
        let p = parse_string(line);
        // / disables the socket
        with(|c| c.bind_cmd_path = if p == b"/" { None } else { Some(p) });
    } else if let Some(ip) = util::string_to_ip(line) {
        with(|c| match ip.family {
            IPADDR_INET4 => c.bind_cmd_address4 = ip,
            IPADDR_INET6 => c.bind_cmd_address6 = ip,
            _ => {}
        });
    } else {
        command_parse_error();
    }
}

/// `parse_broadcast()`: `broadcast <interval> <broadcast-IP-addr> [<port>]`.
fn parse_broadcast(line: &[u8]) {
    let (p, line) = split_word(line);
    let Some((interval, _)) = sys::scan_int_n(p) else { command_parse_error() };

    let (p, line) = split_word(line);
    let Some(ip) = util::string_to_ip(p) else { command_parse_error() };

    let (p, line) = split_word(line);
    let port = if !p.is_empty() {
        match sys::scan_int_n(p) {
            Some((port, _)) if line.is_empty() => port,
            _ => command_parse_error(),
        }
    } else {
        // default port
        NTP_PORT
    };

    with(|c| c.broadcasts.push(BroadcastDestination { ip, port, interval }));
}

/// `parse_smoothtime()`.
fn parse_smoothtime(line: &[u8]) {
    if get_number_of_args(line) != 3 {
        check_number_of_args(line, 2);
    }

    let (f, w) = with(|c| (c.smooth_max_freq, c.smooth_max_wander));
    let s = sys::scan_double_double(line, f, w);
    with(|c| (c.smooth_max_freq, c.smooth_max_wander) = s.values);
    if s.count != 2 {
        with(|c| c.smooth_max_freq = 0.0);
        command_parse_error();
    }

    let line = split_word(split_word(line).1).1;
    with(|c| c.smooth_leap_only = 0);

    if !line.is_empty() {
        if eq_ic(line, "leaponly") {
            with(|c| c.smooth_leap_only = 1);
        } else {
            command_parse_error();
        }
    }
}

/// `parse_tempcomp()`.
fn parse_tempcomp(line: &[u8]) {
    let point_form = get_number_of_args(line) == 3;

    if !point_form {
        check_number_of_args(line, 6);
    }

    let (p, line) = split_word(line);
    if p.is_empty() {
        command_parse_error();
    }

    with(|c| c.tempcomp_point_file = None);

    if point_form {
        match sys::scan_double_n(line) {
            Some((v, _)) => with(|c| c.tempcomp_interval = v),
            None => command_parse_error(),
        }
        let point = split_word(line).1.to_vec();
        with(|c| c.tempcomp_point_file = Some(point));
    } else {
        let old = with(|c| [c.tempcomp_interval, c.tempcomp_t0, c.tempcomp_k0, c.tempcomp_k1, c.tempcomp_k2]);
        let s = sys::scan_double5(line, old);
        with(|c| {
            [c.tempcomp_interval, c.tempcomp_t0, c.tempcomp_k0, c.tempcomp_k1, c.tempcomp_k2] = s.values;
        });
        if s.count != 5 {
            command_parse_error();
        }
    }

    with(|c| c.tempcomp_sensor_file = Some(p.to_vec()));
}

/// `parse_hwtimestamp()`.
fn parse_hwtimestamp(line: &[u8]) {
    if line.is_empty() {
        command_parse_error();
    }

    let (name, mut line) = split_word(line);

    let mut iface = HwTsInterface {
        name: name.to_vec(),
        minpoll: 0,
        maxpoll: 0,
        min_samples: 2,
        max_samples: 16,
        nocrossts: 0,
        rxfilter: CNF_HWTS_RXFILTER_ANY,
        precision: 100.0e-9,
        tx_comp: 0.0,
        rx_comp: 0.0,
    };
    let mut maxpoll_set = false;

    fn int_in(s: &[u8], x: &mut i32, n: &mut usize, min: i32, max: i32) -> bool {
        match sys::scan_int_n(s) {
            Some((v, used)) => {
                *x = v;
                *n = used;
                v >= min && v <= max
            }
            None => false,
        }
    }
    fn dbl(s: &[u8], x: &mut f64, n: &mut usize) -> bool {
        match sys::scan_double_n(s) {
            Some((v, used)) => {
                *x = v;
                *n = used;
                true
            }
            None => false,
        }
    }

    let mut p: &[u8] = line;
    while !p.is_empty() {
        let (word, rest) = split_word(line);
        p = word;
        line = rest;
        let mut n = 0usize;

        let ok = if eq_ic(p, "maxsamples") {
            int_in(line, &mut iface.max_samples, &mut n, 0, i32::MAX)
        } else if eq_ic(p, "minpoll") {
            int_in(line, &mut iface.minpoll, &mut n, -32, 32)
        } else if eq_ic(p, "maxpoll") {
            let ok = int_in(line, &mut iface.maxpoll, &mut n, -32, 32);
            if ok {
                maxpoll_set = true;
            }
            ok
        } else if eq_ic(p, "minsamples") {
            int_in(line, &mut iface.min_samples, &mut n, 0, i32::MAX)
        } else if eq_ic(p, "precision") {
            dbl(line, &mut iface.precision, &mut n)
        } else if eq_ic(p, "rxcomp") {
            dbl(line, &mut iface.rx_comp, &mut n)
        } else if eq_ic(p, "txcomp") {
            dbl(line, &mut iface.tx_comp, &mut n)
        } else if eq_ic(p, "rxfilter") {
            match sys::scan_word4_n(line) {
                None => false,
                Some((filter, used)) => {
                    n = used;
                    if eq_ic(&filter, "none") {
                        iface.rxfilter = CNF_HWTS_RXFILTER_NONE;
                        true
                    } else if eq_ic(&filter, "ntp") {
                        iface.rxfilter = CNF_HWTS_RXFILTER_NTP;
                        true
                    } else if eq_ic(&filter, "ptp") {
                        iface.rxfilter = CNF_HWTS_RXFILTER_PTP;
                        true
                    } else if eq_ic(&filter, "all") {
                        iface.rxfilter = CNF_HWTS_RXFILTER_ALL;
                        true
                    } else {
                        false
                    }
                }
            }
        } else if eq_ic(p, "nocrossts") {
            iface.nocrossts = 1;
            true
        } else {
            false
        };
        if !ok {
            break;
        }
        line = &line[n.min(line.len())..];
        p = line;
    }

    // C appends the interface before parsing its options; an error is fatal either way.
    if !p.is_empty() {
        command_parse_error();
    }

    if !maxpoll_set {
        iface.maxpoll = iface.minpoll + 1;
    }

    with(|c| c.hwts_interfaces.push(iface));
}

/// `parse_pidfile()`.
fn parse_pidfile(line: &[u8]) {
    let p = parse_string(line);
    // / disables the PID file handling
    with(|c| c.pidfile = if p == b"/" { None } else { Some(p) });
}

/// `get_basename()`.
fn get_basename(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// `search_dirs()`: calls `handler` for the first file of each name (in the order
/// of the names) among the directories, in the order of the directories; false if
/// the number of directories is wrong.
fn search_dirs(line: &[u8], suffix: &[u8], handler: fn(&[u8])) -> bool {
    let (dirs, n_dirs) = util::split_string(line, MAX_CONF_DIRS);
    if !(1..=MAX_CONF_DIRS).contains(&n_dirs) {
        return false;
    }

    // Get the paths of all config files in the specified directories
    let mut gl = sys::Glob::new();
    for (i, d) in dirs.iter().enumerate() {
        let pattern = msg!(d, "/*", suffix);
        if pattern.len() >= MAX_LINE_LENGTH {
            sys::assert_fail(c"0", c"conf.c", 1738, c"search_dirs");
        }
        gl.glob(&pattern, sys::GLOB_NOSORT | if i > 0 { sys::GLOB_APPEND } else { 0 });
    }

    let mut paths = gl.paths();
    drop(gl);

    if !paths.is_empty() {
        // Sort the paths by filenames (glibc's qsort is a stable merge sort)
        paths.sort_by(|a, b| get_basename(a).cmp(get_basename(b)));

        let mut i = 0;
        while i < paths.len() {
            // Count directories containing files with this name
            let mut locations = 1;
            while i + locations < paths.len() && get_basename(&paths[i]) == get_basename(&paths[i + locations]) {
                locations += 1;
            }

            // Read the first file of this name in the order of the directive
            'dirs: for d in &dirs {
                for path in &paths[i..i + locations] {
                    if path.starts_with(d) && d.len() + 1 + get_basename(path).len() == path.len() {
                        handler(path);
                        break 'dirs;
                    }
                }
            }

            i += locations;
        }
    }

    true
}

/// `parse_confdir()`.
fn parse_confdir(line: &[u8]) {
    if !search_dirs(line, b".conf", read_file) {
        command_parse_error();
    }
}

/// `parse_driftfile()`.
fn parse_driftfile(line: &[u8]) {
    let (path, rest) = split_word(line);
    let (opt, rest) = split_word(rest);
    let (val, after) = split_word(rest);

    if path.is_empty() {
        command_parse_error();
    }
    if !opt.is_empty() {
        if !eq_ic(opt, "interval") {
            command_parse_error();
        }
        match sys::scan_int_n(val) {
            Some((v, _)) => with(|c| c.drift_file_interval = v),
            None => command_parse_error(),
        }
        if !after.is_empty() {
            command_parse_error();
        }
    }

    with(|c| c.drift_file = Some(path.to_vec()));
}

/// `parse_include()`.
fn parse_include(line: &[u8]) {
    check_number_of_args(line, 1);

    let mut gl = sys::Glob::new();
    let r = gl.glob(line, sys::GLOB_NOMAGIC | sys::GLOB_ERR);
    if r != 0 {
        if r != sys::GLOB_NOMATCH {
            log_fatal!("Could not search for files matching ", line);
        }
        return;
    }

    let paths = gl.paths();
    drop(gl);
    for p in &paths {
        read_file(p);
    }
}

/// `CNF_CreateDirs()`.
pub fn create_dirs(uid: sys::uid_t, gid: sys::gid_t) {
    // Create a directory for the Unix domain command socket
    if let Some(path) = with(|c| c.bind_cmd_path.clone()) {
        let dir = util::path_to_dir(&path);
        util::create_dir_and_parents(&dir, 0o770, uid, gid);

        // Check the permissions and owner/group in case the directory already
        // existed.  It MUST NOT be accessible by others as permissions on Unix domain
        // sockets are ignored on some systems (e.g. Solaris).
        if !util::check_dir_permissions(&dir, 0o770, uid, gid) {
            log!(Warn, "Disabled command socket ", &path);
            with(|c| c.bind_cmd_path = None);
        }
    }

    for d in with(|c| [c.logdir.clone(), c.dumpdir.clone(), c.nts_dump_dir.clone()]).into_iter().flatten() {
        util::create_dir_and_parents(&d, 0o750, uid, gid);
    }
}

/// `CNF_CheckReadOnlyAccess()`.
pub fn check_read_only_access() {
    if let Some(k) = with(|c| c.keys_file.clone()) {
        util::check_read_only_access(&k);
    }
    for k in with(|c| c.nts_server_key_files.clone()) {
        util::check_read_only_access(&k);
    }
}

/// `CNF_GetLogDir()`.
pub fn get_log_dir() -> Option<Vec<u8>> {
    with(|c| c.logdir.clone())
}

/// `CNF_GetLogBanner()`.
pub fn get_log_banner() -> i32 {
    with(|c| c.log_banner)
}

/// `CNF_GetKeysFile()`.
pub fn get_keys_file() -> Option<Vec<u8>> {
    with(|c| c.keys_file.clone())
}

/// `CNF_GetPidFile()`.
pub fn get_pid_file() -> Option<Vec<u8>> {
    with(|c| c.pidfile.clone())
}

/// `CNF_GetUser()`.
pub fn get_user() -> Option<Vec<u8>> {
    with(|c| c.user.clone())
}

/// `CNF_GetNtsServerCertAndKeyFiles()`: the cert and key files (fatal if their
/// numbers differ).
pub fn get_nts_server_cert_and_key_files() -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (certs, keys) = with(|c| (c.nts_server_cert_files.clone(), c.nts_server_key_files.clone()));
    if certs.len() != keys.len() {
        log_fatal!("Uneven number of NTS certs and keys");
    }
    (certs, keys)
}

/// `CNF_AllowLocalReference()`.
pub fn allow_local_reference() -> Option<cmdparse::Local> {
    with(|c| (c.enable_local != 0).then_some(c.local))
}

/// `CNF_GetMailOnChange()`: enabled, threshold, user.
pub fn get_mail_on_change() -> (bool, f64, Option<Vec<u8>>) {
    with(|c| match &c.mail_user_on_change {
        Some(u) => (true, c.mail_change_threshold, Some(u.clone())),
        None => (false, 0.0, None),
    })
}

/// `CNF_GetBindAddress()` and its siblings: the address for a family, or unspec.
pub fn bind_address_for(family: u16, v4: IpAddr, v6: IpAddr) -> IpAddr {
    match family {
        IPADDR_INET4 => v4,
        IPADDR_INET6 => v6,
        _ => IpAddr::unspec(),
    }
}

/// The modules the configuration is handed to once it's read (`NSR_`, `RCL_`,
/// `NCR_`, `CAM_`): chronyd passes its own, the probe passes stubs.
pub trait Consumers {
    /// `NSR_AddSource()`: an `NSR_Status`.
    fn nsr_add_source(
        &mut self,
        ip: &IpAddr,
        port: u16,
        type_: i32,
        params: &SourceParameters,
        want_id: bool,
    ) -> (i32, u32);
    /// `NSR_AddSourceByName()`: an `NSR_Status` and the configuration id.
    #[allow(clippy::too_many_arguments)]
    fn nsr_add_source_by_name(
        &mut self,
        name: &[u8],
        family: i32,
        port: i32,
        pool: i32,
        type_: i32,
        params: &SourceParameters,
        want_id: bool,
    ) -> (i32, u32);
    /// `NSR_RemoveSourcesById()`.
    fn nsr_remove_sources_by_id(&mut self, conf_id: u32);
    /// `NSR_ResolveSources()`.
    fn nsr_resolve_sources(&mut self);
    /// `NSR_StatusToString()`.
    fn nsr_status_to_string(&self, status: i32) -> &'static str;
    /// `RCL_AddRefclock()`.
    fn rcl_add_refclock(&mut self, params: &RefclockParameters);
    /// `NCR_AddBroadcastDestination()`.
    fn ncr_add_broadcast_destination(&mut self, ip: &IpAddr, port: u16, interval: i32);
    /// `NCR_AddAccessRestriction()`.
    fn ncr_add_access_restriction(&mut self, ip: &IpAddr, subnet_bits: i32, allow: i32, all: i32) -> bool;
    /// `CAM_AddAccessRestriction()`.
    fn cam_add_access_restriction(&mut self, ip: &IpAddr, subnet_bits: i32, allow: i32, all: i32) -> bool;
}

/// `NSR_Status` values.
pub const NSR_SUCCESS: i32 = 0;
pub const NSR_UNRESOLVED_NAME: i32 = 6;

/// `CNF_AddInitSources()`.
pub fn add_init_sources(cons: &mut dyn Consumers) {
    for ip in with(|c| c.init_sources.clone()) {
        // Get the default NTP params
        let mut cps = cmdparse::NtpSource::default();
        cmdparse::parse_ntp_source_add(b"H", &mut cps);

        // Add the address as a server specified with the iburst option
        cps.params.iburst = 1;
        let (s, _) = cons.nsr_add_source(&ip, cps.port as u16, NTP_SERVER, &cps.params, false);
        if s != NSR_SUCCESS {
            log!(Err, "Could not add source ", util::ip_to_string(&ip));
        }
    }
    with(|c| c.init_sources.clear());
}

/// `CNF_AddSources()`.
pub fn add_sources(cons: &mut dyn Consumers) {
    for s in with(|c| c.ntp_sources.clone()) {
        let p = &s.params;
        let (st, _) = cons.nsr_add_source_by_name(&p.name, p.family, p.port, s.pool, s.type_, &p.params, false);
        if st != NSR_SUCCESS && st != NSR_UNRESOLVED_NAME {
            log!(Err, "Could not add source ", &p.name);
        }
    }

    // The arrays will be used for sourcedir (re)loading
    with(|c| {
        c.ntp_sources.clear();
        c.conf_ntp_sources_added = true;
    });

    reload_source_dirs(cons);
}

/// `CNF_AddRefclocks()`.
pub fn add_refclocks(cons: &mut dyn Consumers) {
    for r in with(|c| std::mem::take(&mut c.refclock_sources)) {
        cons.rcl_add_refclock(&r);
    }
}

/// `CNF_AddBroadcasts()`.
pub fn add_broadcasts(cons: &mut dyn Consumers) {
    for d in with(|c| std::mem::take(&mut c.broadcasts)) {
        cons.ncr_add_broadcast_destination(&d.ip, d.port as u16, d.interval);
    }
}

/// `CNF_ReloadSources()`.
pub fn reload_sources(cons: &mut dyn Consumers) {
    reload_source_dirs(cons);
}

/// `CNF_SetupAccessRestrictions()`.
pub fn setup_access_restrictions(cons: &mut dyn Consumers) {
    for n in with(|c| c.ntp_restrictions.clone()) {
        if !cons.ncr_add_access_restriction(&n.ip, n.subnet_bits, n.allow, n.all) {
            log_fatal!("Bad subnet in ", util::ip_to_string(&n.ip), "/", n.subnet_bits);
        }
    }
    for n in with(|c| c.cmd_restrictions.clone()) {
        if !cons.cam_add_access_restriction(&n.ip, n.subnet_bits, n.allow, n.all) {
            log_fatal!("Bad subnet in ", util::ip_to_string(&n.ip), "/", n.subnet_bits);
        }
    }
    with(|c| {
        c.ntp_restrictions.clear();
        c.cmd_restrictions.clear();
    });
}

/// `load_source_file()`: the sources of a `.sources` file, appended (non-fatal).
fn load_source_file(filename: &[u8]) {
    let Some(f) = util::open_file(None, filename, None, b'r', 0) else { return };
    while let Some(raw) = f.gets(MAX_LINE_LENGTH + 1) {
        // Require lines to be terminated
        if raw.last() != Some(&b'\n') {
            break;
        }
        let line = cmdparse::normalize_line(&raw);
        if line.is_empty() {
            continue;
        }
        let (kind, rest) = split_word(&line);
        parse_source(rest, kind, false);
    }
    f.close();
}

/// The bytes of a `SourceParameters` in memory (x86-64: 24 four-byte fields, then 7
/// doubles, no padding), for `compare_sources()`'s `memcmp()`.
fn params_bytes(p: &SourceParameters) -> Vec<u8> {
    let mut v = Vec::with_capacity(152);
    for i in [
        p.minpoll,
        p.maxpoll,
        p.connectivity as i32,
        p.auto_offline,
        p.presend_minpoll,
        p.burst,
        p.iburst,
        p.min_stratum,
        p.poll_target,
        p.version,
        p.max_sources,
        p.min_samples,
        p.max_samples,
        p.max_unreach,
        p.filter_length,
        p.interleaved,
        p.sel_options,
        p.nts,
        p.nts_port,
        p.max_nts_retry,
        p.copy,
        p.ext_fields,
    ] {
        v.extend_from_slice(&i.to_ne_bytes());
    }
    v.extend_from_slice(&p.authkey.to_ne_bytes());
    v.extend_from_slice(&p.cert_set.to_ne_bytes());
    for d in
        [p.max_delay, p.max_delay_ratio, p.max_delay_dev_ratio, p.max_delay_quant, p.min_delay, p.asymmetry, p.offset]
    {
        v.extend_from_slice(&d.to_ne_bytes());
    }
    v
}

/// `compare_sources()`: C's int results, as signs.
fn compare_sources(a: &NtpSource, b: &NtpSource) -> i32 {
    use std::cmp::Ordering::*;
    let sign = |o: std::cmp::Ordering| match o {
        Less => -1,
        Equal => 0,
        Greater => 1,
    };
    let d = sign(a.params.name.cmp(&b.params.name));
    if d != 0 {
        return d;
    }
    for d in [a.type_ - b.type_, a.pool - b.pool, a.params.family - b.params.family, a.params.port - b.params.port] {
        if d != 0 {
            return d.signum();
        }
    }
    sign(params_bytes(&a.params.params).cmp(&params_bytes(&b.params.params)))
}

/// `reload_source_dirs()`.
fn reload_source_dirs(cons: &mut dyn Consumers) {
    // Ignore reload command before adding configured sources
    if !with(|c| c.conf_ntp_sources_added) {
        return;
    }

    // Save the current sources
    let prev_sources = with(|c| std::mem::take(&mut c.ntp_sources));

    // Load the sources again
    for dir in with(|c| c.ntp_source_dirs.clone()) {
        if dir.len() >= MAX_LINE_LENGTH {
            sys::assert_fail(c"0", c"conf.c", 1914, c"reload_source_dirs");
        }
        search_dirs(&dir, b".sources", load_source_file);
    }

    // Add new and remove existing sources according to the new configuration.  Avoid
    // removing and adding the same source again to keep its state.
    let mut new_sources = with(|c| std::mem::take(&mut c.ntp_sources));
    let prev_size = prev_sources.len();
    let new_size = new_sources.len();
    let mut unresolved = 0;

    crate::logging::set_context(crate::logging::LOGC_SOURCE_FILE);

    new_sources.sort_by(|a, b| compare_sources(a, b).cmp(&0));

    for pass in 0..2 {
        let (mut i, mut j) = (0usize, 0usize);
        while i < prev_size || j < new_size {
            let d = if i < prev_size && j < new_size {
                compare_sources(&prev_sources[i], &new_sources[j])
            } else if i < prev_size {
                -1
            } else {
                1
            };

            let was_added =
                d <= 0 && (prev_sources[i].status == NSR_SUCCESS || prev_sources[i].status == NSR_UNRESOLVED_NAME);

            // Remove missing sources before adding others to avoid conflicts
            if pass == 0 && d < 0 && was_added {
                cons.nsr_remove_sources_by_id(prev_sources[i].conf_id);
            }

            // Add new sources and sources that could not be added before
            if pass == 1 && (d > 0 || (d == 0 && !was_added)) {
                let source = &mut new_sources[j];
                let p = &source.params;
                let (s, id) =
                    cons.nsr_add_source_by_name(&p.name, p.family, p.port, source.pool, source.type_, &p.params, true);
                source.status = s;
                source.conf_id = id;

                if s == NSR_UNRESOLVED_NAME {
                    unresolved += 1;
                } else if s != NSR_SUCCESS && (d > 0 || s != prev_sources[i].status) {
                    log!(Err, "Could not add source ", &source.params.name, " : ", cons.nsr_status_to_string(s));
                }
            }

            // Keep unchanged sources
            if pass == 1 && d == 0 {
                new_sources[j].status = prev_sources[i].status;
                new_sources[j].conf_id = prev_sources[i].conf_id;
            }

            if d <= 0 {
                i += 1;
            }
            if d >= 0 {
                j += 1;
            }
        }
    }

    crate::logging::unset_context(crate::logging::LOGC_SOURCE_FILE);

    with(|c| c.ntp_sources = new_sources);

    if unresolved > 0 {
        cons.nsr_resolve_sources();
    }
}
