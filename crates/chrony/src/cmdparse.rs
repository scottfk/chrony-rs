//! `cmdparse.c`: parsing shared by the config file and chronyc's commands.
//!
//! C works in place on `char *` lines: `CPS_SplitWord()` cuts the first word and
//! returns a pointer to the next one, and the parsers advance by what `sscanf()`
//! consumed. Here a line is a byte slice, and the same steps give subslices.

use crate::addressing::{IPADDR_INET4, IPADDR_INET6, IPADDR_UNSPEC, IpAddr};
use crate::nameserv;
use crate::srcparams::*;
use crate::sys;
use crate::util::{self, isspace};

/// `NTP_MAX_STRATUM`.
pub const NTP_MAX_STRATUM: i32 = 16;
/// `NTP_VERSION`.
pub const NTP_VERSION: i32 = 4;
pub const NTP_EF_NET_CORRECTION: u32 = 0x010A;
pub const NTP_EF_EXP_MONO_ROOT: u32 = 0xF323;
pub const NTP_EF_FLAG_NET_CORRECTION: i32 = 0x1;
pub const NTP_EF_FLAG_EXP_MONO_ROOT: i32 = 0x2;

/// `CPS_Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Success,
    InvalidValue,
    InvalidOption,
    MissingArgument,
}

/// `CPS_NTP_Source`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct NtpSource {
    pub name: Vec<u8>,
    pub family: i32,
    pub port: i32,
    pub params: SourceParameters,
}

/// `strcasecmp(a, b) == 0` in the C locale.
pub fn eq_ic(a: &[u8], b: &str) -> bool {
    a.eq_ignore_ascii_case(b.as_bytes())
}

/// `SSCANF_IN_RANGE(s, "%d%n", x, &n, min, max)`: the value is stored even when it's
/// out of range, as in C.
fn scan_int_in_range(s: &[u8], x: &mut i32, n: &mut usize, min: i32, max: i32) -> bool {
    match sys::scan_int_n(s) {
        Some((v, used)) => {
            *x = v;
            *n = used;
            v >= min && v <= max
        }
        None => false,
    }
}

/// `sscanf(s, "%lf%n", x, &n) == 1`.
fn scan_double(s: &[u8], x: &mut f64, n: &mut usize) -> bool {
    match sys::scan_double_n(s) {
        Some((v, used)) => {
            *x = v;
            *n = used;
            true
        }
        None => false,
    }
}

/// `sscanf(s, "%"SCNu32"%n", x, &n) == 1`.
fn scan_u32(s: &[u8], x: &mut u32, n: &mut usize) -> bool {
    match sys::scan_u32_n(s) {
        Some((v, used)) => {
            *x = v;
            *n = used;
            true
        }
        None => false,
    }
}

/// `CPS_ParseNTPSourceAdd()`.
pub fn parse_ntp_source_add(line: &[u8], src: &mut NtpSource) -> Status {
    src.family = IPADDR_UNSPEC as i32;
    src.port = SRC_DEFAULT_PORT;
    let p = &mut src.params;
    p.minpoll = SRC_DEFAULT_MINPOLL;
    p.maxpoll = SRC_DEFAULT_MAXPOLL;
    p.connectivity = Connectivity::Online;
    p.auto_offline = 0;
    p.presend_minpoll = SRC_DEFAULT_PRESEND_MINPOLL;
    p.burst = 0;
    p.iburst = 0;
    p.min_stratum = SRC_DEFAULT_MINSTRATUM;
    p.poll_target = SRC_DEFAULT_POLLTARGET;
    p.version = 0;
    p.max_sources = SRC_DEFAULT_MAXSOURCES;
    p.min_samples = SRC_DEFAULT_MINSAMPLES;
    p.max_samples = SRC_DEFAULT_MAXSAMPLES;
    p.max_unreach = SRC_DEFAULT_MAXUNREACH;
    p.filter_length = 0;
    p.interleaved = 0;
    p.sel_options = 0;
    p.nts = 0;
    p.nts_port = SRC_DEFAULT_NTSPORT;
    p.max_nts_retry = SRC_DEFAULT_MAXNTSRETRY;
    p.copy = 0;
    p.ext_fields = 0;
    p.authkey = INACTIVE_AUTHKEY;
    p.cert_set = SRC_DEFAULT_CERTSET;
    p.max_delay = SRC_DEFAULT_MAXDELAY;
    p.max_delay_ratio = SRC_DEFAULT_MAXDELAYRATIO;
    p.max_delay_dev_ratio = SRC_DEFAULT_MAXDELAYDEVRATIO;
    p.max_delay_quant = 0.0;
    p.min_delay = 0.0;
    p.asymmetry = SRC_DEFAULT_ASYMMETRY;
    p.offset = 0.0;

    let (hostname, mut line) = split_word(line);
    if hostname.is_empty() {
        return Status::MissingArgument;
    }
    src.name = hostname.to_vec();

    // Parse options
    while !line.is_empty() && line[0] != 0 {
        let (cmd, rest) = split_word(line);
        line = rest;
        let mut n = 0usize;
        let p = &mut src.params;

        if eq_ic(cmd, "auto_offline") {
            p.auto_offline = 1;
        } else if eq_ic(cmd, "burst") {
            p.burst = 1;
        } else if eq_ic(cmd, "copy") {
            p.copy = 1;
        } else if eq_ic(cmd, "iburst") {
            p.iburst = 1;
        } else if eq_ic(cmd, "offline") {
            p.connectivity = Connectivity::Offline;
        } else if eq_ic(cmd, "certset") {
            if !scan_u32(line, &mut p.cert_set, &mut n) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "key") {
            if !scan_u32(line, &mut p.authkey, &mut n) || p.authkey == INACTIVE_AUTHKEY {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "asymmetry") {
            if !scan_double(line, &mut p.asymmetry, &mut n) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "extfield") {
            let Some((ef_type, used)) = sys::scan_x32_n(line) else { return Status::InvalidValue };
            n = used;
            match ef_type {
                NTP_EF_NET_CORRECTION | 0xF324 => p.ext_fields |= NTP_EF_FLAG_NET_CORRECTION,
                NTP_EF_EXP_MONO_ROOT => p.ext_fields |= NTP_EF_FLAG_EXP_MONO_ROOT,
                _ => return Status::InvalidValue,
            }
        } else if eq_ic(cmd, "filter") {
            if !scan_int_in_range(line, &mut p.filter_length, &mut n, 0, i32::MAX) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "ipv4") {
            src.family = IPADDR_INET4 as i32;
        } else if eq_ic(cmd, "ipv6") {
            src.family = IPADDR_INET6 as i32;
        } else if eq_ic(cmd, "maxdelay") {
            if !scan_double(line, &mut p.max_delay, &mut n) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "maxdelayratio") {
            if !scan_double(line, &mut p.max_delay_ratio, &mut n) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "maxdelaydevratio") {
            if !scan_double(line, &mut p.max_delay_dev_ratio, &mut n) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "maxdelayquant") {
            if !scan_double(line, &mut p.max_delay_quant, &mut n) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "maxntsretry") {
            if !scan_int_in_range(line, &mut p.max_nts_retry, &mut n, -32, 32) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "maxpoll") {
            if !scan_int_in_range(line, &mut p.maxpoll, &mut n, -32, 32) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "maxsamples") {
            if !scan_int_in_range(line, &mut p.max_samples, &mut n, 0, i32::MAX) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "maxsources") {
            if !scan_int_in_range(line, &mut p.max_sources, &mut n, 1, i32::MAX) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "maxunreach") {
            if !scan_int_in_range(line, &mut p.max_unreach, &mut n, 0, i32::MAX) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "mindelay") {
            if !scan_double(line, &mut p.min_delay, &mut n) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "minpoll") {
            if !scan_int_in_range(line, &mut p.minpoll, &mut n, -32, 32) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "minsamples") {
            if !scan_int_in_range(line, &mut p.min_samples, &mut n, 0, i32::MAX) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "minstratum") {
            if !scan_int_in_range(line, &mut p.min_stratum, &mut n, 0, NTP_MAX_STRATUM) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "nts") {
            p.nts = 1;
        } else if eq_ic(cmd, "ntsport") {
            if !scan_int_in_range(line, &mut p.nts_port, &mut n, 0, 65535) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "offset") {
            if !scan_double(line, &mut p.offset, &mut n) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "port") {
            if !scan_int_in_range(line, &mut src.port, &mut n, 0, 65535) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "polltarget") {
            if !scan_int_in_range(line, &mut p.poll_target, &mut n, 1, i32::MAX) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "presend") {
            if !scan_int_in_range(line, &mut p.presend_minpoll, &mut n, -32, 32) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "version") {
            if !scan_int_in_range(line, &mut p.version, &mut n, 1, NTP_VERSION) {
                return Status::InvalidValue;
            }
        } else if eq_ic(cmd, "xleave") {
            p.interleaved = 1;
        } else {
            let sel_option = get_select_option(cmd);
            if sel_option != 0 {
                p.sel_options |= sel_option;
            } else {
                return Status::InvalidOption;
            }
        }
        line = &line[n.min(line.len())..];
    }

    Status::Success
}

/// `CPS_GetSelectOption()`.
pub fn get_select_option(option: &[u8]) -> i32 {
    if eq_ic(option, "noselect") {
        SRC_SELECT_NOSELECT
    } else if eq_ic(option, "prefer") {
        SRC_SELECT_PREFER
    } else if eq_ic(option, "require") {
        SRC_SELECT_REQUIRE
    } else if eq_ic(option, "trust") {
        SRC_SELECT_TRUST
    } else {
        0
    }
}

/// The result of `CPS_ParseAllowDeny()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowDeny {
    pub all: bool,
    pub ip: IpAddr,
    pub subnet_bits: i32,
}

/// `CPS_ParseAllowDeny()`.
pub fn parse_allow_deny(line: &[u8]) -> Option<AllowDeny> {
    let (first, p) = split_word(line);
    let (all, net, p) = if first == b"all" {
        let (net, p) = split_word(p);
        (true, net, p)
    } else {
        (false, first, p)
    };

    // Make sure there are no other arguments
    if !p.is_empty() && p[0] != 0 {
        return None;
    }

    // No specified address or network means all IPv4 and IPv6 addresses
    if net.is_empty() {
        return Some(AllowDeny { all, ip: IpAddr::unspec(), subnet_bits: 0 });
    }

    let (net, bits) = match net.iter().position(|&b| b == b'/') {
        Some(s) => {
            let after = &net[s + 1..];
            match sys::scan_int_n(after) {
                Some((bits, len)) if len == after.len() && bits >= 0 => (&net[..s], bits),
                _ => return None,
            }
        }
        None => (net, -1),
    };

    if let Some(ip) = util::string_to_ip(net) {
        let subnet_bits = if bits >= 0 {
            bits
        } else if ip.family == IPADDR_INET6 {
            128
        } else {
            32
        };
        return Some(AllowDeny { all, ip, subnet_bits });
    }

    // Check for a shortened IPv4 network notation using only 1, 2, or 3 decimal
    // numbers.  This is different than the numbers-and-dots notation accepted by
    // inet_aton()!
    //
    // C's len is uninitialized if nothing is converted; it's only read when n > 0.
    let (n, [a, b, c], len) = sys::scan_ipv4_net(net, 0);

    if n > 0 && len as usize == net.len() {
        if a > 255 || b > 255 || c > 255 {
            return None;
        }
        let ip = IpAddr::v4((a << 24) | (b << 16) | (c << 8));
        let subnet_bits = if bits >= 0 { bits } else { n * 8 };
        return Some(AllowDeny { all, ip, subnet_bits });
    }

    // The last possibility is a hostname
    if bits < 0
        && let (nameserv::Status::Success, addrs) = nameserv::name2ipaddress(net, 1)
    {
        let ip = addrs[0];
        let subnet_bits = if ip.family == IPADDR_INET6 { 128 } else { 32 };
        return Some(AllowDeny { all, ip, subnet_bits });
    }

    None
}

/// The result of `CPS_ParseLocal()`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Local {
    pub stratum: i32,
    pub orphan: i32,
    pub distance: f64,
    pub activate: f64,
    pub wait_synced: f64,
    pub wait_unsynced: f64,
}

/// `CPS_ParseLocal()`: the status and the values (as far as they were parsed).
pub fn parse_local(line: &[u8]) -> (Status, Local) {
    let mut l = Local { stratum: 10, distance: 1.0, activate: 0.0, orphan: 0, wait_synced: 0.0, wait_unsynced: -1.0 };
    let mut line = line;

    while !line.is_empty() && line[0] != 0 {
        let (cmd, rest) = split_word(line);
        line = rest;
        let mut n = 0usize;

        if eq_ic(cmd, "stratum") {
            if !scan_int_in_range(line, &mut l.stratum, &mut n, 1, NTP_MAX_STRATUM - 1) {
                return (Status::InvalidValue, l);
            }
        } else if eq_ic(cmd, "orphan") {
            l.orphan = 1;
            n = 0;
        } else if eq_ic(cmd, "distance") {
            if !scan_double(line, &mut l.distance, &mut n) {
                return (Status::InvalidValue, l);
            }
        } else if eq_ic(cmd, "activate") {
            if !scan_double(line, &mut l.activate, &mut n) {
                return (Status::InvalidValue, l);
            }
        } else if eq_ic(cmd, "waitsynced") {
            if !scan_double(line, &mut l.wait_synced, &mut n) {
                return (Status::InvalidValue, l);
            }
        } else if eq_ic(cmd, "waitunsynced") {
            if !scan_double(line, &mut l.wait_unsynced, &mut n) {
                return (Status::InvalidValue, l);
            }
        } else {
            return (Status::InvalidOption, l);
        }

        line = &line[n.min(line.len())..];
    }

    if l.wait_unsynced < 0.0 {
        l.wait_unsynced = if l.orphan != 0 { 300.0 } else { 0.0 };
    }

    (Status::Success, l)
}

/// `CPS_NormalizeLine()`: white space collapsed to single spaces and trimmed;
/// comment lines (starting with `!;#%`) become empty. Stops at a NUL, as C does.
pub fn normalize_line(line: &[u8]) -> Vec<u8> {
    let mut q = Vec::with_capacity(line.len());
    let mut space = true;
    let mut first = true;

    for &c in line {
        if c == 0 {
            break;
        }
        if isspace(c) {
            if !space {
                q.push(b' ');
            }
            space = true;
            continue;
        }

        // Discard comment lines
        if first && b"!;#%".contains(&c) {
            break;
        }

        q.push(c);
        space = false;
        first = false;
    }

    // Strip trailing space
    if q.last() == Some(&b' ') {
        q.pop();
    }
    q
}

/// `CPS_SplitWord()`: the first word (leading white space skipped) and the rest from
/// the next word on (or empty). Stops at a NUL, as C does.
pub fn split_word(line: &[u8]) -> (&[u8], &[u8]) {
    let len = line.iter().position(|&b| b == 0).unwrap_or(line.len());
    let line = &line[..len];
    let mut q = 0;

    // Skip white-space before the word
    while q < line.len() && isspace(line[q]) {
        q += 1;
    }
    let start = q;

    // The word
    while q < line.len() && !isspace(line[q]) {
        q += 1;
    }
    let word = &line[start..q];

    // Find the next word
    while q < line.len() && isspace(line[q]) {
        q += 1;
    }

    (word, &line[q..])
}

/// `CPS_ParseKey()`: the id, the type (`MD5` if not given) and the key.
pub fn parse_key(line: &[u8]) -> Option<(u32, Vec<u8>, Vec<u8>)> {
    let (s1, r) = split_word(line);
    let (s2, r) = split_word(r);
    let (s3, s4) = split_word(r);

    // Require two or three words
    if s2.is_empty() || !s4.is_empty() {
        return None;
    }

    let (id, _) = sys::scan_u32_n(s1)?;

    if !s3.is_empty() { Some((id, s2.to_vec(), s3.to_vec())) } else { Some((id, b"MD5".to_vec(), s2.to_vec())) }
}

/// `CPS_ParseRefid()`: the reference id and the number of characters used (0 if the
/// word is longer than 4).
pub fn parse_refid(line: &[u8]) -> (u32, usize) {
    let mut ref_id: u32 = 0;
    let mut i = 0;
    while i < line.len() && line[i] != 0 && !isspace(line[i]) {
        if i >= 4 {
            return (ref_id, 0);
        }
        // QUIRK: C's char is signed, so a byte of 0x80 or more is sign-extended and
        // sets all the higher bits of the id.
        ref_id |= ((line[i] as i8) as i32 as u32) << (24 - i * 8);
        i += 1;
    }
    (ref_id, i)
}
