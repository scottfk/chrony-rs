//! `util.c`: time and timestamp conversions, addresses, files and directories,
//! random bytes, hex.

use crate::addressing::{IPADDR_ID, IPADDR_INET4, IPADDR_INET6, IPADDR_UNSPEC, IpAddr, IpSockAddr};
use crate::cconv;
use crate::hash;
use crate::logging::Severity;
use crate::sys::{self, File};
use crate::{debug_log, log, log_fatal, msg};
use std::cell::RefCell;

const NSEC_PER_SEC: i64 = 1_000_000_000;
const USEC_PER_SEC: i64 = 1_000_000;

/// `struct timespec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

/// `struct timeval`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Timeval {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

/// `NTP_int64`: both halves kept in network order, as in C.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NtpInt64 {
    pub hi: u32,
    pub lo: u32,
}

/// `NTP_int32`, in network order.
pub type NtpInt32 = u32;

/// `Timespec` of candm.h, in network order.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetTimespec {
    pub tv_sec_high: u32,
    pub tv_sec_low: u32,
    pub tv_nsec: u32,
}

/// `TV_NOHIGHSEC`.
pub const TV_NOHIGHSEC: u32 = 0x7fffffff;

/// `NTP_ERA_SPLIT` (from configure, with the ebuild's SOURCE_DATE_EPOCH).
pub const NTP_ERA_SPLIT: i64 = 1607976314 - 18250 * 24 * 3600;

fn htonl(x: u32) -> u32 {
    x.to_be()
}

fn ntohl(x: u32) -> u32 {
    u32::from_be(x)
}

/// `UTI_ZeroTimespec()`.
pub fn zero_timespec(ts: &mut Timespec) {
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
}

/// `UTI_IsZeroTimespec()`.
pub fn is_zero_timespec(ts: &Timespec) -> bool {
    ts.tv_sec == 0 && ts.tv_nsec == 0
}

/// `UTI_TimevalToTimespec()`.
pub fn timeval_to_timespec(tv: &Timeval) -> Timespec {
    Timespec { tv_sec: tv.tv_sec, tv_nsec: 1000i64.wrapping_mul(tv.tv_usec) }
}

/// `UTI_TimespecToTimeval()`.
pub fn timespec_to_timeval(ts: &Timespec) -> Timeval {
    Timeval { tv_sec: ts.tv_sec, tv_usec: ts.tv_nsec / 1000 }
}

/// `UTI_TimespecToDouble()`.
pub fn timespec_to_double(ts: &Timespec) -> f64 {
    ts.tv_sec as f64 + 1.0e-9 * ts.tv_nsec as f64
}

/// `UTI_DoubleToTimespec()`.
pub fn double_to_timespec(d: f64) -> Timespec {
    let mut ts = Timespec::default();
    ts.tv_sec = cconv::f64_to_i64(d);
    ts.tv_nsec = cconv::f64_to_i64(1.0e9 * (d - ts.tv_sec as f64));
    normalise_timespec(&mut ts);
    ts
}

/// `UTI_IsTimespecNormal()`.
pub fn is_timespec_normal(ts: &Timespec) -> bool {
    ts.tv_nsec >= 0 && ts.tv_nsec < NSEC_PER_SEC
}

/// `UTI_NormaliseTimespec()`.
pub fn normalise_timespec(ts: &mut Timespec) {
    if !is_timespec_normal(ts) {
        ts.tv_sec = ts.tv_sec.wrapping_add(ts.tv_nsec / NSEC_PER_SEC);
        ts.tv_nsec %= NSEC_PER_SEC;

        // If seconds are negative nanoseconds would end up negative too
        if ts.tv_nsec < 0 {
            ts.tv_sec = ts.tv_sec.wrapping_sub(1);
            ts.tv_nsec += NSEC_PER_SEC;
        }
    }
}

/// `UTI_TimevalToDouble()`.
pub fn timeval_to_double(tv: &Timeval) -> f64 {
    tv.tv_sec as f64 + 1.0e-6 * tv.tv_usec as f64
}

/// `UTI_DoubleToTimeval()`.
pub fn double_to_timeval(a: f64) -> Timeval {
    let mut b = Timeval { tv_sec: cconv::f64_to_i64(a), tv_usec: 0 };
    let frac_part = 1.0e6 * (a - b.tv_sec as f64);
    b.tv_usec = cconv::f64_to_i64(frac_part.round());
    normalise_timeval(&mut b);
    b
}

/// `UTI_IsTimevalNormal()`.
pub fn is_timeval_normal(tv: &Timeval) -> bool {
    tv.tv_usec >= 0 && tv.tv_usec < USEC_PER_SEC
}

/// `UTI_NormaliseTimeval()`.
pub fn normalise_timeval(x: &mut Timeval) {
    if !is_timeval_normal(x) {
        x.tv_sec = x.tv_sec.wrapping_add(x.tv_usec / USEC_PER_SEC);
        x.tv_usec %= USEC_PER_SEC;
        if x.tv_usec < 0 {
            x.tv_sec = x.tv_sec.wrapping_sub(1);
            x.tv_usec += USEC_PER_SEC;
        }
    }
}

/// `UTI_CompareTimespecs()`.
pub fn compare_timespecs(a: &Timespec, b: &Timespec) -> i32 {
    if a.tv_sec < b.tv_sec {
        return -1;
    }
    if a.tv_sec > b.tv_sec {
        return 1;
    }
    if a.tv_nsec < b.tv_nsec {
        return -1;
    }
    if a.tv_nsec > b.tv_nsec {
        return 1;
    }
    0
}

/// `UTI_DiffTimespecs()`: a - b.
pub fn diff_timespecs(a: &Timespec, b: &Timespec) -> Timespec {
    let mut r = Timespec { tv_sec: a.tv_sec.wrapping_sub(b.tv_sec), tv_nsec: a.tv_nsec.wrapping_sub(b.tv_nsec) };
    normalise_timespec(&mut r);
    r
}

/// `UTI_DiffTimespecsToDouble()`: a - b.
pub fn diff_timespecs_to_double(a: &Timespec, b: &Timespec) -> f64 {
    (a.tv_sec as f64 - b.tv_sec as f64) + 1.0e-9 * a.tv_nsec.wrapping_sub(b.tv_nsec) as f64
}

/// `UTI_AddDoubleToTimespec()`.
pub fn add_double_to_timespec(start: &Timespec, increment: f64) -> Timespec {
    let int_part = cconv::f64_to_i64(increment);
    let mut end = Timespec {
        tv_sec: start.tv_sec.wrapping_add(int_part),
        tv_nsec: cconv::f64_to_i64(start.tv_nsec as f64 + 1.0e9 * (increment - int_part as f64)),
    };
    normalise_timespec(&mut end);
    end
}

/// `UTI_AverageDiffTimespecs()`: the average and the difference (later - earlier).
pub fn average_diff_timespecs(earlier: &Timespec, later: &Timespec) -> (Timespec, f64) {
    let diff = diff_timespecs_to_double(later, earlier);
    (add_double_to_timespec(earlier, diff / 2.0), diff)
}

/// `UTI_AddDiffToTimespec()`: c + (a - b).
pub fn add_diff_to_timespec(a: &Timespec, b: &Timespec, c: &Timespec) -> Timespec {
    add_double_to_timespec(c, diff_timespecs_to_double(a, b))
}

/// `BUFFER_LENGTH` of the pool of temporary strings: the results of the `...ToString`
/// functions are cut to 63 bytes, as `snprintf()` into those buffers cuts them.
const BUFFER_LENGTH: usize = 64;

/// `UTI_TimespecToString()`.
pub fn timespec_to_string(ts: &Timespec) -> Vec<u8> {
    msg::cut(format!("{}.{:09}", ts.tv_sec, ts.tv_nsec as u64).into_bytes(), BUFFER_LENGTH)
}

/// `UTI_Ntp64ToString()`.
pub fn ntp64_to_string(ntp_ts: &NtpInt64) -> Vec<u8> {
    timespec_to_string(&ntp64_to_timespec(ntp_ts))
}

/// `UTI_RefidToString()`.
pub fn refid_to_string(ref_id: u32) -> Vec<u8> {
    (0..4).map(|i| ((ref_id >> (24 - i * 8)) & 0xff) as u8).filter(|c| (0x20..0x7f).contains(c)).collect()
}

/// `UTI_IPToString()`.
pub fn ip_to_string(addr: &IpAddr) -> Vec<u8> {
    match addr.family {
        IPADDR_UNSPEC => b"[UNSPEC]".to_vec(),
        IPADDR_INET4 => {
            let ip = addr.in4();
            format!("{}.{}.{}.{}", (ip >> 24) & 0xff, (ip >> 16) & 0xff, (ip >> 8) & 0xff, ip & 0xff).into_bytes()
        }
        // An IPv6 address always fits in the buffer.
        IPADDR_INET6 => sys::inet_ntop6(&addr.in6(), BUFFER_LENGTH).unwrap_or_default(),
        IPADDR_ID => format!("ID#{:010}", addr.in4()).into_bytes(),
        _ => b"[UNKNOWN]".to_vec(),
    }
}

/// `UTI_StringToIP()`.
pub fn string_to_ip(addr: &[u8]) -> Option<IpAddr> {
    if let Some(a) = sys::inet_pton4(addr) {
        return Some(IpAddr::v4(a));
    }
    sys::inet_pton6(addr).map(IpAddr::v6)
}

/// `UTI_IsStringIP()`.
pub fn is_string_ip(s: &[u8]) -> bool {
    string_to_ip(s).is_some()
}

/// `UTI_StringToIdIP()`.
pub fn string_to_id_ip(addr: &[u8]) -> Option<IpAddr> {
    sys::scan_id_ip(addr).map(IpAddr::id)
}

/// `UTI_IsIPReal()`.
pub fn is_ip_real(ip: &IpAddr) -> bool {
    matches!(ip.family, IPADDR_INET4 | IPADDR_INET6)
}

/// `UTI_IPToRefid()`.
pub fn ip_to_refid(ip: &IpAddr) -> u32 {
    match ip.family {
        IPADDR_INET4 => ip.in4(),
        IPADDR_INET6 => {
            thread_local!(static MD5_HASH: RefCell<i32> = const { RefCell::new(-1) });
            let mut id = MD5_HASH.with(|h| *h.borrow());
            if id < 0 {
                id = hash::get_hash_id(hash::HSH_MD5_NONCRYPTO);
                MD5_HASH.with(|h| *h.borrow_mut() = id);
            }
            let mut buf = [0u8; 16];
            if id < 0 || hash::hash(id, &ip.in6(), None, &mut buf) != buf.len() as i32 {
                log_fatal!("Could not get MD5");
            }
            (buf[0] as u32) << 24 | (buf[1] as u32) << 16 | (buf[2] as u32) << 8 | buf[3] as u32
        }
        _ => 0,
    }
}

thread_local!(static IP_HASH_SEED: RefCell<u32> = const { RefCell::new(0) });

/// `UTI_IPToHash()`.
pub fn ip_to_hash(ip: &IpAddr) -> u32 {
    let addr: Vec<u8> = match ip.family {
        IPADDR_INET4 | IPADDR_ID => ip.addr[..4].to_vec(),
        IPADDR_INET6 => ip.addr.to_vec(),
        _ => return 0,
    };

    // Include a random seed in the hash to randomize collisions and order of
    // addresses in hash tables
    let mut seed = IP_HASH_SEED.with(|s| *s.borrow());
    while seed == 0 {
        let mut b = [0u8; 4];
        get_random_bytes(&mut b);
        seed = u32::from_ne_bytes(b);
    }
    IP_HASH_SEED.with(|s| *s.borrow_mut() = seed);

    // Calculate the FNV-1a 32-bit hash
    addr.iter().fold(seed, |h, &b| (h ^ b as u32).wrapping_mul(16777619))
}

/// `UTI_IPHostToNetwork()`.
pub fn ip_host_to_network(src: &IpAddr) -> IpAddr {
    let mut dest = IpAddr { family: src.family.to_be(), ..IpAddr::default() };
    match src.family {
        IPADDR_INET4 | IPADDR_ID => dest.set_in4(htonl(src.in4())),
        IPADDR_INET6 => dest.addr = src.addr,
        _ => dest.family = IPADDR_UNSPEC.to_be(),
    }
    dest
}

/// `UTI_IPNetworkToHost()`.
pub fn ip_network_to_host(src: &IpAddr) -> IpAddr {
    // C leaves the union's bytes the family doesn't use as the destination had them;
    // the port copies the source's (they're never looked at).
    let mut dest = IpAddr { family: u16::from_be(src.family), pad: 0, addr: src.addr };
    match dest.family {
        IPADDR_INET4 | IPADDR_ID => dest.set_in4(ntohl(src.in4())),
        IPADDR_INET6 => {}
        _ => dest.family = IPADDR_UNSPEC,
    }
    dest
}

/// `UTI_CompareIPs()`.
pub fn compare_ips(a: &IpAddr, b: &IpAddr, mask: Option<&IpAddr>) -> i32 {
    if a.family != b.family {
        return a.family as i32 - b.family as i32;
    }
    let mask = mask.filter(|m| m.family == b.family);
    match a.family {
        IPADDR_INET4 => match mask {
            Some(m) => ((a.in4() & m.in4()).wrapping_sub(b.in4() & m.in4())) as i32,
            None => a.in4().wrapping_sub(b.in4()) as i32,
        },
        IPADDR_INET6 => {
            let mut d = 0;
            for i in 0..16 {
                d = match mask {
                    Some(m) => (a.addr[i] & m.addr[i]) as i32 - (b.addr[i] & m.addr[i]) as i32,
                    None => a.addr[i] as i32 - b.addr[i] as i32,
                };
                if d != 0 {
                    break;
                }
            }
            d
        }
        IPADDR_ID => a.in4().wrapping_sub(b.in4()) as i32,
        _ => 0,
    }
}

/// `UTI_IPSockAddrToString()`.
pub fn ip_sock_addr_to_string(sa: &IpSockAddr) -> Vec<u8> {
    let ip = ip_to_string(&sa.ip_addr);
    let s = if sa.ip_addr.family != IPADDR_INET6 { msg!(ip, ":", sa.port) } else { msg!("[", ip, "]:", sa.port) };
    msg::cut(s, BUFFER_LENGTH)
}

/// `UTI_IPSubnetToString()`.
pub fn ip_subnet_to_string(subnet: &IpAddr, bits: i32) -> Vec<u8> {
    let s = if subnet.family == IPADDR_UNSPEC {
        b"any address".to_vec()
    } else if (subnet.family == IPADDR_INET4 && bits == 32) || (subnet.family == IPADDR_INET6 && bits == 128) {
        ip_to_string(subnet)
    } else {
        msg!(ip_to_string(subnet), "/", bits)
    };
    msg::cut(s, BUFFER_LENGTH)
}

/// `UTI_TimeToLogForm()`.
pub fn time_to_log_form(t: i64) -> Vec<u8> {
    sys::gmtime_strftime(t, b"%Y-%m-%d %H:%M:%S", BUFFER_LENGTH).unwrap_or_else(|| b"INVALID    INVALID ".to_vec())
}

/// `UTI_AdjustTimespec()`: the new timespec and the delta time.
pub fn adjust_timespec(old_ts: &Timespec, when: &Timespec, dfreq: f64, doffset: f64) -> (Timespec, f64) {
    let elapsed = diff_timespecs_to_double(when, old_ts);
    let delta_time = elapsed * dfreq - doffset;
    (add_double_to_timespec(old_ts, delta_time), delta_time)
}

/// `UTI_GetNtp64Fuzz()`.
pub fn get_ntp64_fuzz(precision: i32) -> NtpInt64 {
    assert!((-32..=32).contains(&precision));
    let start = (8 - (precision + 32 + 7) / 8) as usize;
    let mut b = [0u8; 8];
    get_random_bytes(&mut b[start..]);
    let bits = (precision + 32) % 8;
    if bits != 0 {
        b[start] %= 1u8 << bits;
    }
    NtpInt64 {
        hi: u32::from_ne_bytes(b[..4].try_into().expect("4")),
        lo: u32::from_ne_bytes(b[4..].try_into().expect("4")),
    }
}

/// `UTI_Ntp32ToDouble()`.
pub fn ntp32_to_double(x: NtpInt32) -> f64 {
    ntohl(x) as f64 / 65536.0
}

const MAX_NTP_INT32: f64 = 4294967295.0 / 65536.0;

/// `UTI_DoubleToNtp32()`.
pub fn double_to_ntp32(x: f64) -> NtpInt32 {
    let r: u32 = if x >= MAX_NTP_INT32 {
        0xffffffff
    } else if x <= 0.0 {
        0
    } else {
        let x = x * 65536.0;
        let mut r = cconv::f64_to_u32(x);
        // Round up
        if (r as f64) < x {
            r = r.wrapping_add(1);
        }
        r
    };
    htonl(r)
}

/// `UTI_Ntp32f28ToDouble()`.
pub fn ntp32f28_to_double(x: NtpInt32) -> f64 {
    let r = ntohl(x);
    // Maximum value is special
    if r == 0xffffffff {
        return MAX_NTP_INT32;
    }
    r as f64 / (1u32 << 28) as f64
}

/// `UTI_DoubleToNtp32f28()`.
pub fn double_to_ntp32f28(x: f64) -> NtpInt32 {
    let r: u32 = if x >= 4294967295.0 / (1u32 << 28) as f64 {
        0xffffffff
    } else if x <= 0.0 {
        0
    } else {
        let x = x * (1u32 << 28) as f64;
        let mut r = cconv::f64_to_u32(x);
        if (r as f64) < x {
            r = r.wrapping_add(1);
        }
        r
    };
    htonl(r)
}

/// `UTI_ZeroNtp64()`.
pub fn zero_ntp64(ts: &mut NtpInt64) {
    ts.hi = 0;
    ts.lo = 0;
}

/// `UTI_IsZeroNtp64()`.
pub fn is_zero_ntp64(ts: &NtpInt64) -> bool {
    ts.hi == 0 && ts.lo == 0
}

/// `UTI_CompareNtp64()`.
pub fn compare_ntp64(a: &NtpInt64, b: &NtpInt64) -> i32 {
    if a.hi == b.hi && a.lo == b.lo {
        return 0;
    }
    let diff = ntohl(a.hi).wrapping_sub(ntohl(b.hi)) as i32;
    if diff < 0 {
        return -1;
    }
    if diff > 0 {
        return 1;
    }
    if ntohl(a.lo) < ntohl(b.lo) { -1 } else { 1 }
}

/// `UTI_IsEqualAnyNtp64()`.
pub fn is_equal_any_ntp64(a: &NtpInt64, b1: Option<&NtpInt64>, b2: Option<&NtpInt64>, b3: Option<&NtpInt64>) -> bool {
    [b1, b2, b3].into_iter().flatten().any(|b| a.lo == b.lo && a.hi == b.hi)
}

/// Seconds part of NTP timestamp correponding to the origin of the time_t format
const JAN_1970: u32 = 0x83aa7e80;

const NSEC_PER_NTP64: f64 = 4.294967296;

/// `UTI_TimespecToNtp64()`.
pub fn timespec_to_ntp64(src: &Timespec, fuzz: Option<&NtpInt64>) -> NtpInt64 {
    let sec = src.tv_sec as u32;
    let nsec = src.tv_nsec as u32;

    // Recognize zero as a special case - it always signifies an 'unknown' value
    if nsec == 0 && sec == 0 {
        return NtpInt64::default();
    }
    let mut hi = htonl(sec.wrapping_add(JAN_1970));
    let mut lo = htonl(cconv::f64_to_u32(NSEC_PER_NTP64 * nsec as f64));
    // Add the fuzz
    if let Some(f) = fuzz {
        hi ^= f.hi;
        lo ^= f.lo;
    }
    NtpInt64 { hi, lo }
}

/// `UTI_Ntp64ToTimespec()`.
pub fn ntp64_to_timespec(src: &NtpInt64) -> Timespec {
    // Zero is a special value
    if is_zero_ntp64(src) {
        return Timespec::default();
    }
    let ntp_sec = ntohl(src.hi);
    let ntp_frac = ntohl(src.lo);
    let split = (NTP_ERA_SPLIT + JAN_1970 as i64) as u32;
    Timespec {
        tv_sec: ntp_sec.wrapping_sub(split) as i64 + NTP_ERA_SPLIT,
        tv_nsec: cconv::f64_to_i64(ntp_frac as f64 / NSEC_PER_NTP64),
    }
}

/// `UTI_DiffNtp64ToDouble()`: a - b.
pub fn diff_ntp64_to_double(a: &NtpInt64, b: &NtpInt64) -> f64 {
    // Don't convert to timespec to allow any epoch
    ntohl(a.hi).wrapping_sub(ntohl(b.hi)) as i32 as f64
        + (ntohl(a.lo) as f64 - ntohl(b.lo) as f64) / (1.0e9 * NSEC_PER_NTP64)
}

/// `UTI_Ntp64ToDouble()`.
pub fn ntp64_to_double(src: &NtpInt64) -> f64 {
    diff_ntp64_to_double(src, &NtpInt64::default())
}

/// `UTI_DoubleToNtp64()`.
pub fn double_to_ntp64(src: f64) -> NtpInt64 {
    let src = cconv::clamp(i32::MIN as f64, src, i32::MAX as f64);
    let mut hi = cconv::f64_to_i32(src.round());
    if hi as f64 > src {
        hi = hi.wrapping_sub(1);
    }
    NtpInt64 { hi: htonl(hi as u32), lo: htonl(cconv::f64_to_u32((src - hi as f64) * (1.0e9 * NSEC_PER_NTP64))) }
}

/// Maximum offset between two sane times
const MAX_OFFSET: f64 = 4294967296.0;

/// `UTI_IsTimeOffsetSane()`.
pub fn is_time_offset_sane(ts: &Timespec, offset: f64) -> bool {
    // Handle nan correctly here
    if !(offset > -MAX_OFFSET && offset < MAX_OFFSET) {
        return false;
    }
    let t = timespec_to_double(ts) + offset;
    // Time before 1970 is not considered valid
    if t < 0.0 {
        return false;
    }
    // Check if it's in the interval to which NTP time is mapped
    !(t < NTP_ERA_SPLIT as f64 || t > (NTP_ERA_SPLIT + (1i64 << 32)) as f64)
}

/// `UTI_Log2ToDouble()`.
pub fn log2_to_double(l: i32) -> f64 {
    if l >= 0 { (1u32 << l.min(31)) as f64 } else { 1.0 / (1u32 << (-l.max(-31))) as f64 }
}

/// `UTI_TimespecNetworkToHost()`.
pub fn timespec_network_to_host(src: &NetTimespec) -> Timespec {
    let sec_low = ntohl(src.tv_sec_low);
    let mut sec_high = ntohl(src.tv_sec_high);
    if sec_high == TV_NOHIGHSEC {
        sec_high = 0;
    }
    let nsec = ntohl(src.tv_nsec);
    Timespec { tv_sec: ((sec_high as u64) << 32 | sec_low as u64) as i64, tv_nsec: nsec.min(999999999) as i64 }
}

/// `UTI_TimespecHostToNetwork()`.
pub fn timespec_host_to_network(src: &Timespec) -> NetTimespec {
    NetTimespec {
        tv_nsec: htonl(src.tv_nsec as u32),
        tv_sec_high: htonl(((src.tv_sec as u64) >> 32) as u32),
        tv_sec_low: htonl(src.tv_sec as u32),
    }
}

/// `Integer64` of candm.h, in network order.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Integer64 {
    pub high: u32,
    pub low: u32,
}

/// `UTI_Integer64NetworkToHost()`.
pub fn integer64_network_to_host(i: Integer64) -> u64 {
    (ntohl(i.high) as u64) << 32 | ntohl(i.low) as u64
}

/// `UTI_Integer64HostToNetwork()`.
pub fn integer64_host_to_network(i: u64) -> Integer64 {
    Integer64 { high: htonl((i >> 32) as u32), low: htonl(i as u32) }
}

const FLOAT_EXP_BITS: i32 = 7;
const FLOAT_EXP_MIN: i32 = -(1 << (FLOAT_EXP_BITS - 1));
const FLOAT_EXP_MAX: i32 = -FLOAT_EXP_MIN - 1;
const FLOAT_COEF_BITS: i32 = 32 - FLOAT_EXP_BITS;
const FLOAT_COEF_MIN: i32 = -(1 << (FLOAT_COEF_BITS - 1));
const FLOAT_COEF_MAX: i32 = -FLOAT_COEF_MIN - 1;

/// `UTI_FloatNetworkToHost()`: `f` is the `Float`'s `int32_t`, in network order.
pub fn float_network_to_host(f: u32) -> f64 {
    let x = ntohl(f);
    let mut exp = (x >> FLOAT_COEF_BITS) as i32;
    if exp >= 1 << (FLOAT_EXP_BITS - 1) {
        exp -= 1 << FLOAT_EXP_BITS;
    }
    exp -= FLOAT_COEF_BITS;

    let mut coef = (x % (1u32 << FLOAT_COEF_BITS)) as i32;
    if coef >= 1 << (FLOAT_COEF_BITS - 1) {
        coef -= 1 << FLOAT_COEF_BITS;
    }
    coef as f64 * 2.0f64.powf(exp as f64)
}

/// `UTI_FloatHostToNetwork()`: the `Float`'s `int32_t`, in network order.
pub fn float_host_to_network(x: f64) -> u32 {
    let (x, neg) = if x < 0.0 {
        (-x, 1)
    } else if x >= 0.0 {
        (x, 0)
    } else {
        // Save NaN as zero
        (0.0, 0)
    };
    let (mut exp, mut coef): (i32, i32);

    if x < 1.0e-100 {
        exp = 0;
        coef = 0;
    } else if x > 1.0e100 {
        exp = FLOAT_EXP_MAX;
        coef = FLOAT_COEF_MAX + neg;
    } else {
        exp = cconv::f64_to_i32(x.ln() / std::f64::consts::LN_2 + 1.0);
        coef = cconv::f64_to_i32(x * 2.0f64.powf((-exp + FLOAT_COEF_BITS) as f64) + 0.5);

        assert!(coef > 0);

        // we may need to shift up to two bits down
        while coef > FLOAT_COEF_MAX + neg {
            coef >>= 1;
            exp += 1;
        }

        if exp > FLOAT_EXP_MAX {
            // overflow
            exp = FLOAT_EXP_MAX;
            coef = FLOAT_COEF_MAX + neg;
        } else if exp < FLOAT_EXP_MIN {
            // underflow
            if exp + FLOAT_COEF_BITS >= FLOAT_EXP_MIN {
                coef >>= FLOAT_EXP_MIN - exp;
                exp = FLOAT_EXP_MIN;
            } else {
                exp = 0;
                coef = 0;
            }
        }
    }

    // negate back
    if neg != 0 {
        coef = (((coef as u32).wrapping_neg() << FLOAT_EXP_BITS) >> FLOAT_EXP_BITS) as i32;
    }

    htonl(((exp as u32) << FLOAT_COEF_BITS) | coef as u32)
}

/// `UTI_CmacNameToAlgorithm()`.
pub fn cmac_name_to_algorithm(name: &[u8]) -> i32 {
    match name {
        b"AES128" => crate::cmac::CMC_AES128,
        b"AES256" => crate::cmac::CMC_AES256,
        _ => crate::cmac::CMC_INVALID,
    }
}

/// `UTI_HashNameToAlgorithm()`.
pub fn hash_name_to_algorithm(name: &[u8]) -> i32 {
    use hash::*;
    match name {
        b"MD5" => HSH_MD5,
        b"SHA1" => HSH_SHA1,
        b"SHA256" => HSH_SHA256,
        b"SHA384" => HSH_SHA384,
        b"SHA512" => HSH_SHA512,
        b"SHA3-224" => HSH_SHA3_224,
        b"SHA3-256" => HSH_SHA3_256,
        b"SHA3-384" => HSH_SHA3_384,
        b"SHA3-512" => HSH_SHA3_512,
        b"TIGER" => HSH_TIGER,
        b"WHIRLPOOL" => HSH_WHIRLPOOL,
        _ => HSH_INVALID,
    }
}

/// `UTI_FdSetCloexec()`.
pub fn fd_set_cloexec(fd: i32) -> bool {
    let flags = match sys::fcntl_getfd(fd) {
        Ok(f) => f,
        Err(e) => {
            debug_log!("fcntl() failed : ", sys::strerror(e));
            return false;
        }
    };
    if let Err(e) = sys::fcntl_setfd(fd, flags | libc::FD_CLOEXEC) {
        debug_log!("fcntl() failed : ", sys::strerror(e));
        return false;
    }
    true
}

/// `UTI_PathToDir()`.
pub fn path_to_dir(path: &[u8]) -> Vec<u8> {
    match path.iter().rposition(|&b| b == b'/') {
        None => b".".to_vec(),
        Some(0) => b"/".to_vec(),
        Some(i) => path[..i].to_vec(),
    }
}

/// `create_dir()`.
fn create_dir(p: &[u8], mode: sys::mode_t, uid: sys::uid_t, gid: sys::gid_t) -> bool {
    // See if directory exists
    match sys::stat(p) {
        Err(e) => {
            if e != libc::ENOENT {
                log!(Err, "Could not access ", p, " : ", sys::strerror(e));
                return false;
            }
        }
        Ok(st) => {
            if st.is_dir() {
                return true;
            }
            log!(Err, p, " is not directory");
            return false;
        }
    }

    // Create the directory
    if let Err(e) = sys::mkdir(p, mode) {
        log!(Err, "Could not create directory ", p, " : ", sys::strerror(e));
        return false;
    }

    // Set its owner
    if let Err(e) = sys::lchown(p, uid, gid) {
        log!(Err, "Could not change ownership of ", p, " : ", sys::strerror(e));
        // Don't leave it there with incorrect ownership
        sys::rmdir(p);
        return false;
    }

    true
}

/// `UTI_CreateDirAndParents()`.
pub fn create_dir_and_parents(path: &[u8], mode: sys::mode_t, uid: sys::uid_t, gid: sys::gid_t) -> bool {
    // Don't try to create current directory
    if path == b"." {
        return true;
    }
    // Bytes past a NUL aren't part of the C string.
    let path = &path[..path.iter().position(|&b| b == 0).unwrap_or(path.len())];
    let at = |k: usize| path.get(k).copied().unwrap_or(0);

    let mut p: Vec<u8> = Vec::with_capacity(path.len());
    let mut k = 0usize;
    loop {
        p.push(at(k));
        k += 1;

        if at(k) == b'/' || at(k) == 0 {
            // Check whether its end of string, a trailing / or group of /
            let mut last = true;
            let mut j = k;
            while at(j) != 0 {
                if at(j) != b'/' {
                    // Pick up a / into p[] thru the assignment at the top of the loop
                    k = j - 1;
                    last = false;
                    break;
                }
                j += 1;
            }

            let (m, u, g) = if last { (mode, uid, gid) } else { (0o755, 0, 0) };
            if !create_dir(&p, m, u, g) {
                return false;
            }
            if last {
                break;
            }
        }

        if at(k) == 0 {
            break;
        }
    }
    true
}

/// `UTI_CheckDirPermissions()`.
pub fn check_dir_permissions(path: &[u8], perm: sys::mode_t, uid: sys::uid_t, gid: sys::gid_t) -> bool {
    let st = match sys::stat(path) {
        Ok(st) => st,
        Err(e) => {
            log!(Err, "Could not access ", path, " : ", sys::strerror(e));
            return false;
        }
    };
    if !st.is_dir() {
        log!(Err, path, " is not directory");
        return false;
    }
    if (st.mode & 0o777) & !perm != 0 {
        log!(Err, "Wrong permissions on ", path);
        return false;
    }
    if st.uid != uid {
        log!(Err, "Wrong owner of ", path, " (UID != ", uid, ")");
        return false;
    }
    if st.gid != gid {
        log!(Err, "Wrong owner of ", path, " (GID != ", gid, ")");
        return false;
    }
    true
}

/// `UTI_CheckFilePermissions()`.
pub fn check_file_permissions(path: &[u8], perm: sys::mode_t) -> bool {
    let st = match sys::stat(path) {
        Ok(st) if st.is_reg() => st,
        // Not considered an error
        _ => return true,
    };
    let extra_perm = (st.mode & 0o777) & !perm;
    if extra_perm != 0 {
        let what = if extra_perm & 0o006 != 0 {
            if extra_perm & 0o004 != 0 { "World-readable" } else { "World-writable" }
        } else {
            "Wrong"
        };
        log!(Warn, what, " permissions on ", path);
        return false;
    }
    true
}

/// `UTI_CheckReadOnlyAccess()`.
pub fn check_read_only_access(path: &[u8]) {
    if let Err(e) = sys::access(path, libc::R_OK)
        && e != libc::ENOENT
    {
        log!(Warn, "Missing read access to ", path, " : ", sys::strerror(e));
    }
    if sys::access(path, libc::W_OK).is_ok() {
        log!(Warn, "Having write access to ", path);
    }
}

/// `PATH_MAX`.
const PATH_MAX: usize = 4096;

/// `join_path()`: the path, or `None` (after logging) if it doesn't fit in `PATH_MAX`.
fn join_path(basedir: Option<&[u8]>, name: &[u8], suffix: Option<&[u8]>, severity: Severity) -> Option<Vec<u8>> {
    let (basedir, sep): (&[u8], &[u8]) = match basedir {
        None => (b"", b""),
        Some(d) => (d, b"/"),
    };
    let suffix = suffix.unwrap_or(b"");
    let p = msg!(basedir, sep, name, suffix);
    if p.len() >= PATH_MAX {
        crate::logging::message(severity, msg!("File path ", &p, " too long"));
        return None;
    }
    Some(p)
}

/// `UTI_OpenFile()`: `mode` is one of `rRwWaA` (capital: errors are fatal).
pub fn open_file(
    basedir: Option<&[u8]>,
    name: &[u8],
    suffix: Option<&[u8]>,
    mode: u8,
    perm: sys::mode_t,
) -> Option<File> {
    let mut attempts: u64 = 0;
    let mut warn_attempts: u64 = 100;
    let mut severity = if mode.is_ascii_uppercase() { Severity::Fatal } else { Severity::Err };

    let path = join_path(basedir, name, suffix, severity)?;

    let (flags, file_mode) = match mode {
        b'r' | b'R' => {
            if severity != Severity::Fatal {
                severity = Severity::Debug;
            }
            (libc::O_RDONLY, "r")
        }
        b'w' | b'W' => (libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, "w"),
        b'a' | b'A' => (libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND | libc::O_NOFOLLOW, "a"),
        _ => panic!("UTI_OpenFile mode {mode}"),
    };

    let fd = loop {
        match sys::open(&path, flags, perm) {
            Ok(fd) => break fd,
            Err(libc::EEXIST) => {
                if let Err(e) = sys::unlink(&path) {
                    crate::logging::message(severity, msg!("Could not remove ", &path, " : ", sys::strerror(e)));
                    return None;
                }
                debug_log!("Removed ", &path);
                attempts += 1;
                if attempts == warn_attempts {
                    log!(Warn, "Failing to replace ", &path, " (", attempts, " attempts)");
                    warn_attempts *= 10;
                }
            }
            Err(e) => {
                crate::logging::message(severity, msg!("Could not open ", &path, " : ", sys::strerror(e)));
                return None;
            }
        }
    };

    fd_set_cloexec(fd);

    match sys::fdopen(fd, file_mode) {
        Some(f) => {
            debug_log!("Opened ", &path, " fd=", fd, " mode=", [mode].as_slice());
            Some(f)
        }
        None => {
            let e = sys::errno();
            crate::logging::message(severity, msg!("Could not open ", &path, " : ", sys::strerror(e)));
            sys::close(fd);
            None
        }
    }
}

/// `UTI_RenameTempFile()`.
pub fn rename_temp_file(
    basedir: Option<&[u8]>,
    name: &[u8],
    old_suffix: Option<&[u8]>,
    new_suffix: Option<&[u8]>,
) -> bool {
    let Some(old_path) = join_path(basedir, name, old_suffix, Severity::Err) else { return false };
    let ok = match join_path(basedir, name, new_suffix, Severity::Err) {
        None => false,
        Some(new_path) => match sys::rename(&old_path, &new_path) {
            Ok(()) => {
                debug_log!("Renamed ", &old_path, " to ", &new_path);
                return true;
            }
            Err(e) => {
                log!(Err, "Could not replace ", &new_path, " with ", &old_path, " : ", sys::strerror(e));
                false
            }
        },
    };
    if let Err(e) = sys::unlink(&old_path) {
        log!(Err, "Could not remove ", &old_path, " : ", sys::strerror(e));
    }
    ok
}

/// `UTI_RemoveFile()`.
pub fn remove_file(basedir: Option<&[u8]>, name: &[u8], suffix: Option<&[u8]>) -> bool {
    let Some(path) = join_path(basedir, name, suffix, Severity::Err) else { return false };
    // Avoid logging an error message if the file is not accessible
    if let Err(e) = sys::stat(&path) {
        debug_log!("Could not remove ", &path, " : ", sys::strerror(e));
        return false;
    }
    if let Err(e) = sys::unlink(&path) {
        log!(Err, "Could not remove ", &path, " : ", sys::strerror(e));
        return false;
    }
    debug_log!("Removed ", &path);
    true
}

const DEV_URANDOM: &[u8] = b"/dev/urandom";

struct RandomState {
    urandom_file: Option<File>,
    rand_buf: [u8; 256],
    available: usize,
    disabled: bool,
}

thread_local! {
    static RANDOM: RefCell<RandomState> = const {
        RefCell::new(RandomState { urandom_file: None, rand_buf: [0; 256], available: 0, disabled: false })
    };
}

/// `UTI_GetRandomBytesUrandom()`.
pub fn get_random_bytes_urandom(buf: &mut [u8]) {
    let f = RANDOM.with(|r| r.borrow().urandom_file);
    let f = match f {
        Some(f) => f,
        None => {
            let f = open_file(None, DEV_URANDOM, None, b'R', 0).expect("fatal on failure");
            RANDOM.with(|r| r.borrow_mut().urandom_file = Some(f));
            f
        }
    };
    if f.read(buf) != buf.len() {
        log_fatal!("Can't read from ", DEV_URANDOM);
    }
}

/// `UTI_GetRandomBytes()`: `getrandom()` through a 256-byte buffer, used from its end,
/// falling back to `/dev/urandom`.
pub fn get_random_bytes(buf: &mut [u8]) {
    let mut i = 0;
    let complete = RANDOM.with(|r| {
        let mut r = r.borrow_mut();
        while i < buf.len() {
            if r.available == 0 {
                if r.disabled {
                    break;
                }
                let mut b = [0u8; 256];
                if sys::getrandom_nonblock(&mut b) != 256 {
                    r.disabled = true;
                    break;
                }
                r.rand_buf = b;
                r.available = 256;
            }
            r.available -= 1;
            buf[i] = r.rand_buf[r.available];
            i += 1;
        }
        i == buf.len()
    });
    if !complete {
        get_random_bytes_urandom(buf);
    }
}

/// `UTI_ResetGetRandomFunctions()`.
pub fn reset_get_random_functions() {
    if let Some(f) = RANDOM.with(|r| r.borrow_mut().urandom_file.take()) {
        f.close();
    }
    RANDOM.with(|r| r.borrow_mut().available = 0);
}

/// `UTI_BytesToHex()`: the hex string, or `None` if it doesn't fit in `hex_len`
/// bytes (with its NUL).
pub fn bytes_to_hex(buf: &[u8], hex_len: usize) -> Option<Vec<u8>> {
    if hex_len < 1 {
        return None;
    }
    let mut hex = Vec::new();
    for &b in buf {
        if hex.len() + 2 >= hex_len {
            return None;
        }
        hex.extend_from_slice(format!("{b:02X}").as_bytes());
    }
    Some(hex)
}

/// `UTI_HexToBytes()`: the bytes (at most `len`), or `None` (C's 0) if `hex` isn't
/// all pairs of hex digits that fit.
pub fn hex_to_bytes(hex: &[u8], len: usize) -> Option<Vec<u8>> {
    let hex = &hex[..hex.iter().position(|&b| b == 0).unwrap_or(hex.len())];
    let mut out = Vec::new();
    let mut h = 0;
    while out.len() < len && h < hex.len() {
        if h + 1 >= hex.len() {
            return None;
        }
        let pair = &hex[h..h + 2];
        h += 2;
        // strtol(byte, &p, 16) must use both characters.
        let (v, used, _) = sys::strtol(pair, 16);
        if used != 2 {
            return None;
        }
        out.push(v as u8);
    }
    if h == hex.len() && !out.is_empty() { Some(out) } else { None }
}

/// C's `isspace()` in the C locale.
pub fn isspace(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `UTI_SplitString()`: the words (at most `max_saved_words` kept) and their count.
pub fn split_string(s: &[u8], max_saved_words: usize) -> (Vec<Vec<u8>>, usize) {
    let mut words = Vec::new();
    let mut count = 0;
    let mut i = 0;
    loop {
        while i < s.len() && isspace(s[i]) {
            i += 1;
        }
        if i >= s.len() || s[i] == 0 {
            break;
        }
        let start = i;
        while i < s.len() && s[i] != 0 && !isspace(s[i]) {
            i += 1;
        }
        if count < max_saved_words {
            words.push(s[start..i].to_vec());
        }
        count += 1;
        if i < s.len() && s[i] == 0 {
            break;
        }
    }
    (words, count)
}

/// `UTI_IsMemoryEqual()` (Nettle's `memeql_sec`).
pub fn is_memory_equal(a: &[u8], b: &[u8], len: usize) -> bool {
    sys::nettle::memeql_sec(&a[..len], &b[..len])
}

/// `UTI_SetQuitSignalsHandler()`: `handler` for SIGINT, SIGTERM, SIGQUIT and SIGHUP,
/// and for SIGPIPE too unless `ignore_sigpipe`, which ignores it.
pub fn set_quit_signals_handler(handler: extern "C" fn(libc::c_int), ignore_sigpipe: bool) {
    set_quit_signals_action(handler as usize, ignore_sigpipe);
}

/// `UTI_SetQuitSignalsHandler(SIG_IGN, ignore_sigpipe)`.
pub fn ignore_quit_signals(ignore_sigpipe: bool) {
    set_quit_signals_action(libc::SIG_IGN, ignore_sigpipe);
}

fn set_quit_signals_action(handler: libc::sighandler_t, ignore_sigpipe: bool) {
    // SAFETY: a zeroed sigaction is valid; the calls get valid pointers.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler;
        sa.sa_flags = libc::SA_RESTART;
        if libc::sigemptyset(&mut sa.sa_mask) < 0 {
            crate::log_fatal!("sigemptyset() failed");
        }
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGQUIT, libc::SIGHUP] {
            if libc::sigaction(sig, &sa, std::ptr::null_mut()) < 0 {
                crate::log_fatal!("sigaction(", sig, ") failed");
            }
        }
        if ignore_sigpipe {
            sa.sa_sigaction = libc::SIG_IGN;
        }
        if libc::sigaction(libc::SIGPIPE, &sa, std::ptr::null_mut()) < 0 {
            crate::log_fatal!("sigaction(", libc::SIGPIPE, ") failed");
        }
    }
}

/// `UTI_DropRoot()`.
pub fn drop_root(uid: libc::uid_t, gid: libc::gid_t) {
    // SAFETY: plain syscalls.
    unsafe {
        // Drop supplementary groups
        if libc::setgroups(0, std::ptr::null()) != 0 {
            crate::log_fatal!("setgroups() failed : ", crate::sys::strerror(crate::sys::errno()));
        }
        // Set effective, saved and real group ID
        if libc::setgid(gid) != 0 {
            crate::log_fatal!("setgid(", gid, ") failed : ", crate::sys::strerror(crate::sys::errno()));
        }
        // Set effective, saved and real user ID
        if libc::setuid(uid) != 0 {
            crate::log_fatal!("setuid(", uid, ") failed : ", crate::sys::strerror(crate::sys::errno()));
        }
    }
    crate::debug_log!("Dropped root privileges: UID ", uid, " GID ", gid);
}
