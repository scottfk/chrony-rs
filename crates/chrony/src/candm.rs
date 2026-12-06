//! `candm.h`: the command and monitoring protocol between chronyc and chronyd.
//!
//! The messages are `#[repr(C)]` structs laid out as C lays them out (the tests check
//! every offset against the C headers), with every field kept as raw network-order
//! bits, as in C: the code converts with `ntohl()` and friends where C does. A
//! message's `data` union is a byte array; [`Pod`] reads and writes its variants.

use crate::addressing::IpAddr;
use crate::util::{Integer64, NetTimespec};

/// Plain data: any bytes are a valid value, and there's no implicit padding.
///
/// # Safety
/// Implement only for `#[repr(C)]` types made of integers and arrays of them, with
/// no padding between or after the fields.
pub unsafe trait Pod: Copy + Sized {
    /// The value's bytes.
    fn as_bytes(&self) -> &[u8] {
        // SAFETY: Pod types have no padding, so every byte is initialized.
        unsafe { std::slice::from_raw_parts((self as *const Self).cast(), size_of::<Self>()) }
    }

    /// The value's bytes, writable (any bytes are a valid value).
    fn as_bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: as above, and any bytes written are a valid Pod.
        unsafe { std::slice::from_raw_parts_mut((self as *mut Self).cast(), size_of::<Self>()) }
    }

    /// A value read from the start of `b` (zeros where `b` is shorter).
    fn from_bytes(b: &[u8]) -> Self {
        let mut buf = vec![0u8; size_of::<Self>()];
        let n = b.len().min(buf.len());
        buf[..n].copy_from_slice(&b[..n]);
        // SAFETY: the buffer has size_of::<Self>() bytes, and any bytes are a valid Pod.
        unsafe { std::ptr::read_unaligned(buf.as_ptr().cast()) }
    }

    /// All zeros.
    fn zeroed() -> Self {
        Self::from_bytes(&[])
    }
}

macro_rules! pod {
    ($($t:ty),* $(,)?) => {
        // SAFETY: each is #[repr(C)], of integers only, without padding (checked by
        // the layout test against C's).
        $(unsafe impl Pod for $t {})*
    };
}

pub const DEFAULT_CANDM_PORT: i32 = 323;

pub const REQ_ONLINE: u16 = 1;
pub const REQ_OFFLINE: u16 = 2;
pub const REQ_BURST: u16 = 3;
pub const REQ_MODIFY_MINPOLL: u16 = 4;
pub const REQ_MODIFY_MAXPOLL: u16 = 5;
pub const REQ_DUMP: u16 = 6;
pub const REQ_MODIFY_MAXDELAY: u16 = 7;
pub const REQ_MODIFY_MAXDELAYRATIO: u16 = 8;
pub const REQ_MODIFY_MAXUPDATESKEW: u16 = 9;
pub const REQ_LOGON: u16 = 10;
pub const REQ_SETTIME: u16 = 11;
pub const REQ_LOCAL: u16 = 12;
pub const REQ_MANUAL: u16 = 13;
pub const REQ_N_SOURCES: u16 = 14;
pub const REQ_SOURCE_DATA: u16 = 15;
pub const REQ_REKEY: u16 = 16;
pub const REQ_ALLOW: u16 = 17;
pub const REQ_ALLOWALL: u16 = 18;
pub const REQ_DENY: u16 = 19;
pub const REQ_DENYALL: u16 = 20;
pub const REQ_CMDALLOW: u16 = 21;
pub const REQ_CMDALLOWALL: u16 = 22;
pub const REQ_CMDDENY: u16 = 23;
pub const REQ_CMDDENYALL: u16 = 24;
pub const REQ_ACCHECK: u16 = 25;
pub const REQ_CMDACCHECK: u16 = 26;
pub const REQ_ADD_SERVER: u16 = 27;
pub const REQ_ADD_PEER: u16 = 28;
pub const REQ_DEL_SOURCE: u16 = 29;
pub const REQ_WRITERTC: u16 = 30;
pub const REQ_DFREQ: u16 = 31;
pub const REQ_DOFFSET: u16 = 32;
pub const REQ_TRACKING: u16 = 33;
pub const REQ_SOURCESTATS: u16 = 34;
pub const REQ_RTCREPORT: u16 = 35;
pub const REQ_TRIMRTC: u16 = 36;
pub const REQ_CYCLELOGS: u16 = 37;
pub const REQ_SUBNETS_ACCESSED: u16 = 38;
pub const REQ_CLIENT_ACCESSES: u16 = 39;
pub const REQ_CLIENT_ACCESSES_BY_INDEX: u16 = 40;
pub const REQ_MANUAL_LIST: u16 = 41;
pub const REQ_MANUAL_DELETE: u16 = 42;
pub const REQ_MAKESTEP: u16 = 43;
pub const REQ_ACTIVITY: u16 = 44;
pub const REQ_MODIFY_MINSTRATUM: u16 = 45;
pub const REQ_MODIFY_POLLTARGET: u16 = 46;
pub const REQ_MODIFY_MAXDELAYDEVRATIO: u16 = 47;
pub const REQ_RESELECT: u16 = 48;
pub const REQ_RESELECTDISTANCE: u16 = 49;
pub const REQ_MODIFY_MAKESTEP: u16 = 50;
pub const REQ_SMOOTHING: u16 = 51;
pub const REQ_SMOOTHTIME: u16 = 52;
pub const REQ_REFRESH: u16 = 53;
pub const REQ_SERVER_STATS: u16 = 54;
pub const REQ_CLIENT_ACCESSES_BY_INDEX2: u16 = 55;
pub const REQ_LOCAL2: u16 = 56;
pub const REQ_NTP_DATA: u16 = 57;
pub const REQ_ADD_SERVER2: u16 = 58;
pub const REQ_ADD_PEER2: u16 = 59;
pub const REQ_ADD_SERVER3: u16 = 60;
pub const REQ_ADD_PEER3: u16 = 61;
pub const REQ_SHUTDOWN: u16 = 62;
pub const REQ_ONOFFLINE: u16 = 63;
pub const REQ_ADD_SOURCE: u16 = 64;
pub const REQ_NTP_SOURCE_NAME: u16 = 65;
pub const REQ_RESET_SOURCES: u16 = 66;
pub const REQ_AUTH_DATA: u16 = 67;
pub const REQ_CLIENT_ACCESSES_BY_INDEX3: u16 = 68;
pub const REQ_SELECT_DATA: u16 = 69;
pub const REQ_RELOAD_SOURCES: u16 = 70;
pub const REQ_DOFFSET2: u16 = 71;
pub const REQ_MODIFY_SELECTOPTS: u16 = 72;
pub const REQ_MODIFY_OFFSET: u16 = 73;
pub const REQ_LOCAL3: u16 = 74;
pub const REQ_ADD_SOURCE2: u16 = 75;
pub const N_REQUEST_TYPES: u16 = 76;

/// `TV_NOHIGHSEC`.
pub const TV_NOHIGHSEC: u32 = 0x7fffffff;

/// `Float`: the `int32_t` in network order.
pub type Float = u32;

/// `IPAddr` as it's sent: the union makes it 4-byte aligned.
#[repr(C, align(4))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WireIpAddr {
    pub addr: [u8; 16],
    pub family: u16,
    pub pad: u16,
}

impl From<IpAddr> for WireIpAddr {
    fn from(ip: IpAddr) -> WireIpAddr {
        WireIpAddr { addr: ip.addr, family: ip.family, pad: ip.pad }
    }
}

impl From<WireIpAddr> for IpAddr {
    fn from(ip: WireIpAddr) -> IpAddr {
        IpAddr { addr: ip.addr, family: ip.family, pad: ip.pad }
    }
}

macro_rules! wire_struct {
    ($(#[$m:meta])* $name:ident { $($field:ident : $ty:ty),* $(,)? }) => {
        $(#[$m])*
        #[repr(C)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $name {
            $(pub $field: $ty,)*
        }
        pod!($name);
    };
}

pod!(WireIpAddr, NetTimespec, Integer64);

wire_struct!(ReqNull { eor: i32 });
wire_struct!(ReqOnline { mask: WireIpAddr, address: WireIpAddr, eor: i32 });
wire_struct!(ReqOffline { mask: WireIpAddr, address: WireIpAddr, eor: i32 });
wire_struct!(ReqBurst { mask: WireIpAddr, address: WireIpAddr, n_good_samples: i32, n_total_samples: i32, eor: i32 });
wire_struct!(ReqModifyMinpoll { address: WireIpAddr, new_minpoll: i32, eor: i32 });
wire_struct!(ReqModifyMaxpoll { address: WireIpAddr, new_maxpoll: i32, eor: i32 });
wire_struct!(ReqDump { pad: i32, eor: i32 });
wire_struct!(ReqModifyMaxdelay { address: WireIpAddr, new_max_delay: Float, eor: i32 });
wire_struct!(ReqModifyMaxdelayratio { address: WireIpAddr, new_max_delay_ratio: Float, eor: i32 });
wire_struct!(ReqModifyMaxdelaydevratio { address: WireIpAddr, new_max_delay_dev_ratio: Float, eor: i32 });
wire_struct!(ReqModifyMinstratum { address: WireIpAddr, new_min_stratum: i32, eor: i32 });
wire_struct!(ReqModifyPolltarget { address: WireIpAddr, new_poll_target: i32, eor: i32 });
wire_struct!(ReqModifyMaxupdateskew { new_max_update_skew: Float, eor: i32 });
wire_struct!(ReqModifyMakestep { limit: i32, threshold: Float, eor: i32 });
wire_struct!(ReqSettime { ts: NetTimespec, eor: i32 });
wire_struct!(ReqLocal {
    on_off: i32,
    stratum: i32,
    distance: Float,
    orphan: i32,
    activate: Float,
    wait_synced: Float,
    wait_unsynced: Float,
    eor: i32,
});
wire_struct!(ReqManual { option: i32, eor: i32 });
wire_struct!(ReqSourceData { index: i32, eor: i32 });
wire_struct!(ReqAllowDeny { ip: WireIpAddr, subnet_bits: i32, eor: i32 });
wire_struct!(ReqAcCheck { ip: WireIpAddr, eor: i32 });

pub const REQ_ADDSRC_SERVER: u32 = 1;
pub const REQ_ADDSRC_PEER: u32 = 2;
pub const REQ_ADDSRC_POOL: u32 = 3;

pub const REQ_ADDSRC_ONLINE: u32 = 0x1;
pub const REQ_ADDSRC_AUTOOFFLINE: u32 = 0x2;
pub const REQ_ADDSRC_IBURST: u32 = 0x4;
pub const REQ_ADDSRC_PREFER: u32 = 0x8;
pub const REQ_ADDSRC_NOSELECT: u32 = 0x10;
pub const REQ_ADDSRC_TRUST: u32 = 0x20;
pub const REQ_ADDSRC_REQUIRE: u32 = 0x40;
pub const REQ_ADDSRC_INTERLEAVED: u32 = 0x80;
pub const REQ_ADDSRC_BURST: u32 = 0x100;
pub const REQ_ADDSRC_NTS: u32 = 0x200;
pub const REQ_ADDSRC_COPY: u32 = 0x400;
pub const REQ_ADDSRC_IPV4: u32 = 0x800;
pub const REQ_ADDSRC_IPV6: u32 = 0x1000;
pub const REQ_ADDSRC_EF_NET_CORRECTION: u32 = 0x10000;
pub const REQ_ADDSRC_EF_EXP_MONO_ROOT: u32 = 0x80000000;

wire_struct!(ReqNtpSource {
    type_: u32,
    name: [u8; 256],
    port: u32,
    minpoll: i32,
    maxpoll: i32,
    presend_minpoll: i32,
    min_stratum: u32,
    poll_target: u32,
    version: u32,
    max_sources: u32,
    min_samples: i32,
    max_samples: i32,
    max_unreach: i32,
    filter_length: i32,
    authkey: u32,
    nts_port: u32,
    cert_set: u32,
    max_nts_retry: i32,
    max_delay: Float,
    max_delay_ratio: Float,
    max_delay_dev_ratio: Float,
    max_delay_quant: Float,
    min_delay: Float,
    asymmetry: Float,
    offset: Float,
    flags: u32,
    reserved: [u32; 8],
    eor: i32,
});
wire_struct!(ReqDelSource { ip_addr: WireIpAddr, eor: i32 });
wire_struct!(ReqDfreq { dfreq: Float, eor: i32 });
wire_struct!(ReqDoffset { doffset: Float, eor: i32 });
wire_struct!(ReqSourcestats { index: u32, eor: i32 });

/// `MAX_CLIENT_ACCESSES`.
pub const MAX_CLIENT_ACCESSES: usize = 8;

wire_struct!(ReqClientAccessesByIndex { first_index: u32, n_clients: u32, min_hits: u32, reset: u32, eor: i32 });
wire_struct!(ReqManualDelete { index: i32, eor: i32 });
wire_struct!(ReqReselectDistance { distance: Float, eor: i32 });

pub const REQ_SMOOTHTIME_RESET: i32 = 0;
pub const REQ_SMOOTHTIME_ACTIVATE: i32 = 1;

wire_struct!(ReqSmoothTime { option: i32, eor: i32 });
wire_struct!(ReqNtpData { ip_addr: WireIpAddr, eor: i32 });
wire_struct!(ReqNtpSourceName { ip_addr: WireIpAddr, eor: i32 });
wire_struct!(ReqAuthData { ip_addr: WireIpAddr, eor: i32 });
wire_struct!(ReqSelectData { index: u32, eor: i32 });
wire_struct!(ReqModifySelectOpts { address: WireIpAddr, ref_id: u32, mask: u32, options: u32, eor: i32 });
wire_struct!(ReqModifyOffset { address: WireIpAddr, ref_id: u32, new_offset: Float, eor: i32 });

pub const PKT_TYPE_CMD_REQUEST: u8 = 1;
pub const PKT_TYPE_CMD_REPLY: u8 = 2;

pub const PROTO_VERSION_NUMBER: u8 = 6;
pub const PROTO_VERSION_MISMATCH_COMPAT_SERVER: u8 = 5;
pub const PROTO_VERSION_MISMATCH_COMPAT_CLIENT: u8 = 4;
pub const PROTO_VERSION_PADDING: u8 = 6;
pub const MAX_PADDING_LENGTH: usize = 484;

/// The size of `CMD_Request`'s `data` union: its largest member.
pub const REQ_DATA_SIZE: usize = size_of::<ReqNtpSource>();

/// `CMD_Request`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmdRequest {
    pub version: u8,
    pub pkt_type: u8,
    pub res1: u8,
    pub res2: u8,
    pub command: u16,
    pub attempt: u16,
    pub sequence: u32,
    pub pad1: u32,
    pub pad2: u32,
    pub data: [u8; REQ_DATA_SIZE],
    pub padding: [u8; MAX_PADDING_LENGTH],
}
pod!(CmdRequest);

/// The offset of `CMD_Request`'s `data`.
pub const REQ_HEADER_LENGTH: usize = std::mem::offset_of!(CmdRequest, data);

impl CmdRequest {
    /// The `data` union as `T`.
    pub fn get<T: Pod>(&self) -> T {
        T::from_bytes(&self.data)
    }

    /// Store `v` at the start of the `data` union.
    pub fn set<T: Pod>(&mut self, v: &T) {
        let b = v.as_bytes();
        self.data[..b.len()].copy_from_slice(b);
    }
}

pub const RPY_NULL: u16 = 1;
pub const RPY_N_SOURCES: u16 = 2;
pub const RPY_SOURCE_DATA: u16 = 3;
pub const RPY_MANUAL_TIMESTAMP: u16 = 4;
pub const RPY_TRACKING: u16 = 5;
pub const RPY_SOURCESTATS: u16 = 6;
pub const RPY_RTC: u16 = 7;
pub const RPY_SUBNETS_ACCESSED: u16 = 8;
pub const RPY_CLIENT_ACCESSES: u16 = 9;
pub const RPY_CLIENT_ACCESSES_BY_INDEX: u16 = 10;
pub const RPY_MANUAL_LIST: u16 = 11;
pub const RPY_ACTIVITY: u16 = 12;
pub const RPY_SMOOTHING: u16 = 13;
pub const RPY_SERVER_STATS: u16 = 14;
pub const RPY_CLIENT_ACCESSES_BY_INDEX2: u16 = 15;
pub const RPY_NTP_DATA: u16 = 16;
pub const RPY_MANUAL_TIMESTAMP2: u16 = 17;
pub const RPY_MANUAL_LIST2: u16 = 18;
pub const RPY_NTP_SOURCE_NAME: u16 = 19;
pub const RPY_AUTH_DATA: u16 = 20;
pub const RPY_CLIENT_ACCESSES_BY_INDEX3: u16 = 21;
pub const RPY_SERVER_STATS2: u16 = 22;
pub const RPY_SELECT_DATA: u16 = 23;
pub const RPY_SERVER_STATS3: u16 = 24;
pub const RPY_SERVER_STATS4: u16 = 25;
pub const RPY_NTP_DATA2: u16 = 26;
pub const N_REPLY_TYPES: u16 = 27;

pub const STT_SUCCESS: u16 = 0;
pub const STT_FAILED: u16 = 1;
pub const STT_UNAUTH: u16 = 2;
pub const STT_INVALID: u16 = 3;
pub const STT_NOSUCHSOURCE: u16 = 4;
pub const STT_INVALIDTS: u16 = 5;
pub const STT_NOTENABLED: u16 = 6;
pub const STT_BADSUBNET: u16 = 7;
pub const STT_ACCESSALLOWED: u16 = 8;
pub const STT_ACCESSDENIED: u16 = 9;
pub const STT_NOHOSTACCESS: u16 = 10;
pub const STT_SOURCEALREADYKNOWN: u16 = 11;
pub const STT_TOOMANYSOURCES: u16 = 12;
pub const STT_NORTC: u16 = 13;
pub const STT_BADRTCFILE: u16 = 14;
pub const STT_INACTIVE: u16 = 15;
pub const STT_BADSAMPLE: u16 = 16;
pub const STT_INVALIDAF: u16 = 17;
pub const STT_BADPKTVERSION: u16 = 18;
pub const STT_BADPKTLENGTH: u16 = 19;
pub const STT_INVALIDNAME: u16 = 21;

wire_struct!(RpyNull { eor: i32 });
wire_struct!(RpyNSources { n_sources: u32, eor: i32 });

pub const RPY_SD_MD_CLIENT: u16 = 0;
pub const RPY_SD_MD_PEER: u16 = 1;
pub const RPY_SD_MD_REF: u16 = 2;

pub const RPY_SD_ST_SELECTED: u16 = 0;
pub const RPY_SD_ST_NONSELECTABLE: u16 = 1;
pub const RPY_SD_ST_FALSETICKER: u16 = 2;
pub const RPY_SD_ST_JITTERY: u16 = 3;
pub const RPY_SD_ST_UNSELECTED: u16 = 4;
pub const RPY_SD_ST_SELECTABLE: u16 = 5;

wire_struct!(RpySourceData {
    ip_addr: WireIpAddr,
    poll: i16,
    stratum: u16,
    state: u16,
    mode: u16,
    flags: u16,
    reachability: u16,
    since_sample: u32,
    orig_latest_meas: Float,
    latest_meas: Float,
    latest_meas_err: Float,
    eor: i32,
});
wire_struct!(RpyTracking {
    ref_id: u32,
    ip_addr: WireIpAddr,
    stratum: u16,
    leap_status: u16,
    ref_time: NetTimespec,
    current_correction: Float,
    last_offset: Float,
    rms_offset: Float,
    freq_ppm: Float,
    resid_freq_ppm: Float,
    skew_ppm: Float,
    root_delay: Float,
    root_dispersion: Float,
    last_update_interval: Float,
    eor: i32,
});
wire_struct!(RpySourcestats {
    ref_id: u32,
    ip_addr: WireIpAddr,
    n_samples: u32,
    n_runs: u32,
    span_seconds: u32,
    sd: Float,
    resid_freq_ppm: Float,
    skew_ppm: Float,
    est_offset: Float,
    est_offset_err: Float,
    eor: i32,
});
wire_struct!(RpyRtc {
    ref_time: NetTimespec,
    n_samples: u16,
    n_runs: u16,
    span_seconds: u32,
    rtc_seconds_fast: Float,
    rtc_gain_rate_ppm: Float,
    eor: i32,
});
wire_struct!(RpyManualTimestamp { offset: Float, dfreq_ppm: Float, new_afreq_ppm: Float, eor: i32 });
wire_struct!(RpyClientAccessesClient {
    ip: WireIpAddr,
    ntp_hits: u32,
    nke_hits: u32,
    cmd_hits: u32,
    ntp_drops: u32,
    nke_drops: u32,
    cmd_drops: u32,
    ntp_interval: i8,
    nke_interval: i8,
    cmd_interval: i8,
    ntp_timeout_interval: i8,
    last_ntp_hit_ago: u32,
    last_nke_hit_ago: u32,
    last_cmd_hit_ago: u32,
});
wire_struct!(RpyClientAccessesByIndex {
    n_indices: u32,
    next_index: u32,
    n_clients: u32,
    clients: [RpyClientAccessesClient; MAX_CLIENT_ACCESSES],
    eor: i32,
});
wire_struct!(RpyServerStats {
    ntp_hits: Integer64,
    nke_hits: Integer64,
    cmd_hits: Integer64,
    ntp_drops: Integer64,
    nke_drops: Integer64,
    cmd_drops: Integer64,
    log_drops: Integer64,
    ntp_auth_hits: Integer64,
    ntp_interleaved_hits: Integer64,
    ntp_timestamps: Integer64,
    ntp_span_seconds: Integer64,
    ntp_daemon_rx_timestamps: Integer64,
    ntp_daemon_tx_timestamps: Integer64,
    ntp_kernel_rx_timestamps: Integer64,
    ntp_kernel_tx_timestamps: Integer64,
    ntp_hw_rx_timestamps: Integer64,
    ntp_hw_tx_timestamps: Integer64,
    reserved: [Integer64; 4],
    eor: i32,
});

/// `MAX_MANUAL_LIST_SAMPLES`.
pub const MAX_MANUAL_LIST_SAMPLES: usize = 16;

wire_struct!(RpyManualListSample { when: NetTimespec, slewed_offset: Float, orig_offset: Float, residual: Float });
wire_struct!(RpyManualList { n_samples: u32, samples: [RpyManualListSample; MAX_MANUAL_LIST_SAMPLES], eor: i32 });
wire_struct!(RpyActivity {
    online: i32,
    offline: i32,
    burst_online: i32,
    burst_offline: i32,
    unresolved: i32,
    eor: i32
});

pub const RPY_SMT_FLAG_ACTIVE: u32 = 0x1;
pub const RPY_SMT_FLAG_LEAPONLY: u32 = 0x2;

wire_struct!(RpySmoothing {
    flags: u32,
    offset: Float,
    freq_ppm: Float,
    wander_ppm: Float,
    last_update_ago: Float,
    remaining_time: Float,
    eor: i32,
});

pub const RPY_NTP_FLAGS_TESTS: u16 = 0x3ff;
pub const RPY_NTP_FLAG_INTERLEAVED: u16 = 0x4000;
pub const RPY_NTP_FLAG_AUTHENTICATED: u16 = 0x8000;

wire_struct!(RpyNtpData {
    remote_addr: WireIpAddr,
    local_addr: WireIpAddr,
    remote_port: u16,
    leap: u8,
    version: u8,
    mode: u8,
    stratum: u8,
    poll: i8,
    precision: i8,
    root_delay: Float,
    root_dispersion: Float,
    ref_id: u32,
    ref_time: NetTimespec,
    offset: Float,
    peer_delay: Float,
    peer_dispersion: Float,
    response_time: Float,
    jitter_asymmetry: Float,
    flags: u16,
    tx_tss_char: u8,
    rx_tss_char: u8,
    total_tx_count: u32,
    total_rx_count: u32,
    total_valid_count: u32,
    total_good_count: u32,
    total_kernel_tx_ts: u32,
    total_kernel_rx_ts: u32,
    total_hw_tx_ts: u32,
    total_hw_rx_ts: u32,
    reserved: [u32; 4],
    eor: i32,
});
wire_struct!(RpyNtpSourceName { name: [u8; 256], eor: i32 });

pub const RPY_AD_MD_NONE: u16 = 0;
pub const RPY_AD_MD_SYMMETRIC: u16 = 1;
pub const RPY_AD_MD_NTS: u16 = 2;

wire_struct!(RpyAuthData {
    mode: u16,
    key_type: u16,
    key_id: u32,
    key_length: u16,
    ke_attempts: u16,
    last_ke_ago: u32,
    cookies: u16,
    cookie_length: u16,
    nak: u16,
    pad: u16,
    eor: i32,
});

pub const RPY_SD_OPTION_NOSELECT: u16 = 0x1;
pub const RPY_SD_OPTION_PREFER: u16 = 0x2;
pub const RPY_SD_OPTION_TRUST: u16 = 0x4;
pub const RPY_SD_OPTION_REQUIRE: u16 = 0x8;

wire_struct!(RpySelectData {
    ref_id: u32,
    ip_addr: WireIpAddr,
    state_char: u8,
    authentication: u8,
    leap: u8,
    pad: u8,
    conf_options: u16,
    eff_options: u16,
    last_sample_ago: u32,
    score: Float,
    lo_limit: Float,
    hi_limit: Float,
    eor: i32,
});

/// The size of `CMD_Reply`'s `data` union: its largest member.
pub const RPY_DATA_SIZE: usize = size_of::<RpyClientAccessesByIndex>();

/// `CMD_Reply`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmdReply {
    pub version: u8,
    pub pkt_type: u8,
    pub res1: u8,
    pub res2: u8,
    pub command: u16,
    pub reply: u16,
    pub status: u16,
    pub pad1: u16,
    pub pad2: u16,
    pub pad3: u16,
    pub sequence: u32,
    pub pad4: u32,
    pub pad5: u32,
    pub data: [u8; RPY_DATA_SIZE],
}
pod!(CmdReply);

/// The offset of `CMD_Reply`'s `data`.
pub const RPY_HEADER_LENGTH: usize = std::mem::offset_of!(CmdReply, data);

impl CmdReply {
    /// The `data` union as `T`.
    pub fn get<T: Pod>(&self) -> T {
        T::from_bytes(&self.data)
    }

    /// Store `v` at the start of the `data` union.
    pub fn set<T: Pod>(&mut self, v: &T) {
        let b = v.as_bytes();
        self.data[..b.len()].copy_from_slice(b);
    }
}

/// The largest data members, checked at compile time.
const _: () = {
    assert!(size_of::<ReqNtpSource>() >= size_of::<ReqLocal>());
    assert!(size_of::<RpyClientAccessesByIndex>() >= size_of::<RpyServerStats>());
    assert!(size_of::<RpyClientAccessesByIndex>() >= size_of::<RpyManualList>());
    assert!(size_of::<RpyClientAccessesByIndex>() >= size_of::<RpyNtpData>());
    assert!(size_of::<RpyClientAccessesByIndex>() >= size_of::<RpyNtpSourceName>());
};
