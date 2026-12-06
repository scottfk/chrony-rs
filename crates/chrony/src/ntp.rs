//! `ntp.h`: NTP protocol constants and types.

/// The UDP port number used by NTP.
pub const NTP_PORT: i32 = 123;

/// The NTP protocol version that we support.
pub const NTP_VERSION: i32 = 4;

/// Maximum stratum number (infinity).
pub const NTP_MAX_STRATUM: i32 = 16;

/// Invalid stratum number.
pub const NTP_INVALID_STRATUM: i32 = 0;

/// The minimum and maximum supported length of MAC.
pub const NTP_MIN_MAC_LENGTH: usize = 4 + 16;
pub const NTP_MAX_MAC_LENGTH: usize = 4 + crate::hash::MAX_HASH_LENGTH;

/// The minimum valid length of an extension field.
pub const NTP_MIN_EF_LENGTH: usize = 16;

/// The maximum assumed length of all extension fields in a packet, including a MAC.
pub const NTP_MAX_EXTENSIONS_LENGTH: usize = 1024 + NTP_MAX_MAC_LENGTH;

/// The maximum length of MAC in NTPv4 packets which allows deterministic parsing of
/// extension fields (RFC 7822).
pub const NTP_MAX_V4_MAC_LENGTH: usize = 4 + 20;

/// `NTP_HEADER_LENGTH`.
pub const NTP_HEADER_LENGTH: usize = 48;

/// `sizeof (NTP_Packet)`.
pub const NTP_PACKET_SIZE: usize = NTP_HEADER_LENGTH + NTP_MAX_EXTENSIONS_LENGTH;

/// `NTP_Leap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtpLeap {
    Normal = 0,
    InsertSecond = 1,
    DeleteSecond = 2,
    Unsynchronised = 3,
}

impl NtpLeap {
    /// From the two leap bits.
    pub fn from_bits(b: u8) -> NtpLeap {
        match b & 3 {
            0 => NtpLeap::Normal,
            1 => NtpLeap::InsertSecond,
            2 => NtpLeap::DeleteSecond,
            _ => NtpLeap::Unsynchronised,
        }
    }
}

/// `NTP_Mode`.
pub const MODE_UNDEFINED: i32 = 0;
pub const MODE_ACTIVE: i32 = 1;
pub const MODE_PASSIVE: i32 = 2;
pub const MODE_CLIENT: i32 = 3;
pub const MODE_SERVER: i32 = 4;
pub const MODE_BROADCAST: i32 = 5;

/// `NTP_LVM_TO_LEAP()`.
pub fn lvm_to_leap(lvm: u8) -> u8 {
    (lvm >> 6) & 0x3
}

/// `NTP_LVM_TO_VERSION()`.
pub fn lvm_to_version(lvm: u8) -> i32 {
    ((lvm >> 3) & 0x7) as i32
}

/// `NTP_LVM_TO_MODE()`.
pub fn lvm_to_mode(lvm: u8) -> i32 {
    (lvm & 0x7) as i32
}

/// `NTP_LVM()`.
pub fn lvm(leap: i32, version: i32, mode: i32) -> u8 {
    (((leap << 6) & 0xc0) | ((version << 3) & 0x38) | (mode & 0x07)) as u8
}

/// Special reference IDs.
pub const NTP_REFID_UNSYNC: u32 = 0x0;
pub const NTP_REFID_LOCAL: u32 = 0x7F7F0101; // 127.127.1.1
pub const NTP_REFID_SMOOTH: u32 = 0x7F7F01FF; // 127.127.1.255

/// Non-authentication extension fields and their internal flags.
pub const NTP_EF_NET_CORRECTION: u16 = 0x010A;
pub const NTP_EF_EXP_MONO_ROOT: u16 = 0xF323;
pub const NTP_EF_FLAG_NET_CORRECTION: i32 = 0x1;
pub const NTP_EF_FLAG_EXP_MONO_ROOT: i32 = 0x2;
pub const NTP_EF_EXP_MONO_ROOT_MAGIC: u32 = 0xF5BEDD9A;

/// Authentication extension fields.
pub const NTP_EF_NTS_UNIQUE_IDENTIFIER: u16 = 0x0104;
pub const NTP_EF_NTS_COOKIE: u16 = 0x0204;
pub const NTP_EF_NTS_COOKIE_PLACEHOLDER: u16 = 0x0304;
pub const NTP_EF_NTS_AUTH_AND_EEF: u16 = 0x0404;

/// `NTP_AuthMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NtpAuthMode {
    #[default]
    None = 0,
    Symmetric,
    Mssntp,
    MssntpExt,
    Nts,
}

/// `NTP_Timestamp_Source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimestampSource {
    #[default]
    Daemon = 0,
    Kernel,
    Hardware,
}
