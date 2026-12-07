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

/// `NTP_Packet`: the header fields and room for extension fields and a MAC, as
/// the bytes on the wire.
#[derive(Clone, PartialEq, Eq)]
pub struct NtpPacket(pub [u8; NTP_PACKET_SIZE]);

impl std::fmt::Debug for NtpPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("NtpPacket").field(&&self.0[..NTP_HEADER_LENGTH]).finish()
    }
}

impl Default for NtpPacket {
    fn default() -> Self {
        NtpPacket([0; NTP_PACKET_SIZE])
    }
}

impl NtpPacket {
    /// A packet with the bytes of a received message (at most the packet size).
    pub fn from_bytes(data: &[u8]) -> NtpPacket {
        let mut p = NtpPacket::default();
        let n = data.len().min(NTP_PACKET_SIZE);
        p.0[..n].copy_from_slice(&data[..n]);
        p
    }

    fn u32_at(&self, o: usize) -> u32 {
        u32::from_ne_bytes([self.0[o], self.0[o + 1], self.0[o + 2], self.0[o + 3]])
    }

    fn set_u32_at(&mut self, o: usize, v: u32) {
        self.0[o..o + 4].copy_from_slice(&v.to_ne_bytes());
    }

    fn ntp64_at(&self, o: usize) -> crate::util::NtpInt64 {
        crate::util::NtpInt64 { hi: self.u32_at(o), lo: self.u32_at(o + 4) }
    }

    fn set_ntp64_at(&mut self, o: usize, v: &crate::util::NtpInt64) {
        self.set_u32_at(o, v.hi);
        self.set_u32_at(o + 4, v.lo);
    }

    pub fn lvm(&self) -> u8 {
        self.0[0]
    }
    pub fn set_lvm(&mut self, v: u8) {
        self.0[0] = v;
    }
    pub fn stratum(&self) -> u8 {
        self.0[1]
    }
    pub fn set_stratum(&mut self, v: u8) {
        self.0[1] = v;
    }
    pub fn poll(&self) -> i8 {
        self.0[2] as i8
    }
    pub fn set_poll(&mut self, v: i8) {
        self.0[2] = v as u8;
    }
    pub fn precision(&self) -> i8 {
        self.0[3] as i8
    }
    pub fn set_precision(&mut self, v: i8) {
        self.0[3] = v as u8;
    }
    /// In network order.
    pub fn root_delay(&self) -> u32 {
        self.u32_at(4)
    }
    pub fn set_root_delay(&mut self, v: u32) {
        self.set_u32_at(4, v);
    }
    /// In network order.
    pub fn root_dispersion(&self) -> u32 {
        self.u32_at(8)
    }
    pub fn set_root_dispersion(&mut self, v: u32) {
        self.set_u32_at(8, v);
    }
    /// In network order.
    pub fn reference_id(&self) -> u32 {
        self.u32_at(12)
    }
    pub fn set_reference_id(&mut self, v: u32) {
        self.set_u32_at(12, v);
    }
    pub fn reference_ts(&self) -> crate::util::NtpInt64 {
        self.ntp64_at(16)
    }
    pub fn set_reference_ts(&mut self, v: &crate::util::NtpInt64) {
        self.set_ntp64_at(16, v);
    }
    pub fn originate_ts(&self) -> crate::util::NtpInt64 {
        self.ntp64_at(24)
    }
    pub fn set_originate_ts(&mut self, v: &crate::util::NtpInt64) {
        self.set_ntp64_at(24, v);
    }
    pub fn receive_ts(&self) -> crate::util::NtpInt64 {
        self.ntp64_at(32)
    }
    pub fn set_receive_ts(&mut self, v: &crate::util::NtpInt64) {
        self.set_ntp64_at(32, v);
    }
    pub fn transmit_ts(&self) -> crate::util::NtpInt64 {
        self.ntp64_at(40)
    }
    pub fn set_transmit_ts(&mut self, v: &crate::util::NtpInt64) {
        self.set_ntp64_at(40, v);
    }
    /// The 32-bit word at a byte offset, in host order (`ntohl()` of it).
    pub fn be32_at(&self, o: usize) -> u32 {
        u32::from_be(self.u32_at(o))
    }
}

/// `NTP_PacketInfo.auth.mac`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MacInfo {
    pub start: i32,
    pub length: i32,
    pub key_id: u32,
}

/// `NTP_PacketInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PacketInfo {
    pub length: i32,
    pub version: i32,
    pub mode: i32,
    pub ext_fields: i32,
    pub ext_field_flags: i32,
    pub auth_mode: NtpAuthMode,
    pub mac: MacInfo,
}

/// `NTP_Sample`: a sample of a source's offset. `time` is the local time at which
/// the sample is to be considered to have been made and `offset` is the offset at
/// that time (positive: the local clock is slow relative to the source).
/// `root_delay`/`root_dispersion` include `peer_delay`/`peer_dispersion`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct NtpSample {
    pub time: crate::util::Timespec,
    pub offset: f64,
    pub peer_delay: f64,
    pub peer_dispersion: f64,
    pub root_delay: f64,
    pub root_dispersion: f64,
}
