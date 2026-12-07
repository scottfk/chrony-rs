//! `nts_ke.h`: the constants and types of NTS Key Establishment (RFC 8915).

use crate::siv::SIV_MAX_KEY_LENGTH;

pub const NKE_PORT: i32 = 4460;

pub const NKE_RECORD_CRITICAL_BIT: i32 = 1 << 15;
pub const NKE_RECORD_END_OF_MESSAGE: i32 = 0;
pub const NKE_RECORD_NEXT_PROTOCOL: i32 = 1;
pub const NKE_RECORD_ERROR: i32 = 2;
pub const NKE_RECORD_WARNING: i32 = 3;
pub const NKE_RECORD_AEAD_ALGORITHM: i32 = 4;
pub const NKE_RECORD_COOKIE: i32 = 5;
pub const NKE_RECORD_NTPV4_SERVER_NEGOTIATION: i32 = 6;
pub const NKE_RECORD_NTPV4_PORT_NEGOTIATION: i32 = 7;
pub const NKE_RECORD_COMPLIANT_128GCM_EXPORT: i32 = 1024;

pub const NKE_NEXT_PROTOCOL_NTPV4: i32 = 0;

pub const NKE_ERROR_UNRECOGNIZED_CRITICAL_RECORD: i32 = 0;
pub const NKE_ERROR_BAD_REQUEST: i32 = 1;
pub const NKE_ERROR_INTERNAL_SERVER_ERROR: i32 = 2;

pub const NKE_ALPN_NAME: &[u8] = b"ntske/1";
pub const NKE_EXPORTER_LABEL: &[u8] = b"EXPORTER-network-time-security";

pub const NKE_MAX_MESSAGE_LENGTH: usize = 16384;
pub const NKE_MAX_RECORD_BODY_LENGTH: usize = 256;
pub const NKE_MAX_COOKIE_LENGTH: usize = 256;
pub const NKE_MAX_COOKIES: usize = 8;
pub const NKE_MAX_KEY_LENGTH: usize = SIV_MAX_KEY_LENGTH;

pub const NKE_RETRY_FACTOR2_CONNECT: i32 = 4;
pub const NKE_RETRY_FACTOR2_TLS: i32 = 10;
pub const NKE_MIN_MAX_RETRY_INTERVAL2: i32 = 6;
pub const NKE_MAX_MAX_RETRY_INTERVAL2: i32 = 24;

/// `NKE_Key`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Key {
    pub length: i32,
    pub key: [u8; NKE_MAX_KEY_LENGTH],
}

impl Key {
    pub fn bytes(&self) -> &[u8] {
        &self.key[..self.length as usize]
    }
}

/// `NKE_Context`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Context {
    pub algorithm: i32,
    pub c2s: Key,
    pub s2c: Key,
}

/// `NKE_Cookie`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cookie {
    pub length: i32,
    pub cookie: [u8; NKE_MAX_COOKIE_LENGTH],
}

impl Default for Cookie {
    fn default() -> Self {
        Cookie { length: 0, cookie: [0; NKE_MAX_COOKIE_LENGTH] }
    }
}

impl Cookie {
    pub fn bytes(&self) -> &[u8] {
        &self.cookie[..self.length as usize]
    }
}
