//! `ntp_auth.c`: authentication of NTP packets: symmetric-key MACs, MS-SNTP
//! (signed by ntp_signd, which this build doesn't have: `stubs.c` returns 0, so no
//! response is sent) and NTS (server side in `nts_ntp_server`; the client side
//! comes with the NTS port).

use crate::addressing::{IpSockAddr, LocalAddress};
use crate::ntp::{
    NTP_MAX_MAC_LENGTH, NTP_MAX_V4_MAC_LENGTH, NTP_MIN_MAC_LENGTH, NTP_PACKET_SIZE, NTP_VERSION, NtpAuthMode,
    NtpPacket, PacketInfo,
};
use crate::{debug_log, keys, log, nts_ntp_server};

/// `INACTIVE_AUTHKEY`.
pub const INACTIVE_AUTHKEY: u32 = 0;

/// `NAU_Instance`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthInstance {
    /// Authentication mode of NTP packets.
    mode: NtpAuthMode,
    /// Identifier of a symmetric key.
    key_id: u32,
}

/// `generate_symmetric_auth()`.
fn generate_symmetric_auth(key_id: u32, packet: &mut NtpPacket, info: &mut PacketInfo) -> bool {
    if info.length as usize + NTP_MIN_MAC_LENGTH > NTP_PACKET_SIZE {
        debug_log!("Packet too long");
        return false;
    }

    // Truncate long MACs in NTPv4 packets to allow deterministic parsing of
    // extension fields (RFC 7822)
    let mut max_auth_len = (if info.version == 4 { NTP_MAX_V4_MAC_LENGTH } else { NTP_MAX_MAC_LENGTH }) - 4;
    max_auth_len = max_auth_len.min(NTP_PACKET_SIZE - info.length as usize - 4);

    let length = info.length as usize;
    let data = packet.0[..length].to_vec();
    let auth_len = keys::generate_auth_by_id(key_id, &data, &mut packet.0[length + 4..length + 4 + max_auth_len]);

    if auth_len < NTP_MIN_MAC_LENGTH as i32 - 4 {
        debug_log!("Could not generate auth data with key ", key_id);
        return false;
    }

    packet.0[length..length + 4].copy_from_slice(&key_id.to_be_bytes());

    info.mac.start = info.length;
    info.mac.length = 4 + auth_len;
    info.mac.key_id = key_id;
    info.length += info.mac.length;

    true
}

/// `check_symmetric_auth()`.
fn check_symmetric_auth(packet: &NtpPacket, info: &PacketInfo) -> bool {
    if info.mac.length < NTP_MIN_MAC_LENGTH as i32 {
        return false;
    }

    let trunc_len = if info.version == 4 && info.mac.length <= NTP_MAX_V4_MAC_LENGTH as i32 {
        NTP_MAX_V4_MAC_LENGTH
    } else {
        NTP_MAX_MAC_LENGTH
    };

    let start = info.mac.start as usize;
    keys::check_auth(
        info.mac.key_id,
        &packet.0[..start],
        &packet.0[start + 4..start + info.mac.length as usize],
        trunc_len as i32 - 4,
    )
}

impl AuthInstance {
    /// `NAU_CreateNoneInstance()`.
    pub fn none() -> AuthInstance {
        AuthInstance { mode: NtpAuthMode::None, key_id: INACTIVE_AUTHKEY }
    }

    /// `NAU_CreateSymmetricInstance()`.
    pub fn symmetric(key_id: u32) -> AuthInstance {
        if !keys::key_known(key_id) {
            log!(Warn, "Key ", key_id, " is ", "missing");
        } else if !keys::check_key_length(key_id) {
            log!(Warn, "Key ", key_id, " is ", "too short");
        }
        AuthInstance { mode: NtpAuthMode::Symmetric, key_id }
    }

    /// `NAU_IsAuthEnabled()`.
    pub fn is_auth_enabled(&self) -> bool {
        self.mode != NtpAuthMode::None
    }

    /// `NAU_GetSuggestedNtpVersion()`: NTPv3 if the MAC would be truncated in NTPv4
    /// packets, for compatibility with older chronyd servers.
    pub fn suggested_ntp_version(&self) -> i32 {
        if self.mode == NtpAuthMode::Symmetric && keys::get_auth_length(self.key_id) + 4 > NTP_MAX_V4_MAC_LENGTH as i32
        {
            return 3;
        }
        NTP_VERSION
    }

    /// `NAU_PrepareRequestAuth()`.
    pub fn prepare_request_auth(&self) -> bool {
        true
    }

    /// `NAU_GenerateRequestAuth()`.
    pub fn generate_request_auth(&self, request: &mut NtpPacket, info: &mut PacketInfo) -> bool {
        match self.mode {
            NtpAuthMode::None => {}
            NtpAuthMode::Symmetric => {
                if !generate_symmetric_auth(self.key_id, request, info) {
                    return false;
                }
            }
            _ => unreachable!(),
        }

        info.auth_mode = self.mode;
        true
    }

    /// `NAU_CheckResponseAuth()`.
    pub fn check_response_auth(&self, response: &NtpPacket, info: &PacketInfo) -> bool {
        // The authentication must match the expected mode
        if info.auth_mode != self.mode {
            return false;
        }

        match info.auth_mode {
            NtpAuthMode::None => true,
            // Check if it is authenticated with the specified key and that the MAC
            // is valid
            NtpAuthMode::Symmetric => info.mac.key_id == self.key_id && check_symmetric_auth(response, info),
            _ => false,
        }
    }

    /// `NAU_GetReport()` fields: the mode, key id and the key's type and bits.
    pub fn report(&self) -> (NtpAuthMode, u32, i32, i32) {
        match self.mode {
            NtpAuthMode::Symmetric => {
                let (t, l) = keys::get_key_info(self.key_id).unwrap_or((0, 0));
                (self.mode, self.key_id, t, l)
            }
            _ => (self.mode, 0, 0, 0),
        }
    }
}

/// `NAU_CheckRequestAuth()`: whether the request is authenticated, and a KoD code
/// to respond with if not (an NTS NAK).
pub fn check_request_auth(request: &NtpPacket, info: &PacketInfo) -> (bool, u32) {
    match info.auth_mode {
        NtpAuthMode::None => (true, 0),
        NtpAuthMode::Symmetric => (check_symmetric_auth(request, info), 0),
        // MS-SNTP requests are not authenticated
        NtpAuthMode::Mssntp => (true, 0),
        // Not supported yet
        NtpAuthMode::MssntpExt => (false, 0),
        NtpAuthMode::Nts => nts_ntp_server::check_request_auth(request, info),
    }
}

/// `NAU_GenerateResponseAuth()`.
pub fn generate_response_auth(
    request: &NtpPacket,
    request_info: &PacketInfo,
    response: &mut NtpPacket,
    response_info: &mut PacketInfo,
    _remote_addr: &IpSockAddr,
    _local_addr: &LocalAddress,
    kod: u32,
) -> bool {
    match request_info.auth_mode {
        NtpAuthMode::None => {}
        NtpAuthMode::Symmetric => {
            if !generate_symmetric_auth(request_info.mac.key_id, response, response_info) {
                return false;
            }
        }
        // Signed asynchronously by ntp_signd (NSD_SignAndSendPacket() of stubs.c
        // fails), and the original packet is not sent
        NtpAuthMode::Mssntp => return false,
        NtpAuthMode::Nts => {
            if !nts_ntp_server::generate_response_auth(request, request_info, response, response_info, kod) {
                return false;
            }
        }
        NtpAuthMode::MssntpExt => {
            debug_log!("Could not authenticate response auth_mode=", request_info.auth_mode as i32);
            return false;
        }
    }

    response_info.auth_mode = request_info.auth_mode;
    true
}
