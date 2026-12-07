//! `ntp_auth.c`: authentication of NTP packets: symmetric-key MACs, MS-SNTP
//! (signed by ntp_signd, which this build doesn't have: `stubs.c` returns 0, so no
//! response is sent) and NTS (the client side in `nts_ntp_client`, the server
//! side in `nts_ntp_server`).

use crate::addressing::{IpSockAddr, LocalAddress};
use crate::ntp::{
    NTP_MAX_MAC_LENGTH, NTP_MAX_V4_MAC_LENGTH, NTP_MIN_MAC_LENGTH, NTP_PACKET_SIZE, NTP_VERSION, NtpAuthMode,
    NtpPacket, PacketInfo,
};
use crate::{debug_log, keys, log, nts_ntp_client, nts_ntp_server};

/// `INACTIVE_AUTHKEY`.
pub const INACTIVE_AUTHKEY: u32 = 0;

/// `NAU_Instance` (cloned, it shares the NTS state).
#[derive(Debug, Clone)]
pub struct AuthInstance {
    /// Authentication mode of NTP packets.
    mode: NtpAuthMode,
    /// Identifier of a symmetric key.
    key_id: u32,
    /// Client NTS state.
    nts: Option<nts_ntp_client::Instance>,
}

/// `RPT_AuthReport`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthReport {
    pub mode: NtpAuthMode,
    pub key_id: u32,
    pub key_type: i32,
    pub key_length: i32,
    pub ke_attempts: i32,
    pub last_ke_ago: u32,
    pub cookies: i32,
    pub cookie_length: i32,
    pub nak: i32,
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
        AuthInstance { mode: NtpAuthMode::None, key_id: INACTIVE_AUTHKEY, nts: None }
    }

    /// `NAU_CreateSymmetricInstance()`.
    pub fn symmetric(key_id: u32) -> AuthInstance {
        if !keys::key_known(key_id) {
            log!(Warn, "Key ", key_id, " is ", "missing");
        } else if !keys::check_key_length(key_id) {
            log!(Warn, "Key ", key_id, " is ", "too short");
        }
        AuthInstance { mode: NtpAuthMode::Symmetric, key_id, nts: None }
    }

    /// `NAU_CreateNtsInstance()`.
    pub fn nts(nts_address: &IpSockAddr, name: &[u8], cert_set: u32, ntp_port: u16, max_retry_interval2: i32) -> Self {
        let nts = nts_ntp_client::create_instance(nts_address, name, cert_set, ntp_port, max_retry_interval2);
        AuthInstance { mode: NtpAuthMode::Nts, key_id: INACTIVE_AUTHKEY, nts: Some(nts) }
    }

    /// `NAU_DestroyInstance()`.
    pub fn destroy(&self) {
        if let Some(nts) = &self.nts {
            nts_ntp_client::destroy_instance(nts);
        }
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
        match &self.nts {
            Some(nts) => nts.borrow_mut().prepare_for_auth(),
            None => true,
        }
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
            NtpAuthMode::Nts => {
                if !self.nts.as_ref().expect("NTS state").borrow_mut().generate_request_auth(request, info) {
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
            NtpAuthMode::Nts => self.nts.as_ref().expect("NTS state").borrow_mut().check_response_auth(response, info),
            _ => false,
        }
    }

    /// `NAU_ChangeAddress()`.
    pub fn change_address(&self, address: &crate::addressing::IpAddr) {
        if let Some(nts) = &self.nts {
            nts_ntp_client::change_address(nts, address);
        }
    }

    /// `NAU_DumpData()`.
    pub fn dump_data(&self) {
        if let Some(nts) = &self.nts {
            nts_ntp_client::dump_data(nts);
        }
    }

    /// `NAU_GetReport()`.
    pub fn report(&self) -> AuthReport {
        let mut r = AuthReport {
            mode: self.mode,
            key_id: 0,
            key_type: 0,
            key_length: 0,
            ke_attempts: 0,
            last_ke_ago: u32::MAX,
            cookies: 0,
            cookie_length: 0,
            nak: 0,
        };
        match self.mode {
            NtpAuthMode::Symmetric => {
                r.key_id = self.key_id;
                (r.key_type, r.key_length) = keys::get_key_info(self.key_id).unwrap_or((0, 0));
            }
            NtpAuthMode::Nts => {
                let n = self.nts.as_ref().expect("NTS state").borrow().report();
                r.key_id = n.key_id;
                r.key_type = n.key_type;
                r.key_length = n.key_length;
                r.ke_attempts = n.ke_attempts;
                r.last_ke_ago = n.last_ke_ago;
                r.cookies = n.cookies;
                r.cookie_length = n.cookie_length;
                r.nak = n.nak;
            }
            _ => {}
        }
        r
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
