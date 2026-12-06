//! `nts_ntp_server.c`: the NTS authentication of NTP requests and responses on the
//! server. NTS (with its NTS-KE server, cookies and AEAD ciphers) is ported in a
//! later phase; without an `ntsservercert`/`ntsserverkey` there is no server
//! instance, and these functions behave as C's do then: no request is
//! authenticated and no response can be.

use crate::ntp::{NtpPacket, PacketInfo};
use crate::{conf, log_fatal};

/// `NNS_Initialise()`.
pub fn initialise() {
    let (certs, keys) = conf::with(|c| (c.nts_server_cert_files.len(), c.nts_server_key_files.len()));
    if certs != keys {
        log_fatal!("Uneven number of NTS certs and keys");
    }
    if certs > 0 {
        log_fatal!("NTS server not supported yet");
    }
}

/// `NNS_Finalise()`.
pub fn finalise() {}

/// `NNS_CheckRequestAuth()`: whether the request is authenticated, and the KoD
/// code of an NTS NAK.
pub fn check_request_auth(_packet: &NtpPacket, _info: &PacketInfo) -> (bool, u32) {
    (false, 0)
}

/// `NNS_GenerateResponseAuth()`.
pub fn generate_response_auth(
    _request: &NtpPacket,
    _req_info: &PacketInfo,
    _response: &mut NtpPacket,
    _res_info: &mut PacketInfo,
    _kod: u32,
) -> bool {
    false
}
