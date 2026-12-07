//! `nts_ntp_server.c`: the NTS authentication of NTP requests and responses on
//! the server, an instance of which exists only with an NTS-KE server
//! (`ntsservercert`/`ntsserverkey`).

use std::cell::RefCell;

use crate::ntp::{
    MODE_CLIENT, MODE_SERVER, NTP_EF_NTS_AUTH_AND_EEF, NTP_EF_NTS_COOKIE, NTP_EF_NTS_COOKIE_PLACEHOLDER,
    NTP_EF_NTS_UNIQUE_IDENTIFIER, NTP_HEADER_LENGTH, NTP_MAX_EXTENSIONS_LENGTH, NtpPacket, PacketInfo,
};
use crate::nts_ke::Cookie;
use crate::nts_ke_server;
use crate::nts_ntp_auth::{self as nna, NTP_KOD_NTS_NAK, NTS_MAX_COOKIES, NTS_MIN_UNPADDED_NONCE_LENGTH};
use crate::siv::{AEAD_AES_128_GCM_SIV, AEAD_AES_SIV_CMAC_256, Siv};
use crate::{conf, debug_log, log_fatal, ntp_ext, util};

/// `MAX_SERVER_SIVS`.
const MAX_SERVER_SIVS: usize = 2;

/// `struct NtsServer`.
#[derive(Debug)]
struct NtsServer {
    sivs: [Option<Siv>; MAX_SERVER_SIVS],
    siv_algorithms: [i32; MAX_SERVER_SIVS],
    nonce: [u8; NTS_MIN_UNPADDED_NONCE_LENGTH as usize],
    cookies: Vec<Cookie>,
    siv_index: Option<usize>,
    req_tx: [u8; 8],
}

thread_local! {
    /// The server instance handling all requests.
    static SERVER: RefCell<Option<NtsServer>> = const { RefCell::new(None) };
}

/// `NNS_Initialise()`.
pub fn initialise() {
    // Create an NTS-NTP server instance only if NTS-KE server is enabled
    if conf::get_nts_server_cert_and_key_files().0.is_empty() {
        SERVER.with(|s| *s.borrow_mut() = None);
        return;
    }

    let siv_algorithms = [AEAD_AES_SIV_CMAC_256, AEAD_AES_128_GCM_SIV];
    let sivs = siv_algorithms.map(Siv::new);

    // AES-SIV-CMAC-256 is required on servers
    if sivs[0].is_none() {
        log_fatal!("Missing AES-SIV-CMAC-256");
    }

    SERVER.with(|s| {
        *s.borrow_mut() = Some(NtsServer {
            sivs,
            siv_algorithms,
            nonce: [0; NTS_MIN_UNPADDED_NONCE_LENGTH as usize],
            cookies: Vec::new(),
            siv_index: None,
            req_tx: [0; 8],
        })
    });
}

/// `NNS_Finalise()`.
pub fn finalise() {
    SERVER.with(|s| *s.borrow_mut() = None);
}

/// `NNS_CheckRequestAuth()`: whether the request is authenticated, and the KoD
/// code of an NTS NAK.
pub fn check_request_auth(packet: &NtpPacket, info: &PacketInfo) -> (bool, u32) {
    SERVER.with(|s| match s.borrow_mut().as_mut() {
        None => (false, 0),
        Some(server) => {
            let mut kod = 0;
            let ok = check_request(server, packet, info, &mut kod);
            (ok, kod)
        }
    })
}

fn check_request(server: &mut NtsServer, packet: &NtpPacket, info: &PacketInfo, kod: &mut u32) -> bool {
    let (mut has_uniq_id, mut has_auth, mut has_cookie) = (false, false, false);
    let (mut requested_cookies, mut cookie_length, mut auth_start) = (0, -1, 0);
    let mut cookie = Cookie::default();

    server.cookies.clear();
    server.siv_index = None;
    server.req_tx.copy_from_slice(&packet.0[40..48]);

    if info.ext_fields == 0 || info.mode != MODE_CLIENT {
        return false;
    }

    let mut parsed = NTP_HEADER_LENGTH as i32;
    while parsed < info.length {
        // Not expected to fail as the packet already passed NAU_ParsePacket()
        let Some(f) = ntp_ext::parse_field(packet, info.length, parsed) else {
            return false;
        };

        match f.type_ as u16 {
            NTP_EF_NTS_UNIQUE_IDENTIFIER => has_uniq_id = true,
            t @ (NTP_EF_NTS_COOKIE | NTP_EF_NTS_COOKIE_PLACEHOLDER) => {
                if t == NTP_EF_NTS_COOKIE {
                    if has_cookie || f.body_length as usize > cookie.cookie.len() {
                        debug_log!("Unexpected cookie/length");
                        return false;
                    }
                    cookie.length = f.body_length;
                    cookie.cookie[..f.body_length as usize]
                        .copy_from_slice(&packet.0[f.body..f.body + f.body_length as usize]);
                    has_cookie = true;
                }

                requested_cookies += 1;

                if cookie_length >= 0 && cookie_length != f.body_length {
                    debug_log!("Invalid cookie/placeholder length");
                    return false;
                }
                cookie_length = f.body_length;
            }
            NTP_EF_NTS_AUTH_AND_EEF => {
                if parsed + f.length != info.length {
                    debug_log!("Auth not last EF");
                    return false;
                }

                auth_start = parsed;
                has_auth = true;
            }
            _ => {}
        }

        parsed += f.length;
    }

    if !has_uniq_id || !has_cookie || !has_auth {
        debug_log!("Missing an NTS EF");
        return false;
    }

    let Some(context) = nts_ke_server::decode_cookie(&cookie) else {
        *kod = NTP_KOD_NTS_NAK;
        return false;
    };

    // Find the SIV instance needed for authentication
    let Some(i) =
        server.siv_algorithms.iter().position(|&a| a == context.algorithm).filter(|&i| server.sivs[i].is_some())
    else {
        debug_log!("Unexpected SIV");
        return false;
    };
    server.siv_index = Some(i);
    let siv = server.sivs[i].as_mut().expect("checked above");

    if !siv.set_key(context.c2s.bytes()) {
        debug_log!("Could not set C2S key");
        return false;
    }

    let mut plaintext = [0u8; NTP_MAX_EXTENSIONS_LENGTH];
    let Some(plaintext_length) = nna::decrypt_auth_ef(packet, info, siv, auth_start, &mut plaintext) else {
        *kod = NTP_KOD_NTS_NAK;
        return false;
    };

    let mut parsed = 0;
    while parsed < plaintext_length as i32 {
        let Some(f) = ntp_ext::parse_single_field(&plaintext, plaintext_length as i32, parsed) else {
            debug_log!("Could not parse encrypted EF");
            return false;
        };

        if f.type_ == NTP_EF_NTS_COOKIE_PLACEHOLDER as i32 {
            if cookie_length != f.body_length {
                debug_log!("Invalid cookie/placeholder length");
                return false;
            }
            requested_cookies += 1;
        }

        parsed += f.length;
    }

    if !siv.set_key(context.s2c.bytes()) {
        debug_log!("Could not set S2C key");
        return false;
    }

    // Prepare data for NNS_GenerateResponseAuth() to minimise the time spent
    // there (when the TX timestamp is already set)

    util::get_random_bytes(&mut server.nonce);

    let mut cookies = Vec::new();
    for _ in 0..NTS_MAX_COOKIES.min(requested_cookies) {
        let Some(c) = nts_ke_server::generate_cookie(&context) else { return false };
        cookies.push(c);
    }

    server.cookies = cookies;

    true
}

/// `NNS_GenerateResponseAuth()`.
pub fn generate_response_auth(
    request: &NtpPacket,
    req_info: &PacketInfo,
    response: &mut NtpPacket,
    res_info: &mut PacketInfo,
    kod: u32,
) -> bool {
    SERVER.with(|s| {
        let mut s = s.borrow_mut();
        let Some(server) = s.as_mut() else { return false };

        if req_info.mode != MODE_CLIENT || res_info.mode != MODE_SERVER {
            return false;
        }

        // Make sure this is a response to the request from the last call of
        // NNS_CheckRequestAuth()
        assert_eq!(server.req_tx, request.0[40..48]);

        let mut parsed = NTP_HEADER_LENGTH as i32;
        while parsed < req_info.length {
            // Not expected to fail as the packet already passed parsing
            let Some(f) = ntp_ext::parse_field(request, req_info.length, parsed) else {
                return false;
            };

            // Copy the ID from the request
            if f.type_ == NTP_EF_NTS_UNIQUE_IDENTIFIER as i32
                && !ntp_ext::add_field(response, res_info, f.type_, &request.0[f.body..f.body + f.body_length as usize])
            {
                return false;
            }

            parsed += f.length;
        }

        // NTS NAK response does not have any other fields
        if kod == NTP_KOD_NTS_NAK {
            return true;
        }

        let mut plaintext = [0u8; NTP_MAX_EXTENSIONS_LENGTH];
        let mut plaintext_length = 0;
        for c in &server.cookies {
            let Some(ef_length) =
                ntp_ext::set_field(&mut plaintext, plaintext_length, NTP_EF_NTS_COOKIE as i32, c.bytes())
            else {
                return false;
            };

            plaintext_length += ef_length;
            assert!(plaintext_length as usize <= plaintext.len());
        }

        server.cookies.clear();

        let Some(i) = server.siv_index else { return false };

        // Generate an authenticator field which will make the length of the
        // response equal to the length of the request
        nna::generate_auth_ef(
            response,
            res_info,
            server.sivs[i].as_ref().expect("the request's SIV"),
            &server.nonce,
            &plaintext[..plaintext_length as usize],
            req_info.length - res_info.length,
        )
    })
}
