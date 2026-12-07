//! `nts_ntp_client.c`: the NTS client of an NTP source: cookies and keys from
//! NTS-KE, the NTS extension fields of requests, the authentication of responses
//! and the cookies they bring, and the cookies saved in `ntsdumpdir` over restarts.

use std::cell::RefCell;
use std::rc::Rc;

use crate::addressing::{IPADDR_UNSPEC, IpAddr, IpSockAddr};
use crate::ntp::{
    MODE_CLIENT, MODE_SERVER, NTP_EF_NTS_AUTH_AND_EEF, NTP_EF_NTS_COOKIE, NTP_EF_NTS_COOKIE_PLACEHOLDER,
    NTP_EF_NTS_UNIQUE_IDENTIFIER, NTP_HEADER_LENGTH, NTP_INVALID_STRATUM, NTP_MAX_EXTENSIONS_LENGTH,
    NTP_MAX_V4_MAC_LENGTH, NTP_MIN_EF_LENGTH, NtpPacket, PacketInfo,
};
use crate::nts_ke::{
    Context, Cookie, NKE_MAX_COOKIE_LENGTH, NKE_MAX_KEY_LENGTH, NKE_MAX_MAX_RETRY_INTERVAL2,
    NKE_MIN_MAX_RETRY_INTERVAL2,
};
use crate::nts_ke_client as nkc;
use crate::nts_ntp_auth::{
    self as nna, NTP_KOD_NTS_NAK, NTS_MAX_COOKIES, NTS_MIN_UNIQ_ID_LENGTH, NTS_MIN_UNPADDED_NONCE_LENGTH,
};
use crate::siv::{self, AEAD_SIV_INVALID, Siv};
use crate::{conf, debug_log, log, msg, ntp_ext, ntp_sources, sched, util};

/// `MAX_TOTAL_COOKIE_LENGTH`: the most of all cookies, to avoid IP fragmentation.
const MAX_TOTAL_COOKIE_LENGTH: i32 = 8 * 108;

/// `RETRY_INTERVAL_KE_START`: the retry interval of an NTS-KE start (which
/// doesn't generate network traffic).
const RETRY_INTERVAL_KE_START: f64 = 2.0;

/// `DUMP_IDENTIFIER`: the magic string of files of keys and cookies.
const DUMP_IDENTIFIER: &[u8] = b"NNC0\n";

/// The size of C's line and hex buffers of the dump files.
const DUMP_LINE_SIZE: usize = 2 * NKE_MAX_COOKIE_LENGTH + 2;

/// `MAX_WORDS`.
const MAX_WORDS: usize = 4;

/// `struct NNC_Instance_Record`.
#[derive(Debug)]
pub struct Client {
    /// Address of the NTS-KE server.
    nts_address: IpSockAddr,
    /// Hostname or IP address for certificate verification.
    name: Vec<u8>,
    /// ID of trusted certificates.
    cert_set: u32,
    /// Configured NTP port.
    default_ntp_port: u16,
    /// Configured maximum NTS-KE retry interval.
    max_retry_interval2: i32,
    /// Address of the NTP server (can be negotiated in NTS-KE).
    ntp_address: IpSockAddr,

    nke: Option<nkc::Instance>,
    siv: Option<Siv>,

    nke_attempts: i32,
    next_nke_attempt: f64,
    last_nke_success: f64,

    context: Context,
    alt_context: Context,
    context_id: u32,
    cookies: [Cookie; NTS_MAX_COOKIES],
    num_cookies: i32,
    cookie_index: i32,
    auth_ready: bool,
    nak_response: bool,
    ok_response: bool,
    nonce: [u8; NTS_MIN_UNPADDED_NONCE_LENGTH as usize],
    uniq_id: [u8; NTS_MIN_UNIQ_ID_LENGTH],
}

/// `NNC_Instance`.
pub type Instance = Rc<RefCell<Client>>;

/// `RPT_AuthReport`'s NTS fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Report {
    pub key_id: u32,
    pub key_type: i32,
    pub key_length: i32,
    pub ke_attempts: i32,
    pub last_ke_ago: u32,
    pub cookies: i32,
    pub cookie_length: i32,
    pub nak: i32,
}

impl Client {
    /// `reset_instance()`.
    fn reset(&mut self) {
        if let Some(nke) = self.nke.take() {
            nkc::destroy_instance(&nke);
        }
        self.siv = None;

        self.nke_attempts = 0;
        self.next_nke_attempt = 0.0;
        self.last_nke_success = 0.0;

        self.context = Context::default();
        self.alt_context = Context::default();
        self.context_id = 0;
        self.cookies = [Cookie::default(); NTS_MAX_COOKIES];
        self.num_cookies = 0;
        self.cookie_index = 0;
        self.auth_ready = false;
        self.nak_response = false;
        self.ok_response = true;
        self.nonce = [0; NTS_MIN_UNPADDED_NONCE_LENGTH as usize];
        self.uniq_id = [0; NTS_MIN_UNIQ_ID_LENGTH];
    }

    /// `check_cookies()`.
    fn check_cookies(&mut self) -> bool {
        // Force a new NTS-KE session if a NAK was received without a valid
        // response, or the keys encrypting the cookies need to be refreshed
        if self.num_cookies > 0
            && ((self.nak_response && !self.ok_response)
                || sched::get_last_event_mono_time() - self.last_nke_success > conf::with(|c| c.nts_refresh) as f64)
        {
            // Before dropping the cookies, check whether there is an alternate set
            // of keys available (exported with the compliant context for
            // AES-128-GCM-SIV) and the NAK was the only valid response after the
            // last NTS-KE session, indicating we use incorrect keys and switching
            // to the other set of keys for the following NTP requests might work
            if self.alt_context.algorithm != AEAD_SIV_INVALID
                && self.alt_context.algorithm == self.context.algorithm
                && self.nke_attempts > 0
                && self.nak_response
                && !self.ok_response
            {
                self.context = self.alt_context;
                self.alt_context.algorithm = AEAD_SIV_INVALID;
                debug_log!("Switched to compliant keys");
                return true;
            }

            self.num_cookies = 0;
            debug_log!("Dropped cookies");
        }

        self.num_cookies > 0
    }

    /// `set_ntp_address()`.
    fn set_ntp_address(&mut self, negotiated_address: &IpSockAddr) -> bool {
        let old_address = self.ntp_address;
        let mut new_address = *negotiated_address;

        if new_address.ip_addr.family == IPADDR_UNSPEC {
            new_address.ip_addr = self.nts_address.ip_addr;
        }
        if new_address.port == 0 {
            new_address.port = self.default_ntp_port;
        }

        if util::compare_ips(&old_address.ip_addr, &new_address.ip_addr, None) == 0
            && old_address.port == new_address.port
        {
            // Nothing to do
            return true;
        }

        if ntp_sources::update_source_ntp_address(&old_address, &new_address) != ntp_sources::Status::Success {
            log!(
                Err,
                "Could not change ",
                util::ip_to_string(&old_address.ip_addr),
                " to negotiated address ",
                util::ip_to_string(&new_address.ip_addr)
            );
            return false;
        }

        self.ntp_address = new_address;

        true
    }

    /// `update_next_nke_attempt()`.
    fn update_next_nke_attempt(&mut self, failed_start: bool, now: f64) {
        if failed_start {
            self.next_nke_attempt = now + RETRY_INTERVAL_KE_START;
            return;
        }

        let Some(nke) = &self.nke else { return };

        let factor = nkc::get_retry_factor(nke);
        let interval = (factor + self.nke_attempts - 1).min(self.max_retry_interval2);
        self.next_nke_attempt = now + util::log2_to_double(interval);
    }

    /// `get_cookies()`.
    fn get_cookies(&mut self) -> bool {
        assert_eq!(self.num_cookies, 0);

        let now = sched::get_last_event_mono_time();
        let mut failed_start = false;

        // Create and start a new NTS-KE session if not already present
        if self.nke.is_none() {
            if now < self.next_nke_attempt {
                debug_log!("Limiting NTS-KE request rate (", msg::f(c"%f", self.next_nke_attempt - now), " seconds)");
                return false;
            }

            let nke = nkc::create_instance(&self.nts_address, &self.name, self.cert_set);

            self.nke_attempts += 1;

            if !nkc::start(&nke) {
                failed_start = true;
            }
            self.nke = Some(nke);
        }

        self.update_next_nke_attempt(failed_start, now);

        let nke = self.nke.clone().expect("an NTS-KE session");

        // Wait until the session stops
        if nkc::is_active(&nke) {
            return false;
        }

        // Get the new keys, cookies and NTP address if the session was successful
        let data = nkc::get_nts_data(&nke, NTS_MAX_COOKIES);

        nkc::destroy_instance(&nke);
        self.nke = None;

        let Some(data) = data else { return false };

        self.context = data.context;
        self.alt_context = data.alt_context;
        self.num_cookies = data.cookies.len() as i32;
        self.cookies[..data.cookies.len()].copy_from_slice(&data.cookies);

        self.siv = None;

        self.context_id = self.context_id.wrapping_add(1);

        // Force a new session if the NTP address is used by another source, with
        // an expectation that it will eventually get a non-conflicting address
        if !self.set_ntp_address(&data.ntp_address) {
            self.num_cookies = 0;
            return false;
        }

        self.last_nke_success = now;
        self.cookie_index = 0;

        true
    }

    /// `NNC_PrepareForAuth()`.
    pub fn prepare_for_auth(&mut self) -> bool {
        self.auth_ready = false;

        // Prepare data for the next request and invalidate any responses to the
        // previous request
        util::get_random_bytes(&mut self.uniq_id);
        util::get_random_bytes(&mut self.nonce);

        // Get new cookies if there are not any, or they are no longer usable
        if !self.check_cookies() && !self.get_cookies() {
            return false;
        }

        self.nak_response = false;

        if self.siv.is_none() {
            self.siv = Siv::new(self.context.algorithm);
        }

        let key = self.context.c2s;
        if !self.siv.as_mut().is_some_and(|s| s.set_key(key.bytes())) {
            debug_log!("Could not set SIV key");
            return false;
        }

        self.auth_ready = true;

        true
    }

    /// `NNC_GenerateRequestAuth()`.
    pub fn generate_request_auth(&mut self, packet: &mut NtpPacket, info: &mut PacketInfo) -> bool {
        if !self.auth_ready {
            return false;
        }

        self.auth_ready = false;

        if self.num_cookies <= 0 || self.siv.is_none() {
            return false;
        }

        if info.mode != MODE_CLIENT {
            return false;
        }

        let cookie = self.cookies[self.cookie_index as usize];
        self.num_cookies -= 1;
        self.cookie_index = (self.cookie_index + 1) % NTS_MAX_COOKIES as i32;

        let req_cookies =
            (NTS_MAX_COOKIES as i32 - self.num_cookies).min(MAX_TOTAL_COOKIE_LENGTH / (cookie.length + 4));

        if !ntp_ext::add_field(packet, info, NTP_EF_NTS_UNIQUE_IDENTIFIER as i32, &self.uniq_id) {
            return false;
        }

        if !ntp_ext::add_field(packet, info, NTP_EF_NTS_COOKIE as i32, cookie.bytes()) {
            return false;
        }

        for _ in 0..req_cookies - 1 {
            let Some(body) =
                ntp_ext::add_blank_field(packet, info, NTP_EF_NTS_COOKIE_PLACEHOLDER as i32, cookie.length)
            else {
                return false;
            };
            packet.0[body..body + cookie.length as usize].fill(0);
        }

        let siv = self.siv.as_ref().expect("checked above");
        if !nna::generate_auth_ef(packet, info, siv, &self.nonce, &[], NTP_MAX_V4_MAC_LENGTH as i32 + 4) {
            return false;
        }

        self.ok_response = false;

        true
    }

    /// `extract_cookies()`.
    fn extract_cookies(&mut self, plaintext: &[u8]) -> bool {
        let length = plaintext.len() as i32;
        let (mut acceptable, mut saved) = (0, 0);

        let mut parsed = 0;
        while parsed < length {
            let Some(f) = ntp_ext::parse_single_field(plaintext, length, parsed) else {
                return false;
            };
            parsed += f.length;

            if f.type_ != NTP_EF_NTS_COOKIE as i32 {
                continue;
            }

            if f.length < NTP_MIN_EF_LENGTH as i32 || f.body_length as usize > NKE_MAX_COOKIE_LENGTH {
                debug_log!("Unexpected cookie length ", f.body_length);
                continue;
            }

            acceptable += 1;

            if self.num_cookies >= NTS_MAX_COOKIES as i32 {
                continue;
            }

            let index = ((self.cookie_index + self.num_cookies) % NTS_MAX_COOKIES as i32) as usize;

            let c = &mut self.cookies[index];
            c.cookie[..f.body_length as usize].copy_from_slice(&plaintext[f.body..f.body + f.body_length as usize]);
            c.length = f.body_length;
            self.num_cookies += 1;

            saved += 1;
        }

        debug_log!("Extracted ", acceptable, " cookies (saved ", saved, ")");

        acceptable > 0
    }

    /// `NNC_CheckResponseAuth()`.
    pub fn check_response_auth(&mut self, packet: &NtpPacket, info: &PacketInfo) -> bool {
        if info.ext_fields == 0 || info.mode != MODE_SERVER {
            return false;
        }

        // Accept at most one response per request
        if self.ok_response || self.auth_ready {
            return false;
        }

        let key = self.context.s2c;
        if !self.siv.as_mut().is_some_and(|s| s.set_key(key.bytes())) {
            debug_log!("Could not set SIV key");
            return false;
        }
        let siv = self.siv.take().expect("checked above");
        let r = self.check_response_fields(packet, info, &siv);
        self.siv = Some(siv);
        r
    }

    /// The parsing of `NNC_CheckResponseAuth()`, with the keyed SIV.
    fn check_response_fields(&mut self, packet: &NtpPacket, info: &PacketInfo, siv: &Siv) -> bool {
        let (mut has_valid_uniq_id, mut has_valid_auth) = (false, false);
        let mut plaintext = [0u8; NTP_MAX_EXTENSIONS_LENGTH];
        let mut plaintext_length = 0;

        let mut parsed = NTP_HEADER_LENGTH as i32;
        while parsed < info.length {
            // Not expected to fail as the packet already passed parsing
            let Some(f) = ntp_ext::parse_field(packet, info.length, parsed) else {
                return false;
            };

            match f.type_ as u16 {
                NTP_EF_NTS_UNIQUE_IDENTIFIER => {
                    if f.body_length as usize != NTS_MIN_UNIQ_ID_LENGTH
                        || packet.0[f.body..f.body + NTS_MIN_UNIQ_ID_LENGTH] != self.uniq_id
                    {
                        debug_log!("Invalid uniq id");
                        return false;
                    }
                    has_valid_uniq_id = true;
                }
                NTP_EF_NTS_COOKIE => {
                    debug_log!("Unencrypted cookie");
                }
                NTP_EF_NTS_AUTH_AND_EEF => {
                    if parsed + f.length != info.length {
                        debug_log!("Auth not last EF");
                        return false;
                    }

                    let Some(l) = nna::decrypt_auth_ef(packet, info, siv, parsed, &mut plaintext) else {
                        return false;
                    };
                    plaintext_length = l;

                    // parse_encrypted_efs()
                    let mut p = 0;
                    while p < l as i32 {
                        let Some(ef) = ntp_ext::parse_single_field(&plaintext, l as i32, p) else {
                            debug_log!("Could not parse encrypted EF");
                            return false;
                        };
                        p += ef.length;
                    }

                    has_valid_auth = true;
                }
                _ => {}
            }

            parsed += f.length;
        }

        if !has_valid_uniq_id || !has_valid_auth {
            if has_valid_uniq_id
                && packet.stratum() as i32 == NTP_INVALID_STRATUM
                && u32::from_be(packet.reference_id()) == NTP_KOD_NTS_NAK
            {
                debug_log!("NTS NAK");
                self.nak_response = true;
                return false;
            }

            debug_log!("Missing NTS EF");
            return false;
        }

        if !self.extract_cookies(&plaintext[..plaintext_length]) {
            return false;
        }

        self.ok_response = true;

        // At this point we know the client interoperates with the server. Allow a
        // new NTS-KE session to be started as soon as the cookies run out.
        self.nke_attempts = 0;
        self.next_nke_attempt = 0.0;
        self.alt_context.algorithm = AEAD_SIV_INVALID;

        true
    }

    /// `save_cookies()`.
    fn save_cookies(&self) {
        if self.num_cookies < 1 || !util::is_ip_real(&self.nts_address.ip_addr) {
            return;
        }

        let Some(dump_dir) = conf::with(|c| c.nts_dump_dir.clone()) else { return };

        let filename = util::ip_to_string(&self.nts_address.ip_addr);

        let Some(f) = util::open_file(Some(&dump_dir), &filename, Some(b".tmp"), b'w', 0o600) else {
            return;
        };

        let (now, _, _) = sched::get_last_event_time();
        let context_time = self.last_nke_success - sched::get_last_event_mono_time() + util::timespec_to_double(&now);

        let hex = |b: &[u8]| util::bytes_to_hex(b, DUMP_LINE_SIZE).expect("fits");

        f.write(&msg!(
            DUMP_IDENTIFIER,
            &self.name[..],
            "\n",
            msg::f(c"%.1f", context_time),
            "\n",
            util::ip_to_string(&self.ntp_address.ip_addr),
            " ",
            self.ntp_address.port as i32,
            "\n",
            self.context_id,
            " ",
            self.context.algorithm,
            " ",
            hex(self.context.s2c.bytes()),
            " ",
            hex(self.context.c2s.bytes()),
            "\n"
        ));

        for c in &self.cookies[..self.num_cookies as usize] {
            f.write(&msg!(hex(c.bytes()), "\n"));
        }

        f.close();

        util::rename_temp_file(Some(&dump_dir), &filename, Some(b".tmp"), Some(b".nts"));
    }

    /// `load_cookies()`.
    fn load_cookies(&mut self) {
        let Some(dump_dir) = conf::with(|c| c.nts_dump_dir.clone()) else { return };

        let filename = util::ip_to_string(&self.nts_address.ip_addr);

        let Some(f) = util::open_file(Some(&dump_dir), &filename, Some(b".nts"), b'r', 0) else {
            return;
        };

        // Don't load this file again
        util::remove_file(Some(&dump_dir), &filename, Some(b".nts"));

        self.siv = None;

        let loaded = self.parse_cookies(f);

        f.close();

        match loaded {
            Some(n) => debug_log!("Loaded ", n, " cookies for ", &filename[..]),
            None => {
                debug_log!("Could not ", "load", " cookies for ", &filename[..]);
                self.context = Context::default();
                self.alt_context = Context::default();
                self.num_cookies = 0;
            }
        }
    }

    /// The parsing of `load_cookies()`: the number of cookies loaded.
    fn parse_cookies(&mut self, f: crate::sys::File) -> Option<usize> {
        let line = || f.gets(DUMP_LINE_SIZE);
        let words = |l: Vec<u8>, n: usize| {
            let (w, count) = util::split_string(&l, MAX_WORDS);
            (count == n).then_some(w)
        };

        if line()? != DUMP_IDENTIFIER {
            return None;
        }
        let w = words(line()?, 1)?;
        if w[0] != self.name {
            return None;
        }
        let mut context_time = crate::sys::scan_double_n(&words(line()?, 1)?[0])?.0;
        let w = words(line()?, 2)?;
        let ip = util::string_to_ip(&w[0])?;
        let port = crate::sys::scan_int_n(&w[1])?.0;
        let w = words(line()?, 4)?;
        let context_id = crate::sys::scan_u32_n(&w[0])?.0;
        let algorithm = crate::sys::scan_int_n(&w[1])?.0;

        let key = |hex: &[u8]| {
            let mut k = crate::nts_ke::Key::default();
            if let Some(b) = util::hex_to_bytes(hex, NKE_MAX_KEY_LENGTH) {
                k.key[..b.len()].copy_from_slice(&b);
                k.length = b.len() as i32;
            }
            k
        };

        self.alt_context.algorithm = AEAD_SIV_INVALID;
        self.context.algorithm = algorithm;
        self.context.s2c = key(&w[2]);
        self.context.c2s = key(&w[3]);

        if self.context.s2c.length != siv::get_key_length(algorithm)
            || self.context.s2c.length <= 0
            || self.context.c2s.length != self.context.s2c.length
        {
            return None;
        }

        let mut i = 0;
        while i < NTS_MAX_COOKIES {
            let Some(l) = line() else { break };
            let w = words(l, 1)?;

            let b = util::hex_to_bytes(&w[0], NKE_MAX_COOKIE_LENGTH)?;
            self.cookies[i].cookie[..b.len()].copy_from_slice(&b);
            self.cookies[i].length = b.len() as i32;
            i += 1;
        }

        self.num_cookies = i as i32;

        let ntp_addr = IpSockAddr { ip_addr: ip, port: port as u16 };
        if !self.set_ntp_address(&ntp_addr) {
            return None;
        }

        let (now, _, _) = sched::get_last_event_time();
        context_time -= util::timespec_to_double(&now);
        if context_time > 0.0 {
            context_time = 0.0;
        }
        self.last_nke_success = context_time + sched::get_last_event_mono_time();
        self.context_id = context_id;

        Some(i)
    }

    /// `NNC_GetReport()`.
    pub fn report(&self) -> Report {
        let key_length = 8 * self.context.s2c.length;
        Report {
            key_id: self.context_id,
            key_type: self.context.algorithm,
            key_length,
            ke_attempts: self.nke_attempts,
            // C converts the double to uint32_t through a 64-bit integer
            last_ke_ago: if key_length > 0 {
                (sched::get_last_event_mono_time() - self.last_nke_success) as i64 as u32
            } else {
                u32::MAX
            },
            cookies: self.num_cookies,
            cookie_length: if self.num_cookies > 0 { self.cookies[self.cookie_index as usize].length } else { 0 },
            nak: self.nak_response as i32,
        }
    }
}

/// `NNC_CreateInstance()`.
pub fn create_instance(
    nts_address: &IpSockAddr,
    name: &[u8],
    cert_set: u32,
    ntp_port: u16,
    max_retry_interval2: i32,
) -> Instance {
    let mut c = Client {
        nts_address: *nts_address,
        name: name.to_vec(),
        cert_set,
        default_ntp_port: ntp_port,
        max_retry_interval2: max_retry_interval2.clamp(NKE_MIN_MAX_RETRY_INTERVAL2, NKE_MAX_MAX_RETRY_INTERVAL2),
        ntp_address: IpSockAddr { ip_addr: nts_address.ip_addr, port: ntp_port },
        nke: None,
        siv: None,
        nke_attempts: 0,
        next_nke_attempt: 0.0,
        last_nke_success: 0.0,
        context: Context::default(),
        alt_context: Context::default(),
        context_id: 0,
        cookies: [Cookie::default(); NTS_MAX_COOKIES],
        num_cookies: 0,
        cookie_index: 0,
        auth_ready: false,
        nak_response: false,
        ok_response: true,
        nonce: [0; NTS_MIN_UNPADDED_NONCE_LENGTH as usize],
        uniq_id: [0; NTS_MIN_UNIQ_ID_LENGTH],
    };

    c.reset();

    // Try to reload saved keys and cookies
    c.load_cookies();

    Rc::new(RefCell::new(c))
}

/// `NNC_DestroyInstance()`.
pub fn destroy_instance(inst: &Instance) {
    let mut c = inst.borrow_mut();
    c.save_cookies();
    c.reset();
}

/// `NNC_ChangeAddress()`.
pub fn change_address(inst: &Instance, address: &IpAddr) {
    let mut c = inst.borrow_mut();

    c.save_cookies();

    c.nts_address.ip_addr = *address;
    c.ntp_address.ip_addr = *address;

    c.reset();

    debug_log!("NTS reset");

    c.load_cookies();
}

/// `NNC_DumpData()`.
pub fn dump_data(inst: &Instance) {
    inst.borrow().save_cookies();
}
