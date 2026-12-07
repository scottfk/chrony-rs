//! `nts_ke_client.c`: the NTS-KE client of an NTS source, getting the keys,
//! cookies and NTP server of the source from its NTS-KE server.

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use crate::addressing::{IPADDR_UNSPEC, IpSockAddr};
use crate::nameserv::Status as DnsStatus;
use crate::nts_ke::*;
use crate::nts_ke_session::{self as nksn, Record};
use crate::siv::{self, AEAD_AES_128_GCM_SIV, AEAD_AES_SIV_CMAC_256, AEAD_SIV_INVALID};
use crate::{conf, debug_log, log, nameserv_async, socket, tls, util};

/// `CLIENT_TIMEOUT`.
const CLIENT_TIMEOUT: f64 = 16.0;

/// `MAX_AEAD_ALGORITHMS`.
const MAX_AEAD_ALGORITHMS: usize = 4;

/// `sizeof (inst->server_name)`.
const SERVER_NAME_SIZE: usize = NKE_MAX_RECORD_BODY_LENGTH + 2;

/// `struct NKC_Instance_Record`.
#[derive(Debug)]
pub struct Client {
    name: Vec<u8>,
    address: IpSockAddr,
    credentials: Option<tls::Credentials>,
    session: nksn::Instance,
    destroying: bool,
    got_response: bool,
    resolving_name: bool,

    compliant_128gcm: bool,
    context: Context,
    alt_context: Context,
    cookies: Vec<Cookie>,
    server_name: Vec<u8>,
    ntp_address: IpSockAddr,
}

/// `NKC_Instance`.
pub type Instance = Rc<RefCell<Client>>;

/// What `NKC_GetNtsData()` gives.
#[derive(Debug, Clone)]
pub struct NtsData {
    pub context: Context,
    pub alt_context: Context,
    pub cookies: Vec<Cookie>,
    pub ntp_address: IpSockAddr,
}

thread_local! {
    static DEFAULT_CREDENTIALS: Cell<Option<tls::Credentials>> = const { Cell::new(None) };
    static DEFAULT_CREDENTIALS_REFS: Cell<i32> = const { Cell::new(0) };
}

/// `name_resolve_handler()`.
fn name_resolve_handler(inst: &Instance, status: DnsStatus, ip_addrs: &[crate::addressing::IpAddr]) {
    let mut c = inst.borrow_mut();

    c.resolving_name = false;

    if c.destroying {
        return;
    }

    if status != DnsStatus::Success || ip_addrs.is_empty() {
        log!(Err, "Could not resolve NTP server ", &c.server_name[..], " from ", &c.name[..]);
        // Force restart
        c.got_response = false;
        return;
    }

    c.ntp_address.ip_addr = ip_addrs[0];

    // Prefer an address in the same family as the NTS-KE server
    for a in ip_addrs {
        debug_log!(&c.server_name[..], " resolved to ", util::ip_to_string(a));
        if a.family == c.address.ip_addr.family {
            c.ntp_address.ip_addr = *a;
            break;
        }
    }
}

/// `prepare_request()`.
fn prepare_request(session: &nksn::Instance) -> bool {
    nksn::begin_message(session);

    if !nksn::add_record(session, true, NKE_RECORD_NEXT_PROTOCOL, &(NKE_NEXT_PROTOCOL_NTPV4 as u16).to_be_bytes()) {
        return false;
    }

    let mut data = Vec::new();
    for aead in conf::with(|c| c.nts_aeads.clone()) {
        if data.len() >= MAX_AEAD_ALGORITHMS {
            break;
        }
        if siv::get_key_length(aead) > 0 {
            data.push(aead as u16);
        }
    }
    let body: Vec<u8> = data.iter().flat_map(|a| a.to_be_bytes()).collect();
    if !nksn::add_record(session, true, NKE_RECORD_AEAD_ALGORITHM, &body) {
        return false;
    }

    if data.contains(&(AEAD_AES_128_GCM_SIV as u16))
        && !nksn::add_record(session, false, NKE_RECORD_COMPLIANT_128GCM_EXPORT, &[])
    {
        return false;
    }

    nksn::end_message(session)
}

/// `process_response()`.
fn process_response(c: &mut Client) -> bool {
    let (mut next_protocol, mut aead_algorithm, mut error) = (-1, -1, false);
    let mut data = [0u8; NKE_MAX_RECORD_BODY_LENGTH];
    let u16_at = |d: &[u8]| u16::from_be_bytes([d[0], d[1]]) as i32;

    c.compliant_128gcm = false;
    c.alt_context.algorithm = AEAD_SIV_INVALID;
    c.cookies.clear();
    c.ntp_address.ip_addr.family = IPADDR_UNSPEC;
    c.ntp_address.port = 0;
    c.server_name.clear();

    let aeads = conf::with(|c| c.nts_aeads.clone());

    while !error {
        let Some(Record { critical, type_, body_length: length }) = nksn::get_record(&c.session, Some(&mut data))
        else {
            break;
        };

        if length as usize > data.len() {
            debug_log!("Record too long type=", type_, " length=", length, " critical=", critical as i32);
            if critical {
                error = true;
            }
            continue;
        }

        let body = &data[..length as usize];

        match type_ {
            NKE_RECORD_NEXT_PROTOCOL => {
                if !critical || length != 2 || u16_at(body) != NKE_NEXT_PROTOCOL_NTPV4 {
                    debug_log!("Unexpected NTS-KE next protocol");
                    error = true;
                    continue;
                }
                next_protocol = NKE_NEXT_PROTOCOL_NTPV4;
            }
            NKE_RECORD_AEAD_ALGORITHM => {
                if length != 2 {
                    debug_log!("Unexpected AEAD algorithm");
                    error = true;
                    continue;
                }
                let a = u16_at(body);
                for &aead in &aeads {
                    if a == aead && siv::get_key_length(a) > 0 {
                        aead_algorithm = a;
                        c.context.algorithm = aead_algorithm;
                    }
                }
                if aead_algorithm < 0 {
                    debug_log!("Unexpected AEAD algorithm");
                    error = true;
                }
            }
            NKE_RECORD_COMPLIANT_128GCM_EXPORT => {
                if length != 0 {
                    debug_log!("Non-empty compliant-128gcm record");
                    error = true;
                    continue;
                }
                debug_log!("Compliant AES-128-GCM-SIV export");
                c.compliant_128gcm = true;
            }
            NKE_RECORD_ERROR => {
                if length == 2 {
                    debug_log!("NTS-KE error ", u16_at(body));
                }
                error = true;
            }
            NKE_RECORD_WARNING => {
                if length == 2 {
                    debug_log!("NTS-KE warning ", u16_at(body));
                }
                error = true;
            }
            NKE_RECORD_COOKIE => {
                debug_log!("Got cookie length=", length);

                if length < 1
                    || length as usize > NKE_MAX_COOKIE_LENGTH
                    || length % 4 != 0
                    || c.cookies.len() >= NKE_MAX_COOKIES
                {
                    debug_log!("Unexpected length/cookie");
                    continue;
                }

                let mut cookie = Cookie { length, ..Cookie::default() };
                cookie.cookie[..length as usize].copy_from_slice(body);
                c.cookies.push(cookie);
            }
            NKE_RECORD_NTPV4_SERVER_NEGOTIATION => {
                if length < 1 || length as usize >= SERVER_NAME_SIZE {
                    debug_log!("Invalid server name");
                    error = true;
                    continue;
                }

                // As C's string, the name ends at a NUL
                let n = body.iter().position(|&b| b == 0).unwrap_or(body.len());
                c.server_name = body[..n].to_vec();

                // Make sure the name is printable and has no spaces
                if n != body.len() || !body.iter().all(u8::is_ascii_graphic) {
                    debug_log!("Invalid server name");
                    error = true;
                    continue;
                }

                debug_log!("Negotiated server ", &c.server_name[..]);
            }
            NKE_RECORD_NTPV4_PORT_NEGOTIATION => {
                if length != 2 {
                    debug_log!("Invalid port");
                    error = true;
                    continue;
                }
                c.ntp_address.port = u16_at(body) as u16;
                debug_log!("Negotiated port ", c.ntp_address.port);
            }
            _ => {
                debug_log!("Unknown record type=", type_, " length=", length, " critical=", critical as i32);
                if critical {
                    error = true;
                }
            }
        }
    }

    debug_log!("NTS-KE response: error=", error as i32, " next=", next_protocol, " aead=", aead_algorithm);

    !(error || c.cookies.is_empty() || next_protocol != NKE_NEXT_PROTOCOL_NTPV4 || aead_algorithm < 0)
}

/// `handle_message()`.
fn handle_message(inst: &Instance) -> bool {
    let mut c = inst.borrow_mut();

    if !process_response(&mut c) {
        log!(Err, "Received invalid NTS-KE response from ", &c.name[..]);
        return false;
    }

    let mut exporter_algorithm = c.context.algorithm;

    // With AES-128-GCM-SIV, set the algorithm ID in the RFC5705 key exporter
    // context incorrectly for compatibility with older chrony servers unless the
    // server confirmed support for the compliant context. Generate both sets of
    // keys in case the server uses the compliant context, but does not support the
    // negotiation record, assuming it will respond with an NTS NAK to a request
    // authenticated with the noncompliant key.
    if exporter_algorithm == AEAD_AES_128_GCM_SIV && !c.compliant_128gcm {
        c.alt_context.algorithm = c.context.algorithm;
        let Some((c2s, s2c)) =
            nksn::get_keys(&c.session, c.alt_context.algorithm, exporter_algorithm, NKE_NEXT_PROTOCOL_NTPV4)
        else {
            return false;
        };
        (c.alt_context.c2s, c.alt_context.s2c) = (c2s, s2c);

        exporter_algorithm = AEAD_AES_SIV_CMAC_256;
    }

    let Some((c2s, s2c)) = nksn::get_keys(&c.session, c.context.algorithm, exporter_algorithm, NKE_NEXT_PROTOCOL_NTPV4)
    else {
        return false;
    };
    (c.context.c2s, c.context.s2c) = (c2s, s2c);

    if !c.server_name.is_empty() {
        if c.resolving_name {
            return false;
        }
        match util::string_to_ip(&c.server_name) {
            Some(ip) => c.ntp_address.ip_addr = ip,
            None => {
                // Add a trailing dot if not present to force the name to be
                // resolved as a fully qualified domain name
                if c.server_name.len() + 1 >= SERVER_NAME_SIZE {
                    return false;
                }
                if c.server_name.last() != Some(&b'.') {
                    c.server_name.push(b'.');
                }

                let inst2 = inst.clone();
                let name = c.server_name.clone();
                c.resolving_name = true;
                drop(c);
                nameserv_async::name2ipaddress_async(
                    &name,
                    Box::new(move |status, addrs| name_resolve_handler(&inst2, status, addrs)),
                );
                c = inst.borrow_mut();
            }
        }
    }

    c.got_response = true;

    true
}

/// `NKC_CreateInstance()`.
pub fn create_instance(address: &IpSockAddr, name: &[u8], cert_set: u32) -> Instance {
    let inst = Rc::new_cyclic(|weak: &Weak<RefCell<Client>>| {
        let weak = weak.clone();
        let session = nksn::create_instance(
            false,
            Some(name),
            Rc::new(move |_session| weak.upgrade().is_some_and(|inst| handle_message(&inst))),
        );
        RefCell::new(Client {
            name: name.to_vec(),
            address: *address,
            credentials: None,
            session,
            destroying: false,
            got_response: false,
            resolving_name: false,
            compliant_128gcm: false,
            context: Context::default(),
            alt_context: Context::default(),
            cookies: Vec::new(),
            server_name: Vec::new(),
            ntp_address: IpSockAddr::default(),
        })
    });

    let (certs, ids) = conf::with(|c| (c.nts_trusted_certs_paths.clone(), c.nts_trusted_certs_ids.clone()));

    // Share the credentials among clients using the default set of trusted
    // certificates, which likely contains most certificates
    let credentials = if cert_set == 0 {
        if DEFAULT_CREDENTIALS.with(Cell::get).is_none() {
            DEFAULT_CREDENTIALS.with(|d| d.set(nksn::create_client_cert_credentials(&certs, &ids, cert_set)));
        }
        let d = DEFAULT_CREDENTIALS.with(Cell::get);
        if d.is_some() {
            DEFAULT_CREDENTIALS_REFS.with(|r| r.set(r.get() + 1));
        }
        d
    } else {
        nksn::create_client_cert_credentials(&certs, &ids, cert_set)
    };
    inst.borrow_mut().credentials = credentials;

    inst
}

/// `NKC_DestroyInstance()`.
pub fn destroy_instance(inst: &Instance) {
    let mut c = inst.borrow_mut();

    nksn::destroy_instance(&c.session);

    if let Some(credentials) = c.credentials.take() {
        if Some(credentials) == DEFAULT_CREDENTIALS.with(Cell::get) {
            let refs = DEFAULT_CREDENTIALS_REFS.with(|r| {
                r.set(r.get() - 1);
                r.get()
            });
            if refs <= 0 {
                nksn::destroy_cert_credentials(credentials);
                DEFAULT_CREDENTIALS.with(|d| d.set(None));
            }
        } else {
            nksn::destroy_cert_credentials(credentials);
        }
    }

    // If the asynchronous resolver is running, its handler holds the instance
    // until it's done
    c.destroying = true;
}

/// `NKC_Start()`.
pub fn start(inst: &Instance) -> bool {
    assert!(!is_active(inst));

    let mut c = inst.borrow_mut();

    c.got_response = false;

    let Some(credentials) = c.credentials else {
        debug_log!("Missing client credentials");
        return false;
    };

    // Don't try to connect if missing the algorithm which all servers are
    // required to support
    if siv::get_key_length(AEAD_AES_SIV_CMAC_256) <= 0 {
        log!(Err, "Missing AES-SIV-CMAC-256");
        return false;
    }

    // Follow the bindacqaddress and bindacqdevice settings
    let local_addr = IpSockAddr { ip_addr: conf::get_bind_address(c.address.ip_addr.family, true), port: 0 };
    let iface = conf::with(|c| c.bind_acq_iface.clone());

    // Make a label containing both the address and name of the server (C's
    // buffer has 512 bytes)
    let mut label = crate::msg!(util::ip_sock_addr_to_string(&c.address), " (", &c.name[..], ")");
    label.truncate(511);

    let sock_fd = socket::open_tcp_socket(Some(&c.address), Some(&local_addr), iface.as_deref(), 0);
    if sock_fd < 0 {
        log!(Err, "Could not connect to ", &label[..]);
        return false;
    }

    // Start an NTS-KE session
    if !nksn::start_session(&c.session, sock_fd, &label, credentials, CLIENT_TIMEOUT) {
        socket::close_socket(sock_fd);
        return false;
    }

    // Send a request
    if !prepare_request(&c.session) {
        debug_log!("Could not prepare NTS-KE request");
        nksn::stop_session(&c.session);
        return false;
    }

    true
}

/// `NKC_IsActive()`.
pub fn is_active(inst: &Instance) -> bool {
    let c = inst.borrow();
    !nksn::is_stopped(&c.session) || c.resolving_name
}

/// `NKC_GetNtsData()`: the keys, at most `max_cookies` cookies and the NTP server
/// of a received response.
pub fn get_nts_data(inst: &Instance, max_cookies: usize) -> Option<NtsData> {
    let c = inst.borrow();

    if !c.got_response || c.resolving_name {
        return None;
    }

    Some(NtsData {
        context: c.context,
        alt_context: c.alt_context,
        cookies: c.cookies.iter().take(max_cookies).copied().collect(),
        ntp_address: c.ntp_address,
    })
}

/// `NKC_GetRetryFactor()`.
pub fn get_retry_factor(inst: &Instance) -> i32 {
    nksn::get_retry_factor(&inst.borrow().session)
}
