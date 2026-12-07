//! `nts_ke_server.c`: the NTS-KE server: sessions with clients (in the main
//! process, or in helper processes the main process passes the connections to),
//! and the server keys encrypting the cookies, rotated and saved in `ntsdumpdir`.

use std::cell::RefCell;

use crate::addressing::{IPADDR_INET4, IPADDR_INET6, IpAddr, IpSockAddr};
use crate::clientlog::{self, Limit, Service};
use crate::logging::{self, Severity};
use crate::nts_ke::*;
use crate::nts_ke_session as nksn;
use crate::siv::{self, AEAD_AES_128_GCM_SIV, AEAD_AES_SIV_CMAC_256, SIV_MAX_KEY_LENGTH, Siv};
use crate::socket::{self, AddressType, SCK_FLAG_MSG_DESCRIPTOR};
use crate::sys_linux::ProcessContext;
use crate::util;
use crate::{conf, debug_log, local, log, log_fatal, msg, ntp, ntp_core, sched, sys, system, tls};

/// `SERVER_TIMEOUT`.
const SERVER_TIMEOUT: f64 = 2.0;

/// `MAX_COOKIE_NONCE_LENGTH`.
const MAX_COOKIE_NONCE_LENGTH: i32 = 16;

/// `KEY_ID_INDEX_BITS`.
const KEY_ID_INDEX_BITS: u32 = 2;
/// `MAX_SERVER_KEYS`.
const MAX_SERVER_KEYS: usize = 1 << KEY_ID_INDEX_BITS;
/// `FUTURE_KEYS`.
const FUTURE_KEYS: usize = 1;

/// `DUMP_FILENAME`.
const DUMP_FILENAME: &[u8] = b"ntskeys";
/// `DUMP_IDENTIFIER`.
const DUMP_IDENTIFIER: &[u8] = b"NKS1\n";
/// `OLD_DUMP_IDENTIFIER`.
const OLD_DUMP_IDENTIFIER: &[u8] = b"NKS0\n";

/// `INVALID_SOCK_FD`.
const INVALID_SOCK_FD: i32 = -7;

/// `sizeof (ServerCookieHeader)`: the key ID.
const COOKIE_HEADER_SIZE: usize = 4;

/// `sizeof (HelperRequest)`: key ID, SIV algorithm, key, client address (an
/// `IPAddr` of 20 bytes) and port, padding.
const HELPER_REQUEST_SIZE: usize = 4 + 4 + SIV_MAX_KEY_LENGTH + 20 + 2 + 2;

/// `MAX_WORDS` of `load_keys()`.
const MAX_WORDS: usize = 3;

/// `ServerKey`.
#[derive(Debug, Default)]
struct ServerKey {
    id: u32,
    key: [u8; SIV_MAX_KEY_LENGTH],
    siv_algorithm: i32,
    siv: Option<Siv>,
    nonce_length: i32,
}

#[derive(Debug)]
struct State {
    server_keys: [ServerKey; MAX_SERVER_KEYS],
    current_server_key: usize,
    last_server_key_ts: f64,
    key_rotation_interval: i32,

    server_sock_fd4: i32,
    server_sock_fd6: i32,

    helper_sock_fd: i32,
    is_helper: bool,

    initialised: bool,

    sessions: Vec<Option<nksn::Instance>>,
    server_credentials: Option<tls::Credentials>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State {
        server_keys: Default::default(),
        current_server_key: 0,
        last_server_key_ts: 0.0,
        key_rotation_interval: 0,
        server_sock_fd4: INVALID_SOCK_FD,
        server_sock_fd6: INVALID_SOCK_FD,
        helper_sock_fd: INVALID_SOCK_FD,
        is_helper: false,
        initialised: false,
        sessions: Vec::new(),
        server_credentials: None,
    });
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// `handle_client()`.
fn handle_client(sock_fd: i32, addr: &IpSockAddr) -> bool {
    // Leave at least half of the descriptors which can handled by select() to
    // other use
    if sock_fd > sys::FD_SETSIZE / 2 {
        debug_log!("Rejected connection from ", util::ip_sock_addr_to_string(addr), " (", "too many descriptors", ")");
        return false;
    }

    // Find an unused server slot or one with an already stopped session
    let inst = st(|s| {
        for slot in s.sessions.iter_mut() {
            match slot {
                None => {
                    let inst = nksn::create_instance(true, None, std::rc::Rc::new(handle_message));
                    *slot = Some(inst.clone());
                    return Some(inst);
                }
                Some(inst) if nksn::is_stopped(inst) => return Some(inst.clone()),
                Some(_) => {}
            }
        }
        None
    });

    let Some(inst) = inst else {
        debug_log!("Rejected connection from ", util::ip_sock_addr_to_string(addr), " (", "too many connections", ")");
        return false;
    };

    let credentials = st(|s| s.server_credentials).expect("server credentials");

    nksn::start_session(&inst, sock_fd, &util::ip_sock_addr_to_string(addr), credentials, SERVER_TIMEOUT)
}

/// `update_key_siv()`.
fn update_key_siv(key: &mut ServerKey, algorithm: i32) {
    if key.siv.is_none() || key.siv_algorithm != algorithm {
        key.siv_algorithm = algorithm;
        key.siv = Siv::new(algorithm);
        if let Some(siv) = &key.siv {
            key.nonce_length = siv.get_max_nonce_length().min(MAX_COOKIE_NONCE_LENGTH);
        }
    }

    let length = siv::get_key_length(key.siv_algorithm) as usize;
    let k = key.key;
    if !key.siv.as_mut().is_some_and(|siv| siv.set_key(&k[..length.min(k.len())])) {
        log_fatal!("Could not set SIV key");
    }
}

/// `handle_helper_request()`.
fn handle_helper_request(fd: i32) {
    // Receive the helper request with the NTS-KE session socket. With multiple
    // helpers EAGAIN errors are expected here.
    let Some(message) = socket::receive_message(fd, SCK_FLAG_MSG_DESCRIPTOR) else {
        return;
    };

    let sock_fd = message.descriptor;
    if sock_fd < 0 {
        // Message with no descriptor is a shutdown command
        sched::quit_program();
        return;
    }

    if !st(|s| s.initialised) {
        debug_log!("Uninitialised helper");
        socket::close_socket(sock_fd);
        return;
    }

    if message.length as usize != HELPER_REQUEST_SIZE {
        log_fatal!("Invalid helper request");
    }

    let req = &message.data;
    let u32_at = |o: usize| u32::from_ne_bytes([req[o], req[o + 1], req[o + 2], req[o + 3]]);

    // Extract the current server key and client address from the request
    let mut wire = IpAddr::default();
    wire.addr.copy_from_slice(&req[40..56]);
    wire.family = u16::from_ne_bytes([req[56], req[57]]);
    let client_addr =
        IpSockAddr { ip_addr: util::ip_network_to_host(&wire), port: u16::from_be_bytes([req[60], req[61]]) };

    st(|s| {
        let key = &mut s.server_keys[s.current_server_key];
        key.id = u32::from_be(u32_at(0));
        key.key.copy_from_slice(&req[8..8 + SIV_MAX_KEY_LENGTH]);
        update_key_siv(key, u32::from_be(u32_at(4)) as i32);
    });

    if !handle_client(sock_fd, &client_addr) {
        socket::close_socket(sock_fd);
        return;
    }

    debug_log!("Accepted helper request fd=", sock_fd);
}

/// `accept_connection()`.
fn accept_connection(listening_fd: i32) {
    let Some((sock_fd, addr)) = socket::accept_connection(listening_fd) else {
        return;
    };

    if !ntp_core::check_access_restriction(&addr.ip_addr) {
        debug_log!("Rejected connection from ", util::ip_sock_addr_to_string(&addr), " (", "access denied", ")");
        socket::close_socket(sock_fd);
        return;
    }

    let (now, _, _) = sched::get_last_event_time();

    let log_index = clientlog::log_service_access(Service::NtsKe, &addr.ip_addr, &now);
    if log_index >= 0 && clientlog::limit_service_rate(Service::NtsKe, log_index) != Limit::Pass {
        debug_log!("Rejected connection from ", util::ip_sock_addr_to_string(&addr), " (", "rate limit", ")");
        socket::close_socket(sock_fd);
        return;
    }

    // Pass the socket to a helper process if enabled. Otherwise, handle the
    // client in the main process.
    let helper_sock_fd = st(|s| s.helper_sock_fd);
    if helper_sock_fd != INVALID_SOCK_FD {
        // Include the current server key and client address in the request
        let mut req = [0u8; HELPER_REQUEST_SIZE];
        st(|s| {
            let key = &s.server_keys[s.current_server_key];
            req[0..4].copy_from_slice(&key.id.to_be_bytes());
            req[4..8].copy_from_slice(&(key.siv_algorithm as u32).to_be_bytes());
            req[8..8 + SIV_MAX_KEY_LENGTH].copy_from_slice(&key.key);
        });
        let wire = util::ip_host_to_network(&addr.ip_addr);
        req[40..56].copy_from_slice(&wire.addr);
        req[56..58].copy_from_slice(&wire.family.to_ne_bytes());
        req[60..62].copy_from_slice(&addr.port.to_be_bytes());

        let mut message = socket::Message::new(AddressType::Unspec);
        message.data = req.to_vec();
        message.length = req.len() as i32;
        message.descriptor = sock_fd;

        sys::set_errno(0);
        if !socket::send_message_to(helper_sock_fd, &message, SCK_FLAG_MSG_DESCRIPTOR) {
            // If sending failed with EPIPE, it means all helpers closed their end
            // of the socket (e.g. due to a fatal error)
            if sys::errno() == libc::EPIPE {
                log_fatal!("NTS-KE helpers failed");
            }
            socket::close_socket(sock_fd);
            return;
        }

        socket::close_socket(sock_fd);
    } else if !handle_client(sock_fd, &addr) {
        socket::close_socket(sock_fd);
        return;
    }

    debug_log!("Accepted connection from ", util::ip_sock_addr_to_string(&addr), " fd=", sock_fd);
}

/// `open_socket()`.
fn open_socket(family: u16) -> i32 {
    if !socket::is_ip_family_enabled(family) {
        return INVALID_SOCK_FD;
    }

    let (port, iface, processes, connections) =
        conf::with(|c| (c.nts_server_port, c.bind_ntp_iface.clone(), c.nts_server_processes, c.nts_server_connections));
    let local_addr = IpSockAddr { ip_addr: conf::get_bind_address(family, false), port: port as u16 };

    let sock_fd = socket::open_tcp_socket(None, Some(&local_addr), iface.as_deref(), 0);
    if sock_fd < 0 {
        log!(Err, "Could not open NTS-KE socket on ", util::ip_sock_addr_to_string(&local_addr));
        return INVALID_SOCK_FD;
    }

    // Set the maximum number of waiting connections on the socket to the maximum
    // number of concurrent sessions
    let backlog = processes.max(1).wrapping_mul(connections);

    if !socket::listen_on_socket(sock_fd, backlog) {
        socket::close_socket(sock_fd);
        return INVALID_SOCK_FD;
    }

    sched::add_file_handler(sock_fd, sched::FILE_INPUT, std::rc::Rc::new(|fd, _| accept_connection(fd)));

    sock_fd
}

/// `helper_signal()`.
extern "C" fn helper_signal(_x: libc::c_int) {
    sched::quit_program();
}

/// `prepare_response()`.
fn prepare_response(
    session: &nksn::Instance,
    error: i32,
    next_protocol: i32,
    aead_algorithm: i32,
    compliant_128gcm: bool,
) -> bool {
    debug_log!("NTS KE response: error=", error, " next=", next_protocol, " aead=", aead_algorithm);

    nksn::begin_message(session);

    let datum = |v: i32| (v as u16).to_be_bytes();

    if error >= 0 {
        if !nksn::add_record(session, true, NKE_RECORD_ERROR, &datum(error)) {
            return false;
        }
    } else if next_protocol < 0 {
        if !nksn::add_record(session, true, NKE_RECORD_NEXT_PROTOCOL, &[]) {
            return false;
        }
    } else if aead_algorithm < 0 {
        if !nksn::add_record(session, true, NKE_RECORD_NEXT_PROTOCOL, &datum(next_protocol)) {
            return false;
        }
        if !nksn::add_record(session, true, NKE_RECORD_AEAD_ALGORITHM, &[]) {
            return false;
        }
    } else {
        if !nksn::add_record(session, true, NKE_RECORD_NEXT_PROTOCOL, &datum(next_protocol)) {
            return false;
        }

        if !nksn::add_record(session, true, NKE_RECORD_AEAD_ALGORITHM, &datum(aead_algorithm)) {
            return false;
        }

        if aead_algorithm == AEAD_AES_128_GCM_SIV
            && compliant_128gcm
            && !nksn::add_record(session, false, NKE_RECORD_COMPLIANT_128GCM_EXPORT, &[])
        {
            return false;
        }

        let (ntp_port, ntp_server) = conf::with(|c| (c.ntp_port, c.nts_ntp_server.clone()));

        if ntp_port != ntp::NTP_PORT
            && !nksn::add_record(session, true, NKE_RECORD_NTPV4_PORT_NEGOTIATION, &datum(ntp_port))
        {
            return false;
        }

        if let Some(server) = ntp_server
            && !nksn::add_record(session, true, NKE_RECORD_NTPV4_SERVER_NEGOTIATION, &server)
        {
            return false;
        }

        let mut exporter_algorithm = aead_algorithm;

        // With AES-128-GCM-SIV, set the algorithm ID in the RFC5705 key exporter
        // context incorrectly for compatibility with older chrony clients unless
        // the client requested the compliant context
        if exporter_algorithm == AEAD_AES_128_GCM_SIV && !compliant_128gcm {
            exporter_algorithm = AEAD_AES_SIV_CMAC_256;
        }

        let Some((c2s, s2c)) = nksn::get_keys(session, aead_algorithm, exporter_algorithm, NKE_NEXT_PROTOCOL_NTPV4)
        else {
            return false;
        };
        let context = Context { algorithm: aead_algorithm, c2s, s2c };

        for _ in 0..NKE_MAX_COOKIES {
            let Some(cookie) = generate_cookie(&context) else { return false };
            if !nksn::add_record(session, false, NKE_RECORD_COOKIE, cookie.bytes()) {
                return false;
            }
        }
    }

    nksn::end_message(session)
}

/// `process_request()`.
fn process_request(session: &nksn::Instance) -> bool {
    let (mut next_protocol_records, mut aead_algorithm_records) = (0, 0);
    let (mut next_protocol_values, mut aead_algorithm_values) = (0, 0);
    let (mut next_protocol, mut aead_algorithm, mut error) = (-1, -1, -1);
    let mut compliant_128gcm = false;
    let mut data = [0u8; NKE_MAX_RECORD_BODY_LENGTH];

    let aeads = conf::with(|c| c.nts_aeads.clone());

    while error < 0 {
        let Some(r) = nksn::get_record(session, Some(&mut data)) else { break };
        let length = r.body_length as usize;
        let values = || {
            data[..length.min(data.len())].as_chunks::<2>().0.iter().map(|v| u16::from_be_bytes([v[0], v[1]]) as i32)
        };

        match r.type_ {
            NKE_RECORD_NEXT_PROTOCOL => {
                if !r.critical || length < 2 || !length.is_multiple_of(2) {
                    error = NKE_ERROR_BAD_REQUEST;
                    continue;
                }

                next_protocol_records += 1;

                for v in values() {
                    next_protocol_values += 1;
                    if v == NKE_NEXT_PROTOCOL_NTPV4 {
                        next_protocol = NKE_NEXT_PROTOCOL_NTPV4;
                    }
                }
            }
            NKE_RECORD_AEAD_ALGORITHM => {
                if length < 2 || !length.is_multiple_of(2) {
                    error = NKE_ERROR_BAD_REQUEST;
                    continue;
                }

                aead_algorithm_records += 1;

                for v in values() {
                    aead_algorithm_values += 1;
                    // Use the first enabled and supported algorithm
                    for &a in &aeads {
                        if v == a && aead_algorithm < 0 && siv::get_key_length(v) > 0 {
                            aead_algorithm = v;
                        }
                    }
                }
            }
            NKE_RECORD_COMPLIANT_128GCM_EXPORT => {
                if length != 0 {
                    error = NKE_ERROR_BAD_REQUEST;
                    continue;
                }
                compliant_128gcm = true;
            }
            NKE_RECORD_ERROR | NKE_RECORD_WARNING | NKE_RECORD_COOKIE => {
                error = NKE_ERROR_BAD_REQUEST;
            }
            _ => {
                if r.critical {
                    error = NKE_ERROR_UNRECOGNIZED_CRITICAL_RECORD;
                }
            }
        }
    }

    if error < 0
        && (next_protocol_records != 1
            || next_protocol_values < 1
            || (next_protocol == NKE_NEXT_PROTOCOL_NTPV4 && (aead_algorithm_records != 1 || aead_algorithm_values < 1)))
    {
        error = NKE_ERROR_BAD_REQUEST;
    }

    prepare_response(session, error, next_protocol, aead_algorithm, compliant_128gcm)
}

/// `handle_message()`.
fn handle_message(session: &nksn::Instance) -> bool {
    process_request(session)
}

/// `generate_key()`.
fn generate_key(s: &mut State, index: usize) {
    assert!(index < MAX_SERVER_KEYS);

    // Prefer AES-128-GCM-SIV if available. Note that if older keys loaded from
    // ntsdumpdir use a different algorithm, responding to NTP requests with
    // cookies encrypted with those keys will not work if the new algorithm
    // produces longer cookies (i.e. response would be longer than request).
    // Switching from AES-SIV-CMAC-256 to AES-128-GCM-SIV is ok.
    let algorithm =
        if siv::get_key_length(AEAD_AES_128_GCM_SIV) > 0 { AEAD_AES_128_GCM_SIV } else { AEAD_AES_SIV_CMAC_256 };

    let key = &mut s.server_keys[index];

    let key_length = siv::get_key_length(algorithm) as usize;
    assert!(key_length <= key.key.len());

    util::get_random_bytes_urandom(&mut key.key[..key_length]);
    key.key[key_length..].fill(0);
    let mut id = [0u8; 4];
    util::get_random_bytes(&mut id);
    key.id = u32::from_ne_bytes(id);

    // Encode the index in the lowest bits of the ID
    key.id &= u32::MAX << KEY_ID_INDEX_BITS;
    key.id |= index as u32;

    update_key_siv(key, algorithm);

    debug_log!("Generated key ", format!("{:08X}", key.id), " (", key.siv_algorithm, ")");

    s.last_server_key_ts = sched::get_last_event_mono_time();
}

/// `save_keys()`.
fn save_keys() {
    let s = STATE.with(|s| {
        let s = s.borrow();
        (s.key_rotation_interval, s.current_server_key, s.last_server_key_ts)
    });
    let (key_rotation_interval, current_server_key, last_server_key_ts) = s;

    // Don't save the keys if rotation is disabled to enable an external
    // management of the keys (e.g. share them with another server)
    if key_rotation_interval == 0 {
        return;
    }

    let Some(dump_dir) = conf::with(|c| c.nts_dump_dir.clone()) else { return };

    let Some(f) = util::open_file(Some(&dump_dir), DUMP_FILENAME, Some(b".tmp"), b'w', 0o600) else {
        return;
    };

    let last_key_age = sched::get_last_event_mono_time() - last_server_key_ts;

    f.write(&msg!(DUMP_IDENTIFIER, msg::f(c"%.1f", last_key_age), "\n"));

    STATE.with(|s| {
        let s = s.borrow();
        for i in 0..MAX_SERVER_KEYS {
            let key = &s.server_keys[(current_server_key + i + 1 + FUTURE_KEYS) % MAX_SERVER_KEYS];
            let key_length = siv::get_key_length(key.siv_algorithm) as usize;
            let hex = util::bytes_to_hex(&key.key[..key_length], SIV_MAX_KEY_LENGTH * 2 + 1).expect("fits");
            f.write(&msg!(format!("{:08X}", key.id), " ", hex, " ", key.siv_algorithm, "\n"));
        }
    });

    f.close();

    // Rename the temporary file, or remove it if that fails
    if !util::rename_temp_file(Some(&dump_dir), DUMP_FILENAME, Some(b".tmp"), None) {
        util::remove_file(Some(&dump_dir), DUMP_FILENAME, Some(b".tmp"));
    }
}

/// `load_keys()`.
fn load_keys() -> bool {
    let Some(dump_dir) = conf::with(|c| c.nts_dump_dir.clone()) else { return false };

    let Some(f) = util::open_file(Some(&dump_dir), DUMP_FILENAME, None, b'r', 0) else {
        return false;
    };

    let loaded = parse_keys(f);

    f.close();

    let Some((new_keys, key_age)) = loaded else {
        log!(Err, "Could not ", "load", " ", "server NTS keys");
        return false;
    };

    st(|s| {
        let mut index = 0;
        for (id, key, algorithm) in new_keys {
            index = id as usize % MAX_SERVER_KEYS;
            let k = &mut s.server_keys[index];
            k.id = id;
            k.key = key;

            update_key_siv(k, algorithm);

            debug_log!("Loaded key ", format!("{:08X}", k.id), " (", k.siv_algorithm, ")");
        }

        s.current_server_key = (index + MAX_SERVER_KEYS - FUTURE_KEYS) % MAX_SERVER_KEYS;
        s.last_server_key_ts = sched::get_last_event_mono_time() - key_age.max(0.0);
    });

    log!(Info, "Loaded ", "server NTS keys");
    true
}

/// The parsing of `load_keys()`: the keys (ID, key, algorithm) and the age of the
/// newest.
type LoadedKeys = (Vec<(u32, [u8; SIV_MAX_KEY_LENGTH], i32)>, f64);

fn parse_keys(f: sys::File) -> Option<LoadedKeys> {
    let line = || f.gets(1024);
    let words = |l: &[u8], n: usize| {
        let (w, count) = util::split_string(l, MAX_WORDS);
        (count == n).then_some(w)
    };

    let first = line()?;
    if first != DUMP_IDENTIFIER && first != OLD_DUMP_IDENTIFIER {
        return None;
    }

    let old_ver = first != DUMP_IDENTIFIER;
    let mut algorithm = 0;

    let w = words(&line()?, if old_ver { 2 } else { 1 })?;
    if old_ver {
        algorithm = sys::scan_int_n(&w[0])?.0;
    }
    let key_age = sys::scan_double_n(&w[if old_ver { 1 } else { 0 }])?.0;

    let mut new_keys: Vec<(u32, [u8; SIV_MAX_KEY_LENGTH], i32)> = Vec::new();
    while new_keys.len() < MAX_SERVER_KEYS {
        let Some(l) = line() else { break };
        let w = words(&l, if old_ver { 2 } else { 3 })?;
        let id = sys::scan_x32_n(&w[0])?.0;
        if !old_ver {
            algorithm = sys::scan_int_n(&w[2])?.0;
        }

        let key_length = siv::get_key_length(algorithm);

        if new_keys.last().is_some_and(|&(prev, _, _)| id.wrapping_sub(prev) % MAX_SERVER_KEYS as u32 != 1)
            || key_length <= 0
        {
            return None;
        }
        let bytes = util::hex_to_bytes(&w[1], SIV_MAX_KEY_LENGTH)?;
        if bytes.len() != key_length as usize {
            return None;
        }
        let mut key = [0u8; SIV_MAX_KEY_LENGTH];
        key[..bytes.len()].copy_from_slice(&bytes);
        new_keys.push((id, key, algorithm));
    }

    if new_keys.len() < MAX_SERVER_KEYS {
        return None;
    }

    Some((new_keys, key_age))
}

/// `key_timeout()`.
fn key_timeout() {
    st(|s| {
        s.current_server_key = (s.current_server_key + 1) % MAX_SERVER_KEYS;
        let index = (s.current_server_key + FUTURE_KEYS) % MAX_SERVER_KEYS;
        generate_key(s, index);
    });
    save_keys();

    let interval = st(|s| s.key_rotation_interval);
    sched::add_timeout_by_delay(interval as f64, Box::new(key_timeout));
}

/// `run_helper()`: never returns.
fn run_helper(uid: libc::uid_t, gid: libc::gid_t, scfilter_level: i32, sock_fd: i32) -> ! {
    // Finish minimal initialisation and run using the scheduler loop similarly
    // to the main process

    debug_log!("Helper started");

    socket::close_reusable_sockets();

    // Suppress a log message about disabled clock control
    let log_severity = logging::get_min_severity();
    logging::set_min_severity(Severity::Err);

    system::initialise(false);
    logging::set_min_severity(log_severity);

    if sys::geteuid() == 0 && (uid != 0 || gid != 0) {
        system::drop_root(uid, gid, ProcessContext::NtskeHelper);
    }

    initialise();

    util::set_quit_signals_handler(helper_signal, true);
    if scfilter_level != 0 {
        system::enable_system_call_filter(scfilter_level, ProcessContext::NtskeHelper);
    }

    sched::add_file_handler(sock_fd, sched::FILE_INPUT, std::rc::Rc::new(|fd, _| handle_helper_request(fd)));

    sched::main_loop();

    debug_log!("Helper exiting");

    sched::remove_file_handler(sock_fd);
    sys::close(sock_fd);

    finalise();
    socket::finalise();
    system::finalise();
    sched::finalise();
    local::finalise();
    crate::privops::finalise();
    logging::finalise();

    util::reset_get_random_functions();

    sys::exit(0);
}

/// `NKS_PreInitialise()`: starts the helper processes.
pub fn pre_initialise(uid: libc::uid_t, gid: libc::gid_t, scfilter_level: i32) {
    st(|s| {
        s.helper_sock_fd = INVALID_SOCK_FD;
        s.is_helper = false;
    });

    if conf::get_nts_server_cert_and_key_files().0.is_empty() {
        return;
    }

    let processes = conf::with(|c| c.nts_server_processes);
    if processes <= 0 {
        return;
    }

    // Start helper processes to perform (computationally expensive) NTS-KE
    // sessions with clients on sockets forwarded from the main process

    let Some((sock_fd1, sock_fd2)) = socket::open_unix_socket_pair(0) else {
        log_fatal!("Could not open socket pair");
    };

    for _ in 0..processes {
        let pid = sys::fork();

        if pid < 0 {
            log_fatal!("fork() failed : ", sys::strerror(sys::errno()));
        }

        if pid > 0 {
            continue;
        }

        st(|s| s.is_helper = true);

        util::reset_get_random_functions();

        logging::close_parent_fd();

        socket::close_socket(sock_fd1);

        run_helper(uid, gid, scfilter_level, sock_fd2);
    }

    socket::close_socket(sock_fd2);
    st(|s| s.helper_sock_fd = sock_fd1);
}

/// `NKS_Initialise()`.
pub fn initialise() {
    st(|s| {
        s.server_sock_fd4 = INVALID_SOCK_FD;
        s.server_sock_fd6 = INVALID_SOCK_FD;
    });

    let (certs, keys) = conf::get_nts_server_cert_and_key_files();
    if certs.is_empty() {
        return;
    }

    if st(|s| s.helper_sock_fd) == INVALID_SOCK_FD {
        let Some(credentials) = nksn::create_server_cert_credentials(&certs, &keys) else {
            return;
        };
        st(|s| s.server_credentials = Some(credentials));
    } else {
        st(|s| s.server_credentials = None);
    }

    st(|s| {
        s.sessions = (0..conf::with(|c| c.nts_server_connections).max(0)).map(|_| None).collect();

        // Generate random keys, even if they will be replaced by reloaded keys,
        // or unused (in the helper)
        for i in 0..MAX_SERVER_KEYS {
            s.server_keys[i].siv = None;
            generate_key(s, i);
        }

        s.current_server_key = MAX_SERVER_KEYS - 1;
    });

    if !st(|s| s.is_helper) {
        let fd4 = open_socket(IPADDR_INET4);
        let fd6 = open_socket(IPADDR_INET6);
        let rotate = conf::with(|c| c.nts_rotate).max(0);
        st(|s| {
            s.server_sock_fd4 = fd4;
            s.server_sock_fd6 = fd6;
            s.key_rotation_interval = rotate;
        });

        // Reload saved keys, or save the new keys
        if !load_keys() {
            save_keys();
        }

        if rotate > 0 {
            let key_delay = rotate as f64 - (sched::get_last_event_mono_time() - st(|s| s.last_server_key_ts));
            sched::add_timeout_by_delay(key_delay.max(0.0), Box::new(key_timeout));
        }

        // Warn if keys are not saved, which can cause a flood of requests after
        // server restart
        if conf::with(|c| c.nts_dump_dir.is_none()) {
            log!(Warn, "No ntsdumpdir to save server keys");
        }
    }

    st(|s| s.initialised = true);
}

/// `NKS_Finalise()`.
pub fn finalise() {
    if !st(|s| s.initialised) {
        return;
    }

    let (helper_sock_fd, fd4, fd6, is_helper) =
        st(|s| (s.helper_sock_fd, s.server_sock_fd4, s.server_sock_fd6, s.is_helper));

    if helper_sock_fd != INVALID_SOCK_FD {
        // Send the helpers a request to exit
        for _ in 0..conf::with(|c| c.nts_server_processes) {
            socket::send(helper_sock_fd, b"\0");
        }
        socket::close_socket(helper_sock_fd);
    }
    if fd4 != INVALID_SOCK_FD {
        socket::close_socket(fd4);
    }
    if fd6 != INVALID_SOCK_FD {
        socket::close_socket(fd6);
    }

    if !is_helper {
        save_keys();
    }

    let (sessions, credentials) = st(|s| {
        for key in &mut s.server_keys {
            key.siv = None;
        }
        (std::mem::take(&mut s.sessions), s.server_credentials.take())
    });

    for session in sessions.into_iter().flatten() {
        nksn::destroy_instance(&session);
    }

    if let Some(credentials) = credentials {
        nksn::destroy_cert_credentials(credentials);
    }
}

/// `NKS_DumpKeys()`.
pub fn dump_keys() {
    save_keys();
}

/// `NKS_ReloadKeys()`.
pub fn reload_keys() {
    // Don't load the keys if they are expected to be generated by this server
    // instance (i.e. they are already loaded) to not delay the next rotation
    if st(|s| s.key_rotation_interval) > 0 {
        return;
    }

    load_keys();
}

/// `NKS_GenerateCookie()`: a server cookie is the key ID, a nonce, and the
/// encrypted C2S and S2C keys.
pub fn generate_cookie(context: &Context) -> Option<Cookie> {
    st(|s| {
        if !s.initialised {
            debug_log!("NTS server disabled");
            return None;
        }

        // The AEAD ID is not encoded in the cookie. It is implied from the key
        // length (as long as only algorithms with different key lengths are
        // supported).

        if context.c2s.length < 0
            || context.c2s.length as usize > NKE_MAX_KEY_LENGTH
            || context.s2c.length != context.c2s.length
        {
            debug_log!("Invalid key length");
            return None;
        }

        let key = &s.server_keys[s.current_server_key];
        let siv = key.siv.as_ref().expect("a keyed SIV");
        let nonce_length = key.nonce_length as usize;

        let mut cookie = Cookie::default();
        cookie.cookie[..4].copy_from_slice(&key.id.to_be_bytes());

        let nonce = COOKIE_HEADER_SIZE..COOKIE_HEADER_SIZE + nonce_length;
        assert!(nonce.end <= NKE_MAX_COOKIE_LENGTH);
        util::get_random_bytes(&mut cookie.cookie[nonce.clone()]);

        let mut plaintext = Vec::with_capacity(2 * NKE_MAX_KEY_LENGTH);
        plaintext.extend_from_slice(context.c2s.bytes());
        plaintext.extend_from_slice(context.s2c.bytes());

        let tag_length = siv.get_tag_length() as usize;
        let length = COOKIE_HEADER_SIZE + nonce_length + plaintext.len() + tag_length;
        assert!(length <= NKE_MAX_COOKIE_LENGTH);
        cookie.length = length as i32;

        let nonce_bytes = cookie.cookie[nonce.clone()].to_vec();
        if !siv.encrypt(&nonce_bytes, &[], &plaintext, &mut cookie.cookie[nonce.end..length]) {
            debug_log!("Could not encrypt cookie");
            return None;
        }

        Some(cookie)
    })
}

/// `NKS_DecodeCookie()`.
pub fn decode_cookie(cookie: &Cookie) -> Option<Context> {
    st(|s| {
        if !s.initialised {
            debug_log!("NTS server disabled");
            return None;
        }

        if cookie.length <= COOKIE_HEADER_SIZE as i32 {
            debug_log!("Invalid cookie length");
            return None;
        }

        let key_id = u32::from_be_bytes([cookie.cookie[0], cookie.cookie[1], cookie.cookie[2], cookie.cookie[3]]);
        let key = &s.server_keys[key_id as usize % MAX_SERVER_KEYS];
        if key_id != key.id {
            debug_log!("Unknown key ", format!("{key_id:X}"));
            return None;
        }

        let siv = key.siv.as_ref().expect("a keyed SIV");
        let tag_length = siv.get_tag_length();

        if cookie.length <= COOKIE_HEADER_SIZE as i32 + key.nonce_length + tag_length {
            debug_log!("Invalid cookie length");
            return None;
        }

        let nonce = COOKIE_HEADER_SIZE..COOKIE_HEADER_SIZE + key.nonce_length as usize;
        let ciphertext = nonce.end..cookie.length as usize;
        let plaintext_length = ciphertext.len() - tag_length as usize;

        if plaintext_length > 2 * NKE_MAX_KEY_LENGTH || !plaintext_length.is_multiple_of(2) {
            debug_log!("Invalid cookie length");
            return None;
        }

        let mut plaintext = vec![0u8; plaintext_length];
        if !siv.decrypt(&cookie.cookie[nonce], &[], &cookie.cookie[ciphertext], &mut plaintext) {
            debug_log!("Could not decrypt cookie");
            return None;
        }

        // Select a supported algorithm corresponding to the key length, avoiding
        // potentially slow SIV_GetKeyLength()
        let algorithm = match plaintext_length / 2 {
            16 => AEAD_AES_128_GCM_SIV,
            32 => AEAD_AES_SIV_CMAC_256,
            _ => {
                debug_log!("Unknown key length");
                return None;
            }
        };

        let half = plaintext_length / 2;
        let mut context = Context { algorithm, ..Context::default() };
        context.c2s.length = half as i32;
        context.s2c.length = half as i32;
        context.c2s.key[..half].copy_from_slice(&plaintext[..half]);
        context.s2c.key[..half].copy_from_slice(&plaintext[half..]);

        Some(context)
    })
}
