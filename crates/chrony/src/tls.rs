//! `tls_gnutls.c`: the TLS sessions of NTS-KE over GnuTLS.

use std::cell::Cell;
use std::ffi::{CString, c_int, c_uint, c_void};

use crate::logging::Severity;
use crate::sys::gnutls::{self as g, Datum};
use crate::{conf, debug_log, local, log, log_fatal, logging, msg, sys, util};

/// `TLS_Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The operation succeeded.
    Success,
    /// The operation failed: no more operations, the session is to be destroyed.
    Failed,
    /// The session was closed by the other end.
    Closed,
    /// The operation is to be called again when input is ready.
    AgainInput,
    /// The operation is to be called again when output is ready.
    AgainOutput,
}

/// Server certificates and their keys.
pub type CertsKeys<'a> = (&'a [Vec<u8>], &'a [Vec<u8>]);

/// `TLS_Credentials`: GnuTLS certificate credentials, shared by sessions (made
/// by [`create_credentials()`] only, valid until [`destroy_credentials()`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Credentials(g::Credentials);

thread_local! {
    static PRIORITY_CACHE: Cell<g::Priority> = const { Cell::new(std::ptr::null_mut()) };
}

/// The time GnuTLS checks certificates against: chronyd's clock.
unsafe extern "C" fn get_time(t: *mut libc::time_t) -> libc::time_t {
    let (now, _) = local::read_cooked_time();
    if !t.is_null() {
        // SAFETY: GnuTLS passes a valid time_t or NULL.
        unsafe { *t = now.tv_sec };
    }
    now.tv_sec
}

fn cstring(s: &[u8]) -> CString {
    CString::new(s).expect("no NUL in a TLS string")
}

/// `TLS_Initialise()`.
pub fn initialise() -> bool {
    // SAFETY: plain GnuTLS calls; the priority string is NUL-terminated.
    unsafe {
        let r = g::gnutls_global_init();
        if r < 0 {
            log_fatal!("Could not initialise ", "gnutls", " : ", g::strerror(r));
        }

        // Prepare a priority cache for server and client NTS-KE sessions (the NTS
        // specification requires TLS1.3 or later)
        let mut cache: g::Priority = std::ptr::null_mut();
        let r = g::gnutls_priority_init2(
            &mut cache,
            c"-VERS-SSL3.0:-VERS-TLS1.0:-VERS-TLS1.1:-VERS-TLS1.2:-VERS-DTLS-ALL".as_ptr(),
            std::ptr::null_mut(),
            g::PRIORITY_INIT_DEF_APPEND,
        );
        if r < 0 {
            log!(Err, "Could not initialise ", "priority cache for TLS", " : ", g::strerror(r));
            g::gnutls_global_deinit();
            return false;
        }
        PRIORITY_CACHE.with(|p| p.set(cache));

        // Use our clock instead of the system clock in certificate verification
        g::gnutls_global_set_time_function(get_time);
    }
    true
}

/// `TLS_Finalise()`.
pub fn finalise() {
    // SAFETY: the cache was made by initialise().
    unsafe {
        g::gnutls_priority_deinit(PRIORITY_CACHE.with(|p| p.replace(std::ptr::null_mut())));
        g::gnutls_global_deinit();
    }
}

/// `TLS_CreateCredentials()`: server credentials from certificates and their keys,
/// or client credentials trusting the certificates of the set `trusted_cert_set`
/// (and the system's, for the set 0 unless `nosystemcert`).
pub fn create_credentials(
    certs_keys: Option<CertsKeys>,
    trusted_certs: &[Vec<u8>],
    trusted_certs_ids: &[u32],
    trusted_cert_set: u32,
) -> Option<Credentials> {
    let mut credentials: g::Credentials = std::ptr::null_mut();

    // SAFETY: GnuTLS calls on the credentials made here, with NUL-terminated paths.
    let r = unsafe {
        (|| {
            let r = g::gnutls_certificate_allocate_credentials(&mut credentials);
            if r < 0 {
                return r;
            }

            if let Some((certs, keys)) = certs_keys {
                for (cert, key) in certs.iter().zip(keys) {
                    util::check_file_permissions(key, 0o771);
                    let r = g::gnutls_certificate_set_x509_key_file(
                        credentials,
                        cstring(cert).as_ptr(),
                        cstring(key).as_ptr(),
                        g::X509_FMT_PEM,
                    );
                    if r < 0 {
                        return r;
                    }
                }
            } else {
                if trusted_cert_set == 0 && conf::with(|c| c.no_system_cert) == 0 {
                    let r = g::gnutls_certificate_set_x509_system_trust(credentials);
                    if r < 0 {
                        return r;
                    }
                }

                for (path, &id) in trusted_certs.iter().zip(trusted_certs_ids) {
                    if id != trusted_cert_set {
                        continue;
                    }

                    let p = cstring(path);
                    let r = if sys::stat(path).is_ok_and(|st| st.is_dir()) {
                        g::gnutls_certificate_set_x509_trust_dir(credentials, p.as_ptr(), g::X509_FMT_PEM)
                    } else {
                        g::gnutls_certificate_set_x509_trust_file(credentials, p.as_ptr(), g::X509_FMT_PEM)
                    };
                    if r < 0 {
                        return r;
                    }

                    debug_log!("Added ", r, " trusted certs from ", &path[..]);
                }
            }
            0
        })()
    };

    if r < 0 {
        log!(Err, "Could not set credentials : ", g::strerror(r));
        if !credentials.is_null() {
            // SAFETY: allocated above.
            unsafe { g::gnutls_certificate_free_credentials(credentials) };
        }
        return None;
    }

    Some(Credentials(credentials))
}

/// `TLS_DestroyCredentials()`.
pub fn destroy_credentials(credentials: Credentials) {
    // SAFETY: made by create_credentials().
    unsafe { g::gnutls_certificate_free_credentials(credentials.0) };
}

/// `TLS_Instance`: a TLS session.
#[derive(Debug)]
pub struct Instance {
    session: g::Session,
    server: bool,
    label: Vec<u8>,
    alpn_name: Vec<u8>,
    // Kept alive for GnuTLS, which keeps pointers to them
    _server_name: Option<CString>,
}

impl Drop for Instance {
    /// `TLS_DestroyInstance()`.
    fn drop(&mut self) {
        if !self.session.is_null() {
            // SAFETY: made by gnutls_init().
            unsafe { g::gnutls_deinit(self.session) };
        }
    }
}

impl Instance {
    fn severity(&self) -> Severity {
        if self.server { Severity::Debug } else { Severity::Err }
    }

    /// `TLS_CreateInstance()`: a session on the connected `sock_fd`, verifying a
    /// server's certificate for `server_name` as a client.
    pub fn new(
        server_mode: bool,
        sock_fd: i32,
        server_name: Option<&[u8]>,
        label: &[u8],
        alpn_name: &[u8],
        credentials: Credentials,
        disable_time_checks: bool,
    ) -> Option<Instance> {
        let mut inst = Instance {
            session: std::ptr::null_mut(),
            server: server_mode,
            label: label.to_vec(),
            alpn_name: alpn_name.to_vec(),
            _server_name: None,
        };

        let flags = g::NONBLOCK | g::NO_TICKETS | if server_mode { g::SERVER } else { g::CLIENT };
        // SAFETY: inst.session receives the new session.
        let r = unsafe { g::gnutls_init(&mut inst.session, flags) };
        if r < 0 {
            log!(Err, "Could not ", "create", " TLS session : ", g::strerror(r));
            inst.session = std::ptr::null_mut();
            log!(Err, "Could not ", "set", " TLS session : ", g::strerror(r));
            return None;
        }

        // SAFETY: GnuTLS calls on the session made above; every pointer passed
        // stays valid for the session's life (the name in inst, the cache and the
        // credentials until the session is destroyed).
        let r = unsafe {
            (|| {
                if !server_mode {
                    let mut name = server_name.expect("client needs a server name").to_vec();

                    // Remove the trailing dot from the hostname if present as
                    // expected by gnutls_server_name_set() and
                    // gnutls_session_set_verify_cert()
                    if name.len() > 1 && name.last() == Some(&b'.') {
                        name.pop();
                    }
                    // Like C, a name with a NUL ends there
                    if let Some(i) = name.iter().position(|&b| b == 0) {
                        name.truncate(i);
                    }

                    if !util::is_string_ip(&name) {
                        let r = g::gnutls_server_name_set(inst.session, g::NAME_DNS, name.as_ptr().cast(), name.len());
                        if r < 0 {
                            return r;
                        }
                    }

                    let mut vflags = 0;
                    if disable_time_checks {
                        vflags |= g::VERIFY_DISABLE_TIME_CHECKS | g::VERIFY_DISABLE_TRUSTED_TIME_CHECKS;
                        debug_log!("Disabled time checks");
                    }

                    let name = cstring(&name);
                    g::gnutls_session_set_verify_cert(inst.session, name.as_ptr(), vflags);
                    inst._server_name = Some(name);
                }

                let r = g::gnutls_priority_set(inst.session, PRIORITY_CACHE.with(|p| p.get()));
                if r < 0 {
                    return r;
                }

                let r = g::gnutls_credentials_set(inst.session, g::CRD_CERTIFICATE, credentials.0);
                if r < 0 {
                    return r;
                }

                let alpn = Datum { data: inst.alpn_name.as_ptr() as *mut u8, size: inst.alpn_name.len() as c_uint };
                let r = g::gnutls_alpn_set_protocols(inst.session, &alpn, 1, 0);
                if r < 0 {
                    return r;
                }

                g::gnutls_transport_set_int2(inst.session, sock_fd, sock_fd);
                0
            })()
        };

        if r < 0 {
            log!(Err, "Could not ", "set", " TLS session : ", g::strerror(r));
            return None;
        }

        Some(inst)
    }

    /// `check_alpn()`.
    fn check_alpn(&self) -> bool {
        let mut alpn = Datum { data: std::ptr::null_mut(), size: 0 };
        // SAFETY: GnuTLS fills alpn with a pointer into the session.
        unsafe {
            g::gnutls_alpn_get_selected_protocol(self.session, &mut alpn) >= 0
                && alpn.size as usize == self.alpn_name.len()
                && std::slice::from_raw_parts(alpn.data, alpn.size as usize) == &self.alpn_name[..]
        }
    }

    /// `again()`: which way the interrupted operation is waiting.
    fn again(&self) -> Status {
        // SAFETY: a valid session.
        if unsafe { g::gnutls_record_get_direction(self.session) } != 0 {
            Status::AgainOutput
        } else {
            Status::AgainInput
        }
    }

    /// `TLS_DoHandshake()`.
    pub fn do_handshake(&mut self) -> Status {
        // SAFETY: a valid session.
        let r = unsafe { g::gnutls_handshake(self.session) };

        if r < 0 {
            // SAFETY: plain GnuTLS call.
            if unsafe { g::gnutls_error_is_fatal(r) } != 0 {
                // Get a description of verification errors
                let mut cert_error: Option<Vec<u8>> = None;
                if r == g::E_CERTIFICATE_VERIFICATION_ERROR {
                    let mut out = Datum { data: std::ptr::null_mut(), size: 0 };
                    // SAFETY: GnuTLS allocates out.data, a NUL-terminated string,
                    // freed here.
                    unsafe {
                        if g::gnutls_certificate_verification_status_print(
                            g::gnutls_session_get_verify_cert_status(self.session),
                            g::gnutls_certificate_type_get(self.session),
                            &mut out,
                            0,
                        ) >= 0
                            && !out.data.is_null()
                        {
                            cert_error = Some(std::ffi::CStr::from_ptr(out.data.cast()).to_bytes().to_vec());
                            (g::gnutls_free)(out.data.cast::<c_void>());
                        }
                    }
                }

                let (sep, err) = match &cert_error {
                    Some(e) => (" ", &e[..]),
                    None => ("", &b""[..]),
                };
                logging::message(
                    self.severity(),
                    msg!("TLS handshake with ", &self.label[..], " failed : ", g::strerror(r), sep, err),
                );

                // Increase the retry interval if the handshake did not fail due to
                // the other end closing the connection
                if r != g::E_PULL_ERROR && r != g::E_PREMATURE_TERMINATION {
                    return Status::Failed;
                }

                return Status::Closed;
            }

            return self.again();
        }

        if !self.check_alpn() {
            logging::message(self.severity(), msg!("NTS-KE not supported by ", &self.label[..]));
            return Status::Failed;
        }

        Status::Success
    }

    /// `TLS_Send()`: the status and the number of bytes sent.
    pub fn send(&mut self, data: &[u8]) -> (Status, usize) {
        // SAFETY: a valid session and buffer.
        let r = unsafe { g::gnutls_record_send(self.session, data.as_ptr().cast(), data.len()) };

        if r < 0 {
            // SAFETY: plain GnuTLS call.
            if unsafe { g::gnutls_error_is_fatal(r as c_int) } != 0 {
                logging::message(
                    self.severity(),
                    msg!("Could not send NTS-KE message to ", &self.label[..], " : ", g::strerror(r as c_int)),
                );
                return (Status::Failed, 0);
            }
            return (Status::AgainOutput, 0);
        }

        (Status::Success, r as usize)
    }

    /// `TLS_Receive()`: the status and the number of bytes received.
    pub fn receive(&mut self, data: &mut [u8]) -> (Status, usize) {
        // SAFETY: a valid session and buffer.
        let r = unsafe { g::gnutls_record_recv(self.session, data.as_mut_ptr().cast(), data.len()) };

        if r < 0 {
            let r = r as c_int;
            // Handle a renegotiation request on both client and server as a
            // protocol error
            // SAFETY: plain GnuTLS call.
            if unsafe { g::gnutls_error_is_fatal(r) } != 0 || r == g::E_REHANDSHAKE {
                logging::message(
                    self.severity(),
                    msg!("Could not receive NTS-KE message from ", &self.label[..], " : ", g::strerror(r)),
                );
                return (Status::Failed, 0);
            }
            return (Status::AgainInput, 0);
        }

        (Status::Success, r as usize)
    }

    /// `TLS_CheckPending()`.
    pub fn check_pending(&self) -> bool {
        // SAFETY: a valid session.
        unsafe { g::gnutls_record_check_pending(self.session) > 0 }
    }

    /// `TLS_Shutdown()`.
    pub fn shutdown(&mut self) -> Status {
        // SAFETY: a valid session.
        let r = unsafe { g::gnutls_bye(self.session, g::SHUT_RDWR) };

        if r < 0 {
            // SAFETY: plain GnuTLS call.
            if unsafe { g::gnutls_error_is_fatal(r) } != 0 {
                debug_log!("Shutdown with ", &self.label[..], " failed : ", g::strerror(r));
                return Status::Failed;
            }
            return self.again();
        }

        Status::Success
    }

    /// `TLS_ExportKey()`: the RFC 5705 exporter.
    pub fn export_key(&self, label: &[u8], context: &[u8], key: &mut [u8]) -> bool {
        // SAFETY: a valid session and buffers of the lengths given.
        unsafe {
            g::gnutls_prf_rfc5705(
                self.session,
                label.len(),
                label.as_ptr().cast(),
                context.len(),
                context.as_ptr().cast(),
                key.len(),
                key.as_mut_ptr().cast(),
            ) >= 0
        }
    }
}
