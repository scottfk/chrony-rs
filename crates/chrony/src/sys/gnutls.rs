//! GnuTLS 3, as `tls_gnutls.c` uses it.

use std::ffi::{c_char, c_int, c_uint, c_void};

pub type Session = *mut c_void;
pub type Credentials = *mut c_void;
pub type Priority = *mut c_void;

/// `gnutls_datum_t`.
#[repr(C)]
#[derive(Debug)]
pub struct Datum {
    pub data: *mut u8,
    pub size: c_uint,
}

pub const NONBLOCK: c_uint = 8;
pub const NO_TICKETS: c_uint = 1024;
pub const SERVER: c_uint = 1;
pub const CLIENT: c_uint = 2;
pub const NAME_DNS: c_int = 1;
pub const VERIFY_DISABLE_TIME_CHECKS: c_uint = 64;
pub const VERIFY_DISABLE_TRUSTED_TIME_CHECKS: c_uint = 128;
pub const CRD_CERTIFICATE: c_int = 1;
pub const X509_FMT_PEM: c_int = 1;
pub const E_CERTIFICATE_VERIFICATION_ERROR: c_int = -348;
pub const E_PULL_ERROR: c_int = -54;
pub const E_PREMATURE_TERMINATION: c_int = -110;
pub const E_REHANDSHAKE: c_int = -37;
pub const SHUT_RDWR: c_int = 0;
pub const PRIORITY_INIT_DEF_APPEND: c_uint = 1;

pub type TimeFn = unsafe extern "C" fn(t: *mut libc::time_t) -> libc::time_t;

#[link(name = "gnutls")]
unsafe extern "C" {
    pub fn gnutls_global_init() -> c_int;
    pub fn gnutls_global_deinit();
    pub fn gnutls_strerror(error: c_int) -> *const c_char;
    pub fn gnutls_priority_init2(
        priority: *mut Priority,
        priorities: *const c_char,
        err_pos: *mut *const c_char,
        flags: c_uint,
    ) -> c_int;
    pub fn gnutls_priority_deinit(priority: Priority);
    pub fn gnutls_global_set_time_function(time_func: TimeFn);
    pub fn gnutls_certificate_allocate_credentials(res: *mut Credentials) -> c_int;
    pub fn gnutls_certificate_free_credentials(sc: Credentials);
    pub fn gnutls_certificate_set_x509_key_file(
        res: Credentials,
        certfile: *const c_char,
        keyfile: *const c_char,
        type_: c_int,
    ) -> c_int;
    pub fn gnutls_certificate_set_x509_system_trust(cred: Credentials) -> c_int;
    pub fn gnutls_certificate_set_x509_trust_dir(cred: Credentials, ca_dir: *const c_char, type_: c_int) -> c_int;
    pub fn gnutls_certificate_set_x509_trust_file(cred: Credentials, cafile: *const c_char, type_: c_int) -> c_int;
    pub fn gnutls_init(session: *mut Session, flags: c_uint) -> c_int;
    pub fn gnutls_deinit(session: Session);
    pub fn gnutls_server_name_set(session: Session, type_: c_int, name: *const c_void, name_length: usize) -> c_int;
    pub fn gnutls_session_set_verify_cert(session: Session, hostname: *const c_char, flags: c_uint);
    pub fn gnutls_priority_set(session: Session, priority: Priority) -> c_int;
    pub fn gnutls_credentials_set(session: Session, type_: c_int, cred: *mut c_void) -> c_int;
    pub fn gnutls_alpn_set_protocols(
        session: Session,
        protocols: *const Datum,
        protocols_size: c_uint,
        flags: c_uint,
    ) -> c_int;
    pub fn gnutls_alpn_get_selected_protocol(session: Session, protocol: *mut Datum) -> c_int;
    pub fn gnutls_transport_set_int2(session: Session, r: c_int, s: c_int);
    pub fn gnutls_handshake(session: Session) -> c_int;
    pub fn gnutls_error_is_fatal(error: c_int) -> c_int;
    pub fn gnutls_session_get_verify_cert_status(session: Session) -> c_uint;
    pub fn gnutls_certificate_type_get(session: Session) -> c_int;
    pub fn gnutls_certificate_verification_status_print(
        status: c_uint,
        type_: c_int,
        out: *mut Datum,
        flags: c_uint,
    ) -> c_int;
    pub fn gnutls_record_get_direction(session: Session) -> c_int;
    pub fn gnutls_record_send(session: Session, data: *const c_void, data_size: usize) -> isize;
    pub fn gnutls_record_recv(session: Session, data: *mut c_void, data_size: usize) -> isize;
    pub fn gnutls_record_check_pending(session: Session) -> usize;
    pub fn gnutls_bye(session: Session, how: c_int) -> c_int;
    pub fn gnutls_prf_rfc5705(
        session: Session,
        label_size: usize,
        label: *const c_char,
        context_size: usize,
        context: *const c_char,
        outsize: usize,
        out: *mut c_char,
    ) -> c_int;
    pub static gnutls_free: unsafe extern "C" fn(ptr: *mut c_void);
}

/// `gnutls_strerror()` as bytes.
pub fn strerror(r: c_int) -> Vec<u8> {
    // SAFETY: gnutls_strerror() returns a static string for any code.
    unsafe { std::ffi::CStr::from_ptr(gnutls_strerror(r)).to_bytes().to_vec() }
}
