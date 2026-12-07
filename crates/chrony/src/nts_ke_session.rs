//! `nts_ke_session.c`: an NTS-KE session, client or server: a TLS connection
//! over which one request and one response, each a message of records, go.

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use crate::local::{self, ChangeType, HandlerId};
use crate::logging::{self, Severity};
use crate::nts_ke::*;
use crate::sched::{self, TimeoutId};
use crate::siv;
use crate::tls::{self, Status};
use crate::{conf, debug_log, log, msg, socket, sys};

/// `INVALID_SOCK_FD`.
const INVALID_SOCK_FD: i32 = -8;

/// `sizeof (struct RecordHeader)`: the type and body length.
const RECORD_HEADER_SIZE: usize = 4;

/// `struct Message`.
#[derive(Debug)]
struct Message {
    length: usize,
    sent: usize,
    parsed: usize,
    complete: bool,
    data: Box<[u8; NKE_MAX_MESSAGE_LENGTH]>,
}

impl Message {
    /// `reset_message()`.
    fn reset(&mut self) {
        self.length = 0;
        self.sent = 0;
        self.parsed = 0;
        self.complete = false;
    }

    /// `add_record()`.
    fn add_record(&mut self, critical: bool, type_: i32, body: &[u8]) -> bool {
        assert!(self.length <= self.data.len());

        if body.len() > 0xffff
            || !(0..=0x7fff).contains(&type_)
            || self.length + RECORD_HEADER_SIZE + body.len() > self.data.len()
        {
            return false;
        }

        let t = (if critical { NKE_RECORD_CRITICAL_BIT } else { 0 } | type_) as u16;
        let l = self.length;
        self.data[l..l + 2].copy_from_slice(&t.to_be_bytes());
        self.data[l + 2..l + 4].copy_from_slice(&(body.len() as u16).to_be_bytes());
        self.data[l + 4..l + 4 + body.len()].copy_from_slice(body);
        self.length += RECORD_HEADER_SIZE + body.len();

        true
    }

    /// `get_record()`: the next record's criticality, type and body, copying as
    /// much of the body as fits into `body`.
    fn get_record(&mut self, body: Option<&mut [u8]>) -> Option<Record> {
        if self.length < self.parsed + RECORD_HEADER_SIZE {
            return None;
        }

        let p = self.parsed;
        let t = u16::from_be_bytes([self.data[p], self.data[p + 1]]) as i32;
        let blen = u16::from_be_bytes([self.data[p + 2], self.data[p + 3]]) as usize;
        let rlen = RECORD_HEADER_SIZE + blen;

        if self.length < self.parsed + rlen {
            return None;
        }

        if let Some(body) = body {
            let n = body.len().min(blen);
            body[..n].copy_from_slice(&self.data[p + RECORD_HEADER_SIZE..p + RECORD_HEADER_SIZE + n]);
        }

        self.parsed += rlen;

        Some(Record {
            critical: t & NKE_RECORD_CRITICAL_BIT != 0,
            type_: t & !NKE_RECORD_CRITICAL_BIT,
            body_length: blen as i32,
        })
    }

    /// `check_message_format()`: whether the message so far is well formed (a
    /// message cut short is, unless the connection was closed: `eof`).
    fn check_format(&mut self, eof: bool) -> bool {
        let (mut ends, mut last_type) = (0, -1);

        self.parsed = 0;
        self.complete = false;

        while let Some(r) = self.get_record(None) {
            last_type = r.type_;
            if r.type_ == NKE_RECORD_END_OF_MESSAGE {
                if !r.critical || r.body_length != 0 || ends > 0 {
                    return false;
                }
                ends += 1;
            }
        }

        // If the message cannot be fully parsed, but more data may be coming,
        // consider the format to be ok
        if self.length == 0 || self.parsed < self.length {
            return !eof;
        }

        if last_type != NKE_RECORD_END_OF_MESSAGE {
            return !eof;
        }

        self.complete = true;

        true
    }
}

/// A record of a received message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    pub critical: bool,
    pub type_: i32,
    pub body_length: i32,
}

/// `KeState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeState {
    WaitConnect,
    Handshake,
    Send,
    Receive,
    Shutdown,
    Stopped,
}

/// The handler of a received message: false stops the session.
pub type MessageHandler = Rc<dyn Fn(&Instance) -> bool>;

/// `struct NKSN_Instance_Record`.
pub struct Session {
    server: bool,
    server_name: Option<Vec<u8>>,
    handler: MessageHandler,

    state: KeState,
    sock_fd: i32,
    label: Option<Vec<u8>>,
    tls_session: Option<tls::Instance>,
    timeout_id: TimeoutId,
    retry_factor: i32,

    message: Message,
    new_message: bool,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("server", &self.server)
            .field("state", &self.state)
            .field("sock_fd", &self.sock_fd)
            .finish_non_exhaustive()
    }
}

/// `NKSN_Instance`.
pub type Instance = Rc<RefCell<Session>>;

thread_local! {
    static CREDENTIALS_COUNTER: Cell<i32> = const { Cell::new(0) };
    static CLOCK_UPDATES: Cell<i32> = const { Cell::new(0) };
    static TLS_INITIALISED: Cell<bool> = const { Cell::new(false) };
    static STEP_HANDLER: Cell<Option<HandlerId>> = const { Cell::new(None) };
}

impl Session {
    fn severity(&self) -> Severity {
        if self.server { Severity::Debug } else { Severity::Err }
    }

    fn label(&self) -> &[u8] {
        self.label.as_deref().unwrap_or(b"")
    }

    /// `stop_session()`.
    fn stop(&mut self) {
        if self.state == KeState::Stopped {
            return;
        }

        self.state = KeState::Stopped;

        sched::remove_file_handler(self.sock_fd);
        socket::close_socket(self.sock_fd);
        self.sock_fd = INVALID_SOCK_FD;

        self.label = None;
        self.tls_session = None;

        sched::remove_timeout(self.timeout_id);
        self.timeout_id = 0;
    }

    /// `set_input_output()`.
    fn set_input_output(&self, output: bool) {
        sched::set_file_handler_event(self.sock_fd, sched::FILE_INPUT, !output);
        sched::set_file_handler_event(self.sock_fd, sched::FILE_OUTPUT, output);
    }

    /// `change_state()`.
    fn change_state(&mut self, state: KeState) {
        let output = match state {
            KeState::Handshake => !self.server,
            KeState::WaitConnect | KeState::Send | KeState::Shutdown => true,
            KeState::Receive => false,
            KeState::Stopped => unreachable!(),
        };

        self.set_input_output(output);

        self.state = state;
    }

    /// `handle_event()`: whether a complete message was received.
    fn handle_event(&mut self, event: i32) -> bool {
        debug_log!("Session event ", event, " fd=", self.sock_fd, " state=", self.state as i32);

        match self.state {
            KeState::WaitConnect => {
                // Check if connect() succeeded
                if event != sched::FILE_OUTPUT {
                    return false;
                }

                // Get the socket error
                let r = socket::get_int_option(self.sock_fd, libc::SOL_SOCKET, libc::SO_ERROR).unwrap_or(libc::EINVAL);

                if r != 0 {
                    log!(Err, "Could not connect to ", self.label(), " : ", sys::strerror(r));
                    self.stop();
                    return false;
                }

                debug_log!("Connected to ", self.label());

                self.change_state(KeState::Handshake);
                false
            }

            KeState::Handshake => {
                let s = self.tls_session.as_mut().expect("session").do_handshake();

                match s {
                    Status::Success => {}
                    Status::AgainOutput | Status::AgainInput => {
                        self.set_input_output(s == Status::AgainOutput);
                        return false;
                    }
                    _ => {
                        self.stop();

                        // Increase the retry interval if the handshake did not fail
                        // due to the other end closing the connection
                        if s != Status::Closed {
                            self.retry_factor = NKE_RETRY_FACTOR2_TLS;
                        }

                        return false;
                    }
                }

                self.retry_factor = NKE_RETRY_FACTOR2_TLS;

                // Client will send a request to the server
                self.change_state(if self.server { KeState::Receive } else { KeState::Send });
                false
            }

            KeState::Send => {
                assert!(self.new_message && self.message.complete);
                assert!(self.message.length <= NKE_MAX_MESSAGE_LENGTH && self.message.length > self.message.sent);

                let (sent, length) = (self.message.sent, self.message.length);
                let (s, r) = self.tls_session.as_mut().expect("session").send(&self.message.data[sent..length]);

                match s {
                    Status::Success => {}
                    Status::AgainOutput => return false,
                    _ => {
                        self.stop();
                        return false;
                    }
                }

                debug_log!("Sent ", r, " bytes to ", self.label());

                self.message.sent += r;
                if self.message.sent < self.message.length {
                    return false;
                }

                // Client will receive a response
                self.change_state(if self.server { KeState::Shutdown } else { KeState::Receive });
                self.message.reset();
                self.new_message = false;
                false
            }

            KeState::Receive => {
                let mut r;
                loop {
                    if self.message.length >= NKE_MAX_MESSAGE_LENGTH {
                        debug_log!("Message is too long");
                        self.stop();
                        return false;
                    }

                    let l = self.message.length;
                    let s;
                    (s, r) = self.tls_session.as_mut().expect("session").receive(&mut self.message.data[l..]);

                    match s {
                        Status::Success => {}
                        Status::AgainInput => return false,
                        _ => {
                            self.stop();
                            return false;
                        }
                    }

                    debug_log!("Received ", r, " bytes from ", self.label());

                    self.message.length += r;

                    if !self.tls_session.as_ref().expect("session").check_pending() {
                        break;
                    }
                }

                if !self.message.check_format(r == 0) {
                    logging::message(self.severity(), msg!("Received invalid NTS-KE message from ", self.label()));
                    self.stop();
                    return false;
                }

                // Wait for more data if the message is not complete yet
                if !self.message.complete {
                    return false;
                }

                // Server will send a response to the client
                self.change_state(if self.server { KeState::Send } else { KeState::Shutdown });

                // Return success to process the received message
                true
            }

            KeState::Shutdown => {
                let s = self.tls_session.as_mut().expect("session").shutdown();

                match s {
                    Status::Success => {}
                    Status::AgainOutput | Status::AgainInput => {
                        self.set_input_output(s == Status::AgainOutput);
                        return false;
                    }
                    _ => {
                        self.stop();
                        return false;
                    }
                }

                socket::shutdown_connection(self.sock_fd);
                self.stop();

                debug_log!("Shutdown completed");
                false
            }

            KeState::Stopped => unreachable!(),
        }
    }
}

/// `read_write_socket()`.
fn read_write_socket(inst: &Instance, event: i32) {
    if !inst.borrow_mut().handle_event(event) {
        return;
    }

    // A valid message was received. Call the handler to process the message, and
    // prepare a response if it is a server.

    let handler = {
        let mut s = inst.borrow_mut();
        s.message.parsed = 0;
        s.handler.clone()
    };

    if !handler(inst) {
        inst.borrow_mut().stop();
    }
}

/// `session_timeout()`.
fn session_timeout(inst: &Instance) {
    let mut s = inst.borrow_mut();

    logging::message(s.severity(), msg!("NTS-KE session with ", s.label(), " timed out"));

    s.timeout_id = 0;
    s.stop();
}

/// `handle_step()`.
fn handle_step(change_type: ChangeType) {
    if change_type != ChangeType::UnknownStep {
        CLOCK_UPDATES.with(|c| c.set(c.get().saturating_add(1)));
    }
}

/// `init_tls()`.
fn init_tls() -> bool {
    if TLS_INITIALISED.with(Cell::get) {
        return true;
    }

    if !tls::initialise() {
        return false;
    }

    TLS_INITIALISED.with(|t| t.set(true));
    debug_log!("Initialised");

    let id = local::add_parameter_change_handler(Rc::new(|_, _, _, _, change_type| handle_step(change_type)));
    STEP_HANDLER.with(|h| h.set(Some(id)));

    true
}

/// `deinit_tls()`.
fn deinit_tls() {
    if !TLS_INITIALISED.with(Cell::get) || CREDENTIALS_COUNTER.with(Cell::get) > 0 {
        return;
    }

    if let Some(id) = STEP_HANDLER.with(Cell::take) {
        local::remove_parameter_change_handler(id);
    }

    tls::finalise();
    TLS_INITIALISED.with(|t| t.set(false));
    debug_log!("Deinitialised");
}

/// `create_credentials()`.
fn create_credentials(
    certs_keys: Option<tls::CertsKeys>,
    trusted_certs: &[Vec<u8>],
    trusted_certs_ids: &[u32],
    trusted_cert_set: u32,
) -> Option<tls::Credentials> {
    if !init_tls() {
        return None;
    }

    let Some(credentials) = tls::create_credentials(certs_keys, trusted_certs, trusted_certs_ids, trusted_cert_set)
    else {
        deinit_tls();
        return None;
    };

    CREDENTIALS_COUNTER.with(|c| c.set(c.get() + 1));

    Some(credentials)
}

/// `NKSN_CreateServerCertCredentials()`.
pub fn create_server_cert_credentials(certs: &[Vec<u8>], keys: &[Vec<u8>]) -> Option<tls::Credentials> {
    create_credentials(Some((certs, keys)), &[], &[], 0)
}

/// `NKSN_CreateClientCertCredentials()`.
pub fn create_client_cert_credentials(
    certs: &[Vec<u8>],
    ids: &[u32],
    trusted_cert_set: u32,
) -> Option<tls::Credentials> {
    create_credentials(None, certs, ids, trusted_cert_set)
}

/// `NKSN_DestroyCertCredentials()`.
pub fn destroy_cert_credentials(credentials: tls::Credentials) {
    tls::destroy_credentials(credentials);
    CREDENTIALS_COUNTER.with(|c| c.set(c.get() - 1));
    deinit_tls();
}

/// `NKSN_CreateInstance()`.
pub fn create_instance(server_mode: bool, server_name: Option<&[u8]>, handler: MessageHandler) -> Instance {
    Rc::new(RefCell::new(Session {
        server: server_mode,
        server_name: server_name.map(<[u8]>::to_vec),
        handler,
        state: KeState::Stopped,
        sock_fd: INVALID_SOCK_FD,
        label: None,
        tls_session: None,
        timeout_id: 0,
        retry_factor: NKE_RETRY_FACTOR2_CONNECT,
        message: Message {
            length: 0,
            sent: 0,
            parsed: 0,
            complete: false,
            data: Box::new([0; NKE_MAX_MESSAGE_LENGTH]),
        },
        new_message: false,
    }))
}

/// `NKSN_DestroyInstance()`.
pub fn destroy_instance(inst: &Instance) {
    inst.borrow_mut().stop();
}

/// `NKSN_StartSession()`.
pub fn start_session(inst: &Instance, sock_fd: i32, label: &[u8], credentials: tls::Credentials, timeout: f64) -> bool {
    let mut s = inst.borrow_mut();
    assert_eq!(s.state, KeState::Stopped);

    let disable_time_checks = CLOCK_UPDATES.with(Cell::get) < conf::with(|c| c.no_cert_time_check);
    let Some(tls_session) = tls::Instance::new(
        s.server,
        sock_fd,
        s.server_name.as_deref(),
        label,
        NKE_ALPN_NAME,
        credentials,
        disable_time_checks,
    ) else {
        return false;
    };
    s.tls_session = Some(tls_session);

    s.sock_fd = sock_fd;
    let weak: Weak<RefCell<Session>> = Rc::downgrade(inst);
    sched::add_file_handler(
        sock_fd,
        sched::FILE_INPUT,
        Rc::new(move |_fd, event| {
            if let Some(inst) = weak.upgrade() {
                read_write_socket(&inst, event);
            }
        }),
    );

    s.label = Some(label.to_vec());
    let weak = Rc::downgrade(inst);
    s.timeout_id = sched::add_timeout_by_delay(
        timeout,
        Box::new(move || {
            if let Some(inst) = weak.upgrade() {
                session_timeout(&inst);
            }
        }),
    );
    s.retry_factor = NKE_RETRY_FACTOR2_CONNECT;

    s.message.reset();
    s.new_message = false;

    let state = if s.server { KeState::Handshake } else { KeState::WaitConnect };
    s.change_state(state);

    true
}

/// `NKSN_BeginMessage()`.
pub fn begin_message(inst: &Instance) {
    let mut s = inst.borrow_mut();
    s.message.reset();
    s.new_message = true;
}

/// `NKSN_AddRecord()`.
pub fn add_record(inst: &Instance, critical: bool, type_: i32, body: &[u8]) -> bool {
    let mut s = inst.borrow_mut();
    assert!(s.new_message && !s.message.complete);
    assert_ne!(type_, NKE_RECORD_END_OF_MESSAGE);

    s.message.add_record(critical, type_, body)
}

/// `NKSN_EndMessage()`.
pub fn end_message(inst: &Instance) -> bool {
    let mut s = inst.borrow_mut();
    assert!(!s.message.complete);

    // Terminate the message
    if !s.message.add_record(true, NKE_RECORD_END_OF_MESSAGE, &[]) {
        return false;
    }

    s.message.complete = true;

    true
}

/// `NKSN_GetRecord()`: the next record of the received message (not the end of
/// it), copying as much of its body as fits into `body`.
pub fn get_record(inst: &Instance, body: Option<&mut [u8]>) -> Option<Record> {
    let mut s = inst.borrow_mut();
    assert!(s.message.complete);

    let r = s.message.get_record(body)?;

    // Hide the end-of-message record
    if r.type_ == NKE_RECORD_END_OF_MESSAGE {
        return None;
    }

    Some(r)
}

/// `NKSN_GetKeys()`: the keys of `algorithm` exported with `exporter_algorithm` in
/// the context (which may differ for compatibility reasons).
pub fn get_keys(inst: &Instance, algorithm: i32, exporter_algorithm: i32, next_protocol: i32) -> Option<(Key, Key)> {
    let s = inst.borrow();
    let length = siv::get_key_length(algorithm);

    let tls_session = s.tls_session.as_ref()?;

    if length <= 0 || length as usize > NKE_MAX_KEY_LENGTH {
        debug_log!("Invalid algorithm");
        return None;
    }

    // next_protocol, algorithm, is_s2c, padding (not exported)
    let mut context = [0u8; 6];
    context[0..2].copy_from_slice(&(next_protocol as u16).to_be_bytes());
    context[2..4].copy_from_slice(&(exporter_algorithm as u16).to_be_bytes());

    let (mut c2s, mut s2c) = (Key::default(), Key::default());

    for (is_s2c, key) in [(0u8, &mut c2s), (1, &mut s2c)] {
        context[4] = is_s2c;
        if !tls_session.export_key(NKE_EXPORTER_LABEL, &context[..5], &mut key.key[..length as usize]) {
            debug_log!("Could not export key");
            return None;
        }
    }

    c2s.length = length;
    s2c.length = length;

    Some((c2s, s2c))
}

/// `NKSN_IsStopped()`.
pub fn is_stopped(inst: &Instance) -> bool {
    inst.borrow().state == KeState::Stopped
}

/// `NKSN_StopSession()`.
pub fn stop_session(inst: &Instance) {
    inst.borrow_mut().stop();
}

/// `NKSN_GetRetryFactor()`.
pub fn get_retry_factor(inst: &Instance) -> i32 {
    inst.borrow().retry_factor
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message() -> Message {
        Message { length: 0, sent: 0, parsed: 0, complete: false, data: Box::new([0; NKE_MAX_MESSAGE_LENGTH]) }
    }

    #[test]
    fn records() {
        let mut m = message();
        assert!(m.add_record(true, NKE_RECORD_NEXT_PROTOCOL, &[0, 0]));
        assert!(!m.add_record(false, 0x8000, &[]));
        assert!(!m.check_format(true), "no end");
        assert!(m.check_format(false), "more may come");
        assert!(m.add_record(true, NKE_RECORD_END_OF_MESSAGE, &[]));
        assert!(m.check_format(true) && m.complete);
        m.parsed = 0;
        let r = m.get_record(None).unwrap();
        assert_eq!((r.critical, r.type_, r.body_length), (true, NKE_RECORD_NEXT_PROTOCOL, 2));
        assert!(m.add_record(true, NKE_RECORD_END_OF_MESSAGE, &[]));
        assert!(!m.check_format(false), "two ends");
        let mut m = message();
        assert!(m.add_record(false, NKE_RECORD_END_OF_MESSAGE, &[]));
        assert!(!m.check_format(false), "non-critical end");
        let mut m = message();
        assert!(!m.add_record(false, 1, &vec![0; NKE_MAX_MESSAGE_LENGTH - 3]));
        assert!(m.add_record(false, 1, &vec![0; NKE_MAX_MESSAGE_LENGTH - 4]));
    }
}
