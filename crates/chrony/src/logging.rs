//! `logging.c`: messages to syslog, a file or stderr, fatal errors, and the statistics
//! log files.

use crate::conf;
use crate::sys::{self, File};
use crate::util;
use std::cell::RefCell;

/// `LOG_Severity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Debug = -1,
    Info = 0,
    Warn = 1,
    Err = 2,
    Fatal = 3,
}

impl Severity {
    /// `CLAMP(LOGS_DEBUG, severity, LOGS_FATAL)` of an int.
    pub fn from_int(i: i32) -> Severity {
        match i {
            i32::MIN..=-1 => Severity::Debug,
            0 => Severity::Info,
            1 => Severity::Warn,
            2 => Severity::Err,
            _ => Severity::Fatal,
        }
    }
}

/// `LOG_Context` bits.
pub const LOGC_COMMAND: u32 = 1;
pub const LOGC_SOURCE_FILE: u32 = 2;

/// `DEBUG`: chrony is built without debug messages (`-DEBUG`).
pub const DEBUG: bool = false;

/// `MAX_FILELOGS`.
const MAX_FILELOGS: usize = 6;

#[derive(Debug)]
struct LogFile {
    name: Option<&'static [u8]>,
    banner: &'static [u8],
    file: Option<File>,
    writes: u64,
}

#[derive(Debug)]
struct State {
    /// chronyc's own `LOG_Message()` (in `client.c`) instead of this module's.
    client: bool,
    min_severity: Severity,
    contexts: u32,
    initialised: bool,
    file_log_path: Option<Vec<u8>>,
    file_log: Option<File>,
    system_log: bool,
    parent_fd: i32,
    logfiles: Vec<LogFile>,
}

thread_local! {
    static STATE: RefCell<State> = const { RefCell::new(State {
        client: false,
        min_severity: Severity::Info,
        contexts: 0,
        initialised: false,
        file_log_path: None,
        file_log: None,
        system_log: false,
        parent_fd: 0,
        logfiles: Vec::new(),
    }) };
}

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// Use chronyc's `LOG_Message()`, which `client.c` defines in place of this module's:
/// the message and a newline on stderr, for severities from `LOGS_INFO` up. (A fatal
/// message then exits, as the `LOG_FATAL()` macro does.)
pub fn use_client_log() {
    with(|s| s.client = true);
}

/// `LOG_Initialise()`.
pub fn initialise() {
    with(|s| {
        s.contexts = 0;
        s.initialised = true;
    });
    open_file_log(None);
}

/// `LOG_Finalise()`.
pub fn finalise() {
    let (system_log, file_log) = with(|s| (s.system_log, s.file_log.take()));
    if system_log {
        sys::closelog();
    }
    if let Some(f) = file_log
        && !f.is_stderr()
    {
        f.close();
    }
    with(|s| s.file_log_path = None);
    cycle_log_files();
    with(|s| s.initialised = false);
}

/// `log_message()`.
fn log_message(fatal: bool, severity: Severity, message: &[u8]) {
    let (system_log, file_log) = with(|s| (s.system_log, s.file_log));
    if system_log {
        let priority = match severity {
            Severity::Debug => libc::LOG_DEBUG,
            Severity::Info => libc::LOG_INFO,
            Severity::Warn => libc::LOG_WARNING,
            Severity::Err => libc::LOG_ERR,
            Severity::Fatal => libc::LOG_CRIT,
        };
        sys::syslog(priority, fatal, message);
    } else if let Some(f) = file_log {
        f.write(&crate::msg!(if fatal { "Fatal error : " } else { "" }, message, "\n"));
    }
}

/// `LOG_Message()` (the `LOG()` macro): `message` is the formatted text, cut as C's
/// 2048-byte buffer cuts it. A fatal message exits.
pub fn message(severity: Severity, message: Vec<u8>) {
    if with(|s| s.client) {
        if severity >= with(|s| s.min_severity) {
            File::stderr().write(&crate::msg!(message, "\n"));
        }
        if severity == Severity::Fatal {
            sys::exit(1);
        }
        return;
    }
    let (initialised, system_log, file_log, min) = with(|s| (s.initialised, s.system_log, s.file_log, s.min_severity));
    assert!(initialised);

    if !system_log
        && let Some(f) = file_log
        && severity >= min
    {
        // Don't clutter up syslog with timestamps and internal debugging info
        if let Some(t) = sys::gmtime_strftime(sys::time(), b"%Y-%m-%dT%H:%M:%SZ", 2048) {
            f.write(&crate::msg!(t, " "));
        }
    }

    let buf = crate::msg::cut(message, 2048);

    match severity {
        Severity::Debug | Severity::Info | Severity::Warn | Severity::Err => {
            if severity >= min {
                log_message(false, severity, &buf);
            }
        }
        Severity::Fatal => {
            if severity >= min {
                log_message(true, severity, &buf);
            }

            // Send the message also to the foreground process if it is still running,
            // or stderr if it is still open
            let (parent_fd, system_log) = with(|s| (s.parent_fd, s.system_log));
            if parent_fd > 0 {
                notify_parent(&buf);
            } else if system_log && parent_fd == 0 {
                with(|s| s.system_log = false);
                log_message(true, severity, &buf);
            }
            sys::exit(1);
        }
    }
}

/// `LOG(severity, ...)`.
#[macro_export]
macro_rules! log {
    ($sev:ident, $($part:expr),* $(,)?) => {
        $crate::logging::message($crate::logging::Severity::$sev, $crate::msg!($($part),*))
    };
}

/// `LOG_FATAL(...)`.
#[macro_export]
macro_rules! log_fatal {
    ($($part:expr),* $(,)?) => {{
        $crate::logging::message($crate::logging::Severity::Fatal, $crate::msg!($($part),*));
        unreachable!()
    }};
}

/// `DEBUG_LOG(...)`: nothing, in a build without debug messages (the arguments aren't
/// evaluated, as C's `if (DEBUG && ...)` never evaluates them).
#[macro_export]
macro_rules! debug_log {
    ($($part:expr),* $(,)?) => {
        if $crate::logging::DEBUG {
            $crate::logging::message($crate::logging::Severity::Debug, $crate::msg!($($part),*))
        }
    };
}

/// `open_file_log()`.
fn open_file_log_stream(log_file: Option<&[u8]>, mode: u8) -> Option<File> {
    let f = match log_file {
        Some(p) => util::open_file(None, p, None, mode, 0o640),
        None => Some(File::stderr()),
    };
    // Enable line buffering
    if let Some(f) = f {
        f.set_line_buffered();
    }
    f
}

/// `LOG_OpenFileLog()`.
pub fn open_file_log(log_file: Option<&[u8]>) {
    let old = with(|s| {
        s.file_log_path = log_file.map(|p| p.to_vec());
        s.file_log.take()
    });
    if let Some(f) = old
        && !f.is_stderr()
    {
        f.close();
    }
    let path = with(|s| s.file_log_path.clone());
    let f = open_file_log_stream(path.as_deref(), b'A');
    with(|s| s.file_log = f);
}

/// `LOG_OpenSystemLog()`.
pub fn open_system_log() {
    with(|s| s.system_log = true);
    sys::openlog_daemon(c"chronyd");
}

/// `LOG_SetMinSeverity()`.
pub fn set_min_severity(severity: Severity) {
    // Don't print any debug messages in a non-debug build
    let lo = if DEBUG { Severity::Debug } else { Severity::Info };
    with(|s| s.min_severity = severity.clamp(lo, Severity::Fatal));
    if !DEBUG && severity <= Severity::Debug {
        crate::log!(Warn, "Debug messages missing in non-debug build");
    }
}

/// `LOG_GetMinSeverity()`.
pub fn get_min_severity() -> Severity {
    with(|s| s.min_severity)
}

/// `LOG_SetContext()`.
pub fn set_context(context: u32) {
    with(|s| s.contexts |= context);
}

/// `LOG_UnsetContext()`.
pub fn unset_context(context: u32) {
    with(|s| s.contexts &= !context);
}

/// `LOG_GetContextSeverity()`.
pub fn get_context_severity(contexts: u32) -> Severity {
    if with(|s| s.contexts) & contexts != 0 { Severity::Info } else { Severity::Debug }
}

/// `LOG_SetParentFd()`.
pub fn set_parent_fd(fd: i32) {
    with(|s| {
        s.parent_fd = fd;
        if s.file_log.is_some_and(|f| f.is_stderr()) {
            s.file_log = None;
        }
    });
}

/// `LOG_NotifyParent()`: writes the message with its NUL.
pub fn notify_parent(message: &[u8]) -> bool {
    let fd = with(|s| s.parent_fd);
    if fd <= 0 {
        return true;
    }
    let mut m = message.to_vec();
    m.push(0);
    sys::write(fd, &m) > 0
}

/// `LOG_CloseParentFd()`.
pub fn close_parent_fd() {
    let fd = with(|s| s.parent_fd);
    if fd > 0 {
        sys::close(fd);
    }
    with(|s| s.parent_fd = -1);
}

/// `LOG_FileID`.
pub type FileId = i32;

/// `LOG_FileOpen()`.
pub fn file_open(name: &'static [u8], banner: &'static [u8]) -> FileId {
    with(|s| {
        assert!(s.logfiles.len() < MAX_FILELOGS);
        s.logfiles.push(LogFile { name: Some(name), banner, file: None, writes: 0 });
        s.logfiles.len() as FileId - 1
    })
}

/// `LOG_FileWrite()`: `line` is the formatted entry, without its newline.
pub fn file_write(id: FileId, line: &[u8]) {
    let n = with(|s| s.logfiles.len()) as FileId;
    if id < 0 || id >= n {
        return;
    }
    let i = id as usize;
    let Some(name) = with(|s| s.logfiles[i].name) else { return };

    if with(|s| s.logfiles[i].file.is_none()) {
        let Some(logdir) = conf::get_log_dir() else {
            crate::log!(Warn, "logdir not specified");
            with(|s| s.logfiles[i].name = None);
            return;
        };
        match util::open_file(Some(&logdir), name, Some(b".log"), b'a', 0o644) {
            Some(f) => with(|s| s.logfiles[i].file = Some(f)),
            None => {
                // Disable the log
                with(|s| s.logfiles[i].name = None);
                return;
            }
        }
    }

    let banner = conf::get_log_banner();
    let (f, writes, banner_text) = with(|s| {
        let l = &mut s.logfiles[i];
        let w = l.writes;
        l.writes += 1;
        (l.file.expect("opened above"), w, l.banner)
    });
    if banner != 0 && writes % banner as u64 == 0 {
        let len = banner_text.len().min(255);
        let bannerline = vec![b'='; len];
        f.write(&crate::msg!(&bannerline, "\n"));
        f.write(&crate::msg!(banner_text, "\n"));
        f.write(&crate::msg!(&bannerline, "\n"));
    }

    f.write(line);
    f.write(b"\n");
    f.flush();
}

/// `LOG_CycleLogFiles()`.
pub fn cycle_log_files() {
    let files: Vec<File> = with(|s| {
        s.logfiles
            .iter_mut()
            .filter_map(|l| {
                l.writes = 0;
                l.file.take()
            })
            .collect()
    });
    for f in files {
        f.close();
    }

    // Try to open the log specified by the -l option, but only if nothing is present
    // at its path to avoid unnecessary error messages.  Keep the original file if that
    // fails (the process might no longer have the necessary privileges to write in the
    // directory).
    let (file_log, path) = with(|s| (s.file_log, s.file_log_path.clone()));
    if let Some(cur) = file_log
        && !cur.is_stderr()
        && let Some(path) = path
        && matches!(sys::stat(&path), Err(e) if e == libc::ENOENT)
        && let Some(f) = open_file_log_stream(Some(&path), b'a')
    {
        cur.close();
        with(|s| s.file_log = Some(f));
    }
}
