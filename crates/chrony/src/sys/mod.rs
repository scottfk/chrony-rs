//! Every call into C: glibc's functions where upstream calls them (so the program makes
//! the same system calls in the same order, and numbers are scanned and printed exactly
//! as C does), and the C libraries chrony links (Nettle, later GnuTLS, libcap,
//! libseccomp and libedit). Safe wrappers over byte strings; `unsafe` is confined to
//! this module and its children.

use std::ffi::{CStr, CString, c_char, c_double, c_int, c_long, c_uint, c_ulong, c_void};

pub mod nettle;

pub use libc::{gid_t, mode_t, uid_t};

/// A byte string as a C string, cut at the first NUL (as C sees it).
pub fn cstring(s: &[u8]) -> CString {
    let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
    CString::new(&s[..end]).expect("no NUL before end")
}

/// The bytes of a C string, or `None` for a null pointer.
///
/// # Safety
///
/// `p` is null or points to a NUL-terminated string.
unsafe fn bytes(p: *const c_char) -> Option<Vec<u8>> {
    if p.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        Some(unsafe { CStr::from_ptr(p) }.to_bytes().to_vec())
    }
}

// --- errno ---

pub fn errno() -> c_int {
    // SAFETY: __errno_location always returns a valid thread-local pointer.
    unsafe { *libc::__errno_location() }
}

pub fn set_errno(e: c_int) {
    // SAFETY: as above.
    unsafe { *libc::__errno_location() = e };
}

/// `strerror(e)`.
pub fn strerror(e: c_int) -> Vec<u8> {
    // SAFETY: strerror returns a valid string, copied before anything else can call it.
    unsafe { bytes(libc::strerror(e)) }.unwrap_or_default()
}

// --- Standard streams and FILE ---

unsafe extern "C" {
    static mut stdout: *mut libc::FILE;
    static mut stderr: *mut libc::FILE;
    static mut stdin: *mut libc::FILE;
}

/// A glibc `FILE *`: `stdout`, `stderr` or one opened with [`fdopen`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct File(*mut libc::FILE);

impl File {
    pub fn stdout() -> File {
        // SAFETY: reading glibc's stream pointer.
        File(unsafe { stdout })
    }

    pub fn stderr() -> File {
        // SAFETY: reading glibc's stream pointer.
        File(unsafe { stderr })
    }

    pub fn stdin() -> File {
        // SAFETY: reading glibc's stream pointer.
        File(unsafe { stdin })
    }

    pub fn is_stderr(self) -> bool {
        self == File::stderr()
    }

    /// `fwrite(s, 1, len, f)` (as `fprintf(f, "%s", s)` writes). errno is kept, as C's
    /// callers don't look at it.
    pub fn write(self, s: &[u8]) {
        let e = errno();
        // SAFETY: self is a live stream; s is a valid buffer.
        unsafe { libc::fwrite(s.as_ptr().cast(), 1, s.len(), self.0) };
        set_errno(e);
    }

    /// `fflush(f)`.
    pub fn flush(self) {
        // SAFETY: self is a live stream.
        unsafe { libc::fflush(self.0) };
    }

    /// `fflush(f) != 0 || ferror(f) != 0`: whether the stream failed.
    pub fn flush_failed(self) -> bool {
        // SAFETY: self is a live stream.
        unsafe { libc::fflush(self.0) != 0 || libc::ferror(self.0) != 0 }
    }

    /// `setvbuf(f, NULL, _IOLBF, BUFSIZ)`.
    pub fn set_line_buffered(self) {
        // SAFETY: self is a live stream; glibc allocates the buffer.
        unsafe { libc::setvbuf(self.0, std::ptr::null_mut(), libc::_IOLBF, libc::BUFSIZ as usize) };
    }

    /// `fgets(buf, size, f)`: the line (with its newline, if it fit), at most
    /// `size - 1` bytes, or `None` at the end of the file or on an error. Bytes after a
    /// NUL in the line are dropped, as C's `strlen()` would.
    pub fn gets(self, size: usize) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; size];
        // SAFETY: buf has size bytes; self is a live stream.
        let r = unsafe { libc::fgets(buf.as_mut_ptr().cast(), size as c_int, self.0) };
        if r.is_null() {
            return None;
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(size);
        buf.truncate(end);
        Some(buf)
    }

    /// `fread(buf, 1, len, f)`: the number of bytes read.
    pub fn read(self, buf: &mut [u8]) -> usize {
        // SAFETY: buf is valid for buf.len() bytes; self is a live stream.
        unsafe { libc::fread(buf.as_mut_ptr().cast(), 1, buf.len(), self.0) }
    }

    /// `fclose(f)`.
    pub fn close(self) {
        // SAFETY: self is a live stream, not used again by the caller.
        unsafe { libc::fclose(self.0) };
    }
}

/// `fdopen(fd, mode)`.
pub fn fdopen(fd: c_int, mode: &str) -> Option<File> {
    let m = cstring(mode.as_bytes());
    // SAFETY: m is a valid C string.
    let f = unsafe { libc::fdopen(fd, m.as_ptr()) };
    if f.is_null() { None } else { Some(File(f)) }
}

/// `exit(code)`: glibc's exit, which runs the atexit handlers and flushes its streams.
pub fn exit(code: c_int) -> ! {
    // SAFETY: no preconditions.
    unsafe { libc::exit(code) }
}

/// glibc's `__assert_fail()`, as a failed `assert()` in the C source calls it: the
/// message with the program name, file, line and function, then `abort()`.
pub fn assert_fail(assertion: &CStr, file: &CStr, line: c_uint, function: &CStr) -> ! {
    unsafe extern "C" {
        fn __assert_fail(assertion: *const c_char, file: *const c_char, line: c_uint, function: *const c_char) -> !;
    }
    // SAFETY: all strings are valid C strings.
    unsafe { __assert_fail(assertion.as_ptr(), file.as_ptr(), line, function.as_ptr()) }
}

// --- Files ---

/// `open(path, flags, mode)`: the descriptor, or errno.
pub fn open(path: &[u8], flags: c_int, mode: mode_t) -> Result<c_int, c_int> {
    let p = cstring(path);
    // SAFETY: p is a valid C string.
    let fd = unsafe { libc::open(p.as_ptr(), flags, mode as c_uint) };
    if fd < 0 { Err(errno()) } else { Ok(fd) }
}

/// `write(fd, buf, len)`: the result.
pub fn write(fd: c_int, buf: &[u8]) -> isize {
    // SAFETY: buf is valid for buf.len() bytes.
    unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) }
}

/// `close(fd)`.
pub fn close(fd: c_int) {
    // SAFETY: closing a descriptor has no memory-safety preconditions.
    unsafe { libc::close(fd) };
}

/// `unlink(path)`: 0 or errno.
pub fn unlink(path: &[u8]) -> Result<(), c_int> {
    let p = cstring(path);
    // SAFETY: p is a valid C string.
    if unsafe { libc::unlink(p.as_ptr()) } < 0 { Err(errno()) } else { Ok(()) }
}

/// `rename(old, new)`.
pub fn rename(old: &[u8], new: &[u8]) -> Result<(), c_int> {
    let (o, n) = (cstring(old), cstring(new));
    // SAFETY: both are valid C strings.
    if unsafe { libc::rename(o.as_ptr(), n.as_ptr()) } < 0 { Err(errno()) } else { Ok(()) }
}

/// `mkdir(path, mode)`.
pub fn mkdir(path: &[u8], mode: mode_t) -> Result<(), c_int> {
    let p = cstring(path);
    // SAFETY: p is a valid C string.
    if unsafe { libc::mkdir(p.as_ptr(), mode) } < 0 { Err(errno()) } else { Ok(()) }
}

/// `rmdir(path)`, result ignored as C ignores it.
pub fn rmdir(path: &[u8]) {
    let p = cstring(path);
    // SAFETY: p is a valid C string.
    unsafe { libc::rmdir(p.as_ptr()) };
}

/// `lchown(path, uid, gid)`.
pub fn lchown(path: &[u8], uid: uid_t, gid: gid_t) -> Result<(), c_int> {
    let p = cstring(path);
    // SAFETY: p is a valid C string.
    if unsafe { libc::lchown(p.as_ptr(), uid, gid) } < 0 { Err(errno()) } else { Ok(()) }
}

/// `access(path, mode)`.
pub fn access(path: &[u8], mode: c_int) -> Result<(), c_int> {
    let p = cstring(path);
    // SAFETY: p is a valid C string.
    if unsafe { libc::access(p.as_ptr(), mode) } != 0 { Err(errno()) } else { Ok(()) }
}

/// What `stat()` tells the callers.
#[derive(Debug, Clone, Copy)]
pub struct Stat {
    pub mode: mode_t,
    pub uid: uid_t,
    pub gid: gid_t,
}

impl Stat {
    pub fn is_dir(&self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFDIR
    }

    pub fn is_reg(&self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFREG
    }
}

/// `stat(path)`.
pub fn stat(path: &[u8]) -> Result<Stat, c_int> {
    let p = cstring(path);
    // SAFETY: an all-zero struct stat is a valid value to be overwritten.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: p is a valid C string, st a valid buffer.
    if unsafe { libc::stat(p.as_ptr(), &mut st) } < 0 {
        return Err(errno());
    }
    Ok(Stat { mode: st.st_mode, uid: st.st_uid, gid: st.st_gid })
}

/// `fcntl(fd, F_GETFD)`.
pub fn fcntl_getfd(fd: c_int) -> Result<c_int, c_int> {
    // SAFETY: no memory-safety preconditions.
    let r = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if r == -1 { Err(errno()) } else { Ok(r) }
}

/// `fcntl(fd, F_SETFD, flags)`.
pub fn fcntl_setfd(fd: c_int, flags: c_int) -> Result<(), c_int> {
    // SAFETY: no memory-safety preconditions.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags) } < 0 { Err(errno()) } else { Ok(()) }
}

// --- Arguments ---

/// The program's `argc` and `argv`, as `main()` got them (see [`crate::c_main`]).
/// glibc's `getopt()` permutes the array in place, as in C.
#[derive(Debug, Clone, Copy)]
pub struct Args {
    pub argc: c_int,
    pub argv: *mut *mut c_char,
}

impl Args {
    /// `argv[i]`.
    pub fn get(&self, i: usize) -> Vec<u8> {
        assert!(i < self.argc as usize);
        // SAFETY: argv has argc valid C strings (glibc only reorders them).
        unsafe { bytes(*self.argv.add(i)) }.unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.argc as usize
    }

    pub fn is_empty(&self) -> bool {
        self.argc == 0
    }

    /// `getopt(argc, argv, optstring)`: the option character, or -1.
    pub fn getopt(&self, optstring: &CStr) -> c_int {
        // SAFETY: argc/argv are main()'s; optstring is a valid C string.
        unsafe { libc::getopt(self.argc, self.argv.cast(), optstring.as_ptr()) }
    }
}

unsafe extern "C" {
    static mut optind: c_int;
    static mut optarg: *mut c_char;
}

/// glibc's `optind`.
pub fn get_optind() -> c_int {
    // SAFETY: reading glibc's global; the program is single-threaded here.
    unsafe { optind }
}

/// Set glibc's `optind`.
pub fn set_optind(i: c_int) {
    // SAFETY: writing glibc's global; the program is single-threaded here.
    unsafe { optind = i };
}

/// glibc's `optarg` after `getopt()` returned an option with an argument.
pub fn get_optarg() -> Vec<u8> {
    // SAFETY: optarg is null or points into argv.
    unsafe { bytes(optarg) }.unwrap_or_default()
}

// --- Ids ---

pub fn getuid() -> uid_t {
    // SAFETY: no preconditions.
    unsafe { libc::getuid() }
}

// --- Time ---

/// `time(NULL)`.
pub fn time() -> i64 {
    // SAFETY: a null argument is allowed.
    unsafe { libc::time(std::ptr::null_mut()) }
}

/// `strftime(buf, size, fmt, gmtime(&t))`, or `None` if `gmtime()` fails. The result
/// is what fits in `size` bytes (strftime writes nothing if it doesn't fit).
pub fn gmtime_strftime(t: i64, fmt: &[u8], size: usize) -> Option<Vec<u8>> {
    let f = cstring(fmt);
    // SAFETY: gmtime returns null or a pointer to its static struct, used at once.
    let tm = unsafe { libc::gmtime(&t) };
    if tm.is_null() {
        return None;
    }
    let mut buf = vec![0u8; size];
    // SAFETY: buf has size bytes; f is a valid C string; tm is valid.
    let n = unsafe { libc::strftime(buf.as_mut_ptr().cast(), size, f.as_ptr(), tm) };
    buf.truncate(n);
    Some(buf)
}

// --- syslog ---

/// `openlog(ident, LOG_PID, LOG_DAEMON)`. The identity string must live as long as
/// the program, as C's literal does.
pub fn openlog_daemon(ident: &'static CStr) {
    // SAFETY: ident is a static C string.
    unsafe { libc::openlog(ident.as_ptr(), libc::LOG_PID, libc::LOG_DAEMON) };
}

/// `syslog(priority, fmt, message)` with `fmt` one of chrony's `"%s"` and
/// `"Fatal error : %s"`.
pub fn syslog(priority: c_int, fatal: bool, message: &[u8]) {
    let m = cstring(message);
    let fmt: &CStr = if fatal { c"Fatal error : %s" } else { c"%s" };
    // SAFETY: fmt has one %s, matched by the C string m.
    unsafe { libc::syslog(priority, fmt.as_ptr(), m.as_ptr()) };
}

/// `closelog()`.
pub fn closelog() {
    // SAFETY: no preconditions.
    unsafe { libc::closelog() };
}

// --- Numbers: scanned and printed by glibc, as C does ---

unsafe extern "C" {
    // The C23 variants are what the reference binaries import (glibc 2.38+ with
    // -std=gnu23 defaults); they differ from the old ones only in accepting 0b for %i
    // and base 0/2.
    #[link_name = "__isoc23_sscanf"]
    fn isoc23_sscanf(s: *const c_char, fmt: *const c_char, ...) -> c_int;
    #[link_name = "__isoc23_strtol"]
    fn isoc23_strtol(s: *const c_char, end: *mut *mut c_char, base: c_int) -> c_long;
}

/// `sscanf(s, "%d%n", &v, &n)`: the value and the characters used.
pub fn scan_int_n(s: &[u8]) -> Option<(c_int, usize)> {
    let c = cstring(s);
    let (mut v, mut n): (c_int, c_int) = (0, 0);
    // SAFETY: the format matches the int pointers; c is a valid C string.
    let r = unsafe { isoc23_sscanf(c.as_ptr(), c"%d%n".as_ptr(), &mut v, &mut n) };
    (r == 1).then_some((v, n as usize))
}

/// `sscanf(s, "%lf%n", &v, &n)`.
pub fn scan_double_n(s: &[u8]) -> Option<(f64, usize)> {
    let c = cstring(s);
    let (mut v, mut n): (c_double, c_int) = (0.0, 0);
    // SAFETY: the format matches the pointers; c is a valid C string.
    let r = unsafe { isoc23_sscanf(c.as_ptr(), c"%lf%n".as_ptr(), &mut v, &mut n) };
    (r == 1).then_some((v, n as usize))
}

/// `sscanf(s, "%u%n", &v, &n)` (`SCNu32`).
pub fn scan_u32_n(s: &[u8]) -> Option<(u32, usize)> {
    let c = cstring(s);
    let (mut v, mut n): (c_uint, c_int) = (0, 0);
    // SAFETY: the format matches the pointers; c is a valid C string.
    let r = unsafe { isoc23_sscanf(c.as_ptr(), c"%u%n".as_ptr(), &mut v, &mut n) };
    (r == 1).then_some((v, n as usize))
}

/// `sscanf(s, "%x%n", &v, &n)` (`SCNx32`).
pub fn scan_x32_n(s: &[u8]) -> Option<(u32, usize)> {
    let c = cstring(s);
    let (mut v, mut n): (c_uint, c_int) = (0, 0);
    // SAFETY: the format matches the pointers; c is a valid C string.
    let r = unsafe { isoc23_sscanf(c.as_ptr(), c"%x%n".as_ptr(), &mut v, &mut n) };
    (r == 1).then_some((v, n as usize))
}

/// `sscanf(s, "%lu", &v)`.
pub fn scan_ulong(s: &[u8]) -> Option<c_ulong> {
    let c = cstring(s);
    let mut v: c_ulong = 0;
    // SAFETY: the format matches the pointer; c is a valid C string.
    let r = unsafe { isoc23_sscanf(c.as_ptr(), c"%lu".as_ptr(), &mut v) };
    (r == 1).then_some(v)
}

/// `sscanf(s, "%d/%d", &a, &b) == 2`.
pub fn scan_int_slash_int(s: &[u8]) -> Option<(c_int, c_int)> {
    let c = cstring(s);
    let (mut a, mut b): (c_int, c_int) = (0, 0);
    // SAFETY: the format matches the pointers; c is a valid C string.
    let r = unsafe { isoc23_sscanf(c.as_ptr(), c"%d/%d".as_ptr(), &mut a, &mut b) };
    (r == 2).then_some((a, b))
}

/// `sscanf(s, "%d %lf %lf %lf", ...)`, starting from the variables' current values.
pub fn scan_int_double3(s: &[u8], v: (c_int, f64, f64, f64)) -> Scanned<(c_int, f64, f64, f64)> {
    let c = cstring(s);
    let (mut a, mut b, mut d, mut e) = v;
    // SAFETY: the format matches the pointers; c is a valid C string.
    let count = unsafe { isoc23_sscanf(c.as_ptr(), c"%d %lf %lf %lf".as_ptr(), &mut a, &mut b, &mut d, &mut e) };
    Scanned { count, values: (a, b, d, e) }
}

/// `atoi(s)`.
pub fn atoi(s: &[u8]) -> c_int {
    let c = cstring(s);
    // SAFETY: c is a valid C string.
    unsafe { libc::atoi(c.as_ptr()) }
}

/// The outcome of a `sscanf()` with several conversions: how many were assigned, and
/// the variables (a conversion that wasn't reached leaves its variable as it was, so
/// the callers pass the current values in).
#[derive(Debug, Clone, Copy)]
pub struct Scanned<T> {
    pub count: c_int,
    pub values: T,
}

/// `sscanf(s, "%d %d", &a, &b)`, starting from the variables' current values.
pub fn scan_int_int(s: &[u8], a: c_int, b: c_int) -> Scanned<(c_int, c_int)> {
    let c = cstring(s);
    let (mut a, mut b) = (a, b);
    // SAFETY: the format matches the pointers; c is a valid C string.
    let count = unsafe { isoc23_sscanf(c.as_ptr(), c"%d %d".as_ptr(), &mut a, &mut b) };
    Scanned { count, values: (a, b) }
}

/// `sscanf(s, "%lf %d", &a, &b)`.
pub fn scan_double_int(s: &[u8], a: f64, b: c_int) -> Scanned<(f64, c_int)> {
    let c = cstring(s);
    let (mut a, mut b) = (a, b);
    // SAFETY: the format matches the pointers; c is a valid C string.
    let count = unsafe { isoc23_sscanf(c.as_ptr(), c"%lf %d".as_ptr(), &mut a, &mut b) };
    Scanned { count, values: (a, b) }
}

/// `sscanf(s, "%lf %d %d", &a, &b, &c)`.
pub fn scan_double_int_int(s: &[u8], a: f64, b: c_int, c: c_int) -> Scanned<(f64, c_int, c_int)> {
    let cs = cstring(s);
    let (mut a, mut b, mut c) = (a, b, c);
    // SAFETY: the format matches the pointers; cs is a valid C string.
    let count = unsafe { isoc23_sscanf(cs.as_ptr(), c"%lf %d %d".as_ptr(), &mut a, &mut b, &mut c) };
    Scanned { count, values: (a, b, c) }
}

/// `sscanf(s, "%lf %lf", &a, &b)`.
pub fn scan_double_double(s: &[u8], a: f64, b: f64) -> Scanned<(f64, f64)> {
    let c = cstring(s);
    let (mut a, mut b) = (a, b);
    // SAFETY: the format matches the pointers; c is a valid C string.
    let count = unsafe { isoc23_sscanf(c.as_ptr(), c"%lf %lf".as_ptr(), &mut a, &mut b) };
    Scanned { count, values: (a, b) }
}

/// `sscanf(s, "%lf %lf %lf %lf %lf", ...)`.
pub fn scan_double5(s: &[u8], v: [f64; 5]) -> Scanned<[f64; 5]> {
    let c = cstring(s);
    let mut v = v;
    let [a, b, cc, d, e] = &mut v;
    // SAFETY: the format matches the five double pointers; c is a valid C string.
    let count = unsafe { isoc23_sscanf(c.as_ptr(), c"%lf %lf %lf %lf %lf".as_ptr(), a, b, cc, d, e) };
    Scanned { count, values: v }
}

/// `sscanf(s, "%4s%n", buf, &n)` with `char buf[5]`: the word (at most 4 bytes) and
/// the characters used.
pub fn scan_word4_n(s: &[u8]) -> Option<(Vec<u8>, usize)> {
    let c = cstring(s);
    let mut buf = [0u8; 5];
    let mut n: c_int = 0;
    // SAFETY: %4s writes at most 5 bytes into buf; c is a valid C string.
    let r = unsafe { isoc23_sscanf(c.as_ptr(), c"%4s%n".as_ptr(), buf.as_mut_ptr(), &mut n) };
    if r != 1 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(4);
    Some((buf[..end].to_vec(), n as usize))
}

/// The shortened IPv4 network of `CPS_ParseAllowDeny()`:
/// `sscanf(net, "%u%n.%u%n.%u%n", &a, &len, &b, &len, &c, &len)` with `a`, `b`, `c`
/// starting at 0 and `len` as given.
pub fn scan_ipv4_net(s: &[u8], len: c_int) -> (c_int, [u32; 3], c_int) {
    let cs = cstring(s);
    let (mut a, mut b, mut c): (c_uint, c_uint, c_uint) = (0, 0, 0);
    let mut len = len;
    let lp: *mut c_int = &mut len;
    // SAFETY: the format matches the pointers (the same int receives each %n, as in C);
    // cs is a valid C string.
    let n = unsafe { isoc23_sscanf(cs.as_ptr(), c"%u%n.%u%n.%u%n".as_ptr(), &mut a, lp, &mut b, lp, &mut c, lp) };
    (n, [a, b, c], len)
}

/// `sscanf(s, "ID#%u", &v)`.
pub fn scan_id_ip(s: &[u8]) -> Option<u32> {
    let c = cstring(s);
    let mut v: c_uint = 0;
    // SAFETY: the format matches the pointer; c is a valid C string.
    let r = unsafe { isoc23_sscanf(c.as_ptr(), c"ID#%u".as_ptr(), &mut v) };
    (r == 1).then_some(v)
}

/// `strtol(s, &end, base)` with errno cleared first: the value, the number of bytes
/// used, and errno afterward.
pub fn strtol(s: &[u8], base: c_int) -> (c_long, usize, c_int) {
    let c = cstring(s);
    let mut end: *mut c_char = std::ptr::null_mut();
    set_errno(0);
    // SAFETY: c is a valid C string; end receives a pointer into it.
    let v = unsafe { isoc23_strtol(c.as_ptr(), &mut end, base) };
    let e = errno();
    // SAFETY: strtol sets end to a position within c (or c itself).
    let used = unsafe { end.offset_from(c.as_ptr()) } as usize;
    (v, used, e)
}

unsafe extern "C" {
    fn snprintf(buf: *mut c_char, size: usize, fmt: *const c_char, ...) -> c_int;
}

/// `snprintf(buf, size, fmt, x)` for a format with one double conversion, without the
/// size limit (callers cut the result).
pub fn format_double(fmt: &CStr, x: f64) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    // SAFETY: fmt has one double conversion; buf has its length in bytes.
    let n = unsafe { snprintf(buf.as_mut_ptr().cast(), buf.len(), fmt.as_ptr(), x) };
    let n = n.max(0) as usize;
    if n >= buf.len() {
        buf = vec![0u8; n + 1];
        // SAFETY: as above.
        unsafe { snprintf(buf.as_mut_ptr().cast(), buf.len(), fmt.as_ptr(), x) };
    }
    buf.truncate(n);
    buf
}

/// `snprintf(buf, size, fmt, width, prec, x)` for a format of `%*.*f` shape, without
/// the size limit.
pub fn format_double_wp(fmt: &CStr, width: c_int, prec: c_int, x: f64) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    // SAFETY: fmt takes an int, an int and a double; buf has its length in bytes.
    let n = unsafe { snprintf(buf.as_mut_ptr().cast(), buf.len(), fmt.as_ptr(), width, prec, x) };
    let n = n.max(0) as usize;
    if n >= buf.len() {
        buf = vec![0u8; n + 1];
        // SAFETY: as above.
        unsafe { snprintf(buf.as_mut_ptr().cast(), buf.len(), fmt.as_ptr(), width, prec, x) };
    }
    buf.truncate(n);
    buf
}

// --- glob ---

pub const GLOB_ERR: c_int = libc::GLOB_ERR;
pub const GLOB_NOSORT: c_int = libc::GLOB_NOSORT;
pub const GLOB_APPEND: c_int = libc::GLOB_APPEND;
pub const GLOB_NOMAGIC: c_int = 1 << 11;
pub const GLOB_NOMATCH: c_int = libc::GLOB_NOMATCH;

/// A `glob_t` reused across calls, as `search_dirs()` does with `GLOB_APPEND`.
#[derive(Debug)]
pub struct Glob(Box<libc::glob_t>);

impl Glob {
    pub fn new() -> Glob {
        // SAFETY: an all-zero glob_t is how C code typically leaves it before the
        // first call (glob() initializes it without GLOB_APPEND).
        Glob(Box::new(unsafe { std::mem::zeroed() }))
    }

    /// `glob(pattern, flags, NULL, &gl)`: its return value.
    pub fn glob(&mut self, pattern: &[u8], flags: c_int) -> c_int {
        let p = cstring(pattern);
        // SAFETY: p is a valid C string; self.0 is a glob_t that glob() initialized
        // (or zeroed, for the first call without GLOB_APPEND).
        unsafe { libc::glob(p.as_ptr(), flags, None, &mut *self.0) }
    }

    /// The paths found so far.
    pub fn paths(&self) -> Vec<Vec<u8>> {
        let g = &*self.0;
        (0..g.gl_pathc)
            .map(|i| {
                // SAFETY: gl_pathv has gl_pathc valid C strings after gl_offs entries
                // (gl_offs is 0: GLOB_DOOFFS isn't used).
                unsafe { bytes(*g.gl_pathv.add(i)) }.unwrap_or_default()
            })
            .collect()
    }
}

impl Default for Glob {
    fn default() -> Self {
        Glob::new()
    }
}

impl Drop for Glob {
    fn drop(&mut self) {
        if !self.0.gl_pathv.is_null() {
            // SAFETY: gl_pathv was allocated by glob().
            unsafe { libc::globfree(&mut *self.0) };
        }
    }
}

// --- Addresses and names ---

unsafe extern "C" {
    fn inet_pton(af: c_int, src: *const c_char, dst: *mut c_void) -> c_int;
    fn inet_ntop(af: c_int, src: *const c_void, dst: *mut c_char, size: libc::socklen_t) -> *const c_char;
}

/// `inet_pton(AF_INET, s, &in4)`: the address in host order.
pub fn inet_pton4(s: &[u8]) -> Option<u32> {
    let c = cstring(s);
    let mut a = libc::in_addr { s_addr: 0 };
    // SAFETY: c is a valid C string; a is a valid in_addr.
    let r = unsafe { inet_pton(libc::AF_INET, c.as_ptr(), (&mut a as *mut libc::in_addr).cast()) };
    (r > 0).then(|| u32::from_be(a.s_addr))
}

/// `inet_pton(AF_INET6, s, &in6)`.
pub fn inet_pton6(s: &[u8]) -> Option<[u8; 16]> {
    let c = cstring(s);
    let mut a = [0u8; 16];
    // SAFETY: c is a valid C string; a has 16 bytes.
    let r = unsafe { inet_pton(libc::AF_INET6, c.as_ptr(), a.as_mut_ptr().cast()) };
    (r > 0).then_some(a)
}

/// `inet_ntop(AF_INET6, a, buf, size)`: the text, or `None` if it doesn't fit.
pub fn inet_ntop6(a: &[u8; 16], size: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; size];
    // SAFETY: a has 16 bytes; buf has size bytes.
    let r = unsafe { inet_ntop(libc::AF_INET6, a.as_ptr().cast(), buf.as_mut_ptr().cast(), size as u32) };
    if r.is_null() {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(size);
    buf.truncate(end);
    Some(buf)
}

/// An address `getaddrinfo()` returned.
#[derive(Debug, Clone, Copy)]
pub enum AddrInfo {
    V4(u32),
    V6 { addr: [u8; 16], scope_id: u32 },
    Other,
}

/// `getaddrinfo(name, NULL, &hints, &res)` with `ai_family` and `SOCK_DGRAM`: the
/// addresses in order, or the error code.
pub fn getaddrinfo(name: &[u8], family: c_int) -> Result<Vec<AddrInfo>, c_int> {
    let n = cstring(name);
    // SAFETY: an all-zero addrinfo is the usual memset(&hints, 0, ...).
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = family;
    hints.ai_socktype = libc::SOCK_DGRAM;
    let mut res: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: n is a valid C string; hints and res are valid.
    let r = unsafe { libc::getaddrinfo(n.as_ptr(), std::ptr::null(), &hints, &mut res) };
    if r != 0 {
        return Err(r);
    }
    let mut out = Vec::new();
    let mut ai = res;
    while !ai.is_null() {
        // SAFETY: ai is a node of the list getaddrinfo returned.
        let a = unsafe { &*ai };
        out.push(match a.ai_family {
            libc::AF_INET => {
                // SAFETY: an AF_INET result's ai_addr is a sockaddr_in.
                let sa = unsafe { &*(a.ai_addr as *const libc::sockaddr_in) };
                AddrInfo::V4(u32::from_be(sa.sin_addr.s_addr))
            }
            libc::AF_INET6 => {
                // SAFETY: an AF_INET6 result's ai_addr is a sockaddr_in6.
                let sa = unsafe { &*(a.ai_addr as *const libc::sockaddr_in6) };
                AddrInfo::V6 { addr: sa.sin6_addr.s6_addr, scope_id: sa.sin6_scope_id }
            }
            _ => AddrInfo::Other,
        });
        ai = a.ai_next;
    }
    // SAFETY: res came from getaddrinfo.
    unsafe { libc::freeaddrinfo(res) };
    Ok(out)
}

// --- Sorting ---

/// glibc's `qsort()` of `(key, payload)` pairs by key, so the order of equal keys is
/// glibc's. The payloads come back in the sorted order.
pub fn qsort_by_u32(items: &[(u32, usize)]) -> Vec<usize> {
    #[repr(C)]
    struct Item {
        key: u32,
        payload: usize,
    }
    extern "C" fn cmp(a: *const c_void, b: *const c_void) -> c_int {
        // SAFETY: qsort passes pointers to elements of the Item array.
        let (a, b) = unsafe { (&*(a as *const Item), &*(b as *const Item)) };
        if a.key < b.key {
            -1
        } else if a.key > b.key {
            1
        } else {
            0
        }
    }
    let mut v: Vec<Item> = items.iter().map(|&(key, payload)| Item { key, payload }).collect();
    // SAFETY: v is a valid array of v.len() Items; cmp compares two of them.
    unsafe { libc::qsort(v.as_mut_ptr().cast(), v.len(), std::mem::size_of::<Item>(), Some(cmp)) };
    v.into_iter().map(|i| i.payload).collect()
}

// --- Random ---

/// `getrandom(buf, len, GRND_NONBLOCK)`: the number of bytes, or -1.
pub fn getrandom_nonblock(buf: &mut [u8]) -> isize {
    // SAFETY: buf is valid for buf.len() bytes.
    unsafe { libc::getrandom(buf.as_mut_ptr().cast(), buf.len(), libc::GRND_NONBLOCK) }
}
