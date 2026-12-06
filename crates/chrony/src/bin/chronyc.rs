//! `chronyc` (`client.c`): the command-line interface to `chronyd`.
//!
//! The requests and replies are `candm.h`'s structs (see [`chrony::candm`]); the
//! reports are printed by [`Client::print_report`], a port of C's own little format
//! language. Output goes through glibc's `stdout`, as C's does, so buffering and
//! the write-error check behave the same.

#![cfg_attr(not(test), no_main)]

use chrony::addressing::{IPADDR_ID, IPADDR_INET4, IPADDR_INET6, IPADDR_UNSPEC, IpAddr, IpSockAddr};
use chrony::candm::*;
use chrony::cmdparse::{self, NtpSource, Status as CpsStatus};
use chrony::getdate;
use chrony::msg;
use chrony::nameserv::{self, DNS_MAX_ADDRESSES, Status as DnsStatus};
use chrony::pktlength;
use chrony::socket;
use chrony::srcparams::{Connectivity, SRC_SELECT_NOSELECT, SRC_SELECT_PREFER, SRC_SELECT_REQUIRE, SRC_SELECT_TRUST};
use chrony::sys::{self, File};
use chrony::util::{self, Timespec};
use chrony::{log, log_fatal};
use std::ffi::{CStr, c_char, c_int};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

chrony::c_main!(main);

const CHRONY_VERSION: &str = "4.9";
const CHRONYC_FEATURES: &str = "+READLINE +SECHASH +IPV6 -DEBUG";
const DEFAULT_CHRONYC_USER: &[u8] = b"root";
const DEFAULT_HOSTNAMES: &[u8] = b"/run/chrony/chronyd.sock,127.0.0.1,::1";

/// `sizeof (struct sockaddr_un.sun_path)`.
const MAX_UNIX_SOCKET_LENGTH: usize = 108;

const REPORT_END: i32 = 0x1234;

const LEAP_NORMAL: i32 = 0;
const LEAP_INSERT_SECOND: i32 = 1;
const LEAP_DELETE_SECOND: i32 = 2;
const LEAP_UNSYNCHRONISED: i32 = 3;

const MODE_ACTIVE: i32 = 1;
const MODE_PASSIVE: i32 = 2;
const MODE_SERVER: i32 = 4;

/// Set by the signal handler.
static QUIT: AtomicBool = AtomicBool::new(false);

extern "C" fn signal_handler(_signum: c_int) {
    QUIT.store(true, Ordering::Relaxed);
}

fn quit() -> bool {
    QUIT.load(Ordering::Relaxed)
}

/// `printf("%s", s)`.
fn pr(s: &[u8]) {
    File::stdout().write(s);
}

fn strerror() -> Vec<u8> {
    sys::strerror(sys::errno())
}

fn hl(x: i32) -> i32 {
    x.to_be()
}

fn hlu(x: u32) -> u32 {
    x.to_be()
}

fn hs(x: u16) -> u16 {
    x.to_be()
}

fn nl(x: u32) -> u32 {
    u32::from_be(x)
}

fn ns(x: u16) -> u16 {
    u16::from_be(x)
}

fn ip_h2n(ip: &IpAddr) -> WireIpAddr {
    WireIpAddr::from(util::ip_host_to_network(ip))
}

fn ip_n2h(ip: &WireIpAddr) -> IpAddr {
    util::ip_network_to_host(&IpAddr::from(*ip))
}

fn fl(f: Float) -> f64 {
    util::float_network_to_host(f)
}

fn hf(x: f64) -> Float {
    util::float_host_to_network(x)
}

/// A string up to its first NUL, as C's `%s` takes it.
fn cstr(b: &[u8]) -> &[u8] {
    &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]
}

/// `snprintf(buf, size, "%s", s)`: what's stored in the buffer.
fn cut(s: &[u8], size: usize) -> Vec<u8> {
    let s = cstr(s);
    s[..s.len().min(size.saturating_sub(1))].to_vec()
}

/// `%*s`: right-justified in `width` bytes, or left-justified if negative.
fn pad(s: &[u8], width: i32) -> Vec<u8> {
    let w = width.unsigned_abs() as usize;
    if s.len() >= w {
        return s.to_vec();
    }
    let fill = vec![b' '; w - s.len()];
    if width < 0 { [s, &fill].concat() } else { [&fill[..], s].concat() }
}

/// `printf(fmt, x)` for a format with one double conversion.
fn ff(fmt: &CStr, x: f64) -> Vec<u8> {
    sys::format_double(fmt, x)
}

fn assert_fail(assertion: &CStr, line: u32, function: &CStr) -> ! {
    sys::assert_fail(assertion, c"client.c", line, function)
}

/// `isgraph()` in the C locale.
fn isgraph(c: u8) -> bool {
    (0x21..=0x7e).contains(&c)
}

/// `struct Address`.
#[derive(Debug, Clone)]
enum Address {
    Ip(IpSockAddr),
    Unix(Vec<u8>),
}

/// A `print_report()` argument.
#[derive(Debug, Clone, Copy)]
enum A<'a> {
    I(i32),
    U(u32),
    Q(u64),
    D(f64),
    S(&'a [u8]),
    T(&'a Timespec),
}

/// The client's globals.
struct Client {
    server_addresses: Vec<Address>,
    address_index: usize,
    sock_fd: c_int,
    sock_dir1: Vec<u8>,
    sock_dir2: Vec<u8>,
    on_terminal: bool,
    no_dns: bool,
    source_names: bool,
    csv_mode: bool,
    end_dot: bool,
    wide: i32,
    max_retries: i32,
    initial_timeout: i32,
    proto_version: u8,
}

/// `read_line()` without a terminal: `fgets()` of up to 2047 bytes.
fn read_line_stdin() -> Option<Vec<u8>> {
    File::stdin().gets(2048)
}

// --- editline ---

type CompEntryFunc = unsafe extern "C" fn(*const c_char, c_int) -> *mut c_char;
type CompletionFunc = unsafe extern "C" fn(*const c_char, c_int, c_int) -> *mut *mut c_char;

#[link(name = "edit")]
unsafe extern "C" {
    static mut rl_line_buffer: *mut c_char;
    static mut rl_basic_word_break_characters: *const c_char;
    static mut rl_attempted_completion_function: Option<CompletionFunc>;
    static mut rl_attempted_completion_over: c_int;
    fn readline(prompt: *const c_char) -> *mut c_char;
    fn add_history(line: *const c_char) -> c_int;
    fn rl_completion_matches(text: *const c_char, func: CompEntryFunc) -> *mut *mut c_char;
}

const TAB_COMPLETE_BASE_CMDS: i32 = 0;
const TAB_COMPLETE_ADD_OPTS: i32 = 1;
const TAB_COMPLETE_MANUAL_OPTS: i32 = 2;
const TAB_COMPLETE_RELOAD_OPTS: i32 = 3;
const TAB_COMPLETE_RESET_OPTS: i32 = 4;
const TAB_COMPLETE_SOURCES_OPTS: i32 = 5;
const TAB_COMPLETE_SOURCESTATS_OPTS: i32 = 6;
const TAB_COMPLETE_AUTHDATA_OPTS: i32 = 7;
const TAB_COMPLETE_SELECTDATA_OPTS: i32 = 8;

static TAB_COMPLETE_INDEX: AtomicI32 = AtomicI32::new(0);
static LIST_INDEX: AtomicI32 = AtomicI32::new(0);
static LIST_LEN: AtomicI32 = AtomicI32::new(0);

const BASE_COMMANDS: &[&CStr] = &[
    c"accheck",
    c"activity",
    c"add",
    c"allow",
    c"authdata",
    c"burst",
    c"clients",
    c"cmdaccheck",
    c"cmdallow",
    c"cmddeny",
    c"cyclelogs",
    c"delete",
    c"deny",
    c"dns",
    c"dump",
    c"exit",
    c"help",
    c"keygen",
    c"local",
    c"makestep",
    c"manual",
    c"maxdelay",
    c"maxdelaydevratio",
    c"maxdelayratio",
    c"maxpoll",
    c"maxupdateskew",
    c"minpoll",
    c"minstratum",
    c"ntpdata",
    c"offline",
    c"offset",
    c"online",
    c"onoffline",
    c"polltarget",
    c"quit",
    c"refresh",
    c"rekey",
    c"reload",
    c"reselect",
    c"reselectdist",
    c"reset",
    c"retries",
    c"rtcdata",
    c"selectdata",
    c"selectopts",
    c"serverstats",
    c"settime",
    c"shutdown",
    c"smoothing",
    c"smoothtime",
    c"sourcename",
    c"sources",
    c"sourcestats",
    c"timeout",
    c"tracking",
    c"trimrtc",
    c"waitsync",
    c"writertc",
];

/// `command_name_generator()`.
unsafe extern "C" fn command_name_generator(text: *const c_char, state: c_int) -> *mut c_char {
    const ADD: &[&CStr] = &[c"peer", c"pool", c"server"];
    const MANUAL: &[&CStr] = &[c"on", c"off", c"delete", c"list", c"reset"];
    const SOURCES: &[&CStr] = &[c"sources"];
    const COMMON: &[&CStr] = &[c"-a", c"-v"];
    let names = match TAB_COMPLETE_INDEX.load(Ordering::Relaxed) {
        TAB_COMPLETE_BASE_CMDS => BASE_COMMANDS,
        TAB_COMPLETE_ADD_OPTS => ADD,
        TAB_COMPLETE_MANUAL_OPTS => MANUAL,
        TAB_COMPLETE_RELOAD_OPTS | TAB_COMPLETE_RESET_OPTS => SOURCES,
        _ => COMMON,
    };
    // SAFETY: readline passes a valid C string.
    let text = unsafe { CStr::from_ptr(text) }.to_bytes();
    if state == 0 {
        LIST_INDEX.store(0, Ordering::Relaxed);
        LIST_LEN.store(text.len() as i32, Ordering::Relaxed);
    }
    let len = LIST_LEN.load(Ordering::Relaxed) as usize;
    loop {
        let i = LIST_INDEX.fetch_add(1, Ordering::Relaxed) as usize;
        let Some(name) = names.get(i) else {
            return std::ptr::null_mut();
        };
        // strncmp(name, text, len) == 0
        let n = name.to_bytes();
        let prefix = &text[..len.min(text.len())];
        if n.len() >= prefix.len() && &n[..prefix.len()] == prefix && (prefix.len() == len || n.len() == prefix.len()) {
            // SAFETY: strdup() of a valid C string; readline frees it.
            return unsafe { libc::strdup(name.as_ptr()) };
        }
    }
}

/// `command_name_completion()`.
unsafe extern "C" fn command_name_completion(text: *const c_char, start: c_int, _end: c_int) -> *mut *mut c_char {
    // snprintf(first, MIN(sizeof (first), start + 1), "%s", rl_line_buffer)
    // SAFETY: readline's line buffer is a valid C string while it completes.
    let line = unsafe { CStr::from_ptr(rl_line_buffer) }.to_bytes();
    let size = (start as usize + 1).min(32);
    let first = &line[..line.len().min(size - 1)];
    // SAFETY: readline's global.
    unsafe { rl_attempted_completion_over = 1 };
    let index = match first {
        b"add " => TAB_COMPLETE_ADD_OPTS,
        b"authdata " => TAB_COMPLETE_AUTHDATA_OPTS,
        b"manual " => TAB_COMPLETE_MANUAL_OPTS,
        b"reload " => TAB_COMPLETE_RELOAD_OPTS,
        b"reset " => TAB_COMPLETE_RESET_OPTS,
        b"selectdata " => TAB_COMPLETE_SELECTDATA_OPTS,
        b"sources " => TAB_COMPLETE_SOURCES_OPTS,
        b"sourcestats " => TAB_COMPLETE_SOURCESTATS_OPTS,
        b"" => TAB_COMPLETE_BASE_CMDS,
        _ => return std::ptr::null_mut(),
    };
    TAB_COMPLETE_INDEX.store(index, Ordering::Relaxed);
    // SAFETY: text is readline's; the generator follows its contract.
    unsafe { rl_completion_matches(text, command_name_generator) }
}

/// `read_line()` on a terminal, with editline.
fn read_line_terminal() -> Option<Vec<u8>> {
    // SAFETY: setting editline's globals and calling it with valid C strings; the
    // returned line is malloc()ed and freed here.
    unsafe {
        rl_attempted_completion_function = Some(command_name_completion);
        rl_basic_word_break_characters = c" \t\n\r".as_ptr();
        let cmd = readline(c"chronyc> ".as_ptr());
        if cmd.is_null() {
            return None;
        }
        let line = CStr::from_ptr(cmd).to_bytes();
        let result = if !line.is_empty() {
            let l = line[..line.len().min(2047)].to_vec();
            add_history(cmd);
            l
        } else {
            // simulate the user has entered an empty line
            Vec::new()
        };
        libc::free(cmd.cast());
        Some(result)
    }
}

impl Client {
    fn read_line(&self) -> Option<Vec<u8>> {
        if self.on_terminal { read_line_terminal() } else { read_line_stdin() }
    }

    /// `get_addresses()`.
    fn get_addresses(hostnames: &[u8], port: i32) -> Vec<Address> {
        let mut addrs = Vec::new();
        let mut rest = Some(hostnames);
        // Parse the comma-separated list of hostnames
        while let Some(h) = rest {
            if h.is_empty() {
                break;
            }
            let (hostname, next) = match h.iter().position(|&c| c == b',') {
                Some(i) => (&h[..i], Some(&h[i + 1..])),
                None => (h, None),
            };
            rest = next;
            // hostname starting with / is considered a path of Unix domain socket
            if hostname.first() == Some(&b'/') {
                addrs.push(Address::Unix(hostname.to_vec()));
            } else {
                let (status, ips) = nameserv::name2ipaddress(hostname, DNS_MAX_ADDRESSES);
                if status != DnsStatus::Success {
                    continue;
                }
                for ip in ips.iter().take_while(|ip| ip.family != IPADDR_UNSPEC) {
                    addrs.push(Address::Ip(IpSockAddr { ip_addr: *ip, port: port as u16 }));
                }
            }
        }
        addrs
    }

    /// `open_unix_socket()`.
    fn open_unix_socket(&mut self, server_path: &[u8]) -> c_int {
        // Check if the server socket is accessible
        let s = socket::open_unix_datagram_socket(Some(server_path), None, 0);
        if s < 0 {
            return -1;
        }
        socket::close_socket(s);

        // Generate the random hidden component of the socket path
        let mut rand_dir = Vec::with_capacity(16);
        for _ in 0..16 {
            let mut c = [0u8];
            loop {
                util::get_random_bytes_urandom(&mut c);
                if c[0].is_ascii_alphanumeric() {
                    break;
                }
            }
            rand_dir.push(c[0]);
        }

        let mut dir_fd1 = -1;
        let sock_dir0 = util::path_to_dir(server_path);
        // SAFETY: getpid() takes nothing.
        let pid = unsafe { libc::getpid() };
        let dir1 = msg!(sock_dir0, "/chronyc.", pid);
        let dir2 = msg!(dir1, "/", rand_dir);
        let sock_path = msg!(dir2, "/sock");
        let fail = 'e: {
            if dir1.len() >= MAX_UNIX_SOCKET_LENGTH
                || dir2.len() >= MAX_UNIX_SOCKET_LENGTH
                || sock_path.len() >= MAX_UNIX_SOCKET_LENGTH
            {
                log!(Err, "Server socket path ", server_path, " is too long");
                break 'e 1;
            }
            self.sock_dir1 = dir1.clone();
            self.sock_dir2 = dir2.clone();

            if let Err(e) = sys::mkdir(&dir1, 0o711)
                && e != libc::EEXIST
            {
                log!(Err, "Could not create ", dir1, " : ", sys::strerror(e));
                break 'e 1;
            }

            let c1 = sys::cstring(&dir1);
            // SAFETY: all zeros is a valid struct stat.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: c1 is a C string.
            dir_fd1 = unsafe { libc::open(c1.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW) };
            // SAFETY: st is writable.
            if dir_fd1 < 0 || unsafe { libc::fstat(dir_fd1, &mut st) } < 0 {
                log!(Err, "Could not open/stat ", dir1, " : ", strerror());
                break 'e 2;
            }

            // SAFETY: geteuid() takes nothing.
            let euid = unsafe { libc::geteuid() };
            if st.st_mode & libc::S_IFMT != libc::S_IFDIR || (st.st_mode & 0o777 & !0o711) != 0 || st.st_uid != euid {
                log!(Err, "Unexpected mode/owner of ", dir1);
                break 'e 2;
            }

            let cr = sys::cstring(&rand_dir);
            // SAFETY: dir_fd1 is open; cr is a C string.
            if unsafe { libc::mkdirat(dir_fd1, cr.as_ptr(), 0o711) } < 0 {
                log!(Err, "Could not create ", dir2, " : ", strerror());
                break 'e 2;
            }

            let s = socket::open_unix_datagram_socket(Some(server_path), Some(&sock_path), 0);
            if s < 0 {
                log!(Err, "Could not bind/connect client Unix socket");
                break 'e 3;
            }

            let cp = sys::cstring(&sock_path);
            let c2 = sys::cstring(&dir2);
            // SAFETY: C strings and an open descriptor.
            let chmod_failed = unsafe {
                libc::chmod(cp.as_ptr(), 0o666) < 0
                    || libc::chmod(c2.as_ptr(), 0o711) < 0
                    || libc::fchmod(dir_fd1, 0o711) < 0
            };
            if chmod_failed {
                log!(Err, "Could not change socket or directory permissions : ", strerror());
                socket::remove_socket(s);
                socket::close_socket(s);
                break 'e 3;
            }

            // SAFETY: our descriptor.
            unsafe { libc::close(dir_fd1) };
            return s;
        };

        if fail >= 3 {
            sys::rmdir(&dir2);
        }
        if fail >= 2 {
            sys::rmdir(&dir1);
        }
        if dir_fd1 >= 0 {
            // SAFETY: our descriptor.
            unsafe { libc::close(dir_fd1) };
        }
        self.sock_dir1.clear();
        self.sock_dir2.clear();
        -1
    }

    /// `open_socket()`.
    fn open_socket(&mut self, addr: &Address) -> bool {
        self.sock_fd = match addr {
            Address::Ip(ip) => socket::open_udp_socket(Some(ip), None, None, 0),
            Address::Unix(path) => self.open_unix_socket(path),
        };
        self.sock_fd >= 0
    }

    /// `close_io()`.
    fn close_io(&mut self) {
        if self.sock_fd < 0 {
            return;
        }
        socket::remove_socket(self.sock_fd);
        socket::close_socket(self.sock_fd);
        if !self.sock_dir2.is_empty() {
            sys::rmdir(&self.sock_dir2);
        }
        if !self.sock_dir1.is_empty() {
            sys::rmdir(&self.sock_dir1);
        }
        self.sock_dir2.clear();
        self.sock_dir1.clear();
        self.sock_fd = -1;
    }

    /// `open_io()`.
    fn open_io(&mut self) -> bool {
        // If a socket is already opened, close it and try the next address
        if self.sock_fd >= 0 {
            self.close_io();
            self.address_index += 1;
        }
        // Find an address for which a socket can be opened and connected
        while self.address_index < self.server_addresses.len() {
            let addr = self.server_addresses[self.address_index].clone();
            if self.open_socket(&addr) {
                return true;
            }
            self.close_io();
            self.address_index += 1;
        }
        // Start from the first address if called again
        self.address_index = 0;
        false
    }

    // --- Parsing commands ---

    /// `bits_to_mask()`.
    fn bits_to_mask(mut bits: i32, family: u16) -> IpAddr {
        let mut mask = IpAddr { family, ..IpAddr::default() };
        match family {
            IPADDR_INET4 => {
                if !(0..=32).contains(&bits) {
                    bits = 32;
                }
                mask.set_in4(if bits > 0 { u32::MAX << (32 - bits) } else { 0 });
            }
            IPADDR_INET6 => {
                if !(0..=128).contains(&bits) {
                    bits = 128;
                }
                let mut i = 0;
                while i < (bits / 8) as usize {
                    mask.addr[i] = 0xff;
                    i += 1;
                }
                if i < 16 {
                    mask.addr[i] = ((0xffu32 << (8 - bits % 8)) & 0xff) as u8;
                    i += 1;
                }
                while i < 16 {
                    mask.addr[i] = 0;
                    i += 1;
                }
            }
            IPADDR_ID => mask.family = IPADDR_UNSPEC,
            _ => assert_fail(c"0", 446, c"bits_to_mask"),
        }
        mask
    }

    /// `parse_source_address()`.
    fn parse_source_address(word: &[u8]) -> Option<IpAddr> {
        if let Some(ip) = util::string_to_id_ip(word) {
            return Some(ip);
        }
        let (status, ips) = nameserv::name2ipaddress(word, 1);
        (status == DnsStatus::Success).then(|| ips[0])
    }

    /// `parse_source_address_or_refid()`: the address (unspecified for a refid) and
    /// the refid (0 for an address).
    fn parse_source_address_or_refid(s: &[u8]) -> Option<(IpAddr, u32)> {
        // Don't allow hostnames to avoid conflicts with reference IDs
        if let Some(ip) = util::string_to_id_ip(s).or_else(|| util::string_to_ip(s)) {
            return Some((ip, 0));
        }
        let (ref_id, n) = cmdparse::parse_refid(s);
        if n > 0 {
            return Some((IpAddr::unspec(), ref_id));
        }
        None
    }

    /// `read_mask_address()`: (mask, address).
    fn read_mask_address(line: &[u8]) -> Option<(IpAddr, IpAddr)> {
        if line.is_empty() {
            return Some((IpAddr::unspec(), IpAddr::unspec()));
        }
        if let Some(q) = line.iter().position(|&c| c == b'/') {
            let (p, rest) = (&line[..q], &line[q + 1..]);
            if let Some(mask) = util::string_to_ip(p) {
                if let Some(address) = util::string_to_ip(rest) {
                    if address.family == mask.family {
                        return Some((mask, address));
                    }
                } else if let Some((bits, _)) = sys::scan_u32_n(rest) {
                    let address = mask;
                    return Some((Self::bits_to_mask(bits as i32, address.family), address));
                }
            }
        } else {
            return match Self::parse_source_address(line) {
                Some(address) => Some((Self::bits_to_mask(-1, address.family), address)),
                None => {
                    log!(Err, "Could not get address for hostname");
                    None
                }
            };
        }
        log!(Err, "Invalid syntax for mask/address");
        None
    }

    /// `read_address_integer()`.
    fn read_address_integer(line: &[u8]) -> Option<(IpAddr, i32)> {
        let (hostname, line) = cmdparse::split_word(line);
        let Some((value, _)) = sys::scan_int_n(line) else {
            log!(Err, "Invalid syntax for address value");
            return None;
        };
        match Self::parse_source_address(hostname) {
            Some(address) => Some((address, value)),
            None => {
                log!(Err, "Could not get address for hostname");
                None
            }
        }
    }

    /// `read_address_double()`.
    fn read_address_double(line: &[u8]) -> Option<(IpAddr, f64)> {
        let (hostname, line) = cmdparse::split_word(line);
        let Some((value, _)) = sys::scan_double_n(line) else {
            log!(Err, "Invalid syntax for address value");
            return None;
        };
        match Self::parse_source_address(hostname) {
            Some(address) => Some((address, value)),
            None => {
                log!(Err, "Could not get address for hostname");
                None
            }
        }
    }

    fn process_cmd_onoff(msg: &mut CmdRequest, line: &[u8], command: u16) -> bool {
        let Some((mask, address)) = Self::read_mask_address(line) else {
            return false;
        };
        msg.set(&ReqOnline { mask: ip_h2n(&mask), address: ip_h2n(&address), eor: 0 });
        msg.command = hs(command);
        true
    }

    fn process_cmd_address_int(msg: &mut CmdRequest, line: &[u8], command: u16) -> bool {
        let Some((address, value)) = Self::read_address_integer(line) else {
            return false;
        };
        // All of these are { IPAddr address; int32_t value; }.
        msg.set(&ReqModifyMinpoll { address: ip_h2n(&address), new_minpoll: hl(value), eor: 0 });
        msg.command = hs(command);
        true
    }

    fn process_cmd_address_double(msg: &mut CmdRequest, line: &[u8], command: u16) -> bool {
        let Some((address, value)) = Self::read_address_double(line) else {
            return false;
        };
        // All of these are { IPAddr address; Float value; }.
        msg.set(&ReqModifyMaxdelay { address: ip_h2n(&address), new_max_delay: hf(value), eor: 0 });
        msg.command = hs(command);
        true
    }

    fn process_cmd_maxupdateskew(msg: &mut CmdRequest, line: &[u8]) -> bool {
        let Some((skew, _)) = sys::scan_double_n(line) else {
            return false;
        };
        msg.set(&ReqModifyMaxupdateskew { new_max_update_skew: hf(skew), eor: 0 });
        msg.command = hs(REQ_MODIFY_MAXUPDATESKEW);
        true
    }

    fn process_cmd_dump(msg: &mut CmdRequest) {
        msg.command = hs(REQ_DUMP);
        msg.set(&ReqDump { pad: hl(0), eor: 0 });
    }

    /// `process_cmd_burst()`.
    fn process_cmd_burst(msg: &mut CmdRequest, line: &[u8]) -> bool {
        let (s1, rest) = cmdparse::split_word(line);
        let (s2, _) = cmdparse::split_word(rest);
        let Some((n_good, n_total)) = sys::scan_int_slash_int(s1) else {
            log!(Err, "Invalid syntax for burst command");
            return false;
        };
        let (mut mask, mut address) = (IpAddr::unspec(), IpAddr::unspec());
        if !s2.is_empty() {
            match Self::read_mask_address(s2) {
                Some((m, a)) => (mask, address) = (m, a),
                None => return false,
            }
        }
        msg.command = hs(REQ_BURST);
        msg.set(&ReqBurst {
            mask: ip_h2n(&mask),
            address: ip_h2n(&address),
            n_good_samples: hl(n_good),
            n_total_samples: hl(n_total),
            eor: 0,
        });
        true
    }

    /// `process_cmd_local()`.
    fn process_cmd_local(msg: &mut CmdRequest, line: &[u8]) -> bool {
        let (on_off, l) = if line == b"off" {
            (
                0,
                cmdparse::Local {
                    stratum: 0,
                    orphan: 0,
                    distance: 0.0,
                    activate: 0.0,
                    wait_synced: 0.0,
                    wait_unsynced: 0.0,
                },
            )
        } else {
            match cmdparse::parse_local(line) {
                (CpsStatus::Success, l) => (1, l),
                _ => {
                    log!(Err, "Invalid syntax for local command");
                    return false;
                }
            }
        };
        msg.command = hs(REQ_LOCAL3);
        msg.set(&ReqLocal {
            on_off: hl(on_off),
            stratum: hl(l.stratum),
            distance: hf(l.distance),
            orphan: hl(l.orphan),
            activate: hf(l.activate),
            wait_synced: hf(l.wait_synced),
            wait_unsynced: hf(l.wait_unsynced),
            eor: 0,
        });
        true
    }

    /// `process_cmd_manual()`.
    fn process_cmd_manual(msg: &mut CmdRequest, line: &[u8]) -> bool {
        let option = match line {
            b"off" => 0,
            b"on" => 1,
            b"reset" => 2,
            _ => {
                log!(Err, "Invalid syntax for manual command");
                return false;
            }
        };
        msg.set(&ReqManual { option: hl(option), eor: 0 });
        msg.command = hs(REQ_MANUAL);
        true
    }

    /// `process_cmd_allowdeny()`.
    fn process_cmd_allowdeny(msg: &mut CmdRequest, line: &[u8], cmd: u16, allcmd: u16) -> bool {
        let Some(ad) = cmdparse::parse_allow_deny(line) else {
            log!(Err, "Could not read address");
            return false;
        };
        msg.command = hs(if ad.all { allcmd } else { cmd });
        msg.set(&ReqAllowDeny { ip: ip_h2n(&ad.ip), subnet_bits: hl(ad.subnet_bits), eor: 0 });
        true
    }

    /// `process_cmd_accheck()` and `process_cmd_cmdaccheck()`.
    fn process_cmd_accheck(msg: &mut CmdRequest, line: &[u8], command: u16) -> bool {
        msg.command = hs(command);
        let (status, ips) = nameserv::name2ipaddress(line, 1);
        if status == DnsStatus::Success {
            msg.set(&ReqAcCheck { ip: ip_h2n(&ips[0]), eor: 0 });
            true
        } else {
            log!(Err, "Could not read address");
            false
        }
    }

    /// `process_cmd_dfreq()` and `process_cmd_doffset()` (same layout).
    fn process_cmd_dfreq(msg: &mut CmdRequest, line: &[u8], command: u16) -> bool {
        msg.command = hs(command);
        let Some((v, _)) = sys::scan_double_n(line) else {
            log!(Err, "Invalid value");
            return false;
        };
        msg.set(&ReqDfreq { dfreq: hf(v), eor: 0 });
        true
    }

    /// `convert_addsrc_sel_options()`.
    fn convert_addsrc_sel_options(options: i32) -> u32 {
        (if options & SRC_SELECT_PREFER != 0 { REQ_ADDSRC_PREFER } else { 0 })
            | (if options & SRC_SELECT_NOSELECT != 0 { REQ_ADDSRC_NOSELECT } else { 0 })
            | (if options & SRC_SELECT_TRUST != 0 { REQ_ADDSRC_TRUST } else { 0 })
            | (if options & SRC_SELECT_REQUIRE != 0 { REQ_ADDSRC_REQUIRE } else { 0 })
    }

    /// `process_cmd_add_source()`.
    fn process_cmd_add_source(msg: &mut CmdRequest, line: &[u8]) -> bool {
        msg.command = hs(REQ_ADD_SOURCE2);
        let (word, line) = cmdparse::split_word(line);
        let type_ = if cmdparse::eq_ic(word, "server") {
            REQ_ADDSRC_SERVER
        } else if cmdparse::eq_ic(word, "peer") {
            REQ_ADDSRC_PEER
        } else if cmdparse::eq_ic(word, "pool") {
            REQ_ADDSRC_POOL
        } else {
            log!(Err, "Invalid syntax for add command");
            return false;
        };

        let mut data = NtpSource::default();
        match cmdparse::parse_ntp_source_add(line, &mut data) {
            CpsStatus::Success => {
                // Verify that the address is resolvable (chronyc and chronyd are
                // assumed to be running on the same host)
                if data.name.len() >= 256 || nameserv::name2ipaddress(&data.name, 1).0 != DnsStatus::Success {
                    log!(Err, "Invalid host/IP address");
                    return false;
                }
                let p = &data.params;
                let mut name = [0u8; 256];
                name[..data.name.len()].copy_from_slice(&data.name);
                let flags = (if p.connectivity == Connectivity::Online { REQ_ADDSRC_ONLINE } else { 0 })
                    | (if p.auto_offline != 0 { REQ_ADDSRC_AUTOOFFLINE } else { 0 })
                    | (if p.iburst != 0 { REQ_ADDSRC_IBURST } else { 0 })
                    | (if p.interleaved != 0 { REQ_ADDSRC_INTERLEAVED } else { 0 })
                    | (if p.burst != 0 { REQ_ADDSRC_BURST } else { 0 })
                    | (if p.nts != 0 { REQ_ADDSRC_NTS } else { 0 })
                    | (if p.copy != 0 { REQ_ADDSRC_COPY } else { 0 })
                    | (if p.ext_fields & cmdparse::NTP_EF_FLAG_NET_CORRECTION != 0 {
                        REQ_ADDSRC_EF_NET_CORRECTION
                    } else {
                        0
                    })
                    | (if p.ext_fields & cmdparse::NTP_EF_FLAG_EXP_MONO_ROOT != 0 {
                        REQ_ADDSRC_EF_EXP_MONO_ROOT
                    } else {
                        0
                    })
                    | (if data.family == IPADDR_INET4 as i32 { REQ_ADDSRC_IPV4 } else { 0 })
                    | (if data.family == IPADDR_INET6 as i32 { REQ_ADDSRC_IPV6 } else { 0 })
                    | Self::convert_addsrc_sel_options(p.sel_options);
                msg.set(&ReqNtpSource {
                    type_: hlu(type_),
                    name,
                    port: hlu(data.port as u32),
                    minpoll: hl(p.minpoll),
                    maxpoll: hl(p.maxpoll),
                    presend_minpoll: hl(p.presend_minpoll),
                    min_stratum: hlu(p.min_stratum as u32),
                    poll_target: hlu(p.poll_target as u32),
                    version: hlu(p.version as u32),
                    max_sources: hlu(p.max_sources as u32),
                    min_samples: hl(p.min_samples),
                    max_samples: hl(p.max_samples),
                    max_unreach: hl(p.max_unreach),
                    filter_length: hl(p.filter_length),
                    authkey: hlu(p.authkey),
                    nts_port: hlu(p.nts_port as u32),
                    cert_set: hlu(p.cert_set),
                    max_nts_retry: hl(p.max_nts_retry),
                    max_delay: hf(p.max_delay),
                    max_delay_ratio: hf(p.max_delay_ratio),
                    max_delay_dev_ratio: hf(p.max_delay_dev_ratio),
                    max_delay_quant: hf(p.max_delay_quant),
                    min_delay: hf(p.min_delay),
                    asymmetry: hf(p.asymmetry),
                    offset: hf(p.offset),
                    flags: hlu(flags),
                    reserved: [0; 8],
                    eor: 0,
                });
                true
            }
            CpsStatus::InvalidOption => {
                log!(Err, "Invalid ", "option in", " add command");
                false
            }
            CpsStatus::InvalidValue => {
                log!(Err, "Invalid ", "value in", " add command");
                false
            }
            _ => {
                log!(Err, "Invalid ", "syntax for", " add command");
                false
            }
        }
    }

    /// `process_cmd_delete()`.
    fn process_cmd_delete(msg: &mut CmdRequest, line: &[u8]) -> bool {
        msg.command = hs(REQ_DEL_SOURCE);
        let (hostname, _) = cmdparse::split_word(line);
        if hostname.is_empty() {
            log!(Err, "Invalid syntax for address");
            return false;
        }
        match Self::parse_source_address(hostname) {
            Some(address) => {
                msg.set(&ReqDelSource { ip_addr: ip_h2n(&address), eor: 0 });
                true
            }
            None => {
                log!(Err, "Could not get address for hostname");
                false
            }
        }
    }

    /// `give_help()`.
    fn give_help() {
        const COLS: &[u8] = b"System clock:\0\0\
          tracking\0Display system time information\0makestep\0Correct clock by stepping immediately\0makestep <threshold> <updates>\0Configure automatic clock stepping\0maxupdateskew <skew>\0Modify maximum valid skew to update frequency\0waitsync [<max-tries> [<max-correction> [<max-skew> [<interval>]]]]\0Wait until synchronised in specified limits\0\0\
          \0Time sources:\0\0\
          sources [-a] [-v]\0Display information about current sources\0sourcestats [-a] [-v]\0Display statistics about collected measurements\0selectdata [-a] [-v]\0Display information about source selection\0selectopts <address|refid> <+|-options>\0Modify selection options\0reselect\0Force reselecting synchronisation source\0reselectdist <dist>\0Modify reselection distance\0offset <address|refid> <offset>\0Modify offset correction\0\0\
          \0NTP sources:\0\0\
          activity\0Check how many NTP sources are online/offline\0authdata [-a] [-v]\0Display information about authentication\0ntpdata [<address>]\0Display information about last valid measurement\0add server <name> [options]\0Add new NTP server\0add pool <name> [options]\0Add new pool of NTP servers\0add peer <name> [options]\0Add new NTP peer\0delete <address>\0Remove server or peer\0burst <n-good>/<n-max> [[<mask>/]<address>]\0Start rapid set of measurements\0maxdelay <address> <delay>\0Modify maximum valid sample delay\0maxdelayratio <address> <ratio>\0Modify maximum valid delay/minimum ratio\0maxdelaydevratio <address> <ratio>\0Modify maximum valid delay/deviation ratio\0minpoll <address> <poll>\0Modify minimum polling interval\0maxpoll <address> <poll>\0Modify maximum polling interval\0minstratum <address> <stratum>\0Modify minimum stratum\0offline [[<mask>/]<address>]\0Set sources in subnet to offline status\0online [[<mask>/]<address>]\0Set sources in subnet to online status\0onoffline\0Set all sources to online or offline status\0\0\
          according to network configuration\0polltarget <address> <target>\0Modify poll target\0refresh\0Refresh IP addresses\0reload sources\0Re-read *.sources files\0sourcename <address>\0Display original name\0\0\
          \0Manual time input:\0\0\
          manual off|on|reset\0Disable/enable/reset settime command\0manual list\0Show previous settime entries\0manual delete <index>\0Delete previous settime entry\0settime <time>\0Set daemon time\0\0\
          (e.g. Sep 25, 2015 16:30:05 or 16:30:05)\0\0\
          \0NTP access:\0\0\
          accheck <address>\0Check whether address is allowed\0clients [-p <packets>] [-k] [-r]\0Report on clients that accessed the server\0serverstats\0Display statistics of the server\0allow [<subnet>]\0Allow access to subnet as a default\0allow all [<subnet>]\0Allow access to subnet and all children\0deny [<subnet>]\0Deny access to subnet as a default\0deny all [<subnet>]\0Deny access to subnet and all children\0local [options]\0Serve time even when not synchronised\0local off\0Don't serve time when not synchronised\0smoothtime reset|activate\0Reset/activate time smoothing\0smoothing\0Display current time smoothing state\0\0\
          \0Monitoring access:\0\0\
          cmdaccheck <address>\0Check whether address is allowed\0cmdallow [<subnet>]\0Allow access to subnet as a default\0cmdallow all [<subnet>]\0Allow access to subnet and all children\0cmddeny [<subnet>]\0Deny access to subnet as a default\0cmddeny all [<subnet>]\0Deny access to subnet and all children\0\0\
          \0Real-time clock:\0\0\
          rtcdata\0Print current RTC performance parameters\0trimrtc\0Correct RTC relative to system clock\0writertc\0Save RTC performance parameters to file\0\0\
          \0Other daemon commands:\0\0\
          cyclelogs\0Close and re-open log files\0dump\0Dump measurements and NTS keys/cookies\0rekey\0Re-read keys\0reset sources\0Drop all measurements\0shutdown\0Stop daemon\0\0\
          \0Client commands:\0\0\
          dns -n|+n\0Disable/enable resolving IP addresses to hostnames\0dns -4|-6|-46\0Resolve hostnames only to IPv4/IPv6/both addresses\0timeout <milliseconds>\0Set initial response timeout\0retries <retries>\0Set maximum number of retries\0keygen [<id> [<type> [<bits>]]]\0Generate key for key file\0exit|quit\0Leave the program\0help\0Generate this help\0\0\
          \0";
        // Indent the second column
        for (line, s) in COLS.split(|&c| c == 0).take(COLS.iter().filter(|&&c| c == 0).count()).enumerate() {
            if line % 2 == 0 {
                if s.len() >= 28 {
                    pr(&msg!(s, "\n", pad(b"", 28)));
                } else {
                    pr(&pad(s, -28));
                }
            } else {
                pr(&msg!(s, "\n"));
            }
        }
    }

    // --- Talking to the daemon ---

    /// `submit_request()`.
    fn submit_request(&mut self, request: &mut CmdRequest, reply: &mut CmdReply) -> bool {
        request.pkt_type = PKT_TYPE_CMD_REQUEST;
        request.res1 = 0;
        request.res2 = 0;
        request.pad1 = 0;
        request.pad2 = 0;

        let mut n_attempts: u32 = 0;
        let mut new_attempt = true;
        let mut ts_start = Timespec::default();

        loop {
            let mut now: libc::timespec = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            // SAFETY: now is writable.
            if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut now) } < 0 {
                return false;
            }
            let ts_now = Timespec { tv_sec: now.tv_sec, tv_nsec: now.tv_nsec };

            if new_attempt {
                new_attempt = false;

                if n_attempts as i64 > self.max_retries as i64 {
                    return false;
                }

                ts_start = ts_now;

                let mut seq = [0u8; 4];
                util::get_random_bytes(&mut seq);
                request.sequence = u32::from_ne_bytes(seq);
                request.attempt = hs(n_attempts as u16);
                request.version = self.proto_version;
                let command_length = pktlength::command_length(request);
                let padding_length = pktlength::command_padding_length(request);
                if !(command_length > 0 && command_length > padding_length) {
                    assert_fail(c"command_length > 0 && command_length > padding_length", 1420, c"submit_request");
                }

                n_attempts += 1;

                // Zero the padding to not send any uninitialized data
                let (cl, pl) = (command_length as usize, padding_length as usize);
                request.as_bytes_mut()[cl - pl..cl].fill(0);

                if self.sock_fd < 0 {
                    return false;
                }

                if socket::send(self.sock_fd, &request.as_bytes()[..cl]) < 0 {
                    return false;
                }
            }

            // Check if the clock wasn't stepped back
            if util::compare_timespecs(&ts_now, &ts_start) < 0 {
                ts_start = ts_now;
            }

            let timeout = self.initial_timeout as f64 / 1000.0 * (1u32 << (n_attempts - 1)) as f64
                - util::diff_timespecs_to_double(&ts_now, &ts_start);

            // Avoid calling select() with an invalid timeout
            if timeout <= 0.0 {
                new_attempt = true;
                continue;
            }

            let tv = util::double_to_timeval(timeout);
            let mut tv = libc::timeval { tv_sec: tv.tv_sec, tv_usec: tv.tv_usec };
            // SAFETY: a zeroed fd_set is empty; the fd is below FD_SETSIZE (chronyc
            // has few descriptors open).
            let mut rdfd: libc::fd_set = unsafe { std::mem::zeroed() };
            // SAFETY: as above.
            unsafe {
                libc::FD_ZERO(&mut rdfd);
                libc::FD_SET(self.sock_fd, &mut rdfd);
            }

            if quit() {
                return false;
            }

            // SAFETY: valid fd_set and timeval.
            let select_status = unsafe {
                libc::select(self.sock_fd + 1, &mut rdfd, std::ptr::null_mut(), std::ptr::null_mut(), &mut tv)
            };

            if select_status < 0 {
                return false;
            } else if select_status == 0 {
                // Timeout must have elapsed, try a resend?
                new_attempt = true;
            } else {
                let recv_status = socket::receive(self.sock_fd, reply.as_bytes_mut(), 0);

                if recv_status < 0 {
                    new_attempt = true;
                } else {
                    let read_length = recv_status as usize;

                    // Check if the header is valid
                    if read_length < RPY_HEADER_LENGTH
                        || (reply.version != self.proto_version
                            && !(reply.version >= PROTO_VERSION_MISMATCH_COMPAT_CLIENT
                                && ns(reply.status) == STT_BADPKTVERSION))
                        || reply.pkt_type != PKT_TYPE_CMD_REPLY
                        || reply.res1 != 0
                        || reply.res2 != 0
                        || reply.command != request.command
                        || reply.sequence != request.sequence
                    {
                        continue;
                    }

                    // Protocol version 5 is similar to 6 except there is no padding.
                    // If a version 5 reply with STT_BADPKTVERSION is received,
                    // switch our version and try again.
                    if self.proto_version == PROTO_VERSION_NUMBER && reply.version == PROTO_VERSION_NUMBER - 1 {
                        self.proto_version = PROTO_VERSION_NUMBER - 1;
                        n_attempts -= 1;
                        new_attempt = true;
                        continue;
                    }

                    // Check that the packet contains all data it is supposed to have.
                    // Unknown responses will always pass this test as their expected
                    // length is zero.
                    if (read_length as i32) < pktlength::reply_length(reply) {
                        new_attempt = true;
                        continue;
                    }

                    // Good packet received, print out results
                    break;
                }
            }
        }
        true
    }

    /// `request_reply()`.
    fn request_reply(
        &mut self,
        request: &mut CmdRequest,
        reply: &mut CmdReply,
        requested_reply: u16,
        verbose: bool,
    ) -> bool {
        while !self.submit_request(request, reply) {
            // Try connecting to other addresses before giving up
            if self.open_io() {
                continue;
            }
            pr(b"506 Cannot talk to daemon\n");
            return false;
        }

        let status = ns(reply.status);

        if verbose || status != STT_SUCCESS {
            pr(match status {
                STT_SUCCESS => b"200 OK".as_slice(),
                STT_ACCESSALLOWED => b"208 Access allowed",
                STT_ACCESSDENIED => b"209 Access denied",
                STT_FAILED => b"500 Failure",
                STT_UNAUTH => b"501 Not authorised",
                STT_INVALID => b"502 Invalid command",
                STT_NOSUCHSOURCE => b"503 No such source",
                STT_INVALIDTS => b"504 Duplicate or stale logon detected",
                STT_NOTENABLED => b"505 Facility not enabled in daemon",
                STT_BADSUBNET => b"507 Bad subnet",
                STT_NOHOSTACCESS => b"510 No command access from this host",
                STT_SOURCEALREADYKNOWN => b"511 Source already present",
                STT_TOOMANYSOURCES => b"512 Too many sources present",
                STT_NORTC => b"513 RTC driver not running",
                STT_BADRTCFILE => b"514 Can't write RTC parameters",
                STT_INVALIDAF => b"515 Invalid address family",
                STT_BADSAMPLE => b"516 Sample index out of range",
                STT_BADPKTVERSION => b"517 Protocol version mismatch",
                STT_BADPKTLENGTH => b"518 Packet length mismatch",
                STT_INACTIVE => b"519 Client logging is not active in the daemon",
                STT_INVALIDNAME => b"521 Invalid name",
                _ => b"520 Got unexpected error from daemon",
            });
            pr(b"\n");
        }

        if status != STT_SUCCESS && status != STT_ACCESSALLOWED && status != STT_ACCESSDENIED {
            return false;
        }

        if ns(reply.reply) != requested_reply {
            pr(b"508 Bad reply from daemon\n");
            return false;
        }

        // Make sure an unknown response was not requested
        if pktlength::reply_length(reply) == 0 {
            assert_fail(c"PKL_ReplyLength(reply)", 1622, c"request_reply");
        }

        true
    }

    // --- Reports ---

    /// `print_seconds()`.
    fn print_seconds(s: u32) -> Vec<u8> {
        if s == u32::MAX {
            b"   -".to_vec()
        } else if s < 1200 {
            pad(&msg!(s), 4)
        } else if s < 36000 {
            msg!(pad(&msg!(s / 60), 3), "m")
        } else if s < 345600 {
            msg!(pad(&msg!(s / 3600), 3), "h")
        } else {
            let d = s / 86400;
            if d > 999 { msg!(pad(&msg!(d / 365), 3), "y") } else { msg!(pad(&msg!(d), 3), "d") }
        }
    }

    /// `print_nanoseconds()`.
    fn print_nanoseconds(s: f64) -> Vec<u8> {
        let s = s.abs();
        if s < 9999.5e-9 {
            msg!(ff(c"%4.0f", s * 1e9), "ns")
        } else if s < 9999.5e-6 {
            msg!(ff(c"%4.0f", s * 1e6), "us")
        } else if s < 9999.5e-3 {
            msg!(ff(c"%4.0f", s * 1e3), "ms")
        } else if s < 999.5 {
            msg!(ff(c"%5.1f", s), "s")
        } else if s < 99999.5 {
            msg!(ff(c"%5.0f", s), "s")
        } else if s < 99999.5 * 60.0 {
            msg!(ff(c"%5.0f", s / 60.0), "m")
        } else if s < 99999.5 * 3600.0 {
            msg!(ff(c"%5.0f", s / 3600.0), "h")
        } else if s < 99999.5 * 3600.0 * 24.0 {
            msg!(ff(c"%5.0f", s / (3600.0 * 24.0)), "d")
        } else {
            msg!(ff(c"%5.0f", s / (3600.0 * 24.0 * 365.0)), "y")
        }
    }

    /// `print_signed_nanoseconds()`.
    fn print_signed_nanoseconds(s: f64) -> Vec<u8> {
        let x = s.abs();
        if x < 9999.5e-9 {
            msg!(ff(c"%+5.0f", s * 1e9), "ns")
        } else if x < 9999.5e-6 {
            msg!(ff(c"%+5.0f", s * 1e6), "us")
        } else if x < 9999.5e-3 {
            msg!(ff(c"%+5.0f", s * 1e3), "ms")
        } else if x < 999.5 {
            msg!(ff(c"%+6.1f", s), "s")
        } else if x < 99999.5 {
            msg!(ff(c"%+6.0f", s), "s")
        } else if x < 99999.5 * 60.0 {
            msg!(ff(c"%+6.0f", s / 60.0), "m")
        } else if x < 99999.5 * 3600.0 {
            msg!(ff(c"%+6.0f", s / 3600.0), "h")
        } else if x < 99999.5 * 3600.0 * 24.0 {
            msg!(ff(c"%+6.0f", s / (3600.0 * 24.0)), "d")
        } else {
            msg!(ff(c"%+6.0f", s / (3600.0 * 24.0 * 365.0)), "y")
        }
    }

    /// `print_freq_ppm()`.
    fn print_freq_ppm(f: f64) -> Vec<u8> {
        if f.abs() < 99999.5 { ff(c"%10.3f", f) } else { ff(c"%10.0f", f) }
    }

    /// `print_signed_freq_ppm()`.
    fn print_signed_freq_ppm(f: f64) -> Vec<u8> {
        if f.abs() < 99999.5 { ff(c"%+10.3f", f) } else { ff(c"%+10.0f", f) }
    }

    /// `print_clientlog_interval()`.
    fn print_clientlog_interval(rate: i32) -> Vec<u8> {
        if rate >= 127 { b" -".to_vec() } else { pad(&msg!(rate), 2) }
    }

    /// `print_header()`.
    fn print_header(&self, header: &[u8]) {
        if self.csv_mode {
            return;
        }
        pr(&msg!(header, "\n", vec![b'='; header.len()], "\n"));
    }

    /// `print_report()`: the format's text, and its conversions of `args` (which
    /// C ends with `REPORT_END`).
    fn print_report(&self, format: &[u8], args: &[A]) {
        let mut out = Vec::new();
        let mut args = args.iter();
        let mut format = format;
        let mut next = || *args.next().expect("print_report() argument");
        let int = |a: A| match a {
            A::I(i) => i,
            A::U(u) => u as i32,
            _ => panic!("print_report() int argument"),
        };
        let uint = |a: A| match a {
            A::U(u) => u,
            A::I(i) => i as u32,
            _ => panic!("print_report() unsigned argument"),
        };
        let dbl = |a: A| match a {
            A::D(d) => d,
            _ => panic!("print_report() double argument"),
        };
        let at = |f: &[u8], i: usize| f.get(i).copied().unwrap_or(0);

        let mut field = 0;
        loop {
            // Search for text between format specifiers and print it
            // if not in the CSV mode
            let mut i = 0;
            while i < 256 && at(format, i) != b'%' && at(format, i) != 0 {
                i += 1;
            }
            if i >= 256 {
                break;
            }
            if !self.csv_mode {
                out.extend_from_slice(&format[..i]);
            }

            if at(format, i) == 0 || at(format, i + 1) == 0 {
                break;
            }

            format = &format[i + 1..];

            let mut sign = false;
            let mut width = 0;
            let mut prec = 5;

            if at(format, 0) == b'+' || at(format, 0) == b'-' {
                sign = true;
                format = &format[1..];
            }

            if at(format, 0) == b'*' {
                width = int(next());
                format = &format[1..];
                if at(format, 0).is_ascii_digit() {
                    assert_fail(c"0", 1819, c"print_report");
                }
            }

            if at(format, 0).is_ascii_digit() {
                width = sys::atoi(format);
                while at(format, 0).is_ascii_digit() {
                    format = &format[1..];
                }
            }

            if at(format, 0) == b'.' {
                format = &format[1..];
                prec = sys::atoi(format);
                while at(format, 0).is_ascii_digit() {
                    format = &format[1..];
                }
            }

            let mut spec = at(format, 0);
            format = &format[1..];

            // Disable human-readable formatting in the CSV mode
            if self.csv_mode {
                sign = false;
                width = 0;

                if field > 0 {
                    out.push(b',');
                }

                match spec {
                    b'C' => spec = b'd',
                    b'F' | b'P' => {
                        prec = 3;
                        spec = b'f';
                    }
                    b'O' | b'S' => {
                        prec = 9;
                        spec = b'f';
                    }
                    b'I' => spec = b'U',
                    b'T' => spec = b'V',
                    _ => {}
                }
            }

            match spec {
                // boolean
                b'B' => out.extend_from_slice(if int(next()) != 0 { b"Yes" } else { b"No" }),
                // clientlog interval
                b'C' => out.extend(Self::print_clientlog_interval(int(next()))),
                // absolute frequency in ppm with fast/slow keyword,
                // absolute offset in seconds with fast/slow keyword
                b'F' | b'O' => {
                    let d = dbl(next());
                    out.extend(sys::format_double_wp(c"%*.*f", width, prec, d.abs()));
                    out.extend(msg!(
                        " ",
                        if spec == b'O' { "seconds" } else { "ppm" },
                        " ",
                        if (d > 0.0) ^ (spec != b'O') { "slow" } else { "fast" }
                    ));
                }
                // uint32_t interval with unit
                b'I' => out.extend(Self::print_seconds(uint(next()))),
                // leap status
                b'L' => {
                    let short = width == 1;
                    out.extend_from_slice(match int(next()) {
                        LEAP_NORMAL => {
                            if short {
                                b"N".as_slice()
                            } else {
                                b"Normal"
                            }
                        }
                        LEAP_INSERT_SECOND => {
                            if short {
                                b"+"
                            } else {
                                b"Insert second"
                            }
                        }
                        LEAP_DELETE_SECOND => {
                            if short {
                                b"-"
                            } else {
                                b"Delete second"
                            }
                        }
                        LEAP_UNSYNCHRONISED => {
                            if short {
                                b"?"
                            } else {
                                b"Not synchronised"
                            }
                        }
                        _ => {
                            if short {
                                b"?"
                            } else {
                                b"Invalid"
                            }
                        }
                    });
                }
                // NTP mode
                b'M' => out.extend_from_slice(match int(next()) {
                    MODE_ACTIVE => b"Symmetric active".as_slice(),
                    MODE_PASSIVE => b"Symmetric passive",
                    MODE_SERVER => b"Server",
                    _ => b"Invalid",
                }),
                // Timestamp source
                b'N' => out.extend_from_slice(match int(next()) {
                    0x44 => b"Daemon".as_slice(),
                    0x4b => b"Kernel",
                    0x48 => b"Hardware",
                    _ => b"Invalid",
                }),
                // frequency in ppm
                b'P' => {
                    let d = dbl(next());
                    out.extend(if sign { Self::print_signed_freq_ppm(d) } else { Self::print_freq_ppm(d) });
                }
                // reference ID in hexdecimal
                b'R' => out.extend(format!("{:08X}", uint(next())).into_bytes()),
                // offset with unit
                b'S' => {
                    let d = dbl(next());
                    out.extend(if sign { Self::print_signed_nanoseconds(d) } else { Self::print_nanoseconds(d) });
                }
                // timespec as date and time in UTC
                b'T' => {
                    let A::T(ts) = next() else { panic!("print_report() timespec argument") };
                    if let Some(s) = sys::gmtime_strftime(ts.tv_sec, b"%a %b %d %T %Y", 256) {
                        out.extend(s);
                    }
                }
                // uint32_t in decimal
                b'U' => out.extend(pad(&msg!(uint(next())), width)),
                // timespec as seconds since epoch
                b'V' => {
                    let A::T(ts) = next() else { panic!("print_report() timespec argument") };
                    out.extend(util::timespec_to_string(ts));
                }
                // uint64_t in decimal
                b'Q' => {
                    let A::Q(q) = next() else { panic!("print_report() uint64_t argument") };
                    out.extend(pad(&msg!(q), width));
                }
                // unsigned int in binary
                b'b' => {
                    let u = uint(next());
                    for i in (0..prec.max(0)).rev() {
                        out.push(if u & (1u32 << i) != 0 { b'1' } else { b'0' });
                    }
                }
                // character
                b'c' => out.push(int(next()) as u8),
                // signed int in decimal
                b'd' => out.extend(pad(&msg!(int(next())), width)),
                // double
                b'f' => {
                    let fmt = if sign { c"%+*.*f" } else { c"%*.*f" };
                    out.extend(sys::format_double_wp(fmt, width, prec, dbl(next())));
                }
                // unsigned int in octal
                b'o' => out.extend(pad(format!("{:o}", uint(next())).as_bytes(), width)),
                // string
                b's' => {
                    let A::S(s) = next() else { panic!("print_report() string argument") };
                    let s = cstr(s);
                    out.extend(if sign { pad(s, -(width.unsigned_abs() as i32)) } else { pad(s, width) });
                }
                // unsigned int in decimal
                b'u' => out.extend(pad(&msg!(uint(next())), width)),
                _ => {}
            }

            field += 1;
        }

        // Require terminating argument to catch bad type conversions
        if !matches!(args.next(), Some(A::I(REPORT_END))) {
            assert_fail(c"0", 2022, c"print_report");
        }

        if self.csv_mode {
            out.push(b'\n');
        }
        pr(&out);
    }

    /// `print_info_field()`.
    fn print_info_field(&self, s: &[u8]) {
        if !self.csv_mode {
            pr(s);
        }
    }

    /// `get_source_name()`.
    fn get_source_name(&mut self, ip: &IpAddr, size: usize) -> Option<Vec<u8>> {
        let mut request = CmdRequest::zeroed();
        let mut reply = CmdReply::zeroed();
        request.command = hs(REQ_NTP_SOURCE_NAME);
        request.set(&ReqNtpSourceName { ip_addr: ip_h2n(ip), eor: 0 });
        if !self.request_reply(&mut request, &mut reply, RPY_NTP_SOURCE_NAME, false) {
            return None;
        }
        let r: RpyNtpSourceName = reply.get();
        if r.name[255] != 0 || cstr(&r.name).len() >= size {
            return None;
        }
        let buf = cstr(&r.name).to_vec();
        // Make sure the name is printable
        if !buf.iter().all(|&c| isgraph(c)) {
            return None;
        }
        Some(buf)
    }

    /// `format_name()`.
    fn format_name(
        &mut self,
        size: usize,
        trunc_dns: usize,
        ref_: bool,
        ref_id: u32,
        source: bool,
        ip: &IpAddr,
    ) -> Vec<u8> {
        if ref_ {
            cut(&util::refid_to_string(ref_id), size)
        } else if source && self.source_names {
            self.get_source_name(ip, size).unwrap_or_else(|| cut(b"?", size))
        } else if self.no_dns || self.csv_mode {
            cut(&util::ip_to_string(ip), size)
        } else {
            let mut buf = nameserv::ipaddress2name(ip, size).1;
            if trunc_dns > 0 && buf.len() > trunc_dns {
                buf[trunc_dns - 1] = b'>';
                buf.truncate(trunc_dns);
            }
            buf
        }
    }

    /// `parse_sources_options()`: (all, verbose).
    fn parse_sources_options(&self, mut line: &[u8]) -> (bool, bool) {
        let (mut all, mut verbose) = (false, false);
        while !line.is_empty() {
            let (opt, rest) = cmdparse::split_word(line);
            line = rest;
            if opt == b"-a" {
                all = true;
            } else if opt == b"-v" {
                verbose = !self.csv_mode;
            }
        }
        (all, verbose)
    }

    /// `process_cmd_sourcename()`.
    fn process_cmd_sourcename(&mut self, line: &[u8]) -> bool {
        let Some(ip) = Self::parse_source_address(line) else {
            log!(Err, "Could not read address");
            return false;
        };
        let Some(name) = self.get_source_name(&ip, 256) else {
            return false;
        };
        self.print_report(b"%s\n", &[A::S(&name), A::I(REPORT_END)]);
        true
    }

    /// The first request of a source report: the number of sources.
    fn n_sources(&mut self, request: &mut CmdRequest, reply: &mut CmdReply) -> Option<u32> {
        request.command = hs(REQ_N_SOURCES);
        if !self.request_reply(request, reply, RPY_N_SOURCES, false) {
            return None;
        }
        Some(nl(reply.get::<RpyNSources>().n_sources))
    }

    /// `process_cmd_sources()`.
    fn process_cmd_sources(&mut self, line: &[u8]) -> bool {
        let (mut request, mut reply) = (CmdRequest::zeroed(), CmdReply::zeroed());
        let (all, verbose) = self.parse_sources_options(line);
        let Some(n_sources) = self.n_sources(&mut request, &mut reply) else {
            return false;
        };
        let w = self.wide;

        if verbose {
            pr(b"\n");
            pr(b"  .-- Source mode  '^' = server, '=' = peer, '#' = local clock.\n");
            pr(b" / .- Source state '*' = current best, '+' = combined, '-' = not combined,\n");
            pr(b"| /             'x' = may be in error, '~' = too variable, '?' = unusable.\n");
            pr(&msg!(
                "||  ",
                pad(b"", w),
                "                                               .- xxxx [ yyyy ] +/- zzzz\n"
            ));
            pr(&msg!(
                "||  ",
                pad(b"", w),
                "    Reachability register (octal) -.           |  xxxx = adjusted offset,\n"
            ));
            pr(&msg!(
                "||  ",
                pad(b"", w),
                "    Log2(Polling interval) --.      |          |  yyyy = measured offset,\n"
            ));
            pr(&msg!(
                "||  ",
                pad(b"", w),
                "                              \\     |          |  zzzz = estimated error.\n"
            ));
            pr(&msg!("||  ", pad(b"", w), "                               |    |           \\\n"));
        }

        if w != 0 {
            self.print_header(
                b"MS Name/IP address                       Stratum Poll Reach LastRx Last sample               ",
            );
        } else {
            self.print_header(b"MS Name/IP address         Stratum Poll Reach LastRx Last sample               ");
        }

        for i in 0..n_sources {
            request.command = hs(REQ_SOURCE_DATA);
            request.set(&ReqSourceData { index: hlu(i) as i32, eor: 0 });
            if !self.request_reply(&mut request, &mut reply, RPY_SOURCE_DATA, false) {
                return false;
            }
            let d: RpySourceData = reply.get();

            let mode = ns(d.mode);
            let ip = ip_n2h(&d.ip_addr);
            if !all && ip.family == IPADDR_ID {
                continue;
            }

            let ref_ = mode == RPY_SD_MD_REF && ip.family == IPADDR_INET4;
            let name = self.format_name(256, (25 + w) as usize, ref_, if ref_ { ip.in4() } else { 0 }, true, &ip);

            let mode_ch = match mode {
                RPY_SD_MD_CLIENT => b'^',
                RPY_SD_MD_PEER => b'=',
                RPY_SD_MD_REF => b'#',
                _ => b' ',
            };

            let state_ch = match ns(d.state) {
                RPY_SD_ST_SELECTED => b'*',
                RPY_SD_ST_NONSELECTABLE => b'?',
                RPY_SD_ST_FALSETICKER => b'x',
                RPY_SD_ST_JITTERY => b'~',
                RPY_SD_ST_UNSELECTED => b'+',
                RPY_SD_ST_SELECTABLE => b'-',
                _ => b' ',
            };

            self.print_report(
                b"%c%c %*s  %2d  %2d   %3o  %I  %+S[%+S] +/- %S\n",
                &[
                    A::I(mode_ch as i32),
                    A::I(state_ch as i32),
                    A::I(-27 - w),
                    A::S(&name),
                    A::I(ns(d.stratum) as i32),
                    A::I(ns(d.poll as u16) as i16 as i32),
                    A::I(ns(d.reachability) as i32),
                    A::U(nl(d.since_sample)),
                    A::D(fl(d.latest_meas)),
                    A::D(fl(d.orig_latest_meas)),
                    A::D(fl(d.latest_meas_err)),
                    A::I(REPORT_END),
                ],
            );
        }
        true
    }

    /// `process_cmd_sourcestats()`.
    fn process_cmd_sourcestats(&mut self, line: &[u8]) -> bool {
        let (mut request, mut reply) = (CmdRequest::zeroed(), CmdReply::zeroed());
        let (all, verbose) = self.parse_sources_options(line);
        let Some(n_sources) = self.n_sources(&mut request, &mut reply) else {
            return false;
        };
        let w = self.wide;

        if verbose {
            let sp = pad(b"", w);
            pr(&msg!(sp, "                             .- Number of sample points in measurement set.\n"));
            pr(&msg!(sp, "                            /    .- Number of residual runs with same sign.\n"));
            pr(&msg!(sp, "                           |    /    .- Length of measurement set (time).\n"));
            pr(&msg!(sp, "                           |   |    /      .- Est. clock freq error (ppm).\n"));
            pr(&msg!(sp, "                           |   |   |      /           .- Est. error in freq.\n"));
            pr(&msg!(sp, "                           |   |   |     |           /         .- Est. offset.\n"));
            pr(&msg!(sp, "                           |   |   |     |          |          |   On the -.\n"));
            pr(&msg!(sp, "                           |   |   |     |          |          |   samples. \\\n"));
            pr(&msg!(sp, "                           |   |   |     |          |          |             |\n"));
        }

        if w != 0 {
            self.print_header(
                b"Name/IP Address                          NP  NR  Span  Frequency  Freq Skew  Offset  Std Dev",
            );
        } else {
            self.print_header(b"Name/IP Address            NP  NR  Span  Frequency  Freq Skew  Offset  Std Dev");
        }

        for i in 0..n_sources {
            request.command = hs(REQ_SOURCESTATS);
            request.set(&ReqSourceData { index: hlu(i) as i32, eor: 0 });
            if !self.request_reply(&mut request, &mut reply, RPY_SOURCESTATS, false) {
                return false;
            }
            let d: RpySourcestats = reply.get();

            let ip = ip_n2h(&d.ip_addr);
            if !all && ip.family == IPADDR_ID {
                continue;
            }

            let name = self.format_name(256, (25 + w) as usize, ip.family == IPADDR_UNSPEC, nl(d.ref_id), true, &ip);

            self.print_report(
                b"%*s %3U %3U  %I %+P %P  %+S  %S\n",
                &[
                    A::I(-25 - w),
                    A::S(&name),
                    A::U(nl(d.n_samples)),
                    A::U(nl(d.n_runs)),
                    A::U(nl(d.span_seconds)),
                    A::D(fl(d.resid_freq_ppm)),
                    A::D(fl(d.skew_ppm)),
                    A::D(fl(d.est_offset)),
                    A::D(fl(d.sd)),
                    A::I(REPORT_END),
                ],
            );
        }
        true
    }

    /// `process_cmd_tracking()`.
    fn process_cmd_tracking(&mut self) -> bool {
        let (mut request, mut reply) = (CmdRequest::zeroed(), CmdReply::zeroed());
        request.command = hs(REQ_TRACKING);
        if !self.request_reply(&mut request, &mut reply, RPY_TRACKING, false) {
            return false;
        }
        let d: RpyTracking = reply.get();

        let ref_id = nl(d.ref_id);
        let ip = ip_n2h(&d.ip_addr);
        let name = self.format_name(256, 256, ip.family == IPADDR_UNSPEC, ref_id, true, &ip);
        let ref_time = util::timespec_network_to_host(&d.ref_time);

        self.print_report(
            b"Reference ID    : %R (%s)\n\
              Stratum         : %u\n\
              Ref time (UTC)  : %T\n\
              System time     : %.9O of NTP time\n\
              Last offset     : %+.9f seconds\n\
              RMS offset      : %.9f seconds\n\
              Frequency       : %.3F\n\
              Residual freq   : %+.3f ppm\n\
              Skew            : %.3f ppm\n\
              Root delay      : %.9f seconds\n\
              Root dispersion : %.9f seconds\n\
              Update interval : %.1f seconds\n\
              Leap status     : %L\n",
            &[
                A::U(ref_id),
                A::S(&name),
                A::U(ns(d.stratum) as u32),
                A::T(&ref_time),
                A::D(fl(d.current_correction)),
                A::D(fl(d.last_offset)),
                A::D(fl(d.rms_offset)),
                A::D(fl(d.freq_ppm)),
                A::D(fl(d.resid_freq_ppm)),
                A::D(fl(d.skew_ppm)),
                A::D(fl(d.root_delay)),
                A::D(fl(d.root_dispersion)),
                A::D(fl(d.last_update_interval)),
                A::I(ns(d.leap_status) as i32),
                A::I(REPORT_END),
            ],
        );
        true
    }

    /// `process_cmd_authdata()`.
    fn process_cmd_authdata(&mut self, line: &[u8]) -> bool {
        let (mut request, mut reply) = (CmdRequest::zeroed(), CmdReply::zeroed());
        let (all, verbose) = self.parse_sources_options(line);
        let Some(n_sources) = self.n_sources(&mut request, &mut reply) else {
            return false;
        };
        let w = self.wide;

        if verbose {
            let sp = pad(b"", w);
            pr(&msg!(sp, "                             .- Auth. mechanism (NTS, SK - symmetric key)\n"));
            pr(&msg!(sp, "                            |   Key length -.  Cookie length (bytes) -.\n"));
            pr(&msg!(sp, "                            |       (bits)  |  Num. of cookies --.    |\n"));
            pr(&msg!(sp, "                            |               |  Key est. attempts  |   |\n"));
            pr(&msg!(sp, "                            |               |           |         |   |\n"));
        }

        if w != 0 {
            self.print_header(
                b"Name/IP address                           Mode KeyID Type KLen Last Atmp  NAK Cook CLen",
            );
        } else {
            self.print_header(b"Name/IP address             Mode KeyID Type KLen Last Atmp  NAK Cook CLen");
        }

        for i in 0..n_sources {
            request.command = hs(REQ_SOURCE_DATA);
            request.set(&ReqSourceData { index: hlu(i) as i32, eor: 0 });
            if !self.request_reply(&mut request, &mut reply, RPY_SOURCE_DATA, false) {
                return false;
            }
            let d: RpySourceData = reply.get();

            let source_mode = ns(d.mode);
            if source_mode != RPY_SD_MD_CLIENT && source_mode != RPY_SD_MD_PEER {
                continue;
            }

            let ip = ip_n2h(&d.ip_addr);
            if !all && ip.family == IPADDR_ID {
                continue;
            }

            request.command = hs(REQ_AUTH_DATA);
            request.set(&ReqAuthData { ip_addr: d.ip_addr, eor: 0 });
            if !self.request_reply(&mut request, &mut reply, RPY_AUTH_DATA, false) {
                return false;
            }
            let a: RpyAuthData = reply.get();

            let name = self.format_name(256, (25 + w) as usize, false, 0, true, &ip);

            let mode_str: &[u8] = match ns(a.mode) {
                RPY_AD_MD_NONE => b"-",
                RPY_AD_MD_SYMMETRIC => b"SK",
                RPY_AD_MD_NTS => b"NTS",
                _ => b"?",
            };

            self.print_report(
                b"%*s %4s %5U %4d %4d %I %4d %4d %4d %4d\n",
                &[
                    A::I(-27 - w),
                    A::S(&name),
                    A::S(mode_str),
                    A::U(nl(a.key_id)),
                    A::I(ns(a.key_type) as i32),
                    A::I(ns(a.key_length) as i32),
                    A::U(nl(a.last_ke_ago)),
                    A::I(ns(a.ke_attempts) as i32),
                    A::I(ns(a.nak) as i32),
                    A::I(ns(a.cookies) as i32),
                    A::I(ns(a.cookie_length) as i32),
                    A::I(REPORT_END),
                ],
            );
        }
        true
    }

    /// `process_cmd_ntpdata()`.
    fn process_cmd_ntpdata(&mut self, line: &[u8]) -> bool {
        let (mut request, mut reply) = (CmdRequest::zeroed(), CmdReply::zeroed());
        let specified_addr = !line.is_empty();
        let n_sources = if specified_addr {
            1
        } else {
            match self.n_sources(&mut request, &mut reply) {
                Some(n) => n,
                None => return false,
            }
        };

        for i in 0..n_sources {
            let mut remote_addr;
            if specified_addr {
                match Self::parse_source_address(line) {
                    Some(ip) => remote_addr = ip,
                    None => {
                        log!(Err, "Could not get address for hostname");
                        return false;
                    }
                }
            } else {
                request.command = hs(REQ_SOURCE_DATA);
                request.set(&ReqSourceData { index: hlu(i) as i32, eor: 0 });
                if !self.request_reply(&mut request, &mut reply, RPY_SOURCE_DATA, false) {
                    return false;
                }
                let d: RpySourceData = reply.get();
                let mode = ns(d.mode);
                if mode != RPY_SD_MD_CLIENT && mode != RPY_SD_MD_PEER {
                    continue;
                }
                remote_addr = ip_n2h(&d.ip_addr);
                if !util::is_ip_real(&remote_addr) {
                    continue;
                }
            }

            request.command = hs(REQ_NTP_DATA);
            request.set(&ReqNtpData { ip_addr: ip_h2n(&remote_addr), eor: 0 });
            if !self.request_reply(&mut request, &mut reply, RPY_NTP_DATA2, false) {
                return false;
            }
            let d: RpyNtpData = reply.get();

            remote_addr = ip_n2h(&d.remote_addr);
            let local_addr = ip_n2h(&d.local_addr);
            let ref_time = util::timespec_network_to_host(&d.ref_time);

            if !specified_addr && !self.csv_mode {
                pr(b"\n");
            }

            let flags = ns(d.flags) as u32;
            let remote_str = util::ip_to_string(&remote_addr);
            let local_str = util::ip_to_string(&local_addr);
            let ref_str = if d.stratum <= 1 { util::refid_to_string(nl(d.ref_id)) } else { Vec::new() };
            self.print_report(
                b"Remote address  : %s (%R)\n\
                  Remote port     : %u\n\
                  Local address   : %s (%R)\n\
                  Leap status     : %L\n\
                  Version         : %u\n\
                  Mode            : %M\n\
                  Stratum         : %u\n\
                  Poll interval   : %d (%.0f seconds)\n\
                  Precision       : %d (%.9f seconds)\n\
                  Root delay      : %.6f seconds\n\
                  Root dispersion : %.6f seconds\n\
                  Reference ID    : %R (%s)\n\
                  Reference time  : %T\n\
                  Offset          : %+.9f seconds\n\
                  Peer delay      : %.9f seconds\n\
                  Peer dispersion : %.9f seconds\n\
                  Response time   : %.9f seconds\n\
                  Jitter asymmetry: %+.2f\n\
                  NTP tests       : %.3b %.3b %.4b\n\
                  Interleaved     : %B\n\
                  Authenticated   : %B\n\
                  TX timestamping : %N\n\
                  RX timestamping : %N\n\
                  Total TX        : %U\n\
                  Total RX        : %U\n\
                  Total valid RX  : %U\n\
                  Total good RX   : %U\n\
                  Total kernel TX : %U\n\
                  Total kernel RX : %U\n\
                  Total HW TX     : %U\n\
                  Total HW RX     : %U\n",
                &[
                    A::S(&remote_str),
                    A::U(util::ip_to_refid(&remote_addr)),
                    A::U(ns(d.remote_port) as u32),
                    A::S(&local_str),
                    A::U(util::ip_to_refid(&local_addr)),
                    A::I(d.leap as i32),
                    A::U(d.version as u32),
                    A::I(d.mode as i32),
                    A::U(d.stratum as u32),
                    A::I(d.poll as i32),
                    A::D(util::log2_to_double(d.poll as i32)),
                    A::I(d.precision as i32),
                    A::D(util::log2_to_double(d.precision as i32)),
                    A::D(fl(d.root_delay)),
                    A::D(fl(d.root_dispersion)),
                    A::U(nl(d.ref_id)),
                    A::S(&ref_str),
                    A::T(&ref_time),
                    A::D(fl(d.offset)),
                    A::D(fl(d.peer_delay)),
                    A::D(fl(d.peer_dispersion)),
                    A::D(fl(d.response_time)),
                    A::D(fl(d.jitter_asymmetry)),
                    A::U(flags >> 7),
                    A::U(flags >> 4),
                    A::U(flags),
                    A::I((flags & RPY_NTP_FLAG_INTERLEAVED as u32) as i32),
                    A::I((flags & RPY_NTP_FLAG_AUTHENTICATED as u32) as i32),
                    A::I(d.tx_tss_char as i32),
                    A::I(d.rx_tss_char as i32),
                    A::U(nl(d.total_tx_count)),
                    A::U(nl(d.total_rx_count)),
                    A::U(nl(d.total_valid_count)),
                    A::U(nl(d.total_good_count)),
                    A::U(nl(d.total_kernel_tx_ts)),
                    A::U(nl(d.total_kernel_rx_ts)),
                    A::U(nl(d.total_hw_tx_ts)),
                    A::U(nl(d.total_hw_rx_ts)),
                    A::I(REPORT_END),
                ],
            );
        }
        true
    }

    /// `process_cmd_selectdata()`.
    fn process_cmd_selectdata(&mut self, line: &[u8]) -> bool {
        let (mut request, mut reply) = (CmdRequest::zeroed(), CmdReply::zeroed());
        let (all, verbose) = self.parse_sources_options(line);
        let Some(n_sources) = self.n_sources(&mut request, &mut reply) else {
            return false;
        };
        let w = self.wide;

        if verbose {
            let sp = pad(b"", w);
            pr(b"  . State: N - noselect, s - unsynchronised, M - missing samples, r - stratum\n");
            pr(b" /         d/D - large distance, ~ - jittery, w/W - waits for others,\n");
            pr(b"|          S - stale, O - orphan, T - not trusted, P - not preferred,\n");
            pr(b"|          U - waits for update, x - falseticker, + - combined, * - best.\n");
            pr(&msg!("|", sp, "   Effective options   ---------.  (N - noselect, P - prefer\n"));
            pr(&msg!("|", sp, "   Configured options  ----.     \\  T - trust, R - require)\n"));
            pr(&msg!("|", sp, "   Auth. enabled (Y/N) -.   \\     \\     Offset interval --.\n"));
            pr(&msg!("|", sp, "                        |    |     |                       |\n"));
        }

        if w != 0 {
            self.print_header(b"S Name/IP Address                      Auth COpts EOpts Last Score     Interval  Leap");
        } else {
            self.print_header(b"S Name/IP Address        Auth COpts EOpts Last Score     Interval  Leap");
        }

        for i in 0..n_sources {
            request.command = hs(REQ_SELECT_DATA);
            request.set(&ReqSourceData { index: hlu(i) as i32, eor: 0 });
            if !self.request_reply(&mut request, &mut reply, RPY_SELECT_DATA, false) {
                return false;
            }
            let d: RpySelectData = reply.get();

            let ip = ip_n2h(&d.ip_addr);
            if !all && ip.family == IPADDR_ID {
                continue;
            }

            let name = self.format_name(256, (25 + w) as usize, ip.family == IPADDR_UNSPEC, nl(d.ref_id), true, &ip);

            let conf = ns(d.conf_options);
            let eff = ns(d.eff_options);
            let o = |opts: u16, bit: u16, ch: u8| A::I(if opts & bit != 0 { ch } else { b'-' } as i32);

            self.print_report(
                b"%c %*s %c %c%c%c%c%c %c%c%c%c%c %I %5.1f %+S %+S  %1L\n",
                &[
                    A::I(d.state_char as i32),
                    A::I(-25 - w),
                    A::S(&name),
                    A::I(if d.authentication != 0 { b'Y' } else { b'N' } as i32),
                    o(conf, RPY_SD_OPTION_NOSELECT, b'N'),
                    o(conf, RPY_SD_OPTION_PREFER, b'P'),
                    o(conf, RPY_SD_OPTION_TRUST, b'T'),
                    o(conf, RPY_SD_OPTION_REQUIRE, b'R'),
                    A::I(b'-' as i32),
                    o(eff, RPY_SD_OPTION_NOSELECT, b'N'),
                    o(eff, RPY_SD_OPTION_PREFER, b'P'),
                    o(eff, RPY_SD_OPTION_TRUST, b'T'),
                    o(eff, RPY_SD_OPTION_REQUIRE, b'R'),
                    A::I(b'-' as i32),
                    A::U(nl(d.last_sample_ago)),
                    A::D(fl(d.score)),
                    A::D(fl(d.lo_limit)),
                    A::D(fl(d.hi_limit)),
                    A::I(d.leap as i32),
                    A::I(REPORT_END),
                ],
            );
        }
        true
    }

    /// `process_cmd_serverstats()`.
    fn process_cmd_serverstats(&mut self) -> bool {
        let (mut request, mut reply) = (CmdRequest::zeroed(), CmdReply::zeroed());
        request.command = hs(REQ_SERVER_STATS);
        if !self.request_reply(&mut request, &mut reply, RPY_SERVER_STATS4, false) {
            return false;
        }
        let d: RpyServerStats = reply.get();
        let q = |i| A::Q(util::integer64_network_to_host(i));

        self.print_report(
            b"NTP packets received       : %Q\n\
              NTP packets dropped        : %Q\n\
              Command packets received   : %Q\n\
              Command packets dropped    : %Q\n\
              Client log records dropped : %Q\n\
              NTS-KE connections accepted: %Q\n\
              NTS-KE connections dropped : %Q\n\
              Authenticated NTP packets  : %Q\n\
              Interleaved NTP packets    : %Q\n\
              NTP timestamps held        : %Q\n\
              NTP timestamp span         : %Q\n\
              NTP daemon RX timestamps   : %Q\n\
              NTP daemon TX timestamps   : %Q\n\
              NTP kernel RX timestamps   : %Q\n\
              NTP kernel TX timestamps   : %Q\n\
              NTP hardware RX timestamps : %Q\n\
              NTP hardware TX timestamps : %Q\n",
            &[
                q(d.ntp_hits),
                q(d.ntp_drops),
                q(d.cmd_hits),
                q(d.cmd_drops),
                q(d.log_drops),
                q(d.nke_hits),
                q(d.nke_drops),
                q(d.ntp_auth_hits),
                q(d.ntp_interleaved_hits),
                q(d.ntp_timestamps),
                q(d.ntp_span_seconds),
                q(d.ntp_daemon_rx_timestamps),
                q(d.ntp_daemon_tx_timestamps),
                q(d.ntp_kernel_rx_timestamps),
                q(d.ntp_kernel_tx_timestamps),
                q(d.ntp_hw_rx_timestamps),
                q(d.ntp_hw_tx_timestamps),
                A::I(REPORT_END),
            ],
        );
        true
    }

    /// `process_cmd_smoothing()`.
    fn process_cmd_smoothing(&mut self) -> bool {
        let (mut request, mut reply) = (CmdRequest::zeroed(), CmdReply::zeroed());
        request.command = hs(REQ_SMOOTHING);
        if !self.request_reply(&mut request, &mut reply, RPY_SMOOTHING, false) {
            return false;
        }
        let d: RpySmoothing = reply.get();
        let flags = nl(d.flags);

        self.print_report(
            b"Active         : %B %s\n\
              Offset         : %+.9f seconds\n\
              Frequency      : %+.6f ppm\n\
              Wander         : %+.6f ppm per second\n\
              Last update    : %.1f seconds ago\n\
              Remaining time : %.1f seconds\n",
            &[
                A::I((flags & RPY_SMT_FLAG_ACTIVE != 0) as i32),
                A::S(if flags & RPY_SMT_FLAG_LEAPONLY != 0 { b"(leap second only)" } else { b"" }),
                A::D(fl(d.offset)),
                A::D(fl(d.freq_ppm)),
                A::D(fl(d.wander_ppm)),
                A::D(fl(d.last_update_ago)),
                A::D(fl(d.remaining_time)),
                A::I(REPORT_END),
            ],
        );
        true
    }

    /// `process_cmd_smoothtime()`.
    fn process_cmd_smoothtime(msg: &mut CmdRequest, line: &[u8]) -> bool {
        let option = match line {
            b"reset" => REQ_SMOOTHTIME_RESET,
            b"activate" => REQ_SMOOTHTIME_ACTIVATE,
            _ => {
                log!(Err, "Invalid syntax for smoothtime command");
                return false;
            }
        };
        msg.set(&ReqSmoothTime { option: hl(option), eor: 0 });
        msg.command = hs(REQ_SMOOTHTIME);
        true
    }

    /// `process_cmd_rtcreport()`.
    fn process_cmd_rtcreport(&mut self) -> bool {
        let (mut request, mut reply) = (CmdRequest::zeroed(), CmdReply::zeroed());
        request.command = hs(REQ_RTCREPORT);
        if !self.request_reply(&mut request, &mut reply, RPY_RTC, false) {
            return false;
        }
        let d: RpyRtc = reply.get();
        let ref_time = util::timespec_network_to_host(&d.ref_time);

        self.print_report(
            b"RTC ref time (UTC) : %T\n\
              Number of samples  : %u\n\
              Number of runs     : %u\n\
              Sample span period : %I\n\
              RTC is fast by     : %12.6f seconds\n\
              RTC gains time at  : %9.3f ppm\n",
            &[
                A::T(&ref_time),
                A::U(ns(d.n_samples) as u32),
                A::U(ns(d.n_runs) as u32),
                A::U(nl(d.span_seconds)),
                A::D(fl(d.rtc_seconds_fast)),
                A::D(fl(d.rtc_gain_rate_ppm)),
                A::I(REPORT_END),
            ],
        );
        true
    }

    /// `process_cmd_clients()`.
    fn process_cmd_clients(&mut self, mut line: &[u8]) -> bool {
        let (mut request, mut reply) = (CmdRequest::zeroed(), CmdReply::zeroed());
        let mut next_index: u32 = 0;
        let mut min_hits: u32 = 0;
        let mut reset: u32 = 0;
        let mut nke = false;

        while !line.is_empty() {
            let (opt, rest) = cmdparse::split_word(line);
            line = rest;
            if opt == b"-k" {
                nke = true;
            } else if opt == b"-p" {
                let (arg, rest) = cmdparse::split_word(line);
                line = rest;
                match sys::scan_u32_n(arg) {
                    Some((v, _)) => min_hits = v,
                    None => {
                        log!(Err, "Invalid syntax for clients command");
                        return false;
                    }
                }
            } else if opt == b"-r" {
                reset = 1;
            }
        }

        let header = msg!(
            "Hostname ",
            pad(b"", 20 + self.wide),
            " NTP   Drop Int IntL Last  ",
            pad(if nke { b"NTS-KE" } else { b"Cmd" }, 6),
            "   Drop Int  Last"
        );
        self.print_header(&cut(&header, 94));

        loop {
            request.command = hs(REQ_CLIENT_ACCESSES_BY_INDEX3);
            request.set(&ReqClientAccessesByIndex {
                first_index: hlu(next_index),
                n_clients: hlu(MAX_CLIENT_ACCESSES as u32),
                min_hits: hlu(min_hits),
                reset: hlu(reset),
                eor: 0,
            });
            if !self.request_reply(&mut request, &mut reply, RPY_CLIENT_ACCESSES_BY_INDEX3, false) {
                return false;
            }
            let d: RpyClientAccessesByIndex = reply.get();

            let n_clients = nl(d.n_clients);
            let n_indices = nl(d.n_indices);

            for client in d.clients.iter().take((n_clients as usize).min(MAX_CLIENT_ACCESSES)) {
                let ip = ip_n2h(&client.ip);

                // UNSPEC means the record could not be found in the daemon's tables.
                // We shouldn't ever generate this case, but ignore it if we do.
                if ip.family == IPADDR_UNSPEC {
                    continue;
                }

                let name = self.format_name(50, (25 + self.wide) as usize, false, 0, false, &ip);

                self.print_report(
                    b"%*s  %6U  %5U  %C  %C  %I  %6U  %5U  %C  %I\n",
                    &[
                        A::I(-25 - self.wide),
                        A::S(&name),
                        A::U(nl(client.ntp_hits)),
                        A::U(nl(client.ntp_drops)),
                        A::I(client.ntp_interval as i32),
                        A::I(client.ntp_timeout_interval as i32),
                        A::U(nl(client.last_ntp_hit_ago)),
                        A::U(nl(if nke { client.nke_hits } else { client.cmd_hits })),
                        A::U(nl(if nke { client.nke_drops } else { client.cmd_drops })),
                        A::I(if nke { client.nke_interval } else { client.cmd_interval } as i32),
                        A::U(nl(if nke { client.last_nke_hit_ago } else { client.last_cmd_hit_ago })),
                        A::I(REPORT_END),
                    ],
                );
            }

            // Set the next index to probe based on what the server tells us
            next_index = nl(d.next_index);

            if next_index >= n_indices || n_clients < MAX_CLIENT_ACCESSES as u32 {
                break;
            }
        }
        true
    }

    /// `process_cmd_manual_list()`.
    fn process_cmd_manual_list(&mut self) -> bool {
        let (mut request, mut reply) = (CmdRequest::zeroed(), CmdReply::zeroed());
        request.command = hs(REQ_MANUAL_LIST);
        if !self.request_reply(&mut request, &mut reply, RPY_MANUAL_LIST2, false) {
            return false;
        }
        let d: RpyManualList = reply.get();

        let n_samples = nl(d.n_samples);
        self.print_info_field(&msg!("210 n_samples = ", n_samples, "\n"));

        self.print_header(b"#    Date     Time(UTC)    Slewed   Original   Residual");

        for (i, sample) in d.samples.iter().take((n_samples as usize).min(MAX_MANUAL_LIST_SAMPLES)).enumerate() {
            let when = util::timespec_network_to_host(&sample.when);
            let date = util::time_to_log_form(when.tv_sec);
            self.print_report(
                b"%2d %s %10.2f %10.2f %10.2f\n",
                &[
                    A::I(i as i32),
                    A::S(&date),
                    A::D(fl(sample.slewed_offset)),
                    A::D(fl(sample.orig_offset)),
                    A::D(fl(sample.residual)),
                    A::I(REPORT_END),
                ],
            );
        }
        true
    }

    /// `process_cmd_manual_delete()`.
    fn process_cmd_manual_delete(msg: &mut CmdRequest, line: &[u8]) -> bool {
        let Some((index, _)) = sys::scan_int_n(line) else {
            log!(Err, "Bad syntax for manual delete command");
            return false;
        };
        msg.command = hs(REQ_MANUAL_DELETE);
        msg.set(&ReqManualDelete { index: hl(index), eor: 0 });
        true
    }

    /// `process_cmd_settime()`.
    fn process_cmd_settime(&mut self, line: &[u8]) -> bool {
        // SAFETY: time() with a null pointer.
        let now = unsafe { libc::time(std::ptr::null_mut()) };
        let new_time = getdate::get_date(line, Some(now));

        if new_time == -1 {
            pr(b"510 - Could not parse date string\n");
        } else {
            let (mut request, mut reply) = (CmdRequest::zeroed(), CmdReply::zeroed());
            let ts = Timespec { tv_sec: new_time, tv_nsec: 0 };
            request.set(&ReqSettime { ts: util::timespec_host_to_network(&ts), eor: 0 });
            request.command = hs(REQ_SETTIME);
            if self.request_reply(&mut request, &mut reply, RPY_MANUAL_TIMESTAMP2, true) {
                let d: RpyManualTimestamp = reply.get();
                pr(&msg!(
                    "Clock was ",
                    ff(c"%.2f", fl(d.offset)),
                    " seconds fast.  Frequency change = ",
                    ff(c"%.2f", fl(d.dfreq_ppm)),
                    "ppm, new frequency = ",
                    ff(c"%.2f", fl(d.new_afreq_ppm)),
                    "ppm\n"
                ));
                return true;
            }
        }
        false
    }

    /// `process_cmd_makestep()`.
    fn process_cmd_makestep(msg: &mut CmdRequest, line: &[u8]) -> bool {
        if !line.is_empty() {
            let r = sys::scan_double_int(line, 0.0, 0);
            if r.count != 2 {
                log!(Err, "Bad syntax for makestep command");
                return false;
            }
            let (threshold, limit) = r.values;
            msg.command = hs(REQ_MODIFY_MAKESTEP);
            msg.set(&ReqModifyMakestep { limit: hl(limit), threshold: hf(threshold), eor: 0 });
        } else {
            msg.command = hs(REQ_MAKESTEP);
        }
        true
    }

    /// `process_cmd_activity()`.
    fn process_cmd_activity(&mut self) -> bool {
        let (mut request, mut reply) = (CmdRequest::zeroed(), CmdReply::zeroed());
        request.command = hs(REQ_ACTIVITY);
        if !self.request_reply(&mut request, &mut reply, RPY_ACTIVITY, false) {
            return false;
        }
        let d: RpyActivity = reply.get();
        self.print_info_field(b"200 OK\n");
        self.print_report(
            b"%U sources online\n\
              %U sources offline\n\
              %U sources doing burst (return to online)\n\
              %U sources doing burst (return to offline)\n\
              %U sources with unknown address\n",
            &[
                A::U(nl(d.online as u32)),
                A::U(nl(d.offline as u32)),
                A::U(nl(d.burst_online as u32)),
                A::U(nl(d.burst_offline as u32)),
                A::U(nl(d.unresolved as u32)),
                A::I(REPORT_END),
            ],
        );
        true
    }

    /// `process_cmd_offset()`.
    fn process_cmd_offset(msg: &mut CmdRequest, line: &[u8]) -> bool {
        let (src, line) = cmdparse::split_word(line);
        let parsed = Self::parse_source_address_or_refid(src);
        let offset = sys::scan_double_n(line);
        let (Some((ip, ref_id)), Some((offset, _))) = (parsed, offset) else {
            log!(Err, "Invalid syntax for offset command");
            return false;
        };
        msg.set(&ReqModifyOffset { address: ip_h2n(&ip), ref_id: hlu(ref_id), new_offset: hf(offset), eor: 0 });
        msg.command = hs(REQ_MODIFY_OFFSET);
        true
    }

    /// `process_cmd_reselectdist()`.
    fn process_cmd_reselectdist(msg: &mut CmdRequest, line: &[u8]) -> bool {
        msg.command = hs(REQ_RESELECTDISTANCE);
        match sys::scan_double_n(line) {
            Some((dist, _)) => {
                msg.set(&ReqReselectDistance { distance: hf(dist), eor: 0 });
                true
            }
            None => false,
        }
    }

    /// `process_cmd_reload()` and `process_cmd_reset()`.
    fn process_cmd_sources_word(msg: &mut CmdRequest, line: &[u8], command: u16, what: &str) -> bool {
        if line == b"sources" {
            msg.command = hs(command);
            true
        } else {
            log!(Err, "Invalid syntax for ", what, " command");
            false
        }
    }

    /// `process_cmd_selectopts()`.
    fn process_cmd_selectopts(msg: &mut CmdRequest, line: &[u8]) -> bool {
        let (src, mut line) = cmdparse::split_word(line);
        let Some((ip, ref_id)) = Self::parse_source_address_or_refid(src) else {
            log!(Err, "Invalid syntax for selectopts command");
            return false;
        };

        let (mut mask, mut options) = (0, 0);
        while !line.is_empty() {
            let (opt, rest) = cmdparse::split_word(line);
            line = rest;
            let option = if opt.first() == Some(&b'+') || opt.first() == Some(&b'-') {
                cmdparse::get_select_option(&opt[1..])
            } else {
                0
            };
            if option == 0 {
                log!(Err, "Invalid syntax for selectopts command");
                return false;
            }
            mask |= option;
            if opt[0] == b'+' {
                options |= option;
            }
        }

        msg.set(&ReqModifySelectOpts {
            address: ip_h2n(&ip),
            ref_id: hlu(ref_id),
            mask: hlu(mask as u32),
            options: hlu(Self::convert_addsrc_sel_options(options)),
            eor: 0,
        });
        msg.command = hs(REQ_MODIFY_SELECTOPTS);
        true
    }

    /// `process_cmd_waitsync()`.
    fn process_cmd_waitsync(&mut self, line: &[u8]) -> bool {
        let (mut request, mut reply) = (CmdRequest::zeroed(), CmdReply::zeroed());
        let (max_tries, max_correction, max_skew_ppm, mut interval) =
            sys::scan_int_double3(line, (0, 0.0, 0.0, 10.0)).values;
        let mut ret = false;

        // Don't allow shorter interval than 0.1 seconds
        if interval < 0.1 {
            interval = 0.1;
        }

        request.command = hs(REQ_TRACKING);

        let mut i = 1;
        loop {
            if self.request_reply(&mut request, &mut reply, RPY_TRACKING, false) {
                let d: RpyTracking = reply.get();
                let ref_id = nl(d.ref_id);
                let ip = ip_n2h(&d.ip_addr);

                let correction = fl(d.current_correction).abs();
                let skew_ppm = fl(d.skew_ppm);

                self.print_report(
                    b"try: %d, refid: %R, correction: %.9f, skew: %.3f\n",
                    &[A::I(i), A::U(ref_id), A::D(correction), A::D(skew_ppm), A::I(REPORT_END)],
                );

                if (ip.family != IPADDR_UNSPEC || (ref_id != 0 && ref_id != 0x7f7f0101))
                    && (max_correction == 0.0 || correction <= max_correction)
                    && (max_skew_ppm == 0.0 || skew_ppm <= max_skew_ppm)
                {
                    ret = true;
                }
            }

            if !ret && (max_tries == 0 || i < max_tries) && !quit() {
                let t = util::double_to_timeval(interval);
                let mut tv = libc::timeval { tv_sec: t.tv_sec, tv_usec: t.tv_usec };
                // SAFETY: select() as a sleep, with a valid timeval.
                let r = unsafe {
                    libc::select(0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut tv)
                };
                if r != 0 {
                    break;
                }
            } else {
                break;
            }
            i += 1;
        }
        ret
    }

    /// `process_cmd_dns()`.
    fn process_cmd_dns(&mut self, line: &[u8]) -> bool {
        match line {
            b"-46" => nameserv::set_address_family(IPADDR_UNSPEC),
            b"-4" => nameserv::set_address_family(IPADDR_INET4),
            b"-6" => nameserv::set_address_family(IPADDR_INET6),
            b"-n" => self.no_dns = true,
            b"+n" => self.no_dns = false,
            _ => {
                log!(Err, "Unrecognized dns command");
                return false;
            }
        }
        true
    }

    /// `process_cmd_timeout()`.
    fn process_cmd_timeout(&mut self, line: &[u8]) -> bool {
        let timeout = sys::atoi(line);
        if timeout < 100 {
            log!(Err, "Timeout ", timeout, " is too short");
            return false;
        }
        self.initial_timeout = timeout;
        true
    }

    /// `process_cmd_retries()`.
    fn process_cmd_retries(&mut self, line: &[u8]) -> bool {
        let retries = sys::atoi(line);
        if !(0..=30).contains(&retries) {
            log!(Err, "Invalid maximum number of retries");
            return false;
        }
        self.max_retries = retries;
        true
    }

    /// `process_cmd_keygen()`.
    fn process_cmd_keygen(line: &[u8]) -> bool {
        let (words, args) = util::split_string(line, 3);
        let mut id: u32 = 1;
        let mut bits: u32 = 160;
        let type_: Vec<u8> = if args >= 2 { words[1].clone() } else { b"SHA1".to_vec() };

        let mut bad = args > 3;
        if !bad && args >= 1 {
            match sys::scan_u32_n(&words[0]) {
                Some((v, _)) => id = v,
                None => bad = true,
            }
        }
        if !bad && args >= 3 {
            match sys::scan_u32_n(&words[2]) {
                Some((v, _)) => bits = v,
                None => bad = true,
            }
        }
        if bad {
            log!(Err, "Invalid syntax for keygen command");
            return false;
        }

        let cmac_length = chrony::cmac::get_key_length(util::cmac_name_to_algorithm(&type_)) as u32;
        let mut length = if chrony::hash::get_hash_id(util::hash_name_to_algorithm(&type_)) >= 0 {
            bits.wrapping_add(7) / 8
        } else if cmac_length > 0 {
            cmac_length
        } else {
            log!(Err, "Unknown hash function or cipher ", type_);
            return false;
        };

        length = length.clamp(10, 512);

        let mut key = vec![0u8; length as usize];
        util::get_random_bytes_urandom(&mut key);

        let mut out = msg!(id, " ", type_, " HEX:");
        for b in &key {
            out.extend(format!("{b:02X}").into_bytes());
        }
        out.push(b'\n');
        pr(&out);
        true
    }

    /// `process_line()`.
    fn process_line(&mut self, line: &[u8]) -> bool {
        let mut ret = false;
        let mut do_normal_submit = true;
        let mut tx = CmdRequest::zeroed();
        let mut rx = CmdReply::zeroed();

        let line = cmdparse::normalize_line(line);
        let line = cstr(&line);
        if line.is_empty() {
            File::stderr().flush();
            File::stdout().flush();
            return true;
        }

        let (command, line) = cmdparse::split_word(line);

        match command {
            b"accheck" => do_normal_submit = Self::process_cmd_accheck(&mut tx, line, REQ_ACCHECK),
            b"activity" => {
                do_normal_submit = false;
                ret = self.process_cmd_activity();
            }
            b"add" => do_normal_submit = Self::process_cmd_add_source(&mut tx, line),
            b"allow" => do_normal_submit = Self::process_cmd_allowdeny(&mut tx, line, REQ_ALLOW, REQ_ALLOWALL),
            b"authdata" => {
                do_normal_submit = false;
                ret = self.process_cmd_authdata(line);
            }
            b"burst" => do_normal_submit = Self::process_cmd_burst(&mut tx, line),
            b"clients" => {
                ret = self.process_cmd_clients(line);
                do_normal_submit = false;
            }
            b"cmdaccheck" => do_normal_submit = Self::process_cmd_accheck(&mut tx, line, REQ_CMDACCHECK),
            b"cmdallow" => do_normal_submit = Self::process_cmd_allowdeny(&mut tx, line, REQ_CMDALLOW, REQ_CMDALLOWALL),
            b"cmddeny" => do_normal_submit = Self::process_cmd_allowdeny(&mut tx, line, REQ_CMDDENY, REQ_CMDDENYALL),
            b"cyclelogs" => tx.command = hs(REQ_CYCLELOGS),
            b"delete" => do_normal_submit = Self::process_cmd_delete(&mut tx, line),
            b"deny" => do_normal_submit = Self::process_cmd_allowdeny(&mut tx, line, REQ_DENY, REQ_DENYALL),
            b"dfreq" => do_normal_submit = Self::process_cmd_dfreq(&mut tx, line, REQ_DFREQ),
            b"dns" => {
                ret = self.process_cmd_dns(line);
                do_normal_submit = false;
            }
            b"doffset" => do_normal_submit = Self::process_cmd_dfreq(&mut tx, line, REQ_DOFFSET2),
            b"dump" => Self::process_cmd_dump(&mut tx),
            b"exit" | b"quit" => {
                do_normal_submit = false;
                QUIT.store(true, Ordering::Relaxed);
                ret = true;
            }
            b"help" => {
                do_normal_submit = false;
                Self::give_help();
                ret = true;
            }
            b"keygen" => {
                ret = Self::process_cmd_keygen(line);
                do_normal_submit = false;
            }
            b"local" => do_normal_submit = Self::process_cmd_local(&mut tx, line),
            b"makestep" => do_normal_submit = Self::process_cmd_makestep(&mut tx, line),
            b"manual" => {
                if line.starts_with(b"list") {
                    do_normal_submit = false;
                    ret = self.process_cmd_manual_list();
                } else if line.starts_with(b"delete") {
                    do_normal_submit = Self::process_cmd_manual_delete(&mut tx, cmdparse::split_word(line).1);
                } else {
                    do_normal_submit = Self::process_cmd_manual(&mut tx, line);
                }
            }
            b"maxdelay" => do_normal_submit = Self::process_cmd_address_double(&mut tx, line, REQ_MODIFY_MAXDELAY),
            b"maxdelaydevratio" => {
                do_normal_submit = Self::process_cmd_address_double(&mut tx, line, REQ_MODIFY_MAXDELAYDEVRATIO)
            }
            b"maxdelayratio" => {
                do_normal_submit = Self::process_cmd_address_double(&mut tx, line, REQ_MODIFY_MAXDELAYRATIO)
            }
            b"maxpoll" => do_normal_submit = Self::process_cmd_address_int(&mut tx, line, REQ_MODIFY_MAXPOLL),
            b"maxupdateskew" => do_normal_submit = Self::process_cmd_maxupdateskew(&mut tx, line),
            b"minpoll" => do_normal_submit = Self::process_cmd_address_int(&mut tx, line, REQ_MODIFY_MINPOLL),
            b"minstratum" => do_normal_submit = Self::process_cmd_address_int(&mut tx, line, REQ_MODIFY_MINSTRATUM),
            b"ntpdata" => {
                do_normal_submit = false;
                ret = self.process_cmd_ntpdata(line);
            }
            b"offline" => do_normal_submit = Self::process_cmd_onoff(&mut tx, line, REQ_OFFLINE),
            b"offset" => do_normal_submit = Self::process_cmd_offset(&mut tx, line),
            b"online" => do_normal_submit = Self::process_cmd_onoff(&mut tx, line, REQ_ONLINE),
            b"onoffline" => tx.command = hs(REQ_ONOFFLINE),
            b"polltarget" => do_normal_submit = Self::process_cmd_address_int(&mut tx, line, REQ_MODIFY_POLLTARGET),
            b"refresh" => tx.command = hs(REQ_REFRESH),
            b"rekey" => tx.command = hs(REQ_REKEY),
            b"reload" => do_normal_submit = Self::process_cmd_sources_word(&mut tx, line, REQ_RELOAD_SOURCES, "reload"),
            b"reselect" => tx.command = hs(REQ_RESELECT),
            b"reselectdist" => do_normal_submit = Self::process_cmd_reselectdist(&mut tx, line),
            b"reset" => do_normal_submit = Self::process_cmd_sources_word(&mut tx, line, REQ_RESET_SOURCES, "reset"),
            b"retries" => {
                ret = self.process_cmd_retries(line);
                do_normal_submit = false;
            }
            b"rtcdata" => {
                do_normal_submit = false;
                ret = self.process_cmd_rtcreport();
            }
            b"selectdata" => {
                do_normal_submit = false;
                ret = self.process_cmd_selectdata(line);
            }
            b"selectopts" => do_normal_submit = Self::process_cmd_selectopts(&mut tx, line),
            b"serverstats" => {
                do_normal_submit = false;
                ret = self.process_cmd_serverstats();
            }
            b"settime" => {
                do_normal_submit = false;
                ret = self.process_cmd_settime(line);
            }
            b"shutdown" => tx.command = hs(REQ_SHUTDOWN),
            b"smoothing" => {
                do_normal_submit = false;
                ret = self.process_cmd_smoothing();
            }
            b"smoothtime" => do_normal_submit = Self::process_cmd_smoothtime(&mut tx, line),
            b"sourcename" => {
                do_normal_submit = false;
                ret = self.process_cmd_sourcename(line);
            }
            b"sources" => {
                do_normal_submit = false;
                ret = self.process_cmd_sources(line);
            }
            b"sourcestats" => {
                do_normal_submit = false;
                ret = self.process_cmd_sourcestats(line);
            }
            b"timeout" => {
                ret = self.process_cmd_timeout(line);
                do_normal_submit = false;
            }
            b"tracking" => {
                ret = self.process_cmd_tracking();
                do_normal_submit = false;
            }
            b"trimrtc" => tx.command = hs(REQ_TRIMRTC),
            b"waitsync" => {
                ret = self.process_cmd_waitsync(line);
                do_normal_submit = false;
            }
            b"writertc" => tx.command = hs(REQ_WRITERTC),
            b"authhash" | b"password" => {
                // Warn, but don't return error to not break scripts
                log!(Warn, "Authentication is no longer supported");
                do_normal_submit = false;
                ret = true;
            }
            _ => {
                log!(Err, "Unrecognized command");
                do_normal_submit = false;
            }
        }

        if do_normal_submit {
            ret = self.request_reply(&mut tx, &mut rx, RPY_NULL, true);
        }

        if self.end_dot {
            pr(b".\n");
        }

        File::stderr().flush();

        if File::stdout().flush_failed() {
            log!(Err, "Could not write to stdout");

            // Return error for commands that print data
            if !do_normal_submit {
                return false;
            }
        }

        ret
    }

    /// `process_args()`.
    fn process_args(&mut self, args: &[Vec<u8>], multi: bool) -> bool {
        const MAX_LINE_LENGTH: usize = 2048;
        let mut line: Vec<u8> = Vec::new();
        let mut ret = false;

        for (i, arg) in args.iter().enumerate() {
            line.extend_from_slice(arg);
            line.push(b' ');
            if line.len() >= MAX_LINE_LENGTH {
                log!(Err, "Command too long");
                return false;
            }

            if !multi && i + 1 < args.len() {
                continue;
            }

            ret = self.process_line(&line);
            if !ret || quit() {
                break;
            }

            line.clear();
        }
        ret
    }
}

/// `display_gpl()`.
fn display_gpl() {
    pr(&msg!(
        "chrony version ",
        CHRONY_VERSION,
        "\n\
         Copyright (C) 1997-2003, 2007, 2009-2026 Richard P. Curnow and others\n\
         chrony comes with ABSOLUTELY NO WARRANTY.  This is free software, and\n\
         you are welcome to redistribute it under certain conditions.  See the\n\
         GNU General Public License version 2 for details.\n\n"
    ));
}

/// `print_help()`.
fn print_help(progname: &[u8]) {
    pr(&msg!(
        "Usage: ",
        progname,
        " [OPTION]... [COMMAND]...\n\n\
         Options:\n  \
         -4\t\tUse IPv4 addresses only\n  \
         -6\t\tUse IPv6 addresses only\n  \
         -n\t\tDon't resolve hostnames\n  \
         -N\t\tPrint original source names\n  \
         -c\t\tEnable CSV format\n  \
         -e\t\tEnd responses with dot\n  \
         -m\t\tAccept multiple commands\n  \
         -h HOST\tSpecify server (",
        DEFAULT_HOSTNAMES,
        ")\n  \
         -p PORT\tSpecify UDP port (",
        DEFAULT_CANDM_PORT,
        ")\n  \
         -u USER\tSpecify user (",
        DEFAULT_CHRONYC_USER,
        ")\n  \
         -w\t\tEnable wide output\n  \
         -v, --version\tPrint version and exit\n      \
         --help\tPrint usage and exit\n"
    ));
}

/// `print_version()`.
fn print_version() {
    pr(&msg!("chronyc (chrony) version ", CHRONY_VERSION, " (", CHRONYC_FEATURES, ")\n"));
}

fn main(args: sys::Args) -> c_int {
    chrony::logging::use_client_log();

    let argc = args.len();
    let progname = args.get(0);
    let mut hostnames: Option<Vec<u8>> = None;
    let mut user = DEFAULT_CHRONYC_USER.to_vec();
    let mut multi = false;
    let mut family = IPADDR_UNSPEC;
    let mut port = DEFAULT_CANDM_PORT;

    let mut c = Client {
        server_addresses: Vec::new(),
        address_index: 0,
        sock_fd: -1,
        sock_dir1: Vec::new(),
        sock_dir2: Vec::new(),
        on_terminal: false,
        no_dns: false,
        source_names: false,
        csv_mode: false,
        end_dot: false,
        wide: 0,
        max_retries: 2,
        initial_timeout: 1000,
        proto_version: PROTO_VERSION_NUMBER,
    };

    // Parse long command-line options
    for i in 1..argc {
        let a = args.get(i);
        if a == b"--help" {
            print_help(&progname);
            return 0;
        } else if a == b"--version" {
            print_version();
            return 0;
        }
    }

    sys::set_optind(1);

    // Parse short command-line options
    loop {
        let opt = args.getopt(c"+46acdef:h:mnNp:u:vw");
        if opt == -1 {
            break;
        }
        match opt as u8 {
            b'4' | b'6' => family = if opt as u8 == b'4' { IPADDR_INET4 } else { IPADDR_INET6 },
            // For compatibility only
            b'a' | b'f' => {}
            b'c' => c.csv_mode = true,
            b'd' => {}
            b'e' => c.end_dot = true,
            b'h' => hostnames = Some(sys::get_optarg()),
            b'm' => multi = true,
            b'n' => c.no_dns = true,
            b'N' => c.source_names = true,
            b'p' => port = sys::atoi(&sys::get_optarg()),
            b'u' => user = sys::get_optarg(),
            b'v' => {
                print_version();
                return 0;
            }
            b'w' => c.wide = 14,
            _ => {
                print_help(&progname);
                return 1;
            }
        }
    }

    // Drop root privileges if configured to do so
    // SAFETY: geteuid() takes nothing.
    if user != b"root" && unsafe { libc::geteuid() } == 0 {
        let cu = sys::cstring(&user);
        // SAFETY: cu is a C string; the result is glibc's static passwd or null.
        let pw = unsafe { libc::getpwnam(cu.as_ptr()) };
        if pw.is_null() {
            log_fatal!("Could not get user/group ID of ", user);
        }
        // SAFETY: not null.
        let (uid, gid) = unsafe { ((*pw).pw_uid, (*pw).pw_gid) };
        util::drop_root(uid, gid);
    }

    // SAFETY: isatty() takes descriptors.
    if unsafe { libc::isatty(0) != 0 && libc::isatty(1) != 0 && libc::isatty(2) != 0 } {
        c.on_terminal = true;
    }

    let optind = sys::get_optind() as usize;

    if c.on_terminal && optind == argc {
        display_gpl();
    }

    nameserv::set_address_family(family);

    let hostnames = hostnames.unwrap_or_else(|| DEFAULT_HOSTNAMES.to_vec());

    util::set_quit_signals_handler(signal_handler, false);

    socket::initialise(IPADDR_UNSPEC);

    c.server_addresses = Client::get_addresses(&hostnames, port);

    if !c.open_io() {
        log_fatal!("Could not open connection to daemon");
    }

    let mut ret = true;
    if optind < argc {
        let rest: Vec<Vec<u8>> = (optind..argc).map(|i| args.get(i)).collect();
        ret = c.process_args(&rest, multi);
    } else {
        loop {
            let line = c.read_line();
            match &line {
                Some(l) if !quit() => ret = c.process_line(l),
                _ => {
                    // supply the final '\n' when user exits via ^D
                    if c.on_terminal {
                        pr(b"\n");
                    }
                }
            }
            if line.is_none() || quit() {
                break;
            }
        }
    }

    c.close_io();

    socket::finalise();

    util::reset_get_random_functions();

    (!ret) as c_int
}
