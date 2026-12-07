//! `sys_linux.c` and `sys_linux_scmp.c`: the Linux clock driver (the tick and
//! frequency of `adjtimex()`, stepping with `ADJ_SETOFFSET`), dropping root with
//! capabilities kept, the seccomp system call filter (`-F`) and the PHC
//! functions.

use crate::sys::linux_ts;
use crate::util::Timespec;
use crate::{cconv, conf, debug_log, log, log_fatal, msg, socket, sys, sys_timex, util};
use libc::{ADJ_FREQUENCY, ADJ_NANO, ADJ_OFFSET_SINGLESHOT, ADJ_SETOFFSET, ADJ_TICK};
use std::cell::RefCell;

/// Frequency scale to convert from ppm to the timex freq.
const FREQ_SCALE: f64 = sys_timex::FREQ_SCALE;

struct State {
    /// The uncompensated system tick value.
    nominal_tick: i32,
    current_delta_tick: i32,
    /// The maximum bias of the tick from the nominal (the kernel allows 10%).
    max_tick_bias: i32,
    /// The kernel's USER_HZ.
    sys_hz: f64,
    /// The assumed rate at which the kernel updates the frequency and tick.
    tick_update_hz: i32,
}

thread_local! {
    static STATE: RefCell<State> = const {
        RefCell::new(State { nominal_tick: 0, current_delta_tick: 0, max_tick_bias: 0, sys_hz: 0.0, tick_update_hz: 0 })
    };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// `apply_step_offset()`: positive means currently fast of true time, i.e. jump
/// backwards.
fn apply_step_offset(offset: f64) -> bool {
    let mut txc = sys::timex_zeroed();
    txc.modes = ADJ_SETOFFSET | ADJ_NANO;
    txc.time.tv_sec = cconv::f64_to_i64(-offset);
    txc.time.tv_usec = cconv::f64_to_i64(1.0e9 * (-offset - txc.time.tv_sec as f64));
    if txc.time.tv_usec < 0 {
        txc.time.tv_sec -= 1;
        txc.time.tv_usec += 1000000000;
    }

    sys_timex::adjust(&mut txc, true) >= 0
}

/// `set_frequency()`: set the kernel's frequency in ppm relative to the nominal
/// (positive if the clock runs fast when uncompensated).
fn set_frequency(freq_ppm: f64) -> f64 {
    let (sys_hz, nominal_tick) = st(|s| (s.sys_hz, s.nominal_tick));
    let required_delta_tick = cconv::f64_to_i32((freq_ppm / sys_hz).round());
    let required_freq = -(freq_ppm - sys_hz * required_delta_tick as f64);
    let required_tick = nominal_tick as i64 - required_delta_tick as i64;

    let mut txc = sys::timex_zeroed();
    txc.modes = ADJ_TICK | ADJ_FREQUENCY;
    txc.freq = cconv::f64_to_i64(required_freq * FREQ_SCALE);
    txc.tick = required_tick;

    sys_timex::adjust(&mut txc, false);

    st(|s| s.current_delta_tick = required_delta_tick);

    sys_hz * required_delta_tick as f64 - txc.freq as f64 / FREQ_SCALE
}

/// `read_frequency()`: the kernel's frequency in ppm.
fn read_frequency() -> f64 {
    let mut txc = sys::timex_zeroed();
    txc.modes = 0;

    sys_timex::adjust(&mut txc, false);

    st(|s| {
        s.current_delta_tick = (s.nominal_tick as i64 - txc.tick) as i32;
        s.sys_hz * s.current_delta_tick as f64 - txc.freq as f64 / FREQ_SCALE
    })
}

/// `guess_hz()`: USER_HZ from the tick the kernel has: 100 or a power of 2, the tick
/// within 10% of 1e6/USER_HZ.
fn guess_hz() -> i32 {
    let mut txc = sys::timex_zeroed();
    txc.modes = 0;
    sys_timex::adjust(&mut txc, false);

    let tick = txc.tick as i32;

    // Pick off the hz=100 case first
    if (9000..=11000).contains(&tick) {
        return 100;
    }

    for i in 4..16 {
        let ihz = 1 << i;
        let tick_nominal = 1.0e6 / ihz as f64;
        let tick_lo = cconv::f64_to_i32(0.5 + tick_nominal * 2.0 / 3.0);
        let tick_hi = cconv::f64_to_i32(0.5 + tick_nominal * 4.0 / 3.0);

        if tick_lo < tick && tick <= tick_hi {
            return ihz;
        }
    }

    log_fatal!("Can't determine hz from tick ", tick);
}

/// `get_hz()`.
fn get_hz() -> i32 {
    let hz = sys::sysconf_clk_tck() as i32;
    if hz < 1 {
        return 0;
    }
    hz
}

/// `kernelvercmp()`.
fn kernelvercmp(major1: i32, minor1: i32, patch1: i32, major2: i32, minor2: i32, patch2: i32) -> i32 {
    if major1 != major2 {
        return major1 - major2;
    }
    if minor1 != minor2 {
        return minor1 - minor2;
    }
    patch1 - patch2
}

/// `get_kernel_version()`.
fn get_kernel_version() -> (i32, i32, i32) {
    let Some(release) = sys::uname_release() else {
        log_fatal!("uname() failed");
    };
    // C leaves major and minor uninitialized when they aren't parsed (and then
    // exits)
    let (n, v) = sys::scan_version(&release, (0, 0, 0));
    if n < 2 {
        log_fatal!("Could not parse kernel version");
    }
    v
}

/// `get_version_specific_details()`.
fn get_version_specific_details() {
    let mut hz = get_hz();
    if hz == 0 {
        hz = guess_hz();
    }

    let nominal_tick = ((1000000i64 + (hz / 2) as i64) / hz as i64) as i32; // As the kernel
    let max_tick_bias = nominal_tick / 10;

    // Modern kernels update the frequency immediately in adjtimex(); assume a
    // maximum delay of 10 microseconds
    let mut tick_update_hz = 100000;

    let (major, minor, patch) = get_kernel_version();
    debug_log!("Linux kernel major=", major, " minor=", minor, " patch=", patch);

    if kernelvercmp(major, minor, patch, 2, 6, 39) < 0 {
        log_fatal!("Kernel version not supported, sorry.");
    }

    if kernelvercmp(major, minor, patch, 4, 19, 0) < 0 {
        // Before 4.19 the frequency is updated only on internal ticks; assume the
        // lowest commonly used constant rate
        tick_update_hz = 100;
    }

    st(|s| {
        s.sys_hz = hz as f64;
        s.nominal_tick = nominal_tick;
        s.max_tick_bias = max_tick_bias;
        s.tick_update_hz = tick_update_hz;
    });

    debug_log!(
        "hz=",
        hz,
        " nominal_tick=",
        nominal_tick,
        " max_tick_bias=",
        max_tick_bias,
        " tick_update_hz=",
        tick_update_hz
    );
}

/// `reset_adjtime_offset()`.
fn reset_adjtime_offset() {
    let mut txc = sys::timex_zeroed();
    txc.modes = ADJ_OFFSET_SINGLESHOT;
    txc.offset = 0;
    sys_timex::adjust(&mut txc, false);
}

/// `report_time_adjust_blockers()`.
fn report_time_adjust_blockers() {
    if sys::cap_bound(sys::CAP_SYS_TIME) >= 0 && sys::cap_bound(sys::CAP_SYS_TIME) != 0 {
        return;
    }
    log!(Warn, "CAP_SYS_TIME not present");
}

/// `SYS_Linux_Initialise()`.
pub fn initialise() {
    get_version_specific_details();

    report_time_adjust_blockers();

    reset_adjtime_offset();

    let (max_tick_bias, nominal_tick, tick_update_hz) = st(|s| (s.max_tick_bias, s.nominal_tick, s.tick_update_hz));
    sys_timex::initialise_with_functions(
        1.0e6 * max_tick_bias as f64 / nominal_tick as f64,
        1.0 / tick_update_hz as f64,
        Some(read_frequency),
        Some(set_frequency),
        Some(apply_step_offset),
        0.0,
        0.0,
        None,
        None,
    );
}

/// `SYS_Linux_Finalise()`.
pub fn finalise() {
    sys_timex::finalise();
}

/// `SYS_ProcessContext`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessContext {
    Main,
    PrivopsHelper,
    NtskeHelper,
}

/// `SYS_Linux_DropRoot()`.
pub fn drop_root(uid: libc::uid_t, gid: libc::gid_t, context: ProcessContext, clock_control: bool) {
    if !sys::prctl_set_keepcaps() {
        log_fatal!("prctl() failed");
    }

    util::drop_root(uid, gid);

    // Keep CAP_NET_BIND_SERVICE if the NTP server sockets may need to be bound to
    // a privileged port, CAP_NET_RAW if an NTP socket may need to be bound to a
    // device on kernels before 5.7, and CAP_SYS_TIME if the clock control is
    // enabled
    let (ntp_port, bind_ifaces) =
        conf::with(|c| (c.ntp_port, c.bind_ntp_iface.is_some() || c.bind_acq_iface.is_some()));
    let mut cap_text = msg!(
        if ntp_port > 0 && ntp_port < 1024 { "cap_net_bind_service=ep" } else { "" },
        " ",
        if bind_ifaces && !check_kernel_version(5, 7) { "cap_net_raw=ep" } else { "" },
        " ",
        if clock_control { "cap_sys_time=ep" } else { "" }
    );

    // Helpers don't need any capabilities
    if context != ProcessContext::Main {
        cap_text.clear();
    }

    match sys::cap_set_proc_from_text(&cap_text) {
        Ok(()) => {}
        Err(sys::CapError::FromText) => log_fatal!("cap_from_text() failed"),
        Err(sys::CapError::SetProc) => log_fatal!("cap_set_proc() failed"),
    }
}

/// The system calls of the seccomp filter: allowed at level 1.
const SCMP_ALLOWED: &[&str] = &[
    // Clock
    "adjtimex",
    "clock_adjtime",
    #[cfg(target_pointer_width = "32")]
    "clock_adjtime64",
    "clock_gettime",
    #[cfg(target_pointer_width = "32")]
    "clock_gettime64",
    "gettimeofday",
    "clock_settime",
    #[cfg(target_pointer_width = "32")]
    "clock_settime64",
    "time",
    // Process
    "clone",
    "clone3",
    "exit",
    "exit_group",
    "getpid",
    "getrlimit",
    "getuid",
    "getuid32",
    "membarrier",
    "rseq",
    "rt_sigaction",
    "rt_sigreturn",
    "rt_sigprocmask",
    "set_tid_address",
    "sigreturn",
    "wait4",
    "waitpid",
    // Memory
    "brk",
    "madvise",
    "mmap",
    "mmap2",
    "mprotect",
    "mremap",
    "munmap",
    "shmdt",
    // Filesystem
    "_llseek",
    "access",
    "chmod",
    "chown",
    "chown32",
    "faccessat",
    "fchmodat",
    "fchownat",
    "fstat",
    "fstat64",
    "fstatat64",
    "getdents",
    "getdents64",
    "lseek",
    "lstat",
    "lstat64",
    "newfstatat",
    "readlink",
    "readlinkat",
    "rename",
    "renameat",
    "renameat2",
    "stat",
    "stat64",
    "statfs",
    "statfs64",
    "statx",
    "unlink",
    "unlinkat",
    // Socket
    "accept",
    "bind",
    "connect",
    "getsockname",
    "getsockopt",
    "recv",
    "recvfrom",
    "recvmmsg",
    #[cfg(target_pointer_width = "32")]
    "recvmmsg_time64",
    "recvmsg",
    "send",
    "sendmmsg",
    "sendmsg",
    "sendto",
    "shutdown",
    // TODO: check socketcall arguments
    "socketcall",
    // General I/O
    "_newselect",
    "close",
    "open",
    "openat",
    "pipe",
    "pipe2",
    "poll",
    "ppoll",
    #[cfg(target_pointer_width = "32")]
    "ppoll_time64",
    "pread64",
    "pselect6",
    #[cfg(target_pointer_width = "32")]
    "pselect6_time64",
    "read",
    "readv",
    "futex",
    #[cfg(target_pointer_width = "32")]
    "futex_time64",
    "select",
    "set_robust_list",
    "write",
    "writev",
    // Miscellaneous
    "getrandom",
    "sysinfo",
    "uname",
];

/// Denied at level 2.
const SCMP_DENIED_ANY: &[&str] = &["execve", "execveat", "fork", "ptrace", "vfork"];

/// Denied at level 2 in the NTS-KE helpers.
const SCMP_DENIED_NTSKE: &[&str] = &["ioctl", "setsockopt", "socket"];

/// The domains of sockets the main process may open at level 1.
const SCMP_SOCKET_DOMAINS: &[i32] = &[libc::AF_NETLINK, libc::AF_UNIX, libc::AF_INET, libc::AF_INET6];

/// The socket options it may set.
const SCMP_SOCKET_OPTIONS: &[(i32, i32)] = &[
    (libc::SOL_IP, libc::IP_PKTINFO),
    (libc::SOL_IP, libc::IP_FREEBIND),
    (libc::SOL_IP, libc::IP_TOS),
    (libc::SOL_IPV6, libc::IPV6_V6ONLY),
    (libc::SOL_IPV6, libc::IPV6_RECVPKTINFO),
    (libc::SOL_IPV6, libc::IPV6_TCLASS),
    (libc::SOL_SOCKET, libc::SO_BINDTODEVICE),
    (libc::SOL_SOCKET, libc::SO_BROADCAST),
    (libc::SOL_SOCKET, libc::SO_REUSEADDR),
    (libc::SOL_SOCKET, libc::SO_REUSEPORT),
    (libc::SOL_SOCKET, libc::SO_TIMESTAMP),
    (libc::SOL_SOCKET, libc::SO_TIMESTAMPNS),
    (libc::SOL_SOCKET, libc::SO_SELECT_ERR_QUEUE),
    (libc::SOL_SOCKET, libc::SO_TIMESTAMPING),
];

/// The fcntl calls it may make.
const SCMP_FCNTLS: &[i32] = &[libc::F_GETFD, libc::F_SETFD, libc::F_GETFL, libc::F_SETFL];

/// The ioctls it may make (`TCGETS2` is `sys_linux_scmp.c`'s).
const SCMP_IOCTLS: &[libc::c_ulong] = &[
    libc::FIONREAD as libc::c_ulong,
    libc::TCGETS as libc::c_ulong,
    libc::TIOCGWINSZ as libc::c_ulong,
    linux_ts::PTP_EXTTS_REQUEST,
    linux_ts::PTP_SYS_OFFSET,
    linux_ts::PTP_PIN_SETFUNC,
    linux_ts::PTP_SYS_OFFSET_EXTENDED,
    linux_ts::PTP_SYS_OFFSET_PRECISE,
    sys::rtc::RTC_RD_TIME,
    sys::rtc::RTC_SET_TIME,
    sys::rtc::RTC_UIE_ON,
    sys::rtc::RTC_UIE_OFF,
    linux_ts::SIOCETHTOOL,
    libc::TCGETS2 as libc::c_ulong,
];

/// `check_seccomp_applicability()`.
fn check_seccomp_applicability() {
    if conf::get_mail_on_change().0 {
        log_fatal!("mailonchange directive cannot be used with -F enabled");
    }
}

/// `SYS_Linux_EnableSystemCallFilter()`.
pub fn enable_system_call_filter(level: i32, context: ProcessContext) {
    use crate::sys::seccomp::{self, ACT_ALLOW, ACT_KILL, ACT_TRAP, Filter};

    // Sign of the level determines the deny action (kill or SIGSYS). At level 1,
    // selected syscalls are allowed, others are denied. At level 2, selected
    // syscalls are denied, others are allowed.

    let deny_action = if level > 0 { ACT_KILL } else { ACT_TRAP };
    let level = level.wrapping_abs();

    let default_action = match level {
        1 => deny_action,
        2 => ACT_ALLOW,
        _ => log_fatal!("Unsupported filter level"),
    };

    if context == ProcessContext::Main {
        // Check if the chronyd configuration is supported
        check_seccomp_applicability();

        // At level 1, start a helper process which will not have a seccomp
        // filter. It will be used for getaddrinfo(), for which it is difficult
        // to maintain a list of required system calls (with glibc it depends on
        // what NSS modules are installed and enabled on the system).
        if default_action != ACT_ALLOW {
            crate::privops::start_helper();
        }
    } else if context == ProcessContext::PrivopsHelper {
        // The privops helper on Linux doesn't have any filter loaded
        return;
    }

    let Some(mut ctx) = Filter::new(default_action) else {
        log_fatal!("Failed to initialize seccomp");
    };

    let add = |ctx: &mut Filter, action, name: &str, args: &[(u32, u64)]| {
        if !ctx.rule_add(action, seccomp::syscall(name), args) {
            log_fatal!("Failed to add seccomp rules");
        }
    };

    if default_action != ACT_ALLOW {
        for name in SCMP_ALLOWED {
            add(&mut ctx, ACT_ALLOW, name, &[]);
        }
    } else {
        for name in SCMP_DENIED_ANY {
            add(&mut ctx, deny_action, name, &[]);
        }

        if context == ProcessContext::NtskeHelper {
            for name in SCMP_DENIED_NTSKE {
                add(&mut ctx, deny_action, name, &[]);
            }
        }
    }

    if default_action != ACT_ALLOW && context == ProcessContext::Main {
        // Allow opening sockets in selected domains
        for &domain in SCMP_SOCKET_DOMAINS {
            add(&mut ctx, ACT_ALLOW, "socket", &[(0, domain as u64)]);
        }

        // Allow selected socket options
        for &(level, option) in SCMP_SOCKET_OPTIONS {
            add(&mut ctx, ACT_ALLOW, "setsockopt", &[(1, level as u64), (2, option as u64)]);
        }

        // Allow selected fcntl calls
        for &f in SCMP_FCNTLS {
            add(&mut ctx, ACT_ALLOW, "fcntl", &[(1, f as u64)]);
            add(&mut ctx, ACT_ALLOW, "fcntl64", &[(1, f as u64)]);
        }

        // Allow selected ioctls
        for &i in SCMP_IOCTLS {
            add(&mut ctx, ACT_ALLOW, "ioctl", &[(1, i)]);
        }
    }

    if !ctx.load() {
        log_fatal!("Failed to load seccomp rules");
    }

    crate::logging::message(
        if context == ProcessContext::Main { crate::logging::Severity::Info } else { crate::logging::Severity::Debug },
        msg!("Loaded seccomp filter (level ", level, ")"),
    );
}

/// `SYS_Linux_CheckKernelVersion()`: whether the kernel is at least the version.
pub fn check_kernel_version(req_major: i32, req_minor: i32) -> bool {
    let (major, minor, patch) = get_kernel_version();
    kernelvercmp(req_major, req_minor, 0, major, minor, patch) <= 0
}

/// `get_phc_readings()`.
fn get_phc_readings(phc_fd: i32, max_samples: i32) -> Vec<[Timespec; 3]> {
    let max_samples = max_samples.clamp(0, linux_ts::PTP_MAX_SAMPLES as i32) as usize;
    match linux_ts::ptp_sys_offset(phc_fd, max_samples) {
        Ok(r) => r,
        Err(e) => {
            debug_log!("ioctl(", "PTP_SYS_OFFSET", ") failed : ", sys::strerror(e));
            Vec::new()
        }
    }
}

/// `get_extended_phc_readings()`.
fn get_extended_phc_readings(phc_fd: i32, max_samples: i32) -> Vec<[Timespec; 3]> {
    let max_samples = max_samples.clamp(0, linux_ts::PTP_MAX_SAMPLES as i32) as usize;
    match linux_ts::ptp_sys_offset_extended(phc_fd, max_samples) {
        Ok(r) => r,
        Err(e) => {
            debug_log!("ioctl(", "PTP_SYS_OFFSET_EXTENDED", ") failed : ", sys::strerror(e));
            Vec::new()
        }
    }
}

/// `get_precise_phc_readings()`.
fn get_precise_phc_readings(phc_fd: i32, max_samples: i32) -> Vec<[Timespec; 3]> {
    if max_samples < 1 {
        return Vec::new();
    }
    match linux_ts::ptp_sys_offset_precise(phc_fd) {
        Ok((device, sys_realtime)) => vec![[sys_realtime, device, sys_realtime]],
        Err(e) => {
            debug_log!("ioctl(", "PTP_SYS_OFFSET_PRECISE", ") failed : ", sys::strerror(e));
            Vec::new()
        }
    }
}

/// `verify_fd_is_phc()`: the descriptor if it's a PHC, else closed.
fn verify_fd_is_phc(phc_fd: i32) -> i32 {
    if let Err(e) = linux_ts::ptp_clock_getcaps(phc_fd) {
        log!(Err, "ioctl(", "PTP_CLOCK_GETCAPS", ") failed : ", sys::strerror(e));
        sys::close(phc_fd);
        return -1;
    }
    phc_fd
}

/// `open_phc_by_iface_name()`.
fn open_phc_by_iface_name(iface: &[u8], flags: i32) -> i32 {
    let sock_fd = socket::open_udp_socket(None, None, None, 0);
    if sock_fd < 0 {
        return -1;
    }

    let r = linux_ts::ethtool_ts_info(sock_fd, iface);

    // Every path closes the socket (as early as possible in C)
    socket::close_socket(sock_fd);
    let (ts_info, name) = match r {
        Ok(r) => r,
        Err(None) => return -1,
        Err(Some(e)) => {
            debug_log!("ioctl(", "SIOCETHTOOL", ") failed : ", sys::strerror(e));
            return -1;
        }
    };

    if ts_info.phc_index < 0 {
        debug_log!("PHC missing on ", &name[..]);
        return -1;
    }

    let phc_device = msg!("/dev/ptp", ts_info.phc_index);
    sys::open(&phc_device, flags, 0).unwrap_or(-1)
}

/// `SYS_Linux_OpenPHC()`: a PHC by its device path or an interface name.
pub fn open_phc(device: &[u8], flags: i32) -> i32 {
    let mut phc_fd = -1;

    if device.first() == Some(&b'/') {
        phc_fd = sys::open(device, flags, 0).unwrap_or(-1);
        if phc_fd >= 0 {
            phc_fd = verify_fd_is_phc(phc_fd);
        }
    }

    if phc_fd < 0 {
        phc_fd = open_phc_by_iface_name(device, flags);
        if phc_fd < 0 {
            log!(Err, "Could not open PHC (of) ", device);
            return -1;
        }
        phc_fd = verify_fd_is_phc(phc_fd);
    }

    if phc_fd >= 0 {
        util::fd_set_cloexec(phc_fd);
    }

    phc_fd
}

/// `SYS_Linux_GetPHCReadings()`: readings in the mode that worked (0 tries all; 1
/// basic, 2 precise, 3 extended), which is remembered in `reading_mode`.
pub fn get_phc_readings_in_mode(
    fd: i32,
    nocrossts: bool,
    reading_mode: &mut i32,
    max_readings: i32,
) -> Vec<[Timespec; 3]> {
    if (*reading_mode == 2 || *reading_mode == 0) && !nocrossts {
        let r = get_precise_phc_readings(fd, max_readings);
        if !r.is_empty() {
            *reading_mode = 2;
            return r;
        }
    }
    if *reading_mode == 3 || *reading_mode == 0 {
        let r = get_extended_phc_readings(fd, max_readings);
        if !r.is_empty() {
            *reading_mode = 3;
            return r;
        }
    }
    if *reading_mode == 1 || *reading_mode == 0 {
        let r = get_phc_readings(fd, max_readings);
        if !r.is_empty() {
            *reading_mode = 1;
            return r;
        }
    }
    Vec::new()
}

/// `SYS_Linux_SetPHCExtTimestamping()`: assigns the pin to the channel's external
/// timestamping (no pin if negative) and enables or disables it.
pub fn set_phc_ext_timestamping(fd: i32, pin: i32, channel: i32, rising: bool, falling: bool, enable: bool) -> bool {
    let func = if enable { linux_ts::PTP_PF_EXTTS } else { linux_ts::PTP_PF_NONE };

    if pin >= 0
        && let Err(e) = linux_ts::ptp_pin_setfunc(fd, pin as u32, func, channel as u32)
    {
        debug_log!("ioctl(", "PTP_PIN_SETFUNC", ") failed : ", sys::strerror(e));
        return false;
    }

    let flags = (if enable { linux_ts::PTP_ENABLE_FEATURE } else { 0 })
        | (if rising { linux_ts::PTP_RISING_EDGE } else { 0 })
        | (if falling { linux_ts::PTP_FALLING_EDGE } else { 0 });

    if let Err(e) = linux_ts::ptp_extts_request(fd, channel as u32, flags) {
        debug_log!("ioctl(", "PTP_EXTTS_REQUEST", ") failed : ", sys::strerror(e));
        return false;
    }

    // Disable events from other channels on this descriptor
    if let Err(e) = linux_ts::ptp_mask_clear_all(fd) {
        debug_log!("ioctl(", "PTP_MASK_CLEAR_ALL", ") failed : ", sys::strerror(e));
    } else if let Err(e) = linux_ts::ptp_mask_en_single(fd, channel) {
        debug_log!("ioctl(", "PTP_MASK_EN_SINGLE", ") failed : ", sys::strerror(e));
    }

    true
}

/// `SYS_Linux_ReadPHCExtTimestamp()`: the timestamp and channel of an event.
pub fn read_phc_ext_timestamp(fd: i32) -> Option<(Timespec, i32)> {
    // Make sure the read will not block in case we have multiple
    // descriptors of the same PHC (O_NONBLOCK does not work)
    if !sys::poll_in_now(fd) {
        debug_log!("Missing PHC extts event");
        return None;
    }

    let event = linux_ts::read_extts_event(fd);
    if event.is_none() {
        debug_log!("Could not read PHC extts event");
    }
    event
}
