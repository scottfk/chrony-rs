//! `chronyd`: `main.c`.
//!
//! The daemon: the command line, the start-up and shutdown of the modules, and
//! the main loop. Sources, refclocks, the RTC driver, NTS and the system call
//! filter come in later phases; configuring them is fatal until then.

#![cfg_attr(not(test), no_main)]

use chrony::cmdmon::{self, DaemonConsumers};
use chrony::logging::{self, Severity};
use chrony::reference::{self, RefMode};
use chrony::sys::{self, Args, File};
use chrony::sys_linux::ProcessContext;
use chrony::{
    clientlog, conf, keys, leapdb, local, log, log_fatal, manual, msg, nameserv, ntp, ntp_core, ntp_io, ntp_sources,
    nts_ke_server, nts_ntp_server, refclock, rtc, sched, smooth, socket, sources, sourcestats, system, tempcomp, util,
};
use std::cell::Cell;
use std::rc::Rc;

chrony::c_main!(main);

const CHRONY_VERSION: &str = "4.9";
const CHRONYD_FEATURES: &str = "+CMDMON +REFCLOCK +RTC +PRIVDROP +SCFILTER -SIGND +NTS +SECHASH +IPV6 -DEBUG";

/// `print_help()`.
fn print_help(progname: &[u8]) {
    File::stdout().write(&msg!(
        "Usage: ",
        progname,
        " [OPTION]... [DIRECTIVE]...\n\n",
        "Options:\n",
        "  -4\t\tUse IPv4 addresses only\n",
        "  -6\t\tUse IPv6 addresses only\n",
        "  -f FILE\tSpecify configuration file (",
        conf::DEFAULT_CONF_FILE,
        ")\n",
        "  -n\t\tDon't run as daemon\n",
        "  -d\t\tDon't run as daemon and log to stderr\n",
        "  -l FILE\tLog to file\n",
        "  -L LEVEL\tSet logging threshold (0)\n",
        "  -p\t\tPrint configuration and exit\n",
        "  -q\t\tSet clock and exit\n",
        "  -Q\t\tLog offset and exit\n",
        "  -r\t\tReload dump files\n",
        "  -R\t\tAdapt configuration for restart\n",
        "  -s\t\tSet clock from RTC\n",
        "  -t SECONDS\tExit after elapsed time\n",
        "  -u USER\tSpecify user (",
        conf::DEFAULT_USER,
        ")\n",
        "  -U\t\tDon't check for root\n",
        "  -F LEVEL\tSet system call filter level (0)\n",
        "  -P PRIORITY\tSet process priority (0)\n",
        "  -m\t\tLock memory\n",
        "  -x\t\tDon't control clock\n",
        "  -N FD\t\tNotify supervisor\n",
        "  -v, --version\tPrint version and exit\n",
        "  -h, --help\tPrint usage and exit\n",
    ));
}

/// `print_version()`.
fn print_version() {
    File::stdout().write(&msg!("chronyd (chrony) version ", CHRONY_VERSION, " (", CHRONYD_FEATURES, ")\n"));
}

/// `parse_int_arg()`.
fn parse_int_arg(arg: &[u8]) -> i32 {
    match sys::scan_int_n(arg) {
        Some((i, _)) => i,
        None => log_fatal!("Invalid argument ", arg),
    }
}

thread_local! {
    /// Set when the initialization chain has been completed. Prevents the
    /// finalization chain being run if a fatal error happened early.
    static INITIALISED: Cell<bool> = const { Cell::new(false) };
    static EXIT_STATUS: Cell<i32> = const { Cell::new(0) };
    static RELOAD: Cell<bool> = const { Cell::new(false) };
    static NOTIFY_FD: Cell<i32> = const { Cell::new(-1) };
    static REF_MODE: Cell<RefMode> = const { Cell::new(RefMode::Normal) };
}

/// `delete_pidfile()`.
fn delete_pidfile() {
    let Some(pidfile) = conf::with(|c| c.pidfile.clone()) else {
        return;
    };
    util::remove_file(None, &pidfile, None);
}

/// `notify_system_manager()`.
fn notify_system_manager(start: bool) {
    // s6-style ready notification using a pipe from the parent
    let fd = NOTIFY_FD.get();
    if start && fd >= 0 {
        if sys::write(fd, b"\n") != 1 {
            log_fatal!("Could not send notification requested by -N option");
        }
        sys::close(fd);
        NOTIFY_FD.set(-1);
    }

    // The systemd protocol is documented in the sd_notify(3) man page
    let Some(path) = sys::getenv(c"NOTIFY_SOCKET") else {
        return;
    };

    if path.first() != Some(&b'/') {
        log_fatal!("Unsupported notification socket");
    }

    let message: &[u8] = if start { b"READY=1" } else { b"STOPPING=1" };

    let sock_fd = socket::open_unix_datagram_socket(Some(&path), None, 0);
    if sock_fd < 0 || socket::send(sock_fd, message) != message.len() as isize {
        log_fatal!("Could not send notification to $NOTIFY_SOCKET");
    }

    socket::close_socket(sock_fd);
}

/// `MAI_CleanupAndExit()`.
fn cleanup_and_exit() -> ! {
    if !INITIALISED.get() {
        sys::exit(EXIT_STATUS.get());
    }

    notify_system_manager(false);
    local::cancel_offset_correction();
    sources::dump_sources();

    // Don't update clock when removing sources
    reference::set_mode(RefMode::Ignore);

    smooth::finalise();
    tempcomp::finalise();
    manual::finalise();
    clientlog::finalise();
    nts_ke_server::finalise();
    nts_ntp_server::finalise();
    ntp_sources::finalise();
    sourcestats::finalise();
    ntp_core::finalise();
    ntp_io::finalise();
    cmdmon::finalise();
    keys::finalise();
    refclock::finalise();
    sources::finalise();
    reference::finalise();
    leapdb::finalise();
    rtc::finalise();
    system::finalise();
    socket::finalise();
    sched::finalise();
    local::finalise();
    delete_pidfile();
    logging::finalise();
    util::reset_get_random_functions();

    sys::exit(EXIT_STATUS.get())
}

/// `signal_cleanup()`.
extern "C" fn signal_cleanup(_signal: libc::c_int) {
    sched::quit_program();
}

/// `quit_timeout()`.
fn quit_timeout() {
    log!(Info, "Timeout reached");

    // Return with non-zero status if the clock is not synchronised
    EXIT_STATUS.set((reference::get_our_stratum() >= ntp::NTP_MAX_STRATUM) as i32);
    sched::quit_program();
}

/// `ntp_source_resolving_end()`.
fn ntp_source_resolving_end() {
    ntp_sources::set_source_resolving_end_handler(None);

    if RELOAD.get() {
        // Note, we want reload to come well after the initialisation from the
        // real time clock - this gives us a fighting chance that the
        // system-clock scale for the reloaded samples still has a semblence of
        // validity about it.
        sources::reload_sources();
    }

    sources::remove_dump_files();
    rtc::start_measurements();
    refclock::start_refclocks();
    ntp_sources::start_sources();
    ntp_sources::auto_start_sources();

    // Special modes can end only when sources update their reachability. Give
    // up immediately if there are no active sources.
    if REF_MODE.get() != RefMode::Normal && sources::active_sources() == 0 {
        reference::set_unsynchronised();
    }
}

/// `post_init_ntp_hook()`.
fn post_init_ntp_hook() {
    if REF_MODE.get() == RefMode::InitStepSlew {
        // Remove the initstepslew sources and set normal mode
        ntp_sources::remove_all_sources();
        REF_MODE.set(RefMode::Normal);
        reference::set_mode(RefMode::Normal);
    }

    notify_system_manager(true);

    // Send an empty message to the foreground process so it can exit. If that
    // fails, indicating the process was killed, exit too.
    if !logging::notify_parent(b"") {
        sched::quit_program();
    }
    logging::close_parent_fd();

    conf::add_sources(&mut DaemonConsumers);
    conf::add_broadcasts(&mut DaemonConsumers);

    ntp_sources::set_source_resolving_end_handler(Some(ntp_source_resolving_end));
    ntp_sources::resolve_sources();
}

/// `reference_mode_end()`.
fn reference_mode_end(result: bool) {
    match REF_MODE.get() {
        RefMode::Normal | RefMode::UpdateOnce | RefMode::PrintOnce => {
            EXIT_STATUS.set((!result) as i32);
            sched::quit_program();
        }
        RefMode::InitStepSlew => {
            // Switch to the normal mode, the delay is used to prevent polling
            // interval shorter than the burst interval if some configured
            // servers were used also for initstepslew
            sched::add_timeout_by_delay(2.0, Box::new(post_init_ntp_hook));
        }
        RefMode::Ignore => unreachable!(),
    }
}

/// `post_init_rtc_hook()`.
fn post_init_rtc_hook() {
    if conf::with(|c| c.init_sources.len()) > 0 {
        conf::add_init_sources(&mut DaemonConsumers);
        ntp_sources::start_sources();
        assert!(reference::get_mode() != RefMode::Normal);
        // Wait for mode end notification
    } else {
        post_init_ntp_hook();
    }
}

/// `check_pidfile()`.
fn check_pidfile() {
    let Some(pidfile) = conf::with(|c| c.pidfile.clone()) else {
        return;
    };

    let Some(f) = util::open_file(None, &pidfile, None, b'r', 0) else {
        return;
    };

    let pid = f.scan_int();
    f.close();
    let Some(pid) = pid else {
        return;
    };

    if sys::getsid(pid) < 0 {
        return;
    }

    log_fatal!("Another chronyd may already be running (pid=", pid, "), check ", &pidfile[..]);
}

/// `write_pidfile()`.
fn write_pidfile() {
    let Some(pidfile) = conf::with(|c| c.pidfile.clone()) else {
        return;
    };

    let out = util::open_file(None, &pidfile, None, b'W', 0o644).expect("'W' is fatal on failure");
    out.write(&msg!(sys::getpid(), "\n"));
    out.close();
}

const DEV_NULL: &[u8] = b"/dev/null";

/// `go_daemon()`.
fn go_daemon() {
    // Create pipe which will the daemon use to notify the grandparent when it's
    // initialised or send an error message
    let (pipe_rd, pipe_wr) = match sys::pipe() {
        Ok(p) => p,
        Err(e) => log_fatal!("pipe() failed : ", sys::strerror(e)),
    };

    // Does this preserve existing signal handlers?
    let pid = sys::fork();

    if pid < 0 {
        log_fatal!("fork() failed : ", sys::strerror(sys::errno()));
    } else if pid > 0 {
        // In the 'grandparent'
        let mut message = [0u8; 1024];

        // Don't exit before the 'parent'
        sys::waitpid(pid);

        let r = sys::read(pipe_rd, &mut message);
        sys::close(pipe_rd);
        sys::close(pipe_wr);

        if r != 1 || message[0] != 0 {
            if r > 1 {
                // Print the error message from the child
                message[message.len() - 1] = 0;
                let end = message.iter().position(|&c| c == 0).unwrap_or(message.len());
                File::stderr().write(&msg!(&message[..end], "\n"));
            }
            sys::exit(1);
        } else {
            sys::exit(0);
        }
    } else {
        sys::setsid();

        // Do 2nd fork, as-per recommended practice for launching daemons.
        let pid = sys::fork();

        if pid < 0 {
            log_fatal!("fork() failed : ", sys::strerror(sys::errno()));
        } else if pid > 0 {
            // In the 'parent'
            sys::close(pipe_rd);
            sys::close(pipe_wr);
            sys::exit(0);
        } else {
            // In the child we want to leave running as the daemon

            // Change current directory to /
            if !sys::chdir(b"/") {
                log_fatal!("chdir() failed : ", sys::strerror(sys::errno()));
            }

            // Don't keep stdin/out/err from before. But don't close the parent
            // pipe, notification, and reusable file descriptors.
            for fd in 0..1024 {
                if fd != pipe_wr && fd != NOTIFY_FD.get() && !socket::is_reusable(fd) {
                    sys::close(fd);
                }
            }

            logging::set_parent_fd(pipe_wr);

            // Open /dev/null as new stdin/out/err
            sys::set_errno(0);
            if sys::open(DEV_NULL, libc::O_RDONLY, 0) != Ok(libc::STDIN_FILENO)
                || sys::open(DEV_NULL, libc::O_WRONLY, 0) != Ok(libc::STDOUT_FILENO)
                || sys::open(DEV_NULL, libc::O_RDWR, 0) != Ok(libc::STDERR_FILENO)
            {
                log_fatal!("Could not open ", DEV_NULL, " : ", sys::strerror(sys::errno()));
            }
        }
    }
}

fn main(args: Args) -> i32 {
    let mut conf_file: Vec<u8> = conf::DEFAULT_CONF_FILE.to_vec();
    let progname = args.get(0);
    let mut user: Option<Vec<u8>> = None;
    let mut log_file: Option<Vec<u8>> = None;
    let (mut debug, mut nofork, mut address_family) = (0, false, chrony::addressing::IPADDR_UNSPEC);
    let (mut do_init_rtc, mut restarted, mut client_only, mut timeout) = (false, false, false, -1);
    let (mut scfilter_level, mut lock_memory, mut sched_priority) = (0, false, 0);
    let (mut clock_control, mut system_log) = (true, true);
    let mut log_severity = Severity::Info as i32;
    let (mut user_check, mut print_config) = (true, false);

    logging::initialise();

    // Parse long command-line options
    for i in 1..args.len() {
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
        let opt = args.getopt(c"46df:F:hl:L:mnN:pP:qQrRst:u:Uvx");
        if opt == -1 {
            break;
        }
        match opt as u8 {
            b'4' => address_family = chrony::addressing::IPADDR_INET4,
            b'6' => address_family = chrony::addressing::IPADDR_INET6,
            b'd' => {
                debug += 1;
                nofork = true;
                system_log = false;
            }
            b'f' => conf_file = sys::get_optarg(),
            b'F' => scfilter_level = parse_int_arg(&sys::get_optarg()),
            b'l' => log_file = Some(sys::get_optarg()),
            b'L' => log_severity = parse_int_arg(&sys::get_optarg()),
            b'm' => lock_memory = true,
            b'n' => nofork = true,
            b'N' => NOTIFY_FD.set(parse_int_arg(&sys::get_optarg())),
            b'p' => {
                print_config = true;
                user_check = false;
                nofork = true;
                system_log = false;
                log_severity = Severity::Warn as i32;
            }
            b'P' => sched_priority = parse_int_arg(&sys::get_optarg()),
            b'q' => {
                REF_MODE.set(RefMode::UpdateOnce);
                nofork = true;
                client_only = false;
                system_log = false;
            }
            b'Q' => {
                REF_MODE.set(RefMode::PrintOnce);
                nofork = true;
                client_only = true;
                user_check = false;
                clock_control = false;
                system_log = false;
            }
            b'r' => RELOAD.set(true),
            b'R' => restarted = true,
            b's' => do_init_rtc = true,
            b't' => timeout = parse_int_arg(&sys::get_optarg()),
            b'u' => user = Some(sys::get_optarg()),
            b'U' => user_check = false,
            b'v' => {
                print_version();
                return 0;
            }
            b'x' => clock_control = false,
            _ => {
                print_help(&progname);
                return (opt != b'h' as i32) as i32;
            }
        }
    }

    if user_check && sys::getuid() != 0 {
        log_fatal!("Not superuser");
    }

    // Initialise reusable file descriptors before fork
    socket::pre_initialise();

    // Turn into a daemon
    if !nofork {
        go_daemon();
    }

    if let Some(f) = &log_file {
        logging::open_file_log(Some(f));
    } else if system_log {
        logging::open_system_log();
    }

    logging::set_min_severity(if debug >= 2 { Severity::Debug } else { Severity::from_int(log_severity) });

    chrony::log!(Info, "chronyd version ", CHRONY_VERSION, " starting (", CHRONYD_FEATURES, ")");

    nameserv::set_address_family(address_family);

    conf::initialise(restarted, client_only);
    if print_config {
        conf::enable_print();
    }

    // Parse the config file or the remaining command line arguments
    let optind = sys::get_optind() as usize;
    let config_args = args.len() - optind;
    if config_args == 0 {
        conf::read_file(&conf_file);
    } else {
        for i in optind..args.len() {
            conf::parse_line(None, (config_args + i - args.len() + 1) as i32, &args.get(i));
        }
    }

    if print_config {
        return 0;
    }

    // Check whether another chronyd may already be running
    check_pidfile();

    let user = user.or_else(conf::get_user).expect("user");
    let Some((pw_uid, pw_gid)) = sys::getpwnam(&user) else {
        log_fatal!("Could not get user/group ID of ", &user[..]);
    };

    // Create directories for sockets, log files, and dump files
    conf::create_dirs(pw_uid, pw_gid);

    // Write our pidfile to prevent other instances from running
    write_pidfile();

    local::initialise();
    sched::initialise();
    socket::initialise(address_family);

    // Start helper processes if needed
    nts_ke_server::pre_initialise();

    system::initialise(clock_control);
    rtc::initialise(do_init_rtc);
    sources::initialise();
    refclock::initialise();
    keys::initialise();

    // Open privileged ports before dropping root
    cmdmon::initialise();
    ntp_io::initialise();
    ntp_core::initialise();
    conf::setup_access_restrictions(&mut DaemonConsumers);

    // Command-line switch must have priority
    if sched_priority == 0 {
        sched_priority = conf::with(|c| c.sched_priority);
    }
    if sched_priority != 0 {
        system::set_scheduler(sched_priority);
    }

    if lock_memory || conf::with(|c| c.lock_memory != 0) {
        system::lock_memory();
    }

    // Drop root privileges if the specified user has a non-zero UID
    if sys::geteuid() == 0 && (pw_uid != 0 || pw_gid != 0) {
        system::drop_root(pw_uid, pw_gid, ProcessContext::Main);

        // Warn if missing read access or having write access to keys
        conf::check_read_only_access();
    }

    if sys::geteuid() == 0 {
        log!(Warn, "Running with root privileges");
    }

    leapdb::initialise();
    reference::initialise();
    sourcestats::initialise();
    ntp_sources::initialise();
    nts_ntp_server::initialise();
    nts_ke_server::initialise();
    clientlog::initialise();
    manual::initialise();
    tempcomp::initialise();
    smooth::initialise();

    // From now on, it is safe to do finalisation on exit
    INITIALISED.set(true);

    util::set_quit_signals_handler(signal_cleanup, true);

    cmdmon::open_unix_socket();

    if scfilter_level != 0 {
        system::enable_system_call_filter(scfilter_level, ProcessContext::Main);
    }

    if REF_MODE.get() == RefMode::Normal && conf::with(|c| c.init_sources.len()) > 0 {
        REF_MODE.set(RefMode::InitStepSlew);
    }

    reference::set_mode_end_handler(Some(Rc::new(reference_mode_end)));
    reference::set_mode(REF_MODE.get());

    if timeout >= 0 {
        sched::add_timeout_by_delay(timeout as f64, Box::new(quit_timeout));
    }

    if do_init_rtc {
        rtc::time_init(post_init_rtc_hook);
    } else {
        post_init_rtc_hook();
    }

    // The program normally runs under control of the main loop in the scheduler.
    sched::main_loop();

    log!(Info, "chronyd exiting");

    cleanup_and_exit()
}
