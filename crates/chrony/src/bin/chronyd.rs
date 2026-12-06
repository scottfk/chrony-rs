//! `chronyd`: `main.c`.
//!
//! Phase 1 of the port: the command line, logging, and the configuration (`-p` prints
//! it and exits, as C does). Running the daemon comes in later phases.

#![cfg_attr(not(test), no_main)]

use chrony::logging::{self, Severity};
use chrony::sys::{self, Args, File};
use chrony::{conf, log_fatal, msg, nameserv};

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

/// `REF_Mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefMode {
    Normal,
    UpdateOnce,
    PrintOnce,
}

fn main(args: Args) -> i32 {
    let mut conf_file: Vec<u8> = conf::DEFAULT_CONF_FILE.to_vec();
    let progname = args.get(0);
    let mut user: Option<Vec<u8>> = None;
    let mut log_file: Option<Vec<u8>> = None;
    let (mut debug, mut nofork, mut address_family) = (0, false, chrony::addressing::IPADDR_UNSPEC);
    let (mut restarted, mut client_only) = (false, false);
    let mut system_log = true;
    let mut log_severity = Severity::Info as i32;
    let (mut user_check, mut print_config) = (true, false);
    let mut ref_mode = RefMode::Normal;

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
            b'F' => {
                parse_int_arg(&sys::get_optarg());
            }
            b'l' => log_file = Some(sys::get_optarg()),
            b'L' => log_severity = parse_int_arg(&sys::get_optarg()),
            b'm' => {}
            b'n' => nofork = true,
            b'N' => {
                parse_int_arg(&sys::get_optarg());
            }
            b'p' => {
                print_config = true;
                user_check = false;
                nofork = true;
                system_log = false;
                log_severity = Severity::Warn as i32;
            }
            b'P' => {
                parse_int_arg(&sys::get_optarg());
            }
            b'q' => {
                ref_mode = RefMode::UpdateOnce;
                nofork = true;
                client_only = false;
                system_log = false;
            }
            b'Q' => {
                ref_mode = RefMode::PrintOnce;
                nofork = true;
                client_only = true;
                user_check = false;
                system_log = false;
            }
            b'r' => {}
            b'R' => restarted = true,
            b's' => {}
            b't' => {
                parse_int_arg(&sys::get_optarg());
            }
            b'u' => user = Some(sys::get_optarg()),
            b'U' => user_check = false,
            b'v' => {
                print_version();
                return 0;
            }
            b'x' => {}
            _ => {
                print_help(&progname);
                return (opt != b'h' as i32) as i32;
            }
        }
    }

    if user_check && sys::getuid() != 0 {
        log_fatal!("Not superuser");
    }

    if !nofork {
        unported();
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

    let _ = (user, ref_mode);
    unported()
}

/// The rest of chronyd isn't ported yet.
fn unported() -> ! {
    File::stderr().write(b"chronyd: this build of chrony-rs can only check and print the configuration (-p)\n");
    sys::exit(1)
}
