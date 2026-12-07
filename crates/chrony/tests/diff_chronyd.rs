//! The daemon's life cycle, C's `chronyd` against Rust's: start-up and shutdown
//! with `-t`, the pidfile, daemonizing and the error pipe to the foreground
//! process, `-q`/`-Q` without sources, notifications, users and the other
//! options of `main.c`. Each runs as root of a user namespace with its own network,
//! with `-x` (the clock is the host's), and only with outcomes that don't depend on
//! timing.

mod common;

use common::*;

/// A server's configuration in the case's directory.
const CONF: &str = "local stratum 1\npidfile @T@/chronyd.pid\ndumpdir @T@/dump\nbindcmdaddress @T@/run/chronyd.sock\n";

fn chronyd(name: &str, conf: &str) -> Case {
    Case::new(name, Prog::Chronyd).file("chronyd.conf", conf).dir("run", 0o750).arg("-f").arg("@T@/chronyd.conf")
}

#[test]
fn life_cycle() {
    compare_all(&[
        // Start, run the main loop until the timeout, shut down, remove the pidfile
        chronyd("timeout", CONF).args(["-x", "-d", "-t", "0"]),
        chronyd("timeout-user-root", &format!("{CONF}user root\n")).args(["-x", "-d", "-t", "0"]),
        chronyd("timeout-cmdport", &format!("{CONF}cmdport 0\nport 0\n")).args(["-x", "-d", "-t", "0"]),
        chronyd("timeout-log", CONF).args(["-x", "-d", "-L", "1", "-t", "0"]),
        chronyd("timeout-ipv4", CONF).args(["-x", "-d", "-4", "-t", "0"]),
        chronyd("timeout-ipv6", CONF).args(["-x", "-d", "-6", "-t", "0"]),
        chronyd("timeout-reload", CONF).args(["-x", "-d", "-r", "-t", "0"]).file("dump/192.168.1.1.dat", "x\n"),
        chronyd("timeout-dumpfiles", CONF)
            .args(["-x", "-d", "-t", "0"])
            .file("dump/192.168.1.1.dat", "x\n")
            .file("dump/refid:47505331.dat", "x\n")
            .file("dump/other.dat", "x\n")
            .file("dump/2001:db8::1.dat", "x\n"),
        chronyd("timeout-lockall", CONF).args(["-x", "-d", "-m", "-t", "0"]),
        chronyd("timeout-manual", &format!("{CONF}manual\n")).args(["-x", "-d", "-t", "0"]),
        chronyd("timeout-smooth", &format!("{CONF}smoothtime 400 0.001\n")).args(["-x", "-d", "-t", "0"]),
        chronyd("timeout-access", &format!("{CONF}allow 10/8\ndeny 10.1/16\ncmdallow 10.2/16\n"))
            .args(["-x", "-d", "-t", "0"]),
        chronyd("timeout-cmdsock-open", CONF).args(["-x", "-d", "-t", "0"]).dir("run", 0o777),
        chronyd("timeout-cmdsock-stale", CONF).args(["-x", "-d", "-t", "0"]).file("run/chronyd.sock", ""),
        chronyd("timeout-badsubnet", &format!("{CONF}allow 10.0.0.0/40\n")).args(["-x", "-d", "-t", "0"]),
        // -q and -Q end at once without sources
        chronyd("update-once", CONF).args(["-x", "-q"]),
        chronyd("print-once", CONF).arg("-Q"),
        // The pidfile of a running process, of none, and garbage
        chronyd("pidfile-running", CONF).args(["-x", "-d", "-t", "0"]).file("chronyd.pid", "1\n"),
        chronyd("pidfile-stale", CONF).args(["-x", "-d", "-t", "0"]).file("chronyd.pid", "999999999\n"),
        chronyd("pidfile-garbage", CONF).args(["-x", "-d", "-t", "0"]).file("chronyd.pid", "pid\n"),
        // Users
        chronyd("user-missing", CONF).args(["-x", "-d", "-u", "nosuchuser", "-t", "0"]),
        chronyd("user-conf-missing", &format!("{CONF}user nosuchuser\n")).args(["-x", "-d", "-t", "0"]),
        // Notifications
        chronyd("notify-relative", CONF).args(["-x", "-d", "-t", "0"]).env("NOTIFY_SOCKET", "notify"),
        chronyd("notify-missing", CONF).args(["-x", "-d", "-t", "0"]).env("NOTIFY_SOCKET", "@T@/nosuch/notify"),
        chronyd("notify-fd-bad", CONF).args(["-x", "-d", "-N", "99", "-t", "0"]),
        // The scheduler priority
        chronyd("priority-bad", CONF).args(["-x", "-d", "-P", "100", "-t", "0"]),
        chronyd("priority-conf-bad", &format!("{CONF}sched_priority 0\n")).args(["-x", "-d", "-t", "0"]),
        // Daemonizing: an error after the fork goes to the foreground process
        chronyd("daemon-user-missing", CONF).args(["-x", "-u", "nosuchuser", "-l", "@T@/log"]),
        chronyd("daemon-pidfile-running", CONF).args(["-x", "-l", "@T@/log"]).file("chronyd.pid", "1\n"),
        chronyd("daemon-notify-relative", CONF).args(["-x", "-t", "0", "-l", "@T@/log"]).env("NOTIFY_SOCKET", "notify"),
    ]);
}
