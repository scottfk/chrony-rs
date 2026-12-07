//! NTS between C's and Rust's `chronyd` over a real network, which the
//! simulations can't do: an NTS server with NTS-KE helper processes (the
//! connections passed to them over a Unix socket) and an NTS client, every pairing
//! of the two implementations, with the system call filters (`-F`) and, at level
//! 1, the privops helper resolving the server's name. On the loopback of a private
//! network namespace, as root of a user namespace, with `-x`
//! (`tests/tools/nts-interop.sh`). Its outcomes depend on timing, so it checks
//! that the session works rather than comparing output.

mod common;

use common::{Impl, Prog, binary, manifest_dir, workspace_dir};
use std::process::Command;

/// Run one session and return its report.
fn session(name: &str, server: Impl, server_args: &str, client: Impl, client_args: &str) -> String {
    let dir = workspace_dir().join("target/ntsinterop").join(name);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--", "timeout", "60", "bash"])
        .arg(manifest_dir().join("tests/tools/nts-interop.sh"))
        .arg(&dir)
        .arg(binary(server, Prog::Chronyd))
        .arg(server_args)
        .arg(binary(client, Prog::Chronyd))
        .arg(client_args)
        .arg(binary(Impl::C, Prog::Chronyc))
        .arg(manifest_dir().join("tests/tools/certtool"))
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    let report = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    std::fs::write(dir.join("report"), &report).unwrap();
    report
}

/// The checks of a working session: an authenticated sample, the client's NTS
/// state (AES-128-GCM-SIV or AES-SIV-CMAC-256, as nettle has them; 8 cookies; no
/// NAK), one NTS-KE connection to the
/// server, authenticated NTP packets, and both daemons exiting cleanly.
fn check(name: &str, report: &str) {
    let has = |s: &str| report.contains(s);
    let fail = |what: &str| panic!("{name}: {what}\n{report}");
    if !has("== synced 1") {
        fail("the client never got a sample");
    }
    let authdata = report
        .lines()
        .skip_while(|l| !l.starts_with("== client authdata"))
        .find(|l| l.starts_with("127.0.0.1") || l.starts_with("::1"))
        .unwrap_or_else(|| fail("no authdata"));
    let f: Vec<&str> = authdata.split_whitespace().collect();
    // Name Mode KeyID Type KLen Last Atmp NAK Cook CLen
    let aead = (f.get(3).copied(), f.get(4).copied());
    if f.len() != 10
        || f[1] != "NTS"
        || !matches!(aead, (Some("30"), Some("128")) | (Some("15"), Some("256")))
        || f[7] != "0"
        || f[8] != "8"
    {
        fail(&format!("unexpected authdata: {authdata}"));
    }
    if !has("NTS-KE connections accepted: 1\n") {
        fail("not one NTS-KE connection");
    }
    let authenticated = report
        .lines()
        .find_map(|l| l.strip_prefix("Authenticated NTP packets  : "))
        .and_then(|n| n.trim().parse::<u64>().ok())
        .unwrap_or(0);
    if authenticated == 0 {
        fail("no authenticated NTP packets");
    }
    if !has("== client exit 0") || !has("== server exit 0") {
        fail("a daemon didn't exit cleanly");
    }
    for bad in ["Assertion", "panicked", "Fatal error", "Bad system call", "Could not"] {
        if has(bad) {
            fail(&format!("found {bad:?}"));
        }
    }
}

#[test]
fn c_server_rust_client() {
    check("c-rust", &session("c-rust", Impl::C, "", Impl::Rust, ""));
}

#[test]
fn rust_server_c_client() {
    check("rust-c", &session("rust-c", Impl::Rust, "", Impl::C, ""));
}

/// Both Rust's, with the strict filter (level 1: what isn't allowed kills) on
/// the server and its helpers, and on the client with its privops helper.
#[test]
fn rust_filter_level_1() {
    check("rust-f1", &session("rust-f1", Impl::Rust, "-F 1", Impl::Rust, "-F 1"));
}

/// Level 2 (what's denied kills) and -1 (level 1 with SIGSYS instead of a kill).
#[test]
fn rust_filter_levels_2_and_minus_1() {
    check("rust-f2", &session("rust-f2", Impl::Rust, "-F 2", Impl::Rust, "-F -1"));
}

/// C's with the same filters: that the session and the checks work as they are.
#[test]
fn c_filter_levels() {
    check("c-f1", &session("c-f1", Impl::C, "-F 1", Impl::C, "-F 1"));
}
