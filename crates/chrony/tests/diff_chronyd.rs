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

/// Reference clocks at start-up: unknown drivers and the ones not compiled in,
/// options a driver doesn't know, the checks of `tai` and of the RTC driver, devices
/// and sockets that can't be opened (fatal unless `optional`), an RTC that falls back
/// to polling, and the refclocks that start, run and are finalized.
#[test]
fn refclocks() {
    let run =
        |name: &str, refclocks: &str| chronyd(name, &format!("{CONF}{refclocks}\n")).args(["-x", "-d", "-t", "0"]);
    compare_all(&[
        run("refclock-unknown", "refclock XYZ 0"),
        run("refclock-pps", "refclock PPS /dev/pps0"),
        run("refclock-sensor", "refclock SENSOR nmea0"),
        run("refclock-tai", "refclock SOCK @T@/run/r.sock tai"),
        run("refclock-rtc-rtcsync", "refclock RTC /dev/rtc0\nrtcsync"),
        run("refclock-rtc-rtcfile", "rtcfile @T@/rtc\nrtcdevice @T@/nosuch/rtc\nrefclock RTC /dev/rtc0"),
        run("refclock-option-bad", "refclock SOCK @T@/run/r.sock:bogus"),
        run("refclock-option-prefix", "refclock SHM 0:permx=0644"),
        run("refclock-option-empty", "refclock SHM 0::perm=0644:"),
        run("refclock-sock-missing", "refclock SOCK @T@/nosuch/r.sock"),
        run("refclock-sock-optional", "refclock SOCK @T@/nosuch/r.sock optional\nrefclock SOCK @T@/run/r.sock"),
        run("refclock-sock", "refclock SOCK @T@/run/a.sock\nrefclock SOCK @T@/run/b.sock refid B pps"),
        run(
            "refclock-shm",
            "refclock SHM 0\nrefclock SHM 1:perm=0640 dpoll 2 poll 1\nrefclock SHM 2:perm=0777:perm=0600\nrefclock SHM 3:perm=0600:",
        ),
        run("refclock-phc-missing", "refclock PHC @T@/nosuch/ptp0"),
        run("refclock-phc-iface", "refclock PHC lo:nocrossts optional\nrefclock PHC eth9:extpps:pin=1 optional"),
        run("refclock-rtc-missing", "refclock RTC @T@/nosuch/rtc"),
        run("refclock-rtc-polling", "refclock RTC /dev/null:utc dpoll 0 poll 0"),
        run(
            "refclock-locks",
            "refclock SOCK @T@/run/a.sock local\nrefclock SOCK @T@/run/b.sock lock SOC0\nrefclock SOCK @T@/run/c.sock lock SOC2\nrefclock SOCK @T@/run/d.sock lock XXXX",
        ),
        run("refclock-lock-polled", "refclock SHM 0 dpoll 5\nrefclock SHM 1 lock SHM0 maxlockage 4 rate 2"),
    ]);
}

/// An Ed25519 key and a self-signed certificate for `localhost` (2020 to 2040),
/// from the deterministic certtool stand-in of the simulations.
fn nts_key_and_cert() -> &'static (Vec<u8>, Vec<u8>) {
    static FILES: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    FILES.get_or_init(|| {
        let dir = workspace_dir().join(format!("target/difftest/.nts.{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("cert.cfg"),
            "cn = \"localhost\"\ndns_name = \"localhost\"\nip_address = \"127.0.0.1\"\nserial = 001\n\
             activation_date = \"2020-01-01 00:00:00 UTC\"\nexpiration_date = \"2040-01-01 00:00:00 UTC\"\n\
             signing_key\nencryption_key\n",
        )
        .unwrap();
        let certtool = manifest_dir().join("tests/tools/certtool");
        let run = |args: &[&str]| {
            let status = std::process::Command::new(&certtool).args(args).current_dir(&dir).status().unwrap();
            assert!(status.success(), "certtool {args:?} failed");
        };
        run(&["--generate-privkey", "--key-type=ed25519", "--outfile", "server.key"]);
        run(&[
            "--generate-self-signed",
            "--load-privkey",
            "server.key",
            "--template",
            "cert.cfg",
            "--outfile",
            "server.crt",
        ]);
        let files = (std::fs::read(dir.join("server.key")).unwrap(), std::fs::read(dir.join("server.crt")).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
        files
    })
}

/// NTS at start-up: server certificates and keys (missing, unreadable, garbage,
/// mismatched counts, world-readable), the server keys of `ntsdumpdir` (good, old
/// format, and every way the file can be bad), a client's dumped cookies (loaded,
/// then saved again on exit, or rejected), NTS with peers, and the system call
/// filter levels (`-F`), with the privops helper resolving names at level 1.
#[test]
fn nts() {
    let (key, cert) = nts_key_and_cert();
    let run = |name: &str, conf: &str| chronyd(name, &format!("{CONF}{conf}\n")).args(["-x", "-d", "-t", "0"]);
    let server = |name: &str, conf: &str| {
        run(name, &format!("ntsserverkey @T@/server.key\nntsservercert @T@/server.crt\n{conf}"))
            .file_mode("server.key", key, 0o600)
            .file("server.crt", cert)
    };
    // The server keys file: its header, then four keys (ID, key, algorithm)
    let keys = |header: &str, lines: &[&str]| {
        format!("{header}{}", lines.iter().map(|l| format!("{l}\n")).collect::<String>())
    };
    let k = |id: &str, alg: u32| {
        let len = if alg == 15 { 64 } else { 32 };
        format!("{id} {} {alg}", "ab".repeat(len / 2))
    };
    let good_keys =
        keys("NKS1\n100.0\n", &[&k("1A2B3C01", 15), &k("1A2B3C02", 15), &k("1A2B3C03", 30), &k("1A2B3C04", 15)]);
    // Loaded (and saved as they are), or rejected (and random keys saved: the file
    // isn't compared)
    let loaded = |name: &str, contents: &str| {
        server(name, "ntsdumpdir @T@/dump\nntsprocesses 0").file("dump/ntskeys", contents).check("dump/ntskeys")
    };
    let rejected =
        |name: &str, contents: &str| server(name, "ntsdumpdir @T@/dump\nntsprocesses 0").file("dump/ntskeys", contents);
    let four = |ids: [&str; 4], algs: [u32; 4]| {
        let lines: Vec<String> = ids.iter().zip(algs).map(|(id, alg)| k(id, alg)).collect();
        keys("NKS1\n1.0\n", &lines.iter().map(String::as_str).collect::<Vec<_>>())
    };
    // A client's dumped cookies: identifier, name, time, NTP address and port,
    // context (ID, algorithm, S2C and C2S keys), then the cookies
    let cookies = |body: &str| format!("NNC0\n192.0.2.7\n1700000000.0\n192.0.2.7 123\n{body}");
    let context = format!("5 15 {} {}\n", "11".repeat(32), "22".repeat(32));
    let client = |name: &str, contents: &str| {
        run(name, "server 192.0.2.7 nts\nntsdumpdir @T@/dump")
            .file("dump/192.0.2.7.nts", contents)
            .check("dump/192.0.2.7.nts")
    };
    compare_all(&[
        // Server certificates and keys
        server("nts-server", "ntsprocesses 0"),
        server("nts-server-helpers", "ntsprocesses 2"),
        // (without helpers, whose messages could come in any order with the main
        // process's)
        run("nts-key-missing", "ntsserverkey @T@/nosuch.key\nntsservercert @T@/nosuch.crt\nntsprocesses 0"),
        run("nts-cert-only", "ntsservercert @T@/server.crt").file("server.crt", cert),
        run("nts-key-only", "ntsserverkey @T@/server.key").file_mode("server.key", key, 0o600),
        server("nts-two-certs", "ntsservercert @T@/server.crt\nntsprocesses 0"),
        run("nts-garbage", "ntsserverkey @T@/server.key\nntsservercert @T@/server.crt\nntsprocesses 0")
            .file_mode("server.key", "garbage\n", 0o600)
            .file("server.crt", "garbage\n"),
        run("nts-key-world-readable", "ntsserverkey @T@/server.key\nntsservercert @T@/server.crt\nntsprocesses 0")
            .file_mode("server.key", key, 0o644)
            .file("server.crt", cert),
        run("nts-swapped", "ntsserverkey @T@/server.crt\nntsservercert @T@/server.key\nntsprocesses 0")
            .file_mode("server.key", key, 0o600)
            .file("server.crt", cert),
        server("nts-port-zero", "ntsport 0\nntsprocesses 0"),
        server("nts-trusted-missing", "ntstrustedcerts @T@/nosuch.crt\nntsprocesses 0"),
        // The server keys file
        loaded("nts-keys-good", &good_keys),
        loaded("nts-keys-old", &{
            let line = |id: &str| format!("{id} {}", "cd".repeat(32));
            let lines = [line("1A2B3C01"), line("1A2B3C02"), line("1A2B3C03"), line("1A2B3C04")];
            keys("NKS0\n15 100.0\n", &lines.iter().map(String::as_str).collect::<Vec<_>>())
        }),
        loaded(
            "nts-keys-negative-age",
            &four(["00000001", "00000002", "00000003", "00000004"], [15; 4]).replace("1.0", "-5.0"),
        ),
        loaded("nts-keys-wrapping-ids", &four(["FFFFFFFE", "FFFFFFFF", "00000000", "00000001"], [15; 4])),
        loaded(
            "nts-keys-five",
            &format!("{}{}\n", four(["00000001", "00000002", "00000003", "00000004"], [15; 4]), k("00000005", 15)),
        ),
        rejected("nts-keys-bad-header", &good_keys.replace("NKS1", "NKS2")),
        rejected("nts-keys-bad-age", &good_keys.replace("100.0", "x")),
        rejected("nts-keys-three", &keys("NKS1\n1.0\n", &[&k("00000001", 15), &k("00000002", 15), &k("00000003", 15)])),
        rejected("nts-keys-bad-sequence", &four(["00000001", "00000003", "00000004", "00000005"], [15; 4])),
        rejected("nts-keys-bad-algorithm", &four(["00000001", "00000002", "00000003", "00000004"], [15, 99, 15, 15])),
        rejected(
            "nts-keys-short-key",
            &four(["00000001", "00000002", "00000003", "00000004"], [15; 4]).replace(&"ab".repeat(32), "abcd"),
        ),
        rejected("nts-keys-bad-id", &four(["xyz", "00000002", "00000003", "00000004"], [15; 4])),
        rejected(
            "nts-keys-extra-word",
            &four(["00000001", "00000002", "00000003", "00000004"], [15; 4]).replace(" 15\n0000", " 15 x\n0000"),
        ),
        rejected("nts-keys-empty", ""),
        server("nts-keys-saved", "ntsdumpdir @T@/dump\nntsprocesses 0").dir("dump", 0o700),
        server("nts-keys-unsaved", "ntsdumpdir @T@/nosuch/dump\nntsprocesses 0"),
        server("nts-keys-no-rotation", "ntsdumpdir @T@/dump\nntsrotate 0\nntsprocesses 0")
            .file("dump/ntskeys", &good_keys)
            .check("dump/ntskeys"),
        // A client's dumped cookies
        client("nts-cookies", &cookies(&format!("{context}{}\n{}\n", "aa".repeat(100), "bb".repeat(100)))),
        client("nts-cookies-nine", &cookies(&format!("{context}{}", format!("{}\n", "cc".repeat(64)).repeat(9)))),
        client("nts-cookies-none", &cookies(&context)),
        client(
            "nts-cookies-other-name",
            &cookies(&format!("{context}{}\n", "aa".repeat(10))).replacen("192.0.2.7\n1700", "192.0.2.8\n1700", 1),
        ),
        // (a context from the future is taken as made now, so the saved file has the
        // time of the run)
        run("nts-cookies-future", "server 192.0.2.7 nts\nntsdumpdir @T@/dump").file(
            "dump/192.0.2.7.nts",
            cookies(&format!("{context}{}\n", "aa".repeat(10))).replace("1700000000.0", "4000000000.0"),
        ),
        client(
            "nts-cookies-other-address",
            &cookies(&format!("{context}{}\n", "aa".repeat(10))).replace("192.0.2.7 123", "192.0.2.9 4123"),
        ),
        client("nts-cookies-bad-header", &cookies(&format!("{context}{}\n", "aa".repeat(10))).replace("NNC0", "NNC1")),
        client(
            "nts-cookies-bad-address",
            &cookies(&format!("{context}{}\n", "aa".repeat(10))).replace("192.0.2.7 123", "nosuch 123"),
        ),
        client(
            "nts-cookies-key-lengths",
            &cookies(&format!("5 15 {} {}\n{}\n", "11".repeat(32), "22".repeat(16), "aa".repeat(10))),
        ),
        client(
            "nts-cookies-gcm",
            &cookies(&format!("5 30 {} {}\n{}\n", "11".repeat(16), "22".repeat(16), "aa".repeat(10))),
        ),
        client(
            "nts-cookies-bad-algorithm",
            &cookies(&format!("5 99 {} {}\n{}\n", "11".repeat(16), "22".repeat(16), "aa".repeat(10))),
        ),
        client("nts-cookies-odd-hex", &cookies(&format!("{context}{}a\n", "aa".repeat(10)))),
        client("nts-cookies-two-words", &cookies(&format!("{context}aa bb\n"))),
        client("nts-cookies-long", &cookies(&format!("{context}{}\n", "aa".repeat(300)))),
        client("nts-cookies-truncated", "NNC0\n192.0.2.7\n"),
        // NTS sources, with peers
        run("nts-peer", "peer 192.0.2.7 nts"),
        run("nts-sources", "server 192.0.2.7 nts ntsport 4461 certset 1\npool ntp1.test nts maxntsretry 3"),
        // The system call filter
        run("scfilter-1", "server ntp1.test").args(["-F", "1"]),
        run("scfilter-2", "server ntp1.test").args(["-F", "2"]),
        run("scfilter-minus-1", "").args(["-F", "-1"]),
        run("scfilter-minus-2", "").args(["-F", "-2"]),
        run("scfilter-3", "").args(["-F", "3"]),
        run("scfilter-mailonchange", "mailonchange root@localhost 1.0").args(["-F", "1"]),
        server("scfilter-nts", "ntsprocesses 2").args(["-F", "1"]),
    ]);

    // What the cases above must have done, so they can't pass by both sides
    // failing the same way
    let file = |o: &Outcome, path: &str| {
        o.files.iter().find(|(p, _)| p == path).and_then(|(_, c)| c.clone()).unwrap_or_default()
    };
    let o = compare(&loaded("nts-keys-good", &good_keys));
    assert!(o.stderr.contains("Loaded server NTS keys"), "{}", o.stderr);
    assert!(file(&o, "dump/ntskeys").contains(&k("1A2B3C03", 30).to_uppercase()), "{:?}", o.files);
    let o = compare(&rejected(
        "nts-keys-truncated",
        &four(["00000001", "00000002", "00000003", "00000004"], [15; 4])[..40],
    ));
    assert!(o.stderr.contains("Could not load server NTS keys"), "{}", o.stderr);
    let o =
        compare(&client("nts-cookies", &cookies(&format!("{context}{}\n{}\n", "aa".repeat(100), "bb".repeat(100)))));
    assert!(
        file(&o, "dump/192.0.2.7.nts").ends_with(&format!("{}\n{}\n", "AA".repeat(100), "BB".repeat(100))),
        "{:?}",
        o.files
    );
    let o = compare(&run("scfilter-1", "server ntp1.test").args(["-F", "1"]));
    assert!(o.stderr.contains("Loaded seccomp filter (level 1)"), "{}", o.stderr);
}
