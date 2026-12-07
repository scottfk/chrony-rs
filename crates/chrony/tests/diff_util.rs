//! The support functions (util.c, cmdparse.c, nameserv.c) through the probes: one call
//! per line of tests/fixtures/util.txt.

mod common;

use common::{Case, Prog, compare, compare_all};

#[test]
fn util_script() {
    let script = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/util.txt")).unwrap();
    let o = compare(&Case::new("util_script", Prog::Probe).arg("util").stdin(&script));
    // Every line ran.
    assert_eq!(o.status, 0);
    assert!(o.stdout.lines().count() >= script.split(|&b| b == b'\n').filter(|l| !l.is_empty()).count());
}

#[test]
fn util_long_lines() {
    let long = "x".repeat(2050);
    let cases = [
        format!("normalize {long}\n"),
        format!("split {long} b c\n"),
        format!("ntpsrc {}\n", "y".repeat(1500)),
        format!("key 1 MD5 {}\n", "z".repeat(1900)),
    ];
    let cases: Vec<Case> = cases
        .iter()
        .enumerate()
        .map(|(i, s)| Case::new(&format!("util_long_{i}"), Prog::Probe).arg("util").stdin(s))
        .collect();
    compare_all(&cases);
}

/// candm.h's structs (every size and offset) and pktlength.c's lengths.
#[test]
fn candm_layout() {
    let o = compare(&Case::new("candm_layout", Prog::Probe).arg("layout"));
    assert!(o.stdout.contains("CMD_Request size 896"));
}

/// get_date() of each line of tests/fixtures/getdate.txt, in time zones with and
/// without DST and with odd offsets, from base times around the time_t edges.
#[test]
fn getdate_corpus() {
    let lines = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/getdate.txt")).unwrap();
    let mut cases = Vec::new();
    for tz in ["UTC", "America/New_York", "Europe/London", "Australia/Lord_Howe", "Asia/Kolkata", "Pacific/Kiritimati"]
    {
        for now in ["1764979200", "0", "-86400", "2147483000", "1711846800"] {
            let name = format!("getdate_{}_{now}", tz.replace('/', "_"));
            cases.push(Case::new(&name, Prog::Probe).args(["getdate", now]).env("TZ", tz).stdin(&lines));
        }
    }
    compare_all(&cases);
}

/// get_date() of random sequences of its tokens.
#[test]
fn getdate_fuzz() {
    const VOC: &[&str] = &[
        "12",
        "1",
        "0",
        "99",
        "2025",
        "100",
        "1230",
        "20251231",
        "-5",
        "+3",
        "-0100",
        "+0530",
        ":",
        "/",
        ",",
        "-",
        "+",
        "am",
        "pm",
        "a.m.",
        "jan",
        "sept.",
        "june",
        "monday",
        "tues",
        "next",
        "last",
        "third",
        "ago",
        "year",
        "months",
        "week",
        "day",
        "hours",
        "min",
        "secs",
        "utc",
        "edt",
        "bst",
        "cet",
        "z",
        "x",
        "dst",
        "now",
        "today",
        "tomorrow",
        "foo",
        "(x)",
        "(",
        ".",
        " ",
        "\t",
        "2147483647",
        "4294967296",
        "yesterday",
        "this",
        "twelfth",
        "Fortnights",
        "NZDT",
        "e.s.t",
    ];
    let mut seed: u64 = 0x2001;
    let mut rand = |n: usize| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) as usize % n
    };
    let mut input = String::new();
    for _ in 0..20000 {
        let sep = if rand(3) == 0 { "" } else { " " };
        let n = 1 + rand(8);
        let parts: Vec<&str> = (0..n).map(|_| VOC[rand(VOC.len())]).collect();
        input.push_str(&parts.join(sep));
        input.push('\n');
    }
    let o = compare(
        &Case::new("getdate_fuzz", Prog::Probe)
            .args(["getdate", "1764979200"])
            .env("TZ", "America/New_York")
            .stdin(&input),
    );
    // A good share of them must parse, or the fuzz isn't reaching the actions.
    assert!(o.stdout.lines().filter(|l| *l != "-1").count() > 2000);
}

/// regress.c's regressions and medians and a quantiles.c instance on generated data
/// (lines, noise, outliers, repeated x values, extra samples for the runs test).
#[test]
fn regress_and_quantiles() {
    let cases: Vec<Case> = ["1", "7", "42", "1000003", "18446744073709551557"]
        .iter()
        .map(|seed| Case::new(&format!("regress_{seed}"), Prog::Probe).args(["regress", seed, "400"]))
        .collect();
    compare_all(&cases);
}

/// addrfilt.c's tables: random allow/deny (with and without their children) of
/// IPv4 and IPv6 subnets of every prefix length, checked at random addresses near
/// the subnets and for any allowed address.
#[test]
fn addrfilt_fuzz() {
    let mut x: u64 = 0x2545f4914f6cdd1d;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut cases = Vec::new();
    for round in 0..8 {
        let mut script = String::new();
        for _ in 0..400 {
            let r = next();
            let v6 = r % 3 == 0;
            // Addresses from a small pool, so the subnets overlap
            let a = (next() % 6) as u8;
            let b = (next() % 4) as u8;
            let addr =
                if v6 { format!("2001:db8:{a}{b}::{}", next() % 3) } else { format!("10.{a}.{b}.{}", next() % 4) };
            let bits = if v6 { next() % 131 } else { next() % 35 };
            let line = match next() % 9 {
                0 => format!("adf allow {addr} {bits}\n"),
                1 => format!("adf allowall {addr} {bits}\n"),
                2 => format!("adf deny {addr} {bits}\n"),
                3 => format!("adf denyall {addr} {bits}\n"),
                4 => format!(
                    "adf {} any {}\n",
                    ["allow", "deny", "allowall", "denyall"][(next() % 4) as usize],
                    next() % 2
                ),
                5 => format!("adf any {}\n", [1, 2, 0, 3][(next() % 4) as usize]),
                6 if next() % 20 == 0 => "adf reset\n".to_string(),
                _ => format!("adf check {addr}\n"),
            };
            script.push_str(&line);
        }
        script.push_str("adf check 192.168.1.1\nadf check ::1\nadf allow bogus 8\nadf check bogus\n");
        cases.push(Case::new(&format!("addrfilt_{round}"), Prog::Probe).arg("util").stdin(script.as_bytes()));
    }
    compare_all(&cases);
}

/// sourcestats.c and samplefilt.c on generated sample streams: regressions over
/// pruned registers and runs samples, fixed and estimated asymmetry, minimum delays,
/// out-of-order and repeated sample times, slews, offset corrections, dispersion,
/// selection, tracking and report data, filtering with every combine ratio, and dump
/// files saved, reloaded and corrupted.
#[test]
fn sourcestats_and_samplefilt() {
    let cases: Vec<Case> = ["1", "3", "4", "7", "42", "99", "1000003", "18446744073709551557"]
        .iter()
        .map(|seed| Case::new(&format!("stats_{seed}"), Prog::Probe).args(["stats", seed, "3000"]))
        .collect();
    compare_all(&cases);
}
