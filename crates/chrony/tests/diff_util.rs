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
