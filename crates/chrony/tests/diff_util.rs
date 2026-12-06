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
