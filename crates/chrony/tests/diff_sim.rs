//! chrony's own simulation scenarios (the reference's `test/simulation`), run under
//! clknetsim with the stratum-1 servers C's `chronyd` and then Rust's. The clients,
//! the other servers and `chronyc` are C's in both runs, so anything a Rust server
//! does differently shows in what the C nodes measure and log.
//!
//! Each run gets a work tree `target/simtest/<c2|rust>/<scenario>/<c|c2|rust>/` (by
//! test, then scenario, then implementation) laid out as the
//! scenarios expect (`../../chronyd`, `../../chronyc`, `../../config.h`), with the
//! scenario and `test.common` copied, unchanged, into `test/simulation/`. What makes
//! two runs comparable:
//!
//! - clknetsim's `CLKNETSIM_RANDOM_SEED` is fixed, so the simulated network and clocks,
//!   and every `getrandom()` and `/dev/urandom` read of the nodes, are the same;
//! - bash's `$RANDOM` is seeded through `BASH_ENV`, and `/dev/urandom` outside the
//!   simulation (105-ntpauth makes its keys with it) is a fixed file, bind-mounted in
//!   a private mount namespace;
//! - `tests/tools/strace-sim.c`, the `CLKNETSIM_CLIENT_WRAPPER`, chooses each node's
//!   `chronyd`, records the choice in `<run>/state/nodes`, and has every `chronyd`
//!   node's packets dumped to `tmp/pcap.<node>.<run>`.
//!
//! Compared: the scenario's output and exit status, and every file it leaves in
//! `tmp/` (the nodes' logs, clknetsim's statistics and frequency/offset logs, the
//! `chronyc` output, the configuration and key files, the packet dumps). A run with
//! Rust must also have started at least one Rust server, so a scenario can't pass by
//! never running the port; the exceptions, scenarios without a stratum-1 server that
//! has no sources, are listed in `NO_STRATUM1_SERVER` (and fail if that changes).
//!
//! Scripted scenarios (`tests/sim/9xx-*`, sharing `tests/sim/script.common`) run
//! along with chrony's: a server and `tests/tools/ntp-script`, a clknetsim node that
//! sends what the scenarios' C clients don't (malformed and hostile packets, MACs,
//! extension fields, interleaved and rate-limited exchanges, remote commands) and
//! prints every response. They must pass with C's server, so a broken script can't
//! compare equal.
//!
//! `SIM_SCENARIOS=REGEX` limits the scenarios (matched against the file name, e.g.
//! `^10[0-5]`); `SIM_JOBS=N` sets how many run at once (default: the CPU count).

mod common;

use common::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

/// clknetsim's seed for every run.
const RANDOM_SEED: &str = "12345";
/// How long one scenario may take (the slowest take a few seconds).
const SCENARIO_TIMEOUT_SECS: u32 = 300;

fn clknetsim_dir() -> PathBuf {
    std::env::var_os("CLKNETSIM_PATH").map_or_else(|| workspace_dir().join("../clknetsim"), PathBuf::from)
}

fn sim_dir() -> PathBuf {
    workspace_dir().join("target/simtest")
}

/// Build the wrapper and write the fixed inputs once (per test process) into
/// target/simtest/.tools.
fn tools() -> &'static Path {
    static TOOLS: OnceLock<PathBuf> = OnceLock::new();
    TOOLS.get_or_init(|| {
        let clknetsim = clknetsim_dir();
        assert!(
            clknetsim.join("clknetsim.so").exists(),
            "no clknetsim at {} (run tools/build-clknetsim.sh)",
            clknetsim.display()
        );
        let pinned = std::fs::read_to_string(workspace_dir().join("tools/CLKNETSIM_COMMIT")).unwrap();
        let head = Command::new("git").arg("-C").arg(&clknetsim).args(["rev-parse", "HEAD"]).output().unwrap();
        let head = String::from_utf8_lossy(&head.stdout);
        assert!(
            head.starts_with(pinned.trim()),
            "clknetsim at {} is {}, not the pinned {}",
            clknetsim.display(),
            head.trim(),
            pinned.trim()
        );

        let dir = sim_dir().join(".tools");
        std::fs::create_dir_all(&dir).unwrap();
        // Build under unique names and rename, as test processes run at once.
        let tmp = dir.join(format!("strace-sim.{}", std::process::id()));
        let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
        let status = Command::new(cc)
            .args(["-O2", "-Wall", "-Wextra", "-Werror", "-o"])
            .arg(&tmp)
            .arg(manifest_dir().join("tests/tools/strace-sim.c"))
            .status()
            .unwrap();
        assert!(status.success(), "building strace-sim failed");
        std::fs::rename(&tmp, dir.join("strace-sim")).unwrap();

        let tmp = dir.join(format!("ntp-script.{}", std::process::id()));
        let status = Command::new(std::env::var("CC").unwrap_or_else(|_| "cc".into()))
            .args(["-O2", "-Wall", "-Wextra", "-Werror", "-o"])
            .arg(&tmp)
            .arg(manifest_dir().join("tests/tools/ntp-script.c"))
            .arg("-lnettle")
            .status()
            .unwrap();
        assert!(status.success(), "building ntp-script failed");
        std::fs::rename(&tmp, dir.join("ntp-script")).unwrap();

        // 4 MiB of splitmix64 output stands in for /dev/urandom.
        let mut state: u64 = 0x5eed_0123_4567_89ab;
        let mut bytes = Vec::with_capacity(4 << 20);
        while bytes.len() < 4 << 20 {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            bytes.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
        }
        let tmp = dir.join(format!("urandom.{}", std::process::id()));
        std::fs::write(&tmp, bytes).unwrap();
        std::fs::rename(&tmp, dir.join("urandom")).unwrap();

        std::fs::write(dir.join("seed.bash"), "RANDOM=12345\n").unwrap();
        dir
    })
}

/// The scripted scenarios (`9xx-*`, with `script.common`), next to chrony's.
fn own_scenario_dir() -> PathBuf {
    manifest_dir().join("tests/sim")
}

/// Where a scenario's file is: chrony's, or ours.
fn scenario_path(name: &str) -> PathBuf {
    let own = own_scenario_dir().join(name);
    if own.exists() { own } else { reference_dir().join("test/simulation").join(name) }
}

/// The scenarios, by file name: chrony's and the scripted ones.
fn scenarios() -> Vec<String> {
    let filter = std::env::var("SIM_SCENARIOS").ok();
    let mut v: Vec<String> = [reference_dir().join("test/simulation"), own_scenario_dir()]
        .iter()
        .flat_map(|d| std::fs::read_dir(d).unwrap())
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.len() > 4 && n.as_bytes()[..3].iter().all(u8::is_ascii_digit) && n.as_bytes()[3] == b'-')
        .filter(|n| filter.as_ref().is_none_or(|f| regex_lite_match(f, n)))
        .collect();
    v.sort();
    v
}

/// A small subset of regular expressions for SIM_SCENARIOS: `^` anchors, `|`
/// separates alternatives, `[...]` is a class of single characters and ranges, `.`
/// is any character. That's enough to pick scenarios by number.
fn regex_lite_match(re: &str, s: &str) -> bool {
    re.split('|').any(|alt| {
        let (anchored, pat) = match alt.strip_prefix('^') {
            Some(p) => (true, p),
            None => (false, alt),
        };
        let starts: Vec<usize> = if anchored { vec![0] } else { (0..=s.len()).collect() };
        starts.into_iter().any(|start| match_at(pat.as_bytes(), &s.as_bytes()[start..]))
    })
}

fn match_at(pat: &[u8], s: &[u8]) -> bool {
    let mut p = 0;
    let mut i = 0;
    while p < pat.len() {
        let Some(&c) = s.get(i) else { return false };
        if pat[p] == b'[' {
            let end = p + pat[p..].iter().position(|&x| x == b']').expect("unclosed [");
            let class = &pat[p + 1..end];
            let mut hit = false;
            let mut k = 0;
            while k < class.len() {
                if k + 2 < class.len() && class[k + 1] == b'-' {
                    hit |= (class[k]..=class[k + 2]).contains(&c);
                    k += 3;
                } else {
                    hit |= class[k] == c;
                    k += 1;
                }
            }
            if !hit {
                return false;
            }
            p = end + 1;
        } else {
            if pat[p] != b'.' && pat[p] != c {
                return false;
            }
            p += 1;
        }
        i += 1;
    }
    true
}

/// The scenarios whose servers all have sources, refclocks or broadcasts (or that
/// have no server), so none is a Rust stratum-1 server until those are ported.
const NO_STRATUM1_SERVER: &[&str] =
    &["104-driftfile", "111-knownclient", "113-leapsecond", "124-tai", "136-broadcast", "138-syncloop"];

/// What a scenario run left.
struct SimRun {
    dir: PathBuf,
    status: i32,
    stdout: String,
    stderr: String,
    /// Every file in tmp/ (sockets left out), by path.
    files: BTreeMap<String, Vec<u8>>,
    /// The wrapper's record: `node N run R c|rust` per chronyd started.
    nodes: String,
}

impl SimRun {
    fn skipped(&self) -> bool {
        self.status == 9
    }
}

fn collect(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd {
        let e = e.unwrap();
        let ft = e.file_type().unwrap();
        let p = e.path();
        if ft.is_dir() {
            collect(root, &p, out);
        } else if ft.is_file() {
            out.insert(p.strip_prefix(root).unwrap().to_string_lossy().into_owned(), std::fs::read(&p).unwrap());
        }
    }
}

/// Run a scenario in `target/simtest/<test>/<name>/<tag>/`.
fn run_scenario(test: &str, name: &str, imp: Impl, tag: &str) -> SimRun {
    let tools = tools();
    let reference = reference_dir();
    let dir = sim_dir().join(test).join(name).join(tag);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    let sim = dir.join("test/simulation");
    let state = dir.join("state");
    std::fs::create_dir_all(&sim).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    for f in ["chronyd", "chronyc", "config.h"] {
        std::os::unix::fs::symlink(reference.join(f), dir.join(f)).unwrap();
    }
    std::fs::copy(reference.join("test/simulation/test.common"), sim.join("test.common")).unwrap();
    std::fs::copy(own_scenario_dir().join("script.common"), sim.join("script.common")).unwrap();
    std::fs::copy(scenario_path(name), sim.join(name)).unwrap();

    // Root in an outer user namespace for the bind mount, then back to our own IDs in
    // an inner one (chronyd would otherwise think it's root).
    let script = r#"mount --bind "$1" /dev/urandom || exit 101
u=$2 g=$3
shift 3
exec unshare --user --map-user="$u" --map-group="$g" -- "$@""#;
    // SAFETY: getuid() and getgid() take nothing.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let out = Command::new("unshare")
        .args(["--user", "--map-root-user", "--mount", "--", "sh", "-c", script, "sh"])
        .arg(tools.join("urandom"))
        .args([uid.to_string(), gid.to_string()])
        .args(["timeout", &SCENARIO_TIMEOUT_SECS.to_string(), "bash"])
        .arg(format!("./{name}"))
        .current_dir(&sim)
        .env("CLKNETSIM_PATH", clknetsim_dir())
        .env("CLKNETSIM_RANDOM_SEED", RANDOM_SEED)
        .env("CLKNETSIM_CLIENT_WRAPPER", tools.join("strace-sim"))
        .env("BASH_ENV", tools.join("seed.bash"))
        .env("SIM_IMPL", if imp == Impl::C { "c" } else { "rust" })
        .env("SIM_C_CHRONYD", binary(Impl::C, Prog::Chronyd))
        .env("SIM_RUST_CHRONYD", binary(Impl::Rust, Prog::Chronyd))
        .env("SIM_STATE", &state)
        .env("SIM_NTP_SCRIPT", tools.join("ntp-script"))
        .env_remove("CLKNETSIM_PCAP_DUMP")
        .output()
        .unwrap();

    let mut files = BTreeMap::new();
    collect(&sim.join("tmp"), &sim.join("tmp"), &mut files);
    SimRun {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        files,
        nodes: std::fs::read_to_string(state.join("nodes")).unwrap_or_default(),
        dir,
    }
}

/// The NTP packets in a pcap dump (nanosecond pcap, Ethernet), as one line each.
fn pcap_packets(b: &[u8]) -> Vec<String> {
    let mut v = Vec::new();
    let mut off = 24;
    while off + 16 <= b.len() {
        let rd = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let (sec, nsec, caplen) = (rd(off), rd(off + 4), rd(off + 8) as usize);
        let data = &b[(off + 16).min(b.len())..(off + 16 + caplen).min(b.len())];
        off += 16 + caplen;
        // Ethernet, then IPv4 (20 bytes, no options) or IPv6 (40), then UDP (8).
        let (ip_len, ethertype) =
            (if data.len() > 14 { data[14] >> 4 } else { 0 }, &data[12.min(data.len())..14.min(data.len())]);
        let l3 = match ip_len {
            4 => 20,
            6 => 40,
            _ => 0,
        };
        let udp = 14 + l3;
        let payload = data.get(udp + 8..).unwrap_or(&[]);
        let ports =
            data.get(udp..udp + 4).map(|p| (u16::from_be_bytes([p[0], p[1]]), u16::from_be_bytes([p[2], p[3]])));
        let hex: String = payload.iter().map(|x| format!("{x:02x}")).collect();
        v.push(format!("{sec}.{nsec:09} type={ethertype:02x?} ports={ports:?} len={} {hex}", payload.len()));
    }
    v
}

/// The first difference between two files, as a few readable lines.
fn describe_difference(path: &str, a: &[u8], b: &[u8]) -> String {
    let (la, lb): (Vec<String>, Vec<String>) = if path.contains("pcap.") {
        (pcap_packets(a), pcap_packets(b))
    } else {
        (
            String::from_utf8_lossy(a).lines().map(str::to_string).collect(),
            String::from_utf8_lossy(b).lines().map(str::to_string).collect(),
        )
    };
    match (0..la.len().max(lb.len())).find(|&i| la.get(i) != lb.get(i)) {
        Some(i) => format!(
            "{path}: first difference at line {}:\n  C:    {}\n  Rust: {}",
            i + 1,
            la.get(i).map_or("(end)", String::as_str),
            lb.get(i).map_or("(end)", String::as_str)
        ),
        None => format!("{path}: differs in bytes only"),
    }
}

/// Every difference between the runs, or none.
fn differences(c: &SimRun, r: &SimRun) -> Vec<String> {
    let mut d = Vec::new();
    if c.status != r.status {
        d.push(format!("exit status: C {} Rust {}", c.status, r.status));
    }
    if c.stdout != r.stdout {
        d.push(describe_difference("output", c.stdout.as_bytes(), r.stdout.as_bytes()));
    }
    if c.stderr != r.stderr {
        d.push(describe_difference("stderr", c.stderr.as_bytes(), r.stderr.as_bytes()));
    }
    for path in c.files.keys().chain(r.files.keys()).collect::<std::collections::BTreeSet<_>>() {
        match (c.files.get(path), r.files.get(path)) {
            (Some(a), Some(b)) if a != b => d.push(describe_difference(path, a, b)),
            (Some(_), None) => d.push(format!("{path}: only in the C run")),
            (None, Some(_)) => d.push(format!("{path}: only in the Rust run")),
            _ => {}
        }
    }
    d
}

/// Run every scenario both ways, `jobs` at a time; the reports of those that differ.
fn run_all(second: Impl) -> (Vec<String>, Vec<String>) {
    let names = scenarios();
    assert!(!names.is_empty(), "no scenarios selected");
    let jobs: usize = std::env::var("SIM_JOBS")
        .ok()
        .and_then(|j| j.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get()));
    // (name, implementation, directory, slot): slot 0 is the C run, 1 the other.
    let second_tag = if second == Impl::C { "c2" } else { "rust" };
    let queue = Mutex::new(
        names
            .iter()
            .flat_map(|n| [(n.clone(), Impl::C, "c", 0), (n.clone(), second, second_tag, 1)])
            .collect::<Vec<_>>(),
    );
    let results = Mutex::new(BTreeMap::new());
    std::thread::scope(|s| {
        for _ in 0..jobs {
            s.spawn(|| {
                loop {
                    let Some((name, imp, tag, slot)) = queue.lock().unwrap().pop() else { break };
                    let run = run_scenario(second_tag, &name, imp, tag);
                    results.lock().unwrap().insert((name, slot), run);
                }
            });
        }
    });
    let results = results.into_inner().unwrap();
    let mut failures = Vec::new();
    let mut summary = Vec::new();
    for name in &names {
        let (c, r) = (&results[&(name.clone(), 0)], &results[&(name.clone(), 1)]);
        let mut d = differences(c, r);
        if own_scenario_dir().join(name).exists() && c.status != 0 {
            d.push(format!("the scripted scenario failed with C's server (status {})", c.status));
        }
        let ran_rust = r.nodes.contains(" rust");
        let c_only = NO_STRATUM1_SERVER.contains(&name.as_str());
        if second == Impl::Rust && !c.skipped() && ran_rust == c_only {
            d.push(if ran_rust {
                format!("a Rust chronyd ran, unlike before (remove {name} from NO_STRATUM1_SERVER)")
            } else {
                format!("no Rust chronyd ran (nodes: {})", r.nodes.trim().replace('\n', "; "))
            });
        }
        let verdict = if c.skipped() && d.is_empty() {
            "skip"
        } else if second == Impl::Rust && c_only && d.is_empty() {
            "same (C servers only)"
        } else if d.is_empty() {
            "same"
        } else {
            "DIFFERENT"
        };
        summary.push(format!("{name}: {verdict}"));
        if !d.is_empty() {
            failures.push(format!(
                "{name} ({} and {}):\n  {}",
                c.dir.display(),
                r.dir.display(),
                d.iter().take(6).cloned().collect::<Vec<_>>().join("\n  ")
            ));
        }
    }
    (summary, failures)
}

fn check(second: Impl) {
    let (summary, failures) = run_all(second);
    eprintln!("{}", summary.join("\n"));
    assert!(failures.is_empty(), "{} of {} scenarios differ:\n{}", failures.len(), summary.len(), failures.join("\n"));
}

/// The baseline: two C runs of every scenario come out the same, which is what makes
/// the comparison with Rust meaningful. (139-nts needs gnutls's certtool and
/// 152-maxtxbuffers a debug build; they skip.)
#[test]
fn scenarios_are_deterministic() {
    check(Impl::C);
}

/// The scenarios with Rust's stratum-1 servers.
#[test]
fn scenarios_with_rust_servers() {
    check(Impl::Rust);
}

#[test]
fn scenario_filter() {
    assert!(regex_lite_match("^10[0-5]", "103-initstepslew"));
    assert!(!regex_lite_match("^10[0-5]", "106-refclock"));
    assert!(regex_lite_match("^001|^139", "139-nts"));
    assert!(regex_lite_match("nts", "139-nts"));
    assert!(!regex_lite_match("^nts", "139-nts"));
}
