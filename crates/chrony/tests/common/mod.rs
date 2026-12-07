//! Differential test harness: run the C reference and the port the same way and
//! compare everything they print.
//!
//! # Running
//!
//! A case is a set of files, a command line, standard input and environment. For each
//! implementation the case's directory `target/difftest/<case>` is emptied, the files
//! are written into it, and the program runs there, so both see the same paths. It runs
//! in new user, mount, network and IPC namespaces (as root of the user namespace), with
//! the fixtures `tests/fixtures/hosts` and `tests/fixtures/resolv.conf` bound onto
//! `/etc/hosts` and `/etc/resolv.conf`: names resolve from the fixture only, and other
//! lookups fail at once (no interface is up), the same for both; the SHM refclock's
//! shared memory segments are the case's own.
//!
//! With `DIFFTEST_KEEP=1` in the environment, each run's output is kept beside the
//! case's directory, as `<case>.c.out`, `<case>.rust.err` and so on.
//!
//! What's compared: the exit status, stdout, and stderr with the log timestamps
//! (`YYYY-MM-DDTHH:MM:SSZ `) removed, and the files the case lists to check.
//!
//! # The programs
//!
//! `chronyd` is the reference's, from `$CHRONY_REFERENCE` (default `../chrony`, built
//! by tools/build-reference.sh), against the port's. The probes (`probe`) are
//! `tests/tools/probe.c` linked with the reference's object files, against the port's
//! `chrony-probe`. `chronyc` is the reference's against the port's; a case with a
//! [`Case::server`] script runs it under `fake-cmdmon`, a scripted command socket that
//! logs the requests to `server.log`, which is compared too.

#![allow(dead_code)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// How long one run may take.
const RUN_TIMEOUT: Duration = Duration::from_secs(20);

pub fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn workspace_dir() -> PathBuf {
    manifest_dir().join("../..").canonicalize().unwrap()
}

/// The C reference tree.
pub fn reference_dir() -> PathBuf {
    std::env::var_os("CHRONY_REFERENCE").map_or_else(|| workspace_dir().join("../chrony"), PathBuf::from)
}

/// The implementations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Impl {
    C,
    Rust,
}

/// A program of the tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prog {
    Chronyd,
    Chronyc,
    Probe,
}

/// The reference's object files the C probe links with.
const PROBE_OBJECTS: &[&str] = &[
    "conf.o",
    "cmdparse.o",
    "util.o",
    "logging.o",
    "memory.o",
    "array.o",
    "nameserv.o",
    "keys.o",
    "hash_nettle.o",
    "cmac_nettle.o",
    "pktlength.o",
    "getdate.o",
    "regress.o",
    "quantiles.o",
    "addrfilt.o",
    "sourcestats.o",
    "samplefilt.o",
];

/// Build the C probe once (per test process) into target/difftest/.tools.
fn c_probe() -> &'static Path {
    static PROBE: OnceLock<PathBuf> = OnceLock::new();
    PROBE.get_or_init(|| {
        let reference = reference_dir();
        assert!(
            reference.join("chronyd").exists(),
            "no C reference at {} (run tools/build-reference.sh)",
            reference.display()
        );
        let dir = workspace_dir().join("target/difftest/.tools");
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("probe");
        // Build under a unique name and rename, as test processes run at once.
        let tmp = dir.join(format!("probe.{}", std::process::id()));
        let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
        let status = Command::new(cc)
            .args(["-O2", "-ffp-contract=off", "-pthread", "-Wall", "-Werror", "-o"])
            .arg(&tmp)
            .arg("-I")
            .arg(&reference)
            .arg(manifest_dir().join("tests/tools/probe.c"))
            .args(PROBE_OBJECTS.iter().map(|o| reference.join(o)))
            .args(["-lnettle", "-lm"])
            .status()
            .unwrap();
        assert!(status.success(), "building the C probe failed");
        std::fs::rename(&tmp, &out).unwrap();
        out
    })
}

/// The program to run.
pub fn binary(imp: Impl, prog: Prog) -> PathBuf {
    match (imp, prog) {
        (Impl::C, Prog::Chronyd) => reference_dir().join("chronyd"),
        (Impl::C, Prog::Chronyc) => reference_dir().join("chronyc"),
        (Impl::Rust, Prog::Chronyc) => PathBuf::from(env!("CARGO_BIN_EXE_chronyc")),
        (Impl::C, Prog::Probe) => c_probe().to_path_buf(),
        (Impl::Rust, Prog::Chronyd) => PathBuf::from(env!("CARGO_BIN_EXE_chronyd")),
        (Impl::Rust, Prog::Probe) => PathBuf::from(env!("CARGO_BIN_EXE_chrony-probe")),
    }
}

/// A test case.
#[derive(Debug, Clone, Default)]
pub struct Case {
    pub name: String,
    pub prog: Option<Prog>,
    /// Files to create in the case's directory: relative path, contents, mode.
    pub files: Vec<(String, Vec<u8>, u32)>,
    /// Directories to create, with their modes.
    pub dirs: Vec<(String, u32)>,
    pub args: Vec<Vec<u8>>,
    pub stdin: Vec<u8>,
    pub env: Vec<(String, String)>,
    /// Files whose contents (or absence) are compared after the run.
    pub check: Vec<String>,
    /// Run outside the sandbox (as the invoking user).
    pub no_sandbox: bool,
    /// A `fake-cmdmon` script to run the program under.
    pub server: Option<Vec<u8>>,
    /// Standard output to /dev/full (every write fails), not captured.
    pub stdout_full: bool,
}

impl Case {
    pub fn new(name: &str, prog: Prog) -> Case {
        Case { name: name.to_string(), prog: Some(prog), ..Case::default() }
    }

    pub fn file(mut self, path: &str, contents: impl AsRef<[u8]>) -> Case {
        self.files.push((path.to_string(), contents.as_ref().to_vec(), 0o644));
        self
    }

    pub fn file_mode(mut self, path: &str, contents: impl AsRef<[u8]>, mode: u32) -> Case {
        self.files.push((path.to_string(), contents.as_ref().to_vec(), mode));
        self
    }

    pub fn dir(mut self, path: &str, mode: u32) -> Case {
        self.dirs.push((path.to_string(), mode));
        self
    }

    pub fn arg(mut self, a: impl AsRef<[u8]>) -> Case {
        self.args.push(a.as_ref().to_vec());
        self
    }

    pub fn args<A: AsRef<[u8]>>(mut self, a: impl IntoIterator<Item = A>) -> Case {
        self.args.extend(a.into_iter().map(|x| x.as_ref().to_vec()));
        self
    }

    pub fn stdin(mut self, s: impl AsRef<[u8]>) -> Case {
        self.stdin = s.as_ref().to_vec();
        self
    }

    pub fn env(mut self, k: &str, v: &str) -> Case {
        self.env.push((k.to_string(), v.to_string()));
        self
    }

    pub fn check(mut self, path: &str) -> Case {
        self.check.push(path.to_string());
        self
    }

    pub fn no_sandbox(mut self) -> Case {
        self.no_sandbox = true;
        self
    }

    /// Write standard output to /dev/full.
    pub fn stdout_full(mut self) -> Case {
        self.stdout_full = true;
        self
    }

    /// Run under `fake-cmdmon` with this script (see `src/bin/fake_cmdmon.rs`); its
    /// request log, `server.log`, is checked.
    pub fn server(mut self, script: impl AsRef<[u8]>) -> Case {
        self.server = Some(script.as_ref().to_vec());
        self.check.push("server.log".to_string());
        self
    }

    /// The case's directory (`@T@` in arguments, files and environment stands for it).
    pub fn dir_path(&self) -> PathBuf {
        workspace_dir().join("target/difftest").join(&self.name)
    }
}

/// What a run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
    pub files: Vec<(String, Option<String>)>,
    /// Everything in the case's directory afterwards: path, type and mode.
    pub listing: Vec<String>,
}

fn list_tree(root: &Path, dir: &Path, out: &mut Vec<String>) {
    use std::os::unix::fs::MetadataExt;
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
        let kind = if m.is_dir() {
            'd'
        } else if m.file_type().is_symlink() {
            'l'
        } else {
            'f'
        };
        out.push(format!("{} {kind} {:o}", p.strip_prefix(root).unwrap().display(), m.mode() & 0o7777));
        if m.is_dir() {
            list_tree(root, &p, out);
        }
    }
}

fn subst(s: &[u8], t: &Path) -> Vec<u8> {
    let t = t.as_os_str().as_encoded_bytes();
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i..].starts_with(b"@T@") {
            out.extend_from_slice(t);
            i += 3;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

/// Remove the timestamps chrony puts before its messages on stderr.
pub fn strip_timestamps(s: &str) -> String {
    s.lines()
        .map(|l| {
            let b = l.as_bytes();
            let stamped = b.len() >= 21
                && b[..20].iter().enumerate().all(|(i, &c)| match i {
                    4 | 7 => c == b'-',
                    10 => c == b'T',
                    13 | 16 => c == b':',
                    19 => c == b'Z',
                    _ => c.is_ascii_digit(),
                })
                && b[20] == b' ';
            if stamped { &l[21..] } else { l }
        })
        .fold(String::new(), |mut a, l| {
            a.push_str(l);
            a.push('\n');
            a
        })
}

fn bytes_os(b: Vec<u8>) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt;
    std::ffi::OsString::from_vec(b)
}

/// Run the case with one implementation.
pub fn run(case: &Case, imp: Impl) -> Outcome {
    use std::os::unix::fs::PermissionsExt;

    let t = case.dir_path();
    if t.exists() {
        // Make everything removable first (cases make unreadable directories).
        let _ = Command::new("chmod").args(["-R", "u+rwx"]).arg(&t).status();
        std::fs::remove_dir_all(&t).unwrap();
    }
    std::fs::create_dir_all(&t).unwrap();
    for (d, _) in &case.dirs {
        std::fs::create_dir_all(t.join(d)).unwrap();
    }
    for (path, contents, mode) in &case.files {
        let p = t.join(path);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, subst(contents, &t)).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(*mode)).unwrap();
    }
    for (d, mode) in &case.dirs {
        std::fs::set_permissions(t.join(d), std::fs::Permissions::from_mode(*mode)).unwrap();
    }

    let prog = binary(imp, case.prog.expect("a program"));
    // The command line before the case's arguments.
    let mut launch: Vec<std::ffi::OsString> = Vec::new();
    if let Some(script) = &case.server {
        std::fs::write(t.join("server.script"), subst(script, &t)).unwrap();
        launch.push(PathBuf::from(env!("CARGO_BIN_EXE_fake-cmdmon")).into());
        launch.push(t.join("server.script").into());
    }
    launch.push(prog.clone().into());
    let mut cmd = if case.no_sandbox {
        let mut c = Command::new(&launch[0]);
        c.args(&launch[1..]);
        c
    } else {
        let fixtures = manifest_dir().join("tests/fixtures");
        let mut c = Command::new("unshare");
        c.args(["--user", "--map-root-user", "--net", "--mount", "--ipc", "sh", "-c"])
            .arg("mount --bind \"$1\" /etc/hosts && mount --bind \"$2\" /etc/resolv.conf && shift 2 && exec \"$@\"")
            .arg("sh")
            .arg(fixtures.join("hosts"))
            .arg(fixtures.join("resolv.conf"))
            .args(&launch);
        c
    };
    // argv[0] is the program's path; chronyd prints it in its usage.
    cmd.args(case.args.iter().map(|a| bytes_os(subst(a, &t))))
        .current_dir(&t)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .stdin(Stdio::piped())
        .stdout(if case.stdout_full {
            Stdio::from(std::fs::File::create("/dev/full").unwrap())
        } else {
            Stdio::piped()
        })
        .stderr(Stdio::piped());
    for (k, v) in &case.env {
        cmd.env(k, bytes_os(subst(v.as_bytes(), &t)));
    }

    let mut child = cmd.spawn().unwrap();
    let stdin = case.stdin.clone();
    let mut pipe = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        let _ = pipe.write_all(&stdin);
    });
    let reader = |mut r: Box<dyn std::io::Read + Send>| {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = r.read_to_end(&mut v);
            v
        })
    };
    let out_t = match child.stdout.take() {
        Some(o) => reader(Box::new(o)),
        None => std::thread::spawn(Vec::new),
    };
    let err_t = reader(Box::new(child.stderr.take().unwrap()));

    // A hang is a failure, reported as such rather than stalling the suite.
    let deadline = Instant::now() + RUN_TIMEOUT;
    let mut timed_out = false;
    let exit = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            timed_out = true;
            break child.wait().unwrap();
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    writer.join().unwrap();
    let stdout = out_t.join().unwrap();
    let stderr = err_t.join().unwrap();

    use std::os::unix::process::ExitStatusExt;
    let status = if timed_out { -1 } else { exit.code().unwrap_or_else(|| 128 + exit.signal().unwrap_or(0)) };
    let out = (stdout, stderr);
    let prog_s = prog.to_string_lossy().into_owned();
    let norm = |b: &[u8]| String::from_utf8_lossy(b).replace(&prog_s, "PROG");

    let files = case
        .check
        .iter()
        .map(|f| (f.clone(), std::fs::read(t.join(f)).ok().map(|b| String::from_utf8_lossy(&b).into_owned())))
        .collect();

    let mut listing = Vec::new();
    list_tree(&t, &t, &mut listing);
    listing.sort();

    let mut stderr = strip_timestamps(&norm(&out.1));
    if timed_out {
        stderr.push_str(&format!("[timed out after {}s]\n", RUN_TIMEOUT.as_secs()));
    }
    let outcome = Outcome { status, stdout: norm(&out.0), stderr, files, listing };
    // DIFFTEST_KEEP=1 keeps what each run printed, to look at.
    if std::env::var_os("DIFFTEST_KEEP").is_some() {
        let tag = if imp == Impl::C { "c" } else { "rust" };
        let base = t.with_extension(tag);
        std::fs::write(base.with_extension(format!("{tag}.out")), &outcome.stdout).unwrap();
        std::fs::write(
            base.with_extension(format!("{tag}.err")),
            format!("status {}\n{}", outcome.status, outcome.stderr),
        )
        .unwrap();
    }
    outcome
}

/// Run the case with both implementations and compare; on a difference, the failure
/// message shows both.
pub fn compare(case: &Case) -> Outcome {
    let c = run(case, Impl::C);
    let r = run(case, Impl::Rust);
    if c != r {
        panic!(
            "case {}: the port differs\n--- C ---\nstatus {}\nstdout:\n{}\nstderr:\n{}\nfiles: {:?}\nlisting: {:?}\n--- Rust ---\nstatus {}\nstdout:\n{}\nstderr:\n{}\nfiles: {:?}\nlisting: {:?}\n",
            case.name,
            c.status,
            c.stdout,
            c.stderr,
            c.files,
            c.listing,
            r.status,
            r.stdout,
            r.stderr,
            r.files,
            r.listing
        );
    }
    c
}

/// Compare a list of cases, reporting every differing one before failing.
pub fn compare_all(cases: &[Case]) {
    let mut failed = Vec::new();
    for case in cases {
        if let Err(e) = std::panic::catch_unwind(|| compare(case)) {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            eprintln!("{msg}");
            failed.push(case.name.clone());
        }
    }
    assert!(failed.is_empty(), "{} of {} cases differ: {:?}", failed.len(), cases.len(), failed);
}
