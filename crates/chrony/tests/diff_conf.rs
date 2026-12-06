//! The configuration: `chronyd`'s command line and `-p`, and conf.c through the probes
//! (every value the getters return, and what's handed to the other modules).

mod common;

use common::{Case, Prog, compare_all};

/// A configuration using every directive.
const FULL: &[&str] = &[
    "server foo.example iburst minpoll 3 maxdelay 0.3",
    "server ntp1.test",
    "pool unresolved.x maxsources 2",
    "peer 1.2.3.4 key 5 xleave",
    "allow 10/8",
    "allow ntp1.test",
    "deny all 192.168",
    "cmdallow ::1",
    "cmddeny all",
    "refclock PHC /dev/ptp0 poll 2 refid GPS offset 0.5 prefer trust",
    "refclock SHM 0:perm=0600 dpoll -2 filter 32 local rate 2 minsamples 3 maxsamples 9 maxunreach 7 maxlockage 3 lock PPS delay 1e-3 precision 1e-7 maxdispersion 0.1 stratum 2 tai width 0.2 optional pps noselect",
    "broadcast 64 10.0.0.255",
    "broadcast 32 ff02::101 1234",
    "hwtimestamp eth0 minpoll -3 rxfilter ntp",
    "hwtimestamp * nocrossts",
    "hwtimestamp eth1 maxpoll 5 minsamples 3 maxsamples 4 precision 1e-8 txcomp 1e-9 rxcomp 2e-9 rxfilter all",
    "initstepslew 10 192.0.2.1 2001:db8::5 ntp1.test nonexistent.invalid",
    "local stratum 8 orphan",
    "makestep 1.0 3",
    "maxchange 1000 1 2",
    "smoothtime 400 0.001 leaponly",
    "tempcomp /sys/x 30 26000 0.0 0.000183 0.0",
    "ratelimit interval 2 burst 4 kod 3",
    "cmdratelimit leak 4",
    "ntsratelimit interval 5",
    "opencommands tracking ntpdata clients",
    "ntsaeads 15",
    "ntstrustedcerts 3 /etc/x",
    "ntstrustedcerts /etc/y",
    "ntsservercert a",
    "ntsserverkey b",
    "ntsservercert c",
    "ntsserverkey d",
    "mailonchange root@x 0.5",
    "driftfile /var/lib/chrony/drift interval 60",
    "log measurements rawmeasurements tracking statistics selection rtc refclocks tempcomp",
    "bindcmdaddress /",
    "pidfile /",
    "leapsecmode slew",
    "leapsectz right/UTC",
    "leapseclist /usr/share/zoneinfo/leap-seconds.list",
    "authselectmode require",
    "fallbackdrift 16 19",
    "clientloglimit 1000000",
    "acquisitionport 1123",
    "bindacqaddress 192.0.2.3",
    "bindacqaddress ::2",
    "bindaddress 192.0.2.4",
    "bindaddress 2001:db8::4",
    "bindcmdaddress 127.0.0.2",
    "bindcmdaddress ::3",
    "bindacqdevice eth0",
    "bindcmddevice lo",
    "binddevice eth1",
    "clockprecision 1e-8",
    "cmdport 0",
    "combinelimit 2.5",
    "corrtimeratio 4",
    "dscp 46",
    "dumpdir /var/lib/chrony",
    "dumponexit",
    "hwclockfile /etc/adjtime2",
    "hwtstimeout 0.01",
    "keyfile /etc/chrony/chrony.keys",
    "lock_all",
    "logbanner 0",
    "logchange 0.1",
    "logdir /var/log/chrony",
    "manual",
    "maxclockerror 2",
    "maxdistance 5",
    "maxdrift 500",
    "maxjitter 0.5",
    "maxntsconnections 10",
    "maxsamples 30",
    "maxslewrate 1000",
    "maxstratum 10",
    "maxupdateskew 100",
    "maxtxbuffers 100",
    "minsamples 4",
    "minsources 2",
    "minstratum 1",
    "nocerttimecheck 2",
    "noclientlog",
    "nosystemcert",
    "ntpsigndsocket /var/lib/samba/ntp_signd",
    "ntsdumpdir /var/lib/chrony/nts",
    "ntsntpserver ntp.example",
    "ntsport 4461",
    "ntsprocesses 2",
    "ntsrefresh 100",
    "ntsrotate 200",
    "port 1234",
    "ptpdomain 5",
    "ptpport 319",
    "refresh 300",
    "reselectdist 1e-3",
    "rtcautotrim 30",
    "rtcdevice /dev/rtc1",
    "rtcfile /var/lib/chrony/rtc",
    "rtconutc",
    "rtcsync",
    "sched_priority 1",
    "stratumweight 0.01",
    "user chrony",
    "commandkey 1",
    "generatecommandkey",
    "linux_freq_scale 1.0",
    "linux_hz 100",
    "SERVER Mixed.Case",
    "MaxDrift 600",
];

/// Lines each of which is an error (or a warning), alone.
const ERRORS: &[&str] = &[
    "foo",
    "maxdrift",
    "maxdrift 1 2",
    "maxdrift x",
    "maxdrift 5x",
    "maxdrift nan",
    "maxdrift 0x10",
    "port 70000",
    "port -1",
    "port 12x",
    "port 99999999999999999999",
    "port 0x10",
    "port  ",
    "dscp 64",
    "logbanner -1",
    "server",
    "server foo minpoll",
    "server foo badopt",
    "server foo minpoll x",
    "pool foo maxsources 0",
    "peer foo key",
    "refclock",
    "refclock PHC",
    "refclock PHC /dev/x poll",
    "refclock PHC /dev/x poll 99",
    "refclock PHC /dev/x refid TOOLONG",
    "refclock PHC /dev/x bogus 1",
    "refclock PHC /dev/x stratum 16",
    "refclock PHC /dev/x lock \u{ff}",
    "refclock PHC /dev/x refid \u{ff}\u{fe}",
    "refclock PHC /dev/x rate 0",
    "refclock PHC /dev/x offset x",
    "hwtimestamp",
    "hwtimestamp eth0 rxfilter bogus",
    "hwtimestamp eth0 minpoll 99",
    "hwtimestamp eth0 maxpoll 2 minpoll 5",
    "hwtimestamp eth0 bogus",
    "allow 300.1",
    "allow 10/33",
    "allow 1.2.3.4/40",
    "allow ::1/129",
    "allow nonexistent.invalid",
    "deny all foo",
    "cmddeny 10.1.2",
    "log bogus",
    "log",
    "log tracking bogus",
    "local stratum 0",
    "local bogus",
    "local distance x",
    "initstepslew",
    "initstepslew x 1.2.3.4",
    "leapsecmode foo",
    "authselectmode foo",
    "clientloglimit -5",
    "clientloglimit x",
    "fallbackdrift 1",
    "fallbackdrift 1 x",
    "makestep 1",
    "makestep 1 x",
    "makestep x 1",
    "maxchange 1 2",
    "maxchange 1 x 2",
    "mailonchange root",
    "mailonchange root x",
    "ntstrustedcerts x /etc",
    "ntstrustedcerts",
    "opencommands bogus",
    "opencommands",
    "bindaddress foo",
    "bindacqaddress 1.2.3.4 5",
    "bindcmdaddress foo",
    "bindcmdaddress /a /b",
    "broadcast",
    "broadcast x 1.2.3.4",
    "broadcast 10 foo",
    "broadcast 10 1.2.3.4 x",
    "broadcast 10 1.2.3.4 5 6",
    "smoothtime 1",
    "smoothtime 1 2 x",
    "smoothtime x 2",
    "tempcomp /x 1 2",
    "tempcomp /x 1 2 3 4 x",
    "tempcomp a b c d",
    "driftfile",
    "driftfile /x foo 3",
    "driftfile /x interval x",
    "driftfile /x interval 3 4",
    "ratelimit interval 300",
    "ratelimit kod",
    "ratelimit foo 1",
    "cmdratelimit kod 2",
    "ntsratelimit burst x",
    "ntsaeads x",
    "ntsaeads 1 -1",
    "ntsservercert a",
    "include",
    "include /x /y",
    "confdir",
    "confdir /a /b /c /d /e /f /g /h /i /j /k",
    "lock_all x",
    "manual x",
    "user",
    "user a b",
    "keyfile",
    "sched_priority 101",
    "ntsprocesses 1001",
    "maxtxbuffers 1048577",
];

fn probe_conf(name: &str, lines: &[&str]) -> Case {
    Case::new(name, Prog::Probe).arg("conf").args(lines)
}

#[test]
fn conf_defaults() {
    compare_all(&[
        Case::new("conf_defaults", Prog::Probe).arg("conf"),
        Case::new("conf_defaults_client", Prog::Probe).args(["conf", "-c"]),
        Case::new("conf_defaults_print", Prog::Probe).args(["conf", "-p"]),
    ]);
}

#[test]
fn conf_full() {
    let file: String = FULL.iter().map(|l| format!("{l}\n")).collect();
    compare_all(&[
        probe_conf("conf_full_args", FULL),
        Case::new("conf_full_file", Prog::Probe).file("c.conf", &file).args(["conf", "-p", "-f", "c.conf"]),
        Case::new("conf_full_restarted", Prog::Probe).file("c.conf", &file).args(["conf", "-R", "-f", "c.conf"]),
        Case::new("conf_full_client", Prog::Probe).file("c.conf", &file).args(["conf", "-c", "-f", "c.conf"]),
    ]);
}

#[test]
fn conf_errors() {
    let cases: Vec<Case> =
        ERRORS.iter().enumerate().map(|(i, l)| probe_conf(&format!("conf_error_{i}"), &[l])).collect();
    compare_all(&cases);
}

#[test]
fn conf_errors_in_file() {
    let cases: Vec<Case> = ERRORS
        .iter()
        .enumerate()
        .map(|(i, l)| {
            Case::new(&format!("conf_file_error_{i}"), Prog::Probe)
                .file("c.conf", format!("# first\n\nmaxdrift 7\n{l}\nport 1\n"))
                .args(["conf", "-p", "-f", "c.conf"])
        })
        .collect();
    compare_all(&cases);
}

#[test]
fn conf_lines() {
    let long = format!("server {}", "x".repeat(2050));
    let just = format!("server {}", "x".repeat(2040));
    compare_all(&[
        probe_conf("conf_comments", &["# x", "! x", "; x", "% x", "   ", "", "maxdrift 1 # not a comment"]),
        probe_conf("conf_spacing", &["  \tmaxdrift\t \t5  ", "server\ta\t\tiburst"]),
        probe_conf("conf_long_line", &[&long]),
        probe_conf("conf_just_fits", &[&just]),
        Case::new("conf_file_long_line", Prog::Probe)
            .file("c.conf", format!("{long}\n"))
            .args(["conf", "-f", "c.conf"]),
        Case::new("conf_file_no_newline", Prog::Probe).file("c.conf", "maxdrift 3").args(["conf", "-f", "c.conf"]),
        Case::new("conf_file_nul", Prog::Probe)
            .file("c.conf", b"maxdrift 3\0junk\nport 5\n")
            .args(["conf", "-f", "c.conf"]),
        Case::new("conf_file_missing", Prog::Probe).args(["conf", "-f", "missing.conf"]),
        Case::new("conf_file_dir", Prog::Probe).dir("d.conf", 0o755).args(["conf", "-f", "d.conf"]),
    ]);
}

#[test]
fn conf_include() {
    compare_all(&[
        Case::new("conf_include", Prog::Probe)
            .file("main.conf", "maxdrift 1\ninclude @T@/inc/*.conf\nport 7\n")
            .file("inc/b.conf", "maxdrift 2\n")
            .file("inc/a.conf", "server a\ninclude @T@/inc/sub.inc\n")
            .file("inc/sub.inc", "server sub\n")
            .file("inc/c.txt", "bogus\n")
            .args(["conf", "-p", "-f", "main.conf"]),
        Case::new("conf_include_nomatch", Prog::Probe).args(["conf", "include @T@/none/*.conf"]),
        Case::new("conf_include_literal_missing", Prog::Probe).args(["conf", "include @T@/missing.conf"]),
        Case::new("conf_include_loop", Prog::Probe).file("loop.conf", "include @T@/loop.conf\n").args([
            "conf",
            "-f",
            "loop.conf",
        ]),
        Case::new("conf_include_unreadable", Prog::Probe).dir("u", 0o000).args(["conf", "include @T@/u/*"]),
        Case::new("conf_include_error", Prog::Probe)
            .file("main.conf", "include @T@/bad.conf\n")
            .file("bad.conf", "\n\nmaxdrift x\n")
            .args(["conf", "-f", "main.conf"]),
    ]);
}

#[test]
fn conf_confdir() {
    let base = Case::new("", Prog::Probe)
        .file("a/10-x.conf", "server a-10\n")
        .file("a/30.conf", "server a-30\n")
        .file("a/ignored.txt", "bogus\n")
        .file("b/10-x.conf", "server b-10\n")
        .file("b/05-y.conf", "server b-05\n")
        .file("c/20-z.conf", "server c-20\n")
        .file("c/10-x.conf", "server c-10\n");
    let with = |name: &str, line: &str| {
        let mut c = base.clone();
        c.name = name.to_string();
        c.arg("conf").arg("-p").arg(line)
    };
    let long = format!("confdir /{}", "x/".repeat(1020));
    compare_all(&[
        with("conf_confdir_one", "confdir @T@/a"),
        with("conf_confdir_three", "confdir @T@/b @T@/a @T@/c"),
        with("conf_confdir_order", "confdir @T@/c @T@/b"),
        with("conf_confdir_missing", "confdir @T@/nope @T@/a"),
        with("conf_confdir_ten", "confdir @T@/a @T@/a @T@/a @T@/a @T@/a @T@/a @T@/a @T@/a @T@/a @T@/a"),
        with("conf_confdir_long", &long),
        with("conf_confdir_glob", "confdir @T@/[ab]"),
    ]);
}

#[test]
fn conf_sourcedir() {
    let base = Case::new("", Prog::Probe)
        .file(
            "src1/a.sources",
            "server s1 iburst\npool unresolved.p\nserver invalid.s\nserver inuse.x\nbogus line\npeer p1\nserver s1 iburst\nserver x2 minpoll 99\npeer p2 port 1\n",
        )
        .file("src2/b.sources", "server s2\n# c\nserver s3")
        .file("src1/b.sources", "server zz\n")
        .file("src1/c.conf", "server notasource\n")
        .file(
            "main.conf",
            "sourcedir @T@/src1 @T@/src2\nconfdir @T@/b\nserver main\nserver invalid.m\nserver unresolved.m\n",
        )
        .file("b/x.conf", "server b-x\n");
    let with = |name: &str, r1: Option<&str>, r2: Option<&str>| {
        let mut c = base.clone();
        c.name = name.to_string();
        if let Some(r) = r1 {
            c = c.env("PROBE_RELOAD", r);
        }
        if let Some(r) = r2 {
            c = c.env("PROBE_RELOAD2", r);
        }
        c.args(["conf", "-f", "main.conf"])
    };
    compare_all(&[
        with("conf_sourcedir", None, None),
        with("conf_sourcedir_reload_same", Some("true"), None),
        with(
            "conf_sourcedir_reload",
            Some(
                "rm @T@/src1/b.sources; printf 'server new1\\nserver s1 iburst\\nserver unresolved.q\\nserver invalid.t\\n' > @T@/src2/c.sources",
            ),
            Some("rm -f @T@/src2/*; printf 'server inuse.x minpoll 4\\nserver invalid.t\\n' > @T@/src1/a.sources"),
        ),
        with(
            "conf_sourcedir_reload_empty",
            Some("rm -rf @T@/src1 @T@/src2"),
            Some("mkdir @T@/src1; printf 'pool p\\n' > @T@/src1/z.sources"),
        ),
        with(
            "conf_sourcedir_reload_change",
            Some("printf 'server s1\\npeer p1\\nserver s2 prefer\\n' > @T@/src1/a.sources"),
            Some("printf 'server s1 minpoll 3\\n' > @T@/src1/a.sources"),
        ),
        with(
            "conf_sourcedir_types",
            Some("printf 'peer s2\\npool s2\\nserver s2 port 5\\nserver s2 ipv4\\n' > @T@/src2/b.sources"),
            None,
        ),
    ]);
}

#[test]
fn conf_dirs_and_access() {
    compare_all(&[
        Case::new("conf_create_dirs", Prog::Probe).args([
            "conf",
            "-d",
            "0:0",
            "bindcmdaddress @T@/run/chrony/chronyd.sock",
            "logdir @T@/log/chrony",
            "dumpdir @T@/dump",
            "ntsdumpdir @T@/nts/x",
        ]),
        Case::new("conf_create_dirs_existing", Prog::Probe)
            .dir("run", 0o755)
            .dir("run/c", 0o777)
            .dir("log", 0o700)
            .args(["conf", "-d", "0:0", "bindcmdaddress @T@/run/c/s", "logdir @T@/log"]),
        Case::new("conf_create_dirs_owner", Prog::Probe).dir("run/c", 0o770).args([
            "conf",
            "-d",
            "5:6",
            "bindcmdaddress @T@/run/c/s",
            "logdir @T@/log",
        ]),
        Case::new("conf_create_dirs_file", Prog::Probe).file("run", "x").args([
            "conf",
            "-d",
            "0:0",
            "bindcmdaddress @T@/run/c/s",
        ]),
        Case::new("conf_create_dirs_relative", Prog::Probe).args([
            "conf",
            "-d",
            "0:0",
            "logdir rel/log",
            "bindcmdaddress /",
        ]),
        Case::new("conf_check_access", Prog::Probe)
            .file_mode("k.keys", "1 MD5 x\n", 0o600)
            .file_mode("nts.key", "x", 0o640)
            .args([
                "conf",
                "-a",
                "keyfile @T@/k.keys",
                "ntsserverkey @T@/nts.key",
                "ntsservercert @T@/c",
                "ntsserverkey @T@/missing",
            ]),
    ]);
}

// --- chronyd ---

fn chronyd(name: &str) -> Case {
    Case::new(name, Prog::Chronyd)
}

#[test]
fn chronyd_options() {
    compare_all(&[
        chronyd("chronyd_help").arg("--help"),
        chronyd("chronyd_help_late").args(["-p", "x", "--help"]),
        chronyd("chronyd_version").arg("--version"),
        chronyd("chronyd_v").arg("-v"),
        chronyd("chronyd_h").arg("-h"),
        chronyd("chronyd_bad_option").arg("-Z"),
        chronyd("chronyd_missing_arg").arg("-f"),
        chronyd("chronyd_bad_int").args(["-L", "x", "-p", "maxdrift 1"]),
        chronyd("chronyd_bad_int_t").args(["-t", "1x2", "-p", "maxdrift 1"]),
        chronyd("chronyd_level_err").args(["-L", "2", "-p", "commandkey 1"]),
        chronyd("chronyd_level_debug").args(["-L", "-1", "-p", "commandkey 1"]),
        chronyd("chronyd_dd").args(["-dd", "-p", "commandkey 1"]),
        chronyd("chronyd_level_big").args(["-L", "9", "-p", "server x"]),
        chronyd("chronyd_not_superuser").arg("-f").arg("/nonexistent").no_sandbox(),
        chronyd("chronyd_not_superuser_Q").args(["-Q", "-f", "@T@/none.conf"]).no_sandbox(),
    ]);
}

#[test]
fn chronyd_print() {
    let file: String = FULL.iter().map(|l| format!("{l}\n")).collect();
    let mut cases = vec![
        chronyd("chronyd_p_file").file("c.conf", &file).args(["-p", "-f", "c.conf"]),
        chronyd("chronyd_p_args").arg("-p").args(FULL),
        chronyd("chronyd_p_missing").args(["-p", "-f", "missing.conf"]),
        chronyd("chronyd_p_R").file("c.conf", &file).args(["-R", "-p", "-f", "c.conf"]),
        chronyd("chronyd_p_4").args(["-4", "-p", "initstepslew 1 ntp1.test v6only.test", "allow v6only.test"]),
        chronyd("chronyd_p_6").args(["-6", "-p", "initstepslew 1 ntp1.test v4only.test"]),
        chronyd("chronyd_p_6_allow").args(["-6", "-p", "allow v4only.test"]),
        chronyd("chronyd_p_logfile").args(["-p", "-l", "@T@/log", "commandkey 1", "maxdrift x"]).check("log"),
        chronyd("chronyd_p_include")
            .file("main.conf", "include @T@/i/*.conf\nconfdir @T@/i\nmaxdrift 3\n")
            .file("i/a.conf", "port 5\n")
            .args(["-p", "-f", "main.conf"]),
        chronyd("chronyd_p_after_options").args(["-p", "-f", "ignored.conf", "maxdrift 4", "-n"]),
    ];
    for (i, l) in ERRORS.iter().enumerate() {
        cases.push(chronyd(&format!("chronyd_p_error_{i}")).args(["-p", l]));
    }
    compare_all(&cases);
}
