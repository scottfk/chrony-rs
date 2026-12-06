//! chronyc against the C reference's, both talking to the same scripted command
//! socket (`fake-cmdmon`): what they print and exit with, and every request they send.

mod common;

use common::*;

/// The socket chronyc talks to.
const SOCK: &str = "@T@/s.sock";

/// chronyc with `args`, talking to a fake chronyd that answers as `answers` (script
/// lines; see src/bin/fake_cmdmon.rs) says.
fn cc(name: &str, answers: &str, args: &[&str]) -> Case {
    Case::new(name, Prog::Chronyc).server(format!("unix {SOCK}\n{answers}")).args(["-h", SOCK]).args(args)
}

#[test]
fn command_line() {
    compare_all(&[
        Case::new("cc_help", Prog::Chronyc).arg("--help"),
        Case::new("cc_version", Prog::Chronyc).arg("--version"),
        Case::new("cc_v", Prog::Chronyc).arg("-v"),
        Case::new("cc_help_late", Prog::Chronyc).args(["-n", "tracking", "--help"]),
        Case::new("cc_bad_opt", Prog::Chronyc).arg("-x"),
        Case::new("cc_missing_arg", Prog::Chronyc).arg("-h"),
        Case::new("cc_no_daemon", Prog::Chronyc).args(["-h", "@T@/none.sock", "tracking"]),
        Case::new("cc_no_host", Prog::Chronyc).args(["-h", "no.such.host", "tracking"]),
        Case::new("cc_empty_hosts", Prog::Chronyc).args(["-h", "", "tracking"]),
        Case::new("cc_bad_user", Prog::Chronyc).args(["-u", "nosuchuser", "-h", "@T@/none.sock"]),
        cc("cc_help_cmd", "", &["help"]),
        cc("cc_unknown", "", &["frobnicate"]),
        cc("cc_password", "", &["password", "x"]),
        cc("cc_args_joined", "default rpy 0 1", &["burst", "2/4"]),
        cc("cc_multi", "default rpy 0 1", &["-m", "rekey", "dump", "unknown", "cyclelogs"]),
        cc("cc_multi_quit", "default rpy 0 1", &["-m", "rekey", "quit", "dump"]),
        cc("cc_end_dot", "default rpy 0 1", &["-e", "-m", "rekey", "help"]),
        cc("cc_too_long", "", &["-m", &"x".repeat(2047)]),
        cc("cc_long_ok", "", &[&"x".repeat(2046)]),
        cc("cc_compat_opts", "default rpy 0 1", &["-a", "-f", "x", "-d", "rekey"]),
    ]);
}

/// Every command that sends a request and expects a plain OK, and their syntax
/// errors, in one session on stdin (which goes on after failures).
#[test]
fn simple_requests() {
    let session = "\
accheck 10.1.2.3
accheck ::1
accheck no.such.host
cmdaccheck 192.168.0.1
add server 192.168.1.1 iburst minpoll 4 maxpoll 8 key 5 prefer
add pool pool.example.org maxsources 3 nts xleave copy
add peer 10.0.0.1 port 1123 presend 4 minstratum 2 polltarget 12 version 3 trust require
add server 1.2.3.4 maxdelay 0.5 maxdelayratio 2 maxdelaydevratio 3 maxdelayquant 0.1 mindelay 0.01 asymmetry 0.3 offset -0.2
add server 1.2.3.4 offline auto_offline burst noselect extfield F323 extfield F324 ipv4
add server ::1 minsamples 3 maxsamples 9 maxunreach 7 filter 5 ntsport 4461 certset 2 maxntsretry 3 ipv6
add server 1.2.3.4 bogus
add server 1.2.3.4 minpoll x
add server
add sever 1.2.3.4
add server no.such.host
allow
allow 10/8
allow all 192.168.0.0/16
allow 1.2.3.4 junk
deny ::/0
deny all
cmdallow 127.0.0.1
cmddeny all fe80::/10
burst 4/8
burst 4/8 10.0.0.0/8
burst 4/8 255.255.0.0/1.2.3.4
burst 4/8 1.2.3.4
burst 4/8 1.2.3.4/33
burst 4/8 1.2.3.4/-1
burst 4/8 ::/64
burst 4/8 ::/1.2.3.4
burst 4
burst 2/3 no.such.host
cyclelogs
delete 1.2.3.4
delete
delete no.such.host
delete ID#0000000003
dfreq 1.5
dfreq x
doffset -0.25
doffset
dump
local
local off
local stratum 5 orphan distance 0.5 activate 1e-3 waitsynced 100 waitunsynced 200
local stratum x
makestep
makestep 0.1 3
makestep 0.1
manual on
manual off
manual reset
manual maybe
manual delete 3
manual delete x
maxdelay 1.2.3.4 0.25
maxdelay 1.2.3.4
maxdelay no.such.host 1
maxdelaydevratio 1.2.3.4 4
maxdelayratio 1.2.3.4 2.5
maxpoll 1.2.3.4 9
maxpoll 1.2.3.4 9.5
maxpoll 1.2.3.4 x
maxupdateskew 100
maxupdateskew x
minpoll ID#0000000001 3
minstratum 1.2.3.4 3
offline
offline 10.0.0.0/8
online 1.2.3.4
online 10.0.0.0/24
online 1.2.3.4 5.6.7.8
onoffline
offset 1.2.3.4 0.01
offset GPS 0.5
offset LONGREFID 1
offset 1.2.3.4
offset
polltarget 1.2.3.4 12
refresh
rekey
reload sources
reload x
reset sources
reset
reselect
reselectdist 0.001
reselectdist x
selectopts 1.2.3.4 +prefer -trust +noselect -require
selectopts PPS +PREFER
selectopts 1.2.3.4 prefer
selectopts 1.2.3.4 +bogus
selectopts 1.2.3.4
shutdown
smoothtime reset
smoothtime activate
smoothtime now
trimrtc
writertc
dns -4
dns -6
dns -46
dns -n
dns +n
dns x
timeout 99
timeout 100
retries 31
retries -1
retries 0
authhash x
  # comment only
exit
rekey
";
    compare_all(&[cc("cc_simple", "default rpy 0 1", &[]).stdin(session)]);
}

// --- Reports ---

use chrony::addressing::IpAddr;
use chrony::candm::*;
use chrony::util::{self, Integer64, Timespec};

fn i64n(x: u64) -> Integer64 {
    util::integer64_host_to_network(x)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// An answer line: a reply of `type_` with `data`.
fn ans<T: Pod>(type_: u16, data: &T) -> String {
    format!("answer rpy 0 {type_} {}\n", hex(data.as_bytes()))
}

fn f(x: f64) -> Float {
    util::float_host_to_network(x)
}

fn ip4(s: &str) -> WireIpAddr {
    WireIpAddr::from(util::ip_host_to_network(&util::string_to_ip(s.as_bytes()).unwrap()))
}

fn ip_id(id: u32) -> WireIpAddr {
    WireIpAddr::from(util::ip_host_to_network(&IpAddr::id(id)))
}

fn ip_unspec() -> WireIpAddr {
    WireIpAddr::from(util::ip_host_to_network(&IpAddr::unspec()))
}

fn ip_refid(refid: u32) -> WireIpAddr {
    WireIpAddr::from(util::ip_host_to_network(&IpAddr::v4(refid)))
}

fn ts(sec: i64, nsec: i64) -> chrony::util::NetTimespec {
    util::timespec_host_to_network(&Timespec { tv_sec: sec, tv_nsec: nsec })
}

fn n_sources(n: u32) -> String {
    ans(RPY_N_SOURCES, &RpyNSources { n_sources: n.to_be(), eor: 0 })
}

/// Sources of every mode, state and address family, with offsets and intervals across
/// all of the unit ranges.
fn source_data() -> Vec<RpySourceData> {
    let mut v = Vec::new();
    let addrs = [
        ip4("192.0.2.7"),
        ip4("2001:db8::7"),
        ip4("192.0.2.30"),
        ip4("192.0.2.31"),
        ip4("192.0.2.32"),
        ip4("2001:db8::30"),
        ip4("203.0.113.5"),
        ip_id(7),
        ip_refid(0x47505300),
        ip_refid(0x50505331),
        ip_unspec(),
        ip4("fe80::1234:5678:9abc:def0"),
    ];
    let offsets = [
        0.0,
        1.5e-9,
        -9.9994e-6,
        9.9996e-6,
        -0.0099994,
        0.5,
        -9.9996,
        123.456,
        -99999.4,
        99999.6,
        5_999_970.0,
        -359_998_200.0,
        8_639_956_800.0,
        -1e12,
        f64::NAN,
        f64::INFINITY,
    ];
    let since = [0u32, 1199, 1200, 35999, 36000, 345599, 345600, 86_400_000, 86_400_000 * 2, u32::MAX, u32::MAX - 1, 7];
    for (i, a) in addrs.iter().enumerate() {
        v.push(RpySourceData {
            ip_addr: *a,
            poll: (if i % 3 == 0 { -3i16 } else { (i as i16) * 2 }).to_be(),
            stratum: ((i * 3) as u16).to_be(),
            state: ((i % 7) as u16).to_be(),
            mode: ((if (8..=9).contains(&i) { 2 } else { i % 4 }) as u16).to_be(),
            flags: 0,
            reachability: ((i * 37 % 256) as u16).to_be(),
            since_sample: since[i].to_be(),
            orig_latest_meas: f(offsets[i % offsets.len()]),
            latest_meas: f(offsets[(i + 5) % offsets.len()]),
            latest_meas_err: f(offsets[(i + 9) % offsets.len()]),
            eor: 0,
        });
    }
    v
}

fn sources_script() -> String {
    let d = source_data();
    let mut s = n_sources(d.len() as u32);
    for x in &d {
        s += &ans(RPY_SOURCE_DATA, x);
    }
    s
}

fn sourcestats_script() -> String {
    let d = source_data();
    let mut s = n_sources(d.len() as u32);
    for (i, x) in d.iter().enumerate() {
        s += &ans(
            RPY_SOURCESTATS,
            &RpySourcestats {
                ref_id: (0x4c4f434c_u32 + i as u32).to_be(),
                ip_addr: x.ip_addr,
                n_samples: (i as u32 * 5).to_be(),
                n_runs: (i as u32 * 2 + 1000).to_be(),
                span_seconds: x.since_sample,
                sd: x.latest_meas_err,
                resid_freq_ppm: f([0.001, -12.3456, 99999.4, -99999.6, 1e9, 0.0][i % 6]),
                skew_ppm: f([0.5, 123456.0, 1e-9, 3.25, 7.0, 99999.5][i % 6]),
                est_offset: x.latest_meas,
                est_offset_err: x.orig_latest_meas,
                eor: 0,
            },
        );
    }
    s
}

fn selectdata_script() -> String {
    let d = source_data();
    let mut s = n_sources(d.len() as u32);
    for (i, x) in d.iter().enumerate() {
        s += &ans(
            RPY_SELECT_DATA,
            &RpySelectData {
                ref_id: (0x50505300_u32 + i as u32).to_be(),
                ip_addr: x.ip_addr,
                state_char: b"NsMrdD~wWSOTPUx+*"[i % 17],
                authentication: (i % 2) as u8,
                leap: (i % 5) as u8,
                pad: 0,
                conf_options: ((i * 5) as u16 & 0xf).to_be(),
                eff_options: ((i * 3) as u16 & 0xf).to_be(),
                last_sample_ago: x.since_sample,
                score: f([0.0, 1.25, 99.95, 12345.6, -1.0][i % 5]),
                lo_limit: x.latest_meas,
                hi_limit: x.orig_latest_meas,
                eor: 0,
            },
        );
    }
    s
}

fn authdata_script() -> String {
    let d = source_data();
    let mut s = n_sources(d.len() as u32);
    for (i, x) in d.iter().enumerate() {
        s += &ans(RPY_SOURCE_DATA, x);
        let mode = u16::from_be(x.mode);
        if mode == RPY_SD_MD_CLIENT || mode == RPY_SD_MD_PEER {
            let family = u16::from_be(x.ip_addr.family);
            // An ID address is skipped without -a, and asked about with it; the
            // script has answers for the run with -a.
            if family != chrony::addressing::IPADDR_ID {
                s += &ans(
                    RPY_AUTH_DATA,
                    &RpyAuthData {
                        mode: ((i % 4) as u16).to_be(),
                        key_type: ((i * 7) as u16).to_be(),
                        key_id: (i as u32 * 1000).to_be(),
                        key_length: ((i * 32) as u16).to_be(),
                        ke_attempts: (i as u16).to_be(),
                        last_ke_ago: x.since_sample,
                        cookies: ((i % 9) as u16).to_be(),
                        cookie_length: (100 + i as u16).to_be(),
                        nak: ((i % 2) as u16).to_be(),
                        pad: 0,
                        eor: 0,
                    },
                );
            }
        }
    }
    s
}

fn tracking(ip: WireIpAddr, ref_id: u32, leap: u16, scale: f64) -> RpyTracking {
    RpyTracking {
        ref_id: ref_id.to_be(),
        ip_addr: ip,
        stratum: 3u16.to_be(),
        leap_status: leap.to_be(),
        ref_time: ts(1764979200 + (scale * 1000.0) as i64, 123456789),
        current_correction: f(-0.000012345 * scale),
        last_offset: f(0.0000004 * scale),
        rms_offset: f(0.0000123 * scale),
        freq_ppm: f(-12.345 * scale),
        resid_freq_ppm: f(0.001 * scale),
        skew_ppm: f(0.05 * scale),
        root_delay: f(0.0123 * scale),
        root_dispersion: f(0.00045 * scale),
        last_update_interval: f(64.2 * scale),
        eor: 0,
    }
}

fn tracking_script() -> String {
    [
        ans(RPY_TRACKING, &tracking(ip4("192.0.2.7"), 0xc0000207, 0, 1.0)),
        ans(RPY_TRACKING, &tracking(ip_unspec(), 0x47505300, 1, -1.0)),
        ans(RPY_TRACKING, &tracking(ip4("2001:db8::30"), 0x12345678, 2, 1e6)),
        ans(RPY_TRACKING, &tracking(ip_unspec(), 0x7f7f0101, 3, 0.0)),
        ans(RPY_TRACKING, &tracking(ip_unspec(), 0, 9, -1e-9)),
    ]
    .concat()
}

/// Report commands under each output option: plain, wide, CSV, no DNS, original
/// names (whose NTP_SOURCE_NAME requests the default answer fails, giving `?`).
fn report_cases(name: &str, script: &str, cmd: &str, n: usize) -> Vec<Case> {
    let opts: [(&str, &[&str]); 6] =
        [("plain", &[]), ("w", &["-w"]), ("c", &["-c"]), ("n", &["-n"]), ("cw", &["-c", "-w"]), ("nw", &["-n", "-w"])];
    let mut cases = Vec::new();
    for (tag, o) in opts {
        let mut args: Vec<&str> = o.to_vec();
        args.push("-m");
        for _ in 0..n {
            args.push(cmd);
        }
        cases.push(cc(&format!("cc_{name}_{tag}"), &script.repeat(n), &args));
    }
    cases
}

#[test]
fn sources() {
    let mut cases = report_cases("src", &sources_script(), "sources", 1);
    cases.extend(report_cases("srcv", &sources_script(), "sources -v", 1));
    cases.extend(report_cases("srca", &sources_script(), "sources -a -v", 1));
    cases.push(cc("cc_src_names", &sources_script(), &["-N", "sources"]));
    cases.push(cc(
        "cc_src_names_ok",
        &(sources_script() + "default rpy 0 19 6e74702e6578616d706c652e6f726700"),
        &["-N", "sources"],
    ));
    compare_all(&cases);
}

#[test]
fn sourcestats() {
    let mut cases = report_cases("ss", &sourcestats_script(), "sourcestats", 1);
    cases.extend(report_cases("ssv", &sourcestats_script(), "sourcestats -a -v", 1));
    compare_all(&cases);
}

#[test]
fn selectdata() {
    let mut cases = report_cases("sel", &selectdata_script(), "selectdata", 1);
    cases.extend(report_cases("selv", &selectdata_script(), "selectdata -a -v", 1));
    compare_all(&cases);
}

#[test]
fn authdata() {
    let mut cases = report_cases("auth", &authdata_script(), "authdata", 1);
    cases.extend(report_cases("authv", &authdata_script(), "authdata -v -a", 1));
    compare_all(&cases);
}

#[test]
fn tracking_reports() {
    let mut cases = report_cases("trk", &tracking_script(), "tracking", 5);
    // waitsync: not synchronized (LOCAL refid), then within the limits.
    cases.push(cc("cc_waitsync", &tracking_script(), &["waitsync 5 0.01 1 0.1"]));
    cases.push(cc("cc_waitsync_tries", &tracking_script(), &["waitsync 2 1e-9 0 0"]));
    compare_all(&cases);
}

#[test]
fn other_reports() {
    let mut clients = Vec::new();
    let hosts = ["192.0.2.7", "2001:db8::7", "192.0.2.30", "10.9.8.7", "::", "192.0.2.31"];
    for (i, h) in hosts.iter().enumerate() {
        let i = i as u32;
        clients.push(RpyClientAccessesClient {
            ip: if *h == "::" { ip_unspec() } else { ip4(h) },
            ntp_hits: (i * 100_000).to_be(),
            nke_hits: (i * 3).to_be(),
            cmd_hits: (i * 7).to_be(),
            ntp_drops: (i * 11).to_be(),
            nke_drops: i.to_be(),
            cmd_drops: (i * 2).to_be(),
            ntp_interval: [-5i8, 0, 4, 126, 127, -128][i as usize],
            nke_interval: [3i8, 127, -1, 0, 9, 1][i as usize],
            cmd_interval: [-1i8, 2, 127, 10, -20, 5][i as usize],
            ntp_timeout_interval: [127i8, 3, -3, 0, 1, 2][i as usize],
            last_ntp_hit_ago: [0u32, 1500, 40000, 400000, u32::MAX, 86_400_000][i as usize].to_be(),
            last_nke_hit_ago: (i * 50).to_be(),
            last_cmd_hit_ago: (u32::MAX - i).to_be(),
        });
    }
    let page = |first: usize, n: usize, next: u32, n_indices: u32| {
        let mut c = [clients[0]; MAX_CLIENT_ACCESSES];
        for (k, x) in clients[first..first + n].iter().enumerate() {
            c[k] = *x;
        }
        ans(
            RPY_CLIENT_ACCESSES_BY_INDEX3,
            &RpyClientAccessesByIndex {
                n_indices: n_indices.to_be(),
                next_index: next.to_be(),
                n_clients: (n as u32).to_be(),
                clients: c,
                eor: 0,
            },
        )
    };
    // A full page then the rest (the full one says there's more), and one page.
    let full = {
        let mut c = [clients[0]; MAX_CLIENT_ACCESSES];
        for (k, x) in c.iter_mut().enumerate() {
            *x = clients[k % clients.len()];
        }
        ans(
            RPY_CLIENT_ACCESSES_BY_INDEX3,
            &RpyClientAccessesByIndex {
                n_indices: 100u32.to_be(),
                next_index: 8u32.to_be(),
                n_clients: 8u32.to_be(),
                clients: c,
                eor: 0,
            },
        )
    };
    let clients_script = full + &page(0, 3, 50, 100) + &page(1, 5, 11, 11) + &page(2, 2, 2, 100);

    let mut samples = [RpyManualListSample { when: ts(0, 0), slewed_offset: 0, orig_offset: 0, residual: 0 };
        MAX_MANUAL_LIST_SAMPLES];
    for (i, s) in samples.iter_mut().enumerate() {
        *s = RpyManualListSample {
            when: ts(1764979200 + i as i64 * 86400 * 40, 0),
            slewed_offset: f(i as f64 * 1.234 - 5.0),
            orig_offset: f(-(i as f64) * 100.5),
            residual: f(1e-3 / (i as f64 + 1.0)),
        };
    }
    let manual = |n: u32| ans(RPY_MANUAL_LIST2, &RpyManualList { n_samples: n.to_be(), samples, eor: 0 });

    let smoothing = |flags: u32, x: f64| {
        ans(
            RPY_SMOOTHING,
            &RpySmoothing {
                flags: flags.to_be(),
                offset: f(x * 0.001),
                freq_ppm: f(-x * 0.5),
                wander_ppm: f(x * 1e-6),
                last_update_ago: f(x * 12.3),
                remaining_time: f(x * 456.7),
                eor: 0,
            },
        )
    };

    let rtc = |x: f64, n: u16| {
        ans(
            RPY_RTC,
            &RpyRtc {
                ref_time: ts((1764979200.0 * x) as i64, 0),
                n_samples: n.to_be(),
                n_runs: (n / 2).to_be(),
                span_seconds: ((n as u32) * 1000).to_be(),
                rtc_seconds_fast: f(x * -1.25),
                rtc_gain_rate_ppm: f(x * 3.5),
                eor: 0,
            },
        )
    };

    let mut stats = RpyServerStats::zeroed();
    for (i, v) in [
        &mut stats.ntp_hits,
        &mut stats.nke_hits,
        &mut stats.cmd_hits,
        &mut stats.ntp_drops,
        &mut stats.nke_drops,
        &mut stats.cmd_drops,
        &mut stats.log_drops,
        &mut stats.ntp_auth_hits,
        &mut stats.ntp_interleaved_hits,
        &mut stats.ntp_timestamps,
        &mut stats.ntp_span_seconds,
        &mut stats.ntp_daemon_rx_timestamps,
        &mut stats.ntp_daemon_tx_timestamps,
        &mut stats.ntp_kernel_rx_timestamps,
        &mut stats.ntp_kernel_tx_timestamps,
        &mut stats.ntp_hw_rx_timestamps,
        &mut stats.ntp_hw_tx_timestamps,
    ]
    .into_iter()
    .enumerate()
    {
        *v = i64n(if i == 3 { u64::MAX } else { (i as u64) << (i * 3) });
    }

    let activity = ans(
        RPY_ACTIVITY,
        &RpyActivity {
            online: 5i32.to_be(),
            offline: (-1i32).to_be(),
            burst_online: 0,
            burst_offline: 2i32.to_be(),
            unresolved: 7i32.to_be(),
            eor: 0,
        },
    );

    let ntp = |remote: &str, stratum: u8, x: f64, flags: u16| {
        ans(
            RPY_NTP_DATA2,
            &RpyNtpData {
                remote_addr: ip4(remote),
                local_addr: if remote.contains(':') { ip4("2001:db8::1") } else { ip4("192.0.2.1") },
                remote_port: 123u16.to_be(),
                leap: (stratum % 4),
                version: 4,
                mode: [4u8, 1, 2, 5][stratum as usize % 4],
                stratum,
                poll: (6 - stratum as i8 * 3),
                precision: -20 + stratum as i8,
                root_delay: f(x * 0.001),
                root_dispersion: f(x * 0.0002),
                ref_id: 0x47505300u32.to_be(),
                ref_time: ts(1764979200, 999_999_999),
                offset: f(-x * 1e-5),
                peer_delay: f(x * 2e-4),
                peer_dispersion: f(x * 3e-6),
                response_time: f(x * 4e-5),
                jitter_asymmetry: f(x * 0.1 - 0.3),
                flags: flags.to_be(),
                tx_tss_char: b"DKHX"[stratum as usize % 4],
                rx_tss_char: b"KHXD"[stratum as usize % 4],
                total_tx_count: 100u32.to_be(),
                total_rx_count: 99u32.to_be(),
                total_valid_count: 98u32.to_be(),
                total_good_count: 97u32.to_be(),
                total_kernel_tx_ts: 1u32.to_be(),
                total_kernel_rx_ts: 2u32.to_be(),
                total_hw_tx_ts: 3u32.to_be(),
                total_hw_rx_ts: 4u32.to_be(),
                reserved: [0; 4],
                eor: 0,
            },
        )
    };
    // ntpdata without an address: NTP sources only, and only real addresses.
    let d = source_data();
    let mut ntpdata_all = n_sources(d.len() as u32);
    for (i, x) in d.iter().enumerate() {
        ntpdata_all += &ans(RPY_SOURCE_DATA, x);
        let mode = u16::from_be(x.mode);
        let ip = util::ip_network_to_host(&IpAddr::from(x.ip_addr));
        if (mode == RPY_SD_MD_CLIENT || mode == RPY_SD_MD_PEER) && util::is_ip_real(&ip) {
            ntpdata_all += &ntp(
                std::str::from_utf8(&util::ip_to_string(&ip)).unwrap(),
                i as u8,
                i as f64 * 3.3,
                (i as u16 * 0x1357) & 0xc3ff,
            );
        }
    }

    let mut cases = Vec::new();
    for (tag, o) in [("plain", &[][..]), ("c", &["-c"][..]), ("w", &["-w"][..]), ("n", &["-n"][..])] {
        let a = |cmds: &[&'static str]| -> Vec<&'static str> { [o, &["-m"], cmds].concat() };
        cases.extend([
            cc(&format!("cc_clients_{tag}"), &clients_script, &a(&["clients", "clients -k -p 5 -r"])),
            cc(
                &format!("cc_manual_{tag}"),
                &(manual(0) + &manual(3) + &manual(16) + &manual(1000)),
                &a(&["manual list"; 4]),
            ),
            cc(
                &format!("cc_smooth_{tag}"),
                &(smoothing(0, 1.0) + &smoothing(1, -2.0) + &smoothing(3, 0.0) + &smoothing(2, 1e6)),
                &a(&["smoothing"; 4]),
            ),
            cc(&format!("cc_rtc_{tag}"), &(rtc(1.0, 10) + &rtc(-1.0, 65535) + &rtc(1e12, 0)), &a(&["rtcdata"; 3])),
            cc(&format!("cc_stats_{tag}"), &ans(RPY_SERVER_STATS4, &stats), &a(&["serverstats"])),
            cc(&format!("cc_activity_{tag}"), &activity, &a(&["activity"])),
            cc(&format!("cc_ntpdata_{tag}"), &ntpdata_all, &a(&["ntpdata"])),
            cc(
                &format!("cc_ntpdata1_{tag}"),
                &(ntp("192.0.2.7", 1, 1.0, 0xffff)
                    + &ntp("2001:db8::7", 2, 100.0, 0)
                    + &ntp("1.2.3.4", 0, 0.0, 0x4321)),
                &a(&["ntpdata 192.0.2.7", "ntpdata ntp1.test", "ntpdata ID#0000000001", "ntpdata no.such.host"]),
            ),
        ]);
    }
    cases.push(cc("cc_clients_bad", "", &["-m", "clients -p", "clients -p x", "clients -x"]));
    compare_all(&cases);
}

#[test]
fn source_names() {
    let name = |s: &[u8]| {
        let mut r = RpyNtpSourceName { name: [0; 256], eor: 0 };
        r.name[..s.len()].copy_from_slice(s);
        ans(RPY_NTP_SOURCE_NAME, &r)
    };
    let script = [
        name(b"ntp.example.org"),
        name(b"with space"),
        name(b"tab\there"),
        name(&[b'x'; 255]),
        name(&[b'y'; 256]),
        name(b"caf\xc3\xa9"),
        name(b""),
        "answer rpy 4 19\n".to_string(),
        "answer rpy 0 1\n".to_string(),
    ]
    .concat();
    let cmds = ["sourcename 192.0.2.7"; 9];
    let mut args = vec!["-m"];
    args.extend(cmds);
    args.push("sourcename");
    args.push("sourcename no.such.host");
    compare_all(&[
        cc("cc_srcname", &script, &args),
        // Each failure ends a -m run, so one at a time from stdin.
        cc("cc_srcname_in", &script, &[]).stdin(cmds.join("\n") + "\nsourcename\nsourcename ID#0000000005\n"),
    ]);
}

/// Request/reply handling: retries, failover, and replies that don't fit.
#[test]
fn protocol() {
    let two = "unix @T@/s.sock\nudp 127.0.0.1 323\n";
    let mut cases = vec![
        // A lost reply is retried (attempt 1), and a reply with a wrong sequence
        // number, packet type, reserved byte, command or version is ignored.
        cc("cc_retry", "answer drop\nanswer rpy 0 1\n", &[]).stdin("timeout 100\nrekey\n"),
        cc(
            "cc_ignored",
            "answer rpy 1 1 seq=bad ; rpy 1 1 type=1 ; rpy 1 1 res1=1 ; rpy 1 1 res2=1 ; rpy 1 1 cmd=99 ; rpy 1 1 version=7 ; rpy 1 1 version=5 ; rpy 1 1 len=19 ; raw 00 ; rpy 0 1\n",
            &["rekey"],
        ),
        // No reply at all: after the retries, 506, and the next command tries again.
        cc("cc_give_up", "default drop\n", &[]).stdin("timeout 100\nretries 1\nrekey\nrekey\nretries 0\ndump\n"),
        // Too short for its type: the request is sent again.
        cc("cc_short", "answer rpy 0 5 len=40\nanswer rpy 0 5\n", &["tracking"]),
        // Too short for a header.
        cc("cc_short_hdr", "answer rpy 0 1 len=10 ; rpy 0 1\n", &["rekey"]),
        // Longer than its type is fine.
        cc("cc_long", "answer rpy 0 1 len=200\n", &["rekey"]),
        // A version 5 daemon: chronyc switches to version 5 (no padding).
        cc(
            "cc_v5",
            "answer rpy 18 1 version=5\nanswer rpy 0 1 version=5\nanswer rpy 0 2 version=5 00000003\n",
            &["-m", "rekey", "sources"],
        ),
        cc("cc_v4", "answer rpy 18 1 version=4\n", &["rekey"]),
        cc("cc_v4_ok", "answer rpy 0 1 version=4\n", &["rekey"]),
        // The wrong reply type for the request.
        cc("cc_bad_type", "answer rpy 0 5\n", &["rekey"]),
        cc("cc_bad_type2", "answer rpy 0 1\n", &["tracking"]),
        cc("cc_unknown_type", "answer rpy 0 99\n", &["rekey"]),
        // Access answers are successes.
        cc("cc_access", "answer rpy 8 1\nanswer rpy 9 1\n", &["-m", "accheck 1.2.3.4", "cmdaccheck 1.2.3.4"]),
        // Failing over from the Unix socket to UDP, and a missing socket first.
        Case::new("cc_failover", Prog::Chronyc)
            .server(format!("{two}answer drop\nanswer drop\nanswer rpy 0 1\nanswer rpy 0 1\n"))
            .args(["-h", "@T@/none.sock,@T@/s.sock,127.0.0.1,no.such.host"])
            .stdin("timeout 100\nretries 1\nrekey\ndump\n"),
        Case::new("cc_udp", Prog::Chronyc).server("udp 127.0.0.1 3230\nudp ::1 3230\ndefault rpy 0 1\n").args([
            "-h",
            "localhost",
            "-p",
            "3230",
            "-m",
            "rekey",
            "dump",
        ]),
        Case::new("cc_udp6", Prog::Chronyc).server("udp ::1 323\ndefault rpy 0 1\n").args([
            "-6",
            "-h",
            "localhost",
            "rekey",
        ]),
        Case::new("cc_udp4", Prog::Chronyc).server("udp 127.0.0.1 323\ndefault rpy 0 1\n").args([
            "-4",
            "-h",
            "localhost",
            "rekey",
        ]),
        Case::new("cc_dns_cmd", Prog::Chronyc)
            .server("udp ::1 323\nudp 127.0.0.1 323\ndefault rpy 0 1\n")
            .args(["-h", "127.0.0.1"])
            .stdin("dns -6\naccheck ntp1.test\ndns -4\naccheck ntp1.test\ndns -46\naccheck v6only.test\n"),
        // Writing to stdout fails.
        cc("cc_stdout_full", "default rpy 0 1\n", &["-m", "rekey", "help"]).stdout_full(),
        cc("cc_stdout_full2", &tracking_script(), &["tracking"]).stdout_full(),
    ];
    // Unix socket paths at the limit: 107 bytes fit sun_path with the NUL, 108 don't.
    for (name, len) in [("cc_path107", 107), ("cc_path108", 108)] {
        let dir = Case::new(name, Prog::Chronyc).dir_path();
        let pad = len - dir.as_os_str().len() - 1;
        let path = format!("@T@/{}", "p".repeat(pad));
        let listen = if len == 107 { path.clone() } else { SOCK.to_string() };
        cases.push(
            Case::new(name, Prog::Chronyc)
                .server(format!("unix {listen}\ndefault rpy 0 1\n"))
                .args(["-h", &path, "rekey"]),
        );
    }
    // Every status, verbose (a plain command) and not (a report).
    let mut statuses = String::new();
    let mut cmds = String::new();
    for st in (0..=22).chain([99, 65535]) {
        statuses += &format!("answer rpy {st} 1\nanswer rpy {st} 5\n");
        cmds += "rekey\ntracking\n";
    }
    cases.push(cc("cc_statuses", &statuses, &[]).stdin(cmds));
    compare_all(&cases);
}

#[test]
fn settime() {
    let mt = |off: f64, dfreq: f64, afreq: f64| {
        ans(
            RPY_MANUAL_TIMESTAMP2,
            &RpyManualTimestamp { offset: f(off), dfreq_ppm: f(dfreq), new_afreq_ppm: f(afreq), eor: 0 },
        )
    };
    compare_all(&[cc(
        "cc_settime",
        &(mt(1.5, -0.25, 12.345) + &mt(-1e6, 1e-9, 0.0) + "answer rpy 6 17\n"),
        &[],
    )
    .stdin(
        "settime Jan 1 2025 12:00:00 utc\nsettime 2030-06-15 01:02:03 +0200\nsettime garbage\nsettime 1999/12/31 23:59:59 GMT\nsettime\n",
    )]);
}

/// keygen prints a random key: compare with the hex masked.
#[test]
fn keygen() {
    let mask = |s: &str| {
        s.split(' ')
            .map(|w| match w.strip_prefix("HEX:") {
                Some(h) => format!(
                    "HEX:<{} hex digits, all hex: {}>",
                    h.trim_end().len(),
                    h.trim_end().chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())
                ),
                None => w.to_string(),
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    let session = "keygen\nkeygen 5\nkeygen 7 SHA512\nkeygen 8 SHA256 1\nkeygen 9 MD5 4096\nkeygen 10 SHA1 100000\nkeygen 11 AES128\nkeygen 12 AES256 999\nkeygen 13 sha1\nkeygen 14 NOPE\nkeygen x\nkeygen 1 SHA1 x\nkeygen 1 SHA1 2 3\nkeygen 4294967295 SHA3-512 4294967295\n";
    let case = cc("cc_keygen", "", &[]).stdin(session);
    let c = run(&case, Impl::C);
    let r = run(&case, Impl::Rust);
    assert_eq!((c.status, mask(&c.stdout), &c.stderr), (r.status, mask(&r.stdout), &r.stderr));
    assert!(c.stdout.lines().count() >= 9, "{}", c.stdout);
}
