//! `chrony-probe`: the port's twin of `tests/tools/probe.c`. It runs the Rust modules
//! the way the C probe runs the reference's, and prints the same lines, so the tests
//! can compare the two. Not installed; see probe.c for the usage.

use chrony::addressing::IPADDR_INET4;
use chrony::addressing::{IPADDR_INET6, IpAddr, IpSockAddr};
use chrony::addrfilt::AuthTable;
use chrony::cmdparse::{self, Status};
use chrony::conf::{self, Consumers, RefclockParameters};
use chrony::ntp::NtpSample;
use chrony::quantiles::Quantiles;
use chrony::samplefilt::SampleFilter;
use chrony::sourcestats::{SourceStats, SourcestatsReport};
use chrony::srcparams::SourceParameters;
use chrony::sys::{self, File};
use chrony::util::{self, NtpInt64, Timespec, Timeval};
use chrony::{keys, local, logging, msg, nameserv, regress, sys_null};
use std::io::BufRead;
use std::os::unix::ffi::OsStringExt;

/// `%.17g`.
fn g(x: f64) -> Vec<u8> {
    sys::format_double(c"%.17g", x)
}

fn out(v: Vec<u8>) {
    File::stdout().write(&v);
}

fn print_params(p: &SourceParameters) {
    out(msg!(
        "  minpoll=",
        p.minpoll,
        " maxpoll=",
        p.maxpoll,
        " connectivity=",
        p.connectivity as i32,
        " auto_offline=",
        p.auto_offline,
        " presend=",
        p.presend_minpoll,
        " burst=",
        p.burst,
        " iburst=",
        p.iburst,
        " minstratum=",
        p.min_stratum,
        " polltarget=",
        p.poll_target,
        " version=",
        p.version,
        " maxsources=",
        p.max_sources,
        " minsamples=",
        p.min_samples,
        " maxsamples=",
        p.max_samples,
        " maxunreach=",
        p.max_unreach,
        " filter=",
        p.filter_length,
        " xleave=",
        p.interleaved,
        " sel=",
        p.sel_options,
        " nts=",
        p.nts,
        " ntsport=",
        p.nts_port,
        " maxntsretry=",
        p.max_nts_retry,
        " copy=",
        p.copy,
        " extfields=",
        p.ext_fields,
        " key=",
        p.authkey,
        " certset=",
        p.cert_set,
        "\n"
    ));
    out(msg!(
        "  maxdelay=",
        g(p.max_delay),
        " maxdelayratio=",
        g(p.max_delay_ratio),
        " maxdelaydevratio=",
        g(p.max_delay_dev_ratio),
        " maxdelayquant=",
        g(p.max_delay_quant),
        " mindelay=",
        g(p.min_delay),
        " asymmetry=",
        g(p.asymmetry),
        " offset=",
        g(p.offset),
        "\n"
    ));
}

/// The stubs of probe.c.
struct Stubs {
    next_conf_id: u32,
}

impl Stubs {
    fn add_restriction(&self, who: &str, ip: &IpAddr, bits: i32, allow: i32, all: i32) -> bool {
        out(msg!(
            who,
            " ",
            util::ip_to_string(ip),
            " family=",
            ip.family as i32,
            " bits=",
            bits,
            " allow=",
            allow,
            " all=",
            all,
            "\n"
        ));
        !((ip.family == chrony::addressing::IPADDR_INET4 && bits > 32) || (ip.family == IPADDR_INET6 && bits > 128))
    }
}

impl Consumers for Stubs {
    fn nsr_add_source(
        &mut self,
        ip: &IpAddr,
        port: u16,
        type_: i32,
        params: &SourceParameters,
        want_id: bool,
    ) -> (i32, u32) {
        out(msg!("NSR_AddSource ", util::ip_to_string(ip), " port=", port as i32, " type=", type_, "\n"));
        print_params(params);
        let mut id = 0;
        if want_id {
            id = self.next_conf_id;
            self.next_conf_id += 1;
        }
        (conf::NSR_SUCCESS, id)
    }

    fn nsr_add_source_by_name(
        &mut self,
        name: &[u8],
        family: i32,
        port: i32,
        pool: i32,
        type_: i32,
        params: &SourceParameters,
        want_id: bool,
    ) -> (i32, u32) {
        let s = if name.starts_with(b"unresolved") {
            conf::NSR_UNRESOLVED_NAME
        } else if name.starts_with(b"invalid") {
            5
        } else if name.starts_with(b"inuse") {
            2
        } else {
            conf::NSR_SUCCESS
        };
        out(msg!(
            "NSR_AddSourceByName ",
            name,
            " family=",
            family,
            " port=",
            port,
            " pool=",
            pool,
            " type=",
            type_,
            " -> ",
            s
        ));
        let mut id = 0;
        if want_id && (s == conf::NSR_SUCCESS || s == conf::NSR_UNRESOLVED_NAME) {
            id = self.next_conf_id;
            self.next_conf_id += 1;
            out(msg!(" id=", id));
        }
        out(msg!("\n"));
        print_params(params);
        (s, id)
    }

    fn nsr_remove_sources_by_id(&mut self, conf_id: u32) {
        out(msg!("NSR_RemoveSourcesById ", conf_id, "\n"));
    }

    fn nsr_resolve_sources(&mut self) {
        out(msg!("NSR_ResolveSources\n"));
    }

    fn nsr_status_to_string(&self, status: i32) -> &'static str {
        match status {
            0 => "Success",
            1 => "No such source",
            2 => "Already in use",
            3 => "Too many sources",
            4 => "Invalid address",
            5 => "Invalid name",
            6 => "Unresolved name",
            _ => "?",
        }
    }

    fn rcl_add_refclock(&mut self, p: &RefclockParameters) {
        out(msg!(
            "RCL_AddRefclock ",
            &p.driver_name,
            " ",
            &p.driver_parameter,
            " dpoll=",
            p.driver_poll,
            " poll=",
            p.poll,
            " optional=",
            p.optional,
            " filter=",
            p.filter_length,
            " local=",
            p.local,
            " pps=",
            p.pps_forced,
            " rate=",
            p.pps_rate,
            " minsamples=",
            p.min_samples,
            " maxsamples=",
            p.max_samples,
            " maxunreach=",
            p.max_unreach,
            " sel=",
            p.sel_options,
            " maxlockage=",
            p.max_lock_age,
            " stratum=",
            p.stratum,
            " tai=",
            p.tai,
            " refid=",
            format!("{:08x}", p.ref_id),
            " lock=",
            format!("{:08x}", p.lock_ref_id),
            " offset=",
            g(p.offset),
            " delay=",
            g(p.delay),
            " precision=",
            g(p.precision),
            " maxdispersion=",
            g(p.max_dispersion),
            " width=",
            g(p.pulse_width),
            "\n"
        ));
    }

    fn ncr_add_broadcast_destination(&mut self, ip: &IpAddr, port: u16, interval: i32) {
        out(msg!(
            "NCR_AddBroadcastDestination ",
            util::ip_to_string(ip),
            " port=",
            port as i32,
            " interval=",
            interval,
            "\n"
        ));
    }

    fn ncr_add_access_restriction(&mut self, ip: &IpAddr, bits: i32, allow: i32, all: i32) -> bool {
        self.add_restriction("NCR_AddAccessRestriction", ip, bits, allow, all)
    }

    fn cam_add_access_restriction(&mut self, ip: &IpAddr, bits: i32, allow: i32, all: i32) -> bool {
        self.add_restriction("CAM_AddAccessRestriction", ip, bits, allow, all)
    }
}

fn s(x: &Option<Vec<u8>>) -> Vec<u8> {
    x.clone().unwrap_or_else(|| b"(null)".to_vec())
}

fn ip_or_q(ip: &IpAddr) -> Vec<u8> {
    if ip.family <= 3 { util::ip_to_string(ip) } else { b"?".to_vec() }
}

fn bind(family: u16, v4: IpAddr, v6: IpAddr) -> Vec<u8> {
    let ip = conf::bind_address_for(family, v4, v6);
    msg!(ip.family as i32, " ", ip_or_q(&ip))
}

fn dump_conf() {
    let c = conf::with(|c| c.clone());
    let mut o: Vec<u8> = Vec::new();
    macro_rules! p {
        ($($part:expr),* $(,)?) => { o.extend(msg!($($part),*, "\n")) };
    }
    p!("ntpport ", c.ntp_port);
    p!("acquisitionport ", c.acquisition_port);
    p!("driftfile ", s(&c.drift_file), " interval=", c.drift_file_interval);
    p!("logbanner ", c.log_banner);
    p!("logdir ", s(&c.logdir));
    p!("dumpdir ", s(&c.dumpdir));
    p!(
        "log measurements=",
        c.do_log_measurements,
        " raw=",
        c.raw_measurements,
        " selection=",
        c.do_log_selection,
        " statistics=",
        c.do_log_statistics,
        " tracking=",
        c.do_log_tracking,
        " rtc=",
        c.do_log_rtc,
        " refclocks=",
        c.do_log_refclocks,
        " tempcomp=",
        c.do_log_tempcomp
    );
    p!("keyfile ", s(&c.keys_file));
    p!("rtcautotrim ", g(c.rtc_autotrim_threshold));
    p!("rtcfile ", s(&c.rtc_file));
    p!("rtcdevice ", s(&c.rtc_device));
    p!("maxupdateskew ", g(c.max_update_skew));
    p!("maxdrift ", g(c.max_drift));
    p!("maxclockerror ", g(c.max_clock_error));
    p!("corrtimeratio ", g(c.correction_time_ratio));
    p!("authselectmode ", c.authselect_mode);
    p!("maxslewrate ", g(c.max_slew_rate));
    p!("clockprecision ", g(c.clock_precision));
    p!("maxdistance ", g(c.max_distance));
    p!("maxjitter ", g(c.max_jitter));
    p!("maxstratum ", c.max_stratum);
    p!("minstratum ", c.min_stratum);
    p!("reselectdist ", g(c.reselect_distance));
    p!("stratumweight ", g(c.stratum_weight));
    p!("combinelimit ", g(c.combine_limit));
    p!("manual ", c.enable_manual);
    o.extend(b"opencommands");
    for x in &c.open_commands {
        o.extend(msg!(" ", *x));
    }
    o.push(b'\n');
    p!("cmdport ", c.cmd_port);
    match conf::allow_local_reference() {
        Some(l) => p!(
            "local stratum=",
            l.stratum,
            " orphan=",
            l.orphan,
            " distance=",
            g(l.distance),
            " activate=",
            g(l.activate),
            " waitsynced=",
            g(l.wait_synced),
            " waitunsynced=",
            g(l.wait_unsynced)
        ),
        None => p!("local off"),
    }
    p!("rtconutc ", c.rtc_on_utc);
    p!("rtcsync ", c.rtc_sync);
    p!("makestep ", g(c.make_step_threshold), " ", c.make_step_limit);
    p!("maxchange ", g(c.max_offset), " ", c.max_offset_delay, " ", c.max_offset_ignore);
    p!("logchange ", g(c.log_change_threshold));
    let (en, th, u) = conf::get_mail_on_change();
    p!("mailonchange ", en as i32, " ", g(th), " ", s(&u));
    p!("noclientlog ", c.no_client_log);
    p!("clientloglimit ", c.client_log_limit);
    p!("fallbackdrift ", c.fb_drift_min, " ", c.fb_drift_max);
    // For other families C sets only the family; the address isn't printed then.
    for i in 0..=3u16 {
        p!("bindaddress ", i as i32, " ", bind(i, c.bind_address4, c.bind_address6));
        p!("bindacqaddress ", i as i32, " ", bind(i, c.bind_acq_address4, c.bind_acq_address6));
        p!("bindcmdaddress ", i as i32, " ", bind(i, c.bind_cmd_address4, c.bind_cmd_address6));
    }
    p!("binddevice ", s(&c.bind_ntp_iface));
    p!("bindacqdevice ", s(&c.bind_acq_iface));
    p!("bindcmddevice ", s(&c.bind_cmd_iface));
    p!("bindcmdpath ", s(&c.bind_cmd_path));
    p!("dscp ", c.ntp_dscp);
    p!("ntpsigndsocket ", s(&c.ntp_signd_socket));
    p!("pidfile ", s(&c.pidfile));
    p!("leapsecmode ", c.leapsec_mode);
    p!("leapsectz ", s(&c.leapsec_tz));
    p!("leapseclist ", s(&c.leapsec_list));
    p!("sched_priority ", c.sched_priority);
    p!("lock_all ", c.lock_memory);
    p!(
        "ratelimit ",
        c.ntp_ratelimit_enabled,
        " ",
        c.ntp_ratelimit_interval,
        " ",
        c.ntp_ratelimit_burst,
        " ",
        c.ntp_ratelimit_leak,
        " ",
        c.ntp_ratelimit_kod
    );
    p!(
        "ntsratelimit ",
        c.nts_ratelimit_enabled,
        " ",
        c.nts_ratelimit_interval,
        " ",
        c.nts_ratelimit_burst,
        " ",
        c.nts_ratelimit_leak
    );
    p!(
        "cmdratelimit ",
        c.cmd_ratelimit_enabled,
        " ",
        c.cmd_ratelimit_interval,
        " ",
        c.cmd_ratelimit_burst,
        " ",
        c.cmd_ratelimit_leak
    );
    p!("smoothtime ", g(c.smooth_max_freq), " ", g(c.smooth_max_wander), " ", c.smooth_leap_only);
    p!(
        "tempcomp ",
        s(&c.tempcomp_sensor_file),
        " ",
        g(c.tempcomp_interval),
        " ",
        s(&c.tempcomp_point_file),
        " ",
        g(c.tempcomp_t0),
        " ",
        g(c.tempcomp_k0),
        " ",
        g(c.tempcomp_k1),
        " ",
        g(c.tempcomp_k2)
    );
    p!("user ", s(&c.user));
    p!("maxsamples ", c.max_samples);
    p!("minsamples ", c.min_samples);
    p!("minsources ", c.min_sources);
    p!("hwclockfile ", s(&c.hwclock_file));
    p!("initsources ", c.init_sources.len());
    p!("initstepthreshold ", g(c.init_slew_threshold));
    for i in &c.hwts_interfaces {
        p!(
            "hwtimestamp ",
            &i.name,
            " minpoll=",
            i.minpoll,
            " maxpoll=",
            i.maxpoll,
            " minsamples=",
            i.min_samples,
            " maxsamples=",
            i.max_samples,
            " nocrossts=",
            i.nocrossts,
            " rxfilter=",
            i.rxfilter,
            " precision=",
            g(i.precision),
            " txcomp=",
            g(i.tx_comp),
            " rxcomp=",
            g(i.rx_comp)
        );
    }
    p!("hwtstimeout ", g(c.hwts_timeout));
    p!("maxtxbuffers ", c.max_tx_buffers);
    p!("ptpport ", c.ptp_port);
    p!("ptpdomain ", c.ptp_domain);
    p!("refresh ", c.refresh);
    o.extend(b"ntsaeads");
    for x in &c.nts_aeads {
        o.extend(msg!(" ", *x));
    }
    o.push(b'\n');
    p!("ntsdumpdir ", s(&c.nts_dump_dir));
    p!("ntsntpserver ", s(&c.nts_ntp_server));
    p!("ntsport ", c.nts_server_port);
    p!("ntsprocesses ", c.nts_server_processes);
    p!("maxntsconnections ", c.nts_server_connections);
    p!("ntsrefresh ", c.nts_refresh);
    p!("ntsrotate ", c.nts_rotate);
    for (path, id) in c.nts_trusted_certs_paths.iter().zip(&c.nts_trusted_certs_ids) {
        p!("ntstrustedcerts ", *id, " ", path);
    }
    p!("nosystemcert ", c.no_system_cert);
    p!("nocerttimecheck ", c.no_cert_time_check);
    out(o);
    File::stdout().flush();
}

fn probe_conf(args: &[Vec<u8>]) -> i32 {
    let (mut restarted, mut client_only, mut print, mut dirs, mut access) = (false, false, false, false, false);
    let (mut uid, mut gid) = (0u32, 0u32);
    let mut file: Option<&[u8]> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i][..];
        if a == b"-R" {
            restarted = true;
        } else if a == b"-c" {
            client_only = true;
        } else if a == b"-p" {
            print = true;
        } else if a == b"-a" {
            access = true;
        } else if a == b"-d" && i + 1 < args.len() && parse_ids(&args[i + 1]).is_some() {
            (uid, gid) = parse_ids(&args[i + 1]).expect("checked");
            dirs = true;
            i += 1;
        } else if a == b"-f" && i + 1 < args.len() {
            i += 1;
            file = Some(&args[i]);
        } else {
            break;
        }
        i += 1;
    }

    conf::initialise(restarted, client_only);
    if print {
        conf::enable_print();
    }
    if let Some(f) = file {
        conf::read_file(f);
    } else {
        while i < args.len() {
            let line = &args[i][..args[i].len().min(4095)];
            conf::parse_line(None, i as i32 + 1, line);
            i += 1;
        }
    }
    File::stdout().flush();

    dump_conf();

    if dirs {
        conf::create_dirs(uid, gid);
    }
    if access {
        conf::check_read_only_access();
    }

    let mut st = Stubs { next_conf_id: 1 };
    conf::add_init_sources(&mut st);
    conf::add_sources(&mut st);
    conf::add_refclocks(&mut st);
    conf::add_broadcasts(&mut st);
    conf::setup_access_restrictions(&mut st);
    File::stdout().flush();

    for var in ["PROBE_RELOAD", "PROBE_RELOAD2"] {
        if let Some(cmd) = std::env::var_os(var) {
            File::stdout().flush();
            let _ = std::process::Command::new("/bin/sh").arg("-c").arg(cmd).status();
            out(msg!("reload\n"));
            conf::reload_sources(&mut st);
            File::stdout().flush();
        }
    }

    let (certs, keys) = conf::get_nts_server_cert_and_key_files();
    for (c, k) in certs.iter().zip(&keys).rev() {
        out(msg!("ntsserver ", c, " ", k, "\n"));
    }
    0
}

/// `sscanf(s, "%u:%u")`.
fn parse_ids(s: &[u8]) -> Option<(u32, u32)> {
    let (a, n) = sys::scan_u32_n(s)?;
    let rest = s.get(n..)?.strip_prefix(b":")?;
    let (b, _) = sys::scan_u32_n(rest)?;
    Some((a, b))
}

fn hex(b: &[u8]) -> Vec<u8> {
    b.iter().flat_map(|x| format!("{x:02x}").into_bytes()).collect()
}

fn probe_keys(args: &[Vec<u8>]) -> i32 {
    let data: &[u8] = b"chrony-rs probe data: the quick brown fox";
    conf::initialise(false, false);
    let line = msg!("keyfile ", &args[0]);
    conf::parse_line(None, 1, &line[..line.len().min(4095)]);
    keys::initialise();

    for a in &args[1..] {
        let Some((id, _)) = sys::scan_u32_n(a) else { continue };
        let mut o = msg!("id ", id, " known=", keys::key_known(id) as i32);
        if let Some((t, bits)) = keys::get_key_info(id) {
            o.extend(msg!(" type=", t, " bits=", bits));
        }
        o.extend(msg!(" authlen=", keys::get_auth_length(id), " secure=", keys::check_key_length(id) as i32));
        let mut auth = [0u8; 64];
        for len in (0..=64).step_by(4) {
            auth = [0u8; 64];
            let r = keys::generate_auth_by_id(id, data, &mut auth[..len]);
            o.extend(msg!(" gen", len as i32, "=", r, ":", hex(&auth[..len])));
        }
        let len = keys::generate_auth_by_id(id, data, &mut auth[..]) as usize;
        for trunc in (0..=64usize).step_by(4) {
            let t = trunc as i32;
            o.extend(msg!(
                " check",
                t,
                "=",
                keys::check_auth(id, data, &auth[..len], t) as i32,
                ",",
                keys::check_auth(id, data, &auth[..trunc.min(len)], t) as i32,
                ",",
                keys::check_auth(id, &data[..data.len() - 1], &auth[..len], t) as i32
            ));
        }
        o.push(b'\n');
        out(o);
    }

    keys::finalise();
    0
}

fn ll(w: &[u8]) -> i64 {
    sys::strtol(w, 0).0
}

fn dbl(w: &[u8]) -> f64 {
    sys::scan_double_n(w).map_or(0.0, |(d, _)| d)
}

fn ts(sec: &[u8], nsec: &[u8]) -> Timespec {
    Timespec { tv_sec: ll(sec), tv_nsec: ll(nsec) }
}

fn n64(hi: &[u8], lo: &[u8]) -> NtpInt64 {
    NtpInt64 { hi: (ll(hi) as u32).to_be(), lo: (ll(lo) as u32).to_be() }
}

fn x8(v: u32) -> String {
    format!("{v:08x}")
}

fn status(s: Status) -> i32 {
    s as i32
}

fn run_util(f: &[u8], w: &[&[u8]], rest: &[u8]) -> Vec<u8> {
    let wi = |i: usize| -> &[u8] { if i < w.len() { w[i] } else { b"0" } };
    let n = w.len();
    let cut = |r: &[u8]| r[..r.len().min(2099)].to_vec();
    match f {
        b"d2ts" => {
            let t = util::double_to_timespec(dbl(wi(0)));
            msg!(t.tv_sec, " ", t.tv_nsec)
        }
        b"ts2d" => g(util::timespec_to_double(&ts(wi(0), wi(1)))),
        b"d2tv" => {
            let t = util::double_to_timeval(dbl(wi(0)));
            msg!(t.tv_sec, " ", t.tv_usec)
        }
        b"tv2d" => g(util::timeval_to_double(&Timeval { tv_sec: ll(wi(0)), tv_usec: ll(wi(1)) })),
        b"normts" => {
            let mut t = ts(wi(0), wi(1));
            util::normalise_timespec(&mut t);
            msg!(t.tv_sec, " ", t.tv_nsec)
        }
        b"diffts" => {
            let (a, b) = (ts(wi(0), wi(1)), ts(wi(2), wi(3)));
            let d = util::diff_timespecs(&a, &b);
            msg!(
                d.tv_sec,
                " ",
                d.tv_nsec,
                " ",
                g(util::diff_timespecs_to_double(&a, &b)),
                " ",
                util::compare_timespecs(&a, &b)
            )
        }
        b"addd" => {
            let t = util::add_double_to_timespec(&ts(wi(0), wi(1)), dbl(wi(2)));
            msg!(t.tv_sec, " ", t.tv_nsec, " ", util::timespec_to_string(&t))
        }
        b"avg" => {
            let (t, d) = util::average_diff_timespecs(&ts(wi(0), wi(1)), &ts(wi(2), wi(3)));
            msg!(t.tv_sec, " ", t.tv_nsec, " ", g(d))
        }
        b"adjust" => {
            let (t, d) = util::adjust_timespec(&ts(wi(0), wi(1)), &ts(wi(2), wi(3)), dbl(wi(4)), dbl(wi(5)));
            msg!(t.tv_sec, " ", t.tv_nsec, " ", g(d))
        }
        b"ntp32" => {
            let d = dbl(wi(0));
            msg!(
                x8(u32::from_be(util::double_to_ntp32(d))),
                " ",
                x8(u32::from_be(util::double_to_ntp32f28(d))),
                " ",
                g(util::ntp32_to_double(util::double_to_ntp32(d))),
                " ",
                g(util::ntp32f28_to_double(util::double_to_ntp32f28(d)))
            )
        }
        b"ntp32d" => {
            let u = (ll(wi(0)) as u32).to_be();
            msg!(g(util::ntp32_to_double(u)), " ", g(util::ntp32f28_to_double(u)))
        }
        b"ts2ntp" => {
            let fuzz = n64(wi(2), wi(3));
            let x = util::timespec_to_ntp64(&ts(wi(0), wi(1)), if n > 2 { Some(&fuzz) } else { None });
            let t = util::ntp64_to_timespec(&x);
            msg!(
                x8(u32::from_be(x.hi)),
                " ",
                x8(u32::from_be(x.lo)),
                " ",
                t.tv_sec,
                " ",
                t.tv_nsec,
                " ",
                util::ntp64_to_string(&x),
                " ",
                g(util::ntp64_to_double(&x))
            )
        }
        b"ntp2ts" => {
            let (a, b) = (n64(wi(0), wi(1)), n64(wi(2), wi(3)));
            let t = util::ntp64_to_timespec(&a);
            msg!(
                t.tv_sec,
                " ",
                t.tv_nsec,
                " ",
                g(util::diff_ntp64_to_double(&a, &b)),
                " ",
                util::compare_ntp64(&a, &b),
                " ",
                util::is_zero_ntp64(&a) as i32,
                " ",
                util::is_equal_any_ntp64(&a, None, Some(&b), None) as i32
            )
        }
        b"d2ntp" => {
            let x = util::double_to_ntp64(dbl(wi(0)));
            msg!(x8(u32::from_be(x.hi)), " ", x8(u32::from_be(x.lo)))
        }
        b"sane" => msg!(util::is_time_offset_sane(&ts(wi(0), wi(1)), dbl(wi(2))) as i32),
        b"log2" => g(util::log2_to_double(ll(wi(0)) as i32)),
        b"float" => {
            let u = util::float_host_to_network(dbl(wi(0)));
            msg!(x8(u32::from_be(u)), " ", g(util::float_network_to_host(u)))
        }
        b"floatd" => g(util::float_network_to_host((ll(wi(0)) as u32).to_be())),
        b"ip" => {
            if let Some(ip) = util::string_to_ip(wi(0)) {
                let sa = IpSockAddr { ip_addr: ip, port: ll(wi(1)) as u16 };
                msg!(
                    ip.family as i32,
                    " ",
                    util::ip_to_string(&ip),
                    " refid=",
                    x8(util::ip_to_refid(&ip)),
                    "\n",
                    util::ip_sock_addr_to_string(&sa),
                    " ",
                    util::ip_subnet_to_string(&ip, ll(wi(2)) as i32),
                    " ",
                    util::ip_subnet_to_string(&ip, if ip.family == IPADDR_INET6 { 128 } else { 32 })
                )
            } else if let Some(ip) = util::string_to_id_ip(wi(0)) {
                msg!("id ", util::ip_to_string(&ip))
            } else {
                msg!("not an address")
            }
        }
        b"cmpip" => {
            let a = util::string_to_ip(wi(0));
            let b = util::string_to_ip(wi(1));
            let mask = if n > 2 { util::string_to_ip(wi(2)) } else { None };
            match (a, b) {
                (Some(a), Some(b)) => msg!(util::compare_ips(&a, &b, mask.as_ref())),
                _ => msg!("-"),
            }
        }
        b"refid" => msg!("[", util::refid_to_string(ll(wi(0)) as u32), "]"),
        b"adf" => ADF.with(|t| {
            // probe.c's table kept between the lines
            let mut t = t.borrow_mut();
            let ip = if wi(1) == b"any" {
                IpAddr::unspec()
            } else {
                util::string_to_ip(wi(1)).unwrap_or(IpAddr { family: 99, ..IpAddr::unspec() })
            };
            let bits = ll(wi(2)) as i32;
            let r = match wi(0) {
                b"allow" => t.allow(&ip, bits),
                b"allowall" => t.allow_all(&ip, bits),
                b"deny" => t.deny(&ip, bits),
                b"denyall" => t.deny_all(&ip, bits),
                _ => Ok(()),
            };
            match wi(0) {
                b"check" => msg!(t.is_allowed(&ip) as i32),
                b"any" => msg!(t.is_any_allowed(ll(wi(1)) as u16) as i32),
                b"reset" => {
                    *t = AuthTable::new();
                    msg!("reset")
                }
                _ => msg!(if r.is_ok() { "ok" } else { "bad" }),
            }
        }),
        b"timelog" => util::time_to_log_form(ll(wi(0))),
        b"hex2b" => {
            let a = (ll(wi(1)) as i32).clamp(0, 64) as usize;
            let b = util::hex_to_bytes(wi(0), a).unwrap_or_default();
            msg!(b.len(), " ", hex(&b))
        }
        b"b2h" => {
            let b = util::hex_to_bytes(wi(0), 64).unwrap_or_default();
            let l = ll(wi(1)) as u32;
            let l = if (l as usize) < 2100 { l as usize } else { 2100 };
            match util::bytes_to_hex(&b, l) {
                Some(h) => msg!("1 ", h),
                None => msg!("0 "),
            }
        }
        b"pathdir" => msg!("[", util::path_to_dir(rest), "]"),
        b"split" => {
            let (words, a) = util::split_string(&cut(rest), 4);
            let mut o = msg!(a);
            for word in words.iter().take(4.min(a)) {
                o.extend(msg!(" [", word, "]"));
            }
            o
        }
        b"normalize" => msg!("[", cmdparse::normalize_line(&cut(rest)), "]"),
        b"splitword" => {
            let r = cut(rest);
            let (a, b) = cmdparse::split_word(&r);
            msg!("[", a, "] [", b, "]")
        }
        b"ntpsrc" => {
            let mut src = cmdparse::NtpSource::default();
            let st = cmdparse::parse_ntp_source_add(&cut(rest), &mut src);
            let name = if st == Status::MissingArgument { b"-".to_vec() } else { src.name.clone() };
            let mut o = msg!(status(st), " name=", name, " family=", src.family, " port=", src.port, "\n");
            File::stdout().write(&o);
            o.clear();
            print_params(&src.params);
            o
        }
        b"allow" => match cmdparse::parse_allow_deny(&cut(rest)) {
            Some(a) => msg!(
                "1 all=",
                a.all as i32,
                " ",
                a.ip.family as i32,
                " ",
                util::ip_to_string(&a.ip),
                " bits=",
                a.subnet_bits
            ),
            None => msg!("0"),
        },
        b"local" => {
            let (st, l) = cmdparse::parse_local(&cut(rest));
            let mut o = msg!(status(st));
            if st == Status::Success {
                o.extend(msg!(
                    " ",
                    l.stratum,
                    " ",
                    l.orphan,
                    " ",
                    g(l.distance),
                    " ",
                    g(l.activate),
                    " ",
                    g(l.wait_synced),
                    " ",
                    g(l.wait_unsynced)
                ));
            }
            o
        }
        b"key" => match cmdparse::parse_key(&cut(rest)) {
            Some((id, t, k)) => msg!("1 ", id, " [", t, "] [", k, "]"),
            None => msg!("0"),
        },
        b"prefid" => {
            let (u, a) = cmdparse::parse_refid(&cut(rest));
            msg!(a, " ", x8(if a != 0 { u } else { 0 }))
        }
        b"dns" => {
            let a = ll(wi(1)) as i32;
            nameserv::set_address_family(ll(wi(2)) as u16);
            let (st, ips) = nameserv::name2ipaddress(wi(0), a.max(0) as usize);
            let mut o = msg!(st as i32);
            for ip in ips.iter().take(a.max(0) as usize) {
                o.extend(msg!(" ", util::ip_to_string(ip)));
            }
            nameserv::set_address_family(chrony::addressing::IPADDR_UNSPEC);
            o
        }
        _ => msg!("unknown ", f),
    }
}

fn probe_util() -> i32 {
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    let mut line = Vec::new();
    loop {
        line.clear();
        if lock.read_until(b'\n', &mut line).unwrap_or(0) == 0 {
            break;
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        let l = &line[..];
        let rest: &[u8] = match l.iter().position(|&b| b == b' ') {
            Some(i) => &l[i + 1..],
            None => &[],
        };
        let mut words = l.split(|&b| b == b' ').filter(|w| !w.is_empty());
        let Some(f) = words.next() else { continue };
        let w: Vec<&[u8]> = words.take(16).collect();
        out(msg!(l, ": "));
        let mut o = run_util(f, &w, rest);
        if !o.is_empty() || f != b"ntpsrc" {
            o.push(b'\n');
            out(o);
        }
        File::stdout().flush();
    }
    0
}

/// get_date() of each line of stdin, relative to the time `now`.
fn probe_getdate(now: &[u8]) -> i32 {
    use std::io::Read;
    let now: libc::time_t = std::str::from_utf8(now).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
    let mut input = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut input);
    // fgets() of 1024 bytes: longer lines come in pieces.
    let mut rest = &input[..];
    while !rest.is_empty() {
        let mut n = rest.iter().position(|&c| c == b'\n').map_or(rest.len(), |i| i + 1);
        n = n.min(1023);
        let mut line = &rest[..n];
        rest = &rest[n..];
        if line.last() == Some(&b'\n') {
            line = &line[..line.len() - 1];
        }
        out(msg!(chrony::getdate::get_date(line, Some(now)) as i64, "\n"));
    }
    0
}

/// candm.h's layout and pktlength.c's lengths.
#[rustfmt::skip]
fn probe_layout() -> i32 {
    use chrony::candm::*;
    use chrony::util::{Integer64, NetTimespec};
    use std::mem::offset_of;
    let _ = (size_of::<Integer64>(), size_of::<NetTimespec>());
    out(msg!("IPAddr size ", size_of::<WireIpAddr>(), " align ", align_of::<WireIpAddr>(), "\n"));
    out(msg!("REQ_Null size ", size_of::<ReqNull>(), "\n"));
    out(msg!("REQ_Null.EOR ", offset_of!(ReqNull, eor), "\n"));
    out(msg!("REQ_Online size ", size_of::<ReqOnline>(), "\n"));
    out(msg!("REQ_Online.mask ", offset_of!(ReqOnline, mask), "\n"));
    out(msg!("REQ_Online.address ", offset_of!(ReqOnline, address), "\n"));
    out(msg!("REQ_Online.EOR ", offset_of!(ReqOnline, eor), "\n"));
    out(msg!("REQ_Offline size ", size_of::<ReqOffline>(), "\n"));
    out(msg!("REQ_Offline.mask ", offset_of!(ReqOffline, mask), "\n"));
    out(msg!("REQ_Offline.address ", offset_of!(ReqOffline, address), "\n"));
    out(msg!("REQ_Offline.EOR ", offset_of!(ReqOffline, eor), "\n"));
    out(msg!("REQ_Burst size ", size_of::<ReqBurst>(), "\n"));
    out(msg!("REQ_Burst.mask ", offset_of!(ReqBurst, mask), "\n"));
    out(msg!("REQ_Burst.address ", offset_of!(ReqBurst, address), "\n"));
    out(msg!("REQ_Burst.n_good_samples ", offset_of!(ReqBurst, n_good_samples), "\n"));
    out(msg!("REQ_Burst.n_total_samples ", offset_of!(ReqBurst, n_total_samples), "\n"));
    out(msg!("REQ_Burst.EOR ", offset_of!(ReqBurst, eor), "\n"));
    out(msg!("REQ_Modify_Minpoll size ", size_of::<ReqModifyMinpoll>(), "\n"));
    out(msg!("REQ_Modify_Minpoll.address ", offset_of!(ReqModifyMinpoll, address), "\n"));
    out(msg!("REQ_Modify_Minpoll.new_minpoll ", offset_of!(ReqModifyMinpoll, new_minpoll), "\n"));
    out(msg!("REQ_Modify_Minpoll.EOR ", offset_of!(ReqModifyMinpoll, eor), "\n"));
    out(msg!("REQ_Modify_Maxpoll size ", size_of::<ReqModifyMaxpoll>(), "\n"));
    out(msg!("REQ_Modify_Maxpoll.address ", offset_of!(ReqModifyMaxpoll, address), "\n"));
    out(msg!("REQ_Modify_Maxpoll.new_maxpoll ", offset_of!(ReqModifyMaxpoll, new_maxpoll), "\n"));
    out(msg!("REQ_Modify_Maxpoll.EOR ", offset_of!(ReqModifyMaxpoll, eor), "\n"));
    out(msg!("REQ_Dump size ", size_of::<ReqDump>(), "\n"));
    out(msg!("REQ_Dump.pad ", offset_of!(ReqDump, pad), "\n"));
    out(msg!("REQ_Dump.EOR ", offset_of!(ReqDump, eor), "\n"));
    out(msg!("REQ_Modify_Maxdelay size ", size_of::<ReqModifyMaxdelay>(), "\n"));
    out(msg!("REQ_Modify_Maxdelay.address ", offset_of!(ReqModifyMaxdelay, address), "\n"));
    out(msg!("REQ_Modify_Maxdelay.new_max_delay ", offset_of!(ReqModifyMaxdelay, new_max_delay), "\n"));
    out(msg!("REQ_Modify_Maxdelay.EOR ", offset_of!(ReqModifyMaxdelay, eor), "\n"));
    out(msg!("REQ_Modify_Maxdelayratio size ", size_of::<ReqModifyMaxdelayratio>(), "\n"));
    out(msg!("REQ_Modify_Maxdelayratio.address ", offset_of!(ReqModifyMaxdelayratio, address), "\n"));
    out(msg!("REQ_Modify_Maxdelayratio.new_max_delay_ratio ", offset_of!(ReqModifyMaxdelayratio, new_max_delay_ratio), "\n"));
    out(msg!("REQ_Modify_Maxdelayratio.EOR ", offset_of!(ReqModifyMaxdelayratio, eor), "\n"));
    out(msg!("REQ_Modify_Maxdelaydevratio size ", size_of::<ReqModifyMaxdelaydevratio>(), "\n"));
    out(msg!("REQ_Modify_Maxdelaydevratio.address ", offset_of!(ReqModifyMaxdelaydevratio, address), "\n"));
    out(msg!("REQ_Modify_Maxdelaydevratio.new_max_delay_dev_ratio ", offset_of!(ReqModifyMaxdelaydevratio, new_max_delay_dev_ratio), "\n"));
    out(msg!("REQ_Modify_Maxdelaydevratio.EOR ", offset_of!(ReqModifyMaxdelaydevratio, eor), "\n"));
    out(msg!("REQ_Modify_Minstratum size ", size_of::<ReqModifyMinstratum>(), "\n"));
    out(msg!("REQ_Modify_Minstratum.address ", offset_of!(ReqModifyMinstratum, address), "\n"));
    out(msg!("REQ_Modify_Minstratum.new_min_stratum ", offset_of!(ReqModifyMinstratum, new_min_stratum), "\n"));
    out(msg!("REQ_Modify_Minstratum.EOR ", offset_of!(ReqModifyMinstratum, eor), "\n"));
    out(msg!("REQ_Modify_Polltarget size ", size_of::<ReqModifyPolltarget>(), "\n"));
    out(msg!("REQ_Modify_Polltarget.address ", offset_of!(ReqModifyPolltarget, address), "\n"));
    out(msg!("REQ_Modify_Polltarget.new_poll_target ", offset_of!(ReqModifyPolltarget, new_poll_target), "\n"));
    out(msg!("REQ_Modify_Polltarget.EOR ", offset_of!(ReqModifyPolltarget, eor), "\n"));
    out(msg!("REQ_Modify_Maxupdateskew size ", size_of::<ReqModifyMaxupdateskew>(), "\n"));
    out(msg!("REQ_Modify_Maxupdateskew.new_max_update_skew ", offset_of!(ReqModifyMaxupdateskew, new_max_update_skew), "\n"));
    out(msg!("REQ_Modify_Maxupdateskew.EOR ", offset_of!(ReqModifyMaxupdateskew, eor), "\n"));
    out(msg!("REQ_Modify_Makestep size ", size_of::<ReqModifyMakestep>(), "\n"));
    out(msg!("REQ_Modify_Makestep.limit ", offset_of!(ReqModifyMakestep, limit), "\n"));
    out(msg!("REQ_Modify_Makestep.threshold ", offset_of!(ReqModifyMakestep, threshold), "\n"));
    out(msg!("REQ_Modify_Makestep.EOR ", offset_of!(ReqModifyMakestep, eor), "\n"));
    out(msg!("REQ_Settime size ", size_of::<ReqSettime>(), "\n"));
    out(msg!("REQ_Settime.ts ", offset_of!(ReqSettime, ts), "\n"));
    out(msg!("REQ_Settime.EOR ", offset_of!(ReqSettime, eor), "\n"));
    out(msg!("REQ_Local size ", size_of::<ReqLocal>(), "\n"));
    out(msg!("REQ_Local.on_off ", offset_of!(ReqLocal, on_off), "\n"));
    out(msg!("REQ_Local.stratum ", offset_of!(ReqLocal, stratum), "\n"));
    out(msg!("REQ_Local.distance ", offset_of!(ReqLocal, distance), "\n"));
    out(msg!("REQ_Local.orphan ", offset_of!(ReqLocal, orphan), "\n"));
    out(msg!("REQ_Local.activate ", offset_of!(ReqLocal, activate), "\n"));
    out(msg!("REQ_Local.wait_synced ", offset_of!(ReqLocal, wait_synced), "\n"));
    out(msg!("REQ_Local.wait_unsynced ", offset_of!(ReqLocal, wait_unsynced), "\n"));
    out(msg!("REQ_Local.EOR ", offset_of!(ReqLocal, eor), "\n"));
    out(msg!("REQ_Manual size ", size_of::<ReqManual>(), "\n"));
    out(msg!("REQ_Manual.option ", offset_of!(ReqManual, option), "\n"));
    out(msg!("REQ_Manual.EOR ", offset_of!(ReqManual, eor), "\n"));
    out(msg!("REQ_Source_Data size ", size_of::<ReqSourceData>(), "\n"));
    out(msg!("REQ_Source_Data.index ", offset_of!(ReqSourceData, index), "\n"));
    out(msg!("REQ_Source_Data.EOR ", offset_of!(ReqSourceData, eor), "\n"));
    out(msg!("REQ_Allow_Deny size ", size_of::<ReqAllowDeny>(), "\n"));
    out(msg!("REQ_Allow_Deny.ip ", offset_of!(ReqAllowDeny, ip), "\n"));
    out(msg!("REQ_Allow_Deny.subnet_bits ", offset_of!(ReqAllowDeny, subnet_bits), "\n"));
    out(msg!("REQ_Allow_Deny.EOR ", offset_of!(ReqAllowDeny, eor), "\n"));
    out(msg!("REQ_Ac_Check size ", size_of::<ReqAcCheck>(), "\n"));
    out(msg!("REQ_Ac_Check.ip ", offset_of!(ReqAcCheck, ip), "\n"));
    out(msg!("REQ_Ac_Check.EOR ", offset_of!(ReqAcCheck, eor), "\n"));
    out(msg!("REQ_NTP_Source size ", size_of::<ReqNtpSource>(), "\n"));
    out(msg!("REQ_NTP_Source.type ", offset_of!(ReqNtpSource, type_), "\n"));
    out(msg!("REQ_NTP_Source.name ", offset_of!(ReqNtpSource, name), "\n"));
    out(msg!("REQ_NTP_Source.port ", offset_of!(ReqNtpSource, port), "\n"));
    out(msg!("REQ_NTP_Source.minpoll ", offset_of!(ReqNtpSource, minpoll), "\n"));
    out(msg!("REQ_NTP_Source.maxpoll ", offset_of!(ReqNtpSource, maxpoll), "\n"));
    out(msg!("REQ_NTP_Source.presend_minpoll ", offset_of!(ReqNtpSource, presend_minpoll), "\n"));
    out(msg!("REQ_NTP_Source.min_stratum ", offset_of!(ReqNtpSource, min_stratum), "\n"));
    out(msg!("REQ_NTP_Source.poll_target ", offset_of!(ReqNtpSource, poll_target), "\n"));
    out(msg!("REQ_NTP_Source.version ", offset_of!(ReqNtpSource, version), "\n"));
    out(msg!("REQ_NTP_Source.max_sources ", offset_of!(ReqNtpSource, max_sources), "\n"));
    out(msg!("REQ_NTP_Source.min_samples ", offset_of!(ReqNtpSource, min_samples), "\n"));
    out(msg!("REQ_NTP_Source.max_samples ", offset_of!(ReqNtpSource, max_samples), "\n"));
    out(msg!("REQ_NTP_Source.max_unreach ", offset_of!(ReqNtpSource, max_unreach), "\n"));
    out(msg!("REQ_NTP_Source.filter_length ", offset_of!(ReqNtpSource, filter_length), "\n"));
    out(msg!("REQ_NTP_Source.authkey ", offset_of!(ReqNtpSource, authkey), "\n"));
    out(msg!("REQ_NTP_Source.nts_port ", offset_of!(ReqNtpSource, nts_port), "\n"));
    out(msg!("REQ_NTP_Source.cert_set ", offset_of!(ReqNtpSource, cert_set), "\n"));
    out(msg!("REQ_NTP_Source.max_nts_retry ", offset_of!(ReqNtpSource, max_nts_retry), "\n"));
    out(msg!("REQ_NTP_Source.max_delay ", offset_of!(ReqNtpSource, max_delay), "\n"));
    out(msg!("REQ_NTP_Source.max_delay_ratio ", offset_of!(ReqNtpSource, max_delay_ratio), "\n"));
    out(msg!("REQ_NTP_Source.max_delay_dev_ratio ", offset_of!(ReqNtpSource, max_delay_dev_ratio), "\n"));
    out(msg!("REQ_NTP_Source.max_delay_quant ", offset_of!(ReqNtpSource, max_delay_quant), "\n"));
    out(msg!("REQ_NTP_Source.min_delay ", offset_of!(ReqNtpSource, min_delay), "\n"));
    out(msg!("REQ_NTP_Source.asymmetry ", offset_of!(ReqNtpSource, asymmetry), "\n"));
    out(msg!("REQ_NTP_Source.offset ", offset_of!(ReqNtpSource, offset), "\n"));
    out(msg!("REQ_NTP_Source.flags ", offset_of!(ReqNtpSource, flags), "\n"));
    out(msg!("REQ_NTP_Source.reserved ", offset_of!(ReqNtpSource, reserved), "\n"));
    out(msg!("REQ_NTP_Source.EOR ", offset_of!(ReqNtpSource, eor), "\n"));
    out(msg!("REQ_Del_Source size ", size_of::<ReqDelSource>(), "\n"));
    out(msg!("REQ_Del_Source.ip_addr ", offset_of!(ReqDelSource, ip_addr), "\n"));
    out(msg!("REQ_Del_Source.EOR ", offset_of!(ReqDelSource, eor), "\n"));
    out(msg!("REQ_Dfreq size ", size_of::<ReqDfreq>(), "\n"));
    out(msg!("REQ_Dfreq.dfreq ", offset_of!(ReqDfreq, dfreq), "\n"));
    out(msg!("REQ_Dfreq.EOR ", offset_of!(ReqDfreq, eor), "\n"));
    out(msg!("REQ_Doffset size ", size_of::<ReqDoffset>(), "\n"));
    out(msg!("REQ_Doffset.doffset ", offset_of!(ReqDoffset, doffset), "\n"));
    out(msg!("REQ_Doffset.EOR ", offset_of!(ReqDoffset, eor), "\n"));
    out(msg!("REQ_Sourcestats size ", size_of::<ReqSourcestats>(), "\n"));
    out(msg!("REQ_Sourcestats.index ", offset_of!(ReqSourcestats, index), "\n"));
    out(msg!("REQ_Sourcestats.EOR ", offset_of!(ReqSourcestats, eor), "\n"));
    out(msg!("REQ_ClientAccessesByIndex size ", size_of::<ReqClientAccessesByIndex>(), "\n"));
    out(msg!("REQ_ClientAccessesByIndex.first_index ", offset_of!(ReqClientAccessesByIndex, first_index), "\n"));
    out(msg!("REQ_ClientAccessesByIndex.n_clients ", offset_of!(ReqClientAccessesByIndex, n_clients), "\n"));
    out(msg!("REQ_ClientAccessesByIndex.min_hits ", offset_of!(ReqClientAccessesByIndex, min_hits), "\n"));
    out(msg!("REQ_ClientAccessesByIndex.reset ", offset_of!(ReqClientAccessesByIndex, reset), "\n"));
    out(msg!("REQ_ClientAccessesByIndex.EOR ", offset_of!(ReqClientAccessesByIndex, eor), "\n"));
    out(msg!("REQ_ManualDelete size ", size_of::<ReqManualDelete>(), "\n"));
    out(msg!("REQ_ManualDelete.index ", offset_of!(ReqManualDelete, index), "\n"));
    out(msg!("REQ_ManualDelete.EOR ", offset_of!(ReqManualDelete, eor), "\n"));
    out(msg!("REQ_ReselectDistance size ", size_of::<ReqReselectDistance>(), "\n"));
    out(msg!("REQ_ReselectDistance.distance ", offset_of!(ReqReselectDistance, distance), "\n"));
    out(msg!("REQ_ReselectDistance.EOR ", offset_of!(ReqReselectDistance, eor), "\n"));
    out(msg!("REQ_SmoothTime size ", size_of::<ReqSmoothTime>(), "\n"));
    out(msg!("REQ_SmoothTime.option ", offset_of!(ReqSmoothTime, option), "\n"));
    out(msg!("REQ_SmoothTime.EOR ", offset_of!(ReqSmoothTime, eor), "\n"));
    out(msg!("REQ_NTPData size ", size_of::<ReqNtpData>(), "\n"));
    out(msg!("REQ_NTPData.ip_addr ", offset_of!(ReqNtpData, ip_addr), "\n"));
    out(msg!("REQ_NTPData.EOR ", offset_of!(ReqNtpData, eor), "\n"));
    out(msg!("REQ_NTPSourceName size ", size_of::<ReqNtpSourceName>(), "\n"));
    out(msg!("REQ_NTPSourceName.ip_addr ", offset_of!(ReqNtpSourceName, ip_addr), "\n"));
    out(msg!("REQ_NTPSourceName.EOR ", offset_of!(ReqNtpSourceName, eor), "\n"));
    out(msg!("REQ_AuthData size ", size_of::<ReqAuthData>(), "\n"));
    out(msg!("REQ_AuthData.ip_addr ", offset_of!(ReqAuthData, ip_addr), "\n"));
    out(msg!("REQ_AuthData.EOR ", offset_of!(ReqAuthData, eor), "\n"));
    out(msg!("REQ_SelectData size ", size_of::<ReqSelectData>(), "\n"));
    out(msg!("REQ_SelectData.index ", offset_of!(ReqSelectData, index), "\n"));
    out(msg!("REQ_SelectData.EOR ", offset_of!(ReqSelectData, eor), "\n"));
    out(msg!("REQ_Modify_SelectOpts size ", size_of::<ReqModifySelectOpts>(), "\n"));
    out(msg!("REQ_Modify_SelectOpts.address ", offset_of!(ReqModifySelectOpts, address), "\n"));
    out(msg!("REQ_Modify_SelectOpts.ref_id ", offset_of!(ReqModifySelectOpts, ref_id), "\n"));
    out(msg!("REQ_Modify_SelectOpts.mask ", offset_of!(ReqModifySelectOpts, mask), "\n"));
    out(msg!("REQ_Modify_SelectOpts.options ", offset_of!(ReqModifySelectOpts, options), "\n"));
    out(msg!("REQ_Modify_SelectOpts.EOR ", offset_of!(ReqModifySelectOpts, eor), "\n"));
    out(msg!("REQ_Modify_Offset size ", size_of::<ReqModifyOffset>(), "\n"));
    out(msg!("REQ_Modify_Offset.address ", offset_of!(ReqModifyOffset, address), "\n"));
    out(msg!("REQ_Modify_Offset.ref_id ", offset_of!(ReqModifyOffset, ref_id), "\n"));
    out(msg!("REQ_Modify_Offset.new_offset ", offset_of!(ReqModifyOffset, new_offset), "\n"));
    out(msg!("REQ_Modify_Offset.EOR ", offset_of!(ReqModifyOffset, eor), "\n"));
    out(msg!("CMD_Request size ", size_of::<CmdRequest>(), "\n"));
    out(msg!("CMD_Request.version ", offset_of!(CmdRequest, version), "\n"));
    out(msg!("CMD_Request.pkt_type ", offset_of!(CmdRequest, pkt_type), "\n"));
    out(msg!("CMD_Request.res1 ", offset_of!(CmdRequest, res1), "\n"));
    out(msg!("CMD_Request.res2 ", offset_of!(CmdRequest, res2), "\n"));
    out(msg!("CMD_Request.command ", offset_of!(CmdRequest, command), "\n"));
    out(msg!("CMD_Request.attempt ", offset_of!(CmdRequest, attempt), "\n"));
    out(msg!("CMD_Request.sequence ", offset_of!(CmdRequest, sequence), "\n"));
    out(msg!("CMD_Request.pad1 ", offset_of!(CmdRequest, pad1), "\n"));
    out(msg!("CMD_Request.pad2 ", offset_of!(CmdRequest, pad2), "\n"));
    out(msg!("CMD_Request.data ", offset_of!(CmdRequest, data), "\n"));
    out(msg!("CMD_Request.padding ", offset_of!(CmdRequest, padding), "\n"));
    out(msg!("RPY_Null size ", size_of::<RpyNull>(), "\n"));
    out(msg!("RPY_Null.EOR ", offset_of!(RpyNull, eor), "\n"));
    out(msg!("RPY_N_Sources size ", size_of::<RpyNSources>(), "\n"));
    out(msg!("RPY_N_Sources.n_sources ", offset_of!(RpyNSources, n_sources), "\n"));
    out(msg!("RPY_N_Sources.EOR ", offset_of!(RpyNSources, eor), "\n"));
    out(msg!("RPY_Source_Data size ", size_of::<RpySourceData>(), "\n"));
    out(msg!("RPY_Source_Data.ip_addr ", offset_of!(RpySourceData, ip_addr), "\n"));
    out(msg!("RPY_Source_Data.poll ", offset_of!(RpySourceData, poll), "\n"));
    out(msg!("RPY_Source_Data.stratum ", offset_of!(RpySourceData, stratum), "\n"));
    out(msg!("RPY_Source_Data.state ", offset_of!(RpySourceData, state), "\n"));
    out(msg!("RPY_Source_Data.mode ", offset_of!(RpySourceData, mode), "\n"));
    out(msg!("RPY_Source_Data.flags ", offset_of!(RpySourceData, flags), "\n"));
    out(msg!("RPY_Source_Data.reachability ", offset_of!(RpySourceData, reachability), "\n"));
    out(msg!("RPY_Source_Data.since_sample ", offset_of!(RpySourceData, since_sample), "\n"));
    out(msg!("RPY_Source_Data.orig_latest_meas ", offset_of!(RpySourceData, orig_latest_meas), "\n"));
    out(msg!("RPY_Source_Data.latest_meas ", offset_of!(RpySourceData, latest_meas), "\n"));
    out(msg!("RPY_Source_Data.latest_meas_err ", offset_of!(RpySourceData, latest_meas_err), "\n"));
    out(msg!("RPY_Source_Data.EOR ", offset_of!(RpySourceData, eor), "\n"));
    out(msg!("RPY_Tracking size ", size_of::<RpyTracking>(), "\n"));
    out(msg!("RPY_Tracking.ref_id ", offset_of!(RpyTracking, ref_id), "\n"));
    out(msg!("RPY_Tracking.ip_addr ", offset_of!(RpyTracking, ip_addr), "\n"));
    out(msg!("RPY_Tracking.stratum ", offset_of!(RpyTracking, stratum), "\n"));
    out(msg!("RPY_Tracking.leap_status ", offset_of!(RpyTracking, leap_status), "\n"));
    out(msg!("RPY_Tracking.ref_time ", offset_of!(RpyTracking, ref_time), "\n"));
    out(msg!("RPY_Tracking.current_correction ", offset_of!(RpyTracking, current_correction), "\n"));
    out(msg!("RPY_Tracking.last_offset ", offset_of!(RpyTracking, last_offset), "\n"));
    out(msg!("RPY_Tracking.rms_offset ", offset_of!(RpyTracking, rms_offset), "\n"));
    out(msg!("RPY_Tracking.freq_ppm ", offset_of!(RpyTracking, freq_ppm), "\n"));
    out(msg!("RPY_Tracking.resid_freq_ppm ", offset_of!(RpyTracking, resid_freq_ppm), "\n"));
    out(msg!("RPY_Tracking.skew_ppm ", offset_of!(RpyTracking, skew_ppm), "\n"));
    out(msg!("RPY_Tracking.root_delay ", offset_of!(RpyTracking, root_delay), "\n"));
    out(msg!("RPY_Tracking.root_dispersion ", offset_of!(RpyTracking, root_dispersion), "\n"));
    out(msg!("RPY_Tracking.last_update_interval ", offset_of!(RpyTracking, last_update_interval), "\n"));
    out(msg!("RPY_Tracking.EOR ", offset_of!(RpyTracking, eor), "\n"));
    out(msg!("RPY_Sourcestats size ", size_of::<RpySourcestats>(), "\n"));
    out(msg!("RPY_Sourcestats.ref_id ", offset_of!(RpySourcestats, ref_id), "\n"));
    out(msg!("RPY_Sourcestats.ip_addr ", offset_of!(RpySourcestats, ip_addr), "\n"));
    out(msg!("RPY_Sourcestats.n_samples ", offset_of!(RpySourcestats, n_samples), "\n"));
    out(msg!("RPY_Sourcestats.n_runs ", offset_of!(RpySourcestats, n_runs), "\n"));
    out(msg!("RPY_Sourcestats.span_seconds ", offset_of!(RpySourcestats, span_seconds), "\n"));
    out(msg!("RPY_Sourcestats.sd ", offset_of!(RpySourcestats, sd), "\n"));
    out(msg!("RPY_Sourcestats.resid_freq_ppm ", offset_of!(RpySourcestats, resid_freq_ppm), "\n"));
    out(msg!("RPY_Sourcestats.skew_ppm ", offset_of!(RpySourcestats, skew_ppm), "\n"));
    out(msg!("RPY_Sourcestats.est_offset ", offset_of!(RpySourcestats, est_offset), "\n"));
    out(msg!("RPY_Sourcestats.est_offset_err ", offset_of!(RpySourcestats, est_offset_err), "\n"));
    out(msg!("RPY_Sourcestats.EOR ", offset_of!(RpySourcestats, eor), "\n"));
    out(msg!("RPY_Rtc size ", size_of::<RpyRtc>(), "\n"));
    out(msg!("RPY_Rtc.ref_time ", offset_of!(RpyRtc, ref_time), "\n"));
    out(msg!("RPY_Rtc.n_samples ", offset_of!(RpyRtc, n_samples), "\n"));
    out(msg!("RPY_Rtc.n_runs ", offset_of!(RpyRtc, n_runs), "\n"));
    out(msg!("RPY_Rtc.span_seconds ", offset_of!(RpyRtc, span_seconds), "\n"));
    out(msg!("RPY_Rtc.rtc_seconds_fast ", offset_of!(RpyRtc, rtc_seconds_fast), "\n"));
    out(msg!("RPY_Rtc.rtc_gain_rate_ppm ", offset_of!(RpyRtc, rtc_gain_rate_ppm), "\n"));
    out(msg!("RPY_Rtc.EOR ", offset_of!(RpyRtc, eor), "\n"));
    out(msg!("RPY_ManualTimestamp size ", size_of::<RpyManualTimestamp>(), "\n"));
    out(msg!("RPY_ManualTimestamp.offset ", offset_of!(RpyManualTimestamp, offset), "\n"));
    out(msg!("RPY_ManualTimestamp.dfreq_ppm ", offset_of!(RpyManualTimestamp, dfreq_ppm), "\n"));
    out(msg!("RPY_ManualTimestamp.new_afreq_ppm ", offset_of!(RpyManualTimestamp, new_afreq_ppm), "\n"));
    out(msg!("RPY_ManualTimestamp.EOR ", offset_of!(RpyManualTimestamp, eor), "\n"));
    out(msg!("RPY_ClientAccesses_Client size ", size_of::<RpyClientAccessesClient>(), "\n"));
    out(msg!("RPY_ClientAccesses_Client.ip ", offset_of!(RpyClientAccessesClient, ip), "\n"));
    out(msg!("RPY_ClientAccesses_Client.ntp_hits ", offset_of!(RpyClientAccessesClient, ntp_hits), "\n"));
    out(msg!("RPY_ClientAccesses_Client.nke_hits ", offset_of!(RpyClientAccessesClient, nke_hits), "\n"));
    out(msg!("RPY_ClientAccesses_Client.cmd_hits ", offset_of!(RpyClientAccessesClient, cmd_hits), "\n"));
    out(msg!("RPY_ClientAccesses_Client.ntp_drops ", offset_of!(RpyClientAccessesClient, ntp_drops), "\n"));
    out(msg!("RPY_ClientAccesses_Client.nke_drops ", offset_of!(RpyClientAccessesClient, nke_drops), "\n"));
    out(msg!("RPY_ClientAccesses_Client.cmd_drops ", offset_of!(RpyClientAccessesClient, cmd_drops), "\n"));
    out(msg!("RPY_ClientAccesses_Client.ntp_interval ", offset_of!(RpyClientAccessesClient, ntp_interval), "\n"));
    out(msg!("RPY_ClientAccesses_Client.nke_interval ", offset_of!(RpyClientAccessesClient, nke_interval), "\n"));
    out(msg!("RPY_ClientAccesses_Client.cmd_interval ", offset_of!(RpyClientAccessesClient, cmd_interval), "\n"));
    out(msg!("RPY_ClientAccesses_Client.ntp_timeout_interval ", offset_of!(RpyClientAccessesClient, ntp_timeout_interval), "\n"));
    out(msg!("RPY_ClientAccesses_Client.last_ntp_hit_ago ", offset_of!(RpyClientAccessesClient, last_ntp_hit_ago), "\n"));
    out(msg!("RPY_ClientAccesses_Client.last_nke_hit_ago ", offset_of!(RpyClientAccessesClient, last_nke_hit_ago), "\n"));
    out(msg!("RPY_ClientAccesses_Client.last_cmd_hit_ago ", offset_of!(RpyClientAccessesClient, last_cmd_hit_ago), "\n"));
    out(msg!("RPY_ClientAccessesByIndex size ", size_of::<RpyClientAccessesByIndex>(), "\n"));
    out(msg!("RPY_ClientAccessesByIndex.n_indices ", offset_of!(RpyClientAccessesByIndex, n_indices), "\n"));
    out(msg!("RPY_ClientAccessesByIndex.next_index ", offset_of!(RpyClientAccessesByIndex, next_index), "\n"));
    out(msg!("RPY_ClientAccessesByIndex.n_clients ", offset_of!(RpyClientAccessesByIndex, n_clients), "\n"));
    out(msg!("RPY_ClientAccessesByIndex.clients ", offset_of!(RpyClientAccessesByIndex, clients), "\n"));
    out(msg!("RPY_ClientAccessesByIndex.EOR ", offset_of!(RpyClientAccessesByIndex, eor), "\n"));
    out(msg!("RPY_ServerStats size ", size_of::<RpyServerStats>(), "\n"));
    out(msg!("RPY_ServerStats.ntp_hits ", offset_of!(RpyServerStats, ntp_hits), "\n"));
    out(msg!("RPY_ServerStats.nke_hits ", offset_of!(RpyServerStats, nke_hits), "\n"));
    out(msg!("RPY_ServerStats.cmd_hits ", offset_of!(RpyServerStats, cmd_hits), "\n"));
    out(msg!("RPY_ServerStats.ntp_drops ", offset_of!(RpyServerStats, ntp_drops), "\n"));
    out(msg!("RPY_ServerStats.nke_drops ", offset_of!(RpyServerStats, nke_drops), "\n"));
    out(msg!("RPY_ServerStats.cmd_drops ", offset_of!(RpyServerStats, cmd_drops), "\n"));
    out(msg!("RPY_ServerStats.log_drops ", offset_of!(RpyServerStats, log_drops), "\n"));
    out(msg!("RPY_ServerStats.ntp_auth_hits ", offset_of!(RpyServerStats, ntp_auth_hits), "\n"));
    out(msg!("RPY_ServerStats.ntp_interleaved_hits ", offset_of!(RpyServerStats, ntp_interleaved_hits), "\n"));
    out(msg!("RPY_ServerStats.ntp_timestamps ", offset_of!(RpyServerStats, ntp_timestamps), "\n"));
    out(msg!("RPY_ServerStats.ntp_span_seconds ", offset_of!(RpyServerStats, ntp_span_seconds), "\n"));
    out(msg!("RPY_ServerStats.ntp_daemon_rx_timestamps ", offset_of!(RpyServerStats, ntp_daemon_rx_timestamps), "\n"));
    out(msg!("RPY_ServerStats.ntp_daemon_tx_timestamps ", offset_of!(RpyServerStats, ntp_daemon_tx_timestamps), "\n"));
    out(msg!("RPY_ServerStats.ntp_kernel_rx_timestamps ", offset_of!(RpyServerStats, ntp_kernel_rx_timestamps), "\n"));
    out(msg!("RPY_ServerStats.ntp_kernel_tx_timestamps ", offset_of!(RpyServerStats, ntp_kernel_tx_timestamps), "\n"));
    out(msg!("RPY_ServerStats.ntp_hw_rx_timestamps ", offset_of!(RpyServerStats, ntp_hw_rx_timestamps), "\n"));
    out(msg!("RPY_ServerStats.ntp_hw_tx_timestamps ", offset_of!(RpyServerStats, ntp_hw_tx_timestamps), "\n"));
    out(msg!("RPY_ServerStats.reserved ", offset_of!(RpyServerStats, reserved), "\n"));
    out(msg!("RPY_ServerStats.EOR ", offset_of!(RpyServerStats, eor), "\n"));
    out(msg!("RPY_ManualListSample size ", size_of::<RpyManualListSample>(), "\n"));
    out(msg!("RPY_ManualListSample.when ", offset_of!(RpyManualListSample, when), "\n"));
    out(msg!("RPY_ManualListSample.slewed_offset ", offset_of!(RpyManualListSample, slewed_offset), "\n"));
    out(msg!("RPY_ManualListSample.orig_offset ", offset_of!(RpyManualListSample, orig_offset), "\n"));
    out(msg!("RPY_ManualListSample.residual ", offset_of!(RpyManualListSample, residual), "\n"));
    out(msg!("RPY_ManualList size ", size_of::<RpyManualList>(), "\n"));
    out(msg!("RPY_ManualList.n_samples ", offset_of!(RpyManualList, n_samples), "\n"));
    out(msg!("RPY_ManualList.samples ", offset_of!(RpyManualList, samples), "\n"));
    out(msg!("RPY_ManualList.EOR ", offset_of!(RpyManualList, eor), "\n"));
    out(msg!("RPY_Activity size ", size_of::<RpyActivity>(), "\n"));
    out(msg!("RPY_Activity.online ", offset_of!(RpyActivity, online), "\n"));
    out(msg!("RPY_Activity.offline ", offset_of!(RpyActivity, offline), "\n"));
    out(msg!("RPY_Activity.burst_online ", offset_of!(RpyActivity, burst_online), "\n"));
    out(msg!("RPY_Activity.burst_offline ", offset_of!(RpyActivity, burst_offline), "\n"));
    out(msg!("RPY_Activity.unresolved ", offset_of!(RpyActivity, unresolved), "\n"));
    out(msg!("RPY_Activity.EOR ", offset_of!(RpyActivity, eor), "\n"));
    out(msg!("RPY_Smoothing size ", size_of::<RpySmoothing>(), "\n"));
    out(msg!("RPY_Smoothing.flags ", offset_of!(RpySmoothing, flags), "\n"));
    out(msg!("RPY_Smoothing.offset ", offset_of!(RpySmoothing, offset), "\n"));
    out(msg!("RPY_Smoothing.freq_ppm ", offset_of!(RpySmoothing, freq_ppm), "\n"));
    out(msg!("RPY_Smoothing.wander_ppm ", offset_of!(RpySmoothing, wander_ppm), "\n"));
    out(msg!("RPY_Smoothing.last_update_ago ", offset_of!(RpySmoothing, last_update_ago), "\n"));
    out(msg!("RPY_Smoothing.remaining_time ", offset_of!(RpySmoothing, remaining_time), "\n"));
    out(msg!("RPY_Smoothing.EOR ", offset_of!(RpySmoothing, eor), "\n"));
    out(msg!("RPY_NTPData size ", size_of::<RpyNtpData>(), "\n"));
    out(msg!("RPY_NTPData.remote_addr ", offset_of!(RpyNtpData, remote_addr), "\n"));
    out(msg!("RPY_NTPData.local_addr ", offset_of!(RpyNtpData, local_addr), "\n"));
    out(msg!("RPY_NTPData.remote_port ", offset_of!(RpyNtpData, remote_port), "\n"));
    out(msg!("RPY_NTPData.leap ", offset_of!(RpyNtpData, leap), "\n"));
    out(msg!("RPY_NTPData.version ", offset_of!(RpyNtpData, version), "\n"));
    out(msg!("RPY_NTPData.mode ", offset_of!(RpyNtpData, mode), "\n"));
    out(msg!("RPY_NTPData.stratum ", offset_of!(RpyNtpData, stratum), "\n"));
    out(msg!("RPY_NTPData.poll ", offset_of!(RpyNtpData, poll), "\n"));
    out(msg!("RPY_NTPData.precision ", offset_of!(RpyNtpData, precision), "\n"));
    out(msg!("RPY_NTPData.root_delay ", offset_of!(RpyNtpData, root_delay), "\n"));
    out(msg!("RPY_NTPData.root_dispersion ", offset_of!(RpyNtpData, root_dispersion), "\n"));
    out(msg!("RPY_NTPData.ref_id ", offset_of!(RpyNtpData, ref_id), "\n"));
    out(msg!("RPY_NTPData.ref_time ", offset_of!(RpyNtpData, ref_time), "\n"));
    out(msg!("RPY_NTPData.offset ", offset_of!(RpyNtpData, offset), "\n"));
    out(msg!("RPY_NTPData.peer_delay ", offset_of!(RpyNtpData, peer_delay), "\n"));
    out(msg!("RPY_NTPData.peer_dispersion ", offset_of!(RpyNtpData, peer_dispersion), "\n"));
    out(msg!("RPY_NTPData.response_time ", offset_of!(RpyNtpData, response_time), "\n"));
    out(msg!("RPY_NTPData.jitter_asymmetry ", offset_of!(RpyNtpData, jitter_asymmetry), "\n"));
    out(msg!("RPY_NTPData.flags ", offset_of!(RpyNtpData, flags), "\n"));
    out(msg!("RPY_NTPData.tx_tss_char ", offset_of!(RpyNtpData, tx_tss_char), "\n"));
    out(msg!("RPY_NTPData.rx_tss_char ", offset_of!(RpyNtpData, rx_tss_char), "\n"));
    out(msg!("RPY_NTPData.total_tx_count ", offset_of!(RpyNtpData, total_tx_count), "\n"));
    out(msg!("RPY_NTPData.total_rx_count ", offset_of!(RpyNtpData, total_rx_count), "\n"));
    out(msg!("RPY_NTPData.total_valid_count ", offset_of!(RpyNtpData, total_valid_count), "\n"));
    out(msg!("RPY_NTPData.total_good_count ", offset_of!(RpyNtpData, total_good_count), "\n"));
    out(msg!("RPY_NTPData.total_kernel_tx_ts ", offset_of!(RpyNtpData, total_kernel_tx_ts), "\n"));
    out(msg!("RPY_NTPData.total_kernel_rx_ts ", offset_of!(RpyNtpData, total_kernel_rx_ts), "\n"));
    out(msg!("RPY_NTPData.total_hw_tx_ts ", offset_of!(RpyNtpData, total_hw_tx_ts), "\n"));
    out(msg!("RPY_NTPData.total_hw_rx_ts ", offset_of!(RpyNtpData, total_hw_rx_ts), "\n"));
    out(msg!("RPY_NTPData.reserved ", offset_of!(RpyNtpData, reserved), "\n"));
    out(msg!("RPY_NTPData.EOR ", offset_of!(RpyNtpData, eor), "\n"));
    out(msg!("RPY_NTPSourceName size ", size_of::<RpyNtpSourceName>(), "\n"));
    out(msg!("RPY_NTPSourceName.name ", offset_of!(RpyNtpSourceName, name), "\n"));
    out(msg!("RPY_NTPSourceName.EOR ", offset_of!(RpyNtpSourceName, eor), "\n"));
    out(msg!("RPY_AuthData size ", size_of::<RpyAuthData>(), "\n"));
    out(msg!("RPY_AuthData.mode ", offset_of!(RpyAuthData, mode), "\n"));
    out(msg!("RPY_AuthData.key_type ", offset_of!(RpyAuthData, key_type), "\n"));
    out(msg!("RPY_AuthData.key_id ", offset_of!(RpyAuthData, key_id), "\n"));
    out(msg!("RPY_AuthData.key_length ", offset_of!(RpyAuthData, key_length), "\n"));
    out(msg!("RPY_AuthData.ke_attempts ", offset_of!(RpyAuthData, ke_attempts), "\n"));
    out(msg!("RPY_AuthData.last_ke_ago ", offset_of!(RpyAuthData, last_ke_ago), "\n"));
    out(msg!("RPY_AuthData.cookies ", offset_of!(RpyAuthData, cookies), "\n"));
    out(msg!("RPY_AuthData.cookie_length ", offset_of!(RpyAuthData, cookie_length), "\n"));
    out(msg!("RPY_AuthData.nak ", offset_of!(RpyAuthData, nak), "\n"));
    out(msg!("RPY_AuthData.pad ", offset_of!(RpyAuthData, pad), "\n"));
    out(msg!("RPY_AuthData.EOR ", offset_of!(RpyAuthData, eor), "\n"));
    out(msg!("RPY_SelectData size ", size_of::<RpySelectData>(), "\n"));
    out(msg!("RPY_SelectData.ref_id ", offset_of!(RpySelectData, ref_id), "\n"));
    out(msg!("RPY_SelectData.ip_addr ", offset_of!(RpySelectData, ip_addr), "\n"));
    out(msg!("RPY_SelectData.state_char ", offset_of!(RpySelectData, state_char), "\n"));
    out(msg!("RPY_SelectData.authentication ", offset_of!(RpySelectData, authentication), "\n"));
    out(msg!("RPY_SelectData.leap ", offset_of!(RpySelectData, leap), "\n"));
    out(msg!("RPY_SelectData.pad ", offset_of!(RpySelectData, pad), "\n"));
    out(msg!("RPY_SelectData.conf_options ", offset_of!(RpySelectData, conf_options), "\n"));
    out(msg!("RPY_SelectData.eff_options ", offset_of!(RpySelectData, eff_options), "\n"));
    out(msg!("RPY_SelectData.last_sample_ago ", offset_of!(RpySelectData, last_sample_ago), "\n"));
    out(msg!("RPY_SelectData.score ", offset_of!(RpySelectData, score), "\n"));
    out(msg!("RPY_SelectData.lo_limit ", offset_of!(RpySelectData, lo_limit), "\n"));
    out(msg!("RPY_SelectData.hi_limit ", offset_of!(RpySelectData, hi_limit), "\n"));
    out(msg!("RPY_SelectData.EOR ", offset_of!(RpySelectData, eor), "\n"));
    out(msg!("CMD_Reply size ", size_of::<CmdReply>(), "\n"));
    out(msg!("CMD_Reply.version ", offset_of!(CmdReply, version), "\n"));
    out(msg!("CMD_Reply.pkt_type ", offset_of!(CmdReply, pkt_type), "\n"));
    out(msg!("CMD_Reply.res1 ", offset_of!(CmdReply, res1), "\n"));
    out(msg!("CMD_Reply.res2 ", offset_of!(CmdReply, res2), "\n"));
    out(msg!("CMD_Reply.command ", offset_of!(CmdReply, command), "\n"));
    out(msg!("CMD_Reply.reply ", offset_of!(CmdReply, reply), "\n"));
    out(msg!("CMD_Reply.status ", offset_of!(CmdReply, status), "\n"));
    out(msg!("CMD_Reply.pad1 ", offset_of!(CmdReply, pad1), "\n"));
    out(msg!("CMD_Reply.pad2 ", offset_of!(CmdReply, pad2), "\n"));
    out(msg!("CMD_Reply.pad3 ", offset_of!(CmdReply, pad3), "\n"));
    out(msg!("CMD_Reply.sequence ", offset_of!(CmdReply, sequence), "\n"));
    out(msg!("CMD_Reply.pad4 ", offset_of!(CmdReply, pad4), "\n"));
    out(msg!("CMD_Reply.pad5 ", offset_of!(CmdReply, pad5), "\n"));
    out(msg!("CMD_Reply.data ", offset_of!(CmdReply, data), "\n"));

    let mut req = CmdRequest::zeroed();
    let mut rpy = CmdReply::zeroed();
    for v in 4..=6u8 {
        for i in 0..=N_REQUEST_TYPES + 1 {
            req.version = v;
            req.command = i.to_be();
            out(msg!(
                "command ", i as i32, " v", v as i32, " ", chrony::pktlength::command_length(&req), " ",
                chrony::pktlength::command_padding_length(&req), "\n"
            ));
        }
    }
    for i in 0..=N_REPLY_TYPES + 1 {
        rpy.reply = i.to_be();
        out(msg!("reply ", i as i32, " ", chrony::pktlength::reply_length(&rpy), "\n"));
    }
    0
}

thread_local! {
    static ADF: std::cell::RefCell<AuthTable> = std::cell::RefCell::new(AuthTable::new());
}

/// probe.c's xorshift generator.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A double in [0, 1).
    fn double(&mut self) -> f64 {
        (self.next() >> 11) as f64 * (1.0 / 9007199254740992.0)
    }
}

/// probe.c's make_data().
fn make_data(r: &mut XorShift, x: &mut [f64], y: &mut [f64], w: &mut [f64], n: usize) {
    let b0 = (r.double() - 0.5) * 1.0e-3;
    let b1 = 1.0 + (r.double() - 0.5) * 1.0e-4;
    let noise = if r.double() < 0.2 { 0.0 } else { 1.0e-6 * r.double() };
    let step = if r.double() < 0.1 { 0.0 } else { 1.0 + 16.0 * r.double() };
    let shape = r.next() % 4;

    for i in 0..n {
        x[i] = -(i as f64) * step + if shape == 1 { r.double() * 0.5 } else { 0.0 };
        y[i] = b0 + b1 * x[i] + (r.double() - 0.5) * noise;
        if shape == 2 && r.double() < 0.2 {
            y[i] += (r.double() - 0.5) * 1.0e-3;
        }
        if shape == 3 {
            y[i] += 1.0e-7 * (i % 5) as f64;
        }
        w[i] = if shape == 0 { 1.0 } else { 0.5 + r.double() };
    }
}

fn probe_regress(seed: &[u8], count: &[u8]) -> i32 {
    let parse = |s: &[u8]| std::str::from_utf8(s).ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let mut r = XorShift(parse(seed) | 1);
    let count = parse(count) as i32;
    let (mut x, mut y, mut w) = ([0.0f64; 128], [0.0f64; 128], [0.0f64; 128]);

    for round in 0..count {
        let n = 2 + (r.next() % 63) as usize;
        let m = if !r.next().is_multiple_of(2) { 0 } else { (r.next() % 64) as usize };
        let min_samples = (r.next() % 10) as usize;
        make_data(&mut r, &mut x, &mut y, &mut w, n + m);
        out(msg!("round ", round, " n=", n, " m=", m, " min=", min_samples, "\n"));

        if n >= 3 {
            let wr = regress::weighted_regression(&x[m..], &y[m..], &w[m..], n);
            out(msg!("  wr ", g(wr.b0), " ", g(wr.b1), " ", g(wr.s2), " ", g(wr.sb0), " ", g(wr.sb1), "\n"));
        }

        match regress::find_best_regression(&x, &y, &w, n, m, min_samples) {
            Some(br) => {
                let rg = br.regression;
                out(msg!(
                    "  br ",
                    g(rg.b0),
                    " ",
                    g(rg.b1),
                    " ",
                    g(rg.s2),
                    " ",
                    g(rg.sb0),
                    " ",
                    g(rg.sb1),
                    " ",
                    br.new_start,
                    " ",
                    br.n_runs,
                    " ",
                    br.dof,
                    "\n"
                ))
            }
            None => out(msg!("  br none\n")),
        }

        match regress::find_best_robust_regression(&x[m..], &y[m..], n, 1.0e-10) {
            Some(rr) => out(msg!("  rr ", g(rr.b0), " ", g(rr.b1), " ", rr.n_runs, " ", rr.best_start, "\n")),
            None => out(msg!("  rr none\n")),
        }

        out(msg!("  med ", g(regress::find_median_of(&y[m..m + n])), "\n"));

        match regress::multiple_regress(&x[m..], &w[m..], &y[m..], n) {
            Some(b2) => out(msg!("  mr ", g(b2), "\n")),
            None => out(msg!("  mr none\n")),
        }

        out(msg!(
            "  t ",
            g(regress::get_t_coef(1 + round % 45)),
            " chi2 ",
            g(regress::get_chi2_coef(1 + round % 70)),
            "\n"
        ));
    }

    let mut qnt = Quantiles::new(1, 2, 10, 7, 1000, 1.0e-9);
    sys::srandom(r.next() as u32);
    for round in 0..count * 4 {
        qnt.accumulate(1.0e-6 * r.double() + if r.double() < 0.05 { 1.0e-3 } else { 0.0 });
        if round % 16 == 0 || round < 20 {
            out(msg!("qnt ", round, " ", g(qnt.quantile(qnt.min_k())), " ", g(qnt.quantile(qnt.max_k())), "\n"));
        }
    }
    qnt.reset();
    for i in 0..30 {
        qnt.accumulate(r.double());
        out(msg!("qnt reset ", i, " ", g(qnt.quantile(2)), "\n"));
    }

    0
}

/// probe.c's STATS_BASE: the samples' times start at this fixed time in the past.
const STATS_BASE: i64 = 1700000000;

fn ts_part(what: &str, ts: &Timespec) -> Vec<u8> {
    msg!(" ", what, "=", ts.tv_sec, ".", format!("{:09}", ts.tv_nsec))
}

fn print_sample(what: &str, s: &NtpSample) {
    out(msg!(
        "  ",
        what,
        ts_part("t", &s.time),
        " off=",
        g(s.offset),
        " pdel=",
        g(s.peer_delay),
        " pdisp=",
        g(s.peer_dispersion),
        " rdel=",
        g(s.root_delay),
        " rdisp=",
        g(s.root_dispersion),
        "\n"
    ));
}

/// probe.c's make_sample().
fn make_sample(r: &mut XorShift, t: &mut Timespec, freq: f64, noise: f64, true_asym: f64) -> NtpSample {
    let mut step = if r.double() < 0.05 { -r.double() * 100.0 } else { 1.0 + r.double() * 1000.0 };

    if r.double() < 0.02 {
        step = 0.0;
    }
    *t = util::add_double_to_timespec(t, step);
    let offset = freq * (util::timespec_to_double(t) - STATS_BASE as f64) + (r.double() - 0.5) * noise;
    let peer_delay = 1.0e-4 + r.double() * 1.0e-3 * if r.double() < 0.1 { 100.0 } else { 1.0 };
    let peer_dispersion = 1.0e-6 + r.double() * 1.0e-5;
    let root_delay = peer_delay + if r.double() < 0.5 { 0.0 } else { r.double() * 1.0e-2 };
    let root_dispersion = peer_dispersion + if r.double() < 0.5 { 0.0 } else { r.double() * 1.0e-3 };
    let offset = offset + true_asym * (peer_delay - 1.0e-4);
    NtpSample { time: *t, offset, peer_delay, peer_dispersion, root_delay, root_dispersion }
}

/// probe.c's stats_report().
fn stats_report(st: &SourceStats, now: &Timespec) {
    let sr = st.do_source_report(now);
    let stratum = if sr.zero_stratum { 0 } else { 7 };
    out(msg!(
        "  sr ago=",
        sr.latest_meas_ago,
        " orig=",
        g(sr.orig_latest_meas),
        " meas=",
        g(sr.latest_meas),
        " err=",
        g(sr.latest_meas_err),
        " stratum=",
        stratum,
        "\n"
    ));
    let mut ssr = SourcestatsReport::default();
    st.do_sourcestats_report(&mut ssr, now);
    out(msg!(
        "  ssr n=",
        ssr.n_samples,
        " runs=",
        ssr.n_runs,
        " span=",
        ssr.span_seconds,
        " freq=",
        g(ssr.resid_freq_ppm),
        " skew=",
        g(ssr.skew_ppm),
        " sd=",
        g(ssr.sd),
        " off=",
        g(ssr.est_offset),
        " err=",
        g(ssr.est_offset_err),
        "\n"
    ));
    let (lo, hi) = st.get_frequency_range();
    out(msg!(
        "  range ",
        g(lo),
        " ",
        g(hi),
        " asym ",
        g(st.get_jitter_asymmetry()),
        " samples ",
        st.samples(),
        " min ",
        st.get_min_samples(),
        "\n"
    ));
}

/// A stream on a new temporary file holding `contents`, rewound.
fn temp_stream(contents: &[u8]) -> File {
    let f = sys::tmpfile();
    f.write(contents);
    f.rewind();
    f
}

/// probe.c's stats_dump().
fn stats_dump(
    st: &SourceStats,
    min_samples: i32,
    max_samples: i32,
    min_delay: f64,
    asymmetry: f64,
    ip: Option<IpAddr>,
) {
    let f = temp_stream(b"");
    let r = st.save_to_file(f);
    f.rewind();
    let mut buf = vec![0u8; 16383];
    let n = f.read(&mut buf);
    buf.truncate(n);
    out(msg!("  save ", r as i32, "\n", buf));
    f.rewind();
    let mut st2 = SourceStats::new(0x12345678, ip, min_samples, max_samples, min_delay, asymmetry);
    let r = st2.load_from_file(f);
    out(msg!("  load ", r as i32, "\n"));
    if r {
        stats_report(&st2, &Timespec { tv_sec: STATS_BASE + 50000000, tv_nsec: 0 });
    }
    f.close();
}

/// probe.c's stats_load_bad().
fn stats_load_bad(ip: IpAddr) {
    const BAD: &[&[u8]] = &[
        b"x\n",
        b"0 0\n",
        b"65 0\n",
        b"2 5000\n1700000001.0 0 0 0 0 0 0\n1700000002.0 0 0 0 0 0 0\n",
        b"1 0\n4000000000.0 0 0 0 0 0 0\n",
        b"1 0\n1700000001.0 0 0 2e6 0 0 0\n",
        b"2 0\n1700000002.0 0 0 0 0 0 0\n1700000001.0 0 0 0 0 0 0\n",
        b"1 0\n1700000001.0 0 0 0 0 0\n",
        b"1 0\n1700000001.0 nan 0 0 0 0 0\n",
        b"1 -7\n  1700000001.5e0\t1e-3 2 3 4 5 6 trailing\n",
        b"3 0\n1700000001 1e-3 0 1e-4 1e-6 1e-4 1e-6\n1700000002 1e-3 0 1e-4 1e-6 1e-4 1e-6\n1700000003 1e-3 0 1e-4 1e-6 1e-4 1e-6\n",
    ];

    for (i, b) in BAD.iter().enumerate() {
        let f = temp_stream(b);
        let mut st2 = SourceStats::new(0x12345678, Some(ip), 0, 0, 0.0, 1.0);
        let r = st2.load_from_file(f);
        out(msg!("  bad ", i, " load ", r as i32, " samples ", st2.samples(), "\n"));
        f.close();
    }
}

fn probe_stats(seed: &[u8], count: &[u8]) -> i32 {
    const PRECISIONS: [f64; 3] = [1.0e-9, 2.9e-8, 1.0e-6];
    let parse = |s: &[u8]| std::str::from_utf8(s).ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let mut r = XorShift(parse(seed) | 1);
    let count = parse(count) as i32;

    // The precision LCL_GetSysPrecisionAsQuantum() gives, and a clock driver for
    // LCL_ReadCookedTime() (the system's time, as probe.c's stub reads it)
    let precision = PRECISIONS[(r.next() % 3) as usize];
    conf::initialise(false, false);
    conf::parse_line(None, 1, &msg!("clockprecision ", g(precision)));
    local::initialise();
    // Without its message, which the C probe's stubs don't print
    let severity = logging::get_min_severity();
    logging::set_min_severity(logging::Severity::Warn);
    sys_null::initialise();
    logging::set_min_severity(severity);

    let mut ip = IpAddr { family: IPADDR_INET4, ..IpAddr::default() };
    ip.addr[..4].copy_from_slice(&0xc0a87b01u32.to_ne_bytes());

    let (mut min_samples, mut max_samples, mut has_ip) = (0, 0, false);
    let (mut min_delay, mut asymmetry, mut freq, mut noise, mut true_asym) = (0.0, 0.0, 0.0, 0.0, 0.0);
    let mut t = Timespec::default();
    let mut st: Option<SourceStats> = None;
    let mut spf: Option<SampleFilter> = None;

    for step in 0..count {
        if st.is_none() || r.double() < 0.01 {
            min_samples = (r.next() % 70) as i32;
            max_samples = if !r.next().is_multiple_of(4) { (r.next() % 70) as i32 } else { (r.next() % 3) as i32 };
            min_delay = if r.double() < 0.8 { 0.0 } else { r.double() * 1.0e-3 };
            let a = r.next() % 4;
            asymmetry = if a == 0 {
                0.0
            } else if a == 1 {
                0.3
            } else {
                1.0
            };
            has_ip = !r.next().is_multiple_of(2);
            freq = (r.double() - 0.5) * 1.0e-4;
            noise = if r.double() < 0.1 { 0.0 } else { r.double() * 1.0e-3 };
            true_asym = if r.double() < 0.5 { 0.0 } else { (r.double() - 0.5) * 1.4 };
            st = Some(SourceStats::new(
                0x47505300,
                has_ip.then_some(ip),
                min_samples,
                max_samples,
                min_delay,
                asymmetry,
            ));
            t = Timespec { tv_sec: STATS_BASE, tv_nsec: 0 };
            let (a, b) = ((r.next() % 10) as i32, (r.next() % 300) as i32);
            let c = if r.double() < 0.5 { 0.0 } else { r.double() * 1.0e-3 };
            spf = Some(SampleFilter::new(a, b, c, r.double() * 1.2 - 0.1));
            out(msg!(
                "new min=",
                min_samples,
                " max=",
                max_samples,
                " mindelay=",
                g(min_delay),
                " asym=",
                g(asymmetry),
                " ip=",
                has_ip as i32,
                " freq=",
                g(freq),
                " noise=",
                g(noise),
                " true_asym=",
                g(true_asym),
                "\n"
            ));
        }
        let (st, spf) = (st.as_mut().unwrap(), spf.as_mut().unwrap());

        let s = make_sample(&mut r, &mut t, freq, noise, true_asym);
        out(msg!("step ", step, "\n"));
        print_sample("sample", &s);
        st.accumulate_sample(&s);
        let acc = spf.accumulate_sample(&s);
        out(msg!("  spf acc ", acc as i32, " n ", spf.get_number_of_samples(), " max ", spf.get_max_samples(), "\n"));

        if r.double() < 0.8 {
            st.do_new_regression();
            out(msg!("  regression\n"));
        }

        let now = util::add_double_to_timespec(&t, r.double() * 100.0);
        match r.next() % 9 {
            0 => match st.get_selection_data(&now) {
                Some((d, ok)) => out(msg!(
                    "  sel ",
                    ok as i32,
                    " ",
                    g(d.offset_lo_limit),
                    " ",
                    g(d.offset_hi_limit),
                    " ",
                    g(d.root_distance),
                    " ",
                    g(d.std_dev),
                    " ",
                    g(d.first_sample_ago),
                    " ",
                    g(d.last_sample_ago),
                    "\n"
                )),
                None => out(msg!("  sel none\n")),
            },
            1 => {
                if st.samples() > 0 {
                    let d = st.get_tracking_data();
                    out(msg!(
                        ts_part(" trk", &d.ref_time),
                        " ",
                        g(d.average_offset),
                        " ",
                        g(d.offset_sd),
                        " ",
                        g(d.frequency),
                        " ",
                        g(d.frequency_sd),
                        " ",
                        g(d.skew),
                        " ",
                        g(d.root_delay),
                        " ",
                        g(d.root_dispersion),
                        "\n"
                    ));
                }
            }
            2 => {
                out(msg!("  predict ", g(st.predict_offset(&now)), " mindelay ", g(st.min_round_trip_delay()), "\n"));
                if let Some(d) = st.get_delay_test_data(&now) {
                    out(msg!(
                        "  delaytest ",
                        g(d.last_sample_ago),
                        " ",
                        g(d.predicted_offset),
                        " ",
                        g(d.min_delay),
                        " ",
                        g(d.skew),
                        " ",
                        g(d.std_dev),
                        "\n"
                    ));
                }
            }
            3 => stats_report(st, &now),
            4 => {
                let dfreq = (r.double() - 0.5) * 1.0e-5;
                let doffset = (r.double() - 0.5) * 1.0e-2;
                out(msg!("  slew ", g(dfreq), " ", g(doffset), "\n"));
                st.slew_samples(&now, dfreq, doffset);
                spf.slew_samples(&now, dfreq, doffset);
            }
            5 => {
                let doffset = (r.double() - 0.5) * 1.0e-2;
                let disp = r.double() * 1.0e-4;
                out(msg!("  correct ", g(doffset), " disp ", g(disp), "\n"));
                st.correct_offset(doffset);
                spf.correct_offset(doffset);
                st.add_dispersion(disp);
                spf.add_dispersion(disp);
            }
            6 => {
                if r.double() < 0.2 {
                    stats_dump(st, min_samples, max_samples, min_delay, asymmetry, has_ip.then_some(ip));
                }
            }
            7 => {
                if r.double() < 0.05 {
                    stats_load_bad(ip);
                }
            }
            _ => {
                if r.double() < 0.05 {
                    st.reset();
                    spf.drop_all_samples();
                    out(msg!("  reset\n"));
                }
            }
        }

        if r.double() < 0.3 {
            match spf.get_filtered_sample() {
                Some(f) => print_sample("filtered", &f),
                None => out(msg!("  filtered none\n")),
            }
            out(msg!("  spf disp ", g(spf.get_avg_sample_dispersion()), "\n"));
            if let Some(f) = spf.get_last_sample() {
                print_sample("last", &f);
            }
        }
    }
    0
}

fn main() {
    let args: Vec<Vec<u8>> = std::env::args_os().map(|a| a.into_vec()).collect();
    logging::initialise();

    let r = if args.len() >= 2 && args[1] == b"conf" {
        probe_conf(&args[2..])
    } else if args.len() >= 3 && args[1] == b"keys" {
        probe_keys(&args[2..])
    } else if args.len() >= 2 && args[1] == b"util" {
        probe_util()
    } else if args.len() >= 3 && args[1] == b"getdate" {
        probe_getdate(&args[2])
    } else if args.len() >= 2 && args[1] == b"layout" {
        probe_layout()
    } else if args.len() >= 4 && args[1] == b"regress" {
        probe_regress(&args[2], &args[3])
    } else if args.len() >= 4 && args[1] == b"stats" {
        probe_stats(&args[2], &args[3])
    } else {
        File::stderr().write(b"usage: probe conf|keys|util ...\n");
        2
    };
    File::stdout().flush();
    sys::exit(r);
}
