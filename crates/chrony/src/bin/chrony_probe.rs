//! `chrony-probe`: the port's twin of `tests/tools/probe.c`. It runs the Rust modules
//! the way the C probe runs the reference's, and prints the same lines, so the tests
//! can compare the two. Not installed; see probe.c for the usage.

use chrony::addressing::{IPADDR_INET6, IpAddr, IpSockAddr};
use chrony::cmdparse::{self, Status};
use chrony::conf::{self, Consumers, RefclockParameters};
use chrony::srcparams::SourceParameters;
use chrony::sys::{self, File};
use chrony::util::{self, NtpInt64, Timespec, Timeval};
use chrony::{keys, logging, msg, nameserv};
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

fn main() {
    let args: Vec<Vec<u8>> = std::env::args_os().map(|a| a.into_vec()).collect();
    logging::initialise();

    let r = if args.len() >= 2 && args[1] == b"conf" {
        probe_conf(&args[2..])
    } else if args.len() >= 3 && args[1] == b"keys" {
        probe_keys(&args[2..])
    } else if args.len() >= 2 && args[1] == b"util" {
        probe_util()
    } else {
        File::stderr().write(b"usage: probe conf|keys|util ...\n");
        2
    };
    File::stdout().flush();
    sys::exit(r);
}
