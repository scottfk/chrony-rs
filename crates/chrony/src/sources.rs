//! `sources.c`: the sources' instances, their reachability and selection options,
//! the selection of the synchronization source (falsetickers, the intersection of
//! the sources' intervals, scores) and the combining of the selectable sources into
//! the reference, and the sources' dump files.
//!
//! A source instance (`SRC_Instance`) is shared with its driver (`ntp_core`, later
//! the refclocks): the table holds the same `Rc`, and its index in the table moves
//! as sources are removed. No borrow of the table or of an instance is held across
//! calls to other modules, which may call back (a reference update slews the
//! sources' samples).

use crate::addressing::{IPADDR_INET4, IPADDR_UNSPEC, IpAddr};
use crate::local::{self, ChangeType, HandlerId};
use crate::ntp::{NTP_MAX_STRATUM, NtpLeap, NtpSample};
use crate::reference::{self, RefMode};
use crate::regress::MIN_SAMPLES_FOR_REGRESS;
use crate::sourcestats::{SampleReport, SourceStats, SourcestatsReport};
use crate::srcparams::{
    SRC_DEFAULT_MAXSAMPLES, SRC_DEFAULT_MINSAMPLES, SRC_SELECT_NOSELECT, SRC_SELECT_PREFER, SRC_SELECT_REQUIRE,
    SRC_SELECT_TRUST,
};
use crate::util::Timespec;
use crate::{cconv, conf, debug_log, log, logging, msg, ntp_sources, sched, sys, util};
use std::cell::RefCell;
use std::rc::Rc;

/// The size of the source reachability register.
pub const SOURCE_REACH_BITS: i32 = 8;

/// `INVALID_SOURCE`.
const INVALID_SOURCE: i32 = -1;

/// Score needed to replace the currently selected source.
const SCORE_LIMIT: f64 = 10.0;

/// Number of updates needed to reset the distant status.
const DISTANT_PENALTY: i32 = 32;

/// Number of updates needed to trigger handling of bad sources.
const BAD_HANDLE_THRESHOLD: i32 = 4;

/// The identifier of the dump file.
const DUMP_IDENTIFIER: &[u8] = b"SRC0\n";

/// `SRC_Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrcType {
    /// NTP client/peer.
    Ntp = 0,
    /// Reference clock.
    Refclock = 1,
}

/// `SRC_Status`: the label of each source in the selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Status {
    /// OK so far, not a final status!
    Ok = 0,
    /// Has noselect option set.
    Unselectable,
    /// Doesn't have valid stats data.
    BadStats,
    /// Provides samples, but not synchronized.
    Unsynchronised,
    /// Has stratum outside of allowed range.
    BadStratum,
    /// Has root distance longer than allowed maximum.
    BadDistance,
    /// Had std dev larger than allowed maximum.
    Jittery,
    /// Others have bad stats, selection postponed.
    WaitsStats,
    /// Has older samples than others.
    Stale,
    /// Has stratum equal or larger than orphan stratum.
    Orphan,
    /// Overlaps trusted sources.
    Untrusted,
    /// Doesn't agree with others.
    Falseticker,
    /// Not enough sources, selection postponed.
    WaitsSources,
    /// Others have prefer option.
    Nonpreferred,
    /// No updates, selection postponed.
    WaitsUpdate,
    /// Others have shorter root distance.
    Distant,
    /// Outlier in clustering (not used yet).
    #[allow(dead_code)]
    Outlier,
    /// Used for synchronization, not system peer.
    Unselected,
    /// Used for synchronization, selected as system peer.
    Selected,
}

const N_STATUSES: usize = Status::Selected as usize + 1;

/// `get_status_char()`.
fn get_status_char(status: Status) -> u8 {
    match status {
        Status::Unselectable => b'N',
        Status::BadStats => b'M',
        Status::Unsynchronised => b's',
        Status::BadStratum => b'r',
        Status::BadDistance => b'd',
        Status::Jittery => b'~',
        Status::WaitsStats => b'w',
        Status::Stale => b'S',
        Status::Orphan => b'O',
        Status::Untrusted => b'T',
        Status::Falseticker => b'x',
        Status::WaitsSources => b'W',
        Status::Nonpreferred => b'P',
        Status::WaitsUpdate => b'U',
        Status::Distant => b'D',
        Status::Outlier => b'L',
        Status::Unselected => b'+',
        Status::Selected => b'*',
        Status::Ok => b'?',
    }
}

/// `struct SelectInfo`.
#[derive(Debug, Clone, Copy, Default)]
struct SelectInfo {
    std_dev: f64,
    root_distance: f64,
    lo_limit: f64,
    hi_limit: f64,
    last_sample_ago: f64,
}

/// `struct SRC_Instance_Record`.
#[derive(Debug)]
pub struct Record {
    stats: SourceStats,
    /// Index back into the table of sources.
    index: i32,
    /// The reference ID of this source (from its IP address, NOT the reference it
    /// is synchronized to).
    ref_id: u32,
    /// Its IP address if an NTP source.
    ip_addr: Option<IpAddr>,
    /// Whether the source is updating reachability.
    active: bool,
    /// Reachability register.
    reachability: i32,
    /// Number of set bits in the reachability register.
    reachability_size: i32,
    /// Number of reachability updates with cleared register.
    unreachable_run: i32,
    /// Maximum number of reachability updates with cleared register to still allow
    /// selection.
    max_unreachable_run: i32,
    /// Number of selection updates since last reference update.
    updates: i32,
    /// Number of selection updates left before allowing combining again.
    distant: i32,
    /// Number of selection updates with a status requiring source replacement.
    bad: i32,
    status: Status,
    type_: SrcType,
    authenticated: bool,
    /// Configured selection options.
    conf_sel_options: i32,
    /// Effective selection options.
    sel_options: i32,
    /// Score against currently selected source.
    sel_score: f64,
    sel_info: SelectInfo,
    /// Current stratum.
    stratum: i32,
    /// Current leap status.
    leap: NtpLeap,
    /// Whether the source has a leap second vote.
    leap_vote: bool,
    /// Which status was already reported for the source since the last change of
    /// the system peer.
    reported_status: [bool; N_STATUSES],
}

/// `SRC_Instance`.
pub type SrcInstance = Rc<RefCell<Record>>;

/// `RPT_SourceReport`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SourceReport {
    pub ip_addr: IpAddr,
    pub stratum: i32,
    pub poll: i32,
    pub mode: i32,
    pub state: i32,
    pub reachability: i32,
    pub latest_meas_ago: u64,
    pub orig_latest_meas: f64,
    pub latest_meas: f64,
    pub latest_meas_err: f64,
}

/// `RPT_NTP_CLIENT` and the other modes of `RPT_SourceReport`.
pub const RPT_NTP_CLIENT: i32 = 0;
pub const RPT_NTP_PEER: i32 = 1;
pub const RPT_LOCAL_REFERENCE: i32 = 2;

/// `RPT_NONSELECTABLE` and the other states of `RPT_SourceReport`.
pub const RPT_NONSELECTABLE: i32 = 0;
pub const RPT_FALSETICKER: i32 = 1;
pub const RPT_JITTERY: i32 = 2;
pub const RPT_SELECTABLE: i32 = 3;
pub const RPT_UNSELECTED: i32 = 4;
pub const RPT_SELECTED: i32 = 5;

/// `RPT_SelectReport`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SelectReport {
    pub ref_id: u32,
    pub ip_addr: IpAddr,
    pub state_char: u8,
    pub authentication: bool,
    pub leap: i32,
    pub conf_options: i32,
    pub eff_options: i32,
    pub last_sample_ago: u32,
    pub score: f64,
    pub lo_limit: f64,
    pub hi_limit: f64,
}

/// `struct Sort_Element`: an endpoint of a source's interval.
#[derive(Debug, Clone, Copy)]
struct SortElement {
    index: usize,
    offset: f64,
    /// LOW = -1, HIGH = 1.
    tag: i32,
}

const LOW: i32 = -1;
const HIGH: i32 = 1;

struct State {
    initialised: bool,
    sources: Vec<SrcInstance>,
    selected_source_index: i32,
    /// To avoid repeated log messages about no majority.
    reported_no_majority: bool,
    /// To force logging a message if the selection is lost in a transient state.
    report_selection_loss: bool,
    /// To allow one failed selection to be logged before a successful selection.
    forced_first_report: bool,
    max_distance: f64,
    max_jitter: f64,
    max_stratum: i32,
    min_stratum: i32,
    reselect_distance: f64,
    stratum_weight: f64,
    combine_limit: f64,
    last_updated_inst: Option<SrcInstance>,
    logfileid: logging::FileId,
    handlers: Option<(HandlerId, HandlerId)>,
}

thread_local! {
    static STATE: RefCell<State> = const {
        RefCell::new(State {
            initialised: false,
            sources: Vec::new(),
            selected_source_index: INVALID_SOURCE,
            reported_no_majority: false,
            report_selection_loss: false,
            forced_first_report: false,
            max_distance: 0.0,
            max_jitter: 0.0,
            max_stratum: 0,
            min_stratum: 0,
            reselect_distance: 0.0,
            stratum_weight: 0.0,
            combine_limit: 0.0,
            last_updated_inst: None,
            logfileid: -1,
            handlers: None,
        })
    };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// The sources in the table, in its order.
fn sources() -> Vec<SrcInstance> {
    st(|s| s.sources.clone())
}

fn n_sources() -> usize {
    st(|s| s.sources.len())
}

fn source(index: usize) -> SrcInstance {
    st(|s| s.sources[index].clone())
}

/// `SRC_Initialise()`.
pub fn initialise() {
    let (max_distance, max_jitter, max_stratum, min_stratum, reselect_distance, stratum_weight, combine_limit, log) =
        conf::with(|c| {
            (
                c.max_distance,
                c.max_jitter,
                c.max_stratum,
                c.min_stratum,
                c.reselect_distance,
                c.stratum_weight,
                c.combine_limit,
                c.do_log_selection != 0,
            )
        });
    st(|s| {
        s.sources.clear();
        s.selected_source_index = INVALID_SOURCE;
        s.max_distance = max_distance;
        s.max_jitter = max_jitter;
        s.max_stratum = max_stratum;
        s.min_stratum = min_stratum;
        s.reselect_distance = reselect_distance;
        s.stratum_weight = stratum_weight;
        s.combine_limit = combine_limit;
        s.initialised = true;
    });

    let h1 = local::add_parameter_change_handler(Rc::new(slew_sources));
    let h2 = local::add_dispersion_notify_handler(Rc::new(add_dispersion));

    let logfileid = if log {
        logging::file_open(
            b"selection",
            b"   Date (UTC) Time     IP Address   S EOpts Reach Score Last sample  Low end   High end",
        )
    } else {
        -1
    };
    st(|s| {
        s.handlers = Some((h1, h2));
        s.last_updated_inst = None;
        s.logfileid = logfileid;
    });
}

/// `SRC_Finalise()`.
pub fn finalise() {
    if let Some((h1, h2)) = st(|s| s.handlers.take()) {
        local::remove_parameter_change_handler(h1);
        local::remove_dispersion_notify_handler(h2);
    }
    st(|s| {
        s.sources.clear();
        s.last_updated_inst = None;
        s.initialised = false;
    });
}

/// `SRC_CreateNewInstance()`.
#[allow(clippy::too_many_arguments)]
pub fn create_new_instance(
    ref_id: u32,
    type_: SrcType,
    authenticated: bool,
    sel_options: i32,
    addr: Option<IpAddr>,
    mut min_samples: i32,
    mut max_samples: i32,
    min_delay: f64,
    asymmetry: f64,
    max_unreach: i32,
) -> SrcInstance {
    assert!(st(|s| s.initialised));

    if min_samples == SRC_DEFAULT_MINSAMPLES {
        min_samples = conf::with(|c| c.min_samples);
    }
    if max_samples == SRC_DEFAULT_MAXSAMPLES {
        max_samples = conf::with(|c| c.max_samples);
    }

    let stats = SourceStats::new(ref_id, addr, min_samples, max_samples, min_delay, asymmetry);
    let index = n_sources() as i32;
    let result = Rc::new(RefCell::new(Record {
        stats,
        index,
        ref_id,
        ip_addr: addr,
        active: false,
        reachability: 0,
        reachability_size: 0,
        unreachable_run: 0,
        max_unreachable_run: max_unreach,
        updates: 0,
        distant: 0,
        bad: 0,
        status: Status::BadStats,
        type_,
        authenticated,
        conf_sel_options: sel_options,
        sel_options,
        sel_score: 1.0,
        sel_info: SelectInfo::default(),
        stratum: 0,
        leap: NtpLeap::Unsynchronised,
        leap_vote: false,
        reported_status: [false; N_STATUSES],
    }));

    st(|s| s.sources.push(result.clone()));

    set_refid(&result, ref_id, addr);
    reset_instance(&result);

    update_sel_options();

    result
}

/// `SRC_DestroyInstance()`.
pub fn destroy_instance(instance: &SrcInstance) {
    st(|s| {
        if s.last_updated_inst.as_ref().is_some_and(|l| Rc::ptr_eq(l, instance)) {
            s.last_updated_inst = None;
        }
    });

    assert!(st(|s| s.initialised));
    let dead_index = instance.borrow().index;
    st(|s| {
        assert!(
            dead_index >= 0
                && (dead_index as usize) < s.sources.len()
                && Rc::ptr_eq(instance, &s.sources[dead_index as usize])
        );
        s.sources.remove(dead_index as usize);
        for (i, src) in s.sources.iter().enumerate().skip(dead_index as usize) {
            src.borrow_mut().index = i as i32;
        }
    });

    update_sel_options();

    let selected = st(|s| s.selected_source_index);
    if selected > dead_index {
        st(|s| s.selected_source_index -= 1);
    } else if selected == dead_index {
        unselect_selected_source(logging::Severity::Info, None);
    }

    select_source(None);
}

/// `SRC_ResetInstance()`.
pub fn reset_instance(instance: &SrcInstance) {
    let index = {
        let mut i = instance.borrow_mut();
        i.updates = 0;
        i.reachability = 0;
        i.reachability_size = 0;
        i.unreachable_run = 0;
        i.distant = 0;
        i.bad = 0;
        i.status = Status::BadStats;
        i.sel_score = 1.0;
        i.stratum = 0;
        i.leap = NtpLeap::Unsynchronised;
        i.leap_vote = false;
        i.reported_status = [false; N_STATUSES];
        i.sel_info = SelectInfo::default();
        i.stats.reset();
        i.index
    };

    if st(|s| s.selected_source_index) == index {
        select_source(None);
    }
}

/// `SRC_SetRefid()`.
pub fn set_refid(instance: &SrcInstance, ref_id: u32, addr: Option<IpAddr>) {
    let mut i = instance.borrow_mut();
    i.ref_id = ref_id;
    i.ip_addr = addr;
    i.stats.set_refid(ref_id, addr);
}

/// `SRC_GetSourcestats()`: run `f` with the source's statistics.
pub fn with_sourcestats<R>(instance: &SrcInstance, f: impl FnOnce(&mut SourceStats) -> R) -> R {
    assert!(st(|s| s.initialised));
    f(&mut instance.borrow_mut().stats)
}

/// `get_leap_status()`: accept a leap second if more than half of the sources
/// with a vote agree.
fn get_leap_status() -> NtpLeap {
    let (mut leap_votes, mut leap_ins, mut leap_del) = (0, 0, 0);

    for src in sources() {
        let src = src.borrow();
        if !src.leap_vote {
            continue;
        }

        leap_votes += 1;
        if src.leap == NtpLeap::InsertSecond {
            leap_ins += 1;
        } else if src.leap == NtpLeap::DeleteSecond {
            leap_del += 1;
        }
    }

    if leap_ins > leap_votes / 2 {
        NtpLeap::InsertSecond
    } else if leap_del > leap_votes / 2 {
        NtpLeap::DeleteSecond
    } else {
        NtpLeap::Normal
    }
}

/// `SRC_UpdateStatus()`.
pub fn update_status(inst: &SrcInstance, stratum: i32, leap: NtpLeap) {
    inst.borrow_mut().stratum = stratum;

    if reference::is_leap_second_close(None, 0.0) {
        return;
    }

    let vote = {
        let mut i = inst.borrow_mut();
        i.leap = leap;
        i.leap_vote
    };

    if vote {
        reference::update_leap_status_from_sources(get_leap_status());
    }
}

/// `SRC_AccumulateSample()`: accumulate a new sample, re-running the frequency
/// estimation of the source.
pub fn accumulate_sample(inst: &SrcInstance, sample: &NtpSample) {
    assert!(st(|s| s.initialised));

    debug_log!(
        "src=",
        source_to_string(&inst.borrow()),
        " ts=",
        util::timespec_to_string(&sample.time),
        " offset=",
        msg::f(c"%e", -sample.offset),
        " delay=",
        msg::f(c"%e", sample.root_delay),
        " disp=",
        msg::f(c"%e", sample.root_dispersion)
    );

    if reference::is_leap_second_close(Some(&sample.time), sample.offset) {
        log!(Info, "Dropping sample around leap second");
        return;
    }

    let mut i = inst.borrow_mut();
    i.stats.accumulate_sample(sample);
    i.stats.do_new_regression();
}

/// `SRC_SetActive()`.
pub fn set_active(inst: &SrcInstance) {
    inst.borrow_mut().active = true;
}

/// `SRC_UnsetActive()`.
pub fn unset_active(inst: &SrcInstance) {
    inst.borrow_mut().active = false;
}

/// `special_mode_end()`: whether no source can have enough samples for the special
/// reference update mode any more.
fn special_mode_end() -> bool {
    for src in sources() {
        let src = src.borrow();
        // No updates from inactive sources
        if !src.active {
            continue;
        }

        // Don't expect more updates than the initial burst of an NTP source
        if src.reachability_size >= SOURCE_REACH_BITS - 1 {
            continue;
        }

        // Check if the source could still have enough samples to be selectable
        if SOURCE_REACH_BITS - 1 - src.reachability_size + src.stats.samples() >= MIN_SAMPLES_FOR_REGRESS as i32 {
            return false;
        }
    }

    true
}

/// `handle_bad_source()`.
fn handle_bad_source(inst: &SrcInstance) {
    let (type_, ip) = {
        let i = inst.borrow();
        (i.type_, i.ip_addr)
    };
    if type_ == SrcType::Ntp {
        debug_log!("Bad source status=", vec![get_status_char(inst.borrow().status)]);
        ntp_sources::handle_bad_source(&ip.expect("an NTP source's address"));
    }
}

/// `SRC_UpdateReachability()`.
pub fn update_reachability(inst: &SrcInstance, reachable: bool) {
    let (reachability, reachability_size) = {
        let mut i = inst.borrow_mut();
        i.reachability <<= 1;
        i.reachability |= reachable as i32;
        i.reachability = (i.reachability as u32 % (1u32 << SOURCE_REACH_BITS)) as i32;

        if i.reachability_size < SOURCE_REACH_BITS {
            i.reachability_size += 1;
        }

        if i.reachability == 0 {
            i.unreachable_run = i.unreachable_run.saturating_add(1);
        } else {
            i.unreachable_run = 0;
        }
        (i.reachability, i.reachability_size)
    };

    // Check if special reference update mode failed
    if reference::get_mode() != RefMode::Normal && special_mode_end() {
        reference::set_unsynchronised();
    }

    // Try to replace unreachable NTP sources
    if reachability == 0 && reachability_size == SOURCE_REACH_BITS {
        handle_bad_source(inst);
    }

    // Source selection can change with unreachable sources
    if reachability == 0 {
        select_source(None);
    }
}

/// `SRC_ResetReachability()`.
pub fn reset_reachability(inst: &SrcInstance) {
    {
        let mut i = inst.borrow_mut();
        i.reachability = 0;
        i.reachability_size = 0;
        i.unreachable_run = 0;
    }
    update_reachability(inst, false);
}

/// `update_sel_options()`: the effective selection options following the
/// configured authentication selection mode.
fn update_sel_options() {
    let (mut auth_ntp_sources, mut unauth_ntp_sources) = (0, 0);
    let srcs = sources();

    for src in &srcs {
        let src = src.borrow();
        if src.conf_sel_options & SRC_SELECT_NOSELECT != 0 {
            continue;
        }
        if src.type_ != SrcType::Ntp {
            continue;
        }
        if src.authenticated {
            auth_ntp_sources += 1;
        } else {
            unauth_ntp_sources += 1;
        }
    }

    let (mut auth_ntp_options, mut unauth_ntp_options, mut refclk_options) = (0, 0, 0);

    // Determine which selection options need to be added to authenticated NTP
    // sources, unauthenticated NTP sources, and refclocks
    match conf::with(|c| c.authselect_mode) {
        conf::SRC_AUTHSELECT_IGNORE => {}
        conf::SRC_AUTHSELECT_MIX => {
            if auth_ntp_sources > 0 && unauth_ntp_sources > 0 {
                auth_ntp_options = SRC_SELECT_REQUIRE | SRC_SELECT_TRUST;
                refclk_options = SRC_SELECT_REQUIRE | SRC_SELECT_TRUST;
            }
        }
        conf::SRC_AUTHSELECT_PREFER => {
            if auth_ntp_sources > 0 {
                unauth_ntp_options = SRC_SELECT_NOSELECT;
            }
        }
        conf::SRC_AUTHSELECT_REQUIRE => unauth_ntp_options = SRC_SELECT_NOSELECT,
        _ => unreachable!(),
    }

    for src in &srcs {
        let mut src = src.borrow_mut();
        let mut options = src.conf_sel_options;

        if options & SRC_SELECT_NOSELECT == 0 {
            options |= match src.type_ {
                SrcType::Ntp => {
                    if src.authenticated {
                        auth_ntp_options
                    } else {
                        unauth_ntp_options
                    }
                }
                SrcType::Refclock => refclk_options,
            };
        }

        if src.sel_options != options {
            debug_log!(
                "changing ",
                source_to_string(&src),
                " from ",
                msg::x(src.sel_options as u32),
                " to ",
                msg::x(options as u32)
            );
            src.sel_options = options;
        }
    }
}

/// `log_selection_message()`: messages about the selection only in the normal
/// reference mode.
fn log_selection_message(severity: logging::Severity, message: Vec<u8>) {
    if reference::get_mode() != RefMode::Normal {
        return;
    }
    logging::message(severity, msg::cut(message, 256));
}

/// `log_selection_source()`: a message about the source, whose name replaces `##`
/// in it.
fn log_selection_source(severity: logging::Severity, inst: &SrcInstance, message: Vec<u8>) {
    if reference::get_mode() != RefMode::Normal {
        return;
    }

    let buf2 = msg::cut(message, 256);

    // Replace ## with the source name
    let Some(pos) = buf2.windows(2).position(|w| w == b"##") else {
        return;
    };
    if buf2.contains(&b'%') {
        return;
    }

    let (name, type_, ip) = {
        let i = inst.borrow();
        (source_to_string(&i), i.type_, i.ip_addr)
    };
    let ntp_name =
        if type_ == SrcType::Ntp { ntp_sources::get_name(&ip.expect("an NTP source's address")) } else { None };

    let buf = match ntp_name {
        Some(n) if n != name => msg::cut(msg!(&name, " (", n, ")"), 320),
        _ => msg::cut(name, 320),
    };

    logging::message(severity, msg!(&buf2[..pos], buf, &buf2[pos + 2..]));

    let mut i = inst.borrow_mut();
    let status = i.status as usize;
    i.reported_status[status] = true;
}

/// `source_to_string()`.
fn source_to_string(inst: &Record) -> Vec<u8> {
    match inst.type_ {
        SrcType::Ntp => util::ip_to_string(inst.ip_addr.as_ref().expect("an NTP source's address")),
        SrcType::Refclock => util::refid_to_string(inst.ref_id),
    }
}

/// `set_source_status()`.
fn set_source_status(inst: &SrcInstance, status: Status) {
    inst.borrow_mut().status = status;

    // Try to replace NTP sources that are falsetickers, or have a root distance or
    // jitter larger than the allowed maximums
    let last_updated = st(|s| s.last_updated_inst.as_ref().is_some_and(|l| Rc::ptr_eq(l, inst)));
    if last_updated {
        let bad = {
            let mut i = inst.borrow_mut();
            if i.bad < i32::MAX
                && matches!(status, Status::Falseticker | Status::BadDistance | Status::BadStratum | Status::Jittery)
            {
                i.bad += 1;
            } else {
                i.bad = 0;
            }
            i.bad
        };
        if bad >= BAD_HANDLE_THRESHOLD {
            handle_bad_source(inst);
        }
    }

    let logfileid = st(|s| s.logfileid);
    if logfileid == -1 {
        return;
    }

    let (now, _, _) = sched::get_last_event_time();

    let line = {
        let i = inst.borrow();
        let opt = |flag: i32, c: u8| vec![if i.sel_options & flag != 0 { c } else { b'-' }];
        msg!(
            util::time_to_log_form(now.tv_sec),
            " ",
            msg::pad(&source_to_string(&i), -15),
            " ",
            vec![get_status_char(i.status)],
            " -",
            opt(SRC_SELECT_NOSELECT, b'N'),
            opt(SRC_SELECT_PREFER, b'P'),
            opt(SRC_SELECT_TRUST, b'T'),
            opt(SRC_SELECT_REQUIRE, b'R'),
            " ",
            msg::pad(format!("{:o}", i.reachability as u32).as_bytes(), 4),
            " ",
            msg::f(c"%5.2f", i.sel_score),
            " ",
            msg::f(c"%10.3e", i.sel_info.last_sample_ago),
            " ",
            msg::f(c"%10.3e", i.sel_info.lo_limit),
            " ",
            msg::f(c"%10.3e", i.sel_info.hi_limit)
        )
    };
    logging::file_write(logfileid, &line);
}

/// `mark_source()`: set the status and log it if not reported yet.
fn mark_source(inst: &SrcInstance, status: Status) {
    set_source_status(inst, status);

    let (reported, bad, stratum) = {
        let i = inst.borrow();
        (i.reported_status[status as usize], i.bad, i.stratum)
    };
    if reported {
        return;
    }

    let (min_stratum, max_stratum, max_distance, max_jitter) =
        st(|s| (s.min_stratum, s.max_stratum, s.max_distance, s.max_jitter));
    use logging::Severity::{Info, Warn};
    match status {
        Status::BadStratum => {
            if bad < BAD_HANDLE_THRESHOLD {
                return;
            }
            log_selection_source(
                Warn,
                inst,
                msg!(
                    "Stratum of ## ",
                    if stratum < min_stratum { "below min" } else { "above max" },
                    "stratum of ",
                    if stratum < min_stratum { min_stratum } else { max_stratum }
                ),
            );
        }
        Status::BadDistance => {
            if bad < BAD_HANDLE_THRESHOLD {
                return;
            }
            log_selection_source(
                Warn,
                inst,
                msg!("Root distance of ## exceeds maxdistance of ", msg::f(c"%.3f", max_distance), " seconds"),
            );
        }
        Status::Jittery => {
            if bad < BAD_HANDLE_THRESHOLD {
                return;
            }
            log_selection_source(
                Warn,
                inst,
                msg!("Jitter of ## exceeds maxjitter of ", msg::f(c"%.3f", max_jitter), " seconds"),
            );
        }
        Status::Falseticker => log_selection_source(Warn, inst, msg!("Detected falseticker ##")),
        Status::Selected => log_selection_source(Info, inst, msg!("Selected source ##")),
        _ => {}
    }
}

/// `mark_ok_sources()`: set the status of the sources still OK, without logging
/// it (multiple sources at once).
fn mark_ok_sources(status: Status) {
    for src in sources() {
        if src.borrow().status != Status::Ok {
            continue;
        }
        set_source_status(&src, status);
    }
}

/// `unselect_selected_source()`: reset the index of the selected source and report
/// the selection loss. Without a message, assume a transient state and wait for
/// another call providing a message or the selection of another source.
fn unselect_selected_source(severity: logging::Severity, message: Option<Vec<u8>>) {
    let report = st(|s| {
        if s.selected_source_index != INVALID_SOURCE {
            s.selected_source_index = INVALID_SOURCE;
            s.report_selection_loss = true;
        }
        s.report_selection_loss && message.is_some()
    });

    if report && let Some(m) = message {
        log_selection_message(severity, msg::cut(m, 256));
        st(|s| s.report_selection_loss = false);
    }
}

/// `combine_sources()`: combine the selectable sources' offsets and frequencies
/// with the selected source's: the number of sources combined.
#[allow(clippy::too_many_arguments)]
fn combine_sources(
    sel_sources: &[usize],
    ref_time: &Timespec,
    offset: &mut f64,
    offset_sd: &mut f64,
    frequency: &mut f64,
    frequency_sd: &mut f64,
    skew: &mut f64,
) -> i32 {
    if sel_sources.len() == 1 {
        return 1;
    }

    let (mut sum_offset_weight, mut sum_offset, mut sum2_offset_sd) = (0.0, 0.0, 0.0);
    let (mut sum_frequency_weight, mut sum_frequency, mut inv_sum2_frequency_sd, mut inv_sum2_skew) =
        (0.0, 0.0, 0.0, 0.0);

    let (selected_index, reselect_distance, combine_limit) =
        st(|s| (s.selected_source_index as usize, s.reselect_distance, s.combine_limit));
    let sel_src_distance = {
        let sel = source(selected_index);
        let sel = sel.borrow();
        let mut d = sel.sel_info.root_distance;
        if sel.type_ == SrcType::Ntp {
            d += reselect_distance;
        }
        d
    };

    let mut combined = 0;
    for &index in sel_sources {
        let src = source(index);
        let t = src.borrow().stats.get_tracking_data();
        let (mut src_offset, mut src_offset_sd) = (t.average_offset, t.offset_sd);
        let (src_frequency, src_frequency_sd, src_skew) = (t.frequency, t.frequency_sd, t.skew);

        // Don't include this source if its distance is longer than the distance of
        // the selected source multiplied by the limit, their estimated frequencies
        // are not close, or it was recently marked as distant
        let distant = {
            let mut s = src.borrow_mut();
            if index != selected_index
                && (s.sel_info.root_distance > combine_limit * sel_src_distance
                    || (*frequency - src_frequency).abs()
                        > combine_limit * (*skew + src_skew + local::get_max_clock_error()))
            {
                // Use a smaller penalty in first few updates
                s.distant = if s.reachability_size >= SOURCE_REACH_BITS { DISTANT_PENALTY } else { 1 };
            } else if s.distant != 0 {
                s.distant -= 1;
            }
            s.distant
        };

        if distant != 0 {
            mark_source(&src, Status::Distant);
            continue;
        }

        if src.borrow().status == Status::Ok {
            mark_source(&src, Status::Unselected);
        }

        let elapsed = util::diff_timespecs_to_double(ref_time, &t.ref_time);
        src_offset += elapsed * src_frequency;
        src_offset_sd += elapsed * src_frequency_sd;
        let offset_weight = 1.0 / src.borrow().sel_info.root_distance;
        let frequency_weight = 1.0 / (src_frequency_sd * src_frequency_sd);

        debug_log!(
            "combining ",
            source_to_string(&src.borrow()),
            " oweight=",
            msg::f(c"%e", offset_weight),
            " offset=",
            msg::f(c"%e", src_offset),
            " osd=",
            msg::f(c"%e", src_offset_sd),
            " fweight=",
            msg::f(c"%e", frequency_weight),
            " freq=",
            msg::f(c"%e", src_frequency),
            " fsd=",
            msg::f(c"%e", src_frequency_sd),
            " skew=",
            msg::f(c"%e", src_skew)
        );

        sum_offset_weight += offset_weight;
        sum_offset += offset_weight * src_offset;
        sum2_offset_sd +=
            offset_weight * (src_offset_sd * src_offset_sd + (src_offset - *offset) * (src_offset - *offset));

        sum_frequency_weight += frequency_weight;
        sum_frequency += frequency_weight * src_frequency;
        inv_sum2_frequency_sd += 1.0 / (src_frequency_sd * src_frequency_sd);
        inv_sum2_skew += 1.0 / (src_skew * src_skew);

        combined += 1;
    }

    assert!(combined != 0);
    *offset = sum_offset / sum_offset_weight;
    *offset_sd = (sum2_offset_sd / sum_offset_weight).sqrt();
    *frequency = sum_frequency / sum_frequency_weight;
    *frequency_sd = 1.0 / inv_sum2_frequency_sd.sqrt();
    *skew = 1.0 / inv_sum2_skew.sqrt();

    debug_log!(
        "combined result offset=",
        msg::f(c"%e", *offset),
        " osd=",
        msg::f(c"%e", *offset_sd),
        " freq=",
        msg::f(c"%e", *frequency),
        " fsd=",
        msg::f(c"%e", *frequency_sd),
        " skew=",
        msg::f(c"%e", *skew)
    );

    combined
}

/// `SRC_SelectSource()`: select the best source from amongst those with valid data
/// and use it as the tracking base for the local time. The reference is updated
/// only when the selected source was updated (`updated_inst`) since the last
/// reference update.
pub fn select_source(updated_inst: Option<&SrcInstance>) {
    if let Some(u) = updated_inst {
        u.borrow_mut().updates += 1;
        st(|s| s.last_updated_inst = Some(u.clone()));
    }

    if n_sources() == 0 {
        unselect_selected_source(logging::Severity::Warn, Some(msg!("Can't synchronise: no sources")));
        return;
    }

    // This is accurate enough and cheaper than calling LCL_ReadCookedTime
    let (now, _, _) = sched::get_last_event_time();

    // Step 1 - build intervals about each source

    let srcs = sources();
    let (min_stratum, max_stratum, max_distance, max_jitter) =
        st(|s| (s.min_stratum, s.max_stratum, s.max_distance, s.max_jitter));
    let mut n_endpoints = 0;
    let (mut n_sel_sources, mut n_sel_trust_sources) = (0usize, 0usize);
    let mut n_badstats_sources = 0;
    let mut n_unreach_sources = 0;
    let mut sel_req_source = false;
    let (mut max_sel_reach, mut max_badstat_reach) = (0, 0);
    let (mut max_sel_reach_size, mut max_badstat_reach_size) = (0, 0);
    let mut max_reach_sample_ago = 0.0;

    for src in &srcs {
        let (sel_options, reachability, reachability_size) = {
            let mut s = src.borrow_mut();
            assert!(s.status != Status::Ok);

            // Don't allow the source to vote on leap seconds unless it's selectable
            s.leap_vote = false;
            (s.sel_options, s.reachability, s.reachability_size)
        };

        // If some sources are specified with the require option, at least one of
        // them will have to be selectable in order to update the clock
        if sel_options & SRC_SELECT_REQUIRE != 0 {
            sel_req_source = true;
        }

        // Ignore sources which were added with the noselect option
        if sel_options & SRC_SELECT_NOSELECT != 0 {
            mark_source(src, Status::Unselectable);
            continue;
        }

        // Count unreachable sources for a warning message
        if reachability == 0 {
            n_unreach_sources += 1;
        }

        // The data is written even when the source isn't selectable (C writes it
        // before checking the regression)
        let data = src.borrow().stats.get_selection_data(&now);
        if let Some((d, _)) = &data {
            let mut s = src.borrow_mut();
            s.sel_info.lo_limit = d.offset_lo_limit;
            s.sel_info.hi_limit = d.offset_hi_limit;
            s.sel_info.root_distance = d.root_distance;
            s.sel_info.std_dev = d.std_dev;
            s.sel_info.last_sample_ago = d.last_sample_ago;
        }
        let Some((data, true)) = data else {
            n_badstats_sources += 1;
            mark_source(src, Status::BadStats);
            if max_badstat_reach < reachability {
                max_badstat_reach = reachability;
            }
            if max_badstat_reach_size < reachability_size {
                max_badstat_reach_size = reachability_size;
            }
            continue;
        };
        let first_sample_ago = data.first_sample_ago;
        let (leap, stratum) = {
            let s = src.borrow();
            (s.leap, s.stratum)
        };

        // Ignore sources which are not synchronized
        if leap == NtpLeap::Unsynchronised {
            mark_source(src, Status::Unsynchronised);
            continue;
        }

        // Require the stratum to be in the allowed range
        if stratum < min_stratum || stratum > max_stratum {
            mark_source(src, Status::BadStratum);
            continue;
        }

        let si = {
            let mut s = src.borrow_mut();
            let si = &mut s.sel_info;
            // Include extra dispersion in the root distance of sources that don't have
            // new samples (the last sample is older than span of all samples)
            if first_sample_ago < 2.0 * si.last_sample_ago {
                let extra_disp = local::get_max_clock_error() * (2.0 * si.last_sample_ago - first_sample_ago);
                si.root_distance += extra_disp;
                si.lo_limit -= extra_disp;
                si.hi_limit += extra_disp;
            }
            *si
        };

        // Require the root distance to be below the allowed maximum and the
        // endpoints to be in the right order (i.e. a non-negative distance)
        if !(si.root_distance <= max_distance && si.lo_limit <= si.hi_limit) {
            mark_source(src, Status::BadDistance);
            continue;
        }

        // And the same applies for the estimated standard deviation
        if si.std_dev > max_jitter {
            mark_source(src, Status::Jittery);
            continue;
        }

        src.borrow_mut().status = Status::Ok; // For now

        if reachability != 0 && max_reach_sample_ago < first_sample_ago {
            max_reach_sample_ago = first_sample_ago;
        }

        if max_sel_reach < reachability {
            max_sel_reach = reachability;
        }

        if max_sel_reach_size < reachability_size {
            max_sel_reach_size = reachability_size;
        }
    }

    let orphan_stratum = reference::get_orphan_stratum();
    let mut orphan_source = INVALID_SOURCE;

    for (i, src) in srcs.iter().enumerate() {
        let (status, reachability, last_sample_ago, unreachable_run, max_unreachable_run, stratum, type_, ref_id) = {
            let s = src.borrow();
            (
                s.status,
                s.reachability,
                s.sel_info.last_sample_ago,
                s.unreachable_run,
                s.max_unreachable_run,
                s.stratum,
                s.type_,
                s.ref_id,
            )
        };
        if status != Status::Ok {
            continue;
        }

        // Reachability is not a requirement for selection. An unreachable source can
        // still be selected if its newest sample is not older than the oldest sample
        // from reachable sources and the number of consecutive unreachable updates
        // does not exceed the configured maximum.
        if reachability == 0 && (last_sample_ago > max_reach_sample_ago || unreachable_run > max_unreachable_run) {
            mark_source(src, Status::Stale);
            continue;
        }

        // With the orphan option of the local reference, NTP sources with stratum
        // equal to the local stratum are orphans and excluded from the normal
        // selection, and those with a larger stratum are always ignored. Without a
        // selectable source, the orphan source with the smallest reference ID is
        // selected, unless all have reference IDs larger than the local ID.
        if stratum >= orphan_stratum && type_ == SrcType::Ntp {
            mark_source(src, Status::Orphan);

            if stratum == orphan_stratum
                && reachability != 0
                && (orphan_source == INVALID_SOURCE || ref_id < srcs[orphan_source as usize].borrow().ref_id)
            {
                orphan_source = i as i32;
            }

            continue;
        }

        n_sel_sources += 1;
    }

    // If no selectable source is available, consider the orphan source
    if n_sel_sources == 0 && orphan_source != INVALID_SOURCE {
        let orphan = &srcs[orphan_source as usize];
        let (ip, ref_id) = {
            let o = orphan.borrow();
            (o.ip_addr, o.ref_id)
        };
        let local_ref_id = ntp_sources::get_local_refid(&ip.expect("an NTP source's address"));

        if local_ref_id == 0 {
            log!(Err, "Unknown local refid in orphan mode");
        } else if ref_id < local_ref_id {
            orphan.borrow_mut().status = Status::Ok;
            n_sel_sources = 1;
            debug_log!("selecting orphan refid=", msg::x(ref_id));
        }
    }

    let mut sort_list: Vec<SortElement> = Vec::with_capacity(2 * srcs.len());
    for (i, src) in srcs.iter().enumerate() {
        let s = src.borrow();
        if s.status != Status::Ok {
            continue;
        }

        if s.sel_options & SRC_SELECT_TRUST != 0 {
            n_sel_trust_sources += 1;
        }

        sort_list.push(SortElement { index: i, offset: s.sel_info.lo_limit, tag: LOW });
        sort_list.push(SortElement { index: i, offset: s.sel_info.hi_limit, tag: HIGH });
        n_endpoints += 2;
    }

    debug_log!(
        "badstat=",
        n_badstats_sources,
        " sel=",
        n_sel_sources,
        " badstat_reach=",
        format!("{:o}", max_badstat_reach as u32),
        " sel_reach=",
        format!("{:o}", max_sel_reach as u32),
        " size=",
        max_sel_reach_size,
        " max_reach_ago=",
        msg::f(c"%f", max_reach_sample_ago)
    );

    // Wait for the next call if we have no source selected and there is a source
    // with bad stats (has less than 3 samples) with reachability equal to shifted
    // maximum reachability of sources with valid stats. This delays selecting
    // source on start with servers using the same polling interval until they all
    // have valid stats.
    if n_badstats_sources != 0
        && n_sel_sources != 0
        && st(|s| s.selected_source_index) == INVALID_SOURCE
        && max_sel_reach_size < SOURCE_REACH_BITS
        && max_sel_reach >> 1 == max_badstat_reach
    {
        mark_ok_sources(Status::WaitsStats);
        unselect_selected_source(logging::Severity::Info, None);
        return;
    }

    // Wait for a source to have full reachability register to allow one failed
    // selection to be logged before first successful selection
    st(|s| {
        if !s.forced_first_report && max_sel_reach_size.max(max_badstat_reach_size) == SOURCE_REACH_BITS {
            s.report_selection_loss = true;
            s.forced_first_report = true;
        }
    });

    if n_endpoints == 0 {
        // No sources provided valid endpoints
        unselect_selected_source(
            logging::Severity::Warn,
            Some(msg!("Can't synchronise: no selectable sources (", n_unreach_sources, " unreachable sources)")),
        );
        return;
    }

    // Now sort the endpoint list (glibc's qsort() is a stable merge sort)
    sort_list.sort_by(|u, v| {
        use std::cmp::Ordering;
        if u.offset < v.offset {
            Ordering::Less
        } else if u.offset > v.offset {
            Ordering::Greater
        } else {
            u.tag.cmp(&v.tag)
        }
    });

    // Now search for the interval which is contained in the most individual source
    // intervals. Any source which overlaps this will be a candidate. Intervals from
    // sources specified with the trust option have higher priority in the search.

    let (mut trust_depth, mut best_trust_depth) = (0usize, 0usize);
    let (mut depth, mut best_depth) = (0usize, 0usize);
    let (mut best_lo, mut best_hi, mut best_trust_lo, mut best_trust_hi) = (0.0, 0.0, 0.0, 0.0);

    for e in &sort_list {
        let trusted = srcs[e.index].borrow().sel_options & SRC_SELECT_TRUST != 0;
        match e.tag {
            LOW => {
                depth += 1;
                if trusted {
                    trust_depth += 1;
                }
                if trust_depth > best_trust_depth || (trust_depth == best_trust_depth && depth > best_depth) {
                    if trust_depth > best_trust_depth {
                        best_trust_depth = trust_depth;
                        best_trust_lo = e.offset;
                    }
                    best_depth = depth;
                    best_lo = e.offset;
                }
            }
            _ => {
                if trust_depth == best_trust_depth {
                    if depth == best_depth {
                        best_hi = e.offset;
                    }
                    best_trust_hi = e.offset;
                }
                if trusted {
                    trust_depth -= 1;
                }
                depth -= 1;
            }
        }
        assert!(trust_depth <= depth);
    }

    assert!(depth == 0 && trust_depth == 0);
    assert!(2 * n_sel_sources == n_endpoints);

    if best_trust_depth > 0 {
        best_depth = best_trust_depth;
        n_sel_sources = n_sel_trust_sources;
    }

    if best_depth <= n_sel_sources / 2 {
        // Could not even get half the reachable (trusted) sources to agree

        if !st(|s| s.reported_no_majority) {
            let trusted = if best_trust_depth > 0 { "trusted " } else { "" };
            if best_depth < 2 {
                log_selection_message(
                    logging::Severity::Warn,
                    msg!(
                        "Can't synchronise: no majority (no agreement among ",
                        n_sel_sources,
                        " ",
                        trusted,
                        "sources)"
                    ),
                );
            } else {
                log_selection_message(
                    logging::Severity::Warn,
                    msg!(
                        "Can't synchronise: no majority (only ",
                        best_depth,
                        " of ",
                        n_sel_sources,
                        " ",
                        trusted,
                        "sources agree)"
                    ),
                );
            }
            st(|s| {
                s.reported_no_majority = true;
                s.report_selection_loss = false;
            });
        }

        if st(|s| s.selected_source_index) != INVALID_SOURCE {
            reference::set_unsynchronised();
            st(|s| s.selected_source_index = INVALID_SOURCE);
        }

        // .. and mark all sources as falsetickers (so they appear thus on the
        // outputs from the command client)
        mark_ok_sources(Status::Falseticker);

        return;
    }

    // We have our interval, now work out which source are in it, i.e. build list of
    // admissible sources.

    let mut sel_sources: Vec<usize> = Vec::with_capacity(srcs.len());

    for (i, src) in srcs.iter().enumerate() {
        let (status, lo, hi, sel_options) = {
            let s = src.borrow();
            (s.status, s.sel_info.lo_limit, s.sel_info.hi_limit, s.sel_options)
        };
        // This should be the same condition to get into the endpoint list
        if status != Status::Ok {
            continue;
        }

        // Check if source's interval contains the best interval, or is wholly
        // contained within it. If there are any trusted sources, other sources are
        // required to be wholly contained within the best interval of the trusted
        // sources to not allow non-trusted sources to move the final offset outside
        // the trusted interval.
        if (lo <= best_lo && hi >= best_hi) || (lo >= best_lo && hi <= best_hi) {
            if !(best_trust_depth == 0
                || sel_options & SRC_SELECT_TRUST != 0
                || (lo >= best_trust_lo && hi <= best_trust_hi))
            {
                mark_source(src, Status::Untrusted);
                continue;
            }

            sel_sources.push(i);

            if sel_options & SRC_SELECT_REQUIRE != 0 {
                sel_req_source = false;
            }
        } else {
            mark_source(src, Status::Falseticker);
        }
    }

    if sel_sources.is_empty() || sel_req_source || (sel_sources.len() as i32) < conf::with(|c| c.min_sources) {
        let why = if sel_sources.is_empty() {
            "no"
        } else if sel_req_source {
            "no required source in"
        } else {
            "not enough"
        };
        unselect_selected_source(
            logging::Severity::Warn,
            Some(msg!("Can't synchronise: ", why, " selectable sources")),
        );
        mark_ok_sources(Status::WaitsSources);
        return;
    }

    // Enable the selectable sources (and trusted if there are any) to vote on leap
    // seconds
    for &index in &sel_sources {
        let mut s = srcs[index].borrow_mut();
        if best_trust_depth != 0 && s.sel_options & SRC_SELECT_TRUST == 0 {
            continue;
        }
        s.leap_vote = true;
    }

    // If there are any sources with prefer option, reduce the list again only to
    // the preferred sources
    let prefer = |i: usize| srcs[i].borrow().sel_options & SRC_SELECT_PREFER != 0;
    let sel_prefer = sel_sources.iter().any(|&i| prefer(i));
    if sel_prefer {
        let mut kept = Vec::with_capacity(sel_sources.len());
        for &i in &sel_sources {
            if !prefer(i) {
                mark_source(&srcs[i], Status::Nonpreferred);
            } else {
                kept.push(i);
            }
        }
        assert!(!kept.is_empty());
        sel_sources = kept;
    }

    // Find minimum stratum

    let mut min_sel_stratum = srcs[sel_sources[0]].borrow().stratum;
    for &index in &sel_sources[1..] {
        let stratum = srcs[index].borrow().stratum;
        if min_sel_stratum > stratum {
            min_sel_stratum = stratum;
        }
    }

    // Update scores and find the source with maximum score

    let mut max_score_index = INVALID_SOURCE;
    let mut max_score = 0.0;
    let mut sel_src_distance = 0.0;
    let (selected_index, stratum_weight, reselect_distance) =
        st(|s| (s.selected_source_index, s.stratum_weight, s.reselect_distance));

    if selected_index != INVALID_SOURCE {
        let sel = srcs[selected_index as usize].borrow();
        sel_src_distance = sel.sel_info.root_distance + (sel.stratum - min_sel_stratum) as f64 * stratum_weight;
    }

    for (i, src) in srcs.iter().enumerate() {
        let mut s = src.borrow_mut();
        // Reset score for non-selectable sources
        if s.status != Status::Ok || (sel_prefer && s.sel_options & SRC_SELECT_PREFER == 0) {
            s.sel_score = 1.0;
            s.distant = DISTANT_PENALTY;
            continue;
        }

        let mut distance = s.sel_info.root_distance + (s.stratum - min_sel_stratum) as f64 * stratum_weight;
        if s.type_ == SrcType::Ntp {
            distance += reselect_distance;
        }

        if selected_index != INVALID_SOURCE {
            // Update score, but only for source pairs where one source has a new
            // sample
            let is_updated = |x: &SrcInstance| updated_inst.is_some_and(|u| Rc::ptr_eq(u, x));
            if is_updated(src) || is_updated(&srcs[selected_index as usize]) {
                s.sel_score *= sel_src_distance / distance;

                if s.sel_score < 1.0 {
                    s.sel_score = 1.0;
                }
            }
        } else {
            // When there is no selected source yet, assign scores so that the source
            // with minimum distance will have maximum score. The scores will be reset
            // when the source is selected later in this function.
            s.sel_score = 1.0 / distance;
        }

        debug_log!(source_to_string(&s), " score=", msg::f(c"%f", s.sel_score), " dist=", msg::f(c"%f", distance));

        if max_score < s.sel_score {
            max_score = s.sel_score;
            max_score_index = i as i32;
        }
    }

    assert!(max_score_index != INVALID_SOURCE);

    // Is the current source still a survivor and no other source has reached the
    // score limit?
    if selected_index == INVALID_SOURCE
        || srcs[selected_index as usize].borrow().status != Status::Ok
        || (max_score_index != selected_index && max_score > SCORE_LIMIT)
    {
        // Before selecting the new synchronization source wait until the reference
        // can be updated
        if srcs[max_score_index as usize].borrow().updates == 0 {
            unselect_selected_source(logging::Severity::Info, None);
            mark_ok_sources(Status::WaitsUpdate);
            return;
        }

        st(|s| s.selected_source_index = max_score_index);

        // New source has been selected, reset all scores
        for src in &srcs {
            let mut s = src.borrow_mut();
            s.sel_score = 1.0;
            s.distant = 0;
            s.reported_status = [false; N_STATUSES];
        }

        st(|s| {
            s.reported_no_majority = false;
            s.report_selection_loss = false;
            s.forced_first_report = true;
        });
    }

    let selected_index = st(|s| s.selected_source_index) as usize;
    let selected = srcs[selected_index].clone();
    mark_source(&selected, Status::Selected);

    // Don't update reference when the selected source has no new samples

    if selected.borrow().updates == 0 {
        // Mark the remaining sources as last combine_sources() call

        for &index in &sel_sources {
            let (status, distant) = {
                let s = srcs[index].borrow();
                (s.status, s.distant)
            };
            if status == Status::Ok {
                mark_source(&srcs[index], if distant != 0 { Status::Distant } else { Status::Unselected });
            }
        }
        return;
    }

    for src in &srcs {
        src.borrow_mut().updates = 0;
    }

    let leap_status = get_leap_status();

    // Now just use the statistics of the selected source combined with the other
    // selectable sources for trimming the local clock

    let t = selected.borrow().stats.get_tracking_data();
    let ref_time = t.ref_time;
    let (mut src_offset, mut src_offset_sd) = (t.average_offset, t.offset_sd);
    let (mut src_frequency, mut src_frequency_sd, mut src_skew) = (t.frequency, t.frequency_sd, t.skew);

    let combined = combine_sources(
        &sel_sources,
        &ref_time,
        &mut src_offset,
        &mut src_offset_sd,
        &mut src_frequency,
        &mut src_frequency_sd,
        &mut src_skew,
    );

    let (stratum, ref_id, ip) = {
        let s = selected.borrow();
        (s.stratum, s.ref_id, s.ip_addr)
    };
    reference::set_reference(
        stratum,
        leap_status,
        combined,
        ref_id,
        ip.as_ref(),
        &ref_time,
        src_offset,
        src_offset_sd,
        src_frequency,
        src_frequency_sd,
        src_skew,
        t.root_delay,
        t.root_dispersion,
    );
}

/// `SRC_ReselectSource()`: force reselecting the best source.
pub fn reselect_source() {
    st(|s| s.selected_source_index = INVALID_SOURCE);
    select_source(None);
}

/// `SRC_SetReselectDistance()`.
pub fn set_reselect_distance(distance: f64) {
    let changed = st(|s| {
        let c = s.reselect_distance != distance;
        s.reselect_distance = distance;
        c
    });
    if changed {
        log!(Info, "New reselect distance ", msg::f(c"%f", distance));
    }
}

/// `slew_sources()`: adjust the sources' statistics as though they were sampled
/// under the clock's new frequency and offset.
fn slew_sources(_raw: &Timespec, cooked: &Timespec, dfreq: f64, doffset: f64, change_type: ChangeType) {
    for src in sources() {
        let mut s = src.borrow_mut();
        if change_type == ChangeType::UnknownStep {
            s.stats.reset();
        } else {
            s.stats.slew_samples(cooked, dfreq, doffset);
        }
    }

    if change_type == ChangeType::UnknownStep {
        // Update selection status
        select_source(None);
    }
}

/// `add_dispersion()`: an indeterminate offset was introduced into the local time.
fn add_dispersion(dispersion: f64) {
    for src in sources() {
        src.borrow_mut().stats.add_dispersion(dispersion);
    }
}

/// `get_dumpfile()`: the name of the source's dump file (the IP address, or the
/// reference ID with reference clocks).
fn get_dumpfile(inst: &Record) -> Option<Vec<u8>> {
    let name = match inst.type_ {
        SrcType::Ntp => {
            if !util::is_ip_real(inst.ip_addr.as_ref().expect("an NTP source's address")) {
                return None;
            }
            source_to_string(inst)
        }
        SrcType::Refclock => msg!("refid:", format!("{:08x}", inst.ref_id)),
    };
    (name.len() < 64).then_some(name)
}

/// `save_source()`.
fn save_source(inst: &SrcInstance) {
    let Some(dumpdir) = conf::with(|c| c.dumpdir.clone()) else {
        return;
    };

    let Some(filename) = get_dumpfile(&inst.borrow()) else {
        return;
    };

    let Some(f) = util::open_file(Some(&dumpdir), &filename, Some(b".dat"), b'w', 0o644) else {
        return;
    };

    let (type_, ip) = {
        let i = inst.borrow();
        (i.type_, i.ip_addr)
    };
    let ntp_name = if type_ == SrcType::Ntp {
        // printf() prints a null string as "(null)"
        ntp_sources::get_name(&ip.expect("an NTP source's address")).unwrap_or_else(|| b"(null)".to_vec())
    } else {
        b".".to_vec()
    };

    let saved = {
        let i = inst.borrow();
        f.write(&msg!(
            DUMP_IDENTIFIER,
            ntp_name,
            "\n",
            i.authenticated as i32,
            " ",
            format!("{:o}", i.reachability as u32),
            " ",
            i.reachability_size,
            " ",
            i.stratum,
            " ",
            i.leap as i32,
            "\n"
        ));
        i.stats.save_to_file(f)
    };
    if !saved {
        f.close();
        util::remove_file(Some(&dumpdir), &filename, Some(b".dat"));
        return;
    }

    f.close();
}

/// `SRC_DumpSources()`: dump out the source measurement registers.
pub fn dump_sources() {
    for src in sources() {
        save_source(&src);
    }
}

/// The C string at `buf[from..]`.
fn c_str_at(buf: &[u8], from: usize) -> &[u8] {
    let s = &buf[from..];
    &s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]
}

/// `UTI_SplitString()` on the C string in `buf` with one word saved, as C leaves
/// the buffer (whitespace zeroed): the number of words and the first one's offset.
fn split_string_in_place(buf: &mut [u8]) -> (usize, Option<usize>) {
    let isspace = |c: u8| matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
    let (mut s, mut i, mut first) = (0, 0, None);
    loop {
        // Zero white-space characters before the word
        while buf[s] != 0 && isspace(buf[s]) {
            buf[s] = 0;
            s += 1;
        }

        if buf[s] == 0 {
            break;
        }

        if i < 1 {
            first = Some(s);
        }

        // Find the next word
        while buf[s] != 0 && !isspace(buf[s]) {
            s += 1;
        }
        i += 1;
    }
    (i, first)
}

/// `load_source()`.
fn load_source(inst: &SrcInstance) {
    let Some(dumpdir) = conf::with(|c| c.dumpdir.clone()) else {
        return;
    };

    let Some(filename) = get_dumpfile(&inst.borrow()) else {
        return;
    };

    let Some(f) = util::open_file(Some(&dumpdir), &filename, Some(b".dat"), b'r', 0) else {
        return;
    };

    let (type_, ip, authenticated) = {
        let i = inst.borrow();
        (i.type_, i.ip_addr, i.authenticated)
    };
    let ntp_name =
        if type_ == SrcType::Ntp { ntp_sources::get_name(&ip.expect("an NTP source's address")) } else { None };

    // The lines are read into one buffer, as in C: the third line is parsed from
    // where the second line's first word started
    let mut line = [0u8; 256];
    let header = (|| {
        if !f.gets_into(&mut line) || c_str_at(&line, 0) != DUMP_IDENTIFIER || !f.gets_into(&mut line) {
            return None;
        }
        let (n, first) = split_string_in_place(&mut line);
        let word = first?;
        if n != 1 || (type_ == SrcType::Ntp && ntp_name.as_deref() != Some(c_str_at(&line, word))) {
            return None;
        }
        if !f.gets_into(&mut line) {
            return None;
        }
        let (auth, reach, reach_size, stratum, leap) = sys::scan_src_dump_header(c_str_at(&line, word))?;
        if (auth == 0 && authenticated)
            || !(0..NTP_MAX_STRATUM).contains(&stratum)
            || leap < NtpLeap::Normal as i32
            || leap >= NtpLeap::Unsynchronised as i32
        {
            return None;
        }
        Some((reach, reach_size, stratum, leap))
    })();

    let loaded = header.filter(|_| inst.borrow_mut().stats.load_from_file(f));
    let Some((reach, reach_size, stratum, leap)) = loaded else {
        log!(Warn, "Could not load dump file for ", source_to_string(&inst.borrow()));
        f.close();
        return;
    };

    {
        let mut i = inst.borrow_mut();
        i.reachability = (reach & ((1u32 << SOURCE_REACH_BITS) - 1)) as i32;
        i.reachability_size = reach_size.clamp(0, SOURCE_REACH_BITS);
        i.stratum = stratum;
        i.leap = NtpLeap::from_bits(leap as u8);
    }

    log!(Info, "Loaded dump file for ", source_to_string(&inst.borrow()));

    f.close();
}

/// `SRC_ReloadSources()`.
pub fn reload_sources() {
    for src in sources() {
        load_source(&src);

        // Allow an immediate update of the reference
        src.borrow_mut().updates += 1;
    }

    // Select sources and set the reference
    select_source(None);
}

/// `SRC_RemoveDumpFiles()`.
pub fn remove_dump_files() {
    let Some(dumpdir) = conf::with(|c| c.dumpdir.clone()) else {
        return;
    };
    let pattern = msg!(&dumpdir[..], "/*.dat");
    if pattern.len() >= libc::PATH_MAX as usize {
        return;
    }

    let mut gl = sys::Glob::new();
    if gl.glob(&pattern, 0) != 0 {
        return;
    }

    for path in gl.paths() {
        let Some(slash) = path.iter().rposition(|&c| c == b'/') else {
            continue;
        };
        let name = &path[slash + 1..];
        if name.len() >= 64 {
            continue;
        }

        // Remove .dat extension
        if name.len() < 4 {
            continue;
        }
        let name = &name[..name.len() - 4];

        // Check if it looks like name of an actual dump file
        if !name.starts_with(b"refid:") && util::string_to_ip(name).is_none() {
            continue;
        }

        util::remove_file(None, &path, None);
    }
}

/// `SRC_ResetSources()`.
pub fn reset_sources() {
    for src in sources() {
        reset_instance(&src);
    }

    log!(Info, "Reset all sources");
}

/// `SRC_IsSyncPeer()`.
pub fn is_sync_peer(inst: &SrcInstance) -> bool {
    inst.borrow().index == st(|s| s.selected_source_index)
}

/// `SRC_IsReachable()`.
pub fn is_reachable(inst: &SrcInstance) -> bool {
    inst.borrow().reachability != 0
}

/// `SRC_ReadNumberOfSources()`.
pub fn read_number_of_sources() -> i32 {
    n_sources() as i32
}

/// `SRC_ActiveSources()`.
pub fn active_sources() -> i32 {
    sources().iter().filter(|s| s.borrow().active).count() as i32
}

/// `find_source()`.
fn find_source(ip: &IpAddr, ref_id: u32) -> Option<SrcInstance> {
    sources().into_iter().find(|src| {
        let s = src.borrow();
        (ip.family != IPADDR_UNSPEC
            && s.type_ == SrcType::Ntp
            && util::compare_ips(ip, s.ip_addr.as_ref().expect("an NTP source's address"), None) == 0)
            || (ip.family == IPADDR_UNSPEC && s.type_ == SrcType::Refclock && ref_id == s.ref_id)
    })
}

/// `SRC_ModifySelectOptions()`: modify the selection options of an NTP source
/// specified by address, or a refclock specified by its reference ID; whether the
/// source was found.
pub fn modify_select_options(ip: &IpAddr, ref_id: u32, options: i32, mask: i32) -> bool {
    let Some(inst) = find_source(ip, ref_id) else {
        return false;
    };

    {
        let mut i = inst.borrow_mut();
        if i.conf_sel_options & mask == options {
            return true;
        }

        i.conf_sel_options = (i.conf_sel_options & !mask) | options;
    }
    log!(Info, "Source ", source_to_string(&inst.borrow()), " selection options modified");

    update_sel_options();

    true
}

/// `SRC_ReportSource()`.
pub fn report_source(index: i32, report: &mut SourceReport, now: &Timespec) -> bool {
    if index < 0 || index as usize >= n_sources() {
        return false;
    }
    let src = source(index as usize);
    let src = src.borrow();

    match &src.ip_addr {
        Some(ip) => report.ip_addr = *ip,
        None => {
            // Use refid as an address
            report.ip_addr.set_in4(src.ref_id);
            report.ip_addr.family = IPADDR_INET4;
        }
    }

    report.stratum = src.stratum;

    report.state = match src.status {
        Status::Falseticker => RPT_FALSETICKER,
        Status::Jittery => RPT_JITTERY,
        Status::WaitsSources | Status::Nonpreferred | Status::WaitsUpdate | Status::Distant | Status::Outlier => {
            RPT_SELECTABLE
        }
        Status::Unselected => RPT_UNSELECTED,
        Status::Selected => RPT_SELECTED,
        _ => RPT_NONSELECTABLE,
    };

    report.reachability = src.reachability;

    // Call stats module to fill out estimates
    let r: SampleReport = src.stats.do_source_report(now);
    report.latest_meas_ago = r.latest_meas_ago;
    report.orig_latest_meas = r.orig_latest_meas;
    report.latest_meas = r.latest_meas;
    report.latest_meas_err = r.latest_meas_err;
    if r.zero_stratum {
        report.stratum = 0;
    }

    true
}

/// `SRC_ReportSourcestats()`.
pub fn report_sourcestats(index: i32, report: &mut SourcestatsReport, now: &Timespec) -> bool {
    if index < 0 || index as usize >= n_sources() {
        return false;
    }
    let src = source(index as usize);
    let src = src.borrow();
    report.ref_id = src.ref_id;
    match &src.ip_addr {
        Some(ip) => report.ip_addr = *ip,
        None => report.ip_addr.family = IPADDR_UNSPEC,
    }
    src.stats.do_sourcestats_report(report, now);
    true
}

/// `SRC_GetSelectReport()`.
pub fn get_select_report(index: i32, report: &mut SelectReport) -> bool {
    if index < 0 || index as usize >= n_sources() {
        return false;
    }

    let inst = source(index as usize);
    let inst = inst.borrow();

    report.ref_id = inst.ref_id;
    match &inst.ip_addr {
        Some(ip) => report.ip_addr = *ip,
        None => report.ip_addr.family = IPADDR_UNSPEC,
    }
    report.state_char = get_status_char(inst.status);
    report.authentication = inst.authenticated;
    report.leap = inst.leap as i32;
    report.conf_options = inst.conf_sel_options;
    report.eff_options = inst.sel_options;
    report.last_sample_ago = cconv::f64_to_u32(inst.sel_info.last_sample_ago);
    report.score = inst.sel_score;
    report.lo_limit = inst.sel_info.lo_limit;
    report.hi_limit = inst.sel_info.hi_limit;

    true
}

/// `SRC_GetType()`: the type of the source at the index, if there is one.
pub fn get_type(index: i32) -> Option<SrcType> {
    if index < 0 || index as usize >= n_sources() {
        return None;
    }
    Some(source(index as usize).borrow().type_)
}
