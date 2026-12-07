//! `sources.c`: the selection of sources. The source instances (and with them
//! `sourcestats.c`) come in phase 4 with the client side of NTP and refclocks;
//! until then the table is empty and these functions do what C's do with
//! `n_sources == 0`, which is how a stratum-1 server without sources runs.

use crate::addressing::IpAddr;
use crate::local::{self, ChangeType, HandlerId};
use crate::util::Timespec;
use crate::{conf, log, logging, msg, reference, sys, util};
use std::cell::RefCell;
use std::rc::Rc;

/// `INVALID_SOURCE`.
const INVALID_SOURCE: i32 = -1;

struct State {
    selected_source_index: i32,
    report_selection_loss: bool,
    reselect_distance: f64,
    logfileid: logging::FileId,
    handlers: Option<(HandlerId, HandlerId)>,
}

thread_local! {
    static STATE: RefCell<State> = const {
        RefCell::new(State {
            selected_source_index: INVALID_SOURCE,
            report_selection_loss: false,
            reselect_distance: 0.0,
            logfileid: -1,
            handlers: None,
        })
    };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// `SRC_Initialise()`.
pub fn initialise() {
    let (reselect_distance, log_selection) = conf::with(|c| (c.reselect_distance, c.do_log_selection != 0));
    st(|s| {
        s.selected_source_index = INVALID_SOURCE;
        s.reselect_distance = reselect_distance;
    });

    let h1 = local::add_parameter_change_handler(Rc::new(slew_sources));
    let h2 = local::add_dispersion_notify_handler(Rc::new(|_dispersion: f64| {}));
    st(|s| s.handlers = Some((h1, h2)));

    let logfileid = if log_selection {
        logging::file_open(
            b"selection",
            b"   Date (UTC) Time     IP Address   S EOpts Reach Score Last sample  Low end   High end",
        )
    } else {
        -1
    };
    st(|s| s.logfileid = logfileid);
}

/// `SRC_Finalise()`.
pub fn finalise() {
    if let Some((h1, h2)) = st(|s| s.handlers.take()) {
        local::remove_parameter_change_handler(h1);
        local::remove_dispersion_notify_handler(h2);
    }
}

/// `log_selection_message()`.
fn log_selection_message(severity: logging::Severity, message: Vec<u8>) {
    if reference::get_mode() != reference::RefMode::Normal {
        return;
    }
    logging::message(severity, message);
}

/// `unselect_selected_source()`.
fn unselect_selected_source(severity: logging::Severity, message: Option<&str>) {
    let report = st(|s| {
        if s.selected_source_index != INVALID_SOURCE {
            s.selected_source_index = INVALID_SOURCE;
            s.report_selection_loss = true;
        }
        let r = s.report_selection_loss && message.is_some();
        if r {
            s.report_selection_loss = false;
        }
        r
    });
    if report && let Some(m) = message {
        log_selection_message(severity, msg!(m));
    }
}

/// `SRC_SelectSource()` without sources.
pub fn select_source() {
    unselect_selected_source(logging::Severity::Warn, Some("Can't synchronise: no sources"));
}

/// `slew_sources()`.
fn slew_sources(_raw: &Timespec, _cooked: &Timespec, _dfreq: f64, _doffset: f64, change_type: ChangeType) {
    if change_type == ChangeType::UnknownStep {
        // Update selection status
        select_source();
    }
}

/// `SRC_DumpSources()`.
pub fn dump_sources() {}

/// `SRC_ReloadSources()`.
pub fn reload_sources() {
    // Select sources and set the reference
    select_source();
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
    log!(Info, "Reset all sources");
}

/// `SRC_ActiveSources()`.
pub fn active_sources() -> i32 {
    0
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

/// `SRC_ReselectSource()`.
pub fn reselect_source() {
    st(|s| s.selected_source_index = INVALID_SOURCE);
    select_source();
}

/// `SRC_ReadNumberOfSources()`.
pub fn read_number_of_sources() -> i32 {
    0
}

/// `SRC_ModifySelectOptions()`: whether the source was found.
pub fn modify_select_options(_ip: &IpAddr, _ref_id: u32, _options: i32, _mask: i32) -> bool {
    false
}
