//! `tempcomp.c`: temperature compensation. The temperature read from a sensor file
//! at regular intervals sets a frequency correction, from a quadratic function or
//! by interpolation between the points of a file.

use crate::logging::{self, FileId};
use crate::msg::f;
use crate::sched::{self, TimeoutId};
use crate::{conf, debug_log, local, log, log_fatal, msg, sys, util};
use std::cell::RefCell;

/// Sanity limit (in ppm).
const MAX_COMP: f64 = 10.0;

#[derive(Debug, Clone, Copy)]
struct Point {
    temp: f64,
    comp: f64,
}

struct State {
    timeout_id: TimeoutId,
    logfileid: FileId,
    filename: Option<Vec<u8>>,
    update_interval: f64,
    t0: f64,
    k0: f64,
    k1: f64,
    k2: f64,
    points: Option<Vec<Point>>,
}

thread_local! {
    static STATE: RefCell<State> = const {
        RefCell::new(State {
            timeout_id: 0,
            logfileid: -1,
            filename: None,
            update_interval: 0.0,
            t0: 0.0,
            k0: 0.0,
            k1: 0.0,
            k2: 0.0,
            points: None,
        })
    };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// `get_tempcomp()`.
fn get_tempcomp(s: &State, temp: f64) -> f64 {
    // Without points, the compensation comes from the quadratic function
    let Some(points) = &s.points else {
        return s.k0 + (temp - s.t0) * s.k1 + (temp - s.t0) * (temp - s.t0) * s.k2;
    };

    // Otherwise interpolate/extrapolate between two nearest points
    let mut i = 1;
    while points[i].temp < temp && i + 1 < points.len() {
        i += 1;
    }
    let (p1, p2) = (points[i - 1], points[i]);

    (temp - p1.temp) / (p2.temp - p1.temp) * (p2.comp - p1.comp) + p1.comp
}

/// `read_timeout()`.
fn read_timeout() {
    let filename = st(|s| s.filename.clone()).expect("a sensor file");
    let inp = util::open_file(None, &filename, None, b'r', 0);

    match inp.and_then(|i| i.scan_double()) {
        Some(temp) => {
            let comp = st(|s| get_tempcomp(s, temp));

            if comp.abs() <= MAX_COMP {
                let comp = local::set_temp_comp(comp);

                debug_log!("tempcomp updated to ", f(c"%f", comp), " for ", f(c"%f", temp));

                let logfileid = st(|s| s.logfileid);
                if logfileid != -1 {
                    let (now, _) = local::read_cooked_time();
                    logging::file_write(
                        logfileid,
                        &msg!(util::time_to_log_form(now.tv_sec), " ", f(c"%11.4e", temp), " ", f(c"%11.4e", comp)),
                    );
                }
            } else {
                log!(
                    Warn,
                    "Temperature compensation of ",
                    f(c"%.3f", comp),
                    " ppm exceeds sanity limit of ",
                    f(c"%.1f", MAX_COMP)
                );
            }
        }
        None => log!(Warn, "Could not read temperature from ", &filename),
    }

    if let Some(inp) = inp {
        inp.close();
    }

    let update_interval = st(|s| s.update_interval);
    let id = sched::add_timeout_by_delay(update_interval, Box::new(read_timeout));
    st(|s| s.timeout_id = id);
}

/// `read_points()`.
fn read_points(path: &[u8]) -> Vec<Point> {
    let inp = util::open_file(None, path, None, b'R', 0).expect("a fatal error if the file can't be opened");

    let mut points = Vec::new();
    while let Some(line) = inp.gets(256) {
        let r = sys::scan_double_double(&line, 0.0, 0.0);
        if r.count != 2 {
            log_fatal!("Could not read tempcomp point from ", path);
        }
        points.push(Point { temp: r.values.0, comp: r.values.1 });
    }

    inp.close();

    if points.len() < 2 {
        log_fatal!("Not enough points in ", path);
    }

    points
}

/// `TMC_Initialise()`.
pub fn initialise() {
    let (filename, mut update_interval, point_file, t0, k0, k1, k2, do_log) = conf::with(|c| {
        (
            c.tempcomp_sensor_file.clone(),
            c.tempcomp_interval,
            c.tempcomp_point_file.clone(),
            c.tempcomp_t0,
            c.tempcomp_k0,
            c.tempcomp_k1,
            c.tempcomp_k2,
            c.do_log_tempcomp != 0,
        )
    });

    if filename.is_none() {
        return;
    }

    if update_interval <= 0.0 {
        update_interval = 1.0;
    }

    let points = point_file.map(|p| read_points(&p));

    let logfileid =
        if do_log { logging::file_open(b"tempcomp", b"   Date (UTC) Time        Temp.       Comp.") } else { -1 };

    st(|s| {
        s.filename = filename;
        s.update_interval = update_interval;
        s.t0 = t0;
        s.k0 = k0;
        s.k1 = k1;
        s.k2 = k2;
        s.points = points;
        s.logfileid = logfileid;
    });

    read_timeout();
}

/// `TMC_Finalise()`.
pub fn finalise() {
    let Some(timeout_id) = st(|s| s.filename.is_some().then(|| std::mem::take(&mut s.timeout_id))) else {
        return;
    };

    st(|s| s.points = None);

    sched::remove_timeout(timeout_id);
}
