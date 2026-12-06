//! `sched.c`: the main loop. It waits in `select()` for the registered descriptors and
//! the earliest timeout, then dispatches handlers.
//!
//! C passes a `void *` argument with each handler; here handlers are closures.

use crate::local::{self, ChangeType, HandlerId};
use crate::util::{self, Timespec, Timeval};
use crate::{log, log_fatal, sys};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};

/// `SCH_TimeoutID`; 0 is no timeout.
pub type TimeoutId = u32;

/// `SCH_TimeoutClass`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutClass {
    Reserved = 0,
    NtpClient,
    NtpPeer,
    NtpBroadcast,
    PhcPoll,
}

const NUMBER_OF_CLASSES: usize = 5;

pub const FILE_INPUT: i32 = 1;
pub const FILE_OUTPUT: i32 = 2;
pub const FILE_EXCEPTION: i32 = 4;

/// `SCH_FileHandler`: called with the descriptor and the event.
pub type FileHandler = Rc<dyn Fn(i32, i32)>;

/// `SCH_TimeoutHandler`.
pub type TimeoutHandler = Box<dyn FnOnce()>;

#[derive(Default)]
struct FileHandlerEntry {
    handler: Option<FileHandler>,
    events: i32,
}

struct TimerQueueEntry {
    ts: Timespec,
    id: TimeoutId,
    class: TimeoutClass,
    handler: TimeoutHandler,
}

struct State {
    initialised: bool,
    one_highest_fd: i32,
    file_handlers: Vec<FileHandlerEntry>,
    last_select_ts: Timespec,
    last_select_ts_raw: Timespec,
    last_select_ts_err: f64,
    last_select_ts_mono: f64,
    last_select_ts_mono_ns: u32,
    /// Sorted by expiry, earliest first.
    timer_queue: Vec<TimerQueueEntry>,
    next_tqe_id: TimeoutId,
    last_class_dispatch: [Timespec; NUMBER_OF_CLASSES],
    slew_handler: Option<HandlerId>,
}

thread_local! {
    static STATE: RefCell<State> = const {
        RefCell::new(State {
            initialised: false,
            one_highest_fd: 0,
            file_handlers: Vec::new(),
            last_select_ts: Timespec { tv_sec: 0, tv_nsec: 0 },
            last_select_ts_raw: Timespec { tv_sec: 0, tv_nsec: 0 },
            last_select_ts_err: 0.0,
            last_select_ts_mono: 0.0,
            last_select_ts_mono_ns: 0,
            timer_queue: Vec::new(),
            next_tqe_id: 0,
            last_class_dispatch: [Timespec { tv_sec: 0, tv_nsec: 0 }; NUMBER_OF_CLASSES],
            slew_handler: None,
        })
    };
}

/// Terminates the main loop; set from signal handlers too.
static NEED_TO_EXIT: AtomicBool = AtomicBool::new(false);

const TS_MONO_PRECISION_NS: u32 = 10000000;

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// `SCH_Initialise()`.
pub fn initialise() {
    st(|s| {
        s.file_handlers.clear();
        s.timer_queue.clear();
        s.next_tqe_id = 0;
    });
    NEED_TO_EXIT.store(false, Ordering::SeqCst);

    let id = local::add_parameter_change_handler(Rc::new(handle_slew));
    let raw = local::read_raw_time();
    st(|s| {
        s.slew_handler = Some(id);
        s.last_select_ts_raw = raw;
        s.last_select_ts = raw;
        s.last_select_ts_mono = 0.0;
        s.last_select_ts_mono_ns = 0;
        s.initialised = true;
    });
}

/// `SCH_Finalise()`.
pub fn finalise() {
    let id = st(|s| {
        s.file_handlers.clear();
        s.timer_queue.clear();
        s.initialised = false;
        s.slew_handler.take()
    });
    if let Some(id) = id {
        local::remove_parameter_change_handler(id);
    }
}

/// `SCH_AddFileHandler()`.
pub fn add_file_handler(fd: i32, events: i32, handler: FileHandler) {
    st(|s| {
        assert!(s.initialised);
        assert!(events != 0);
        assert!(fd >= 0);
        if fd >= sys::FD_SETSIZE {
            log_fatal!("Too many file descriptors");
        }
        while s.file_handlers.len() <= fd as usize {
            s.file_handlers.push(FileHandlerEntry::default());
        }
        let e = &mut s.file_handlers[fd as usize];
        // Registering a descriptor twice suggests a bug elsewhere
        assert!(e.handler.is_none());
        e.handler = Some(handler);
        e.events = events;
        if s.one_highest_fd < fd + 1 {
            s.one_highest_fd = fd + 1;
        }
    });
}

/// `SCH_RemoveFileHandler()`.
pub fn remove_file_handler(fd: i32) {
    st(|s| {
        assert!(s.initialised);
        let e = &mut s.file_handlers[fd as usize];
        assert!(e.handler.is_some());
        e.handler = None;
        e.events = 0;

        // Find new highest file descriptor
        while s.one_highest_fd > 0 {
            if s.file_handlers[s.one_highest_fd as usize - 1].handler.is_some() {
                break;
            }
            s.one_highest_fd -= 1;
        }
    });
}

/// `SCH_SetFileHandlerEvent()`.
pub fn set_file_handler_event(fd: i32, event: i32, enable: bool) {
    st(|s| {
        let e = &mut s.file_handlers[fd as usize];
        if enable {
            e.events |= event;
        } else {
            e.events &= !event;
        }
    });
}

/// `SCH_GetLastEventTime()`: the cooked time, its error, and the raw time.
pub fn get_last_event_time() -> (Timespec, f64, Timespec) {
    st(|s| (s.last_select_ts, s.last_select_ts_err, s.last_select_ts_raw))
}

/// `SCH_GetLastEventMonoTime()`.
pub fn get_last_event_mono_time() -> f64 {
    st(|s| s.last_select_ts_mono)
}

/// `get_new_tqe_id()`: the next ID that isn't 0 or in use.
fn get_new_tqe_id(s: &mut State) -> TimeoutId {
    loop {
        s.next_tqe_id = s.next_tqe_id.wrapping_add(1);
        if s.next_tqe_id == 0 {
            continue;
        }
        if s.timer_queue.iter().any(|e| e.id == s.next_tqe_id) {
            continue;
        }
        return s.next_tqe_id;
    }
}

/// `SCH_AddTimeout()`: a timeout at a raw time.
pub fn add_timeout(ts: &Timespec, handler: TimeoutHandler) -> TimeoutId {
    st(|s| {
        assert!(s.initialised);
        let id = get_new_tqe_id(s);
        // Insert before the first entry expiring later
        let i =
            s.timer_queue.iter().position(|e| util::compare_timespecs(ts, &e.ts) == -1).unwrap_or(s.timer_queue.len());
        s.timer_queue.insert(i, TimerQueueEntry { ts: *ts, id, class: TimeoutClass::Reserved, handler });
        id
    })
}

/// `SCH_AddTimeoutByDelay()`: a timeout `delay` seconds from the current raw time.
pub fn add_timeout_by_delay(delay: f64, handler: TimeoutHandler) -> TimeoutId {
    assert!(st(|s| s.initialised));
    assert!(delay >= 0.0);

    let now = local::read_raw_time();
    let then = util::add_double_to_timespec(&now, delay);
    if util::compare_timespecs(&now, &then) > 0 {
        log_fatal!("Timeout overflow");
    }

    add_timeout(&then, handler)
}

/// `SCH_AddTimeoutInClass()`: a timeout at least `separation` away from the others of
/// its class, with randomness added to the delay and separation.
pub fn add_timeout_in_class(
    mut min_delay: f64,
    mut separation: f64,
    randomness: f64,
    class: TimeoutClass,
    handler: TimeoutHandler,
) -> TimeoutId {
    assert!(st(|s| s.initialised));
    assert!(min_delay >= 0.0);

    if randomness > 0.0 {
        let mut b = [0u8; 4];
        util::get_random_bytes(&mut b);
        let rnd = u32::from_ne_bytes(b);
        let r = rnd as f64 * (randomness / u32::MAX as f64) + 1.0;
        min_delay *= r;
        separation *= r;
    }

    let now = local::read_raw_time();

    st(|s| {
        let mut new_min_delay = min_delay;

        // Check the separation from the last dispatched timeout
        let diff = util::diff_timespecs_to_double(&now, &s.last_class_dispatch[class as usize]);
        if diff < separation && diff >= 0.0 && diff + new_min_delay < separation {
            new_min_delay = separation - diff;
        }

        // Keep at least the separation away from entries in the same class
        for e in s.timer_queue.iter() {
            if e.class == class {
                let diff = util::diff_timespecs_to_double(&e.ts, &now);
                if new_min_delay > diff {
                    if new_min_delay - diff < separation {
                        new_min_delay = diff + separation;
                    }
                } else if diff - new_min_delay < separation {
                    new_min_delay = diff + separation;
                }
            }
        }

        let i = s
            .timer_queue
            .iter()
            .position(|e| util::diff_timespecs_to_double(&e.ts, &now) > new_min_delay)
            .unwrap_or(s.timer_queue.len());

        let id = get_new_tqe_id(s);
        let ts = util::add_double_to_timespec(&now, new_min_delay);
        s.timer_queue.insert(i, TimerQueueEntry { ts, id, class, handler });
        id
    })
}

/// `SCH_RemoveTimeout()`; 0 is ignored.
pub fn remove_timeout(id: TimeoutId) {
    // The handler is dropped outside the borrow: dropping a closure may drop state
    // whose destructor calls back here
    let _entry = st(|s| {
        assert!(s.initialised);
        if id == 0 {
            return None;
        }
        let i = s.timer_queue.iter().position(|e| e.id == id).expect("valid timeout ID");
        Some(s.timer_queue.remove(i))
    });
}

/// `dispatch_timeouts()`: dispatch the timeouts that have expired, reading the raw
/// time into `now` before each.
fn dispatch_timeouts(now: &mut Timespec) {
    let n_entries_on_start = st(|s| s.timer_queue.len());
    let mut n_done: usize = 0;

    loop {
        *now = local::read_raw_time();

        let entry = st(|s| {
            if !s.timer_queue.is_empty() && util::compare_timespecs(now, &s.timer_queue[0].ts) >= 0 {
                let e = s.timer_queue.remove(0);
                s.last_class_dispatch[e.class as usize] = *now;
                Some(e)
            } else {
                None
            }
        });
        let Some(entry) = entry else {
            break;
        };

        (entry.handler)();

        n_done += 1;

        // A flood of timeouts with zero or negative delays is a bug: stop it before
        // it floods the network with NTP requests
        let (n_entries, last_raw) = st(|s| (s.timer_queue.len(), s.last_select_ts_raw));
        if n_done > 20
            && n_done > 4 * n_entries.max(n_entries_on_start)
            && util::diff_timespecs_to_double(now, &last_raw).abs() / (n_done as f64) < 0.01
        {
            log_fatal!("Possible infinite loop in scheduling");
        }

        if NEED_TO_EXIT.load(Ordering::SeqCst) {
            break;
        }
    }
}

/// `dispatch_filehandlers()`: `nfd` is the number of bits set in all the sets.
fn dispatch_filehandlers(
    mut nfd: i32,
    mut rd: Option<&mut sys::FdSet>,
    wr: Option<&sys::FdSet>,
    ex: Option<&sys::FdSet>,
) {
    let handler = |fd: i32| st(|s| s.file_handlers.get(fd as usize).and_then(|e| e.handler.clone()));
    let mut fd = 0;
    while nfd != 0 && fd < st(|s| s.one_highest_fd) {
        if ex.is_some_and(|ex| ex.is_set(fd)) {
            if let Some(h) = handler(fd) {
                h(fd, FILE_EXCEPTION);
            }
            nfd -= 1;

            // Don't try to read from it now
            if let Some(rd) = rd.as_deref_mut()
                && rd.is_set(fd)
            {
                rd.clear(fd);
                nfd -= 1;
            }
        }

        if rd.as_deref().is_some_and(|rd| rd.is_set(fd)) {
            if let Some(h) = handler(fd) {
                h(fd, FILE_INPUT);
            }
            nfd -= 1;
        }

        if wr.is_some_and(|wr| wr.is_set(fd)) {
            if let Some(h) = handler(fd) {
                h(fd, FILE_OUTPUT);
            }
            nfd -= 1;
        }
        fd += 1;
    }
}

/// `handle_slew()`.
fn handle_slew(_raw: &Timespec, cooked: &Timespec, dfreq: f64, doffset: f64, change_type: ChangeType) {
    if change_type != ChangeType::Adjust {
        // This handler must run first, so it doesn't shift timers added by others
        let id = st(|s| s.slew_handler).expect("registered");
        assert!(local::is_first_parameter_change_handler(id));

        // On a step, shift all raw timestamps by the offset
        st(|s| {
            for e in s.timer_queue.iter_mut() {
                e.ts = util::add_double_to_timespec(&e.ts, -doffset);
            }
            for t in s.last_class_dispatch.iter_mut() {
                *t = util::add_double_to_timespec(t, -doffset);
            }
            s.last_select_ts_raw = util::add_double_to_timespec(&s.last_select_ts_raw, -doffset);
        });
    }

    st(|s| s.last_select_ts = util::adjust_timespec(&s.last_select_ts, cooked, dfreq, doffset).0);
}

/// `fill_fd_sets()`: the sets with any descriptor in them.
fn fill_fd_sets() -> (Option<sys::FdSet>, Option<sys::FdSet>, Option<sys::FdSet>) {
    st(|s| {
        let (mut rd, mut wr, mut ex) = (None, None, None);
        for (i, e) in s.file_handlers.iter().enumerate() {
            let events = e.events;
            if events == 0 {
                continue;
            }
            if events & FILE_INPUT != 0 {
                rd.get_or_insert_with(sys::FdSet::new).set(i as i32);
            }
            if events & FILE_OUTPUT != 0 {
                wr.get_or_insert_with(sys::FdSet::new).set(i as i32);
            }
            if events & FILE_EXCEPTION != 0 {
                ex.get_or_insert_with(sys::FdSet::new).set(i as i32);
            }
        }
        (rd, wr, ex)
    })
}

const JUMP_DETECT_THRESHOLD: i64 = 10;

/// `check_current_time()`: false if the time jumped (the jump is then handled as an
/// external step).
fn check_current_time(
    prev_raw: &Timespec,
    raw: &Timespec,
    timeout: bool,
    orig_select_tv: &Timeval,
    rem_select_tv: Option<&Timeval>,
) -> bool {
    let orig_select_ts = util::timeval_to_timespec(orig_select_tv);
    let elapsed_min;
    let elapsed_max;

    // Estimate the time spent in select(); Linux leaves the remaining time in the
    // timeout
    if timeout {
        elapsed_min = orig_select_ts;
        elapsed_max = orig_select_ts;
    } else if let Some(rem) = rem_select_tv.filter(|rem| {
        rem.tv_sec >= 0
            && rem.tv_sec <= orig_select_tv.tv_sec
            && (rem.tv_sec != orig_select_tv.tv_sec || rem.tv_usec != orig_select_tv.tv_usec)
    }) {
        let rem_select_ts = util::timeval_to_timespec(rem);
        elapsed_min = util::diff_timespecs(&orig_select_ts, &rem_select_ts);
        elapsed_max = elapsed_min;
    } else {
        elapsed_max = if rem_select_tv.is_some() { orig_select_ts } else { util::diff_timespecs(raw, prev_raw) };
        elapsed_min = Timespec::default();
    }

    let last_select_ts_raw = st(|s| s.last_select_ts_raw);
    if last_select_ts_raw.tv_sec + elapsed_min.tv_sec > raw.tv_sec + JUMP_DETECT_THRESHOLD {
        log!(Warn, "Backward time jump detected!");
    } else if prev_raw.tv_sec + elapsed_max.tv_sec + JUMP_DETECT_THRESHOLD < raw.tv_sec {
        log!(Warn, "Forward time jump detected!");
    } else {
        return true;
    }

    let mut step = util::diff_timespecs_to_double(&last_select_ts_raw, raw);
    let elapsed = util::timespec_to_double(&elapsed_min);
    step += elapsed;

    // Cooked time may no longer be valid after dispatching the handlers
    local::notify_external_time_step(raw, raw, step, step.abs());

    false
}

/// `update_monotonic_time()`.
fn update_monotonic_time(now: &Timespec, before: &Timespec) {
    // Avoid frequent floating-point operations and handle small increments to a
    // large value
    let diff = util::diff_timespecs(now, before);
    st(|s| {
        if diff.tv_sec == 0 {
            s.last_select_ts_mono_ns = s.last_select_ts_mono_ns.wrapping_add(diff.tv_nsec as u32);
        } else {
            s.last_select_ts_mono += (util::timespec_to_double(&diff) + s.last_select_ts_mono_ns as f64 / 1.0e9).abs();
            s.last_select_ts_mono_ns = 0;
        }

        if s.last_select_ts_mono_ns > TS_MONO_PRECISION_NS {
            s.last_select_ts_mono += s.last_select_ts_mono_ns as f64 / 1.0e9;
            s.last_select_ts_mono_ns = 0;
        }
    });
}

/// `SCH_MainLoop()`.
pub fn main_loop() {
    assert!(st(|s| s.initialised));

    let mut now = Timespec::default();

    while !NEED_TO_EXIT.load(Ordering::SeqCst) {
        // Dispatch timeouts and fill now with current raw time
        dispatch_timeouts(&mut now);
        let saved_now = now;

        // The timeout handlers may request quit
        if NEED_TO_EXIT.load(Ordering::SeqCst) {
            break;
        }

        // Check whether there is a timeout and set it up
        let first = st(|s| s.timer_queue.first().map(|e| e.ts));
        let (mut tv, saved_tv) = match first {
            Some(first) => {
                let ts = util::diff_timespecs(&first, &now);
                assert!(ts.tv_sec > 0 || ts.tv_nsec > 0);
                let tv = util::timespec_to_timeval(&ts);
                (Some((tv.tv_sec, tv.tv_usec)), tv)
            }
            None => (None, Timeval::default()),
        };

        let (mut rd, mut wr, mut ex) = fill_fd_sets();

        // Without descriptors to wait on and a timeout, there's nothing to do
        if tv.is_none() && rd.is_none() && wr.is_none() {
            log_fatal!("Nothing to do");
        }

        let nfds = st(|s| s.one_highest_fd);
        let (status, errsv) = sys::select(nfds, rd.as_mut(), wr.as_mut(), ex.as_mut(), tv.as_mut());

        now = local::read_raw_time();
        let (mut cooked, mut err) = local::cook_time(&now, true);

        let last_raw = st(|s| s.last_select_ts_raw);
        update_monotonic_time(&now, &last_raw);

        // Check if the time didn't jump unexpectedly
        let rem = tv.map(|(tv_sec, tv_usec)| Timeval { tv_sec, tv_usec });
        if !check_current_time(&saved_now, &now, status == 0, &saved_tv, rem.as_ref()) {
            // Cook the time again after handling the step
            (cooked, err) = local::cook_time(&now, true);
        }

        st(|s| {
            s.last_select_ts_raw = now;
            s.last_select_ts = cooked;
            s.last_select_ts_err = err;
        });

        if status < 0 {
            if !NEED_TO_EXIT.load(Ordering::SeqCst) && errsv != libc::EINTR {
                log_fatal!("select() failed : ", sys::strerror(errsv));
            }
        } else if status > 0 {
            // A descriptor is ready for input or output
            dispatch_filehandlers(status, rd.as_mut(), wr.as_ref(), ex.as_ref());
        } else {
            // The timeout elapsed; the timeouts are dispatched at the top of the loop
            assert!(tv.is_some());
        }
    }
}

/// `SCH_QuitProgram()`: safe to call from a signal handler.
pub fn quit_program() {
    NEED_TO_EXIT.store(true, Ordering::SeqCst);
}
