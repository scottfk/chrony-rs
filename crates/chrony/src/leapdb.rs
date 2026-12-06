//! `leapdb.c`: leap seconds from a time zone with leap seconds (`leapsectz`) or a
//! leap-seconds.list file (`leapseclist`).

use crate::ntp::NtpLeap;
use crate::util;
use crate::{conf, log, sys};
use std::cell::Cell;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    None,
    Timezone,
    List,
}

/// Offset between the leap-seconds.list epoch (1 Jan 1900) and the Unix epoch.
const LEAP_SEC_LIST_OFFSET: i64 = 2208988800;

thread_local! {
    static LEAP_SRC: Cell<Source> = const { Cell::new(Source::None) };
    /// `LDB_GetLeap()`'s statics: the last check, its leap and TAI offset.
    static LAST: Cell<(i64, NtpLeap, i32)> = const { Cell::new((0, NtpLeap::Normal, 0)) };
}

/// `get_tz_leap()`.
fn get_tz_leap(when: i64, tai_offset: &mut i32) -> NtpLeap {
    let mut tz_leap = NtpLeap::Normal;

    let Some(mut stm) = sys::gmtime(when) else {
        return tz_leap;
    };

    // Temporarily switch to the timezone containing leap seconds
    let tz_env = sys::getenv(c"TZ");
    if let Some(tz) = &tz_env
        && tz.len() >= 128
    {
        return tz_leap;
    }

    let tz = conf::with(|c| c.leapsec_tz.clone()).unwrap_or_default();
    sys::setenv(c"TZ", &tz);
    sys::tz_set();

    // Get the TAI-UTC offset, which started at the epoch at 10 seconds
    let t = sys::mktime(&mut stm);
    if t != -1 {
        *tai_offset = (t - when + 10) as i32;
    }

    // Set the time to 23:59:60 and see how it overflows in mktime()
    stm.set_hms(23, 59, 60);
    let t = sys::mktime(&mut stm);

    match &tz_env {
        Some(tz) => sys::setenv(c"TZ", tz),
        None => sys::unsetenv(c"TZ"),
    }
    sys::tz_set();

    if t == -1 {
        return tz_leap;
    }

    if stm.sec() == 60 {
        tz_leap = NtpLeap::InsertSecond;
    } else if stm.sec() == 1 {
        tz_leap = NtpLeap::DeleteSecond;
    }

    tz_leap
}

/// `get_list_leap()`.
fn get_list_leap(when: i64, tai_offset: &mut i32) -> NtpLeap {
    let mut ret_leap = NtpLeap::Normal;
    let mut ret_tai_offset = 0;
    let mut prev_lsl_tai_offset = 10;
    let (mut lsl_updated, mut lsl_expiry): (i64, i64) = (0, 0);
    let leap_sec_list = conf::with(|c| c.leapsec_list.clone()).unwrap_or_default();

    let Some(f) = util::open_file(None, &leap_sec_list, None, b'r', 0) else {
        log!(Err, "Failed to open leap seconds list ", &leap_sec_list);
        *tai_offset = ret_tai_offset;
        return ret_leap;
    };

    // Leap second happens at midnight
    let when = (when / (24 * 3600) + 1) * (24 * 3600);

    // leap-seconds.list timestamps are relative to 1 Jan 1900, 00:00:00
    let when1900 = when + LEAP_SEC_LIST_OFFSET;

    let error = || {
        f.close();
        log!(Err, "Failed to parse leap seconds list ", &leap_sec_list);
        NtpLeap::Normal
    };

    while let Some(line) = f.gets(1024) {
        // Ignore blank lines
        if line.iter().all(|&c| util::isspace(c)) {
            continue;
        }

        if line[0] == b'#' {
            // Update time line starts with #$
            if line.get(1) == Some(&b'$') {
                match sys::scan_i64(&line[2..]) {
                    Some(v) => lsl_updated = v,
                    None => return error(),
                }
            }
            // Expiration time line starts with #@
            if line.get(1) == Some(&b'@') {
                match sys::scan_i64(&line[2..]) {
                    Some(v) => lsl_expiry = v,
                    None => return error(),
                }
            }
            // Comment or a special comment we don't care about
            continue;
        }

        // Leap entry
        let Some((lsl_when, lsl_tai_offset)) = sys::scan_i64_int(&line) else {
            return error();
        };

        if when1900 == lsl_when {
            if lsl_tai_offset > prev_lsl_tai_offset {
                ret_leap = NtpLeap::InsertSecond;
            } else if lsl_tai_offset < prev_lsl_tai_offset {
                ret_leap = NtpLeap::DeleteSecond;
            }
            // When is rounded to the end of the day, so offset hasn't changed yet!
            ret_tai_offset = prev_lsl_tai_offset;
        } else if when1900 > lsl_when {
            ret_tai_offset = lsl_tai_offset;
        }

        prev_lsl_tai_offset = lsl_tai_offset;
    }

    // Make sure the file looks sensible
    if !f.eof() || lsl_updated == 0 || lsl_expiry == 0 {
        return error();
    }

    if when1900 >= lsl_expiry {
        log!(Warn, "Leap second list ", &leap_sec_list, " needs update");
    }

    f.close();
    *tai_offset = ret_tai_offset;
    ret_leap
}

/// `check_leap_source()`: good data for Jun 30 2012 and Dec 31 2012.
fn check_leap_source(src: fn(i64, &mut i32) -> NtpLeap) -> bool {
    let mut tai_offset = 0;
    src(1341014400, &mut tai_offset) == NtpLeap::InsertSecond
        && tai_offset == 34
        && src(1356912000, &mut tai_offset) == NtpLeap::Normal
        && tai_offset == 35
}

/// `LDB_Initialise()`.
pub fn initialise() {
    let mut leap_tzname = conf::with(|c| c.leapsec_tz.clone());
    if let Some(tz) = &leap_tzname
        && !check_leap_source(get_tz_leap)
    {
        log!(Warn, "Timezone ", tz, " failed leap second check, ignoring");
        leap_tzname = None;
    }

    let mut leap_sec_list = conf::with(|c| c.leapsec_list.clone());
    if let Some(list) = &leap_sec_list
        && !check_leap_source(get_list_leap)
    {
        log!(Warn, "Leap second list ", list, " failed check, ignoring");
        leap_sec_list = None;
    }

    if let Some(list) = &leap_sec_list {
        log!(Info, "Using leap second list ", list);
        LEAP_SRC.set(Source::List);
    } else if let Some(tz) = &leap_tzname {
        log!(Info, "Using ", tz, " timezone to obtain leap second data");
        LEAP_SRC.set(Source::Timezone);
    }
}

/// `LDB_GetLeap()`: the leap second and TAI offset for the day.
pub fn get_leap(when: i64) -> (NtpLeap, i32) {
    // Do this check at most twice a day
    let when = when / (12 * 3600) * (12 * 3600);
    let (last, leap, tai) = LAST.get();
    if last == when {
        return (leap, tai);
    }

    let mut ldb_tai_offset = 0;
    let ldb_leap = match LEAP_SRC.get() {
        Source::None => NtpLeap::Normal,
        Source::Timezone => get_tz_leap(when, &mut ldb_tai_offset),
        Source::List => get_list_leap(when, &mut ldb_tai_offset),
    };
    LAST.set((when, ldb_leap, ldb_tai_offset));
    (ldb_leap, ldb_tai_offset)
}

/// `LDB_Finalise()`.
pub fn finalise() {}
