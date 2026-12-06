//! `clientlog.c`: the log of clients: per-address records of hits, drops and
//! request rates in a hash table, token-bucket rate limiting of responses (with
//! random leaks and KoD), and the RX->TX timestamp map of clients using the
//! interleaved mode. The integer arithmetic is C's (wrapping unsigned, int8
//! rates).

use crate::addressing::{IPADDR_INET4, IPADDR_INET6, IPADDR_UNSPEC, IpAddr};
use crate::local::{self, ChangeType, HandlerId};
use crate::ntp::TimestampSource;
use crate::util::{self, NtpInt64, Timespec};
use crate::{conf, debug_log, log_fatal};
use std::cell::RefCell;
use std::rc::Rc;

/// `CLG_Service`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    Ntp = 0,
    NtsKe = 1,
    Cmdmon = 2,
}

/// `CLG_Limit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    Pass,
    Drop,
    Kod,
}

const MAX_SERVICES: usize = 3;

#[derive(Debug, Clone, Copy)]
struct Record {
    ip_addr: IpAddr,
    last_hit: [u32; MAX_SERVICES],
    hits: [u32; MAX_SERVICES],
    drops: [u16; MAX_SERVICES],
    tokens: [u16; MAX_SERVICES],
    rate: [i8; MAX_SERVICES],
    ntp_timeout_rate: i8,
    drop_flags: u8,
}

/// `sizeof (Record)` and `sizeof (NtpTimestamps)` in C, for the memory limit.
const RECORD_SIZE: u64 = 64;
const NTP_TIMESTAMPS_SIZE: u64 = 16;

const SLOT_BITS: u32 = 3;

/// Number of records in one slot of the hash table.
const SLOT_SIZE: u32 = 1 << SLOT_BITS;

/// Minimum and maximum number of slots (a hard limit).
const MIN_SLOTS: u32 = 1;
const MAX_SLOTS: u32 = 1 << (24 - SLOT_BITS);

/// Times of last hits are saved as 32-bit fixed point values.
const TS_FRAC: i32 = 4;
const INVALID_TS: u32 = 0;

/// Request rates are saved in the record as 8-bit scaled log2 values.
const RATE_SCALE: i32 = 4;
const MIN_RATE: i32 = -14 * RATE_SCALE;
const INVALID_RATE: i8 = -128;

/// Limits of the configured minimum interval between responses (log2) and burst.
const MIN_LIMIT_INTERVAL: i32 = -15 - TS_FRAC;
const MAX_LIMIT_INTERVAL: i32 = 12;
const MIN_LIMIT_BURST: i32 = 1;
const MAX_LIMIT_BURST: i32 = 255;

/// Rates at which responses are randomly allowed (log2) when the buckets don't
/// have enough tokens, so spoofed requests can't block responses to an address.
const MIN_LEAK_RATE: i32 = 1;
const MAX_LEAK_RATE: i32 = 4;

/// Rates at which responses asking clients to reduce their rate (KoD RATE) are
/// randomly allowed (log2, 0 disabled).
const MIN_KOD_RATE: i32 = 0;
const MAX_KOD_RATE: i32 = 4;

/// RX and TX timestamp saved for clients using the interleaved mode.
#[derive(Debug, Clone, Copy, Default)]
struct NtpTimestamps {
    rx_ts: u64,
    flags: u8,
    tx_ts_source: u8,
    slew_epoch: u16,
    tx_ts_offset: i32,
}

const NTPTS_DISABLED: u8 = 1;
const NTPTS_VALID_TX: u8 = 2;

/// RX->TX map using a circular buffer with ordered timestamps.
#[derive(Debug)]
struct NtpTimestampMap {
    timestamps: Option<Vec<NtpTimestamps>>,
    first: u32,
    size: u32,
    max_size: u32,
    cached_index: u32,
    cached_rx_ts: u64,
    slew_epoch: u16,
    slew_offset: f64,
}

/// Maximum interval of NTP timestamps in future after a backward step (1 s).
const NTPTS_FUTURE_LIMIT: u64 = 1 << 32;

/// Maximum number of timestamps moved in the array to insert a new timestamp.
const NTPTS_INSERT_LIMIT: u32 = 64;

/// Maximum expected value of the timestamp source.
const MAX_NTP_TS: usize = TimestampSource::Hardware as usize;

const NSEC_PER_SEC: u32 = 1_000_000_000;

struct State {
    records: Vec<Record>,
    slots: u32,
    max_slots: u32,
    ts_offset: u32,
    max_tokens: [u16; MAX_SERVICES],
    tokens_per_hit: [u16; MAX_SERVICES],
    /// Reduction of token rates to avoid overflow of 16-bit counters; negative
    /// for coarse limiting with intervals shorter than -TS_FRAC.
    token_shift: [i32; MAX_SERVICES],
    leak_rate: [i32; MAX_SERVICES],
    kod_rate: [i32; MAX_SERVICES],
    limit_interval: [i32; MAX_SERVICES],
    active: bool,
    ntp_ts_map: NtpTimestampMap,
    total_hits: [u64; MAX_SERVICES],
    total_drops: [u64; MAX_SERVICES],
    total_ntp_auth_hits: u64,
    total_ntp_interleaved_hits: u64,
    total_record_drops: u64,
    total_ntp_rx_timestamps: [u64; MAX_NTP_TS + 1],
    total_ntp_tx_timestamps: [u64; MAX_NTP_TS + 1],
    /// limit_response_random()'s statics.
    rnd: u32,
    bits_left: i32,
    handler: Option<HandlerId>,
}

thread_local! {
    static STATE: RefCell<State> = const {
        RefCell::new(State {
            records: Vec::new(),
            slots: 0,
            max_slots: 0,
            ts_offset: 0,
            max_tokens: [0; MAX_SERVICES],
            tokens_per_hit: [0; MAX_SERVICES],
            token_shift: [0; MAX_SERVICES],
            leak_rate: [0; MAX_SERVICES],
            kod_rate: [0; MAX_SERVICES],
            limit_interval: [0; MAX_SERVICES],
            active: false,
            ntp_ts_map: NtpTimestampMap {
                timestamps: None,
                first: 0,
                size: 0,
                max_size: 0,
                cached_index: 0,
                cached_rx_ts: 0,
                slew_epoch: 0,
                slew_offset: 0.0,
            },
            total_hits: [0; MAX_SERVICES],
            total_drops: [0; MAX_SERVICES],
            total_ntp_auth_hits: 0,
            total_ntp_interleaved_hits: 0,
            total_record_drops: 0,
            total_ntp_rx_timestamps: [0; MAX_NTP_TS + 1],
            total_ntp_tx_timestamps: [0; MAX_NTP_TS + 1],
            rnd: 0,
            bits_left: 0,
            handler: None,
        })
    };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

fn empty_record() -> Record {
    Record {
        ip_addr: IpAddr::unspec(),
        last_hit: [0; MAX_SERVICES],
        hits: [0; MAX_SERVICES],
        drops: [0; MAX_SERVICES],
        tokens: [0; MAX_SERVICES],
        rate: [0; MAX_SERVICES],
        ntp_timeout_rate: 0,
        drop_flags: 0,
    }
}

/// `compare_ts()`.
fn compare_ts(x: u32, y: u32) -> i32 {
    if x == y {
        return 0;
    }
    if y == INVALID_TS {
        return 1;
    }
    if (x.wrapping_sub(y) as i32) > 0 { 1 } else { -1 }
}

/// `compare_total_hits()`.
fn compare_total_hits(x: &Record, y: &Record) -> i32 {
    let mut x_hits = 0u32;
    let mut y_hits = 0u32;
    for i in 0..MAX_SERVICES {
        x_hits = x_hits.wrapping_add(x.hits[i]);
        y_hits = y_hits.wrapping_add(y.hits[i]);
    }
    if x_hits > y_hits { 1 } else { -1 }
}

/// `is_ip_equal()`.
fn is_ip_equal(a: &IpAddr, b: &IpAddr) -> bool {
    if a.family != b.family {
        return false;
    }
    match a.family {
        IPADDR_INET4 => a.in4() == b.in4(),
        IPADDR_INET6 => a.addr == b.addr,
        _ => false,
    }
}

/// `get_record()`: the index of the record of the address, a new or replaced one
/// if missing.
fn get_record(s: &mut State, ip: &IpAddr) -> Option<usize> {
    if !s.active || (ip.family != IPADDR_INET4 && ip.family != IPADDR_INET6) {
        return None;
    }

    let index;
    loop {
        // Get index of the first record in the slot
        let first = (util::ip_to_hash(ip) % s.slots * SLOT_SIZE) as usize;
        let mut oldest_record: Option<usize> = None;
        let mut oldest_hit = 0u32;
        let mut record = first;
        for i in 0..SLOT_SIZE as usize {
            record = first + i;
            let r = &s.records[record];

            if is_ip_equal(ip, &r.ip_addr) {
                return Some(record);
            }

            if r.ip_addr.family == IPADDR_UNSPEC {
                break;
            }

            let mut last_hit = r.last_hit[0];
            for &hit in &r.last_hit[1..] {
                if compare_ts(last_hit, hit) < 0 {
                    last_hit = hit;
                }
            }

            if oldest_record.is_none()
                || compare_ts(oldest_hit, last_hit) > 0
                || (oldest_hit == last_hit && compare_total_hits(&s.records[oldest_record.expect("set")], r) > 0)
            {
                oldest_record = Some(record);
                oldest_hit = last_hit;
            }
        }

        // If the slot still has an empty record, use it
        if s.records[record].ip_addr.family == IPADDR_UNSPEC {
            index = record;
            break;
        }

        // Resize the table if possible and try again as the new slot may have
        // some empty records
        if expand_hashtable(s) {
            continue;
        }

        // There is no other option, replace the oldest record
        index = oldest_record.expect("a full slot");
        s.total_record_drops += 1;
        break;
    }

    let max_tokens = s.max_tokens;
    let r = &mut s.records[index];
    r.ip_addr = *ip;
    r.last_hit = [INVALID_TS; MAX_SERVICES];
    r.hits = [0; MAX_SERVICES];
    r.drops = [0; MAX_SERVICES];
    r.tokens = max_tokens;
    r.rate = [INVALID_RATE; MAX_SERVICES];
    r.ntp_timeout_rate = INVALID_RATE;
    r.drop_flags = 0;

    Some(index)
}

/// `expand_hashtable()`.
fn expand_hashtable(s: &mut State) -> bool {
    if 2 * s.slots > s.max_slots {
        return false;
    }

    let old_records = std::mem::take(&mut s.records);
    let had_records = s.slots != 0;

    s.slots = MIN_SLOTS.max(2 * s.slots);
    assert!(s.slots <= s.max_slots);

    // Mark all new records as empty
    s.records = vec![empty_record(); (s.slots * SLOT_SIZE) as usize];

    if !had_records {
        return true;
    }

    // Copy old records to the new hash table
    for old_record in old_records.iter() {
        if old_record.ip_addr.family == IPADDR_UNSPEC {
            continue;
        }
        let new_record = get_record(s, &old_record.ip_addr).expect("a record");
        s.records[new_record] = *old_record;
    }

    true
}

/// `set_bucket_params()`: the maximum tokens, tokens per hit and token shift.
fn set_bucket_params(interval: i32, burst: i32) -> (u16, u16, i32) {
    let interval = interval.clamp(MIN_LIMIT_INTERVAL, MAX_LIMIT_INTERVAL);
    let mut burst = burst.clamp(MIN_LIMIT_BURST, MAX_LIMIT_BURST);
    let mut tshift;

    if interval >= -TS_FRAC {
        // Find the smallest shift with which the maximum number fits in 16 bits
        tshift = 0;
        while tshift < interval + TS_FRAC {
            if ((burst << (TS_FRAC + interval - tshift)) as u32) < 1u32 << 16 {
                break;
            }
            tshift += 1;
        }
    } else {
        // Coarse rate limiting
        tshift = interval + TS_FRAC;
        burst = (1u32 << -tshift).max(burst as u32) as i32;
    }

    let tphit = (1u32 << (TS_FRAC + interval - tshift)) as u16;
    let mtokens = (tphit as i32 * burst) as u16;

    debug_log!("Tokens max ", mtokens as i32, " packet ", tphit as i32, " shift ", tshift);

    (mtokens, tphit, tshift)
}

/// `CLG_Initialise()`.
pub fn initialise() {
    let c = conf::with(|c| {
        (
            [
                (c.ntp_ratelimit_enabled, c.ntp_ratelimit_interval, c.ntp_ratelimit_burst, c.ntp_ratelimit_leak),
                (c.nts_ratelimit_enabled, c.nts_ratelimit_interval, c.nts_ratelimit_burst, c.nts_ratelimit_leak),
                (c.cmd_ratelimit_enabled, c.cmd_ratelimit_interval, c.cmd_ratelimit_burst, c.cmd_ratelimit_leak),
            ],
            c.ntp_ratelimit_kod,
            c.no_client_log != 0,
            c.client_log_limit,
        )
    });
    let (limits, ntp_kod, no_client_log, client_log_limit) = c;

    st(|s| {
        // QUIRK: krate is set only by the NTP service's getter, so the NTS-KE and
        // command services get the NTP kod value too (see QUIRKS.md)
        let krate = ntp_kod;
        for (i, &(enabled, interval, burst, lrate)) in limits.iter().enumerate() {
            s.max_tokens[i] = 0;
            s.tokens_per_hit[i] = 0;
            s.token_shift[i] = 0;
            s.leak_rate[i] = 0;
            s.kod_rate[i] = 0;
            s.limit_interval[i] = MIN_LIMIT_INTERVAL;

            if enabled == 0 {
                continue;
            }

            let (mtokens, tphit, tshift) = set_bucket_params(interval, burst);
            s.max_tokens[i] = mtokens;
            s.tokens_per_hit[i] = tphit;
            s.token_shift[i] = tshift;
            s.leak_rate[i] = lrate.clamp(MIN_LEAK_RATE, MAX_LEAK_RATE);
            s.kod_rate[i] = krate.clamp(MIN_KOD_RATE, MAX_KOD_RATE);
            s.limit_interval[i] = interval.clamp(MIN_LIMIT_INTERVAL, MAX_LIMIT_INTERVAL);
        }

        s.active = !no_client_log;
    });

    if !st(|s| s.active) {
        if st(|s| s.leak_rate.iter().any(|&r| r != 0)) {
            log_fatal!("Rate limiting cannot be enabled with noclientlog");
        }
        return;
    }

    // Calculate the maximum number of slots that can be allocated in the
    // configured memory limit. Take into account expanding of the hash table
    // where two copies exist at the same time.
    let max_slots = client_log_limit / ((RECORD_SIZE + NTP_TIMESTAMPS_SIZE) * SLOT_SIZE as u64 * 3 / 2);
    let max_slots = (max_slots.clamp(MIN_SLOTS as u64, MAX_SLOTS as u64)) as u32;
    let mut slots2 = 0;
    while 1u32 << (slots2 + 1) <= max_slots {
        slots2 += 1;
    }

    debug_log!("Max records ", 1u32 << (slots2 + SLOT_BITS));

    st(|s| {
        s.max_slots = max_slots;
        s.slots = 0;
        s.records = Vec::new();
        expand_hashtable(s);
    });

    let mut b = [0u8; 4];
    util::get_random_bytes(&mut b);
    let ts_offset = u32::from_ne_bytes(b) % (NSEC_PER_SEC / (1 << TS_FRAC));

    st(|s| {
        s.ts_offset = ts_offset;
        s.ntp_ts_map = NtpTimestampMap {
            timestamps: None,
            first: 0,
            size: 0,
            max_size: 1 << (slots2 + SLOT_BITS),
            cached_index: 0,
            cached_rx_ts: 0,
            slew_epoch: 0,
            slew_offset: 0.0,
        };
    });

    let id = local::add_parameter_change_handler(Rc::new(handle_slew));
    st(|s| s.handler = Some(id));
}

/// `CLG_Finalise()`.
pub fn finalise() {
    if !st(|s| s.active) {
        return;
    }

    let handler = st(|s| {
        s.records = Vec::new();
        s.ntp_ts_map.timestamps = None;
        s.handler.take()
    });
    if let Some(id) = handler {
        local::remove_parameter_change_handler(id);
    }
}

/// `get_ts_from_timespec()`.
fn get_ts_from_timespec(s: &State, ts: &Timespec) -> u32 {
    let mut sec = ts.tv_sec as u32;
    let mut nsec = (ts.tv_nsec as u32).wrapping_add(s.ts_offset);

    if nsec >= NSEC_PER_SEC {
        nsec -= NSEC_PER_SEC;
        sec = sec.wrapping_add(1);
    }

    // This is fast and accurate enough
    (sec << TS_FRAC) | (140740u32.wrapping_mul(nsec >> 15) >> (32 - TS_FRAC))
}

/// `update_record()`.
fn update_record(s: &mut State, service: usize, index: usize, now: &Timespec) {
    let now_ts = get_ts_from_timespec(s, now);
    let (tshift, mtokens) = (s.token_shift[service], s.max_tokens[service] as i32);
    let record = &mut s.records[index];

    let prev_hit = record.last_hit[service];
    record.last_hit[service] = now_ts;
    record.hits[service] = record.hits[service].wrapping_add(1);

    let mut interval = now_ts.wrapping_sub(prev_hit);

    if prev_hit == INVALID_TS || (interval as i32) < 0 {
        return;
    }

    let tokens: u32 = if tshift >= 0 {
        (now_ts >> tshift).wrapping_sub(prev_hit >> tshift)
    } else if now_ts.wrapping_sub(prev_hit) > mtokens as u32 {
        mtokens as u32
    } else {
        now_ts.wrapping_sub(prev_hit) << -tshift
    };
    record.tokens[service] = (record.tokens[service] as u32).wrapping_add(tokens).min(mtokens as u32) as u16;

    // Convert the interval to scaled and rounded log2
    let mut interval2;
    if interval != 0 {
        interval = interval.wrapping_add(interval >> 1);
        interval2 = -RATE_SCALE * TS_FRAC;
        while interval2 < -MIN_RATE {
            if interval <= 1 {
                break;
            }
            interval >>= 1;
            interval2 += RATE_SCALE;
        }
    } else {
        interval2 = -RATE_SCALE * (TS_FRAC + 1);
    }

    // For the NTP service, update one of the two rates depending on whether the
    // previous request of the client had a reply or it timed out
    let rate = if service == Service::Ntp as usize && record.drop_flags & (1 << service) != 0 {
        &mut record.ntp_timeout_rate
    } else {
        &mut record.rate[service]
    };

    // Update the rate in a rough approximation of exponential moving average
    if *rate == INVALID_RATE {
        *rate = (-interval2) as i8;
    } else {
        let r = *rate as i32;
        if r < -interval2 {
            *rate = (r + 1) as i8;
        } else if r > -interval2 {
            if r > RATE_SCALE * 5 / 2 - interval2 {
                *rate = (RATE_SCALE * 5 / 2 - interval2) as i8;
            } else {
                *rate = ((r - interval2 - 1) / 2) as i8;
            }
        }
    }
}

/// `CLG_GetClientIndex()`.
pub fn get_client_index(client: &IpAddr) -> i32 {
    st(|s| get_record(s, client).map_or(-1, |i| i as i32))
}

/// `CLG_LogServiceAccess()`: the client's index, or -1.
pub fn log_service_access(service: Service, client: &IpAddr, now: &Timespec) -> i32 {
    st(|s| {
        let service = service as usize;
        s.total_hits[service] += 1;

        let Some(index) = get_record(s, client) else {
            return -1;
        };

        update_record(s, service, index, now);

        let r = &s.records[index];
        debug_log!(
            "service ",
            service,
            " hits ",
            r.hits[service],
            " rate ",
            r.rate[service] as i32,
            " trate ",
            if service == Service::Ntp as usize { r.ntp_timeout_rate } else { INVALID_RATE } as i32,
            " tokens ",
            r.tokens[service] as i32
        );

        index as i32
    })
}

/// `limit_response_random()`: false on average once per 2^rate.
fn limit_response_random(s: &mut State, rate: i32) -> bool {
    if s.bits_left < rate {
        let mut b = [0u8; 4];
        util::get_random_bytes(&mut b);
        s.rnd = u32::from_ne_bytes(b);
        s.bits_left = 32;
    }

    let r = !s.rnd.is_multiple_of(1u32 << rate);
    s.rnd >>= rate;
    s.bits_left -= rate;

    r
}

/// `CLG_LimitServiceRate()`.
pub fn limit_service_rate(service: Service, index: i32) -> Limit {
    st(|s| {
        let service_i = service as usize;
        if s.tokens_per_hit[service_i] == 0 {
            return Limit::Pass;
        }

        let index = index as usize;
        let tphit = s.tokens_per_hit[service_i];
        {
            let record = &mut s.records[index];
            record.drop_flags &= !(1u8 << service_i);

            if record.tokens[service_i] >= tphit {
                record.tokens[service_i] -= tphit;
                return Limit::Pass;
            }
        }

        let leak = s.leak_rate[service_i];
        let mut drop = limit_response_random(s, leak);

        // Poorly implemented NTP clients can send requests at a higher rate when
        // they are not getting replies. If the request rate seems to be more than
        // twice as much as when replies are sent, give up on rate limiting to
        // reduce the amount of traffic. Invert the sense of the leak to respond to
        // most of the requests, but still keep the estimated rate updated.
        let record = &s.records[index];
        if service == Service::Ntp
            && record.ntp_timeout_rate != INVALID_RATE
            && record.ntp_timeout_rate as i32 > record.rate[service_i] as i32 + RATE_SCALE
        {
            drop = !drop;
        }

        if !drop {
            s.records[index].tokens[service_i] = 0;
            return Limit::Pass;
        }

        let kod = s.kod_rate[service_i];
        if kod > 0 && !limit_response_random(s, kod) {
            return Limit::Kod;
        }

        let record = &mut s.records[index];
        record.drop_flags |= 1 << service_i;
        record.drops[service_i] = record.drops[service_i].wrapping_add(1);
        s.total_drops[service_i] += 1;

        Limit::Drop
    })
}

/// `CLG_UpdateNtpStats()`.
pub fn update_ntp_stats(auth: bool, rx_ts_src: TimestampSource, tx_ts_src: TimestampSource) {
    st(|s| {
        if auth {
            s.total_ntp_auth_hits += 1;
        }
        s.total_ntp_rx_timestamps[rx_ts_src as usize] += 1;
        s.total_ntp_tx_timestamps[tx_ts_src as usize] += 1;
    });
}

/// `CLG_GetNtpMinPoll()`.
pub fn get_ntp_min_poll() -> i32 {
    st(|s| s.limit_interval[Service::Ntp as usize])
}

/// `get_ntp_tss()`: the position of the index'th timestamps in the buffer.
fn tss_pos(m: &NtpTimestampMap, index: u32) -> usize {
    (m.first.wrapping_add(index) & (m.max_size - 1)) as usize
}

fn get_ntp_tss(m: &mut NtpTimestampMap, index: u32) -> &mut NtpTimestamps {
    let pos = tss_pos(m, index);
    &mut m.timestamps.as_mut().expect("allocated")[pos]
}

/// `find_ntp_rx_ts()`: whether the timestamp is in the map, and its index (or
/// where it would be inserted).
fn find_ntp_rx_ts(m: &mut NtpTimestampMap, rx_ts: u64) -> (bool, u32) {
    if m.cached_rx_ts == rx_ts && rx_ts != 0 {
        return (true, m.cached_index);
    }

    if m.size == 0 {
        return (false, 0);
    }

    let mut lo = 0u32;
    let mut hi = m.size - 1;
    let mut rx_lo = get_ntp_tss(m, lo).rx_ts;
    let mut rx_hi = get_ntp_tss(m, hi).rx_ts;

    // Check for ts < lo before ts > hi to trim timestamps from "future" later if
    // both conditions are true to not break the order of the endpoints. Compare
    // timestamps by their difference to allow adjacent NTP eras.
    if (rx_ts.wrapping_sub(rx_lo) as i64) < 0 {
        return (false, 0);
    } else if (rx_ts.wrapping_sub(rx_hi) as i64) > 0 {
        return (false, m.size);
    }

    // Perform a combined linear interpolation and binary search
    let mut i = 0u32;
    loop {
        if rx_ts == rx_hi {
            m.cached_index = hi;
            m.cached_rx_ts = rx_ts;
            return (true, hi);
        } else if rx_ts == rx_lo {
            m.cached_index = lo;
            m.cached_rx_ts = rx_ts;
            return (true, lo);
        } else if lo + 1 == hi {
            return (false, hi);
        }

        let mut x = if hi - lo > 3 && i.is_multiple_of(2) {
            let mut step = rx_hi.wrapping_sub(rx_lo) / (hi - lo) as u64;
            if step == 0 {
                step = 1;
            }
            lo.wrapping_add((rx_ts.wrapping_sub(rx_lo) / step) as u32)
        } else {
            lo + (hi - lo) / 2
        };

        if x <= lo {
            x = lo + 1;
        } else if x >= hi {
            x = hi - 1;
        }

        let rx_x = get_ntp_tss(m, x).rx_ts;

        if (rx_x.wrapping_sub(rx_ts) as i64) <= 0 {
            lo = x;
            rx_lo = rx_x;
        } else {
            hi = x;
            rx_hi = rx_x;
        }
        i = i.wrapping_add(1);
    }
}

/// `ntp64_to_int64()`.
fn ntp64_to_int64(ts: &NtpInt64) -> u64 {
    ((u32::from_be(ts.hi) as u64) << 32) | u32::from_be(ts.lo) as u64
}

/// `int64_to_ntp64()`.
fn int64_to_ntp64(ts: u64) -> NtpInt64 {
    NtpInt64 { hi: ((ts >> 32) as u32).to_be(), lo: (ts as u32).to_be() }
}

/// `push_ntp_tss()`.
fn push_ntp_tss(m: &mut NtpTimestampMap, mut index: u32) -> u32 {
    if m.size < m.max_size {
        m.size += 1;
    } else {
        m.first = (m.first + 1) % m.max_size;
        index = index.saturating_sub(1);
    }
    index
}

/// `set_ntp_tx()`.
fn set_ntp_tx(tss: &mut NtpTimestamps, rx_ts: &NtpInt64, tx_ts: Option<&Timespec>, tx_src: TimestampSource) {
    let Some(tx_ts) = tx_ts else {
        tss.flags &= !NTPTS_VALID_TX;
        return;
    };

    let ts = util::diff_timespecs(tx_ts, &util::ntp64_to_timespec(rx_ts));
    if ts.tv_sec < -2 || ts.tv_sec > 1 {
        tss.flags &= !NTPTS_VALID_TX;
        return;
    }

    tss.tx_ts_offset = (ts.tv_nsec as i32).wrapping_add((ts.tv_sec as i32).wrapping_mul(NSEC_PER_SEC as i32));
    tss.flags |= NTPTS_VALID_TX;
    tss.tx_ts_source = tx_src as u8;
}

fn ts_source(v: u8) -> TimestampSource {
    match v {
        1 => TimestampSource::Kernel,
        2 => TimestampSource::Hardware,
        _ => TimestampSource::Daemon,
    }
}

/// `get_ntp_tx()`.
fn get_ntp_tx(tss: &NtpTimestamps) -> (Timespec, TimestampSource) {
    let mut offset = tss.tx_ts_offset;
    let mut tx_ts;

    if tss.flags & NTPTS_VALID_TX != 0 {
        tx_ts = util::ntp64_to_timespec(&int64_to_ntp64(tss.rx_ts));
        if offset >= NSEC_PER_SEC as i32 {
            offset -= NSEC_PER_SEC as i32;
            tx_ts.tv_sec += 1;
        }
        tx_ts.tv_nsec += offset as i64;
        util::normalise_timespec(&mut tx_ts);
    } else {
        tx_ts = Timespec::default();
    }

    (tx_ts, ts_source(tss.tx_ts_source))
}

/// `CLG_SaveNtpTimestamps()`.
pub fn save_ntp_timestamps(rx_ts: &NtpInt64, tx_ts: Option<&Timespec>, tx_src: TimestampSource) {
    st(|s| {
        if !s.active {
            return;
        }

        let m = &mut s.ntp_ts_map;

        // Allocate the array on first use
        if m.timestamps.is_none() {
            m.timestamps = Some(vec![NtpTimestamps::default(); m.max_size as usize]);
        }

        let rx = ntp64_to_int64(rx_ts);

        if rx == 0 {
            return;
        }

        // Disable the RX timestamp if it already exists to avoid responding with
        // a wrong TX timestamp
        let (found, mut index) = find_ntp_rx_ts(m, rx);
        if found {
            get_ntp_tss(m, index).flags |= NTPTS_DISABLED;
            return;
        }

        assert!(index <= m.size);

        if index == m.size {
            // Increase the size or drop the oldest timestamp to make room for the
            // new timestamp
            index = push_ntp_tss(m, index);
        } else {
            // Trim timestamps in distant future after backward step
            while index < m.size && get_ntp_tss(m, m.size - 1).rx_ts.wrapping_sub(rx) > NTPTS_FUTURE_LIMIT {
                m.size -= 1;
            }

            // Insert the timestamp if it is close to the latest timestamp.
            // Otherwise, replace the closest older or the oldest timestamp.
            if index.wrapping_add(NTPTS_INSERT_LIMIT) >= m.size {
                index = push_ntp_tss(m, index);
                let mut i = m.size - 1;
                while i > index {
                    let prev = *get_ntp_tss(m, i - 1);
                    *get_ntp_tss(m, i) = prev;
                    i -= 1;
                }
            } else {
                index = index.saturating_sub(1);
            }
        }

        m.cached_index = index;
        m.cached_rx_ts = rx;

        let slew_epoch = m.slew_epoch;
        let tss = get_ntp_tss(m, index);
        tss.rx_ts = rx;
        tss.flags = 0;
        tss.slew_epoch = slew_epoch;
        set_ntp_tx(tss, rx_ts, tx_ts, tx_src);

        debug_log!("Saved RX+TX index=", index, " first=", m.first, " size=", m.size);
    });
}

/// `handle_slew()`.
fn handle_slew(_raw: &Timespec, _cooked: &Timespec, _dfreq: f64, doffset: f64, change_type: ChangeType) {
    st(|s| {
        let m = &mut s.ntp_ts_map;
        // Drop all timestamps on unknown step
        if change_type == ChangeType::UnknownStep {
            m.size = 0;
            m.cached_rx_ts = 0;
        }

        m.slew_epoch = m.slew_epoch.wrapping_add(1);
        m.slew_offset = doffset;
    });
}

/// `CLG_UndoNtpTxTimestampSlew()`.
pub fn undo_ntp_tx_timestamp_slew(rx_ts: &NtpInt64, tx_ts: &mut Timespec) {
    let offset = st(|s| {
        let m = &mut s.ntp_ts_map;
        m.timestamps.as_ref()?;
        let (found, index) = find_ntp_rx_ts(m, ntp64_to_int64(rx_ts));
        if !found {
            return None;
        }
        // If the RX timestamp was captured before the last correction of the
        // clock, remove the adjustment from the TX timestamp
        let epoch = get_ntp_tss(m, index).slew_epoch;
        ((epoch as u32 + 1) as u16 == m.slew_epoch).then_some(m.slew_offset)
    });
    if let Some(offset) = offset {
        *tx_ts = util::add_double_to_timespec(tx_ts, offset);
    }
}

/// `CLG_UpdateNtpTxTimestamp()`.
pub fn update_ntp_tx_timestamp(rx_ts: &NtpInt64, tx_ts: &Timespec, tx_src: TimestampSource) {
    st(|s| {
        let m = &mut s.ntp_ts_map;
        if m.timestamps.is_none() {
            return;
        }
        let (found, index) = find_ntp_rx_ts(m, ntp64_to_int64(rx_ts));
        if !found {
            return;
        }
        set_ntp_tx(get_ntp_tss(m, index), rx_ts, Some(tx_ts), tx_src);
    });
}

/// `CLG_GetNtpTxTimestamp()`: the TX timestamp and its source saved for the RX
/// timestamp.
pub fn get_ntp_tx_timestamp(rx_ts: &NtpInt64) -> Option<(Timespec, TimestampSource)> {
    st(|s| {
        let m = &mut s.ntp_ts_map;
        m.timestamps.as_ref()?;
        let (found, index) = find_ntp_rx_ts(m, ntp64_to_int64(rx_ts));
        if !found {
            return None;
        }
        let tss = *get_ntp_tss(m, index);
        if tss.flags & NTPTS_DISABLED != 0 {
            return None;
        }
        Some(get_ntp_tx(&tss))
    })
}

/// `CLG_DisableNtpTimestamps()`.
pub fn disable_ntp_timestamps(rx_ts: &NtpInt64) {
    st(|s| {
        let m = &mut s.ntp_ts_map;
        if m.timestamps.is_none() {
            return;
        }
        let (found, index) = find_ntp_rx_ts(m, ntp64_to_int64(rx_ts));
        if found {
            get_ntp_tss(m, index).flags |= NTPTS_DISABLED;
        }

        // This assumes the function is called only to prevent multiple
        // interleaved responses to the same timestamp
        s.total_ntp_interleaved_hits += 1;
    });
}

/// `CLG_GetNumberOfIndices()`.
pub fn get_number_of_indices() -> i32 {
    st(|s| if s.active { s.records.len() as i32 } else { -1 })
}

/// `get_interval()`.
fn get_interval(rate: i8) -> i32 {
    if rate == INVALID_RATE {
        return 127;
    }
    let mut rate = rate as i32;
    rate += if rate > 0 { RATE_SCALE / 2 } else { -RATE_SCALE / 2 };
    rate / -RATE_SCALE
}

/// `get_last_ago()`.
fn get_last_ago(x: u32, y: u32) -> u32 {
    if y == INVALID_TS || (x.wrapping_sub(y) as i32) < 0 {
        return u32::MAX;
    }
    x.wrapping_sub(y) >> TS_FRAC
}

/// `RPT_ClientAccessByIndex_Report`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientAccessReport {
    pub ip_addr: IpAddr,
    pub ntp_hits: u32,
    pub nke_hits: u32,
    pub cmd_hits: u32,
    pub ntp_drops: u16,
    pub nke_drops: u16,
    pub cmd_drops: u16,
    pub ntp_interval: i8,
    pub nke_interval: i8,
    pub cmd_interval: i8,
    pub ntp_timeout_interval: i8,
    pub last_ntp_hit_ago: u32,
    pub last_nke_hit_ago: u32,
    pub last_cmd_hit_ago: u32,
}

/// `CLG_GetClientAccessReportByIndex()`.
pub fn get_client_access_report_by_index(
    index: i32,
    reset: bool,
    min_hits: u32,
    now: &Timespec,
) -> Option<ClientAccessReport> {
    st(|s| {
        if !s.active || index < 0 || index as usize >= s.records.len() {
            return None;
        }

        let now_ts = get_ts_from_timespec(s, now);
        let record = &mut s.records[index as usize];

        if record.ip_addr.family == IPADDR_UNSPEC {
            return None;
        }

        let r = min_hits == 0 || record.hits.iter().any(|&h| h >= min_hits);

        let (ntp, nke, cmd) = (Service::Ntp as usize, Service::NtsKe as usize, Service::Cmdmon as usize);
        let report = r.then(|| ClientAccessReport {
            ip_addr: record.ip_addr,
            ntp_hits: record.hits[ntp],
            nke_hits: record.hits[nke],
            cmd_hits: record.hits[cmd],
            ntp_drops: record.drops[ntp],
            nke_drops: record.drops[nke],
            cmd_drops: record.drops[cmd],
            ntp_interval: get_interval(record.rate[ntp]) as i8,
            nke_interval: get_interval(record.rate[nke]) as i8,
            cmd_interval: get_interval(record.rate[cmd]) as i8,
            ntp_timeout_interval: get_interval(record.ntp_timeout_rate) as i8,
            last_ntp_hit_ago: get_last_ago(now_ts, record.last_hit[ntp]),
            last_nke_hit_ago: get_last_ago(now_ts, record.last_hit[nke]),
            last_cmd_hit_ago: get_last_ago(now_ts, record.last_hit[cmd]),
        });

        if reset {
            record.hits = [0; MAX_SERVICES];
            record.drops = [0; MAX_SERVICES];
        }

        report
    })
}

/// `RPT_ServerStatsReport`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServerStatsReport {
    pub ntp_hits: u64,
    pub nke_hits: u64,
    pub cmd_hits: u64,
    pub ntp_drops: u64,
    pub nke_drops: u64,
    pub cmd_drops: u64,
    pub log_drops: u64,
    pub ntp_auth_hits: u64,
    pub ntp_interleaved_hits: u64,
    pub ntp_timestamps: u64,
    pub ntp_span_seconds: u64,
    pub ntp_daemon_rx_timestamps: u64,
    pub ntp_daemon_tx_timestamps: u64,
    pub ntp_kernel_rx_timestamps: u64,
    pub ntp_kernel_tx_timestamps: u64,
    pub ntp_hw_rx_timestamps: u64,
    pub ntp_hw_tx_timestamps: u64,
}

/// `CLG_GetServerStatsReport()`.
pub fn get_server_stats_report() -> ServerStatsReport {
    st(|s| {
        let (ntp, nke, cmd) = (Service::Ntp as usize, Service::NtsKe as usize, Service::Cmdmon as usize);
        let m = &mut s.ntp_ts_map;
        let span = if m.size > 1 {
            let last = get_ntp_tss(m, m.size - 1).rx_ts;
            let first = get_ntp_tss(m, 0).rx_ts;
            last.wrapping_sub(first) >> 32
        } else {
            0
        };
        ServerStatsReport {
            ntp_hits: s.total_hits[ntp],
            nke_hits: s.total_hits[nke],
            cmd_hits: s.total_hits[cmd],
            ntp_drops: s.total_drops[ntp],
            nke_drops: s.total_drops[nke],
            cmd_drops: s.total_drops[cmd],
            log_drops: s.total_record_drops,
            ntp_auth_hits: s.total_ntp_auth_hits,
            ntp_interleaved_hits: s.total_ntp_interleaved_hits,
            ntp_timestamps: m.size as u64,
            ntp_span_seconds: span,
            ntp_daemon_rx_timestamps: s.total_ntp_rx_timestamps[0],
            ntp_daemon_tx_timestamps: s.total_ntp_tx_timestamps[0],
            ntp_kernel_rx_timestamps: s.total_ntp_rx_timestamps[1],
            ntp_kernel_tx_timestamps: s.total_ntp_tx_timestamps[1],
            ntp_hw_rx_timestamps: s.total_ntp_rx_timestamps[2],
            ntp_hw_tx_timestamps: s.total_ntp_tx_timestamps[2],
        }
    })
}
