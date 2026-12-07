//! `ntp_sources.c`: the NTP sources (servers and peers): a hash table of their
//! `ntp_core` instances by address, names resolved asynchronously into addresses,
//! pools of sources sharing a name, and replacement and refreshment of addresses.
//!
//! `NSR_UpdateSourceNtpAddress()` is called by the NTS client, which can change
//! the address of a source while its record is being changed (the record lock):
//! the update is saved and made after that.

use crate::addressing::{IPADDR_ID, IPADDR_INET4, IPADDR_INET6, IPADDR_UNSPEC, IpAddr, IpSockAddr, LocalAddress};
use crate::local::{self, ChangeType, HandlerId};
use crate::nameserv::Status as DnsStatus;
use crate::ntp_core::{self, LocalTimestamp, NcrInstance, NtpReport, NtpSourceType};
use crate::sched::{self, TimeoutId};
use crate::srcparams::{Connectivity, SourceParameters};
use crate::util::{self, Timespec};
use crate::{conf, debug_log, log, logging, nameserv_async, ntp};
use std::cell::RefCell;
use std::rc::Rc;

/// Maximum number of sources.
const MAX_SOURCES: i32 = 65536;

const RESOLVE_INTERVAL_UNIT: i32 = 7;
const MIN_RESOLVE_INTERVAL: i32 = 2;
const MAX_RESOLVE_INTERVAL: i32 = 9;
const MAX_REPLACEMENT_INTERVAL: i32 = 9;

const MAX_POOL_SOURCES: i32 = 16;
const INVALID_POOL: i32 = -1;

/// `NSR_Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Success = 0,
    NoSuchSource,
    AlreadyInUse,
    TooManySources,
    InvalidAF,
    InvalidName,
    UnresolvedName,
}

/// `NSR_StatusToString()`.
pub fn status_to_string(status: i32) -> &'static str {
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

/// `SourceRecord`: a slot of the table in use. The address is the instance's
/// (`NCR_GetRemoteAddress()`), kept here as it changes only through
/// `change_source_address()`; an `IPADDR_ID` address isn't resolved yet.
struct SourceRecord {
    remote_addr: IpSockAddr,
    /// Data for the protocol engine for this source.
    data: NcrInstance,
    /// Name of the source as it was specified (may be an IP address).
    name: Vec<u8>,
    /// Address resolved from the name, which can be different from remote_addr
    /// (e.g. NTS-KE).
    resolved_addr: IpAddr,
    /// IP family of acceptable resolved addresses (`IPADDR_UNSPEC` if any).
    family: u16,
    /// ID of the pool from which was this source added or `INVALID_POOL`.
    pool_id: i32,
    /// There was no valid response received from the source yet.
    tentative: bool,
    /// Configuration ID, which can be shared with different sources in case of a
    /// pool.
    conf_id: u32,
    /// Time of last name resolving (monotonic).
    last_resolving: f64,
}

/// `struct UnresolvedSource`: a source scheduled for name resolving (first
/// resolving or replacement). The list is kept in order, each with an ID in place
/// of C's pointer.
#[derive(Debug, Clone)]
struct UnresolvedSource {
    id: u64,
    /// Current address of the source (`IPADDR_ID` is used for a single source
    /// with unknown address and `IPADDR_UNSPEC` for a pool of sources).
    address: IpSockAddr,
    /// ID of the pool if not a single source.
    pool_id: i32,
    /// Name to be resolved.
    name: Vec<u8>,
    /// Address family to filter resolved addresses.
    family: u16,
    /// Addresses should be used in a random order.
    random_order: bool,
    /// Current address should be replaced only if it is no longer returned by the
    /// resolver.
    refreshment: bool,
}

/// `struct SourcePool`: a pool of sources with the same name.
#[derive(Debug, Clone, Copy, Default)]
struct SourcePool {
    /// Number of all sources from the pool.
    sources: i32,
    /// Number of sources with unresolved address.
    unresolved_sources: i32,
    /// Number of non-tentative sources.
    confirmed_sources: i32,
    /// Maximum number of confirmed sources.
    max_sources: i32,
}

struct State {
    /// Hash table of SourceRecord, its size is a power of two and it's never more
    /// than half full.
    records: Vec<Option<SourceRecord>>,
    /// Number of sources in the hash table.
    n_sources: i32,
    /// New sources will be started automatically when added.
    auto_start_sources: bool,
    /// Last assigned address ID.
    last_address_id: u32,
    /// Last assigned configuration ID.
    last_conf_id: u32,
    unresolved_sources: Vec<UnresolvedSource>,
    last_unresolved_id: u64,
    resolving_interval: i32,
    resolving_restart: bool,
    resolving_id: TimeoutId,
    resolving_source: Option<u64>,
    resolving_end_handler: Option<fn()>,
    /// Pools indexed by their ID.
    pools: Vec<SourcePool>,
    initialised: bool,
    handler: Option<HandlerId>,
    /// The statics of `name_resolve_handler()`, `NSR_HandleBadSource()`,
    /// `maybe_refresh_source()` and the `LOG_ONCE()` of unresolved names.
    any_resolved_sources: bool,
    next_replacement: f64,
    last_refreshment: f64,
    logged_no_resolving: bool,
    /// A record is being modified (or created).
    record_lock: bool,
    /// `saved_address_update`: the update postponed while `record_lock` was set
    /// (an old address that isn't real for none).
    saved_address_update: (IpSockAddr, IpSockAddr),
}

thread_local! {
    static STATE: RefCell<State> = const { RefCell::new(State {
        records: Vec::new(),
        n_sources: 0,
        auto_start_sources: false,
        last_address_id: 0,
        last_conf_id: 0,
        unresolved_sources: Vec::new(),
        last_unresolved_id: 0,
        resolving_interval: 0,
        resolving_restart: false,
        resolving_id: 0,
        resolving_source: None,
        resolving_end_handler: None,
        pools: Vec::new(),
        initialised: false,
        handler: None,
        any_resolved_sources: false,
        next_replacement: 0.0,
        last_refreshment: 0.0,
        logged_no_resolving: false,
        record_lock: false,
        saved_address_update: (
            IpSockAddr { ip_addr: IpAddr { addr: [0; 16], family: 0, pad: 0 }, port: 0 },
            IpSockAddr { ip_addr: IpAddr { addr: [0; 16], family: 0, pad: 0 }, port: 0 },
        ),
    }) };
}

fn st<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// The instance in a slot.
fn record_data(slot: usize) -> NcrInstance {
    st(|s| s.records[slot].as_ref().expect("a source record").data.clone())
}

/// The instances of all used slots, in the table's order.
fn all_records() -> Vec<(IpSockAddr, NcrInstance)> {
    st(|s| s.records.iter().flatten().map(|r| (r.remote_addr, r.data.clone())).collect())
}

/// `NSR_Initialise()`.
pub fn initialise() {
    st(|s| {
        s.n_sources = 0;
        s.resolving_id = 0;
        s.initialised = true;
        s.records = Vec::new();
        rehash_records(s);
        s.pools = Vec::new();
    });

    let id = local::add_parameter_change_handler(Rc::new(slew_sources));
    st(|s| s.handler = Some(id));
}

/// `NSR_Finalise()`.
pub fn finalise() {
    remove_all_sources();

    if let Some(id) = st(|s| s.handler.take()) {
        local::remove_parameter_change_handler(id);
    }

    let resolving_id = st(|s| {
        s.records = Vec::new();
        s.pools = Vec::new();

        // Leave the unresolved sources if the async resolver is running (C
        // avoids freeing the name the resolver reads)
        if s.resolving_source.is_none() {
            s.unresolved_sources.clear();
        }

        s.initialised = false;
        s.resolving_id
    });
    sched::remove_timeout(resolving_id);
}

/// `find_slot()`: whether a source has the address, and its slot (or the empty
/// slot ending the probe sequence, or 0). It is assumed that there can only ever
/// be one record for a particular IP address.
fn find_slot(s: &State, ip_addr: &IpAddr) -> (bool, usize) {
    let size = s.records.len();

    match ip_addr.family {
        IPADDR_INET4 | IPADDR_INET6 | IPADDR_ID => {}
        _ => return (false, 0),
    }

    let hash = util::ip_to_hash(ip_addr);

    let mut slot = 0;
    for i in 0..(size / 2) as u32 {
        // Use quadratic probing
        slot = (hash.wrapping_add((i.wrapping_add(i.wrapping_mul(i))) / 2) as usize) % size;
        match &s.records[slot] {
            None => break,
            Some(r) if util::compare_ips(&r.remote_addr.ip_addr, ip_addr, None) == 0 => return (true, slot),
            Some(_) => {}
        }
    }

    (false, slot)
}

/// `find_slot2()`: 0 (the IP address not matched, an empty slot returned if a
/// valid address was provided), 1 (only the IP address matched, the port doesn't)
/// or 2 (both matched), and the slot.
fn find_slot2(s: &State, remote_addr: &IpSockAddr) -> (i32, usize) {
    let (found, slot) = find_slot(s, &remote_addr.ip_addr);
    if !found {
        return (0, slot);
    }

    let port = s.records[slot].as_ref().expect("a source record").remote_addr.port;
    (if port == remote_addr.port { 2 } else { 1 }, slot)
}

/// `check_hashtable_size()`: whether a hash table of the size is sufficient to
/// contain the sources.
fn check_hashtable_size(sources: u32, size: u32) -> bool {
    sources * 2 <= size
}

/// `rehash_records()`.
fn rehash_records(s: &mut State) {
    let temp_records = std::mem::take(&mut s.records);

    // The size of the hash table is always a power of two
    let mut new_size: u32 = 1;
    while !check_hashtable_size(s.n_sources as u32, new_size) {
        new_size *= 2;
    }

    s.records = (0..new_size).map(|_| None).collect();

    for r in temp_records.into_iter().flatten() {
        let (found, slot) = find_slot2(s, &r.remote_addr);
        assert_eq!(found, 0);
        s.records[slot] = Some(r);
    }
}

/// `log_source()`.
fn log_source(s: &State, record: &SourceRecord, addition: bool, once_per_pool: bool) {
    let (pool, log_addr, ip_str);
    if once_per_pool && record.pool_id != INVALID_POOL {
        if s.pools[record.pool_id as usize].sources > 1 {
            return;
        }
        pool = true;
        log_addr = false;
        ip_str = Vec::new();
    } else {
        ip_str = util::ip_to_string(&record.remote_addr.ip_addr);
        pool = false;
        log_addr = record.name != ip_str;
    }

    let what: &[u8] = if log_addr { &ip_str } else { &record.name };
    let line = crate::msg!(
        if addition { "Added" } else { "Removed" },
        " ",
        if pool { "pool" } else { "source" },
        " ",
        what,
        if log_addr { " (" } else { "" },
        if log_addr { &record.name[..] } else { b"" },
        if log_addr { ")" } else { "" }
    );
    logging::message(logging::get_context_severity(logging::LOGC_COMMAND | logging::LOGC_SOURCE_FILE), line);
}

/// `add_source()`: add a new source.
fn add_source(
    remote_addr: &IpSockAddr,
    name: Option<&[u8]>,
    family: u16,
    type_: NtpSourceType,
    params: &SourceParameters,
    pool_id: i32,
    conf_id: u32,
) -> Status {
    let slot = st(|s| {
        assert!(s.initialised);

        // Find empty bin & check that we don't have the address already
        let (found, mut slot) = find_slot2(s, remote_addr);
        if found != 0 {
            return Err(Status::AlreadyInUse);
        } else if name.is_none() && !util::is_ip_real(&remote_addr.ip_addr) {
            // Name is required for non-real addresses
            return Err(Status::InvalidName);
        } else if s.n_sources >= MAX_SOURCES {
            return Err(Status::TooManySources);
        } else if !matches!(remote_addr.ip_addr.family, IPADDR_INET4 | IPADDR_INET6 | IPADDR_ID) {
            return Err(Status::InvalidAF);
        }

        s.n_sources += 1;

        if !check_hashtable_size(s.n_sources as u32, s.records.len() as u32) {
            rehash_records(s);
            let (found, new_slot) = find_slot2(s, remote_addr);
            assert_eq!(found, 0);
            slot = new_slot;
        }
        Ok(slot)
    });
    let slot = match slot {
        Ok(slot) => slot,
        Err(status) => return status,
    };

    let name = name.map_or_else(|| util::ip_to_string(&remote_addr.ip_addr), |n| n.to_vec());
    st(|s| {
        assert!(!s.record_lock);
        s.record_lock = true;
    });
    let data = ntp_core::create_instance(remote_addr, type_, params, &name);
    st(|s| s.record_lock = false);
    let record = SourceRecord {
        remote_addr: ntp_core::get_remote_address(&data),
        data: data.clone(),
        name,
        resolved_addr: remote_addr.ip_addr,
        family,
        pool_id,
        tentative: true,
        conf_id,
        last_resolving: sched::get_last_event_mono_time(),
    };

    let start = st(|s| {
        if pool_id != INVALID_POOL {
            let p = &mut s.pools[pool_id as usize];
            p.sources += 1;
            if !util::is_ip_real(&remote_addr.ip_addr) {
                p.unresolved_sources += 1;
            }
        }
        let start = s.auto_start_sources && util::is_ip_real(&remote_addr.ip_addr);
        s.records[slot] = Some(record);
        start
    });

    if start {
        ntp_core::start_instance(&data);
    }

    st(|s| log_source(s, s.records[slot].as_ref().expect("the new record"), true, true));

    // The new instance is allowed to change its address immediately
    handle_saved_address_update();

    Status::Success
}

/// `change_source_address()`.
fn change_source_address(old_addr: &IpSockAddr, new_addr: &IpSockAddr, replacement: bool) -> Status {
    let found = st(|s| {
        let (found, slot1) = find_slot2(s, old_addr);
        if found != 2 {
            return Err(Status::NoSuchSource);
        }

        // Make sure there is no other source using the new address (with the
        // same or different port), but allow a source to have its port changed
        let (found, slot2) = find_slot2(s, new_addr);
        if found == 2 || (found != 0 && slot1 != slot2) {
            return Err(Status::AlreadyInUse);
        }
        Ok((found, slot1))
    });
    let (found, slot1) = match found {
        Ok(f) => f,
        Err(status) => return status,
    };

    let data = record_data(slot1);
    st(|s| {
        assert!(!s.record_lock);
        s.record_lock = true;
    });
    ntp_core::change_remote_address(&data, new_addr, !replacement);

    let (name, start) = st(|s| {
        let auto_start = s.auto_start_sources;
        let r = s.records[slot1].as_mut().expect("a source record");
        r.remote_addr = ntp_core::get_remote_address(&r.data);
        if replacement {
            r.resolved_addr = new_addr.ip_addr;
        }

        assert!(util::compare_ips(&r.remote_addr.ip_addr, &new_addr.ip_addr, None) == 0);

        let (pool_id, name) = (r.pool_id, r.name.clone());
        let mut start = false;
        if !util::is_ip_real(&old_addr.ip_addr) && util::is_ip_real(&new_addr.ip_addr) {
            start = auto_start;
            if pool_id != INVALID_POOL {
                s.pools[pool_id as usize].unresolved_sources -= 1;
            }
        }

        let r = s.records[slot1].as_mut().expect("a source record");
        if !r.tentative {
            r.tentative = true;

            if pool_id != INVALID_POOL {
                s.pools[pool_id as usize].confirmed_sources -= 1;
            }
        }
        (name, start)
    });

    if start {
        ntp_core::start_instance(&data);
    }

    st(|s| s.record_lock = false);

    let severity = if util::is_ip_real(&old_addr.ip_addr) { logging::Severity::Info } else { logging::Severity::Debug };

    if found == 0 {
        // The hash table must be rebuilt for the changed address
        st(rehash_records);

        logging::message(
            severity,
            crate::msg!(
                "Source ",
                util::ip_to_string(&old_addr.ip_addr),
                " ",
                if replacement { "replaced with" } else { "changed to" },
                " ",
                util::ip_to_string(&new_addr.ip_addr),
                " (",
                &name,
                ")"
            ),
        );
    } else {
        logging::message(
            severity,
            crate::msg!(
                "Source ",
                util::ip_to_string(&new_addr.ip_addr),
                " (",
                &name,
                ") changed port to ",
                new_addr.port as i32
            ),
        );
    }

    Status::Success
}

/// `replace_source_connectable()`.
fn replace_source_connectable(old_addr: &IpSockAddr, new_addr: &IpSockAddr) -> bool {
    if !crate::ntp_io::is_server_connectable(new_addr) {
        debug_log!(util::ip_to_string(&new_addr.ip_addr), " not connectable");
        return false;
    }

    if change_source_address(old_addr, new_addr, true) == Status::AlreadyInUse {
        return false;
    }

    handle_saved_address_update();

    true
}

/// `handle_saved_address_update()`.
fn handle_saved_address_update() {
    let (old, new) = st(|s| s.saved_address_update);
    if !util::is_ip_real(&old.ip_addr) {
        return;
    }

    if change_source_address(&old, &new, false) != Status::Success {
        // This is expected to happen only if the old address is wrong
        log!(Err, "Could not change ", util::ip_sock_addr_to_string(&old), " to ", util::ip_sock_addr_to_string(&new));
    }

    st(|s| s.saved_address_update.0.ip_addr.family = IPADDR_UNSPEC);
}

/// `NSR_UpdateSourceNtpAddress()`.
pub fn update_source_ntp_address(old_addr: &IpSockAddr, new_addr: &IpSockAddr) -> Status {
    if !util::is_ip_real(&old_addr.ip_addr) || !util::is_ip_real(&new_addr.ip_addr) {
        return Status::InvalidAF;
    }

    let locked = st(|s| {
        if util::compare_ips(&old_addr.ip_addr, &new_addr.ip_addr, None) != 0 && find_slot(s, &new_addr.ip_addr).0 {
            return Err(Status::AlreadyInUse);
        }
        Ok(s.record_lock)
    });
    let locked = match locked {
        Ok(l) => l,
        Err(status) => return status,
    };

    // If a record is being modified (e.g. by change_source_address(), or the
    // source is just being created), postpone the change to avoid corruption

    if !locked {
        return change_source_address(old_addr, new_addr, false);
    }

    st(|s| {
        if util::is_ip_real(&s.saved_address_update.0.ip_addr) {
            return Status::TooManySources;
        }

        s.saved_address_update = (*old_addr, *new_addr);

        Status::Success
    })
}

/// `process_resolved_name()`.
fn process_resolved_name(us: &UnresolvedSource, ip_addrs: &[IpAddr]) {
    let n_addrs = ip_addrs.len();

    // Keep using the current address if it is being refreshed and it is still
    // included in the resolved addresses
    if us.refreshment {
        assert_eq!(us.pool_id, INVALID_POOL);

        for ip in ip_addrs {
            let fresh = st(|s| {
                let (found, slot) = find_slot2(s, &us.address);
                found == 2
                    && util::compare_ips(&s.records[slot].as_ref().expect("a source record").resolved_addr, ip, None)
                        == 0
            });
            if fresh {
                debug_log!(util::ip_to_string(&us.address.ip_addr), " still fresh");
                return;
            }
        }
    }

    let mut first: u16 = 0;
    if us.random_order {
        let mut b = [0u8; 2];
        util::get_random_bytes(&mut b);
        first = u16::from_ne_bytes(b);
    }

    for i in 0..n_addrs {
        let mut new_addr =
            IpSockAddr { ip_addr: ip_addrs[(i as u32).wrapping_add(first as u32) as usize % n_addrs], port: 0 };

        debug_log!("(", i + 1, ") ", util::ip_to_string(&new_addr.ip_addr));

        // Skip addresses not from the requested family
        if us.family != IPADDR_UNSPEC && us.family != new_addr.ip_addr.family {
            continue;
        }

        if us.pool_id != INVALID_POOL {
            // In the pool resolving mode, try to replace a source from the pool
            // which does not have a real address yet
            let old_addr = st(|s| {
                s.records
                    .iter()
                    .flatten()
                    .find(|r| r.pool_id == us.pool_id && !util::is_ip_real(&r.remote_addr.ip_addr))
                    .map(|r| r.remote_addr)
            });
            if let Some(old_addr) = old_addr {
                new_addr.port = old_addr.port;
                replace_source_connectable(&old_addr, &new_addr);
            }
        } else {
            new_addr.port = us.address.port;
            if replace_source_connectable(&us.address, &new_addr) {
                break;
            }
        }
    }
}

/// `is_resolved()`.
fn is_resolved(s: &State, us: &UnresolvedSource) -> bool {
    if us.pool_id != INVALID_POOL {
        s.pools[us.pool_id as usize].unresolved_sources <= 0
    } else {
        // If the address is no longer present, it was removed or replaced (i.e.
        // resolved)
        find_slot2(s, &us.address).0 == 0
    }
}

/// `resolve_sources_timeout()`.
fn resolve_sources_timeout() {
    st(|s| s.resolving_id = 0);
    resolve_sources_now();
}

/// `has_online_unresolved_source()`.
fn has_online_unresolved_source() -> bool {
    all_records()
        .iter()
        .filter(|(addr, _)| !util::is_ip_real(&addr.ip_addr))
        .any(|(_, data)| ntp_core::get_connectivity(data) == Connectivity::Online)
}

/// `name_resolve_handler()`.
fn name_resolve_handler(status: DnsStatus, ip_addrs: &[IpAddr], us_id: u64) {
    let us = st(|s| {
        assert_eq!(s.resolving_source, Some(us_id));
        assert_eq!(s.resolving_id, 0);
        s.unresolved_sources.iter().find(|u| u.id == us_id).expect("the resolved source").clone()
    });

    debug_log!(&us.name, " resolved to ", ip_addrs.len(), " addrs");

    match status {
        DnsStatus::TryAgain => {}
        DnsStatus::Success => {
            process_resolved_name(&us, ip_addrs);
            st(|s| s.any_resolved_sources = true);
        }
        DnsStatus::Failure => log!(Warn, "Invalid host ", &us.name),
    }

    let next = st(|s| {
        let i = s.unresolved_sources.iter().position(|u| u.id == us_id).expect("the resolved source");
        let mut next = s.unresolved_sources.get(i + 1).map(|u| u.id);

        // Don't repeat the resolving if it (permanently) failed, it was a
        // replacement of a real address, a refreshment, or all addresses are
        // already resolved
        if status == DnsStatus::Failure
            || util::is_ip_real(&us.address.ip_addr)
            || us.refreshment
            || is_resolved(s, &us)
        {
            s.unresolved_sources.remove(i);
        }

        // If a restart was requested and this was the last source in the list,
        // start with the first source again (if there still is one)
        if next.is_none() && s.resolving_restart {
            debug_log!("Restarting");
            next = s.unresolved_sources.first().map(|u| u.id);
            s.resolving_restart = false;
        }

        s.resolving_source = next;
        next
    });

    if let Some(next) = next {
        // Continue with the next source in the list
        let name = st(|s| s.unresolved_sources.iter().find(|u| u.id == next).expect("the next source").name.clone());
        debug_log!("resolving ", &name);
        resolve_name(&name, next);
    } else {
        // This was the last source in the list. If some sources couldn't be
        // resolved, try again in exponentially increasing interval.
        if st(|s| !s.unresolved_sources.is_empty()) {
            let interval = st(|s| {
                s.resolving_interval = (s.resolving_interval + 1).clamp(MIN_RESOLVE_INTERVAL, MAX_RESOLVE_INTERVAL);
                s.resolving_interval
            });
            let id = sched::add_timeout_by_delay(
                (RESOLVE_INTERVAL_UNIT * (1 << interval)) as f64,
                Box::new(resolve_sources_timeout),
            );
            st(|s| s.resolving_id = id);

            if !st(|s| s.any_resolved_sources)
                && interval == MAX_RESOLVE_INTERVAL
                && has_online_unresolved_source()
                && !st(|s| std::mem::replace(&mut s.logged_no_resolving, true))
            {
                log!(Warn, "Could not resolve any hostnames yet (misconfigured DNS?)");
            }
        } else {
            st(|s| s.resolving_interval = 0);
        }

        // This round of resolving is done
        if let Some(h) = st(|s| s.resolving_end_handler) {
            h();
        }
    }
}

/// `DNS_Name2IPAddressAsync()` of an unresolved source.
fn resolve_name(name: &[u8], us_id: u64) {
    nameserv_async::name2ipaddress_async(
        name,
        Box::new(move |status, ip_addrs| name_resolve_handler(status, ip_addrs, us_id)),
    );
}

/// `resolve_sources()`.
fn resolve_sources_now() {
    let first = st(|s| {
        assert!(s.resolving_source.is_none());

        // Remove sources that don't need to be resolved anymore
        let unresolved: Vec<_> = s.unresolved_sources.iter().filter(|u| !is_resolved(s, u)).cloned().collect();
        s.unresolved_sources = unresolved;

        s.unresolved_sources.first().cloned()
    });

    let Some(us) = first else {
        return;
    };

    crate::privops::reload_dns();

    // Start with the first source in the list, name_resolve_handler will iterate
    // over the rest
    st(|s| s.resolving_source = Some(us.id));
    debug_log!("resolving ", &us.name);
    resolve_name(&us.name, us.id);
}

/// `append_unresolved_source()`.
fn append_unresolved_source(s: &mut State, mut us: UnresolvedSource) {
    s.last_unresolved_id += 1;
    us.id = s.last_unresolved_id;

    debug_log!(
        "Added unresolved source #",
        s.unresolved_sources.len() + 1,
        " pool_id=",
        us.pool_id,
        " random=",
        us.random_order as i32,
        " refresh=",
        us.refreshment as i32
    );
    s.unresolved_sources.push(us);
}

/// `get_unused_pool_id()`.
fn get_unused_pool_id(s: &State) -> i32 {
    for (i, p) in s.pools.iter().enumerate() {
        if p.sources > 0 {
            continue;
        }

        // Make sure there is no name waiting to be resolved using this pool
        if s.unresolved_sources.iter().any(|u| u.pool_id == i as i32) {
            continue;
        }

        return i as i32;
    }

    INVALID_POOL
}

/// `get_next_conf_id()`.
fn get_next_conf_id(s: &mut State) -> u32 {
    loop {
        s.last_conf_id = s.last_conf_id.wrapping_add(1);

        // Make sure the ID is not already used (after 32-bit wraparound)
        let id = s.last_conf_id;
        if !s.records.iter().flatten().any(|r| r.conf_id == id) {
            return id;
        }
    }
}

/// The `NTP_Source_Type` of a configured source.
fn source_type(type_: i32) -> NtpSourceType {
    if type_ == 0 { NtpSourceType::Server } else { NtpSourceType::Peer }
}

/// `NSR_AddSource()`: the status and the configuration ID.
pub fn add_source_by_address(remote_addr: &IpSockAddr, type_: i32, params: &SourceParameters) -> (Status, u32) {
    let conf_id = st(get_next_conf_id);
    (add_source(remote_addr, None, IPADDR_UNSPEC, source_type(type_), params, INVALID_POOL, conf_id), conf_id)
}

/// `NSR_AddSourceByName()`: the status and the configuration ID.
pub fn add_source_by_name(
    name: &[u8],
    family: u16,
    port: u16,
    pool: bool,
    type_: i32,
    params: &SourceParameters,
) -> (Status, u32) {
    let type_ = source_type(type_);

    // If the name is an IP address, add the source with the address directly
    if let Some(ip_addr) = util::string_to_ip(name) {
        let remote_addr = IpSockAddr { ip_addr, port };
        if family != IPADDR_UNSPEC && family != ip_addr.family {
            return (Status::InvalidAF, 0);
        }
        let conf_id = st(get_next_conf_id);
        return (add_source(&remote_addr, Some(name), IPADDR_UNSPEC, type_, params, INVALID_POOL, conf_id), conf_id);
    }

    // Make sure the name is at least printable and has no spaces
    if !name.iter().all(|c| c.is_ascii_graphic()) {
        return (Status::InvalidName, 0);
    }

    let (mut remote_addr, pool_id, new_sources, conf_id) = st(|s| {
        s.last_address_id = s.last_address_id.wrapping_add(1);
        let remote_addr = IpSockAddr { ip_addr: IpAddr::id(s.last_address_id), port };

        let mut us = UnresolvedSource {
            id: 0,
            address: remote_addr,
            pool_id: INVALID_POOL,
            name: name.to_vec(),
            family,
            random_order: false,
            refreshment: false,
        };

        let new_sources = if !pool {
            1
        } else {
            let mut pool_id = get_unused_pool_id(s);
            if pool_id == INVALID_POOL {
                s.pools.push(SourcePool::default());
                pool_id = s.pools.len() as i32 - 1;
            }

            let sp = &mut s.pools[pool_id as usize];
            sp.sources = 0;
            sp.unresolved_sources = 0;
            sp.confirmed_sources = 0;
            sp.max_sources = params.max_sources.clamp(1, MAX_POOL_SOURCES);
            us.pool_id = pool_id;
            us.address.ip_addr = IpAddr { family: IPADDR_UNSPEC, ..IpAddr::unspec() };
            (2 * sp.max_sources).min(MAX_POOL_SOURCES)
        };

        let pool_id = us.pool_id;
        append_unresolved_source(s, us);

        (remote_addr, pool_id, new_sources, get_next_conf_id(s))
    });

    for i in 0..new_sources {
        if i > 0 {
            let id = st(|s| {
                s.last_address_id = s.last_address_id.wrapping_add(1);
                s.last_address_id
            });
            remote_addr.ip_addr = IpAddr::id(id);
        }
        if add_source(&remote_addr, Some(name), family, type_, params, pool_id, conf_id) != Status::Success {
            return (Status::TooManySources, conf_id);
        }
    }

    (Status::UnresolvedName, conf_id)
}

/// `NSR_SetSourceResolvingEndHandler()`.
pub fn set_source_resolving_end_handler(handler: Option<fn()>) {
    st(|s| s.resolving_end_handler = handler);
}

/// `NSR_ResolveSources()`.
pub fn resolve_sources() {
    // Try to resolve unresolved sources now
    let (any, resolving, resolving_id) =
        st(|s| (!s.unresolved_sources.is_empty(), s.resolving_source.is_some(), s.resolving_id));
    if any {
        // Allow only one resolving to be running at a time
        if !resolving {
            if resolving_id != 0 {
                sched::remove_timeout(resolving_id);
                st(|s| {
                    s.resolving_id = 0;
                    s.resolving_interval -= 1;
                });
            }
            resolve_sources_now();
        } else {
            // Try again as soon as the current resolving ends
            st(|s| s.resolving_restart = true);
        }
    } else {
        // No unresolved sources, we are done
        if let Some(h) = st(|s| s.resolving_end_handler) {
            h();
        }
    }
}

/// `NSR_StartSources()`.
pub fn start_sources() {
    for (addr, data) in all_records() {
        if util::is_ip_real(&addr.ip_addr) {
            ntp_core::start_instance(&data);
        }
    }
}

/// `NSR_AutoStartSources()`.
pub fn auto_start_sources() {
    st(|s| s.auto_start_sources = true);
}

/// `clean_source_record()`: the record taken out of the table, with its instance
/// destroyed.
fn clean_source_record(slot: usize) {
    let record = st(|s| {
        let record = s.records[slot].take().expect("a source record");

        if record.pool_id != INVALID_POOL {
            let pool = &mut s.pools[record.pool_id as usize];

            pool.sources -= 1;
            if !util::is_ip_real(&record.remote_addr.ip_addr) {
                pool.unresolved_sources -= 1;
            }
            if !record.tentative {
                pool.confirmed_sources -= 1;
            }
            if pool.max_sources > pool.sources {
                pool.max_sources = pool.sources;
            }
        }
        record
    });

    ntp_core::destroy_instance(&record.data);

    st(|s| s.n_sources -= 1);
}

/// `NSR_RemoveSource()`: remove the source with the IP address (whatever the
/// port).
pub fn remove_source(address: &IpAddr) -> Status {
    let (found, slot) = st(|s| {
        assert!(s.initialised);
        find_slot(s, address)
    });
    if !found {
        return Status::NoSuchSource;
    }

    st(|s| log_source(s, s.records[slot].as_ref().expect("a source record"), false, false));
    clean_source_record(slot);

    // Rehash the table to make sure there are no broken probe sequences. This is
    // costly, but it's not expected to happen frequently.
    st(rehash_records);

    Status::Success
}

/// `NSR_RemoveSourcesById()`.
pub fn remove_sources_by_id(conf_id: u32) {
    let size = st(|s| s.records.len());
    for slot in 0..size {
        let matched = st(|s| {
            let Some(r) = &s.records[slot] else { return false };
            if r.conf_id != conf_id {
                return false;
            }
            log_source(s, r, false, true);
            true
        });
        if matched {
            clean_source_record(slot);
        }
    }

    st(rehash_records);
}

/// `NSR_RemoveAllSources()`.
pub fn remove_all_sources() {
    let size = st(|s| s.records.len());
    for slot in 0..size {
        if st(|s| s.records[slot].is_some()) {
            clean_source_record(slot);
        }
    }

    st(rehash_records);
}

/// `resolve_source_replacement()`.
fn resolve_source_replacement(slot: usize, refreshment: bool) {
    let resolving = st(|s| {
        let now = sched::get_last_event_mono_time();
        let r = s.records[slot].as_mut().expect("a source record");

        debug_log!(
            if refreshment { "refreshing " } else { "trying to replace " },
            util::ip_to_string(&r.remote_addr.ip_addr),
            " (",
            &r.name,
            ")"
        );

        r.last_resolving = now;

        let us = UnresolvedSource {
            id: 0,
            name: r.name.clone(),
            family: r.family,
            // Ignore the order of addresses from the resolver to not get stuck
            // with a pair of unreachable or otherwise unusable servers (e.g.
            // falsetickers) in case the order doesn't change, or a group of
            // servers if they are ordered by IP family
            random_order: true,
            refreshment,
            pool_id: INVALID_POOL,
            address: r.remote_addr,
        };

        append_unresolved_source(s, us);
        s.resolving_source.is_some()
    });

    // Don't restart resolving round if already running
    if !resolving {
        resolve_sources();
    }
}

/// `NSR_HandleBadSource()`.
pub fn handle_bad_source(address: &IpAddr) {
    let (found, slot) = st(|s| find_slot(s, address));
    if !found {
        return;
    }

    // Don't try to replace a source specified by an IP address unless the address
    // changed since the source was added (e.g. by NTS-KE)
    let fixed = st(|s| {
        let r = s.records[slot].as_ref().expect("a source record");
        util::string_to_ip(&r.name).is_some_and(|ip| util::compare_ips(&r.remote_addr.ip_addr, &ip, None) == 0)
    });
    if fixed {
        return;
    }

    // Don't resolve names too frequently
    let now = sched::get_last_event_mono_time();
    if now < st(|s| s.next_replacement) {
        debug_log!("replacement postponed");
        return;
    }

    let mut b = [0u8; 4];
    util::get_random_bytes(&mut b);
    let rnd = u32::from_ne_bytes(b);
    st(|s| {
        s.next_replacement =
            now + (rnd as f64 / u32::MAX as f64) * (RESOLVE_INTERVAL_UNIT * (1 << MAX_REPLACEMENT_INTERVAL)) as f64;
    });

    resolve_source_replacement(slot, false);
}

/// `maybe_refresh_source()`.
fn maybe_refresh_source() {
    let min_interval = conf::with(|c| c.refresh);

    let now = sched::get_last_event_mono_time();
    let oldest = st(|s| {
        if min_interval <= 0 || now < s.last_refreshment + min_interval as f64 {
            return None;
        }

        s.last_refreshment = now;

        let mut oldest: Option<(usize, f64)> = None;
        for (slot, r) in s.records.iter().enumerate() {
            let Some(r) = r else { continue };
            if util::is_string_ip(&r.name) {
                continue;
            }

            if oldest.is_none_or(|(_, last)| last > r.last_resolving) {
                oldest = Some((slot, r.last_resolving));
            }
        }

        let (slot, last_resolving) = oldest?;

        // Check if the name wasn't already resolved in the last interval
        if now < last_resolving + min_interval as f64 {
            s.last_refreshment = last_resolving;
            return None;
        }

        Some(slot)
    });

    if let Some(slot) = oldest {
        resolve_source_replacement(slot, true);
    }
}

/// `NSR_RefreshAddresses()`.
pub fn refresh_addresses() {
    let size = st(|s| s.records.len());
    for slot in 0..size {
        if st(|s| s.records[slot].is_some()) {
            resolve_source_replacement(slot, true);
        }
    }
}

/// `remove_pool_sources()`.
fn remove_pool_sources(pool_id: i32, tentative: bool, unresolved: bool) {
    let size = st(|s| s.records.len());
    let mut removed = 0;
    for slot in 0..size {
        let matched = st(|s| {
            let Some(r) = &s.records[slot] else { return false };
            if r.pool_id != pool_id
                || (tentative && !r.tentative)
                || (unresolved && util::is_ip_real(&r.remote_addr.ip_addr))
            {
                return false;
            }

            debug_log!(
                "removing ",
                if tentative { "tentative " } else { "" },
                "source ",
                util::ip_to_string(&r.remote_addr.ip_addr)
            );
            true
        });
        if matched {
            clean_source_record(slot);
            removed += 1;
        }
    }

    if removed > 0 {
        st(rehash_records);
    }
}

/// The instance of the source with the IP address.
fn find_instance(address: &IpAddr) -> Option<NcrInstance> {
    st(|s| {
        let (found, slot) = find_slot(s, address);
        found.then(|| s.records[slot].as_ref().expect("a source record").data.clone())
    })
}

/// `NSR_GetLocalRefid()`: the local reference ID of the source (0: not found).
pub fn get_local_refid(address: &IpAddr) -> u32 {
    find_instance(address).map_or(0, |data| ntp_core::get_local_refid(&data))
}

/// `NSR_GetName()`: the name of the source (`None`: not found).
pub fn get_name(address: &IpAddr) -> Option<Vec<u8>> {
    st(|s| {
        let (found, slot) = find_slot(s, address);
        found.then(|| s.records[slot].as_ref().expect("a source record").name.clone())
    })
}

/// The mode of a packet (`NTP_LVM_TO_MODE()`), if it has a byte.
fn packet_mode(message: &[u8]) -> i32 {
    message.first().map_or(0, |&lvm| ntp::lvm_to_mode(lvm))
}

/// `NSR_ProcessRx()`: a packet from the network, possibly with an authentication
/// tail.
pub fn process_rx(remote_addr: &IpSockAddr, local_addr: &LocalAddress, rx_ts: &LocalTimestamp, message: &[u8]) {
    assert!(st(|s| s.initialised));

    // Avoid unnecessary lookup if the packet cannot be a response from our
    // source. Otherwise, it must match both IP address and port number.
    let slot = if packet_mode(message) != ntp::MODE_CLIENT {
        st(|s| {
            let (found, slot) = find_slot2(s, remote_addr);
            (found == 2).then_some(slot)
        })
    } else {
        None
    };

    let Some(slot) = slot else {
        ntp_core::process_rx_unknown(remote_addr, local_addr, rx_ts, message);
        return;
    };

    let data = record_data(slot);
    if !ntp_core::process_rx_known(&data, local_addr, rx_ts, message) {
        return;
    }

    let remove_pool = st(|s| {
        let r = s.records[slot].as_mut().expect("a source record");
        if !r.tentative {
            return None;
        }

        // This was the first good reply from the source
        r.tentative = false;

        if r.pool_id == INVALID_POOL {
            return None;
        }
        let pool_id = r.pool_id;
        let pool = &mut s.pools[pool_id as usize];
        pool.confirmed_sources += 1;

        debug_log!("pool ", &r.name, " has ", pool.confirmed_sources, " confirmed sources");

        // If the number of sources from the pool reached the configured maximum,
        // remove the remaining tentative sources
        (pool.confirmed_sources >= pool.max_sources).then_some(pool_id)
    });
    if let Some(pool_id) = remove_pool {
        remove_pool_sources(pool_id, true, false);
    }

    maybe_refresh_source();
}

/// `NSR_ProcessTx()`.
pub fn process_tx(remote_addr: &IpSockAddr, local_addr: &LocalAddress, tx_ts: &LocalTimestamp, message: &[u8]) {
    // Avoid unnecessary lookup if the packet cannot be a request to our source.
    // Otherwise, it must match both IP address and port number.
    let slot = if packet_mode(message) != ntp::MODE_SERVER {
        st(|s| {
            let (found, slot) = find_slot2(s, remote_addr);
            (found == 2).then_some(slot)
        })
    } else {
        None
    };

    match slot {
        Some(slot) => ntp_core::process_tx_known(&record_data(slot), local_addr, tx_ts, message),
        None => ntp_core::process_tx_unknown(remote_addr, local_addr, tx_ts, message),
    }
}

/// `slew_sources()`.
fn slew_sources(_raw: &Timespec, cooked: &Timespec, dfreq: f64, doffset: f64, change_type: ChangeType) {
    for (_, data) in all_records() {
        if change_type == ChangeType::UnknownStep {
            ntp_core::reset_instance(&data);
            ntp_core::reset_poll(&data);
        } else {
            ntp_core::slew_times(&data, cooked, dfreq, doffset);
        }
    }
}

/// `NSR_SetConnectivity()`: whether any source matched.
pub fn set_connectivity(mask: &IpAddr, address: &IpAddr, connectivity: Connectivity) -> bool {
    if connectivity != Connectivity::Offline {
        resolve_sources();
    }

    let mut any = false;
    let mut syncpeer = None;
    for (addr, data) in all_records() {
        // Ignore SRC_MAYBE_ONLINE connectivity change for unspecified unresolved
        // sources as they would always end up in the offline state
        if (address.family == IPADDR_UNSPEC
            && (connectivity != Connectivity::MaybeOnline || util::is_ip_real(&addr.ip_addr)))
            || util::compare_ips(&addr.ip_addr, address, Some(mask)) == 0
        {
            any = true;
            if ntp_core::is_sync_peer(&data) {
                syncpeer = Some(data);
                continue;
            }
            ntp_core::set_connectivity(&data, connectivity);
        }
    }

    // Set the sync peer last to avoid unnecessary reference switching
    if let Some(data) = syncpeer {
        ntp_core::set_connectivity(&data, connectivity);
    }

    any
}

/// `NSR_ModifyMinpoll()` and the other `NSR_Modify*()`: whether the source was
/// found.
pub fn modify(address: &IpAddr, f: impl FnOnce(&NcrInstance)) -> bool {
    match find_instance(address) {
        Some(data) => {
            f(&data);
            true
        }
        None => false,
    }
}

/// `NSR_InitiateSampleBurst()`: whether any source matched.
pub fn initiate_sample_burst(n_good_samples: i32, n_total_samples: i32, mask: &IpAddr, address: &IpAddr) -> bool {
    let mut any = false;
    for (addr, data) in all_records() {
        if address.family == IPADDR_UNSPEC || util::compare_ips(&addr.ip_addr, address, Some(mask)) == 0 {
            any = true;
            ntp_core::initiate_sample_burst(&data, n_good_samples, n_total_samples);
        }
    }

    any
}

/// `NSR_ReportSource()`: the poll and the mode of the source report.
pub fn report_source(ip_addr: &IpAddr) -> Option<(i32, i32)> {
    find_instance(ip_addr).map(|data| ntp_core::report_source(&data))
}

/// `NSR_GetAuthReport()`.
pub fn get_auth_report(address: &IpAddr) -> Option<crate::ntp_auth::AuthReport> {
    find_instance(address).map(|data| ntp_core::get_auth_report(&data))
}

/// `NSR_GetNTPReport()`: the report of the source with the remote address.
pub fn get_ntp_report(remote_addr: &IpAddr) -> Option<NtpReport> {
    find_instance(remote_addr).map(|data| ntp_core::get_ntp_report(&data))
}

/// `RPT_ActivityReport`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ActivityReport {
    pub online: i32,
    pub offline: i32,
    pub burst_online: i32,
    pub burst_offline: i32,
    pub unresolved: i32,
}

/// `NSR_GetActivityReport()`.
pub fn get_activity_report() -> ActivityReport {
    let mut report = ActivityReport::default();

    for (addr, data) in all_records() {
        if !util::is_ip_real(&addr.ip_addr) {
            report.unresolved += 1;
        } else {
            ntp_core::increment_activity_counters(&data, &mut report);
        }
    }

    report
}

/// `NSR_DumpAuthData()`.
pub fn dump_auth_data() {
    for (_, data) in all_records() {
        ntp_core::dump_auth_data(&data);
    }
}
