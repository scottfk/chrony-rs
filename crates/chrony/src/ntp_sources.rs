//! `ntp_sources.c`: the NTP sources. A stratum-1 server has none until phase 4
//! ports the source records, so `find_slot2()` never finds the remote address and
//! every packet goes to `ntp_core`'s handlers of unknown sources, as in C with an
//! empty table.

use crate::addressing::{IPADDR_ID, IPADDR_INET4, IPADDR_INET6, IpAddr, IpSockAddr, LocalAddress};
use crate::ntp_core::{self, LocalTimestamp};
use crate::{ntp, util};

/// `find_slot()`: the slot of a source with the address. The address is hashed
/// even though the table is empty, which draws the hash seed's random bytes on the
/// first lookup, as in C.
fn find_slot(ip_addr: &IpAddr) -> Option<usize> {
    match ip_addr.family {
        IPADDR_INET4 | IPADDR_INET6 | IPADDR_ID => {}
        _ => return None,
    }
    util::ip_to_hash(ip_addr);
    None
}

/// `NSR_HandleBadSource()`: try to replace a source (none is found).
pub fn handle_bad_source(address: &IpAddr) {
    find_slot(address);
}

/// `NSR_GetLocalRefid()`: the local reference ID of the source (0: not found).
pub fn get_local_refid(address: &IpAddr) -> u32 {
    find_slot(address);
    0
}

/// `NSR_GetName()`: the name of the source (`None`: not found).
pub fn get_name(address: &IpAddr) -> Option<Vec<u8>> {
    find_slot(address);
    None
}

/// The mode of a packet (`NTP_LVM_TO_MODE()`), if it has a byte.
fn packet_mode(message: &[u8]) -> i32 {
    message.first().map_or(0, |&lvm| ntp::lvm_to_mode(lvm))
}

/// `NSR_ProcessRx()`.
pub fn process_rx(remote_addr: &IpSockAddr, local_addr: &LocalAddress, rx_ts: &LocalTimestamp, message: &[u8]) {
    // Avoid unnecessary lookup if the packet cannot be a response from our
    // source. Otherwise, it must match both IP address and port number.
    if packet_mode(message) != ntp::MODE_CLIENT {
        find_slot(&remote_addr.ip_addr);
    }
    ntp_core::process_rx_unknown(remote_addr, local_addr, rx_ts, message);
}

/// `NSR_ProcessTx()`.
pub fn process_tx(remote_addr: &IpSockAddr, local_addr: &LocalAddress, tx_ts: &LocalTimestamp, message: &[u8]) {
    // Avoid unnecessary lookup if the packet cannot be a request to our source.
    // Otherwise, it must match both IP address and port number.
    if packet_mode(message) != ntp::MODE_SERVER {
        find_slot(&remote_addr.ip_addr);
    }
    ntp_core::process_tx_unknown(remote_addr, local_addr, tx_ts, message);
}

/// `NSR_Initialise()`.
pub fn initialise() {}

/// `NSR_Finalise()`.
pub fn finalise() {}

thread_local! {
    static RESOLVING_END_HANDLER: std::cell::Cell<Option<fn()>> = const { std::cell::Cell::new(None) };
}

/// `NSR_SetSourceResolvingEndHandler()`.
pub fn set_source_resolving_end_handler(handler: Option<fn()>) {
    RESOLVING_END_HANDLER.set(handler);
}

/// `NSR_ResolveSources()`: no unresolved sources, so resolving is done.
pub fn resolve_sources() {
    if let Some(h) = RESOLVING_END_HANDLER.get() {
        h();
    }
}

/// `NSR_StartSources()`.
pub fn start_sources() {}

/// `NSR_AutoStartSources()`.
pub fn auto_start_sources() {}

/// `NSR_RemoveAllSources()`.
pub fn remove_all_sources() {}

/// `NSR_DumpAuthData()`.
pub fn dump_auth_data() {}

/// `NSR_RefreshAddresses()`.
pub fn refresh_addresses() {}

/// `NSR_SetConnectivity()`: whether any source matched. `NSR_ResolveSources()`
/// is called first unless going offline.
pub fn set_connectivity(going_offline: bool) -> bool {
    if !going_offline {
        resolve_sources();
    }
    false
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
    ActivityReport::default()
}
