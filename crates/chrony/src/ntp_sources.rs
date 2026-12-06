//! `ntp_sources.c`: the NTP sources. A stratum-1 server has none until phase 4
//! ports the source records, so `find_slot2()` never finds the remote address and
//! every packet goes to `ntp_core`'s handlers of unknown sources, as in C with an
//! empty table.

use crate::addressing::{IpSockAddr, LocalAddress};
use crate::ntp_core::{self, LocalTimestamp};

/// `NSR_ProcessRx()`.
pub fn process_rx(remote_addr: &IpSockAddr, local_addr: &LocalAddress, rx_ts: &LocalTimestamp, message: &[u8]) {
    ntp_core::process_rx_unknown(remote_addr, local_addr, rx_ts, message);
}

/// `NSR_ProcessTx()`.
pub fn process_tx(remote_addr: &IpSockAddr, local_addr: &LocalAddress, tx_ts: &LocalTimestamp, message: &[u8]) {
    ntp_core::process_tx_unknown(remote_addr, local_addr, tx_ts, message);
}
