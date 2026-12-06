//! `nameserv.c`: names to addresses with `getaddrinfo()`, and back.

use crate::addressing::{IPADDR_INET4, IPADDR_INET6, IPADDR_UNSPEC, IpAddr};
use crate::sys::{self, AddrInfo};
use crate::util;
use std::sync::atomic::{AtomicU16, Ordering};

/// `DNS_Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Success,
    TryAgain,
    Failure,
}

/// `DNS_MAX_ADDRESSES`.
pub const DNS_MAX_ADDRESSES: usize = 16;

// Shared with the resolving thread, as C's static int is.
static ADDRESS_FAMILY: AtomicU16 = AtomicU16::new(IPADDR_UNSPEC);

/// `DNS_SetAddressFamily()`.
pub fn set_address_family(family: u16) {
    ADDRESS_FAMILY.store(family, Ordering::Relaxed);
}

/// `DNS_Name2IPAddress()`: the status and `max_addrs` addresses (unused ones with
/// family `IPADDR_UNSPEC`).
pub fn name2ipaddress(name: &[u8], max_addrs: usize) -> (Status, Vec<IpAddr>) {
    let address_family = ADDRESS_FAMILY.load(Ordering::Relaxed);
    let max_addrs = max_addrs.min(DNS_MAX_ADDRESSES);
    let mut ip_addrs = vec![IpAddr::unspec(); max_addrs];

    // Avoid calling getaddrinfo() if the name is an IP address
    if let Some(ip) = util::string_to_ip(name) {
        if address_family != IPADDR_UNSPEC && ip.family != address_family {
            return (Status::Failure, ip_addrs);
        }
        if max_addrs >= 1 {
            ip_addrs[0] = ip;
        }
        return (Status::Success, ip_addrs);
    }

    let family = match address_family {
        IPADDR_INET4 => libc::AF_INET,
        IPADDR_INET6 => libc::AF_INET6,
        _ => libc::AF_UNSPEC,
    };

    // FORCE_DNSRETRY: every failure may be temporary.
    let Ok(res) = sys::getaddrinfo(name, family) else { return (Status::TryAgain, ip_addrs) };

    let mut i = 0;
    for ai in res {
        if i >= max_addrs {
            break;
        }
        match ai {
            AddrInfo::V4(a) => {
                if address_family != IPADDR_UNSPEC && address_family != IPADDR_INET4 {
                    continue;
                }
                ip_addrs[i] = IpAddr::v4(a);
                i += 1;
            }
            AddrInfo::V6 { addr, scope_id } => {
                if address_family != IPADDR_UNSPEC && address_family != IPADDR_INET6 {
                    continue;
                }
                // Don't return an address that would lose a scope ID
                if scope_id != 0 {
                    continue;
                }
                ip_addrs[i] = IpAddr::v6(addr);
                i += 1;
            }
            AddrInfo::Other => {}
        }
    }

    let ok = max_addrs == 0 || ip_addrs[0].family != IPADDR_UNSPEC;
    (if ok { Status::Success } else { Status::Failure }, ip_addrs)
}
