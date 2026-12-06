//! `addressing.h`: IP addresses and socket addresses as chronyd keeps them.

pub const IPADDR_UNSPEC: u16 = 0;
pub const IPADDR_INET4: u16 = 1;
pub const IPADDR_INET6: u16 = 2;
pub const IPADDR_ID: u16 = 3;

/// `IPAddr`: the union is kept as its 16 bytes. An IPv4 address or an id is the
/// `uint32_t` at the start, in host order (native-endian bytes, as in C's union).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IpAddr {
    pub addr: [u8; 16],
    pub family: u16,
    pub pad: u16,
}

impl IpAddr {
    pub fn unspec() -> IpAddr {
        IpAddr::default()
    }

    pub fn v4(a: u32) -> IpAddr {
        let mut ip = IpAddr { family: IPADDR_INET4, ..IpAddr::default() };
        ip.set_in4(a);
        ip
    }

    pub fn v6(a: [u8; 16]) -> IpAddr {
        IpAddr { addr: a, family: IPADDR_INET6, pad: 0 }
    }

    pub fn id(id: u32) -> IpAddr {
        let mut ip = IpAddr { family: IPADDR_ID, ..IpAddr::default() };
        ip.set_in4(id);
        ip
    }

    /// `addr.in4` (also `addr.id`).
    pub fn in4(&self) -> u32 {
        u32::from_ne_bytes(self.addr[..4].try_into().expect("4 bytes"))
    }

    pub fn set_in4(&mut self, a: u32) {
        self.addr[..4].copy_from_slice(&a.to_ne_bytes());
    }

    /// `addr.in6`.
    pub fn in6(&self) -> [u8; 16] {
        self.addr
    }
}

/// `INVALID_IF_INDEX`.
pub const INVALID_IF_INDEX: i32 = -1;

/// `NTP_Local_Address`: the local address, interface and socket of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LocalAddress {
    pub ip_addr: IpAddr,
    pub if_index: i32,
    pub sock_fd: i32,
}

/// `IPSockAddr` (also `NTP_Remote_Address`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IpSockAddr {
    pub ip_addr: IpAddr,
    pub port: u16,
}
