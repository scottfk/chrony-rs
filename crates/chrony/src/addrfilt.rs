//! `addrfilt.c`: tables of allowed and denied subnets, as trees stripping 4 bits
//! of the address per level.

use crate::addressing::{IPADDR_INET4, IPADDR_INET6, IPADDR_UNSPEC, IpAddr};

/// The number of bits stripped off per level of the tables.
const NBITS: u32 = 4;

/// The table size.
const TABLE_SIZE: usize = 1 << NBITS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Deny,
    Allow,
    AsParent,
}

#[derive(Debug, Clone)]
struct TableNode {
    state: State,
    extended: Option<Box<[TableNode; TABLE_SIZE]>>,
}

/// `ADF_Status`: an error for a bad subnet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadSubnet;

/// `ADF_AuthTable`.
#[derive(Debug, Clone)]
pub struct AuthTable {
    base4: TableNode,
    base6: TableNode,
}

/// `split_ip6()`.
fn split_ip6(ip: &IpAddr) -> [u32; 4] {
    let mut dst = [0u32; 4];
    for (i, d) in dst.iter_mut().enumerate() {
        *d = u32::from_be_bytes([ip.addr[i * 4], ip.addr[i * 4 + 1], ip.addr[i * 4 + 2], ip.addr[i * 4 + 3]]);
    }
    dst
}

/// `get_subnet()`.
fn get_subnet(addr: &[u32], where_: u32) -> usize {
    let off = (where_ / 32) as usize;
    let where_ = where_ % 32;
    ((addr[off] >> (32 - NBITS - where_)) & ((1 << NBITS) - 1)) as usize
}

/// `close_node()`: delete all child nodes, pruning a subnet back to one record.
fn close_node(node: &mut TableNode) {
    node.extended = None;
}

/// `open_node()`: children defaulting to the node's state.
fn open_node(node: &mut TableNode) {
    if node.extended.is_none() {
        node.extended = Some(Box::new(std::array::from_fn(|_| TableNode { state: State::AsParent, extended: None })));
    }
}

fn child(node: &mut TableNode, i: usize) -> &mut TableNode {
    if node.extended.is_none() {
        open_node(node);
    }
    &mut node.extended.as_mut().expect("opened")[i]
}

/// `set_subnet()`.
fn set_subnet(
    start_node: &mut TableNode,
    ip: &[u32],
    ip_len: i32,
    subnet_bits: i32,
    new_state: State,
    delete_children: bool,
) -> Result<(), BadSubnet> {
    let mut bits_consumed = 0u32;
    let mut bits_to_go = subnet_bits;
    let mut node = start_node;

    if subnet_bits < 0 || subnet_bits > 32 * ip_len {
        return Err(BadSubnet);
    }

    if (bits_to_go & (NBITS as i32 - 1)) == 0 {
        while bits_to_go > 0 {
            let subnet = get_subnet(ip, bits_consumed);
            node = child(node, subnet);
            bits_to_go -= NBITS as i32;
            bits_consumed += NBITS;
        }

        if delete_children {
            close_node(node);
        }
        node.state = new_state;
    } else {
        // Have to set multiple entries
        while bits_to_go >= NBITS as i32 {
            let subnet = get_subnet(ip, bits_consumed);
            node = child(node, subnet);
            bits_to_go -= NBITS as i32;
            bits_consumed += NBITS;
        }

        // How many subnet entries to set: 1->8, 2->4, 3->2
        let n = 1usize << (NBITS as i32 - bits_to_go);
        let subnet = get_subnet(ip, bits_consumed) & !(n - 1);
        assert!(subnet + n <= TABLE_SIZE);
        open_node(node);
        for this_node in node.extended.as_mut().expect("opened")[subnet..subnet + n].iter_mut() {
            if delete_children {
                close_node(this_node);
            }
            this_node.state = new_state;
        }
    }

    Ok(())
}

/// `check_ip_in_node()`.
fn check_ip_in_node(start_node: &TableNode, ip: &[u32]) -> bool {
    let mut bits_consumed = 0;
    let mut state = State::Deny;
    let mut node = start_node;

    loop {
        if node.state != State::AsParent {
            state = node.state;
        }
        match &node.extended {
            Some(ext) => {
                node = &ext[get_subnet(ip, bits_consumed)];
                bits_consumed += NBITS;
            }
            // Make decision on this node
            None => break,
        }
    }

    match state {
        State::Allow => true,
        State::Deny => false,
        State::AsParent => unreachable!(),
    }
}

/// `is_any_allowed()`.
fn is_any_allowed(node: &TableNode, parent: State) -> bool {
    let state = if node.state != State::AsParent { node.state } else { parent };
    assert!(state != State::AsParent);

    match &node.extended {
        Some(ext) => ext.iter().any(|n| is_any_allowed(n, state)),
        None => state == State::Allow,
    }
}

impl Default for AuthTable {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthTable {
    /// `ADF_CreateTable()`: nothing allowed by default.
    pub fn new() -> AuthTable {
        AuthTable {
            base4: TableNode { state: State::Deny, extended: None },
            base6: TableNode { state: State::Deny, extended: None },
        }
    }

    /// `set_subnet_()`.
    fn set(
        &mut self,
        ip_addr: &IpAddr,
        subnet_bits: i32,
        new_state: State,
        delete_children: bool,
    ) -> Result<(), BadSubnet> {
        match ip_addr.family {
            IPADDR_INET4 => set_subnet(&mut self.base4, &[ip_addr.in4()], 1, subnet_bits, new_state, delete_children),
            IPADDR_INET6 => {
                set_subnet(&mut self.base6, &split_ip6(ip_addr), 4, subnet_bits, new_state, delete_children)
            }
            IPADDR_UNSPEC => {
                // Apply to both, subnet_bits has to be 0
                if subnet_bits != 0 {
                    return Err(BadSubnet);
                }
                let ip6 = [0u32; 4];
                set_subnet(&mut self.base4, &ip6, 1, 0, new_state, delete_children)?;
                set_subnet(&mut self.base6, &ip6, 4, 0, new_state, delete_children)
            }
            _ => Err(BadSubnet),
        }
    }

    /// `ADF_Allow()`.
    pub fn allow(&mut self, ip: &IpAddr, subnet_bits: i32) -> Result<(), BadSubnet> {
        self.set(ip, subnet_bits, State::Allow, false)
    }

    /// `ADF_AllowAll()`.
    pub fn allow_all(&mut self, ip: &IpAddr, subnet_bits: i32) -> Result<(), BadSubnet> {
        self.set(ip, subnet_bits, State::Allow, true)
    }

    /// `ADF_Deny()`.
    pub fn deny(&mut self, ip: &IpAddr, subnet_bits: i32) -> Result<(), BadSubnet> {
        self.set(ip, subnet_bits, State::Deny, false)
    }

    /// `ADF_DenyAll()`.
    pub fn deny_all(&mut self, ip: &IpAddr, subnet_bits: i32) -> Result<(), BadSubnet> {
        self.set(ip, subnet_bits, State::Deny, true)
    }

    /// `ADF_IsAllowed()`.
    pub fn is_allowed(&self, ip_addr: &IpAddr) -> bool {
        match ip_addr.family {
            IPADDR_INET4 => check_ip_in_node(&self.base4, &[ip_addr.in4()]),
            IPADDR_INET6 => check_ip_in_node(&self.base6, &split_ip6(ip_addr)),
            _ => false,
        }
    }

    /// `ADF_IsAnyAllowed()`.
    pub fn is_any_allowed(&self, family: u16) -> bool {
        match family {
            IPADDR_INET4 => is_any_allowed(&self.base4, State::AsParent),
            IPADDR_INET6 => is_any_allowed(&self.base6, State::AsParent),
            _ => false,
        }
    }
}
