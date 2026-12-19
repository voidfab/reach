//! Advertise only the addresses this host answers from.
//!
//! A Mac with two IPv4 addresses on one network (wifi and ethernet) answers from the address its
//! routing table prefers for that subnet, whichever of the two a datagram was written to. iroh's QUIC server drops
//! what arrives from another local address until the handshake is confirmed, so a client that fans its first datagram
//! out to both addresses can meet a handshake that never finishes (most cold dials from a phone in a measured
//! run stood deaf for 0.4 to 0.9 s, until the phone's own steer dialed again with the address that answered).
//!
//! The fix is at the source: an address whose own subnet is routed out by another local address is not advertised.
//! "Which address would the kernel answer from" is asked of the kernel itself: a connected (never written) UDP socket
//! toward a neighbor in the address's subnet names the source address the route picks. Where that is not the
//! address, the address is left out of invitations, `gateway.json` and blob tickets.
//!
//! [`answerable`] is the pure rule (the kernel's answer is a closure, so tests fake it); [`lan_answering`] is the rule
//! over this host's real interfaces. An address the host does not list, or a question the kernel cannot answer, is
//! kept: the filter only ever removes an address it can show is deaf.

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

/// One local IPv4 address with its subnet mask, as the interface table lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Local {
    pub ip: Ipv4Addr,
    pub mask: Ipv4Addr,
}

/// A neighbor address in `local`'s subnet that is not `local` itself (the network address plus one, or plus two when
/// that is the address); `None` for a /31 or /32, which has no neighbor to ask about.
fn neighbor(local: Local) -> Option<Ipv4Addr> {
    let ip = u32::from(local.ip);
    let mask = u32::from(local.mask);
    if mask.count_ones() > 30 || mask.leading_ones() != mask.count_ones() {
        return None;
    }
    let network = ip & mask;
    let broadcast = network | !mask;
    [network + 1, network + 2]
        .into_iter()
        .find(|n| *n != ip && *n != broadcast)
        .map(Ipv4Addr::from)
}

/// `addrs` without the ones the host would not answer from. `locals` is the interface table; `source_for(peer)` is the
/// source address the kernel picks for a datagram to `peer` (None when it cannot say). Order and ports are kept.
pub fn answerable(
    addrs: Vec<SocketAddrV4>,
    locals: &[Local],
    source_for: impl Fn(Ipv4Addr) -> Option<Ipv4Addr>,
) -> Vec<SocketAddrV4> {
    addrs
        .into_iter()
        .filter(|addr| {
            let Some(local) = locals.iter().find(|l| l.ip == *addr.ip()) else {
                return true;
            };
            let Some(peer) = neighbor(*local) else {
                return true;
            };
            source_for(peer).is_none_or(|source| source == *addr.ip())
        })
        .collect()
}

/// The source address the kernel's route picks for a datagram to `peer`: a UDP socket is connected and asked for its
/// own address; nothing is sent.
pub fn kernel_source(peer: Ipv4Addr) -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((peer, 9)).ok()?;
    match socket.local_addr().ok()? {
        std::net::SocketAddr::V4(v4) => Some(*v4.ip()),
        std::net::SocketAddr::V6(_) => None,
    }
}

/// This host's up IPv4 interface addresses with their masks (empty when the table cannot be read).
pub fn local_v4() -> Vec<Local> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list it owns; every node is read only while the list is alive and the
    // list is freed once with freeifaddrs. Each sockaddr is read as a sockaddr_in only after its family says AF_INET.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return out;
        }
        let mut node = head;
        while !node.is_null() {
            let entry = &*node;
            node = entry.ifa_next;
            let up = entry.ifa_flags & (libc::IFF_UP as libc::c_uint) != 0;
            if !up || entry.ifa_addr.is_null() || entry.ifa_netmask.is_null() {
                continue;
            }
            if i32::from((*entry.ifa_addr).sa_family) != libc::AF_INET {
                continue;
            }
            let ip = &*(entry.ifa_addr as *const libc::sockaddr_in);
            let mask = &*(entry.ifa_netmask as *const libc::sockaddr_in);
            out.push(Local {
                ip: Ipv4Addr::from(u32::from_be(ip.sin_addr.s_addr)),
                mask: Ipv4Addr::from(u32::from_be(mask.sin_addr.s_addr)),
            });
        }
        libc::freeifaddrs(head);
    }
    out
}

/// [`answerable`] over this host's interfaces and routing table.
pub fn lan_answering(addrs: Vec<SocketAddrV4>) -> Vec<SocketAddrV4> {
    answerable(addrs, &local_v4(), kernel_source)
}

#[cfg(test)]
#[path = "answering_tests.rs"]
mod tests;
