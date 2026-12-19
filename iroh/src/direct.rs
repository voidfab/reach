//! The gateway's direct LAN addresses in an invitation, so a client on the same network pairs
//! without the relay.
//!
//! The order problem it solves: the fleet relay admits only allow-listed keys, and a new client's key is unknown until
//! it pairs, so a relay-only invitation cannot pair a new client
//! until someone allow-lists its key by hand. An invitation that also names the helper's private IPv4 addresses lets
//! a client on the home network dial the helper directly; once it is paired, the helper's allow-list sync
//! ([`crate::allowlist`]) adds its key, and later connections may use the relay.
//!
//! Only private IPv4 addresses travel (10/8, 172.16/12, 192.168/16): never a public, loopback, CGNAT or IPv6 address.
//! At most [`MAX_DIRECT`] of them. The running helper answers them on its control socket (`addrs`); `invite` asks and
//! leaves them out when no helper answers. The text form is `a.b.c.d-port`, joined by `,`, so the invitation's `:`
//! fields stay unambiguous.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::str::FromStr;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

pub use crate::settings::DEFAULT_HELPER_PORT;

/// The most direct addresses one invitation carries.
pub const MAX_DIRECT: usize = 4;

/// Resolve `[reach] helper_port`: `None` defaults to [`DEFAULT_HELPER_PORT`], `Some(0)` selects ephemeral.
pub fn validate_helper_port(port: Option<u16>) -> u16 {
    port.unwrap_or(DEFAULT_HELPER_PORT)
}

/// An IPv4 CIDR network for subnet-scoped direct-dial checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Net {
    network: u32,
    mask: u32,
}

impl Ipv4Net {
    pub fn new(network: Ipv4Addr, prefix_len: u8) -> Option<Self> {
        if prefix_len > 32 {
            return None;
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        };
        Some(Self {
            network: u32::from(network) & mask,
            mask,
        })
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.network
    }
}

impl FromStr for Ipv4Net {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (ip_str, prefix_str) = text.split_once('/').ok_or("missing CIDR prefix")?;
        let ip: Ipv4Addr = ip_str.parse().map_err(|_| "invalid IPv4 address")?;
        let prefix: u8 = prefix_str.parse().map_err(|_| "invalid prefix length")?;
        Self::new(ip, prefix).ok_or("prefix length out of range")
    }
}

/// True for a safe local/private/loopback/CGNAT direct hint (never internet or port 0).
pub fn is_nearby_addr(addr: &SocketAddr) -> bool {
    crate::discover::nearby(addr)
}

/// Private RFC 1918 IPv4 home addresses are dialed only when this host shares a matching subnet.
pub fn is_dialable_from(addr: &SocketAddr, local_networks: &[Ipv4Net]) -> bool {
    if !is_nearby_addr(addr) {
        return false;
    }
    if local_networks.is_empty() {
        return true;
    }
    if let IpAddr::V4(v4) = addr.ip().to_canonical() {
        if v4.is_private() && !v4.is_loopback() && !v4.is_link_local() {
            return local_networks.iter().any(|net| net.contains(v4));
        }
    }
    true
}

/// Canonicalize, deduplicate, and cap direct addresses to safe nearby IP endpoints.
pub fn filter_nearby_addrs(
    addrs: impl IntoIterator<Item = SocketAddr>,
    limit: usize,
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for addr in addrs {
        if !is_nearby_addr(&addr) {
            continue;
        }
        let canonical = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        if !out.contains(&canonical) {
            out.push(canonical);
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

/// True for an address a LAN peer can dial: private IPv4 (RFC 1918) with a port.
pub fn is_lan(addr: &SocketAddr) -> bool {
    match addr {
        SocketAddr::V4(v4) => v4.port() != 0 && v4.ip().is_private(),
        SocketAddr::V6(_) => false,
    }
}

/// The LAN addresses among `addrs`, deduplicated in order, at most [`MAX_DIRECT`].
pub fn lan_only<'a>(addrs: impl IntoIterator<Item = &'a SocketAddr>) -> Vec<SocketAddrV4> {
    let mut out: Vec<SocketAddrV4> = Vec::new();
    for addr in addrs {
        if let (true, SocketAddr::V4(v4)) = (is_lan(addr), addr) {
            if !out.contains(v4) {
                out.push(*v4);
            }
        }
        if out.len() == MAX_DIRECT {
            break;
        }
    }
    out
}

/// The IPv4 addresses with a port among `addrs`, deduplicated in order, at most [`MAX_DIRECT`]: what an invitation and
/// `gateway.json` carry (the LAN filter is [`lan_only`], applied where an invitation is minted).
pub fn v4_only<'a>(addrs: impl IntoIterator<Item = &'a SocketAddr>) -> Vec<SocketAddrV4> {
    let mut out: Vec<SocketAddrV4> = Vec::new();
    for addr in addrs {
        if let SocketAddr::V4(v4) = addr {
            if v4.port() != 0 && !out.contains(v4) {
                out.push(*v4);
            }
        }
        if out.len() == MAX_DIRECT {
            break;
        }
    }
    out
}

/// `a.b.c.d-port,a.b.c.d-port`.
pub fn encode(addrs: &[SocketAddrV4]) -> String {
    addrs
        .iter()
        .map(|a| format!("{}-{}", a.ip(), a.port()))
        .collect::<Vec<_>>()
        .join(",")
}

/// The inverse of [`encode`]; any IPv4 with a nonzero port (a test names loopback), at most [`MAX_DIRECT`], never
/// empty. `None` for anything else.
pub fn decode(text: &str) -> Option<Vec<SocketAddrV4>> {
    let mut out = Vec::new();
    for part in text.split(',') {
        let (ip, port) = part.split_once('-')?;
        let ip: Ipv4Addr = ip.parse().ok()?;
        let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
        out.push(SocketAddrV4::new(ip, port));
    }
    (!out.is_empty() && out.len() <= MAX_DIRECT).then_some(out)
}

/// Ask a running helper for its private LAN addresses (for a version 2 invitation); Ok(None) when
/// no helper listens, Ok(Some(empty)) when it has none.
pub async fn poke_addrs(
    store: &crate::pairing::Store,
) -> std::io::Result<Option<Vec<std::net::SocketAddrV4>>> {
    let path = store.control_socket();
    let stream = match tokio::net::UnixStream::connect(&path).await {
        Ok(stream) => stream,
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None)
        }
        Err(err) => return Err(err),
    };
    let (read, mut write) = stream.into_split();
    write.write_all(b"addrs\n").await?;
    let mut line = String::new();
    BufReader::new(read).take(256).read_line(&mut line).await?;
    let text = line
        .trim_end()
        .strip_prefix("ok")
        .ok_or_else(|| std::io::Error::other("the helper's addresses are unreadable"))?
        .trim();
    if text.is_empty() {
        return Ok(Some(Vec::new()));
    }
    crate::direct::decode(text)
        .map(Some)
        .ok_or_else(|| std::io::Error::other("the helper's addresses are unreadable"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    /// A private IPv4 fixture, written as octets so no network number is spelled out.
    fn v4(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::from((ip, port))
    }

    #[test]
    fn only_private_ipv4_with_a_port_is_lan() {
        assert!(is_lan(&v4([192, 168, 77, 20], 7842)));
        assert!(is_lan(&v4([10, 20, 30, 4], 1)));
        assert!(is_lan(&v4([172, 20, 3, 4], 9)));
        assert!(!is_lan(&sa("127.0.0.1:7842")));
        assert!(!is_lan(&v4([100, 64, 0, 1], 7842)));
        assert!(!is_lan(&sa("8.8.8.8:53")));
        assert!(!is_lan(&v4([192, 168, 77, 20], 0)));
        assert!(!is_lan(&sa("[fd00::1]:7842")));
    }

    #[test]
    fn lan_only_dedupes_and_caps() {
        let addrs: Vec<SocketAddr> = vec![
            sa("127.0.0.1:1"),
            v4([192, 168, 77, 2], 5),
            v4([192, 168, 77, 2], 5),
            v4([10, 20, 30, 1], 5),
            v4([10, 20, 30, 2], 5),
            v4([10, 20, 30, 3], 5),
            v4([10, 20, 30, 4], 5),
        ];
        let lan = lan_only(&addrs);
        assert_eq!(lan.len(), MAX_DIRECT);
        assert_eq!(SocketAddr::V4(lan[0]), v4([192, 168, 77, 2], 5));
    }

    #[test]
    fn the_text_form_round_trips_and_refuses_junk() {
        let addrs = vec![
            "192.0.2.2:7842".parse().unwrap(),
            "198.51.100.3:9".parse().unwrap(),
        ];
        let text = encode(&addrs);
        assert_eq!(text, "192.0.2.2-7842,198.51.100.3-9");
        assert_eq!(decode(&text).unwrap(), addrs);
        for bad in [
            "",
            "1.2.3.4",
            "1.2.3.4-0",
            "1.2.3-4",
            "x-1",
            "1.2.3.4-1,",
            "[::1]-4",
        ] {
            assert!(decode(bad).is_none(), "{bad}");
        }
        assert!(decode("1.1.1.1-1,1.1.1.2-1,1.1.1.3-1,1.1.1.4-1,1.1.1.5-1").is_none());
    }
}
