//! Discovery for the iroh adapter: the helper's DNS-SD record, and which found addresses a
//! paired client's dial may take.
//!
//! - [`advertise`]: the record for a bound helper endpoint: its IPv4 UDP port and its key's public tag
//!   ([`reach_core::PeerId::tag`]). Held while the helper serves.
//! - [`nearby`]: the addresses a found hint may name. A record on the local network is unsigned, so a hint may
//!   only send a dial to an address on a local network, never to one across the internet.
//!
//! A found address is never trust: the dial names the gateway's key and the handshake proves it.

use std::net::SocketAddr;

use iroh::Endpoint;
pub use reach_core::session::discovery::DNSSD;
pub use reach_dnssd::{Advertised, DnsSd, DnsSdError, Interface, Record};

use crate::attest::peer_id;

/// Why a helper is not advertised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotAdvertised {
    /// The helper has no IP transport (relay only, or the same-host socket alone): there is no port to name.
    NoPort,
    Refused(DnsSdError),
}

impl std::fmt::Display for NotAdvertised {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotAdvertised::NoPort => f.write_str("the helper has no UDP port to name"),
            NotAdvertised::Refused(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for NotAdvertised {}

/// The record `endpoint` advertises: its IPv4 port (the port both families share when `helper_port` pins one) and
/// its key's tag.
pub fn record(endpoint: &Endpoint) -> Result<Record, NotAdvertised> {
    let sockets = endpoint.bound_sockets();
    let port = sockets
        .iter()
        .find(|addr| addr.is_ipv4())
        .or_else(|| sockets.first())
        .map(SocketAddr::port)
        .filter(|port| *port != 0)
        .ok_or(NotAdvertised::NoPort)?;
    Record::new(port, &peer_id(endpoint.id()).tag()).map_err(NotAdvertised::Refused)
}

/// Advertise `endpoint` on `interface` until the returned value is dropped.
pub fn advertise(endpoint: &Endpoint, interface: Interface) -> Result<Advertised, NotAdvertised> {
    reach_dnssd::advertise(&record(endpoint)?, interface).map_err(NotAdvertised::Refused)
}

/// Whether a found hint may send a dial to `addr`: a private, link-local, unique-local, carrier-NAT or loopback
/// address with a port.
pub fn nearby(addr: &SocketAddr) -> bool {
    addr.port() != 0
        && matches!(
            crate::path_log::class_of(addr),
            "lan" | "loopback" | "link-local" | "link-local-v6" | "ula-v6" | "cgnat"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_found_hint_may_only_name_an_address_on_a_local_network() {
        // Private IPv4 fixtures are written as octets so no network number is spelled out.
        for near in [[192, 168, 77, 20], [10, 20, 30, 4], [100, 64, 0, 2]] {
            let near = SocketAddr::from((near, 7843));
            assert!(nearby(&near), "{near}");
        }
        assert!(!nearby(&SocketAddr::from(([192, 168, 77, 20], 0))));
        for near in [
            "127.0.0.1:7843",
            "169.254.3.4:7843",
            "[fd00::1]:7843",
            "[fe80::1]:7843",
        ] {
            assert!(nearby(&near.parse().unwrap()), "{near}");
        }
        for far in ["8.8.8.8:7843", "[2001:db8::1]:7843", "0.0.0.0:7843"] {
            assert!(!nearby(&far.parse().unwrap()), "{far}");
        }
    }
}
