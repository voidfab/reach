//! Which path one fetch's connection traveled, for the receipt. A live sync between two Macs (a few hundred MB)
//! once ran at under 1 MB/s and nothing said whether the bytes went direct over the LAN or through the relay.
//!
//! A [`PathWatch`] follows the connection's path events from the dial to the close: which path iroh selected (direct
//! IP, relay or a custom transport), the UDP bytes each kind received (from a closed path's last statistics and the
//! open paths' live ones at the end) and the selected path's round-trip time when the transfer ended. The result is a
//! [`PathReceipt`]: kinds, a coarse address class, counts and the index of the dialed direct address that carried it,
//! never an address (receipts carry no address).

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use iroh::endpoint::{Connection, PathEvent};
use iroh::TransportAddr;
use n0_future::StreamExt;

use super::PathReceipt;

#[derive(Debug, Default, Clone)]
struct Tally {
    direct_bytes: u64,
    relay_bytes: u64,
    direct_selected: bool,
    lagged: bool,
}

/// Follows one connection's paths until [`PathWatch::finish`].
pub(super) struct PathWatch {
    tally: Arc<Mutex<Tally>>,
    task: tokio::task::JoinHandle<()>,
    dialed: Vec<SocketAddr>,
}

fn canonical(addr: &SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// "lan" (private IPv4), "loopback", "link-local", "cgnat", "ipv6" or "public": the class of a direct path's remote
/// address, which is all a receipt says about it.
pub fn class_of(addr: &SocketAddr) -> &'static str {
    match canonical(addr).ip() {
        IpAddr::V4(v4) if v4.is_loopback() => "loopback",
        IpAddr::V4(v4) if v4.is_private() => "lan",
        IpAddr::V4(v4) if v4.is_link_local() => "link-local",
        IpAddr::V4(v4) if v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64 => "cgnat",
        IpAddr::V4(_) => "public",
        IpAddr::V6(v6) if v6.is_loopback() => "loopback",
        IpAddr::V6(_) => "ipv6",
    }
}

impl PathWatch {
    /// Start following `conn`; `dialed` is the direct-address list the dial was given, in its order.
    pub(super) fn start(conn: &Connection, dialed: Vec<SocketAddr>) -> PathWatch {
        let tally = Arc::new(Mutex::new(Tally::default()));
        let mut events = conn.path_events();
        let shared = tally.clone();
        let task = tokio::spawn(async move {
            while let Some(event) = events.next().await {
                let Ok(mut tally) = shared.lock() else {
                    return;
                };
                match event {
                    PathEvent::Selected { remote_addr, .. } if remote_addr.is_ip() => {
                        tally.direct_selected = true;
                    }
                    PathEvent::Closed {
                        remote_addr,
                        last_stats,
                        ..
                    } => match remote_addr {
                        TransportAddr::Ip(_) => tally.direct_bytes += last_stats.udp_rx.bytes,
                        TransportAddr::Relay(_) => tally.relay_bytes += last_stats.udp_rx.bytes,
                        _ => {}
                    },
                    PathEvent::Lagged { .. } => tally.lagged = true,
                    _ => {}
                }
            }
        });
        PathWatch {
            tally,
            task,
            dialed: dialed.iter().map(canonical).collect(),
        }
    }

    /// Stop following and read the receipt, before the connection closes (a closed connection lists no path).
    pub(super) fn finish(self, conn: &Connection) -> PathReceipt {
        self.task.abort();
        let tally = self.tally.lock().map(|t| t.clone()).unwrap_or_default();
        let mut out = PathReceipt {
            kind: "none".into(),
            class: None,
            hint: None,
            hints: self.dialed.len(),
            rtt_ms: None,
            direct_bytes: tally.direct_bytes,
            relay_bytes: tally.relay_bytes,
            direct_selected: tally.direct_selected,
            lagged: tally.lagged,
        };
        for path in conn.paths().iter() {
            let rx = path.stats().udp_rx.bytes;
            match path.remote_addr() {
                TransportAddr::Ip(_) => out.direct_bytes += rx,
                TransportAddr::Relay(_) => out.relay_bytes += rx,
                _ => {}
            }
            if !path.is_selected() {
                continue;
            }
            out.rtt_ms = Some((path.rtt().as_secs_f64() * 10_000.0).round() / 10.0);
            match path.remote_addr() {
                TransportAddr::Ip(addr) => {
                    out.kind = "direct".into();
                    out.direct_selected = true;
                    out.class = Some(class_of(addr).into());
                    out.hint = self
                        .dialed
                        .iter()
                        .position(|d| *d == canonical(addr))
                        .map(|i| i + 1);
                }
                TransportAddr::Relay(_) => out.kind = "relay".into(),
                _ => out.kind = "custom".into(),
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_direct_path_is_named_by_its_class_only() {
        let class = |t: &str| class_of(&t.parse().unwrap());
        // Private IPv4 fixtures are written as octets so no network number is spelled out.
        let class4 = |ip: [u8; 4]| class_of(&SocketAddr::from((ip, 7842)));
        assert_eq!(class4([10, 1, 2, 3]), "lan");
        assert_eq!(class4([192, 168, 200, 0]), "lan");
        assert_eq!(class("127.0.0.1:9"), "loopback");
        assert_eq!(class("[::ffff:127.0.0.1]:9"), "loopback");
        let mapped = std::net::Ipv4Addr::from([10, 20, 30, 2]).to_ipv6_mapped();
        assert_eq!(class_of(&SocketAddr::from((mapped, 9))), "lan");
        assert_eq!(class("169.254.3.4:9"), "link-local");
        assert_eq!(class4([100, 64, 0, 1]), "cgnat");
        assert_eq!(class("8.8.8.8:53"), "public");
        assert_eq!(class("[fd00::1]:9"), "ipv6");
    }
}
