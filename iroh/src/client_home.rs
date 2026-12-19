//! A saved private home address is dialed only from its own network.
//!
//! A client's record names up to four private IPv4 addresses its gateway had at home. Away from home those numbers
//! belong to whoever runs the network the client is on, and a dial that names them sends a datagram to each
//! (measured: one per address on every connect). So before a dial names a
//! private address, the client checks that one of its own addresses is on the same network.
//!
//! "The same network" is the same /24, or the same subnet by the mask of the client's own interface where that is
//! wider (a home network numbered as a /16 keeps its direct path). Anything that is not a private IPv4 address is
//! left alone: loopback, a public address, a carrier's shared range, IPv6. When the interface table cannot be read
//! (it comes back empty) nothing is left out: the rule only removes an address it can show is not on-link.
//!
//! What it does not catch: another network numbered like home still gets one datagram per saved address, and a
//! client that reaches home through a VPN which routes the home subnet loses the direct path (it dials the relay).

use std::net::{Ipv4Addr, SocketAddr};

use iroh::{EndpointAddr, TransportAddr};

use crate::answering::Local;

const SLASH_24: u32 = 0xffff_ff00;

/// The mask a local address is compared under: its interface's own when that is a whole prefix of 8 to 24 bits,
/// else /24 (a point-to-point interface's /32, or a mask that is not a prefix).
pub(super) fn mask_of(local: Local) -> u32 {
    let mask = u32::from(local.mask);
    let prefix = mask.leading_ones() == mask.count_ones();
    if prefix && (8..=24).contains(&mask.count_ones()) {
        mask
    } else {
        SLASH_24
    }
}

/// True when `ip` is on the network of one of `locals`.
fn on_link(ip: Ipv4Addr, locals: &[Local]) -> bool {
    let ip = u32::from(ip);
    locals.iter().any(|local| {
        let mask = mask_of(*local);
        ip & mask == u32::from(local.ip) & mask
    })
}

/// Whether a dial may name `addr` from a host whose interfaces are `locals`.
pub(crate) fn dialable(addr: &SocketAddr, locals: &[Local]) -> bool {
    match addr {
        SocketAddr::V4(v4) if v4.ip().is_private() => {
            locals.is_empty() || on_link(*v4.ip(), locals)
        }
        _ => true,
    }
}

/// `addr` without the private addresses that are not on this host's networks, and how many were left out. Relays
/// and every other kind of address are kept.
pub(crate) fn at_home(addr: &EndpointAddr, locals: &[Local]) -> (EndpointAddr, usize) {
    let mut left_out = 0;
    let kept = addr.addrs.iter().filter(|a| match a {
        TransportAddr::Ip(ip) if !dialable(ip, locals) => {
            left_out += 1;
            false
        }
        _ => true,
    });
    let kept: Vec<TransportAddr> = kept.cloned().collect();
    (EndpointAddr::from_parts(addr.id, kept), left_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(ip: &str, mask: &str) -> Local {
        Local {
            ip: ip.parse().unwrap(),
            mask: mask.parse().unwrap(),
        }
    }

    fn sa(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    /// A private IPv4 fixture, written as octets (`v4([10, 20, 30, 162], 7843)`).
    fn v4(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::from((ip, port))
    }

    /// An interface with a private IPv4 address, written as octets.
    fn local4(ip: [u8; 4], mask: &str) -> Local {
        Local {
            ip: Ipv4Addr::from(ip),
            mask: mask.parse().unwrap(),
        }
    }

    #[test]
    fn a_home_address_is_dialed_from_its_own_network_only() {
        let home = [
            local("127.0.0.1", "255.0.0.0"),
            local4([10, 20, 30, 37], "255.255.255.0"),
        ];
        let cafe = [
            local("127.0.0.1", "255.0.0.0"),
            local4([192, 168, 77, 20], "255.255.255.0"),
        ];
        let cellular = [
            local("127.0.0.1", "255.0.0.0"),
            local4([10, 151, 22, 9], "255.255.255.255"),
        ];
        let gateway = v4([10, 20, 30, 162], 7843);
        assert!(dialable(&gateway, &home));
        assert!(!dialable(&gateway, &cafe));
        assert!(
            !dialable(&gateway, &cellular),
            "a carrier's address in the same private block is not home's /24"
        );
        assert!(
            dialable(
                &v4([10, 20, 30, 162], 7843),
                &[local4([10, 20, 30, 5], "255.255.255.255")]
            ),
            "a /32 interface is compared as a /24"
        );
    }

    #[test]
    fn a_wider_home_network_keeps_its_direct_path() {
        let wide = [local4([10, 20, 3, 7], "255.255.0.0")];
        assert!(dialable(&v4([10, 20, 30, 162], 7843), &wide));
        assert!(!dialable(&v4([10, 21, 0, 162], 7843), &wide));
        // A mask shorter than /8 or one that is no prefix is not believed: /24 is used.
        assert!(!dialable(
            &v4([10, 9, 9, 9], 7843),
            &[local4([10, 20, 3, 7], "0.0.0.0")]
        ));
        assert!(!dialable(
            &v4([10, 20, 9, 9], 7843),
            &[local4([10, 20, 3, 7], "255.0.255.0")]
        ));
    }

    #[test]
    fn only_a_private_ipv4_address_is_ever_left_out() {
        let cafe = [local4([192, 168, 77, 20], "255.255.255.0")];
        for kept in [
            "127.0.0.1:7843",
            "203.0.113.9:7843",
            "169.254.3.3:7843",
            "[fd00::7]:7843",
            "[2001:db8::7]:7843",
        ] {
            assert!(dialable(&sa(kept), &cafe), "{kept}");
        }
        assert!(
            dialable(&v4([100, 64, 0, 9], 7843), &cafe),
            "a carrier's shared range"
        );
        assert!(
            dialable(&v4([10, 20, 30, 162], 7843), &[]),
            "an interface table that could not be read leaves nothing out"
        );
    }

    /// What the rule adds to a dial. One read of this host's interface table and the filter over a record of
    /// four addresses, 2,000 times. A measurement: run by name with `--release -- --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement: run by name with --release -- --ignored --nocapture"]
    fn timing_the_interface_read_and_the_filter() {
        let id = iroh::SecretKey::from_bytes(&[1; 32]).public();
        let record = (0..4u8).fold(EndpointAddr::new(id), |record, n| {
            record.with_ip_addr(v4([10, 20, 30, 160 + n], 7843))
        });
        let mut micros: Vec<f64> = (0..2_000)
            .map(|_| {
                let began = std::time::Instant::now();
                let locals = crate::answering::local_v4();
                let (named, _left_out) = at_home(&record, &locals);
                std::hint::black_box(named);
                began.elapsed().as_secs_f64() * 1e6
            })
            .collect();
        micros.sort_by(f64::total_cmp);
        println!(
            "reach-home: {{\"interfaces\":{},\"p50_us\":{:.1},\"p95_us\":{:.1},\"max_us\":{:.1}}}",
            crate::answering::local_v4().len(),
            micros[1_000],
            micros[1_900],
            micros[1_999]
        );
    }

    #[test]
    fn a_record_away_from_home_keeps_its_relay_and_drops_its_home_addresses() {
        let relay: iroh::RelayUrl = "https://relay.example.".parse().unwrap();
        let id = iroh::SecretKey::from_bytes(&[1; 32]).public();
        let record = EndpointAddr::new(id)
            .with_relay_url(relay.clone())
            .with_ip_addr(v4([10, 20, 30, 162], 7843))
            .with_ip_addr(v4([10, 20, 30, 163], 7843))
            .with_ip_addr(v4([192, 168, 77, 77], 7843));
        let cafe = [local4([192, 168, 77, 20], "255.255.255.0")];
        let (named, left_out) = at_home(&record, &cafe);
        assert_eq!(left_out, 2);
        assert_eq!(
            named.ip_addrs().collect::<Vec<_>>(),
            [&v4([192, 168, 77, 77], 7843)]
        );
        assert_eq!(named.relay_urls().collect::<Vec<_>>(), [&relay]);
        assert_eq!(named.id, id);
        let (whole, left_out) = at_home(&record, &[local4([10, 20, 30, 37], "255.255.255.0")]);
        assert_eq!(left_out, 1, "the other network's address");
        assert_eq!(whole.ip_addrs().count(), 2);
    }
}
