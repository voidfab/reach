use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reach_dnssd::{found_of, system_addresses, Resolved};

/// The mDNS domain (RFC 6762). Host fixtures are built from their labels with [`on_mdns`].
const DOT_LOCAL: &str = ".local";

/// `label` under the mDNS domain: `on_mdns("bad-")` is `bad-` then [`DOT_LOCAL`].
fn on_mdns(label: &str) -> String {
    format!("{label}{DOT_LOCAL}")
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn port(&mut self) -> u16 {
        ((self.next_u64() % 65_535) as u16).max(1)
    }
}

#[test]
fn prop_system_addresses_rejects_external_unicast_and_malformed_hosts() {
    let mut rng = SplitMix64::new(0xf114_d055_0001_0001);
    let fixed_bad = [
        String::new(),
        ".".to_string(),
        ".local".to_string(),
        ".local.".to_string(),
        "example.com".to_string(),
        "example.com.".to_string(),
        "169.254.169.254".to_string(),
        "127.0.0.1".to_string(),
        format!("{}.attacker.com", on_mdns("evil")),
        on_mdns("bad..name"),
        on_mdns("-bad"),
        on_mdns("bad-"),
        on_mdns("bad\nname"),
        on_mdns("bad host"),
        format!("{}..", on_mdns("a")),
    ];
    for host in &fixed_bad {
        assert!(
            system_addresses(host, 7843).is_empty(),
            "must refuse external/malformed host {host:?}"
        );
    }
    assert!(system_addresses("localhost", 0).is_empty());
    assert!(system_addresses(&format!("{}.", on_mdns("gateway")), 0).is_empty());

    let tlds = ["com", "net", "org", "internal", "local.evil", "arpa"];
    for _ in 0..128 {
        let idx = (rng.next_u64() as usize) % tlds.len();
        let label = format!("h{:08x}", rng.next_u64() as u32);
        let host = format!("{label}.{}", tlds[idx]);
        let port = rng.port();
        assert!(
            system_addresses(&host, port).is_empty(),
            "external unicast lookup attempted for {host:?}"
        );
    }
}

#[test]
fn prop_found_of_filters_unspecified_multicast_broadcast_and_zero_port_hints() {
    let mut rng = SplitMix64::new(0xf114_d055_0001_0002);
    for _ in 0..128 {
        let port = rng.port();
        let a = (rng.u8() % 250).max(1);
        let b = (rng.u8() % 250).max(1);
        let mcast_octet = 224 + (rng.u8() % 16);
        let good_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, a, b, 5)), port);
        let good_v6 = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(
                0xfd00,
                0,
                0,
                0,
                0,
                0,
                u16::from(a),
                u16::from(b),
            )),
            port,
        );
        let forbidden = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(mcast_octet, 0, 0, 1)), port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)), port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, a, b, 6)), 0),
        ];
        let mut offered = Vec::with_capacity(forbidden.len() + 2);
        offered.extend_from_slice(&forbidden);
        offered.push(good_v4);
        offered.push(good_v6);

        let tag = format!("{:08x}", rng.next_u64() as u32);
        let resolved = Resolved {
            instance: "Vulpine reach".to_string(),
            host: format!("{}.", on_mdns("gateway")),
            port,
            txt: vec![
                ("txtvers".to_string(), "1".to_string()),
                ("tag".to_string(), tag),
            ],
        };
        let found = found_of(&resolved, |_, _| offered.clone()).expect("valid record");
        assert_eq!(found.hints.len(), 2);
        assert!(found.hints.iter().any(|h| h.addr == good_v4.to_string()));
        assert!(found.hints.iter().any(|h| h.addr == good_v6.to_string()));
        for bad in forbidden {
            assert!(
                !found.hints.iter().any(|h| h.addr == bad.to_string()),
                "forbidden hint leaked: {bad}"
            );
        }
    }
}
