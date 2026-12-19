#![forbid(unsafe_code)]
//! Property tests for what a browse reads, the unbounded companions of `src/proofs.rs`. A fixed
//! SplitMix64 seed per property; `CASES` cases each.
//!
//! - an advertised record's TXT rdata reads back as its version and its tag, and nothing else;
//! - any rdata reads without a panic into at most 16 pairs, each from bytes inside it;
//! - a resolved record is found only with the version, a tag of a tag's shape, a port and a printable name, and its
//!   hints are at most 8, distinct, and never at an address nobody can dial.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use reach_dnssd::{found_of, parse_rdata, Record, Resolved, HINTS_MAX, KEYS, TXT_VERSION};

/// A responder host name: `label` under the mDNS domain (RFC 6762), with the trailing dot.
fn mdns_host(label: &str) -> String {
    format!("{label}.local.")
}

const CASES: usize = 1024;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound.max(1) as u64) as usize
    }

    fn text(&mut self, from: &[u8], len: usize) -> String {
        (0..len)
            .map(|_| from[self.below(from.len())] as char)
            .collect()
    }
}

const HEX: &[u8] = b"0123456789abcdef";

#[test]
fn prop_an_advertised_record_reads_back_as_its_version_and_tag() {
    let mut rng = SplitMix64(0x5eed_0011_2026_1210);
    for _ in 0..CASES {
        let tag = rng.text(HEX, 8);
        let len = 1 + rng.below(40);
        let instance = rng.text(b"Vulpine reach 0123 (2)", len);
        let port = 1 + rng.below(usize::from(u16::MAX)) as u16;
        let record = Record::named(&instance, port, &tag).expect("a well-formed record");
        assert_eq!(
            parse_rdata(&record.rdata()),
            vec![
                (KEYS[0].to_string(), TXT_VERSION.to_string()),
                (KEYS[1].to_string(), tag)
            ]
        );
    }
    assert!(Record::new(0, "abcd019f").is_err());
    assert!(Record::new(1, "ABCD019F").is_err());
    assert!(Record::named(&"x".repeat(64), 1, "abcd019f").is_err());
}

#[test]
fn prop_any_rdata_reads_inside_its_bounds() {
    let mut rng = SplitMix64(0x5eed_0012_2026_1210);
    for _ in 0..CASES {
        let len = rng.below(600);
        let rdata: Vec<u8> = (0..len)
            .map(|_| match rng.below(4) {
                0 => b'=',
                1 => rng.below(24) as u8,
                _ => rng.next_u64() as u8,
            })
            .collect();
        let pairs = parse_rdata(&rdata);
        assert!(pairs.len() <= 16);
        let used: usize = pairs.iter().map(|(k, v)| 2 + k.len() + v.len()).sum();
        assert!(used <= rdata.len());
    }
}

#[test]
fn prop_a_found_gateway_is_well_formed_and_its_hints_are_dialable() {
    let mut rng = SplitMix64(0x5eed_0013_2026_1210);
    let mut found_any = 0;
    for _ in 0..CASES {
        let tag = if rng.below(4) == 0 {
            {
                let len = rng.below(10);
                rng.text(b"0123456789abcdefXYZ", len)
            }
        } else {
            rng.text(HEX, 8)
        };
        let version = if rng.below(6) == 0 { "2" } else { TXT_VERSION };
        let mut txt = vec![
            (KEYS[0].to_string(), version.to_string()),
            (KEYS[1].to_string(), tag.clone()),
        ];
        if rng.below(3) == 0 {
            txt.reverse();
        }
        let instance = if rng.below(8) == 0 {
            "bad\u{202e}name".to_string()
        } else {
            {
                let len = 1 + rng.below(20);
                rng.text(b"abc ()", len)
            }
        };
        let resolved = Resolved {
            instance: instance.clone(),
            host: mdns_host("gateway"),
            port: if rng.below(10) == 0 { 0 } else { 7843 },
            txt,
        };
        let addrs: Vec<SocketAddr> = (0..rng.below(20))
            .map(|_| {
                let ip = match rng.below(4) {
                    0 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    1 => IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
                    _ => IpAddr::V4(Ipv4Addr::new(192, 0, 2, rng.below(6) as u8)),
                };
                SocketAddr::new(ip, if rng.below(8) == 0 { 0 } else { 7843 })
            })
            .collect();
        let Some(found) = found_of(&resolved, |_, _| addrs.clone()) else {
            continue;
        };
        found_any += 1;
        assert_eq!(found.tag, tag);
        assert_eq!(found.label, instance);
        assert!(reach_core::tag_ok(&found.tag) && resolved.port != 0 && version == TXT_VERSION);
        assert!(found.hints.len() <= HINTS_MAX);
        for (at, hint) in found.hints.iter().enumerate() {
            assert!(!found.hints[..at].contains(hint));
            let addr: SocketAddr = hint.addr.parse().unwrap();
            assert!(addr.port() != 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast());
        }
    }
    assert!(
        found_any > CASES / 4,
        "the cases reach found gateways ({found_any})"
    );
}
