use std::{
    collections::HashSet,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use reach_core::{path::route, session::Discovery};
use reach_dnssd::{
    found_of, parse_rdata, system_addresses, DnsSd, DnsSdError, Interface, Record, Resolved,
    BROWSE_WINDOW, HINTS_MAX, KEYS, LABEL_MAX, SERVICE_TYPE, TXT_VERSION,
};

/// A responder host name: `label` under the mDNS domain (RFC 6762), with the trailing dot.
fn mdns_host(label: &str) -> String {
    format!("{label}.local.")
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

    fn usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xff) as u8);
        }
        out
    }

    fn valid_tag(&mut self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        (0..8).map(|_| HEX[self.usize(16)] as char).collect()
    }

    fn printable_instance(&mut self, len: usize) -> String {
        const ALPHA: &[u8] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_.()";
        (0..len)
            .map(|_| ALPHA[self.usize(ALPHA.len())] as char)
            .collect()
    }
}

#[test]
fn formal_txt_rdata_parsing_totality_and_bounds() {
    let mut rng = SplitMix64::new(0x0102_0304_0506_0708);

    // 512 arbitrary/malformed byte slices: zero panics, bounded to 16 pairs, no '=' in keys.
    for _ in 0..512 {
        let len = rng.usize(1024);
        let raw = rng.bytes(len);
        let pairs = parse_rdata(&raw);
        assert!(pairs.len() <= 16);
        for (k, _) in &pairs {
            assert!(!k.contains('='));
        }
    }

    // 256 structured TXT payloads with >16 pairs, empty items, non-UTF8, and truncated tails.
    for _ in 0..256 {
        let count = 17 + rng.usize(24);
        let mut raw = Vec::new();
        for idx in 0..count {
            match rng.usize(5) {
                0 => raw.push(0), // zero-length string
                1 => {
                    // no '='
                    raw.push(3);
                    raw.extend_from_slice(b"abc");
                }
                2 => {
                    // invalid UTF-8
                    raw.push(4);
                    raw.extend_from_slice(&[0xff, b'=', 0xfe, 0x80]);
                }
                _ => {
                    let s = format!("k{idx}=v{idx}=extra");
                    raw.push(s.len() as u8);
                    raw.extend_from_slice(s.as_bytes());
                }
            }
        }
        if rng.usize(2) == 0 {
            // Append truncated length header.
            raw.push(200);
            raw.extend_from_slice(b"cut=1");
        }
        let pairs = parse_rdata(&raw);
        assert!(pairs.len() <= 16);
        for (k, v) in &pairs {
            assert!(!k.contains('='));
            if k.starts_with('k') {
                assert!(v.ends_with("=extra"));
            }
        }
    }
}

#[test]
fn formal_record_validation_injection_control_char_and_oversized_label_refusal() {
    let mut rng = SplitMix64::new(0x8877_6655_4433_2211);

    // 256 valid records round-trip cleanly with closed TXT keys.
    for _ in 0..256 {
        let len = 1 + rng.usize(LABEL_MAX);
        let name = rng.printable_instance(len);
        let port = 1 + (rng.next_u64() % 65_534) as u16;
        let tag = rng.valid_tag();
        let rec = Record::named(&name, port, &tag).expect("valid record");
        let rdata = rec.rdata();
        assert!(rdata.len() <= 255);
        assert_eq!(
            parse_rdata(&rdata),
            vec![
                (KEYS[0].to_string(), TXT_VERSION.to_string()),
                (KEYS[1].to_string(), tag),
            ]
        );
    }

    // Port 0 always refused.
    for _ in 0..64 {
        assert_eq!(Record::new(0, &rng.valid_tag()), Err(DnsSdError::Port));
    }

    // 256 invalid tags refused (wrong len, uppercase, non-hex, control chars).
    for i in 0..256 {
        let bad_tag = match i % 5 {
            0 => rng.valid_tag().to_uppercase(),
            1 => rng.valid_tag()[..7].to_string(),
            2 => format!("{}a", rng.valid_tag()),
            3 => format!("{}g", &rng.valid_tag()[..7]),
            _ => format!("{}\0", &rng.valid_tag()[..7]),
        };
        if bad_tag.chars().all(|c| c.is_ascii_digit()) && bad_tag.len() == 8 {
            // Pure digits remain identical under to_uppercase(); force uppercase letter.
            assert_eq!(Record::new(7843, "ABCDEF01"), Err(DnsSdError::Tag));
        } else {
            assert_eq!(
                Record::new(7843, &bad_tag),
                Err(DnsSdError::Tag),
                "{bad_tag:?}"
            );
        }
    }

    // Every C0 (0x00..=0x1f, 0x7f) and C1 (0x80..=0x9f) control char is refused in instance name.
    for ctrl in (0x00u32..=0x1f)
        .chain(std::iter::once(0x7f))
        .chain(0x80..=0x9f)
    {
        let ch = char::from_u32(ctrl).unwrap();
        let injected = format!("node{ch}name");
        assert_eq!(
            Record::named(&injected, 7843, "deadbeef"),
            Err(DnsSdError::Instance),
            "ctrl=U+{ctrl:04X}"
        );
    }

    // Oversized ASCII and multi-byte UTF-8 labels (> 63 bytes even when chars <= 63) are refused.
    assert_eq!(
        Record::named("", 7843, "deadbeef"),
        Err(DnsSdError::Instance)
    );
    assert!(Record::named(&"a".repeat(LABEL_MAX), 7843, "deadbeef").is_ok());
    assert_eq!(
        Record::named(&"a".repeat(LABEL_MAX + 1), 7843, "deadbeef"),
        Err(DnsSdError::Instance)
    );
    // 32 two-byte UTF-8 chars = 64 bytes > LABEL_MAX (63).
    assert_eq!(
        Record::named(&"\u{00e9}".repeat(32), 7843, "deadbeef"),
        Err(DnsSdError::Instance)
    );
    // 31 two-byte UTF-8 chars = 62 bytes <= LABEL_MAX (63).
    assert!(Record::named(&"\u{00e9}".repeat(31), 7843, "deadbeef").is_ok());
}

#[test]
fn formal_found_of_dedup_cap_rfc6763_first_key_and_redaction_invariants() {
    let mut rng = SplitMix64::new(0x5a5a_a5a5_1234_9876);

    for _ in 0..320 {
        let inst_len = 1 + rng.usize(LABEL_MAX);
        let instance = rng.printable_instance(inst_len);
        let port = 1 + (rng.next_u64() % 65_534) as u16;
        let tag = rng.valid_tag();
        let decoy_tag = rng.valid_tag();
        let host = format!("host-{:08x}.local.", rng.next_u64() as u32);

        // RFC 6763: first occurrence of a duplicate key wins; extra unknown keys are ignored.
        let txt = vec![
            ("extra".to_string(), "ignored".to_string()),
            (KEYS[0].to_string(), TXT_VERSION.to_string()),
            (KEYS[0].to_string(), "999".to_string()),
            (KEYS[1].to_string(), tag.clone()),
            (KEYS[1].to_string(), decoy_tag),
        ];
        let resolved = Resolved {
            instance: instance.clone(),
            host: host.clone(),
            port,
            txt,
        };

        // Generate 0..=32 randomized IPv4/IPv6 addresses with intentional duplicates.
        let pool_size = 1 + rng.usize(16);
        let pool: Vec<SocketAddr> = (0..pool_size)
            .map(|_| {
                if rng.usize(2) == 0 {
                    SocketAddr::from((
                        Ipv4Addr::new(
                            10,
                            (rng.next_u64() & 0xff) as u8,
                            (rng.next_u64() & 0xff) as u8,
                            1 + (rng.next_u64() % 250) as u8,
                        ),
                        port,
                    ))
                } else {
                    SocketAddr::from((
                        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1 + (rng.next_u64() % 1000) as u16),
                        port,
                    ))
                }
            })
            .collect();
        let list_len = rng.usize(33);
        let addrs: Vec<SocketAddr> = (0..list_len).map(|_| pool[rng.usize(pool.len())]).collect();

        let found = found_of(&resolved, |_, _| addrs.clone()).expect("valid resolved");
        assert_eq!(found.label, instance);
        assert_eq!(found.tag, tag);
        assert!(found.hints.len() <= HINTS_MAX);

        // Hints are strictly unique, preserve first-seen order, and all carry route::IROH.
        let mut expected_order = Vec::new();
        let mut seen = HashSet::new();
        for a in &addrs {
            let s = a.to_string();
            if seen.insert(s.clone()) && expected_order.len() < HINTS_MAX {
                expected_order.push(s);
            }
        }
        let got_addrs: Vec<String> = found
            .hints
            .iter()
            .map(|h| {
                assert_eq!(h.route, route::IROH);
                h.addr.clone()
            })
            .collect();
        assert_eq!(got_addrs, expected_order);

        // Zero host or IP leakage in Debug outputs.
        let dbg = format!("{resolved:?} {found:?}");
        assert!(!dbg.contains(&host), "host leaked in {dbg}");
        for a in &expected_order {
            assert!(!dbg.contains(a), "addr {a} leaked in {dbg}");
        }
    }

    // Invalid resolved records are always rejected.
    for case in [
        Resolved {
            instance: "ok".to_string(),
            host: mdns_host("h"),
            port: 0,
            txt: vec![
                ("txtvers".to_string(), "1".to_string()),
                ("tag".to_string(), "deadbeef".to_string()),
            ],
        },
        Resolved {
            instance: "bad\x1bname".to_string(),
            host: mdns_host("h"),
            port: 7843,
            txt: vec![
                ("txtvers".to_string(), "1".to_string()),
                ("tag".to_string(), "deadbeef".to_string()),
            ],
        },
        Resolved {
            instance: "ok".to_string(),
            host: mdns_host("h"),
            port: 7843,
            txt: vec![
                ("txtvers".to_string(), "2".to_string()),
                ("txtvers".to_string(), "1".to_string()),
                ("tag".to_string(), "deadbeef".to_string()),
            ],
        },
    ] {
        assert_eq!(found_of(&case, |_, _| Vec::new()), None);
    }
}

#[test]
fn formal_dnssd_config_and_adversarial_host_resolution_totality() {
    let default = DnsSd::default();
    assert_eq!(default.interface, Interface::Any);
    assert_eq!(default.window, BROWSE_WINDOW);
    assert_eq!(default.kind(), "dnssd");
    assert_eq!(SERVICE_TYPE, "_vulpine-reach._udp");

    // Display formatting for all error variants is non-empty and never panics.
    for err in [
        DnsSdError::Port,
        DnsSdError::Tag,
        DnsSdError::Instance,
        DnsSdError::System(-65570),
        DnsSdError::System(-65540),
        DnsSdError::Unsupported,
    ] {
        assert!(!err.to_string().is_empty());
    }

    // Adversarial non-routable / malformed host strings into system_addresses: fast & no panic.
    for bad in ["", ".", "...", "bad\0host", "bad\nhost", "999.999.999.999"] {
        let _ = system_addresses(bad, 7843);
    }
    let _ = Duration::MAX;
}
