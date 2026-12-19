use std::net::{Ipv4Addr, SocketAddr};

use reach_dnssd::{
    found_of, parse_rdata, DnsSdError, Record, Resolved, FOUND_MAX, HINTS_MAX, LABEL_MAX,
    TXT_VERSION,
};

/// A responder host name: `label` under the mDNS domain (RFC 6762), with the trailing dot.
fn mdns_host(label: &str) -> String {
    format!("{label}.local.")
}

const TRIALS: usize = 320;
const BIDI_CHARS: [char; 12] = [
    '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
];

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
        (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
    }

    fn tag(&mut self) -> String {
        format!("{:08x}", self.next_u64() as u32)
    }
}

#[test]
fn prop_record_and_found_of_refuse_bidi_ansi_control_and_malformed_tags() {
    let mut rng = SplitMix64::new(0x47d5_0001_aa11_bb22);
    const _: () = assert!(FOUND_MAX >= 64 && FOUND_MAX <= 1024);

    for _ in 0..TRIALS {
        let port = 1 + (rng.next_u64() % 65_534) as u16;
        let tag = rng.tag();
        let bidi = BIDI_CHARS[rng.usize(BIDI_CHARS.len())];
        let ctrl = char::from(rng.usize(32) as u8);
        let c1 = char::from(0x80 + (rng.usize(32) as u8));

        for bad_name in [
            String::new(),
            format!("Vulpine{bidi}reach"),
            format!("Vulpine{ctrl}reach"),
            format!("Vulpine{c1}reach"),
            "Vulpine\x1b[31mreach".to_string(),
            "a".repeat(LABEL_MAX + 1),
        ] {
            assert_eq!(
                Record::named(&bad_name, port, &tag),
                Err(DnsSdError::Instance),
                "bad_name={bad_name:?}"
            );
            let res = Resolved {
                instance: bad_name,
                host: mdns_host("secret-lan-host"),
                port,
                txt: vec![
                    ("txtvers".to_string(), TXT_VERSION.to_string()),
                    ("tag".to_string(), tag.clone()),
                ],
            };
            assert!(found_of(&res, |_, _| vec![]).is_none());
        }

        // Port 0 and malformed / uppercase / '+'-signed tags are refused.
        assert_eq!(Record::new(0, &tag), Err(DnsSdError::Port));
        let plus_tag = format!("+{}", &tag[1..]);
        for bad_tag in [
            "",
            "1234567",
            "123456789",
            "ABCDEF01",
            plus_tag.as_str(),
            "abcd\x00123",
        ] {
            assert_eq!(Record::new(port, bad_tag), Err(DnsSdError::Tag));
        }

        // Valid record round-trips through TXT rdata and found_of.
        let rec = Record::named("Home Studio", port, &tag).unwrap();
        let txt = parse_rdata(&rec.rdata());
        let resolved = Resolved {
            instance: rec.instance.clone(),
            host: mdns_host("private-host"),
            port,
            txt,
        };
        let dbg = format!("{resolved:?}");
        assert!(!dbg.contains("private-host"));
        let found = found_of(&resolved, |_, p| {
            (0..(HINTS_MAX + 8))
                .map(|i| SocketAddr::from((Ipv4Addr::new(10, 0, 0, 1 + (i as u8)), p)))
                .collect()
        })
        .expect("valid resolved");
        assert_eq!(found.hints.len(), HINTS_MAX);
        assert_eq!(found.tag, tag);
    }
}

#[test]
fn prop_parse_rdata_adversarial_totality_and_pair_cap() {
    let mut rng = SplitMix64::new(0x47d5_0002_cc33_dd44);
    for _ in 0..TRIALS {
        let len = rng.usize(1024);
        let raw = rng.bytes(len);
        let pairs = parse_rdata(&raw);
        assert!(pairs.len() <= 16);

        // Flood of 40 valid key=value items must still be capped at 16.
        let mut flood = Vec::new();
        for i in 0..40 {
            let item = format!("k{i}=v{i}");
            flood.push(item.len() as u8);
            flood.extend_from_slice(item.as_bytes());
        }
        assert_eq!(parse_rdata(&flood).len(), 16);
    }
}
