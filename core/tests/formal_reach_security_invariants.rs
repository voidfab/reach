use std::net::{Ipv4Addr, Ipv6Addr};

use reach_core::door::{Pin, Pins};
use reach_core::door_link::{Link, Relay};
use reach_core::door_relay::{Frame as RelayFrame, PACKET_MAX};
use reach_core::door_rtc::Frame as RtcFrame;
use reach_core::hex::{hex, unhex};
use reach_core::pairing::{relay_scheme_ok, valid_label};
use reach_core::passkey::Site;
use reach_core::service::{decode_header, service_header};
use reach_core::wake::Ask;
use reach_core::wake_bind::{Bind, Prove};
use reach_core::PeerId;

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

    fn bytes32(&mut self) -> [u8; 32] {
        self.bytes(32).try_into().unwrap()
    }
}

#[test]
fn prop_unhex_canonical_strictness_rejects_signed_and_non_hex_bytes() {
    let mut rng = SplitMix64::new(0x47c0_0001_a1b2_c3d4);
    for _ in 0..TRIALS {
        let len = rng.usize(96);
        let raw = rng.bytes(len);
        let lower = hex(&raw);
        assert_eq!(unhex(&lower), Some(raw.clone()));
        assert_eq!(unhex(&lower.to_ascii_uppercase()), Some(raw));
        assert_eq!(unhex(&format!("{lower}0")), None);

        // Regression: Rust's u8::from_str_radix accepts "+a"; unhex must strictly reject '+' / '-'.
        let nib = char::from(b"0123456789abcdef"[rng.usize(16)]);
        let signed_pair = format!("+{nib}");
        assert_eq!(unhex(&signed_pair), None);
        assert_eq!(unhex(&format!("-{nib}")), None);
        if !lower.is_empty() {
            let at = rng.usize(len) * 2;
            let mut mutated = lower.clone();
            mutated.replace_range(at..at + 2, &signed_pair);
            assert_eq!(unhex(&mutated), None);
        }

        // Control, bidi, whitespace, and non-ASCII bytes are always rejected.
        let bidi = BIDI_CHARS[rng.usize(BIDI_CHARS.len())];
        assert_eq!(unhex(&format!("{lower}{bidi}a")), None);
        assert_eq!(unhex(&format!(" {lower} ")), None);
        assert_eq!(unhex(&format!("{lower}\x1b0")), None);
    }
}

#[test]
fn prop_door_link_host_authority_ssrf_and_signed_hex_refusal() {
    let mut rng = SplitMix64::new(0x47c0_0002_5566_7788);
    let unspec_v4 = Ipv4Addr::from([0, 0, 0, 0]).to_string();
    let unspec_v6 = Ipv6Addr::from([0u16; 8]).to_string();

    for _ in 0..TRIALS {
        let gw = PeerId::from_bytes(rng.bytes32());
        let pin = Pin {
            sha256: rng.bytes32(),
            not_after: 1_765_000_000 + rng.next_u64() % 1_000_000,
        };
        let sig = rng.bytes(64);
        let tok = rng.bytes32();
        let port = 1 + (rng.next_u64() % 65_534) as u16;
        let host = match rng.usize(4) {
            0 => "localhost".to_string(),
            1 => format!("node-{}.example.com", rng.usize(999)),
            2 => format!("192.0.2.{}", 1 + rng.usize(250)),
            _ => "::1".to_string(),
        };
        let link = Link {
            pins: Pins {
                gateway: gw,
                port,
                pins: vec![pin],
            },
            signature: sig.clone(),
            hosts: vec![host],
            rtc_port: Some(port),
            token: Some(tok),
            passkey: Some(rng.usize(2) == 0),
            relay: Some(Relay {
                host: "relay.example.com".to_string(),
                port,
                rtc_port: None,
            }),
        };
        let frag = link.fragment().expect("valid link encodes");
        assert_eq!(Link::parse(&frag), Some(link.clone()));

        // Malformed, traversal-like, and unspecified hosts are refused in both h= and r=.
        let bad_hosts = [
            "",
            ".",
            "..",
            "a..b",
            "-bad.example",
            "bad-.example",
            ":::",
            "999.999.999.999",
            "host\x1b[31m",
            "host\u{202e}com",
            unspec_v4.as_str(),
            unspec_v6.as_str(),
        ];
        let bad = bad_hosts[rng.usize(bad_hosts.len())];
        let mut bad_link = link.clone();
        bad_link.hosts = vec![bad.to_string()];
        assert!(bad_link.fragment().is_none(), "bad host {bad:?}");
        let forged_h = format!(
            "v=1&g={gw}&p={port}&h={bad}&c={}.{}&s={}",
            hex(&pin.sha256),
            pin.not_after,
            hex(&sig)
        );
        assert!(Link::parse(&forged_h).is_none(), "forged h={bad:?}");

        let forged_r = format!(
            "v=1&g={gw}&p={port}&h=localhost&c={}.{}&s={}&r={bad}@{port}",
            hex(&pin.sha256),
            pin.not_after,
            hex(&sig)
        );
        assert!(Link::parse(&forged_r).is_none(), "forged r={bad:?}");

        // '+'-signed hex in pin, signature, or token is always rejected.
        let plus_pin = format!("+a{}", &hex(&pin.sha256)[2..]);
        let forged_pin = format!(
            "v=1&g={gw}&p={port}&h=localhost&c={plus_pin}.{}&s={}",
            pin.not_after,
            hex(&sig)
        );
        assert!(Link::parse(&forged_pin).is_none());
        let plus_sig = format!("+b{}", &hex(&sig)[2..]);
        let forged_sig = format!(
            "v=1&g={gw}&p={port}&h=localhost&c={}.{}&s={plus_sig}",
            hex(&pin.sha256),
            pin.not_after
        );
        assert!(Link::parse(&forged_sig).is_none());
        let plus_tok = format!("+c{}", &hex(&tok)[2..]);
        let forged_tok = format!(
            "v=1&g={gw}&p={port}&h=localhost&c={}.{}&s={}&t={plus_tok}",
            hex(&pin.sha256),
            pin.not_after,
            hex(&sig)
        );
        assert!(Link::parse(&forged_tok).is_none());
    }
}

#[test]
fn prop_schemes_labels_headers_wake_and_frames_fail_closed() {
    let mut rng = SplitMix64::new(0x47c0_0003_99aa_bbcc);
    let unspec_v4 = Ipv4Addr::from([0, 0, 0, 0]).to_string();

    for _ in 0..TRIALS {
        let bidi = BIDI_CHARS[rng.usize(BIDI_CHARS.len())];
        let ctrl = char::from(rng.usize(32) as u8);
        assert!(!valid_label(&format!("desk{bidi}1")));
        assert!(!valid_label(&format!("desk{ctrl}1")));
        assert!(!valid_label("desk\x1b[31m"));

        assert!(service_header(&format!("svc{bidi}")).is_err());
        assert!(service_header(&format!("svc{ctrl}")).is_err());
        let hdr_len = 1 + rng.usize(96);
        let raw_hdr = rng.bytes(hdr_len);
        if let Ok(name) = decode_header(&raw_hdr) {
            assert_eq!(service_header(name).unwrap(), raw_hdr);
        }

        // Relay scheme pinning refuses HTTP on non-loopback and non-HTTP(S) schemes.
        assert!(!relay_scheme_ok("http", Some(unspec_v4.as_str())));
        assert!(!relay_scheme_ok("http", Some("169.254.169.254")));
        assert!(!relay_scheme_ok("http", Some("localhost.attacker.example")));
        assert!(!relay_scheme_ok("ws", Some("localhost")));
        assert!(!relay_scheme_ok("https", Some("")));
        assert!(!relay_scheme_ok("https", None));

        // Passkey Site refuses IP literals, HTTP non-localhost, userinfo, and bidi/control.
        assert!(Site::of_page(&format!("https://{unspec_v4}/")).is_none());
        assert!(Site::of_page("https://127.0.0.1/").is_none());
        assert!(Site::of_page("http://example.com/").is_none());
        assert!(Site::of_page("https://user@example.com/").is_none());
        assert!(Site::of_page(&format!("https://ex{bidi}.com/")).is_none());

        // Wake & Bind domain separation and '+'-signed token refusal.
        let tok = hex(&rng.bytes(32));
        let ask = Ask {
            kind: "reply".to_string(),
            sent_at_ms: rng.next_u64(),
            keep_s: 0,
            token: tok.clone(),
            environment: None,
            bundle_id: None,
        };
        let prove = Prove {
            sent_at_ms: ask.sent_at_ms,
            alert_token: tok.clone(),
            environment: None,
            bundle_id: None,
        };
        let bind = Bind {
            sent_at_ms: ask.sent_at_ms,
            proof: None,
            token: Some(tok.clone()),
            gateways: vec![hex(&rng.bytes32())],
        };
        let a_st = ask.statement().unwrap();
        let p_st = prove.statement().unwrap();
        let b_st = bind.statement().unwrap();
        assert_ne!(a_st, p_st);
        assert_ne!(a_st, b_st);
        assert_ne!(p_st, b_st);

        let mut plus_ask = ask;
        plus_ask.token = format!("+a{}", &tok[2..]);
        assert!(plus_ask.statement().is_err());

        // Wire frame decoders are total across arbitrary fuzz slices.
        let fuzz_len = rng.usize(PACKET_MAX + 64);
        let fuzz = rng.bytes(fuzz_len);
        if let Ok(Some((frame, used))) = RelayFrame::take(&fuzz) {
            assert_eq!(frame.encode().as_deref(), Some(&fuzz[..used]));
        }
        if let Some(frame) = RtcFrame::decode(&fuzz) {
            assert_eq!(frame.encode().as_deref(), Some(fuzz.as_slice()));
        }
    }
}
