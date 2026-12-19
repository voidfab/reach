use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use reach_core::accept::Admission;
use reach_core::{alpn, PeerId};
use reach_webtransport::{Admit, CertError, Door, DoorCert, DoorOptions, DoorRoute, Sign};

const TRIALS: usize = 288;
const BASE_NOW: u64 = 1_763_337_600;
const GATEWAY: PeerId = PeerId::from_bytes([0x5a; 32]);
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

    fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes());
        }
        out
    }
}

fn dummy_sign() -> Sign {
    Arc::new(|_| vec![0u8; 64])
}

#[test]
fn prop_door_cert_san_name_hardening_and_zero_key_leak() {
    let mut rng = SplitMix64::new(0x47ff_0001_1234_5678);
    let unspec_v4 = Ipv4Addr::UNSPECIFIED.to_string();
    let unspec_v6 = Ipv6Addr::UNSPECIFIED.to_string();

    let bad_names = [
        "",
        ".",
        "..",
        "a..b.example",
        "-leading.example",
        "trailing-.example",
        ":::",
        "999.999.999.999",
        "bad/name",
        "bad name",
        "bad\x1b[31mname",
        unspec_v4.as_str(),
        unspec_v6.as_str(),
    ];

    for bad in bad_names {
        assert_eq!(
            DoorCert::generate(&[bad], BASE_NOW).unwrap_err(),
            CertError::Name,
            "bad SAN={bad:?}"
        );
    }

    for i in 0..TRIALS {
        let bidi = BIDI_CHARS[rng.usize(BIDI_CHARS.len())];
        let ctrl = char::from(rng.usize(32) as u8);
        assert_eq!(
            DoorCert::generate(&[&format!("door{bidi}.example")], BASE_NOW).unwrap_err(),
            CertError::Name
        );
        assert_eq!(
            DoorCert::generate(&[&format!("door{ctrl}.example")], BASE_NOW).unwrap_err(),
            CertError::Name
        );
        let overlong = format!("{}.example", "a".repeat(64));
        assert_eq!(
            DoorCert::generate(&[overlong.as_str()], BASE_NOW).unwrap_err(),
            CertError::Name
        );
        if i < 16 {
            let host = format!("door-{i}.example");
            let cert = DoorCert::generate(&[host.as_str(), "127.0.0.1", "::1"], BASE_NOW)
                .expect("valid cert");
            let parts = cert.to_parts();
            let dbg = format!("{cert:?} {parts:?}");
            assert!(!dbg.contains(&format!("{:02x}", parts.key[0])));
        }
    }
}

#[tokio::test]
async fn prop_door_route_ssrf_authority_path_and_bounded_door_lifecycle() {
    let mut rng = SplitMix64::new(0x47ff_0002_8765_4321);
    let unspec_v4 = Ipv4Addr::UNSPECIFIED.to_string();
    let unspec_v6 = Ipv6Addr::UNSPECIFIED.to_string();

    for _ in 0..TRIALS {
        let pin = rng.bytes32();
        let peer = PeerId::from_bytes(rng.bytes32());
        let port = 1 + (rng.next_u64() % 65_534) as u16;
        let bidi = BIDI_CHARS[rng.usize(BIDI_CHARS.len())];

        for bad_url in [
            format!("http://127.0.0.1:{port}/reach/1"),
            format!("https://{unspec_v4}:{port}/reach/1"),
            format!("https://[{unspec_v6}]:{port}/reach/1"),
            "https://127.0.0.1:0/reach/1".to_string(),
            format!("https://user:pass@127.0.0.1:{port}/reach/1"),
            format!("https://127.0.0.1:{port}/reach/1?x=1"),
            format!("https://127.0.0.1:{port}/reach/1#frag"),
            format!("https://127.0.0.1:{port}/reach/../reach/1"),
            format!("https://127.0.0.1:{port}/other"),
            format!("https://door{bidi}.example:{port}/reach/1"),
        ] {
            assert!(
                DoorRoute::new(&bad_url, &[pin], GATEWAY, peer, dummy_sign()).is_err(),
                "url={bad_url:?}"
            );
        }

        // Empty pins always refused.
        assert!(DoorRoute::new(
            &format!("https://127.0.0.1:{port}/reach/1"),
            &[],
            GATEWAY,
            peer,
            dummy_sign()
        )
        .is_err());
    }

    // Bind a Door with hellos_max = 0 (bounded turn_back semaphore >= 1) and clean shutdown.
    struct DenyAll;
    impl Admit for DenyAll {
        fn admit(&self, _peer: &PeerId, _alpn: &[u8], _service: &str) -> Admission {
            Admission::Unpaired
        }
    }
    let cert = DoorCert::generate(&["localhost", "127.0.0.1"], BASE_NOW).unwrap();
    let mut opts = DoorOptions::serving(&[alpn::VOICE_ALPN]);
    opts.hellos_max = 0;
    opts.hello_timeout = Duration::from_millis(50);
    let door = Door::bind(
        "127.0.0.1:0".parse().unwrap(),
        &cert,
        Arc::new(DenyAll),
        opts,
    )
    .expect("door binds");
    assert_eq!(door.admitted(), 0);
    door.shutdown();
}
