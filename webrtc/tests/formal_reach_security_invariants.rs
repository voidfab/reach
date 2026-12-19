use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reach_core::accept::Admission;
use reach_core::door::Admit;
use reach_core::door_rtc::{self, Frame};
use reach_core::{alpn, PeerId};
use reach_webrtc::{Cert, Door, DoorOptions, DoorRoute, Sign};
use tokio::net::UdpSocket;

const TRIALS: usize = 288;
const GATEWAY: PeerId = PeerId::from_bytes([0x44; 32]);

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

fn dummy_sign() -> Sign {
    Arc::new(|_| vec![0u8; 64])
}

#[test]
fn prop_route_address_pin_guards_cert_redaction_and_frame_totality() {
    let mut rng = SplitMix64::new(0x47c2_0001_abcd_ef01);

    for _ in 0..TRIALS {
        let pin = rng.bytes32();
        let peer = PeerId::from_bytes(rng.bytes32());
        let port = 1 + (rng.next_u64() % 65_534) as u16;

        // Unspecified IPv4/IPv6, port 0, and empty pins must always be refused.
        for bad_addr in [
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        ] {
            assert!(DoorRoute::new(bad_addr, &[pin], GATEWAY, peer, dummy_sign()).is_err());
        }
        assert!(DoorRoute::new(
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            &[],
            GATEWAY,
            peer,
            dummy_sign()
        )
        .is_err());

        // Adversarial RTC frame decode totality + round-trip consistency.
        let raw_len = rng.usize(512);
        let raw = rng.bytes(raw_len);
        if let Some(frame) = Frame::decode(&raw) {
            assert_eq!(frame.encode().as_deref(), Some(raw.as_slice()));
        }

        // Stream-id parity and direction bijection.
        let ord = (rng.next_u64() as u32) & (u32::MAX >> 2);
        let one_way = rng.usize(2) == 0;
        let by_door = rng.usize(2) == 0;
        let sid = door_rtc::stream_id(ord, one_way, by_door);
        assert_eq!(door_rtc::ordinal(sid), ord);
        assert_eq!(door_rtc::one_way(sid), one_way);
        assert_eq!(door_rtc::by_door(sid), by_door);
    }

    let cert = Cert::generate().expect("cert");
    let dbg = format!("{cert:?}");
    assert!(dbg.starts_with("Cert(") && dbg.ends_with(" bytes)"));
}

#[tokio::test]
async fn prop_door_survives_adversarial_stun_ufrag_and_udp_packet_flood() {
    struct DenyAll;
    impl Admit for DenyAll {
        fn admit(&self, _peer: &PeerId, _alpn: &[u8], _service: &str) -> Admission {
            Admission::Unpaired
        }
    }

    let cert = Cert::generate().expect("cert");
    let mut opts = DoorOptions::serving(&[alpn::VOICE_ALPN]);
    opts.hellos_max = 4;
    opts.hello_timeout = Duration::from_millis(50);
    let door = Door::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        &cert,
        Arc::new(DenyAll),
        opts,
    )
    .expect("door binds");
    let target = door.local_addr();

    let sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let mut rng = SplitMix64::new(0x47c2_0002_dead_beef);

    // Send 256 adversarial UDP payloads (forged STUN headers, empty/overlong/control ufrags, random bytes).
    for i in 0..256 {
        let pkt = match i % 4 {
            0 => {
                // Minimal STUN Binding Request header (type 0x0001, magic cookie 0x2112A442) with random attrs.
                let mut buf = vec![0x00, 0x01, 0x00, 0x10, 0x21, 0x12, 0xa4, 0x42];
                buf.extend_from_slice(&rng.bytes(12));
                buf.extend_from_slice(&[0x00, 0x06, 0x00, 0x0c]);
                buf.extend_from_slice(b"vulpine:\x1b\x00\r\n");
                buf
            }
            1 => {
                // Oversized ufrag (>64 bytes) inside STUN USERNAME attribute.
                let user = format!("{}:{}", door_rtc::ICE_UFRAG, "x".repeat(96));
                let pad = (4 - (user.len() % 4)) % 4;
                let attr_len = 4 + user.len() + pad;
                let mut buf = vec![0x00, 0x01];
                buf.extend_from_slice(&(attr_len as u16).to_be_bytes());
                buf.extend_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
                buf.extend_from_slice(&rng.bytes(12));
                buf.extend_from_slice(&[0x00, 0x06]);
                buf.extend_from_slice(&(user.len() as u16).to_be_bytes());
                buf.extend_from_slice(user.as_bytes());
                buf.extend(std::iter::repeat_n(0u8, pad));
                buf
            }
            2 => Vec::new(),
            _ => {
                let len = 1 + rng.usize(1400);
                rng.bytes(len)
            }
        };
        let _ = sock.send_to(&pkt, target).await;
    }

    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(door.admitted(), 0);
    assert_eq!(door.recheck(), 0);
    door.shutdown();
}
