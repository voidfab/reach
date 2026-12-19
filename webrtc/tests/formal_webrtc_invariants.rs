use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reach_core::accept::Admission;
use reach_core::door_rtc::{self, Frame, CHUNK_MAX, ICE_PWD, ICE_UFRAG, REASON_MAX};
use reach_core::session::Route;
use reach_core::{alpn, PeerId};
use reach_webrtc::{Admit, Cert, Door, DoorOptions, DoorRoute, Sign, ROUTE};
use ring::digest;
use str0m::ice::StunMessage;
use tokio::net::UdpSocket;

const CASES: usize = 256;
const GATEWAY: PeerId = PeerId::from_bytes([0x6C; 32]);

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

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.fill_bytes(&mut out);
        out
    }

    fn utf8_str(&mut self, max_bytes: usize) -> String {
        const CHARS: &[char] = &['a', 'z', '0', '-', '_', ' ', 'é', '中', '🦊'];
        let mut out = String::new();
        while out.len() < max_bytes {
            let c = CHARS[self.next_usize(CHARS.len())];
            if out.len() + c.len_utf8() > max_bytes {
                break;
            }
            out.push(c);
            if self.next_usize(12) == 0 {
                break;
            }
        }
        out
    }
}

struct DenyAll;

impl Admit for DenyAll {
    fn admit(&self, _peer: &PeerId, _alpn: &[u8], _service: &str) -> Admission {
        Admission::Unpaired
    }
}

fn dummy_sign() -> Sign {
    Arc::new(|_| vec![0u8; 64])
}

#[test]
fn data_channel_frame_and_stream_id_bijection_and_adversarial_refusal() {
    let mut rng = SplitMix64::new(0x30cc_9001);

    for i in 0..CASES {
        let stream = match i {
            0 => 0,
            1 => u32::MAX,
            _ => rng.next_u64() as u32,
        };
        let ord = door_rtc::ordinal(stream);
        let one_way = door_rtc::one_way(stream);
        let by_door = door_rtc::by_door(stream);
        assert_eq!(door_rtc::stream_id(ord, one_way, by_door), stream);
        assert!(ord <= (u32::MAX >> 2));

        let data_len = match i {
            0 => 0,
            1 => CHUNK_MAX,
            _ => rng.next_usize(256),
        };
        let mut data = vec![0u8; data_len];
        rng.fill_bytes(&mut data);
        let code = if i == 1 {
            u32::MAX
        } else {
            rng.next_u64() as u32
        };
        let reason = rng.utf8_str(REASON_MAX);

        let frames = [
            Frame::Data {
                stream,
                bytes: &data,
            },
            Frame::Fin { stream },
            Frame::Reset { stream, code },
            Frame::Stop { stream, code },
            Frame::Close {
                code,
                reason: &reason,
            },
        ];
        for frame in frames {
            let encoded = frame.encode().expect("valid frame encodes");
            assert_eq!(Frame::decode(&encoded), Some(frame));
            if !matches!(frame, Frame::Data { .. } | Frame::Close { .. }) {
                let mut trailing = encoded.clone();
                trailing.push(0);
                assert_eq!(Frame::decode(&trailing), None);
            }
            if encoded.len() > 1 && !matches!(frame, Frame::Data { .. } | Frame::Close { .. }) {
                let cut = rng.next_usize(encoded.len());
                assert_eq!(Frame::decode(&encoded[..cut]), None);
            }
        }
    }

    let oversize_data = vec![0u8; CHUNK_MAX + 1];
    assert_eq!(
        Frame::Data {
            stream: 0,
            bytes: &oversize_data,
        }
        .encode(),
        None
    );
    let mut wire_over_data = vec![0u8, 0, 0, 0, 0];
    wire_over_data.extend_from_slice(&oversize_data);
    assert_eq!(Frame::decode(&wire_over_data), None);

    let oversize_reason = "x".repeat(REASON_MAX + 1);
    assert_eq!(
        Frame::Close {
            code: 1,
            reason: &oversize_reason,
        }
        .encode(),
        None
    );
    let mut wire_over_close = vec![4u8, 0, 0, 0, 1];
    wire_over_close.extend_from_slice(oversize_reason.as_bytes());
    assert_eq!(Frame::decode(&wire_over_close), None);

    for _ in 0..(CASES * 2) {
        let len = rng.next_usize(200);
        let mut raw = vec![0u8; len];
        rng.fill_bytes(&mut raw);
        if let Some(decoded) = Frame::decode(&raw) {
            assert_eq!(decoded.encode().as_deref(), Some(raw.as_slice()));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stun_ice_signaling_and_adversarial_udp_payloads_refused_without_panic() {
    let mut rng = SplitMix64::new(0x30cc_9002);

    assert!((4..=256).contains(&ICE_UFRAG.len()));
    assert!((22..=256).contains(&ICE_PWD.len()));
    for word in [ICE_UFRAG, ICE_PWD] {
        assert!(word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/'));
    }

    let cert = Cert::generate().unwrap();
    let door = Door::bind(
        "127.0.0.1:0".parse().unwrap(),
        &cert,
        Arc::new(DenyAll),
        DoorOptions::serving(&[alpn::VOICE_ALPN]),
    )
    .unwrap();
    let target = door.local_addr();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    for i in 0..CASES {
        let len = match i % 5 {
            0 => 0,
            1 => 1 + rng.next_usize(19),
            2 => 20,
            3 => 20 + rng.next_usize(256),
            _ => 1200 + rng.next_usize(300),
        };
        let mut pkt = vec![0u8; len];
        rng.fill_bytes(&mut pkt);
        if (i & 3) == 0 && pkt.len() >= 20 {
            // Craft STUN magic cookie with random/malformed attributes.
            pkt[0] = 0x00;
            pkt[1] = 0x01;
            pkt[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        }
        let _ = StunMessage::parse(&pkt);
        let _ = sock.send_to(&pkt, target).await;
    }

    // Also blast SDP-shaped text fragments over UDP; the door must ignore them cleanly.
    for sdp in [
        b"v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=-\r\n".as_slice(),
        b"a=ice-ufrag:reachdoor\r\na=ice-pwd:wrong\r\n",
        b"a=fingerprint:sha-256 00:11:22\r\n",
        b"\x16\xfe\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05hello",
    ] {
        let _ = StunMessage::parse(sdp);
        let _ = sock.send_to(sdp, target).await;
    }

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(door.admitted(), 0);
    assert_eq!(door.recheck(), 0);
    door.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cert_and_door_route_validation_totality() {
    let mut rng = SplitMix64::new(0x30cc_9003);
    let pin = rng.bytes32();
    let peer = PeerId::from_bytes(rng.bytes32());

    for bad_addr in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 28845),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 28845),
    ] {
        assert!(DoorRoute::new(bad_addr, &[pin], GATEWAY, peer, dummy_sign()).is_err());
    }
    assert!(DoorRoute::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 28845),
        &[],
        GATEWAY,
        peer,
        dummy_sign()
    )
    .is_err());

    let valid_cert = Cert::generate().unwrap();
    let door = Door::bind(
        "127.0.0.1:0".parse().unwrap(),
        &valid_cert,
        Arc::new(DenyAll),
        DoorOptions::serving(&[alpn::VOICE_ALPN]),
    )
    .unwrap();
    let orig_fp = door.fingerprint();

    for i in 0..CASES {
        let der_len = rng.next_usize(64);
        let key_len = rng.next_usize(64);
        let mut der = vec![0u8; der_len];
        let mut key = vec![0u8; key_len];
        rng.fill_bytes(&mut der);
        rng.fill_bytes(&mut key);
        let c = Cert::new(der.clone(), key);
        let expected = digest::digest(&digest::SHA256, &der);
        assert_eq!(c.fingerprint().as_slice(), expected.as_ref());
        let dbg = format!("{c:?}");
        assert_eq!(dbg, format!("Cert({der_len} bytes)"));
        if i < 8 {
            assert!(door.rotate(&c).is_err());
            assert_eq!(door.fingerprint(), orig_fp);
        }

        let ip = if rng.next_bool() {
            let o1 = (rng.next_u64() & 0xff) as u8;
            let o2 = (rng.next_u64() & 0xff) as u8;
            let o3 = (rng.next_u64() & 0xff) as u8;
            let o4 = (rng.next_u64() & 0xff) as u8;
            IpAddr::V4(Ipv4Addr::new(o1, o2, o3, o4))
        } else {
            let s = (rng.next_u64() & 0xffff) as u16;
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, s))
        };
        let port = if (i & 3) == 0 {
            0
        } else {
            1 + (rng.next_u64() % 65535) as u16
        };
        let addr = SocketAddr::new(ip, port);
        if port == 0 || ip.is_unspecified() {
            assert!(DoorRoute::new(addr, &[pin], GATEWAY, peer, dummy_sign()).is_err());
        } else if i < 16 {
            let route = DoorRoute::new(addr, &[pin], GATEWAY, peer, dummy_sign()).unwrap();
            assert_eq!(route.kind(), ROUTE);
            assert_eq!(route.path().via, None);
        }
    }

    let route = DoorRoute::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 28845),
        &[pin],
        GATEWAY,
        peer,
        dummy_sign(),
    )
    .unwrap();
    assert!(route.connect(b"vulpine/unknown/99").await.is_err());
    door.shutdown();
}
