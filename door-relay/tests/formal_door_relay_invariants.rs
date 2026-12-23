use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
};

use iroh::{EndpointAddr, SecretKey};
use reach_core::{
    door_relay::{
        datagram, lane, split, Frame, Kind, Lane, RelayError, Relayed, BODY_MAX, FLOW_BYTES,
        PACKET_MAX,
    },
    hex::hex,
};
use reach_door_relay::{
    attest::CommandAttester,
    leg::Stamp,
    store::{Store, StoreError},
    DoorRelay, Invitation, PairError, Plan,
};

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

    fn hex_bytes(&mut self, byte_len: usize) -> String {
        hex(&self.bytes(byte_len))
    }
}

fn scratch(name: &str, seed: u64) -> PathBuf {
    let dir = PathBuf::from(".t").join(format!(
        "door-relay-{}-{name}-{seed:08x}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn formal_frame_roundtrip_stream_rechunking_and_oversize_rejection() {
    let mut rng = SplitMix64::new(0x1020_3040_5060_7080);

    for _ in 0..320 {
        let flow = rng.next_u64() as u32;
        let frame = match rng.usize(5) {
            0 => Frame::Open {
                flow,
                kind: Kind::WebTransport,
            },
            1 => Frame::Open {
                flow,
                kind: Kind::WebRtc,
            },
            2 => Frame::Gone { flow },
            3 => Frame::Admitted {
                flow,
                on: rng.usize(2) == 0,
            },
            _ => {
                let len = 1 + rng.usize(PACKET_MAX);
                Frame::Packet {
                    flow,
                    bytes: rng.bytes(len),
                }
            }
        };
        let encoded = frame.encode().expect("valid frame encodes");
        assert!(encoded.len() >= 2 && encoded.len() <= 2 + BODY_MAX);
        assert_eq!(
            Frame::take(&encoded),
            Ok(Some((frame.clone(), encoded.len())))
        );

        // Any proper prefix returns Ok(None) (never panics or misparses).
        let cut = rng.usize(encoded.len());
        assert_eq!(Frame::take(&encoded[..cut]), Ok(None));

        // Streaming re-chunking with arbitrary chunk sizes decodes identically.
        let mut held = Vec::new();
        let mut at = 0;
        let mut got = Vec::new();
        while at < encoded.len() {
            let step = 1 + rng.usize(19);
            let end = (at + step).min(encoded.len());
            held.extend_from_slice(&encoded[at..end]);
            at = end;
            while let Some((f, used)) = Frame::take(&held).unwrap() {
                got.push(f);
                held.drain(..used);
            }
        }
        assert_eq!(got, vec![frame]);
        assert!(held.is_empty());
    }

    // Empty and oversized packets are never encoded; impossible lengths are rejected at 2 bytes.
    assert_eq!(
        Frame::Packet {
            flow: 1,
            bytes: Vec::new()
        }
        .encode(),
        None
    );
    for extra in [1usize, 2, 16, 512, 4096] {
        let big = Frame::Packet {
            flow: 1,
            bytes: vec![0x42; PACKET_MAX + extra],
        };
        assert_eq!(big.encode(), None);
    }
    assert_eq!(Frame::take(&[0, 0]), Err(RelayError::Length));
    for bad_len in [BODY_MAX + 1, BODY_MAX + 2, usize::from(u16::MAX)] {
        let hdr = u16::try_from(bad_len).unwrap().to_be_bytes();
        assert_eq!(Frame::take(&hdr), Err(RelayError::Length));
    }
}

#[test]
fn formal_adversarial_frame_and_datagram_totality() {
    let mut rng = SplitMix64::new(0xabcd_ef01_2345_6789);

    for _ in 0..512 {
        let len = rng.usize(2048);
        let raw = rng.bytes(len);
        // Frame::take never panics and if it yields a frame, it re-encodes to the exact consumed prefix.
        if let Ok(Some((frame, used))) = Frame::take(&raw) {
            assert!(used >= 2 && used <= raw.len() && used <= 2 + BODY_MAX);
            assert_eq!(frame.encode().as_deref(), Some(&raw[..used]));
            if let Frame::Packet { bytes, .. } = &frame {
                assert!(!bytes.is_empty() && bytes.len() <= PACKET_MAX);
            }
        }

        // Datagram split totality & round-trip.
        if let Some((flow, payload)) = split(&raw) {
            assert!(!payload.is_empty());
            assert_eq!(datagram(flow, payload), raw);
        } else {
            assert!(raw.len() <= FLOW_BYTES);
        }

        // Lane selection totality across extreme sizes.
        let pkt_len = if rng.usize(5) == 0 {
            PACKET_MAX + 1 + rng.usize(4096)
        } else {
            rng.usize(PACKET_MAX + 2)
        };
        let dmax = match rng.usize(4) {
            0 => None,
            1 => Some(0),
            2 => Some(rng.usize(2000)),
            _ => Some(usize::MAX),
        };
        let chosen = lane(pkt_len, dmax);
        if pkt_len == 0 || pkt_len > PACKET_MAX {
            assert_eq!(chosen, Lane::Drop);
        } else if dmax.is_some_and(|m| pkt_len.saturating_add(FLOW_BYTES) <= m) {
            assert_eq!(chosen, Lane::Datagram);
        } else {
            assert_eq!(chosen, Lane::Stream);
        }
    }
}

#[test]
fn formal_invitation_parsing_scheme_pinning_and_direct_bounds() {
    let mut rng = SplitMix64::new(0x7777_6666_5555_4444);

    // 256+ valid invitations in v1 and v2 round-trip and redact Debug.
    for _ in 0..256 {
        let raw_key: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let id = SecretKey::from_bytes(&raw_key).public();
        let token = rng.hex_bytes(32);
        let relay = match rng.usize(5) {
            0 => "",
            1 => "https://relay.example.com",
            2 => "https://relay.example.com:8443",
            3 => "http://127.0.0.1:9000",
            _ => "http://localhost:9000",
        };
        let v1 = format!("vulpine-reach:1:{token}:{id}:{relay}");
        let parsed_v1: Invitation = v1.parse().expect("valid v1");
        assert_eq!(parsed_v1.gateway.id, id);
        assert_eq!(format!("{parsed_v1:?}"), "Invitation(..)");
        assert!(!format!("{parsed_v1:?}").contains(&token));
        assert!(!format!("{parsed_v1:?}").contains(&id.to_string()));

        let direct_count = 1 + rng.usize(4);
        let mut addrs = Vec::new();
        for _ in 0..direct_count {
            let ip = Ipv4Addr::new(
                10,
                (rng.next_u64() & 0xff) as u8,
                (rng.next_u64() & 0xff) as u8,
                1 + (rng.next_u64() % 250) as u8,
            );
            let port = 1 + (rng.next_u64() % 65_534) as u16;
            addrs.push(format!("{ip}-{port}"));
        }
        let v2 = format!("vulpine-reach:2:{token}:{id}:{}:{relay}", addrs.join(","));
        let parsed_v2: Invitation = v2.parse().expect("valid v2");
        assert_eq!(parsed_v2.gateway.id, id);
        assert!(Plan::toward(&parsed_v2.gateway).is_some());
    }

    // Adversarial strings & scheme downgrade attempts are always refused without panic.
    let id = SecretKey::from_bytes(&[7u8; 32]).public();
    let token = "ab".repeat(32);
    for bad_scheme in [
        "http://relay.example.com",
        "http://192.0.2.1:8080",
        "http://203.0.113.1:8080",
        "ws://relay.example.com",
        "wss://relay.example.com",
        "ftp://relay.example.com",
        "javascript:alert(1)",
    ] {
        let raw = format!("vulpine-reach:1:{token}:{id}:{bad_scheme}");
        assert!(raw.parse::<Invitation>().is_err(), "{raw}");
    }

    // Oversized direct list (10,000 addresses) must be rejected quickly without OOM.
    let huge_direct = vec!["192.0.2.1-7843"; 10_000].join(",");
    let huge_v2 = format!("vulpine-reach:2:{token}:{id}:{huge_direct}:");
    assert!(huge_v2.parse::<Invitation>().is_err());

    for _ in 0..320 {
        let len = rng.usize(256);
        let raw = rng.bytes(len);
        let text = String::from_utf8_lossy(&raw);
        let _ = text.parse::<Invitation>();
    }
}

#[test]
fn formal_store_permissions_version_and_scheme_pinning_invariants() {
    let mut rng = SplitMix64::new(0xface_b00c_dead_1234);
    let root = scratch("store", rng.next_u64());
    let store = Store::open_dir(root.clone()).unwrap();
    let key = store.secret_key().unwrap();
    assert_eq!(store.secret_key().unwrap().to_bytes(), key.to_bytes());

    // Any group/other permission bit on gateway.json or secret.key must be refused as Exposed.
    let gw_id = SecretKey::from_bytes(&[9u8; 32]).public();
    let gw_addr = EndpointAddr::new(gw_id)
        .with_relay_url("https://relay.example.com".parse().unwrap())
        .with_ip_addr(SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 7843)));
    store.save_gateway("primary", &gw_addr).unwrap();
    let gw_path = store.dir().join("gateway.json");
    for bad_mode in [0o604u32, 0o640, 0o644, 0o660, 0o666, 0o777] {
        fs::set_permissions(&gw_path, fs::Permissions::from_mode(bad_mode)).unwrap();
        assert!(
            matches!(store.gateway(), Err(StoreError::Exposed(_))),
            "mode={bad_mode:o}"
        );
    }
    fs::set_permissions(&gw_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Regression: gateway.json with version != 1 or non-https/non-loopback relay_url must be refused.
    for bad_ver in [0u32, 2, 99, u32::MAX] {
        let json = serde_json::json!({
            "version": bad_ver,
            "label": "primary",
            "endpoint_id": gw_id.to_string(),
            "relay_url": "https://relay.example.com",
            "direct": "192.0.2.5-7843"
        });
        fs::write(&gw_path, json.to_string()).unwrap();
        assert!(
            matches!(store.gateway(), Err(StoreError::Corrupt(_))),
            "bad_ver={bad_ver}"
        );
    }
    for bad_url in [
        "http://evil.example.com",
        "http://192.0.2.9:8080",
        "ftp://relay.example.com",
    ] {
        let json = serde_json::json!({
            "version": 1,
            "label": "primary",
            "endpoint_id": gw_id.to_string(),
            "relay_url": bad_url,
            "direct": "192.0.2.5-7843"
        });
        fs::write(&gw_path, json.to_string()).unwrap();
        assert!(
            matches!(store.gateway(), Err(StoreError::Corrupt(_))),
            "bad_url={bad_url}"
        );
    }

    // Adversarial JSON corruption never panics.
    for _ in 0..256 {
        let len = rng.usize(256);
        let raw = rng.bytes(len);
        fs::write(&gw_path, &raw).unwrap();
        let _ = store.gateway();
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn formal_relayed_canonical_set_attester_path_and_zero_leak_invariants() {
    let mut rng = SplitMix64::new(0x0a0b_0c0d_0e0f_1122);
    let relayed = Relayed::default();
    let mut expected = std::collections::HashSet::new();

    for _ in 0..256 {
        let ip = Ipv4Addr::new(
            127,
            0,
            (rng.next_u64() & 3) as u8,
            1 + (rng.next_u64() % 16) as u8,
        );
        let port = 10_000 + (rng.next_u64() % 64) as u16;
        let v4 = SocketAddr::from((ip, port));
        let mapped_v6 = SocketAddr::from((ip.to_ipv6_mapped(), port));
        if rng.usize(2) == 0 {
            relayed.add(&mapped_v6);
            expected.insert(v4);
        } else {
            relayed.remove(&v4);
            expected.remove(&v4);
        }
        assert_eq!(relayed.contains(&v4), expected.contains(&v4));
        assert_eq!(relayed.contains(&mapped_v6), expected.contains(&v4));
        assert_eq!(relayed.len(), expected.len());
        let dbg = format!("{relayed:?}");
        assert!(!dbg.contains("127.0."));
        assert!(!dbg.contains(&port.to_string()));
    }

    // Relative attester paths are always refused.
    for rel in ["", "signer", "./signer", "../signer", "bin/signer"] {
        assert!(CommandAttester::new(PathBuf::from(rel)).is_err(), "{rel:?}");
    }

    // Stamp idle_ms is monotonic-safe and never panics.
    let stamp = Stamp::now();
    stamp.touch();
    let _ = stamp.idle_ms();

    // Frame and PairError debug/display never leak packet bytes.
    let secret_pkt = vec![0xde, 0xad, 0xbe, 0xef, 0x41, 0x42, 0x43, 0x44];
    let frame = Frame::Packet {
        flow: 42,
        bytes: secret_pkt,
    };
    let fdbg = format!("{frame:?}");
    assert_eq!(fdbg, "Packet(42, 8 bytes)");
    assert!(!fdbg.contains("ABCD"));
    let _ = format!(
        "{}",
        PairError::Refused(reach_core::pairing::Refusal::Expired)
    );
}

#[tokio::test]
async fn formal_door_relay_rejects_empty_listen_and_plan_toward_empty_gateway() {
    let id = SecretKey::from_bytes(&[3u8; 32]).public();
    let empty_gw = EndpointAddr::new(id);
    assert!(Plan::toward(&empty_gw).is_none());

    let plan = Plan::toward(
        &EndpointAddr::new(id).with_ip_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 7843))),
    )
    .expect("direct plan");
    let key = SecretKey::from_bytes(&[4u8; 32]);
    assert!(DoorRelay::spawn(key, plan, empty_gw, &[]).await.is_err());
}
