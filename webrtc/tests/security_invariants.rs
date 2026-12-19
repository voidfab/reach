use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use reach_core::accept::Admission;
use reach_core::session::{Listener, Route};
use reach_core::PeerId;
use reach_kit::GRANTED;
use reach_webrtc::{Admit, Cert, Door, DoorOptions, DoorRoute, Sign};
use ring::signature::{Ed25519KeyPair, KeyPair};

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

fn dummy_sign() -> Sign {
    Arc::new(|_| vec![0u8; 64])
}

#[test]
fn prop_webrtc_door_route_rejects_multicast_broadcast_and_unspecified_targets() {
    let mut rng = SplitMix64::new(0xf114_0003_2001_0001);
    let peer = PeerId::from_bytes([3u8; 32]);
    let gateway = PeerId::from_bytes([4u8; 32]);
    let pin = [0xbb; 32];

    for _ in 0..128 {
        let port = rng.port();
        let mcast_v4 = Ipv4Addr::new(224 + (rng.u8() % 16), rng.u8(), rng.u8(), rng.u8());
        let mcast_v6 = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, u16::from(rng.u8().max(1)));
        for addr in [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), port),
            SocketAddr::new(IpAddr::V4(mcast_v4), port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
            SocketAddr::new(IpAddr::V6(mcast_v6), port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        ] {
            assert!(
                DoorRoute::new(addr, &[pin], gateway, peer, dummy_sign()).is_err(),
                "must reject {addr}"
            );
        }
    }
}

struct ToggleAdmit {
    allow: Mutex<bool>,
}

impl Admit for ToggleAdmit {
    fn admit(&self, _peer: &PeerId, _alpn: &[u8], _service: &str) -> Admission {
        if *self.allow.lock().unwrap() {
            Admission::Admit
        } else {
            Admission::Unpaired
        }
    }
}

#[tokio::test]
async fn webrtc_door_recheck_tracks_session_and_closes_when_revoked() {
    let cert = Cert::generate().unwrap();
    let pin = cert.fingerprint();
    let admit = Arc::new(ToggleAdmit {
        allow: Mutex::new(true),
    });
    let door = Door::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &cert,
        Arc::clone(&admit) as Arc<dyn Admit>,
        DoorOptions::serving(&[GRANTED]),
    )
    .unwrap();
    let addr = door.local_addr();

    let kp = Arc::new(Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).unwrap());
    let peer = PeerId::from_bytes(kp.public_key().as_ref().try_into().unwrap());
    let sign_kp = Arc::clone(&kp);
    let route = DoorRoute::new(
        addr,
        &[pin],
        PeerId::from_bytes([5u8; 32]),
        peer,
        Arc::new(move |stmt| sign_kp.sign(stmt).as_ref().to_vec()),
    )
    .unwrap();

    let _client_session = route.connect(GRANTED).await.unwrap();
    let incoming = door.accept().await.unwrap();
    let _server_session = incoming.admit().await.unwrap();

    assert_eq!(door.recheck(), 0);
    *admit.allow.lock().unwrap() = false;
    assert_eq!(door.recheck(), 1);
    door.shutdown();
}
