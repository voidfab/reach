use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use reach_core::accept::Admission;
use reach_core::alpn;
use reach_core::door;
use reach_core::session::{BoxFuture, Ended, Listener, Pipe, RecvPipe, SendPipe};
use reach_core::PeerId;
use reach_kit::GRANTED;
use reach_webtransport::{Admit, CertError, Door, DoorCert, DoorOptions, DoorRoute, Sign};
use ring::signature::{Ed25519KeyPair, KeyPair};
use web_transport_noq as wt;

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

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn dummy_sign() -> Sign {
    Arc::new(|_| vec![0u8; 64])
}

#[test]
fn prop_door_route_and_cert_reject_multicast_broadcast_and_unspecified_ips() {
    let mut rng = SplitMix64::new(0xf114_0002_1001_0001);
    let peer = PeerId::from_bytes([1u8; 32]);
    let gateway = PeerId::from_bytes([2u8; 32]);
    let pin = [0xaa; 32];
    let now = now_secs();

    for _ in 0..128 {
        let port = rng.port();
        let mcast_v4 = Ipv4Addr::new(224 + (rng.u8() % 16), rng.u8(), rng.u8(), rng.u8());
        let mcast_v6 = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, u16::from(rng.u8().max(1)));
        for ip in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V4(mcast_v4),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(mcast_v6),
        ] {
            let url = match ip {
                IpAddr::V4(v4) => format!("https://{v4}:{port}/reach/1"),
                IpAddr::V6(v6) => format!("https://[{v6}]:{port}/reach/1"),
            };
            assert!(
                DoorRoute::new(&url, &[pin], gateway, peer, dummy_sign()).is_err(),
                "must reject {url}"
            );
            let name = ip.to_string();
            assert_eq!(
                DoorCert::generate(&[name.as_str()], now).unwrap_err(),
                CertError::Name,
                "cert must reject {name}"
            );
        }
    }
}

struct ServiceScopedAdmit {
    allowed_service: Mutex<Option<String>>,
    seen_services: Mutex<Vec<String>>,
}

impl Admit for ServiceScopedAdmit {
    fn admit(&self, _peer: &PeerId, _alpn: &[u8], service: &str) -> Admission {
        self.seen_services.lock().unwrap().push(service.to_string());
        if self.allowed_service.lock().unwrap().as_deref() == Some(service) {
            Admission::Admit
        } else {
            Admission::Unpaired
        }
    }
}

#[tokio::test]
async fn door_recheck_uses_session_service_and_rejects_query_string_requests() {
    let cert = DoorCert::generate(&["127.0.0.1"], now_secs()).unwrap();
    let pin = cert.fingerprint();
    let admit = Arc::new(ServiceScopedAdmit {
        allowed_service: Mutex::new(Some("svc-alpha".to_string())),
        seen_services: Mutex::new(Vec::new()),
    });
    let door = Door::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &cert,
        Arc::clone(&admit) as Arc<dyn Admit>,
        DoorOptions::serving(&[GRANTED]),
    )
    .unwrap();
    let addr = door.local_addr().unwrap();

    let client = wt::ClientBuilder::new()
        .with_server_certificate_hashes(vec![pin.to_vec()])
        .unwrap();

    // 1. Query string on /reach/1 must be rejected by the door.
    let bad_url: url::Url = format!("https://127.0.0.1:{}/reach/1?smuggle=1", addr.port())
        .parse()
        .unwrap();
    assert!(
        client.connect(bad_url).await.is_err(),
        "door must reject query string on /reach/1"
    );

    // 2. Connect with service="svc-alpha", verify recheck preserves it and revokes when removed.
    let kp = Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
    let peer = PeerId::from_bytes(kp.public_key().as_ref().try_into().unwrap());

    let ok_url: url::Url = format!("https://127.0.0.1:{}/reach/1", addr.port())
        .parse()
        .unwrap();
    let wt_session = client.connect(ok_url).await.unwrap();
    let (send, recv) = wt_session.accept_bi().await.unwrap();
    let mut pipe = Pipe {
        send: Box::new(WtSend(send)),
        recv: Box::new(WtRecv(recv)),
    };
    let verdict = door::knock(
        &mut pipe,
        peer,
        alpn::word_of(GRANTED).unwrap(),
        "svc-alpha",
        door::proof::ED25519,
        |fp| *fp == pin,
        |stmt| kp.sign(stmt).as_ref().to_vec(),
    )
    .await
    .unwrap();
    assert!(verdict.admitted);

    let incoming = door.accept().await.unwrap();
    let _server_session = incoming.admit().await.unwrap();

    // Service still allowed: recheck must NOT falsely revoke (would fail if "" were passed).
    assert_eq!(door.recheck(), 0);
    assert!(admit
        .seen_services
        .lock()
        .unwrap()
        .iter()
        .all(|s| s == "svc-alpha"));

    // Revoke svc-alpha: recheck MUST close the session.
    *admit.allowed_service.lock().unwrap() = Some("svc-beta".to_string());
    assert_eq!(door.recheck(), 1);
    door.shutdown();
}

struct WtSend(wt::SendStream);
struct WtRecv(wt::RecvStream);

fn closed_err() -> Ended {
    Ended {
        code: None,
        reason: "closed".to_string(),
    }
}

impl SendPipe for WtSend {
    fn write_all<'a>(&'a mut self, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), Ended>> {
        Box::pin(async move { self.0.write_all(bytes).await.map_err(|_| closed_err()) })
    }

    fn finish(&mut self) -> Result<(), Ended> {
        self.0.finish().map_err(|_| closed_err())
    }

    fn reset(&mut self, code: u32) {
        let _ = self.0.reset(code);
    }
}

impl RecvPipe for WtRecv {
    fn read<'a>(&'a mut self, into: &'a mut [u8]) -> BoxFuture<'a, Result<Option<usize>, Ended>> {
        Box::pin(async move { self.0.read(into).await.map_err(|_| closed_err()) })
    }

    fn stop(&mut self, code: u32) {
        let _ = self.0.stop(code);
    }
}
