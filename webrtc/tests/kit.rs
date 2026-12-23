//! The WebRTC door passes the reach conformance kit (`reach_kit::check`) on loopback,
//! with a native client that pins the door's certificate by hash and proves an Ed25519 key in the door hello, as a
//! browser will.
//!
//! Nothing leaves the machine: the door binds 127.0.0.1 on a port the system picks.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reach_core::accept::Admission;
use reach_core::session::{BoxFuture, Bytes, Ended, Listener, Route, Session};
use reach_core::{close, PeerId};
use reach_kit::{Carrier, Client, GRANTED, UNGRANTED};
use reach_webrtc::{Cert, Door, DoorOptions, DoorRoute, Sign};
use ring::signature::{Ed25519KeyPair, KeyPair};

const DEADLINE: Duration = Duration::from_secs(60);
const GATEWAY: PeerId = PeerId::from_bytes([0xAA; 32]);

/// A paired list for the test: the keys that are paired. A paired key is granted [`GRANTED`] and nothing else, as
/// a new client row's default grants are.
#[derive(Default)]
struct Paired(Mutex<HashSet<PeerId>>);

impl reach_webrtc::Admit for Paired {
    fn admit(&self, peer: &PeerId, alpn: &[u8], _service: &str) -> Admission {
        if !self.0.lock().unwrap().contains(peer) {
            Admission::Unpaired
        } else if alpn == GRANTED {
            Admission::Admit
        } else {
            Admission::Role
        }
    }
}

struct Key {
    pair: Arc<Ed25519KeyPair>,
    peer: PeerId,
}

fn key(seed: u8) -> Key {
    let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let peer = PeerId::from_bytes(pair.public_key().as_ref().try_into().unwrap());
    Key {
        pair: Arc::new(pair),
        peer,
    }
}

fn signer(key: &Key) -> Sign {
    let pair = Arc::clone(&key.pair);
    Arc::new(move |statement| pair.sign(statement).as_ref().to_vec())
}

/// The door sends its verdict before it counts the session, so a client can be connected a moment before the count.
async fn door_has_admitted(door: &Door, want: u64) {
    let counted = tokio::time::timeout(Duration::from_secs(5), async {
        while door.admitted() != want {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    assert!(
        counted.await.is_ok(),
        "the door admitted {}, not {want}",
        door.admitted()
    );
}

struct DoorCarrier {
    door: Door,
    paired: Arc<Paired>,
    addr: SocketAddr,
    next: AtomicU8,
}

impl DoorCarrier {
    fn open_with(options: DoorOptions) -> DoorCarrier {
        let cert = Cert::generate().unwrap();
        let paired = Arc::new(Paired::default());
        let door = Door::bind(
            "127.0.0.1:0".parse().unwrap(),
            &cert,
            paired.clone(),
            options,
        )
        .unwrap();
        let addr = door.local_addr();
        DoorCarrier {
            door,
            paired,
            addr,
            next: AtomicU8::new(1),
        }
    }

    fn open() -> DoorCarrier {
        Self::open_with(DoorOptions::serving(&[GRANTED, UNGRANTED]))
    }

    fn route(&self, key: &Key) -> DoorRoute {
        DoorRoute::new(
            self.addr,
            &[self.door.fingerprint()],
            GATEWAY,
            key.peer,
            signer(key),
        )
        .unwrap()
    }

    fn pair(&self, seed: u8) -> Key {
        let key = key(seed);
        self.paired.0.lock().unwrap().insert(key.peer);
        key
    }

    fn client(&self, paired: bool) -> Client {
        let key = key(self.next.fetch_add(1, Ordering::Relaxed));
        if paired {
            self.paired.0.lock().unwrap().insert(key.peer);
        }
        Client {
            peer: key.peer,
            route: Box::new(self.route(&key)),
        }
    }
}

impl Carrier for DoorCarrier {
    fn name(&self) -> &'static str {
        "webrtc door"
    }

    fn paired_client(&self) -> BoxFuture<'_, Client> {
        Box::pin(std::future::ready(self.client(true)))
    }

    fn unpaired_client(&self) -> BoxFuture<'_, Client> {
        Box::pin(std::future::ready(self.client(false)))
    }

    fn served(&self) -> BoxFuture<'_, Result<Box<dyn Session>, Ended>> {
        Box::pin(async move {
            let incoming = self.door.accept().await?;
            incoming.admit().await.map_err(|err| Ended {
                code: None,
                reason: err.to_string(),
            })
        })
    }

    fn revoke(&self, peer: PeerId) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.paired.0.lock().unwrap().remove(&peer);
            self.door.revoke(&peer);
        })
    }

    fn admitted(&self) -> u64 {
        self.door.admitted()
    }

    fn settle(&self) -> BoxFuture<'_, ()> {
        Box::pin(tokio::time::sleep(Duration::from_millis(100)))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_webrtc_door_passes_the_kit() {
    let carrier = DoorCarrier::open();
    let result = tokio::time::timeout(DEADLINE, reach_kit::check(&carrier))
        .await
        .expect("the kit did not finish in time");
    if let Err(failure) = result {
        panic!("{failure}");
    }
    assert_eq!(
        carrier.door.admitted(),
        3,
        "echo, revoke and the datagram cap each admit one, and nothing else is admitted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admitted_session_names_its_ends_its_protocol_and_its_path() {
    let carrier = DoorCarrier::open();
    let key = carrier.pair(40);
    let route = carrier.route(&key);
    let session = route.connect(GRANTED).await.unwrap();
    let served = carrier.served().await.unwrap();

    assert_eq!(
        served.peer(),
        key.peer,
        "the door names the key the hello proved"
    );
    assert_eq!(
        session.peer(),
        GATEWAY,
        "the client names the gateway its pins came from"
    );
    assert_eq!(session.alpn(), GRANTED);
    assert_eq!(served.alpn(), GRANTED);
    assert_eq!(route.kind(), "webrtc");
    assert_eq!(session.path().via, Some("direct"));
    assert_eq!(route.path().via, Some("direct"));
    let max = session.caps().datagram_max.expect("a door has datagrams");
    assert!(max >= 1000, "a voice frame fits: {max}");
    assert_eq!(served.caps().datagram_max, Some(max));

    drop(session);
    assert_eq!(
        route.path().via,
        None,
        "the route keeps no session its owner dropped"
    );
    // A client that drops its session closes it: the door's end reads the close.
    let ended = tokio::time::timeout(Duration::from_secs(5), served.closed())
        .await
        .expect("the door's end sees a dropped session close");
    assert_eq!(ended.code, Some(close::DONE));
}

/// The words a refused dial fails with.
async fn refusal(route: &DoorRoute, alpn: &[u8]) -> String {
    match route.connect(alpn).await {
        Ok(_) => panic!("the dial was admitted"),
        Err(err) => err.to_string(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_is_refused_in_a_word_that_names_no_key_and_nothing_refused_is_admitted() {
    let carrier = DoorCarrier::open();
    let paired = carrier.pair(50);

    // A key that is not paired.
    let stranger = key(51);
    let words = refusal(&carrier.route(&stranger), GRANTED).await;
    assert!(words.contains("unpaired (code 2)"), "{words}");
    assert!(!words.contains(&stranger.peer.to_string()), "{words}");

    // A paired key asking for a protocol its row lacks, and for one the door does not serve at all.
    let words = refusal(&carrier.route(&paired), UNGRANTED).await;
    assert!(words.contains("role (code 4)"), "{words}");
    let words = refusal(&carrier.route(&paired), reach_core::alpn::MCP_ALPN).await;
    assert!(words.contains("protocol (code 1)"), "{words}");

    // A paired key's name with somebody else's signature: the proof fails before the list is read.
    let forged = DoorRoute::new(
        carrier.addr,
        &[carrier.door.fingerprint()],
        GATEWAY,
        paired.peer,
        signer(&stranger),
    )
    .unwrap();
    let words = refusal(&forged, GRANTED).await;
    assert!(words.contains("proof (code 1)"), "{words}");

    // A client that pinned another certificate never gets as far as the hello.
    let unpinned = DoorRoute::new(
        carrier.addr,
        &[[7u8; 32]],
        GATEWAY,
        paired.peer,
        signer(&paired),
    )
    .unwrap();
    let words = refusal(&unpinned, GRANTED).await;
    assert!(words.starts_with("webrtc route: connect"), "{words}");
    assert!(words.contains("not pinned"), "{words}");
    assert!(!words.contains("127.0.0.1"), "{words}");

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(carrier.door.admitted(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signature_made_for_one_hello_is_refused_at_the_next() {
    let carrier = DoorCarrier::open();
    let key = carrier.pair(60);

    // The first hello's statement is signed and kept, and a signature that proves nothing is sent in its place.
    // The second hello is answered with the kept signature: right key, right protocol, another hello's nonce.
    let kept: Arc<Mutex<Option<Vec<u8>>>> = Arc::default();
    let pair = Arc::clone(&key.pair);
    let replay: Sign = {
        let kept = Arc::clone(&kept);
        Arc::new(move |statement| {
            let mut kept = kept.lock().unwrap();
            match kept.clone() {
                Some(old) => old,
                None => {
                    *kept = Some(pair.sign(statement).as_ref().to_vec());
                    vec![0u8; 64]
                }
            }
        })
    };
    let route = DoorRoute::new(
        carrier.addr,
        &[carrier.door.fingerprint()],
        GATEWAY,
        key.peer,
        replay,
    )
    .unwrap();
    let words = refusal(&route, GRANTED).await;
    assert!(words.contains("proof (code 1)"), "{words}");
    assert!(kept.lock().unwrap().is_some());
    let words = refusal(&route, GRANTED).await;
    assert!(
        words.contains("proof (code 1)"),
        "a replayed proof: {words}"
    );
    assert_eq!(carrier.door.admitted(), 0);

    // The same key with its own signature over this hello is admitted: the refusals were the proof's.
    let session = carrier.route(&key).connect(GRANTED).await.unwrap();
    door_has_admitted(&carrier.door, 1).await;
    session.close(close::DONE, b"done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_never_answers_the_hello_is_dropped() {
    let mut options = DoorOptions::serving(&[GRANTED]);
    options.hello_timeout = Duration::from_millis(400);
    let carrier = DoorCarrier::open_with(options);
    let key = carrier.pair(65);
    // A signer that takes longer than the door waits.
    let pair = Arc::clone(&key.pair);
    let slow: Sign = Arc::new(move |statement| {
        std::thread::sleep(Duration::from_millis(1500));
        pair.sign(statement).as_ref().to_vec()
    });
    let route = DoorRoute::new(
        carrier.addr,
        &[carrier.door.fingerprint()],
        GATEWAY,
        key.peer,
        slow,
    )
    .unwrap();
    let words = refusal(&route, GRANTED).await;
    assert!(words.starts_with("webrtc route: hello"), "{words}");
    assert_eq!(carrier.door.admitted(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_megabyte_crosses_a_stream_each_way_whole_and_in_order() {
    let carrier = DoorCarrier::open();
    let key = carrier.pair(66);
    let session = carrier.route(&key).connect(GRANTED).await.unwrap();
    let served = carrier.served().await.unwrap();
    let body: Vec<u8> = (0..1_048_576u32).map(|i| (i % 251) as u8).collect();

    let mut up = session.open_bi().await.unwrap();
    let sent = body.clone();
    let writing = tokio::spawn(async move {
        up.send.write_all(&sent).await.unwrap();
        up.send.finish().unwrap();
        up.recv
    });
    let mut down = served.accept_bi().await.unwrap();
    let mut got = Vec::new();
    let mut buf = vec![0u8; 8192];
    while let Some(n) = down.recv.read(&mut buf).await.unwrap() {
        got.extend_from_slice(&buf[..n]);
    }
    assert!(got == body, "{} bytes arrived of {}", got.len(), body.len());
    let mut back = writing.await.unwrap();

    // And the same the other way, on the same stream.
    let sent = body.clone();
    let writing = tokio::spawn(async move {
        down.send.write_all(&sent).await.unwrap();
        down.send.finish().unwrap();
    });
    let mut got = Vec::new();
    while let Some(n) = back.read(&mut buf).await.unwrap() {
        got.extend_from_slice(&buf[..n]);
    }
    assert!(
        got == body,
        "{} bytes came back of {}",
        got.len(),
        body.len()
    );
    writing.await.unwrap();
    session.close(close::DONE, b"done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_stream_refuses_its_writer_and_a_reset_one_its_reader() {
    let carrier = DoorCarrier::open();
    let key = carrier.pair(67);
    let session = carrier.route(&key).connect(GRANTED).await.unwrap();
    let served = carrier.served().await.unwrap();

    let mut up = session.open_bi().await.unwrap();
    up.send.write_all(b"first").await.unwrap();
    let mut down = served.accept_bi().await.unwrap();
    down.recv.stop(9);
    let stopped = async {
        loop {
            if let Err(ended) = up.send.write_all(b"more").await {
                return ended;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let ended = tokio::time::timeout(Duration::from_secs(5), stopped)
        .await
        .expect("a stopped stream refuses its writer");
    assert_eq!(ended.code, Some(9));

    down.send.reset(11);
    let mut buf = [0u8; 8];
    let ended = tokio::time::timeout(Duration::from_secs(5), up.recv.read(&mut buf))
        .await
        .expect("a reset reaches the reader")
        .expect_err("a reset stream has no clean end");
    assert_eq!(ended.code, Some(11));

    // The session itself is untouched: a datagram still crosses.
    session
        .send_datagram(Bytes::from_static(b"still here"))
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), served.recv_datagram())
        .await
        .expect("a datagram after the stream ended")
        .unwrap();
    assert_eq!(got, "still here");
    session.close(close::DONE, b"done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotated_certificate_is_served_to_the_next_client_and_open_sessions_stay() {
    let carrier = DoorCarrier::open();
    let key = carrier.pair(68);
    let old = carrier.door.fingerprint();
    let session = carrier.route(&key).connect(GRANTED).await.unwrap();
    let served = carrier.served().await.unwrap();

    let next = Cert::generate().unwrap();
    carrier.door.rotate(&next).unwrap();
    assert_eq!(carrier.door.fingerprint(), next.fingerprint());
    assert_ne!(old, next.fingerprint());

    // A client that pinned only the old certificate is not served any more.
    let stale = DoorRoute::new(carrier.addr, &[old], GATEWAY, key.peer, signer(&key)).unwrap();
    let words = refusal(&stale, GRANTED).await;
    assert!(words.contains("not pinned"), "{words}");
    // One that pinned both, as a pins list names them, is.
    let both = DoorRoute::new(
        carrier.addr,
        &[old, next.fingerprint()],
        GATEWAY,
        key.peer,
        signer(&key),
    )
    .unwrap();
    let second = both.connect(GRANTED).await.unwrap();

    // The session opened before the rotation still carries.
    session.send_datagram(Bytes::from_static(b"old")).unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), served.recv_datagram())
        .await
        .expect("the older session still carries")
        .unwrap();
    assert_eq!(got, "old");

    // A key the stack cannot read is refused at the rotation, and the door keeps serving what it had.
    let unreadable = Cert::new(vec![1, 2, 3], vec![4, 5, 6]);
    assert!(carrier.door.rotate(&unreadable).is_err());
    assert_eq!(carrier.door.fingerprint(), next.fingerprint());
    session.close(close::DONE, b"done");
    second.close(close::DONE, b"done");
}

/// The helper binds its doors on every interface, IPv6 and IPv4 on one socket. A client that dials the IPv4
/// loopback reaches a door bound that way, and so does one that dials the IPv6 loopback.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_door_bound_on_every_interface_serves_both_address_families() {
    let cert = Cert::generate().unwrap();
    let paired = Arc::new(Paired::default());
    let door = Door::bind(
        "[::]:0".parse().unwrap(),
        &cert,
        paired.clone(),
        DoorOptions::serving(&[GRANTED]),
    )
    .unwrap();
    let port = door.local_addr().port();
    let key = key(69);
    paired.0.lock().unwrap().insert(key.peer);
    for (family, host) in [("IPv4", "127.0.0.1"), ("IPv6", "[::1]")] {
        let addr: SocketAddr = format!("{host}:{port}").parse().unwrap();
        let route =
            DoorRoute::new(addr, &[door.fingerprint()], GATEWAY, key.peer, signer(&key)).unwrap();
        let session = tokio::time::timeout(Duration::from_secs(10), route.connect(GRANTED))
            .await
            .unwrap_or_else(|_| panic!("{family}: the dial hung"))
            .unwrap_or_else(|err| panic!("{family}: {err}"));
        let served = door.accept().await.unwrap().admit().await.unwrap();
        session.send_datagram(Bytes::from_static(b"hello")).unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), served.recv_datagram())
            .await
            .unwrap_or_else(|_| panic!("{family}: no datagram"))
            .unwrap();
        assert_eq!(got, "hello", "{family}");
        session.close(close::DONE, b"done");
    }
    assert_eq!(door.admitted(), 2);
}

/// The door's row of the latency budget: dial to an admitted session (ICE, DTLS, SCTP, the two channels, the hello's
/// three frames), and one datagram there and back. Loopback, so it is the door's own cost and no network's. Run
/// with `--ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a timing receipt, not a rule"]
async fn timing_dial_to_admitted_and_a_datagram_round_trip() {
    let carrier = DoorCarrier::open();
    let key = carrier.pair(70);
    let route = carrier.route(&key);
    let mut dials = Vec::new();
    let mut trips = Vec::new();
    for round in 0..21 {
        let started = std::time::Instant::now();
        let session = route.connect(GRANTED).await.unwrap();
        let dial = started.elapsed();
        let served = carrier.served().await.unwrap();
        for _ in 0..50 {
            let sent = std::time::Instant::now();
            session
                .send_datagram(Bytes::from_static(&[0u8; 172]))
                .unwrap();
            let got = served.recv_datagram().await.unwrap();
            served.send_datagram(got).unwrap();
            session.recv_datagram().await.unwrap();
            // The first round warms the client and is left out.
            if round > 0 {
                trips.push(sent.elapsed());
            }
        }
        if round > 0 {
            dials.push(dial);
        }
        session.close(close::DONE, b"done");
    }
    dials.sort();
    trips.sort();
    let us = |d: &Duration| d.as_micros();
    println!(
        "door dial to admitted, 20 dials: min {} us, median {} us, max {} us",
        us(&dials[0]),
        us(&dials[dials.len() / 2]),
        us(&dials[dials.len() - 1])
    );
    println!(
        "datagram round trip (172 bytes), {} trips: median {} us, p90 {} us",
        trips.len(),
        us(&trips[trips.len() / 2]),
        us(&trips[trips.len() * 9 / 10])
    );
}

/// A first ICE check that names the door and carries its public password's integrity: all a knock needs, from any
/// address, with no DTLS behind it.
fn silent_knock(client: &str) -> Vec<u8> {
    use str0m::ice::{StunMessage, TransId};
    let user = format!("{}:{client}", reach_core::door_rtc::ICE_UFRAG);
    let check = StunMessage::binding_request(&user, TransId::new(), true, 7, 1, false);
    let mut buf = vec![0u8; 512];
    let hmac = |key: &[u8], parts: &[&[u8]]| {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
        let mut context = ring::hmac::Context::with_key(&key);
        for part in parts {
            context.update(part);
        }
        let mut out = [0u8; 20];
        out.copy_from_slice(context.sign().as_ref());
        out
    };
    let n = check
        .to_bytes(
            Some(reach_core::door_rtc::ICE_PWD.as_bytes()),
            &mut buf,
            hmac,
        )
        .unwrap();
    buf.truncate(n);
    buf
}

/// One sender's knocks, as many as the door has hellos, never shut an honest client out, even with the
/// helper's minute-long hello wait (a passkey's). The honest client is admitted within seconds, from the same address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn knocks_from_one_source_never_starve_an_honest_client() {
    let mut options = DoorOptions::serving(&[GRANTED]);
    options.hello_timeout = Duration::from_secs(60);
    let carrier = DoorCarrier::open_with(options);
    let mut knockers = Vec::new();
    for n in 0..64 {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket
            .send_to(&silent_knock(&format!("k{n}")), carrier.addr)
            .await
            .unwrap();
        knockers.push(socket);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let key = carrier.pair(80);
    let admitted =
        tokio::time::timeout(Duration::from_secs(5), carrier.route(&key).connect(GRANTED)).await;
    let session = admitted
        .expect("the honest client is admitted within 5 s")
        .expect("the honest client is admitted");
    door_has_admitted(&carrier.door, 1).await;
    // A second paired client is admitted as well: the knocks hold no place an honest hello needs.
    let other = carrier.pair(81);
    let second = tokio::time::timeout(
        Duration::from_secs(5),
        carrier.route(&other).connect(GRANTED),
    )
    .await
    .expect("a second honest client within 5 s")
    .expect("a second honest client");
    door_has_admitted(&carrier.door, 2).await;
    session.close(close::DONE, b"done");
    second.close(close::DONE, b"done");
    drop(knockers);
}

/// A check names its client, and each new name is a new connection, so one relayed address could knock for every hello
/// the door has. It holds the share of one flow, and a flow that ended holds none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_relayed_address_never_holds_every_hello() {
    let relayed = reach_core::door_relay::Relayed::default();
    let mut options = DoorOptions::serving(&[GRANTED]);
    options.hello_timeout = Duration::from_secs(60);
    options.ready_timeout = Duration::from_secs(60);
    options.relayed = relayed.clone();
    let carrier = DoorCarrier::open_with(options);
    let flow = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    relayed.add(&flow.local_addr().unwrap());
    for n in 0..64 {
        let knock = silent_knock(&format!("f{n}"));
        flow.send_to(&knock, carrier.addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let honest = carrier.pair(82);
    let session = tokio::time::timeout(
        Duration::from_secs(5),
        carrier.route(&honest).connect(GRANTED),
    )
    .await
    .expect("another client is admitted within 5 s")
    .expect("another client is admitted");
    door_has_admitted(&carrier.door, 1).await;

    let mut gone = Vec::new();
    for n in 0..17 {
        let flow = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = flow.local_addr().unwrap();
        relayed.add(&local);
        for name in 0..4 {
            let knock = silent_knock(&format!("g{n}x{name}"));
            flow.send_to(&knock, carrier.addr).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        relayed.remove(&local);
        assert_eq!(carrier.door.flow_ended(&local), 0, "none is admitted");
        gone.push(flow);
    }
    let other = carrier.pair(83);
    let second = tokio::time::timeout(
        Duration::from_secs(5),
        carrier.route(&other).connect(GRANTED),
    )
    .await
    .expect("a client is admitted after the flows ended, within 5 s")
    .expect("a client is admitted after the flows ended");
    session.close(close::DONE, b"done");
    second.close(close::DONE, b"done");
}
