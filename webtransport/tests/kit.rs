//! The WebTransport door passes the reach conformance kit (`reach_kit::check`) on
//! loopback, with a native client that pins the door's certificate by hash and proves an Ed25519 key in the door
//! hello, as a browser will.
//!
//! Nothing leaves the machine: the door binds 127.0.0.1 on a port the system picks.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reach_core::accept::Admission;
use reach_core::door::{self, proof, Answer, Challenge, Verdict};
use reach_core::session::{BoxFuture, Ended, Listener, Route, Session};
use reach_core::{close, PeerId};
use reach_kit::{Carrier, Client, GRANTED, UNGRANTED};
use reach_webtransport::{Door, DoorCert, DoorOptions, DoorRoute, Sign};
use ring::signature::{Ed25519KeyPair, KeyPair};

const DEADLINE: Duration = Duration::from_secs(60);
const GATEWAY: PeerId = PeerId::from_bytes([0xAA; 32]);

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A paired list for the test: the keys that are paired. A paired key is granted [`GRANTED`] and nothing else, as
/// a new client row's default grants are.
#[derive(Default)]
struct Paired(Mutex<HashSet<PeerId>>);

impl reach_webtransport::Admit for Paired {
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

struct DoorCarrier {
    door: Door,
    paired: Arc<Paired>,
    url: String,
    next: AtomicU8,
}

impl DoorCarrier {
    fn open() -> DoorCarrier {
        let cert = DoorCert::generate(&["localhost", "127.0.0.1"], now()).unwrap();
        let paired = Arc::new(Paired::default());
        let door = Door::bind(
            "127.0.0.1:0".parse().unwrap(),
            &cert,
            paired.clone(),
            DoorOptions::serving(&[GRANTED, UNGRANTED]),
        )
        .unwrap();
        let port = door.local_addr().unwrap().port();
        DoorCarrier {
            door,
            paired,
            url: format!("https://127.0.0.1:{port}{}", reach_webtransport::PATH),
            next: AtomicU8::new(1),
        }
    }

    fn route(&self, key: &Key) -> DoorRoute {
        DoorRoute::new(
            &self.url,
            &[self.door.fingerprint()],
            GATEWAY,
            key.peer,
            signer(key),
        )
        .unwrap()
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
        "webtransport door"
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
async fn the_webtransport_door_passes_the_kit() {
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
    let key = key(40);
    carrier.paired.0.lock().unwrap().insert(key.peer);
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
    assert_eq!(route.kind(), "webtransport");
    assert_eq!(session.path().via, Some("direct"));
    assert_eq!(route.path().via, Some("direct"));
    let max = session.caps().datagram_max.expect("a door has datagrams");
    assert!(max >= 1000, "a voice frame fits: {max}");

    drop(session);
    assert_eq!(
        route.path().via,
        None,
        "the route keeps no session its owner dropped"
    );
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
    let paired = key(50);
    carrier.paired.0.lock().unwrap().insert(paired.peer);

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
        &carrier.url,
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
        &carrier.url,
        &[[7u8; 32]],
        GATEWAY,
        paired.peer,
        signer(&paired),
    )
    .unwrap();
    let words = refusal(&unpinned, GRANTED).await;
    assert!(words.starts_with("webtransport route: connect"), "{words}");
    assert!(!words.contains("127.0.0.1"), "{words}");

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(carrier.door.admitted(), 0);
}

/// A client that speaks WebTransport itself, to send the door what the route never would.
async fn raw(carrier: &DoorCarrier, path: &str) -> Result<web_transport_noq::Session, String> {
    let client = web_transport_noq::ClientBuilder::new()
        .with_server_certificate_hashes(vec![carrier.door.fingerprint().to_vec()])
        .unwrap();
    let port = carrier.door.local_addr().unwrap().port();
    let url: url::Url = format!("https://127.0.0.1:{port}{path}").parse().unwrap();
    client.connect(url).await.map_err(|err| err.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signature_made_for_one_hello_is_refused_at_the_next() {
    let carrier = DoorCarrier::open();
    let key = key(60);
    carrier.paired.0.lock().unwrap().insert(key.peer);

    // Read one challenge and sign it, but never send the answer.
    let first = raw(&carrier, reach_webtransport::PATH).await.unwrap();
    let (_send, mut recv) = first.accept_bi().await.unwrap();
    let mut header = [0u8; 4];
    recv.read_exact(&mut header).await.unwrap();
    let mut frame = vec![0u8; u32::from_be_bytes(header) as usize];
    recv.read_exact(&mut frame).await.unwrap();
    let old = Challenge::decode(&frame).unwrap();
    let stale = key
        .pair
        .sign(&door::statement(&old, &key.peer, "voice", ""));

    // Replay that signature into a second hello.
    let second = raw(&carrier, reach_webtransport::PATH).await.unwrap();
    let (mut send, mut recv) = second.accept_bi().await.unwrap();
    recv.read_exact(&mut header).await.unwrap();
    let mut frame = vec![0u8; u32::from_be_bytes(header) as usize];
    recv.read_exact(&mut frame).await.unwrap();
    let fresh = Challenge::decode(&frame).unwrap();
    assert_ne!(fresh.nonce, old.nonce, "every hello has its own nonce");
    assert_eq!(fresh.fingerprint, carrier.door.fingerprint());
    let answer = Answer {
        peer: key.peer,
        alpn: "voice".to_string(),
        service: String::new(),
        kind: proof::ED25519,
        proof: stale.as_ref().to_vec(),
    }
    .encode()
    .unwrap();
    let mut out = (answer.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&answer);
    send.write_all(&out).await.unwrap();
    recv.read_exact(&mut header).await.unwrap();
    let mut frame = vec![0u8; u32::from_be_bytes(header) as usize];
    recv.read_exact(&mut frame).await.unwrap();
    assert_eq!(
        Verdict::decode(&frame).unwrap(),
        Verdict::refused(close::REFUSED, "proof")
    );
    assert_eq!(carrier.door.admitted(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_path_is_not_a_door_and_a_silent_client_is_closed() {
    let cert = DoorCert::generate(&["127.0.0.1"], now()).unwrap();
    let paired = Arc::new(Paired::default());
    let mut options = DoorOptions::serving(&[GRANTED]);
    options.hello_timeout = Duration::from_millis(300);
    let door = Door::bind(
        "127.0.0.1:0".parse().unwrap(),
        &cert,
        paired.clone(),
        options,
    )
    .unwrap();
    let port = door.local_addr().unwrap().port();
    let carrier = DoorCarrier {
        door,
        paired,
        url: format!("https://127.0.0.1:{port}{}", reach_webtransport::PATH),
        next: AtomicU8::new(1),
    };

    let words = raw(&carrier, "/elsewhere").await.expect_err("refused");
    assert!(words.contains("404"), "{words}");

    // A client that opens a session and then says nothing.
    let silent = raw(&carrier, reach_webtransport::PATH).await.unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(5), silent.closed())
        .await
        .expect("the door closes a client that never answers");
    let words = ended.to_string();
    assert!(words.contains("hello timed out"), "{words}");
    assert_eq!(carrier.door.admitted(), 0);
}

/// The door's row of the latency budget: dial to an admitted session (QUIC and TLS, the HTTP/3 settings and CONNECT,
/// the hello's three frames), and one datagram there and back. Loopback, so it is the door's own cost and no
/// network's. Run with `--ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a timing receipt, not a rule"]
async fn timing_dial_to_admitted_and_a_datagram_round_trip() {
    let carrier = DoorCarrier::open();
    let key = key(70);
    carrier.paired.0.lock().unwrap().insert(key.peer);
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
                .send_datagram(reach_core::session::Bytes::from_static(&[0u8; 172]))
                .unwrap();
            let got = served.recv_datagram().await.unwrap();
            served.send_datagram(got).unwrap();
            session.recv_datagram().await.unwrap();
            // The first round warms the client's socket and is left out.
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

/// One sender's silent sessions, as many as the door has hellos, never shut an honest client out, even
/// with the helper's minute-long hello wait (a passkey's). The sender keeps only a few hellos open at once, and the
/// honest client, from the same address, is admitted within seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_sessions_from_one_source_never_starve_an_honest_client() {
    let cert = DoorCert::generate(&["127.0.0.1"], now()).unwrap();
    let paired = Arc::new(Paired::default());
    let mut options = DoorOptions::serving(&[GRANTED]);
    options.hello_timeout = Duration::from_secs(60);
    let door = Door::bind(
        "127.0.0.1:0".parse().unwrap(),
        &cert,
        paired.clone(),
        options,
    )
    .unwrap();
    let port = door.local_addr().unwrap().port();
    let carrier = DoorCarrier {
        door,
        paired,
        url: format!("https://127.0.0.1:{port}{}", reach_webtransport::PATH),
        next: AtomicU8::new(1),
    };
    let mut silent = Vec::new();
    for _ in 0..64 {
        if let Ok(session) = raw(&carrier, reach_webtransport::PATH).await {
            silent.push(session);
        }
    }
    let honest = key(82);
    carrier.paired.0.lock().unwrap().insert(honest.peer);
    let session = tokio::time::timeout(
        Duration::from_secs(5),
        carrier.route(&honest).connect(GRANTED),
    )
    .await
    .expect("the honest client is admitted within 5 s")
    .expect("the honest client is admitted");
    assert_eq!(carrier.door.admitted(), 1);
    let other = key(83);
    carrier.paired.0.lock().unwrap().insert(other.peer);
    let second = tokio::time::timeout(
        Duration::from_secs(5),
        carrier.route(&other).connect(GRANTED),
    )
    .await
    .expect("a second honest client within 5 s")
    .expect("a second honest client");
    assert_eq!(carrier.door.admitted(), 2);
    // The sender holds a few hellos at most: the rest of its sessions were closed to make room.
    let mut open = 0;
    for session in &silent {
        if tokio::time::timeout(Duration::from_millis(20), session.closed())
            .await
            .is_err()
        {
            open += 1;
        }
    }
    assert!(open <= 4, "{open} silent sessions still hold a hello");
    session.close(close::DONE, b"done");
    second.close(close::DONE, b"done");
}
