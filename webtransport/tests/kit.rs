//! The WebTransport door passes the reach conformance kit (`reach_kit::check`) on
//! loopback, with a native client that pins the door's certificate by hash and proves an Ed25519 key in the door
//! hello, as a browser will.
//!
//! Nothing leaves the machine: the door binds 127.0.0.1 on a port the system picks.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reach_core::accept::Admission;
use reach_core::door::{self, proof, Answer, Challenge, Verdict};
use reach_core::door_relay::Relayed;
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
    door_has_admitted(&carrier.door, 1).await;
    let other = key(83);
    carrier.paired.0.lock().unwrap().insert(other.peer);
    let second = tokio::time::timeout(
        Duration::from_secs(5),
        carrier.route(&other).connect(GRANTED),
    )
    .await
    .expect("a second honest client within 5 s")
    .expect("a second honest client");
    door_has_admitted(&carrier.door, 2).await;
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

/// What stands between a relay and the door: a client dials `near`, and its packets reach the door from one local
/// address, the flow's, until [`Flow::moves`] gives it another, as a changed NAT mapping does.
struct Flow {
    near: SocketAddr,
    door: SocketAddr,
    socket: Arc<tokio::net::UdpSocket>,
    out: Arc<Mutex<Arc<tokio::net::UdpSocket>>>,
    client: Arc<Mutex<Option<SocketAddr>>>,
}

impl Flow {
    async fn open(door: SocketAddr, relayed: &Relayed) -> Flow {
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let socket = Arc::new(tokio::net::UdpSocket::bind(any).await.unwrap());
        let out = Arc::new(tokio::net::UdpSocket::bind(any).await.unwrap());
        relayed.add(&out.local_addr().unwrap());
        let flow = Flow {
            near: socket.local_addr().unwrap(),
            door,
            socket,
            out: Arc::new(Mutex::new(Arc::clone(&out))),
            client: Arc::default(),
        };
        flow.answers(out);
        let (socket, client, out) = (
            Arc::clone(&flow.socket),
            Arc::clone(&flow.client),
            Arc::clone(&flow.out),
        );
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                *client.lock().unwrap() = Some(from);
                let out = Arc::clone(&out.lock().unwrap());
                let _sent = out.send_to(&buf[..n], door).await;
            }
        });
        flow
    }

    fn answers(&self, out: Arc<tokio::net::UdpSocket>) {
        let (socket, client) = (Arc::clone(&self.socket), Arc::clone(&self.client));
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, _)) = out.recv_from(&mut buf).await {
                let to = *client.lock().unwrap();
                if let Some(to) = to {
                    let _sent = socket.send_to(&buf[..n], to).await;
                }
            }
        });
    }

    /// The address the door sees now.
    fn outer(&self) -> SocketAddr {
        self.out.lock().unwrap().local_addr().unwrap()
    }

    /// The client's packets come from a new address from now on.
    async fn moves(&self, relayed: &Relayed) {
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let out = Arc::new(tokio::net::UdpSocket::bind(any).await.unwrap());
        relayed.add(&out.local_addr().unwrap());
        assert_eq!(self.door.ip(), out.local_addr().unwrap().ip());
        self.answers(Arc::clone(&out));
        *self.out.lock().unwrap() = out;
    }

    /// `count` sessions from one client address that never answer the hello.
    async fn silent(
        &self,
        door: &Door,
        count: usize,
    ) -> (web_transport_noq::Client, Vec<web_transport_noq::Session>) {
        let client = web_transport_noq::ClientBuilder::new()
            .with_server_certificate_hashes(vec![door.fingerprint().to_vec()])
            .unwrap();
        let url: url::Url = format!("https://{}{}", self.near, reach_webtransport::PATH)
            .parse()
            .unwrap();
        let mut held = Vec::new();
        for _ in 0..count {
            let dialed =
                tokio::time::timeout(Duration::from_secs(5), client.connect(url.clone())).await;
            if let Ok(Ok(session)) = dialed {
                held.push(session);
            }
        }
        (client, held)
    }
}

/// A door a relay feeds, with the helper's minute-long hello wait.
fn relayed_door() -> (DoorCarrier, Relayed) {
    let relayed = Relayed::default();
    let cert = DoorCert::generate(&["127.0.0.1"], now()).unwrap();
    let paired = Arc::new(Paired::default());
    let mut options = DoorOptions::serving(&[GRANTED]);
    options.hello_timeout = Duration::from_secs(60);
    options.relayed = relayed.clone();
    let any = "127.0.0.1:0".parse().unwrap();
    let door = Door::bind(any, &cert, paired.clone(), options).unwrap();
    let port = door.local_addr().unwrap().port();
    let carrier = DoorCarrier {
        door,
        paired,
        url: format!("https://127.0.0.1:{port}{}", reach_webtransport::PATH),
        next: AtomicU8::new(1),
    };
    (carrier, relayed)
}

async fn still_open(sessions: &[web_transport_noq::Session]) -> usize {
    let mut open = 0;
    for session in sessions {
        let wait = Duration::from_millis(20);
        if tokio::time::timeout(wait, session.closed()).await.is_err() {
            open += 1;
        }
    }
    open
}

/// One relayed address is one flow, and QUIC carries any number of connections on it. Four such flows, all that a
/// relay gives one source, hold sixteen hellos between them, and another client is admitted meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_relayed_source_holds_sixteen_hellos_and_another_client_is_admitted() {
    let (carrier, relayed) = relayed_door();
    let at = carrier.door.local_addr().unwrap();
    let first = Flow::open(at, &relayed).await;
    let (_client, mut silent) = first.silent(&carrier.door, 64).await;
    let honest = carrier.pair(84);
    let session = tokio::time::timeout(
        Duration::from_secs(5),
        carrier.route(&honest).connect(GRANTED),
    )
    .await
    .expect("another client is admitted within 5 s")
    .expect("another client is admitted");
    door_has_admitted(&carrier.door, 1).await;
    let open = still_open(&silent).await;
    assert!(open <= 4, "one flow holds {open} hellos");
    let mut rest = Vec::new();
    for _ in 0..3 {
        let flow = Flow::open(at, &relayed).await;
        let (client, held) = flow.silent(&carrier.door, 8).await;
        silent.extend(held);
        rest.push((flow, client));
    }
    let open = still_open(&silent).await;
    assert_eq!(open, 16, "four flows of four hellos");
    session.close(close::DONE, b"done");
}

/// A sender on new ports makes the relay end its older flows. The hellos of a flow that ended have no path left, and
/// hold no place either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relayed_flow_that_ended_holds_no_hello() {
    let (carrier, relayed) = relayed_door();
    let at = carrier.door.local_addr().unwrap();
    let mut gone = Vec::new();
    for _ in 0..17 {
        let flow = Flow::open(at, &relayed).await;
        let held = flow.silent(&carrier.door, 4).await;
        relayed.remove(&flow.outer());
        assert_eq!(
            carrier.door.flow_ended(&flow.outer()),
            0,
            "none is admitted"
        );
        gone.push((flow, held));
    }
    let honest = carrier.pair(85);
    let session = tokio::time::timeout(
        Duration::from_secs(5),
        carrier.route(&honest).connect(GRANTED),
    )
    .await
    .expect("another client is admitted within 5 s")
    .expect("another client is admitted");
    session.close(close::DONE, b"done");
}

/// A browser's address changes mid-session (a NAT forgot it): QUIC follows it onto a new flow, and the old flow's end
/// closes nothing. The end of the flow it is on now does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_whose_address_changed_outlives_its_first_flow() {
    let (carrier, relayed) = relayed_door();
    let at = carrier.door.local_addr().unwrap();
    let flow = Flow::open(at, &relayed).await;
    let key = carrier.pair(86);
    let route = DoorRoute::new(
        &format!("https://{}{}", flow.near, reach_webtransport::PATH),
        &[carrier.door.fingerprint()],
        GATEWAY,
        key.peer,
        signer(&key),
    )
    .unwrap();
    let session = route.connect(GRANTED).await.unwrap();
    let incoming = carrier.door.accept().await.unwrap();
    let served = incoming.admit().await.unwrap();
    let first = flow.outer();
    assert_eq!(
        reach_webtransport::relayed_from(served.as_ref()),
        Some(first)
    );

    flow.moves(&relayed).await;
    let moved = tokio::time::timeout(Duration::from_secs(10), async {
        while reach_webtransport::relayed_from(served.as_ref()) == Some(first) {
            let _sent = session.send_datagram(b"still here".to_vec().into());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    relayed.remove(&first);
    assert_eq!(
        carrier.door.flow_ended(&first),
        0,
        "the session has moved on"
    );
    assert_eq!(carrier.door.recheck(), 0, "its flow is still carried");
    assert!(moved.is_ok(), "the session names the flow it is on");
    assert_eq!(
        reach_webtransport::relayed_from(served.as_ref()),
        Some(flow.outer())
    );
    assert!(session.ended().is_none());

    relayed.remove(&flow.outer());
    assert_eq!(carrier.door.flow_ended(&flow.outer()), 1);
}
