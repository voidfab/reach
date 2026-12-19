//! What one connect sends, counted per destination. A measurement, not a pass or fail.
//!
//! The question: could a network read a reach client as a scan? A paired client's record names its
//! gateway's relay and up to four home addresses, and nothing tells the dial whether the client is at home. This rig
//! puts a counter where each address is and prints what arrives:
//!
//! - **a sink** is a loopback UDP socket that answers nothing: an address in the record that is not the gateway
//!   (the home addresses, seen from another network; or the host's other addresses, seen from home);
//! - **a shut relay** is a loopback TCP listener that closes every connection it accepts.
//!
//! Four cases, each on a fresh key: at home (the porter's own address and three sinks), away (four sinks, the porter
//! behind the relay), away with a kept address that is dead, and a network that lets nothing through (four sinks, a
//! shut relay, no porter), redialed for [`BLOCKED_WINDOW`] on the redial schedule for a dial that never
//! connected (5 s, doubling; the first count, before this schedule, used 1 s growing by half to 15 s).
//!
//! A second measurement ("measure first") asks what a client that is already connected through
//! the relay sends while iroh looks for a direct path: [`what_a_connected_client_sends_to_the_addresses_its_gateway_offers`].
//!
//! One `reach-count:` line a case. Both are ignored by default (about 90 s and about 160 s); run one by name with
//! `--ignored --nocapture`. Everything is loopback: what a real network adds (a NAT, address discovery against the relay's UDP
//! port, a path that is slow and not absent) is not here.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, RelayMap, RelayUrl, SecretKey};
use reach_core::session::{Route, Session};
use reach_iroh::client::{self, stand_in, Gateway, Key, Mark, PairedRoute, Plan};
use reach_iroh::helper::{Helper, HelperOptions, Targets};
use reach_iroh::pairing::{now_secs, Invitation, Store, Token};
use reach_iroh::{EndpointPlan, Proto};
use tokio::net::{TcpListener, UdpSocket};

/// How long a session is held open after it connects, to see what the carrier keeps sending.
const HOLD: Duration = Duration::from_secs(10);
/// One dial's budget, as the phone gives it (`REACH_CONNECT_WAIT`).
const ATTEMPT_BUDGET: Duration = Duration::from_secs(20);
/// How long the shut-in client keeps redialing.
const BLOCKED_WINDOW: Duration = Duration::from_secs(50);
/// The wait after a dial that never connected: 5 s, doubling, 300 s at most (no jitter here).
const BACKOFF: (f64, f64, f64) = (5.0, 2.0, 300.0);

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("dn{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn plan(relays: &RelayMap, relay_only: bool) -> EndpointPlan {
    EndpointPlan {
        relays: relays.clone(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only,
        alpns: Vec::new(),
    }
}

/// An address that takes datagrams and answers none.
struct Sink {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<(Instant, usize)>>>,
}

impl Sink {
    async fn bind() -> Sink {
        Sink::on(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap())
    }

    fn on(socket: UdpSocket) -> Sink {
        let addr = socket.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((len, _from)) = socket.recv_from(&mut buf).await {
                into.lock().unwrap().push((Instant::now(), len));
            }
        });
        Sink { addr, seen }
    }

    /// When each datagram arrived, in milliseconds after `began`, and each one's size.
    fn each_since(&self, began: Instant) -> String {
        let seen = self.seen.lock().unwrap();
        let each: Vec<String> = seen
            .iter()
            .filter(|(at, _)| *at >= began)
            .map(|(at, len)| format!("[{},{len}]", at.duration_since(began).as_millis()))
            .collect();
        format!("[{}]", each.join(","))
    }

    /// `{"n":datagrams,"bytes":..,"first_ms":..,"last_ms":..}` for what arrived from `began` on.
    fn since(&self, began: Instant) -> String {
        let seen = self.seen.lock().unwrap();
        let got: Vec<&(Instant, usize)> = seen.iter().filter(|(at, _)| *at >= began).collect();
        let bytes: usize = got.iter().map(|(_, len)| len).sum();
        let ms = |at: Option<&&(Instant, usize)>| {
            at.map_or("null".to_string(), |(at, _)| {
                at.duration_since(began).as_millis().to_string()
            })
        };
        format!(
            "{{\"n\":{},\"bytes\":{bytes},\"first_ms\":{},\"last_ms\":{}}}",
            got.len(),
            ms(got.first()),
            ms(got.last())
        )
    }
}

async fn sinks(count: usize) -> Vec<Sink> {
    let mut out = Vec::new();
    for _ in 0..count {
        out.push(Sink::bind().await);
    }
    out
}

fn counts(sinks: &[Sink], began: Instant) -> String {
    let each: Vec<String> = sinks.iter().map(|sink| sink.since(began)).collect();
    format!("[{}]", each.join(","))
}

/// A relay that closes every connection: where it listens, and how many connections it took.
async fn shut_relay() -> (RelayUrl, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url: RelayUrl = format!("https://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let taken = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&taken);
    tokio::spawn(async move {
        while let Ok((tcp, _from)) = listener.accept().await {
            count.fetch_add(1, Ordering::Relaxed);
            drop(tcp);
        }
    });
    (url, taken)
}

/// A client's record of its gateway: `base` (the key and the relay) with `addrs` as its direct addresses, written
/// and read back as an invitation's text is, so it holds what a record can hold.
fn record(base: &EndpointAddr, addrs: &[SocketAddr]) -> Gateway {
    let gateway = addrs
        .iter()
        .fold(base.clone(), |gateway, addr| gateway.with_ip_addr(*addr));
    let text = Invitation {
        token: Token::generate(),
        gateway,
    }
    .to_string();
    text.parse::<client::Invitation>().unwrap().gateway()
}

/// A porter over a paired list of its own, serving `vulpine/ws/1`, homed on `relays`.
async fn porter(name: &str, relays: &RelayMap, relay_only: bool) -> (Helper, Store, TcpListener) {
    let ws = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let store = Store::open(&scratch(name)).unwrap();
    let options = HelperOptions {
        targets: Targets {
            ws: Some(ws.local_addr().unwrap()),
            ..Targets::default()
        },
        ..HelperOptions::default()
    };
    let helper = Helper::spawn_opts(
        store.clone(),
        store.secret_key().unwrap(),
        plan(relays, relay_only),
        options,
    )
    .await
    .unwrap();
    helper.endpoint().online().await;
    (helper, store, ws)
}

/// A new key paired with `helper` under `label`, through the relay.
async fn paired(helper: &Helper, store: &Store, relays: &RelayMap, label: &str) -> Key {
    let key = Key::generate();
    let invitation: client::Invitation = Invitation {
        token: store.mint(label, now_secs()).unwrap(),
        gateway: helper.dial_addr(),
    }
    .to_string()
    .parse()
    .unwrap();
    let label_given = client::pair(
        stand_in::plan_of(plan(relays, false)),
        key.clone(),
        &invitation,
    )
    .await
    .expect("pair");
    assert_eq!(label_given, label);
    key
}

type Marks = Arc<Mutex<Vec<&'static str>>>;

fn paired_route(
    plan: Plan,
    key: &Key,
    gateway: Gateway,
    kept: Option<SocketAddr>,
) -> (PairedRoute, Marks) {
    let marks: Marks = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&marks);
    let mark: Mark = Arc::new(move |word| seen.lock().unwrap().push(word));
    (
        PairedRoute::new(plan, key.clone(), gateway, kept, mark),
        marks,
    )
}

/// One connect as `reach_client::connect` runs a single route: dial, and dial again while the route has another
/// step, all inside one budget.
async fn connect(route: &PairedRoute) -> Option<Box<dyn Session>> {
    let dialing = async {
        loop {
            match route.connect(Proto::Ws.alpn()).await {
                Ok(session) => return Some(session),
                Err(_) if route.again() => {}
                Err(_) => return None,
            }
        }
    };
    tokio::time::timeout(ATTEMPT_BUDGET, dialing)
        .await
        .unwrap_or(None)
}

fn words(marks: &Marks) -> String {
    let marks = marks.lock().unwrap();
    let quoted: Vec<String> = marks.iter().map(|word| format!("\"{word}\"")).collect();
    format!("[{}]", quoted.join(","))
}

/// One connect that should succeed, held for [`HOLD`]: the sinks' counts when it connected and when it was let go.
async fn connected_case(name: &str, route: PairedRoute, marks: Marks, key: &Key, sinks: &[Sink]) {
    let began = Instant::now();
    let session = connect(&route).await;
    let dial_ms = began.elapsed().as_millis();
    let at_connect = counts(sinks, began);
    let connected = session.is_some();
    tokio::time::sleep(HOLD).await;
    let via = route.path().via.unwrap_or("none");
    let after_hold = counts(sinks, began);
    drop(session);
    client::retire(key);
    println!(
        "reach-count: {{\"case\":\"{name}\",\"connected\":{connected},\"dial_ms\":{dial_ms},\"via\":\"{via}\",\
         \"marks\":{},\"sinks_at_connect\":{at_connect},\"sinks_after_{}s\":{after_hold}}}",
        words(&marks),
        HOLD.as_secs()
    );
    assert!(connected, "{name}: the dial did not connect");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, about 90 s: run by name with --ignored --nocapture"]
async fn what_one_connect_sends_to_each_address_it_names() {
    let (relays, _url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();

    // At home: the record names the porter's own address and three more of the host's that answer nothing.
    {
        let (helper, store, _ws) = porter("home", &relays, false).await;
        let key = paired(&helper, &store, &relays, "at home").await;
        let others = sinks(3).await;
        let own = stand_in::sockets(&helper)
            .into_iter()
            .find(SocketAddr::is_ipv4)
            .map(|bound| SocketAddr::from((Ipv4Addr::LOCALHOST, bound.port())))
            .expect("the porter binds an IPv4 socket");
        let mut addrs = vec![own];
        addrs.extend(others.iter().map(|sink| sink.addr));
        let gateway = record(&helper.dial_addr(), &addrs);
        let (route, marks) =
            paired_route(stand_in::plan_of(plan(&relays, false)), &key, gateway, None);
        connected_case("home", route, marks, &key, &others).await;
        helper.shutdown().await;
    }

    // Away: the record's four addresses are another network's, and the porter is behind the relay.
    {
        let (helper, store, _ws) = porter("away", &relays, true).await;
        let key = paired(&helper, &store, &relays, "away").await;
        let home = sinks(4).await;
        let addrs: Vec<SocketAddr> = home.iter().map(|sink| sink.addr).collect();
        let gateway = record(&helper.dial_addr(), &addrs);
        let (route, marks) =
            paired_route(stand_in::plan_of(plan(&relays, false)), &key, gateway, None);
        connected_case("away", route, marks, &key, &home).await;

        // The same, for a client that kept the address its gateway answered from at home.
        let key = paired(&helper, &store, &relays, "away kept").await;
        let gateway = record(&helper.dial_addr(), &addrs);
        let kept = Some(addrs[0]);
        let (route, marks) =
            paired_route(stand_in::plan_of(plan(&relays, false)), &key, gateway, kept);
        connected_case("away_kept_address", route, marks, &key, &home).await;
        helper.shutdown().await;
    }

    // Shut in: nothing answers at any address and the relay closes every connection. The client redials.
    {
        let (url, relay_conns) = shut_relay().await;
        let home = sinks(4).await;
        let addrs: Vec<SocketAddr> = home.iter().map(|sink| sink.addr).collect();
        // The relay's address-discovery port, when this host has it free (iroh's default for a relay named by URL).
        let discovery = UdpSocket::bind((Ipv4Addr::LOCALHOST, 7842))
            .await
            .ok()
            .map(Sink::on);
        let key = Key::generate();
        let base = EndpointAddr::new(SecretKey::generate().public()).with_relay_url(url.clone());
        let shut = RelayMap::from_iter([url]);
        let began = Instant::now();
        let (mut attempts, mut dial_ms, mut wait) = (0, Vec::new(), BACKOFF.0);
        while began.elapsed() < BLOCKED_WINDOW {
            let gateway = record(&base, &addrs);
            let (route, _marks) =
                paired_route(stand_in::plan_of(plan(&shut, false)), &key, gateway, None);
            let dial = Instant::now();
            let session = connect(&route).await;
            assert!(session.is_none(), "nothing is there to answer");
            dial_ms.push(dial.elapsed().as_millis().to_string());
            attempts += 1;
            client::retire(&key);
            tokio::time::sleep(Duration::from_secs_f64(wait)).await;
            wait = (wait * BACKOFF.1).min(BACKOFF.2);
        }
        println!(
            "reach-count: {{\"case\":\"shut_in\",\"window_s\":{},\"attempts\":{attempts},\"dial_ms\":[{}],\
             \"relay_tcp_connections\":{},\"relay_discovery_udp\":{},\"sinks\":{}}}",
            began.elapsed().as_secs(),
            dial_ms.join(","),
            relay_conns.load(Ordering::Relaxed),
            discovery.map_or("null".to_string(), |sink| sink.since(began)),
            counts(&home, began)
        );
    }
}

/// How long the probed cases hold a session: past iroh's 60 s look for a better path (`UPGRADE_INTERVAL`).
const PROBE_HOLD: Duration = Duration::from_secs(70);

/// One connect through the relay to a porter that offers `offered` as its direct addresses, held for
/// [`PROBE_HOLD`]: every datagram each offered address was sent, with when it came and its size.
async fn probed_case(name: &str, relays: &RelayMap, in_record: bool) {
    // The porter has no IP transport of its own, so nothing it offers can answer: it is behind the relay, as a
    // gateway at home is to a client away. What it offers stands for its home addresses.
    let (helper, store, _ws) = porter(name, relays, true).await;
    let offered = sinks(4).await;
    let addrs: Vec<SocketAddr> = offered.iter().map(|sink| sink.addr).collect();
    for addr in &addrs {
        helper.endpoint().add_external_addr(*addr).await;
    }
    let key = paired(&helper, &store, relays, name).await;
    let named: &[SocketAddr] = if in_record { &addrs } else { &[] };
    let gateway = record(&helper.dial_addr(), named);
    let (route, marks) = paired_route(stand_in::plan_of(plan(relays, false)), &key, gateway, None);
    let began = Instant::now();
    let session = connect(&route).await;
    let dial_ms = began.elapsed().as_millis();
    let connected = session.is_some();
    let at_connect = counts(&offered, began);
    tokio::time::sleep(PROBE_HOLD).await;
    let via = route.path().via.unwrap_or("none");
    let each: Vec<String> = offered.iter().map(|sink| sink.each_since(began)).collect();
    println!(
        "reach-count: {{\"case\":\"{name}\",\"connected\":{connected},\"dial_ms\":{dial_ms},\"via\":\"{via}\",\
         \"marks\":{},\"offered_at_connect\":{at_connect},\"offered_after_{}s\":{},\
         \"each_ms_and_bytes\":[{}]}}",
        words(&marks),
        PROBE_HOLD.as_secs(),
        counts(&offered, began),
        each.join(",")
    );
    drop(session);
    client::retire(&key);
    helper.shutdown().await;
    assert!(connected, "{name}: the dial did not connect");
}

/// Measured first: once a client is connected through the relay, iroh and its QUIC library trade
/// candidate addresses and probe each to find a direct path. Does a client away from home then send to the home's
/// addresses, how often, and for how long? Two cases: the record names no home address (so every datagram counted
/// is a probe), and the record names the same four the gateway offers (what a paired phone holds).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, about 160 s: run by name with --ignored --nocapture"]
async fn what_a_connected_client_sends_to_the_addresses_its_gateway_offers() {
    let (relays, _url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();
    probed_case("offered only", &relays, false).await;
    probed_case("offered and in the record", &relays, true).await;
}
