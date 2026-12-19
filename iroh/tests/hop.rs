//! Reach through a paired device, end to end on one
//! machine.
//!
//! Three endpoints with **no route between the client and the gateway**: the gateway's helper is bound relay-only
//! (no IP transport), the client is bound with no relay at all, and the forwarder has both. The client reaches the
//! forwarder on loopback UDP; the forwarder reaches the gateway through iroh's local test relay. Whatever the client
//! and the gateway exchange went through the forwarder.
//!
//! The first failing test: a client with no route to the gateway completes a `ws` session through a second paired
//! client; with the forwarder's row revoked, it does not. Each state root lives under the crate's short relative
//! `.t` folder (never the system temp folder). Nothing leaves the machine.

use std::any::Any;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::{ConnectionError, VarInt};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, SecretKey, TransportAddr};
use reach_core::close::{LIMIT, REFUSED, REVOKED};
use reach_core::session::{Found, Hint};
use reach_iroh::attest::{peer_id, statement, Attester};
use reach_iroh::helper::{Helper, HelperOptions, Targets};
use reach_iroh::hop::list;
use reach_iroh::hop::{bind_hopping, through, Forwarder, Hop, HopCarrier, HopError, Quirks};
use reach_iroh::pairing::{now_secs, Grants, Role, Store};
use reach_iroh::{bind_with_key, EndpointPlan, IrohRoute, Pipe, Proto};
use tokio::net::TcpListener;

mod support;
use support::SoftAttester;

const DEADLINE: Duration = Duration::from_secs(90);
const CLOSE_WITHIN: Duration = Duration::from_secs(10);

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("p{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A loopback TCP echo that counts the connections it accepted: the stand-in for the gateway's ws port.
async fn counting_echo() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut r, mut w) = tcp.split();
                let _copied = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    (addr, accepted)
}

/// Relay only: no IP transport. The gateway's helper.
fn relay_only(relays: &RelayMap) -> EndpointPlan {
    EndpointPlan {
        relays: relays.clone(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: true,
        alpns: Vec::new(),
    }
}

/// The relay and IP: the forwarder.
fn both(relays: &RelayMap) -> EndpointPlan {
    EndpointPlan {
        relay_only: false,
        ..relay_only(relays)
    }
}

/// IP only, no relay at all: the client. It cannot reach a relay-only gateway.
fn no_relay() -> EndpointPlan {
    EndpointPlan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::default(),
        relay_only: false,
        alpns: Vec::new(),
    }
}

struct Rig {
    _relay: Box<dyn Any + Send>,
    relays: RelayMap,
    helper: Helper,
    store: Store,
    ws_accepted: Arc<AtomicUsize>,
}

/// A client machine: its endpoint, its carrier and its key's id.
struct Device {
    endpoint: Endpoint,
    carrier: HopCarrier,
    id: EndpointId,
}

impl Rig {
    async fn new(name: &str) -> Rig {
        Self::with(name, true).await
    }

    /// The gateway's helper, bridging `ws` to a loopback echo; serving `vulpine/hop/1` when `hop`.
    async fn with(name: &str, hop: bool) -> Rig {
        Self::build(name, hop, false).await
    }

    /// A helper that also has an IP transport, so a client "at home" reaches it on loopback.
    async fn at_home(name: &str) -> Rig {
        Self::build(name, true, true).await
    }

    async fn build(name: &str, hop: bool, direct: bool) -> Rig {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let (ws, ws_accepted) = counting_echo().await;
        let store = Store::open(&scratch(name)).unwrap();
        let key = store.secret_key().unwrap();
        let options = HelperOptions {
            targets: Targets {
                ws: Some(ws),
                ..Targets::default()
            },
            hop,
            // The gateway pins the key its fixture attests with.
            policy: SoftAttester::pinned().policy(),
            ..HelperOptions::default()
        };
        let plan = if direct {
            both(&relays)
        } else {
            relay_only(&relays)
        };
        let helper = Helper::spawn_opts(store.clone(), key, plan, options)
            .await
            .unwrap();
        helper.endpoint().online().await;
        Rig {
            _relay: Box::new(relay),
            relays,
            helper,
            store,
            ws_accepted,
        }
    }

    fn gateway(&self) -> EndpointId {
        self.helper.endpoint().id()
    }

    /// Pair `key` as `label` with `grants`, as the pairing exchange ends: attested, as a sensitive row must be.
    fn pair(&self, label: &str, key: EndpointId, grants: &[&str]) {
        let grants = Grants::from_words(Role::Client, grants).unwrap();
        let token = self
            .store
            .mint_as(label, Role::Client, grants, now_secs())
            .unwrap();
        let said = statement(key, self.gateway(), &token);
        let attester = SoftAttester::pinned();
        let signed = attester.attest(&said).unwrap();
        self.store
            .redeem_with(
                &token,
                key,
                &said,
                Some(&signed),
                &attester.policy(),
                now_secs(),
            )
            .unwrap();
    }

    /// A forwarder paired as `mac` with `grants`.
    async fn forwarder(&self, grants: &[&str]) -> Forwarder {
        self.forwarder_as("mac", grants).await
    }

    async fn forwarder_as(&self, label: &str, grants: &[&str]) -> Forwarder {
        let key = SecretKey::generate();
        self.pair(label, key.public(), grants);
        Forwarder::spawn(key, both(&self.relays), self.helper.dial_addr())
            .await
            .unwrap()
    }

    /// A client with no relay, paired as `label` with a new client's default grants when `label` is given.
    async fn device(&self, label: Option<&str>) -> Device {
        let key = SecretKey::generate();
        let id = key.public();
        if let Some(label) = label {
            let token = self.store.mint(label, now_secs()).unwrap();
            self.store.redeem(&token, id, now_secs()).unwrap();
        }
        let (endpoint, carrier) = bind_hopping(no_relay(), key).await.unwrap();
        Device {
            endpoint,
            carrier,
            id,
        }
    }

    /// The flows the gateway holds, once they have settled at `want` (its handler ends a moment after a close).
    async fn gateway_flows(&self, want: usize) -> usize {
        let carrier = self.helper.hop().unwrap();
        for _ in 0..40 {
            if carrier.flows() == want {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        carrier.flows()
    }
}

/// Where a client on this machine dials a forwarder: its IPv4 port on loopback, and no relay.
fn on_loopback(forwarder: &Forwarder) -> EndpointAddr {
    let port = forwarder
        .endpoint()
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .expect("the forwarder bound an IPv4 socket")
        .port();
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    EndpointAddr::from_parts(forwarder.endpoint().id(), [TransportAddr::Ip(addr)])
}

impl Device {
    async fn hop(&self, rig: &Rig, forwarder: &Forwarder) -> Result<Hop, HopError> {
        through(
            &self.endpoint,
            &self.carrier,
            on_loopback(forwarder),
            rig.gateway(),
        )
        .await
    }
}

async fn within<T>(fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, fut)
        .await
        .expect("finished within the deadline")
}

async fn echo(pipe: &mut Pipe, bytes: &[u8]) {
    pipe.send.write_all(bytes).await.unwrap();
    let mut back = vec![0u8; bytes.len()];
    pipe.recv.read_exact(&mut back).await.unwrap();
    assert_eq!(back, bytes);
}

async fn timed(pipe: &mut Pipe, bytes: &[u8]) -> Duration {
    let began = Instant::now();
    echo(pipe, bytes).await;
    began.elapsed()
}

fn refused_with(result: Result<Hop, HopError>, code: u32) {
    match result {
        Err(HopError::Closed(Some(got))) => assert_eq!(got, code),
        Err(other) => panic!("refused, but as: {other}"),
        Ok(_) => panic!("carried"),
    }
}

/// Without a hop, this rig's client cannot reach its gateway at all: the control for every test below.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_has_no_route_of_its_own() {
    within(async {
        let rig = Rig::new("none").await;
        let phone = rig.device(Some("phone")).await;
        let route = IrohRoute::new(phone.endpoint.clone(), rig.helper.dial_addr());
        let opened = tokio::time::timeout(Duration::from_secs(8), route.open(Proto::Ws)).await;
        assert!(
            !matches!(opened, Ok(Ok(_))),
            "a client with no relay reached a relay-only gateway"
        );
        assert_eq!(rig.ws_accepted.load(Ordering::SeqCst), 0);
    })
    .await;
}

/// The first failing test, first half: a client with no route to the gateway completes a `ws` session through a second
/// paired device, and the gateway admitted it under the client's own key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_with_no_route_completes_a_ws_session_through_a_second_paired_device() {
    within(async {
        let rig = Rig::new("carry").await;
        let forwarder = rig.forwarder(&["ws", "hop:phone"]).await;
        let phone = rig.device(Some("phone")).await;
        let hop = phone.hop(&rig, &forwarder).await.unwrap();

        let route = IrohRoute::new(phone.endpoint.clone(), hop.gateway().clone());
        let mut ws = route.open(Proto::Ws).await.unwrap();
        echo(&mut ws, b"GET /ws HTTP/1.1\r\n\r\n").await;
        // More than one packet each way, so the session is past its handshake sizes.
        let big: Vec<u8> = (0..96 * 1024).map(|i| (i % 251) as u8).collect();
        echo(&mut ws, &big).await;

        assert_eq!(rig.ws_accepted.load(Ordering::SeqCst), 1);
        assert_eq!(route.path().via, Some("hop"));
        // The gateway's connection is the client's own: its key, checked against the key the forwarder asked about.
        let carrier = rig.helper.hop().unwrap();
        assert_eq!((carrier.checked(), carrier.refused()), (1, 0));
        assert_eq!(
            rig.store.label_of(phone.id).unwrap().as_deref(),
            Some("phone")
        );
        let (up, down) = forwarder.carried();
        assert!(up > 60 && down > 60, "carried {up} up, {down} down");
        let ([datagram, stream, dropped], outer_max) = forwarder.lanes();
        println!(
            "reach-r11b-hop-lanes: to_gateway datagram={datagram} stream={stream} dropped={dropped} \
             outer_datagram_max={outer_max:?} inner_datagram_max={:?} up={up} down={down}",
            ws.conn.max_datagram_size()
        );
        let ([c_datagram, c_stream, c_dropped], c_max) = hop.lanes();
        println!(
            "reach-r11b-hop-lanes: to_forwarder datagram={c_datagram} stream={c_stream} dropped={c_dropped} \
             outer_datagram_max={c_max:?}"
        );
        assert!(datagram > 0 && c_datagram > 0, "nothing rode a datagram");
        assert!(ws.conn.max_datagram_size().is_some());
    })
    .await;
}

/// The first failing test, second half: revoking the forwarder's row ends what it carries, and it carries no one after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_forwarder_carries_no_one() {
    within(async {
        let rig = Rig::new("revoke").await;
        let forwarder = rig.forwarder(&["hop:*"]).await;
        let phone = rig.device(Some("phone")).await;
        let hop = phone.hop(&rig, &forwarder).await.unwrap();
        let route = IrohRoute::new(phone.endpoint.clone(), hop.gateway().clone());
        let mut ws = route.open(Proto::Ws).await.unwrap();
        echo(&mut ws, b"carried").await;

        rig.helper.gate().revoke("mac").unwrap();
        tokio::time::timeout(CLOSE_WITHIN, hop.closed())
            .await
            .expect("the client's hop session ends when its forwarder is revoked");
        assert_eq!(rig.gateway_flows(0).await, 0);

        // The same forwarder, asked again: it has no session the gateway answers on.
        refused_with(phone.hop(&rig, &forwarder).await, LIMIT);
        assert_eq!(rig.ws_accepted.load(Ordering::SeqCst), 1);
    })
    .await;
}

/// The gateway's list decides: a paired client outside the forwarder's `peers`, and a key that is not paired, are
/// told no with one code, and nothing of theirs is carried.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_the_gateway_does_not_vouch_for_is_not_carried() {
    within(async {
        let rig = Rig::new("list").await;
        let forwarder = rig.forwarder(&["hop:phone"]).await;
        let tablet = rig.device(Some("tablet")).await;
        refused_with(tablet.hop(&rig, &forwarder).await, REFUSED);
        let stranger = rig.device(None).await;
        refused_with(stranger.hop(&rig, &forwarder).await, REFUSED);
        // A client that names another gateway is not carried either.
        let phone = rig.device(Some("phone")).await;
        let other = SecretKey::generate().public();
        let wrong = through(
            &phone.endpoint,
            &phone.carrier,
            on_loopback(&forwarder),
            other,
        )
        .await;
        refused_with(wrong, REFUSED);

        assert_eq!(forwarder.carried(), (0, 0));
        assert_eq!(rig.gateway_flows(0).await, 0);
        assert_eq!(rig.ws_accepted.load(Ordering::SeqCst), 0);
        // The named one still is.
        let hop = phone.hop(&rig, &forwarder).await.unwrap();
        let route = IrohRoute::new(phone.endpoint.clone(), hop.gateway().clone());
        echo(&mut route.open(Proto::Ws).await.unwrap(), b"phone").await;
    })
    .await;
}

/// A forwarder cannot bring in a key it did not ask about: one that asks for `phone` and then carries `tablet`'s
/// packets on that flow gets `tablet` refused at the gateway's accept rule, before a byte of `ws`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flow_carries_only_the_key_the_gateway_was_asked_about() {
    within(async {
        let rig = Rig::new("bind").await;
        let phone = rig.device(Some("phone")).await;
        let tablet = rig.device(Some("tablet")).await;
        let key = SecretKey::generate();
        rig.pair("mac", key.public(), &["hop:phone"]);
        let quirks = Quirks {
            claim: Some(phone.id),
            ..Quirks::default()
        };
        let lying = Forwarder::spawn_quirky(key, both(&rig.relays), rig.helper.dial_addr(), quirks)
            .await
            .unwrap();

        // The gateway said yes: it was asked about `phone`.
        let hop = tablet.hop(&rig, &lying).await.unwrap();
        let route = IrohRoute::new(tablet.endpoint.clone(), hop.gateway().clone());
        match route.open(Proto::Ws).await {
            Ok(mut pipe) => {
                let _sent = pipe.send.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
                let err = tokio::time::timeout(CLOSE_WITHIN, pipe.conn.closed())
                    .await
                    .expect("the carried connection is closed at once");
                assert!(
                    matches!(&err, ConnectionError::ApplicationClosed(c) if c.error_code == VarInt::from_u32(REFUSED)),
                    "closed with {err:?}"
                );
            }
            // The close can beat the stream's first write: the same refusal.
            Err(err) => assert!(
                err.detail.contains("closed") || err.detail.contains("connection lost"),
                "{err}"
            ),
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let carrier = rig.helper.hop().unwrap();
        assert_eq!((carrier.checked(), carrier.refused()), (0, 1));
        assert_eq!(rig.ws_accepted.load(Ordering::SeqCst), 0);
    })
    .await;
}

/// A hop session whose datagrams hold less than a handshake packet (a session that has not measured its path yet,
/// or a narrow one): the 1,200-byte packets ride the control stream, larger size probes are dropped, and the
/// session still completes. Stood in for by a forwarder that treats its datagrams as 1,100 bytes at most.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handshake_gets_through_a_session_whose_datagrams_are_too_small_for_it() {
    within(async {
        let rig = Rig::new("narrow").await;
        let key = SecretKey::generate();
        rig.pair("mac", key.public(), &["hop:*"]);
        let quirks = Quirks {
            datagram_cap: Some(1100),
            ..Quirks::default()
        };
        let narrow = Forwarder::spawn_quirky(key, both(&rig.relays), rig.helper.dial_addr(), quirks)
            .await
            .unwrap();
        let phone = rig.device(Some("phone")).await;
        let hop = phone.hop(&rig, &narrow).await.unwrap();
        let route = IrohRoute::new(phone.endpoint.clone(), hop.gateway().clone());
        let mut ws = route.open(Proto::Ws).await.unwrap();
        let big: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        echo(&mut ws, &big).await;

        let ([datagram, stream, dropped], outer_max) = narrow.lanes();
        println!(
            "reach-r11b-hop-narrow: to_gateway datagram={datagram} stream={stream} dropped={dropped} \
             outer_datagram_max={outer_max:?} inner_datagram_max={:?}",
            ws.conn.max_datagram_size()
        );
        assert!(stream > 0, "no packet needed the stream");
        assert!(datagram > 0, "small packets still ride datagrams");
        assert_eq!(outer_max, Some(1100));
        // The client's session never settled on a packet size only the stream can carry.
        assert!(ws.conn.max_datagram_size().is_some_and(|max| max < 1200));
    })
    .await;
}

/// The carried client is still the gateway's to admit and to revoke: revoking its row closes its session with
/// `REVOKED`, through the forwarder, as on any carrier.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_a_carried_client_closes_its_session_as_on_any_carrier() {
    within(async {
        let rig = Rig::new("client").await;
        let forwarder = rig.forwarder(&["hop:*"]).await;
        let phone = rig.device(Some("phone")).await;
        let hop = phone.hop(&rig, &forwarder).await.unwrap();
        let route = IrohRoute::new(phone.endpoint.clone(), hop.gateway().clone());
        let mut ws = route.open(Proto::Ws).await.unwrap();
        echo(&mut ws, b"carried").await;

        rig.helper.gate().revoke("phone").unwrap();
        let err = tokio::time::timeout(CLOSE_WITHIN, ws.conn.closed())
            .await
            .expect("a revoked key's carried session is closed");
        assert!(
            matches!(&err, ConnectionError::ApplicationClosed(c) if c.error_code == VarInt::from_u32(REVOKED)),
            "closed with {err:?}"
        );
    })
    .await;
}

/// Off is off: a helper that does not serve `vulpine/hop/1` (the default) gives a forwarder no session, so nothing
/// is carried. A paired row with no `hop` grant is no forwarder either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_helper_that_does_not_serve_hop_and_a_row_without_the_grant_carry_nothing() {
    within(async {
        let off = Rig::with("off", false).await;
        let key = SecretKey::generate();
        off.pair("mac", key.public(), &["ws", "hop:*"]);
        let unserved = Forwarder::spawn(key, both(&off.relays), off.helper.dial_addr()).await;
        assert!(
            unserved.is_err(),
            "a helper with hop off took a hop session"
        );
        assert!(off.helper.hop().is_none());

        let rig = Rig::new("ungranted").await;
        let key = SecretKey::generate();
        rig.pair("mac", key.public(), &["ws"]);
        // The dial may return before the gateway's refusal lands; either way no client is carried.
        if let Ok(plain) = Forwarder::spawn(key, both(&rig.relays), rig.helper.dial_addr()).await {
            let phone = rig.device(Some("phone")).await;
            assert!(phone.hop(&rig, &plain).await.is_err());
        }
        assert_eq!(rig.helper.hop().unwrap().flows(), 0);
    })
    .await;
}

/// What a browse of the local network yields for `forwarder` on this machine: its key's public tag and its
/// loopback address. Never its key.
fn found_nearby(forwarder: &Forwarder) -> Found {
    let addr = on_loopback(forwarder)
        .ip_addrs()
        .next()
        .copied()
        .expect("a loopback address");
    Found {
        label: "Vulpine reach".to_string(),
        tag: peer_id(forwarder.endpoint().id()).tag(),
        hints: vec![Hint {
            route: reach_iroh::ROUTE_KIND,
            addr: addr.to_string(),
        }],
    }
}

/// A paired client that can reach the gateway: bound on the relay the gateway is on.
async fn at_home(rig: &Rig, key: SecretKey) -> Endpoint {
    let endpoint = bind_with_key(relay_only(&rig.relays), key).await.unwrap();
    endpoint.online().await;
    endpoint
}

/// While a client can reach its gateway it asks who may carry it. It is told the forwarders whose rows name
/// it and no others; a key that is not paired is told nothing; a helper with hop off does not answer at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gateway_tells_a_client_which_forwarders_may_carry_it() {
    within(async {
        let rig = Rig::new("told").await;
        let forwarder = rig.forwarder(&["hop:phone"]).await;
        let pair = |label: &'static str| {
            let key = SecretKey::generate();
            let token = rig.store.mint(label, now_secs()).unwrap();
            rig.store.redeem(&token, key.public(), now_secs()).unwrap();
            key
        };
        let phone = at_home(&rig, pair("phone")).await;
        let told = list::ask(&phone, rig.helper.dial_addr()).await.unwrap();
        assert_eq!(told, [forwarder.endpoint().id()]);
        let tablet = at_home(&rig, pair("tablet")).await;
        let told = list::ask(&tablet, rig.helper.dial_addr()).await.unwrap();
        assert!(told.is_empty(), "a forwarder that does not name it");
        let stranger = at_home(&rig, SecretKey::generate()).await;
        assert!(list::ask(&stranger, rig.helper.dial_addr()).await.is_err());

        let off = Rig::with("told-off", false).await;
        let key = SecretKey::generate();
        let token = off.store.mint("phone", now_secs()).unwrap();
        off.store.redeem(&token, key.public(), now_secs()).unwrap();
        let phone = at_home(&off, key).await;
        assert!(list::ask(&phone, off.helper.dial_addr()).await.is_err());
    })
    .await;
}

/// The whole path a client walks: at home it asks and keeps the list; later, with no route, it matches what a
/// browse found against the kept keys, asks the located forwarder, and completes a `ws` session through it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_reaches_its_gateway_through_a_forwarder_it_was_told_about_and_found_nearby() {
    within(async {
        let rig = Rig::new("walk").await;
        let forwarder = rig.forwarder(&["hop:phone"]).await;
        let store = Store::open(&scratch("walk-phone")).unwrap();
        let key = store.secret_key().unwrap();
        let token = rig.store.mint("phone", now_secs()).unwrap();
        rig.store.redeem(&token, key.public(), now_secs()).unwrap();

        // At home: told, and kept in the client's own folder.
        let home = at_home(&rig, key.clone()).await;
        let told = list::ask(&home, rig.helper.dial_addr()).await.unwrap();
        list::save(&store, &told).unwrap();
        home.close().await;

        // Away from every route of its own: no relay.
        let (endpoint, carrier) = bind_hopping(no_relay(), key).await.unwrap();
        let kept = list::kept(&store).unwrap();
        assert_eq!(kept, [forwarder.endpoint().id()]);
        // The browse also lists a helper that is not this client's forwarder: it is not asked.
        let other = rig.forwarder_as("desk", &["hop:tablet"]).await;
        let browse = [found_nearby(&other), found_nearby(&forwarder)];
        let candidates = list::locate(&kept, &browse);
        assert_eq!(candidates.len(), 1);
        let hop = list::via(&endpoint, &carrier, &candidates, rig.gateway())
            .await
            .unwrap();
        let route = IrohRoute::new(endpoint.clone(), hop.gateway().clone());
        echo(&mut route.open(Proto::Ws).await.unwrap(), b"told and found").await;
        assert_eq!(route.path().via, Some("hop"));
        assert_eq!(other.carried(), (0, 0));

        // Nothing found: said as that, and nothing is dialed.
        let none = list::via(&endpoint, &carrier, &[], rig.gateway()).await;
        assert!(matches!(none, Err(HopError::NoForwarder)));
    })
    .await;
}

/// A long-lived forwarder outlives its gateway's refusals. Started before its row exists it carries no one;
/// once paired it reaches the gateway by itself; revoked and paired again, it does so again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_forwarder_reaches_its_gateway_once_it_is_paired_and_again_after_a_revoke() {
    within(async {
        let rig = Rig::new("wait").await;
        let key = SecretKey::generate();
        let early =
            Forwarder::spawn_waiting(key.clone(), both(&rig.relays), rig.helper.dial_addr())
                .await
                .unwrap();
        let phone = rig.device(Some("phone")).await;
        assert!(
            phone.hop(&rig, &early).await.is_err(),
            "carried before its row exists"
        );

        let carried = |label: &'static str| {
            let (rig, early, phone) = (&rig, &early, &phone);
            async move {
                for _ in 0..60 {
                    if let Ok(hop) = phone.hop(rig, early).await {
                        let route = IrohRoute::new(phone.endpoint.clone(), hop.gateway().clone());
                        echo(&mut route.open(Proto::Ws).await.unwrap(), label.as_bytes()).await;
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                panic!("{label}: the forwarder never reached its gateway");
            }
        };
        rig.pair("mac", key.public(), &["hop:*"]);
        carried("paired").await;

        rig.helper.gate().revoke("mac").unwrap();
        assert_eq!(rig.gateway_flows(0).await, 0);
        rig.pair("mac", key.public(), &["hop:*"]);
        carried("paired again").await;
        assert!(early.connected());
    })
    .await;
}

/// A client that links `reach_client`: its paired route asks the gateway at home who may carry it and keeps
/// the answer; away, its `HopRoute` takes what a browse found and opens the session through the forwarder, on an
/// endpoint of its own that names no relay (the process's one endpoint for the key is left alone).
///
/// "Away" here is a record that names an address nothing answers at, on a fresh endpoint. The gateway is on the
/// same machine; what the test shows is that the session's path is the forwarder's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clients_hop_route_opens_its_session_through_a_forwarder_it_kept_and_found() {
    use reach_core::session::{read_exact, Route, Session};
    use reach_iroh::client::{stand_in, HopRoute, Mark, PairedRoute, RecordStore};
    use std::sync::Mutex;

    async fn echo_on(session: &dyn Session, bytes: &[u8]) {
        let mut pipe = session.open_bi().await.unwrap();
        pipe.send.write_all(bytes).await.unwrap();
        let mut back = vec![0u8; bytes.len()];
        assert!(read_exact(pipe.recv.as_mut(), &mut back).await.unwrap());
        assert_eq!(back, bytes);
    }

    within(async {
        let rig = Rig::at_home("route").await;
        let forwarder = rig.forwarder(&["hop:phone"]).await;
        let record = RecordStore::open_dir(scratch("route-phone").join("reach")).unwrap();
        let key = record.secret_key().unwrap();
        let id = reach_iroh::session::endpoint_id(&key.peer()).unwrap();
        let token = rig.store.mint("phone", now_secs()).unwrap();
        rig.store.redeem(&token, id, now_secs()).unwrap();
        let words = Arc::new(Mutex::new(Vec::new()));
        let mark: Mark = {
            let words = Arc::clone(&words);
            Arc::new(move |word| words.lock().unwrap().push(word))
        };

        // At home: the paired route reaches the gateway, asks who may carry this client, and the record keeps it.
        let home = stand_in::gateway(&rig.helper).unwrap();
        let paired = PairedRoute::new(
            home.plan(false).unwrap(),
            key.clone(),
            home.clone(),
            None,
            Arc::clone(&mark),
        );
        assert!(
            paired.ask_forwarders().await.is_err(),
            "asked before it dialed"
        );
        let session = paired.connect(b"vulpine/ws/1").await.unwrap();
        echo_on(session.as_ref(), b"at home").await;
        assert_eq!(paired.path().via, Some("direct"));
        let told = paired.ask_forwarders().await.unwrap();
        assert_eq!(told, [peer_id(forwarder.endpoint().id())]);
        record.save_forwarders(&told).unwrap();
        drop(session);

        // Away: a record whose only address nothing answers at. The paired route's endpoint stays kept.
        let nowhere = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        let away = stand_in::bare(&rig.helper).at(&[nowhere]);
        let hop = HopRoute::new(
            away.plan(false).unwrap(),
            key.clone(),
            away,
            record.forwarders().unwrap(),
            Arc::clone(&mark),
        );
        assert_eq!(hop.kind(), "hop");
        // Nothing found yet: it says so and dials nothing.
        let none = hop.connect(b"vulpine/ws/1").await;
        assert!(none.is_err_and(|err| err.route == "hop" && err.detail.contains("no forwarder")));
        assert_eq!(forwarder.carried(), (0, 0));

        assert_eq!(hop.found(&[found_nearby(&forwarder)]), 1);
        let session = hop.connect(b"vulpine/ws/1").await.unwrap();
        echo_on(session.as_ref(), b"away, through the forwarder").await;
        assert_eq!(session.peer(), peer_id(rig.gateway()));
        // The gateway admitted this connection as one that arrived through the forwarder, under the key the
        // forwarder asked about. (The dials at home were not carried, so they are not counted.)
        let carrier = rig.helper.hop().unwrap();
        assert_eq!((carrier.checked(), carrier.refused()), (1, 0));
        // This rig's gateway has an address of its own on this machine, so once the session is up iroh may find a
        // direct path and move to it. Which path it is on is printed, not judged: the session opened through the
        // forwarder either way.
        let first = session.path().via;
        let began = Instant::now();
        let mut later = first;
        while later != Some("direct") && began.elapsed() < Duration::from_secs(4) {
            tokio::time::sleep(Duration::from_millis(100)).await;
            later = session.path().via;
        }
        println!(
            "reach-r11-hop-route: first_path={first:?} later_path={later:?} after_ms={}",
            began.elapsed().as_millis()
        );
        assert!(matches!(first, Some("hop" | "direct")), "{first:?}");
        assert!(hop.path().via.is_some());
        echo_on(session.as_ref(), b"still the same session").await;
        let said = words.lock().unwrap().clone();
        assert!(
            said.ends_with(&["hop_ask", "hop_ready", "hop_connected"]),
            "{said:?}"
        );
        // The hop route's endpoint is its own: the process still keeps the one the paired route bound for this
        // key, so a new paired route finds it (`endpoint_kept`, not `endpoint_bound`). Judged by key: a count of
        // the process's endpoints would also count other tests'.
        let again_words = Arc::new(Mutex::new(Vec::new()));
        let again_mark: Mark = {
            let words = Arc::clone(&again_words);
            Arc::new(move |word| words.lock().unwrap().push(word))
        };
        let again = PairedRoute::new(
            home.plan(false).unwrap(),
            key.clone(),
            home.clone(),
            None,
            again_mark,
        );
        let at_home_again = again.connect(b"vulpine/ws/1").await.unwrap();
        echo_on(at_home_again.as_ref(), b"the kept endpoint still dials").await;
        let said_again = again_words.lock().unwrap().clone();
        assert_eq!(said_again.first(), Some(&"endpoint_kept"), "{said_again:?}");
        drop(at_home_again);
        let (up, down) = forwarder.carried();
        assert!(up > 0 && down > 0);

        // Dropping the session ends the forwarder's session with it.
        drop(session);
        for _ in 0..40 {
            if forwarder.flows() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(forwarder.flows(), 0);
        reach_iroh::client::retire(&key);
    })
    .await;
}

/// The hop route binds an endpoint of its own for the client's key, with no relay. The process's one endpoint per
/// key is a rule about the relay: two endpoints of one key take the key's relay link from each other. This shows
/// the hop route's endpoint takes nothing: a session the paired route holds **through the relay** goes on, and the
/// paired route opens another through the relay, while a session through the forwarder is up beside them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hop_routes_endpoint_takes_nothing_from_the_relay_link_the_paired_route_rides() {
    use reach_core::session::{read_exact, Route, Session};
    use reach_iroh::client::{stand_in, HopRoute, Mark, PairedRoute, RecordStore};

    async fn echo_on(session: &dyn Session, bytes: &[u8]) {
        let mut pipe = session.open_bi().await.unwrap();
        pipe.send.write_all(bytes).await.unwrap();
        let mut back = vec![0u8; bytes.len()];
        assert!(read_exact(pipe.recv.as_mut(), &mut back).await.unwrap());
        assert_eq!(back, bytes);
    }

    within(async {
        // The gateway is on the relay alone, as in every test above.
        let rig = Rig::new("beside").await;
        let forwarder = rig.forwarder(&["hop:phone"]).await;
        let record = RecordStore::open_dir(scratch("beside-phone").join("reach")).unwrap();
        let key = record.secret_key().unwrap();
        let id = reach_iroh::session::endpoint_id(&key.peer()).unwrap();
        let token = rig.store.mint("phone", now_secs()).unwrap();
        rig.store.redeem(&token, id, now_secs()).unwrap();
        let quiet: Mark = Arc::new(|_word| {});
        let gateway = stand_in::relayed(&rig.helper);

        // The paired route has the relay and no IP transport: whatever it carries rides the relay.
        let paired = PairedRoute::new(
            stand_in::plan_of(relay_only(&rig.relays)),
            key.clone(),
            gateway.clone(),
            None,
            Arc::clone(&quiet),
        );
        let held = paired.connect(b"vulpine/ws/1").await.unwrap();
        echo_on(held.as_ref(), b"through the relay").await;
        assert_eq!(held.path().via, Some("relay"));

        // The hop route, with the same key: its endpoint has the IP transport and names no relay.
        let hop = HopRoute::new(
            stand_in::plan_of(both(&rig.relays)),
            key.clone(),
            gateway,
            vec![peer_id(forwarder.endpoint().id())],
            quiet,
        );
        assert_eq!(hop.found(&[found_nearby(&forwarder)]), 1);
        let carried = hop.connect(b"vulpine/ws/1").await.unwrap();
        echo_on(carried.as_ref(), b"through the forwarder").await;
        assert_eq!(rig.helper.hop().unwrap().checked(), 1);

        // Beside it, for three seconds: the held session still answers on the relay, and so does the carried one.
        for round in 0..6 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            echo_on(held.as_ref(), b"still on the relay").await;
            echo_on(carried.as_ref(), b"still carried").await;
            assert_eq!(held.path().via, Some("relay"), "round {round}");
        }
        // And the key's relay link is still the paired route's: a new session opens through it.
        let again = paired.connect(b"vulpine/ws/1").await.unwrap();
        echo_on(again.as_ref(), b"a new session through the relay").await;
        assert_eq!(again.path().via, Some("relay"));

        // A relay-only plan has no hop route: it says so and binds nothing.
        let none = HopRoute::new(
            stand_in::plan_of(relay_only(&rig.relays)),
            key.clone(),
            stand_in::relayed(&rig.helper),
            vec![peer_id(forwarder.endpoint().id())],
            Arc::new(|_word| {}),
        );
        none.found(&[found_nearby(&forwarder)]);
        let refused = none.connect(b"vulpine/ws/1").await;
        assert!(refused.is_err_and(|err| err.route == "hop" && err.detail.contains("relay only")));
        reach_iroh::client::retire(&key);
    })
    .await;
}

fn median_ms(mut all: Vec<Duration>) -> f64 {
    all.sort();
    all[all.len() / 2].as_secs_f64() * 1000.0
}

/// What the hop costs. One small `ws` echo round trip, timed through the forwarder and through the
/// relay alone, as adjacent pairs. It prints the receipt's line and judges nothing: a hop is used when there is no
/// other route, so there is no faster path it replaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cost_of_a_hop_is_printed() {
    within(async {
        const PAIRS: usize = 300;
        const WARMUP: usize = 20;
        let rig = Rig::new("cost").await;
        let forwarder = rig.forwarder(&["hop:*"]).await;
        let phone = rig.device(Some("phone")).await;
        let began = Instant::now();
        let hop = phone.hop(&rig, &forwarder).await.unwrap();
        let asked_ms = began.elapsed().as_secs_f64() * 1000.0;
        let route = IrohRoute::new(phone.endpoint.clone(), hop.gateway().clone());
        let began = Instant::now();
        let mut hopped = route.open(Proto::Ws).await.unwrap();
        echo(&mut hopped, b"first").await;
        let first_ms = began.elapsed().as_secs_f64() * 1000.0;

        // The comparison: a paired client that can use the relay the gateway is on.
        let key = SecretKey::generate();
        let token = rig.store.mint("desk", now_secs()).unwrap();
        rig.store.redeem(&token, key.public(), now_secs()).unwrap();
        let desk = bind_with_key(relay_only(&rig.relays), key).await.unwrap();
        desk.online().await;
        let desk_route = IrohRoute::new(desk, rig.helper.dial_addr());
        let mut relayed = desk_route.open(Proto::Ws).await.unwrap();
        echo(&mut relayed, b"first").await;

        let frame = [7u8; 160];
        let (mut via_hop, mut via_relay) = (Vec::new(), Vec::new());
        for pair in 0..PAIRS + WARMUP {
            let (a, b) = if pair % 2 == 0 {
                let a = timed(&mut hopped, &frame).await;
                (a, timed(&mut relayed, &frame).await)
            } else {
                let b = timed(&mut relayed, &frame).await;
                (timed(&mut hopped, &frame).await, b)
            };
            if pair >= WARMUP {
                via_hop.push(a);
                via_relay.push(b);
            }
        }
        let mut extra: Vec<f64> = via_hop
            .iter()
            .zip(&via_relay)
            .map(|(h, r)| (h.as_secs_f64() - r.as_secs_f64()) * 1000.0)
            .collect();
        extra.sort_by(f64::total_cmp);
        println!(
            "reach-r11b-hop-cost: pairs={PAIRS} hop_p50_ms={:.3} relay_p50_ms={:.3} extra_p50_ms={:.3} \
             extra_p95_ms={:.3} ask_ms={asked_ms:.1} first_echo_ms={first_ms:.1}",
            median_ms(via_hop),
            median_ms(via_relay),
            extra[extra.len() / 2],
            extra[extra.len() * 95 / 100],
        );
    })
    .await;
}
