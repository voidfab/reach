//! A phone's intermittent dial failure at `stage=dial step=voice timed_out=0` (a few device turns in ten).
//!
//! The probe behind it (six rounds per case, iroh's local test relay on loopback, the helper bridging to a quiet
//! loopback gateway): a freshly bound endpoint's first voice dial opened every round with the helper's full address,
//! the relay alone, a stale direct address beside the relay, and after a child process holding a session was killed
//! with no goodbye. Only one case failed: two live endpoints with the phone's ONE key dialling at once over the relay
//! (the second to home on the relay takes the id's relay link from the first). Over the relay alone one of the two
//! failed in 6 of 6 rounds (20 s); with a stale direct address beside the relay, in 5 of 6, once as `voice: no answer
//! to the hello` after 10 s, the device's fast non-timeout word. The phone bound one endpoint per link, so a dial
//! beside another dial of the same phone met it. The fix: one endpoint per key per process
//! ([`reach_iroh::shared::endpoint`]), which these tests hold.
//!
//! Each state root lives under the crate's short relative `.t` folder. Nothing leaves the machine.
#![cfg(feature = "voice")]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, RelayMap, SecretKey, TransportAddr};
use reach_iroh::helper::{pair, Helper, HelperOptions, Targets};
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::voice::{Hello, VoiceSession};
use reach_iroh::{bind_with_key, shared, EndpointPlan};
use tokio::net::TcpListener;

const ROUNDS: usize = 3;
/// Well under the phone's 20 s connect budget: a dial that loses the relay link waits 10 s or more.
const DIAL_WITHIN: Duration = Duration::from_secs(8);

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("vd{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn plan(relays: &RelayMap) -> EndpointPlan {
    EndpointPlan {
        relays: relays.clone(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: false,
        alpns: Vec::new(),
    }
}

/// A gateway that accepts any number of loopback WebSocket sessions and says nothing.
async fn quiet_gateway() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await {
                    use futures_util::StreamExt;
                    while let Some(Ok(_)) = ws.next().await {}
                }
            });
        }
    });
    addr
}

struct Rig {
    _relay: Box<dyn std::any::Any + Send>,
    relays: RelayMap,
    helper: Helper,
    phone: SecretKey,
}

impl Rig {
    /// The helper on the local relay and one phone key paired with it.
    async fn new(name: &str) -> Rig {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let store = Store::open(&scratch(&format!("{name}-helper"))).unwrap();
        let key = store.secret_key().unwrap();
        let options = HelperOptions {
            targets: Targets {
                ws: Some(quiet_gateway().await),
                ..Targets::default()
            },
            voice: true,
            ..HelperOptions::default()
        };
        let helper = Helper::spawn_opts(store.clone(), key, plan(&relays), options)
            .await
            .unwrap();
        helper.endpoint().online().await;
        let phone_store = Store::open(&scratch(&format!("{name}-phone"))).unwrap();
        let phone = phone_store.secret_key().unwrap();
        let endpoint = bind_with_key(plan(&relays), phone.clone()).await.unwrap();
        endpoint.online().await;
        let grants = Grants::for_role(Role::Client);
        let invitation = Invitation {
            token: store
                .mint_as("phone", Role::Client, grants, now_secs())
                .unwrap(),
            gateway: helper.dial_addr(),
        };
        pair(&endpoint, &phone_store, &invitation).await.unwrap();
        endpoint.close().await;
        Rig {
            _relay: Box::new(relay),
            relays,
            helper,
            phone,
        }
    }

    /// The helper's address as a phone's record holds it after the helper restarted: the relay, and a direct
    /// address nothing answers on.
    fn stale_record(&self) -> EndpointAddr {
        let full = self.helper.endpoint().addr();
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead = dead.local_addr().unwrap();
        let relay = full.relay_urls().next().cloned().unwrap();
        EndpointAddr::from_parts(
            full.id,
            [TransportAddr::Relay(relay), TransportAddr::Ip(dead)],
        )
    }

    fn relay_record(&self) -> EndpointAddr {
        self.helper.dial_addr()
    }
}

/// The phone's endpoint for one link: the shared one (the fix), or `FRESH` per link as the phone bound before.
async fn link_endpoint(rig: &Rig) -> iroh::Endpoint {
    if FRESH {
        return bind_with_key(plan(&rig.relays), rig.phone.clone())
            .await
            .unwrap();
    }
    shared::endpoint(plan(&rig.relays), rig.phone.clone())
        .await
        .unwrap()
        .0
}

/// The test's switch: `true` binds a fresh endpoint per link, as the phone did (one of two links failed in round 0).
const FRESH: bool = false;

/// Two links of one phone dial at once (a push-to-talk dial beside Talk's dial): each takes its endpoint, then both
/// dial. True per link that opened within [`DIAL_WITHIN`].
async fn twin_links(rig: &Rig, addr: &EndpointAddr) -> usize {
    let hello = Hello::default();
    let a = link_endpoint(rig).await;
    let b = link_endpoint(rig).await;
    let dial = |endpoint: &iroh::Endpoint| {
        let endpoint = endpoint.clone();
        let addr = addr.clone();
        let hello = hello.clone();
        async move {
            tokio::time::timeout(DIAL_WITHIN, VoiceSession::dial(&endpoint, addr, &hello)).await
        }
    };
    let (ra, rb) = tokio::join!(dial(&a), dial(&b));
    let mut opened = 0;
    for dialed in [ra, rb] {
        if let Ok(Ok(session)) = dialed {
            opened += 1;
            session.close();
        }
    }
    if FRESH {
        a.close().await;
        b.close().await;
    }
    opened
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_links_of_one_key_dialling_at_once_over_the_relay_both_open() {
    let rig = Rig::new("twins").await;
    for round in 0..ROUNDS {
        for (name, addr) in [
            ("relay", rig.relay_record()),
            ("stale-direct+relay", rig.stale_record()),
        ] {
            let opened = twin_links(&rig, &addr).await;
            assert_eq!(
                opened, 2,
                "round {round} {name}: both links of one key open"
            );
        }
    }
    shared::retire(rig.phone.public());
    rig.helper.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_key_gets_one_endpoint_until_it_is_retired() {
    let rig = Rig::new("kept").await;
    let ask = |key: SecretKey| shared::endpoint(plan(&rig.relays), key);
    let (first, reused) = ask(rig.phone.clone()).await.unwrap();
    assert!(!reused, "the first ask binds");
    let (again, reused) = ask(rig.phone.clone()).await.unwrap();
    assert!(reused, "the second ask gets the kept endpoint");
    assert_eq!(first.id(), again.id());
    let other = SecretKey::from_bytes(&[7; 32]);
    let (_theirs, reused) = ask(other.clone()).await.unwrap();
    assert!(!reused, "another key gets its own endpoint");
    assert!(!first.is_closed(), "another key never closes this one");
    shared::retire(rig.phone.public());
    for _ in 0..100 {
        if first.is_closed() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(first.is_closed(), "a retired endpoint closes");
    let (fresh, reused) = ask(rig.phone.clone()).await.unwrap();
    assert!(!reused && !fresh.is_closed(), "a retired key binds fresh");
    shared::retire(rig.phone.public());
    shared::retire(other.public());
    rig.helper.shutdown().await;
}

/// A helper on a pinned `helper_port`, bound from `store` (the same key across a restart).
async fn pinned_helper(store: &Store, relays: &RelayMap, port: u16) -> Helper {
    let options = HelperOptions {
        targets: Targets {
            ws: Some(quiet_gateway().await),
            ..Targets::default()
        },
        voice: true,
        port: Some(port),
        ..HelperOptions::default()
    };
    let key = store.secret_key().unwrap();
    Helper::spawn_opts(store.clone(), key, plan(relays), options)
        .await
        .unwrap()
}

/// A UDP port free on both families at this moment (the helper pins its IPv4 and IPv6 sockets to the one port).
///
/// Binding and dropping a socket only says the port was free then. A neighboring test's
/// ephemeral bind can take it before the helper does (`helper_port is taken`, once under load 82), and a helper
/// whose pin is taken binds a random port instead of failing, so the test then saw addresses that were not the
/// pinned ones. [`pinned_helper_on_a_free_port`] and [`pinned_helper_on`] check which port the helper holds.
fn free_udp_port() -> u16 {
    for _ in 0..100 {
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        // The IPv4 socket is gone; a host with no IPv6 has nothing to collide with there.
        if std::net::UdpSocket::bind(("::1", port)).is_ok()
            || std::net::UdpSocket::bind("[::1]:0").is_err()
        {
            return port;
        }
    }
    panic!("no UDP port free on both families in 100 picks");
}

/// Whether every socket the helper bound is on `port`: a pin that was taken falls back to a random port.
fn holds_port(helper: &Helper, port: u16) -> bool {
    let sockets = helper.endpoint().bound_sockets();
    !sockets.is_empty() && sockets.iter().all(|addr| addr.port() == port)
}

/// A helper that holds its pinned `port`, retried a few times while the port is briefly taken (the previous
/// helper's sockets closing, a neighbor's ephemeral bind). Panics, naming the port, if it never holds it.
async fn pinned_helper_on(store: &Store, relays: &RelayMap, port: u16) -> Helper {
    for _ in 0..40 {
        let helper = pinned_helper(store, relays, port).await;
        if holds_port(&helper, port) {
            return helper;
        }
        helper.shutdown().await;
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!(
        "the helper never held its pinned port {port} in 10 s: something else on this host kept it"
    );
}

/// A helper on a port nothing else holds, and the port: a taken pick is another pick, not a failed test.
async fn pinned_helper_on_a_free_port(store: &Store, relays: &RelayMap) -> (Helper, u16) {
    for _ in 0..16 {
        let port = free_udp_port();
        let helper = pinned_helper(store, relays, port).await;
        if holds_port(&helper, port) {
            return (helper, port);
        }
        helper.shutdown().await;
    }
    panic!("no free UDP port held by the helper in 16 picks");
}

fn direct(addr: &EndpointAddr) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = addr.ip_addrs().copied().collect();
    out.sort();
    out
}

/// The record a phone keeps, on loopback: the helper's id and its pinned IPv4 port on `127.0.0.1`, no relay. The
/// helper's own direct addresses are its LAN interfaces, and a host whose LAN path drops direct UDP (one build
/// host's first pair timed out there before any restart) would fail the test for the host, not the code.
fn loopback_record(addr: &EndpointAddr) -> EndpointAddr {
    let v4 = addr
        .ip_addrs()
        .find(|a| a.is_ipv4())
        .expect("the helper has an IPv4 direct address");
    let on_loopback = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, v4.port()));
    EndpointAddr::from_parts(addr.id, [TransportAddr::Ip(on_loopback)])
}

/// The direct addresses a phone's record keeps outlive a helper restart, and the record dials the
/// restarted helper with no relay at all. Before the fix the pin covered IPv4 only: IPv6 came back on a random port.
/// The pair and the dial go over the pinned port on loopback ([`loopback_record`]), so the test holds
/// on every build host whatever its LAN passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_helper_keeps_the_direct_addresses_a_record_holds() {
    let store = Store::open(&scratch("restart-helper")).unwrap();
    let no_relay = RelayMap::empty();
    let (helper, port) = pinned_helper_on_a_free_port(&store, &no_relay).await;
    let full = helper.endpoint().addr();
    let before = direct(&full);
    assert!(!before.is_empty(), "the helper has direct addresses");
    let record = loopback_record(&full);
    let phone_store = Store::open(&scratch("restart-phone")).unwrap();
    let phone = phone_store.secret_key().unwrap();
    let endpoint = bind_with_key(plan(&no_relay), phone.clone()).await.unwrap();
    let grants = Grants::for_role(Role::Client);
    let invitation = Invitation {
        token: store
            .mint_as("phone", Role::Client, grants, now_secs())
            .unwrap(),
        gateway: record.clone(),
    };
    pair(&endpoint, &phone_store, &invitation).await.unwrap();
    endpoint.close().await;
    helper.shutdown().await;

    let helper = pinned_helper_on(&store, &no_relay, port).await;
    let after = direct(&helper.endpoint().addr());
    let moved = before.iter().filter(|a| !after.contains(a)).count();
    assert_eq!(
        moved, 0,
        "every stored direct address is still the helper's"
    );
    let endpoint = bind_with_key(plan(&no_relay), phone).await.unwrap();
    let dialed = tokio::time::timeout(
        DIAL_WITHIN,
        VoiceSession::dial(&endpoint, record, &Hello::default()),
    )
    .await;
    assert!(
        matches!(dialed, Ok(Ok(_))),
        "the stored record dials the restarted helper"
    );
    endpoint.close().await;
    helper.shutdown().await;
}

/// A second helper on a host whose pinned port is taken still starts, on a random port.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_taken_helper_port_falls_back_to_a_random_one() {
    let no_relay = RelayMap::empty();
    let (first, port) =
        pinned_helper_on_a_free_port(&Store::open(&scratch("taken-a")).unwrap(), &no_relay).await;
    let second = pinned_helper(&Store::open(&scratch("taken-b")).unwrap(), &no_relay, port).await;
    assert!(direct(&second.endpoint().addr())
        .iter()
        .all(|a| a.port() != port));
    second.shutdown().await;
    first.shutdown().await;
}
