//! Reach through a paired device passes the reach conformance kit
//! (`reach_kit::check`), through the same accept rule as every other carrier.
//!
//! Three endpoints on one machine with **no route between a client and the gateway**: the gateway's listener is
//! bound relay-only (no IP transport), every client is bound with no relay at all, and the forwarder has both. A
//! client reaches the forwarder on loopback UDP; the forwarder reaches the gateway through iroh's local test relay.
//! Every session the kit opens went through the forwarder, and the gateway admitted or refused it under the
//! client's own key.
//!
//! The control beside it runs the kit's first rule for the same client with no forwarder: it has no session at all.
//! Each state root lives under the crate's short relative `.t` folder (never the system temp folder). Nothing
//! leaves the machine.

use std::any::Any;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, SecretKey, TransportAddr};
use reach_core::path::OpenError;
use reach_core::session::{BoxFuture, Ended, Listener, Route, Session};
use reach_core::PeerId;
use reach_iroh::attest::{peer_id, statement, AttestPolicy, Attester};
use reach_iroh::hop::{bind_hopping, through, Forwarder, Hop, HopCarrier};
use reach_iroh::pairing::{now_secs, Grants, Role, Store};
use reach_iroh::session::{endpoint_id, Listening};
use reach_iroh::{EndpointPlan, IrohRoute};
use reach_kit::{Carrier, Client, GRANTED, UNGRANTED};

mod support;
use support::SoftAttester;

const DEADLINE: Duration = Duration::from_secs(120);
/// How long a dial with no way through is given before the route says so.
const NO_ROUTE: Duration = Duration::from_secs(8);
const HOP: &str = reach_core::path::route::HOP;

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("kh{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Relay only: no IP transport. The gateway.
fn relay_only(relays: &RelayMap) -> EndpointPlan {
    EndpointPlan {
        relays: relays.clone(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: true,
        alpns: Vec::new(),
    }
}

/// IP only, no relay at all: a client. It cannot reach a relay-only gateway.
fn no_relay() -> EndpointPlan {
    EndpointPlan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::default(),
        relay_only: false,
        alpns: Vec::new(),
    }
}

/// Where a client on this machine dials the forwarder: its IPv4 port on loopback, and no relay.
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

/// A client's route to the gateway: through the forwarder, or (the control) by itself.
struct KitRoute {
    endpoint: Endpoint,
    carrier: HopCarrier,
    /// None: the control, which dials the gateway's own address.
    forwarder: Option<EndpointAddr>,
    gateway: EndpointAddr,
    /// A hop lives as long as the sessions opened through it: dropping it ends the forwarder's session.
    hops: Mutex<Vec<Hop>>,
}

impl Route for KitRoute {
    fn kind(&self) -> &'static str {
        HOP
    }

    fn connect<'a>(&'a self, alpn: &'a [u8]) -> BoxFuture<'a, Result<Box<dyn Session>, OpenError>> {
        Box::pin(async move {
            let Some(forwarder) = self.forwarder.clone() else {
                let own = IrohRoute::new(self.endpoint.clone(), self.gateway.clone());
                return match tokio::time::timeout(NO_ROUTE, Route::connect(&own, alpn)).await {
                    Ok(opened) => opened,
                    Err(_) => Err(OpenError::new(HOP, "no answer on the client's own route")),
                };
            };
            // A forwarder's refusal is its close code: words that carry no key.
            let hop = through(&self.endpoint, &self.carrier, forwarder, self.gateway.id)
                .await
                .map_err(|err| OpenError::new(HOP, err.to_string()))?;
            let carried = IrohRoute::new(self.endpoint.clone(), hop.gateway().clone());
            let session = Route::connect(&carried, alpn).await?;
            self.hops.lock().unwrap().push(hop);
            Ok(session)
        })
    }
}

struct HopKit {
    name: &'static str,
    listening: Listening,
    store: Store,
    forwarder: Option<Forwarder>,
    _relay: Box<dyn Any + Send + Sync>,
    next: AtomicUsize,
}

impl HopKit {
    /// The gateway, and a forwarder paired with `hop:*` when `carried`.
    async fn new(name: &'static str, carried: bool) -> HopKit {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let store = Store::open(&scratch(name)).unwrap();
        let key = store.secret_key().unwrap();
        let listening = Listening::bind_carrying(
            store.clone(),
            key,
            relay_only(&relays),
            AttestPolicy::unpinned(),
            &[GRANTED, UNGRANTED],
        )
        .await
        .unwrap();
        listening.endpoint().online().await;
        let gateway = listening.endpoint().addr();
        let forwarder = if carried {
            // The forwarder's row is sensitive (`hop`), so it is attested, as its pairing exchange ends.
            let key = SecretKey::generate();
            let grants = Grants::from_words(Role::Client, &["hop:*"]).unwrap();
            let token = store
                .mint_as("mac", Role::Client, grants, now_secs())
                .unwrap();
            let said = statement(key.public(), gateway.id, &token);
            let signed = SoftAttester::new().attest(&said).unwrap();
            store
                .redeem_with(
                    &token,
                    key.public(),
                    &said,
                    Some(&signed),
                    &AttestPolicy::unpinned(),
                    now_secs(),
                )
                .unwrap();
            let mut dial = EndpointAddr::new(gateway.id);
            if let Some(url) = gateway.relay_urls().next() {
                dial = dial.with_relay_url(url.clone());
            }
            let plan = EndpointPlan {
                relay_only: false,
                ..relay_only(&relays)
            };
            Some(Forwarder::spawn(key, plan, dial).await.unwrap())
        } else {
            None
        };
        HopKit {
            name,
            listening,
            store,
            forwarder,
            _relay: Box::new(relay),
            next: AtomicUsize::new(0),
        }
    }

    fn gateway_id(&self) -> EndpointId {
        self.listening.endpoint().id()
    }

    /// A client machine with no relay: its own key, paired with a new client row's default grants when `paired`.
    async fn client(&self, paired: bool) -> Client {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let key = SecretKey::generate();
        let id = key.public();
        if paired {
            let token = self.store.mint(&format!("kit-{n}"), now_secs()).unwrap();
            self.store.redeem(&token, id, now_secs()).unwrap();
        }
        let (endpoint, carrier) = bind_hopping(no_relay(), key).await.unwrap();
        Client {
            peer: peer_id(id),
            route: Box::new(KitRoute {
                endpoint,
                carrier,
                forwarder: self.forwarder.as_ref().map(on_loopback),
                gateway: EndpointAddr::new(self.gateway_id()),
                hops: Mutex::new(Vec::new()),
            }),
        }
    }
}

impl Carrier for HopKit {
    fn name(&self) -> &'static str {
        self.name
    }

    fn paired_client(&self) -> BoxFuture<'_, Client> {
        Box::pin(self.client(true))
    }

    fn unpaired_client(&self) -> BoxFuture<'_, Client> {
        Box::pin(self.client(false))
    }

    fn served(&self) -> BoxFuture<'_, Result<Box<dyn Session>, Ended>> {
        Box::pin(async move {
            let incoming = self.listening.accept().await?;
            incoming.admit().await.map_err(|err| Ended {
                code: None,
                reason: err.to_string(),
            })
        })
    }

    fn revoke(&self, peer: PeerId) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let id = endpoint_id(&peer).expect("a key this carrier made");
            let label = self.store.label_of(id).unwrap().expect("a paired key");
            self.listening.gate().revoke(&label).unwrap();
        })
    }

    fn admitted(&self) -> u64 {
        self.listening.admitted()
    }

    fn settle(&self) -> BoxFuture<'_, ()> {
        Box::pin(tokio::time::sleep(Duration::from_millis(250)))
    }
}

/// The first failing test in the kit: a client with no route to the gateway completes sessions through a second paired
/// device, and every rule of the kit holds there as it does on a direct carrier.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reach_through_a_paired_device_passes_the_kit() {
    let kit = HopKit::new("iroh (hop)", true).await;
    let result = tokio::time::timeout(DEADLINE, reach_kit::check(&kit))
        .await
        .expect("the kit finished in time");
    if let Err(failure) = result {
        panic!("{failure}");
    }
    assert!(
        kit.listening.admitted() >= 3,
        "echo, revoke and the datagram cap each admit one"
    );
    let forwarder = kit.forwarder.as_ref().unwrap();
    let (up, down) = forwarder.carried();
    assert!(up > 0 && down > 0, "carried {up} up, {down} down");
    println!(
        "reach-r11-kit-hop: admitted={} carried_up={up} carried_down={down}",
        kit.listening.admitted()
    );
    kit.listening.shutdown().await;
}

/// The control: the same rig with no forwarder. The kit's first rule finds no session, so the pass above is the
/// forwarder's doing and not a path the rig left open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_forwarder_the_same_client_fails_the_kits_first_rule() {
    let kit = HopKit::new("iroh (no forwarder)", false).await;
    let failure = tokio::time::timeout(DEADLINE, reach_kit::echo(&kit))
        .await
        .expect("the rule finished in time")
        .expect_err("a client with no relay reached a relay-only gateway");
    assert_eq!(failure.rule, "echo");
    assert_eq!(kit.listening.admitted(), 0);
    kit.listening.shutdown().await;
}
