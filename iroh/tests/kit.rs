//! The iroh adapter passes the reach conformance kit (`reach_kit::check`) on two of its
//! carriers, through the same accept rule the helper installs.
//!
//! - through iroh's local test relay on loopback (relay-only, as the pairing tests run);
//! - over the same-host Unix datagram socket (no relay, no IP transport).
//!
//! Nothing leaves the machine. Each state root lives under the crate's short relative `.t` folder (a unix socket
//! path stays far under macOS's 104 bytes; never the system temp folder).

use std::any::Any;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, RelayMap};
use reach_core::session::{BoxFuture, Ended, Listener, Session};
use reach_core::PeerId;
use reach_iroh::attest::{peer_id, AttestPolicy};
use reach_iroh::local::{self, bind_local_client, local_gateway};
use reach_iroh::pairing::{now_secs, Store};
use reach_iroh::session::{endpoint_id, Listening};
use reach_iroh::{bind_with_key, EndpointPlan, IrohRoute};
use reach_kit::{Carrier, Client, GRANTED, UNGRANTED};

const DEADLINE: Duration = Duration::from_secs(90);

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("k{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// How this carrier's clients are bound.
enum Wire {
    /// Relay-only through the loopback test relay.
    Relay(RelayMap),
    /// On their own Unix socket, dialing the listener's.
    Socket,
}

struct IrohCarrier {
    name: &'static str,
    listening: Listening,
    store: Store,
    wire: Wire,
    /// The loopback relay, kept running for the carrier's life.
    _relay: Option<Box<dyn Any + Send + Sync>>,
    gateway: EndpointAddr,
    next: AtomicUsize,
}

fn relay_plan(relays: &RelayMap) -> EndpointPlan {
    EndpointPlan {
        relays: relays.clone(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: true,
        alpns: Vec::new(),
    }
}

impl IrohCarrier {
    async fn over_relay() -> IrohCarrier {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let store = Store::open(&scratch("relay")).unwrap();
        let key = store.secret_key().unwrap();
        let listening = Listening::bind(
            store.clone(),
            key,
            relay_plan(&relays),
            AttestPolicy::unpinned(),
            &[GRANTED, UNGRANTED],
            None,
        )
        .await
        .unwrap();
        listening.endpoint().online().await;
        let addr = listening.endpoint().addr();
        let mut gateway = EndpointAddr::new(addr.id);
        if let Some(url) = addr.relay_urls().next() {
            gateway = gateway.with_relay_url(url.clone());
        }
        IrohCarrier {
            name: "iroh (relay)",
            listening,
            store,
            wire: Wire::Relay(relays),
            _relay: Some(Box::new(relay)),
            gateway,
            next: AtomicUsize::new(0),
        }
    }

    async fn over_socket() -> IrohCarrier {
        let store = Store::open(&scratch("sock")).unwrap();
        let key = store.secret_key().unwrap();
        let socket = local::helper_socket(&store);
        let plan = EndpointPlan {
            relays: RelayMap::empty(),
            ca: CaTlsConfig::default(),
            relay_only: true,
            alpns: Vec::new(),
        };
        let listening = Listening::bind(
            store.clone(),
            key,
            plan,
            AttestPolicy::unpinned(),
            &[GRANTED, UNGRANTED],
            Some(socket.clone()),
        )
        .await
        .unwrap();
        let gateway = local_gateway(listening.endpoint().id(), &socket);
        IrohCarrier {
            name: "iroh (unix socket)",
            listening,
            store,
            wire: Wire::Socket,
            _relay: None,
            gateway,
            next: AtomicUsize::new(0),
        }
    }

    /// A client machine: its own state root and key, bound for this carrier's wire. Paired by redeeming a one-use
    /// invitation in the listener's store, which is what the pairing exchange ends in.
    async fn client(&self, paired: bool) -> Client {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let own = Store::open(&scratch(&format!("c{n}"))).unwrap();
        let key = own.secret_key().unwrap();
        let id = key.public();
        let endpoint = match &self.wire {
            Wire::Relay(relays) => {
                let endpoint = bind_with_key(relay_plan(relays), key).await.unwrap();
                endpoint.online().await;
                endpoint
            }
            Wire::Socket => bind_local_client(key, local::client_socket(&own))
                .await
                .unwrap(),
        };
        if paired {
            let token = self.store.mint(&format!("kit-{n}"), now_secs()).unwrap();
            self.store.redeem(&token, id, now_secs()).unwrap();
        }
        Client {
            peer: peer_id(id),
            route: Box::new(IrohRoute::new(endpoint, self.gateway.clone())),
        }
    }
}

impl Carrier for IrohCarrier {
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

async fn passes(carrier: IrohCarrier) {
    let result = tokio::time::timeout(DEADLINE, reach_kit::check(&carrier))
        .await
        .unwrap_or_else(|_| panic!("{}: the kit did not finish in time", carrier.name));
    if let Err(failure) = result {
        panic!("{failure}");
    }
    assert!(
        carrier.listening.admitted() >= 3,
        "echo, revoke and the datagram cap each admit one"
    );
    carrier.listening.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_iroh_adapter_passes_the_kit_through_a_relay() {
    passes(IrohCarrier::over_relay().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_iroh_adapter_passes_the_kit_over_the_same_host_socket() {
    passes(IrohCarrier::over_socket().await).await;
}
