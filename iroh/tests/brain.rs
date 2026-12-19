//! The brain's own key and
//! `vulpine/brain/1`, end to end on one machine through iroh's local test relay on loopback (relay-only, as the
//! other wire tests). Nothing leaves the machine; no YubiKey is touched (the brain's key is sealed under an in-memory
//! sealer).
//!
//! The first failing test: a client key opens `vulpine/brain/1` on the brain; the brain admits a key that is
//! not its gateway's. Then: revoking the brain row closes its link and leaves the gateway's key and every client alone.
//! The brain command is `/bin/cat`, so a Pi RPC line comes back unchanged. Each state root lives under the crate's
//! short relative `.t` folder (never the system temp folder).

use std::any::Any;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use iroh::endpoint::{ConnectionError, VarInt};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, RelayMap, RelayUrl, SecretKey};
use reach_iroh::attest::AttestPolicy;
use reach_iroh::brain::{brain_key, brain_store, BrainCommand, BrainEndpoint};
use reach_iroh::brain_launch::LaunchMode;
use reach_iroh::custody::{CustodyError, Sealer, Secret};
use reach_iroh::helper::{pair_attested, Helper, Targets, UNPAIRED};
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::roles::BRAIN_ALPN;
use reach_iroh::settings::KeyCustody;
use reach_iroh::{bind_with_key, EndpointPlan, IrohRoute, Proto};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

mod support;
use support::SoftAttester;

const DEADLINE: Duration = Duration::from_secs(60);
const CLOSE_WITHIN: Duration = Duration::from_secs(5);
const LINE: &[u8] = b"{\"type\":\"prompt\",\"message\":\"hello\"}\n";

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("b{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A stand-in for the brain host's YubiKey HMAC slot: HMAC-SHA256 under an in-memory secret (the custody seam; the
/// library ships no software sealer).
struct FakeSealer([u8; 32]);

impl Sealer for FakeSealer {
    fn word(&self) -> &'static str {
        "fake"
    }

    fn enroll(&self) -> Result<(Vec<u8>, Secret), CustodyError> {
        let challenge = SecretKey::generate().public().as_bytes().to_vec();
        let secret = self.recover(&challenge)?;
        Ok((challenge, secret))
    }

    fn recover(&self, reference: &[u8]) -> Result<Secret, CustodyError> {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &self.0);
        Ok(Secret::new(
            ring::hmac::sign(&key, reference).as_ref().to_vec(),
        ))
    }
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = tcp.split();
                let _copied = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

fn plan(relays: &RelayMap) -> EndpointPlan {
    EndpointPlan {
        relays: relays.clone(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: true,
        alpns: Vec::new(),
    }
}

/// The gateway's helper (ws bridged to an echo, the brain link on a loopback port) and a brain host paired with it as
/// `brain host`: its own store, its own sealed key, an attested `--role brain` row, serving `/bin/cat`.
struct Rig {
    _relay: Box<dyn Any + Send>,
    relays: RelayMap,
    relay_url: RelayUrl,
    helper: Helper,
    store: Store,
    link: SocketAddr,
    brain: BrainEndpoint,
}

impl Rig {
    async fn new(name: &str) -> Rig {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let root = scratch(name);
        let store = Store::open(&root).unwrap();
        let key = store.secret_key().unwrap();
        let targets = Targets {
            ws: Some(echo_server().await),
            ..Targets::default()
        };
        let helper = Helper::spawn_with(
            store.clone(),
            key,
            plan(&relays),
            targets,
            AttestPolicy::unpinned(),
        )
        .await
        .unwrap();
        helper.endpoint().online().await;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let link = listener.local_addr().unwrap();
        let _link = helper.serve_brain(listener);
        let relay_url = helper.dial_addr().relay_urls().next().unwrap().clone();

        // The brain host: the SAME state root, but the brain's own folder and its own sealed key.
        let brain_store = brain_store(&root).unwrap();
        let sealer = FakeSealer([7; 32]);
        brain_store.seal_fresh(&sealer).unwrap();
        let brain_secret = brain_key(&brain_store, KeyCustody::Sealed, &sealer).unwrap();
        assert_ne!(
            brain_secret.public(),
            helper.endpoint().id(),
            "the brain's key is not the gateway's"
        );
        let pairing = bind_with_key(plan(&relays), brain_secret.clone())
            .await
            .unwrap();
        pairing.online().await;
        let invitation = Invitation {
            token: store
                .mint_as(
                    "brain host",
                    Role::Brain,
                    Grants::for_role(Role::Brain),
                    now_secs(),
                )
                .unwrap(),
            gateway: helper.dial_addr(),
        };
        let paired = pair_attested(
            &pairing,
            &brain_store,
            &invitation,
            Some(&SoftAttester::new()),
        )
        .await;
        assert_eq!(paired.unwrap(), "brain host");
        pairing.close().await;
        let (_label, gateway) = brain_store.gateway().unwrap().unwrap();
        assert_eq!(
            gateway.id,
            helper.endpoint().id(),
            "the brain pins its gateway"
        );
        let command = BrainCommand {
            program: PathBuf::from("/bin/cat"),
            args: Vec::new(),
            launch: LaunchMode::Fixed,
        };
        let brain = BrainEndpoint::spawn(brain_secret, gateway.id, plan(&relays), command)
            .await
            .unwrap();
        brain.endpoint().online().await;
        Rig {
            _relay: Box::new(relay),
            relays,
            relay_url,
            helper,
            store,
            link,
            brain,
        }
    }

    fn brain_addr(&self) -> EndpointAddr {
        EndpointAddr::new(self.brain.endpoint().id()).with_relay_url(self.relay_url.clone())
    }

    /// A client machine paired with the gateway (a plain client row); returns its endpoint and a route.
    async fn client(&self, label: &str) -> (Endpoint, IrohRoute) {
        let store = Store::open(&scratch(label)).unwrap();
        let endpoint = bind_with_key(plan(&self.relays), store.secret_key().unwrap())
            .await
            .unwrap();
        endpoint.online().await;
        let invitation = Invitation {
            token: self
                .store
                .mint_as(
                    label,
                    Role::Client,
                    Grants::for_role(Role::Client),
                    now_secs(),
                )
                .unwrap(),
            gateway: self.helper.dial_addr(),
        };
        let paired = pair_attested(&endpoint, &store, &invitation, None).await;
        assert_eq!(paired.unwrap(), label);
        let route = IrohRoute::new(endpoint.clone(), store.gateway().unwrap().unwrap().1);
        (endpoint, route)
    }

    async fn shutdown(self) {
        self.brain.shutdown().await;
        self.helper.shutdown().await;
    }
}

async fn within<T>(fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, fut)
        .await
        .expect("finished within the deadline")
}

/// `endpoint` dials the brain on `vulpine/brain/1` and is closed with `code` before any brain session starts.
async fn assert_brain_refuses(rig: &Rig, endpoint: &Endpoint, code: u32) {
    let before = rig.brain.sessions();
    match endpoint.connect(rig.brain_addr(), BRAIN_ALPN).await {
        Ok(conn) => {
            if let Ok((mut send, _recv)) = conn.open_bi().await {
                let _sent = send.write_all(LINE).await;
            }
            let err = tokio::time::timeout(CLOSE_WITHIN, conn.closed())
                .await
                .expect("a refused key is closed at once");
            assert!(
                matches!(&err, ConnectionError::ApplicationClosed(c) if c.error_code == VarInt::from_u32(code)),
                "closed with {err:?}"
            );
        }
        Err(err) => {
            let text = err.to_string();
            assert!(
                text.contains("closed") || text.contains("unpaired"),
                "{text}"
            );
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        rig.brain.sessions(),
        before,
        "no brain may start for a refused key"
    );
}

/// One connection has a number of brain sessions at once; the next stream waits, since every
/// stream starts a process.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_over_the_number_on_one_connection_waits() {
    use reach_iroh::limits::BRAIN_STREAMS;
    within(async {
        let (relays, url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let gateway = bind_with_key(plan(&relays), SecretKey::generate())
            .await
            .unwrap();
        gateway.online().await;
        let command = BrainCommand {
            program: PathBuf::from("/bin/cat"),
            args: Vec::new(),
            launch: LaunchMode::Fixed,
        };
        let brain =
            BrainEndpoint::spawn(SecretKey::generate(), gateway.id(), plan(&relays), command)
                .await
                .unwrap();
        brain.endpoint().online().await;
        let addr = EndpointAddr::new(brain.endpoint().id()).with_relay_url(url);
        let conn = gateway.connect(addr, BRAIN_ALPN).await.unwrap();
        let mut held = Vec::new();
        for _ in 0..=BRAIN_STREAMS {
            let (mut send, recv) = conn.open_bi().await.unwrap();
            send.write_all(LINE).await.unwrap();
            held.push((send, recv));
        }
        let started = |want: usize| {
            let brain = &brain;
            async move {
                for _ in 0..250 {
                    if brain.sessions() >= want {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                false
            }
        };
        assert!(
            started(BRAIN_STREAMS).await,
            "the sessions under the number start"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            brain.sessions(),
            BRAIN_STREAMS,
            "the one over the number waits"
        );
        // One ends, and the waiting one starts.
        let (mut send, mut recv) = held.remove(0);
        send.finish().unwrap();
        let _rest = tokio::time::timeout(CLOSE_WITHIN, recv.read_to_end(1024)).await;
        assert!(
            started(BRAIN_STREAMS + 1).await,
            "the waiting session never started"
        );
        gateway.close().await;
        brain.shutdown().await;
    })
    .await;
}

/// One brain session through the gateway's loopback link: a Pi RPC line goes out and comes back unchanged.
async fn link_session(rig: &Rig) -> TcpStream {
    let mut tcp = TcpStream::connect(rig.link).await.unwrap();
    tcp.write_all(LINE).await.unwrap();
    let mut back = vec![0u8; LINE.len()];
    tcp.read_exact(&mut back).await.unwrap();
    assert_eq!(back, LINE);
    tcp
}

/// The local side of a link connection ends (EOF or an error) within the bound.
async fn assert_link_ends(tcp: &mut TcpStream) {
    let mut buf = [0u8; 64];
    let read = tokio::time::timeout(CLOSE_WITHIN, tcp.read(&mut buf))
        .await
        .expect("the link connection ends at once");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
}

/// The brain's test: a client key paired with the gateway is not the gateway: the brain closes it before a byte, and the
/// helper does not serve it the brain protocol either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_key_cannot_open_the_brain_protocol() {
    within(async {
        let rig = Rig::new("client").await;
        let (client, route) = rig.client("laptop").await;
        assert_brain_refuses(&rig, &client, UNPAIRED).await;
        // On the helper too: a client row does not grant vulpine/brain/1, and the helper serves no such ALPN.
        let on_helper = client.connect(rig.helper.dial_addr(), BRAIN_ALPN).await;
        if let Ok(conn) = on_helper {
            let err = tokio::time::timeout(CLOSE_WITHIN, conn.closed())
                .await
                .expect("closed at once");
            assert!(
                matches!(err, ConnectionError::ApplicationClosed(_)),
                "{err:?}"
            );
        }
        // The client's own protocols are untouched.
        let mut pipe = route.open(Proto::Ws).await.unwrap();
        pipe.send.write_all(b"ws").await.unwrap();
        let mut back = [0u8; 2];
        pipe.recv.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"ws");
        client.close().await;
        rig.shutdown().await;
    })
    .await;
}

/// The brain's test: the brain admits only the gateway pinned at its pairing. A stranger's key is closed with UNPAIRED;
/// the gateway's link (the helper's key, dialing the brain row by key) carries a Pi RPC line unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_brain_admits_only_its_gateway() {
    within(async {
        let rig = Rig::new("only").await;
        let stranger = bind_with_key(plan(&rig.relays), SecretKey::generate())
            .await
            .unwrap();
        stranger.online().await;
        assert_brain_refuses(&rig, &stranger, UNPAIRED).await;
        // Any other ALPN is refused at the handshake: the brain serves vulpine/brain/1 alone.
        assert!(stranger
            .connect(rig.brain_addr(), Proto::Ws.alpn())
            .await
            .is_err());
        stranger.close().await;

        let _session = link_session(&rig).await;
        assert_eq!(rig.brain.sessions(), 1);
        rig.shutdown().await;
    })
    .await;
}

/// The brain's separate revocation: revoking the brain row closes the brain's link at once; the gateway keeps its key,
/// a
/// client's live pipe keeps working, and the link dials nothing more until a brain is paired again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_the_brain_closes_its_link_and_nothing_else() {
    within(async {
        let rig = Rig::new("revoke").await;
        let gateway_id = rig.helper.endpoint().id();
        let (client, route) = rig.client("laptop").await;
        let mut pipe = route.open(Proto::Ws).await.unwrap();
        let mut session = link_session(&rig).await;

        let closed = rig.helper.gate().revoke("brain host").unwrap();
        assert!(closed.is_some_and(|n| n >= 1), "{closed:?}");
        assert_link_ends(&mut session).await;

        // The gateway and the client are untouched.
        assert_eq!(rig.helper.endpoint().id(), gateway_id);
        pipe.send.write_all(b"still here").await.unwrap();
        let mut back = [0u8; 10];
        pipe.recv.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"still here");
        let rows = rig.store.paired_rows().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].label, "laptop");

        // No brain row: the link refuses before it dials anything.
        let mut again = TcpStream::connect(rig.link).await.unwrap();
        let _sent = again.write_all(LINE).await;
        assert_link_ends(&mut again).await;
        assert_eq!(rig.brain.sessions(), 1);
        client.close().await;
        rig.shutdown().await;
    })
    .await;
}

/// The one-shot host `revoke` path: another process removes the brain row, and the running helper's
/// `refresh` closes the brain's link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_shot_revoke_closes_the_brain_link_through_refresh() {
    within(async {
        let rig = Rig::new("refresh").await;
        let mut session = link_session(&rig).await;
        assert!(rig.store.revoke("brain host").unwrap().is_some());
        assert!(rig.helper.gate().refresh().unwrap() >= 1);
        assert_link_ends(&mut session).await;
        rig.shutdown().await;
    })
    .await;
}
