//! Identities per role. The
//! accept rule checks the key AND the connection's ALPN before a byte, and the service inside `vulpine/quic/1` and
//! `vulpine/tcp/1` against the key's row before anything is dialed. End to end on one machine through iroh's local
//! test relay on loopback (relay-only, as the other wire tests). Nothing leaves the machine.
//!
//! The first failing test: a paired client key opens an ALPN its row does not grant and is admitted; a brain key
//! opens `vulpine/tcp/1`. Each state root lives under the crate's short relative `.t` folder (never the system temp
//! folder).

use std::any::Any;
use std::collections::BTreeMap;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{ConnectionError, VarInt};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, RelayMap};
use reach_iroh::attest::AttestPolicy;
use reach_iroh::helper::{pair, pair_attested, Helper, PairError, Targets, CUSTODY, ROLE};
use reach_iroh::pairing::{now_secs, Grants, Invitation, Refusal, Role, Store};
use reach_iroh::{bind_with_key, EndpointPlan, IrohRoute, Pipe, Proto};
use tokio::net::TcpListener;

mod support;
use support::SoftAttester;

const DEADLINE: Duration = Duration::from_secs(60);
const CLOSE_WITHIN: Duration = Duration::from_secs(5);

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("r{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One loopback TCP echo behind every protocol the helper serves, counting the connections it accepted: a refused
/// connection or stream must never reach it.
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

fn plan(relays: &RelayMap) -> EndpointPlan {
    EndpointPlan {
        relays: relays.clone(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: true,
        alpns: Vec::new(),
    }
}

struct Rig {
    _relay: Box<dyn Any + Send>,
    relays: RelayMap,
    helper: Helper,
    store: Store,
    echo: SocketAddr,
    accepted: Arc<AtomicUsize>,
}

/// Every protocol the helper serves, bridged to `echo`.
fn targets(echo: SocketAddr) -> Targets {
    Targets {
        ws: Some(echo),
        ws_socket: None,
        relay: Some(echo),
        services: BTreeMap::from([("echo".to_string(), echo), ("tts".to_string(), echo)]),
        tcp: BTreeMap::from([("ssh".to_string(), echo)]),
    }
}

impl Rig {
    /// The gateway host: ws, relay, quic (`echo`, `tts`) and tcp (`ssh`) all served, all bridged to one counting echo.
    async fn new(name: &str) -> Rig {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let (echo, accepted) = counting_echo().await;
        let store = Store::open(&scratch(name)).unwrap();
        let helper = spawn(&store, &relays, echo, AttestPolicy::unpinned()).await;
        Rig {
            _relay: Box::new(relay),
            relays,
            helper,
            store,
            echo,
            accepted,
        }
    }

    /// The same gateway (key, paired list, relay, bridge) restarted under `policy`, as an operator's
    /// edit of `[reach] attest_keys` and a helper restart leave it.
    async fn repin(mut self, policy: AttestPolicy) -> Rig {
        self.helper.shutdown().await;
        self.helper = spawn(&self.store, &self.relays, self.echo, policy).await;
        self
    }

    /// A machine paired under `label` as `role` with `grants`, its hardware attesting the new key; returns its
    /// endpoint and a route to the gateway.
    async fn paired(&self, label: &str, role: Role, grants: Grants) -> (Endpoint, IrohRoute) {
        let store = Store::open(&scratch(label)).unwrap();
        let key = store.secret_key().unwrap();
        let endpoint = bind_with_key(plan(&self.relays), key).await.unwrap();
        endpoint.online().await;
        let invitation = Invitation {
            token: self.store.mint_as(label, role, grants, now_secs()).unwrap(),
            gateway: self.helper.dial_addr(),
        };
        let attester = SoftAttester::new();
        let paired = pair_attested(&endpoint, &store, &invitation, Some(&attester)).await;
        assert_eq!(paired.unwrap(), label);
        let route = IrohRoute::new(endpoint.clone(), store.gateway().unwrap().unwrap().1);
        (endpoint, route)
    }

    fn seen(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

async fn spawn(store: &Store, relays: &RelayMap, echo: SocketAddr, policy: AttestPolicy) -> Helper {
    let key = store.secret_key().unwrap();
    let helper = Helper::spawn_with(store.clone(), key, plan(relays), targets(echo), policy)
        .await
        .unwrap();
    helper.endpoint().online().await;
    helper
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

/// `proto` (with `service` for quic and tcp) is refused at the handshake with ROLE, and the bridge's target never
/// sees a connection.
async fn assert_role_refused(rig: &Rig, route: &IrohRoute, proto: Proto, service: Option<&str>) {
    assert_closed_with(rig, route, proto, service, ROLE).await;
}

/// `proto` is refused at the handshake with `code`, and the bridge's target never sees a connection.
async fn assert_closed_with(
    rig: &Rig,
    route: &IrohRoute,
    proto: Proto,
    service: Option<&str>,
    code: u32,
) {
    let before = rig.seen();
    let opened = match service {
        Some(name) => route.open_named(proto, name).await,
        None => route.open(proto).await,
    };
    match opened {
        Ok(mut pipe) => {
            let _sent = pipe.send.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
            let err = tokio::time::timeout(CLOSE_WITHIN, pipe.conn.closed())
                .await
                .expect("a role-refused connection is closed at once");
            assert!(
                matches!(&err, ConnectionError::ApplicationClosed(c) if c.error_code == VarInt::from_u32(code)),
                "{proto:?} closed with {err:?}"
            );
        }
        // A refusal that beats the service header's write surfaces through the write as noq's `ConnectionLost`,
        // whose words are only "connection lost" (seen on a loaded build host): the same close.
        Err(err) => assert!(
            err.detail.contains("closed")
                || err.detail.contains("role")
                || err.detail.contains("attest")
                || err.detail.contains("connection lost"),
            "{err}"
        ),
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        rig.seen(),
        before,
        "no byte of a refused {proto:?} may reach the bridge"
    );
}

#[test]
fn the_role_close_code_is_its_own() {
    assert_eq!(ROLE, 4);
    assert_ne!(ROLE, reach_iroh::helper::UNPAIRED);
    assert_ne!(ROLE, reach_iroh::helper::REVOKED);
}

/// The roles test: a paired client key whose row grants only `vulpine/ws/1` opens ws, and is closed with ROLE on relay,
/// quic and tcp.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_key_is_closed_on_an_alpn_its_row_does_not_grant() {
    within(async {
        let rig = Rig::new("narrow").await;
        let grants = Grants::from_words(Role::Client, &["ws"]).unwrap();
        let (client, route) = rig.paired("ws only", Role::Client, grants).await;
        let mut pipe = route.open(Proto::Ws).await.unwrap();
        echo(&mut pipe, b"ws is granted").await;
        assert_eq!(rig.seen(), 1);
        assert_role_refused(&rig, &route, Proto::Relay, None).await;
        assert_role_refused(&rig, &route, Proto::Quic, Some("echo")).await;
        assert_role_refused(&rig, &route, Proto::Tcp, Some("ssh")).await;
        client.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// The roles test: a brain key speaks none of the client protocols, ssh over tcp included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_brain_key_cannot_open_client_protocols_or_ssh() {
    within(async {
        let rig = Rig::new("brain").await;
        let (brain, route) = rig
            .paired("brain host", Role::Brain, Grants::for_role(Role::Brain))
            .await;
        assert_role_refused(&rig, &route, Proto::Tcp, Some("ssh")).await;
        assert_role_refused(&rig, &route, Proto::Ws, None).await;
        assert_role_refused(&rig, &route, Proto::Relay, None).await;
        brain.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// The stream header's service is checked against the row: `quic:echo` reaches echo, and `tts` (in the helper's
/// table, not in the row) is reset before it is dialed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_outside_the_row_is_refused_at_the_header() {
    within(async {
        let rig = Rig::new("service").await;
        let grants = Grants::from_words(Role::Client, &["quic:echo"]).unwrap();
        let (client, route) = rig.paired("echo only", Role::Client, grants).await;
        let mut pipe = route.open_service("echo").await.unwrap();
        echo(&mut pipe, b"echo is granted").await;
        assert_eq!(rig.seen(), 1);
        let mut refused = route.open_service("tts").await.unwrap();
        let read = tokio::time::timeout(CLOSE_WITHIN, refused.recv.read_to_end(1024))
            .await
            .expect("the refused stream ends at once");
        assert!(read.is_err(), "{read:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(rig.seen(), 1, "a refused service is never dialed");
        // The connection itself stays: the granted service still works on a new stream.
        let mut again = route.open_service("echo").await.unwrap();
        echo(&mut again, b"still").await;
        client.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// A new client gets ssh only by an explicit `tcp:ssh` grant redeemed with an attestation; a row
/// paired before custody (a version 1 list, today's grants with ssh) is pre-custody and closed with CUSTODY on every
/// protocol until it re-pairs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_needs_an_attested_row_and_a_pre_custody_ssh_row_is_closed() {
    within(async {
        let rig = Rig::new("ssh").await;
        let (fresh, route) = rig
            .paired("new laptop", Role::Client, Grants::for_role(Role::Client))
            .await;
        assert_role_refused(&rig, &route, Proto::Tcp, Some("ssh")).await;
        let (ssh_client, ssh_route) = rig
            .paired(
                "ssh laptop",
                Role::Client,
                Grants::from_words(Role::Client, &["ws", "tcp:ssh"]).unwrap(),
            )
            .await;
        let mut ssh = ssh_route.open_named(Proto::Tcp, "ssh").await.unwrap();
        echo(&mut ssh, b"SSH-2.0-client\r\n").await;

        // The same list as a helper from before roles left it: every row reads pre-custody with today's grants, ssh
        // included.
        rig.store.downgrade().unwrap();
        let rows = rig.store.paired_rows().unwrap();
        assert!(rows.iter().all(|r| r.custody == "pre-custody"), "{rows:?}");
        assert_closed_with(&rig, &route, Proto::Ws, None, CUSTODY).await;
        assert_closed_with(&rig, &route, Proto::Tcp, Some("ssh"), CUSTODY).await;
        fresh.close().await;
        ssh_client.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// The custody test over the wire: a brain invitation, and a tcp grant, redeemed without an attestation are admitted.
/// Both must be refused at pairing, and no row written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sensitive_invitation_without_an_attestation_is_refused_over_the_wire() {
    within(async {
        let rig = Rig::new("unattested").await;
        let store = Store::open(&scratch("unattested-client")).unwrap();
        let endpoint = bind_with_key(plan(&rig.relays), store.secret_key().unwrap())
            .await
            .unwrap();
        endpoint.online().await;
        let ssh = Grants::from_words(Role::Client, &["tcp:ssh"]).unwrap();
        for (label, role, grants) in [
            ("brain host", Role::Brain, Grants::for_role(Role::Brain)),
            ("ssh laptop", Role::Client, ssh),
        ] {
            let invitation = Invitation {
                token: rig.store.mint_as(label, role, grants, now_secs()).unwrap(),
                gateway: rig.helper.dial_addr(),
            };
            match pair(&endpoint, &store, &invitation).await {
                Err(PairError::Refused(Refusal::AttestationNeeded)) => {}
                other => panic!("{label}: expected attestation-needed, got {other:?}"),
            }
        }
        assert!(rig.store.paired().unwrap().is_empty());
        endpoint.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// The accept half of pinning over the wire: rows paired while the gateway took any attesting key, then the operator
/// pins a key and restarts the helper. A sensitive row attested by a key the pins do not name is closed with CUSTODY
/// on every protocol before a byte reaches the bridge, and the gate's service check says no; a plain row is not
/// asked. Pinning the row's own attesting key admits it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_row_attested_by_a_key_no_longer_pinned_is_closed_at_admit() {
    within(async {
        let rig = Rig::new("repin").await;
        let (plain, plain_route) = rig
            .paired("new laptop", Role::Client, Grants::for_role(Role::Client))
            .await;
        let (ssh_client, ssh_route) = rig
            .paired(
                "ssh laptop",
                Role::Client,
                Grants::from_words(Role::Client, &["ws", "tcp:ssh"]).unwrap(),
            )
            .await;
        let attested_by = rig
            .store
            .paired()
            .unwrap()
            .into_iter()
            .find(|row| row.label == "ssh laptop")
            .and_then(|row| row.attestation)
            .map(|stored| reach_core::hex::unhex(&stored.public_key).unwrap())
            .expect("the ssh row was attested");

        let rig = rig
            .repin(AttestPolicy {
                keys: vec![vec![7; 32]],
                ..AttestPolicy::sensitive()
            })
            .await;
        assert_closed_with(&rig, &ssh_route, Proto::Ws, None, CUSTODY).await;
        assert_closed_with(&rig, &ssh_route, Proto::Tcp, Some("ssh"), CUSTODY).await;
        assert!(!rig
            .helper
            .gate()
            .allows_service(ssh_client.id(), Proto::Tcp, "ssh"));
        let mut ws = plain_route.open(Proto::Ws).await.unwrap();
        echo(&mut ws, b"plain rows are not asked").await;

        let rig = rig
            .repin(AttestPolicy {
                keys: vec![attested_by],
                ..AttestPolicy::sensitive()
            })
            .await;
        let mut ssh = ssh_route.open_named(Proto::Tcp, "ssh").await.unwrap();
        echo(&mut ssh, b"SSH-2.0-client\r\n").await;
        plain.close().await;
        ssh_client.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}
