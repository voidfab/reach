//! A same-host client reaches the gateway's helper through the SAME reach protocol over a
//! Unix datagram socket (iroh's custom-transport path, `reach_iroh::local`): the same QUIC and TLS, the same
//! ALPNs and frames, the same accept rule (role and grants before a byte) and the same pairing exchange. No relay, no
//! IP transport and no network: every byte crosses one Unix socket in the helper's 0700 folder.
//!
//! The first failing test: a local client cannot dial a same-host gateway at all (no route), and an unpaired local
//! key must not be admitted. Each state root lives under the crate's short relative `.t` folder (a unix socket path
//! stays far under macOS's 104 bytes; never the system temp folder).

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{ConnectionError, VarInt};
use iroh::tls::CaTlsConfig;
use iroh::RelayMap;
use reach_iroh::helper::{pair, Helper, HelperOptions, Targets, REVOKED, UNPAIRED};
use reach_iroh::local::{self, bind_local_client, local_gateway};
use reach_iroh::pairing::{now_secs, Invitation, Store};
use reach_iroh::{EndpointPlan, IrohRoute, Pipe, Proto};
use tokio::net::TcpListener;

const DEADLINE: Duration = Duration::from_secs(60);
const CLOSE_WITHIN: Duration = Duration::from_secs(5);

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("h{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A loopback TCP echo that counts the connections it accepted: the stand-in for the gateway's ws port and for
/// `relay-bridge`.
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

/// The helper's plan when it serves the same host only: no relay and no IP transport (`[reach] same_host = true`
/// with no `helper_relay_url`).
fn local_only_plan() -> EndpointPlan {
    EndpointPlan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::default(),
        relay_only: true,
        alpns: Vec::new(),
    }
}

struct Rig {
    root: PathBuf,
    helper: Helper,
    store: Store,
    socket: PathBuf,
    ws_accepted: Arc<AtomicUsize>,
    relay_accepted: Arc<AtomicUsize>,
}

impl Rig {
    async fn new(name: &str) -> Rig {
        let (ws, ws_accepted) = counting_echo().await;
        let (relay, relay_accepted) = counting_echo().await;
        let root = scratch(name);
        let store = Store::open(&root).unwrap();
        let socket = local::helper_socket(&store);
        let key = store.secret_key().unwrap();
        let options = HelperOptions {
            targets: Targets {
                ws: Some(ws),
                relay: Some(relay),
                ..Targets::default()
            },
            same_host: Some(socket.clone()),
            ..HelperOptions::default()
        };
        let helper = Helper::spawn_opts(store.clone(), key, local_only_plan(), options)
            .await
            .unwrap();
        Rig {
            root,
            helper,
            store,
            socket,
            ws_accepted,
            relay_accepted,
        }
    }

    /// A same-host client: its own key in its own folder (`<state root>/reach-local/`, never the helper's), bound to
    /// its own socket beside it, with no relay and no IP transport.
    async fn client(&self) -> (iroh::Endpoint, Store) {
        let store = Store::open_dir(self.root.join(local::LOCAL_CLIENT_DIR)).unwrap();
        let key = store.secret_key().unwrap();
        let endpoint = bind_local_client(key, local::client_socket(&store))
            .await
            .unwrap();
        (endpoint, store)
    }

    /// What the host's `local pair --label NAME` does: mint a one-use client invitation in the helper's own store
    /// (the OS user who owns that 0700 folder is the trust anchor) and aim it at the socket, not at a relay.
    fn local_invitation(&self, label: &str) -> Invitation {
        Invitation {
            token: self.store.mint(label, now_secs()).unwrap(),
            gateway: local_gateway(self.helper.endpoint().id(), &self.socket),
        }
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

fn closed_with(err: &ConnectionError, code: u32) -> bool {
    matches!(err, ConnectionError::ApplicationClosed(close) if close.error_code == VarInt::from_u32(code))
}

/// The first test: a local client pairs over the socket with no network, then a WebSocket stream (what a
/// Client Core speaks) and a relay-frame stream (what a native client rides through the relay)
/// both reach their loopback targets through the helper, on the same-host path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_client_dials_same_host_gateway_over_ipc_transport() {
    within(async {
        let rig = Rig::new("dial").await;
        let (client, client_store) = rig.client().await;
        let label = pair(&client, &client_store, &rig.local_invitation("hub-client"))
            .await
            .unwrap();
        assert_eq!(label, "hub-client");
        // The saved gateway is the helper's key alone: no relay URL (the socket is found from the state root).
        let (_label, saved) = client_store.gateway().unwrap().unwrap();
        assert_eq!(saved.id, rig.helper.endpoint().id());
        assert!(saved.relay_urls().next().is_none());

        let route = IrohRoute::new(client.clone(), local_gateway(saved.id, &rig.socket));
        let mut ws = route.open(Proto::Ws).await.unwrap();
        echo(&mut ws, b"GET /ws HTTP/1.1\r\n\r\n").await;
        let mut relay = route.open(Proto::Relay).await.unwrap();
        // A frame bigger than one datagram, so QUIC splits it over several packets on the socket.
        let frame: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        echo(&mut relay, &frame).await;
        assert_eq!(rig.ws_accepted.load(Ordering::SeqCst), 1);
        assert_eq!(rig.relay_accepted.load(Ordering::SeqCst), 1);
        assert_eq!(route.path().via, Some(local::VIA));

        // Revoke closes a local connection exactly as a remote one.
        assert_eq!(rig.helper.gate().revoke("hub-client").unwrap(), Some(2));
        let err = tokio::time::timeout(CLOSE_WITHIN, ws.conn.closed())
            .await
            .expect("revoke closes the live local connection at once");
        assert!(closed_with(&err, REVOKED), "closed with {err:?}");

        client.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// The accept rule is the same on the socket: an unpaired local key is closed before a byte reaches the bridge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpaired_local_key_is_closed_before_a_byte() {
    within(async {
        let rig = Rig::new("unpaired").await;
        let (client, _store) = rig.client().await;
        let route = IrohRoute::new(
            client.clone(),
            local_gateway(rig.helper.endpoint().id(), &rig.socket),
        );
        match route.open(Proto::Ws).await {
            Ok(mut pipe) => {
                let _sent = pipe.send.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
                let err = tokio::time::timeout(CLOSE_WITHIN, pipe.conn.closed())
                    .await
                    .expect("an unpaired connection is closed at once");
                assert!(closed_with(&err, UNPAIRED), "closed with {err:?}");
            }
            Err(err) => assert!(
                err.detail.contains("closed") || err.detail.contains("unpaired"),
                "{err}"
            ),
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(rig.ws_accepted.load(Ordering::SeqCst), 0);
        assert_eq!(rig.helper.gate().live_count(), 0);
        client.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// A second helper on the same folder must not steal a live socket; a stale socket file left by a dead helper is
/// replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_socket_is_never_stolen_and_a_stale_one_is_replaced() {
    within(async {
        let rig = Rig::new("steal").await;
        let key = iroh::SecretKey::generate();
        let options = HelperOptions {
            same_host: Some(rig.socket.clone()),
            ..HelperOptions::default()
        };
        let second = Helper::spawn_opts(rig.store.clone(), key, local_only_plan(), options).await;
        assert!(second.is_err(), "a live socket is in use");
        rig.helper.shutdown().await;

        // A file with no listener behind it (a helper that died) is replaced.
        let stale = scratch("stale").join("local.sock");
        drop(std::os::unix::net::UnixDatagram::bind(&stale).unwrap());
        assert!(stale.exists());
        let key = iroh::SecretKey::generate();
        let store = Store::open(&scratch("stale-store")).unwrap();
        let options = HelperOptions {
            same_host: Some(stale.clone()),
            ..HelperOptions::default()
        };
        let helper = Helper::spawn_opts(store, key, local_only_plan(), options)
            .await
            .unwrap();
        helper.shutdown().await;
    })
    .await;
}
