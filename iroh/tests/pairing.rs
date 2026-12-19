//! The helper's accept rule and revocation, end to end on one machine
//! through iroh's local test relay on loopback (relay-only, as the other wire tests). Nothing leaves the machine.
//!
//! The first failing test: a connection from an unpaired key is not refused, and revoke does not close a live
//! connection. Each state root lives under the crate's short relative `.t` folder (a unix socket path stays far
//! under macOS's 104 bytes; never the system temp folder).

use std::any::Any;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{ConnectionError, VarInt};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, RelayMap, SecretKey};
use reach_iroh::helper::{pair, poke_refresh, Helper, PairError, Targets, REVOKED, UNPAIRED};
use reach_iroh::pairing::{now_secs, Invitation, Refusal, Store, Token};
use reach_iroh::{bind_with_key, EndpointPlan, IrohRoute, Pipe, Proto};
use tokio::net::TcpListener;

const DEADLINE: Duration = Duration::from_secs(60);
const CLOSE_WITHIN: Duration = Duration::from_secs(5);

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("i{}-{n}-{name}", std::process::id()));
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
    accepted: Arc<AtomicUsize>,
}

impl Rig {
    async fn new(name: &str) -> Rig {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let (ws, accepted) = counting_echo().await;
        let store = Store::open(&scratch(name)).unwrap();
        let key = store.secret_key().unwrap();
        let targets = Targets {
            ws: Some(ws),
            ..Targets::default()
        };
        let helper = Helper::spawn(store.clone(), key, plan(&relays), targets)
            .await
            .unwrap();
        helper.endpoint().online().await;
        Rig {
            _relay: Box::new(relay),
            relays,
            helper,
            store,
            accepted,
        }
    }

    /// A client machine: its own state root and long-lived key, bound relay-only.
    async fn client(&self, name: &str) -> (Endpoint, Store) {
        let store = Store::open(&scratch(name)).unwrap();
        let key = store.secret_key().unwrap();
        let endpoint = bind_with_key(plan(&self.relays), key).await.unwrap();
        endpoint.online().await;
        (endpoint, store)
    }

    fn invitation(&self, label: &str) -> Invitation {
        Invitation {
            token: self.store.mint(label, now_secs()).unwrap(),
            gateway: self.helper.dial_addr(),
        }
    }
}

async fn within<T>(fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, fut)
        .await
        .expect("finished within the deadline")
}

/// Write `bytes` on a ws pipe and read them back (the echo behind the helper).
async fn echo(pipe: &mut Pipe, bytes: &[u8]) {
    pipe.send.write_all(bytes).await.unwrap();
    let mut back = vec![0u8; bytes.len()];
    pipe.recv.read_exact(&mut back).await.unwrap();
    assert_eq!(back, bytes);
}

fn closed_with(err: &ConnectionError, code: u32) -> bool {
    matches!(err, ConnectionError::ApplicationClosed(close) if close.error_code == VarInt::from_u32(code))
}

/// An unpaired key tries `vulpine/ws/1`: the connection must end with UNPAIRED and the bridge's loopback target must
/// never see a TCP connection (not one byte of the protocol was read).
async fn assert_refused(route: &IrohRoute, rig: &Rig) {
    let before = rig.accepted.load(Ordering::SeqCst);
    match route.open(Proto::Ws).await {
        Ok(mut pipe) => {
            let _sent = pipe.send.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
            let err = tokio::time::timeout(CLOSE_WITHIN, pipe.conn.closed())
                .await
                .expect("an unpaired connection is closed at once");
            assert!(closed_with(&err, UNPAIRED), "closed with {err:?}");
        }
        // The dial itself may already see the close.
        Err(err) => assert!(
            err.detail.contains("closed") || err.detail.contains("unpaired"),
            "{err}"
        ),
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        rig.accepted.load(Ordering::SeqCst),
        before,
        "no byte of an unpaired connection may reach the bridge"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpaired_key_is_closed_before_a_byte() {
    within(async {
        let rig = Rig::new("unpaired").await;
        let (client, _store) = rig.client("unpaired-client").await;
        let route = IrohRoute::new(client.clone(), rig.helper.dial_addr());
        assert_refused(&route, &rig).await;
        assert_eq!(rig.helper.gate().live_count(), 0);
        client.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paired_key_is_served_and_revoke_closes_its_live_connection() {
    within(async {
        let rig = Rig::new("revoke").await;
        let (client, client_store) = rig.client("revoke-client").await;
        let invitation = rig.invitation("laptop");
        assert_eq!(
            pair(&client, &client_store, &invitation).await.unwrap(),
            "laptop"
        );
        let (label, saved) = client_store.gateway().unwrap().unwrap();
        assert_eq!(label, "laptop");
        assert_eq!(saved, rig.helper.dial_addr());

        // Paired: the ws pipe reaches the bridge and echoes.
        let route = IrohRoute::new(client.clone(), saved);
        let mut pipe = route.open(Proto::Ws).await.unwrap();
        echo(&mut pipe, b"hello through reach").await;
        assert_eq!(rig.helper.gate().live_count(), 1);
        let rows = rig.store.paired_rows().unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].last_seen >= rows[0].paired_at);

        // Revoke: the key leaves the list and its live connection closes at once.
        assert_eq!(rig.helper.gate().revoke("laptop").unwrap(), Some(1));
        let err = tokio::time::timeout(CLOSE_WITHIN, pipe.conn.closed())
            .await
            .expect("revoke closes the live connection at once");
        assert!(closed_with(&err, REVOKED), "closed with {err:?}");
        assert!(rig.store.paired().unwrap().is_empty());
        assert_eq!(rig.helper.gate().revoke("laptop").unwrap(), None);

        // And the key is now an unpaired key.
        let route = IrohRoute::new(client.clone(), rig.helper.dial_addr());
        assert_refused(&route, &rig).await;

        client.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_from_another_process_closes_through_the_control_socket() {
    within(async {
        let rig = Rig::new("ctl").await;
        let control = rig.helper.serve_control().unwrap();
        let (client, client_store) = rig.client("ctl-client").await;
        pair(&client, &client_store, &rig.invitation("phone"))
            .await
            .unwrap();
        let route = IrohRoute::new(client.clone(), rig.helper.dial_addr());
        let mut pipe = route.open(Proto::Ws).await.unwrap();
        echo(&mut pipe, b"ping").await;

        // What the host's `revoke phone` does: a second handle on the same folder edits the list, then pokes.
        let other = Store::open_dir(rig.store.dir().to_path_buf()).unwrap();
        assert!(other.revoke("phone").unwrap().is_some());
        assert_eq!(poke_refresh(&other).await.unwrap(), Some(1));
        let err = tokio::time::timeout(CLOSE_WITHIN, pipe.conn.closed())
            .await
            .expect("the poke closes the live connection at once");
        assert!(closed_with(&err, REVOKED), "closed with {err:?}");

        control.abort();
        client.close().await;
        rig.helper.shutdown().await;
        // No helper listening: the poke says so instead of failing.
        let _gone = std::fs::remove_file(other.control_socket());
        assert_eq!(poke_refresh(&other).await.unwrap(), None);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_pairs_once_over_the_wire_and_a_forged_one_is_refused() {
    within(async {
        let rig = Rig::new("once").await;
        let invitation = rig.invitation("tablet");
        let (first, first_store) = rig.client("once-a").await;
        let (second, second_store) = rig.client("once-b").await;
        assert_eq!(
            pair(&first, &first_store, &invitation).await.unwrap(),
            "tablet"
        );
        let again = pair(&second, &second_store, &invitation).await;
        assert!(
            matches!(again, Err(PairError::Refused(Refusal::Unknown))),
            "{again:?}"
        );
        assert!(second_store.gateway().unwrap().is_none());

        let forged = Invitation {
            token: Token(SecretKey::generate().to_bytes()),
            gateway: rig.helper.dial_addr(),
        };
        let refused = pair(&second, &second_store, &forged).await;
        assert!(
            matches!(refused, Err(PairError::Refused(Refusal::Unknown))),
            "{refused:?}"
        );
        assert_eq!(rig.store.paired_rows().unwrap().len(), 1);

        first.close().await;
        second.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// Two dials of one paired key at once: the first one's admission records `last_seen` (a write through a temporary
/// file and a rename) while the second one's admission reads the paired list. The read must see the old file or the
/// new one, and never refuse the key. It did refuse: the reader checked the path's inode before it opened the file and
/// the open file's inode after, so a rename between the two read as "not a regular file", which the gate closes as
/// unpaired (`gate ... admission=unpaired` beside `step=handshake_failed`; voice_dial's twin links, one of two open).
#[test]
fn a_read_of_the_paired_list_beside_a_touch_never_refuses_the_key() {
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::time::Instant;

    let store = Store::open(&scratch("touch-race")).unwrap();
    let token = store.mint("phone", now_secs()).unwrap();
    let phone = SecretKey::generate().public();
    store.redeem(&token, phone, now_secs()).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let touches = Arc::new(AtomicU64::new(0));
    let writer = {
        let (store, stop, touches) = (store.clone(), Arc::clone(&stop), Arc::clone(&touches));
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                store.touch(phone, touches.load(Ordering::SeqCst)).unwrap();
                touches.fetch_add(1, Ordering::SeqCst);
            }
        })
    };
    let began = Instant::now();
    let (mut reads, mut refused, mut first) = (0u64, 0u64, None);
    while touches.load(Ordering::SeqCst) < 400 && began.elapsed() < Duration::from_secs(20) {
        reads += 1;
        match store.row_of(phone) {
            Ok(Some(_)) => {}
            other => {
                refused += 1;
                first.get_or_insert_with(|| format!("{:?}", other.map(|row| row.is_some())));
            }
        }
    }
    stop.store(true, Ordering::SeqCst);
    writer.join().unwrap();
    let touched = touches.load(Ordering::SeqCst);
    assert!(
        touched >= 400,
        "the writer touched only {touched} times in 20 s"
    );
    assert_eq!(
        refused, 0,
        "{refused} of {reads} reads beside {touched} touches refused the paired key (first: {first:?})"
    );
}
