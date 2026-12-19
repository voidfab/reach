//! Ssh (any allow-listed loopback TCP port) through a paired iroh link,
//! end to end on one machine through iroh's local test relay on loopback (relay-only, as the other wire tests).
//! Nothing leaves
//! the machine.
//!
//! The first failing test: ssh through the host's `proxy ssh` does not connect (no `vulpine/tcp/1`). An sshd
//! cannot run unprivileged and unattended on every build host, so a loopback stand-in plays it: it speaks first with an
//! SSH identification line, as sshd does, then echoes. The proxy path is driven exactly as ssh's ProxyCommand drives
//! the binary (bytes in on one handle, bytes out on another), through the same `reach_iroh::forward` calls the binary
//! makes. Each state root lives under the crate's short relative `.t` folder (never the system temp folder).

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
use reach_iroh::forward::{proxy, serve_forward, ForwardError};
use reach_iroh::helper::{pair_attested, Helper, Targets, UNPAIRED};
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::{bind_with_key, EndpointPlan, IrohRoute, Proto};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

mod support;
use support::SoftAttester;

const DEADLINE: Duration = Duration::from_secs(60);
const CLOSE_WITHIN: Duration = Duration::from_secs(5);
const BANNER: &[u8] = b"SSH-2.0-reach_s9_standin\r\n";

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("t{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The sshd stand-in on loopback: counts the connections it accepted, sends the identification line first (as sshd
/// does), then echoes every byte.
async fn sshd_standin() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if tcp.write_all(BANNER).await.is_err() {
                    return;
                }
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
    /// The gateway host: the helper with `ssh` in its `vulpine/tcp/1` allow-list, pointing at the stand-in.
    async fn new(name: &str) -> Rig {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let (sshd, accepted) = sshd_standin().await;
        let store = Store::open(&scratch(name)).unwrap();
        let key = store.secret_key().unwrap();
        let targets = Targets {
            tcp: BTreeMap::from([("ssh".to_string(), sshd)]),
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
        Rig {
            _relay: Box::new(relay),
            relays,
            helper,
            store,
            accepted,
        }
    }

    /// A client machine with its own state root and key, bound relay-only; paired when `label` is Some.
    async fn client(&self, name: &str, label: Option<&str>) -> (Endpoint, IrohRoute) {
        let store = Store::open(&scratch(name)).unwrap();
        let key = store.secret_key().unwrap();
        let endpoint = bind_with_key(plan(&self.relays), key).await.unwrap();
        endpoint.online().await;
        let gateway = match label {
            Some(label) => {
                // Ssh takes an explicit `tcp:ssh` grant and an attested row.
                let grants = Grants::from_words(Role::Client, &["ws", "tcp:ssh"]).unwrap();
                let invitation = Invitation {
                    token: self
                        .store
                        .mint_as(label, Role::Client, grants, now_secs())
                        .unwrap(),
                    gateway: self.helper.dial_addr(),
                };
                let attester = SoftAttester::new();
                pair_attested(&endpoint, &store, &invitation, Some(&attester))
                    .await
                    .unwrap();
                // What `forward` and `proxy` dial: the gateway saved in the client's gateway.json.
                store.gateway().unwrap().unwrap().1
            }
            None => self.helper.dial_addr(),
        };
        let route = IrohRoute::new(endpoint.clone(), gateway);
        (endpoint, route)
    }
}

async fn within<T>(fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, fut)
        .await
        .expect("finished within the deadline")
}

#[test]
fn the_tcp_alpn_is_versioned() {
    assert_eq!(Proto::Tcp.alpn(), b"vulpine/tcp/1");
}

/// The first failing test: `proxy ssh` carries the stand-in's identification line out and a client's bytes back, as ssh's
/// ProxyCommand would see them, and ends when the server side closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_through_proxy_reaches_the_minis_sshd() {
    within(async {
        let rig = Rig::new("proxy").await;
        let (client, route) = rig.client("proxy-client", Some("laptop")).await;

        // ssh's side of the ProxyCommand: it writes to the proxy's stdin and reads its stdout.
        let (mut ssh_in, proxy_stdin) = tokio::io::duplex(64 * 1024);
        let (proxy_stdout, mut ssh_out) = tokio::io::duplex(64 * 1024);
        let running =
            tokio::spawn(async move { proxy(&route, "ssh", proxy_stdin, proxy_stdout).await });

        let mut banner = vec![0u8; BANNER.len()];
        ssh_out.read_exact(&mut banner).await.unwrap();
        assert_eq!(banner, BANNER, "the server speaks first, as sshd does");
        let hello = b"SSH-2.0-OpenSSH_client\r\n\0\x01\x02 binary bytes survive";
        ssh_in.write_all(hello).await.unwrap();
        let mut back = vec![0u8; hello.len()];
        ssh_out.read_exact(&mut back).await.unwrap();
        assert_eq!(back.as_slice(), hello.as_slice());

        // ssh closes its end: the stand-in echoes EOF back and the proxy returns cleanly.
        drop(ssh_in);
        let mut rest = Vec::new();
        ssh_out.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        running.await.unwrap().unwrap();
        assert_eq!(rig.accepted.load(Ordering::SeqCst), 1);

        client.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// `forward ssh --listen 127.0.0.1:<port>`: every local TCP connection gets its own stream to the gateway host's sshd.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_serves_each_local_connection() {
    within(async {
        let rig = Rig::new("forward").await;
        let (client, route) = rig.client("forward-client", Some("desk")).await;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let local = listener.local_addr().unwrap();
        let route = Arc::new(route);
        let serving = tokio::spawn(serve_forward(
            Arc::clone(&route),
            "ssh".to_string(),
            listener,
        ));

        for round in 0..2u8 {
            let mut tcp = TcpStream::connect(local).await.unwrap();
            let mut banner = vec![0u8; BANNER.len()];
            tcp.read_exact(&mut banner).await.unwrap();
            assert_eq!(banner, BANNER);
            let bytes = [round; 300];
            tcp.write_all(&bytes).await.unwrap();
            let mut back = [0u8; 300];
            tcp.read_exact(&mut back).await.unwrap();
            assert_eq!(back, bytes);
        }
        assert_eq!(rig.accepted.load(Ordering::SeqCst), 2);

        serving.abort();
        client.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// The accept rule covers the new ALPN: an unpaired key on `vulpine/tcp/1` is closed with UNPAIRED and the stand-in
/// never sees a TCP connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpaired_key_on_tcp_is_closed_before_a_byte() {
    within(async {
        let rig = Rig::new("unpaired").await;
        let (client, route) = rig.client("unpaired-client", None).await;
        match route.open_named(Proto::Tcp, "ssh").await {
            Ok(pipe) => {
                let err = tokio::time::timeout(CLOSE_WITHIN, pipe.conn.closed())
                    .await
                    .expect("an unpaired connection is closed at once");
                assert!(
                    matches!(&err, ConnectionError::ApplicationClosed(c) if c.error_code == VarInt::from_u32(UNPAIRED)),
                    "closed with {err:?}"
                );
            }
            Err(err) => assert!(
                err.detail.contains("closed") || err.detail.contains("unpaired"),
                "{err}"
            ),
        }
        // And through the proxy call: it fails, it never prints a byte.
        let (_in, proxy_stdin) = tokio::io::duplex(1024);
        let (proxy_stdout, mut out) = tokio::io::duplex(1024);
        let refused = proxy(&route, "ssh", proxy_stdin, proxy_stdout).await;
        assert!(refused.is_err(), "{refused:?}");
        let mut got = Vec::new();
        let _read = tokio::time::timeout(CLOSE_WITHIN, out.read_to_end(&mut got)).await;
        assert!(got.is_empty());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(rig.accepted.load(Ordering::SeqCst), 0, "no byte may reach the sshd");

        client.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// A paired key asking for a service outside the helper's allow-list is refused (never a raw port), and nothing is
/// dialed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_outside_the_allow_list_is_refused() {
    within(async {
        let rig = Rig::new("unknown").await;
        let (client, route) = rig.client("unknown-client", Some("tablet")).await;
        let (_in, proxy_stdin) = tokio::io::duplex(1024);
        let (proxy_stdout, _out) = tokio::io::duplex(1024);
        let refused = proxy(&route, "telnet", proxy_stdin, proxy_stdout).await;
        assert!(matches!(refused, Err(ForwardError::Refused)), "{refused:?}");
        assert!(proxy(&route, "22", tokio::io::empty(), tokio::io::sink())
            .await
            .is_err());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(rig.accepted.load(Ordering::SeqCst), 0);

        client.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}
