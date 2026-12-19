//! The relay's `iroh` route (ahead of the voice relay): the host's `open relay` is
//! `reach_iroh::forward::open_target`, one `vulpine/relay/1` stream to the paired helper. The helper runs
//! `[reach] helper_relay_command` per stream over stdio (on the gateway host, `vulpine-voice-gateway relay-bridge`, the program
//! ssh runs today; here `/bin/cat`, a stdio echo), or splices to `helper_relay_bridge`'s loopback port. The path is
//! reported as the `reach_path` line `vulpine-relay` reads from a command route's stderr. Two endpoints and iroh's local
//! test relay on loopback; state under the crate's short relative `.t` folder; nothing leaves the machine.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, RelayMap};
use reach_iroh::forward::{open_target, ForwardError};
use reach_iroh::helper::{pair, Helper, HelperOptions, Targets};
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::{bind_with_key, ChildCommand, EndpointPlan, IrohRoute};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const WAIT: Duration = Duration::from_secs(30);

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("or{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn plan(relays: &RelayMap) -> EndpointPlan {
    EndpointPlan {
        relays: relays.clone(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: true,
        alpns: Vec::new(),
    }
}

async fn echo_port() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = tcp.into_split();
                let _copied = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    addr
}

/// A helper serving `vulpine/relay/1` as given, and a client paired with `grants`.
async fn rig(
    name: &str,
    options: HelperOptions,
    grants: Grants,
) -> (Box<dyn std::any::Any>, Helper, Endpoint, IrohRoute) {
    let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
    let store = Store::open(&scratch(name)).unwrap();
    let key = store.secret_key().unwrap();
    let helper = Helper::spawn_opts(store.clone(), key, plan(&relays), options)
        .await
        .unwrap();
    helper.endpoint().online().await;
    let client_store = Store::open(&scratch(&format!("{name}-client"))).unwrap();
    let endpoint = bind_with_key(plan(&relays), client_store.secret_key().unwrap())
        .await
        .unwrap();
    endpoint.online().await;
    let invitation = Invitation {
        token: store
            .mint_as(name, Role::Client, grants, now_secs())
            .unwrap(),
        gateway: helper.dial_addr(),
    };
    pair(&endpoint, &client_store, &invitation).await.unwrap();
    let route = IrohRoute::new(endpoint.clone(), helper.dial_addr());
    (Box::new(relay), helper, endpoint, route)
}

/// Carry `bytes` through `open relay` and return what came back and the `reach_path` lines.
async fn round_trip(
    route: &IrohRoute,
    bytes: &[u8],
) -> (Result<Vec<u8>, ForwardError>, Vec<String>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let keep = Arc::clone(&lines);
    let (mut ours, theirs) = tokio::io::duplex(64 * 1024);
    let (theirs_read, theirs_write) = tokio::io::split(theirs);
    ours.write_all(bytes).await.unwrap();
    ours.shutdown().await.unwrap();
    let carried = tokio::time::timeout(
        WAIT,
        open_target(route, "relay", theirs_read, theirs_write, move |line| {
            keep.lock().unwrap().push(line.to_string());
        }),
    )
    .await
    .expect("carried within the wait");
    let mut back = Vec::new();
    let read = tokio::time::timeout(WAIT, ours.read_to_end(&mut back)).await;
    let result = carried.map(|()| {
        read.expect("read").unwrap();
        back
    });
    let lines = lines.lock().unwrap().clone();
    (result, lines)
}

fn run<F: std::future::Future<Output = ()>>(body: F) {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(120), body)
                .await
                .expect("within the deadline")
        });
}

/// The route's test: a paired client's `open relay` reaches the helper's `relay-bridge` stand-in, run per stream over
/// stdio, carries the session's bytes both ways, and reports its path.
#[test]
fn open_relay_carries_a_session_to_the_helpers_relay_command_and_reports_its_path() {
    run(async {
        let options = HelperOptions {
            relay_command: Some(ChildCommand {
                program: PathBuf::from("/bin/cat"),
                args: Vec::new(),
            }),
            ..HelperOptions::default()
        };
        let (_relay, helper, endpoint, route) =
            rig("cmd", options, Grants::for_role(Role::Client)).await;
        let hello = b"H vulpine-relay frames over vulpine/relay/1\n".repeat(200);
        let (back, lines) = round_trip(&route, &hello).await;
        assert_eq!(
            back.unwrap(),
            hello,
            "every byte came back through the helper's command"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("reach_path via=relay rtt_ms=")),
            "{lines:?}"
        );
        endpoint.close().await;
        helper.shutdown().await;
    });
}

/// The same over `helper_relay_bridge`'s loopback port, and a row without the `relay` grant is refused.
#[test]
fn open_relay_splices_to_the_relay_port_and_needs_the_relay_grant() {
    run(async {
        let options = HelperOptions {
            targets: Targets {
                relay: Some(echo_port().await),
                ..Targets::default()
            },
            ..HelperOptions::default()
        };
        let (_relay, helper, endpoint, route) =
            rig("port", options, Grants::for_role(Role::Client)).await;
        let (back, _lines) = round_trip(&route, b"one relay frame").await;
        assert_eq!(back.unwrap(), b"one relay frame");
        endpoint.close().await;
        helper.shutdown().await;

        let options = HelperOptions {
            targets: Targets {
                relay: Some(echo_port().await),
                ..Targets::default()
            },
            ..HelperOptions::default()
        };
        let ws_only = Grants::from_words(Role::Client, &["ws"]).unwrap();
        let (_relay, helper, endpoint, route) = rig("narrow", options, ws_only).await;
        let (back, _lines) = round_trip(&route, b"x").await;
        assert!(back.is_err(), "a row without relay is closed: {back:?}");
        endpoint.close().await;
        helper.shutdown().await;
    });
}
