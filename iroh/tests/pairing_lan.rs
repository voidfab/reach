//! Proof that an invitation that carries the gateway's direct addresses pairs a new client while the
//! relay is unreachable, which is the order problem's way out (the fleet relay's allow-list does not know a new
//! client's key until it has paired). Both endpoints home on a relay URL nothing answers; the client reaches the
//! helper over its direct address alone (loopback here, a private LAN address in `invite`), pairs, keeps that address
//! in `gateway.json` and then opens `vulpine/ws/1` through the helper. Nothing leaves the machine.
//!
//! The first failing test: a version 1 invitation (no direct address) cannot pair with the relay down, and the text
//! form had no place for the address.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, RelayMap, RelayUrl};
use reach_iroh::helper::{pair, Helper, Targets};
use reach_iroh::pairing::{now_secs, Invitation, Store};
use reach_iroh::{bind_with_key, EndpointPlan, IrohRoute, Proto};
use tokio::net::TcpListener;

const DEADLINE: Duration = Duration::from_secs(60);

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("l{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A relay nobody serves: a closed loopback port.
fn dead_relay() -> RelayUrl {
    "https://127.0.0.1:9/".parse().unwrap()
}

fn plan() -> EndpointPlan {
    EndpointPlan {
        relays: RelayMap::from_iter([dead_relay()]),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: false,
        alpns: Vec::new(),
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

/// The helper's IPv4 socket, as a loopback address a client on this host dials.
fn direct_of(helper: &Helper) -> SocketAddrV4 {
    let port = helper
        .endpoint()
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .expect("the helper binds an IPv4 socket")
        .port();
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
}

async fn within<T>(fut: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, fut)
        .await
        .expect("finished within the deadline")
}

#[tokio::test]
async fn an_invitation_with_a_direct_address_pairs_with_the_relay_down() {
    let store = Store::open(&scratch("helper")).unwrap();
    let key = store.secret_key().unwrap();
    let targets = Targets {
        ws: Some(echo_server().await),
        ..Targets::default()
    };
    let helper = Helper::spawn(store.clone(), key, plan(), targets)
        .await
        .unwrap();
    let direct = direct_of(&helper);
    let gateway = EndpointAddr::new(helper.endpoint().id())
        .with_relay_url(dead_relay())
        .with_ip_addr(direct.into());
    let minted = Invitation {
        token: store.mint("laptop", now_secs()).unwrap(),
        gateway,
    };
    // The text the Admin shows and the app pastes: version 2, the address in its own field.
    let text = minted.to_string();
    assert!(
        text.starts_with("vulpine-reach:2:"),
        "a version 2 invitation"
    );
    assert!(text.contains(&format!("127.0.0.1-{}", direct.port())));
    let invitation: Invitation = text.parse().unwrap();
    assert_eq!(invitation, minted);

    let client_store = Store::open(&scratch("client")).unwrap();
    let client = bind_with_key(plan(), client_store.secret_key().unwrap())
        .await
        .unwrap();
    let label = within(pair(&client, &client_store, &invitation))
        .await
        .expect("paired over the direct address");
    assert_eq!(label, "laptop");
    assert_eq!(store.paired_rows().unwrap()[0].label, "laptop");

    // gateway.json keeps the direct address, so the client reaches the gateway again with the relay still down.
    let (saved_label, saved) = client_store.gateway().unwrap().unwrap();
    assert_eq!(saved_label, "laptop");
    assert!(saved.ip_addrs().any(|a| *a == SocketAddr::V4(direct)));
    let route = IrohRoute::new(client.clone(), saved);
    let mut pipe = within(route.open(Proto::Ws)).await.unwrap();
    pipe.send.write_all(b"hello over the LAN").await.unwrap();
    let mut back = [0u8; 18];
    within(pipe.recv.read_exact(&mut back)).await.unwrap();
    assert_eq!(&back, b"hello over the LAN");
    assert_eq!(route.path().via, Some("direct"));
    client.close().await;
    helper.shutdown().await;
}

#[tokio::test]
async fn a_relay_only_invitation_cannot_pair_while_the_relay_is_down() {
    let store = Store::open(&scratch("helper-v1")).unwrap();
    let key = store.secret_key().unwrap();
    let helper = Helper::spawn(store.clone(), key, plan(), Targets::default())
        .await
        .unwrap();
    let invitation = Invitation {
        token: store.mint("laptop", now_secs()).unwrap(),
        gateway: EndpointAddr::new(helper.endpoint().id()).with_relay_url(dead_relay()),
    };
    assert!(invitation.to_string().starts_with("vulpine-reach:1:"));
    let client_store = Store::open(&scratch("client-v1")).unwrap();
    let client = bind_with_key(plan(), client_store.secret_key().unwrap())
        .await
        .unwrap();
    let outcome = within(pair(&client, &client_store, &invitation)).await;
    assert!(outcome.is_err(), "no path without the relay");
    assert!(store.paired_rows().unwrap().is_empty());
    client.close().await;
    helper.shutdown().await;
}

#[tokio::test]
async fn the_running_helper_answers_its_lan_addresses_on_the_control_socket() {
    let store = Store::open(&scratch("helper-addrs")).unwrap();
    let key = store.secret_key().unwrap();
    // No helper yet: nothing answers.
    assert_eq!(reach_iroh::direct::poke_addrs(&store).await.unwrap(), None);
    let helper = Helper::spawn(store.clone(), key, plan(), Targets::default())
        .await
        .unwrap();
    let control = helper.serve_control().unwrap();
    // A host with no private IPv4 interface answers an empty list; every address it gives is LAN.
    let addrs = reach_iroh::direct::poke_addrs(&store)
        .await
        .unwrap()
        .expect("the helper answers");
    assert!(addrs
        .iter()
        .all(|a| reach_iroh::direct::is_lan(&SocketAddr::V4(*a))));
    control.abort();
    helper.shutdown().await;
}
