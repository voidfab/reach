//! A test build binds loopback only. macOS's Application Firewall records one "allow incoming
//! connections" entry per unsigned binary that listens on a wildcard address, and a test binary's path changes every
//! build (hundreds of entries pile up on a build host). `reach_iroh::bind` in a cargo test build (the `loopback-only` feature, on
//! through this crate's dev-dependency on itself) holds IPv4 loopback sockets and nothing else.

use std::net::{IpAddr, Ipv6Addr, SocketAddrV6};
use std::path::PathBuf;

use iroh::tls::CaTlsConfig;
use iroh::RelayMap;
use reach_iroh::helper::{Helper, HelperOptions};
use reach_iroh::pairing::Store;
use reach_iroh::{bind, EndpointPlan};

/// The loopback interface's link-local address, `fe80::1`: macOS gives `lo0` one.
const LINK_LOCAL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

/// Whether this machine's loopback interface has [`LINK_LOCAL`], found by binding it.
fn loopback_has_link_local() -> bool {
    (1..=32u32)
        .any(|scope| std::net::UdpSocket::bind(SocketAddrV6::new(LINK_LOCAL, 0, 0, scope)).is_ok())
}

#[tokio::test]
async fn a_test_endpoint_holds_loopback_sockets_only() {
    // Read at run time: clippy refuses an assert on a constant (`assertions_on_constants`).
    assert!(
        std::hint::black_box(reach_iroh::LOOPBACK_ONLY),
        "the dev-dependency must turn `loopback-only` on for tests"
    );
    let endpoint = bind(EndpointPlan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: false,
        alpns: Vec::new(),
    })
    .await
    .expect("bind");
    let sockets = endpoint.bound_sockets();
    assert!(!sockets.is_empty(), "an IP transport is bound");
    for addr in &sockets {
        assert!(addr.ip().is_loopback(), "non-loopback bind: {addr}");
    }
    endpoint.close().await;
}

/// A test build's helper on a pinned port holds the loopback interface's addresses and no other:
/// `127.0.0.1`, `::1`, and the interface's link-local address where it has one (`voice_deaf.rs` needs two
/// addresses of one interface). Never a wildcard, never another interface.
#[tokio::test]
async fn a_test_helper_on_a_pinned_port_holds_the_loopback_interface_only() {
    reach_iroh::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("lo{}-helper", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = Store::open(&dir).unwrap();
    let plan = EndpointPlan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: false,
        alpns: Vec::new(),
    };
    // A pick only: a helper whose pinned port is taken binds a random one, and what it holds is still checked.
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let options = HelperOptions {
        port: Some(port),
        ..HelperOptions::default()
    };
    let helper = Helper::spawn_opts(store.clone(), store.secret_key().unwrap(), plan, options)
        .await
        .expect("the helper binds");
    let sockets = helper.endpoint().bound_sockets();
    assert!(!sockets.is_empty(), "an IP transport is bound");
    for addr in &sockets {
        let on_loopback = addr.ip().is_loopback() || addr.ip() == IpAddr::V6(LINK_LOCAL);
        assert!(on_loopback, "a bind off the loopback interface: {addr}");
    }
    let pinned = sockets.iter().all(|addr| addr.port() == port);
    if pinned && loopback_has_link_local() {
        assert!(
            sockets
                .iter()
                .any(|addr| addr.ip() == IpAddr::V6(LINK_LOCAL)),
            "the loopback's link-local address is not held: {sockets:?}"
        );
    }
    helper.shutdown().await;
    let _gone = std::fs::remove_dir_all(&dir);
}
