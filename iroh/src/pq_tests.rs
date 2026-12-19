//! Real endpoint pairs on loopback (and through iroh's local dev relay) settle on the hybrid
//! post-quantum group, `require` refuses a classical peer in either direction, and a hybrid connection still closes
//! gracefully (noq#892).

use std::any::Any;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError, VarInt};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, RelayMap, RelayUrl};
use rustls::crypto::CryptoProvider;
use rustls::NamedGroup;

use super::*;
use crate::{bind_gate, builder, EndpointPlan};

const ALPN: &[u8] = b"vulpine/pq-test/1";
const DEADLINE: Duration = Duration::from_secs(30);
/// noq#892 (fixed in noq 1.7.0): a refused ClientHello that spans two Initials (the hybrid key share makes it do so)
/// got no CONNECTION_CLOSE, and the client waited out its idle timeout. A refusal must arrive well inside this.
const PROMPT_REFUSAL: Duration = Duration::from_secs(5);

fn plan(relays: RelayMap, relay_only: bool) -> EndpointPlan {
    EndpointPlan {
        relays,
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only,
        alpns: vec![ALPN.to_vec()],
    }
}

/// iroh 1.4's shape: the default provider without the hybrid group (X25519 first, then the NIST curves).
fn classical_provider() -> Arc<CryptoProvider> {
    let base = iroh::tls::default_provider();
    Arc::new(CryptoProvider {
        kx_groups: base
            .kx_groups
            .iter()
            .copied()
            .filter(|group| group.name() != HYBRID)
            .collect(),
        ..(*base).clone()
    })
}

#[derive(Clone, Copy)]
enum Peer {
    Policy(PqPolicy),
    Classical,
}

async fn endpoint(peer: Peer, relays: RelayMap, relay_only: bool) -> Endpoint {
    let builder = builder(plan(relays, relay_only));
    match peer {
        Peer::Policy(policy) => bind_gate::bind_with(builder, policy).await,
        Peer::Classical => bind_gate::bind_with_provider(builder, classical_provider()).await,
    }
    .expect("a loopback endpoint binds")
}

/// One handshake from `client` to `server` at `addr`: both sides' connections, or the side that failed and why.
async fn handshake(
    server: &Endpoint,
    client: &Endpoint,
    addr: EndpointAddr,
) -> Result<(Connection, Connection), String> {
    let accept = async {
        let incoming = server.accept().await.ok_or("server: closed")?;
        incoming.await.map_err(|err| format!("server: {err}"))
    };
    let dial = async {
        client
            .connect(addr, ALPN)
            .await
            .map_err(|err| format!("client: {err}"))
    };
    // A refused handshake fails both sides (the refusing side sends a handshake-failure alert), so both finish.
    match tokio::time::timeout(DEADLINE, async { tokio::join!(dial, accept) }).await {
        Ok((Ok(client_conn), Ok(server_conn))) => Ok((client_conn, server_conn)),
        Ok((dialed, accepted)) => Err(format!("{:?} / {:?}", dialed.err(), accepted.err())),
        Err(_) => Err("handshake timed out".into()),
    }
}

/// A direct pair on loopback: the handshake between `client` and `server` kinds.
async fn direct(server: Peer, client: Peer) -> Result<(Connection, Connection), String> {
    let server = endpoint(server, RelayMap::empty(), false).await;
    let client = endpoint(client, RelayMap::empty(), false).await;
    handshake(&server, &client, server.addr()).await
}

fn groups(pair: &(Connection, Connection)) -> (Option<NamedGroup>, Option<NamedGroup>) {
    (negotiated_group(&pair.0), negotiated_group(&pair.1))
}

#[test]
fn the_policy_reads_its_two_words_and_defaults_to_prefer() {
    assert_eq!(PqPolicy::default(), PqPolicy::Prefer);
    for policy in [PqPolicy::Prefer, PqPolicy::Require] {
        assert_eq!(PqPolicy::from_word(policy.word()), Some(policy));
    }
    assert_eq!(PqPolicy::from_word("off"), None);
    assert_eq!(PqPolicy::from_word("Require"), None);
}

#[test]
fn prefer_offers_the_hybrid_first_and_require_offers_it_alone() {
    let names = |policy| -> Vec<NamedGroup> {
        provider(policy)
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect()
    };
    let prefer = names(PqPolicy::Prefer);
    assert_eq!(prefer.first(), Some(&HYBRID), "{prefer:?}");
    assert!(prefer.contains(&NamedGroup::X25519), "{prefer:?}");
    assert_eq!(names(PqPolicy::Require), vec![HYBRID]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_reach_endpoints_settle_on_the_hybrid_group() {
    let pair = direct(
        Peer::Policy(PqPolicy::Prefer),
        Peer::Policy(PqPolicy::Prefer),
    )
    .await
    .unwrap();
    assert_eq!(groups(&pair), (Some(HYBRID), Some(HYBRID)));
    assert!(is_post_quantum(&pair.0) && is_post_quantum(&pair.1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prefer_still_speaks_to_a_classical_peer() {
    for (server, client) in [
        (Peer::Policy(PqPolicy::Prefer), Peer::Classical),
        (Peer::Classical, Peer::Policy(PqPolicy::Prefer)),
    ] {
        let pair = direct(server, client).await.unwrap();
        assert_eq!(
            groups(&pair),
            (Some(NamedGroup::X25519), Some(NamedGroup::X25519))
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn require_refuses_a_classical_peer_either_way() {
    for (server, client) in [
        (Peer::Policy(PqPolicy::Require), Peer::Classical),
        (Peer::Classical, Peer::Policy(PqPolicy::Require)),
    ] {
        let server = endpoint(server, RelayMap::empty(), false).await;
        let client = endpoint(client, RelayMap::empty(), false).await;
        let started = std::time::Instant::now();
        let refused = handshake(&server, &client, server.addr()).await;
        assert!(
            refused.is_err(),
            "a classical handshake must fail under require"
        );
        assert!(
            started.elapsed() < PROMPT_REFUSAL,
            "refused in {:?}, not promptly",
            started.elapsed()
        );
    }
}

/// noq#892's own case: a hybrid ClientHello (two Initials) for an ALPN the server does not serve is refused at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_alpn_with_a_hybrid_hello_is_refused_promptly() {
    let server = endpoint(Peer::Policy(PqPolicy::Prefer), RelayMap::empty(), false).await;
    let client = endpoint(Peer::Policy(PqPolicy::Prefer), RelayMap::empty(), false).await;
    // The server takes the incoming connection, as a router would; its handshake then refuses the ALPN.
    let accepting = server.clone();
    let accept = tokio::spawn(async move {
        if let Some(incoming) = accepting.accept().await {
            let _refused = incoming.await;
        }
    });
    let started = std::time::Instant::now();
    let dialed = tokio::time::timeout(DEADLINE, client.connect(server.addr(), b"vulpine/none/1"))
        .await
        .expect("the dial ends before the deadline");
    assert!(dialed.is_err(), "an unserved ALPN must be refused");
    accept.abort();
    assert!(
        started.elapsed() < PROMPT_REFUSAL,
        "refused in {:?}, not promptly",
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn require_meets_prefer_on_the_hybrid_group() {
    for (server, client) in [
        (
            Peer::Policy(PqPolicy::Require),
            Peer::Policy(PqPolicy::Prefer),
        ),
        (
            Peer::Policy(PqPolicy::Prefer),
            Peer::Policy(PqPolicy::Require),
        ),
    ] {
        let pair = direct(server, client).await.unwrap();
        assert_eq!(groups(&pair), (Some(HYBRID), Some(HYBRID)));
    }
}

/// Through iroh's local dev relay (an iroh-relay of the same version on loopback), relay-only on both sides and
/// `require` on both: the relay's own TLS has to speak the hybrid group too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn require_homes_on_a_relay_of_the_same_iroh() {
    let (relays, url, relay): (RelayMap, RelayUrl, _) =
        iroh::test_utils::run_relay_server().await.unwrap();
    let _relay: Box<dyn Any + Send> = Box::new(relay);
    let require = Peer::Policy(PqPolicy::Require);
    let server = endpoint(require, relays.clone(), true).await;
    let client = endpoint(require, relays, true).await;
    tokio::time::timeout(DEADLINE, async {
        server.online().await;
        client.online().await;
    })
    .await
    .expect("both endpoints home on the relay");
    let addr = EndpointAddr::new(server.id()).with_relay_url(url);
    let pair = handshake(&server, &client, addr).await.unwrap();
    assert!(crate::relay_only(&pair.0));
    assert_eq!(groups(&pair), (Some(HYBRID), Some(HYBRID)));
}

/// noq#892: a hybrid connection closed by the application reaches the peer as that close (code and reason), and both
/// endpoints then close within the deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hybrid_connection_closes_gracefully() {
    let server = endpoint(Peer::Policy(PqPolicy::Prefer), RelayMap::empty(), false).await;
    let client = endpoint(Peer::Policy(PqPolicy::Prefer), RelayMap::empty(), false).await;
    let (client_conn, server_conn) = handshake(&server, &client, server.addr()).await.unwrap();
    assert!(is_post_quantum(&client_conn));
    client_conn.close(VarInt::from_u32(7), b"bye");
    let seen = tokio::time::timeout(DEADLINE, server_conn.closed())
        .await
        .expect("the server sees the close");
    match seen {
        ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, VarInt::from_u32(7));
            assert_eq!(&close.reason[..], b"bye");
        }
        other => panic!("the close must arrive as the application's, not {other}"),
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        client.close().await;
        server.close().await;
    })
    .await
    .expect("both endpoints close");
}

/// The receipt's numbers (`--ignored --nocapture`): full handshakes, a fresh client endpoint each (bind not timed),
/// over a direct loopback path and through the local dev relay, hybrid against classical. One `pq:` JSON line each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, not a check"]
async fn handshake_cost_receipt() {
    const RUNS: usize = 30;
    let (relays, url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
    let _relay: Box<dyn Any + Send> = Box::new(relay);
    for via_relay in [false, true] {
        for (label, peer) in [
            ("hybrid", Peer::Policy(PqPolicy::Prefer)),
            ("classical", Peer::Classical),
        ] {
            let map = if via_relay {
                relays.clone()
            } else {
                RelayMap::empty()
            };
            let server = endpoint(peer, map.clone(), via_relay).await;
            if via_relay {
                server.online().await;
            }
            let addr = if via_relay {
                EndpointAddr::new(server.id()).with_relay_url(url.clone())
            } else {
                server.addr()
            };
            let (mut ms, mut tx_bytes, mut tx_datagrams, mut rx_bytes) =
                (Vec::new(), Vec::new(), Vec::new(), Vec::new());
            let mut group = None;
            for _ in 0..RUNS {
                let client = endpoint(peer, map.clone(), via_relay).await;
                if via_relay {
                    client.online().await;
                }
                let started = std::time::Instant::now();
                let (client_conn, server_conn) =
                    handshake(&server, &client, addr.clone()).await.unwrap();
                ms.push(started.elapsed().as_secs_f64() * 1000.0);
                let stats = client_conn.stats();
                tx_bytes.push(stats.udp_tx.bytes as f64);
                tx_datagrams.push(stats.udp_tx.datagrams as f64);
                rx_bytes.push(server_conn.stats().udp_tx.bytes as f64);
                group = negotiated_group(&client_conn);
                client_conn.close(VarInt::from_u32(0), b"");
                client.close().await;
            }
            let median = |values: &mut Vec<f64>| {
                values.sort_by(f64::total_cmp);
                values[values.len() / 2]
            };
            let p95 =
                |values: &Vec<f64>| values[((values.len() - 1) as f64 * 0.95).round() as usize];
            let p50_ms = median(&mut ms);
            println!(
                "pq: {{\"path\":\"{}\",\"mode\":\"{label}\",\"group\":\"{:?}\",\"runs\":{RUNS},\"connect_ms_p50\":{p50_ms:.2},\"connect_ms_p95\":{:.2},\"client_tx_bytes_p50\":{},\"client_tx_datagrams_p50\":{},\"server_tx_bytes_p50\":{}}}",
                if via_relay { "relay" } else { "loopback" },
                group,
                p95(&ms),
                median(&mut tx_bytes),
                median(&mut tx_datagrams),
                median(&mut rx_bytes),
            );
            server.close().await;
        }
    }
}
