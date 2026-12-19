//! Two iroh endpoints on one machine, NAT simulated as relay-only (no IP
//! transport on either side) through a local dev relay on loopback, the client dialing the gateway by key, then one
//! WebSocket upgrade and one QUIC stream round-trip through the iroh route. Nothing leaves the machine: the only relay
//! is iroh's test relay on 127.0.0.1, and no address-lookup service is configured.
//!
//! The test prints one `reach-s1:` JSON line (the latencies the receipt quotes); run with `--nocapture` to see it.

use std::any::Any;
use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use iroh::endpoint::{ReadError, VarInt};
use iroh::protocol::Router;
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, RelayMap, RelayUrl};
use reach_iroh::{bind, relay_only, Bridge, EndpointPlan, IrohRoute, Proto, Target};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

const ROUND_TRIPS: usize = 20;
const PAYLOAD: usize = 64;
const DEADLINE: Duration = Duration::from_secs(60);

/// A loopback WebSocket echo server: the stand-in for the gateway's ws port. It answers the HTTP upgrade itself.
async fn ws_echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    if (msg.is_text() || msg.is_binary()) && ws.send(msg).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// A loopback TCP echo server: the stand-in for one native-QUIC service's loopback endpoint.
async fn tcp_echo() -> SocketAddr {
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

fn plan(relays: &RelayMap, alpns: Vec<Vec<u8>>) -> EndpointPlan {
    EndpointPlan {
        relays: relays.clone(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: true,
        alpns,
    }
}

/// The rig: the local relay, the gateway side (a router with one bridge per ALPN) and a client route dialing it by key.
struct Rig {
    _relay: Box<dyn Any + Send>,
    router: Router,
    client: Endpoint,
    route: IrohRoute,
    connect_ms: f64,
}

async fn rig() -> Rig {
    let (relays, relay_url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
    assert_loopback(&relay_url);

    let ws = ws_echo().await;
    let echo = tcp_echo().await;
    let services = BTreeMap::from([("echo".to_string(), echo)]);

    let gateway = bind(plan(&relays, Vec::new())).await.unwrap();
    let router = Router::builder(gateway)
        .accept(Proto::Ws.alpn(), Bridge::new(Target::One(ws)))
        .accept(Proto::Quic.alpn(), Bridge::new(Target::Services(services)))
        .spawn();
    router.endpoint().online().await;

    let client = bind(plan(&relays, Vec::new())).await.unwrap();
    client.online().await;

    // Dial by key: the gateway's EndpointId and its home relay, nothing else (no direct address, the pairing record).
    let gateway_addr = EndpointAddr::new(router.endpoint().id()).with_relay_url(relay_url);
    assert_eq!(gateway_addr.ip_addrs().count(), 0);
    let route = IrohRoute::new(client.clone(), gateway_addr);
    assert_eq!(route.kind(), "iroh");

    Rig {
        _relay: Box::new(relay),
        router,
        client,
        route,
        connect_ms: 0.0,
    }
}

fn assert_loopback(url: &RelayUrl) {
    let host = url.host_str().unwrap_or_default();
    let ip: IpAddr = host
        .trim_matches(['[', ']'])
        .parse()
        .expect("relay host is an IP");
    assert!(ip.is_loopback(), "the dev relay must be on loopback");
}

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0
}

/// p50, p95 and max of the samples, in ms.
fn spread(samples: &mut [f64]) -> (f64, f64, f64) {
    samples.sort_by(f64::total_cmp);
    let at = |q: f64| samples[((samples.len() as f64 - 1.0) * q).round() as usize];
    (at(0.5), at(0.95), samples[samples.len() - 1])
}

async fn within<T>(fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, fut)
        .await
        .expect("the round trip finished within the deadline")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn iroh_route_round_trips_ws_and_quic() {
    within(async {
        let mut rig = rig().await;

        // One WebSocket upgrade through the route: the HTTP upgrade rides the vulpine/ws/1 stream to the loopback ws
        // port, which answers 101 itself; then text frames echo back.
        let dial = Instant::now();
        let pipe = rig.route.open(Proto::Ws).await.unwrap();
        rig.connect_ms = ms(dial.elapsed());
        let conn = pipe.conn.clone();
        let stream = tokio::io::join(pipe.recv, pipe.send);
        let upgrade = Instant::now();
        let (mut ws, response) = tokio_tungstenite::client_async("ws://gateway.reach.invalid/ws", stream)
            .await
            .unwrap();
        let ws_upgrade_ms = ms(upgrade.elapsed());
        assert_eq!(response.status().as_u16(), 101);

        let mut ws_rtt = Vec::with_capacity(ROUND_TRIPS);
        for i in 0..ROUND_TRIPS {
            let text = format!("reach-s1 ws {i:02} {}", "x".repeat(PAYLOAD));
            let sent = Instant::now();
            ws.send(Message::text(text.clone())).await.unwrap();
            let back = ws.next().await.expect("an echo").unwrap();
            ws_rtt.push(ms(sent.elapsed()));
            assert_eq!(back, Message::text(text));
        }
        // NAT simulated: the connection never had a direct path.
        assert!(relay_only(&conn), "the WebSocket's connection must be relay-only");
        let ws_path = reach_iroh::path_report(&conn);
        assert_eq!(ws_path.via, Some("relay"));
        let _closed = ws.close(None).await;

        // One QUIC stream round-trip: vulpine/quic/1, a header naming the "echo" service, then raw bytes.
        let open = Instant::now();
        let mut quic = rig.route.open_service("echo").await.unwrap();
        let mut quic_rtt = Vec::with_capacity(ROUND_TRIPS);
        let mut first_ms = 0.0;
        for i in 0..ROUND_TRIPS {
            let payload = vec![b'a' + (i % 26) as u8; PAYLOAD];
            let sent = Instant::now();
            quic.send.write_all(&payload).await.unwrap();
            let mut back = vec![0u8; PAYLOAD];
            quic.recv.read_exact(&mut back).await.unwrap();
            quic_rtt.push(ms(sent.elapsed()));
            if i == 0 {
                first_ms = ms(open.elapsed());
            }
            assert_eq!(back, payload);
        }
        assert!(relay_only(&quic.conn), "the QUIC stream's connection must be relay-only");
        assert_eq!(rig.route.path().via, Some("relay"));
        quic.send.finish().unwrap();

        let (ws_p50, ws_p95, ws_max) = spread(&mut ws_rtt);
        let (q_p50, q_p95, q_max) = spread(&mut quic_rtt);
        println!(
            "reach-s1: {{\"iroh\":\"1.7.0\",\"via\":\"relay\",\"round_trips\":{ROUND_TRIPS},\"payload_bytes\":{PAYLOAD},\
             \"ws_dial_ms\":{},\"ws_upgrade_ms\":{ws_upgrade_ms},\"ws_rtt_ms\":{{\"p50\":{ws_p50},\"p95\":{ws_p95},\
             \"max\":{ws_max}}},\"quic_open_to_first_echo_ms\":{first_ms},\"quic_rtt_ms\":{{\"p50\":{q_p50},\
             \"p95\":{q_p95},\"max\":{q_max}}},\"path_rtt_ms\":{}}}",
            rig.connect_ms,
            ws_path.rtt_ms.unwrap_or_default(),
        );

        rig.client.close().await;
        rig.router.shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn iroh_route_refuses_an_unknown_quic_service() {
    within(async {
        let rig = rig().await;
        let mut pipe = rig.route.open_service("ssh").await.unwrap();
        let mut byte = [0u8; 1];
        // The gateway resets the stream before a byte reaches any loopback endpoint: the read fails, never echoes.
        let read = pipe.recv.read(&mut byte).await;
        let refused = VarInt::from_u32(reach_iroh::REFUSED);
        assert!(
            matches!(read, Err(ReadError::Reset(code)) if code == refused),
            "an unknown service must be reset with the refusal code, got {read:?}"
        );
        rig.client.close().await;
        rig.router.shutdown().await.unwrap();
    })
    .await;
}

/// What one stream costs to open through a bridge, 300 times on one connection for each
/// rider shape (a named service, and a stream with no header): from `open_bi` to the first echoed byte. Prints one
/// `reach-open:` line. Run before and after a change to the bridge's accept loop:
/// `cargo test --release --features door,voice --test round_trip -- --ignored --nocapture timing`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement; run it by hand with --ignored --nocapture"]
async fn timing_a_stream_open_through_the_bridge() {
    const OPENS: usize = 300;
    within(async {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let _relay: Box<dyn Any + Send> = Box::new(relay);
        let echo = tcp_echo().await;
        let services = BTreeMap::from([("echo".to_string(), echo)]);
        let gateway = bind(plan(&relays, Vec::new())).await.unwrap();
        let router = Router::builder(gateway)
            .accept(Proto::Ws.alpn(), Bridge::new(Target::One(echo)))
            .accept(Proto::Quic.alpn(), Bridge::new(Target::Services(services)))
            .spawn();
        router.endpoint().online().await;
        let client = bind(plan(&relays, Vec::new())).await.unwrap();
        client.online().await;
        let mut line = String::from("reach-open: {");
        for (proto, first) in [(Proto::Quic, &b"\x04echox"[..]), (Proto::Ws, &b"x"[..])] {
            let conn = client
                .connect(router.endpoint().addr(), proto.alpn())
                .await
                .unwrap();
            let mut samples = Vec::with_capacity(OPENS);
            for _ in 0..OPENS {
                let began = Instant::now();
                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                send.write_all(first).await.unwrap();
                let mut byte = [0u8; 1];
                assert_eq!(recv.read(&mut byte).await.unwrap(), Some(1));
                samples.push(ms(began.elapsed()));
                send.finish().unwrap();
                let _rest = recv.read_to_end(16).await;
            }
            let (p50, p95, max) = spread(&mut samples);
            let word = if proto == Proto::Quic {
                "named"
            } else {
                "plain"
            };
            line.push_str(&format!(
                "\"{word}_open_ms\":{{\"n\":{OPENS},\"p50\":{p50},\"p95\":{p95},\"max\":{max}}},"
            ));
            conn.close(VarInt::from_u32(0), b"done");
        }
        line.pop();
        println!("{line}}}");
        client.close().await;
        let _stopped = router.shutdown().await;
    })
    .await;
}
