//! What the reach seam costs on the per-frame path.
//!
//! Voice sends and receives one datagram per 20 ms frame. Before the seam it called iroh's `Connection` directly; now
//! it
//! calls `dyn Session`, which adds a virtual call on send and a boxed future on receive. This test measures that
//! difference directly: one loopback connection, an echo on the far end, and datagram round trips timed through the
//! raw connection and through the session **as adjacent pairs on the same connection**, the order inside a pair
//! flipping every pair. It prints one `reach-seam:` line (the receipt's numbers).
//!
//! What is judged is the **median of the paired differences** (session minus raw, one difference per pair), against
//! the latency budget's bar of 1 ms. The two round trips of a pair are microseconds apart, so they share the host's
//! load at that
//! moment, and a difference that is noise is as often negative as positive.
//!
//! Why pairs: the first version timed blocks of 100 each way and compared the two medians. Alone on a quiet host it
//! read -28, -6, +2 and -0.4 microseconds over four runs. Run beside the rest of this crate's suite on a loaded host
//! it read +1,197 and failed: the raw median itself had gone from 0.26 ms to 2.8 ms, with a p95 of
//! 12.7 ms. Two medians taken from different moments cannot say whether that was the host's load moving between
//! blocks or a cost of the seam that only shows under load. Adjacent pairs can: a real cost shifts the median of the
//! differences, and load that moves between pairs does not.
//!
//! The bar is fixed at 1 ms whatever the host's load. If this test fails, the seam costs something: do not add slack.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::Connection;
use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, RelayMap};
use reach_core::session::Session;
use reach_iroh::session::IrohSession;
use reach_iroh::{bind, EndpointPlan};

const ALPN: &[u8] = b"vulpine/voice/1";
/// Pairs of round trips: one raw and one through the session, adjacent.
const PAIRS: usize = 2000;
const WARMUP: usize = 200;
/// The latency budget's bar for the seam.
const BAR_US: f64 = 1000.0;
const PATIENCE: Duration = Duration::from_secs(2);
/// A voice frame's size: a 12-byte header and a typical Opus packet.
const PAYLOAD: usize = 12 + 80;

fn plan(alpns: Vec<Vec<u8>>) -> EndpointPlan {
    EndpointPlan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::default(),
        relay_only: false,
        alpns,
    }
}

/// The `pct`th percentile of sorted nanoseconds, in microseconds.
fn percentile(sorted: &[i128], pct: usize) -> f64 {
    let at = (sorted.len() * pct / 100).min(sorted.len() - 1);
    sorted[at] as f64 / 1000.0
}

async fn raw_round_trip(conn: &Connection, frame: &Bytes) -> Option<u128> {
    let started = Instant::now();
    conn.send_datagram(frame.clone()).ok()?;
    tokio::time::timeout(PATIENCE, conn.read_datagram())
        .await
        .ok()?
        .ok()?;
    Some(started.elapsed().as_nanos())
}

async fn session_round_trip(session: &dyn Session, frame: &Bytes) -> Option<u128> {
    let started = Instant::now();
    session.send_datagram(frame.clone()).ok()?;
    tokio::time::timeout(PATIENCE, session.recv_datagram())
        .await
        .ok()?
        .ok()?;
    Some(started.elapsed().as_nanos())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_datagram_round_trip_costs_the_same_through_the_session() {
    let server = bind(plan(vec![ALPN.to_vec()])).await.unwrap();
    let port = server
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .expect("an IPv4 socket")
        .port();
    let addr = EndpointAddr::new(server.id()).with_ip_addr((Ipv4Addr::LOCALHOST, port).into());
    let echo = tokio::spawn({
        let server = server.clone();
        async move {
            let incoming = server.accept().await.expect("an incoming connection");
            let conn = incoming.accept().expect("accept").await.expect("handshake");
            while let Ok(frame) = conn.read_datagram().await {
                if conn.send_datagram(frame).is_err() {
                    break;
                }
            }
        }
    });
    let client = bind(plan(Vec::new())).await.unwrap();
    let conn = tokio::time::timeout(Duration::from_secs(20), client.connect(addr, ALPN))
        .await
        .expect("connected in time")
        .expect("connected");
    let session: Arc<dyn Session> = Arc::new(IrohSession::new(conn.clone()));
    let frame = Bytes::from(vec![7u8; PAYLOAD]);

    for _ in 0..WARMUP {
        raw_round_trip(&conn, &frame).await;
        session_round_trip(session.as_ref(), &frame).await;
    }
    let (mut raw, mut wrapped, mut diffs, mut lost) = (Vec::new(), Vec::new(), Vec::new(), 0usize);
    for pair in 0..PAIRS {
        // The order inside a pair flips every pair, so neither way always runs second.
        let (a, b) = if pair % 2 == 0 {
            let a = raw_round_trip(&conn, &frame).await;
            (a, session_round_trip(session.as_ref(), &frame).await)
        } else {
            let b = session_round_trip(session.as_ref(), &frame).await;
            (raw_round_trip(&conn, &frame).await, b)
        };
        match (a, b) {
            (Some(a), Some(b)) => {
                let (a, b) = (a as i128, b as i128);
                raw.push(a);
                wrapped.push(b);
                diffs.push(b - a);
            }
            // A pair with a lost datagram is left out whole.
            _ => lost += 1,
        }
    }
    raw.sort_unstable();
    wrapped.sort_unstable();
    diffs.sort_unstable();
    assert!(
        diffs.len() >= PAIRS / 2,
        "too few whole pairs: {} of {PAIRS}, {lost} lost",
        diffs.len()
    );
    let (raw_p50, session_p50) = (percentile(&raw, 50), percentile(&wrapped, 50));
    let paired_p50 = percentile(&diffs, 50);
    println!(
        "reach-seam: {{\"payload_bytes\":{PAYLOAD},\"pairs\":{},\"lost\":{lost},\
         \"raw_us\":{{\"p50\":{raw_p50:.1},\"p95\":{:.1}}},\"session_us\":{{\"p50\":{session_p50:.1},\"p95\":{:.1}}},\
         \"paired_diff_us\":{{\"p25\":{:.1},\"p50\":{paired_p50:.1},\"p75\":{:.1}}},\"bar_us\":{BAR_US:.0}}}",
        diffs.len(),
        percentile(&raw, 95),
        percentile(&wrapped, 95),
        percentile(&diffs, 25),
        percentile(&diffs, 75),
    );
    assert!(
        paired_p50 < BAR_US,
        "the session costs {paired_p50:.1} us more than the raw connection per round trip (median of {} paired \
         differences; raw p50 {raw_p50:.1} us), over the latency budget's bar of {BAR_US:.0} us",
        diffs.len()
    );
    conn.close(0u32.into(), b"done");
    echo.abort();
    client.close().await;
    server.close().await;
}
