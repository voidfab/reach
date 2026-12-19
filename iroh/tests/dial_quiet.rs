//! A dial that has not connected in five seconds ends.
//!
//! Before the rule, a fresh endpoint dialing its record's whole list had no wait of its own: with nothing answering
//! it resent for as long as its caller allowed (20 s on the phone), 12 datagrams to every address it named. Here the
//! record names one loopback address that takes
//! datagrams and answers none, and no relay.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, RelayMap, SecretKey};
use reach_core::session::Route;
use reach_iroh::client::{self, stand_in, Gateway, Key, PairedRoute};
use reach_iroh::pairing::{Invitation, Token};
use reach_iroh::{EndpointPlan, Proto};
use tokio::net::UdpSocket;

/// A loopback address that counts what arrives and answers nothing.
async fn sink() -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while socket.recv_from(&mut buf).await.is_ok() {
            count.fetch_add(1, Ordering::Relaxed);
        }
    });
    (addr, seen)
}

/// A client's record of a gateway that is not there: a key nobody holds, at `addr`, with no relay.
fn record(addr: SocketAddr) -> Gateway {
    let gateway = EndpointAddr::new(SecretKey::generate().public()).with_ip_addr(addr);
    let text = Invitation {
        token: Token::generate(),
        gateway,
    }
    .to_string();
    text.parse::<client::Invitation>().unwrap().gateway()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dial_that_hears_nothing_ends_in_five_seconds() {
    let (addr, seen) = sink().await;
    let key = Key::generate();
    let plan = stand_in::plan_of(EndpointPlan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: false,
        alpns: Vec::new(),
    });
    let route = PairedRoute::new(plan, key.clone(), record(addr), None, Arc::new(|_| {}));
    let began = Instant::now();
    let dialed =
        tokio::time::timeout(Duration::from_secs(12), route.connect(Proto::Ws.alpn())).await;
    let took = began.elapsed();
    let packets = seen.load(Ordering::Relaxed);
    client::retire(&key);
    println!(
        "reach-quiet: {{\"took_ms\":{},\"packets\":{packets}}}",
        took.as_millis()
    );
    let Ok(dialed) = dialed else {
        panic!("the dial was still going after 12 s ({packets} packets sent)");
    };
    let err = dialed.err().expect("nothing is there to answer");
    assert_eq!(err.detail, client::SILENT);
    assert!(
        took >= Duration::from_millis(4_500) && took <= Duration::from_secs(7),
        "the dial ended after {took:?}, not at {:?}",
        client::SILENT_DIAL_WAIT
    );
    assert!(
        !route.again(),
        "the whole list was dialed: nothing else to try"
    );
}
