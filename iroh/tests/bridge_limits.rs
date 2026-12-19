//! The byte bridges' own limits. One paired key is served a number of streams at once on
//! a rider, over all its connections: a stream over it waits, and a connection that arrives at the number is closed; a stream that never names its service is refused after a wait; and the porter gives each
//! rider its number. Everything is on loopback through iroh's test relay. Every wait here is bounded: a test fails,
//! it never hangs.

use std::any::Any;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::{Connection, ConnectionError, ReadError, RecvStream, SendStream, VarInt};
use iroh::protocol::Router;
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, RelayMap};
use reach_core::close::LIMIT;
use reach_iroh::helper::{pair_attested, Helper, Targets};
use reach_iroh::limits::WS_STREAMS;
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::{
    bind, bind_with_key, service_header, Bridge, EndpointPlan, Proto, Target, REFUSED,
};
use tokio::net::TcpListener;

const SOON: Duration = Duration::from_secs(10);
const STILL: Duration = Duration::from_millis(500);

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("bl{}-{name}", std::process::id()));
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

/// A loopback TCP echo, and how many connections it has taken.
async fn counting_echo() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let taken = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&taken);
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut r, mut w) = tcp.split();
                let _copied = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    (addr, taken)
}

/// Wait, at most [`SOON`], for `count` to reach `want`.
async fn reaches(count: &AtomicUsize, want: usize) -> bool {
    let began = Instant::now();
    while began.elapsed() < SOON {
        if count.load(Ordering::SeqCst) >= want {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// One stream on `conn` that has written `first`.
async fn stream(conn: &Connection, first: &[u8]) -> (SendStream, RecvStream) {
    let (mut send, recv) = conn.open_bi().await.unwrap();
    send.write_all(first).await.unwrap();
    (send, recv)
}

/// One byte back within [`SOON`], or not.
async fn echoed(recv: &mut RecvStream, within: Duration) -> bool {
    let mut byte = [0u8; 1];
    matches!(
        tokio::time::timeout(within, recv.read(&mut byte)).await,
        Ok(Ok(Some(1)))
    )
}

/// A gateway serving `vulpine/quic/1` through `bridge`, and a client connection to it.
async fn served(
    bridge: Bridge,
) -> (
    Box<dyn Any + Send>,
    Router,
    Endpoint,
    Connection,
    EndpointAddr,
) {
    let (relays, url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
    let gateway = bind(plan(&relays)).await.unwrap();
    let router = Router::builder(gateway)
        .accept(Proto::Quic.alpn(), bridge)
        .spawn();
    router.endpoint().online().await;
    let client = bind(plan(&relays)).await.unwrap();
    client.online().await;
    let addr = EndpointAddr::new(router.endpoint().id()).with_relay_url(url);
    let conn = tokio::time::timeout(SOON, client.connect(addr.clone(), Proto::Quic.alpn()))
        .await
        .expect("connected in time")
        .unwrap();
    (Box::new(relay), router, client, conn, addr)
}

/// Whether a connection was closed by the far side with the limit code, within [`SOON`].
async fn closed_at_the_limit(conn: &Connection) -> bool {
    let closed = tokio::time::timeout(SOON, conn.closed()).await;
    matches!(
        &closed,
        Ok(ConnectionError::ApplicationClosed(close)) if close.error_code == VarInt::from_u32(LIMIT)
    )
}

/// One more connection from `client`, in time.
async fn another(client: &Endpoint, addr: &EndpointAddr, proto: Proto) -> Connection {
    tokio::time::timeout(SOON, client.connect(addr.clone(), proto.alpn()))
        .await
        .expect("connected in time")
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_over_the_number_waits_and_is_served_when_one_ends() {
    let (echo, taken) = counting_echo().await;
    let table = BTreeMap::from([("echo".to_string(), echo)]);
    let bridge = Bridge::new(Target::Services(table)).serving(2);
    let (_relay, router, client, conn, _addr) = served(bridge).await;
    let mut first = service_header("echo").unwrap();
    first.push(b'x');

    let (mut one_send, mut one) = stream(&conn, &first).await;
    let (_two_send, mut two) = stream(&conn, &first).await;
    assert!(echoed(&mut one, SOON).await && echoed(&mut two, SOON).await);
    let (_three_send, mut three) = stream(&conn, &first).await;
    // The third is over the number: nothing is connected for it and nothing comes back.
    assert!(
        !echoed(&mut three, STILL).await,
        "a third stream was served"
    );
    assert_eq!(taken.load(Ordering::SeqCst), 2);

    // One ends, and the third is taken.
    one_send.finish().unwrap();
    let _rest = tokio::time::timeout(SOON, one.read_to_end(16)).await;
    assert!(
        echoed(&mut three, SOON).await,
        "the waiting stream was never served"
    );
    assert_eq!(taken.load(Ordering::SeqCst), 3);

    client.close().await;
    let _stopped = router.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_that_never_names_its_service_is_refused_after_the_wait() {
    let (echo, taken) = counting_echo().await;
    let table = BTreeMap::from([("echo".to_string(), echo)]);
    let wait = Duration::from_millis(300);
    let bridge = Bridge::new(Target::Services(table)).waits(wait, wait);
    let (_relay, router, client, conn, _addr) = served(bridge).await;

    // A length byte and never the name.
    let (_send, mut recv) = stream(&conn, &[4]).await;
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(4), recv.read(&mut byte)).await;
    assert!(
        matches!(&read, Ok(Err(ReadError::Reset(code))) if *code == VarInt::from_u32(REFUSED)),
        "a stream with no service name ended as {read:?}"
    );
    assert_eq!(taken.load(Ordering::SeqCst), 0);
    // The connection carries on: a stream that names its service is served.
    let mut first = service_header("echo").unwrap();
    first.push(b'x');
    let (_send, mut named) = stream(&conn, &first).await;
    assert!(echoed(&mut named, SOON).await);

    client.close().await;
    let _stopped = router.shutdown().await;
}

/// A loopback listener that accepts nothing and whose queue is full, so one more connect to it gets no answer. The
/// sockets that filled the queue are returned too: the queue stays full for as long as they live.
async fn silent_target() -> (socket2::Socket, Vec<tokio::net::TcpStream>, SocketAddr) {
    use socket2::{Domain, Socket, Type};
    let listener = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    listener
        .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
        .unwrap();
    listener.listen(1).unwrap();
    let addr = listener.local_addr().unwrap().as_socket().unwrap();
    let mut filling = Vec::new();
    // The system takes a few connections over the number asked for; fill until one hangs.
    for _ in 0..64 {
        let connect = tokio::net::TcpStream::connect(addr);
        match tokio::time::timeout(Duration::from_millis(300), connect).await {
            Ok(Ok(tcp)) => filling.push(tcp),
            Ok(Err(err)) => panic!("the silent target refused a connect: {err}"),
            Err(_) => return (listener, filling, addr),
        }
    }
    panic!("the silent target answered 64 connects");
}

/// Limit D: a target that never answers the connect refuses the stream after the wait, and the
/// connection carries on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_target_that_never_answers_refuses_the_stream_after_the_wait() {
    let (_listener, _filling, silent) = silent_target().await;
    let (echo, _taken) = counting_echo().await;
    let table = BTreeMap::from([("silent".to_string(), silent), ("echo".to_string(), echo)]);
    let wait = Duration::from_millis(400);
    let bridge = Bridge::new(Target::Services(table)).waits(SOON, wait);
    let (_relay, router, client, conn, _addr) = served(bridge).await;

    let mut first = service_header("silent").unwrap();
    first.push(b'x');
    let began = Instant::now();
    let (_send, mut recv) = stream(&conn, &first).await;
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(4), recv.read(&mut byte)).await;
    assert!(
        matches!(&read, Ok(Err(ReadError::Reset(code))) if *code == VarInt::from_u32(REFUSED)),
        "a stream to a target that never answers ended as {read:?}"
    );
    assert!(
        began.elapsed() >= wait,
        "refused after {:?}, before the wait of {wait:?}: the target answered",
        began.elapsed()
    );
    // The connection carries on: a stream to a target that answers is served.
    let mut first = service_header("echo").unwrap();
    first.push(b'x');
    let (_send, mut named) = stream(&conn, &first).await;
    assert!(echoed(&mut named, SOON).await);

    client.close().await;
    let _stopped = router.shutdown().await;
}

/// The porter gives each rider its number: a paired client's ninth WebSocket stream on one connection waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_porter_serves_a_riders_own_number() {
    let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
    let _relay: Box<dyn Any + Send> = Box::new(relay);
    let (ws, taken) = counting_echo().await;
    let store = Store::open(&scratch("porter")).unwrap();
    let targets = Targets {
        ws: Some(ws),
        ..Targets::default()
    };
    let key = store.secret_key().unwrap();
    let helper = Helper::spawn(store.clone(), key, plan(&relays), targets)
        .await
        .unwrap();
    helper.endpoint().online().await;

    let mine = Store::open(&scratch("porter-client")).unwrap();
    let client = bind_with_key(plan(&relays), mine.secret_key().unwrap())
        .await
        .unwrap();
    client.online().await;
    let invitation = Invitation {
        token: store
            .mint_as(
                "laptop",
                Role::Client,
                Grants::for_role(Role::Client),
                now_secs(),
            )
            .unwrap(),
        gateway: helper.dial_addr(),
    };
    pair_attested(&client, &mine, &invitation, None)
        .await
        .unwrap();
    let gateway = mine.gateway().unwrap().unwrap().1;
    let conn = tokio::time::timeout(SOON, client.connect(gateway, Proto::Ws.alpn()))
        .await
        .expect("connected in time")
        .unwrap();

    let mut held = Vec::new();
    for _ in 0..WS_STREAMS {
        let (send, mut recv) = stream(&conn, b"x").await;
        assert!(echoed(&mut recv, SOON).await);
        held.push((send, recv));
    }
    let (_send, mut over) = stream(&conn, b"x").await;
    assert!(
        !echoed(&mut over, STILL).await,
        "a stream over the number was served"
    );
    assert_eq!(taken.load(Ordering::SeqCst), WS_STREAMS);
    // The key is at its number, so one more connection from it is closed with the limit code.
    let gateway = mine.gateway().unwrap().unwrap().1;
    let second = another(&client, &gateway, Proto::Ws).await;
    assert!(
        closed_at_the_limit(&second).await,
        "a connection over the key's number stayed open"
    );
    assert_eq!(taken.load(Ordering::SeqCst), WS_STREAMS);
    let (mut send, mut recv) = held.remove(0);
    send.finish().unwrap();
    let _rest = tokio::time::timeout(SOON, recv.read_to_end(16)).await;
    assert!(reaches(&taken, WS_STREAMS + 1).await);
    assert!(echoed(&mut over, SOON).await);

    client.close().await;
    helper.shutdown().await;
}

/// The number is one paired key's, over all its connections. At the number, its next connection is
/// closed with the limit code; another key is served; and when one of its streams ends it is let in again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_from_a_key_at_its_number_is_closed_with_the_limit_code() {
    let (echo, taken) = counting_echo().await;
    let table = BTreeMap::from([("echo".to_string(), echo)]);
    let bridge = Bridge::new(Target::Services(table)).serving(2);
    let (relay, router, client, conn, addr) = served(bridge).await;
    let mut first = service_header("echo").unwrap();
    first.push(b'x');

    let (mut one_send, mut one) = stream(&conn, &first).await;
    let (_two_send, mut two) = stream(&conn, &first).await;
    assert!(echoed(&mut one, SOON).await && echoed(&mut two, SOON).await);

    let second = another(&client, &addr, Proto::Quic).await;
    assert!(
        closed_at_the_limit(&second).await,
        "a connection over the key's number stayed open"
    );
    assert_eq!(taken.load(Ordering::SeqCst), 2);
    // The first connection and its streams go on.
    assert!(conn.close_reason().is_none());

    // Another key has its own number.
    let other = bind(plan(&RelayMap::from_iter(addr.relay_urls().cloned())))
        .await
        .unwrap();
    other.online().await;
    let theirs = another(&other, &addr, Proto::Quic).await;
    let (_their_send, mut their) = stream(&theirs, &first).await;
    assert!(echoed(&mut their, SOON).await, "another key was not served");
    assert_eq!(taken.load(Ordering::SeqCst), 3);

    // One of the key's streams ends, and its next connection is served.
    one_send.finish().unwrap();
    let _rest = tokio::time::timeout(SOON, one.read_to_end(16)).await;
    let began = Instant::now();
    let mut served_again = false;
    while !served_again && began.elapsed() < SOON {
        let again = another(&client, &addr, Proto::Quic).await;
        let (_send, mut recv) = stream(&again, &first).await;
        served_again = echoed(&mut recv, STILL).await;
        if !served_again {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    assert!(
        served_again,
        "the key was never let in again after a stream ended"
    );

    other.close().await;
    client.close().await;
    let _stopped = router.shutdown().await;
    drop(relay);
}

/// A key's second connection shares the key's number. A stream over it waits, on whichever connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keys_streams_are_counted_over_all_its_connections() {
    let (echo, taken) = counting_echo().await;
    let table = BTreeMap::from([("echo".to_string(), echo)]);
    let bridge = Bridge::new(Target::Services(table)).serving(2);
    let (_relay, router, client, conn, addr) = served(bridge).await;
    let mut first = service_header("echo").unwrap();
    first.push(b'x');

    let (mut one_send, mut one) = stream(&conn, &first).await;
    assert!(echoed(&mut one, SOON).await);
    let second = another(&client, &addr, Proto::Quic).await;
    let (_two_send, mut two) = stream(&second, &first).await;
    assert!(echoed(&mut two, SOON).await);
    let (_three_send, mut three) = stream(&second, &first).await;
    assert!(
        !echoed(&mut three, STILL).await,
        "a third stream of one key was served"
    );
    assert_eq!(taken.load(Ordering::SeqCst), 2);

    one_send.finish().unwrap();
    let _rest = tokio::time::timeout(SOON, one.read_to_end(16)).await;
    assert!(
        echoed(&mut three, SOON).await,
        "the waiting stream was never served"
    );
    assert_eq!(taken.load(Ordering::SeqCst), 3);

    client.close().await;
    let _stopped = router.shutdown().await;
}
