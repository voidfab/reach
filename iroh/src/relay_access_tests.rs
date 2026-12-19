//! The relay's access answer follows pairing and revoke at once, with no list to render.
use iroh::SecretKey;

use super::*;
use crate::pairing::tests::scratch;
use crate::pairing::{now_secs, Token};

fn answerer(name: &str) -> (Answerer, Store, EndpointId) {
    let store = Store::open(&scratch(name)).unwrap();
    let gateway = SecretKey::generate().public();
    let loopback: IpAddr = [127, 0, 0, 1].into();
    let answerer = Answerer::new(store.clone(), AttestPolicy::off(), gateway, vec![loopback]);
    (answerer, store, gateway)
}

fn pair(store: &Store, label: &str) -> EndpointId {
    let client = SecretKey::generate().public();
    let token: Token = store.mint(label, now_secs()).unwrap();
    store.redeem(&token, client, now_secs()).unwrap();
    client
}

fn post(key: &str) -> String {
    format!("POST /relay-access HTTP/1.1\r\nhost: hub\r\nX-Iroh-Endpoint-Id: {key}\r\ncontent-length: 0\r\n\r\n")
}

/// One request through the real listener; the answer's status and body.
async fn ask(answerer: &Answerer, request: String) -> (u16, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = tokio::spawn(answerer.clone().serve(listener));
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut reply = String::new();
    // A refused oversized head may end in a reset: that reads as no answer at all.
    if stream.read_to_string(&mut reply).await.is_err() {
        reply.clear();
    }
    served.abort();
    let status = reply
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = reply.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

#[tokio::test]
async fn a_newly_paired_key_is_allowed_at_once_and_a_revoked_one_is_not() {
    let (answerer, store, gateway) = answerer("ra-pair");
    let stranger = SecretKey::generate().public();
    assert_eq!(
        ask(&answerer, post(&stranger.to_string())).await,
        (200, "false".into())
    );
    let phone = pair(&store, "phone");
    assert_eq!(
        ask(&answerer, post(&phone.to_string())).await,
        (200, "true".into()),
        "paired a moment ago, allowed with nothing rendered"
    );
    assert_eq!(
        ask(&answerer, post(&gateway.to_string())).await,
        (200, "true".into())
    );
    assert_eq!(
        store.revoke("phone").unwrap(),
        Some(crate::attest::peer_id(phone))
    );
    assert_eq!(
        ask(&answerer, post(&phone.to_string())).await,
        (200, "false".into()),
        "revoked, refused at its next relay connect"
    );
    let c = answerer.counts();
    assert_eq!(c.allowed.load(Ordering::Relaxed), 2);
    assert_eq!(c.denied.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn only_the_named_caller_may_ask_and_only_a_post_naming_a_key_is_answered() {
    let (answerer, store, gateway) = answerer("ra-caller");
    let phone = pair(&store, "phone");
    let elsewhere = Answerer::new(
        store,
        AttestPolicy::off(),
        gateway,
        vec![[10, 0, 0, 9].into()],
    );
    assert_eq!(
        ask(&elsewhere, post(&phone.to_string())).await,
        (403, String::new())
    );
    let get = format!("GET / HTTP/1.1\r\nX-Iroh-Endpoint-Id: {phone}\r\n\r\n");
    assert_eq!(ask(&answerer, get).await.0, 400);
    assert_eq!(ask(&answerer, post("not-a-key")).await.0, 400);
    let huge = format!(
        "POST / HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(MAX_HEAD + 10)
    );
    assert_ne!(ask(&answerer, huge).await.0, 200);
}

#[test]
fn the_key_header_is_read_case_blind() {
    let key = SecretKey::generate().public();
    let head = format!("POST /x HTTP/1.1\r\nx-iroh-endpoint-id:  {key}");
    assert_eq!(asked_key(&head), Some(key));
    assert_eq!(asked_key("POST /x HTTP/1.1\r\nX-Iroh-NodeId: abc"), None);
}

/// Raise this process's soft open-file limit to `want` (or the hard limit): the flood below holds a few hundred sockets.
fn raise_open_files(want: libc::rlim_t) {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one rlimit through a valid pointer.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0
    );
    if limit.rlim_cur < want {
        limit.rlim_cur = want.min(limit.rlim_max);
        // SAFETY: setrlimit reads one rlimit through a valid pointer; a soft limit up to the hard one needs no privilege.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
    }
}

/// Callers that are not named, holding more idle connections than there are slots, never keep the named
/// caller from its answer. One loopback address stands for both, so the caller is told apart by its port here.
#[tokio::test]
async fn idle_connections_from_callers_not_named_never_deny_the_named_caller() {
    raise_open_files(2048);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let named = tokio::net::TcpSocket::new_v4().unwrap();
    named.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let named_port = named.local_addr().unwrap().port();
    let served = tokio::spawn(serve_split(
        listener,
        move |peer: SocketAddr| peer.port() == named_port,
        |mut stream: TcpStream, _peer| async move {
            let head = read_head(&mut stream).await;
            let body = if head.is_some() { "true" } else { "" };
            let _sent = stream
                .write_all(format_response(200, body).as_bytes())
                .await;
            let _shut = stream.shutdown().await;
        },
    ));
    // More idle connections than the answerer has slots, none of which ever sends a byte.
    let mut idle = Vec::new();
    for _ in 0..SLOTS + REFUSED_SLOTS + 16 {
        idle.push(TcpStream::connect(addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut stream = named.connect(addr).await.unwrap();
    let started = std::time::Instant::now();
    stream
        .write_all(post(&SecretKey::generate().public().to_string()).as_bytes())
        .await
        .unwrap();
    let mut reply = String::new();
    let read = tokio::time::timeout(READ_WAIT * 2, stream.read_to_string(&mut reply)).await;
    served.abort();
    drop(idle);
    assert!(
        matches!(read, Ok(Ok(_))) && reply.starts_with("HTTP/1.1 200") && reply.ends_with("true"),
        "the named caller was answered ({:?} after {:?})",
        reply.lines().next(),
        started.elapsed()
    );
}
