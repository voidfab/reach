//! A phone that iOS kills mid-session sends no goodbye. Its redial over `vulpine/voice/1` already ends
//! the older session (the owner seat), but a phone that never redials there (it fell back to `vulpine/ws/1` or
//! the ssh route, or it stays dead) left the helper's gateway socket open until QUIC's 30 s idle timeout, and the
//! gateway's owner Attached with it. The bridge now ends a session whose connection has carried nothing for
//! [`reach_iroh::voice::liveness::SILENT_AFTER`], so the gateway's teardown runs then.
//!
//! The killed phone is a real child process (this test binary re-run on [`CHILD`]) holding one kept voice session,
//! killed with SIGKILL. Everything is on loopback with no relay; state lives under the crate's short `.t` folder, and
//! the child reads its one line of parameters from a file named by its parent's pid (no environment read).
#![cfg(feature = "voice")]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};

use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, EndpointId, RelayMap, SecretKey, TransportAddr};
use reach_iroh::helper::{pair, Helper, HelperOptions, Targets};
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::voice::{Hello, VoiceSession};
use reach_iroh::{bind_with_key, EndpointPlan};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const CHILD: &str = "a_kept_session_until_killed";
/// The gateway's socket must close well before QUIC's 30 s idle timeout would have closed it.
const CLOSED_WITHIN: Duration = Duration::from_secs(20);
/// How long the parent waits at most (the old bridge closes at about 30 s).
const GIVE_UP: Duration = Duration::from_secs(45);

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("vg{}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Where a parent leaves its child's parameters: `.t/vg-child-<parent pid>`.
fn child_file(parent: u32) -> PathBuf {
    PathBuf::from(".t").join(format!("vg-child-{parent}"))
}

fn plan() -> EndpointPlan {
    EndpointPlan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: false,
        alpns: Vec::new(),
    }
}

#[derive(Debug)]
enum Seen {
    Opened,
    Closed(Instant),
}

/// A quiet gateway that reports each loopback WebSocket session it opens and when that session ends.
async fn watched_gateway() -> (SocketAddr, mpsc::UnboundedReceiver<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await {
                    use futures_util::StreamExt;
                    let _sent = tx.send(Seen::Opened);
                    while let Some(Ok(_)) = ws.next().await {}
                    let _sent = tx.send(Seen::Closed(Instant::now()));
                }
            });
        }
    });
    (addr, rx)
}

/// A UDP port free at this moment. A pick only: a neighbor can take it before the helper binds it, so
/// [`helper_on_a_free_port`] checks which port the helper holds (the free-port pattern).
fn free_udp_port() -> u16 {
    let v4 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    v4.local_addr().unwrap().port()
}

/// Whether every socket the helper bound is on `port`: a pin that was taken falls back to a random port.
fn holds_port(helper: &Helper, port: u16) -> bool {
    let sockets = helper.endpoint().bound_sockets();
    !sockets.is_empty() && sockets.iter().all(|addr| addr.port() == port)
}

/// A watched helper that holds the port it was pinned to, and that port. A pick taken before the helper bound it is
/// another pick, not a failed test.
async fn helper_on_a_free_port(store: &Store, gateway: SocketAddr) -> (Helper, u16) {
    for _ in 0..16 {
        let port = free_udp_port();
        let options = HelperOptions {
            targets: Targets {
                ws: Some(gateway),
                ..Targets::default()
            },
            voice: true,
            port: Some(port),
            ..HelperOptions::default()
        };
        let helper =
            Helper::spawn_opts(store.clone(), store.secret_key().unwrap(), plan(), options)
                .await
                .unwrap();
        if holds_port(&helper, port) {
            return (helper, port);
        }
        helper.shutdown().await;
    }
    panic!("no UDP port held by the helper in 16 picks");
}

/// The helper's id on its pinned IPv4 port on loopback, nothing else (the record a phone keeps).
fn loopback(id: EndpointId, port: u16) -> EndpointAddr {
    let at = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    EndpointAddr::from_parts(id, [TransportAddr::Ip(at)])
}

/// The child: dial one voice session with the paired key its parent left, say so, then hold it until killed. A plain
/// `--ignored` sweep finds no parameter file and passes it by.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "subprocess fixture; a_killed_phones_session_frees_the_gateway_before_the_idle_timeout runs it"]
async fn a_kept_session_until_killed() {
    let Ok(line) = std::fs::read_to_string(child_file(std::os::unix::process::parent_id())) else {
        return;
    };
    let mut words = line.split_whitespace();
    let (Some(key), Some(id), Some(port)) = (words.next(), words.next(), words.next()) else {
        panic!("the parent's parameter line has three words");
    };
    let key: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&key[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let record = loopback(EndpointId::from_str(id).unwrap(), port.parse().unwrap());
    let endpoint = bind_with_key(plan(), SecretKey::from_bytes(&key))
        .await
        .unwrap();
    let session = VoiceSession::dial(&endpoint, record, &Hello::default())
        .await
        .expect("the kept session opens");
    println!("REACH-GONE connected");
    std::io::Write::flush(&mut std::io::stdout()).unwrap();
    tokio::time::sleep(Duration::from_secs(600)).await;
    drop(session);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_killed_phones_session_frees_the_gateway_before_the_idle_timeout() {
    use std::io::BufRead;
    let store = Store::open(&scratch("helper")).unwrap();
    let (gateway, mut seen) = watched_gateway().await;
    let (helper, port) = helper_on_a_free_port(&store, gateway).await;
    let record = loopback(helper.endpoint().id(), port);
    let phone_store = Store::open(&scratch("phone")).unwrap();
    let phone = phone_store.secret_key().unwrap();
    let endpoint = bind_with_key(plan(), phone.clone()).await.unwrap();
    let invitation = Invitation {
        token: store
            .mint_as(
                "phone",
                Role::Client,
                Grants::for_role(Role::Client),
                now_secs(),
            )
            .unwrap(),
        gateway: record.clone(),
    };
    pair(&endpoint, &phone_store, &invitation).await.unwrap();
    endpoint.close().await;

    let hex: String = phone
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let file = child_file(std::process::id());
    std::fs::write(&file, format!("{hex} {} {port}\n", helper.endpoint().id())).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            CHILD,
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the phone to kill");
    let stdout = child.stdout.take().unwrap();
    let connected = tokio::task::spawn_blocking(move || {
        std::io::BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            .any(|line| line.contains("REACH-GONE connected"))
    })
    .await
    .unwrap();
    let _gone = std::fs::remove_file(&file);
    assert!(connected, "the phone never opened its kept session");
    let opened = tokio::time::timeout(Duration::from_secs(5), seen.recv()).await;
    assert!(
        matches!(opened, Ok(Some(Seen::Opened))),
        "the bridge opened the gateway session"
    );

    child.kill().expect("kill the phone with no goodbye");
    let _reaped = child.wait();
    let killed = Instant::now();
    let closed = tokio::time::timeout(GIVE_UP, seen.recv()).await;
    let after = match closed {
        Ok(Some(Seen::Closed(at))) => at.duration_since(killed),
        _ => GIVE_UP,
    };
    eprintln!("REACH-GONE gateway_closed_ms={}", after.as_millis());
    assert!(
        after < CLOSED_WITHIN,
        "a killed phone's gateway session stayed open {after:?} (bound {CLOSED_WITHIN:?})"
    );
    assert_eq!(helper.voice_counts().map(|c| c.silent), Some(1));
    helper.shutdown().await;
}
