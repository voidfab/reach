//! The helper says which paired row a
//! loopback connection came through. A stand-in for the gateway's ws port notes the two addresses of every
//! connection it accepts and asks the helper, over its control socket, whose each is.
//!
//! Through iroh's local test relay on loopback; nothing leaves the machine. State roots live under the crate's
//! short relative `.t` folder.

use std::any::Any;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, RelayMap};
use reach_helper::helper::{pair, poke_came, Helper, HelperOptions, Targets};
use reach_helper::pairing::{now_secs, Invitation, Store};
use reach_helper::{bind_with_key, EndpointPlan, IrohRoute, Proto};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const WAIT: Duration = Duration::from_secs(20);

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("cm{}-{n}-{name}", std::process::id()));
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

/// `vulpine-reach --state DIR came FROM TO`, the built binary: what the gateway runs.
fn came_cli(state: &Path, from: &str, to: &str) -> Output {
    let config = state.join("reach.toml");
    std::fs::write(
        &config,
        "[reach]\nenabled = true\nhelper_relay_url = \"https://relay.example\"\nkey_custody = \"file\"\n",
    )
    .unwrap();
    Command::new(env!("CARGO_BIN_EXE_vulpine-reach"))
        .arg("--state")
        .arg(state)
        .env("HOME", state)
        .args(["came", from, to])
        .env("VULPINE_CONFIG", &config)
        .output()
        .unwrap()
}

/// One connection the stand-in gateway accepted: the far end's address, its own, and the socket (kept open).
struct Accepted {
    from: SocketAddr,
    to: SocketAddr,
    tcp: TcpStream,
}

/// The stand-in for the gateway's ws port: it hands over every connection it accepts, unanswered.
async fn gateway() -> (SocketAddr, mpsc::UnboundedReceiver<Accepted>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((tcp, from)) = listener.accept().await {
            let to = tcp.local_addr().unwrap();
            if tx.send(Accepted { from, to, tcp }).is_err() {
                break;
            }
        }
    });
    (addr, rx)
}

struct Rig {
    _relay: Box<dyn Any + Send>,
    relays: RelayMap,
    helper: Helper,
    store: Store,
    state: PathBuf,
    accepted: mpsc::UnboundedReceiver<Accepted>,
    gateway: SocketAddr,
}

impl Rig {
    async fn new(name: &str, voice: bool) -> Rig {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let (gateway, accepted) = gateway().await;
        let state = scratch(name);
        let store = Store::open(&state).unwrap();
        let key = store.secret_key().unwrap();
        let options = HelperOptions {
            targets: Targets {
                ws: Some(gateway),
                ..Targets::default()
            },
            voice,
            ..HelperOptions::default()
        };
        let helper = Helper::spawn_opts(store.clone(), key, plan(&relays), options)
            .await
            .unwrap();
        helper.endpoint().online().await;
        Rig {
            _relay: Box::new(relay),
            relays,
            helper,
            store,
            state,
            accepted,
            gateway,
        }
    }

    /// A client machine paired under `label`.
    async fn paired(&self, label: &str) -> Endpoint {
        let own = Store::open(&scratch(label)).unwrap();
        let endpoint = bind_with_key(plan(&self.relays), own.secret_key().unwrap())
            .await
            .unwrap();
        endpoint.online().await;
        let invitation = Invitation {
            token: self.store.mint(label, now_secs()).unwrap(),
            gateway: self.helper.dial_addr(),
        };
        assert_eq!(pair(&endpoint, &own, &invitation).await.unwrap(), label);
        endpoint
    }

    async fn next(&mut self) -> Accepted {
        tokio::time::timeout(WAIT, self.accepted.recv())
            .await
            .expect("the helper opens a socket to the gateway")
            .expect("open")
    }

    async fn whose(&self, accepted: &Accepted) -> Option<String> {
        poke_came(&self.store, accepted.from, accepted.to)
            .await
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_helper_names_the_row_of_each_connection_it_forwards_and_of_no_other() {
    let mut rig = Rig::new("ws", false).await;
    // No control socket yet: nothing answers, and that is not an error.
    let nobody: SocketAddr = (Ipv4Addr::LOCALHOST, 9).into();
    assert_eq!(
        poke_came(&rig.store, nobody, rig.gateway).await.unwrap(),
        None
    );
    let control = rig.helper.serve_control().unwrap();

    let kitchen = rig.paired("the kitchen").await;
    let laptop = rig.paired("laptop").await;
    let route = |endpoint: &Endpoint| IrohRoute::new(endpoint.clone(), rig.helper.dial_addr());
    let (kitchen_route, laptop_route) = (route(&kitchen), route(&laptop));

    // Each client's bytes arrive on a socket the helper opened, and the helper says whose it is. The client's
    // bytes are untouched: what it wrote is what the gateway reads.
    let mut first = kitchen_route.open(Proto::Ws).await.unwrap();
    first.send.write_all(b"from the kitchen").await.unwrap();
    let mut one = rig.next().await;
    let mut read = [0u8; 16];
    one.tcp.read_exact(&mut read).await.unwrap();
    assert_eq!(&read, b"from the kitchen");
    assert_eq!(rig.whose(&one).await.as_deref(), Some("the kitchen"));

    let mut second = laptop_route.open(Proto::Ws).await.unwrap();
    second.send.write_all(b"from the laptop!").await.unwrap();
    let two = rig.next().await;
    assert_eq!(rig.whose(&two).await.as_deref(), Some("laptop"));
    assert_eq!(rig.whose(&one).await.as_deref(), Some("the kitchen"));

    // A local process that dials the gateway itself is nobody's: the helper did not open that socket.
    let direct = TcpStream::connect(rig.gateway).await.unwrap();
    let three = rig.next().await;
    assert_eq!(three.from, direct.local_addr().unwrap());
    assert_eq!(rig.whose(&three).await, None);
    // Nor is a helper socket's port toward another port, or the two addresses swapped.
    let elsewhere = SocketAddr::new(one.to.ip(), one.to.port().wrapping_add(1));
    assert_eq!(
        poke_came(&rig.store, one.from, elsewhere).await.unwrap(),
        None
    );
    assert_eq!(poke_came(&rig.store, one.to, one.from).await.unwrap(), None);

    // The binary asks the same question: the label alone on one line, or `none` and exit 1, or exit 2 for an
    // ask that is not two addresses. It prints no address and no key.
    let (from, to) = (one.from.to_string(), one.to.to_string());
    let named = tokio::task::block_in_place(|| came_cli(&rig.state, &from, &to));
    assert!(named.status.success(), "{named:?}");
    assert_eq!(String::from_utf8_lossy(&named.stdout), "the kitchen\n");
    assert!(named.stderr.is_empty(), "{named:?}");
    let direct_from = three.from.to_string();
    let nobody = tokio::task::block_in_place(|| came_cli(&rig.state, &direct_from, &to));
    assert_eq!(nobody.status.code(), Some(1), "{nobody:?}");
    assert!(nobody.stdout.is_empty(), "{nobody:?}");
    assert_eq!(
        String::from_utf8_lossy(&nobody.stderr),
        "vulpine-reach: came: none\n"
    );
    let bad = tokio::task::block_in_place(|| came_cli(&rig.state, "the kitchen", &to));
    assert_eq!(bad.status.code(), Some(2), "{bad:?}");
    assert_eq!(
        String::from_utf8_lossy(&bad.stderr),
        "vulpine-reach: came: bad_ask\n"
    );

    // A revoked row has no label, at once; the other row keeps its own.
    rig.helper.gate().revoke("the kitchen").unwrap();
    assert_eq!(rig.whose(&one).await, None);
    assert_eq!(rig.whose(&two).await.as_deref(), Some("laptop"));

    // A closed connection's socket is forgotten.
    second.conn.close(0u32.into(), b"done");
    let gone = async {
        while rig.whose(&two).await.is_some() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(WAIT, gone)
        .await
        .expect("the note goes with the socket");

    control.abort();
    kitchen.close().await;
    laptop.close().await;
    rig.helper.shutdown().await;
}

/// What the gateway's ask costs against the real helper (the gateway's own measurement used a stand-in): one connection
/// to the control socket per ask, as the gateway's accept loop makes, for a socket the helper names and for one it
/// does not. Prints one `reach-timing:` line; the bound is loose on purpose, since build hosts run loaded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timing_the_ask_against_the_running_helper() {
    const ASKS: usize = 1000;
    let mut rig = Rig::new("cost", false).await;
    let control = rig.helper.serve_control().unwrap();
    let kitchen = rig.paired("the kitchen").await;
    let route = IrohRoute::new(kitchen.clone(), rig.helper.dial_addr());
    let mut pipe = route.open(Proto::Ws).await.unwrap();
    pipe.send.write_all(b"x").await.unwrap();
    let named = rig.next().await;
    let direct = TcpStream::connect(rig.gateway).await.unwrap();
    let unnamed = rig.next().await;
    assert_eq!(unnamed.from, direct.local_addr().unwrap());

    let mut rows = Vec::new();
    for (case, accepted, want) in [
        ("named", &named, Some("the kitchen")),
        ("none", &unnamed, None),
    ] {
        let mut took = Vec::with_capacity(ASKS);
        for _ in 0..ASKS {
            let started = std::time::Instant::now();
            let label = poke_came(&rig.store, accepted.from, accepted.to)
                .await
                .unwrap();
            took.push(started.elapsed());
            assert_eq!(label.as_deref(), want);
        }
        took.sort();
        let us = |d: Duration| d.as_secs_f64() * 1e6;
        let (p50, p95, max) = (
            us(took[ASKS / 2]),
            us(took[ASKS * 95 / 100]),
            us(took[ASKS - 1]),
        );
        assert!(p50 < 20_000.0, "{case}: p50 {p50:.0} us");
        rows.push(format!(
            "{{\"case\":\"{case}\",\"n\":{ASKS},\"p50_us\":{p50:.1},\"p95_us\":{p95:.1},\"max_us\":{max:.1}}}"
        ));
    }
    println!(
        "reach-timing: {{\"test\":\"came_ask\",\"rows\":[{}]}}",
        rows.join(",")
    );

    control.abort();
    kitchen.close().await;
    rig.helper.shutdown().await;
}

#[cfg(feature = "voice")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_voice_bridges_own_session_to_the_gateway_is_named_too() {
    use reach_helper::voice::{Hello, VoiceSession};

    let mut rig = Rig::new("voice", true).await;
    let control = rig.helper.serve_control().unwrap();
    let phone = rig.paired("my phone").await;
    let addr = rig.helper.dial_addr();
    // The dial ends only once the stand-in answers the bridge's upgrade, so it runs beside the question.
    let dialing = tokio::spawn({
        let phone = phone.clone();
        async move { VoiceSession::dial(&phone, addr, &Hello::default()).await }
    });
    let accepted = rig.next().await;
    // Asked before the upgrade is answered: the note is there before the gateway reads a byte.
    assert_eq!(rig.whose(&accepted).await.as_deref(), Some("my phone"));
    let ws = tokio_tungstenite::accept_async(accepted.tcp).await.unwrap();
    let session = tokio::time::timeout(WAIT, dialing)
        .await
        .expect("the hello is answered")
        .unwrap()
        .expect("accepted");
    assert_eq!(
        poke_came(&rig.store, accepted.from, accepted.to)
            .await
            .unwrap()
            .as_deref(),
        Some("my phone")
    );
    session.close();
    drop(ws);
    control.abort();
    phone.close().await;
    rig.helper.shutdown().await;
}
