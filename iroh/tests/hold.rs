//! The holder. A relay keeps one live connection for a key, so two
//! endpoints with one key deafen each other; one holder owns the key's endpoint and serves every leg.
//!
//! Everything is on loopback through iroh's test relay, with no IP transport on the porter or the holder, so
//! every packet crosses the relay: that is where the fault is. Every wait is bounded: a test fails, it never hangs.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, RelayMap, SecretKey};
use reach_iroh::attest::{statement, Attester};
use reach_iroh::client::{self, stand_in, Key};
use reach_iroh::helper::{Helper, HelperOptions, Targets};
use reach_iroh::hold::{self, Ended, HoldError, Report};
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::{bind_with_key, EndpointPlan, IrohRoute, Proto};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, UnixStream};
use tokio::task::JoinHandle;

mod support;
use support::SoftAttester;

const SOON: Duration = Duration::from_secs(15);
/// The idle time the tests give a holder.
const IDLE: Duration = Duration::from_millis(400);
const LONG: Duration = Duration::from_secs(600);

fn scratch(name: &str) -> PathBuf {
    stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("hd{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn plan(relays: &RelayMap, relay_only: bool) -> EndpointPlan {
    EndpointPlan {
        relays: relays.clone(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only,
        alpns: Vec::new(),
    }
}

/// A loopback TCP echo: how many connections it took, and how many have ended.
struct Echo {
    addr: SocketAddr,
    ended: Arc<AtomicUsize>,
}

async fn echo() -> Echo {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ended = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&ended);
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let count = Arc::clone(&count);
            tokio::spawn(async move {
                let (mut r, mut w) = tcp.split();
                let _copied = tokio::io::copy(&mut r, &mut w).await;
                count.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    Echo { addr, ended }
}

/// A loopback service that says one byte and then nothing, and never closes: it does not end when its client
/// stops sending, so nothing but the far side closing ends its stream.
async fn silent() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _said = tcp.write_all(b"!").await;
                let mut sink = [0u8; 64];
                while matches!(tcp.read(&mut sink).await, Ok(n) if n > 0) {}
                std::future::pending::<()>().await;
            });
        }
    });
    addr
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < SOON, "waited for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A porter behind the relay serving `ws` and the `quic` service `echo` to an echo, and the `quic` service
/// `silent` to [`silent`], and a key paired with it.
struct Rig {
    _relay: Box<dyn std::any::Any + Send>,
    relays: RelayMap,
    helper: Helper,
    /// The porter's paired list.
    store: Store,
    echo: Echo,
    key: Key,
    /// The client's reach folder.
    dir: PathBuf,
}

/// A new key paired with `helper` under `label`.
async fn pair(helper: &Helper, store: &Store, relays: &RelayMap, label: &str) -> Key {
    let key = Key::generate();
    let invitation: client::Invitation = Invitation {
        token: store.mint(label, now_secs()).unwrap(),
        gateway: helper.dial_addr(),
    }
    .to_string()
    .parse()
    .unwrap();
    let paired = tokio::time::timeout(
        SOON,
        client::pair(
            stand_in::plan_of(plan(relays, false)),
            key.clone(),
            &invitation,
        ),
    )
    .await
    .expect("paired in time")
    .expect("pair");
    assert_eq!(paired, label);
    key
}

impl Rig {
    async fn new(name: &str) -> Rig {
        Self::with(name, false).await
    }

    /// A porter that also answers who may carry a device (`[reach] hop`).
    async fn hopping(name: &str) -> Rig {
        Self::with(name, true).await
    }

    async fn with(name: &str, hop: bool) -> Rig {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let echo = echo().await;
        let store = Store::open(&scratch(&format!("{name}-porter"))).unwrap();
        let options = HelperOptions {
            targets: Targets {
                ws: Some(echo.addr),
                services: BTreeMap::from([
                    ("echo".to_string(), echo.addr),
                    ("silent".to_string(), silent().await),
                ]),
                ..Targets::default()
            },
            hop,
            // The gateway pins the key its fixture attests with.
            policy: SoftAttester::pinned().policy(),
            ..HelperOptions::default()
        };
        let helper = Helper::spawn_opts(
            store.clone(),
            store.secret_key().unwrap(),
            plan(&relays, true),
            options,
        )
        .await
        .unwrap();
        helper.endpoint().online().await;
        let key = pair(&helper, &store, &relays, "mac").await;
        Rig {
            _relay: Box::new(relay),
            relays,
            helper,
            store,
            echo,
            key,
            dir: scratch(&format!("{name}-client")),
        }
    }

    /// Pair `key` as a forwarder that may carry `carries`: an attested row, as a `hop` grant must be.
    fn forwarder(&self, label: &str, key: iroh::EndpointId, carries: &str) {
        let grant = format!("hop:{carries}");
        let grants = Grants::from_words(Role::Client, &[grant.as_str()]).unwrap();
        let token = self
            .store
            .mint_as(label, Role::Client, grants, now_secs())
            .unwrap();
        let said = statement(key, self.helper.endpoint().id(), &token);
        let attester = SoftAttester::pinned();
        let signed = attester.attest(&said).unwrap();
        let policy = attester.policy();
        self.store
            .redeem_with(&token, key, &said, Some(&signed), &policy, now_secs())
            .unwrap();
    }

    /// One more endpoint with the paired key, behind the relay.
    async fn endpoint(&self) -> Endpoint {
        self.endpoint_of(&self.key).await
    }

    /// An endpoint with `key`, behind the relay.
    async fn endpoint_of(&self, key: &Key) -> Endpoint {
        let key = SecretKey::from_bytes(&key.to_bytes());
        let endpoint = bind_with_key(plan(&self.relays, true), key).await.unwrap();
        tokio::time::timeout(SOON, endpoint.online())
            .await
            .expect("online in time");
        endpoint
    }

    /// A holder for the client's folder over `gateway`, answering on its socket.
    async fn holder(
        &self,
        gateway: impl Fn() -> Option<EndpointAddr> + Send + Sync + 'static,
        idle: Duration,
    ) -> JoinHandle<std::io::Result<Ended>> {
        let held = hold::claim(&self.dir)
            .unwrap()
            .expect("the folder has no holder yet");
        let endpoint = self.endpoint().await;
        let dir = self.dir.clone();
        let serving =
            tokio::spawn(async move { hold::serve(&dir, held, endpoint, gateway, idle).await });
        let socket = self.dir.join(hold::SOCKET);
        let began = Instant::now();
        while UnixStream::connect(&socket).await.is_err() {
            assert!(began.elapsed() < SOON, "the holder's socket never answered");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        serving
    }

    fn gateway(&self) -> impl Fn() -> Option<EndpointAddr> + Send + Sync + 'static {
        let addr = self.helper.dial_addr();
        move || Some(addr.clone())
    }
}

/// One client's stream through the holder: its bytes, what `open` returned, and the path lines it was told.
struct Leg {
    io: DuplexStream,
    carried: JoinHandle<Result<(), HoldError>>,
    lines: Arc<Mutex<Vec<String>>>,
}

fn leg(dir: &Path, target: &str) -> Leg {
    let (io, theirs) = tokio::io::duplex(64 * 1024);
    let (mut read, mut write) = tokio::io::split(theirs);
    let lines = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&lines);
    let report: Report = Arc::new(move |line| seen.lock().unwrap().push(line.to_string()));
    let (dir, target) = (dir.to_path_buf(), target.to_string());
    let carried =
        tokio::spawn(async move { hold::open(&dir, &target, &mut read, &mut write, report).await });
    Leg { io, carried, lines }
}

/// `bytes` come back on `io` within `within`.
async fn echoes(io: &mut DuplexStream, bytes: &[u8], within: Duration) -> bool {
    let round = async {
        io.write_all(bytes).await.ok()?;
        let mut back = vec![0u8; bytes.len()];
        io.read_exact(&mut back).await.ok()?;
        Some(back == bytes)
    };
    tokio::time::timeout(within, round).await == Ok(Some(true))
}

async fn ended(serving: JoinHandle<std::io::Result<Ended>>) -> Ended {
    tokio::time::timeout(SOON, serving)
        .await
        .expect("the holder ended in time")
        .unwrap()
        .unwrap()
}

/// The fault's first failing test: a second leg with the same key must not deafen the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_leg_with_the_key_does_not_deafen_the_first() {
    let rig = Rig::new("second").await;
    let serving = rig.holder(rig.gateway(), LONG).await;
    let mut first = leg(&rig.dir, "ws");
    assert!(
        echoes(&mut first.io, b"first", SOON).await,
        "the first leg carried nothing"
    );
    let mut second = leg(&rig.dir, "ws");
    assert!(
        echoes(&mut second.io, b"second", SOON).await,
        "the second leg carried nothing"
    );
    // The first is asked again and again while the second lives: it answers each time.
    for round in 0..6 {
        assert!(
            echoes(&mut first.io, b"still here", Duration::from_secs(3)).await,
            "the first leg went deaf after the second opened (round {round})"
        );
        assert!(
            echoes(&mut second.io, b"and here", Duration::from_secs(3)).await,
            "the second leg went deaf (round {round})"
        );
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    serving.abort();
}

/// What the holder is for, measured: two endpoints with one key, each with a session through the relay. Run by
/// name with `--ignored --nocapture`; it prints one `reach-same-key:` line and asserts nothing about iroh.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, about 40 s: run by name with --ignored --nocapture"]
async fn what_two_endpoints_with_one_key_do_to_each_other() {
    async fn round(pipe: &mut reach_iroh::Pipe, within: Duration) -> bool {
        let trip = async {
            pipe.send.write_all(b"ping").await.ok()?;
            let mut back = [0u8; 4];
            pipe.recv.read_exact(&mut back).await.ok()?;
            Some(())
        };
        tokio::time::timeout(within, trip).await == Ok(Some(()))
    }
    let rig = Rig::new("measure").await;
    let one = IrohRoute::new(rig.endpoint().await, rig.helper.dial_addr());
    let mut first = one.open(Proto::Ws).await.expect("the first opens");
    let before = round(&mut first, SOON).await;
    let two = IrohRoute::new(rig.endpoint().await, rig.helper.dial_addr());
    let began = Instant::now();
    let mut second = tokio::time::timeout(SOON, two.open(Proto::Ws)).await;
    let second_opened = matches!(second, Ok(Ok(_)));
    let mut first_answers = Vec::new();
    let mut second_answers = Vec::new();
    for _ in 0..10 {
        let at = began.elapsed().as_secs();
        let ok = round(&mut first, Duration::from_secs(2)).await;
        first_answers.push(format!("[{at},{ok}]"));
        if let Ok(Ok(pipe)) = &mut second {
            let ok = round(pipe, Duration::from_secs(2)).await;
            second_answers.push(format!("[{at},{ok}]"));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    println!(
        "reach-same-key: {{\"first_before\":{before},\"second_opened\":{second_opened},\
         \"first_at_s_answered\":[{}],\"second_at_s_answered\":[{}]}}",
        first_answers.join(","),
        second_answers.join(",")
    );
}

/// Under `[reach] hop`: the endpoint a client binds to go through a forwarder,
/// beside a holder that owns its key, names no relay. A leg that is live through the relay answers for as long
/// as that endpoint lives; a relay-only plan has no such endpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endpoint_bound_beside_the_holder_names_no_relay_and_deafens_nothing() {
    let rig = Rig::new("beside").await;
    let serving = rig.holder(rig.gateway(), LONG).await;
    let mut first = leg(&rig.dir, "ws");
    assert!(
        echoes(&mut first.io, b"before", SOON).await,
        "the leg carried nothing"
    );
    let key = SecretKey::from_bytes(&rig.key.to_bytes());
    let (beside, _carrier) = hold::bind_beside(plan(&rig.relays, false), key.clone())
        .await
        .expect("an endpoint beside the holder");
    for round in 0..5 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            beside.addr().relay_urls().count(),
            0,
            "the endpoint beside the holder names a relay"
        );
        assert!(
            echoes(&mut first.io, b"still here", Duration::from_secs(3)).await,
            "the holder's leg went deaf beside the second endpoint (round {round})"
        );
    }
    beside.close().await;
    assert!(
        hold::bind_beside(plan(&rig.relays, true), key)
            .await
            .is_err(),
        "a relay-only plan has no endpoint without a relay"
    );
    serving.abort();
}

/// What the host's `probe` does: a stream opened and ended at once, with nothing sent. It ends
/// well, and a leg that was live through the relay still answers after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_opened_and_ended_at_once_ends_well_and_deafens_nothing() {
    let rig = Rig::new("probe").await;
    let serving = rig.holder(rig.gateway(), LONG).await;
    let mut live = leg(&rig.dir, "ws");
    assert!(echoes(&mut live.io, b"live", SOON).await);
    let (mut none, mut sink) = (tokio::io::empty(), tokio::io::sink());
    let quiet: Report = Arc::new(|_line| {});
    let probed = tokio::time::timeout(
        SOON,
        hold::open(&rig.dir, "ws", &mut none, &mut sink, quiet),
    )
    .await
    .expect("the probe ended in time");
    assert!(probed.is_ok(), "{probed:?}");
    assert!(
        echoes(&mut live.io, b"after the probe", Duration::from_secs(3)).await,
        "the live leg went deaf after a probe"
    );
    serving.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_with_no_holder_is_told_so() {
    let dir = scratch("none");
    let mut absent = leg(&dir, "ws");
    let told = tokio::time::timeout(SOON, &mut absent.carried)
        .await
        .expect("answered in time")
        .unwrap();
    assert!(matches!(told, Err(HoldError::NoHolder)), "{told:?}");
    // A socket a dead holder left behind answers nobody.
    drop(tokio::net::UnixListener::bind(dir.join(hold::SOCKET)).unwrap());
    let mut stale = leg(&dir, "ws");
    let told = tokio::time::timeout(SOON, &mut stale.carried)
        .await
        .expect("answered in time")
        .unwrap();
    assert!(matches!(told, Err(HoldError::NoHolder)), "{told:?}");
    // Nothing was read from the caller: what it had written is still its own to send another way.
    let (mut ours, theirs) = tokio::io::duplex(1024);
    ours.write_all(b"kept").await.unwrap();
    let (mut read, mut write) = tokio::io::split(theirs);
    let report: Report = Arc::new(|_line| {});
    let told = tokio::time::timeout(SOON, hold::open(&dir, "ws", &mut read, &mut write, report))
        .await
        .expect("answered in time");
    assert!(matches!(told, Err(HoldError::NoHolder)), "{told:?}");
    let mut kept = [0u8; 4];
    tokio::time::timeout(SOON, read.read_exact(&mut kept))
        .await
        .expect("the caller's bytes were still there")
        .unwrap();
    assert_eq!(&kept, b"kept");
}

#[test]
fn a_folder_has_one_holder() {
    let dir = scratch("one");
    let first = hold::claim(&dir).unwrap().expect("the first claims it");
    assert!(
        hold::claim(&dir).unwrap().is_none(),
        "a second holder claimed a folder that has one"
    );
    assert_eq!(hold::holder_pid(&dir), Some(std::process::id()));
    drop(first);
    assert!(
        hold::claim(&dir).unwrap().is_some(),
        "the folder stayed claimed after its holder went"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_holder_stays_while_it_carries_and_ends_when_idle() {
    let rig = Rig::new("idle").await;
    let serving = rig.holder(rig.gateway(), IDLE).await;
    let mut held = leg(&rig.dir, "ws");
    assert!(echoes(&mut held.io, b"one", SOON).await);
    // Well past the idle time, with a stream open: still serving.
    tokio::time::sleep(IDLE * 4).await;
    assert!(
        !serving.is_finished(),
        "the holder ended under a live stream"
    );
    assert!(echoes(&mut held.io, b"two", SOON).await);
    held.io.shutdown().await.unwrap();
    let carried = tokio::time::timeout(SOON, held.carried)
        .await
        .expect("the leg ended in time")
        .unwrap();
    assert!(carried.is_ok(), "{carried:?}");
    // A stream that ended well is closed at the gateway's side too.
    let closed = Arc::clone(&rig.echo.ended);
    until("the gateway's side of the ended stream to close", || {
        closed.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(ended(serving).await, Ended::Idle);
    assert!(
        !rig.dir.join(hold::SOCKET).exists(),
        "an ended holder left its socket"
    );
    assert!(
        hold::claim(&rig.dir).unwrap().is_some(),
        "an ended holder kept the folder"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pairing_that_changed_ends_the_holder() {
    let rig = Rig::new("moved").await;
    let record = Arc::new(Mutex::new(Some(rig.helper.dial_addr())));
    let read = Arc::clone(&record);
    let serving = rig.holder(move || read.lock().unwrap().clone(), LONG).await;
    let mut before = leg(&rig.dir, "ws");
    assert!(echoes(&mut before.io, b"paired", SOON).await);
    // Unpaired: the holder's endpoint is for a gateway this folder no longer names.
    *record.lock().unwrap() = None;
    let after = leg(&rig.dir, "ws");
    let told = tokio::time::timeout(SOON, after.carried)
        .await
        .expect("answered in time")
        .unwrap();
    assert!(matches!(told, Err(HoldError::NoHolder)), "{told:?}");
    assert_eq!(ended(serving).await, Ended::Moved);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_goes_away_leaves_no_stream_open() {
    let rig = Rig::new("gone").await;
    let serving = rig.holder(rig.gateway(), IDLE).await;
    // A service that does not end when its client stops sending: an echo would end by itself and show nothing.
    let mut killed = leg(&rig.dir, "quic:silent");
    let mut first = [0u8; 1];
    tokio::time::timeout(SOON, killed.io.read_exact(&mut first))
        .await
        .expect("the service's first byte came")
        .unwrap();
    // The client's process dies: its sockets close with nothing said.
    killed.carried.abort();
    drop(killed.io);
    // Only the holder can end this stream. It has when the holder is idle again; a stream left open keeps it up.
    assert_eq!(ended(serving).await, Ended::Idle);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_path_is_told_and_so_is_a_refusal() {
    let rig = Rig::new("told").await;
    let serving = rig.holder(rig.gateway(), LONG).await;
    let mut named = leg(&rig.dir, "quic:echo");
    assert!(echoes(&mut named.io, b"service", SOON).await);
    let lines = Arc::clone(&named.lines);
    until("the stream's path line", || {
        lines
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.starts_with("reach_path via=relay"))
    })
    .await;
    // A service the porter does not serve: the stream is refused, and the client is told it failed.
    let refused = leg(&rig.dir, "quic:absent");
    let told = tokio::time::timeout(SOON, refused.carried)
        .await
        .expect("answered in time")
        .unwrap();
    assert!(matches!(told, Err(HoldError::Ended(_))), "{told:?}");
    // A word that is no target opens nothing.
    let unknown = leg(&rig.dir, "nonsense");
    let told = tokio::time::timeout(SOON, unknown.carried)
        .await
        .expect("answered in time")
        .unwrap();
    assert!(matches!(told, Err(HoldError::Open(_))), "{told:?}");
    serving.abort();
}

/// Who may carry this device is asked on the holder's
/// endpoint. A command that binds the key itself to ask is a second endpoint at the relay; this one is none, so
/// the leg that is open keeps answering through every ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_holder_asks_who_may_carry_this_device_and_a_live_leg_keeps_answering() {
    let rig = Rig::hopping("carriers").await;
    let carrier = SecretKey::generate().public();
    rig.forwarder("mac-forwarder", carrier, "mac");
    let serving = rig.holder(rig.gateway(), LONG).await;
    let mut first = leg(&rig.dir, "ws");
    assert!(
        echoes(&mut first.io, b"first", SOON).await,
        "the first leg carried nothing"
    );
    for round in 0..4 {
        let keys = tokio::time::timeout(SOON, hold::forwarders(&rig.dir))
            .await
            .expect("answered in time")
            .expect("the holder asked the gateway");
        assert_eq!(keys, [carrier], "round {round}");
        assert!(
            echoes(&mut first.io, b"still here", Duration::from_secs(3)).await,
            "the leg went deaf after the holder asked (round {round})"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    serving.abort();
}

/// The same question with nobody to answer it: no holder is [`HoldError::NoHolder`] (the caller asks its own way),
/// and a gateway whose porter does not serve the list is told in words, with the holder still up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_question_says_when_no_holder_or_no_gateway_answers_it() {
    let told = hold::forwarders(&scratch("no-carriers")).await;
    assert!(matches!(told, Err(HoldError::NoHolder)), "{told:?}");
    let rig = Rig::new("hop-off").await;
    let serving = rig.holder(rig.gateway(), LONG).await;
    let told = tokio::time::timeout(Duration::from_secs(40), hold::forwarders(&rig.dir))
        .await
        .expect("answered in time");
    assert!(matches!(told, Err(HoldError::Open(_))), "{told:?}");
    let mut after = leg(&rig.dir, "ws");
    assert!(
        echoes(&mut after.io, b"after", SOON).await,
        "the holder serves on"
    );
    serving.abort();
}

/// `open` with a forwarder to fall back on gives the holder a bounded time to open the gateway's stream. Past it
/// the caller is told so with nothing read from its input, which is still its own to send through a forwarder.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_that_waits_too_long_on_the_holder_keeps_the_callers_input() {
    let rig = Rig::new("bounded").await;
    // A gateway nobody is: the relay has no such client, so the holder's dial stands still.
    let mut nobody = EndpointAddr::new(SecretKey::generate().public());
    if let Some(url) = rig.helper.dial_addr().relay_urls().next() {
        nobody = nobody.with_relay_url(url.clone());
    }
    let serving = rig.holder(move || Some(nobody.clone()), LONG).await;
    let (mut ours, theirs) = tokio::io::duplex(1024);
    ours.write_all(b"kept").await.unwrap();
    let (mut read, mut write) = tokio::io::split(theirs);
    let report: Report = Arc::new(|_line| {});
    let wait = Duration::from_millis(500);
    let began = Instant::now();
    let opening = hold::open_within(&rig.dir, "ws", wait, &mut read, &mut write, report);
    let told = tokio::time::timeout(SOON, opening)
        .await
        .expect("answered in time");
    assert!(matches!(told, Err(HoldError::Open(_))), "{told:?}");
    assert!(
        began.elapsed() < wait + Duration::from_secs(3),
        "the wait was not kept: {:?}",
        began.elapsed()
    );
    let mut kept = [0u8; 4];
    tokio::time::timeout(SOON, read.read_exact(&mut kept))
        .await
        .expect("the caller's bytes were still there")
        .unwrap();
    assert_eq!(&kept, b"kept");
    serving.abort();
}

/// What the holder costs a round trip: 64 bytes to the echo and back, through the holder's socket
/// and on a stream this process opened itself. The second has a paired key of its own: with the holder's key it
/// would deafen the holder, which is the fault. Run by name with `--release -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a timing: run by name with --release -- --ignored --nocapture"]
async fn what_the_holder_adds_to_a_round_trip() {
    const ROUNDS: usize = 400;
    fn p50(mut micros: Vec<u128>) -> u128 {
        micros.sort_unstable();
        micros[micros.len() / 2]
    }
    let rig = Rig::new("timing").await;
    let serving = rig.holder(rig.gateway(), LONG).await;
    let payload = [7u8; 64];
    let opening = Instant::now();
    let mut held = leg(&rig.dir, "ws");
    assert!(echoes(&mut held.io, &payload, SOON).await);
    let held_open_ms = opening.elapsed().as_millis();
    let other = pair(&rig.helper, &rig.store, &rig.relays, "other").await;
    let own = IrohRoute::new(rig.endpoint_of(&other).await, rig.helper.dial_addr());
    let opening = Instant::now();
    let mut pipe = own.open(Proto::Ws).await.expect("its own stream opens");
    pipe.send.write_all(&payload).await.unwrap();
    let mut back = [0u8; 64];
    pipe.recv.read_exact(&mut back).await.unwrap();
    let own_open_ms = opening.elapsed().as_millis();
    let (mut through, mut direct) = (Vec::new(), Vec::new());
    for _ in 0..ROUNDS {
        let began = Instant::now();
        assert!(echoes(&mut held.io, &payload, SOON).await);
        through.push(began.elapsed().as_micros());
        let began = Instant::now();
        pipe.send.write_all(&payload).await.unwrap();
        pipe.recv.read_exact(&mut back).await.unwrap();
        direct.push(began.elapsed().as_micros());
    }
    println!(
        "reach-hold-cost: {{\"rounds\":{ROUNDS},\"held_p50_us\":{},\"own_p50_us\":{},\
         \"held_open_ms\":{held_open_ms},\"own_open_ms\":{own_open_ms}}}",
        p50(through),
        p50(direct)
    );
    serving.abort();
}
