//! The work a holder runs itself on its one endpoint, for the commands that used
//! to bind an endpoint of their own: a voice session, the presence beacon, and a pack fetch.
//!
//! Everything is on loopback through iroh's test relay, with no IP transport on the porter or the holder. Every
//! wait is bounded: a test fails, it never hangs. The runtime's threads have a stack the debug codec state fits in,
//! as `voice_relay.rs` gives them: the porter's half of a voice session runs on them.
#![cfg(feature = "blobs")]

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, RelayMap};
use reach_iroh::blobs::{BlobsOptions, Receipt};
use reach_iroh::helper::{pair, Helper, HelperOptions, Targets};
use reach_iroh::hold::{self, Ended, FetchAsk, HoldError, Riders};
use reach_iroh::mcp::McpOptions;
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::presence::{bind_client, view};
use reach_iroh::{bind_with_key, EndpointPlan};
use tokio::net::UnixStream;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

const SOON: Duration = Duration::from_secs(20);
const DEADLINE: Duration = Duration::from_secs(120);
/// The idle time the tests give a holder.
const IDLE: Duration = Duration::from_millis(400);
/// How often the tests' beacon beats.
const BEAT: Duration = Duration::from_millis(300);
const STACK: usize = 16 << 20;

fn run<F, Fut>(body: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
{
    let thread = std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(STACK)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                tokio::time::timeout(DEADLINE, body())
                    .await
                    .expect("finished within the deadline");
            });
        })
        .unwrap();
    if let Err(panic) = thread.join() {
        std::panic::resume_unwind(panic);
    }
}

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("hr{}-{n}-{name}", std::process::id()));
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

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < SOON, "waited for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A porter behind the relay that serves voice (to `gateway`), presence and packs, and a holder for a key paired
/// with it as `mac`.
struct Rig {
    _relay: Box<dyn std::any::Any + Send>,
    /// The relay map, for a test that binds an endpoint of its own.
    #[cfg(feature = "voice")]
    relays: RelayMap,
    helper: Helper,
    /// The porter's paired list.
    store: Store,
    /// The client's reach folder.
    dir: PathBuf,
    serving: JoinHandle<std::io::Result<Ended>>,
}

impl Rig {
    async fn new(name: &str, gateway: Option<SocketAddr>, idle: Duration) -> Rig {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let store = Store::open(&scratch(&format!("{name}-porter"))).unwrap();
        let options = HelperOptions {
            targets: Targets {
                ws: gateway,
                ..Targets::default()
            },
            presence: true,
            voice: gateway.is_some() && cfg!(feature = "voice"),
            ..HelperOptions::default()
        };
        let blobs = BlobsOptions {
            enabled: true,
            max_bytes: 1 << 30,
        };
        let helper = Helper::spawn_blobs(
            store.clone(),
            store.secret_key().unwrap(),
            plan(&relays),
            options,
            McpOptions::default(),
            blobs,
        )
        .await
        .unwrap();
        helper.endpoint().online().await;

        // Pair on an endpoint that is closed before the holder binds the same key.
        let client = Store::open(&scratch(&format!("{name}-client"))).unwrap();
        let key = client.secret_key().unwrap();
        let pairing = bind_with_key(plan(&relays), key.clone()).await.unwrap();
        pairing.online().await;
        let grants = Grants::from_words(Role::Client, &["ws", "voice", "blobs"]).unwrap();
        let invitation = Invitation {
            token: store
                .mint_as("mac", Role::Client, grants, now_secs())
                .unwrap(),
            gateway: helper.dial_addr(),
        };
        let paired = tokio::time::timeout(SOON, pair(&pairing, &client, &invitation))
            .await
            .expect("paired in time")
            .expect("pair");
        assert_eq!(paired, "mac");
        pairing.close().await;

        let dir = client.dir().to_path_buf();
        let held = hold::claim(&dir)
            .unwrap()
            .expect("the folder has no holder yet");
        let gateway: EndpointAddr = helper.dial_addr();
        let (endpoint, link) = bind_client(plan(&relays), key, gateway.id).await.unwrap();
        tokio::time::timeout(SOON, endpoint.online())
            .await
            .expect("online in time");
        let riders = Riders {
            link: Some(link),
            beat: BEAT,
        };
        let (at, paired_with) = (dir.clone(), gateway.clone());
        let serving = tokio::spawn(async move {
            let record = move || Some(paired_with.clone());
            hold::serve_riders(&at, held, endpoint, riders, record, idle).await
        });
        let socket = dir.join(hold::SOCKET);
        let began = Instant::now();
        while UnixStream::connect(&socket).await.is_err() {
            assert!(began.elapsed() < SOON, "the holder's socket never answered");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Rig {
            _relay: Box::new(relay),
            #[cfg(feature = "voice")]
            relays,
            helper,
            store,
            dir,
            serving,
        }
    }

    fn online(&self, label: &str) -> bool {
        view(&self.store, now_secs())
            .unwrap()
            .iter()
            .any(|row| row.label == label && row.online)
    }
}

/// `beat`: this machine's beacon runs on the holder's endpoint while the client's connection is open. The porter
/// sees the device online, a second beacon for the folder is refused, the holder does not end idle under it, and
/// stopping it gives the count of beats.
#[test]
fn the_holder_beats_for_as_long_as_its_client_asks() {
    run(|| async {
        let rig = Rig::new("beat", None, IDLE).await;
        assert!(!rig.online("mac"), "online before any beat");
        let stop = Arc::new(Notify::new());
        let (dir, stopped) = (rig.dir.clone(), Arc::clone(&stop));
        let beating = tokio::spawn(async move {
            hold::beat(&dir, "mac", || {}, async move { stopped.notified().await }).await
        });
        until("the porter to see the device online", || rig.online("mac")).await;

        let second = tokio::time::timeout(
            SOON,
            hold::beat(&rig.dir, "mac", || {}, std::future::pending()),
        )
        .await
        .expect("answered in time");
        assert!(matches!(second, Err(HoldError::Open(_))), "{second:?}");

        // Well past the idle time, with nothing but the beacon: the holder is still up.
        tokio::time::sleep(IDLE * 4).await;
        assert!(
            !rig.serving.is_finished(),
            "the holder ended under its beacon"
        );

        stop.notify_one();
        let sent = tokio::time::timeout(SOON, beating)
            .await
            .expect("the beacon stopped in time")
            .unwrap()
            .expect("the count of beats");
        assert!(sent >= 1, "no beat was sent");
        let ended = tokio::time::timeout(SOON, rig.serving)
            .await
            .expect("the holder ended in time")
            .unwrap()
            .unwrap();
        assert_eq!(ended, Ended::Idle);
        rig.helper.shutdown().await;
    });
}

/// `fetch`: one pack moved by the holder on its endpoint, verified and exported, with its progress and its receipt.
#[test]
fn the_holder_fetches_a_pack_and_says_how_far_it_is() {
    run(|| async {
        let rig = Rig::new("fetch", None, Duration::from_secs(600)).await;
        let root = std::env::current_dir()
            .unwrap()
            .join(scratch("fetch-files"));
        let pack = root.join("pack");
        let big: Vec<u8> = (0..300 * 1024u32).map(|n| (n % 251) as u8).collect();
        std::fs::create_dir_all(pack.join("voice")).unwrap();
        std::fs::write(pack.join("voice/model.bin"), &big).unwrap();
        std::fs::write(pack.join("voice/meta.json"), br#"{"fixture":true}"#).unwrap();
        let shared = rig
            .helper
            .blobs()
            .expect("packs are served")
            .share(&pack, "voice-fixture")
            .await
            .unwrap();
        let ticket = reach_iroh::blobs::ticket(rig.helper.dial_addr(), &shared.root).unwrap();

        let want = FetchAsk {
            ticket: ticket.to_string(),
            into: root.join("got"),
            max_bytes: 1 << 30,
        };
        let moved = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&moved);
        let receipt = tokio::time::timeout(
            Duration::from_secs(60),
            hold::fetch(&rig.dir, &want, move |done, total| {
                seen.lock().unwrap().push((done, total));
            }),
        )
        .await
        .expect("fetched in time")
        .expect("the fetch");
        let receipt: Receipt = serde_json::from_str(&receipt).expect("a receipt");
        assert_eq!(receipt.label, "voice-fixture");
        assert_eq!(receipt.files.len(), 2);
        assert_eq!(
            std::fs::read(want.into.join("voice/model.bin")).unwrap(),
            big
        );
        let path = receipt.path.as_ref().expect("the receipt names its path");
        assert_eq!(path.kind, "relay", "{path:?}");
        // How far it is, as the transfer says it: the pack's size, and never more done than there is. A small
        // pack may be told once; the transfer promises no last line at the whole.
        let moved = moved.lock().unwrap().clone();
        let total = moved.first().expect("no progress was told").1;
        assert!(total >= big.len() as u64, "{moved:?}");
        assert!(
            moved.iter().all(|(done, of)| done <= of && *of == total),
            "{moved:?}"
        );

        // A request the holder cannot take is refused before anything moves.
        let relative = FetchAsk {
            into: PathBuf::from("got-here"),
            ..want.clone()
        };
        let told = tokio::time::timeout(SOON, hold::fetch(&rig.dir, &relative, |_, _| {}))
            .await
            .expect("answered in time");
        assert!(matches!(told, Err(HoldError::Open(_))), "{told:?}");
        rig.serving.abort();
        rig.helper.shutdown().await;
        let _gone = std::fs::remove_dir_all(&root);
    });
}

#[cfg(feature = "voice")]
mod voice {
    use futures_util::{SinkExt, StreamExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;

    use super::*;

    /// A loopback WebSocket server standing in for the gateway: counts the mic samples it hears, and says `text`
    /// once it has heard `after` of them.
    async fn gateway(text: &'static str, after: usize) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let heard = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&heard);
        tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                return;
            };
            let mut said = false;
            while let Some(Ok(msg)) = ws.next().await {
                if let Message::Binary(bytes) = msg {
                    let total =
                        count.fetch_add(bytes.len() / 2, Ordering::SeqCst) + bytes.len() / 2;
                    if total >= after && !said {
                        said = true;
                        if ws.send(Message::Text(text.into())).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        (addr, heard)
    }

    /// A speech-like signal, as `voice_relay.rs` makes it.
    fn speech_like(samples: usize, offset: usize) -> Vec<u8> {
        (offset..offset + samples)
            .flat_map(|n| {
                let t = n as f32 / 24_000.0;
                let f0 = 145.0 + 35.0 * (std::f32::consts::TAU * 0.7 * t).sin();
                let phase = std::f32::consts::TAU * f0 * t;
                let voice: f32 = (1..=5).map(|h| (phase * h as f32).sin() / h as f32).sum();
                let syllable = (std::f32::consts::PI * 4.0 * t).sin().abs();
                ((voice * syllable * 6_000.0) as i16).to_le_bytes()
            })
            .collect()
    }

    /// `voice`: a loopback WebSocket session carried on `vulpine/voice/1` by the holder. The mic reaches the
    /// gateway, the gateway's word reaches the client, and the session's rows are told.
    #[test]
    fn the_holder_carries_a_voice_session() {
        const WORD: &str = r#"{"type":"audio_reset","reason":"barge_in"}"#;
        const CHUNK: usize = 2_048;
        run(|| async {
            let (addr, heard) = gateway(WORD, 12_000).await;
            let rig = Rig::new("voice", Some(addr), Duration::from_secs(600)).await;
            let (ours, theirs) = tokio::io::duplex(256 * 1024);
            let (mut read, mut write) = tokio::io::split(theirs);
            let ready = Arc::new(Mutex::new(None::<String>));
            let rows = Arc::new(Mutex::new(Vec::<String>::new()));
            let (told, said, dir) = (Arc::clone(&ready), Arc::clone(&rows), rig.dir.clone());
            let carried = tokio::spawn(async move {
                let report: hold::Report =
                    Arc::new(move |row| said.lock().unwrap().push(row.to_string()));
                let ready = move |words: &str| *told.lock().unwrap() = Some(words.to_string());
                hold::voice(&dir, &mut read, &mut write, ready, report).await
            });
            let (ws, _response) = tokio::time::timeout(
                SOON,
                tokio_tungstenite::client_async("ws://localhost/", ours),
            )
            .await
            .expect("the loopback handshake ended in time")
            .expect("the loopback handshake");
            let words = ready.lock().unwrap().clone().expect("no ready words");
            assert!(words.starts_with("carrier=voice media="), "{words}");

            let (mut sink, mut stream) = ws.split();
            let hello = r#"{"type":"hello","client":"reach hold test","protocol_version":5}"#;
            sink.send(Message::Text(hello.into())).await.unwrap();
            let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
            let talking = tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(85));
                for n in 0..200 {
                    tokio::select! {
                        _ = &mut stopped => break,
                        _ = tick.tick() => {}
                    }
                    let chunk = speech_like(CHUNK, n * CHUNK);
                    if sink.send(Message::Binary(chunk.into())).await.is_err() {
                        break;
                    }
                }
                // A Client Core ends its session with a close.
                let _closed = sink.close().await;
            });
            let got = tokio::time::timeout(SOON, async {
                while let Some(Ok(msg)) = stream.next().await {
                    if matches!(&msg, Message::Text(text) if text.as_str() == WORD) {
                        return true;
                    }
                }
                false
            })
            .await
            .expect("the gateway's word came in time");
            assert!(got, "the session ended before the gateway's word came");
            assert!(
                heard.load(Ordering::SeqCst) >= 12_000,
                "the mic did not reach the gateway"
            );

            // The client ends the session: the holder says how it went.
            let _sent = stop.send(());
            tokio::time::timeout(SOON, async {
                while let Some(Ok(_)) = stream.next().await {}
            })
            .await
            .expect("the session's bytes ended in time");
            tokio::time::timeout(SOON, talking)
                .await
                .expect("the client closed in time")
                .unwrap();
            let ended = tokio::time::timeout(SOON, carried)
                .await
                .expect("the session ended in time")
                .unwrap();
            assert!(ended.is_ok(), "{ended:?}");
            let rows = rows.lock().unwrap().clone();
            assert!(
                rows.iter().any(|row| row.starts_with("voice_media ")),
                "no voice_media row: {rows:?}"
            );
            rig.serving.abort();
            rig.helper.shutdown().await;
        });
    }

    /// A loopback WebSocket server standing in for the gateway on as many connections as come: every `ping` text
    /// is answered with the same text as a `pong`.
    async fn answering_gateway() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                        return;
                    };
                    while let Some(Ok(msg)) = ws.next().await {
                        let Message::Text(text) = msg else {
                            continue;
                        };
                        if !text.as_str().contains("\"ping\"") {
                            continue;
                        }
                        let answer = text.as_str().replace("\"ping\"", "\"pong\"");
                        if ws.send(Message::Text(answer.into())).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    type Client = tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>;

    /// One control message to the gateway and its answer back, in microseconds.
    async fn ping(ws: &mut Client, n: usize) -> u128 {
        let want = format!(r#"{{"type":"pong","n":{n}}}"#);
        let began = Instant::now();
        ws.send(Message::Text(
            format!(r#"{{"type":"ping","n":{n}}}"#).into(),
        ))
        .await
        .unwrap();
        tokio::time::timeout(SOON, async {
            while let Some(Ok(msg)) = ws.next().await {
                if matches!(&msg, Message::Text(text) if text.as_str() == want) {
                    return;
                }
            }
            panic!("the session ended before pong {n}");
        })
        .await
        .expect("the pong came in time");
        began.elapsed().as_micros()
    }

    /// What the holder costs a voice session: a control message to the gateway and back while the
    /// mic runs, on a session the holder carries and on one this process carries itself. The second has a paired
    /// key of its own (with the holder's key it would deafen the holder) and runs the same `relay` on a thread
    /// of its own, as the holder does, so the difference is the holder's socket. Also the time from asking to a
    /// finished loopback handshake. Run by name with `--release -- --ignored --nocapture`.
    #[test]
    #[ignore = "a timing: run by name with --release -- --ignored --nocapture"]
    fn what_the_holder_adds_to_a_voice_session() {
        use reach_iroh::voice::client::{relay, Inject, RelayOptions};
        use reach_iroh::voice::jitter::Depths;
        use reach_iroh::voice::{Hello, VoiceSession};

        const ROUNDS: usize = 300;
        const TICK: Duration = Duration::from_millis(40);
        /// 40 ms of mic at 24 kHz.
        const CHUNK: usize = 960;
        fn at(micros: &[u128], pct: usize) -> u128 {
            let mut sorted = micros.to_vec();
            sorted.sort_unstable();
            sorted[(sorted.len() - 1) * pct / 100]
        }
        run(|| async {
            let addr = answering_gateway().await;
            let rig = Rig::new("voicecost", Some(addr), Duration::from_secs(600)).await;
            let hello = r#"{"type":"hello","client":"reach hold timing","protocol_version":5}"#;

            // The session the holder carries.
            let opening = Instant::now();
            let (ours, theirs) = tokio::io::duplex(256 * 1024);
            let (mut read, mut write) = tokio::io::split(theirs);
            let ready = Arc::new(Mutex::new(None::<String>));
            let (told, dir) = (Arc::clone(&ready), rig.dir.clone());
            let carried = tokio::spawn(async move {
                let quiet: hold::Report = Arc::new(|_row| {});
                let ready = move |words: &str| *told.lock().unwrap() = Some(words.to_string());
                hold::voice(&dir, &mut read, &mut write, ready, quiet).await
            });
            let (mut held, _response) = tokio::time::timeout(
                SOON,
                tokio_tungstenite::client_async("ws://localhost/", ours),
            )
            .await
            .expect("the held handshake ended in time")
            .expect("the held handshake");
            let held_open_ms = opening.elapsed().as_millis();
            let words = ready.lock().unwrap().clone().expect("no ready words");
            assert!(words.starts_with("carrier=voice media="), "{words}");
            let media = words.trim_start_matches("carrier=voice media=").to_string();

            // The session this process carries, with a second paired key.
            let other = Store::open(&scratch("voicecost-other")).unwrap();
            let key = other.secret_key().unwrap();
            let pairing = bind_with_key(plan(&rig.relays), key.clone()).await.unwrap();
            pairing.online().await;
            let grants = Grants::from_words(Role::Client, &["ws", "voice"]).unwrap();
            let invitation = Invitation {
                token: rig
                    .store
                    .mint_as("other", Role::Client, grants, now_secs())
                    .unwrap(),
                gateway: rig.helper.dial_addr(),
            };
            tokio::time::timeout(SOON, pair(&pairing, &other, &invitation))
                .await
                .expect("the second key paired in time")
                .expect("pair");
            pairing.close().await;
            let gateway = rig.helper.dial_addr();
            let (endpoint, _link) = bind_client(plan(&rig.relays), key, gateway.id)
                .await
                .unwrap();
            tokio::time::timeout(SOON, endpoint.online())
                .await
                .expect("the second endpoint is online in time");
            let opening = Instant::now();
            let (ours, theirs) = tokio::io::duplex(256 * 1024);
            let carrying = std::thread::Builder::new()
                .stack_size(STACK)
                .spawn(move || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    runtime.block_on(async move {
                        let session = VoiceSession::dial(&endpoint, gateway, &Hello::default())
                            .await
                            .expect("its own voice session");
                        let via = session.path().via;
                        let options = RelayOptions {
                            depths: Depths::for_via(via),
                            inject: Inject::default(),
                        };
                        let _report = relay(theirs, session, via, options, |_row: &str| {}).await;
                        endpoint.close().await;
                    });
                })
                .unwrap();
            let (mut own, _response) = tokio::time::timeout(
                SOON,
                tokio_tungstenite::client_async("ws://localhost/", ours),
            )
            .await
            .expect("its own handshake ended in time")
            .expect("its own handshake");
            let own_open_ms = opening.elapsed().as_millis();

            held.send(Message::Text(hello.into())).await.unwrap();
            own.send(Message::Text(hello.into())).await.unwrap();
            let (mut through, mut direct) = (Vec::new(), Vec::new());
            let mut tick = tokio::time::interval(TICK);
            for n in 0..ROUNDS {
                tick.tick().await;
                // Which goes first alternates, so neither always rides a warm path.
                if n % 2 == 0 {
                    through.push(ping(&mut held, n).await);
                    direct.push(ping(&mut own, n).await);
                } else {
                    direct.push(ping(&mut own, n).await);
                    through.push(ping(&mut held, n).await);
                }
                let chunk = speech_like(CHUNK, n * CHUNK);
                held.send(Message::Binary(chunk.clone().into()))
                    .await
                    .unwrap();
                own.send(Message::Binary(chunk.into())).await.unwrap();
            }
            println!(
                "reach-hold-voice-cost: {{\"rounds\":{ROUNDS},\"media\":\"{media}\",\
                 \"held_p50_us\":{},\"own_p50_us\":{},\"held_p95_us\":{},\"own_p95_us\":{},\
                 \"held_max_us\":{},\"own_max_us\":{},\
                 \"held_open_ms\":{held_open_ms},\"own_open_ms\":{own_open_ms}}}",
                at(&through, 50),
                at(&direct, 50),
                at(&through, 95),
                at(&direct, 95),
                at(&through, 100),
                at(&direct, 100),
            );

            let _closed = held.close(None).await;
            let _closed = own.close(None).await;
            let ended = tokio::time::timeout(SOON, carried)
                .await
                .expect("the held session ended in time")
                .unwrap();
            assert!(ended.is_ok(), "{ended:?}");
            tokio::time::timeout(SOON, tokio::task::spawn_blocking(move || carrying.join()))
                .await
                .expect("its own session ended in time")
                .unwrap()
                .expect("its own session did not panic");
            rig.serving.abort();
            rig.helper.shutdown().await;
        });
    }

    /// With no voice at the porter there is no session: the caller is told before a byte of its own is read, and
    /// asks for a `ws` stream.
    #[test]
    fn a_porter_without_voice_is_told_before_a_byte_is_read() {
        run(|| async {
            let rig = Rig::new("novoice", None, Duration::from_secs(600)).await;
            let (mut ours, theirs) = tokio::io::duplex(1024);
            tokio::io::AsyncWriteExt::write_all(&mut ours, b"kept")
                .await
                .unwrap();
            let (mut read, mut write) = tokio::io::split(theirs);
            let quiet: hold::Report = Arc::new(|_row| {});
            let told = tokio::time::timeout(
                SOON,
                hold::voice(&rig.dir, &mut read, &mut write, |_words| {}, quiet),
            )
            .await
            .expect("answered in time");
            assert!(matches!(told, Err(HoldError::Open(_))), "{told:?}");
            let mut kept = [0u8; 4];
            tokio::time::timeout(
                SOON,
                tokio::io::AsyncReadExt::read_exact(&mut read, &mut kept),
            )
            .await
            .expect("the caller's bytes were still there")
            .unwrap();
            assert_eq!(&kept, b"kept");
            rig.serving.abort();
            rig.helper.shutdown().await;
        });
    }
}
