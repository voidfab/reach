//! The client relay's media leg
//! end to end on one machine. A WebSocket client on the relay's loopback port (standing in for an unchanged Client
//! Core: protocol v5 text, 2048-sample PCM16 chunks up, `audio_chunk` plus one binary frame down) talks through
//! `reach_iroh::voice::client::relay`, `vulpine/voice/1` over iroh's local test relay, the helper's bridge, and a fake
//! gateway in this file that answers an utterance with a scripted reply. The audio is a generated speech-like signal;
//! nothing leaves the machine and nothing is audible.
//!
//! The first failing test: (a) under 2 % injected loss both ways the reply arrives whole with no gap over
//! 60 ms, and no audio of a reply cut by `audio_reset` reaches the client after the reset; (b) with every reply
//! datagram cut mid-reply the turn still finishes, on the media stream, with no redial and no gap over 160 ms; (c) a
//! peer without datagrams starts in stream mode and is carried. Gaps are what a client playing the chunks as they come
//! would hear: the most any chunk arrived after its place in a real-time playout from the first chunk, or the longest
//! run of filled (rebuilt or concealed) frames, whichever is longer. Timing bounds keep the quiet-host value and scale
//! only their slack with load (`load::allowed`), plus the longest stall the run itself saw (`load::Stall`); the
//! timing-judged runs go one at a time and lose the same seeded frames every run. Each run prints one
//! `reach-v4:` JSON line (the receipt's numbers); state roots live under the crate's short relative `.t` folder.
#![cfg(feature = "voice")]

use std::any::Any;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use iroh::endpoint::{ConnectOptions, QuicTransportConfig};
use iroh::protocol::Router;
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, RelayMap, SecretKey};
use reach_iroh::helper::{pair, Helper, HelperOptions, Targets};
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::voice::bridge::VoiceHandler;
use reach_iroh::voice::client::{relay, Inject, RelayOptions, RelayReport, ReplyStart};
use reach_iroh::voice::jitter::Depths;
use reach_iroh::voice::{Dir, Hello, Media, ServeCounts, VoiceSession, VOICE_ALPN};
use reach_iroh::{bind_with_key, EndpointPlan};
use reach_kit::fault::{ppm, Profile};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

mod fault_net;
mod load;

const DEADLINE: Duration = Duration::from_secs(150);
const STACK: usize = 16 << 20;
/// A Client Core's capture chunk (about 85 ms at 24 kHz).
const CHUNK: usize = 2_048;
/// The utterance the fake gateway waits for before it answers: 1 s of mic audio heard.
const UTTERANCE: usize = 24_000;
/// The scripted reply: 30 chunks of 100 ms (3 s), sent at once as TTS does.
const REPLY_CHUNKS: usize = 30;
const REPLY_CHUNK: usize = 2_400;
/// The quiet-host bounds and the slack each gains per unit of load scale above 1.
const GAP_MAX_MS: f64 = 60.0;
const GAP_SLACK_MS: f64 = 20.0;
const CUT_GAP_MAX_MS: f64 = 160.0;
const CUT_GAP_SLACK_MS: f64 = 40.0;
const WAIT: Duration = Duration::from_secs(20);
/// A host stall long enough to count as one when a lossy run found no reply datagram to drop (`load::Stall`).
const STALL_SEEN_MS: f64 = 20.0;

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("v4{}-{n}-{name}", std::process::id()));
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

/// A generated speech-like signal: a gliding 110-180 Hz voice with five harmonics under a 4 Hz syllable envelope.
fn speech_like(samples: usize, offset: usize) -> Vec<i16> {
    (offset..offset + samples)
        .map(|n| {
            let t = n as f32 / 24_000.0;
            let f0 = 145.0 + 35.0 * (std::f32::consts::TAU * 0.7 * t).sin();
            let phase = std::f32::consts::TAU * f0 * t;
            let voice: f32 = (1..=5).map(|h| (phase * h as f32).sin() / h as f32).sum();
            let syllable = (std::f32::consts::PI * 4.0 * t).sin().abs();
            (voice * syllable * 6_000.0) as i16
        })
        .collect()
}

fn rms(pcm: &[i16]) -> f64 {
    if pcm.is_empty() {
        return 0.0;
    }
    (pcm.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>() / pcm.len() as f64).sqrt()
}

fn pcm_bytes(pcm: &[i16]) -> Vec<u8> {
    pcm.iter().flat_map(|s| s.to_le_bytes()).collect()
}

fn audio_chunk(turn: &str, index: usize, samples: usize) -> String {
    format!(
        r#"{{"type":"audio_chunk","turn_id":"{turn}","index":"{index}","byte_len":{},"sample_rate_hz":24000,"channels":1}}"#,
        samples * 2
    )
}

/// What the test tells the fake gateway to send.
enum Say {
    Text(String),
    Audio(String, Vec<i16>),
}

/// A loopback WebSocket server standing in for the gateway: counts the mic samples it hears and sends what it is told.
struct FakeGateway {
    addr: SocketAddr,
    heard: mpsc::UnboundedReceiver<usize>,
    say: mpsc::UnboundedSender<Say>,
}

impl FakeGateway {
    async fn spawn() -> FakeGateway {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (heard_tx, heard) = mpsc::unbounded_channel();
        let (say, mut say_rx) = mpsc::unbounded_channel::<Say>();
        tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            loop {
                tokio::select! {
                    msg = ws.next() => match msg {
                        Some(Ok(Message::Binary(bytes))) => {
                            let _sent = heard_tx.send(bytes.len() / 2);
                        }
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                        Some(Ok(_)) => {}
                    },
                    said = say_rx.recv() => match said {
                        Some(Say::Text(text)) => {
                            if ws.send(Message::Text(text.into())).await.is_err() { break }
                        }
                        Some(Say::Audio(text, pcm)) => {
                            if ws.send(Message::Text(text.into())).await.is_err()
                                || ws.send(Message::Binary(pcm_bytes(&pcm).into())).await.is_err()
                            {
                                break;
                            }
                        }
                        None => break,
                    },
                }
            }
        });
        FakeGateway { addr, heard, say }
    }

    /// Wait until `samples` of mic audio have been heard.
    async fn hear(&mut self, samples: usize) {
        let mut total = 0;
        while total < samples {
            let got = tokio::time::timeout(WAIT, self.heard.recv()).await;
            total += got.expect("the mic reaches the gateway").expect("open");
        }
    }

    /// One scripted reply: `turn_started`, the chunks at once, and (unless cut short) `turn_audio_completed`.
    fn reply(&self, turn: &str, chunks: usize, complete: bool) {
        let text = |t: String| Say::Text(t);
        self.say
            .send(text(format!(
                r#"{{"type":"turn_started","turn_id":"{turn}"}}"#
            )))
            .unwrap();
        for index in 0..chunks {
            let pcm = speech_like(REPLY_CHUNK, index * REPLY_CHUNK);
            self.say
                .send(Say::Audio(audio_chunk(turn, index, pcm.len()), pcm))
                .unwrap();
        }
        if complete {
            self.say
                .send(text(format!(
                    r#"{{"type":"turn_audio_completed","turn_id":"{turn}","asked_question":false}}"#
                )))
                .unwrap();
        }
    }
}

struct Rig {
    _relay: Box<dyn Any + Send>,
    relays: RelayMap,
    relay_only: bool,
    helper: Helper,
    store: Store,
}

impl Rig {
    async fn new(name: &str, relay_only: bool, gateway: SocketAddr) -> Rig {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let store = Store::open(&scratch(name)).unwrap();
        let key = store.secret_key().unwrap();
        let options = HelperOptions {
            targets: Targets {
                ws: Some(gateway),
                ..Targets::default()
            },
            voice: true,
            ..HelperOptions::default()
        };
        let helper = Helper::spawn_opts(store.clone(), key, plan(&relays, relay_only), options)
            .await
            .unwrap();
        helper.endpoint().online().await;
        Rig {
            _relay: Box::new(relay),
            relays,
            relay_only,
            helper,
            store,
        }
    }

    async fn client(&self, label: &str) -> Endpoint {
        let store = Store::open(&scratch(label)).unwrap();
        let key = store.secret_key().unwrap();
        let endpoint = bind_with_key(plan(&self.relays, self.relay_only), key)
            .await
            .unwrap();
        endpoint.online().await;
        let invitation = Invitation {
            token: self
                .store
                .mint_as(
                    label,
                    Role::Client,
                    Grants::for_role(Role::Client),
                    now_secs(),
                )
                .unwrap(),
            gateway: self.helper.dial_addr(),
        };
        assert_eq!(pair(&endpoint, &store, &invitation).await.unwrap(), label);
        endpoint
    }

    fn voice_addr(&self) -> EndpointAddr {
        if self.relay_only {
            self.helper.dial_addr()
        } else {
            self.helper.endpoint().addr()
        }
    }

    fn counts(&self) -> ServeCounts {
        self.helper.voice_counts().expect("voice is served")
    }
}

/// The client machine's relay for one loopback connection: dial voice/1, then carry the connection through it.
async fn spawn_relay(
    client: Endpoint,
    addr: EndpointAddr,
    inject: Inject,
    datagrams: bool,
) -> (SocketAddr, oneshot::Receiver<(RelayReport, Vec<String>)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = listener.local_addr().unwrap();
    let (done_tx, done) = oneshot::channel();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let options = if datagrams {
            ConnectOptions::new()
        } else {
            let config = QuicTransportConfig::builder()
                .datagram_receive_buffer_size(None)
                .build();
            ConnectOptions::new().with_transport_config(config)
        };
        let session = VoiceSession::dial_with(&client, addr, &Hello::default(), options)
            .await
            .unwrap();
        let via = session.path().via;
        let mut rows = Vec::new();
        let options = RelayOptions {
            depths: Depths::for_via(via),
            inject,
        };
        let report = relay(tcp, session, via, options, |row| rows.push(row.to_string()))
            .await
            .unwrap();
        rows.push(report.voice_media_row());
        let _sent = done_tx.send((report, rows));
        client.close().await;
    });
    (local, done)
}

/// What the loopback client received, each with its arrival.
#[derive(Debug)]
enum Got {
    Text(String),
    Audio(Vec<i16>),
}

/// The loopback client: a hello, then 1 s of speech and an open mic of quiet audio in 2048-sample chunks every 85 ms
/// (a Client Core sends its capture continuously), and every frame it receives, timed.
struct LoopbackClient {
    got: mpsc::UnboundedReceiver<(Got, Instant)>,
    stop: Option<oneshot::Sender<()>>,
}

impl LoopbackClient {
    async fn connect(addr: SocketAddr) -> LoopbackClient {
        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/"))
            .await
            .unwrap();
        let (mut sink, mut stream) = ws.split();
        let (got_tx, got) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(Ok(msg)) = stream.next().await {
                let at = Instant::now();
                match msg {
                    Message::Text(text) => {
                        let _sent = got_tx.send((Got::Text(text.as_str().to_string()), at));
                    }
                    Message::Binary(bytes) => {
                        let pcm: Vec<i16> = bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|b| i16::from_le_bytes(*b))
                            .collect();
                        let _sent = got_tx.send((Got::Audio(pcm), at));
                    }
                    _ => {}
                }
            }
        });
        let (stop, mut stopped) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let hello = r#"{"type":"hello","client":"reach v4 test","protocol_version":5}"#;
            sink.send(Message::Text(hello.into())).await.unwrap();
            let speech = speech_like(UTTERANCE, 0);
            let mut tick = tokio::time::interval(Duration::from_millis(85));
            let mut sent = 0usize;
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    _ = tick.tick() => {}
                }
                let chunk: Vec<i16> = if sent < UTTERANCE {
                    speech[sent..(sent + CHUNK).min(UTTERANCE)].to_vec()
                } else {
                    speech_like(CHUNK, sent).iter().map(|s| s / 64).collect()
                };
                sent += chunk.len();
                if sink
                    .send(Message::Binary(pcm_bytes(&chunk).into()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let _closed = sink.close().await;
        });
        LoopbackClient {
            got,
            stop: Some(stop),
        }
    }

    /// Everything received up to and including the text frame containing `needle`.
    async fn until(&mut self, needle: &str) -> Vec<(Got, Instant)> {
        let mut out = Vec::new();
        loop {
            let next = tokio::time::timeout(WAIT, self.got.recv()).await;
            let item = next
                .unwrap_or_else(|_| panic!("no {needle} within {WAIT:?}; got {} frames", out.len()))
                .expect("open");
            let end = matches!(&item.0, Got::Text(t) if t.contains(needle));
            out.push(item);
            if end {
                return out;
            }
        }
    }

    fn close(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _sent = stop.send(());
        }
    }
}

/// One reply as the loopback client heard it.
struct Heard {
    chunks: usize,
    samples: usize,
    rms: f64,
    /// The most any chunk arrived after its place in a real-time playout from the first chunk.
    underrun_ms: f64,
}

fn heard(got: &[(Got, Instant)], turn: &str) -> Heard {
    let mut chunks = 0;
    let mut pcm = Vec::new();
    let mut first: Option<Instant> = None;
    let mut underrun_ms = 0f64;
    let mut current = false;
    for (item, at) in got {
        match item {
            Got::Text(text) if text.contains("\"audio_chunk\"") => {
                current = text.contains(&format!("\"turn_id\":\"{turn}\""));
            }
            Got::Audio(samples) if current => {
                let start = *first.get_or_insert(*at);
                let due = start + Duration::from_secs_f64(pcm.len() as f64 / 24_000.0);
                underrun_ms =
                    underrun_ms.max(at.saturating_duration_since(due).as_secs_f64() * 1000.0);
                pcm.extend_from_slice(samples);
                chunks += 1;
            }
            _ => {}
        }
    }
    Heard {
        chunks,
        samples: pcm.len(),
        rms: rms(&pcm),
        underrun_ms: (underrun_ms * 10.0).round() / 10.0,
    }
}

fn run<F, Fut>(body: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
{
    // One run at a time, so no run's timing is judged under another's load.
    let _alone = load::alone();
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

fn gap_ms(heard: &Heard, report: &RelayReport) -> f64 {
    heard
        .underrun_ms
        .max(f64::from(report.jitter.longest_fill_run) * 20.0)
}

fn receipt_line(run: &str, heard: &Heard, report: &RelayReport, counts: &ServeCounts) -> String {
    let j = &report.jitter;
    format!(
        "reach-v4: {{\"iroh\":\"1.7.0\",\"run\":\"{run}\",\"via\":\"{}\",\"started\":\"{:?}\",\"down\":\"{:?}\",\
         \"up\":\"{:?}\",\"chunks\":{},\"samples\":{},\"underrun_ms\":{},\"gap_ms\":{},\"released\":{},\"decoded\":{},\
         \"fec_recovered\":{},\"concealed\":{},\"late\":{},\"stale\":{},\"duplicate\":{},\"longest_fill_run\":{},\
         \"first_depth_ms\":{},\"depth_ms\":{},\"grew\":{},\"shrank\":{},\"up_frames\":{},\"up_injected\":{},\
         \"down_injected\":{},\"down_stream\":{},\"switched_down\":{},\"resent_down\":{},\"stream_up\":{},\
         \"chunks_dropped\":{},\"chunks_padded\":{},\"load_scale\":{:.2}}}",
        report.via.unwrap_or("none"),
        report.started,
        report.down_mode,
        report.up_mode,
        heard.chunks,
        heard.samples,
        heard.underrun_ms,
        gap_ms(heard, report),
        j.released,
        j.decoded,
        j.fec_recovered,
        j.concealed,
        j.late,
        j.stale,
        j.duplicate,
        j.longest_fill_run,
        j.depth_at_first_ms,
        j.depth_ms,
        j.grew,
        j.shrank,
        report.up_frames,
        report.up_injected,
        report.down_injected,
        report.down_stream,
        counts.switched_down,
        counts.resent_down,
        counts.stream_up,
        report.chunks_dropped,
        report.chunks_padded,
        load::scale_now(),
    )
}

/// The whole reply arrived as the gateway cut it, with comparable energy (two Opus legs keep the signal).
fn assert_whole(run: &str, heard: &Heard) {
    assert_eq!(
        heard.chunks, REPLY_CHUNKS,
        "{run}: every audio_chunk arrives"
    );
    assert_eq!(
        heard.samples,
        REPLY_CHUNKS * REPLY_CHUNK,
        "{run}: each with exactly its byte_len"
    );
    let ratio = heard.rms / rms(&speech_like(REPLY_CHUNKS * REPLY_CHUNK, 0));
    assert!((0.3..=1.7).contains(&ratio), "{run}: rms ratio {ratio:.2}");
}

/// (a): one path, 2 % loss both ways. Turn 1 arrives whole with no gap over 60 ms. Turn 2 is cut by `audio_reset`
/// 300 ms in and turn 3 follows: after the reset, no audio of turn 2 reaches the loopback client.
async fn lossy(name: &'static str, relay_only: bool) -> String {
    let stall = load::Stall::watch();
    let mut gateway = FakeGateway::spawn().await;
    let rig = Rig::new(name, relay_only, gateway.addr).await;
    let client = rig.client(&format!("{name} client")).await;
    let inject = Inject {
        loss_pct: 2.0,
        seed: 0x5eed_0000 + u64::from(relay_only),
        cut_down_after: None,
        cut_up_after: None,
        cut_up_first: None,
    };
    let (addr, done) = spawn_relay(client, rig.voice_addr(), inject, true).await;
    let mut loopback = LoopbackClient::connect(addr).await;
    gateway.hear(UTTERANCE).await;
    gateway.reply("t-1", REPLY_CHUNKS, true);
    let turn1 = loopback.until("turn_audio_completed").await;

    gateway.reply("t-2", REPLY_CHUNKS, false);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let reset = r#"{"type":"audio_reset","reason":"barge_in"}"#;
    gateway.say.send(Say::Text(reset.to_string())).unwrap();
    gateway.reply("t-3", 10, true);
    let turn23 = loopback.until("turn_audio_completed").await;
    loopback.close();
    let (report, rows) = tokio::time::timeout(WAIT, done).await.unwrap().unwrap();
    let counts = rig.counts();

    let one = heard(&turn1, "t-1");
    let line = receipt_line(name, &one, &report, &counts);
    println!("{line}");
    for row in &rows {
        println!("reach-v4-row: {row}");
    }
    assert_whole(name, &one);
    // Every reply's first audio waited the path's start depth (40 ms direct, 60 ms relayed) before it
    // went down the loopback: the client plays nothing before the jitter buffer's slot 0 is due.
    let starts: Vec<ReplyStart> = rows.iter().filter_map(|r| ReplyStart::parse(r)).collect();
    assert!(
        starts.len() >= 2,
        "{name}: a reply_start row per reply with audio: {rows:?}"
    );
    let start_ms = Depths::for_via(report.via).start_ms;
    // The first reply starts at the path's depth; a later one at whatever the jitter rule's adaptive depth has moved
    // it to.
    assert_eq!(starts[0].depth_ms, start_ms, "{name}: {}", starts[0].row());
    for start in &starts {
        assert!(
            start.honored(),
            "{name}: the first chunk skipped the start depth: {}",
            start.row()
        );
    }
    let (allowed, stalled) = (stall.allowed(GAP_MAX_MS, GAP_SLACK_MS), stall.worst_ms());
    println!(
        "reach-v4-stall: {{\"run\":\"{name}\",\"stall_ms\":{stalled},\"allowed_ms\":{allowed}}}"
    );
    let gap = gap_ms(&one, &report);
    assert!(
        gap <= allowed,
        "{name}: a {gap} ms gap, over {allowed} ms (the host stalled {stalled} ms): {line}"
    );
    // The seed loses the same frames every run (`Inject::drops`). Only a host that stalled the reply's datagrams
    // onto the stream before the first of them left none to drop; nothing else excuses a run that lost nothing.
    let moved = stalled >= STALL_SEEN_MS && report.switches.iter().any(|s| s.dir == Dir::Down);
    assert!(report.up_injected > 0, "{line}");
    assert!(
        report.down_injected > 0 || moved,
        "{name}: {stalled} ms: {line}"
    );

    let reset_at = turn23
        .iter()
        .position(|(g, _)| matches!(g, Got::Text(t) if t == reset))
        .expect("the reset reaches the loopback client");
    let stale = turn23[reset_at..]
        .iter()
        .filter(|(g, _)| matches!(g, Got::Text(t) if t.contains("\"audio_chunk\"") && t.contains("\"t-2\"")))
        .count();
    assert_eq!(
        stale, 0,
        "{name}: no audio of the reset reply after the reset"
    );
    let three = heard(&turn23[reset_at..], "t-3");
    assert_eq!(three.chunks, 10, "{name}: the next reply arrives whole");
    assert!(
        report.chunks_dropped > 0,
        "{name}: the reset dropped held chunks: {line}"
    );
    assert_eq!(counts.sessions, 1);
    rig.helper.shutdown().await;
    line
}

/// (a) The loopback round trip under 2 % loss, relayed and with direct addresses kept.
#[test]
fn a_loopback_client_hears_the_reply_under_two_percent_loss_without_a_stale_frame() {
    run(|| async {
        // One after the other: joined, each rig's codec and relay work was the other's load.
        let relayed = lossy("lossy-relayed", true).await;
        let direct = lossy("lossy-direct", false).await;
        assert!(relayed.contains("\"via\":\"relay\""), "{relayed}");
        assert!(!direct.is_empty());
    });
}

/// (b) Every reply datagram after the 30th is cut, mid-reply. The relay asks for the media stream after 100 ms
/// without one, the helper resends what it holds and carries on, and the turn finishes on the same connection.
#[test]
fn cutting_datagrams_mid_reply_finishes_the_turn_on_the_media_stream() {
    run(|| async {
        let stall = load::Stall::watch();
        let mut gateway = FakeGateway::spawn().await;
        let rig = Rig::new("cut", true, gateway.addr).await;
        let client = rig.client("cut client").await;
        let inject = Inject {
            cut_down_after: Some(30),
            ..Inject::default()
        };
        let (addr, done) = spawn_relay(client, rig.voice_addr(), inject, true).await;
        let mut loopback = LoopbackClient::connect(addr).await;
        gateway.hear(UTTERANCE).await;
        gateway.reply("t-1", REPLY_CHUNKS, true);
        let turn = loopback.until("turn_audio_completed").await;
        loopback.close();
        let (report, rows) = tokio::time::timeout(WAIT, done).await.unwrap().unwrap();
        let counts = rig.counts();
        let one = heard(&turn, "t-1");
        let line = receipt_line("cut", &one, &report, &counts);
        println!("{line}");
        for row in &rows {
            println!("reach-v4-row: {row}");
        }
        assert_whole("cut", &one);
        assert_eq!(report.down_mode, Media::Stream, "{line}");
        assert!(report.switches.iter().any(|s| s.dir == Dir::Down), "{line}");
        assert!(
            rows.iter().any(|r| r == "media_mode dir=down to=stream"),
            "{rows:?}"
        );
        assert_eq!(counts.switched_down, 1, "{line}");
        assert!(report.down_stream > 0, "{line}");
        assert_eq!(
            counts.sessions, 1,
            "no redial: one session carried the turn"
        );
        let allowed = stall.allowed(CUT_GAP_MAX_MS, CUT_GAP_SLACK_MS);
        let gap = gap_ms(&one, &report);
        assert!(gap <= allowed, "a {gap} ms gap, over {allowed} ms: {line}");
        rig.helper.shutdown().await;
    });
}

/// (c) A peer that cannot carry datagrams is accepted in stream mode and its turn is carried both ways.
#[test]
fn a_peer_without_datagrams_starts_in_stream_mode_and_is_carried() {
    run(|| async {
        let stall = load::Stall::watch();
        let mut gateway = FakeGateway::spawn().await;
        let rig = Rig::new("streams", true, gateway.addr).await;
        let client = rig.client("streams client").await;
        let (addr, done) = spawn_relay(client, rig.voice_addr(), Inject::default(), false).await;
        let mut loopback = LoopbackClient::connect(addr).await;
        gateway.hear(UTTERANCE).await;
        gateway.reply("t-1", REPLY_CHUNKS, true);
        let turn = loopback.until("turn_audio_completed").await;
        loopback.close();
        let (report, rows) = tokio::time::timeout(WAIT, done).await.unwrap().unwrap();
        let counts = rig.counts();
        let one = heard(&turn, "t-1");
        let line = receipt_line("streams", &one, &report, &counts);
        println!("{line}");
        for row in &rows {
            println!("reach-v4-row: {row}");
        }
        assert_eq!(report.started, Media::Stream, "{line}");
        assert_whole("streams", &one);
        assert!(counts.stream_up > 0 && counts.stream_down > 0, "{counts:?}");
        assert!(
            report.switches.is_empty(),
            "it started on the streams: {line}"
        );
        let allowed = stall.allowed(GAP_MAX_MS, GAP_SLACK_MS);
        let gap = gap_ms(&one, &report);
        assert!(gap <= allowed, "a {gap} ms gap, over {allowed} ms: {line}");
        rig.helper.shutdown().await;
    });
}

/// A burst: a Client Core that sends its mic backlog faster than real time (the phone core's first
/// test fed 1 s at 4x and the gateway heard 11 040 of 24 000 samples). 1 s of speech in 1 000-sample chunks at 4x real
/// time, and as one back-to-back burst: the relay and the bridge hand the gateway the whole second. Prints one
/// `reach-burst:` line per pace.
#[test]
fn a_mic_backlog_faster_than_real_time_reaches_the_gateway_whole() {
    run(|| async {
        for (name, gap_us) in [("relay-4x", 10_417u64), ("relay-burst", 0)] {
            let mut gateway = FakeGateway::spawn().await;
            let rig = Rig::new(name, true, gateway.addr).await;
            let client = rig.client(&format!("{name} client")).await;
            let (addr, done) = spawn_relay(client, rig.voice_addr(), Inject::default(), true).await;
            let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/"))
                .await
                .unwrap();
            let hello = r#"{"type":"hello","client":"reach burst test","protocol_version":5}"#;
            ws.send(Message::Text(hello.into())).await.unwrap();
            let speech = speech_like(UTTERANCE, 0);
            for chunk in speech.chunks(1_000) {
                ws.send(Message::Binary(pcm_bytes(chunk).into()))
                    .await
                    .unwrap();
                if gap_us > 0 {
                    tokio::time::sleep(Duration::from_micros(gap_us)).await;
                }
            }
            let mut heard = 0usize;
            while let Ok(Some(n)) =
                tokio::time::timeout(Duration::from_millis(1_500), gateway.heard.recv()).await
            {
                heard += n;
            }
            let _closed = ws.close(None).await;
            let (report, _rows) = tokio::time::timeout(WAIT, done).await.unwrap().unwrap();
            let counts = rig.counts();
            println!(
                "reach-burst: {{\"pace\":\"{name}\",\"samples_sent\":{UTTERANCE},\"samples_heard\":{heard},\"relay_up_frames\":{},\"up_mode\":\"{:?}\",\"helper_up_frames\":{},\"concealed_up\":{},\"late_up\":{},\"stream_up\":{}}}",
                report.up_frames,
                report.up_mode,
                counts.up_frames,
                counts.concealed_up,
                counts.late_up,
                counts.stream_up
            );
            assert_eq!(heard, UTTERANCE, "{name}: {report:?} {counts:?}");
            rig.helper.shutdown().await;
        }
    });
}

#[test]
fn text_completion_mid_reply_preserves_later_pcm_over_the_real_transport() {
    run(|| async {
        let mut gateway = FakeGateway::spawn().await;
        let rig = Rig::new("text-complete", true, gateway.addr).await;
        let client = rig.client("text complete client").await;
        let (addr, done) = spawn_relay(client, rig.voice_addr(), Inject::default(), true).await;
        let mut loopback = LoopbackClient::connect(addr).await;
        gateway.hear(UTTERANCE).await;
        gateway
            .say
            .send(Say::Text(
                r#"{"type":"turn_started","turn_id":"t-1"}"#.into(),
            ))
            .unwrap();
        for index in 0..REPLY_CHUNKS {
            let pcm = speech_like(REPLY_CHUNK, index * REPLY_CHUNK);
            gateway
                .say
                .send(Say::Audio(audio_chunk("t-1", index, pcm.len()), pcm))
                .unwrap();
            if index == 2 {
                gateway
                    .say
                    .send(Say::Text(
                        r#"{"type":"turn_completed","turn_id":"t-1"}"#.into(),
                    ))
                    .unwrap();
            }
        }
        gateway
            .say
            .send(Say::Text(
                r#"{"type":"turn_audio_completed","turn_id":"t-1","asked_question":false}"#.into(),
            ))
            .unwrap();
        let got = loopback.until("turn_audio_completed").await;
        loopback.close();
        let (report, _) = tokio::time::timeout(WAIT, done).await.unwrap().unwrap();
        rig.helper.shutdown().await;
        let pcm: Vec<i16> = got
            .iter()
            .filter_map(|(item, _)| match item {
                Got::Audio(samples) => Some(samples.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect();
        assert_eq!(
            pcm.len(),
            REPLY_CHUNKS * REPLY_CHUNK,
            "the whole reply reaches the client"
        );
        assert!(
            rms(&pcm[10 * REPLY_CHUNK..]) > 500.0,
            "later speech must not become padded silence"
        );
        assert_eq!(
            report.chunks_padded, 0,
            "no premature epoch end: {report:?}"
        );
        assert!(got.iter().any(
            |(item, _)| matches!(item, Got::Text(text) if text.contains("\"turn_completed\""))
        ));
    });
}

/// A node of the fault carrier: an endpoint with no IP and no relay transport, so every packet it sends or hears
/// passes through `net`.
async fn fault_endpoint(net: &fault_net::FaultNet, node: u64) -> Endpoint {
    reach_iroh::bind_on_carrier(SecretKey::generate(), net.transport(node))
        .await
        .unwrap()
}

/// What one turn over the fault carrier came to.
struct Faulted {
    line: String,
    heard: Heard,
    report: RelayReport,
    counts: ServeCounts,
    /// What the link did to the packets the helper's endpoint sent.
    down: reach_kit::fault::Counts,
}

/// The kit's fault rule: one voice turn, the real bridge and the real client relay, with every packet
/// between their two endpoints passed through `profile` below QUIC. With `dark`, the link also loses everything
/// for that long, starting 600 ms into the reply. The turn must finish: `until` gives up after [`WAIT`].
async fn faulted(name: &'static str, profile: Profile, dark: Option<Duration>) -> Faulted {
    let mut gateway = FakeGateway::spawn().await;
    let net = fault_net::FaultNet::new(profile);
    let handler = VoiceHandler::new(gateway.addr);
    let stats = handler.stats();
    let server = fault_endpoint(&net, 0).await;
    let helper = net.addr(server.id(), 0);
    let router = Router::builder(server).accept(VOICE_ALPN, handler).spawn();
    let client = fault_endpoint(&net, 1).await;

    let (addr, done) = spawn_relay(client, helper, Inject::default(), true).await;
    let mut loopback = LoopbackClient::connect(addr).await;
    gateway.hear(UTTERANCE).await;
    gateway.reply("t-1", REPLY_CHUNKS, true);
    if let Some(dark) = dark {
        tokio::time::sleep(Duration::from_millis(600)).await;
        net.black_out(dark);
    }
    let turn = loopback.until("turn_audio_completed").await;
    loopback.close();
    let (report, rows) = tokio::time::timeout(WAIT, done).await.unwrap().unwrap();
    let counts = stats.counts();
    let heard = heard(&turn, "t-1");
    let (up, down) = (net.counts(1), net.counts(0));
    let line = format!(
        "reach-fault: {{\"run\":\"{name}\",\"turns_lost\":0,\"chunks\":{},\"samples\":{},\"down\":\"{:?}\",\"up\":\"{:?}\",\
         \"switches\":{},\"concealed\":{},\"fec_recovered\":{},\"longest_fill_run\":{},\"gap_ms\":{},\
         \"packets_down\":{},\"lost_down\":{},\"dark_down\":{},\"duplicated_down\":{},\"reordered_down\":{},\
         \"packets_up\":{},\"lost_up\":{},\"dark_up\":{},\"load_scale\":{:.2}}}",
        heard.chunks,
        heard.samples,
        report.down_mode,
        report.up_mode,
        report.switches.len(),
        report.jitter.concealed,
        report.jitter.fec_recovered,
        report.jitter.longest_fill_run,
        gap_ms(&heard, &report),
        down.sent,
        down.lost,
        down.lost_in_outage,
        down.duplicated,
        down.reordered,
        up.sent,
        up.lost,
        up.lost_in_outage,
        load::scale_now(),
    );
    println!("{line}");
    for row in &rows {
        println!("reach-fault-row: {name}: {row}");
    }
    let _stopped = router.shutdown().await;
    Faulted {
        line,
        heard,
        report,
        counts,
        down,
    }
}

/// The kit's fault rule, the outage: the link goes dark for 300 ms in the middle of the reply. The turn finishes on
/// the same session, with every chunk.
#[test]
fn a_voice_turn_survives_a_300_ms_outage_below_quic() {
    run(|| async {
        let got = faulted(
            "outage-300ms",
            Profile::default(),
            Some(Duration::from_millis(300)),
        )
        .await;
        assert!(got.down.lost_in_outage > 0, "{}", got.line);
        assert_eq!(got.heard.chunks, REPLY_CHUNKS, "{}", got.line);
        assert_eq!(
            got.heard.samples,
            REPLY_CHUNKS * REPLY_CHUNK,
            "{}",
            got.line
        );
        assert_eq!(got.counts.sessions, 1, "no redial: {}", got.line);
        assert_eq!(got.report.started, Media::Datagram, "{}", got.line);
        // The fallback itself: 100 ms without a reply datagram moved the reply onto its media stream.
        assert_eq!(got.report.down_mode, Media::Stream, "{}", got.line);
        assert!(
            got.report.switches.iter().any(|s| s.dir == Dir::Down),
            "{}",
            got.line
        );
        assert_eq!(got.counts.switched_down, 1, "{}", got.line);
    });
}

/// The kit's fault rule, the bad link: loss, duplicates, reordering, delay and jitter both ways, below QUIC. The turn
/// finishes with every chunk.
#[test]
fn a_voice_turn_finishes_on_a_link_that_loses_repeats_and_reorders() {
    run(|| async {
        let profile = Profile {
            seed: 0x0fa1_7001,
            loss_ppm: ppm(3.0),
            duplicate_ppm: ppm(1.0),
            reorder_ppm: ppm(2.0),
            reorder_by: Duration::from_millis(30),
            delay: Duration::from_millis(20),
            jitter: Duration::from_millis(10),
            ..Profile::default()
        };
        let got = faulted("bad-link", profile, None).await;
        assert!(got.down.lost > 0 && got.down.reordered > 0, "{}", got.line);
        assert_eq!(got.heard.chunks, REPLY_CHUNKS, "{}", got.line);
        assert_eq!(
            got.heard.samples,
            REPLY_CHUNKS * REPLY_CHUNK,
            "{}",
            got.line
        );
        assert_eq!(got.counts.sessions, 1, "no redial: {}", got.line);
    });
}
