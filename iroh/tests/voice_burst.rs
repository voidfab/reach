//! A push-to-talk hold spoken while its link was dialing goes up as one burst the moment the voice
//! session is open: the held speech as microphone datagrams, then the relay's `mic_mark` and the `vad_hint` that ends
//! the hold on the control stream. In 3 of 445 loaded runs of the phone's rig tests the helper took
//! none (or part) of such a burst's datagrams off the connection while its control frames arrived, and the gateway
//! read the hold's end without its words. Datagrams are never resent.
//!
//! These tests carry that burst through Vulpine's own client relay and the real helper on loopback, with the phone
//! rig's endpoints: no relay server, and a freshly bound client endpoint that knows the helper by its IPv4 loopback
//! address only (the phone's link binds one per dial, so the connection opens and closes paths to the helper's other
//! addresses right as the burst leaves). The relay's own loss injection stands in for a lost flight of packets; a
//! loaded loop meets the real one.
//!
//! Each state root lives under the crate's short relative `.t` folder (never the system temp folder). Nothing leaves
//! the machine and nothing is audible: the signal is a generated tone.
#![cfg(feature = "voice")]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, RelayMap};
use reach_iroh::helper::{pair, Helper, HelperOptions, Targets};
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::session::IrohSession;
use reach_iroh::voice::client::{relay, Inject, RelayOptions, RelayReport};
use reach_iroh::voice::jitter::Depths;
use reach_iroh::voice::opus::FRAME;
use reach_iroh::voice::{Hello, ServeCounts, VoiceSession, VOICE_ALPN};
use reach_iroh::{bind_with_key, EndpointPlan};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

/// The stack of the test's threads (debug builds of the codec are stack hungry).
const STACK: usize = 16 << 20;
/// A held burst as the phone's longest cold hold sends it: the two-second preconnect window and the release's
/// 600 ms quiet tail, 130 frames.
const BURST: usize = 130;
const HELLO: &str = r#"{"type":"hello","client":"reach burst test","protocol_version":5}"#;
const END: &str = r#"{"type":"vad_hint","speaking":false,"confidence":null}"#;
const DEADLINE: Duration = Duration::from_secs(60);
/// How long a hold may take to reach the gateway (a loaded host, load average over 100, took 9 s).
const WAIT: Duration = Duration::from_secs(20);
/// Holds at once in one run of the loaded test, each its own helper and phone, as the phone's rig suite runs them.
const HOLDS: usize = 6;

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("vb{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The phone rig's endpoints: no relay at all, direct paths on.
fn plan() -> EndpointPlan {
    EndpointPlan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::default(),
        relay_only: false,
        alpns: Vec::new(),
    }
}

/// What the fake gateway heard: the samples in hand when the hold's end arrived, and in all.
#[derive(Debug, Default)]
struct Heard {
    samples: usize,
    at_end: Option<usize>,
}

/// A loopback WebSocket server standing in for the gateway: it counts PCM samples and notes the hold's end.
async fn fake_gateway(heard: Arc<Mutex<Heard>>, ended: mpsc::Sender<()>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let heard = heard.clone();
            let ended = ended.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    match msg {
                        Message::Binary(bytes) => heard.lock().unwrap().samples += bytes.len() / 2,
                        Message::Text(text) if text.as_str() == END => {
                            let mut h = heard.lock().unwrap();
                            h.at_end = Some(h.samples);
                            let _sent = ended.try_send(());
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            });
        }
    });
    addr
}

/// A generated tone: speech is not needed to count frames.
fn tone(samples: usize) -> Vec<u8> {
    (0..samples)
        .flat_map(|n| (((n as f32 * 0.07).sin() * 6_000.0) as i16).to_le_bytes())
        .collect()
}

/// What one hold left behind.
struct Hold {
    heard: Heard,
    counts: ServeCounts,
    report: Option<RelayReport>,
    note: String,
}

/// One cold hold through the relay: the gateway host's helper and a fake gateway, a phone paired with it, then a fresh phone
/// endpoint that dials, and a loopback Client Core that sends the hello, the whole held burst in one frame and the
/// hold's end the moment the session is open.
async fn cold_hold(name: &str, inject: Inject) -> Hold {
    hold(name, inject, true).await
}

/// [`cold_hold`], or (`send_end` false) the same burst with no control frame behind it: the words of a follow-up
/// window, whose end nothing says. The hold is then done when the gateway has heard every sample (or after [`WAIT`]).
async fn hold(name: &str, inject: Inject, send_end: bool) -> Hold {
    let heard = Arc::new(Mutex::new(Heard::default()));
    let (ended_tx, mut ended) = mpsc::channel(1);
    let gateway = fake_gateway(heard.clone(), ended_tx).await;
    let store = Store::open(&scratch(name)).unwrap();
    let options = HelperOptions {
        targets: Targets {
            ws: Some(gateway),
            ..Targets::default()
        },
        voice: true,
        ..HelperOptions::default()
    };
    let helper = Helper::spawn_opts(store.clone(), store.secret_key().unwrap(), plan(), options)
        .await
        .unwrap();
    let port = helper
        .endpoint()
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .map(|addr| addr.port())
        .unwrap();
    let addr = EndpointAddr::new(helper.endpoint().id())
        .with_ip_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));

    let phone = Store::open(&scratch(&format!("{name}-phone"))).unwrap();
    let pairing = bind_with_key(plan(), phone.secret_key().unwrap())
        .await
        .unwrap();
    let grants = Grants::from_words(Role::Client, &["voice"]).unwrap();
    let invitation = Invitation {
        token: store
            .mint_as("burst phone", Role::Client, grants, now_secs())
            .unwrap(),
        gateway: addr.clone(),
    };
    pair(&pairing, &phone, &invitation).await.unwrap();
    pairing.close().await;

    // The phone's link binds a fresh endpoint for each dial (`endpoint_bound` in its legs).
    let began = Instant::now();
    let client = bind_with_key(plan(), phone.secret_key().unwrap())
        .await
        .unwrap();
    let conn = client
        .connect(addr, VOICE_ALPN)
        .await
        .expect("the helper answers the dial");
    let events = Arc::new(Mutex::new(Vec::<String>::new()));
    let watch = {
        let (events, conn) = (events.clone(), conn.clone());
        tokio::spawn(async move {
            let mut stream = conn.path_events();
            while let Some(event) = stream.next().await {
                let at = began.elapsed().as_millis();
                let word = format!("{event:?}");
                let word = word
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .to_string();
                events.lock().unwrap().push(format!("{at}ms {word}"));
            }
        })
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = listener.local_addr().unwrap();
    let (done_tx, done) = oneshot::channel();
    let relayed = {
        let conn = conn.clone();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let session = VoiceSession::open(Arc::new(IrohSession::new(conn)), &Hello::default())
                .await
                .unwrap();
            let via = session.path().via;
            let options = RelayOptions {
                depths: Depths::for_via(via),
                inject,
            };
            let report = relay(tcp, session, via, options, |_| {}).await;
            let _sent = done_tx.send(report.ok());
        })
    };
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{local}/"))
        .await
        .unwrap();
    ws.send(Message::Text(HELLO.into())).await.unwrap();
    let burst_at = began.elapsed().as_millis();
    ws.send(Message::Binary(tone(BURST * FRAME).into()))
        .await
        .unwrap();
    if send_end {
        ws.send(Message::Text(END.into())).await.unwrap();
    }
    let got_end = if send_end {
        tokio::time::timeout(WAIT, ended.recv()).await.is_ok()
    } else {
        let all = BURST * FRAME;
        let until = Instant::now() + WAIT;
        while heard.lock().unwrap().samples < all && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        heard.lock().unwrap().samples >= all
    };
    let end_ms = began.elapsed().as_millis() - burst_at;
    let counts = helper.voice_counts().unwrap_or_default();
    // Frames that came after the end were late, not lost: count what the helper took 2 s later.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let fresh_later = helper.voice_counts().unwrap_or_default().fresh;
    let stats = conn.stats();
    let _closed = ws.close(None).await;
    let report = tokio::time::timeout(WAIT, done)
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();
    relayed.abort();
    watch.abort();
    let note = format!(
        "burst at {burst_at} ms; end {} {end_ms} ms after; helper fresh={} fresh_2s_later={fresh_later} stale={} late_up={} up_frames={} \
         concealed_up={} stream_up={} switched_up={}; relay {:?}; client udp_tx={} sent_packets={} lost_packets={} \
         datagram_frames_tx={}; \
         paths {:?}",
        if got_end { "arrived" } else { "never arrived" },
        counts.fresh,
        counts.stale,
        counts.late_up,
        counts.up_frames,
        counts.concealed_up,
        counts.stream_up,
        counts.switched_up,
        report.as_ref().map(|r| (r.up_frames, r.up_injected, r.up_resent, r.up_mode)),
        stats.udp_tx.datagrams,
        stats.sent_packets,
        stats.lost_packets,
        stats.frame_tx.datagram,
        events.lock().unwrap(),
    );
    conn.close(0u32.into(), b"done");
    client.close().await;
    helper.shutdown().await;
    let heard = std::mem::take(&mut *heard.lock().unwrap());
    Hold {
        heard,
        counts,
        report,
        note,
    }
}

/// Run `body` on a multi-thread runtime inside a thread with a large stack, within the deadline.
fn run<F>(body: impl FnOnce() -> F + Send + 'static)
where
    F: std::future::Future<Output = ()>,
{
    let thread = std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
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

/// The failing test: a burst whose every datagram was lost reaches the gateway whole before the hold's end. The mark names
/// 130 frames the helper never saw; it asks for them on the media stream, and the relay resends its held burst.
#[test]
fn a_burst_lost_whole_is_resent_on_the_media_stream_before_the_holds_end() {
    run(|| async {
        let inject = Inject {
            loss_pct: 100.0,
            seed: 1,
            ..Inject::default()
        };
        let hold = cold_hold("lost-whole", inject).await;
        println!("voice-burst: lost whole: {:?}; {}", hold.heard, hold.note);
        assert_eq!(
            hold.heard.at_end,
            Some(BURST * FRAME),
            "the hold's end reached the gateway without its words: {}",
            hold.note
        );
        assert_eq!(hold.counts.fresh, BURST as u64, "{}", hold.note);
        assert_eq!(hold.counts.stream_up, BURST as u64, "{}", hold.note);
        let report = hold.report.expect("the relay reported");
        assert_eq!(report.up_resent, BURST as u64, "{}", hold.note);
    });
}

/// The failing test: a burst whose tail was lost (its first 40 datagrams came, the other 90 never did) reaches the gateway
/// whole: the helper's stall watch asks from the first frame it lacks, and the relay still holds it.
#[test]
fn a_burst_whose_tail_was_lost_is_resent_from_the_first_frame_the_helper_lacks() {
    run(|| async {
        let inject = Inject {
            cut_up_after: Some(40),
            ..Inject::default()
        };
        let hold = cold_hold("lost-tail", inject).await;
        println!("voice-burst: lost tail: {:?}; {}", hold.heard, hold.note);
        assert_eq!(
            hold.heard.at_end,
            Some(BURST * FRAME),
            "the hold's end reached the gateway with its tail missing: {}",
            hold.note
        );
        assert_eq!(hold.counts.concealed_up, 0, "{}", hold.note);
        let report = hold.report.expect("the relay reported");
        // From the first frame the helper lacks: the 90 that were cut, or (a helper starved for over its 300 ms stall
        // wait with the first datagrams still unread, 4 of 200 loaded loops) a few more it already held: those come
        // twice and are dropped late. Never fewer than the 90 it lacked.
        assert!(
            (BURST as u64 - 40..BURST as u64).contains(&report.up_resent),
            "{}",
            hold.note
        );
    });
}

/// The failing test: a burst whose head was lost (its first 40 datagrams never came, the other 90 did): the uplink, which
/// expects the session's mic from seq 0, holds the 90, asks for the head on the media stream, and hands the gateway
/// all 130 in order. Before, it started at the first frame that arrived and the head was never missed. The loaded
/// loop's short holds were this shape (the helper's uplink reached the mark with nothing concealed, 15 to 39 frames
/// short).
#[test]
fn a_burst_whose_head_was_lost_is_resent_and_heard_in_order() {
    run(|| async {
        let inject = Inject {
            cut_up_first: Some(40),
            ..Inject::default()
        };
        let hold = cold_hold("lost-head", inject).await;
        println!("voice-burst: lost head: {:?}; {}", hold.heard, hold.note);
        assert_eq!(
            hold.heard.at_end,
            Some(BURST * FRAME),
            "the hold's end reached the gateway with its head missing: {}",
            hold.note
        );
        // The ask names the hole (frames 0 to 40, the first the helper holds), so the 90 it held are not sent
        // again: no late copy, none of the 130 concealed, and the relay resent 40 frames, not 130.
        assert_eq!(hold.counts.concealed_up, 0, "{}", hold.note);
        assert_eq!(hold.counts.up_frames, BURST as u64, "{}", hold.note);
        assert_eq!(hold.counts.late_up, 0, "{}", hold.note);
        let report = hold.report.expect("the relay reported");
        assert_eq!(report.up_resent, 40, "{}", hold.note);
    });
}

/// The failing test: the words of a follow-up window have no control frame behind them, so no `mic_mark` told the helper
/// they were lost: a window's burst lost whole was never missed. The relay now writes a mark every 500 ms of mic, the
/// helper sees it names frames that never came, and asks for them on the media stream.
#[test]
fn words_lost_whole_with_no_control_frame_behind_them_are_resent() {
    run(|| async {
        let inject = Inject {
            loss_pct: 100.0,
            seed: 1,
            ..Inject::default()
        };
        let hold = hold("window-lost", inject, false).await;
        println!("voice-burst: window lost: {:?}; {}", hold.heard, hold.note);
        assert_eq!(
            hold.heard.samples,
            BURST * FRAME,
            "the words never reached the gateway: {}",
            hold.note
        );
        let report = hold.report.expect("the relay reported");
        assert_eq!(report.up_resent, BURST as u64, "{}", hold.note);
    });
}

/// The loaded probe: six cold holds at once, no loss injected. Under a loaded host flights of the burst's packets
/// are lost on loopback (before the fix, 39 of 300 runs at 6 copies beside 12 busy processes had a hold reach the
/// gateway short: the client counting lost packets, the helper missing the burst's head, tail or all of it); every
/// hold must reach the gateway whole. It only means something under load, and at a load average over 100 it can
/// still time out, so it is ignored in the suite; loop it under load with `-- --exact --ignored`.
#[test]
#[ignore = "a loaded probe: loop it under load (-- --exact --ignored)"]
fn cold_bursts_reach_the_gateway_whole() {
    run(|| async {
        let names: Vec<String> = (0..HOLDS).map(|i| format!("burst{i}")).collect();
        let holds = names.iter().map(|name| cold_hold(name, Inject::default()));
        let mut short = Vec::new();
        for hold in futures_util::future::join_all(holds).await {
            println!("voice-burst: heard {:?}; {}", hold.heard, hold.note);
            if hold.heard.at_end != Some(BURST * FRAME) {
                short.push(format!("{:?}: {}", hold.heard, hold.note));
            }
        }
        assert!(
            short.is_empty(),
            "the gateway heard a hold's end with frames missing: {short:#?}"
        );
    });
}
