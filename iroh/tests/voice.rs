//! The helper's `vulpine/voice/1`
//! bridge on one machine. Two endpoints and iroh's local test relay on loopback; the helper serves the ALPN behind the
//! accept rule and bridges each session to a fake gateway in this file (a loopback WebSocket server speaking the
//! protocol v5 frames the bridge carries: text frames both ways, PCM16 binary up, `audio_chunk` plus one binary frame
//! down). The audio is a generated speech-like signal, never a recording; nothing leaves the machine and nothing is
//! audible.
//!
//! The first failing test: a client row granted `voice` by default opens `vulpine/voice/1` and is refused at
//! the handshake; a frame of an older epoch reaches the loopback client after `audio_reset`; a brain row opens voice/1
//! and is admitted. The round-trip test prints one `reach-v3:` JSON line per path (the numbers the receipt quotes);
//! run with `--nocapture` to see them. Each state root lives under the crate's short relative `.t` folder (never the
//! system temp folder).
#![cfg(feature = "voice")]

use std::any::Any;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use iroh::endpoint::{ConnectionError, VarInt};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, RelayMap};
use reach_iroh::attest::AttestPolicy;
use reach_iroh::helper::{pair, pair_attested, Helper, HelperOptions, Targets, ROLE};
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::voice::opus::{VoiceDecoder, VoiceEncoder, FRAME};
use reach_iroh::voice::order::{MicMark, MARK_WAIT};
use reach_iroh::voice::{
    Fence, Header, Hello, Kind, Media, Verdict, VoiceError, VoiceSession, FLAG_LAST, FRAME_SAMPLES,
    VOICE_ALPN,
};
use reach_iroh::{bind_with_key, EndpointPlan};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

mod load;
mod support;
use support::SoftAttester;

const DEADLINE: Duration = Duration::from_secs(150);
const CLOSE_WITHIN: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(1500);
/// The stack of the test's threads (debug builds of the codec are stack hungry).
const STACK: usize = 16 << 20;
/// The round trip's frames per path: 30 s of speech-like signal at 20 ms.
const FRAMES: u32 = 1_500;
const FRAME_MS: Duration = Duration::from_millis(20);
/// The loopback budget, as first set: loss under 1 %, inter-arrival p95 one frame plus one frame of jitter, round trip
/// p95
/// 60 ms (the first 40 plus a decode and an encode each way and the WebSocket hop). Those are the quiet-host bounds;
/// the
/// timing ones gain their slack once per unit of load scale above 1 (`load::allowed`; the fixed bounds failed once
/// at load 14 on a 10-core host while the test passed alone, 1500/1500 frames, no loss).
const LOSS_MAX_PCT: f64 = 1.0;
const INTER_ARRIVAL_P95_MAX_MS: f64 = 40.0;
const INTER_ARRIVAL_SLACK_MS: f64 = 20.0;
const RTT_P95_MAX_MS: f64 = 60.0;
const RTT_SLACK_MS: f64 = 60.0;

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("v3{}-{n}-{name}", std::process::id()));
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

/// What the fake gateway heard from the helper.
#[derive(Debug)]
enum Heard {
    Text(String),
    Pcm(Vec<i16>),
}

/// What the test tells the fake gateway to send.
enum Say {
    Text(String),
    /// One `audio_chunk` event and its binary frame.
    Audio(Vec<i16>),
}

fn pcm_bytes(pcm: &[i16]) -> Vec<u8> {
    pcm.iter().flat_map(|s| s.to_le_bytes()).collect()
}

fn audio_chunk(index: usize, samples: usize) -> String {
    format!(
        r#"{{"type":"audio_chunk","turn_id":"t-1","index":"{index}","byte_len":{},"sample_rate_hz":24000,"channels":1}}"#,
        samples * 2
    )
}

/// A loopback WebSocket server standing in for the gateway. With `echo`, every PCM frame it hears comes straight back
/// as an `audio_chunk` and its binary frame (the round trip's far end).
struct FakeGateway {
    addr: SocketAddr,
    heard: mpsc::UnboundedReceiver<Heard>,
    say: mpsc::UnboundedSender<Say>,
}

impl FakeGateway {
    async fn spawn(echo: bool) -> FakeGateway {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (heard_tx, heard) = mpsc::unbounded_channel();
        let (say, mut say_rx) = mpsc::unbounded_channel::<Say>();
        tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let mut index = 0usize;
            loop {
                tokio::select! {
                    msg = ws.next() => {
                        let Some(Ok(msg)) = msg else { break };
                        match msg {
                            Message::Text(text) => {
                                let _sent = heard_tx.send(Heard::Text(text.as_str().to_string()));
                            }
                            Message::Binary(bytes) => {
                                let pcm: Vec<i16> = bytes
                                    .as_chunks::<2>()
                                    .0
                                    .iter()
                                    .map(|b| i16::from_le_bytes(*b))
                                    .collect();
                                if echo {
                                    ws.send(Message::Text(audio_chunk(index, pcm.len()).into())).await.unwrap();
                                    ws.send(Message::Binary(pcm_bytes(&pcm).into())).await.unwrap();
                                    index += 1;
                                }
                                let _sent = heard_tx.send(Heard::Pcm(pcm));
                            }
                            Message::Close(_) => break,
                            _ => {}
                        }
                    }
                    said = say_rx.recv() => {
                        let Some(said) = said else { break };
                        match said {
                            Say::Text(text) => ws.send(Message::Text(text.into())).await.unwrap(),
                            Say::Audio(pcm) => {
                                ws.send(Message::Text(audio_chunk(index, pcm.len()).into())).await.unwrap();
                                ws.send(Message::Binary(pcm_bytes(&pcm).into())).await.unwrap();
                                index += 1;
                            }
                        }
                    }
                }
            }
        });
        FakeGateway { addr, heard, say }
    }

    /// Everything heard until the gateway has been quiet for [`QUIET`].
    async fn drain(&mut self) -> Vec<Heard> {
        let mut out = Vec::new();
        while let Ok(Some(heard)) = tokio::time::timeout(QUIET, self.heard.recv()).await {
            out.push(heard);
        }
        out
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
    /// The gateway host's helper with `[reach] voice` as given, bridging to `gateway` (the loopback ws port).
    async fn new(name: &str, voice: bool, relay_only: bool, gateway: Option<SocketAddr>) -> Rig {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let store = Store::open(&scratch(name)).unwrap();
        let key = store.secret_key().unwrap();
        let options = HelperOptions {
            targets: Targets {
                ws: gateway,
                ..Targets::default()
            },
            voice,
            policy: AttestPolicy::unpinned(),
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

    /// A client paired under `label` with `grants`; returns its endpoint.
    async fn paired(&self, label: &str, role: Role, grants: Grants) -> Endpoint {
        assert_eq!(role, Role::Client, "a brain row pairs through paired_brain");
        let store = Store::open(&scratch(label)).unwrap();
        let key = store.secret_key().unwrap();
        let endpoint = bind_with_key(plan(&self.relays, self.relay_only), key)
            .await
            .unwrap();
        endpoint.online().await;
        let invitation = Invitation {
            token: self.store.mint_as(label, role, grants, now_secs()).unwrap(),
            gateway: self.helper.dial_addr(),
        };
        assert_eq!(pair(&endpoint, &store, &invitation).await.unwrap(), label);
        endpoint
    }

    /// A brain paired under `label` (a brain row attests).
    async fn paired_brain(&self, label: &str) -> Endpoint {
        let store = Store::open(&scratch(label)).unwrap();
        let key = store.secret_key().unwrap();
        let endpoint = bind_with_key(plan(&self.relays, self.relay_only), key)
            .await
            .unwrap();
        endpoint.online().await;
        let grants = Grants::for_role(Role::Brain);
        let invitation = Invitation {
            token: self
                .store
                .mint_as(label, Role::Brain, grants, now_secs())
                .unwrap(),
            gateway: self.helper.dial_addr(),
        };
        let attester = SoftAttester::new();
        let paired = pair_attested(&endpoint, &store, &invitation, Some(&attester)).await;
        assert_eq!(paired.unwrap(), label);
        endpoint
    }

    fn voice_addr(&self) -> EndpointAddr {
        if self.relay_only {
            self.helper.dial_addr()
        } else {
            self.helper.endpoint().addr()
        }
    }
}

/// Run a test body on a multi-thread runtime inside a thread with a large stack, within the deadline: the codec state
/// in a debug build overflows the test thread's default stack. A panic in the body fails the test.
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

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1_000_000.0).round() / 1000.0
}

fn spread(samples: &mut [f64]) -> (f64, f64, f64) {
    samples.sort_by(f64::total_cmp);
    let at = |q: f64| samples[((samples.len() as f64 - 1.0) * q).round() as usize];
    (at(0.5), at(0.95), samples[samples.len() - 1])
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

fn mic(epoch: u16, seq: u32) -> Header {
    Header {
        kind: Kind::Mic,
        flags: 0,
        epoch,
        seq,
        media_ts: seq.wrapping_mul(FRAME_SAMPLES),
    }
}

fn rms(pcm: &[i16]) -> f64 {
    if pcm.is_empty() {
        return 0.0;
    }
    (pcm.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>() / pcm.len() as f64).sqrt()
}

fn pcm_heard(heard: &[Heard]) -> usize {
    heard
        .iter()
        .map(|h| match h {
            Heard::Pcm(pcm) => pcm.len(),
            Heard::Text(_) => 0,
        })
        .sum()
}

/// One path's round trip: the client encodes FRAMES frames of the signal and sends them paced at 20 ms; the helper
/// decodes each to PCM16 for the fake gateway, which echoes it as reply audio; the helper encodes the reply and sends
/// it back; the client decodes it. Measures the round trip, the inter-arrival spread, the loss and CPU per frame.
async fn round_trip(name: &'static str, relay_only: bool) -> String {
    let gateway = FakeGateway::spawn(true).await;
    let rig = Rig::new(name, true, relay_only, Some(gateway.addr)).await;
    let client = rig
        .paired(
            &format!("{name} client"),
            Role::Client,
            Grants::for_role(Role::Client),
        )
        .await;
    let session = VoiceSession::dial(&client, rig.voice_addr(), &Hello::default())
        .await
        .unwrap();
    assert_eq!(session.accept().media, Media::Datagram);

    let receiver = session.clone();
    let recv = tokio::spawn(async move {
        let mut fence = Fence::default();
        let mut decoder = Box::new(VoiceDecoder::new().unwrap());
        let mut pcm = vec![0i16; FRAME];
        let mut decoded = Vec::with_capacity(FRAMES as usize * FRAME);
        let mut decode_ns = 0u128;
        let mut arrivals: Vec<(u32, Instant)> = Vec::with_capacity(FRAMES as usize);
        loop {
            let next = tokio::time::timeout(QUIET, receiver.recv()).await;
            let Ok(Ok((header, packet))) = next else {
                break;
            };
            let at = Instant::now();
            assert_eq!(header.kind, Kind::Reply);
            if fence.admit(&header) != Verdict::Fresh {
                continue;
            }
            let started = Instant::now();
            decoder.decode(&packet, &mut pcm).unwrap();
            decode_ns += started.elapsed().as_nanos();
            decoded.extend_from_slice(&pcm);
            arrivals.push((header.seq, at));
            if arrivals.len() == FRAMES as usize {
                break;
            }
        }
        (arrivals, fence, decoded, decode_ns)
    });

    let signal = speech_like(FRAMES as usize * FRAME, 0);
    let mut encoder = Box::new(VoiceEncoder::uplink().unwrap());
    let mut encode_ns = 0u128;
    let mut sent = Vec::with_capacity(FRAMES as usize);
    let mut tick = tokio::time::interval(FRAME_MS);
    for seq in 0..FRAMES {
        tick.tick().await;
        let frame = &signal[seq as usize * FRAME..(seq as usize + 1) * FRAME];
        let started = Instant::now();
        let packet = encoder.encode(frame).unwrap().to_vec();
        encode_ns += started.elapsed().as_nanos();
        sent.push(Instant::now());
        session.send(&mic(0, seq), &packet).unwrap();
    }
    let (arrivals, fence, decoded, decode_ns) = recv.await.unwrap();
    let path = session.path();
    let counts = rig.helper.voice_counts().expect("voice is served");

    let received = arrivals.len();
    let loss_pct = 100.0 * (FRAMES as f64 - received as f64) / FRAMES as f64;
    // With the echo, reply frame k carries mic frame k's samples (one 480-sample frame per echoed binary frame).
    let mut rtt: Vec<f64> = arrivals
        .iter()
        .filter(|(seq, _)| (*seq as usize) < sent.len())
        .map(|(seq, at)| ms(at.duration_since(sent[*seq as usize])))
        .collect();
    let mut gaps: Vec<f64> = arrivals
        .windows(2)
        .map(|w| ms(w[1].1.duration_since(w[0].1)))
        .collect();
    let (rtt_p50, rtt_p95, rtt_max) = spread(&mut rtt);
    let (ia_p50, ia_p95, ia_max) = spread(&mut gaps);
    let per_frame_us = |ns: u128, n: u64| (ns as f64 / n.max(1) as f64 / 10.0).round() / 100.0;
    let line = format!(
        "reach-v3: {{\"iroh\":\"1.7.0\",\"run\":\"{name}\",\"relay_only\":{relay_only},\"via\":\"{}\",\
         \"path_rtt_ms\":{},\"frames\":{FRAMES},\"frame_ms\":20,\"received\":{received},\"loss_pct\":{loss_pct},\
         \"stale\":{},\"helper\":{{\"up_frames\":{},\"down_frames\":{},\"concealed_up\":{},\"fec_up\":{},\
         \"decode_us_per_frame\":{},\"encode_us_per_frame\":{}}},\
         \"client\":{{\"encode_us_per_frame\":{},\"decode_us_per_frame\":{}}},\
         \"inter_arrival_ms\":{{\"p50\":{ia_p50},\"p95\":{ia_p95},\"max\":{ia_max}}},\
         \"round_trip_ms\":{{\"p50\":{rtt_p50},\"p95\":{rtt_p95},\"max\":{rtt_max}}},\
         \"rms_in\":{:.0},\"rms_out\":{:.0}}}",
        path.via.unwrap_or("none"),
        path.rtt_ms.unwrap_or_default(),
        fence.counts().stale,
        counts.up_frames,
        counts.down_frames,
        counts.concealed_up,
        counts.fec_up,
        per_frame_us(u128::from(counts.decode_ns), counts.up_frames),
        per_frame_us(u128::from(counts.encode_ns), counts.down_frames),
        per_frame_us(encode_ns, u64::from(FRAMES)),
        per_frame_us(decode_ns, received as u64),
        rms(&signal),
        rms(&decoded),
    );
    println!("{line}");
    assert!(loss_pct <= LOSS_MAX_PCT, "{name}: loss {loss_pct} %");
    let scale = load::scale_now();
    let ia_max_ms = load::allowed(INTER_ARRIVAL_P95_MAX_MS, INTER_ARRIVAL_SLACK_MS);
    assert!(
        ia_p95 <= ia_max_ms,
        "{name}: inter-arrival p95 {ia_p95} ms over {ia_max_ms} (load scale {scale:.2})"
    );
    let rtt_max_ms = load::allowed(RTT_P95_MAX_MS, RTT_SLACK_MS);
    assert!(
        rtt_p95 <= rtt_max_ms,
        "{name}: round trip p95 {rtt_p95} ms over {rtt_max_ms} (load scale {scale:.2})"
    );
    assert_eq!(fence.counts().stale, 0);
    // Two Opus legs keep the signal: the decoded reply carries comparable energy (a broken bridge gives silence).
    let ratio = rms(&decoded) / rms(&signal);
    assert!((0.4..=1.6).contains(&ratio), "{name}: rms ratio {ratio:.2}");
    session.close();
    client.close().await;
    rig.helper.shutdown().await;
    line
}

/// The receipt: a speech-like signal through the whole bridge both ways, relay-only and with direct addresses kept,
/// under the loopback budget.
#[test]
fn the_bridge_round_trips_opus_through_the_loopback_gateway() {
    run(|| async {
        let (relayed, direct) =
            tokio::join!(round_trip("relayed", true), round_trip("direct", false));
        assert!(relayed.contains("\"via\":\"relay\""), "{relayed}");
        assert!(!direct.is_empty());
    });
}

/// The first failing test: a new client row gains `voice` by default, opens `vulpine/voice/1`, and its
/// control stream reaches the loopback gateway as protocol v5 text frames both ways, byte for byte.
#[test]
fn a_new_client_row_opens_voice_and_its_control_frames_reach_the_gateway() {
    run(|| async {
        let mut gateway = FakeGateway::spawn(false).await;
        let rig = Rig::new("ctl", true, true, Some(gateway.addr)).await;
        let client = rig
            .paired("ctl client", Role::Client, Grants::for_role(Role::Client))
            .await;
        let session = VoiceSession::dial(&client, rig.voice_addr(), &Hello::default())
            .await
            .unwrap();
        let hello = r#"{"type":"hello","client":"reach test","protocol_version":5}"#;
        session.write_control(hello.as_bytes()).await.unwrap();
        let heard = gateway.drain().await;
        assert!(
            matches!(heard.as_slice(), [Heard::Text(t)] if t == hello),
            "{heard:?}"
        );
        let started = r#"{"type":"session_started","session_id":"s-1"}"#;
        gateway.say.send(Say::Text(started.to_string())).unwrap();
        let back = session.read_control().await.unwrap();
        assert_eq!(back.as_deref(), Some(started.as_bytes()));
        assert_eq!(rig.helper.voice_counts().unwrap().sessions, 1);
        session.close();
        client.close().await;
        rig.helper.shutdown().await;
    });
}

/// The Client Core's and the satellite's `start_session` always carries a top-level `voice`
/// (null, or the TTS voice it names). It reaches the gateway byte for byte, never taken for a voice-layer frame.
#[test]
fn a_start_session_naming_a_voice_reaches_the_gateway_byte_for_byte() {
    run(|| async {
        let mut gateway = FakeGateway::spawn(false).await;
        let rig = Rig::new("ctlvoice", true, true, Some(gateway.addr)).await;
        let client = rig
            .paired(
                "ctl voice client",
                Role::Client,
                Grants::for_role(Role::Client),
            )
            .await;
        let session = VoiceSession::dial(&client, rig.voice_addr(), &Hello::default())
            .await
            .unwrap();
        let unnamed = r#"{"type":"start_session","interaction_mode":"voice","agent":"fox","persona":null,"voice":null,"model":null}"#;
        let named = r#"{"type":"start_session","interaction_mode":"voice","agent":"fox","persona":null,"voice":"ryan","model":null}"#;
        session.write_control(unnamed.as_bytes()).await.unwrap();
        session.write_control(named.as_bytes()).await.unwrap();
        let heard = gateway.drain().await;
        assert!(
            matches!(heard.as_slice(), [Heard::Text(a), Heard::Text(b)] if a == unnamed && b == named),
            "{heard:?}"
        );
        session.close();
        client.close().await;
        rig.helper.shutdown().await;
    });
}

/// The second failing test: after `audio_reset`, no reply frame of the older epoch reaches the client. The gateway
/// sends 3 s of reply audio at once (TTS runs faster than real time), then resets 100 ms later and sends the next
/// reply. The helper paces the first reply (200 ms prefill, then 1.25 times real time), so the reset finds most of it
/// still queued and drops it; the next reply comes on a newer epoch.
#[test]
fn no_reply_frame_of_an_older_epoch_reaches_the_client_after_audio_reset() {
    run(|| async {
        let gateway = FakeGateway::spawn(false).await;
        let rig = Rig::new("reset", true, true, Some(gateway.addr)).await;
        let client = rig
            .paired("reset client", Role::Client, Grants::for_role(Role::Client))
            .await;
        let session = VoiceSession::dial(&client, rig.voice_addr(), &Hello::default())
            .await
            .unwrap();
        let receiver = session.clone();
        let frames = tokio::spawn(async move {
            let mut got = Vec::new();
            while let Ok(Ok((header, _packet))) = tokio::time::timeout(QUIET, receiver.recv()).await
            {
                got.push((header, Instant::now()));
            }
            got
        });
        for chunk in 0..30 {
            gateway
                .say
                .send(Say::Audio(speech_like(2_400, chunk * 2_400)))
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let reset = r#"{"type":"audio_reset","reason":"barge_in"}"#;
        gateway.say.send(Say::Text(reset.to_string())).unwrap();
        gateway.say.send(Say::Audio(speech_like(4_800, 0))).unwrap();
        gateway
            .say
            .send(Say::Text(
                r#"{"type":"turn_audio_completed","turn_id":"t-2","asked_question":false}"#
                    .to_string(),
            ))
            .unwrap();
        let mut control = Vec::new();
        while let Ok(Ok(Some(frame))) = tokio::time::timeout(QUIET, session.read_control()).await {
            control.push((String::from_utf8(frame).unwrap(), Instant::now()));
        }
        let reset_at = control
            .iter()
            .find(|(f, _)| f == reset)
            .map(|(_, at)| *at)
            .expect("the reset rides the control stream");
        let (got, arrived): (Vec<Header>, Vec<Instant>) = frames.await.unwrap().into_iter().unzip();
        let first_new = got
            .iter()
            .position(|h| h.epoch != 0)
            .expect("the next reply arrives");
        let new_epoch = got[first_new].epoch;
        assert!(new_epoch > 0);
        let old = got.iter().filter(|h| h.epoch == 0).count();
        assert!(
            got[first_new..].iter().all(|h| h.epoch == new_epoch),
            "no frame of the older epoch after the newer one: {:?}",
            got.iter().map(|h| h.epoch).collect::<Vec<_>>()
        );
        // 3 s is 150 frames. Paced, only the prefill (11 frames) and 1.25 times real time from the first frame to the
        // reset went out (plus a little for scheduling); every other frame was dropped at the reset, never sent.
        let paced_ms = reset_at.duration_since(arrived[0]).as_millis() as usize;
        let allowed = 11 + paced_ms / 16 + 5;
        assert!(
            old <= allowed,
            "{old} frames of the reset reply were sent ({allowed} allowed over {paced_ms} ms), not dropped"
        );
        let counts = rig.helper.voice_counts().unwrap();
        assert_eq!(old as u64 + counts.dropped_down, 150, "{counts:?}");
        assert!(counts.dropped_down >= 75, "{counts:?}");
        // The next reply: 200 ms (10 frames), then the lookahead flush, the last one flagged.
        let new: Vec<_> = got[first_new..].to_vec();
        assert_eq!(new.len(), 11, "{new:?}");
        assert_eq!(new.iter().map(|h| h.seq).collect::<Vec<_>>(), {
            let s = new[0].seq;
            (s..s + 11).collect::<Vec<_>>()
        });
        assert_eq!(new[0].media_ts, 0, "media_ts starts at the epoch's start");
        assert!(new[10].flags & FLAG_LAST != 0);
        session.close();
        client.close().await;
        rig.helper.shutdown().await;
    });
}

/// The helper fences the mic too: frames of an older mic epoch (a barge-in raced them) never reach the loopback
/// gateway, and they are not concealed either (they are not a gap in the newer epoch).
#[test]
fn mic_frames_of_an_older_epoch_never_reach_the_gateway() {
    run(|| async {
        let mut gateway = FakeGateway::spawn(false).await;
        let rig = Rig::new("barge", true, true, Some(gateway.addr)).await;
        let client = rig
            .paired("barge client", Role::Client, Grants::for_role(Role::Client))
            .await;
        let session = VoiceSession::dial(&client, rig.voice_addr(), &Hello::default())
            .await
            .unwrap();
        let signal = speech_like(15 * FRAME, 0);
        let mut encoder = Box::new(VoiceEncoder::uplink().unwrap());
        let order = [(3u16, 0u32..5), (2, 5..10), (3, 10..15)];
        for (epoch, seqs) in order {
            for seq in seqs {
                let frame = &signal[seq as usize * FRAME..(seq as usize + 1) * FRAME];
                let packet = encoder.encode(frame).unwrap().to_vec();
                session.send(&mic(epoch, seq), &packet).unwrap();
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
        let heard = gateway.drain().await;
        assert_eq!(pcm_heard(&heard), 10 * FRAME, "only epoch 3's ten frames");
        let counts = rig.helper.voice_counts().unwrap();
        assert_eq!(counts.stale, 5);
        assert_eq!(counts.concealed_up + counts.fec_up, 0);
        session.close();
        client.close().await;
        rig.helper.shutdown().await;
    });
}

/// A lost uplink frame is waited for at most one frame, then rebuilt from the next frame's FEC or concealed, so
/// the gateway still hears every 20 ms of the stream.
#[test]
fn a_lost_mic_frame_is_filled_and_the_stream_keeps_its_length() {
    run(|| async {
        let mut gateway = FakeGateway::spawn(false).await;
        let rig = Rig::new("gap", true, true, Some(gateway.addr)).await;
        let client = rig
            .paired("gap client", Role::Client, Grants::for_role(Role::Client))
            .await;
        let session = VoiceSession::dial(&client, rig.voice_addr(), &Hello::default())
            .await
            .unwrap();
        let signal = speech_like(20 * FRAME, 0);
        let mut encoder = Box::new(VoiceEncoder::uplink().unwrap());
        for seq in 0..20u32 {
            let frame = &signal[seq as usize * FRAME..(seq as usize + 1) * FRAME];
            let packet = encoder.encode(frame).unwrap().to_vec();
            if seq != 7 {
                session.send(&mic(0, seq), &packet).unwrap();
            }
            tokio::time::sleep(FRAME_MS).await;
        }
        let heard = gateway.drain().await;
        assert_eq!(
            pcm_heard(&heard),
            20 * FRAME,
            "seq 7 is filled, not skipped"
        );
        let counts = rig.helper.voice_counts().unwrap();
        assert_eq!(counts.concealed_up + counts.fec_up, 1, "{counts:?}");
        assert_eq!(counts.up_frames, 20);
        session.close();
        client.close().await;
        rig.helper.shutdown().await;
    });
}

/// A burst: a phone that reconnects sends its mic backlog faster than real time. 50 frames (1 s) at
/// 4x real time (5 ms apart) and at 20x (1 ms apart) over datagrams: the bridge hands the gateway the whole second,
/// each frame decoded, none concealed. Prints one `reach-burst:` line per pace.
#[test]
fn a_mic_burst_at_four_times_real_time_reaches_the_gateway_whole() {
    run(|| async {
        for (name, gap_ms) in [("4x", 5u64), ("20x", 1)] {
            let mut gateway = FakeGateway::spawn(false).await;
            let rig = Rig::new(&format!("burst{name}"), true, true, Some(gateway.addr)).await;
            let client = rig
                .paired("burst client", Role::Client, Grants::for_role(Role::Client))
                .await;
            let session = VoiceSession::dial(&client, rig.voice_addr(), &Hello::default())
                .await
                .unwrap();
            let signal = speech_like(50 * FRAME, 0);
            let mut encoder = Box::new(VoiceEncoder::uplink().unwrap());
            let packets: Vec<Vec<u8>> = (0..50usize)
                .map(|i| {
                    encoder
                        .encode(&signal[i * FRAME..(i + 1) * FRAME])
                        .unwrap()
                        .to_vec()
                })
                .collect();
            for (seq, packet) in (0u32..).zip(&packets) {
                session.send(&mic(0, seq), packet).unwrap();
                tokio::time::sleep(Duration::from_millis(gap_ms)).await;
            }
            let heard = gateway.drain().await;
            let counts = rig.helper.voice_counts().unwrap();
            println!(
                "reach-burst: {{\"pace\":\"{name}\",\"sent\":50,\"samples\":{},\"up_frames\":{},\"concealed_up\":{},\"fec_up\":{},\"late_up\":{}}}",
                pcm_heard(&heard),
                counts.up_frames,
                counts.concealed_up,
                counts.fec_up,
                counts.late_up
            );
            assert_eq!(pcm_heard(&heard), 50 * FRAME, "{name}: {counts:?}");
            assert_eq!(counts.concealed_up + counts.fec_up, 0, "{name}: {counts:?}");
            session.close();
            client.close().await;
            rig.helper.shutdown().await;
        }
    });
}

/// A push-to-talk hold spoken while its link was dialing arrives as one burst: two seconds of held speech and,
/// behind it on the control stream, the `vad_hint` that ends the hold. The gateway heard the end first (20 of 20
/// holds on a quiet Mac, with 0 to 960 of the samples in hand). With the client's `mic_mark` the bridge
/// hands the gateway every microphone frame sent before a control frame, then the frame; when the marked frames
/// never come (lost datagrams) the frame still goes on, after the bridge's short wait.
#[test]
fn a_control_frame_reaches_the_gateway_after_the_microphone_frames_sent_before_it() {
    run(|| async {
        let mut gateway = FakeGateway::spawn(false).await;
        let rig = Rig::new("order", true, true, Some(gateway.addr)).await;
        let client = rig
            .paired("order client", Role::Client, Grants::for_role(Role::Client))
            .await;
        let session = VoiceSession::dial(&client, rig.voice_addr(), &Hello::default())
            .await
            .unwrap();
        let hello = r#"{"type":"hello","client":"reach test","protocol_version":5}"#;
        session.write_control(hello.as_bytes()).await.unwrap();
        let signal = speech_like(100 * FRAME, 0);
        let mut encoder = Box::new(VoiceEncoder::uplink().unwrap());
        for seq in 0..100u32 {
            let frame = &signal[seq as usize * FRAME..(seq as usize + 1) * FRAME];
            let packet = encoder.encode(frame).unwrap().to_vec();
            session.send(&mic(0, seq), &packet).unwrap();
        }
        let end = r#"{"type":"vad_hint","speaking":false,"confidence":null}"#;
        session
            .write_control(&MicMark::new(100).to_json())
            .await
            .unwrap();
        session.write_control(end.as_bytes()).await.unwrap();
        let heard = gateway.drain().await;
        let at_end = heard
            .iter()
            .position(|h| matches!(h, Heard::Text(t) if t == end))
            .expect("the hold's end reached the gateway");
        assert_eq!(
            pcm_heard(&heard[..at_end]),
            100 * FRAME,
            "the gateway heard the hold's end before its words"
        );
        assert!(
            !heard
                .iter()
                .any(|h| matches!(h, Heard::Text(t) if t.contains("mic_mark"))),
            "the mark is the voice layer's own: never carried to the gateway"
        );

        // The mark names two frames that never come: the end still goes on.
        for seq in 100..110u32 {
            let packet = encoder.encode(&signal[..FRAME]).unwrap().to_vec();
            session.send(&mic(0, seq), &packet).unwrap();
        }
        let asked = Instant::now();
        session
            .write_control(&MicMark::new(112).to_json())
            .await
            .unwrap();
        session.write_control(end.as_bytes()).await.unwrap();
        let mut pcm = 0usize;
        let waited = loop {
            let next = tokio::time::timeout(Duration::from_secs(10), gateway.heard.recv());
            match next.await.expect("the end never went on") {
                Some(Heard::Pcm(frame)) => pcm += frame.len(),
                Some(Heard::Text(t)) if t == end => break asked.elapsed(),
                other => panic!("unexpected {other:?}"),
            }
        };
        assert_eq!(pcm, 10 * FRAME, "the frames that did come went first");
        assert!(
            waited >= MARK_WAIT,
            "the bridge waited for the lost frames before it gave up ({waited:?})"
        );
        session.close();
        client.close().await;
        rig.helper.shutdown().await;
    });
}

/// The accept rule checks voice like every ALPN, before a byte: a client row without the `voice` grant is closed
/// with ROLE, and a brain row (whose role never lists voice) too: the brain speaks through the gateway, never to a
/// client's microphone.
#[test]
fn voice_needs_a_client_row_that_grants_it() {
    run(|| async {
        let gateway = FakeGateway::spawn(false).await;
        let rig = Rig::new("grant", true, true, Some(gateway.addr)).await;
        let ws_only = Grants::from_words(Role::Client, &["ws"]).unwrap();
        let narrow = rig.paired("ws only", Role::Client, ws_only).await;
        let brain = rig.paired_brain("brain").await;
        for endpoint in [&narrow, &brain] {
            match endpoint.connect(rig.voice_addr(), VOICE_ALPN).await {
                Ok(conn) => {
                    let err = tokio::time::timeout(CLOSE_WITHIN, conn.closed())
                        .await
                        .expect("a refused voice connection is closed at once");
                    assert!(
                        matches!(&err, ConnectionError::ApplicationClosed(c) if c.error_code == VarInt::from_u32(ROLE)),
                        "closed with {err:?}"
                    );
                }
                Err(err) => assert!(err.to_string().contains("role"), "{err}"),
            }
        }
        assert_eq!(rig.helper.voice_counts().unwrap().sessions, 0);
        narrow.close().await;
        brain.close().await;
        rig.helper.shutdown().await;
    });
}

/// With the gateway's loopback port closed, the hello is refused with `gateway` (so a client's relay falls back to
/// `vulpine/ws/1` and the ssh route) instead of accepting a session that can carry nothing.
#[test]
fn an_unreachable_gateway_refuses_the_hello_with_its_word() {
    run(|| async {
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let rig = Rig::new("down", true, true, Some(addr)).await;
        let client = rig
            .paired("down client", Role::Client, Grants::for_role(Role::Client))
            .await;
        let dialed = VoiceSession::dial(&client, rig.voice_addr(), &Hello::default()).await;
        assert_eq!(
            dialed.map(|_| ()),
            Err(VoiceError::Refused("gateway".to_string()))
        );
        assert_eq!(rig.helper.voice_counts().unwrap().refused, 1);
        client.close().await;
        rig.helper.shutdown().await;
    });
}

/// `[reach] voice = false` (the default): the ALPN is not served, so even a granted client is refused at the
/// handshake.
#[test]
fn voice_off_serves_no_voice_alpn() {
    run(|| async {
        let gateway = FakeGateway::spawn(false).await;
        let rig = Rig::new("off", false, true, Some(gateway.addr)).await;
        let client = rig
            .paired("off client", Role::Client, Grants::for_role(Role::Client))
            .await;
        let dialed = VoiceSession::dial(&client, rig.voice_addr(), &Hello::default()).await;
        assert!(dialed.is_err(), "voice = false serves no vulpine/voice/1");
        assert!(rig.helper.voice_counts().is_none());
        client.close().await;
        rig.helper.shutdown().await;
    });
}
