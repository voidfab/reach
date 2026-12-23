//! The relay door, end to end on one machine.
//!
//! A helper with voice and both doors, serving `vulpine/door/1`; a relay paired with the `door` grant, which reaches
//! the helper through iroh's local test relay and listens on two loopback UDP ports; and a client that holds what a
//! browser holds (a key, the gateway's signed pins) and dials **the relay's ports**, never the home door's. What
//! the client and the door exchange went through the relay, sealed: the relay holds no certificate and ends nothing.
//!
//! What it proves: a client with no path to the home door completes a voice turn through a loopback relay
//! door, and revoking the relay's row closes it. State roots live under the crate's short relative `.t` folder.
#![cfg(all(feature = "door", feature = "voice"))]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use iroh::tls::CaTlsConfig;
use iroh::{RelayMap, SecretKey};
use reach_core::door::PinsFile;
use reach_core::door_relay::Frame;
use reach_core::session::{Route, Session};
use reach_core::PeerId;
use reach_door_relay::leg::{Leg, Reader};
use reach_helper::attest::{peer_id, statement, AttestPolicy, Attester};
use reach_helper::door::{pair_over, DoorRoute, Doors, Listen, RtcDoorRoute, Sign};
use reach_helper::door_relay::{DoorRelay, Hub, Kind, DOOR_ALPN};
use reach_helper::helper::{Helper, HelperOptions, Targets, PAIR_ALPN};
use reach_helper::pairing::{now_secs, Grants, Role, Store};
use reach_helper::voice::opus::{VoiceDecoder, VoiceEncoder, FRAME};
use reach_helper::voice::{
    Fence, Header, Hello, Kind as FrameKind, Media, Verdict, VoiceSession, FRAME_SAMPLES,
    VOICE_ALPN,
};
use reach_helper::EndpointPlan;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

mod support;
use support::SoftAttester;

const FRAMES: u32 = 50;
const FRAME_MS: Duration = Duration::from_millis(20);
const QUIET: Duration = Duration::from_secs(3);
const DEADLINE: Duration = Duration::from_secs(90);

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("r{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A loopback WebSocket server standing in for the gateway: every PCM frame it hears comes straight back.
async fn echo_gateway() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                let mut index = 0usize;
                while let Some(Ok(message)) = ws.next().await {
                    match message {
                        Message::Binary(bytes) => {
                            let event = format!(
                                r#"{{"type":"audio_chunk","turn_id":"t-1","index":"{index}","byte_len":{},"sample_rate_hz":24000,"channels":1}}"#,
                                bytes.len()
                            );
                            if ws.send(Message::Text(event.into())).await.is_err()
                                || ws.send(Message::Binary(bytes)).await.is_err()
                            {
                                break;
                            }
                            index += 1;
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

fn speech_like(samples: usize) -> Vec<i16> {
    (0..samples)
        .map(|i| {
            let t = i as f32 / 24_000.0;
            let phase = std::f32::consts::TAU * 150.0 * t;
            let voice: f32 = (1..=5).map(|h| (phase * h as f32).sin() / h as f32).sum();
            let syllable = (std::f32::consts::PI * 4.0 * t).sin().abs();
            (voice * syllable * 6_000.0) as i16
        })
        .collect()
}

/// One turn's worth of mic frames up and the gateway's echo back down on `conn`: the media mode and how many fresh
/// reply frames were decoded.
async fn turn(conn: Arc<dyn Session>) -> (Media, usize) {
    let session = VoiceSession::open(Arc::clone(&conn), &Hello::default())
        .await
        .expect("the helper accepts the hello");
    let media = session.accept().media;
    let reader = {
        let session = session.clone();
        tokio::spawn(async move {
            let mut fence = Fence::default();
            let mut decoder = Box::new(VoiceDecoder::new().unwrap());
            let mut pcm = vec![0i16; FRAME];
            let mut frames = 0usize;
            while frames < FRAMES as usize {
                let Ok(Ok((header, packet))) = tokio::time::timeout(QUIET, session.recv()).await
                else {
                    break;
                };
                if header.kind != FrameKind::Reply || fence.admit(&header) != Verdict::Fresh {
                    continue;
                }
                decoder.decode(&packet, &mut pcm).unwrap();
                frames += 1;
            }
            frames
        })
    };
    let signal = speech_like(FRAMES as usize * FRAME);
    let mut encoder = Box::new(VoiceEncoder::uplink().unwrap());
    let mut tick = tokio::time::interval(FRAME_MS);
    for seq in 0..FRAMES {
        tick.tick().await;
        let frame = &signal[seq as usize * FRAME..(seq as usize + 1) * FRAME];
        let packet = encoder.encode(frame).unwrap().to_vec();
        let header = Header {
            kind: FrameKind::Mic,
            flags: 0,
            epoch: 0,
            seq,
            media_ts: seq.wrapping_mul(FRAME_SAMPLES),
        };
        session.send(&header, &packet).expect("a mic datagram");
    }
    let frames = reader.await.unwrap();
    session.close();
    (media, frames)
}

struct Rig {
    helper: Helper,
    hub: Option<Hub>,
    doors: Doors,
    store: Store,
    gateway: PeerId,
    relays: RelayMap,
    _relay: Box<dyn std::any::Any + Send + Sync>,
}

impl Rig {
    /// The helper with voice and both doors; serving `vulpine/door/1` when `door_relay`.
    async fn start(name: &str, door_relay: bool) -> Rig {
        let store = Store::open(&scratch(name)).unwrap();
        let key = store.file_key().unwrap();
        let gateway = peer_id(key.public());
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let mut options = HelperOptions {
            targets: Targets {
                ws: Some(echo_gateway().await),
                ..Targets::default()
            },
            policy: AttestPolicy::unpinned(),
            voice: true,
            ..HelperOptions::default()
        };
        let hub = door_relay.then(|| reach_helper::door_relay::serve(&mut options));
        let helper = Helper::spawn_opts(store.clone(), key, Self::plan(&relays), options)
            .await
            .unwrap();
        helper.endpoint().online().await;
        let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listen = Listen {
            webtransport: Some(loopback),
            webrtc: Some(loopback),
        };
        let doors = Doors::start(&helper, hub.as_ref(), &listen).unwrap();
        Rig {
            helper,
            hub,
            doors,
            store,
            gateway,
            relays,
            _relay: Box::new(relay),
        }
    }

    /// The helper and the relay door meet through iroh's local test relay only.
    fn plan(relays: &RelayMap) -> EndpointPlan {
        EndpointPlan {
            relays: relays.clone(),
            ca: CaTlsConfig::insecure_skip_verify(),
            relay_only: true,
            alpns: Vec::new(),
        }
    }

    /// A relay door paired as `label` with `grants`, attested as a sensitive row must be; or not paired at all.
    async fn relay(&self, label: &str, grants: Option<&[&str]>) -> DoorRelay {
        let key = self.relay_key(label, grants);
        let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listen = [(Kind::WebTransport, loopback), (Kind::WebRtc, loopback)];
        reach_helper::door_relay::spawn(
            key,
            Self::plan(&self.relays),
            self.helper.dial_addr(),
            &listen,
        )
        .await
        .unwrap()
    }

    /// The key [`Rig::relay`] runs under, paired as it says.
    fn relay_key(&self, label: &str, grants: Option<&[&str]>) -> SecretKey {
        let key = SecretKey::generate();
        if let Some(words) = grants {
            let grants = Grants::from_words(Role::Client, words).unwrap();
            let token = self
                .store
                .mint_as(label, Role::Client, grants, now_secs())
                .unwrap();
            let said = statement(key.public(), self.helper.endpoint().id(), &token);
            let signed = SoftAttester::new().attest(&said).unwrap();
            self.store
                .redeem_with(
                    &token,
                    key.public(),
                    &said,
                    Some(&signed),
                    &AttestPolicy::unpinned(),
                    now_secs(),
                )
                .unwrap();
        }
        key
    }

    fn pins(&self) -> Vec<[u8; 32]> {
        let file: PinsFile = serde_json::from_str(&self.doors.pins_json()).unwrap();
        file.vouched(&self.gateway)
            .expect("signed by the gateway")
            .valid_at(now_secs())
    }

    fn sign(key: &SecretKey) -> Sign {
        let key = key.clone();
        Arc::new(move |statement| key.sign(statement).to_bytes().to_vec())
    }

    /// A browser's key at a WebTransport door on `port`: the home door's, or a relay's. The pins are the gateway's
    /// either way.
    fn client(&self, key: &SecretKey, port: u16) -> DoorRoute {
        let url = format!("https://127.0.0.1:{port}{}", reach_helper::door::PATH);
        DoorRoute::new(
            &url,
            &self.pins(),
            self.gateway,
            peer_id(key.public()),
            Self::sign(key),
        )
        .unwrap()
    }

    fn rtc_client(&self, key: &SecretKey, port: u16) -> RtcDoorRoute {
        RtcDoorRoute::new(
            SocketAddr::from(([127, 0, 0, 1], port)),
            &self.pins(),
            self.gateway,
            peer_id(key.public()),
            Self::sign(key),
        )
        .unwrap()
    }

    /// Pair `key` as `label` through the WebTransport door on `port`.
    async fn pair(&self, key: &SecretKey, label: &str, port: u16) -> String {
        let token = self.store.mint(label, now_secs()).unwrap();
        let session = self.client(key, port).connect(PAIR_ALPN).await.unwrap();
        pair_over(session.as_ref(), &token).await.unwrap()
    }

    async fn stop(self) {
        self.doors.shutdown();
        self.helper.shutdown().await;
    }
}

/// Wait up to `within` for `ready`.
async fn until(within: Duration, ready: impl Fn() -> bool) -> bool {
    let began = Instant::now();
    while began.elapsed() < within {
        if ready() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    ready()
}

fn port(relay: &DoorRelay, kind: Kind) -> u16 {
    relay.local_addr(kind).expect("the relay listens").port()
}

/// A client that dials only the relay pairs, runs a voice turn through each door kind, and its
/// sessions are marked `door-relay` at the home door; revoking the relay's row ends what it carried.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_reaches_the_home_doors_through_a_relay_and_a_revoke_of_the_relay_ends_it() {
    let run = async {
        let rig = Rig::start("turn", true).await;
        let relay = rig.relay("edge relay", Some(&["door"])).await;
        assert!(
            until(Duration::from_secs(10), || relay.connected()).await,
            "the gateway takes the relay's session"
        );
        let hub = rig.hub.as_ref().expect("the helper serves vulpine/door/1");
        let key = SecretKey::generate();
        let (web, rtc) = (port(&relay, Kind::WebTransport), port(&relay, Kind::WebRtc));
        assert_ne!(web, rig.doors.port(), "the client dials the relay's port");

        // Pairing through the relay: the same hello, the same pins, the same door.
        assert_eq!(rig.pair(&key, "browser", web).await, "browser");
        assert_eq!(rig.doors.admitted_by_relay(), 1);

        // A voice turn through the relay, by WebTransport.
        let conn: Arc<dyn Session> =
            Arc::from(rig.client(&key, web).connect(VOICE_ALPN).await.unwrap());
        assert_eq!(conn.peer(), rig.gateway);
        let (media, frames) = turn(Arc::clone(&conn)).await;
        assert_eq!(
            media,
            Media::Datagram,
            "voice rides datagrams through a relay too"
        );
        assert!(
            frames >= FRAMES as usize - 2,
            "{frames} of {FRAMES} reply frames"
        );
        let (lanes, datagram_max) = relay.lanes();
        println!(
            "reach-r13b-relay: webtransport reply_frames={frames} to_gateway datagram={} stream={} refused={} session_datagram_max={datagram_max:?}",
            lanes[0], lanes[1], lanes[2]
        );
        assert!(
            lanes[0] > FRAMES as u64,
            "voice went as datagrams: {lanes:?}"
        );
        assert_eq!(
            lanes[2], 0,
            "nothing a client sent was refused for its size"
        );

        // And by WebRTC.
        let before = relay.lanes().0;
        let by_rtc: Arc<dyn Session> =
            Arc::from(rig.rtc_client(&key, rtc).connect(VOICE_ALPN).await.unwrap());
        let (media, frames) = turn(Arc::clone(&by_rtc)).await;
        assert_eq!(media, Media::Datagram);
        assert!(
            frames >= FRAMES as usize - 2,
            "webrtc: {frames} of {FRAMES} reply frames"
        );
        let after = relay.lanes().0;
        println!(
            "reach-r13b-relay: webrtc reply_frames={frames} to_gateway datagram={} stream={} refused={}",
            after[0] - before[0],
            after[1] - before[1],
            after[2] - before[2]
        );

        // Every session came in through the relay, and the home door says so; the relay ended none of them.
        assert_eq!(rig.doors.admitted(), 3);
        assert_eq!(rig.doors.admitted_by_relay(), 3);
        let (up, down) = relay.carried();
        let (to_doors, to_relays) = hub.carried();
        assert!(
            up > 100 && down > 100,
            "the relay carried {up} up, {down} down"
        );
        assert!(to_doors > 100 && to_relays > 100);
        // A session dialed straight at the home door is not marked.
        drop(
            rig.client(&key, rig.doors.port())
                .connect(VOICE_ALPN)
                .await
                .unwrap(),
        );
        // The door counts a session just after it tells the client: waited for, never read at once.
        assert!(until(Duration::from_secs(10), || rig.doors.admitted() == 4).await);
        assert_eq!(rig.doors.admitted_by_relay(), 3);

        // Two sessions held open through the relay, one at each door; then the relay's row is revoked.
        let held: Arc<dyn Session> =
            Arc::from(rig.client(&key, web).connect(VOICE_ALPN).await.unwrap());
        let held_rtc: Arc<dyn Session> =
            Arc::from(rig.rtc_client(&key, rtc).connect(VOICE_ALPN).await.unwrap());
        assert!(held.ended().is_none() && held_rtc.ended().is_none());
        assert!(hub.flows() >= 2);
        assert!(rig.helper.gate().revoke("edge relay").unwrap().is_some());
        assert!(
            until(Duration::from_secs(5), || hub.flows() == 0).await,
            "the helper still holds {} flow(s) of a revoked relay",
            hub.flows()
        );
        assert!(
            until(Duration::from_secs(5), || rig
                .doors
                .closed_with_their_relay()
                >= 2)
            .await,
            "the home doors closed {} of the 2 sessions the relay carried",
            rig.doors.closed_with_their_relay()
        );
        assert!(
            until(Duration::from_secs(5), || !relay.connected()).await,
            "the relay still thinks it has a session"
        );
        // Nothing gets in through the revoked relay; the browser's own row is untouched at the home door.
        let through = tokio::time::timeout(
            Duration::from_secs(3),
            rig.client(&key, web).connect(VOICE_ALPN),
        )
        .await;
        assert!(
            !matches!(through, Ok(Ok(_))),
            "a revoked relay carried a new session"
        );
        drop(
            rig.client(&key, rig.doors.port())
                .connect(VOICE_ALPN)
                .await
                .unwrap(),
        );
        relay.shutdown().await;
        rig.stop().await;
    };
    tokio::time::timeout(DEADLINE, run)
        .await
        .expect("finished within the deadline");
}

/// Packets from `ports` new addresses at the relay's port, round and round for `during`: what an unpaired sender does.
async fn flood(port: u16, ports: usize, during: Duration) {
    let mut sockets = Vec::new();
    for _ in 0..ports {
        sockets.push(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    let began = Instant::now();
    while began.elapsed() < during {
        for socket in &sockets {
            let _sent = socket.send_to(b"a stray packet", ("127.0.0.1", port)).await;
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

/// An unpaired sender crowds the relay from the same source as two browsers in a voice session. Their flows are
/// admitted, by the gateway's word, and neither loses its place. A session that ended gives its flow up, and the end
/// of that flow asks the paired list nothing about the other: the list is unreadable then, and asked, it would close
/// every session (fail closed). A key that only opened the pairing protocol is not vouched for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpaired_sender_ends_no_admitted_session_and_one_flows_end_asks_nothing_of_the_others()
{
    use std::os::unix::fs::PermissionsExt;
    let run = async {
        let rig = Rig::start("crowd", true).await;
        let relay = rig.relay("edge relay", Some(&["door"])).await;
        assert!(until(Duration::from_secs(10), || relay.connected()).await);
        let hub = rig.hub.as_ref().unwrap();
        let (web, rtc) = (port(&relay, Kind::WebTransport), port(&relay, Kind::WebRtc));

        let stranger = SecretKey::generate();
        let pairing = rig.client(&stranger, web).connect(PAIR_ALPN).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(relay.flows(), 1);
        assert_eq!(relay.admitted(), 0, "a stranger's hello is no admission");
        drop(pairing);

        let key = SecretKey::generate();
        rig.pair(&key, "browser", rig.doors.port()).await;
        let one: Arc<dyn Session> =
            Arc::from(rig.client(&key, web).connect(VOICE_ALPN).await.unwrap());
        let two: Arc<dyn Session> =
            Arc::from(rig.rtc_client(&key, rtc).connect(VOICE_ALPN).await.unwrap());
        let talking = VoiceSession::open(Arc::clone(&one), &Hello::default())
            .await
            .unwrap();
        let listening = VoiceSession::open(Arc::clone(&two), &Hello::default())
            .await
            .unwrap();
        let vouched = until(Duration::from_secs(5), || relay.admitted() == 2).await;
        println!("reach-crowd: vouched for both: {vouched}");

        flood(rtc, 12, Duration::from_secs(2)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            one.ended().is_none() && two.ended().is_none(),
            "an unpaired sender ended an admitted session"
        );
        assert!(vouched, "the relay was never told");

        // One session ends; its flow stands for nothing now, and the crowd takes its place.
        let paired = rig.store.dir().join("paired.json");
        std::fs::set_permissions(&paired, std::fs::Permissions::from_mode(0o644)).unwrap();
        talking.close();
        drop((talking, one));
        assert!(
            until(Duration::from_secs(5), || relay.admitted() == 1).await,
            "the relay still vouches for {} flow(s)",
            relay.admitted()
        );
        let ended = || hub.opened() - hub.flows() as u64;
        let before = ended();
        flood(rtc, 12, Duration::from_secs(1)).await;
        assert!(
            until(Duration::from_secs(5), || ended() > before + 4).await,
            "only {} flow(s) ended",
            ended() - before
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            two.ended().is_none(),
            "another flow's end asked the paired list about this session"
        );
        std::fs::set_permissions(&paired, std::fs::Permissions::from_mode(0o600)).unwrap();
        listening.close();
        relay.shutdown().await;
        rig.stop().await;
    };
    tokio::time::timeout(DEADLINE, run)
        .await
        .expect("finished within the deadline");
}

/// A browser's address changes in the middle of a session, as when a NAT forgets it. QUIC follows it onto a new flow at
/// the relay; the gateway vouches for that one instead, and the first flow's end does not end the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_browser_whose_address_changes_keeps_its_session_and_its_place() {
    let run = async {
        let rig = Rig::start("moved", true).await;
        let relay = rig.relay("edge relay", Some(&["door"])).await;
        assert!(until(Duration::from_secs(10), || relay.connected()).await);
        let web = port(&relay, Kind::WebTransport);
        // The NAT: the client's packets leave it from one port, then from another.
        let near = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let at = near.local_addr().unwrap().port();
        let client = Arc::new(std::sync::Mutex::new(None::<SocketAddr>));
        let mapping = Arc::new(AtomicUsize::new(0));
        let mut far = Vec::new();
        for _ in 0..2 {
            let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
            socket.connect(("127.0.0.1", web)).await.unwrap();
            let (back, near, client) = (Arc::clone(&socket), near.clone(), client.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                while let Ok(n) = back.recv(&mut buf).await {
                    let to = *client.lock().unwrap();
                    if let Some(to) = to {
                        let _sent = near.send_to(&buf[..n], to).await;
                    }
                }
            });
            far.push(socket);
        }
        let first = Arc::clone(&far[0]);
        tokio::spawn({
            let (near, client, mapping) = (near.clone(), client.clone(), mapping.clone());
            async move {
                let mut buf = vec![0u8; 2048];
                while let Ok((n, from)) = near.recv_from(&mut buf).await {
                    *client.lock().unwrap() = Some(from);
                    let _sent = far[mapping.load(Ordering::Relaxed)].send(&buf[..n]).await;
                }
            }
        });

        let key = SecretKey::generate();
        rig.pair(&key, "browser", rig.doors.port()).await;
        let session: Arc<dyn Session> =
            Arc::from(rig.client(&key, at).connect(VOICE_ALPN).await.unwrap());
        let talking = VoiceSession::open(Arc::clone(&session), &Hello::default())
            .await
            .unwrap();
        assert!(until(Duration::from_secs(5), || relay.admitted() == 1).await);
        let hub = rig.hub.as_ref().unwrap();
        assert_eq!(hub.flows(), 1);

        mapping.store(1, Ordering::Relaxed);
        assert!(
            until(Duration::from_secs(10), || hub.flows() == 2).await,
            "the new address is a new flow"
        );
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(
            relay.admitted(),
            1,
            "the flow the session is on, and no other"
        );
        // A crowd from the same source: it takes the place of the first flow, which stands for nothing now.
        flood(port(&relay, Kind::WebRtc), 12, Duration::from_secs(2)).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            session.ended().is_none(),
            "the end of the first flow ended the session"
        );
        // It is gone: a packet from its address opens another.
        let opened = hub.opened();
        first.send(b"a stray packet").await.unwrap();
        assert!(
            until(Duration::from_secs(5), || hub.opened() > opened).await,
            "the first flow still holds its place"
        );
        assert_eq!(relay.admitted(), 1);
        talking.close();
        relay.shutdown().await;
        rig.stop().await;
    };
    tokio::time::timeout(DEADLINE, run)
        .await
        .expect("finished within the deadline");
}

/// A relay from before the `admitted` frame closes its session on a frame it does not know. It never says it reads
/// one, and the gateway never sends it one: a voice turn passes through it as it did.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_never_said_it_reads_admitted_is_never_sent_it() {
    let run = async {
        let rig = Rig::start("older", true).await;
        let key = SecretKey::generate();
        rig.pair(&key, "browser", rig.doors.port()).await;
        // The older relay, for one browser: open its flow, then pass packets both ways.
        let relay_key = rig.relay_key("older relay", Some(&["door"]));
        let endpoint = reach_helper::bind_with_key(Rig::plan(&rig.relays), relay_key)
            .await
            .unwrap();
        let conn = endpoint
            .connect(rig.helper.dial_addr(), DOOR_ALPN)
            .await
            .unwrap();
        let (send, recv) = conn.open_bi().await.unwrap();
        let leg = Leg::new(conn.clone(), send);
        let mut reader = Reader::new(conn.clone(), recv);
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let at = socket.local_addr().unwrap().port();
        let browser = Arc::new(std::sync::Mutex::new(None::<SocketAddr>));
        let unknown = Arc::new(AtomicUsize::new(0));
        let up = tokio::spawn({
            let (socket, browser) = (Arc::clone(&socket), Arc::clone(&browser));
            async move {
                let mut buf = vec![0u8; 2048];
                while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                    let new = browser.lock().unwrap().replace(from).is_none();
                    if new {
                        leg.open(1, Kind::WebTransport, &buf[..n]).await;
                    } else {
                        leg.carry(1, &buf[..n]).await;
                    }
                }
            }
        });
        let down = tokio::spawn({
            let unknown = Arc::clone(&unknown);
            async move {
                while let Some(frame) = reader.next().await {
                    match frame {
                        Frame::Packet { flow: 1, bytes } => {
                            let to = *browser.lock().unwrap();
                            let _sent = socket.send_to(&bytes, to.unwrap()).await;
                        }
                        Frame::Gone { .. } => {}
                        _ => {
                            unknown.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        });
        let session: Arc<dyn Session> =
            Arc::from(rig.client(&key, at).connect(VOICE_ALPN).await.unwrap());
        // The door counts a session just after it tells the client.
        assert!(
            until(Duration::from_secs(10), || rig.doors.admitted_by_relay()
                == 1)
            .await
        );
        let (_media, frames) = turn(session).await;
        assert!(frames >= FRAMES as usize - 2, "{frames} reply frames");
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(unknown.load(Ordering::Relaxed), 0);
        assert!(conn.close_reason().is_none(), "the older relay was cut off");
        up.abort();
        down.abort();
        endpoint.close().await;
        rig.stop().await;
    };
    tokio::time::timeout(DEADLINE, run)
        .await
        .expect("finished within the deadline");
}

/// Only a row that grants `door` may relay, and only to a helper that serves the protocol.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_without_the_grant_or_a_helper_that_does_not_serve_it_carries_nothing() {
    let run = async {
        let rig = Rig::start("refused", true).await;
        let key = SecretKey::generate();
        rig.pair(&key, "browser", rig.doors.port()).await;
        let hub = rig.hub.as_ref().unwrap();
        // The WebTransport door on a relay never taken by the gateway: an ordinary client row, and no row at all.
        for (label, grants) in [("a client", Some(&["voice"][..])), ("nobody", None)] {
            let relay = rig.relay(label, grants).await;
            tokio::time::sleep(Duration::from_millis(1_500)).await;
            assert!(!relay.connected(), "{label}: the gateway took the session");
            let dialed = tokio::time::timeout(
                Duration::from_secs(2),
                rig.client(&key, port(&relay, Kind::WebTransport))
                    .connect(VOICE_ALPN),
            )
            .await;
            assert!(!matches!(dialed, Ok(Ok(_))), "{label}: carried");
            assert_eq!(
                relay.carried(),
                (0, 0),
                "{label}: nothing is taken in without a session"
            );
            relay.shutdown().await;
        }
        assert_eq!((hub.opened(), rig.doors.admitted_by_relay()), (0, 0));
        rig.stop().await;

        // A helper that does not serve vulpine/door/1 (the default): the grant alone opens nothing.
        let rig = Rig::start("unserved", false).await;
        assert!(rig.hub.is_none());
        let relay = rig.relay("edge relay", Some(&["door"])).await;
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert!(!relay.connected());
        relay.shutdown().await;
        rig.stop().await;
    };
    tokio::time::timeout(DEADLINE, run)
        .await
        .expect("finished within the deadline");
}

/// The relay door's timing row: dial to an admitted voice session through the relay, beside the home
/// door on the same client. Loopback, and the relay leg rides iroh's local test relay. Run with
/// `--ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "timing: run with --ignored --nocapture"]
async fn timing_a_dial_through_the_relay_beside_the_home_door() {
    let rig = Rig::start("time", true).await;
    let relay = rig.relay("edge relay", Some(&["door"])).await;
    assert!(until(Duration::from_secs(10), || relay.connected()).await);
    let key = SecretKey::generate();
    rig.pair(&key, "browser", rig.doors.port()).await;
    let median = |mut all: Vec<Duration>| {
        all.sort();
        all[all.len() / 2].as_micros()
    };
    let mut rows = Vec::new();
    for (name, port) in [
        ("home", rig.doors.port()),
        ("relay", port(&relay, Kind::WebTransport)),
    ] {
        let route = rig.client(&key, port);
        let (mut dials, mut hellos) = (Vec::new(), Vec::new());
        for round in 0..21 {
            let began = Instant::now();
            let conn: Arc<dyn Session> = Arc::from(route.connect(VOICE_ALPN).await.unwrap());
            let admitted = began.elapsed();
            let session = VoiceSession::open(Arc::clone(&conn), &Hello::default())
                .await
                .unwrap();
            if round > 0 {
                dials.push(admitted);
                hellos.push(began.elapsed());
            }
            session.close();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        rows.push((name, median(dials), median(hellos)));
    }
    for (name, dial, hello) in &rows {
        println!("reach-r13b-cost: {name} door, 20 dials: admitted median {dial} us, voice hello answered median {hello} us");
    }
    relay.shutdown().await;
    rig.stop().await;
}
