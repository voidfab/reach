//! The helper serves a WebTransport door and a WebRTC door behind
//! its own gate.
//!
//! One helper on loopback with `voice` on and both doors beside its iroh endpoint. A client that holds only an Ed25519
//! key, the door's signed pins and an invitation (what a browser will hold) pairs through the door, runs a voice
//! turn through it, and is closed when its row is revoked. Nothing leaves the machine; the gateway is a loopback
//! WebSocket echo in this file. State roots live under the crate's short relative `.t` folder.
#![cfg(all(feature = "door", feature = "voice"))]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use iroh::tls::CaTlsConfig;
use iroh::SecretKey;
use reach_core::door::{proof, PinsFile};
use reach_core::passkey::{self, PairBlock, Site};
use reach_core::session::{Route, Session};
use reach_core::{close, PeerId};
use reach_helper::attest::{peer_id, AttestPolicy};
use reach_helper::door::{
    pair_over, pair_passkey_over, DoorRoute, Doors, Listen, RtcDoorRoute, Sign,
};
use reach_helper::helper::{Helper, HelperOptions, PairError, Targets, PAIR_ALPN};
use reach_helper::pairing::{now_secs, Refusal, Store, Token};
use reach_helper::voice::opus::{VoiceDecoder, VoiceEncoder, FRAME};
use reach_helper::voice::{
    Fence, Header, Hello, Kind, Media, Verdict, VoiceSession, FRAME_SAMPLES, VOICE_ALPN,
};
use reach_helper::EndpointPlan;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

const FRAMES: u32 = 50;
const FRAME_MS: Duration = Duration::from_millis(20);
const QUIET: Duration = Duration::from_secs(3);
const DEADLINE: Duration = Duration::from_secs(90);

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("d{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A loopback WebSocket server standing in for the gateway: every PCM frame it hears comes straight back as an
/// `audio_chunk` event and its binary frame. It serves every connection it is given.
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

/// A voiced, syllabic signal (a harmonic stack under a slow envelope): something Opus treats as speech.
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

fn rms(pcm: &[i16]) -> f64 {
    (pcm.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>() / pcm.len().max(1) as f64).sqrt()
}

/// A helper with voice on and a door on a loopback port the system picks.
struct Rig {
    helper: Helper,
    doors: Doors,
    store: Store,
    gateway: PeerId,
    /// The stand-in gateway's loopback WebSocket port.
    ws: SocketAddr,
    /// The loopback relay, kept running for the rig's life.
    _relay: Box<dyn std::any::Any + Send + Sync>,
}

impl Rig {
    async fn start(name: &str) -> Rig {
        let store = Store::open(&scratch(name)).unwrap();
        let key = store.file_key().unwrap();
        let gateway = peer_id(key.public());
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let plan = EndpointPlan {
            relays,
            ca: CaTlsConfig::insecure_skip_verify(),
            relay_only: true,
            alpns: Vec::new(),
        };
        let ws = echo_gateway().await;
        let options = HelperOptions {
            targets: Targets {
                ws: Some(ws),
                ..Targets::default()
            },
            policy: AttestPolicy::unpinned(),
            voice: true,
            ..HelperOptions::default()
        };
        let helper = Helper::spawn_opts(store.clone(), key, plan, options)
            .await
            .unwrap();
        let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listen = Listen {
            webtransport: Some(loopback),
            webrtc: Some(loopback),
        };
        let doors = Doors::start(&helper, None, &listen).unwrap();
        Rig {
            helper,
            doors,
            store,
            gateway,
            ws,
            _relay: Box::new(relay),
        }
    }

    /// What a paired browser does before it dials: read the pins list, check the gateway's signature, and keep
    /// the hashes still valid. The gateway's key is the one it learned when it paired.
    fn pins(&self) -> Vec<[u8; 32]> {
        let file: PinsFile = serde_json::from_str(&self.doors.pins_json()).unwrap();
        let pins = file
            .vouched(&self.gateway)
            .expect("the pins list is signed by the gateway's key");
        assert_eq!(pins.port, self.doors.port());
        pins.valid_at(now_secs())
    }

    /// A client that holds a key and nothing else of iroh's: no endpoint, no relay.
    fn client(&self, key: &SecretKey) -> DoorRoute {
        let url = format!(
            "https://127.0.0.1:{}{}",
            self.doors.port(),
            reach_helper::door::PATH
        );
        let signing = key.clone();
        let sign: Sign = Arc::new(move |statement| signing.sign(statement).to_bytes().to_vec());
        DoorRoute::new(
            &url,
            &self.pins(),
            self.gateway,
            peer_id(key.public()),
            sign,
        )
        .unwrap()
    }

    /// The same client through the WebRTC door: the same key, the same pins, another port.
    fn rtc_client(&self, key: &SecretKey) -> RtcDoorRoute {
        let port = self.doors.rtc_port().expect("the WebRTC door is served");
        let signing = key.clone();
        let sign: Sign = Arc::new(move |statement| signing.sign(statement).to_bytes().to_vec());
        RtcDoorRoute::new(
            SocketAddr::from(([127, 0, 0, 1], port)),
            &self.pins(),
            self.gateway,
            peer_id(key.public()),
            sign,
        )
        .unwrap()
    }

    /// A browser's passkey at the WebTransport door. `sign` returns the assertion for a hello.
    fn passkey_client(&self, passkey: &SoftPasskey, sign: Sign) -> DoorRoute {
        let url = format!(
            "https://127.0.0.1:{}{}",
            self.doors.port(),
            reach_helper::door::PATH
        );
        DoorRoute::new(&url, &self.pins(), self.gateway, passkey.peer(), sign)
            .unwrap()
            .proving(proof::WEBAUTHN)
    }

    /// The same passkey at the WebRTC door.
    fn passkey_rtc_client(&self, passkey: &SoftPasskey, sign: Sign) -> RtcDoorRoute {
        let port = self.doors.rtc_port().expect("the WebRTC door is served");
        RtcDoorRoute::new(
            SocketAddr::from(([127, 0, 0, 1], port)),
            &self.pins(),
            self.gateway,
            passkey.peer(),
            sign,
        )
        .unwrap()
        .proving(proof::WEBAUTHN)
    }

    /// Pair `passkey` as `label`: a key made for the call opens the pairing session and carries the message, as
    /// the door page's own key does. That key is not paired.
    async fn pair_passkey(
        &self,
        passkey: &SoftPasskey,
        label: &str,
        verify: bool,
    ) -> Result<String, PairError> {
        let site = Site::of_page(PAGE).unwrap();
        let token = self
            .store
            .mint_passkey(label, &site, verify, now_secs())
            .unwrap();
        let session = self
            .client(&SecretKey::generate())
            .connect(PAIR_ALPN)
            .await
            .expect("pairing is open to any key that proves itself");
        pair_passkey_over(session.as_ref(), &token, &passkey.block()).await
    }

    /// Pair `key` through the door with a fresh invitation for `label`.
    async fn pair(&self, key: &SecretKey, label: &str) -> Result<String, PairError> {
        let token = self.store.mint(label, now_secs()).unwrap();
        self.pair_with(key, &token).await
    }

    async fn pair_with(&self, key: &SecretKey, token: &Token) -> Result<String, PairError> {
        let session = self
            .client(key)
            .connect(PAIR_ALPN)
            .await
            .expect("pairing is open to any key that proves itself");
        pair_over(session.as_ref(), token).await
    }

    async fn stop(self) {
        self.doors.shutdown();
        self.helper.shutdown().await;
    }
}

/// The page a passkey invitation is put on, and so the site its row is bound to.
const PAGE: &str = "https://door.example.com/door.html";
const ORIGIN: &str = "https://door.example.com";

/// A software authenticator. A P-256 key that answers a hello as a browser's passkey would: the
/// assertion's bytes are laid out as WebAuthn lays them out, and nothing here is a real authenticator.
struct SoftPasskey {
    key: ring::signature::EcdsaKeyPair,
    rng: ring::rand::SystemRandom,
}

impl SoftPasskey {
    fn new() -> Arc<SoftPasskey> {
        use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        Arc::new(SoftPasskey { key, rng })
    }

    fn point(&self) -> [u8; passkey::POINT_BYTES] {
        use ring::signature::KeyPair;
        self.key.public_key().as_ref().try_into().unwrap()
    }

    /// The row's id: the SHA-256 of the public key.
    fn peer(&self) -> PeerId {
        passkey::peer_of(&self.point())
    }

    fn block(&self) -> PairBlock {
        PairBlock {
            point: self.point(),
            credential_id: vec![0x5a; 32],
        }
    }

    /// The assertion a browser on `origin` would return for a hello's `statement`, with the authenticator's
    /// `flags`: the proof's bytes.
    fn assertion(&self, statement: &[u8], origin: &str, flags: u8) -> Vec<u8> {
        let sha256 = |bytes: &[u8]| {
            ring::digest::digest(&ring::digest::SHA256, bytes)
                .as_ref()
                .to_vec()
        };
        let challenge = passkey::base64url(&passkey::challenge_of(statement));
        let mut client_data = passkey::client_data_head(&challenge, origin);
        client_data.extend_from_slice(br#","crossOrigin":false}"#);
        let mut auth_data = sha256(b"door.example.com");
        auth_data.push(flags);
        auth_data.extend_from_slice(&[0, 0, 0, 0]);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&sha256(&client_data));
        let signature = self.key.sign(&self.rng, &signed).unwrap().as_ref().to_vec();
        passkey::Assertion {
            point: self.point(),
            auth_data,
            client_data,
            signature,
        }
        .encode()
        .unwrap()
    }

    /// Answers each hello as the row's own page would, with `flags`.
    fn sign(self: &Arc<Self>, origin: &'static str, flags: u8) -> Sign {
        let passkey = Arc::clone(self);
        Arc::new(move |statement| passkey.assertion(statement, origin, flags))
    }

    /// Answers the first hello honestly and every later one with that same assertion.
    fn replaying(self: &Arc<Self>) -> Sign {
        let (passkey, kept) = (Arc::clone(self), Mutex::new(None::<Vec<u8>>));
        Arc::new(move |statement| {
            kept.lock()
                .unwrap()
                .get_or_insert_with(|| passkey.assertion(statement, ORIGIN, passkey::flag::PRESENT))
                .clone()
        })
    }
}

/// One turn's worth of mic frames up and the gateway's echo back down on `conn`. Returns the media mode the
/// helper answered, how many fresh reply frames were decoded and their loudness.
async fn turn(conn: Arc<dyn Session>) -> (Media, usize, f64) {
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
            let mut decoded = Vec::new();
            let mut frames = 0usize;
            while frames < FRAMES as usize {
                let Ok(Ok((header, packet))) = tokio::time::timeout(QUIET, session.recv()).await
                else {
                    break;
                };
                assert_eq!(header.kind, Kind::Reply);
                if fence.admit(&header) != Verdict::Fresh {
                    continue;
                }
                decoder.decode(&packet, &mut pcm).unwrap();
                decoded.extend_from_slice(&pcm);
                frames += 1;
            }
            (frames, decoded)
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
            kind: Kind::Mic,
            flags: 0,
            epoch: 0,
            seq,
            media_ts: seq.wrapping_mul(FRAME_SAMPLES),
        };
        session.send(&header, &packet).expect("a mic datagram");
    }
    let (frames, decoded) = reader.await.unwrap();
    session.close();
    (media, frames, rms(&decoded))
}

/// The words a refused dial fails with.
async fn refusal(route: &dyn Route, alpn: &[u8]) -> String {
    match route.connect(alpn).await {
        Ok(_) => panic!("the dial was admitted"),
        Err(err) => err.to_string(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_pairs_through_the_door_and_runs_a_voice_turn_on_datagrams() {
    let run = async {
        let rig = Rig::start("turn").await;
        let key = SecretKey::generate();
        let route = rig.client(&key);

        // Before it is paired, the door proves the key and then refuses it; nothing reaches the bridge.
        let words = refusal(&route, VOICE_ALPN).await;
        assert!(words.contains("unpaired (code 2)"), "{words}");

        assert_eq!(rig.pair(&key, "browser").await.unwrap(), "browser");
        let row = rig
            .store
            .paired()
            .unwrap()
            .into_iter()
            .find(|row| row.label == "browser")
            .expect("the paired list has the row");
        assert_eq!(row.endpoint_id, peer_id(key.public()).to_string());

        let conn: Arc<dyn Session> = Arc::from(route.connect(VOICE_ALPN).await.unwrap());
        assert_eq!(conn.peer(), rig.gateway);
        let (media, frames, loudness) = turn(Arc::clone(&conn)).await;
        assert_eq!(media, Media::Datagram, "a door carries voice on datagrams");
        assert!(
            frames >= FRAMES as usize - 2,
            "{frames} of {FRAMES} reply frames"
        );
        assert!(
            loudness > 100.0,
            "the reply is audio, not silence: rms {loudness}"
        );
        let counts = rig.helper.voice_counts().unwrap();
        assert_eq!(counts.sessions, 1, "the helper's own bridge served it");
        assert_eq!(counts.refused, 0);
        println!(
            "reach-r9b-door: {{\"media\":\"{media:?}\",\"mic_frames\":{FRAMES},\"reply_frames\":{frames},\"up_frames\":{},\"down_frames\":{}}}",
            counts.up_frames, counts.down_frames
        );
        rig.stop().await;
    };
    tokio::time::timeout(DEADLINE, run)
        .await
        .expect("finished within the deadline");
}

/// A key that holds what a browser holds pairs through the WebRTC door and runs a voice
/// turn on its unreliable channel, through the helper's own bridge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_pairs_through_the_webrtc_door_and_runs_a_voice_turn_on_datagrams() {
    let run = async {
        let rig = Rig::start("rtc-turn").await;
        let key = SecretKey::generate();
        let route = rig.rtc_client(&key);
        assert_eq!(route.kind(), "webrtc");

        // Before it is paired, the door proves the key and then refuses it; nothing reaches the bridge.
        let words = refusal(&route, VOICE_ALPN).await;
        assert!(words.contains("unpaired (code 2)"), "{words}");

        let token = rig.store.mint("browser", now_secs()).unwrap();
        let session = route
            .connect(PAIR_ALPN)
            .await
            .expect("pairing is open to any key that proves itself");
        assert_eq!(
            pair_over(session.as_ref(), &token).await.unwrap(),
            "browser"
        );
        // An invitation is one use, through this door as through the other and the carrier.
        let again = route.connect(PAIR_ALPN).await.unwrap();
        let spent = pair_over(again.as_ref(), &token).await;
        assert!(
            matches!(spent, Err(PairError::Refused(Refusal::Unknown))),
            "{spent:?}"
        );
        assert_eq!(rig.store.paired().unwrap().len(), 1);

        let conn: Arc<dyn Session> = Arc::from(route.connect(VOICE_ALPN).await.unwrap());
        assert_eq!(conn.peer(), rig.gateway);
        let (media, frames, loudness) = turn(Arc::clone(&conn)).await;
        assert_eq!(
            media,
            Media::Datagram,
            "a WebRTC door carries voice on datagrams"
        );
        assert!(
            frames >= FRAMES as usize - 2,
            "{frames} of {FRAMES} reply frames"
        );
        assert!(
            loudness > 100.0,
            "the reply is audio, not silence: rms {loudness}"
        );
        let counts = rig.helper.voice_counts().unwrap();
        assert_eq!(counts.sessions, 1, "the helper's own bridge served it");
        assert_eq!(counts.refused, 0);
        println!(
            "reach-r10b-door: {{\"media\":\"{media:?}\",\"mic_frames\":{FRAMES},\"reply_frames\":{frames},\"up_frames\":{},\"down_frames\":{}}}",
            counts.up_frames, counts.down_frames
        );

        // The key paired through the WebRTC door is the same paired key at the WebTransport door.
        let other: Arc<dyn Session> =
            Arc::from(rig.client(&key).connect(VOICE_ALPN).await.unwrap());
        assert_eq!(other.peer(), rig.gateway);
        // A protocol no door serves is refused at this one too.
        let words = refusal(&route, reach_core::alpn::TCP_ALPN).await;
        assert!(words.contains("protocol (code 1)"), "{words}");
        rig.stop().await;
    };
    tokio::time::timeout(DEADLINE, run)
        .await
        .expect("finished within the deadline");
}

/// One revoke closes the key's sessions at both doors.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_a_row_closes_its_sessions_at_both_doors() {
    let run = async {
        let rig = Rig::start("rtc-revoke").await;
        let key = SecretKey::generate();
        let other = SecretKey::generate();
        rig.pair(&key, "browser").await.unwrap();
        rig.pair(&other, "kept").await.unwrap();
        let rtc = rig.rtc_client(&key);
        let through_rtc = rtc.connect(VOICE_ALPN).await.unwrap();
        let through_web = rig.client(&key).connect(VOICE_ALPN).await.unwrap();
        let kept = rig.rtc_client(&other).connect(VOICE_ALPN).await.unwrap();

        assert!(rig.helper.gate().revoke("browser").unwrap().is_some());
        for (door, session) in [("webrtc", &through_rtc), ("webtransport", &through_web)] {
            let ended = tokio::time::timeout(Duration::from_secs(5), session.closed())
                .await
                .unwrap_or_else(|_| panic!("the {door} door closes a revoked key's live session"));
            assert_eq!(ended.code, Some(close::REVOKED), "{door}: {ended}");
        }
        assert!(kept.ended().is_none(), "another key's session stays open");

        let words = refusal(&rtc, VOICE_ALPN).await;
        assert!(words.contains("unpaired (code 2)"), "{words}");
        assert!(
            !words.contains(&peer_id(key.public()).to_string()),
            "{words}"
        );
        rig.stop().await;
    };
    tokio::time::timeout(DEADLINE, run)
        .await
        .expect("finished within the deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_a_row_closes_its_door_session_and_refuses_its_next_hello() {
    let run = async {
        let rig = Rig::start("revoke").await;
        let key = SecretKey::generate();
        let other = SecretKey::generate();
        rig.pair(&key, "browser").await.unwrap();
        rig.pair(&other, "kept").await.unwrap();
        let route = rig.client(&key);
        let session = route.connect(VOICE_ALPN).await.unwrap();
        let kept = rig.client(&other).connect(VOICE_ALPN).await.unwrap();

        // The Admin's revoke goes through the gate; the gate tells the door.
        assert!(rig.helper.gate().revoke("browser").unwrap().is_some());
        let ended = tokio::time::timeout(Duration::from_secs(5), session.closed())
            .await
            .expect("the door closes a revoked key's live session");
        assert_eq!(ended.code, Some(close::REVOKED), "{ended}");
        assert!(kept.ended().is_none(), "another key's session stays open");

        let words = refusal(&route, VOICE_ALPN).await;
        assert!(words.contains("unpaired (code 2)"), "{words}");
        assert!(
            !words.contains(&peer_id(key.public()).to_string()),
            "{words}"
        );
        rig.stop().await;
    };
    tokio::time::timeout(DEADLINE, run)
        .await
        .expect("finished within the deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_door_admits_only_what_the_gate_does() {
    let run = async {
        let rig = Rig::start("gate").await;
        let key = SecretKey::generate();

        // An invitation is one use, through a door as on the carrier.
        let token = rig.store.mint("browser", now_secs()).unwrap();
        assert_eq!(rig.pair_with(&key, &token).await.unwrap(), "browser");
        let again = rig.pair_with(&SecretKey::generate(), &token).await;
        assert!(
            matches!(again, Err(PairError::Refused(Refusal::Unknown))),
            "{again:?}"
        );
        // A token nobody minted pairs nothing.
        let stranger = SecretKey::generate();
        let forged = rig.pair_with(&stranger, &Token::generate()).await;
        assert!(
            matches!(forged, Err(PairError::Refused(Refusal::Unknown))),
            "{forged:?}"
        );
        assert_eq!(rig.store.paired().unwrap().len(), 1);

        // A paired client asking for what the door does not serve, or what no paired key may open.
        let route = rig.client(&key);
        for alpn in [reach_core::alpn::MCP_ALPN, reach_core::alpn::TCP_ALPN] {
            let words = refusal(&route, alpn).await;
            assert!(words.contains("protocol (code 1)"), "{words}");
        }
        // A client that pinned something else never reaches the hello.
        let sign: Sign = {
            let key = key.clone();
            Arc::new(move |statement| key.sign(statement).to_bytes().to_vec())
        };
        let url = format!(
            "https://127.0.0.1:{}{}",
            rig.doors.port(),
            reach_helper::door::PATH
        );
        let unpinned =
            DoorRoute::new(&url, &[[9u8; 32]], rig.gateway, peer_id(key.public()), sign).unwrap();
        let words = refusal(&unpinned, VOICE_ALPN).await;
        assert!(words.starts_with("webtransport route: connect"), "{words}");

        // Only the two pairings were admitted, and neither refusal reached the bridge.
        assert_eq!(rig.doors.admitted(), 3, "three pairing sessions");
        assert_eq!(rig.helper.voice_counts().unwrap().sessions, 0);
        rig.stop().await;
    };
    tokio::time::timeout(DEADLINE, run)
        .await
        .expect("finished within the deadline");
}

/// A passkey pairs through the door, connects with an assertion, is refused
/// when it replays one, and is closed and refused once its row is revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_pairs_through_the_door_connects_and_a_replayed_assertion_is_refused() {
    let run = async {
        let rig = Rig::start("passkey").await;
        let soft = SoftPasskey::new();
        let honest = soft.sign(ORIGIN, passkey::flag::PRESENT);
        let route = rig.passkey_client(&soft, Arc::clone(&honest));

        // Before it is paired: the assertion proves the key, and the key is told it is not paired.
        let words = refusal(&route, VOICE_ALPN).await;
        assert!(words.contains("unpaired (code 2)"), "{words}");

        assert_eq!(
            rig.pair_passkey(&soft, "browser", false).await.unwrap(),
            "browser"
        );
        let rows = rig.store.paired().unwrap();
        assert_eq!(
            rows.len(),
            1,
            "the key that carried the message is not paired"
        );
        assert_eq!(rows[0].endpoint_id, soft.peer().to_string());
        let kept = rows[0].passkey.as_ref().expect("the row holds the passkey");
        assert_eq!(
            (kept.rp_id.as_str(), kept.origin.as_str()),
            ("door.example.com", ORIGIN)
        );

        // It connects with an assertion and runs a voice turn through the helper's own bridge.
        let conn: Arc<dyn Session> = Arc::from(route.connect(VOICE_ALPN).await.unwrap());
        assert_eq!(conn.peer(), rig.gateway);
        let (media, frames, _loudness) = turn(Arc::clone(&conn)).await;
        assert_eq!(media, Media::Datagram);
        assert!(
            frames >= FRAMES as usize - 2,
            "{frames} of {FRAMES} reply frames"
        );

        // The same assertion at the next hello proves nothing: the door's nonce is new.
        let replayed = rig.passkey_client(&soft, soft.replaying());
        drop(
            replayed
                .connect(VOICE_ALPN)
                .await
                .expect("the first hello is honest"),
        );
        let words = refusal(&replayed, VOICE_ALPN).await;
        assert!(words.contains("proof (code 1)"), "replayed: {words}");
        // An assertion made on another page, and one with no user present.
        let elsewhere = rig.passkey_client(
            &soft,
            soft.sign("https://evil.example", passkey::flag::PRESENT),
        );
        let words = refusal(&elsewhere, VOICE_ALPN).await;
        assert!(words.contains("proof (code 1)"), "another page: {words}");
        let absent = rig.passkey_client(&soft, soft.sign(ORIGIN, 0));
        let words = refusal(&absent, VOICE_ALPN).await;
        assert!(words.contains("proof (code 1)"), "nobody present: {words}");
        // No refusal names the key.
        assert!(!words.contains(&soft.peer().to_string()), "{words}");

        // A session held open at each door (the turn above ended its own). The same passkey at the WebRTC door.
        let held = route.connect(VOICE_ALPN).await.unwrap();
        let rtc = rig
            .passkey_rtc_client(&soft, honest)
            .connect(VOICE_ALPN)
            .await
            .expect("the passkey is admitted at the WebRTC door");

        // A revoke closes its sessions at both doors, and its next assertion is answered as any stranger's.
        assert!(rig.helper.gate().revoke("browser").unwrap().is_some());
        for (door, session) in [("webtransport", held.as_ref()), ("webrtc", rtc.as_ref())] {
            let ended = tokio::time::timeout(Duration::from_secs(5), session.closed())
                .await
                .unwrap_or_else(|_| panic!("the {door} door closes a revoked passkey's session"));
            assert_eq!(ended.code, Some(close::REVOKED), "{door}: {ended}");
        }
        let words = refusal(&route, VOICE_ALPN).await;
        assert!(words.contains("unpaired (code 2)"), "{words}");
        rig.stop().await;
    };
    tokio::time::timeout(DEADLINE, run)
        .await
        .expect("finished within the deadline");
}

/// Presence is enough unless the row asks for verification; and an invitation makes the kind
/// of row it was minted for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_row_that_asks_for_verification_refuses_a_touch_alone() {
    let run = async {
        let rig = Rig::start("passkey-verify").await;
        let soft = SoftPasskey::new();
        assert_eq!(
            rig.pair_passkey(&soft, "strict", true).await.unwrap(),
            "strict"
        );
        let touched = rig.passkey_client(&soft, soft.sign(ORIGIN, passkey::flag::PRESENT));
        let words = refusal(&touched, VOICE_ALPN).await;
        assert!(words.contains("proof (code 1)"), "{words}");
        let flags = passkey::flag::PRESENT | passkey::flag::VERIFIED;
        let verified = rig.passkey_client(&soft, soft.sign(ORIGIN, flags));
        drop(
            verified
                .connect(VOICE_ALPN)
                .await
                .expect("verified: admitted"),
        );

        // An ordinary invitation takes no passkey, and a passkey invitation takes no key.
        let other = SoftPasskey::new();
        let plain = rig.store.mint("laptop", now_secs()).unwrap();
        let session = rig
            .client(&SecretKey::generate())
            .connect(PAIR_ALPN)
            .await
            .unwrap();
        let offered = pair_passkey_over(session.as_ref(), &plain, &other.block()).await;
        assert!(
            matches!(offered, Err(PairError::Refused(Refusal::PasskeyOff))),
            "{offered:?}"
        );
        let site = Site::of_page(PAGE).unwrap();
        let for_passkey = rig
            .store
            .mint_passkey("tablet", &site, false, now_secs())
            .unwrap();
        let by_key = rig.pair_with(&SecretKey::generate(), &for_passkey).await;
        assert!(
            matches!(by_key, Err(PairError::Refused(Refusal::PasskeyNeeded))),
            "{by_key:?}"
        );
        assert_eq!(rig.store.paired().unwrap().len(), 1);
        rig.stop().await;
    };
    tokio::time::timeout(DEADLINE, run)
        .await
        .expect("finished within the deadline");
}

/// The door's timing row: dial to an admitted voice session and one voice hello answered, through the
/// door, beside what a browser on the gateway's own host does today, a WebSocket opened straight to the gateway.
/// Loopback. Run with `--ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a timing receipt, not a rule"]
async fn timing_dial_to_a_voice_hello_answered_through_the_door() {
    let rig = Rig::start("time").await;
    let key = SecretKey::generate();
    rig.pair(&key, "browser").await.unwrap();
    let route = rig.client(&key);
    let mut dials = Vec::new();
    let mut direct = Vec::new();
    for round in 0..21 {
        let started = std::time::Instant::now();
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}", rig.ws))
            .await
            .unwrap();
        if round > 0 {
            direct.push(started.elapsed());
        }
        let _closed = ws.close(None).await;
        let started = std::time::Instant::now();
        let conn: Arc<dyn Session> = Arc::from(route.connect(VOICE_ALPN).await.unwrap());
        let dialed = started.elapsed();
        let session = VoiceSession::open(Arc::clone(&conn), &Hello::default())
            .await
            .unwrap();
        let answered = started.elapsed();
        session.close();
        // The first round warms the client's socket and is left out.
        if round > 0 {
            dials.push((dialed, answered));
        }
    }
    let median = |pick: fn(&(Duration, Duration)) -> Duration| {
        let mut all: Vec<Duration> = dials.iter().map(pick).collect();
        all.sort();
        all[all.len() / 2].as_micros()
    };
    direct.sort();
    println!(
        "door to the helper, 20 dials: admitted median {} us, voice hello answered median {} us; a WebSocket straight to the gateway opens in median {} us",
        median(|d| d.0),
        median(|d| d.1),
        direct[direct.len() / 2].as_micros()
    );
    // The same two legs through the WebRTC door.
    let route = rig.rtc_client(&key);
    let mut dials = Vec::new();
    for round in 0..21 {
        let started = std::time::Instant::now();
        let conn: Arc<dyn Session> = Arc::from(route.connect(VOICE_ALPN).await.unwrap());
        let dialed = started.elapsed();
        let session = VoiceSession::open(Arc::clone(&conn), &Hello::default())
            .await
            .unwrap();
        let answered = started.elapsed();
        session.close();
        if round > 0 {
            dials.push((dialed, answered));
        }
    }
    let median = |pick: fn(&(Duration, Duration)) -> Duration| {
        let mut all: Vec<Duration> = dials.iter().map(pick).collect();
        all.sort();
        all[all.len() / 2].as_micros()
    };
    println!(
        "webrtc door to the helper, 20 dials: admitted median {} us, voice hello answered median {} us",
        median(|d| d.0),
        median(|d| d.1)
    );
    rig.stop().await;
}
