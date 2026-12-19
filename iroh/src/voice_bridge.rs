//! The helper's `vulpine/voice/1` bridge to the
//! gateway, behind this crate's `voice` feature.
//!
//! Each admitted session opens one ordinary WebSocket session to the gateway's loopback ws port (`[reach] helper_ws`),
//! so the gateway is untouched: it still sees a protocol v5 client sending and receiving 24 kHz PCM16.
//!
//! - **The control stream** carries the session's protocol v5 JSON both ways, byte for byte as the WebSocket text
//!   frames: each client control frame goes out as one text frame, each gateway text frame comes back as one control
//!   frame. Nothing is rewritten.
//! - **Up** ([`Uplink`]): mic datagrams are fenced by epoch (an older epoch is dropped and is not a gap), decoded to
//!   20 ms PCM16 and sent as binary frames, each the moment it is next in sequence. Only on a gap does the bridge wait,
//!   at most [`GAP_WAIT`] (one frame), for the missing frame or the next frame's FEC, then rebuilds or conceals it and
//!   moves on (0 ms in order). The reference channel (kind 2) is fenced and counted but not bridged yet.
//! - **Down** ([`Downlink`]): each `audio_chunk` event and its binary frame is cut into 20 ms frames and queued under
//!   the reply epoch; a frame is encoded to Opus only when it is due (a burst of TTS is read at copy speed, so an
//!   `audio_reset` behind it is met at once, and the frames it drops were never encoded). The epoch bumps on every `turn_started` and every `audio_reset`; `audio_reset`
//!   also drops every queued frame before the reset is written on the control stream, so no frame of the older epoch
//!   is sent after it (the client's fence drops the ones that raced it). Only `turn_audio_completed`
//!   pads the last partial frame, adds one silent frame that carries the encoder's 6.5 ms lookahead out, and flags it
//!   [`FLAG_LAST`]. `audio_chunk` events still ride the control stream, so the client's relay can cut the decoded
//!   stream back into the same chunks.
//! - **Pacing** ([`pace_offset`]): TTS runs faster than real time. The first [`PREFILL`] of an epoch goes at once, then
//!   frames go at 1.25 times real time, and never more than [`AHEAD_MAX`] ahead of real time from the epoch's first
//!   frame. That is the voice wire's rule with the helper's own clock standing in for the client's depth report, which
//!   lands with
//!   the relay's jitter buffer.
//!
//! - **Media streams**: a session accepted with `"media":"stream"` (the client cannot carry datagrams) sends
//!   its reply on one unidirectional stream from the start; a datagram session moves the reply there when the client
//!   asks ([`super::MediaMode`], `dir: down`) or when a datagram send fails for any reason but `TooLarge`, and resends
//!   what it still holds of the last [`super::HISTORY`] frames from the `seq` the client names. Mic frames are read from
//!   any unidirectional stream the client opens, into the same fence and gap wait as datagrams; when mic datagrams
//!   stop for [`super::MIC_STALL`] while the control stream lives, the helper asks the client to move the mic
//!   (`dir: up`). It asks the same way for a burst the transport lost: a `mic_mark` naming frames that
//!   never came ([`super::order`]), and a gap the uplink would skip unfilled ([`Uplink::resend_gap`]: the session's
//!   head, or a hole over [`FILL_MAX`]); the client keeps [`super::MIC_HISTORY`] mic frames for it.
//!   No redial: the session, its epochs and its sequence carry on. Datagrams are not tried again within the session.
//!
//! - **One owner, one session** ([`super::owners`]): a hello that resumes the gateway owner an older
//!   session of the same paired key still holds (a phone killed with no goodbye, whose QUIC connection the helper only
//!   drops at the 30 s idle timeout) ends that older session first, then retries the gateway's `owner_busy` until the
//!   gateway's teardown has detached the owner, at most [`super::owners::SUPERSEDE_WAIT`]. A session whose connection
//!   carried nothing for [`super::liveness::SILENT_AFTER`] ends as well, so a killed phone that does not redial here
//!   frees its owner then, not at the 30 s idle timeout.
//!
//! With the gateway's port closed the hello is refused with `gateway`, so a client falls back to `vulpine/ws/1` and
//! the ssh route. Counts are closed numbers ([`super::ServeCounts`]); no audio, word or address is logged.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use n0_future::{SinkExt, StreamExt};
use reach_core::session::{RecvPipe, SendPipe, Session};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_websockets::{ClientBuilder, Message, WebSocketStream};

use super::liveness::{Liveness, LISTEN_EVERY};
use super::opus::{carries_fec, OpusError, VoiceEncoder, FRAME};
use super::owners::{Owners, Seat, CLOSE_DRAIN, SUPERSEDE_WAIT};
use super::{
    answer, classify, encode_frame, moves_to_stream, read_control, read_media, recv_frame,
    seq_at_or_after, write_control, write_media, Accept, Answer, ControlFrame, Dir, Header, Kind,
    Media, MediaMode, ServeStats, DONE, FLAG_FEC, FLAG_LAST, HELLO_TIMEOUT, HISTORY, MIC_STALL,
    RATE_HZ,
};
use crate::helper_log as log;

/// The first 200 ms of a reply epoch go at once (the client's jitter buffer prefill).
pub const PREFILL: Duration = Duration::from_millis(200);
/// Never more than 400 ms ahead of real time.
pub const AHEAD_MAX: Duration = Duration::from_millis(400);
/// The uplink waits at most one frame on a gap.
pub const GAP_WAIT: Duration = Duration::from_millis(20);
/// The most frames one gap is filled with (1 s); a longer hole resyncs without filling.
pub const FILL_MAX: u32 = 50;
/// The most uplink frames held behind a gap before the gap is filled at once.
pub const HOLD_MAX: usize = 64;
/// How long the helper waits for the gateway's loopback session before refusing with `gateway`.
pub const GATEWAY_TIMEOUT: Duration = Duration::from_secs(3);
/// The control and datagram queues between the readers and the session loop.
const QUEUE: usize = 256;

/// When frame `index` (0-based) of a reply epoch is due, after the epoch's first frame: [`PREFILL`] at once, then
/// 1.25 times real time, and never more than [`AHEAD_MAX`] ahead of real time.
pub fn pace_offset(index: u64) -> Duration {
    let media_us = index.saturating_mul(u64::from(super::FRAME_MS) * 1000);
    let prefill_us = PREFILL.as_micros() as u64;
    let ahead_us = AHEAD_MAX.as_micros() as u64;
    let paced = media_us.saturating_sub(prefill_us) * 4 / 5;
    let capped = media_us.saturating_sub(ahead_us);
    Duration::from_micros(paced.max(capped))
}

fn add(counter: &AtomicU64, n: u64) {
    counter.fetch_add(n, Ordering::Relaxed);
}

fn nanos(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

// The uplink lives in its own file (the length cap).
#[path = "voice_uplink.rs"]
mod uplink;
pub use uplink::{MicCounts, Uplink};

/// The gateway audio awaiting its binary frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pending {
    None,
    /// An `audio_chunk` of this many bytes at 24 kHz mono.
    Carry(usize),
    /// An `audio_chunk` the bridge cannot carry (another rate or channel count).
    Skip,
}

/// The downlink: the reply epoch, the 20 ms framer, the encoder and the paced queue. Pure: the caller feeds it the
/// gateway's frames and the clock, and sends what [`Downlink::due`] returns.
pub struct Downlink {
    encoder: VoiceEncoder,
    epoch: u16,
    seq: u32,
    media_ts: u32,
    residual: Vec<i16>,
    pending: Pending,
    /// Frames were queued in this epoch since the last end-of-reply flush.
    open: bool,
    epoch_start: Option<Instant>,
    epoch_frames: u64,
    last_due: Option<Instant>,
    queue: VecDeque<(Instant, Header, Packet)>,
    stats: ServeStats,
}

/// A queued reply frame: its PCM until it is due, its Opus packet once encoded (an older epoch's tail is encoded when
/// the epoch bumps, before the encoder is replaced).
enum Packet {
    Pcm(Vec<i16>),
    Opus(Vec<u8>),
}

impl Downlink {
    /// A downlink starting at the accept's reply `epoch`.
    pub fn new(epoch: u16, stats: ServeStats) -> Result<Self, OpusError> {
        Ok(Downlink {
            encoder: VoiceEncoder::reply()?,
            epoch,
            seq: 0,
            media_ts: 0,
            residual: Vec::with_capacity(FRAME),
            pending: Pending::None,
            open: false,
            epoch_start: None,
            epoch_frames: 0,
            last_due: None,
            queue: VecDeque::new(),
            stats,
        })
    }

    /// The reply epoch in force.
    pub fn epoch(&self) -> u16 {
        self.epoch
    }

    /// Frames queued and not yet due.
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// One gateway text frame (the caller forwards it on the control stream after this returns).
    pub fn on_text(&mut self, text: &str, now: Instant) {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
            return;
        };
        match value.get("type").and_then(serde_json::Value::as_str) {
            Some("audio_chunk") => {
                let field = |name: &str| value.get(name).and_then(serde_json::Value::as_u64);
                self.pending = match (
                    field("byte_len"),
                    field("sample_rate_hz"),
                    field("channels"),
                ) {
                    (Some(len), Some(rate), Some(1)) if rate == u64::from(RATE_HZ) => {
                        usize::try_from(len).map_or(Pending::Skip, Pending::Carry)
                    }
                    _ => Pending::Skip,
                };
            }
            Some("audio_reset") => self.reset(),
            Some("turn_started") => {
                self.finish(now);
                self.bump();
            }
            // Text generation can finish while TTS still streams the rest of this reply.
            Some("turn_audio_completed") => self.finish(now),
            _ => {}
        }
    }

    /// One gateway binary frame: the PCM16 of the `audio_chunk` before it.
    pub fn on_binary(&mut self, bytes: &[u8], now: Instant) {
        let pending = std::mem::replace(&mut self.pending, Pending::None);
        match pending {
            Pending::Carry(len) if len == bytes.len() && len % 2 == 0 => {
                self.residual.extend(
                    bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|b| i16::from_le_bytes(*b)),
                );
                while self.residual.len() >= FRAME {
                    let frame: Vec<i16> = self.residual.drain(..FRAME).collect();
                    self.queue_frame(&frame, 0, now);
                }
            }
            _ => add(&self.stats.0.unbridged, 1),
        }
    }

    /// When the queue's first frame is due.
    pub fn next_due(&self) -> Option<Instant> {
        self.queue.front().map(|(due, _, _)| *due)
    }

    /// The frames due by `now`, in order, each encoded as it leaves the queue.
    pub fn due(&mut self, now: Instant) -> Vec<(Header, Vec<u8>)> {
        std::iter::from_fn(|| self.next_frame(now)).collect()
    }

    /// The next frame due by `now`, encoded as it leaves the queue; None when none is due. The
    /// session sends each frame before the next is encoded, so a backlog's first frame never waits for the rest's
    /// encodes.
    pub fn next_frame(&mut self, now: Instant) -> Option<(Header, Vec<u8>)> {
        while self.queue.front().is_some_and(|(due, _, _)| *due <= now) {
            let (_, header, packet) = self.queue.pop_front()?;
            if let Some(frame) = self.encoded(header, packet) {
                return Some(frame);
            }
        }
        None
    }

    /// The frame's Opus packet and its header with the FEC flag; None (counted unbridged) when the encoder fails.
    fn encoded(&mut self, mut header: Header, packet: Packet) -> Option<(Header, Vec<u8>)> {
        let packet = match packet {
            Packet::Opus(packet) => packet,
            Packet::Pcm(pcm) => {
                let started = Instant::now();
                let encoded = self.encoder.encode(&pcm).map(<[u8]>::to_vec);
                add(&self.stats.0.encode_ns, nanos(started));
                let Ok(packet) = encoded else {
                    add(&self.stats.0.unbridged, 1);
                    return None;
                };
                if carries_fec(&packet) {
                    header.flags |= FLAG_FEC;
                }
                packet
            }
        };
        Some((header, packet))
    }

    fn queue_frame(&mut self, pcm: &[i16], flags: u8, now: Instant) {
        let header = Header {
            kind: Kind::Reply,
            flags,
            epoch: self.epoch,
            seq: self.seq,
            media_ts: self.media_ts,
        };
        self.seq = self.seq.wrapping_add(1);
        self.media_ts = self.media_ts.wrapping_add(FRAME as u32);
        let start = *self.epoch_start.get_or_insert(now);
        let paced = start + pace_offset(self.epoch_frames);
        // Never before a frame already queued (an older epoch's tail goes first).
        let due = self.last_due.map_or(paced, |last| paced.max(last));
        self.epoch_frames += 1;
        self.last_due = Some(due);
        self.queue
            .push_back((due, header, Packet::Pcm(pcm.to_vec())));
        self.open = true;
    }

    /// The end of a reply: pad the partial frame, carry the lookahead out with one silent frame, flag it last.
    fn finish(&mut self, now: Instant) {
        if !self.open {
            return;
        }
        if !self.residual.is_empty() {
            let mut frame = std::mem::take(&mut self.residual);
            frame.resize(FRAME, 0);
            self.queue_frame(&frame, 0, now);
        }
        self.queue_frame(&[0i16; FRAME], FLAG_LAST, now);
        self.open = false;
    }

    fn bump(&mut self) {
        // The older epoch's queued tail is encoded now, by the encoder that carried the rest of its reply.
        let queued = std::mem::take(&mut self.queue);
        for (due, header, packet) in queued {
            if let Some((header, packet)) = self.encoded(header, packet) {
                self.queue.push_back((due, header, Packet::Opus(packet)));
            }
        }
        self.epoch = self.epoch.wrapping_add(1);
        self.media_ts = 0;
        self.residual.clear();
        self.pending = Pending::None;
        self.open = false;
        self.epoch_start = None;
        self.epoch_frames = 0;
        // A fresh encoder per epoch: no lookahead of the older reply bleeds into the newer one.
        if let Ok(encoder) = VoiceEncoder::reply() {
            self.encoder = encoder;
        }
    }

    /// `audio_reset`: every queued frame is dropped, never sent, and the epoch bumps.
    fn reset(&mut self) {
        add(&self.stats.0.dropped_down, self.queue.len() as u64);
        self.queue.clear();
        self.last_due = None;
        self.bump();
    }
}

type Gateway = WebSocketStream<TcpStream>;

/// Whose session a loopback socket carries, and where that is noted.
#[derive(Clone)]
struct Whose {
    came: crate::came::Came,
    peer: reach_core::PeerId,
}

/// The loopback session, and its note for as long as the socket is open.
type Dialed = (Gateway, Option<crate::came::Named>);

/// Open the loopback session to the gateway, or None (the hello is then refused with `gateway`). The socket is
/// noted as `whose` before the upgrade is written.
async fn dial_gateway(addr: SocketAddr, whose: &Whose) -> Option<Dialed> {
    let dial = async {
        let tcp = TcpStream::connect(addr).await.ok()?;
        let named = whose.came.name(&tcp, whose.peer);
        let builder = ClientBuilder::new().uri(&format!("ws://{addr}/")).ok()?;
        let (ws, _response) = builder.connect_on(tcp).await.ok()?;
        Some((ws, named))
    };
    tokio::time::timeout(GATEWAY_TIMEOUT, dial)
        .await
        .ok()
        .flatten()
}

/// How long the bridge waits before it asks again while the gateway still detaches a superseded owner.
const BUSY_RETRY: Duration = Duration::from_millis(150);

/// True for the gateway's `owner_busy` refusal (a retry word: the owner is still attached elsewhere).
fn owner_busy(text: &str) -> bool {
    text.contains("owner_busy")
        && serde_json::from_str::<serde_json::Value>(text)
            .is_ok_and(|v| v["type"] == "error" && v["code"] == "owner_busy")
}

/// Send the client's hello after a supersede. The gateway answers `owner_busy` until its teardown of the
/// older session detaches the owner (its own word says retry), so on that answer the bridge opens a fresh loopback
/// session, drops that session's own hello (the client read the first one) and sends the hello again, for at most
/// [`SUPERSEDE_WAIT`]. Returns the answer to forward (the last `owner_busy` when time ran out), or None when the
/// gateway is gone.
async fn hello_after_supersede(
    gateway: &mut Gateway,
    named: &mut Option<crate::came::Named>,
    addr: SocketAddr,
    whose: &Whose,
    hello: &str,
) -> Option<Message> {
    let deadline = Instant::now() + SUPERSEDE_WAIT;
    let attempt = async {
        loop {
            gateway.send(Message::text(hello.to_string())).await.ok()?;
            let reply = loop {
                let message = gateway.next().await?.ok()?;
                if message.is_text() {
                    break message;
                }
                if message.is_close() {
                    return None;
                }
            };
            if !reply.as_text().is_some_and(owner_busy) || Instant::now() >= deadline {
                return Some(reply);
            }
            tokio::time::sleep(BUSY_RETRY).await;
            let _closed = gateway.close().await;
            let (mut fresh, renamed) = dial_gateway(addr, whose).await?;
            let greeting = fresh.next().await?.ok()?;
            if !greeting.is_text() {
                return None;
            }
            *gateway = fresh;
            *named = renamed;
        }
    };
    tokio::time::timeout(SUPERSEDE_WAIT + GATEWAY_TIMEOUT, attempt)
        .await
        .ok()
        .flatten()
}

fn pcm_message(pcm: &[i16]) -> Message {
    let bytes: Vec<u8> = pcm.iter().flat_map(|s| s.to_le_bytes()).collect();
    Message::binary(bytes)
}

/// The helper's `vulpine/voice/1` handler: the gate admitted the key and its row's `voice` grant before this runs.
#[derive(Debug, Clone)]
pub struct VoiceHandler {
    gateway: SocketAddr,
    stats: ServeStats,
    /// Which live session holds which gateway owner (newest session of one key and owner wins).
    owners: Owners,
    /// Where each loopback session's socket is noted with the key it carries.
    came: crate::came::Came,
}

impl VoiceHandler {
    /// A handler bridging each session to the gateway's loopback ws port at `gateway`.
    pub fn new(gateway: SocketAddr) -> Self {
        VoiceHandler {
            gateway,
            stats: ServeStats::default(),
            owners: Owners::default(),
            came: crate::came::Came::new(),
        }
    }

    /// Note each loopback session's socket in `came` (the helper's own note, shared with its other bridge).
    pub fn naming(mut self, came: crate::came::Came) -> Self {
        self.came = came;
        self
    }

    pub fn stats(&self) -> ServeStats {
        self.stats.clone()
    }
}

impl ProtocolHandler for VoiceHandler {
    /// A connection whose first packet came and whose handshake never finished is logged
    /// (`step=handshake_failed`): the phone's deaf dial ([`super::hello_wait`]) seen from this side.
    async fn on_accepting(
        &self,
        accepting: iroh::endpoint::Accepting,
    ) -> Result<Connection, AcceptError> {
        let began = Instant::now();
        let handshake = accepting.await;
        if handshake.is_err() {
            add(&self.stats.0.unfinished, 1);
            log::voice(self.stats.0.seen(), "handshake_failed", began, &[]);
        }
        Ok(handshake?)
    }

    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        self.serve(Arc::new(crate::session::IrohSession::new(connection)))
            .await;
        Ok(())
    }
}

impl VoiceHandler {
    /// Serve one `vulpine/voice/1` session on `connection`, a reach session the accept rule already admitted, on any
    /// carrier: answer its hello, bridge it to the gateway's loopback ws port, and close it when the
    /// bridge ends.
    pub async fn serve(&self, connection: Arc<dyn Session>) {
        let c = &self.stats.0;
        // One stamped line per hello exchange, with where its time went (`crate::helper_log`).
        let (n, began) = (c.seen(), Instant::now());
        let opened = tokio::time::timeout(HELLO_TIMEOUT, connection.accept_bi()).await;
        let Ok(Ok(pipe)) = opened else {
            log::voice(n, "no_stream", began, &[]);
            connection.close(crate::REFUSED, b"hello");
            return;
        };
        let (mut send, mut recv) = (pipe.send, pipe.recv);
        let stream_at = Instant::now();
        let hello = match tokio::time::timeout(HELLO_TIMEOUT, read_control(recv.as_mut())).await {
            Ok(Ok(Some(hello))) => hello,
            _ => {
                log::voice(n, "no_hello", began, &[]);
                connection.close(crate::REFUSED, b"hello");
                return;
            }
        };
        let hello_at = Instant::now();
        let mut answered = answer(&hello, connection.caps().datagram_max);
        let whose = Whose {
            came: self.came.clone(),
            peer: connection.peer(),
        };
        let mut gateway = None;
        if matches!(answered, Answer::Accept(_)) {
            gateway = dial_gateway(self.gateway, &whose).await;
            if gateway.is_none() {
                answered = Answer::Refuse("gateway".to_string());
            }
        }
        let gateway_at = Instant::now();
        let written = write_control(send.as_mut(), &answered.to_json()).await;
        let marks = [began, stream_at, hello_at, gateway_at, Instant::now()];
        log::answered(n, &answered, written.is_ok(), marks);
        if written.is_err() {
            return;
        }
        let (Answer::Accept(accept), Some((gateway, named))) = (answered, gateway) else {
            add(&c.refused, 1);
            // Let the refusal reach the client, which closes; then close whatever is left.
            let _finished = send.finish();
            let _closed = tokio::time::timeout(HELLO_TIMEOUT, connection.closed()).await;
            connection.close(crate::REFUSED, b"refused");
            return;
        };
        add(&c.sessions, 1);
        let seat = self.owners.seat(connection.peer());
        let ends = Ends {
            stats: &self.stats,
            addr: self.gateway,
            seat,
            whose,
            named,
        };
        let mic = session(&connection, send, recv, gateway, &accept, ends).await;
        // How often a real hold lost datagrams on this link, and how often the helper asked again.
        log::voice(n, "ended", began, &mic.fields());
        connection.close(DONE, b"done");
    }
}

/// The reply's sender: datagrams or the media stream, and the last [`HISTORY`] frames for a resend.
struct DownSender {
    mode: Media,
    stream: Option<Box<dyn SendPipe>>,
    history: VecDeque<(Header, Vec<u8>)>,
}

impl DownSender {
    fn new(mode: Media) -> Self {
        DownSender {
            mode,
            stream: None,
            history: VecDeque::with_capacity(HISTORY),
        }
    }

    /// Send one reply frame; false when the connection cannot carry it at all.
    async fn send(
        &mut self,
        conn: &dyn Session,
        header: &Header,
        packet: &[u8],
        stats: &ServeStats,
    ) -> bool {
        let Ok(frame) = encode_frame(header, packet) else {
            return true;
        };
        if self.history.len() == HISTORY {
            self.history.pop_front();
        }
        self.history.push_back((*header, packet.to_vec()));
        if self.mode == Media::Datagram {
            match conn.send_datagram(frame.clone()) {
                Ok(()) => {
                    add(&stats.0.down_frames, 1);
                    return true;
                }
                Err(err) if moves_to_stream(&err) => {
                    self.mode = Media::Stream;
                    add(&stats.0.switched_down, 1);
                }
                Err(_) => return true,
            }
        }
        self.write(conn, &frame, stats).await
    }

    async fn write(&mut self, conn: &dyn Session, frame: &[u8], stats: &ServeStats) -> bool {
        if self.stream.is_none() {
            match conn.open_uni().await {
                Ok(stream) => self.stream = Some(stream),
                Err(_) => return false,
            }
        }
        let Some(stream) = self.stream.as_mut() else {
            return false;
        };
        if write_media(stream.as_mut(), frame).await.is_err() {
            return false;
        }
        add(&stats.0.down_frames, 1);
        add(&stats.0.stream_down, 1);
        true
    }

    /// The client asked for the media stream from `seq`: switch, then resend what is still held from there.
    async fn move_to_stream(&mut self, conn: &dyn Session, seq: u32, stats: &ServeStats) -> bool {
        if self.mode == Media::Datagram {
            self.mode = Media::Stream;
            add(&stats.0.switched_down, 1);
        }
        let resend: Vec<Vec<u8>> = self
            .history
            .iter()
            .filter(|(h, _)| seq_at_or_after(h.seq, seq))
            .filter_map(|(h, p)| encode_frame(h, p).ok().map(|f| f.to_vec()))
            .collect();
        for frame in resend {
            if !self.write(conn, &frame, stats).await {
                return false;
            }
            add(&stats.0.resent_down, 1);
        }
        true
    }
}

/// Ask the client to move its mic onto the media stream and resend from the first frame the uplink lacks (the
/// stall watch, and the lost head of a burst). False when the control stream is gone.
///
/// `lost` marks an ask for frames a mark or a gap named as lost (counted as a resend), and `ranged` limits it to
/// the hole in front of the frames the uplink already holds, when it holds some and the last mark (`mark`) names no
/// frame past them (a lost tail is asked for with the head, whole, not after it). Ok(true): the ask named a range.
/// Err: the control stream is gone.
async fn ask_mic_stream(
    send: &mut dyn SendPipe,
    up: &mut Uplink,
    stats: &ServeStats,
    (lost, ranged): (bool, bool),
    mark: Option<u32>,
) -> Result<bool, ()> {
    add(&stats.0.switched_up, 1);
    up.mic.switched_up += 1;
    up.mic.resends += u64::from(lost);
    let mut ask = MediaMode::new(Dir::Up, Media::Stream, up.next_seq().unwrap_or(0));
    let tail_held = mark.is_none_or(|mark| {
        up.held_through()
            .is_some_and(|through| seq_at_or_after(through, mark))
    });
    let hole = up.hole().filter(|_| ranged && tail_held);
    if let Some((_, until)) = hole {
        ask = ask.up_to(until);
    }
    write_control(send, &ask.to_json())
        .await
        .map(|()| hole.is_some())
        .map_err(|_| ())
}

/// One mic frame and whether it came on a media stream (the stall watch reads datagrams only).
type MicFrame = (Header, Bytes, bool);

/// Read every unidirectional stream the client opens (its mic media stream) into `tx`.
fn accept_mic_streams(
    conn: Arc<dyn Session>,
    tx: mpsc::Sender<MicFrame>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(mut recv) = conn.accept_uni().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                while let Ok(Some((header, packet))) = read_media(recv.as_mut()).await {
                    if tx.send((header, packet, true)).await.is_err() {
                        break;
                    }
                }
            });
        }
    })
}

/// The session's counters, the gateway's loopback address (a superseding hello may redial it) and its owner seat.
struct Ends<'a> {
    stats: &'a ServeStats,
    addr: SocketAddr,
    seat: Seat,
    whose: Whose,
    /// The gateway socket's note, kept while the session lives.
    named: Option<crate::came::Named>,
}

/// One bridged session, until the client, the connection or the gateway ends it, or a newer session of
/// the same key resumes its gateway owner.
async fn session(
    conn: &Arc<dyn Session>,
    mut send: Box<dyn SendPipe>,
    mut recv: Box<dyn RecvPipe>,
    mut gateway: Gateway,
    accept: &Accept,
    ends: Ends<'_>,
) -> MicCounts {
    let Ends {
        stats,
        addr,
        mut seat,
        whose,
        mut named,
    } = ends;
    // Boxed: the codec state is large, and the session future stays small.
    let (Ok(up), Ok(down)) = (
        Uplink::new(stats.clone()),
        Downlink::new(accept.epoch, stats.clone()),
    ) else {
        return MicCounts::default();
    };
    let (mut up, mut down) = (Box::new(up), Box::new(down));
    // Vulpine's client starts each session's mic at seq 0, so a burst whose first frames were lost shows.
    up.expect_from(0);
    let mut sender = DownSender::new(accept.media);
    let mut held = super::order::Held::default();
    // `read_control` is not cancel-safe (a frame may be half read), so it runs in its own task; so do datagrams.
    let (control_tx, mut control_rx) = mpsc::channel::<Vec<u8>>(QUEUE);
    let control = tokio::spawn(async move {
        while let Ok(Some(frame)) = read_control(recv.as_mut()).await {
            if control_tx.send(frame).await.is_err() {
                break;
            }
        }
    });
    let (mic_tx, mut mic_rx) = mpsc::channel::<MicFrame>(QUEUE);
    let streams = accept_mic_streams(Arc::clone(conn), mic_tx.clone());
    let datagrams = (accept.media == Media::Datagram).then(|| {
        let conn = Arc::clone(conn);
        tokio::spawn(async move {
            while let Ok((header, packet)) = recv_frame(conn.as_ref()).await {
                if mic_tx.send((header, packet, false)).await.is_err() {
                    break;
                }
            }
        })
    });
    // the fallback's stall watch on the mic: armed by mic datagrams, disarmed once the mic is on its media stream.
    let mut up_mode = accept.media;
    let mut last_mic: Option<Instant> = None;
    // The last mark's `seq` (a stall with its frames still missing is a lost burst, not a quiet mic); a resend
    // that named a range is pending; a finished range opens the ask again for what lay beyond it.
    let mut last_mark: Option<u32> = None;
    let (mut ranged_ask, mut reask) = (false, false);
    let stop = seat.stopped();
    let (mut hello_seen, mut superseded) = (false, false);
    // A carrier that cannot say what it heard is never called silent: its own close ends the session.
    let mut alive = Liveness::new(conn.heard().unwrap_or(0), Instant::now());
    let mut listen_at = tokio::time::Instant::now() + LISTEN_EVERY;
    loop {
        let now = tokio::time::Instant::now();
        let up_at = up.deadline().map(tokio::time::Instant::from_std);
        let down_at = down.next_due().map(tokio::time::Instant::from_std);
        let held_at = held.deadline().map(tokio::time::Instant::from_std);
        let stall_at = last_mic
            .filter(|_| up_mode == Media::Datagram)
            .map(|at| tokio::time::Instant::from_std(at + MIC_STALL));
        let mut pcm = Vec::new();
        tokio::select! {
            message = gateway.next() => {
                let Some(Ok(message)) = message else { break };
                let now = Instant::now();
                if let Some(text) = message.as_text() {
                    seat.on_gateway_text(text);
                    // The epoch moves (and an `audio_reset` drops the queue) before the client reads the frame.
                    down.on_text(text, now);
                    if write_control(send.as_mut(), text.as_bytes()).await.is_err() {
                        break;
                    }
                } else if message.is_binary() {
                    down.on_binary(message.as_payload(), now);
                } else if message.is_close() {
                    break;
                }
            }
            frame = control_rx.recv() => {
                let Some(frame) = frame else { break };
                match classify(&frame) {
                    ControlFrame::MediaMode(mode) if mode.dir == Dir::Down && mode.to == Media::Stream => {
                        if !sender.move_to_stream(conn.as_ref(), mode.seq, stats).await {
                            break;
                        }
                    }
                    ControlFrame::MediaMode(_) | ControlFrame::Unknown => {}
                    ControlFrame::MicMark(mark) => {
                        let now = Instant::now();
                        held.mark(mark.seq, now);
                        // A mark naming mic frames that never came arms the stall watch no datagram armed, so a
                        // burst lost whole is asked for again on the media stream (`order::lacks`).
                        last_mark = Some(mark.seq);
                        if last_mic.is_none() && super::order::lacks(up.next_seq(), mark.seq) {
                            last_mic = Some(now);
                        }
                    }
                    ControlFrame::Session => {
                        // Protocol v5 frames are JSON text; anything else ends the session.
                        let Ok(text) = String::from_utf8(frame) else { break };
                        // The client's first frame is its hello: one resuming an owner an older session of this
                        // key still holds ends that session (and waits for its gateway socket) before it goes on.
                        if !hello_seen {
                            hello_seen = true;
                            if seat.supersede(&text).await {
                                add(&stats.0.superseded, 1);
                                let Some(reply) = hello_after_supersede(&mut gateway, &mut named, addr, &whose, &text).await else {
                                    break;
                                };
                                let reply = reply.as_text().unwrap_or_default();
                                seat.on_gateway_text(reply);
                                if write_control(send.as_mut(), reply.as_bytes()).await.is_err() {
                                    break;
                                }
                                continue;
                            }
                        }
                        // It goes on below, after the microphone frames its client sent before it.
                        held.push(text);
                    }
                }
            }
            got = mic_rx.recv() => {
                let Some((header, packet, on_stream)) = got else { break };
                held.on_mic(Instant::now());
                if on_stream {
                    up_mode = Media::Stream;
                    add(&stats.0.stream_up, 1);
                    up.mic.stream_up += 1;
                } else if header.kind == Kind::Mic {
                    last_mic = Some(Instant::now());
                }
                pcm = up.push(&header, packet, Instant::now());
            }
            () = tokio::time::sleep_until(stall_at.unwrap_or(now)), if stall_at.is_some() => {
                up_mode = Media::Stream;
                // A stall with the mark's frames missing is a lost burst; one with no mark is a quiet mic.
                let lost = last_mark.is_some_and(|mark| super::order::lacks(up.next_seq(), mark));
                let Ok(ranged) = ask_mic_stream(send.as_mut(), &mut up, stats, (lost, true), last_mark).await else {
                    break;
                };
                ranged_ask = ranged;
                if ranged {
                    // The hole waits for its resend, as a gap the uplink asked about itself does.
                    up.wait_for_resend(Instant::now() + super::order::RESEND_WAIT);
                }
                // Frames waiting behind a mark wait for the resend from here, not from the mark.
                held.asked(Instant::now());
            }
            () = tokio::time::sleep_until(up_at.unwrap_or(now)), if up_at.is_some() => {
                let now = Instant::now();
                if up.resend_gap() && up_mode == Media::Datagram {
                    // A burst's first frames (or over a second of it) never came: ask for them again rather
                    // than skip past them. Only for the hole: the frames behind it are held already.
                    up_mode = Media::Stream;
                    let Ok(ranged) = ask_mic_stream(send.as_mut(), &mut up, stats, (true, true), last_mark).await else {
                        break;
                    };
                    ranged_ask = ranged;
                    up.wait_for_resend(now + super::order::RESEND_WAIT);
                    held.asked(now);
                } else {
                    pcm = up.on_deadline(now);
                }
            }
            () = tokio::time::sleep_until(down_at.unwrap_or(now)), if down_at.is_some() => {}
            () = tokio::time::sleep_until(held_at.unwrap_or(now)), if held_at.is_some() => {}
            () = stop.notified() => {
                superseded = true;
                break;
            }
            () = tokio::time::sleep_until(listen_at) => {
                listen_at = tokio::time::Instant::now() + LISTEN_EVERY;
                if conn.heard().is_some_and(|heard| alive.silent(heard, Instant::now())) {
                    add(&stats.0.silent, 1);
                    break;
                }
            }
        }
        let mut gone = false;
        for frame in &pcm {
            if gateway.send(pcm_message(frame)).await.is_err() {
                gone = true;
                break;
            }
        }
        if !mic_rx.is_empty() {
            // Frames that wait in the queue have arrived: the mark's wait is for frames that have not.
            held.on_mic(Instant::now());
        }
        let now = Instant::now();
        if ranged_ask && up.deadline().is_none() {
            // The hole a ranged resend named is filled. What the mark names beyond the frames the uplink held
            // (a tail the datagrams lost too) is asked for by the mark's own wait below, from the first frame lacking.
            ranged_ask = false;
            reask = true;
            held.reopen(now);
        }
        if (up_mode == Media::Datagram || reask)
            && held.expired(now)
            && held
                .unasked()
                .is_some_and(|mark| super::order::lacks(up.next_seq(), mark))
        {
            // The mark's frames never came (or a starved loop met this before the stall watch): ask for them on
            // the media stream before the frames behind the mark give up on them.
            up_mode = Media::Stream;
            reask = false;
            if ask_mic_stream(send.as_mut(), &mut up, stats, (true, false), last_mark)
                .await
                .is_err()
            {
                break;
            }
            held.asked(now);
        }
        for text in held.ready(up.next_seq(), now) {
            gone = gone || gateway.send(Message::text(text)).await.is_err();
        }
        if gone {
            break;
        }
        let due_by = Instant::now();
        while let Some((header, packet)) = down.next_frame(due_by) {
            if !sender.send(conn.as_ref(), &header, &packet, stats).await {
                gone = true;
                break;
            }
        }
        if gone {
            break;
        }
        // Give the connection's driver its turn: it was woken onto this worker by the sends above, and a burst of
        // gateway audio keeps every branch ready, so without a yield nothing leaves until the burst is encoded.
        tokio::task::yield_now().await;
    }
    control.abort();
    streams.abort();
    if let Some(datagrams) = datagrams {
        datagrams.abort();
    }
    for text in held.flush() {
        let _sent = gateway.send(Message::text(text)).await;
    }
    let _closed = gateway.close().await;
    if superseded {
        // The superseding hello waits on this: the gateway has read the close, and its teardown detaches the owner
        // shortly after (the superseding hello retries the gateway's `owner_busy` meanwhile, [`hello_after_supersede`]).
        let drain = async { while let Some(Ok(_)) = gateway.next().await {} };
        let _drained = tokio::time::timeout(CLOSE_DRAIN, drain).await;
    }
    seat.end();
    up.mic
}

#[cfg(test)]
#[path = "voice_bridge_tests.rs"]
mod tests;
