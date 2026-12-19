//! The client machine's relay end of
//! `vulpine/voice/1`, behind this crate's `voice` feature. A loopback Client Core (a native app or a browser
//! shell) is unchanged: it dials the relay's loopback ws port and speaks protocol v5 with 24 kHz PCM16, and
//! [`relay`] is its WebSocket server for one session.
//!
//! - **Control.** Every text frame from the loopback client goes up the control stream byte for byte; every control
//!   frame from the helper comes down as a text frame, in order, except the voice layer's own ([`super::MediaMode`]).
//! - **Up.** Binary PCM16 frames (any length; a Client Core sends 2048-sample chunks) are cut into 20 ms frames,
//!   encoded (24 kbit/s, wideband, FEC) and sent the moment each is whole, as mic datagrams or on the mic's media
//!   stream. The last [`super::MIC_HISTORY`] frames (5.12 s, a whole held burst) are kept for a resend when the helper
//!   asks for the stream.
//! - **Down.** Reply frames (datagrams, or the reply's media stream) go through the [`Jitter`] buffer (the jitter
//!   rule's depths for the path), decoded in order. The helper still sends each `audio_chunk` event on the control stream, so the relay
//!   cuts the decoded stream back into the same chunks: an `audio_chunk` text frame is held until its samples are out of
//!   the jitter buffer, then sent with one binary frame of exactly its `byte_len` (the codec's 6.5 ms lookahead skipped
//!   at each epoch's start), and every later control frame waits behind it, so the loopback client sees the very event
//!   order the gateway sent. `audio_reset` drops every held chunk of the older epoch and passes at once.
//! - **Stream fallback.** Inside a live reply, 100 ms ([`super::STALL`]) without a reply datagram while the
//!   control stream lives moves the reply onto its media stream: the relay writes `media_mode` with the first `seq` it
//!   lacks, the helper resends what it holds from there and carries on, and the turn finishes on the same connection.
//!   The mic moves when the helper asks, or when a datagram send fails for any reason but `TooLarge`. A session whose
//!   peer cannot carry datagrams starts on the streams.
//! - **Trace.** [`RelayReport::voice_media_row`] is the latency trace's `voice_media` row (closed words and counts:
//!   route, via, frame_ms, mode, loss_pct, late_pct, fec_recovered, concealed, depth_ms, first_depth_ms), and each switch is a
//!   `media_mode` row. Never audio, a word, an address or a key.
//!
//! [`Inject`] drops frames on purpose (a seeded loss rate both ways, or every reply datagram after the Nth): the relay
//! tests' network faults. Off unless a caller sets it; the CLI never does.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use n0_future::{SinkExt, StreamExt};
use reach_core::session::{RecvPipe, SendPipe, Session};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_websockets::{Message, ServerBuilder};

use super::jitter::{Depths, Jitter, JitterCounts, Released};
use super::opus::{carries_fec, VoiceEncoder, FRAME, LOOKAHEAD_SAMPLES};
use super::{
    classify, encode_frame, epoch_after, moves_to_stream, read_control, read_media, recv_frame,
    write_control, write_media, ControlFrame, Dir, Header, Kind, Media, MediaMode, VoiceError,
    VoiceSession, DONE, FLAG_FEC, FRAME_MS, FRAME_SAMPLES, MIC_HISTORY, RATE_HZ, STALL,
};

/// A held `audio_chunk` at the head of the queue is sent padded once it has waited this long with no frame of its
/// epoch ever arriving (an epoch with a playout clock always completes its chunks by their deadlines).
const CHUNK_WAIT: Duration = Duration::from_secs(2);
/// The queues between the readers and the session loop.
const QUEUE: usize = 256;
/// Reply PCM kept per epoch at most (60 s at 24 kHz): a longer reply restarts its buffer (never seen; a bound).
const PCM_MAX: usize = 60 * RATE_HZ as usize;

/// Network faults on purpose (the relay tests): drop `loss_pct` percent of the mic frames sent and of the reply
/// datagrams received (seeded), every reply datagram after the first `cut_down_after`, and every mic datagram
/// after the first `cut_up_after` or among the first `cut_up_first` (a burst whose tail or head was lost; a resend on
/// the media stream is never cut).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Inject {
    pub loss_pct: f64,
    pub seed: u64,
    pub cut_down_after: Option<u64>,
    pub cut_up_after: Option<u64>,
    pub cut_up_first: Option<u64>,
}

/// What [`relay`] reads besides the session.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RelayOptions {
    /// the jitter rule's depths for the path the connection is on (`Depths::for_via`).
    pub depths: Depths,
    pub inject: Inject,
}

/// One switch onto a media stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Switch {
    pub dir: Dir,
    pub to: Media,
}

/// What one relayed session did: closed words and counts.
#[derive(Debug, Clone, PartialEq)]
pub struct RelayReport {
    /// The path word the session started on (`direct`, `relay`, `local`), when known.
    pub via: Option<&'static str>,
    /// How the session started (the helper's accept).
    pub started: Media,
    pub up_mode: Media,
    pub down_mode: Media,
    pub switches: Vec<Switch>,
    pub jitter: JitterCounts,
    /// Mic frames encoded and sent (by either carrier), resent, and dropped on purpose by [`Inject`].
    pub up_frames: u64,
    pub up_resent: u64,
    pub up_injected: u64,
    /// Reply datagrams dropped on purpose by [`Inject`], and reply frames read from the media stream.
    pub down_injected: u64,
    pub down_stream: u64,
    /// `audio_chunk` events sent with their audio, and those sent padded (their epoch's playout stalled).
    pub chunks: u64,
    pub chunks_padded: u64,
    /// `audio_chunk` events of an older epoch dropped at an `audio_reset`.
    pub chunks_dropped: u64,
}

impl RelayReport {
    fn new(via: Option<&'static str>, started: Media) -> Self {
        RelayReport {
            via,
            started,
            up_mode: started,
            down_mode: started,
            switches: Vec::new(),
            jitter: JitterCounts::default(),
            up_frames: 0,
            up_resent: 0,
            up_injected: 0,
            down_injected: 0,
            down_stream: 0,
            chunks: 0,
            chunks_padded: 0,
            chunks_dropped: 0,
        }
    }

    /// the latency trace's `voice_media` trace row for the session.
    pub fn voice_media_row(&self) -> String {
        let j = &self.jitter;
        let pct = |n: u64| {
            if j.released == 0 {
                0.0
            } else {
                (1000.0 * n as f64 / j.released as f64).round() / 10.0
            }
        };
        let mode = match self.down_mode {
            Media::Datagram => "datagram",
            Media::Stream => "stream",
        };
        format!(
            "voice_media route=iroh via={} frame_ms={FRAME_MS} mode={mode} loss_pct={} late_pct={} fec_recovered={} \
             concealed={} depth_ms={} first_depth_ms={} switches={}",
            self.via.unwrap_or("none"),
            pct(j.fec_recovered + j.concealed),
            pct(j.late),
            j.fec_recovered,
            j.concealed,
            j.depth_ms,
            j.depth_at_first_ms,
            self.switches.len(),
        )
    }
}

/// One reply epoch's start, as the loopback client met it. `depth_ms` is the jitter buffer's start depth
/// for the epoch; `first_slot` the slot of the first frame that arrived (0 unless the first frames were lost);
/// `held_us` how long the epoch's first audio was held, from that frame's arrival to its first `audio_chunk` going down
/// the loopback. The start depth is honored when `held_us + first_slot * 20 ms >= depth_ms`. The row is
/// `reply_start epoch=<n> depth_ms=<n> first_slot=<n> held_us=<n>`: closed numbers only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyStart {
    pub epoch: u16,
    pub depth_ms: u32,
    pub first_slot: u32,
    pub held_us: u64,
}

impl ReplyStart {
    /// The trace row.
    pub fn row(&self) -> String {
        format!(
            "reply_start epoch={} depth_ms={} first_slot={} held_us={}",
            self.epoch, self.depth_ms, self.first_slot, self.held_us
        )
    }

    /// A `reply_start` row read back (a relay's `row` callback); None for any other row.
    pub fn parse(row: &str) -> Option<ReplyStart> {
        let rest = row.strip_prefix("reply_start ")?;
        let mut start = ReplyStart {
            epoch: 0,
            depth_ms: 0,
            first_slot: 0,
            held_us: 0,
        };
        let mut seen = 0u8;
        for field in rest.split(' ') {
            let (key, value) = field.split_once('=')?;
            match key {
                "epoch" => (start.epoch, seen) = (value.parse().ok()?, seen | 1),
                "depth_ms" => (start.depth_ms, seen) = (value.parse().ok()?, seen | 2),
                "first_slot" => (start.first_slot, seen) = (value.parse().ok()?, seen | 4),
                "held_us" => (start.held_us, seen) = (value.parse().ok()?, seen | 8),
                _ => {}
            }
        }
        (seen == 15).then_some(start)
    }

    /// The start depth was honored: the first audio waited at least the depth after its slot 0 would have come.
    pub fn honored(&self) -> bool {
        self.held_us + u64::from(self.first_slot) * u64::from(FRAME_MS) * 1000
            >= u64::from(self.depth_ms) * 1000
    }
}

/// the fallback's `media_mode` trace row for one switch.
pub fn media_mode_row(switch: Switch) -> String {
    let dir = match switch.dir {
        Dir::Up => "up",
        Dir::Down => "down",
    };
    let to = match switch.to {
        Media::Datagram => "datagram",
        Media::Stream => "stream",
    };
    format!("media_mode dir={dir} to={to}")
}

impl Inject {
    /// Whether the frame `seq` of direction `dir` is dropped by the seeded loss rate: a pure function of the seed,
    /// the direction and the frame's number (splitmix64's finalizer, no new dependency), so a run loses the same
    /// frames however its two directions interleave (one running coin for both made the set of lost
    /// frames depend on the order mic sends and reply receives happened to take).
    #[must_use]
    pub fn drops(&self, dir: Dir, seq: u32) -> bool {
        if self.loss_pct <= 0.0 {
            return false;
        }
        let lane: u64 = match dir {
            Dir::Up => 0x9E37_79B9_7F4A_7C15,
            Dir::Down => 0xC2B2_AE3D_27D4_EB4F,
        };
        let mut x =
            self.seed ^ lane ^ (u64::from(seq) << 1 | 1).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^= x >> 31;
        (x >> 11) as f64 / (1u64 << 53) as f64 * 100.0 < self.loss_pct
    }
}

/// What waits to go down to the loopback client, in the helper's order.
enum Out {
    Text(String),
    /// An `audio_chunk` event: its text, its epoch and its samples' place in the epoch's stream.
    Chunk {
        text: String,
        epoch: u16,
        start: usize,
        len: usize,
    },
}

impl Out {
    /// A chunk's epoch and the first and last reply slots its samples come from (the lookahead skipped).
    fn slots(&self) -> Option<(u16, u32, u32)> {
        match self {
            Out::Chunk {
                epoch, start, len, ..
            } => {
                let skip = LOOKAHEAD_SAMPLES as usize;
                let first = (start + skip) / FRAME;
                let last = (start + len + skip).div_ceil(FRAME).saturating_sub(1);
                Some((
                    *epoch,
                    u32::try_from(first).unwrap_or(u32::MAX),
                    u32::try_from(last).unwrap_or(u32::MAX),
                ))
            }
            Out::Text(_) => None,
        }
    }
}

/// One epoch's decoded reply, placed by slot (a slot never released stays silent).
#[derive(Default)]
struct EpochPcm {
    buf: Vec<i16>,
    /// Samples out of the jitter buffer so far (the end of the highest released slot).
    upto: usize,
}

/// The reply's chunker: the helper's control frames in order, each `audio_chunk` held for its samples.
struct Chunker {
    epoch: u16,
    offset: usize,
    out: VecDeque<Out>,
    pcm: BTreeMap<u16, EpochPcm>,
    /// Since when the queue's head chunk has been at the head.
    head_since: Option<Instant>,
    /// The latest epoch whose first frame came, and when; its first chunk down reports the hold.
    first: Option<(u16, Instant, u32, u32)>,
    noted: Option<u16>,
    /// Reply starts measured and not yet reported as rows.
    starts: Vec<ReplyStart>,
}

impl Chunker {
    fn new(epoch: u16) -> Self {
        Chunker {
            epoch,
            offset: 0,
            out: VecDeque::new(),
            pcm: BTreeMap::new(),
            head_since: None,
            first: None,
            noted: None,
            starts: Vec::new(),
        }
    }

    /// A reply frame went into the jitter buffer at `now`: the first one of an epoch starts its hold.
    fn note_frame(&mut self, jitter: &Jitter, slot: u32, now: Instant) {
        let Some(epoch) = jitter.epoch() else {
            return;
        };
        if jitter.started() && self.noted != Some(epoch) {
            self.noted = Some(epoch);
            self.first = Some((epoch, now, jitter.counts().depth_at_first_ms, slot));
        }
    }

    /// A chunk of `epoch` went down the loopback: the epoch's first one ends its hold.
    fn note_sent(&mut self, epoch: u16) {
        if let Some((first_epoch, at, depth_ms, first_slot)) = self.first {
            if first_epoch == epoch {
                self.first = None;
                self.starts.push(ReplyStart {
                    epoch,
                    depth_ms,
                    first_slot,
                    held_us: u64::try_from(at.elapsed().as_micros()).unwrap_or(u64::MAX),
                });
            }
        }
    }

    /// When the head chunk is due (its first slot's deadline) and its last slot: its missing frames are filled then.
    fn head_due(&self, jitter: &Jitter) -> Option<(Instant, u32)> {
        let (epoch, first, last) = self.out.front()?.slots()?;
        if jitter.epoch() != Some(epoch) {
            return None;
        }
        jitter.due_at(first).map(|at| (at, last))
    }

    fn bump(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.offset = 0;
    }

    /// The helper's end of a reply in the current epoch: its last frame's slot, when the epoch carried audio (the
    /// padded partial frame, then one silent frame carrying the lookahead out).
    fn end_slot(&self) -> Option<u32> {
        (self.offset > 0).then(|| u32::try_from(self.offset.div_ceil(FRAME)).unwrap_or(u32::MAX))
    }

    fn place(&mut self, released: &Released) {
        let pcm = self.pcm.entry(released.epoch).or_default();
        let at = released.slot as usize * FRAME;
        if at + FRAME > PCM_MAX {
            return;
        }
        if pcm.buf.len() < at + FRAME {
            pcm.buf.resize(at + FRAME, 0);
        }
        pcm.buf[at..at + FRAME].copy_from_slice(&released.pcm);
        pcm.upto = pcm.upto.max(at + FRAME);
    }
}

fn pcm_bytes(pcm: &[i16]) -> Vec<u8> {
    pcm.iter().flat_map(|s| s.to_le_bytes()).collect()
}

/// The `type` of a protocol v5 JSON frame, and an `audio_chunk`'s sample count when it is 24 kHz mono.
fn frame_kind(text: &str) -> (Option<String>, Option<usize>) {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return (None, None);
    };
    let kind = value
        .get("type")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    let field = |name: &str| value.get(name).and_then(serde_json::Value::as_u64);
    let samples = match (
        field("byte_len"),
        field("sample_rate_hz"),
        field("channels"),
    ) {
        (Some(len), Some(rate), Some(1)) if rate == u64::from(RATE_HZ) && len % 2 == 0 => {
            usize::try_from(len / 2).ok()
        }
        _ => None,
    };
    (kind, samples)
}

/// The mic's sender: the encoder, the 20 ms framer, datagrams or the media stream, and the resend history.
struct MicSender {
    encoder: Box<VoiceEncoder>,
    residual: Vec<i16>,
    seq: u32,
    media_ts: u32,
    mode: Media,
    stream: Option<Box<dyn SendPipe>>,
    history: VecDeque<(Header, Vec<u8>)>,
}

impl MicSender {
    /// Encode and send every whole 20 ms frame in `bytes` (PCM16 LE); false when the connection is gone.
    async fn push(
        &mut self,
        conn: &dyn Session,
        bytes: &[u8],
        inject: &Inject,
        report: &mut RelayReport,
    ) -> bool {
        self.residual.extend(
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| i16::from_le_bytes(*b)),
        );
        while self.residual.len() >= FRAME {
            let frame: Vec<i16> = self.residual.drain(..FRAME).collect();
            let Ok(packet) = self.encoder.encode(&frame).map(<[u8]>::to_vec) else {
                continue;
            };
            let header = Header {
                kind: Kind::Mic,
                flags: if carries_fec(&packet) { FLAG_FEC } else { 0 },
                epoch: 0,
                seq: self.seq,
                media_ts: self.media_ts,
            };
            self.seq = self.seq.wrapping_add(1);
            self.media_ts = self.media_ts.wrapping_add(FRAME as u32);
            if self.history.len() == MIC_HISTORY {
                self.history.pop_front();
            }
            self.history.push_back((header, packet.clone()));
            report.up_frames += 1;
            let cut = self.mode == Media::Datagram
                && (inject.cut_up_after.is_some_and(|n| report.up_frames > n)
                    || inject.cut_up_first.is_some_and(|n| report.up_frames <= n));
            if cut || inject.drops(Dir::Up, header.seq) {
                report.up_injected += 1;
                continue;
            }
            if !self.send(conn, &header, &packet, report).await {
                return false;
            }
        }
        true
    }

    async fn send(
        &mut self,
        conn: &dyn Session,
        header: &Header,
        packet: &[u8],
        report: &mut RelayReport,
    ) -> bool {
        let Ok(frame) = encode_frame(header, packet) else {
            return true;
        };
        if self.mode == Media::Datagram {
            match conn.send_datagram(frame.clone()) {
                Ok(()) => return true,
                Err(err) if moves_to_stream(&err) => self.switch(report),
                Err(_) => return true,
            }
        }
        self.write(conn, &frame).await
    }

    fn switch(&mut self, report: &mut RelayReport) {
        if self.mode == Media::Datagram {
            self.mode = Media::Stream;
            report.up_mode = Media::Stream;
            report.switches.push(Switch {
                dir: Dir::Up,
                to: Media::Stream,
            });
        }
    }

    async fn write(&mut self, conn: &dyn Session, frame: &[u8]) -> bool {
        if self.stream.is_none() {
            match conn.open_uni().await {
                Ok(stream) => self.stream = Some(stream),
                Err(_) => return false,
            }
        }
        match self.stream.as_mut() {
            Some(stream) => write_media(stream.as_mut(), frame).await.is_ok(),
            None => false,
        }
    }

    /// The helper asked for the mic's media stream from `ask.seq`, up to (not including) `ask.until` when it names
    /// one (the hole at a burst's head, not the frames it already holds).
    async fn move_to_stream(
        &mut self,
        conn: &dyn Session,
        ask: &MediaMode,
        report: &mut RelayReport,
    ) -> bool {
        self.switch(report);
        let resend: Vec<Bytes> = self
            .history
            .iter()
            .filter(|(h, _)| ask.wants(h.seq))
            .filter_map(|(h, p)| encode_frame(h, p).ok())
            .collect();
        for frame in resend {
            if !self.write(conn, &frame).await {
                return false;
            }
            report.up_resent += 1;
        }
        true
    }
}

/// One reply frame and whether it came on the media stream.
type ReplyFrame = (Header, Bytes, bool);

fn spawn_readers(
    conn: &Arc<dyn Session>,
    started: Media,
    mut recv: Box<dyn RecvPipe>,
) -> (
    mpsc::Receiver<Vec<u8>>,
    mpsc::Receiver<ReplyFrame>,
    Vec<tokio::task::JoinHandle<()>>,
) {
    let (control_tx, control_rx) = mpsc::channel::<Vec<u8>>(QUEUE);
    let (media_tx, media_rx) = mpsc::channel::<ReplyFrame>(QUEUE);
    let mut tasks = vec![tokio::spawn(async move {
        while let Ok(Some(frame)) = read_control(recv.as_mut()).await {
            if control_tx.send(frame).await.is_err() {
                break;
            }
        }
    })];
    let streams_conn = Arc::clone(conn);
    let streams_tx = media_tx.clone();
    tasks.push(tokio::spawn(async move {
        while let Ok(mut stream) = streams_conn.accept_uni().await {
            let tx = streams_tx.clone();
            tokio::spawn(async move {
                while let Ok(Some((header, packet))) = read_media(stream.as_mut()).await {
                    if tx.send((header, packet, true)).await.is_err() {
                        break;
                    }
                }
            });
        }
    }));
    if started == Media::Datagram {
        let conn = Arc::clone(conn);
        tasks.push(tokio::spawn(async move {
            while let Ok((header, packet)) = recv_frame(conn.as_ref()).await {
                if media_tx.send((header, packet, false)).await.is_err() {
                    break;
                }
            }
        }));
    }
    (control_rx, media_rx, tasks)
}

/// Carry one loopback WebSocket session over an accepted `vulpine/voice/1` session until either side ends it.
/// `row` receives each `media_mode` trace row as it happens; the `voice_media` row is the report's.
pub async fn relay<S>(
    io: S,
    session: VoiceSession,
    via: Option<&'static str>,
    options: RelayOptions,
    mut row: impl FnMut(&str),
) -> Result<RelayReport, VoiceError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (conn, accept, halves) = session.into_parts();
    let Some((mut send, recv)) = halves else {
        return Err(VoiceError::Protocol(
            "the session's control stream is shared",
        ));
    };
    let (_request, mut ws) = ServerBuilder::new()
        .accept(io)
        .await
        .map_err(|err| VoiceError::Connect(format!("loopback handshake: {err}")))?;
    let mut report = RelayReport::new(via, accept.media);
    let encoder = VoiceEncoder::uplink().map_err(|_| VoiceError::Protocol("the uplink encoder"))?;
    let mut jitter =
        Jitter::new(options.depths).map_err(|_| VoiceError::Protocol("the reply decoder"))?;
    let mut mic = MicSender {
        encoder: Box::new(encoder),
        residual: Vec::with_capacity(FRAME * 2),
        seq: 0,
        media_ts: 0,
        mode: accept.media,
        stream: None,
        history: VecDeque::with_capacity(MIC_HISTORY),
    };
    let mut marker = super::order::Marker::default();
    let mut chunker = Chunker::new(accept.epoch);
    let mut down_mode = accept.media;
    let mut down_datagrams = 0u64;
    let mut last_datagram: Option<Instant> = None;
    let (mut control_rx, mut media_rx, tasks) = spawn_readers(&conn, accept.media, recv);
    let mut released = Vec::new();
    loop {
        let now = tokio::time::Instant::now();
        let poll_at = jitter.next_deadline().map(tokio::time::Instant::from_std);
        let stall_at = last_datagram
            .filter(|_| down_mode == Media::Datagram && jitter.awaiting())
            .map(|at| tokio::time::Instant::from_std(at + STALL));
        let chunk_at = match (chunker.head_due(&jitter), chunker.head_since) {
            (Some((due, _)), _) => Some(tokio::time::Instant::from_std(due)),
            (None, Some(since)) => Some(tokio::time::Instant::from_std(since + CHUNK_WAIT)),
            (None, None) => None,
        };
        // The microphone no mark names yet (a follow-up window's words, with no control frame behind them).
        let mark_at = marker
            .due(mic.seq, Instant::now())
            .map(tokio::time::Instant::from_std);
        tokio::select! {
            () = tokio::time::sleep_until(mark_at.unwrap_or(now)), if mark_at.is_some() => {
                if let Some(mark) = marker.tick(mic.seq, Instant::now()) {
                    if write_control(send.as_mut(), &mark).await.is_err() {
                        break;
                    }
                }
            }
            message = ws.next() => {
                let Some(Ok(message)) = message else { break };
                if let Some(text) = message.as_text() {
                    // The helper hands this frame to the gateway after the microphone frames sent before it.
                    if let Some(mark) = marker.before_control(mic.seq) {
                        if write_control(send.as_mut(), &mark).await.is_err() {
                            break;
                        }
                    }
                    if write_control(send.as_mut(), text.as_bytes()).await.is_err() {
                        break;
                    }
                } else if message.is_binary() {
                    let pushed = mic.push(conn.as_ref(), message.as_payload(), &options.inject, &mut report);
                    if !pushed.await {
                        break;
                    }
                } else if message.is_close() {
                    break;
                }
            }
            frame = control_rx.recv() => {
                let Some(frame) = frame else { break };
                match classify(&frame) {
                    ControlFrame::MediaMode(mode) if mode.dir == Dir::Up && mode.to == Media::Stream => {
                        if !mic.move_to_stream(conn.as_ref(), &mode, &mut report).await {
                            break;
                        }
                        if let Some(last) = report.switches.last() {
                            row(&media_mode_row(*last));
                        }
                    }
                    ControlFrame::MediaMode(_) | ControlFrame::MicMark(_) | ControlFrame::Unknown => {}
                    ControlFrame::Session => {
                        let Ok(text) = String::from_utf8(frame) else { break };
                        on_control(text, &mut chunker, &mut jitter, &mut released, &mut report);
                    }
                }
            }
            got = media_rx.recv() => {
                let Some((header, packet, on_stream)) = got else { break };
                if on_stream {
                    report.down_stream += 1;
                } else if header.kind == Kind::Reply {
                    down_datagrams += 1;
                    let cut = options.inject.cut_down_after.is_some_and(|n| down_datagrams > n);
                    if cut || options.inject.drops(Dir::Down, header.seq) {
                        report.down_injected += 1;
                        continue;
                    }
                    last_datagram = Some(Instant::now());
                }
                let at = Instant::now();
                let slot = header.media_ts / FRAME_SAMPLES;
                jitter.push(&header, packet, at, &mut released);
                if header.kind == Kind::Reply {
                    chunker.note_frame(&jitter, slot, at);
                }
            }
            () = tokio::time::sleep_until(poll_at.unwrap_or(now)), if poll_at.is_some() => {}
            () = tokio::time::sleep_until(stall_at.unwrap_or(now)), if stall_at.is_some() => {
                down_mode = Media::Stream;
                report.down_mode = Media::Stream;
                let switch = Switch { dir: Dir::Down, to: Media::Stream };
                report.switches.push(switch);
                row(&media_mode_row(switch));
                let from = jitter.last_seq().map_or(0, |s| s.wrapping_add(1));
                let ask = MediaMode::new(Dir::Down, Media::Stream, from).to_json();
                if write_control(send.as_mut(), &ask).await.is_err() {
                    break;
                }
            }
            () = tokio::time::sleep_until(chunk_at.unwrap_or(now)), if chunk_at.is_some() => {}
        }
        let now = Instant::now();
        jitter.poll(now, &mut released);
        if let Some((due, last)) = chunker.head_due(&jitter) {
            if now >= due {
                jitter.fill_through(last, now, &mut released);
            }
        }
        for slot in released.drain(..) {
            chunker.place(&slot);
        }
        let sent = drain(&mut chunker, &jitter, &mut ws, &mut report).await;
        for start in chunker.starts.drain(..) {
            row(&start.row());
        }
        if !sent {
            break;
        }
    }
    for task in tasks {
        task.abort();
    }
    report.jitter = jitter.counts();
    let _closed = ws.close().await;
    conn.close(DONE, b"done");
    Ok(report)
}

/// One protocol v5 frame from the helper: mirror the reply epoch and queue it in order.
fn on_control(
    text: String,
    chunker: &mut Chunker,
    jitter: &mut Jitter,
    released: &mut Vec<Released>,
    report: &mut RelayReport,
) {
    let (kind, samples) = frame_kind(&text);
    match kind.as_deref() {
        Some("audio_chunk") => {
            // A chunk the helper could not carry (another rate or channel count) never had its audio sent: drop it.
            if let Some(len) = samples {
                let start = chunker.offset;
                chunker.offset += len;
                chunker.out.push_back(Out::Chunk {
                    text,
                    epoch: chunker.epoch,
                    start,
                    len,
                });
            }
            return;
        }
        Some("audio_reset") => {
            let before = chunker.out.len();
            chunker.out.retain(|item| matches!(item, Out::Text(_)));
            report.chunks_dropped += (before - chunker.out.len()) as u64;
            chunker.bump();
            jitter.advance(chunker.epoch, Instant::now(), released);
        }
        Some("turn_started") => {
            // The helper ends the older reply (its tail goes first), then bumps the epoch.
            if let Some(slot) = chunker.end_slot() {
                jitter.end_at(chunker.epoch, slot);
            }
            chunker.bump();
        }
        // The brain's text can finish before the remaining TTS chunks arrive.
        Some("turn_audio_completed") => {
            if let Some(slot) = chunker.end_slot() {
                jitter.end_at(chunker.epoch, slot);
            }
        }
        _ => {}
    }
    chunker.out.push_back(Out::Text(text));
}

/// Send what is ready, in order; false when the loopback client is gone.
async fn drain<S>(
    chunker: &mut Chunker,
    jitter: &Jitter,
    ws: &mut tokio_websockets::WebSocketStream<S>,
    report: &mut RelayReport,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let skip = LOOKAHEAD_SAMPLES as usize;
    while let Some(front) = chunker.out.front() {
        match front {
            Out::Text(_) => {
                let Some(Out::Text(text)) = chunker.out.pop_front() else {
                    break;
                };
                if ws.send(Message::text(text)).await.is_err() {
                    return false;
                }
            }
            Out::Chunk {
                epoch, start, len, ..
            } => {
                let (epoch, from, to) = (*epoch, *start + skip, *start + *len + skip);
                let have = chunker.pcm.get(&epoch).map_or(0, |p| p.upto);
                let since = *chunker.head_since.get_or_insert_with(Instant::now);
                let playing = jitter.epoch() == Some(epoch) && jitter.started();
                let over = jitter.epoch().is_some_and(|e| epoch_after(e, epoch))
                    || (jitter.epoch() == Some(epoch) && jitter.finished())
                    || (!playing && since.elapsed() >= CHUNK_WAIT);
                if have < to && !over {
                    break;
                }
                chunker.head_since = None;
                let Some(Out::Chunk { text, .. }) = chunker.out.pop_front() else {
                    break;
                };
                let mut pcm = chunker
                    .pcm
                    .get(&epoch)
                    .map(|p| {
                        p.buf
                            .get(from..to.min(p.buf.len()))
                            .unwrap_or_default()
                            .to_vec()
                    })
                    .unwrap_or_default();
                if pcm.len() < to - from {
                    pcm.resize(to - from, 0);
                    report.chunks_padded += 1;
                }
                report.chunks += 1;
                if ws.send(Message::text(text)).await.is_err()
                    || ws.send(Message::binary(pcm_bytes(&pcm))).await.is_err()
                {
                    return false;
                }
                chunker.note_sent(epoch);
            }
        }
    }
    // The decoded audio of epochs no held chunk needs any more.
    let keep = match chunker.out.iter().find_map(|o| match o {
        Out::Chunk { epoch, .. } => Some(*epoch),
        Out::Text(_) => None,
    }) {
        Some(epoch) => epoch,
        None => chunker.epoch,
    };
    chunker
        .pcm
        .retain(|e, _| *e == keep || epoch_after(*e, keep));
    true
}

#[cfg(test)]
#[path = "voice_client_tests.rs"]
mod tests;
