//! `vulpine/voice/1`: one connection
//! carrying a versioned control stream and media frames as QUIC datagrams.
//!
//! - **The control stream** is the first bidirectional stream, opened by the client. Every frame on it is a
//!   `u32 BE length + JSON` ([`write_control`], [`read_control`]): first the client's [`Hello`], then the helper's
//!   answer ([`Answer`]: an [`Accept`] or a refusal word), then the session's protocol v5 JSON frames byte for byte as
//!   the WebSocket text frames carry them. An unknown `v` is refused; a change takes `vulpine/voice/2`.
//! - **A datagram** is the voice wire's 12-byte [`Header`] (kind, flags, epoch, seq, media_ts) and one packet of 1 to
//!   [`MAX_PACKET`] bytes. The frame layer treats the packet as opaque bytes. The codec is the [`opus`] module
//!   (behind the crate's `voice` feature): one Opus encoder and decoder per direction, 24 kHz mono, VOIP, 20 ms, FEC on,
//!   at [`UPLINK_KBPS`] up and [`REPLY_KBPS`] down; the [`bridge`] is its first caller.
//! - **Epochs and sequence** ([`Fence`]): a frame of an older epoch than the receiver's is dropped on arrival, so a reply
//!   cut by `audio_reset` (the reset rides the control stream; the epoch fences the datagrams that raced it) never
//!   plays; `seq` counts loss and reordering per kind, never reset within a connection.
//! - **Who may open it** is the accept rule ([`crate::helper::Gate`]) before a byte: a `client` row that grants
//!   `voice` (a new client row's default; an older row re-pairs). `brain` and `agent-signer` never
//!   list it, and `may_delegate` refuses it ([`crate::roles`]).
//! - **The helper's side** ([`bridge`], behind the crate's `voice` feature) bridges each session to the gateway's
//!   loopback ws port as an ordinary WebSocket client: control frames as text frames both ways, the uplink decoded to
//!   PCM16 binary frames, each `audio_chunk` and its binary frame encoded to reply datagrams under the reply epoch, paced.
//!   The first loopback stand-in (an echo of every frame) is gone with it.
//!
//! Off by default: `[reach] voice = false` serves no `vulpine/voice/1`, which is today's behavior. Reach stays off the
//! in-house turn path.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use reach_core::session::{read_exact, DatagramError, RecvPipe, SendPipe, Session};
use serde::{Deserialize, Serialize};

pub use crate::roles::VOICE_ALPN;

/// The control stream's hello and answer version (`"v"`).
pub const VERSION: u32 = 1;
/// The datagram header: kind, flags, epoch (u16 BE), seq (u32 BE), media_ts (u32 BE).
pub const HEADER_LEN: usize = 12;
/// The longest packet one datagram carries (Opus's own ceiling).
pub const MAX_PACKET: usize = 1275;
/// A peer whose datagram limit is under this starts in stream mode.
pub const MIN_DATAGRAM: usize = 128;
/// The longest control frame either side accepts.
pub const MAX_CONTROL: usize = 1 << 20;
/// The media clock: 24 kHz mono, the gateway's own rate in and out.
pub const RATE_HZ: u32 = 24_000;
/// The frame length by default; 10 ms is offered later, on direct paths when a client asks.
pub const FRAME_MS: u32 = 20;
/// Samples per default frame at [`RATE_HZ`]: one frame's `media_ts` step.
pub const FRAME_SAMPLES: u32 = RATE_HZ / 1000 * FRAME_MS;
/// The uplink's Opus bitrate (speech to STT), named in the accept.
pub const UPLINK_KBPS: u32 = 24;
/// The reply's Opus bitrate (TTS), named in the accept.
pub const REPLY_KBPS: u32 = 32;
/// How long the helper waits for the control stream and the hello.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// The close code a finished voice session ends with.
pub const DONE: u32 = 0;

/// Header flag bit 0: the last frame of this epoch.
pub const FLAG_LAST: u8 = 1;
/// Header flag bit 1: the packet carries FEC.
pub const FLAG_FEC: u8 = 2;
/// Header flag bit 2: a DTX frame.
pub const FLAG_DTX: u8 = 4;
const FLAGS_KNOWN: u8 = FLAG_LAST | FLAG_FEC | FLAG_DTX;

/// What a datagram carries (the voice wire's `kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// The client's microphone.
    Mic = 1,
    /// The mic's echo reference (`AudioCapabilities.reference_channel`).
    Reference = 2,
    /// The reply, helper to client.
    Reply = 3,
}

impl Kind {
    pub fn from_byte(byte: u8) -> Option<Kind> {
        match byte {
            1 => Some(Kind::Mic),
            2 => Some(Kind::Reference),
            3 => Some(Kind::Reply),
            _ => None,
        }
    }

    fn lane(self) -> usize {
        self as usize - 1
    }
}

/// Why a datagram was not a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Fewer than [`HEADER_LEN`] bytes, or a header with no packet.
    Short,
    /// A kind byte that is not 1, 2 or 3.
    Kind(u8),
    /// A flag bit this version does not know (fail closed: a later flag takes `vulpine/voice/2`).
    Flags(u8),
    /// A packet over [`MAX_PACKET`] bytes.
    TooLarge(usize),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::Short => f.write_str("a frame is a 12-byte header and 1 or more bytes"),
            FrameError::Kind(k) => write!(f, "frame kind {k} is not 1, 2 or 3"),
            FrameError::Flags(b) => write!(f, "frame flags {b:#04x} carry an unknown bit"),
            FrameError::TooLarge(n) => write!(f, "a {n}-byte packet is over {MAX_PACKET}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// the voice wire's 12-byte datagram header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    pub flags: u8,
    /// The reply epoch the helper bumps on every `turn_started` and `audio_reset`; the mic epoch the client bumps on
    /// every barge-in.
    pub epoch: u16,
    /// Per direction and kind, never reset within a connection.
    pub seq: u32,
    /// Samples at 24 kHz from the epoch's start (wraps after about 49 hours).
    pub media_ts: u32,
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0] = self.kind as u8;
        out[1] = self.flags;
        out[2..4].copy_from_slice(&self.epoch.to_be_bytes());
        out[4..8].copy_from_slice(&self.seq.to_be_bytes());
        out[8..12].copy_from_slice(&self.media_ts.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Header, FrameError> {
        let head: &[u8; HEADER_LEN] = bytes
            .get(..HEADER_LEN)
            .and_then(|h| h.try_into().ok())
            .ok_or(FrameError::Short)?;
        let kind = Kind::from_byte(head[0]).ok_or(FrameError::Kind(head[0]))?;
        if head[1] & !FLAGS_KNOWN != 0 {
            return Err(FrameError::Flags(head[1]));
        }
        Ok(Header {
            kind,
            flags: head[1],
            epoch: u16::from_be_bytes([head[2], head[3]]),
            seq: u32::from_be_bytes([head[4], head[5], head[6], head[7]]),
            media_ts: u32::from_be_bytes([head[8], head[9], head[10], head[11]]),
        })
    }
}

/// One datagram: the header, then the packet (1 to [`MAX_PACKET`] bytes).
pub fn encode_frame(header: &Header, packet: &[u8]) -> Result<Bytes, FrameError> {
    if packet.is_empty() {
        return Err(FrameError::Short);
    }
    if packet.len() > MAX_PACKET {
        return Err(FrameError::TooLarge(packet.len()));
    }
    let mut out = Vec::with_capacity(HEADER_LEN + packet.len());
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(packet);
    Ok(Bytes::from(out))
}

/// A datagram's header and packet (the packet shares the datagram's buffer).
pub fn decode_frame(datagram: &Bytes) -> Result<(Header, Bytes), FrameError> {
    let header = Header::decode(datagram)?;
    let packet = datagram.slice(HEADER_LEN..);
    if packet.is_empty() {
        return Err(FrameError::Short);
    }
    if packet.len() > MAX_PACKET {
        return Err(FrameError::TooLarge(packet.len()));
    }
    Ok((header, packet))
}

/// True when epoch `a` is after `b` (serial arithmetic over u16, RFC 1982: an epoch wraps after 65,535 resets).
pub fn epoch_after(a: u16, b: u16) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000
}

pub(crate) fn seq_at_or_after(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) < 0x8000_0000
}

/// What [`Fence::admit`] decided for one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Of the current epoch (or a newer one, which raises the fence): deliver it.
    Fresh,
    /// Of an older epoch: drop it on arrival.
    Stale,
}

/// A receiver's counts: closed numbers only, never audio (the latency trace's trace words).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub fresh: u64,
    pub stale: u64,
    /// Fresh frames that arrived after a later `seq` of their kind.
    pub reordered: u64,
    /// `seq` holes not (yet) filled by a reordered frame.
    pub lost: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct Lane {
    epoch: Option<u16>,
    next_seq: Option<u32>,
}

/// The receiver's epoch fence and sequence count, one lane per [`Kind`].
#[derive(Debug, Clone, Default)]
pub struct Fence {
    lanes: [Lane; 3],
    counts: Counts,
}

impl Fence {
    /// Raise `kind`'s fence to `epoch` (an `audio_reset` or barge-in learned on the control stream); never lowers it.
    pub fn advance(&mut self, kind: Kind, epoch: u16) {
        let lane = &mut self.lanes[kind.lane()];
        if lane.epoch.is_none_or(|now| epoch_after(epoch, now)) {
            lane.epoch = Some(epoch);
        }
    }

    /// `kind`'s current epoch, None before its first frame or reset.
    pub fn epoch(&self, kind: Kind) -> Option<u16> {
        self.lanes[kind.lane()].epoch
    }

    /// Admit one frame: drop it when its epoch is older than the fence, raise the fence when it is newer (the first
    /// frame of a new epoch may beat the control frame that announces it), and count `seq` holes and reordering.
    pub fn admit(&mut self, header: &Header) -> Verdict {
        let lane = &mut self.lanes[header.kind.lane()];
        if lane.epoch.is_some_and(|now| epoch_after(now, header.epoch)) {
            self.counts.stale += 1;
            return Verdict::Stale;
        }
        lane.epoch = Some(header.epoch);
        match lane.next_seq {
            Some(next) if !seq_at_or_after(header.seq, next) => {
                self.counts.reordered += 1;
                self.counts.lost = self.counts.lost.saturating_sub(1);
            }
            Some(next) => {
                self.counts.lost += u64::from(header.seq.wrapping_sub(next));
                lane.next_seq = Some(header.seq.wrapping_add(1));
            }
            None => lane.next_seq = Some(header.seq.wrapping_add(1)),
        }
        self.counts.fresh += 1;
        Verdict::Fresh
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }
}

/// How the session's media travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Media {
    Datagram,
    /// the fallback's media streams: one unidirectional stream per direction inside the same connection, each frame
    /// prefixed by a u16 BE length. A session starts here when the peer cannot carry datagrams, and moves here
    /// mid-session when its datagrams stop ([`MediaMode`]).
    Stream,
}

/// A media direction (the fallback's `dir`): `up` is the client's microphone, `down` the reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dir {
    Up,
    Down,
}

/// The receiver of a direction whose datagrams stopped asks the sender to move it onto its media stream:
/// `{"voice":"media_mode","dir":"down","to":"stream","seq":n}` on the control stream. `seq` is the first frame the
/// receiver lacks; the sender resends what it still holds from there ([`HISTORY`]) and carries on from its next
/// `seq`, so the switch costs at most the frames it no longer holds. Frames with a top-level `"voice"` key are the
/// voice layer's own and never carry a top-level `"type"`: the helper never forwards them to the gateway, the client's
/// relay never to its loopback client. A frame with `"type"` is protocol v5 whatever else it carries ([`classify`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaMode {
    pub voice: MediaModeWord,
    pub dir: Dir,
    pub to: Media,
    pub seq: u32,
    /// The first frame the receiver already holds past `seq`, so the sender resends `seq` up to
    /// but not including `until` (a burst that lost only its head is not sent whole). Absent: everything it holds
    /// from `seq`, as before. A sender that does not know the key ignores it and resends from `seq`, which is the
    /// absent case; a receiver drops the copies it already has (late, never played).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u32>,
}

/// The one word a [`MediaMode`] frame's `voice` key carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaModeWord {
    MediaMode,
}

impl MediaMode {
    pub fn new(dir: Dir, to: Media, seq: u32) -> Self {
        MediaMode {
            voice: MediaModeWord::MediaMode,
            dir,
            to,
            seq,
            until: None,
        }
    }

    /// The ask covers frames `seq..until` only ([`MediaMode::until`]).
    pub fn up_to(mut self, until: u32) -> Self {
        self.until = Some(until);
        self
    }

    /// Whether the frame `seq` is one the ask wants resent: from [`MediaMode::seq`], and before `until` when named.
    pub fn wants(&self, frame_seq: u32) -> bool {
        seq_at_or_after(frame_seq, self.seq)
            && self
                .until
                .is_none_or(|until| !seq_at_or_after(frame_seq, until))
    }

    pub fn to_json(&self) -> Vec<u8> {
        // A plain struct of words and a number: serializing it cannot fail.
        serde_json::to_vec(self).unwrap_or_default()
    }
}

/// What a control frame is to the voice layer: a protocol v5 frame to carry on, or one of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlFrame {
    /// Not the voice layer's: carried byte for byte.
    Session,
    /// A [`MediaMode`] request.
    MediaMode(MediaMode),
    /// How far the client's microphone was before the protocol 5 frames that follow ([`order::MicMark`]).
    MicMark(order::MicMark),
    /// A voice-layer frame this build does not know (a later version's): dropped, never carried on.
    Unknown,
}

/// Sort one control frame (cheap for the common case: a frame without `"voice"` is never parsed).
pub fn classify(frame: &[u8]) -> ControlFrame {
    const NEEDLE: &[u8] = b"\"voice\"";
    if !frame.windows(NEEDLE.len()).any(|w| w == NEEDLE) {
        return ControlFrame::Session;
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(frame) else {
        return ControlFrame::Session;
    };
    // A frame with a top-level `type` is protocol v5 (the voice layer's own frames never carry `type`): carried even
    // when it names a voice, as `start_session`'s `voice` (null, or the TTS voice) does.
    if value.get("type").is_some() || value.get("voice").is_none() {
        return ControlFrame::Session;
    }
    if let Ok(mark) = serde_json::from_value::<order::MicMark>(value.clone()) {
        return ControlFrame::MicMark(mark);
    }
    serde_json::from_value::<MediaMode>(value)
        .map_or(ControlFrame::Unknown, ControlFrame::MediaMode)
}

/// How many sent frames each sender keeps per direction for a [`MediaMode`] resend (640 ms at 20 ms).
pub const HISTORY: usize = 32;
/// How many mic frames Vulpine's client keeps for a resend (5.12 s). A push-to-talk hold spoken
/// while its link dials goes up as one burst the moment the session opens (up to the phone's two-second preconnect
/// window and the release's quiet tail: 130 frames), and a burst whose datagrams were lost is resent from here when
/// the helper asks ([`MIC_STALL`], a `mic_mark` naming frames that never came). [`HISTORY`]'s 640 ms held only the
/// burst's last 32 frames. About 60 bytes a frame at 24 kbit/s: some 15 KB.
pub const MIC_HISTORY: usize = 256;
/// A receiver inside a live epoch that has had no datagram for this long asks for the media stream (the
/// reply: the helper paces it at 16 ms a frame, so 100 ms is five frames missing).
pub const STALL: Duration = Duration::from_millis(100);
/// The mic's stall watch on the helper. A Client Core sends its capture in 2048-sample chunks (about 85 ms), so
/// mic datagrams arrive in bursts 85 ms apart and the design's 100 ms would fire on ordinary jitter; the helper waits
/// three
/// chunk periods instead. A sender switches by itself on a failed datagram send either way.
pub const MIC_STALL: Duration = Duration::from_millis(300);

/// The longest media-stream frame: a header and the largest packet.
const MAX_MEDIA_FRAME: usize = HEADER_LEN + MAX_PACKET;

/// Write one frame on a media stream: `u16 BE length + header + packet`.
pub async fn write_media(send: &mut dyn SendPipe, frame: &[u8]) -> Result<(), VoiceError> {
    let len = u16::try_from(frame.len())
        .map_err(|_| VoiceError::Frame(FrameError::TooLarge(frame.len())))?;
    let mut out = Vec::with_capacity(2 + frame.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(frame);
    send.write_all(&out)
        .await
        .map_err(|err| VoiceError::Send(format!("media stream: {err}")))
}

/// Read the next well-formed frame from a media stream; None once the peer finished it. A frame that is not a frame
/// is skipped, as a datagram would be.
pub async fn read_media(recv: &mut dyn RecvPipe) -> Result<Option<(Header, Bytes)>, VoiceError> {
    loop {
        let mut len = [0u8; 2];
        let first = recv
            .read(&mut len[..1])
            .await
            .map_err(|err| VoiceError::Connect(format!("media read: {err}")))?;
        if first.unwrap_or(0) == 0 {
            return Ok(None);
        }
        if !matches!(read_exact(&mut *recv, &mut len[1..]).await, Ok(true)) {
            return Err(VoiceError::Protocol("media frame cut short"));
        }
        let len = usize::from(u16::from_be_bytes(len));
        if len > MAX_MEDIA_FRAME {
            return Err(VoiceError::Protocol("media frame over the largest packet"));
        }
        let mut frame = vec![0u8; len];
        if len > 0 && !matches!(read_exact(&mut *recv, &mut frame).await, Ok(true)) {
            return Err(VoiceError::Protocol("media frame cut short"));
        }
        if let Ok(decoded) = decode_frame(&Bytes::from(frame)) {
            return Ok(Some(decoded));
        }
    }
}

/// True when a datagram send failed in a way the media stream cures (anything but `TooLarge`, which is a bug).
pub fn moves_to_stream(err: &DatagramError) -> bool {
    !matches!(err, DatagramError::TooLarge)
}

/// The client's first control frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub v: u32,
    pub codecs: Vec<String>,
    pub frame_ms: Vec<u32>,
    pub rate_hz: u32,
    pub channels: u8,
    pub reference_channel: bool,
    /// The client's datagram limit on this connection ([`VoiceSession::dial`] fills it in).
    pub max_datagram: u32,
}

impl Default for Hello {
    fn default() -> Self {
        Hello {
            v: VERSION,
            codecs: vec!["opus".to_string()],
            frame_ms: vec![FRAME_MS, 10],
            rate_hz: RATE_HZ,
            channels: 1,
            reference_channel: false,
            max_datagram: 0,
        }
    }
}

/// The helper's accept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Accept {
    pub v: u32,
    pub codec: String,
    pub frame_ms: u32,
    pub uplink_kbps: u32,
    pub reply_kbps: u32,
    pub fec: bool,
    /// The reply epoch the session starts at.
    pub epoch: u16,
    pub media: Media,
}

/// The helper's answer to a hello: an accept, or `{"v":1,"refuse":"<word>"}`. The words: `audio-codec` (no common
/// codec), `frame`, `grant`,
/// `version` (an unknown `v`) and `hello` (not a hello at all), and `gateway` (the helper could not open its
/// loopback session to the gateway).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Accept(Accept),
    Refuse(String),
}

#[derive(Serialize, Deserialize)]
struct RefuseFrame {
    v: u32,
    refuse: String,
}

impl Answer {
    pub fn to_json(&self) -> Vec<u8> {
        let encoded = match self {
            Answer::Accept(accept) => serde_json::to_vec(accept),
            Answer::Refuse(word) => serde_json::to_vec(&RefuseFrame {
                v: VERSION,
                refuse: word.clone(),
            }),
        };
        // Both shapes are plain structs of strings and numbers: serializing them cannot fail.
        encoded.unwrap_or_default()
    }

    pub fn parse(bytes: &[u8]) -> Result<Answer, VoiceError> {
        let value: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|_| VoiceError::Protocol("answer is not JSON"))?;
        if value.get("v").and_then(serde_json::Value::as_u64) != Some(u64::from(VERSION)) {
            return Err(VoiceError::Protocol("answer has an unknown version"));
        }
        if value.get("refuse").is_some() {
            let refused: RefuseFrame = serde_json::from_value(value)
                .map_err(|_| VoiceError::Protocol("refusal is malformed"))?;
            return Ok(Answer::Refuse(refused.refuse));
        }
        serde_json::from_value(value)
            .map(Answer::Accept)
            .map_err(|_| VoiceError::Protocol("accept is malformed"))
    }
}

/// The helper's answer to `hello` on a connection whose datagram limit is `max_datagram`: Opus, 20 ms frames,
/// 24 kbit/s up, 32 kbit/s down, FEC on, reply epoch 0; `"media":"stream"` when the connection cannot carry datagrams.
pub fn answer(hello: &[u8], max_datagram: Option<usize>) -> Answer {
    let refuse = |word: &str| Answer::Refuse(word.to_string());
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(hello) else {
        return refuse("hello");
    };
    if value.get("v").and_then(serde_json::Value::as_u64) != Some(u64::from(VERSION)) {
        return refuse("version");
    }
    let Ok(hello) = serde_json::from_value::<Hello>(value) else {
        return refuse("hello");
    };
    if !hello.codecs.iter().any(|c| c == "opus") || hello.rate_hz != RATE_HZ || hello.channels != 1
    {
        return refuse("audio-codec");
    }
    if !hello.frame_ms.contains(&FRAME_MS) {
        return refuse("frame");
    }
    let media = if max_datagram.is_some_and(|max| max >= MIN_DATAGRAM) {
        Media::Datagram
    } else {
        Media::Stream
    };
    Answer::Accept(Accept {
        v: VERSION,
        codec: "opus".to_string(),
        frame_ms: FRAME_MS,
        uplink_kbps: UPLINK_KBPS,
        reply_kbps: REPLY_KBPS,
        fec: true,
        epoch: 0,
        media,
    })
}

/// Why a voice session could not open or carry a frame. Details are iroh's words or closed phrases; never a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceError {
    /// The connection or the control stream could not be opened, or closed.
    Connect(String),
    /// The helper refused the hello with this word.
    Refused(String),
    /// A control frame that breaks the protocol.
    Protocol(&'static str),
    /// A frame that could not be built.
    Frame(FrameError),
    /// The datagram could not be sent (`TooLarge`, datagrams off, the connection lost).
    Send(String),
    /// The connection came up and nothing sent after its handshake was acknowledged
    /// ([`hello_wait`]): the helper holds the handshake on another of its addresses. The address is the one it
    /// answers from; a dial of that address alone opens. Never printed.
    Deaf(hello_wait::AnsweredFrom),
}

impl fmt::Display for VoiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VoiceError::Connect(detail) => write!(f, "voice: {detail}"),
            VoiceError::Refused(word) => write!(f, "voice: refused ({word})"),
            VoiceError::Protocol(what) => write!(f, "voice: {what}"),
            VoiceError::Frame(err) => write!(f, "voice: {err}"),
            VoiceError::Send(detail) => write!(f, "voice: send: {detail}"),
            VoiceError::Deaf(_) => f.write_str("voice: nothing acknowledged after the handshake"),
        }
    }
}

impl std::error::Error for VoiceError {}

/// Write one control frame: `u32 BE length + bytes` (the shared framer, [`reach_core::frame`]).
pub async fn write_control(send: &mut dyn SendPipe, frame: &[u8]) -> Result<(), VoiceError> {
    reach_core::frame::write_len32(send, frame, MAX_CONTROL)
        .await
        .map_err(|err| match err {
            crate::framing::FrameError::Io(detail) => {
                VoiceError::Connect(format!("control write: {detail}"))
            }
            _ => VoiceError::Protocol("control frame over 1 MiB"),
        })
}

/// Read one control frame; None when the peer finished the stream at a frame boundary. The length is checked from the
/// header before the body is allocated ([`reach_core::frame::read_len32`]).
pub async fn read_control(recv: &mut dyn RecvPipe) -> Result<Option<Vec<u8>>, VoiceError> {
    reach_core::frame::read_len32(recv, MAX_CONTROL)
        .await
        .map_err(|err| match err {
            crate::framing::FrameError::Io(detail) => {
                VoiceError::Connect(format!("control read: {detail}"))
            }
            crate::framing::FrameError::TooLarge(_) => {
                VoiceError::Protocol("control frame over 1 MiB")
            }
            crate::framing::FrameError::Cut => VoiceError::Protocol("control frame cut short"),
        })
}

/// Send one frame as a datagram on `conn`.
pub fn send_frame(conn: &dyn Session, header: &Header, packet: &[u8]) -> Result<(), VoiceError> {
    let datagram = encode_frame(header, packet).map_err(VoiceError::Frame)?;
    conn.send_datagram(datagram)
        .map_err(|err| VoiceError::Send(err.to_string()))
}

/// Receive the next well-formed frame on `conn`; a datagram that is not a frame is dropped. Errors only when the
/// connection ends.
pub async fn recv_frame(conn: &dyn Session) -> Result<(Header, Bytes), VoiceError> {
    loop {
        let datagram = conn
            .recv_datagram()
            .await
            .map_err(|err| VoiceError::Connect(err.to_string()))?;
        if let Ok(frame) = decode_frame(&datagram) {
            return Ok(frame);
        }
    }
}

/// The helper's counts across sessions: closed numbers and durations only, never audio (the latency trace's trace
/// words).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServeCounts {
    /// Sessions accepted (hello answered with an accept and the gateway's loopback session open).
    pub sessions: u64,
    /// Hellos refused.
    pub refused: u64,
    /// Fresh mic and reference frames.
    pub fresh: u64,
    /// Frames of an older epoch, dropped on arrival.
    pub stale: u64,
    /// 20 ms PCM16 frames handed to the gateway (decoded, rebuilt from FEC or concealed).
    pub up_frames: u64,
    /// Uplink frames rebuilt from the next frame's FEC.
    pub fec_up: u64,
    /// Uplink frames concealed (or silence past the fade).
    pub concealed_up: u64,
    /// Uplink frames that arrived after their slot was filled: dropped, never played late.
    pub late_up: u64,
    /// Reply frames sent as datagrams.
    pub down_frames: u64,
    /// Reply frames still queued when `audio_reset` came: dropped, never sent.
    pub dropped_down: u64,
    /// Times the reply moved onto its media stream (the client asked, or a datagram send failed), and the
    /// mic (the helper asked after a stall).
    pub switched_down: u64,
    pub switched_up: u64,
    /// Reply frames written on the media stream (resends included), resent from the history, and mic frames read
    /// from the client's media stream.
    pub stream_down: u64,
    pub resent_down: u64,
    pub stream_up: u64,
    /// Gateway audio the bridge could not carry (not 24 kHz mono, or a binary frame without its `audio_chunk`).
    pub unbridged: u64,
    /// Older sessions ended because a newer session of the same key resumed their gateway owner.
    pub superseded: u64,
    /// Sessions ended because their connection carried nothing for [`liveness::SILENT_AFTER`] (a phone
    /// killed with no goodbye that did not redial over voice).
    pub silent: u64,
    /// Connections whose first packet came and whose handshake never finished (a phone's deaf
    /// dial, [`hello_wait`], seen from the helper).
    pub unfinished: u64,
    /// Time spent decoding the uplink and encoding the reply, in nanoseconds (CPU per frame for the receipt).
    pub decode_ns: u64,
    pub encode_ns: u64,
}

/// The shared counters behind [`ServeCounts`].
#[derive(Debug, Default)]
pub(crate) struct Counters {
    /// Voice connections seen so far (a log line's `n`), accepted or not.
    #[cfg_attr(
        not(feature = "voice"),
        expect(dead_code, reason = "counted by the voice bridge only")
    )]
    seen: AtomicU64,
    pub(crate) sessions: AtomicU64,
    pub(crate) refused: AtomicU64,
    pub(crate) fresh: AtomicU64,
    pub(crate) stale: AtomicU64,
    pub(crate) up_frames: AtomicU64,
    pub(crate) fec_up: AtomicU64,
    pub(crate) concealed_up: AtomicU64,
    pub(crate) late_up: AtomicU64,
    pub(crate) down_frames: AtomicU64,
    pub(crate) dropped_down: AtomicU64,
    pub(crate) switched_down: AtomicU64,
    pub(crate) switched_up: AtomicU64,
    pub(crate) stream_down: AtomicU64,
    pub(crate) resent_down: AtomicU64,
    pub(crate) stream_up: AtomicU64,
    pub(crate) unbridged: AtomicU64,
    pub(crate) superseded: AtomicU64,
    pub(crate) silent: AtomicU64,
    pub(crate) unfinished: AtomicU64,
    pub(crate) decode_ns: AtomicU64,
    pub(crate) encode_ns: AtomicU64,
}

impl Counters {
    /// The next voice connection's number in the helper's log.
    #[cfg(feature = "voice")]
    pub(crate) fn seen(&self) -> u64 {
        self.seen.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn read(&self) -> ServeCounts {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        ServeCounts {
            sessions: get(&self.sessions),
            refused: get(&self.refused),
            fresh: get(&self.fresh),
            stale: get(&self.stale),
            up_frames: get(&self.up_frames),
            fec_up: get(&self.fec_up),
            concealed_up: get(&self.concealed_up),
            late_up: get(&self.late_up),
            down_frames: get(&self.down_frames),
            dropped_down: get(&self.dropped_down),
            switched_down: get(&self.switched_down),
            switched_up: get(&self.switched_up),
            stream_down: get(&self.stream_down),
            resent_down: get(&self.resent_down),
            stream_up: get(&self.stream_up),
            unbridged: get(&self.unbridged),
            superseded: get(&self.superseded),
            silent: get(&self.silent),
            unfinished: get(&self.unfinished),
            decode_ns: get(&self.decode_ns),
            encode_ns: get(&self.encode_ns),
        }
    }
}

/// A handle on the helper's voice counters (the helper keeps one while voice is served).
#[derive(Debug, Clone, Default)]
pub struct ServeStats(pub(crate) Arc<Counters>);

impl ServeStats {
    pub fn counts(&self) -> ServeCounts {
        self.0.read()
    }
}

/// The helper's voice bridge, which needs a build with the crate's `voice` feature (the codec) and the gateway's
/// loopback ws port (`[reach] helper_ws`). The helper checks both before it binds anything, so `voice = true` on a
/// build or a config that cannot carry it fails the start instead of serving a dead ALPN.
#[cfg(feature = "voice")]
pub(crate) fn bridge_for(
    gateway: Option<std::net::SocketAddr>,
) -> Result<bridge::VoiceHandler, crate::OpenError> {
    gateway.map(bridge::VoiceHandler::new).ok_or_else(|| {
        crate::open_error(
            "voice",
            "[reach] voice bridges to the gateway's loopback ws port: set helper_ws",
        )
    })
}

/// Why a build without the `voice` feature refuses `[reach] voice = true`.
#[cfg(not(feature = "voice"))]
pub(crate) const NO_VOICE_BUILD: &str =
    "this vulpine-reach was built without the voice codec (build it with --features voice)";

#[cfg(feature = "voice")]
#[path = "voice_opus.rs"]
pub mod opus;

#[cfg(feature = "voice")]
#[path = "voice_bridge.rs"]
pub mod bridge;

#[cfg(feature = "voice")]
#[path = "voice_jitter.rs"]
pub mod jitter;

#[cfg(feature = "voice")]
#[path = "voice_owners.rs"]
pub mod owners;

#[cfg(feature = "voice")]
#[path = "voice_liveness.rs"]
pub mod liveness;

#[cfg(feature = "voice")]
#[path = "voice_client.rs"]
pub mod client;

/// A control frame waits for the microphone frames its client sent before it.
#[path = "voice_order.rs"]
pub mod order;

/// The wait for the hello's answer, and the dial that hears nothing after its handshake.
#[path = "voice_hello.rs"]
pub mod hello_wait;

/// The client's side of one session ([`VoiceSession`]): split out to keep this file under the length cap.
#[path = "voice_session.rs"]
mod dialed;
pub use dialed::{ControlHalves, VoiceSession};

#[cfg(test)]
#[path = "voice_tests.rs"]
mod tests;
