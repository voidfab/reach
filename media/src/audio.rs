//! AES67-style linear PCM over RTP: the format, the packetizer, the depacketizer and the receiver's report.
//!
//! - **The payload** is L24 (RFC 3190 §4: 24-bit two's complement, most significant byte first, channels
//!   interleaved) or L16 (RFC 3551 §4.5.11, the same at 16 bits). Samples cross this API as `i32` in the format's
//!   range; a sample outside it is clipped and counted.
//! - **The packet time** is one of AES67's: 125 µs, 250 µs, 333⅓ µs, 1 ms (every AES67 device must do it) or 4 ms.
//!   At 44.1 and 48 kHz a packet holds 6, 12, 16, 48 or 192 sample periods; at 96 kHz twice that.
//! - **The timestamp** counts sample periods (RFC 3550 §5.1); one packet advances it by its sample periods, so a
//!   receiver that sees a different step knows the sender skipped or restarted.
//! - **The depacketizer** extends the 16-bit sequence across wraps (RFC 3550 §A.1), and counts what a link did:
//!   lost (expected minus received, so a late arrival un-counts its loss), duplicates, reordered, timestamp jumps,
//!   restarts, and the interarrival jitter (RFC 3550 §A.8).
//! - **The [`Report`]** is what a receiver sends back on the control stream: the RTCP receiver report's numbers in a
//!   fixed 20-byte frame, so a sender can feed measured loss to whatever chooses its packet time or its FEC.

use std::fmt;

use crate::rtp::{self, Header, RtpError, HEADER_LEN};

/// The most channels one stream carries.
pub const MAX_CHANNELS: u8 = 64;
/// RTP's dynamic payload types (RFC 3551 §3): AES67 uses them for L24 and L16 at every rate.
pub const DYNAMIC_PT: std::ops::RangeInclusive<u8> = 96..=127;
/// The sample rates AES67 names.
pub const RATES: [u32; 3] = [44_100, 48_000, 96_000];
/// The longest RTP payload AES67 sends (1500-byte MTU less the IP, UDP and RTP headers).
pub const MAX_PAYLOAD: usize = 1440;

/// The linear PCM encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encoding {
    /// 24-bit, RFC 3190.
    L24,
    /// 16-bit, RFC 3551.
    L16,
}

impl Encoding {
    pub fn bytes(self) -> usize {
        match self {
            Encoding::L24 => 3,
            Encoding::L16 => 2,
        }
    }

    /// The SDP encoding name.
    pub fn name(self) -> &'static str {
        match self {
            Encoding::L24 => "L24",
            Encoding::L16 => "L16",
        }
    }

    fn range(self) -> (i32, i32) {
        match self {
            Encoding::L24 => (-(1 << 23), (1 << 23) - 1),
            Encoding::L16 => (i32::from(i16::MIN), i32::from(i16::MAX)),
        }
    }
}

/// AES67's packet times.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PacketTime {
    Us125,
    Us250,
    Us333,
    Ms1,
    Ms4,
}

impl PacketTime {
    /// Sample periods in one packet at `rate` (AES67: the 48 kHz counts serve 44.1 kHz too; 96 kHz doubles them).
    pub fn samples(self, rate: u32) -> u32 {
        let at48 = match self {
            PacketTime::Us125 => 6,
            PacketTime::Us250 => 12,
            PacketTime::Us333 => 16,
            PacketTime::Ms1 => 48,
            PacketTime::Ms4 => 192,
        };
        if rate == 96_000 {
            at48 * 2
        } else {
            at48
        }
    }

    /// The SDP `a=ptime` value in milliseconds.
    pub fn sdp(self) -> &'static str {
        match self {
            PacketTime::Us125 => "0.125",
            PacketTime::Us250 => "0.250",
            PacketTime::Us333 => "0.333",
            PacketTime::Ms1 => "1",
            PacketTime::Ms4 => "4",
        }
    }
}

/// Why a format, a stream or a report was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatError {
    Rate(u32),
    Channels(u8),
    PayloadType(u8),
    /// One packet's payload is over [`MAX_PAYLOAD`].
    TooLong(usize),
    /// A video format with a zero dimension, rate or cap.
    Video(&'static str),
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FormatError::Rate(r) => write!(f, "audio: {r} Hz is not 44100, 48000 or 96000"),
            FormatError::Channels(c) => write!(f, "audio: {c} channels, not 1 to {MAX_CHANNELS}"),
            FormatError::PayloadType(pt) => {
                write!(f, "audio: payload type {pt} is not dynamic (96 to 127)")
            }
            FormatError::TooLong(n) => write!(f, "audio: a {n}-byte payload is over {MAX_PAYLOAD}"),
            FormatError::Video(what) => write!(f, "video: {what}"),
        }
    }
}

impl std::error::Error for FormatError {}

/// One audio stream's format: what an offer says and what both ends hold every packet to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AudioFormat {
    pub encoding: Encoding,
    pub rate: u32,
    pub channels: u8,
    pub ptime: PacketTime,
    pub payload_type: u8,
}

impl AudioFormat {
    /// AES67's baseline: L24, 48 kHz, 1 ms, payload type 96.
    pub const fn aes67(channels: u8) -> AudioFormat {
        AudioFormat {
            encoding: Encoding::L24,
            rate: 48_000,
            channels,
            ptime: PacketTime::Ms1,
            payload_type: 96,
        }
    }

    pub fn validate(&self) -> Result<(), FormatError> {
        if !RATES.contains(&self.rate) {
            return Err(FormatError::Rate(self.rate));
        }
        if self.channels == 0 || self.channels > MAX_CHANNELS {
            return Err(FormatError::Channels(self.channels));
        }
        if !DYNAMIC_PT.contains(&self.payload_type) {
            return Err(FormatError::PayloadType(self.payload_type));
        }
        if self.payload_len() > MAX_PAYLOAD {
            return Err(FormatError::TooLong(self.payload_len()));
        }
        Ok(())
    }

    /// Sample periods in one packet.
    pub fn samples_per_packet(&self) -> u32 {
        self.ptime.samples(self.rate)
    }

    /// One packet's payload in bytes.
    pub fn payload_len(&self) -> usize {
        self.samples_per_packet() as usize * usize::from(self.channels) * self.encoding.bytes()
    }

    /// One RTP packet in bytes, its fixed header included.
    pub fn packet_len(&self) -> usize {
        HEADER_LEN + self.payload_len()
    }

    /// The SDP media section for this stream (RFC 8866, AES67 §8): `m=`, `a=rtpmap`, `a=ptime`, then the clock
    /// lines of `clock`, each ending in CRLF. The connection line and the session section are the bridge's.
    pub fn sdp_media(&self, port: u16, clock: &crate::clock::ClockDomain) -> String {
        format!(
            "m=audio {port} RTP/AVP {pt}\r\na=rtpmap:{pt} {enc}/{rate}/{ch}\r\na=ptime:{ptime}\r\n{clock}",
            pt = self.payload_type,
            enc = self.encoding.name(),
            rate = self.rate,
            ch = self.channels,
            ptime = self.ptime.sdp(),
            clock = clock.sdp_lines(),
        )
    }
}

/// Cuts interleaved samples into RTP packets of one packet time each.
#[derive(Debug, Clone)]
pub struct Packetizer {
    format: AudioFormat,
    ssrc: u32,
    seq: u16,
    timestamp: u32,
    /// Samples pushed that do not fill a packet yet.
    pending: Vec<i32>,
    clipped: u64,
}

impl Packetizer {
    /// A packetizer whose first packet carries `first_seq` and `first_timestamp` (RFC 3550 asks for random ones;
    /// the caller supplies them, so this crate needs no random source).
    pub fn new(
        format: AudioFormat,
        ssrc: u32,
        first_seq: u16,
        first_timestamp: u32,
    ) -> Result<Packetizer, FormatError> {
        format.validate()?;
        Ok(Packetizer {
            format,
            ssrc,
            seq: first_seq,
            timestamp: first_timestamp,
            pending: Vec::new(),
            clipped: 0,
        })
    }

    pub fn format(&self) -> &AudioFormat {
        &self.format
    }

    /// The sequence number the next packet carries.
    pub fn seq(&self) -> u16 {
        self.seq
    }

    /// The timestamp the next packet carries.
    pub fn timestamp(&self) -> u32 {
        self.timestamp
    }

    /// Samples clipped to the encoding's range so far.
    pub fn clipped(&self) -> u64 {
        self.clipped
    }

    /// Interleaved samples held for the next packet.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Take interleaved samples (channel 0, channel 1, … for each sample period) and return every whole packet they
    /// complete. A remainder waits for the next push.
    pub fn push(&mut self, interleaved: &[i32]) -> Vec<Vec<u8>> {
        let per_packet =
            self.format.samples_per_packet() as usize * usize::from(self.format.channels);
        let mut out = Vec::new();
        let mut input = interleaved;
        if !self.pending.is_empty() {
            let need = per_packet - self.pending.len();
            let take = need.min(input.len());
            self.pending.extend_from_slice(&input[..take]);
            input = &input[take..];
            if self.pending.len() < per_packet {
                return out;
            }
            let held = std::mem::take(&mut self.pending);
            out.push(self.packet(&held));
        }
        let mut chunks = input.chunks_exact(per_packet);
        for chunk in &mut chunks {
            out.push(self.packet(chunk));
        }
        self.pending.extend_from_slice(chunks.remainder());
        out
    }

    fn packet(&mut self, samples: &[i32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.format.packet_len());
        Header {
            marker: false,
            payload_type: self.format.payload_type,
            seq: self.seq,
            timestamp: self.timestamp,
            ssrc: self.ssrc,
        }
        .write(&mut out);
        let (lo, hi) = self.format.encoding.range();
        for &sample in samples {
            let clamped = sample.clamp(lo, hi);
            if clamped != sample {
                self.clipped += 1;
            }
            let be = clamped.to_be_bytes();
            match self.format.encoding {
                Encoding::L24 => out.extend_from_slice(&be[1..]),
                Encoding::L16 => out.extend_from_slice(&be[2..]),
            }
        }
        self.seq = self.seq.wrapping_add(1);
        self.timestamp = self
            .timestamp
            .wrapping_add(self.format.samples_per_packet());
        out
    }
}

/// A forward jump longer than this is a restart, not a loss (RFC 3550 §A.1's MAX_DROPOUT).
pub const MAX_DROPOUT: u64 = 3000;
/// How far back a late packet is still told apart from a duplicate (a bitmap of this many packets).
pub const WINDOW: u64 = 128;

/// One packet read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// The sequence number extended across wraps (the first packet keeps its own 16 bits).
    pub ext_seq: u64,
    pub timestamp: u32,
    pub marker: bool,
    /// Interleaved samples, `samples_per_packet × channels` of them.
    pub samples: Vec<i32>,
}

/// What a pushed packet turned out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Push {
    /// The newest packet so far. `missing` is how many were skipped just before it (counted lost until they come).
    Fresh { packet: Packet, missing: u64 },
    /// Older than the newest, not seen before: it had been counted lost, and is not any more.
    Late(Packet),
    /// Seen already, or too old to tell; not counted as received again.
    Duplicate,
}

/// Why a packet was refused. A refused packet changes no count but [`Stats::refused`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DepacketError {
    Rtp(RtpError),
    /// Not this stream's payload type.
    PayloadType(u8),
    /// Another source than the first packet's.
    Ssrc(u32),
    /// The payload is not one packet time of this format.
    Length(usize),
}

impl fmt::Display for DepacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DepacketError::Rtp(err) => write!(f, "{err}"),
            DepacketError::PayloadType(pt) => {
                write!(f, "audio: payload type {pt} is not this stream's")
            }
            DepacketError::Ssrc(_) => f.write_str("audio: a packet from another source"),
            DepacketError::Length(n) => {
                write!(f, "audio: a {n}-byte payload is not one packet time")
            }
        }
    }
}

impl std::error::Error for DepacketError {}

/// What the link did to one stream, as its receiver counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    /// Distinct packets received.
    pub received: u64,
    /// Expected minus received (RFC 3550 §A.3): a late packet un-counts its loss.
    pub lost: i64,
    pub duplicates: u64,
    /// Packets that arrived after a newer one.
    pub reordered: u64,
    /// Packets whose timestamp is not the previous one plus the packets between them.
    pub timestamp_jumps: u64,
    /// Forward jumps past [`MAX_DROPOUT`]: the sender restarted, and counting began again.
    pub restarts: u64,
    pub refused: u64,
    /// Interarrival jitter (RFC 3550 §A.8) in sample periods.
    pub jitter: u32,
}

/// Reads one stream's RTP packets back into samples and counts what happened on the way.
#[derive(Debug, Clone)]
pub struct Depacketizer {
    format: AudioFormat,
    ssrc: Option<u32>,
    stats: Stats,
    /// The first packet's extended sequence (after the last restart), and the newest one's.
    base: u64,
    max: u64,
    /// Bit i set: packet `max - i` was received.
    seen: u128,
    last_timestamp: u32,
    /// RFC 3550 §A.8: the previous transit, and the jitter estimate scaled by 16.
    transit: Option<i32>,
    jitter16: u32,
    /// RFC 3550 §A.3: what was expected and received at the last report.
    expected_prior: u64,
    received_prior: u64,
    /// Received since the last restart.
    received_epoch: u64,
    lost_before: i64,
}

impl Depacketizer {
    pub fn new(format: AudioFormat) -> Result<Depacketizer, FormatError> {
        format.validate()?;
        Ok(Depacketizer {
            format,
            ssrc: None,
            stats: Stats::default(),
            base: 0,
            max: 0,
            seen: 0,
            last_timestamp: 0,
            transit: None,
            jitter16: 0,
            expected_prior: 0,
            received_prior: 0,
            received_epoch: 0,
            lost_before: 0,
        })
    }

    pub fn format(&self) -> &AudioFormat {
        &self.format
    }

    /// The source this stream locked onto at its first packet.
    pub fn ssrc(&self) -> Option<u32> {
        self.ssrc
    }

    pub fn stats(&self) -> Stats {
        Stats {
            jitter: self.jitter16 >> 4,
            ..self.stats
        }
    }

    /// Read one RTP packet that arrived when the receiver's media clock read `arrival` (in sample periods, any
    /// origin: only differences are used, for the jitter).
    pub fn push(&mut self, packet: &[u8], arrival: u32) -> Result<Push, DepacketError> {
        let result = self.read(packet, arrival);
        if result.is_err() {
            self.stats.refused += 1;
        }
        result
    }

    fn read(&mut self, packet: &[u8], arrival: u32) -> Result<Push, DepacketError> {
        let (header, payload) = rtp::parse(packet).map_err(DepacketError::Rtp)?;
        if header.payload_type != self.format.payload_type {
            return Err(DepacketError::PayloadType(header.payload_type));
        }
        if let Some(ssrc) = self.ssrc {
            if ssrc != header.ssrc {
                return Err(DepacketError::Ssrc(header.ssrc));
            }
        }
        if payload.len() != self.format.payload_len() {
            return Err(DepacketError::Length(payload.len()));
        }
        let samples = self.decode(payload);
        if self.ssrc.is_none() {
            self.ssrc = Some(header.ssrc);
            self.restart(u64::from(header.seq), header.timestamp);
            self.jitter_sample(header.timestamp, arrival);
            return Ok(Push::Fresh {
                packet: packet_of(&header, self.max, samples),
                missing: 0,
            });
        }
        // The step from the newest packet, read as a signed 16-bit difference.
        let step = i64::from(header.seq.wrapping_sub(self.max as u16) as i16);
        if step > 0 {
            let step = step as u64;
            if step > MAX_DROPOUT {
                self.stats.restarts += 1;
                self.lost_before = self.stats.lost;
                let ext = self.max + step;
                self.restart(ext, header.timestamp);
                self.transit = None;
                self.jitter_sample(header.timestamp, arrival);
                return Ok(Push::Fresh {
                    packet: packet_of(&header, ext, samples),
                    missing: 0,
                });
            }
            let expected_ts = self
                .last_timestamp
                .wrapping_add(self.format.samples_per_packet().wrapping_mul(step as u32));
            if header.timestamp != expected_ts {
                self.stats.timestamp_jumps += 1;
            }
            self.max += step;
            self.seen = if step >= 128 { 0 } else { self.seen << step };
            self.seen |= 1;
            self.last_timestamp = header.timestamp;
            self.count_received();
            self.jitter_sample(header.timestamp, arrival);
            return Ok(Push::Fresh {
                packet: packet_of(&header, self.max, samples),
                missing: step - 1,
            });
        }
        let back = step.unsigned_abs();
        if step == 0 || back >= WINDOW || back > self.max - self.base {
            self.stats.duplicates += 1;
            return Ok(Push::Duplicate);
        }
        let bit = 1u128 << back;
        if self.seen & bit != 0 {
            self.stats.duplicates += 1;
            return Ok(Push::Duplicate);
        }
        self.seen |= bit;
        self.stats.reordered += 1;
        self.count_received();
        self.jitter_sample(header.timestamp, arrival);
        Ok(Push::Late(packet_of(&header, self.max - back, samples)))
    }

    fn restart(&mut self, ext: u64, timestamp: u32) {
        self.base = ext;
        self.max = ext;
        self.seen = 1;
        self.last_timestamp = timestamp;
        self.received_epoch = 0;
        self.expected_prior = 0;
        self.received_prior = 0;
        self.count_received();
    }

    fn count_received(&mut self) {
        self.stats.received += 1;
        self.received_epoch += 1;
        let expected = self.max - self.base + 1;
        self.stats.lost = self.lost_before + expected as i64 - self.received_epoch as i64;
    }

    fn jitter_sample(&mut self, timestamp: u32, arrival: u32) {
        let transit = arrival.wrapping_sub(timestamp) as i32;
        if let Some(prior) = self.transit {
            let d = transit.wrapping_sub(prior).unsigned_abs();
            // J += (|D| - J) / 16, kept scaled by 16 (RFC 3550 §A.8).
            self.jitter16 = self
                .jitter16
                .wrapping_add(d)
                .wrapping_sub((self.jitter16 + 8) >> 4);
        }
        self.transit = Some(transit);
    }

    fn decode(&self, payload: &[u8]) -> Vec<i32> {
        match self.format.encoding {
            Encoding::L24 => payload
                .chunks_exact(3)
                .map(|b| i32::from_be_bytes([b[0], b[1], b[2], 0]) >> 8)
                .collect(),
            Encoding::L16 => payload
                .chunks_exact(2)
                .map(|b| i32::from(i16::from_be_bytes([b[0], b[1]])))
                .collect(),
        }
    }

    /// The report for the interval since the last one (RFC 3550 §6.4.1 and §A.3).
    pub fn report(&mut self) -> Report {
        let expected = self.max - self.base + u64::from(self.ssrc.is_some());
        let expected_interval = expected.saturating_sub(self.expected_prior);
        let received_interval = self.received_epoch.saturating_sub(self.received_prior);
        self.expected_prior = expected;
        self.received_prior = self.received_epoch;
        let lost_interval = expected_interval.saturating_sub(received_interval);
        let fraction_lost = if expected_interval == 0 || lost_interval == 0 {
            0
        } else {
            (lost_interval.saturating_mul(256) / expected_interval).min(255) as u8
        };
        Report {
            ssrc: self.ssrc.unwrap_or(0),
            fraction_lost,
            cumulative_lost: self
                .stats
                .lost
                .clamp(i64::from(i32::MIN), i64::from(i32::MAX))
                as i32,
            highest_seq: self.max as u32,
            jitter: self.jitter16 >> 4,
        }
    }
}

fn packet_of(header: &Header, ext_seq: u64, samples: Vec<i32>) -> Packet {
    Packet {
        ext_seq,
        timestamp: header.timestamp,
        marker: header.marker,
        samples,
    }
}

/// What a receiver tells a sender about one stream: RTCP's receiver-report block (RFC 3550 §6.4.1) in a fixed frame
/// for the control stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub ssrc: u32,
    /// Lost in the last interval, as a fraction of 256.
    pub fraction_lost: u8,
    pub cumulative_lost: i32,
    /// The low 32 bits of the highest extended sequence received.
    pub highest_seq: u32,
    /// Interarrival jitter in sample periods.
    pub jitter: u32,
}

/// Why a report frame was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportError {
    Length(usize),
    Version(u8),
    Reserved,
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReportError::Length(n) => write!(f, "report: {n} bytes, not {}", Report::LEN),
            ReportError::Version(v) => write!(f, "report: version {v}, not {}", Report::VERSION),
            ReportError::Reserved => f.write_str("report: reserved bytes are not zero"),
        }
    }
}

impl std::error::Error for ReportError {}

impl Report {
    pub const LEN: usize = 20;
    pub const VERSION: u8 = 1;

    /// version, fraction lost, two reserved zero bytes, then ssrc, cumulative lost, highest sequence and jitter,
    /// each 32 bits big-endian.
    pub fn encode(&self) -> [u8; Report::LEN] {
        let mut out = [0u8; Report::LEN];
        out[0] = Report::VERSION;
        out[1] = self.fraction_lost;
        out[4..8].copy_from_slice(&self.ssrc.to_be_bytes());
        out[8..12].copy_from_slice(&self.cumulative_lost.to_be_bytes());
        out[12..16].copy_from_slice(&self.highest_seq.to_be_bytes());
        out[16..20].copy_from_slice(&self.jitter.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Report, ReportError> {
        let b: &[u8; Report::LEN] = bytes
            .try_into()
            .map_err(|_| ReportError::Length(bytes.len()))?;
        if b[0] != Report::VERSION {
            return Err(ReportError::Version(b[0]));
        }
        if b[2] != 0 || b[3] != 0 {
            return Err(ReportError::Reserved);
        }
        let word = |at: usize| [b[at], b[at + 1], b[at + 2], b[at + 3]];
        Ok(Report {
            ssrc: u32::from_be_bytes(word(4)),
            fraction_lost: b[1],
            cumulative_lost: i32::from_be_bytes(word(8)),
            highest_seq: u32::from_be_bytes(word(12)),
            jitter: u32::from_be_bytes(word(16)),
        })
    }
}
