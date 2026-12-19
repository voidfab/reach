//! Open Media Transport frames (OMT protocol 1.0), read and written without I/O.
//!
//! OMT is an open-source protocol for low-latency video over a LAN
//! (<https://github.com/openmediatransport/libomtnet/blob/master/PROTOCOL.md>). On its own network it is a TCP
//! stream of frames found by DNS-SD (`_omt._tcp`); that endpoint is an edge bridge's job, not this crate's. What this
//! module holds is the frame: a 16-byte header, an extended header for video (32 bytes) or audio (24 bytes), the
//! data, then null-terminated UTF-8 XML metadata. Every field is little-endian, unlike RTP.
//!
//! Across a reach session an OMT frame rides `video-frames` verbatim: a stream declared with the FourCC
//! [`FRAME_TAG`] carries one whole OMT frame (video, audio or metadata) per rider frame, in order, so the far edge can
//! hand an OMT receiver the same bytes the sender wrote. The VMX video codec inside is never decoded here.
//!
//! [`parse`] takes one complete frame; [`frame_len`] reads a header and says how long the whole frame is, so a TCP
//! reader knows how much to buffer, refused past [`MAX_FRAME`] before anything is allocated.

use std::fmt;

/// The FourCC a `video-frames` stream declares when each of its frames is one OMT frame verbatim.
pub const FRAME_TAG: [u8; 4] = *b"OMTF";
/// The header's length.
pub const HEADER_LEN: usize = 16;
/// The video extended header's length.
pub const VIDEO_EXT_LEN: usize = 32;
/// The audio extended header's length.
pub const AUDIO_EXT_LEN: usize = 24;
/// OMT's one version.
pub const VERSION: u8 = 1;
/// OMT time: 10,000,000 units a second (100 ns).
pub const TICKS_PER_SECOND: i64 = 10_000_000;
/// The longest frame this side reads (a 2160p60 high-quality frame is about 1.3 MB at OMT's quoted 600 Mbit/s).
pub const MAX_FRAME: usize = 16 << 20;
/// The one audio codec OMT 1.0 names: 32-bit float, planar.
pub const AUDIO_FPA1: [u8; 4] = *b"FPA1";

/// What a frame carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    Metadata,
    Video,
    Audio,
}

impl FrameType {
    fn byte(self) -> u8 {
        match self {
            FrameType::Metadata => 1,
            FrameType::Video => 2,
            FrameType::Audio => 4,
        }
    }

    fn of(byte: u8) -> Option<FrameType> {
        match byte {
            1 => Some(FrameType::Metadata),
            2 => Some(FrameType::Video),
            4 => Some(FrameType::Audio),
            _ => None,
        }
    }

    fn ext_len(self) -> usize {
        match self {
            FrameType::Metadata => 0,
            FrameType::Video => VIDEO_EXT_LEN,
            FrameType::Audio => AUDIO_EXT_LEN,
        }
    }
}

/// The video extended header.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Video {
    pub codec: [u8; 4],
    pub width: i32,
    pub height: i32,
    pub rate_num: i32,
    pub rate_den: i32,
    pub aspect: f32,
    /// Interlaced 1, Alpha 2, PreMultiplied 4, Preview 8, HighBitDepth 16.
    pub flags: i32,
    /// 601, 709, or 0 for undefined.
    pub color_space: i32,
}

/// The audio extended header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Audio {
    pub codec: [u8; 4],
    pub sample_rate: i32,
    pub samples_per_channel: i32,
    pub channels: i32,
    /// Bit i set: channel i is in the data (silent channels are skipped).
    pub active: u32,
}

/// A frame's extended header.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Ext {
    None,
    Video(Video),
    Audio(Audio),
}

impl Ext {
    fn frame_type(&self) -> FrameType {
        match self {
            Ext::None => FrameType::Metadata,
            Ext::Video(_) => FrameType::Video,
            Ext::Audio(_) => FrameType::Audio,
        }
    }
}

/// One OMT frame, borrowed from its bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct Frame<'a> {
    /// 100 ns units.
    pub timestamp: i64,
    pub ext: Ext,
    pub data: &'a [u8],
    /// The XML metadata, null terminator included (empty when there is none).
    pub metadata: &'a [u8],
}

/// Why a frame was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OmtError {
    /// Fewer bytes than the header says the frame has.
    Short,
    Version(u8),
    Type(u8),
    /// A length that is negative, smaller than the extended header and metadata, or past [`MAX_FRAME`].
    Length,
    /// More bytes than one frame.
    Trailing,
    /// Metadata that is not null-terminated.
    Metadata,
}

impl fmt::Display for OmtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OmtError::Short => f.write_str("omt: the frame is cut short"),
            OmtError::Version(v) => write!(f, "omt: version {v}, not 1"),
            OmtError::Type(t) => write!(f, "omt: frame type {t} is not 1, 2 or 4"),
            OmtError::Length => f.write_str("omt: a length out of range"),
            OmtError::Trailing => f.write_str("omt: bytes after the frame"),
            OmtError::Metadata => f.write_str("omt: metadata without its null terminator"),
        }
    }
}

impl std::error::Error for OmtError {}

fn i32_at(b: &[u8], at: usize) -> i32 {
    i32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn tag_at(b: &[u8], at: usize) -> [u8; 4] {
    [b[at], b[at + 1], b[at + 2], b[at + 3]]
}

/// The whole frame's length (header included) from its first [`HEADER_LEN`] bytes. A TCP reader buffers this much
/// and then calls [`parse`]. Refused when the header is not OMT 1.0 or the frame would pass [`MAX_FRAME`].
pub fn frame_len(header: &[u8]) -> Result<usize, OmtError> {
    let h = header.get(..HEADER_LEN).ok_or(OmtError::Short)?;
    if h[0] != VERSION {
        return Err(OmtError::Version(h[0]));
    }
    let kind = FrameType::of(h[1]).ok_or(OmtError::Type(h[1]))?;
    let metadata_len = usize::from(u16::from_le_bytes([h[10], h[11]]));
    let data_len = usize::try_from(i32_at(h, 12)).map_err(|_| OmtError::Length)?;
    if data_len < kind.ext_len() + metadata_len || HEADER_LEN + data_len > MAX_FRAME {
        return Err(OmtError::Length);
    }
    Ok(HEADER_LEN + data_len)
}

/// Read exactly one frame.
pub fn parse(bytes: &[u8]) -> Result<Frame<'_>, OmtError> {
    let len = frame_len(bytes)?;
    if bytes.len() < len {
        return Err(OmtError::Short);
    }
    if bytes.len() > len {
        return Err(OmtError::Trailing);
    }
    let kind = FrameType::of(bytes[1]).ok_or(OmtError::Type(bytes[1]))?;
    let timestamp = i64::from_le_bytes([
        bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
    ]);
    let metadata_len = usize::from(u16::from_le_bytes([bytes[10], bytes[11]]));
    let e = HEADER_LEN;
    let ext = match kind {
        FrameType::Metadata => Ext::None,
        FrameType::Video => Ext::Video(Video {
            codec: tag_at(bytes, e),
            width: i32_at(bytes, e + 4),
            height: i32_at(bytes, e + 8),
            rate_num: i32_at(bytes, e + 12),
            rate_den: i32_at(bytes, e + 16),
            aspect: f32::from_le_bytes(tag_at(bytes, e + 20)),
            flags: i32_at(bytes, e + 24),
            color_space: i32_at(bytes, e + 28),
        }),
        FrameType::Audio => Ext::Audio(Audio {
            codec: tag_at(bytes, e),
            sample_rate: i32_at(bytes, e + 4),
            samples_per_channel: i32_at(bytes, e + 8),
            channels: i32_at(bytes, e + 12),
            active: u32::from_le_bytes(tag_at(bytes, e + 16)),
        }),
    };
    let body = &bytes[HEADER_LEN + kind.ext_len()..];
    let (data, metadata) = body.split_at(body.len() - metadata_len);
    if !metadata.is_empty() && metadata.last() != Some(&0) {
        return Err(OmtError::Metadata);
    }
    Ok(Frame {
        timestamp,
        ext,
        data,
        metadata,
    })
}

impl Frame<'_> {
    /// The frame as OMT bytes. Refused when the metadata is not null-terminated or the frame is too long.
    pub fn write(&self) -> Result<Vec<u8>, OmtError> {
        if !self.metadata.is_empty() && self.metadata.last() != Some(&0) {
            return Err(OmtError::Metadata);
        }
        let kind = self.ext.frame_type();
        let metadata_len = u16::try_from(self.metadata.len()).map_err(|_| OmtError::Length)?;
        let data_len = kind.ext_len() + self.data.len() + self.metadata.len();
        if HEADER_LEN + data_len > MAX_FRAME {
            return Err(OmtError::Length);
        }
        let mut out = Vec::with_capacity(HEADER_LEN + data_len);
        out.push(VERSION);
        out.push(kind.byte());
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&metadata_len.to_le_bytes());
        out.extend_from_slice(&(data_len as i32).to_le_bytes());
        match self.ext {
            Ext::None => {}
            Ext::Video(v) => {
                out.extend_from_slice(&v.codec);
                for word in [v.width, v.height, v.rate_num, v.rate_den] {
                    out.extend_from_slice(&word.to_le_bytes());
                }
                out.extend_from_slice(&v.aspect.to_le_bytes());
                out.extend_from_slice(&v.flags.to_le_bytes());
                out.extend_from_slice(&v.color_space.to_le_bytes());
            }
            Ext::Audio(a) => {
                out.extend_from_slice(&a.codec);
                for word in [a.sample_rate, a.samples_per_channel, a.channels] {
                    out.extend_from_slice(&word.to_le_bytes());
                }
                out.extend_from_slice(&a.active.to_le_bytes());
                out.extend_from_slice(&0i32.to_le_bytes());
            }
        }
        out.extend_from_slice(self.data);
        out.extend_from_slice(self.metadata);
        Ok(out)
    }
}

/// OMT time (100 ns units) on the 90 kHz video clock, modulo 2^32.
pub fn to_90k(timestamp: i64) -> u32 {
    (i128::from(timestamp) * 90_000 / i128::from(TICKS_PER_SECOND)) as u32
}
