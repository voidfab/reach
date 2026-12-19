//! Whole video frames over datagrams: cut into fragments that fit the carrier, put back together, a frame dropped
//! whole when any of its fragments is lost.
//!
//! The rider carries frames, not a codec: a frame is a raw picture named by its FourCC (UYVY, BGRA, the formats NDI
//! and SMPTE ST 2110-20 carry uncompressed) or one coded access unit (named by a codec tag such as `H264` or
//! `AV01`). What the bytes mean is the format's business; the rider's is that a frame arrives whole or not at all.
//!
//! A fragment is a 13-byte header and a piece of the frame:
//!
//! | bytes | field |
//! |---|---|
//! | 0..4 | frame number, u32 BE, one more per frame, wrapping |
//! | 4..8 | timestamp, u32 BE, 90 kHz (the RTP video clock) |
//! | 8..10 | fragment index, u16 BE |
//! | 10..12 | fragment count, u16 BE, 1 or more |
//! | 12 | flags: bit 0 keyframe; the other bits are zero |
//!
//! The [`Reassembler`] is bounded on every axis a peer controls: a frame's size ([`VideoFormat::max_frame`]), its
//! fragment count ([`MAX_FRAGMENTS`]) and the frames held incomplete at once ([`MAX_PENDING`]).

use std::fmt;

use crate::audio::FormatError;

/// The fragment header's length.
pub const FRAGMENT_HEADER_LEN: usize = 13;
/// The video clock (RFC 3551 and SMPTE ST 2110-20 time video at 90 kHz).
pub const CLOCK_HZ: u32 = 90_000;
/// The most fragments one frame is cut into.
pub const MAX_FRAGMENTS: u16 = 8192;
/// The most frames held incomplete at once; an older one is dropped when a newer one would pass this.
pub const MAX_PENDING: usize = 4;
/// The largest frame any stream may declare: 3840 × 2160 in UYVY (16 bits a pixel) is 16.6 MB; this is 32 MiB.
pub const MAX_FRAME: usize = 32 << 20;

const FLAG_KEY: u8 = 1;

/// One video stream's format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VideoFormat {
    /// A raw picture's FourCC, or a coded stream's tag.
    pub fourcc: [u8; 4],
    pub width: u16,
    pub height: u16,
    /// Frames per second as a ratio (30000/1001 for 29.97).
    pub rate_num: u32,
    pub rate_den: u32,
    /// The largest frame this stream sends, in bytes. The receiver refuses a frame that claims more.
    pub max_frame: usize,
}

impl VideoFormat {
    pub fn validate(&self) -> Result<(), FormatError> {
        if self.width == 0 || self.height == 0 {
            return Err(FormatError::Video("a zero width or height"));
        }
        if self.rate_num == 0 || self.rate_den == 0 {
            return Err(FormatError::Video("a zero frame rate"));
        }
        if self.max_frame == 0 || self.max_frame > MAX_FRAME {
            return Err(FormatError::Video("a frame cap of zero or over 32 MiB"));
        }
        if !self
            .fourcc
            .iter()
            .all(|b| b.is_ascii_graphic() || *b == b' ')
        {
            return Err(FormatError::Video("a FourCC that is not printable ASCII"));
        }
        Ok(())
    }
}

/// One fragment's header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentHeader {
    pub frame: u32,
    pub timestamp: u32,
    pub index: u16,
    pub count: u16,
    pub keyframe: bool,
}

/// Why a frame was not cut, or a fragment was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoError {
    /// Shorter than a header and one byte.
    Short,
    /// The index is not below the count, or the count is zero or over [`MAX_FRAGMENTS`].
    Index,
    /// Flags this version does not know.
    Flags(u8),
    /// The frame is, or would be, over the stream's cap.
    TooLarge,
    /// A fragment disagrees with the others of its frame (count, timestamp or keyframe).
    Mismatch,
    /// The carrier's datagram has no room for a header and a byte.
    NoRoom,
    /// The stream's format is not one the rider carries.
    Format,
}

impl fmt::Display for VideoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            VideoError::Short => "video: a fragment shorter than its header and one byte",
            VideoError::Index => "video: a fragment index or count out of range",
            VideoError::Flags(_) => "video: unknown fragment flags",
            VideoError::TooLarge => "video: a frame over the stream's cap",
            VideoError::Mismatch => "video: a fragment that disagrees with its frame",
            VideoError::NoRoom => "video: the datagram cap has no room for a fragment",
            VideoError::Format => "video: a format the rider does not carry",
        })
    }
}

impl std::error::Error for VideoError {}

impl FragmentHeader {
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.frame.to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.index.to_be_bytes());
        out.extend_from_slice(&self.count.to_be_bytes());
        out.push(if self.keyframe { FLAG_KEY } else { 0 });
    }

    /// Read a fragment: its header and its piece of the frame.
    pub fn parse(bytes: &[u8]) -> Result<(FragmentHeader, &[u8]), VideoError> {
        if bytes.len() <= FRAGMENT_HEADER_LEN {
            return Err(VideoError::Short);
        }
        let word = |at: usize| {
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let half = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
        let flags = bytes[12];
        if flags & !FLAG_KEY != 0 {
            return Err(VideoError::Flags(flags));
        }
        let header = FragmentHeader {
            frame: word(0),
            timestamp: word(4),
            index: half(8),
            count: half(10),
            keyframe: flags & FLAG_KEY != 0,
        };
        if header.count == 0 || header.count > MAX_FRAGMENTS || header.index >= header.count {
            return Err(VideoError::Index);
        }
        Ok((header, &bytes[FRAGMENT_HEADER_LEN..]))
    }
}

/// Cuts frames into fragments of at most `max_fragment` bytes, header included.
#[derive(Debug, Clone)]
pub struct Fragmenter {
    format: VideoFormat,
    next_frame: u32,
    max_fragment: usize,
}

impl Fragmenter {
    /// `max_fragment` is the room one datagram leaves after the envelope ([`crate::link`]).
    pub fn new(format: VideoFormat, max_fragment: usize) -> Result<Fragmenter, VideoError> {
        format.validate().map_err(|_| VideoError::Format)?;
        if max_fragment <= FRAGMENT_HEADER_LEN {
            return Err(VideoError::NoRoom);
        }
        Ok(Fragmenter {
            format,
            next_frame: 0,
            max_fragment,
        })
    }

    /// Cut one frame. Refused whole when it is empty, over the stream's cap, or would take more than
    /// [`MAX_FRAGMENTS`] fragments.
    pub fn cut(
        &mut self,
        timestamp: u32,
        keyframe: bool,
        frame: &[u8],
    ) -> Result<Vec<Vec<u8>>, VideoError> {
        if frame.is_empty() || frame.len() > self.format.max_frame {
            return Err(VideoError::TooLarge);
        }
        let piece = self.max_fragment - FRAGMENT_HEADER_LEN;
        let count = frame.len().div_ceil(piece);
        let count = u16::try_from(count)
            .ok()
            .filter(|c| *c <= MAX_FRAGMENTS)
            .ok_or(VideoError::TooLarge)?;
        let number = self.next_frame;
        self.next_frame = self.next_frame.wrapping_add(1);
        Ok(frame
            .chunks(piece)
            .enumerate()
            .map(|(index, chunk)| {
                let mut out = Vec::with_capacity(FRAGMENT_HEADER_LEN + chunk.len());
                FragmentHeader {
                    frame: number,
                    timestamp,
                    index: index as u16,
                    count,
                    keyframe,
                }
                .write(&mut out);
                out.extend_from_slice(chunk);
                out
            })
            .collect())
    }
}

/// One frame put back together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub frame: u32,
    pub timestamp: u32,
    pub keyframe: bool,
    pub data: Vec<u8>,
}

/// What the link did to one video stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VideoStats {
    pub frames: u64,
    /// Frames some of whose fragments came and that were given up on.
    pub dropped: u64,
    /// Frames none of whose fragments came before a newer frame was delivered.
    pub unseen: u64,
    pub fragments: u64,
    pub duplicates: u64,
    /// Fragments of a frame older than the last delivered.
    pub stale: u64,
    pub refused: u64,
}

#[derive(Debug)]
struct Partial {
    header: FragmentHeader,
    pieces: Vec<Option<Vec<u8>>>,
    have: u16,
    bytes: usize,
}

/// Puts fragments back into frames, bounded by the stream's frame cap, [`MAX_FRAGMENTS`] and [`MAX_PENDING`].
#[derive(Debug)]
pub struct Reassembler {
    format: VideoFormat,
    pending: Vec<Partial>,
    last: Option<u32>,
    /// Frames given up on (evicted or over the cap) since the last delivered one: counted dropped already.
    given_up: u64,
    stats: VideoStats,
}

/// `a` is after `b` in wrapping frame order.
fn after(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 1 << 31
}

impl Reassembler {
    pub fn new(format: VideoFormat) -> Result<Reassembler, FormatError> {
        format.validate()?;
        Ok(Reassembler {
            format,
            pending: Vec::new(),
            last: None,
            given_up: 0,
            stats: VideoStats::default(),
        })
    }

    pub fn stats(&self) -> VideoStats {
        self.stats
    }

    /// Take one fragment; a frame when it was the last piece missing.
    pub fn push(&mut self, fragment: &[u8]) -> Result<Option<Frame>, VideoError> {
        let result = self.read(fragment);
        if result.is_err() {
            self.stats.refused += 1;
        }
        result
    }

    fn read(&mut self, fragment: &[u8]) -> Result<Option<Frame>, VideoError> {
        let (header, piece) = FragmentHeader::parse(fragment)?;
        if let Some(last) = self.last {
            if !after(header.frame, last) {
                self.stats.stale += 1;
                return Ok(None);
            }
        }
        // A frame of `count` fragments of at most this piece's length cannot be over the cap unless its pieces say
        // so; the running total below is the real check.
        if piece.len() > self.format.max_frame {
            return Err(VideoError::TooLarge);
        }
        let at = match self
            .pending
            .iter()
            .position(|p| p.header.frame == header.frame)
        {
            Some(at) => at,
            None => {
                if self.pending.len() >= MAX_PENDING {
                    let oldest = self.oldest();
                    self.pending.remove(oldest);
                    self.stats.dropped += 1;
                    self.given_up += 1;
                }
                self.pending.push(Partial {
                    header,
                    pieces: vec![None; usize::from(header.count)],
                    have: 0,
                    bytes: 0,
                });
                self.pending.len() - 1
            }
        };
        let partial = &mut self.pending[at];
        let known = partial.header;
        if known.count != header.count
            || known.timestamp != header.timestamp
            || known.keyframe != header.keyframe
        {
            return Err(VideoError::Mismatch);
        }
        let slot = &mut partial.pieces[usize::from(header.index)];
        if slot.is_some() {
            self.stats.duplicates += 1;
            return Ok(None);
        }
        if partial.bytes + piece.len() > self.format.max_frame {
            self.pending.remove(at);
            self.stats.dropped += 1;
            self.given_up += 1;
            return Err(VideoError::TooLarge);
        }
        *slot = Some(piece.to_vec());
        partial.have += 1;
        partial.bytes += piece.len();
        self.stats.fragments += 1;
        if partial.have < partial.header.count {
            return Ok(None);
        }
        let done = self.pending.remove(at);
        // Every frame before this one is given up on: the ones that started are dropped, the rest never came.
        let older = self
            .pending
            .iter()
            .filter(|p| after(done.header.frame, p.header.frame))
            .count() as u64;
        self.pending
            .retain(|p| after(p.header.frame, done.header.frame));
        let gap = match self.last {
            Some(last) => u64::from(done.header.frame.wrapping_sub(last)) - 1,
            None => 0,
        };
        self.stats.dropped += older;
        self.stats.unseen += gap.saturating_sub(older + self.given_up);
        self.given_up = 0;
        self.stats.frames += 1;
        self.last = Some(done.header.frame);
        let mut data = Vec::with_capacity(done.bytes);
        for piece in done.pieces.into_iter().flatten() {
            data.extend_from_slice(&piece);
        }
        Ok(Some(Frame {
            frame: done.header.frame,
            timestamp: done.header.timestamp,
            keyframe: done.header.keyframe,
            data,
        }))
    }

    fn oldest(&self) -> usize {
        let mut oldest = 0;
        for (i, p) in self.pending.iter().enumerate() {
            if after(self.pending[oldest].header.frame, p.header.frame) {
                oldest = i;
            }
        }
        oldest
    }
}
