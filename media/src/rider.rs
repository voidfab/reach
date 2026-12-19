//! The media riders this library offers, as one closed table, and the streams one session
//! declares.
//!
//! A media rider is a kind of datagram stream: its essence (audio or video), the envelope byte that marks its
//! datagrams ([`crate::link`]) and the format words its control stream offers. The table is fixed in code: a user of
//! the library picks from it and cannot add a row. A new row is a change to this file, to the media riders' design and
//! to the reach
//! supported table, and passes the same bar as any other rider.
//!
//! A session's [`Registry`] is the registration: the streams the control stream declared, each with its rider and
//! format. A datagram for a stream nobody declared, or whose envelope names another rider than its stream's, is
//! dropped by [`crate::link::MediaLink`] before a decoder reads it.

use std::fmt;

use crate::audio::{AudioFormat, FormatError};
use crate::link::ENVELOPE_LEN;
use crate::video::VideoFormat;

/// What a rider carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Essence {
    Audio,
    Video,
}

/// One row of the table: a media rider the library offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RiderSpec {
    /// The short word a control stream and a config name it by.
    pub word: &'static str,
    pub essence: Essence,
    /// The envelope's first byte on every datagram of this rider ([`crate::link`]).
    pub kind: u8,
    /// One line for a page or a log.
    pub what: &'static str,
}

/// AES67-style linear PCM over RTP: L24 or L16, 44.1/48/96 kHz, AES67's packet times.
pub const RTP_AUDIO: RiderSpec = RiderSpec {
    word: "rtp-audio",
    essence: Essence::Audio,
    kind: 1,
    what: "AES67-style linear PCM over RTP (L24, L16), one RTP packet per datagram",
};

/// Whole video frames (raw by FourCC, or one coded access unit), cut into datagrams and reassembled.
pub const VIDEO_FRAMES: RiderSpec = RiderSpec {
    word: "video-frames",
    essence: Essence::Video,
    kind: 2,
    what: "whole video frames cut into datagrams, a frame dropped whole when a piece is lost",
};

/// Every media rider the library offers. The table is closed.
pub static RIDERS: [RiderSpec; 2] = [RTP_AUDIO, VIDEO_FRAMES];

/// The most streams one session may declare.
pub const MAX_STREAMS: usize = 16;

/// The rider whose envelope byte is `kind`.
pub fn by_kind(kind: u8) -> Option<&'static RiderSpec> {
    RIDERS.iter().find(|r| r.kind == kind)
}

/// The rider a word names.
pub fn by_word(word: &str) -> Option<&'static RiderSpec> {
    RIDERS.iter().find(|r| r.word == word)
}

/// A declared stream's format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Format {
    Audio(AudioFormat),
    Video(VideoFormat),
}

impl Format {
    /// The rider that carries this format.
    pub fn rider(&self) -> &'static RiderSpec {
        match self {
            Format::Audio(_) => &RTP_AUDIO,
            Format::Video(_) => &VIDEO_FRAMES,
        }
    }

    /// The longest datagram this stream sends, envelope included. A video stream's datagrams are cut to fit the
    /// carrier, so it needs only room for one fragment header and one byte.
    pub fn datagram_min(&self) -> usize {
        match self {
            Format::Audio(format) => ENVELOPE_LEN + format.packet_len(),
            Format::Video(_) => ENVELOPE_LEN + crate::video::FRAGMENT_HEADER_LEN + 1,
        }
    }
}

/// Why a stream was not declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterError {
    /// The id is already declared on this session.
    Duplicate(u8),
    /// [`MAX_STREAMS`] are declared already.
    TooMany,
    /// The format is not one the rider carries.
    Format(FormatError),
}

impl fmt::Display for RegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegisterError::Duplicate(id) => write!(f, "stream {id} is already declared"),
            RegisterError::TooMany => write!(f, "a session declares at most {MAX_STREAMS} streams"),
            RegisterError::Format(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for RegisterError {}

/// The streams one session declared: the registration a [`crate::link::MediaLink`] holds every datagram to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Registry {
    streams: Vec<(u8, Format)>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare stream `id` with `format`. Refused for an id already declared, past [`MAX_STREAMS`], or for a format
    /// the rider does not carry.
    pub fn declare(&mut self, id: u8, format: Format) -> Result<(), RegisterError> {
        if self.get(id).is_some() {
            return Err(RegisterError::Duplicate(id));
        }
        if self.streams.len() >= MAX_STREAMS {
            return Err(RegisterError::TooMany);
        }
        match &format {
            Format::Audio(audio) => audio.validate().map_err(RegisterError::Format)?,
            Format::Video(video) => video.validate().map_err(RegisterError::Format)?,
        }
        self.streams.push((id, format));
        Ok(())
    }

    /// The format of stream `id`, when it is declared.
    pub fn get(&self, id: u8) -> Option<&Format> {
        self.streams.iter().find(|(i, _)| *i == id).map(|(_, f)| f)
    }

    /// Every declared stream, in the order it was declared.
    pub fn iter(&self) -> impl Iterator<Item = (u8, &Format)> {
        self.streams.iter().map(|(i, f)| (*i, f))
    }

    pub fn len(&self) -> usize {
        self.streams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_closed_and_its_bytes_and_words_are_distinct() {
        assert_eq!(RIDERS.len(), 2);
        for (i, a) in RIDERS.iter().enumerate() {
            assert_eq!(by_kind(a.kind), Some(a));
            assert_eq!(by_word(a.word), Some(a));
            assert_ne!(a.kind, 0, "kind 0 is never a rider");
            for b in &RIDERS[i + 1..] {
                assert_ne!(a.kind, b.kind);
                assert_ne!(a.word, b.word);
            }
        }
        assert_eq!(by_kind(0), None);
        assert_eq!(
            by_word("ndi"),
            None,
            "a vendor format is never a library rider"
        );
    }
}
