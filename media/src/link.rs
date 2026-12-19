//! The media riders on a session's datagrams: a two-byte envelope, and a link that holds every datagram to the
//! streams the session declared.
//!
//! Every media datagram starts with two bytes: the rider's kind ([`crate::rider::RiderSpec::kind`]) and the stream
//! id the control stream declared. Then comes the rider's own bytes: one RTP packet for `rtp-audio`, one fragment
//! for `video-frames`. Several streams (a stereo bed and a video feed, say) share one session this way.
//!
//! [`MediaLink`] checks a datagram before any decoder reads it: a kind no rider has, a stream nobody declared, or a
//! kind that is not its stream's rider are dropped and counted, never handed on. Sending checks the same, and the
//! carrier's cap: a link whose carrier has no datagrams, or too small a cap for a declared audio stream, is refused
//! when it is made, not at the first packet.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use reach_core::session::{Bytes, DatagramError, Ended, Session};

use crate::rider::{self, Format, Registry, RiderSpec};

/// The envelope's length: kind, stream.
pub const ENVELOPE_LEN: usize = 2;

/// A datagram's envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope {
    pub kind: u8,
    pub stream: u8,
}

impl Envelope {
    /// Read the envelope and the rider's bytes after it.
    pub fn parse(datagram: &[u8]) -> Option<(Envelope, &[u8])> {
        match datagram {
            [kind, stream, rest @ ..] => Some((
                Envelope {
                    kind: *kind,
                    stream: *stream,
                },
                rest,
            )),
            _ => None,
        }
    }

    /// The envelope and `body` as one datagram.
    pub fn wrap(&self, body: &[u8]) -> Bytes {
        let mut out = Vec::with_capacity(ENVELOPE_LEN + body.len());
        out.push(self.kind);
        out.push(self.stream);
        out.extend_from_slice(body);
        Bytes::from(out)
    }
}

/// Why a link was not made or a datagram not sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    /// The carrier has no datagrams (a tunnel, a stream-only route).
    NoDatagrams,
    /// A declared stream's datagram is larger than the carrier carries.
    TooSmall {
        stream: u8,
        needs: usize,
        cap: usize,
    },
    /// The stream is not declared.
    Undeclared(u8),
    /// The carrier refused the datagram.
    Datagram(DatagramError),
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkError::NoDatagrams => f.write_str("media: the carrier has no datagrams"),
            LinkError::TooSmall { stream, needs, cap } => write!(
                f,
                "media: stream {stream} needs {needs}-byte datagrams and the carrier carries {cap}"
            ),
            LinkError::Undeclared(stream) => write!(f, "media: stream {stream} is not declared"),
            LinkError::Datagram(err) => write!(f, "media: {err}"),
        }
    }
}

impl std::error::Error for LinkError {}

/// One media datagram received on a declared stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    pub stream: u8,
    pub rider: &'static RiderSpec,
    /// The rider's bytes, the envelope taken off (no copy).
    pub body: Bytes,
}

/// What a link has dropped on arrival, by reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Dropped {
    /// Shorter than the envelope.
    pub short: u64,
    /// A kind no rider has, or not the stream's rider.
    pub kind: u64,
    pub undeclared: u64,
}

/// The media riders of one session, held to its [`Registry`].
pub struct MediaLink<'s> {
    session: &'s dyn Session,
    registry: Registry,
    cap: usize,
    short: AtomicU64,
    kind: AtomicU64,
    undeclared: AtomicU64,
}

impl<'s> MediaLink<'s> {
    /// A link for the streams `registry` declares. Refused when the carrier has no datagrams, or an audio stream's
    /// packet does not fit one (video is cut to fit, so it needs only room for a fragment).
    pub fn new(session: &'s dyn Session, registry: Registry) -> Result<MediaLink<'s>, LinkError> {
        let cap = session.caps().datagram_max.ok_or(LinkError::NoDatagrams)?;
        for (stream, format) in registry.iter() {
            let needs = format.datagram_min();
            if needs > cap {
                return Err(LinkError::TooSmall { stream, needs, cap });
            }
        }
        Ok(MediaLink {
            session,
            registry,
            cap,
            short: AtomicU64::new(0),
            kind: AtomicU64::new(0),
            undeclared: AtomicU64::new(0),
        })
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// The room one datagram leaves for a rider's bytes, after the envelope.
    pub fn room(&self) -> usize {
        self.cap - ENVELOPE_LEN
    }

    /// Send the rider's bytes `body` on declared stream `stream`. Not async: this is the per-packet call.
    pub fn send(&self, stream: u8, body: &[u8]) -> Result<(), LinkError> {
        let format = self
            .registry
            .get(stream)
            .ok_or(LinkError::Undeclared(stream))?;
        let envelope = Envelope {
            kind: format.rider().kind,
            stream,
        };
        self.session
            .send_datagram(envelope.wrap(body))
            .map_err(LinkError::Datagram)
    }

    /// The next datagram on a declared stream. Anything else is dropped and counted ([`MediaLink::dropped`]).
    pub async fn recv(&self) -> Result<Received, Ended> {
        loop {
            let datagram = self.session.recv_datagram().await?;
            if let Some(received) = self.admit(datagram) {
                return Ok(received);
            }
        }
    }

    /// Hold one arrived datagram to the registry: the stream and its rider's bytes, or None (counted).
    pub fn admit(&self, datagram: Bytes) -> Option<Received> {
        let Some((envelope, _)) = Envelope::parse(&datagram) else {
            self.short.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let Some(format) = self.registry.get(envelope.stream) else {
            self.undeclared.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let rider = format.rider();
        if rider::by_kind(envelope.kind) != Some(rider) {
            self.kind.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(Received {
            stream: envelope.stream,
            rider,
            body: datagram.slice(ENVELOPE_LEN..),
        })
    }

    pub fn dropped(&self) -> Dropped {
        Dropped {
            short: self.short.load(Ordering::Relaxed),
            kind: self.kind.load(Ordering::Relaxed),
            undeclared: self.undeclared.load(Ordering::Relaxed),
        }
    }

    /// The format a declared stream carries.
    pub fn format(&self, stream: u8) -> Option<&Format> {
        self.registry.get(stream)
    }
}
