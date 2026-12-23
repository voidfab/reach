//! The relay door: a door a browser reaches away from home.
//!
//! A relay is a paired device with a public address. It holds one session to the gateway's helper on
//! `vulpine/door/1` and listens on the door's UDP ports. Whatever a browser sends there it passes on, untouched, and
//! the helper hands it to the home door on its own machine; answers go back the same way.
//!
//! - **The relay ends nothing.** The browser's connection ends at the home door: the same certificate, the same
//!   pins, the same hello. The relay holds no certificate, no paired list and no client key, and can read nothing
//!   it carries.
//! - **A flow** is one browser address at one door. The relay numbers it, each number larger than the last on that
//!   session, and says which door it is for ([`Frame::Open`]).
//! - **A packet rides a datagram when it fits** and the control stream when it does not ([`lane`]). Unlike reach
//!   through a paired device ([`crate::hop`]), nothing a browser may send is dropped for its size: a browser cannot
//!   be told to send smaller packets, and one whose ordinary packet did not fit would never connect. Only a packet
//!   larger than any UDP payload on an Ethernet path ([`PACKET_MAX`]) is refused.
//! - **The home door knows which sessions came this way** ([`Relayed`]): the helper reaches the door from one
//!   local address per flow, and a session from one of those addresses reports its path as `door-relay`.
//! - **The helper says which flows carry an admitted session** ([`Frame::Admitted`]), and the relay never gives such a
//!   flow's place to a newcomer. The door answers a first packet before it knows who sent it, so an answer alone says
//!   nothing about a flow. A relay from before this frame would close its session on it, so a relay that reads the
//!   frame says so first ([`Frame::reads_admitted`]), in a frame an older helper loses unread.
//! - **The row** that may open the protocol grants `door` and nothing else ([`crate::roles`]), and needs a hardware
//!   attestation ([`crate::attest::needs_attestation`]).
//!
//! Pure functions over bytes. Nothing here is logged: a frame's `Debug` names its kind and its flow, never a
//! packet's bytes.

use std::collections::HashSet;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

pub use crate::hop::{datagram, split, Lane, FLOW_BYTES};

/// The most flows one relay session holds. The next is answered [`Frame::Gone`].
pub const FLOWS_MAX: usize = 64;
/// The most of those flows one source holds while no session on them is admitted: a newcomer from a source that holds
/// this many takes the place of that source's own quietest one, so one sender on many ports never fills the relay.
pub const FLOWS_PER_SOURCE: usize = 4;
/// A flow that carried nothing either way for this long is over, at both ends.
pub const IDLE_MS: u64 = 60_000;
/// A flow the home door never answered is over this soon at the relay: a stray or forged packet holds a place
/// for seconds, not for a minute.
pub const UNANSWERED_MS: u64 = 5_000;
/// The flow number that is no browser's: a relay numbers its flows from 1. A packet frame of this flow is the relay's
/// own word to the helper ([`Frame::reads_admitted`]).
pub const RELAY_FLOW: u32 = 0;
const READS_ADMITTED: &[u8] = b"admitted";
/// The largest packet carried: the UDP payload of a 1,500-byte IPv4 path. A browser sends nothing larger.
pub const PACKET_MAX: usize = 1472;
/// The largest frame body: a kind byte, a flow number and a packet.
pub const BODY_MAX: usize = 1 + FLOW_BYTES + PACKET_MAX;

/// How a packet of `len` bytes travels on a session whose datagrams take `datagram_max` bytes: a datagram when it
/// fits with its flow number, the control stream when it does not, and not at all when it is empty or larger than
/// [`PACKET_MAX`].
pub fn lane(len: usize, datagram_max: Option<usize>) -> Lane {
    match datagram_max {
        _ if len == 0 || len > PACKET_MAX => Lane::Drop,
        Some(max) if len + FLOW_BYTES <= max => Lane::Datagram,
        _ => Lane::Stream,
    }
}

/// The local addresses the helper reaches a home door from, one per relayed flow. A door reads it to tell a
/// relayed session from one dialed straight in; nothing else is known of a flow here. An IPv4 address written as
/// an IPv6 one is the same address.
#[derive(Clone, Default)]
pub struct Relayed(Arc<Mutex<HashSet<SocketAddr>>>);

/// `addr`, an IPv4 address written as an IPv6 one as itself: a door on an IPv6 socket sees a loopback flow that way.
pub fn plain(addr: &SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

impl Relayed {
    fn set(&self) -> std::sync::MutexGuard<'_, HashSet<SocketAddr>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn add(&self, local: &SocketAddr) {
        self.set().insert(plain(local));
    }

    pub fn remove(&self, local: &SocketAddr) {
        self.set().remove(&plain(local));
    }

    /// Whether a packet from `from` came from a relayed flow.
    pub fn contains(&self, from: &SocketAddr) -> bool {
        self.set().contains(&plain(from))
    }

    pub fn len(&self) -> usize {
        self.set().len()
    }

    pub fn is_empty(&self) -> bool {
        self.set().is_empty()
    }
}

/// How many flows. Never an address.
impl fmt::Debug for Relayed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Relayed({} flow(s))", self.len())
    }
}

const OPEN: u8 = 1;
const GONE: u8 = 2;
const PACKET: u8 = 3;
const ADMITTED: u8 = 4;

/// Which of the home doors a flow is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    WebTransport,
    WebRtc,
}

impl Kind {
    pub const ALL: [Kind; 2] = [Kind::WebTransport, Kind::WebRtc];

    fn byte(self) -> u8 {
        match self {
            Kind::WebTransport => 1,
            Kind::WebRtc => 2,
        }
    }

    fn from_byte(byte: u8) -> Option<Kind> {
        Kind::ALL.into_iter().find(|kind| kind.byte() == byte)
    }

    /// The door's word in `[reach] doors` ([`crate::door::kind`]).
    pub fn word(self) -> &'static str {
        match self {
            Kind::WebTransport => crate::door::kind::WEBTRANSPORT,
            Kind::WebRtc => crate::door::kind::WEBRTC,
        }
    }
}

/// One frame of the control stream. On the wire: a two-byte big-endian length, a kind byte, the fields.
#[derive(Clone, PartialEq, Eq)]
pub enum Frame {
    /// Relay to helper: `flow` is new, and its packets are for the home door of `kind`.
    Open { flow: u32, kind: Kind },
    /// Either way: `flow` is over and its number is dead. The helper's answer to a flow it will not carry.
    Gone { flow: u32 },
    /// Either way: one packet that did not fit a datagram.
    Packet { flow: u32, bytes: Vec<u8> },
    /// Helper to relay, and only to a relay that sent [`Frame::reads_admitted`]: `flow` carries a session whose client
    /// proved a paired key and was admitted (`on`), or its last one ended.
    Admitted { flow: u32, on: bool },
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Frame::Open { flow, kind } => write!(f, "Open({flow}, {})", kind.word()),
            Frame::Gone { flow } => write!(f, "Gone({flow})"),
            Frame::Packet { flow, bytes } => write!(f, "Packet({flow}, {} bytes)", bytes.len()),
            Frame::Admitted { flow, on } => write!(f, "Admitted({flow}, {on})"),
        }
    }
}

/// Why bytes on the control stream are not a frame. The session is closed: nothing is skipped or guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayError {
    /// A length of zero or over [`BODY_MAX`].
    Length,
    /// A kind byte that is not one, or fields of the wrong size for it.
    Shape,
}

impl fmt::Display for RelayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RelayError::Length => "a door relay frame of an impossible length",
            RelayError::Shape => "a door relay frame that is not one",
        })
    }
}

impl std::error::Error for RelayError {}

fn flow_of(bytes: &[u8]) -> Option<(u32, &[u8])> {
    let (flow, rest) = bytes.split_first_chunk::<FLOW_BYTES>()?;
    Some((u32::from_be_bytes(*flow), rest))
}

impl Frame {
    /// The relay's first frame on a session: it reads [`Frame::Admitted`]. It is a packet of [`RELAY_FLOW`], a flow
    /// never opened, which a helper that does not know the word loses like any packet of a flow it does not hold.
    pub fn reads_admitted() -> Frame {
        Frame::Packet {
            flow: RELAY_FLOW,
            bytes: READS_ADMITTED.to_vec(),
        }
    }

    /// Whether this is [`Frame::reads_admitted`].
    pub fn is_reads_admitted(&self) -> bool {
        matches!(self, Frame::Packet { flow: RELAY_FLOW, bytes } if bytes == READS_ADMITTED)
    }

    /// The frame as it is written: length, kind, fields. None for a packet that is empty or larger than
    /// [`PACKET_MAX`].
    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut body = Vec::with_capacity(8);
        match self {
            Frame::Open { flow, kind } => {
                body.push(OPEN);
                body.extend_from_slice(&flow.to_be_bytes());
                body.push(kind.byte());
            }
            Frame::Gone { flow } => {
                body.push(GONE);
                body.extend_from_slice(&flow.to_be_bytes());
            }
            Frame::Packet { flow, bytes } => {
                if bytes.is_empty() || bytes.len() > PACKET_MAX {
                    return None;
                }
                body.push(PACKET);
                body.extend_from_slice(&flow.to_be_bytes());
                body.extend_from_slice(bytes);
            }
            Frame::Admitted { flow, on } => {
                body.push(ADMITTED);
                body.extend_from_slice(&flow.to_be_bytes());
                body.push(u8::from(*on));
            }
        }
        let len = u16::try_from(body.len()).ok()?;
        let mut out = Vec::with_capacity(2 + body.len());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&body);
        Some(out)
    }

    fn decode(body: &[u8]) -> Result<Frame, RelayError> {
        let (kind, rest) = body.split_first().ok_or(RelayError::Shape)?;
        let (flow, rest) = flow_of(rest).ok_or(RelayError::Shape)?;
        match (*kind, rest) {
            (OPEN, [door]) => Kind::from_byte(*door)
                .map(|kind| Frame::Open { flow, kind })
                .ok_or(RelayError::Shape),
            (GONE, []) => Ok(Frame::Gone { flow }),
            (PACKET, bytes) if !bytes.is_empty() => Ok(Frame::Packet {
                flow,
                bytes: bytes.to_vec(),
            }),
            (ADMITTED, [0]) => Ok(Frame::Admitted { flow, on: false }),
            (ADMITTED, [1]) => Ok(Frame::Admitted { flow, on: true }),
            _ => Err(RelayError::Shape),
        }
    }

    /// The first whole frame of `buf` and how many bytes it took; `Ok(None)` when `buf` holds less than one.
    pub fn take(buf: &[u8]) -> Result<Option<(Frame, usize)>, RelayError> {
        let Some((len, rest)) = buf.split_first_chunk::<2>() else {
            return Ok(None);
        };
        let len = usize::from(u16::from_be_bytes(*len));
        if len == 0 || len > BODY_MAX {
            return Err(RelayError::Length);
        }
        match rest.get(..len) {
            Some(body) => Ok(Some((Frame::decode(body)?, 2 + len))),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_frame_is_the_contracts_bytes_and_reads_back() {
        let frames = [
            (
                Frame::Open {
                    flow: 7,
                    kind: Kind::WebRtc,
                },
                vec![0, 6, 1, 0, 0, 0, 7, 2],
            ),
            (Frame::Gone { flow: 258 }, vec![0, 5, 2, 0, 0, 1, 2]),
            (
                Frame::Packet {
                    flow: 1,
                    bytes: vec![9, 8],
                },
                vec![0, 7, 3, 0, 0, 0, 1, 9, 8],
            ),
            (
                Frame::Admitted { flow: 5, on: true },
                vec![0, 6, 4, 0, 0, 0, 5, 1],
            ),
            (
                Frame::Admitted { flow: 5, on: false },
                vec![0, 6, 4, 0, 0, 0, 5, 0],
            ),
        ];
        let mut stream = Vec::new();
        for (frame, bytes) in &frames {
            assert_eq!(frame.encode().as_ref(), Some(bytes), "{frame:?}");
            stream.extend_from_slice(bytes);
        }
        // Read back from one buffer, as a stream delivers them; a cut frame waits for the rest.
        let mut at = 0;
        for (frame, _) in &frames {
            let (read, took) = Frame::take(&stream[at..]).unwrap().unwrap();
            assert_eq!(&read, frame);
            at += took;
        }
        assert_eq!(Frame::take(&stream[at..]), Ok(None));
        assert_eq!(Frame::take(&stream[..7]), Ok(None));
    }

    #[test]
    fn bytes_that_are_not_a_frame_are_refused_never_skipped() {
        for (bytes, why) in [
            (vec![0, 0], RelayError::Length),
            (vec![0xff, 0xff, 3], RelayError::Length),
            (vec![0, 1, 9], RelayError::Shape),
            (vec![0, 5, 9, 0, 0, 0, 1], RelayError::Shape),
            (vec![0, 6, 1, 0, 0, 0, 1, 3], RelayError::Shape),
            (vec![0, 5, 1, 0, 0, 0, 1], RelayError::Shape),
            (vec![0, 6, 2, 0, 0, 0, 1, 0], RelayError::Shape),
            (vec![0, 5, 3, 0, 0, 0, 1], RelayError::Shape),
            (vec![0, 3, 3, 0, 0], RelayError::Shape),
            (vec![0, 6, 4, 0, 0, 0, 1, 2], RelayError::Shape),
            (vec![0, 5, 4, 0, 0, 0, 1], RelayError::Shape),
        ] {
            assert_eq!(Frame::take(&bytes), Err(why), "{bytes:?}");
        }
        let full = Frame::Packet {
            flow: 1,
            bytes: vec![0; PACKET_MAX],
        };
        assert_eq!(full.encode().unwrap().len(), 2 + BODY_MAX);
        let over = Frame::Packet {
            flow: 1,
            bytes: vec![0; PACKET_MAX + 1],
        };
        assert_eq!(over.encode(), None);
        let empty = Frame::Packet {
            flow: 1,
            bytes: Vec::new(),
        };
        assert_eq!(empty.encode(), None);
    }

    /// A helper from before `admitted` must be able to lose the relay's word unread: it is a plain packet frame, of a
    /// flow no relay opens.
    #[test]
    fn the_relays_word_is_an_ordinary_packet_of_a_flow_that_is_never_opened() {
        let word = Frame::reads_admitted();
        assert!(word.is_reads_admitted());
        let mut bytes = vec![0, 13, 3, 0, 0, 0, 0];
        bytes.extend_from_slice(b"admitted");
        assert_eq!(word.encode(), Some(bytes));
        for other in [
            Frame::Gone { flow: RELAY_FLOW },
            Frame::Packet {
                flow: 1,
                bytes: b"admitted".to_vec(),
            },
            Frame::Packet {
                flow: RELAY_FLOW,
                bytes: b"other".to_vec(),
            },
        ] {
            assert!(!other.is_reads_admitted(), "{other:?}");
        }
    }

    #[test]
    fn a_frame_prints_no_packet_bytes_and_a_kind_is_a_doors_word() {
        let packet = Frame::Packet {
            flow: 3,
            bytes: vec![0xab; 40],
        };
        assert_eq!(format!("{packet:?}"), "Packet(3, 40 bytes)");
        assert_eq!(
            Kind::ALL.map(Kind::word),
            crate::door::kind::ALL,
            "one kind per door a config may list"
        );
        for kind in Kind::ALL {
            assert_eq!(Kind::from_byte(kind.byte()), Some(kind));
        }
        assert_eq!(Kind::from_byte(0), None);
    }

    /// Whatever a browser sends is carried: as a datagram when the relay's session takes it with its flow number,
    /// on the stream when it does not. Only an empty packet, or one larger than any Ethernet path carries, is not.
    #[test]
    fn whatever_a_browser_sends_is_carried_whichever_size_the_session_takes() {
        assert_eq!(lane(1200, Some(1204)), Lane::Datagram);
        assert_eq!(lane(1200, Some(1203)), Lane::Stream);
        assert_eq!(lane(1200, None), Lane::Stream);
        // A browser's full-size packet on a session that has not grown its own: the stream, never a drop.
        assert_eq!(lane(1250, Some(1200)), Lane::Stream);
        assert_eq!(lane(PACKET_MAX, Some(1200)), Lane::Stream);
        assert_eq!(lane(PACKET_MAX + 1, Some(9000)), Lane::Drop);
        assert_eq!(lane(0, Some(1200)), Lane::Drop);
        assert_eq!(lane(120, Some(1100)), Lane::Datagram);
        assert_eq!(split(&datagram(9, &[1, 2, 3])), Some((9, &[1u8, 2, 3][..])));
        // The frame's two-byte length holds the largest body.
        assert!(BODY_MAX <= usize::from(u16::MAX));
    }

    #[test]
    fn the_relayed_set_knows_a_flows_address_in_either_spelling_and_prints_none() {
        let relayed = Relayed::default();
        let flow: SocketAddr = "127.0.0.1:50123".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:50123".parse().unwrap();
        assert!(!relayed.contains(&flow) && relayed.is_empty());
        relayed.add(&mapped);
        assert!(relayed.contains(&flow) && relayed.contains(&mapped));
        assert_eq!(plain(&mapped), flow);
        assert!(!relayed.contains(&"127.0.0.1:50124".parse().unwrap()));
        assert_eq!(format!("{relayed:?}"), "Relayed(1 flow(s))");
        // A clone is the same set: the door holds one and the helper the other.
        let held = relayed.clone();
        held.remove(&flow);
        assert!(relayed.is_empty());
    }
}
