//! Reach through a paired device: what `vulpine/hop/1` carries.
//!
//! A client with no route to its gateway reaches it through a **forwarder**, a second paired device that has one.
//! The client's session with the gateway is the ordinary one (the carrier's own handshake proves the client's key to
//! the gateway and seals every byte), and its packets ride inside two ordinary reach sessions on this protocol: the
//! client's to the forwarder and the forwarder's to the gateway. The forwarder moves packets and can read none.
//!
//! - **One control stream per session**, opened by the side that dialed, carrying [`Frame`]s.
//! - **A packet** travels as a datagram of the session when it fits ([`datagram`], [`split`]), on the control stream
//!   when it does not and is no larger than [`STREAM_PACKET_MAX`], and is dropped otherwise ([`lane`]).
//! - **A flow** is one client behind one forwarder: a number the forwarder picks, never reused in a session.
//! - **The forwarder asks before it carries** ([`Frame::Ask`]): the gateway answers by its paired list
//!   ([`may_carry`]) and by nothing else, and the forwarder learns only yes, no or busy.
//!
//! - **A client learns who may carry it** from the gateway while it can reach it, on `vulpine/forwarders/1`
//!   ([`forwarders_for`], [`encode_forwarders`]): the keys of the forwarders whose rows name it, and nothing else.
//!
//! Nothing here opens a socket. The adapter (`reach_iroh`) owns the sessions and the carrier.

use std::fmt;

use crate::attest::AttestMode;
use crate::pairing::Paired;
use crate::roles::Role;
use crate::PeerId;

/// The most flows one forwarder's session to the gateway may hold.
pub const FLOWS_MAX: usize = 16;
/// The largest packet the control stream carries. A carrier's handshake packets are this size, and nothing larger
/// is ever needed: a larger packet is a size probe, and dropping it keeps the inner session at sizes that fit.
pub const STREAM_PACKET_MAX: usize = 1200;
/// The bytes a datagram spends on its flow number.
pub const FLOW_BYTES: usize = 4;
/// The flow number on a client's own session to its forwarder, which carries that one client.
pub const CLIENT_FLOW: u32 = 0;
/// How long a forwarder waits for the gateway's answer before it refuses the client.
pub const ASK_TIMEOUT_MS: u64 = 5_000;
/// The most forwarders a gateway names to one client.
pub const FORWARDERS_MAX: usize = 8;
/// The byte a client writes to ask for its forwarders.
pub const FORWARDERS_ASK: u8 = 1;
/// The largest frame body: a kind byte, a flow number and a packet.
pub const BODY_MAX: usize = 1 + FLOW_BYTES + STREAM_PACKET_MAX;

const OPEN: u8 = 1;
const READY: u8 = 2;
const ASK: u8 = 3;
const ANSWER: u8 = 4;
const GONE: u8 = 5;
const PACKET: u8 = 6;

/// The gateway's answer to "may I carry this key?".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Yes,
    /// Not carried. One word for every reason, so a forwarder cannot tell an unpaired key from one outside its list.
    No,
    /// The forwarder's session already holds [`FLOWS_MAX`] flows.
    Busy,
}

impl Verdict {
    fn byte(self) -> u8 {
        match self {
            Verdict::Yes => 0,
            Verdict::No => 1,
            Verdict::Busy => 2,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        [Verdict::Yes, Verdict::No, Verdict::Busy]
            .into_iter()
            .find(|v| v.byte() == byte)
    }

    /// The close code a forwarder ends a refused client's session with; None for [`Verdict::Yes`].
    pub fn close_code(self) -> Option<u32> {
        match self {
            Verdict::Yes => None,
            Verdict::No => Some(crate::close::REFUSED),
            Verdict::Busy => Some(crate::close::LIMIT),
        }
    }
}

/// One frame of the control stream. On the wire: a two-byte big-endian length, a kind byte, the fields.
#[derive(Clone, PartialEq, Eq)]
pub enum Frame {
    /// Client to forwarder, first: the gateway the client wants. A forwarder for another gateway closes the session.
    Open { gateway: PeerId },
    /// Forwarder to client: the gateway said yes; packets are carried from now on.
    Ready,
    /// Forwarder to gateway: may flow `flow` carry the device whose key is `key`?
    Ask { flow: u32, key: PeerId },
    /// Gateway to forwarder: the answer for `flow`.
    Answer { flow: u32, verdict: Verdict },
    /// Either way between forwarder and gateway: `flow` is over and its number is dead.
    Gone { flow: u32 },
    /// Either way: one packet that did not fit a datagram.
    Packet { flow: u32, bytes: Vec<u8> },
}

/// A frame names its kind and its flow, never a key or a packet's bytes.
impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Frame::Open { .. } => f.write_str("Open"),
            Frame::Ready => f.write_str("Ready"),
            Frame::Ask { flow, .. } => write!(f, "Ask({flow})"),
            Frame::Answer { flow, verdict } => write!(f, "Answer({flow}, {verdict:?})"),
            Frame::Gone { flow } => write!(f, "Gone({flow})"),
            Frame::Packet { flow, bytes } => write!(f, "Packet({flow}, {} bytes)", bytes.len()),
        }
    }
}

/// Why bytes on the control stream are not a frame. The session is closed: nothing is skipped or guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopError {
    /// A length of zero or over [`BODY_MAX`].
    Length,
    /// A kind byte that is not one, or fields of the wrong size for it.
    Shape,
}

impl fmt::Display for HopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            HopError::Length => "a hop frame of an impossible length",
            HopError::Shape => "a hop frame that is not one",
        })
    }
}

impl std::error::Error for HopError {}

fn flow_of(bytes: &[u8]) -> Option<(u32, &[u8])> {
    let (flow, rest) = bytes.split_first_chunk::<FLOW_BYTES>()?;
    Some((u32::from_be_bytes(*flow), rest))
}

impl Frame {
    /// The frame as it is written: length, kind, fields. None for a packet larger than [`STREAM_PACKET_MAX`].
    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut body = Vec::with_capacity(40);
        match self {
            Frame::Open { gateway } => {
                body.push(OPEN);
                body.extend_from_slice(gateway.as_bytes());
            }
            Frame::Ready => body.push(READY),
            Frame::Ask { flow, key } => {
                body.push(ASK);
                body.extend_from_slice(&flow.to_be_bytes());
                body.extend_from_slice(key.as_bytes());
            }
            Frame::Answer { flow, verdict } => {
                body.push(ANSWER);
                body.extend_from_slice(&flow.to_be_bytes());
                body.push(verdict.byte());
            }
            Frame::Gone { flow } => {
                body.push(GONE);
                body.extend_from_slice(&flow.to_be_bytes());
            }
            Frame::Packet { flow, bytes } => {
                if bytes.is_empty() || bytes.len() > STREAM_PACKET_MAX {
                    return None;
                }
                body.push(PACKET);
                body.extend_from_slice(&flow.to_be_bytes());
                body.extend_from_slice(bytes);
            }
        }
        let len = u16::try_from(body.len()).ok()?;
        let mut out = Vec::with_capacity(2 + body.len());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&body);
        Some(out)
    }

    fn decode(body: &[u8]) -> Result<Frame, HopError> {
        let (kind, rest) = body.split_first().ok_or(HopError::Shape)?;
        let key = |bytes: &[u8]| <[u8; 32]>::try_from(bytes).map(PeerId::from_bytes);
        let frame = match *kind {
            OPEN => Frame::Open {
                gateway: key(rest).map_err(|_| HopError::Shape)?,
            },
            READY if rest.is_empty() => Frame::Ready,
            ASK => {
                let (flow, rest) = flow_of(rest).ok_or(HopError::Shape)?;
                Frame::Ask {
                    flow,
                    key: key(rest).map_err(|_| HopError::Shape)?,
                }
            }
            ANSWER => match flow_of(rest).ok_or(HopError::Shape)? {
                (flow, [verdict]) => Frame::Answer {
                    flow,
                    verdict: Verdict::from_byte(*verdict).ok_or(HopError::Shape)?,
                },
                _ => return Err(HopError::Shape),
            },
            GONE => match flow_of(rest).ok_or(HopError::Shape)? {
                (flow, []) => Frame::Gone { flow },
                _ => return Err(HopError::Shape),
            },
            PACKET => match flow_of(rest).ok_or(HopError::Shape)? {
                (_, []) => return Err(HopError::Shape),
                (flow, bytes) => Frame::Packet {
                    flow,
                    bytes: bytes.to_vec(),
                },
            },
            _ => return Err(HopError::Shape),
        };
        Ok(frame)
    }

    /// The first whole frame of `buf` and how many bytes it took; `Ok(None)` when `buf` holds less than one.
    pub fn take(buf: &[u8]) -> Result<Option<(Frame, usize)>, HopError> {
        let Some((len, rest)) = buf.split_first_chunk::<2>() else {
            return Ok(None);
        };
        let len = usize::from(u16::from_be_bytes(*len));
        if len == 0 || len > BODY_MAX {
            return Err(HopError::Length);
        }
        match rest.get(..len) {
            Some(body) => Ok(Some((Frame::decode(body)?, 2 + len))),
            None => Ok(None),
        }
    }
}

/// One packet as a datagram of the session: the flow number, then the packet.
pub fn datagram(flow: u32, packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FLOW_BYTES + packet.len());
    out.extend_from_slice(&flow.to_be_bytes());
    out.extend_from_slice(packet);
    out
}

/// A received datagram as its flow number and its packet; None for one too short to hold a packet.
pub fn split(datagram: &[u8]) -> Option<(u32, &[u8])> {
    flow_of(datagram).filter(|(_, packet)| !packet.is_empty())
}

/// How one packet travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    /// As a datagram: unordered and never resent, as the packet expects.
    Datagram,
    /// On the control stream: it does not fit a datagram and is no larger than [`STREAM_PACKET_MAX`].
    Stream,
    /// Not carried: too large for either. To the sender it is a lost packet.
    Drop,
}

/// The lane for a packet of `len` bytes on a session whose largest datagram is `datagram_max` (None: the session
/// has no datagrams).
pub fn lane(len: usize, datagram_max: Option<usize>) -> Lane {
    match datagram_max {
        _ if len == 0 => Lane::Drop,
        Some(max)
            if len
                .checked_add(FLOW_BYTES)
                .is_some_and(|total| total <= max) =>
        {
            Lane::Datagram
        }
        _ if len <= STREAM_PACKET_MAX => Lane::Stream,
        _ => Lane::Drop,
    }
}

/// The gateway's answer to a forwarder's [`Frame::Ask`], from its paired list alone: `forwarder` is the row of the
/// key that asked, `client` the row of the key it asked about (None: not paired). The caller turns a yes into
/// [`Verdict::Busy`] itself when the session is full.
///
/// Yes only when the forwarder's row still grants `vulpine/hop/1`, names the client's label (or every client), and
/// both rows are admissible; and only for a `client` row. The client's own session is then admitted or refused by
/// the accept rule as on any carrier: a yes here opens no protocol.
pub fn may_carry(forwarder: Option<&Paired>, client: Option<&Paired>, mode: AttestMode) -> Verdict {
    match (forwarder, client) {
        (Some(forwarder), Some(client))
            if forwarder.admissible(mode)
                && client.admissible(mode)
                && client.role == Role::Client
                && forwarder.label != client.label
                && forwarder.grants.carries(&client.label) =>
        {
            Verdict::Yes
        }
        _ => Verdict::No,
    }
}

/// The forwarders that may carry `client`, from the paired list alone: every row [`may_carry`] says yes for, in the
/// list's order, at most [`FORWARDERS_MAX`]. A client learns only the keys of devices already allowed to carry it.
pub fn forwarders_for(rows: &[Paired], client: &Paired, mode: AttestMode) -> Vec<PeerId> {
    rows.iter()
        .filter(|row| may_carry(Some(row), Some(client), mode) == Verdict::Yes)
        .filter_map(|row| row.endpoint_id.parse().ok())
        .take(FORWARDERS_MAX)
        .collect()
}

/// The gateway's answer on `vulpine/forwarders/1`: a count, then that many 32-byte keys. At most
/// [`FORWARDERS_MAX`] are written.
pub fn encode_forwarders(keys: &[PeerId]) -> Vec<u8> {
    let keys = keys.get(..FORWARDERS_MAX).unwrap_or(keys);
    let mut out = Vec::with_capacity(1 + 32 * keys.len());
    out.push(keys.len() as u8);
    for key in keys {
        out.extend_from_slice(key.as_bytes());
    }
    out
}

/// The answer as its keys; None for bytes that are not one whole answer.
pub fn decode_forwarders(bytes: &[u8]) -> Option<Vec<PeerId>> {
    let (count, rest) = bytes.split_first()?;
    let count = usize::from(*count);
    if count > FORWARDERS_MAX || rest.len() != 32 * count {
        return None;
    }
    let keys = rest
        .chunks_exact(32)
        .filter_map(|key| <[u8; 32]>::try_from(key).ok());
    Some(keys.map(PeerId::from_bytes).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roles::Grants;

    fn key(byte: u8) -> PeerId {
        PeerId::from_bytes([byte; 32])
    }

    fn every_frame() -> Vec<Frame> {
        vec![
            Frame::Open { gateway: key(7) },
            Frame::Ready,
            Frame::Ask {
                flow: 0x0102_0304,
                key: key(9),
            },
            Frame::Answer {
                flow: 3,
                verdict: Verdict::Yes,
            },
            Frame::Answer {
                flow: 3,
                verdict: Verdict::No,
            },
            Frame::Answer {
                flow: u32::MAX,
                verdict: Verdict::Busy,
            },
            Frame::Gone { flow: 12 },
            Frame::Packet {
                flow: 1,
                bytes: vec![0xAB; STREAM_PACKET_MAX],
            },
            Frame::Packet {
                flow: 1,
                bytes: vec![1],
            },
        ]
    }

    #[test]
    fn every_frame_round_trips_and_a_stream_of_them_splits_at_any_byte() {
        let mut wire = Vec::new();
        for frame in every_frame() {
            let bytes = frame.encode().unwrap();
            assert_eq!(Frame::take(&bytes), Ok(Some((frame, bytes.len()))));
            wire.extend_from_slice(&bytes);
        }
        // Fed a byte at a time, the same frames come out and nothing is left over.
        let (mut held, mut got) = (Vec::new(), Vec::new());
        for byte in wire {
            held.push(byte);
            while let Some((frame, used)) = Frame::take(&held).unwrap() {
                got.push(frame);
                held.drain(..used);
            }
        }
        assert_eq!(got, every_frame());
        assert!(held.is_empty());
    }

    #[test]
    fn the_wire_bytes_are_pinned() {
        let ask = Frame::Ask {
            flow: 0x0102_0304,
            key: key(9),
        };
        let mut want = vec![0, 37, 3, 1, 2, 3, 4];
        want.extend_from_slice(&[9; 32]);
        assert_eq!(ask.encode().unwrap(), want);
        assert_eq!(Frame::Ready.encode().unwrap(), [0, 1, 2]);
        let answer = Frame::Answer {
            flow: 5,
            verdict: Verdict::Busy,
        };
        assert_eq!(answer.encode().unwrap(), [0, 6, 4, 0, 0, 0, 5, 2]);
        assert_eq!(datagram(5, &[0xEE, 0xFF]), [0, 0, 0, 5, 0xEE, 0xFF]);
    }

    #[test]
    fn bytes_that_are_not_a_frame_are_refused_never_skipped() {
        assert_eq!(Frame::take(&[0, 0]), Err(HopError::Length));
        let over = u16::try_from(BODY_MAX + 1).unwrap().to_be_bytes();
        assert_eq!(Frame::take(&over), Err(HopError::Length));
        for body in [
            &[0u8][..],               // no such kind
            &[99],                    // no such kind
            &[READY, 0],              // ready carries nothing
            &[OPEN, 1, 2, 3],         // a short key
            &[ASK, 0, 0, 0, 1],       // an ask with no key
            &[ANSWER, 0, 0, 0, 1],    // an answer with no verdict
            &[ANSWER, 0, 0, 0, 1, 9], // no such verdict
            &[GONE, 0, 0, 0],         // a short flow
            &[GONE, 0, 0, 0, 1, 0],   // a trailing byte
            &[PACKET, 0, 0, 0, 1],    // an empty packet
        ] {
            let mut wire = u16::try_from(body.len()).unwrap().to_be_bytes().to_vec();
            wire.extend_from_slice(body);
            assert_eq!(Frame::take(&wire), Err(HopError::Shape), "{body:?}");
        }
        let too_big = Frame::Packet {
            flow: 1,
            bytes: vec![0; STREAM_PACKET_MAX + 1],
        };
        assert_eq!(too_big.encode(), None);
        let empty = Frame::Packet {
            flow: 1,
            bytes: Vec::new(),
        };
        assert_eq!(empty.encode(), None);
    }

    #[test]
    fn a_frame_prints_no_key_and_no_packet_bytes() {
        let text = format!("{:?}", every_frame());
        assert!(!text.contains("0909") && !text.contains("0707"), "{text}");
        assert!(!text.contains("171") && !text.contains("ab"), "{text}");
        assert!(text.contains("Packet(1, 1200 bytes)"), "{text}");
    }

    #[test]
    fn a_datagram_is_its_flow_and_its_packet() {
        assert_eq!(split(&datagram(77, b"sealed")), Some((77, &b"sealed"[..])));
        assert_eq!(split(&[0, 0, 0, 1]), None, "a flow with no packet");
        assert_eq!(split(&[0, 0, 1]), None);
    }

    #[test]
    fn a_packet_rides_a_datagram_when_it_fits_the_stream_when_it_must_and_is_dropped_when_it_probes(
    ) {
        // Room for the flow number is counted.
        assert_eq!(lane(1196, Some(1200)), Lane::Datagram);
        assert_eq!(lane(1197, Some(1200)), Lane::Stream);
        // A handshake packet on a session whose datagrams are still small.
        assert_eq!(lane(1200, Some(1150)), Lane::Stream);
        // A size probe: carried only where it truly fits, so the inner session never learns a size that needs the
        // stream.
        assert_eq!(lane(1201, Some(1150)), Lane::Drop);
        assert_eq!(lane(1400, Some(1404)), Lane::Datagram);
        assert_eq!(lane(1400, Some(1403)), Lane::Drop);
        // A session with no datagrams at all still carries what a handshake needs.
        assert_eq!(lane(200, None), Lane::Stream);
        assert_eq!(lane(1201, None), Lane::Drop);
        assert_eq!(lane(0, Some(1200)), Lane::Drop);
    }

    fn row(label: &str, role: Role, grants: Grants, attested: bool) -> Paired {
        Paired {
            label: label.to_string(),
            endpoint_id: "00".repeat(32),
            role,
            grants,
            attestation: attested.then(|| crate::attest::Attestation {
                kind: crate::attest::AttestKind::P256,
                public_key: String::new(),
                signature: String::new(),
                attested_at: 1,
            }),
            passkey: None,
            pre_custody: false,
            paired_at: 1,
            last_seen: 1,
        }
    }

    fn forwarder(peers: &[&str], attested: bool) -> Paired {
        let words: Vec<String> = peers.iter().map(|p| format!("hop:{p}")).collect();
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let grants = Grants::from_words(Role::Client, &words).unwrap();
        row("mac", Role::Client, grants, attested)
    }

    fn client(label: &str) -> Paired {
        row(label, Role::Client, Grants::for_role(Role::Client), false)
    }

    #[test]
    fn the_gateway_says_yes_only_by_its_paired_list() {
        let mode = AttestMode::Sensitive;
        let phone = client("phone");
        assert_eq!(
            may_carry(Some(&forwarder(&["phone"], true)), Some(&phone), mode),
            Verdict::Yes
        );
        assert_eq!(
            may_carry(Some(&forwarder(&["*"], true)), Some(&phone), mode),
            Verdict::Yes
        );
        // Not in the forwarder's list; not paired; a forwarder that is not paired.
        assert_eq!(
            may_carry(Some(&forwarder(&["tablet"], true)), Some(&phone), mode),
            Verdict::No
        );
        assert_eq!(
            may_carry(Some(&forwarder(&["*"], true)), None, mode),
            Verdict::No
        );
        assert_eq!(may_carry(None, Some(&phone), mode), Verdict::No);
        // A paired row with no hop grant carries nobody.
        assert_eq!(
            may_carry(Some(&client("mac")), Some(&phone), mode),
            Verdict::No
        );
        // A forwarder is a sensitive row: unattested, it carries nobody while attestation is on.
        assert_eq!(
            may_carry(Some(&forwarder(&["*"], false)), Some(&phone), mode),
            Verdict::No
        );
        assert_eq!(
            may_carry(
                Some(&forwarder(&["*"], false)),
                Some(&phone),
                AttestMode::Off
            ),
            Verdict::Yes
        );
        // Only a client row is carried, and never the forwarder itself.
        let brain = row("brain", Role::Brain, Grants::for_role(Role::Brain), true);
        assert_eq!(
            may_carry(Some(&forwarder(&["*"], true)), Some(&brain), mode),
            Verdict::No
        );
        assert_eq!(
            may_carry(Some(&forwarder(&["*"], true)), Some(&client("mac")), mode),
            Verdict::No
        );
    }

    #[test]
    fn a_client_is_told_only_the_forwarders_that_may_carry_it() {
        let mode = AttestMode::Sensitive;
        let keyed = |mut row: Paired, byte: u8| {
            row.endpoint_id = key(byte).to_string();
            row
        };
        let mut for_phone = keyed(forwarder(&["phone"], true), 1);
        for_phone.label = "mac".to_string();
        let mut for_all = keyed(forwarder(&["*"], true), 2);
        for_all.label = "hub".to_string();
        let mut for_tablet = keyed(forwarder(&["tablet"], true), 3);
        for_tablet.label = "desk".to_string();
        let mut unattested = keyed(forwarder(&["*"], false), 4);
        unattested.label = "old".to_string();
        let phone = keyed(client("phone"), 5);
        let rows = vec![for_phone, for_all, for_tablet, unattested, phone.clone()];
        assert_eq!(forwarders_for(&rows, &phone, mode), [key(1), key(2)]);
        assert_eq!(
            forwarders_for(&rows, &keyed(client("tablet"), 6), mode),
            [key(2), key(3)]
        );
        // A forwarder is never told to carry itself, and a brain row is told nothing.
        assert!(forwarders_for(&rows, &rows[1], mode).is_empty());
        let brain = row("brain", Role::Brain, Grants::for_role(Role::Brain), true);
        assert!(forwarders_for(&rows, &brain, mode).is_empty());
        // Never more than the cap, whatever the list holds.
        let many: Vec<Paired> = (10..30)
            .map(|n| {
                let mut row = keyed(forwarder(&["*"], true), n);
                row.label = format!("f{n}");
                row
            })
            .collect();
        assert_eq!(forwarders_for(&many, &phone, mode).len(), FORWARDERS_MAX);
    }

    #[test]
    fn the_forwarders_answer_round_trips_and_odd_bytes_are_refused() {
        for count in [0usize, 1, FORWARDERS_MAX] {
            let keys: Vec<PeerId> = (0..count).map(|n| key(n as u8 + 1)).collect();
            let bytes = encode_forwarders(&keys);
            assert_eq!(bytes.len(), 1 + 32 * count);
            assert_eq!(decode_forwarders(&bytes), Some(keys));
        }
        let over: Vec<PeerId> = (0..FORWARDERS_MAX + 3).map(|n| key(n as u8 + 1)).collect();
        assert_eq!(
            decode_forwarders(&encode_forwarders(&over)).map(|k| k.len()),
            Some(FORWARDERS_MAX)
        );
        assert_eq!(decode_forwarders(&[]), None);
        assert_eq!(decode_forwarders(&[1]), None, "a count with no key");
        assert_eq!(decode_forwarders(&[0, 9]), None, "a trailing byte");
        let mut too_many = vec![FORWARDERS_MAX as u8 + 1];
        too_many.extend_from_slice(&[7; 32 * (FORWARDERS_MAX + 1)]);
        assert_eq!(decode_forwarders(&too_many), None);
    }

    #[test]
    fn a_refused_client_is_closed_with_a_code_and_a_carried_one_is_not() {
        assert_eq!(Verdict::Yes.close_code(), None);
        assert_eq!(Verdict::No.close_code(), Some(crate::close::REFUSED));
        assert_eq!(Verdict::Busy.close_code(), Some(crate::close::LIMIT));
    }
}
