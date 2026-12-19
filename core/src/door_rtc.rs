//! The WebRTC door's wire: what both ends of a data-channel door agree on before a byte is sent,
//! and how streams ride one reliable channel. The hello is the door's own (`crate::door`).
//!
//! A WebRTC door has no signaling server, so nothing is negotiated: the ICE name and password, the SCTP port and
//! the two data channels are fixed here, and a client builds the door's half of the session description itself
//! from the door's address and its certificate's hash.
//!
//! - **The ICE name and password are public.** They only let ICE match a check to this door. The door is proved
//!   to the client by its DTLS certificate's hash, and the client to the door by the door hello.
//! - **Channel 0** (`reach`, reliable, ordered) carries every stream as [`Frame`]s, one frame per message.
//! - **Channel 1** (`reach-datagrams`, unordered, no retransmits) carries datagrams, one per message.
//!
//! A stream id says who opened it and whether it is one-way ([`stream_id`]), as a QUIC stream id does. A stream
//! exists for the far side from the first frame that names it.

/// The door's ICE user name fragment. Public.
pub const ICE_UFRAG: &str = "reachdoor";
/// The door's ICE password. Public: it proves nothing.
pub const ICE_PWD: &str = "reachdoorreachdoorreachdoor";
/// The SCTP port both ends name.
pub const SCTP_PORT: u16 = 5000;
/// The reliable channel's id and label.
pub const STREAMS_CHANNEL: u16 = 0;
pub const STREAMS_LABEL: &str = "reach";
/// The unreliable channel's id and label.
pub const DATAGRAMS_CHANNEL: u16 = 1;
pub const DATAGRAMS_LABEL: &str = "reach-datagrams";
/// The largest datagram: one that travels in a single packet, so losing a packet loses one datagram whole.
pub const DATAGRAM_MAX: usize = 1024;
/// The most stream bytes one [`Frame::Data`] carries.
pub const CHUNK_MAX: usize = 16 * 1024;
/// The longest reason a [`Frame::Close`] carries, in bytes.
pub const REASON_MAX: usize = 120;

const DATA: u8 = 0;
const FIN: u8 = 1;
const RESET: u8 = 2;
const STOP: u8 = 3;
const CLOSE: u8 = 4;

/// The id of the `n`th stream of its kind opened by one end.
pub fn stream_id(n: u32, one_way: bool, by_door: bool) -> u32 {
    (n << 2) | (u32::from(one_way) << 1) | u32::from(by_door)
}

/// Whether the door opened this stream.
pub fn by_door(stream: u32) -> bool {
    stream & 1 == 1
}

/// Whether only its opener writes on this stream.
pub fn one_way(stream: u32) -> bool {
    stream & 2 == 2
}

/// Which stream of its kind and opener this is.
pub fn ordinal(stream: u32) -> u32 {
    stream >> 2
}

/// One message on the reliable channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame<'a> {
    /// Bytes of a stream, in order. At most [`CHUNK_MAX`].
    Data { stream: u32, bytes: &'a [u8] },
    /// The sender writes no more on this stream.
    Fin { stream: u32 },
    /// The sender abandons its side of this stream.
    Reset { stream: u32, code: u32 },
    /// The sender reads no more of this stream.
    Stop { stream: u32, code: u32 },
    /// The session is over, with an application close code ([`crate::close`]).
    Close { code: u32, reason: &'a str },
}

impl Frame<'_> {
    /// The frame as one message. None for data over [`CHUNK_MAX`] or a reason over [`REASON_MAX`].
    pub fn encode(&self) -> Option<Vec<u8>> {
        let head = |kind: u8, word: u32, rest: usize| {
            let mut out = Vec::with_capacity(5 + rest);
            out.push(kind);
            out.extend_from_slice(&word.to_be_bytes());
            out
        };
        Some(match *self {
            Frame::Data { stream, bytes } => {
                if bytes.len() > CHUNK_MAX {
                    return None;
                }
                let mut out = head(DATA, stream, bytes.len());
                out.extend_from_slice(bytes);
                out
            }
            Frame::Fin { stream } => head(FIN, stream, 0),
            Frame::Reset { stream, code } => {
                let mut out = head(RESET, stream, 4);
                out.extend_from_slice(&code.to_be_bytes());
                out
            }
            Frame::Stop { stream, code } => {
                let mut out = head(STOP, stream, 4);
                out.extend_from_slice(&code.to_be_bytes());
                out
            }
            Frame::Close { code, reason } => {
                if reason.len() > REASON_MAX {
                    return None;
                }
                let mut out = head(CLOSE, code, reason.len());
                out.extend_from_slice(reason.as_bytes());
                out
            }
        })
    }

    /// Read one message. None for a kind this version does not know or a frame that is not its kind's shape.
    pub fn decode(message: &[u8]) -> Option<Frame<'_>> {
        let (&kind, rest) = message.split_first()?;
        let (word, rest) = rest.split_first_chunk::<4>()?;
        let word = u32::from_be_bytes(*word);
        let code = |rest: &[u8]| <[u8; 4]>::try_from(rest).ok().map(u32::from_be_bytes);
        match kind {
            DATA if rest.len() <= CHUNK_MAX => Some(Frame::Data {
                stream: word,
                bytes: rest,
            }),
            FIN if rest.is_empty() => Some(Frame::Fin { stream: word }),
            RESET => Some(Frame::Reset {
                stream: word,
                code: code(rest)?,
            }),
            STOP => Some(Frame::Stop {
                stream: word,
                code: code(rest)?,
            }),
            CLOSE if rest.len() <= REASON_MAX => Some(Frame::Close {
                code: word,
                reason: std::str::from_utf8(rest).ok()?,
            }),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_frame_round_trips_and_its_bytes_are_the_contracts() {
        let frames = [
            (
                Frame::Data {
                    stream: 5,
                    bytes: b"hi",
                },
                "00 00000005 6869",
            ),
            (Frame::Fin { stream: 6 }, "01 00000006"),
            (Frame::Reset { stream: 1, code: 7 }, "02 00000001 00000007"),
            (Frame::Stop { stream: 2, code: 4 }, "03 00000002 00000004"),
            (
                Frame::Close {
                    code: 3,
                    reason: "revoked",
                },
                "04 00000003 7265766f6b6564",
            ),
        ];
        for (frame, hex) in frames {
            let bytes = frame.encode().unwrap();
            assert_eq!(crate::hex::hex(&bytes), hex.replace(' ', ""), "{frame:?}");
            assert_eq!(Frame::decode(&bytes), Some(frame));
        }
    }

    #[test]
    fn a_frame_that_is_not_its_kinds_shape_is_refused() {
        for bad in [
            &[][..],
            &[0, 0, 0, 0],
            &[9, 0, 0, 0, 1],
            &[1, 0, 0, 0, 1, 0],
            &[2, 0, 0, 0, 1, 0, 0, 0],
            &[3, 0, 0, 0, 1, 0, 0, 0, 0, 0],
            &[4, 0, 0, 0, 1, 0xff],
        ] {
            assert_eq!(Frame::decode(bad), None, "{bad:?}");
        }
        let big = vec![0u8; CHUNK_MAX + 1];
        assert_eq!(
            Frame::Data {
                stream: 0,
                bytes: &big
            }
            .encode(),
            None
        );
        let long = "x".repeat(REASON_MAX + 1);
        assert_eq!(
            Frame::Close {
                code: 1,
                reason: &long
            }
            .encode(),
            None
        );
    }

    #[test]
    fn a_stream_id_says_who_opened_it_and_whether_it_is_one_way() {
        assert_eq!(stream_id(0, false, false), 0);
        assert_eq!(stream_id(0, false, true), 1);
        assert_eq!(stream_id(0, true, false), 2);
        assert_eq!(stream_id(3, true, true), 15);
        for id in [0u32, 1, 2, 3, 12, 15] {
            assert_eq!(stream_id(ordinal(id), one_way(id), by_door(id)), id);
        }
    }

    #[test]
    fn the_ice_words_are_what_a_browser_accepts() {
        // RFC 8839: an ice-ufrag is 4 to 256 ice-chars and an ice-pwd 22 to 256.
        let ice_chars = |text: &str| {
            text.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        };
        assert!((4..=256).contains(&ICE_UFRAG.len()) && ice_chars(ICE_UFRAG));
        assert!((22..=256).contains(&ICE_PWD.len()) && ice_chars(ICE_PWD));
    }
}
