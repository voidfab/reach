#![no_main]
//! The framed streams a forwarder, a relay and a WebRTC door read (`hop::Frame::take`,
//! `door_relay::Frame::take`, `door_rtc::Frame::decode`, `hop::decode_forwarders`; the first byte picks one). Nothing
//! panics, a frame never claims more bytes than it was given, and a frame that decodes is its value's one encoding.
//!
//! **Built arms.** Raw bytes almost never line up as a whole frame of exactly the longest length, so a
//! limit that is off by one goes unseen. The last arms lay a well-formed input out around lengths taken from the
//! fuzzer and say, on their own, what the contract takes; the decoder must agree.

use libfuzzer_sys::fuzz_target;
use reach_core::{door_relay, door_rtc, hop};

/// `n` bytes for a built input: the fuzzer's own, in order, then `a`s.
fn fill(from: &[u8], n: usize) -> Vec<u8> {
    from.iter()
        .copied()
        .chain(std::iter::repeat(b'a'))
        .take(n)
        .collect()
}

/// One packet frame laid out whole: its length, the kind byte, flow 7 and a packet of `n` bytes.
fn packet_frame(kind: u8, n: usize, from: &[u8]) -> Vec<u8> {
    let mut body = vec![kind, 0, 0, 0, 7];
    body.extend(fill(from, n));
    let mut wire = (body.len() as u16).to_be_bytes().to_vec();
    wire.extend_from_slice(&body);
    wire
}

/// A length for a built frame: two bytes of the input, under `below`.
fn length(input: &[u8], below: usize) -> Option<(usize, &[u8])> {
    let [hi, lo, rest @ ..] = input else {
        return None;
    };
    Some((usize::from(u16::from_be_bytes([*hi, *lo])) % below, rest))
}

/// A forwarder's packet frame (kind 6): an empty packet is no frame, 1 to 1,200 bytes is read, more is refused by
/// its length.
fn built_hop(input: &[u8]) {
    let Some((n, rest)) = length(input, 1300) else {
        return;
    };
    let wire = packet_frame(6, n, rest);
    let want = match n {
        0 => Err(hop::HopError::Shape),
        1..=1200 => Ok(Some((
            hop::Frame::Packet {
                flow: 7,
                bytes: wire[7..].to_vec(),
            },
            wire.len(),
        ))),
        _ => Err(hop::HopError::Length),
    };
    assert_eq!(hop::Frame::take(&wire), want, "a hop packet of {n} bytes");
}

/// A relay's packet frame (kind 3): the same rule with 1,472 bytes as the most.
fn built_relay(input: &[u8]) {
    let Some((n, rest)) = length(input, 1600) else {
        return;
    };
    let wire = packet_frame(3, n, rest);
    let want = match n {
        0 => Err(door_relay::RelayError::Shape),
        1..=1472 => Ok(Some((
            door_relay::Frame::Packet {
                flow: 7,
                bytes: wire[7..].to_vec(),
            },
            wire.len(),
        ))),
        _ => Err(door_relay::RelayError::Length),
    };
    assert_eq!(
        door_relay::Frame::take(&wire),
        want,
        "a relay packet of {n} bytes"
    );
}

/// A forwarder list of `count` keys: read up to 8.
fn built_forwarders(input: &[u8]) {
    let [count, rest @ ..] = input else {
        return;
    };
    let count = count % 12;
    let mut wire = vec![count];
    wire.extend(fill(rest, 32 * usize::from(count)));
    assert_eq!(
        hop::decode_forwarders(&wire).is_some(),
        count <= 8,
        "a forwarder list of {count} keys"
    );
}

/// A WebRTC door message: stream data (kind 0) up to 16,384 bytes, or a close (kind 4) with a reason up to 120.
fn built_rtc(input: &[u8]) {
    let [which, rest @ ..] = input else {
        return;
    };
    let Some((n, _)) = length(rest, 16_500) else {
        return;
    };
    let (kind, n, most) = if which & 1 == 0 {
        (0u8, n, 16_384)
    } else {
        (4u8, n % 256, 120)
    };
    let mut wire = vec![kind, 0, 0, 0, 9];
    wire.resize(5 + n, b'a');
    assert_eq!(
        door_rtc::Frame::decode(&wire).is_some(),
        n <= most,
        "a WebRTC message of kind {kind} carrying {n} bytes"
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, buf)) = data.split_first() else {
        return;
    };
    match pick % 8 {
        0 => {
            if let Ok(Some((frame, used))) = hop::Frame::take(buf) {
                assert!(
                    used <= buf.len(),
                    "a hop frame takes only what it was given"
                );
                assert_eq!(
                    frame.encode().as_deref(),
                    Some(&buf[..used]),
                    "a hop frame is its one encoding"
                );
            }
        }
        1 => {
            if let Ok(Some((frame, used))) = door_relay::Frame::take(buf) {
                assert!(
                    used <= buf.len(),
                    "a relay frame takes only what it was given"
                );
                assert_eq!(
                    frame.encode().as_deref(),
                    Some(&buf[..used]),
                    "a relay frame is its one encoding"
                );
            }
        }
        2 => {
            if let Some(frame) = door_rtc::Frame::decode(buf) {
                assert_eq!(
                    frame.encode().as_deref(),
                    Some(buf),
                    "a WebRTC frame is its one encoding"
                );
            }
        }
        3 => {
            if let Some(keys) = hop::decode_forwarders(buf) {
                assert_eq!(
                    hop::encode_forwarders(&keys),
                    buf,
                    "a forwarder list is its one encoding"
                );
            }
            if let Some((flow, packet)) = hop::split(buf) {
                assert_eq!(
                    hop::datagram(flow, packet),
                    buf,
                    "a datagram is its one encoding"
                );
            }
        }
        4 => built_hop(buf),
        5 => built_relay(buf),
        6 => built_forwarders(buf),
        _ => built_rtc(buf),
    }
});
