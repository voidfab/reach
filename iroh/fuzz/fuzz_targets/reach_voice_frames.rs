#![no_main]
//! The voice rider's framing, read from a peer before anything is decoded
//! (`voice::Header::decode`, `voice::decode_frame`, `voice::read_media`, `voice::read_control`; the first byte picks
//! one, the second sets how many bytes each read hands over). Nothing panics; a header or a frame that decodes is its
//! value's one encoding; a frame read from a stream is never over the largest packet or the largest control frame.
//!
//! **Built arms.** Raw bytes almost never line up as a whole frame of exactly the longest length, so a
//! limit that is off by one goes unseen. The last arms lay a well-formed input out around lengths taken from the
//! fuzzer and say, on their own, what the contract takes; the decoder must agree.

#[path = "common/pipe.rs"]
mod pipe;

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use reach_iroh::voice::{
    decode_frame, encode_frame, read_control, read_media, Header, HEADER_LEN, MAX_CONTROL,
    MAX_PACKET,
};

use pipe::{now_or_never, Chunks};

/// `n` bytes for a built input: the fuzzer's own, in order, then `a`s.
fn fill(from: &[u8], n: usize) -> Vec<u8> {
    from.iter()
        .copied()
        .chain(std::iter::repeat(b'a'))
        .take(n)
        .collect()
}

/// A header as the contract writes it: kind, flags, epoch 1, sequence 2, timestamp 3.
fn head(kind: u8, flags: u8) -> [u8; 12] {
    [kind, flags, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3]
}

/// A datagram of a header and a packet of a length taken from the input. It is a frame exactly when the kind is 1
/// to 3, no flag outside the three known is set, and the packet is 1 to 1,275 bytes.
fn built_datagram(input: &[u8]) {
    let [kind, flags, hi, lo, rest @ ..] = input else {
        return;
    };
    let n = usize::from(u16::from_be_bytes([*hi, *lo])) % 1400;
    let mut datagram = head(*kind, *flags).to_vec();
    datagram.extend(fill(rest, n));
    let taken = (1..=3u8).contains(kind) && flags & !7 == 0 && (1..=1275).contains(&n);
    assert_eq!(
        decode_frame(&Bytes::from(datagram)).is_ok(),
        taken,
        "a datagram of kind {kind}, flags {flags} and a packet of {n} bytes"
    );
}

/// A media stream of two frames: one of `n` bytes, header included, then a good one with a one-byte packet. Over
/// 1,287 bytes the first is refused and the stream ends; from 13 it is read; under 13 it is no frame and is passed
/// over for the one behind it.
fn built_media(input: &[u8], step: u8) {
    let [hi, lo, rest @ ..] = input else {
        return;
    };
    let n = usize::from(u16::from_be_bytes([*hi, *lo])) % 1400;
    let mut first = head(3, 0).to_vec();
    first.extend(fill(rest, n.saturating_sub(12)));
    first.truncate(n);
    let mut stream = (n as u16).to_be_bytes().to_vec();
    stream.extend_from_slice(&first);
    stream.extend_from_slice(&13u16.to_be_bytes());
    stream.extend_from_slice(&head(3, 0));
    stream.push(0x61);
    let mut pipe = Chunks::new(&stream, step);
    let read = now_or_never(read_media(&mut pipe))
        .map(|frame| frame.map(|(_, packet)| packet.len()))
        .map_err(|_| ());
    let right = match n {
        0..=12 => read == Ok(Some(1)),
        13..=1287 => read == Ok(Some(n - 12)),
        _ => read.is_err(),
    };
    assert!(right, "a media frame of {n} bytes read as {read:?}");
}

fuzz_target!(|data: &[u8]| {
    let [pick, step, rest @ ..] = data else {
        return;
    };
    match pick % 6 {
        0 => {
            if let Ok(header) = Header::decode(rest) {
                assert_eq!(
                    header.encode().as_slice(),
                    &rest[..HEADER_LEN],
                    "a header is its one encoding"
                );
            }
        }
        1 => {
            let datagram = Bytes::copy_from_slice(rest);
            if let Ok((header, packet)) = decode_frame(&datagram) {
                assert!(!packet.is_empty() && packet.len() <= MAX_PACKET);
                assert_eq!(
                    encode_frame(&header, &packet).as_deref().ok(),
                    Some(rest),
                    "a frame is its one encoding"
                );
            }
        }
        2 => {
            let mut pipe = Chunks::new(rest, *step);
            for _ in 0..4096 {
                match now_or_never(read_media(&mut pipe)) {
                    Ok(Some((_, packet))) => {
                        assert!(!packet.is_empty() && packet.len() <= MAX_PACKET);
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
        3 => {
            let mut pipe = Chunks::new(rest, *step);
            for _ in 0..4096 {
                match now_or_never(read_control(&mut pipe)) {
                    Ok(Some(frame)) => assert!(frame.len() <= MAX_CONTROL),
                    Ok(None) | Err(_) => break,
                }
            }
        }
        4 => built_datagram(rest),
        _ => built_media(rest, *step),
    }
});
