#![no_main]
//! The MCP rider's first frames and its framing (`mcp::check_hello` for an agent
//! shim's hello, `mcp::Answer::parse` for the helper's answer, and the two framings a session reads its frames in,
//! `reach_core::frame::FrameReader`'s `len32` and newline-delimited lines; the first byte picks one). Nothing panics;
//! a hello that is taken is taken again from its own encoding, for the same kind and framing; no frame read is over
//! the session's limit, and the frames read never hold more bytes than the stream carried.
//!
//! **Built arms.** Raw bytes almost never line up as a whole frame of exactly the longest length, so a
//! limit that is off by one goes unseen. The last arms lay a well-formed input out around lengths taken from the
//! fuzzer and say, on their own, what the contract takes; the decoder must agree.

#[path = "common/pipe.rs"]
mod pipe;

use libfuzzer_sys::fuzz_target;
use reach_core::frame::{read_len32, FrameError, FrameReader};
use reach_iroh::mcp::{check_hello, Answer, DEFAULT_MAX_FRAME, KINDS};

use pipe::{now_or_never, Chunks};

/// `n` bytes for a built input: the fuzzer's own, in order, then `a`s.
fn fill(from: &[u8], n: usize) -> Vec<u8> {
    from.iter()
        .copied()
        .chain(std::iter::repeat(b'a'))
        .take(n)
        .collect()
}

/// One `len32` frame of `n` bytes against a limit of 64, through the reader a session keeps or the plain read. Up to
/// 64 bytes it is read back whole; over, it is refused by its length before a byte of it is read.
fn built_len32(input: &[u8], step: u8) {
    let [n, which, rest @ ..] = input else {
        return;
    };
    let n = usize::from(*n);
    let body = fill(rest, n);
    let mut stream = (n as u32).to_be_bytes().to_vec();
    stream.extend_from_slice(&body);
    let got = if which & 1 == 0 {
        now_or_never(FrameReader::new(Box::new(Chunks::new(&stream, step))).read_len32(64))
    } else {
        now_or_never(read_len32(&mut Chunks::new(&stream, step), 64))
    };
    let want = if n <= 64 {
        Ok(Some(body))
    } else {
        Err(FrameError::TooLarge(n))
    };
    assert_eq!(
        got, want,
        "a len32 frame of {n} bytes against a limit of 64"
    );
}

/// One line of `n` bytes and its newline against a limit of 64: read back whole up to 64, refused over.
fn built_line(input: &[u8], step: u8) {
    let [n, rest @ ..] = input else {
        return;
    };
    let n = usize::from(*n);
    let mut line = fill(rest, n);
    for b in &mut line {
        if *b == b'\n' {
            *b = b'a';
        }
    }
    let mut stream = line.clone();
    stream.push(b'\n');
    let got = now_or_never(FrameReader::new(Box::new(Chunks::new(&stream, step))).read_line(64));
    let right = match &got {
        Ok(Some(read)) => n <= 64 && *read == line,
        Err(FrameError::TooLarge(_)) => n > 64,
        _ => false,
    };
    assert!(
        right,
        "a line of {n} bytes against a limit of 64 read as {got:?}"
    );
}

/// A hello with a session label of `n` letters: taken from 1 to 16.
fn built_hello(input: &[u8]) {
    let [n, ..] = input else {
        return;
    };
    let hello = format!(
        r#"{{"v":1,"kind":"pi","label":"{}"}}"#,
        "a".repeat(usize::from(*n))
    );
    assert_eq!(
        check_hello(hello.as_bytes(), "pi").is_ok(),
        (1..=16u8).contains(n),
        "a hello with a label of {n} letters"
    );
}

fuzz_target!(|data: &[u8]| {
    let [pick, step, rest @ ..] = data else {
        return;
    };
    match pick % 7 {
        0 => {
            let kind = KINDS[usize::from(pick >> 2) % KINDS.len()];
            if let Ok((hello, framing)) = check_hello(rest, kind) {
                assert_eq!(
                    hello.kind, kind,
                    "a hello is taken only for the delegated kind"
                );
                let again = serde_json::to_vec(&hello).unwrap();
                assert_eq!(
                    check_hello(&again, kind).ok(),
                    Some((hello, framing)),
                    "a hello survives its own encoding"
                );
            }
        }
        1 => {
            if let Ok(read) = Answer::parse(rest) {
                assert_eq!(
                    Answer::parse(&read.to_json()).ok(),
                    Some(read),
                    "an answer survives its own encoding"
                );
            }
        }
        lined @ (2 | 3) => {
            // A small limit as well as the default: the refusal of a frame over the limit is the path that matters.
            let max = if pick & 4 != 0 { 64 } else { DEFAULT_MAX_FRAME };
            let mut reader = FrameReader::new(Box::new(Chunks::new(rest, *step)));
            let mut total = 0usize;
            for _ in 0..4096 {
                let frame = if lined == 2 {
                    now_or_never(reader.read_len32(max))
                } else {
                    now_or_never(reader.read_line(max))
                };
                match frame {
                    Ok(Some(frame)) => {
                        assert!(frame.len() <= max, "no frame is over the session's limit");
                        total += frame.len();
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            assert!(
                total <= rest.len(),
                "frames hold no more than the stream carried"
            );
        }
        4 => built_len32(rest, *step),
        5 => built_line(rest, *step),
        _ => built_hello(rest),
    }
});
