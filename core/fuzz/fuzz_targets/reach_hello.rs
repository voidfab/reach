#![no_main]
//! The door hello (`door::{Challenge, Answer, Verdict}::decode`; the first byte picks one). Nothing
//! panics, and a frame that decodes is its value's one encoding.
//!
//! **Built arms.** Raw bytes almost never line up as a whole frame of exactly the longest length, so a
//! limit that is off by one goes unseen. The last arms lay a well-formed input out around lengths taken from the
//! fuzzer and say, on their own, what the contract takes; the decoder must agree.

use libfuzzer_sys::fuzz_target;
use reach_core::door::{Answer, Challenge, Verdict};

/// An answer whose pieces line up: the version, a key, a proof kind, a protocol word of `alpn_len` letters, a service
/// of `service_len` letters, and a proof of `proof_len` bytes. Taken when the protocol word is 1 to 64 bytes and
/// the service at most 64.
fn built_answer(input: &[u8]) {
    let [alpn_len, service_len, proof_len, ..] = input else {
        return;
    };
    let mut wire = vec![1u8];
    wire.extend_from_slice(&[7; 32]);
    wire.push(1);
    wire.push(*alpn_len);
    wire.resize(wire.len() + usize::from(*alpn_len), b'a');
    wire.push(*service_len);
    wire.resize(wire.len() + usize::from(*service_len), b'b');
    wire.extend_from_slice(&u16::from(*proof_len).to_be_bytes());
    wire.resize(wire.len() + usize::from(*proof_len), 0);
    assert_eq!(
        Answer::decode(&wire).is_ok(),
        (1..=64u8).contains(alpn_len) && *service_len <= 64,
        "an answer with a protocol word of {alpn_len} bytes and a service of {service_len}"
    );
}

/// A verdict whose pieces line up: the version, yes or no, a close code and a reason of `reason_len` letters. Taken
/// when the first is 0 or 1 and the reason at most 64 bytes.
fn built_verdict(input: &[u8]) {
    let [admitted, reason_len, ..] = input else {
        return;
    };
    let mut wire = vec![1u8, *admitted, 0, 0, 0, 2, *reason_len];
    wire.resize(wire.len() + usize::from(*reason_len), b'a');
    assert_eq!(
        Verdict::decode(&wire).is_ok(),
        *admitted <= 1 && *reason_len <= 64,
        "a verdict of {admitted} with a reason of {reason_len} bytes"
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, frame)) = data.split_first() else {
        return;
    };
    match pick % 5 {
        0 => {
            if let Ok(challenge) = Challenge::decode(frame) {
                assert_eq!(challenge.encode(), frame, "a challenge is its one encoding");
            }
        }
        1 => {
            if let Ok(answer) = Answer::decode(frame) {
                assert_eq!(
                    answer.encode().as_deref(),
                    Some(frame),
                    "an answer is its one encoding"
                );
            }
        }
        2 => {
            if let Ok(verdict) = Verdict::decode(frame) {
                assert_eq!(verdict.encode(), frame, "a verdict is its one encoding");
            }
        }
        3 => built_answer(frame),
        _ => built_verdict(frame),
    }
});
