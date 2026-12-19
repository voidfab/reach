#![no_main]
//! The proofs a pairing carries (`attest::Signed::decode`, `passkey::{PairBlock, Assertion}::decode`;
//! the first byte picks one). Nothing panics, a proof that decodes is its value's one encoding, and checking a decoded
//! signature against any statement only answers yes or no.
//!
//! **Built arms.** Raw bytes almost never line up as a whole frame of exactly the longest length, so a
//! limit that is off by one goes unseen. The last arms lay a well-formed input out around lengths taken from the
//! fuzzer and say, on their own, what the contract takes; the decoder must agree.

use libfuzzer_sys::fuzz_target;
use reach_core::attest::Signed;
use reach_core::passkey::{spki_of_point, Assertion, PairBlock, POINT_BYTES};

/// `n` bytes for a built input: the fuzzer's own, in order, then `a`s.
fn fill(from: &[u8], n: usize) -> Vec<u8> {
    from.iter()
        .copied()
        .chain(std::iter::repeat(b'a'))
        .take(n)
        .collect()
}

/// An attestation whose pieces line up: a kind, a key of `pk_len` bytes starting with `first`, a signature of
/// `sig_len` bytes. Taken for kind 1 with a 32-byte key and a 64-byte signature, and for kind 2 with a 65-byte key
/// that starts with 4 and a signature of 8 to 72 bytes.
fn built_attestation(input: &[u8]) {
    let [kind, pk_len, sig_len, first, ..] = input else {
        return;
    };
    let mut key = vec![0x61u8; usize::from(*pk_len)];
    if let Some(head) = key.first_mut() {
        *head = *first;
    }
    let mut wire = vec![*kind, *pk_len];
    wire.extend_from_slice(&key);
    wire.push(*sig_len);
    wire.resize(wire.len() + usize::from(*sig_len), 0x62);
    let taken = match *kind {
        1 => *pk_len == 32 && *sig_len == 64,
        2 => *pk_len == 65 && *first == 4 && (8..=72u8).contains(sig_len),
        _ => false,
    };
    assert_eq!(
        Signed::decode(&wire).is_some(),
        taken,
        "an attestation of kind {kind}, a key of {pk_len} bytes and a signature of {sig_len}"
    );
}

/// A point as the contract writes it: 65 bytes, the first of them 4.
fn point() -> [u8; POINT_BYTES] {
    let mut point = [0x61u8; POINT_BYTES];
    point[0] = 4;
    point
}

/// A passkey's pairing block with a credential id of `n` bytes: taken from 1 to 1,023.
fn built_pair_block(input: &[u8]) {
    let [hi, lo, rest @ ..] = input else {
        return;
    };
    let n = usize::from(u16::from_be_bytes([*hi, *lo])) % 1100;
    let mut wire = vec![3u8];
    wire.extend_from_slice(&spki_of_point(&point()));
    wire.extend_from_slice(&(n as u16).to_be_bytes());
    wire.extend(fill(rest, n));
    assert_eq!(
        PairBlock::decode(&wire).is_some(),
        (1..=1023).contains(&n),
        "a pair block with a credential id of {n} bytes"
    );
}

/// An assertion whose pieces line up. Taken with authenticator data of 37 to 512 bytes, client data of 1 to 1,024
/// and a signature of 8 to 72.
fn built_assertion(input: &[u8]) {
    let [a_hi, a_lo, c_hi, c_lo, sig, ..] = input else {
        return;
    };
    let auth = usize::from(u16::from_be_bytes([*a_hi, *a_lo])) % 600;
    let client = usize::from(u16::from_be_bytes([*c_hi, *c_lo])) % 1100;
    let mut wire = point().to_vec();
    wire.extend_from_slice(&(auth as u16).to_be_bytes());
    wire.resize(wire.len() + auth, 1);
    wire.extend_from_slice(&(client as u16).to_be_bytes());
    wire.resize(wire.len() + client, 2);
    wire.push(*sig);
    wire.resize(wire.len() + usize::from(*sig), 3);
    let taken =
        (37..=512).contains(&auth) && (1..=1024).contains(&client) && (8..=72u8).contains(sig);
    assert_eq!(
        Assertion::decode(&wire).is_some(),
        taken,
        "an assertion with {auth} bytes of authenticator data, {client} of client data and a signature of {sig}"
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, bytes)) = data.split_first() else {
        return;
    };
    match pick % 6 {
        0 => {
            if let Some(signed) = Signed::decode(bytes) {
                assert_eq!(signed.encode(), bytes, "an attestation is its one encoding");
                let _ = signed.verifies(bytes);
            }
        }
        1 => {
            if let Some(block) = PairBlock::decode(bytes) {
                assert_eq!(
                    block.encode().as_deref(),
                    Some(bytes),
                    "a pair block is its one encoding"
                );
            }
        }
        2 => {
            if let Some(assertion) = Assertion::decode(bytes) {
                assert_eq!(
                    assertion.encode().as_deref(),
                    Some(bytes),
                    "an assertion is its one encoding"
                );
            }
        }
        3 => built_attestation(bytes),
        4 => built_pair_block(bytes),
        _ => built_assertion(bytes),
    }
});
