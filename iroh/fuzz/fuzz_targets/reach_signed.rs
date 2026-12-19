#![no_main]
//! The two signed records the adapter reads from a peer: an agent key's delegation
//! (`delegate::SignedDelegation::decode`, the delegate rider) and a machine's presence beat (`presence::open`, the
//! presence rider); with the word a delegation's target is written in (`delegate::parse_target`). The first byte
//! picks one. Nothing panics; a delegation that decodes is its value's one encoding; a beat sealed by a key opens as
//! what was sealed, and with any one byte changed it does not open at all.
//!
//! **Built arms.** Raw bytes almost never line up as a whole frame of exactly the longest length, so a
//! limit that is off by one goes unseen. The last arms lay a well-formed input out around lengths taken from the
//! fuzzer and say, on their own, what the contract takes; the decoder must agree.

use iroh_base::SecretKey;
use libfuzzer_sys::fuzz_target;
use reach_iroh::delegate::{parse_target, SignedDelegation, DELEGATE_DOMAIN};
use reach_iroh::pairing::Role;
use reach_iroh::presence::{open, seal, topic_for, Beat, Route, BEAT_DOMAIN};

/// `n` bytes for a built input: the fuzzer's own, in order, then `a`s.
fn fill(from: &[u8], n: usize) -> Vec<u8> {
    from.iter()
        .copied()
        .chain(std::iter::repeat(b'a'))
        .take(n)
        .collect()
}

const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// A service name as the contract has it: 1 to 64 letters, digits, `-` or `_`.
fn service_rule(name: &[u8]) -> bool {
    (1..=64).contains(&name.len())
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// A label as the paired list has it: 1 to 64 letters, digits, spaces, `-`, `_` or `.`, no space at either end.
fn label_rule(label: &[u8]) -> bool {
    (1..=64).contains(&label.len())
        && label.first() != Some(&b' ')
        && label.last() != Some(&b' ')
        && label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b'.'))
}

/// A delegation whose pieces line up: the domain, three real keys, an ALPN of `alpn_len` bytes, a service of
/// `service_len` bytes (letters unless `shape`'s top bit is set), then the 96 bytes of the times, the nonce and the
/// signature. `shape`'s low bits end it whole, one byte short or one byte over. It decodes exactly when the ALPN is
/// 1 to 32 bytes, the service is absent or a service name, and the record is whole.
fn built_delegation(input: &[u8]) {
    let [alpn_len, service_len, shape, rest @ ..] = input else {
        return;
    };
    let alpn = fill(rest, usize::from(*alpn_len));
    let mut service = fill(
        rest.get(alpn.len()..).unwrap_or(&[]),
        usize::from(*service_len),
    );
    if shape & 0x80 == 0 {
        for b in &mut service {
            *b = LETTERS[usize::from(*b) % LETTERS.len()];
        }
    }
    let mut wire = DELEGATE_DOMAIN.to_vec();
    for seed in [3u8, 5, 11] {
        wire.extend_from_slice(SecretKey::from_bytes(&[seed; 32]).public().as_bytes());
    }
    wire.push(*alpn_len);
    wire.extend_from_slice(&alpn);
    wire.push(*service_len);
    wire.extend_from_slice(&service);
    wire.extend_from_slice(&[0x61; 96]);
    let whole = match shape & 3 {
        1 => wire.pop().is_none(),
        2 => {
            wire.push(0);
            false
        }
        _ => true,
    };
    let taken =
        (1..=32u8).contains(alpn_len) && (*service_len == 0 || service_rule(&service)) && whole;
    assert_eq!(
        SignedDelegation::decode(&wire).is_some(),
        taken,
        "a delegation with an ALPN of {alpn_len} bytes and a service of {service_len}"
    );
}

/// A beat whose pieces line up, signed by a real key: the version, the signer, the times, then `role`, `route`,
/// `label_len` and a label of exactly that many bytes (letters unless `shape`'s top bit is set). It opens exactly
/// when the role and the route are ones the contract names and the label is a label.
fn built_beat(input: &[u8]) {
    let [role, route, label_len, shape, rest @ ..] = input else {
        return;
    };
    let key = SecretKey::from_bytes(&[9; 32]);
    let topic = topic_for(SecretKey::from_bytes(&[7; 32]).public());
    let mut name = fill(rest, usize::from(*label_len));
    if shape & 0x80 == 0 {
        for b in &mut name {
            *b = LETTERS[usize::from(*b) % LETTERS.len()];
        }
    }
    let mut wire = vec![1u8];
    wire.extend_from_slice(key.public().as_bytes());
    wire.extend_from_slice(&1_900_000_000u64.to_le_bytes());
    wire.extend_from_slice(&40u32.to_le_bytes());
    wire.extend_from_slice(&[*role, *route, *label_len]);
    wire.extend_from_slice(&name);
    let mut signed = BEAT_DOMAIN.to_vec();
    signed.extend_from_slice(topic.as_bytes());
    signed.extend_from_slice(&wire);
    wire.extend_from_slice(&key.sign(&signed).to_bytes());
    let taken = *role <= 2 && *route <= 2 && label_rule(&name);
    assert_eq!(
        open(topic, &wire).is_some(),
        taken,
        "a beat with role {role}, route {route} and a label of {label_len} bytes"
    );
}

/// A label the paired list would take, drawn from the input: 1 to 24 letters and digits.
fn label(bytes: &[u8]) -> String {
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut out: String = bytes
        .iter()
        .take(24)
        .map(|b| char::from(LETTERS[usize::from(*b) % LETTERS.len()]))
        .collect();
    if out.is_empty() {
        out.push('a');
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    match pick % 6 {
        0 => {
            if let Some(signed) = SignedDelegation::decode(rest) {
                assert_eq!(signed.encode(), rest, "a delegation is its one encoding");
                // Only ever yes or no; almost always no, since the input carries no key's signature.
                let _verdict = signed.verifies();
            }
        }
        1 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                if let Ok((_, Some(service))) = parse_target(text) {
                    assert!(
                        reach_iroh::service_header(&service).is_ok(),
                        "a target names only a service a stream header can carry"
                    );
                }
            }
        }
        2 => {
            let home = SecretKey::from_bytes(&[7; 32]);
            let _beat = open(topic_for(home.public()), rest);
        }
        3 => {
            let [role, route, rtt, at, flip, mask, name @ ..] = rest else {
                return;
            };
            let key = SecretKey::from_bytes(&[9; 32]);
            let topic = topic_for(SecretKey::from_bytes(&[7; 32]).public());
            let beat = Beat {
                label: label(name),
                role: Role::ALL[usize::from(*role) % Role::ALL.len()],
                route: Route::ALL[usize::from(*route) % Route::ALL.len()],
                rtt_ms: (*rtt != 0).then_some(u32::from(*rtt)),
                sent_at: 1_900_000_000 + u64::from(*at),
            };
            let Some(mut wire) = seal(&key, topic, &beat) else {
                panic!("a beat with a label of 1 to 24 letters is sealed");
            };
            assert_eq!(
                open(topic, &wire),
                Some((key.public(), beat)),
                "a sealed beat opens as what was sealed"
            );
            let at = usize::from(*flip) % wire.len();
            wire[at] ^= mask | 1;
            assert_eq!(
                open(topic, &wire),
                None,
                "a beat with one byte changed does not open"
            );
        }
        4 => built_delegation(rest),
        _ => built_beat(rest),
    }
});
