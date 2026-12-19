#![no_main]
//! The lines the adapter reads as text: the first line of a brain stream
//! (`brain_launch::decode`, the brain rider), the LAN addresses an invitation carries (`direct::decode`) and the
//! invitation a person pastes (`pairing::Invitation`'s `FromStr`, the pair rider). The first byte picks one. Nothing
//! panics; a launch line that is taken encodes to a line that is taken as the same launch; a list of addresses is its
//! own encoding; an invitation that is read prints as text that is read again.
//!
//! **Built arms.** Raw bytes almost never line up as a whole frame of exactly the longest length, so a
//! limit that is off by one goes unseen. The last arms lay a well-formed input out around lengths taken from the
//! fuzzer and say, on their own, what the contract takes; the decoder must agree.

use libfuzzer_sys::fuzz_target;
use reach_iroh::brain_launch::{decode, FirstLine};
use reach_iroh::direct;
use reach_iroh::pairing::Invitation;

/// A launch line with `n` arguments: taken up to 1,024.
fn built_args(input: &[u8]) {
    let [hi, lo, ..] = input else {
        return;
    };
    let n = usize::from(u16::from_be_bytes([*hi, *lo])) % 1100;
    let args = vec!["\"a\""; n].join(",");
    let line = format!("{{\"vulpine_brain_launch\":1,\"args\":[{args}]}}\n");
    assert_eq!(
        matches!(decode(line.as_bytes()), Ok(FirstLine::Launch(_))),
        n <= 1024,
        "a launch with {n} arguments"
    );
}

/// A launch line with one environment name of `len` bytes: `REACH_` (reach's own prefix) and capitals. Taken from 7
/// to 128 bytes. The input's byte is the name's whole length, the number the decoder compares, so the fuzzer's
/// compare-guided mutation can aim at the limit.
fn built_env(input: &[u8]) {
    let [len, ..] = input else {
        return;
    };
    let len = usize::from(*len).max(6);
    let name = format!("REACH_{}", "A".repeat(len - 6));
    let line = format!("{{\"vulpine_brain_launch\":1,\"args\":[],\"env\":[[\"{name}\",\"1\"]]}}\n");
    assert_eq!(
        matches!(decode(line.as_bytes()), Ok(FirstLine::Launch(_))),
        (7..=128).contains(&len),
        "a launch with an environment name of {len} bytes"
    );
}

/// A list of `n` addresses: read from 1 to 4.
fn built_direct(input: &[u8]) {
    let [n, ..] = input else {
        return;
    };
    let n = n % 8;
    let text = (0..n)
        .map(|i| format!("10.0.0.{}-7843", i + 1))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        direct::decode(&text).is_some(),
        (1..=4).contains(&n),
        "a list of {n} addresses"
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, line)) = data.split_first() else {
        return;
    };
    match pick % 6 {
        0 => {
            if let Ok(FirstLine::Launch(launch)) = decode(line) {
                // Written again it can be a few bytes longer (an absent list is written out), so a line at the very
                // limit may be refused; that is not a finding.
                let Ok(again) = launch.encode() else {
                    return;
                };
                assert_eq!(
                    decode(&again),
                    Ok(FirstLine::Launch(launch)),
                    "a launch survives its own encoding"
                );
            }
        }
        1 => {
            if let Some(addrs) = std::str::from_utf8(line).ok().and_then(direct::decode) {
                assert_eq!(
                    direct::decode(&direct::encode(&addrs)),
                    Some(addrs),
                    "a list of addresses is its own encoding"
                );
            }
        }
        2 => {
            if let Some(invitation) = std::str::from_utf8(line)
                .ok()
                .and_then(|text| text.parse::<Invitation>().ok())
            {
                assert!(
                    invitation.to_string().parse::<Invitation>().is_ok(),
                    "an invitation that was read prints as one that is read"
                );
            }
        }
        3 => built_args(line),
        4 => built_env(line),
        _ => built_direct(line),
    }
});
