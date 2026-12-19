#![no_main]
//! The hand-written decoders of the two signed records, held to decoders Vest
//! generated from a description of each (`../vest_formats/vest/*.vest`, proof-checked with Verus). The first byte picks one.
//!
//! - A delegation: `delegate::SignedDelegation::decode` takes the bytes exactly when the generated parser takes all
//!   of them and the two things the description cannot say hold (the three keys are keys, the service name is one a
//!   stream header carries). When both take them, every field is equal, and the generated serializer writes the
//!   same bytes back.
//! - A delegation built from the input: raw bytes almost never make a whole record with a length at its edge, so a
//!   third arm lays one out whose pieces always line up, with three real keys, and takes the two length bytes from
//!   the input unclamped. The edges (an ALPN of 0, 32 or 33 bytes, a service of 64 or 65) are then one byte away.
//! - A beat: `presence::open` checks a signature first, so the input is made into a body signed by a fixed key (its
//!   signer field overwritten with that key). Then `open` answers on the layout alone, and must agree with the
//!   generated parser plus the label rule.

use iroh_base::{PublicKey, SecretKey};
use libfuzzer_sys::fuzz_target;
use reach_formats_vest::beat::BeatFmt;
use reach_formats_vest::delegation::SignedDelegationFmt;
use reach_iroh::delegate::{SignedDelegation, DELEGATE_DOMAIN};
use reach_iroh::pairing::{valid_label, Role};
use reach_iroh::presence::{open, topic_for, Route, BEAT_DOMAIN};
use vest_lib::core::exec::{Parser, Prepare, SerializerExt};

fn is_key(bytes: &[u8]) -> bool {
    <&[u8; 32]>::try_from(bytes).is_ok_and(|raw| PublicKey::from_bytes(raw).is_ok())
}

fn delegation(bytes: &[u8]) {
    let hand = SignedDelegation::decode(bytes);
    let parsed = SignedDelegationFmt
        .parse(&bytes)
        .ok()
        .filter(|(used, _)| *used == bytes.len());
    let oracle = parsed.filter(|(_, v)| {
        let r = &v.record;
        let service_ok = r.service.is_empty()
            || std::str::from_utf8(r.service)
                .is_ok_and(|name| reach_iroh::service_header(name).is_ok());
        is_key(r.signer) && is_key(r.ephemeral) && is_key(r.audience) && service_ok
    });
    match (&hand, &oracle) {
        (None, None) => {}
        (Some(ours), Some((_, theirs))) => {
            let (a, b) = (&ours.record, &theirs.record);
            assert_eq!(a.signer.as_bytes().as_slice(), b.signer, "signer");
            assert_eq!(a.ephemeral.as_bytes().as_slice(), b.ephemeral, "ephemeral");
            assert_eq!(a.audience.as_bytes().as_slice(), b.audience, "audience");
            assert_eq!(a.alpn.as_slice(), b.alpn, "alpn");
            assert_eq!(
                a.service.as_deref().unwrap_or("").as_bytes(),
                b.service,
                "service"
            );
            assert_eq!(
                (a.issued_at, a.not_after),
                (b.issued_at, b.not_after),
                "times"
            );
            assert_eq!(a.nonce.as_slice(), b.nonce, "nonce");
            assert_eq!(ours.signature.as_slice(), theirs.signature, "signature");
            let len = SignedDelegationFmt
                .prepare(theirs)
                .expect("a parsed value is one the format takes");
            let mut out = vec![0u8; len];
            SignedDelegationFmt.serialize(theirs, &mut out);
            assert_eq!(
                out, bytes,
                "the generated serializer writes the bytes that were read"
            );
            assert_eq!(ours.encode(), bytes, "and so does ours");
        }
        _ => panic!(
            "the decoders disagree on a delegation: ours took it {}, the generated one {}",
            hand.is_some(),
            oracle.is_some()
        ),
    }
}

/// A record laid out from the input so that its pieces always line up: the domain, three real keys, `alpn_len` and
/// exactly that many bytes, `service_len` and exactly that many bytes, then the 96 bytes of the times, the nonce and
/// the signature. `shape` picks what the service bytes are (bit 7 clear: letters a stream header carries; set: the
/// input's own bytes) and how the record ends (low bits 0: whole; 1: one byte short; 2: one byte over).
fn built_delegation(input: &[u8]) {
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_";
    let [alpn_len, service_len, shape, fill @ ..] = input else {
        return;
    };
    let mut bytes = fill
        .iter()
        .copied()
        .chain(std::iter::repeat(0x61))
        .take(512);
    let mut next = move || bytes.next().unwrap_or(0x61);
    let mut wire = DELEGATE_DOMAIN.to_vec();
    for seed in [3u8, 5, 11] {
        wire.extend_from_slice(SecretKey::from_bytes(&[seed; 32]).public().as_bytes());
    }
    wire.push(*alpn_len);
    wire.extend((0..*alpn_len).map(|_| next()));
    wire.push(*service_len);
    wire.extend((0..*service_len).map(|_| {
        let b = next();
        if shape & 0x80 == 0 {
            LETTERS[usize::from(b) % LETTERS.len()]
        } else {
            b
        }
    }));
    wire.extend((0..96).map(|_| next()));
    match shape & 3 {
        1 => {
            wire.pop();
        }
        2 => wire.push(next()),
        _ => {}
    }
    delegation(&wire);
}

fn beat(body: &[u8]) {
    let key = SecretKey::from_bytes(&[9; 32]);
    let topic = topic_for(SecretKey::from_bytes(&[7; 32]).public());
    let mut wire = body.to_vec();
    if let Some(signer) = wire.get_mut(1..33) {
        signer.copy_from_slice(key.public().as_bytes());
    }
    let mut signed = BEAT_DOMAIN.to_vec();
    signed.extend_from_slice(topic.as_bytes());
    signed.extend_from_slice(&wire);
    wire.extend_from_slice(&key.sign(&signed).to_bytes());

    let hand = open(topic, &wire);
    let wire_ref = wire.as_slice();
    let parsed = BeatFmt
        .parse(&wire_ref)
        .ok()
        .filter(|(used, _)| *used == wire.len());
    let oracle = parsed.filter(|(_, v)| std::str::from_utf8(v.body.label).is_ok_and(valid_label));
    match (&hand, &oracle) {
        (None, None) => {}
        (Some((signer, ours)), Some((_, theirs))) => {
            let b = &theirs.body;
            assert_eq!(signer.as_bytes().as_slice(), b.signer, "signer");
            assert_eq!(ours.label.as_bytes(), b.label, "label");
            assert_eq!(ours.sent_at, b.sent_at, "sent_at");
            assert_eq!(ours.rtt_ms.unwrap_or(u32::MAX), b.rtt_ms, "rtt_ms");
            assert_eq!(
                Role::ALL.iter().position(|r| *r == ours.role),
                Some(usize::from(b.role)),
                "role"
            );
            assert_eq!(
                Route::ALL.iter().position(|r| *r == ours.route),
                Some(usize::from(b.route)),
                "route"
            );
            let len = BeatFmt
                .prepare(theirs)
                .expect("a parsed value is one the format takes");
            let mut out = vec![0u8; len];
            BeatFmt.serialize(theirs, &mut out);
            assert_eq!(
                out, wire,
                "the generated serializer writes the bytes that were read"
            );
        }
        _ => panic!(
            "the decoders disagree on a beat: ours took it {}, the generated one {}",
            hand.is_some(),
            oracle.is_some()
        ),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    match pick % 3 {
        0 => delegation(rest),
        1 => beat(rest),
        _ => built_delegation(rest),
    }
});
