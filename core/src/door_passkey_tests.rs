//! What a door decides for a `webauthn` proof (`decide`), beside the Ed25519 proof it always took.

use ring::signature::{Ed25519KeyPair, KeyPair};

use super::*;

fn challenge() -> Challenge {
    Challenge {
        nonce: [7u8; NONCE_BYTES],
        fingerprint: [9u8; FINGERPRINT_BYTES],
    }
}

/// An Ed25519 row's answer for `voice`.
fn signed(challenge: &Challenge) -> Answer {
    let key = Ed25519KeyPair::from_seed_unchecked(&[11u8; 32]).unwrap();
    let peer = PeerId::from_bytes(key.public_key().as_ref().try_into().unwrap());
    let proof = key
        .sign(&statement(challenge, &peer, "voice", ""))
        .as_ref()
        .to_vec();
    Answer {
        peer,
        alpn: "voice".to_string(),
        service: String::new(),
        kind: proof::ED25519,
        proof,
    }
}

/// A paired list of one passkey row and one Ed25519 row, both granted everything served.
struct Rows {
    passkey: crate::passkey::Rule,
}

impl Admit for Rows {
    fn admit(&self, _peer: &PeerId, _alpn: &[u8], _service: &str) -> crate::accept::Admission {
        crate::accept::Admission::Admit
    }
    fn passkey(&self, peer: &PeerId) -> Option<crate::passkey::Rule> {
        (crate::passkey::peer_of(&self.passkey.point) == *peer).then(|| self.passkey.clone())
    }
}

/// A software authenticator's assertion for `statement`, as a browser would return it.
fn assertion(
    key: &ring::signature::EcdsaKeyPair,
    rule: &crate::passkey::Rule,
    statement: &[u8],
) -> Vec<u8> {
    use crate::passkey::{base64url, challenge_of, client_data_head, flag, Assertion};
    let sha256 = |bytes: &[u8]| {
        ring::digest::digest(&ring::digest::SHA256, bytes)
            .as_ref()
            .to_vec()
    };
    let mut client_data = client_data_head(&base64url(&challenge_of(statement)), &rule.origin);
    client_data.extend_from_slice(br#","crossOrigin":false}"#);
    let mut auth_data = sha256(rule.rp_id.as_bytes());
    auth_data.push(flag::PRESENT);
    auth_data.extend_from_slice(&[0, 0, 0, 1]);
    let mut signed = auth_data.clone();
    signed.extend_from_slice(&sha256(&client_data));
    let signature = key
        .sign(&ring::rand::SystemRandom::new(), &signed)
        .unwrap()
        .as_ref()
        .to_vec();
    Assertion {
        point: rule.point,
        auth_data,
        client_data,
        signature,
    }
    .encode()
    .unwrap()
}

#[test]
fn a_passkey_row_is_proved_by_an_assertion_for_this_hello_and_by_nothing_else() {
    use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let rule = crate::passkey::Rule {
        point: key.public_key().as_ref().try_into().unwrap(),
        rp_id: "door.example.com".to_string(),
        origin: "https://door.example.com".to_string(),
        verify: false,
    };
    let peer = crate::passkey::peer_of(&rule.point);
    let rows = Rows {
        passkey: rule.clone(),
    };
    let served: [&'static [u8]; 1] = [crate::alpn::VOICE_ALPN];
    let challenge = challenge();
    let answer = |challenge: &Challenge, kind: u8| Answer {
        peer,
        alpn: "voice".to_string(),
        service: String::new(),
        kind,
        proof: assertion(&key, &rule, &statement(challenge, &peer, "voice", "")),
    };
    let refused = |answer: &Answer, challenge: &Challenge| {
        decide(&rows, &served, challenge, answer).map_err(|verdict| verdict.reason)
    };

    let good = answer(&challenge, proof::WEBAUTHN);
    assert_eq!(refused(&good, &challenge), Ok(crate::alpn::VOICE_ALPN));

    // The same assertion at the next hello: the door's nonce is new, so it proves nothing.
    let mut next = challenge.clone();
    next.nonce[0] ^= 1;
    assert_eq!(refused(&good, &next), Err("proof".to_string()), "replayed");
    // Sent as a signature, and for another protocol.
    let as_signature = answer(&challenge, proof::ED25519);
    assert_eq!(refused(&as_signature, &challenge), Err("proof".to_string()));
    let mut other_protocol = good.clone();
    other_protocol.alpn = "pair".to_string();
    assert_eq!(
        refused(&other_protocol, &challenge),
        Err("proof".to_string())
    );
    // Another key's id with this key's assertion: no passkey row, so no assertion is taken.
    let mut other_peer = good.clone();
    other_peer.peer = PeerId::from_bytes([3u8; 32]);
    assert_eq!(refused(&other_peer, &challenge), Err("proof".to_string()));

    // An Ed25519 row is proved by its signature as before, and never by an assertion.
    let signed = signed(&challenge);
    assert_eq!(refused(&signed, &challenge), Ok(crate::alpn::VOICE_ALPN));
    let mut as_assertion = signed;
    as_assertion.kind = proof::WEBAUTHN;
    assert_eq!(refused(&as_assertion, &challenge), Err("proof".to_string()));

    // A door whose list has no passkey rows (the default) takes no assertion at all.
    let plain = |_: &PeerId, _: &[u8], _: &str| crate::accept::Admission::Admit;
    assert!(decide(&plain, &served, &challenge, &good).is_err());

    // A key that is not paired is told so, whichever proof it brought: the proof stood alone, and the accept
    // rule answered. (A revoked passkey's browser hears `unpaired`, not `proof`.)
    let nobody = |_: &PeerId, _: &[u8], _: &str| crate::accept::Admission::Unpaired;
    assert_eq!(
        decide(&nobody, &served, &challenge, &good).map_err(|verdict| verdict.reason),
        Err("unpaired".to_string())
    );
    // The row is bound to another page: the proof stands, and the row does not agree.
    let moved = Rows {
        passkey: crate::passkey::Rule {
            origin: "https://door.example.com:8443".to_string(),
            ..rule.clone()
        },
    };
    assert_eq!(
        decide(&moved, &served, &challenge, &good).map_err(|verdict| verdict.reason),
        Err("proof".to_string())
    );
    // Pairing is opened by a signature only: an assertion has no row to agree with yet.
    let pairing: [&'static [u8]; 1] = [crate::alpn::PAIR_ALPN];
    let for_pair = Answer {
        alpn: "pair".to_string(),
        proof: assertion(&key, &rule, &statement(&challenge, &peer, "pair", "")),
        ..good.clone()
    };
    assert_eq!(
        decide(&rows, &pairing, &challenge, &for_pair).map_err(|verdict| verdict.reason),
        Err("proof".to_string())
    );
}
