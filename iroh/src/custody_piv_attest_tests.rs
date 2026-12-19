//! The built-in PIV attester's proof against the fake YubiKey of
//! `custody_piv_tests.rs`: the fake checks the card is sent exactly SHA-256(statement) in GENERAL AUTHENTICATE's
//! challenge and answers a real ring ECDSA P-256 signature, which `attest.rs` then verifies with
//! `ECDSA_P256_SHA256_ASN1` (and the store's redeem with a pinned `attest_keys`). No real YubiKey is touched.

use iroh::SecretKey;
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};

use super::*;
use crate::attest::{statement, AttestKind, AttestPolicy, AttestRefusal, Attester, Signed};
use crate::pairing::{hex, Token};
use crate::roles::{Grants, Role};

fn a_statement() -> (iroh::EndpointId, Vec<u8>) {
    let client = SecretKey::generate().public();
    let gateway = SecretKey::generate().public();
    (client, statement(client, gateway, &Token::generate()))
}

fn attester(bus: &Rc<FakeBus>) -> PivAttester {
    PivAttester::with_bus(Box::new(Rc::clone(bus)))
}

/// The first failing test: the card signs SHA-256(statement) with slot 9d and the answer verifies in attest.rs, passes
/// a policy pinned to the card's key, rides the pairing stream's encoding and lands on a brain row.
#[test]
fn the_card_signs_the_statement_and_attest_verifies_it() {
    let (client, said) = a_statement();
    let card = FakeCard::signing(&said);
    let bus = FakeBus::with(&[&card]);
    let signed = attester(&bus).attest(&said).unwrap();
    assert_eq!(signed.kind, AttestKind::P256);
    assert_eq!(signed.public_key, card.public());
    assert!(signed.verifies(&said));
    assert!(
        !signed.verifies(&a_statement().1),
        "bound to this statement"
    );
    assert_eq!(Signed::decode(&signed.encode()), Some(signed.clone()));
    assert!(card.seen.borrow().contains(&0x87));

    let pinned = AttestPolicy {
        keys: vec![card.public()],
        ..AttestPolicy::sensitive()
    };
    let grants = Grants::for_role(Role::Brain);
    assert_eq!(
        pinned.check(Role::Brain, &grants, client, &said, Some(&signed)),
        Ok(())
    );
    let elsewhere = AttestPolicy {
        keys: vec![FakeCard::signing(&said).public()],
        ..AttestPolicy::sensitive()
    };
    assert_eq!(
        elsewhere.check(Role::Brain, &grants, client, &said, Some(&signed)),
        Err(AttestRefusal::NotPinned)
    );

    // Through the store: a brain invitation redeemed with the card's attestation, under the pinned policy.
    let store = Store::open(&scratch("piv-attest")).unwrap();
    let token = store.mint_as("brain", Role::Brain, grants, 1).unwrap();
    let key = SecretKey::generate().public();
    let gateway = SecretKey::generate().public();
    let said = statement(key, gateway, &token);
    let card = FakeCard::signing(&said);
    let bus = FakeBus::with(&[&card]);
    let signed = attester(&bus).attest(&said).unwrap();
    let pinned = AttestPolicy {
        keys: vec![card.public()],
        ..AttestPolicy::sensitive()
    };
    assert_eq!(
        store.redeem_with(&token, key, &said, Some(&signed), &pinned, 2),
        Ok("brain".to_string())
    );
    let row = store.row_of(key).unwrap().unwrap();
    let stored = row.attestation.expect("the row keeps its attestation");
    assert_eq!(stored.kind, AttestKind::P256);
    assert_eq!(stored.public_key, hex(&card.public()));
}

/// `custody attest`'s line is CommandAttester's protocol: `p256 <uncompressed key hex> <DER signature hex>`, and the
/// signature verifies with ring over the statement as read back from that line.
#[test]
fn the_answer_line_speaks_the_signer_program_protocol() {
    let (_, said) = a_statement();
    let card = FakeCard::signing(&said);
    let bus = FakeBus::with(&[&card]);
    let line = attester(&bus)
        .answer_line(&format!("{}\n", hex(&said)))
        .unwrap();
    let words: Vec<&str> = line.split(' ').collect();
    assert_eq!(words.len(), 3, "{line}");
    assert_eq!(words[0], "p256");
    assert_eq!(words[1].len(), 130);
    assert!(words[1].starts_with("04"));
    let public = unhex(words[1]).unwrap();
    let signature = unhex(words[2]).unwrap();
    assert_eq!(signature[0], 0x30, "a DER SEQUENCE");
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &public)
        .verify(&said, &signature)
        .unwrap();

    let err = attester(&bus).answer_line("not hex").unwrap_err();
    assert!(err.contains("not hex"), "{err}");
}

/// `--print-key`: the slot's public key in hex, as `[reach] attest_keys` takes it.
#[test]
fn print_key_reads_the_slot_key_for_attest_keys() {
    let card = FakeCard::signing(b"unused");
    let bus = FakeBus::with(&[&card]);
    let text = attester(&bus).public_key_hex().unwrap();
    assert_eq!(text, hex(&card.public()));
    assert_eq!(
        crate::attest::parse_keys(&text).unwrap(),
        vec![card.public()]
    );
    assert!(
        !card.seen.borrow().contains(&0x87),
        "reading the key signs nothing"
    );
}

/// Slot 9d signs pairing statements only: anything else is refused before a card is even listed.
#[test]
fn only_pairing_statements_are_signed() {
    let (_, said) = a_statement();
    let card = FakeCard::signing(&said);
    let bus = FakeBus::with(&[&card]);
    let mut forged = said.clone();
    forged[0] ^= 1;
    for not_a_statement in [&[0u8; 32][..], &said[..said.len() - 1], &forged[..]] {
        let err = attester(&bus).attest(not_a_statement).unwrap_err();
        assert!(
            err.contains("not a vulpine-reach pairing statement"),
            "{err}"
        );
    }
    assert!(card.seen.borrow().is_empty(), "the card was never asked");
}

/// The refusals: no card, two cards, an empty slot, a key that is not P-256, and a PIN or touch policy that would
/// prompt. None of them sends the card a GENERAL AUTHENTICATE.
#[test]
fn every_refusal_reads_plainly_and_never_asks_the_card_to_sign() {
    let (_, said) = a_statement();
    let refused = |cards: &[&Rc<FakeCard>]| {
        let bus = FakeBus::with(cards);
        let err = attester(&bus).attest(&said).unwrap_err();
        assert!(
            !err.contains("reach is off"),
            "an attester turns nothing off: {err}"
        );
        for card in cards {
            assert!(!card.seen.borrow().contains(&0x87), "{err}");
        }
        err
    };
    assert!(refused(&[]).contains("no YubiKey"));
    let (one, two) = (FakeCard::signing(&said), FakeCard::signing(&said));
    assert!(refused(&[&one, &two]).contains("more than one YubiKey"));
    assert!(refused(&[&FakeCard::empty()]).contains("slot 9d holds no key"));

    let p384 = FakeCard::signing(&said);
    p384.algorithm.set(0x14);
    assert!(refused(&[&p384]).contains("not ECC P-256"));
    let pin = FakeCard::signing(&said);
    pin.pin_policy.set(2);
    assert!(refused(&[&pin]).contains("PIN policy once"));
    let touch = FakeCard::signing(&said);
    touch.touch_policy.set(2);
    assert!(refused(&[&touch]).contains("touch policy always"));

    let bus = FakeBus::with(&[&pin]);
    assert!(
        attester(&bus).public_key_hex().is_err(),
        "--print-key refuses alike"
    );
}

/// A card that has no signing key behind its reported slot answers 0x6A80 (yubikit's "No key?"): read plainly.
#[test]
fn a_card_that_cannot_sign_reads_plainly() {
    let (_, said) = a_statement();
    let card = FakeCard::signing(&said);
    card.signer.borrow_mut().take();
    let bus = FakeBus::with(&[&card]);
    let err = attester(&bus).attest(&said).unwrap_err();
    assert!(
        err.contains("no key in slot 9d to sign with (status 6a80)"),
        "{err}"
    );
}

#[test]
fn the_sign_apdu_has_the_piv_layout() {
    let hash = [0xAB; 32];
    let apdu = super::super::piv_attest::sign_apdu(&hash);
    assert_eq!(
        &apdu[..11],
        &[0x00, 0x87, 0x11, 0x9D, 0x26, 0x7C, 0x24, 0x82, 0x00, 0x81, 0x20]
    );
    assert_eq!(&apdu[11..43], &hash);
    assert_eq!(apdu.len(), 44, "Le 00 closes it");
    assert_eq!(apdu[43], 0x00);
    assert_eq!(STATEMENT_LEN, crate::attest::ATTEST_DOMAIN.len() + 96);
    assert_eq!(BUILTIN_PIV, "builtin:piv");
}
