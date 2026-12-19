//! The `yk-piv` sealer's proof against a fake YubiKey PIV applet behind [`PivCard`]: the
//! fake answers the same APDUs a real card does (SELECT, GET METADATA, GENERAL AUTHENTICATE, GET ATTESTATION, GET DATA,
//! GET RESPONSE), so the codec is under test too. No real YubiKey, reader or PC/SC call is touched.
//!
//! The status words are a real card's (YubiKey 5 series, firmware 5.7; the codes as yubikit 5.9.0's `piv.py` and
//! ykman's `piv` CLI read them): GET METADATA of an empty key slot is 0x6A88 REFERENCE DATA NOT FOUND (a real card
//! answers exactly that, where this fake once said 0x6A82); GET ATTESTATION of an empty slot is 0x6A88
//! too; GENERAL AUTHENTICATE with no key in the slot is 0x6A80 INCORRECT PARAMETERS and with an unmet PIN policy 0x6982
//! SECURITY CONDITION NOT SATISFIED; GET DATA of an absent object is 0x6A82 FILE NOT FOUND; an unknown INS is 0x6D00.
//!
//! ring keeps no static P-256 private key, so the fake card's 9d private key is one-shot: each fake answers ONE ECDH
//! (the seal side's ECDH runs on the host against the card's public key, so a seal then one unseal is exactly one).

use std::cell::{Cell, RefCell};
use std::fs;
use std::rc::Rc;

use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

use super::*;
use crate::custody::{CustodyError, SealerKind, SEALED_FILE};
use crate::pairing::tests::scratch;
use crate::pairing::{unhex, Store};

/// A fake PIV applet.
struct FakeCard {
    key: RefCell<Option<EphemeralPrivateKey>>,
    public: RefCell<Option<Vec<u8>>>,
    algorithm: Cell<u8>,
    pin_policy: Cell<u8>,
    touch_policy: Cell<u8>,
    default_management_key: Cell<bool>,
    /// What GET METADATA answers for an empty 9d slot: 0x6A88 as a real card does (0x6A82 to prove the older reading).
    empty_slot_sw: Cell<u16>,
    /// False: the f9 attestation intermediate object is absent (GET DATA answers 0x6A82).
    has_intermediate: Cell<bool>,
    /// When set, responses longer than this come back in pieces behind SW 61xx (GET RESPONSE).
    chunk: Cell<Option<usize>>,
    pending: RefCell<Vec<u8>>,
    /// Every INS the card was sent, in order.
    seen: RefCell<Vec<u8>>,
    /// A signing 9d key (the attester's proof) and the one statement the test expects it to be asked about: ring
    /// signs messages, not digests, so the fake checks the card got exactly SHA-256(statement) and signs that statement.
    signer: RefCell<Option<(EcdsaKeyPair, Vec<u8>)>>,
}

impl FakeCard {
    fn empty() -> Rc<Self> {
        Rc::new(FakeCard {
            key: RefCell::new(None),
            public: RefCell::new(None),
            algorithm: Cell::new(ALG_ECCP256),
            pin_policy: Cell::new(PIN_NEVER),
            touch_policy: Cell::new(TOUCH_NEVER),
            default_management_key: Cell::new(true),
            empty_slot_sw: Cell::new(0x6A88),
            has_intermediate: Cell::new(true),
            chunk: Cell::new(None),
            pending: RefCell::new(Vec::new()),
            seen: RefCell::new(Vec::new()),
            signer: RefCell::new(None),
        })
    }

    /// A card whose 9d slot holds a P-256 key that signs (and only expects `statement`).
    fn signing(statement: &[u8]) -> Rc<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let card = Self::empty();
        *card.public.borrow_mut() = Some(pair.public_key().as_ref().to_vec());
        *card.signer.borrow_mut() = Some((pair, statement.to_vec()));
        card
    }

    /// GENERAL AUTHENTICATE as a signature: `7C 24 82 00 81 20 <digest>`, answered `7C { 82 <DER signature> }`.
    fn sign(&self, body: &[u8]) -> Vec<u8> {
        assert_eq!(&body[..6], &[0x7C, 0x24, 0x82, 0x00, 0x81, 0x20]);
        if self.pin_policy.get() != PIN_NEVER || self.touch_policy.get() > TOUCH_NEVER {
            return self.reply(Vec::new(), 0x6982);
        }
        let signer = self.signer.borrow();
        let Some((pair, statement)) = signer.as_ref() else {
            return self.reply(Vec::new(), 0x6A80);
        };
        let expected = ring::digest::digest(&ring::digest::SHA256, statement);
        assert_eq!(
            &body[6..],
            expected.as_ref(),
            "the card is sent SHA-256(statement)"
        );
        let sig = pair.sign(&SystemRandom::new(), statement).unwrap();
        let mut inner = vec![0x82, sig.as_ref().len() as u8];
        inner.extend_from_slice(sig.as_ref());
        let mut out = vec![0x7C, inner.len() as u8];
        out.extend_from_slice(&inner);
        self.reply(out, 0x9000)
    }

    /// A card whose 9d slot holds a conforming P-256 key.
    fn enrolled() -> Rc<Self> {
        let card = Self::empty();
        card.generate();
        card
    }

    /// What `ykman piv keys generate` does to the slot: a fresh key (the old one is gone).
    fn generate(&self) {
        let key = EphemeralPrivateKey::generate(&ECDH_P256, &SystemRandom::new()).unwrap();
        *self.public.borrow_mut() = Some(key.compute_public_key().unwrap().as_ref().to_vec());
        *self.key.borrow_mut() = Some(key);
    }

    fn public(&self) -> Vec<u8> {
        self.public.borrow().clone().unwrap()
    }

    fn reply(&self, mut data: Vec<u8>, sw: u16) -> Vec<u8> {
        if let Some(chunk) = self.chunk.get() {
            if data.len() > chunk {
                let rest = data.split_off(chunk);
                let left = rest.len().min(255) as u8;
                *self.pending.borrow_mut() = rest;
                data.extend_from_slice(&[0x61, left]);
                return data;
            }
        }
        data.extend_from_slice(&sw.to_be_bytes());
        data
    }

    fn answer(&self, apdu: &[u8]) -> Vec<u8> {
        let (ins, p1, p2) = (apdu[1], apdu[2], apdu[3]);
        self.seen.borrow_mut().push(ins);
        let body = if apdu.len() > 5 {
            &apdu[5..5 + apdu[4] as usize]
        } else {
            &[][..]
        };
        match ins {
            0xA4 => {
                assert_eq!(body, PIV_AID, "SELECT names the PIV applet");
                self.reply(Vec::new(), 0x9000)
            }
            0xC0 => {
                let rest = std::mem::take(&mut *self.pending.borrow_mut());
                self.reply(rest, 0x9000)
            }
            0xF7 if p2 == SLOT_MANAGEMENT_KEY => {
                let default = u8::from(self.default_management_key.get());
                self.reply(
                    vec![
                        0x01, 0x01, 0x0A, 0x02, 0x02, 0x00, 0x01, 0x05, 0x01, default,
                    ],
                    0x9000,
                )
            }
            0xF7 if p2 == SLOT_KEY_MANAGEMENT => match self.public.borrow().as_ref() {
                None => self.reply(Vec::new(), self.empty_slot_sw.get()),
                Some(public) => {
                    let mut out = vec![0x01, 0x01, self.algorithm.get()];
                    out.extend_from_slice(&[
                        0x02,
                        0x02,
                        self.pin_policy.get(),
                        self.touch_policy.get(),
                    ]);
                    out.extend_from_slice(&[0x03, 0x01, 0x01, 0x04, 0x43, 0x86, 0x41]);
                    out.extend_from_slice(public);
                    self.reply(out, 0x9000)
                }
            },
            0x87 if body.get(4) == Some(&0x81) => {
                assert_eq!((p1, p2), (ALG_ECCP256, SLOT_KEY_MANAGEMENT));
                self.sign(body)
            }
            0x87 => {
                assert_eq!((p1, p2), (ALG_ECCP256, SLOT_KEY_MANAGEMENT));
                assert_eq!(&body[..6], &[0x7C, 0x45, 0x82, 0x00, 0x85, 0x41]);
                if self.public.borrow().is_none() {
                    return self.reply(Vec::new(), 0x6A80);
                }
                if self.pin_policy.get() != PIN_NEVER {
                    return self.reply(Vec::new(), 0x6982);
                }
                let Some(key) = self.key.borrow_mut().take() else {
                    return self.reply(Vec::new(), 0x6F00);
                };
                let peer = UnparsedPublicKey::new(&ECDH_P256, body[6..].to_vec());
                let shared = agree_ephemeral(key, &peer, |s| s.to_vec()).unwrap();
                let mut out = vec![0x7C, 0x22, 0x82, 0x20];
                out.extend_from_slice(&shared);
                self.reply(out, 0x9000)
            }
            0xF9 => {
                assert_eq!(p1, SLOT_KEY_MANAGEMENT);
                let Some(public) = self.public.borrow().clone() else {
                    return self.reply(Vec::new(), 0x6A88);
                };
                // A stand-in certificate: a DER SEQUENCE whose body holds the attested public key.
                let mut out = vec![0x30, 0x81, 0x45, 0x05, 0x00];
                out.push(0x04);
                out.push(0x41);
                out.extend_from_slice(&public);
                self.reply(out, 0x9000)
            }
            0xCB => {
                assert_eq!(
                    body,
                    [0x5C, 0x03, 0x5F, 0xFF, 0x01],
                    "GET DATA asks for the f9 object"
                );
                if !self.has_intermediate.get() {
                    return self.reply(Vec::new(), 0x6A82);
                }
                let cert = [0x30, 0x03, 0x02, 0x01, 0x07];
                let mut inner = vec![0x70, cert.len() as u8];
                inner.extend_from_slice(&cert);
                inner.extend_from_slice(&[0x71, 0x01, 0x00, 0xFE, 0x00]);
                let mut out = vec![0x53, inner.len() as u8];
                out.extend_from_slice(&inner);
                self.reply(out, 0x9000)
            }
            _ => self.reply(Vec::new(), 0x6D00),
        }
    }
}

struct Handle(Rc<FakeCard>);

impl PivCard for Handle {
    fn transmit(&self, apdu: &[u8]) -> Result<Vec<u8>, String> {
        Ok(self.0.answer(apdu))
    }
}

/// The fake reader set: the cards plugged in now.
#[derive(Default)]
struct FakeBus {
    cards: RefCell<Vec<Rc<FakeCard>>>,
}

impl FakeBus {
    fn with(cards: &[&Rc<FakeCard>]) -> Rc<Self> {
        Rc::new(FakeBus {
            cards: RefCell::new(cards.iter().map(|c| Rc::clone(c)).collect()),
        })
    }

    fn pull(&self) {
        self.cards.borrow_mut().clear();
    }

    fn plug(&self, card: &Rc<FakeCard>) {
        self.cards.borrow_mut().push(Rc::clone(card));
    }
}

impl PivBus for Rc<FakeBus> {
    fn cards(&self) -> Result<Vec<Box<dyn PivCard + '_>>, CustodyError> {
        Ok(self
            .cards
            .borrow()
            .iter()
            .map(|c| Box::new(Handle(Rc::clone(c))) as Box<dyn PivCard>)
            .collect())
    }
}

fn sealer(bus: &Rc<FakeBus>) -> YkPiv {
    YkPiv::with_bus(Box::new(Rc::clone(bus)))
}

/// The first failing test: sealed under the fake card, the key unseals; with the card pulled it reads Absent, the
/// error `serve` turns into exit 78 (the kill switch).
#[test]
fn a_pulled_card_reads_absent() {
    let store = Store::open(&scratch("piv-pull")).unwrap();
    let card = FakeCard::enrolled();
    let bus = FakeBus::with(&[&card]);
    let piv = sealer(&bus);
    assert_eq!(piv.word(), "yk-piv");
    assert_eq!(SealerKind::from_word("yk-piv"), Some(SealerKind::YkPiv));
    let sealed = store.seal_fresh(&piv).unwrap();
    let text = fs::read_to_string(store.dir().join(SEALED_FILE)).unwrap();
    assert!(text.contains("\"sealer\": \"yk-piv\""), "{text}");

    let key = store.unseal(&piv).unwrap();
    assert_eq!(key.public(), sealed.endpoint_id);

    bus.pull();
    match store.unseal(&piv) {
        Err(CustodyError::Absent(why)) => assert!(why.contains("no YubiKey"), "{why}"),
        other => panic!("expected absent, got {other:?}"),
    }
    assert_eq!(crate::custody::EX_CONFIG, 78);
}

#[test]
fn another_card_or_a_regenerated_slot_reads_wrong_key() {
    let store = Store::open(&scratch("piv-wrong")).unwrap();
    let card = FakeCard::enrolled();
    let bus = FakeBus::with(&[&card]);
    let piv = sealer(&bus);
    store.seal_fresh(&piv).unwrap();

    // Another YubiKey: its 9d key is not the one the envelope names, and the card is never asked for an ECDH.
    bus.pull();
    let other = FakeCard::enrolled();
    bus.plug(&other);
    assert!(matches!(store.unseal(&piv), Err(CustodyError::WrongKey)));
    assert!(!other.seen.borrow().contains(&0x87));

    // The same YubiKey with its 9d slot regenerated.
    bus.pull();
    card.generate();
    bus.plug(&card);
    assert!(matches!(store.unseal(&piv), Err(CustodyError::WrongKey)));

    // With the right card among others, the right one answers.
    let third = FakeCard::enrolled();
    let store2 = Store::open(&scratch("piv-many")).unwrap();
    let bus2 = FakeBus::with(&[&third]);
    let piv2 = sealer(&bus2);
    let sealed = store2.seal_fresh(&piv2).unwrap();
    bus2.pull();
    bus2.plug(&FakeCard::enrolled());
    bus2.plug(&third);
    assert_eq!(store2.unseal(&piv2).unwrap().public(), sealed.endpoint_id);
}

#[test]
fn the_reference_names_the_slot_and_the_key_fingerprint_but_no_serial() {
    let card = FakeCard::enrolled();
    let bus = FakeBus::with(&[&card]);
    let (reference, secret) = sealer(&bus).enroll().unwrap();
    assert_eq!(secret.len(), 32);
    let parsed = Reference::parse(&reference).unwrap();
    assert_eq!(parsed.slot, SLOT_KEY_MANAGEMENT);
    assert_eq!(parsed.algorithm, ALG_ECCP256);
    assert_eq!(parsed.fingerprint, fingerprint(&card.public()));
    assert_eq!(parsed.ephemeral.len(), POINT_LEN);
    assert_eq!(parsed.ephemeral[0], 0x04);
    assert_eq!(reference.len(), 3 + FINGERPRINT_LEN + POINT_LEN);
    // The card's own public key is not stored, only its fingerprint.
    assert!(!reference
        .windows(POINT_LEN)
        .any(|w| w == card.public().as_slice()));
    // A short or foreign reference is a corrupt envelope, never a card call.
    assert!(Reference::parse(&reference[..10]).is_none());
    let mut foreign = reference.clone();
    foreign[0] = 9;
    assert!(Reference::parse(&foreign).is_none());
}

#[test]
fn a_key_that_wants_a_pin_or_an_empty_slot_is_refused_at_seal() {
    let card = FakeCard::enrolled();
    card.pin_policy.set(2);
    let bus = FakeBus::with(&[&card]);
    match sealer(&bus).enroll() {
        Err(CustodyError::Absent(why)) => assert!(why.contains("PIN policy"), "{why}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    let empty = FakeCard::empty();
    let bus = FakeBus::with(&[&empty]);
    match sealer(&bus).enroll() {
        Err(CustodyError::Absent(why)) => assert!(why.contains("enrol-piv"), "{why}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    let rsa = FakeCard::enrolled();
    rsa.algorithm.set(0x07);
    let bus = FakeBus::with(&[&rsa]);
    assert!(matches!(
        sealer(&bus).enroll(),
        Err(CustodyError::Absent(_))
    ));
}

#[test]
fn two_cards_at_seal_are_refused_and_none_reads_absent() {
    let bus = FakeBus::with(&[&FakeCard::enrolled(), &FakeCard::enrolled()]);
    match sealer(&bus).enroll() {
        Err(CustodyError::Absent(why)) => assert!(why.contains("more than one"), "{why}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    let bus = FakeBus::with(&[]);
    assert!(matches!(
        sealer(&bus).enroll(),
        Err(CustodyError::Absent(_))
    ));
}

#[test]
fn long_answers_arrive_through_get_response() {
    let store = Store::open(&scratch("piv-chunk")).unwrap();
    let card = FakeCard::enrolled();
    card.chunk.set(Some(16));
    let bus = FakeBus::with(&[&card]);
    let piv = sealer(&bus);
    let sealed = store.seal_fresh(&piv).unwrap();
    assert_eq!(store.unseal(&piv).unwrap().public(), sealed.endpoint_id);
    assert!(card.seen.borrow().contains(&0xC0));
}

#[test]
fn the_ecdh_apdu_has_the_piv_layout() {
    let point = [0x04u8; POINT_LEN];
    let apdu = ecdh_apdu(SLOT_KEY_MANAGEMENT, &point);
    assert_eq!(
        &apdu[..12],
        &[0x00, 0x87, 0x11, 0x9D, 0x47, 0x7C, 0x45, 0x82, 0x00, 0x85, 0x41, 0x04]
    );
    assert_eq!(apdu.len(), 5 + 0x47 + 1);
    assert_eq!(apdu[apdu.len() - 1], 0x00, "Le asks for the whole answer");
    // BER lengths: one byte, 0x81 and 0x82 forms.
    assert_eq!(
        tlvs(&[0x01, 0x01, 0x11]).unwrap(),
        vec![(0x01, &[0x11][..])]
    );
    let long = [vec![0x53, 0x81, 0x80], vec![0u8; 0x80]].concat();
    assert_eq!(tlvs(&long).unwrap()[0].1.len(), 0x80);
    let longer = [vec![0x53, 0x82, 0x01, 0x00], vec![0u8; 0x100]].concat();
    assert_eq!(tlvs(&longer).unwrap()[0].1.len(), 0x100);
    assert!(tlvs(&[0x53, 0x05, 0x00]).is_none(), "a length past the end");
}

/// The enrollment's key generator, faked: what `ykman piv keys generate` would do to the card.
struct FakeGen {
    card: Rc<FakeCard>,
    calls: Cell<usize>,
}

impl PivKeyGen for FakeGen {
    fn generate(&self) -> Result<(), String> {
        self.calls.set(self.calls.get() + 1);
        self.card.generate();
        Ok(())
    }
}

#[test]
fn enrol_generates_only_with_the_default_management_key() {
    let store = Store::open(&scratch("piv-enrol")).unwrap();
    let card = FakeCard::empty();
    let bus = FakeBus::with(&[&card]);
    let gen = FakeGen {
        card: Rc::clone(&card),
        calls: Cell::new(0),
    };
    let done = enrol_piv(&bus, &gen, &store).unwrap();
    assert!(done.generated && done.key_in_attestation);
    assert_eq!(gen.calls.get(), 1);
    let record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(store.dir().join(ENROLMENT_FILE)).unwrap())
            .unwrap();
    assert_eq!(record["slot"], "9d");
    assert_eq!(record["pin_policy"], "never");
    assert_eq!(record["touch_policy"], "never");
    assert_eq!(
        unhex(record["public_key_sha256"].as_str().unwrap()).unwrap(),
        fingerprint(&card.public()).to_vec()
    );
    assert!(record["attestation_der"].as_str().unwrap().len() > 100);
    assert_eq!(record["intermediate_der"], "3003020107");
    assert_eq!(record["key_in_attestation"], true);

    // A changed management key: refused, and nothing is generated.
    let store = Store::open(&scratch("piv-enrol-mgmt")).unwrap();
    let card = FakeCard::empty();
    card.default_management_key.set(false);
    let bus = FakeBus::with(&[&card]);
    let gen = FakeGen {
        card: Rc::clone(&card),
        calls: Cell::new(0),
    };
    let err = enrol_piv(&bus, &gen, &store).unwrap_err();
    assert!(err.contains("not the factory default"), "{err}");
    assert_eq!(gen.calls.get(), 0);
    assert!(!store.dir().join(ENROLMENT_FILE).exists());
}

#[test]
fn enrol_reuses_a_conforming_key_and_never_overwrites_another() {
    let store = Store::open(&scratch("piv-reuse")).unwrap();
    let card = FakeCard::enrolled();
    card.default_management_key.set(false);
    let bus = FakeBus::with(&[&card]);
    let gen = FakeGen {
        card: Rc::clone(&card),
        calls: Cell::new(0),
    };
    let done = enrol_piv(&bus, &gen, &store).unwrap();
    assert!(!done.generated);
    assert_eq!(gen.calls.get(), 0);

    // A 9d key with another PIN policy (macOS smart-card login, say) is never overwritten.
    let store = Store::open(&scratch("piv-occupied")).unwrap();
    let card = FakeCard::enrolled();
    card.pin_policy.set(2);
    let bus = FakeBus::with(&[&card]);
    let gen = FakeGen {
        card: Rc::clone(&card),
        calls: Cell::new(0),
    };
    let err = enrol_piv(&bus, &gen, &store).unwrap_err();
    assert!(err.contains("already holds a key"), "{err}");
    assert_eq!(gen.calls.get(), 0);
    assert!(
        !card.seen.borrow().contains(&0x87),
        "enrollment never runs an ECDH"
    );
}

#[test]
fn the_plan_names_every_step_and_no_reset() {
    let plan = enrol_plan(std::path::Path::new("/opt/homebrew/bin/ykman"));
    let text = plan.join("\n");
    assert!(text.contains(
        "/opt/homebrew/bin/ykman piv keys generate --algorithm ECCP256 --pin-policy NEVER --touch-policy NEVER"
    ));
    assert!(text.contains(" 9d -"));
    assert!(text.contains(ENROLMENT_FILE));
    for word in [
        "reset",
        "change-pin",
        "change-puk",
        "change-management-key",
        " otp ",
        " fido ",
        " oath ",
        " openpgp ",
    ] {
        assert!(
            !text.contains(&format!("ykman{word}")) && !text.contains(&format!("piv {word}")),
            "{word}"
        );
    }
}

#[test]
fn the_doctor_reads_the_card_and_the_envelope() {
    let store = Store::open(&scratch("piv-doctor")).unwrap();
    let card = FakeCard::enrolled();
    let bus = FakeBus::with(&[&card]);
    let piv = sealer(&bus);
    store.seal_fresh(&piv).unwrap();
    let report = doctor(&bus, &store);
    let text = report.lines.join("\n");
    assert!(report.ok, "{text}");
    assert!(text.contains("card: 1 YubiKey PIV card answers"), "{text}");
    assert!(
        text.contains("slot 9d: ECCP256 pin=never touch=never origin=generated"),
        "{text}"
    );
    assert!(
        text.contains("envelope: sealed under yk-piv; this card's 9d key matches it"),
        "{text}"
    );
    assert!(
        !card.seen.borrow().contains(&0x87),
        "the doctor never runs an ECDH"
    );

    card.generate();
    let report = doctor(&bus, &store);
    assert!(!report.ok);
    assert!(
        report.lines.join("\n").contains("does not match"),
        "{:?}",
        report.lines
    );
    bus.pull();
    let report = doctor(&bus, &store);
    assert!(!report.ok);
    assert!(
        report.lines.join("\n").contains("card: absent"),
        "{:?}",
        report.lines
    );
}

/// A firmware 5.7 card: an empty 9d answers GET METADATA with 0x6A88, and both the doctor and the
/// enrollment must read that as empty (the doctor's `slot 9d: empty` line; enrollment goes on to the management-key check
/// and generates). 0x6A82, the code this crate once expected, still means empty.
#[test]
fn an_empty_slot_reads_empty_under_either_not_found_code() {
    for sw in [0x6A88u16, 0x6A82] {
        let store = Store::open(&scratch(&format!("piv-empty-{sw:04x}"))).unwrap();
        let card = FakeCard::empty();
        card.empty_slot_sw.set(sw);
        let bus = FakeBus::with(&[&card]);
        let report = doctor(&bus, &store);
        let text = report.lines.join("\n");
        assert!(!report.ok, "{text}");
        assert!(
            text.contains("slot 9d: empty (run `vulpine-reach custody enrol-piv`)"),
            "{sw:04x}: {text}"
        );
        assert!(!text.contains("unreadable"), "{sw:04x}: {text}");
        assert!(
            text.contains("management key: factory default"),
            "{sw:04x}: {text}"
        );

        // A changed management key: enrollment got past step 1 and stops at step 2, nothing generated.
        card.default_management_key.set(false);
        let gen = FakeGen {
            card: Rc::clone(&card),
            calls: Cell::new(0),
        };
        let err = enrol_piv(&bus, &gen, &store).unwrap_err();
        assert!(err.contains("not the factory default"), "{sw:04x}: {err}");
        assert_eq!(gen.calls.get(), 0);

        // The default key: enrollment generates and records.
        card.default_management_key.set(true);
        let done = enrol_piv(&bus, &gen, &store).unwrap();
        assert!(done.generated && done.key_in_attestation, "{sw:04x}");
        assert_eq!(gen.calls.get(), 1);
        let report = doctor(&bus, &store);
        assert!(
            report
                .lines
                .join("\n")
                .contains("slot 9d: ECCP256 pin=never touch=never"),
            "{:?}",
            report.lines
        );
    }

    // The seal side reads an empty slot as "enrol first", never as a card fault.
    let empty = FakeCard::empty();
    let bus = FakeBus::with(&[&empty]);
    match sealer(&bus).enroll() {
        Err(CustodyError::Absent(why)) => assert!(why.contains("holds no key"), "{why}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The other refusals a real card gives, worded for the operator: no key for the ECDH (0x6A80), no f9 object (0x6A82).
#[test]
fn the_other_real_card_refusals_read_plainly() {
    let card = FakeCard::empty();
    let peer = [0x04u8; POINT_LEN];
    match card_ecdh(&Handle(Rc::clone(&card)), SLOT_KEY_MANAGEMENT, &peer) {
        Err(CustodyError::Absent(why)) => assert!(why.contains("no key in slot 9d"), "{why}"),
        other => panic!("expected a refusal, got {other:?}"),
    }

    let store = Store::open(&scratch("piv-no-f9")).unwrap();
    let card = FakeCard::enrolled();
    card.has_intermediate.set(false);
    let bus = FakeBus::with(&[&card]);
    let gen = FakeGen {
        card: Rc::clone(&card),
        calls: Cell::new(0),
    };
    let err = enrol_piv(&bus, &gen, &store).unwrap_err();
    assert!(err.contains("no f9 attestation certificate"), "{err}");
    assert!(!store.dir().join(ENROLMENT_FILE).exists());
}

#[path = "custody_piv_attest_tests.rs"]
mod attest_tests;
