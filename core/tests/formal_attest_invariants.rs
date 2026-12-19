#![forbid(unsafe_code)]
#![cfg(feature = "attest")]

use reach_core::accept::Admission;
use reach_core::alpn::{self, TCP_ALPN, VOICE_ALPN, WS_ALPN};
use reach_core::attest::{
    parse_keys, statement, AttestKind, AttestPolicy, AttestRefusal, Signed, ATTEST_DOMAIN,
    MAX_ATTESTATION,
};
use reach_core::door::{
    self, Answer, Challenge, Pin, Pins, PinsFile, FINGERPRINT_BYTES, NONCE_BYTES,
};
use reach_core::door_link::Link;
use reach_core::hex::hex;
use reach_core::passkey::{self, base64url, Assertion};
use reach_core::roles::{Grants, Role};
use reach_core::wake::{self, Ask};
use reach_core::wake_bind::{self, Prove};
use reach_core::PeerId;
use ring::digest::{digest, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn next_u16(&mut self) -> u16 {
        self.next_u64() as u16
    }
    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }
    fn gen_bool(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }
    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u8()).collect()
    }
    fn bytes_range(&mut self, min_len: usize, span: usize) -> Vec<u8> {
        let len = min_len + self.gen_range(span);
        self.bytes(len)
    }
    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for slot in &mut out {
            *slot = self.next_u8();
        }
        out
    }
    fn peer_id(&mut self) -> PeerId {
        PeerId::from_bytes(self.array::<32>())
    }
    fn lower_hex(&mut self, byte_len: usize) -> String {
        hex(&self.bytes(byte_len))
    }
    fn pick<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        &slice[self.gen_range(slice.len())]
    }
    fn arbitrary_string(&mut self, max_len: usize) -> String {
        let raw = self.bytes_range(0, max_len + 1);
        String::from_utf8_lossy(&raw).into_owned()
    }
}

fn ed_key(seed: [u8; 32]) -> (Ed25519KeyPair, PeerId) {
    let pair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let peer = PeerId::from_bytes(pair.public_key().as_ref().try_into().unwrap());
    (pair, peer)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, bytes).as_ref());
    out
}

#[test]
fn prop_attest_signed_ed25519_and_policy_fail_closed() {
    let mut rng = Rng::new(0x0B_5F_F5_0B);
    for other in [
        door::DOMAIN,
        door::PINS_DOMAIN,
        wake::DOMAIN,
        wake_bind::PROVE_DOMAIN,
        wake_bind::BIND_DOMAIN,
    ] {
        assert!(!ATTEST_DOMAIN.starts_with(other) && !other.starts_with(ATTEST_DOMAIN));
    }

    for _ in 0..256 {
        let (attester, attester_id) = ed_key(rng.array::<32>());
        let client = rng.peer_id();
        let gateway = rng.peer_id();
        let token = rng.array::<32>();
        let stmt = statement(&client, &gateway, &token);
        let signed = Signed {
            kind: AttestKind::Ed25519,
            public_key: attester.public_key().as_ref().to_vec(),
            signature: attester.sign(&stmt).as_ref().to_vec(),
        };
        assert!(signed.verifies(&stmt));
        let wire = signed.encode();
        assert!(wire.len() <= MAX_ATTESTATION);
        assert_eq!(Signed::decode(&wire), Some(signed.clone()));

        let mut bad_stmt = stmt.clone();
        let stmt_idx = rng.gen_range(bad_stmt.len());
        bad_stmt[stmt_idx] ^= 1;
        assert!(!signed.verifies(&bad_stmt));

        let mut bad_sig = signed.clone();
        let sig_idx = rng.gen_range(bad_sig.signature.len());
        bad_sig.signature[sig_idx] ^= 1;
        assert!(!bad_sig.verifies(&stmt));

        let brain = Grants::for_role(Role::Brain);
        let policy = AttestPolicy::sensitive();
        assert_eq!(
            policy.check(Role::Brain, &brain, attester_id, &stmt, Some(&signed)),
            Err(AttestRefusal::Invalid)
        );
        if client != attester_id {
            // Nothing pinned refuses a sensitive row; a pin on the signer, or any_key, admits it.
            assert_eq!(
                policy.check(Role::Brain, &brain, client, &stmt, Some(&signed)),
                Err(AttestRefusal::NotPinned)
            );
            assert_eq!(
                AttestPolicy::unpinned().check(Role::Brain, &brain, client, &stmt, Some(&signed)),
                Ok(())
            );
            let pinned = AttestPolicy {
                keys: vec![signed.public_key.clone()],
                ..AttestPolicy::sensitive()
            };
            assert_eq!(
                pinned.check(Role::Brain, &brain, client, &stmt, Some(&signed)),
                Ok(())
            );
            assert_eq!(
                policy.check(Role::Brain, &brain, client, &stmt, None),
                Err(AttestRefusal::Needed)
            );
            let wrong_pin = AttestPolicy {
                keys: vec![rng.array::<32>().to_vec()],
                ..AttestPolicy::sensitive()
            };
            if wrong_pin.keys[0] != signed.public_key {
                assert_eq!(
                    wrong_pin.check(Role::Brain, &brain, client, &stmt, Some(&signed)),
                    Err(AttestRefusal::NotPinned)
                );
            }
        }

        let _ = Signed::decode(&rng.bytes_range(0, 160));
        let _ = parse_keys(&rng.arbitrary_string(150));
    }
}

#[test]
fn prop_door_decide_ed25519_and_pins_vouched_anti_replay() {
    let mut rng = Rng::new(0x0C_6A_A6_0C);
    let served: [&'static [u8]; 3] = [VOICE_ALPN, WS_ALPN, TCP_ALPN];
    let admit_all = |_: &PeerId, _: &[u8], _: &str| Admission::Admit;

    for _ in 0..256 {
        let (client_key, client_id) = ed_key(rng.array::<32>());
        let challenge = Challenge {
            nonce: rng.array::<NONCE_BYTES>(),
            fingerprint: rng.array::<FINGERPRINT_BYTES>(),
        };
        let alpn_word = *rng.pick(&["voice", "ws", "tcp"]);
        let service = if alpn_word == "tcp" { "ssh" } else { "" };
        let stmt = door::statement(&challenge, &client_id, alpn_word, service);
        let answer = Answer {
            peer: client_id,
            alpn: alpn_word.into(),
            service: service.into(),
            kind: door::proof::ED25519,
            proof: client_key.sign(&stmt).as_ref().to_vec(),
        };
        assert!(door::proves(&challenge, &answer));
        assert_eq!(
            door::decide(&admit_all, &served, &challenge, &answer),
            Ok(alpn::of_word(alpn_word).unwrap())
        );

        let mut replay_ch = challenge.clone();
        if rng.gen_bool() {
            replay_ch.nonce[rng.gen_range(NONCE_BYTES)] ^= 1;
        } else {
            replay_ch.fingerprint[rng.gen_range(FINGERPRINT_BYTES)] ^= 1;
        }
        assert!(!door::proves(&replay_ch, &answer));
        assert_eq!(
            door::decide(&admit_all, &served, &replay_ch, &answer).map_err(|v| v.reason),
            Err("proof".into())
        );

        let unserved_stmt = door::statement(&challenge, &client_id, "avatar", "");
        let unserved_ans = Answer {
            peer: client_id,
            alpn: "avatar".into(),
            service: String::new(),
            kind: door::proof::ED25519,
            proof: client_key.sign(&unserved_stmt).as_ref().to_vec(),
        };
        assert_eq!(
            door::decide(&admit_all, &served, &challenge, &unserved_ans).map_err(|v| v.reason),
            Err("protocol".into())
        );

        let (gw_key, gw_id) = ed_key(rng.array::<32>());
        let pins = Pins {
            gateway: gw_id,
            port: rng.next_u16().max(1),
            pins: vec![Pin {
                sha256: rng.array::<FINGERPRINT_BYTES>(),
                not_after: 1000 + rng.next_u64() % 10_000,
            }],
        };
        let sig = gw_key.sign(&pins.statement().unwrap()).as_ref().to_vec();
        let file = PinsFile::new(&pins, &sig);
        assert_eq!(file.vouched(&gw_id), Some(pins.clone()));
        assert_eq!(file.vouched(&client_id), None);
        let mut tampered = file.clone();
        tampered.port = tampered.port.wrapping_add(1).max(1);
        if tampered.port != file.port {
            assert_eq!(tampered.vouched(&gw_id), None);
        }
        let link = Link {
            pins,
            signature: sig,
            hosts: vec!["door.example.com".into()],
            rtc_port: None,
            token: None,
            passkey: None,
            relay: None,
        };
        assert!(link.vouched());
        let mut bad_link = link;
        bad_link.signature[rng.gen_range(64)] ^= 1;
        assert!(!bad_link.vouched());
    }
}

#[test]
fn prop_passkey_ecdsa_p256_verify_and_wake_verify_fail_closed() {
    let mut rng = Rng::new(0x0D_7B_B7_0D);
    let sys_rng = SystemRandom::new();
    let keys: Vec<EcdsaKeyPair> = (0..4)
        .map(|_| {
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &sys_rng).unwrap();
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &sys_rng)
                .unwrap()
        })
        .collect();

    let make_assertion =
        |key: &EcdsaKeyPair, rp_id: &str, origin: &str, stmt: &[u8], flags: u8| -> Assertion {
            let mut client_data =
                passkey::client_data_head(&base64url(&passkey::challenge_of(stmt)), origin);
            client_data.extend_from_slice(br#","crossOrigin":false}"#);
            let mut auth_data = sha256(rp_id.as_bytes()).to_vec();
            auth_data.push(flags);
            auth_data.extend_from_slice(&[0, 0, 0, 1]);
            let mut signed = auth_data.clone();
            signed.extend_from_slice(&sha256(&client_data));
            Assertion {
                point: key.public_key().as_ref().try_into().unwrap(),
                auth_data,
                client_data,
                signature: key.sign(&sys_rng, &signed).unwrap().as_ref().to_vec(),
            }
        };

    for i in 0..256 {
        let key = &keys[i % keys.len()];
        let other_key = &keys[(i + 1) % keys.len()];
        let rp_id = "door.example.com";
        let origin = "https://door.example.com";
        let verify_req = rng.gen_bool();
        let rule = passkey::Rule {
            point: key.public_key().as_ref().try_into().unwrap(),
            rp_id: rp_id.into(),
            origin: origin.into(),
            verify: verify_req,
        };
        let flags = passkey::flag::PRESENT
            | if verify_req {
                passkey::flag::VERIFIED
            } else {
                0
            };
        let stmt = rng.bytes_range(32, 64);
        let good = make_assertion(key, rp_id, origin, &stmt, flags);
        assert_eq!(passkey::verify(&rule, &stmt, &good), Ok(flags));

        let mut other_stmt = stmt.clone();
        let stmt_idx = rng.gen_range(other_stmt.len());
        other_stmt[stmt_idx] ^= 1;
        assert_eq!(
            passkey::verify(&rule, &other_stmt, &good),
            Err(passkey::Refused::ClientData)
        );
        let spoof = make_assertion(
            key,
            rp_id,
            "https://door.example.com.attacker.example",
            &stmt,
            flags,
        );
        assert_eq!(
            passkey::verify(&rule, &stmt, &spoof),
            Err(passkey::Refused::ClientData)
        );
        let wrong_rp = make_assertion(key, "other.example.com", origin, &stmt, flags);
        assert_eq!(
            passkey::verify(&rule, &stmt, &wrong_rp),
            Err(passkey::Refused::Site)
        );
        let no_up = make_assertion(key, rp_id, origin, &stmt, 0);
        assert_eq!(
            passkey::verify(&rule, &stmt, &no_up),
            Err(passkey::Refused::Presence)
        );
        if verify_req {
            let touch_only = make_assertion(key, rp_id, origin, &stmt, passkey::flag::PRESENT);
            assert_eq!(
                passkey::verify(&rule, &stmt, &touch_only),
                Err(passkey::Refused::Verification)
            );
        }
        let other_assertion = make_assertion(other_key, rp_id, origin, &stmt, flags);
        assert_eq!(
            passkey::verify(&rule, &stmt, &other_assertion),
            Err(passkey::Refused::Key)
        );

        let (ed, ed_id) = ed_key(rng.array::<32>());
        let ask = Ask {
            kind: "reply".into(),
            sent_at_ms: rng.next_u64(),
            keep_s: 10,
            token: rng.lower_hex(32),
            environment: None,
            bundle_id: None,
        };
        let ask_stmt = ask.statement().unwrap();
        let ask_sig = ed.sign(&ask_stmt);
        assert!(wake::verify(&ed_id, &ask_stmt, ask_sig.as_ref()));
        let prove_stmt = Prove {
            sent_at_ms: ask.sent_at_ms,
            alert_token: ask.token,
            environment: None,
            bundle_id: None,
        }
        .statement()
        .unwrap();
        assert!(!wake::verify(&ed_id, &prove_stmt, ask_sig.as_ref()));
    }
}
