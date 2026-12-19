//! The delegation record's and replay store's rules, offline (the wire is proved in tests/delegate.rs).

use super::*;

const NOW: u64 = 1_800_000_000;

fn gateway() -> EndpointId {
    SecretKey::generate().public()
}

fn ledger() -> Ledger {
    Ledger::new(NOW - 10, Duration::from_secs(MAX_LIVE_SECS))
}

fn minted(signer: &SecretKey, audience: EndpointId) -> Delegated {
    delegate_at(
        signer,
        audience,
        Proto::Tcp,
        Some("ssh"),
        DEFAULT_TTL_SECS,
        NOW,
    )
    .unwrap()
}

#[test]
fn the_record_is_fixed_layout_and_round_trips() {
    let signer = SecretKey::generate();
    let audience = gateway();
    let d = minted(&signer, audience);
    let bytes = d.signed.encode();
    assert!(bytes.starts_with(DELEGATE_DOMAIN));
    assert!(bytes.len() <= MAX_MESSAGE);
    let back = SignedDelegation::decode(&bytes).unwrap();
    assert_eq!(back, d.signed);
    assert!(back.verifies());
    assert_eq!(back.record.ephemeral, d.key.public());
    assert_eq!(back.record.not_after - back.record.issued_at, 300);
    // Trailing or missing bytes are not one record.
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(SignedDelegation::decode(&longer).is_none());
    assert!(SignedDelegation::decode(&bytes[..bytes.len() - 1]).is_none());
    // Debug never shows a key, a nonce or a signature.
    let debug = format!("{d:?}");
    assert!(!debug.contains(&signer.public().to_string()));
    assert!(!debug.contains(&d.key.public().to_string()));
    assert!(!debug.contains("nonce"));
}

#[test]
fn a_changed_byte_breaks_the_signature() {
    let signer = SecretKey::generate();
    let mut d = minted(&signer, gateway()).signed;
    d.record.not_after += 3000;
    assert!(!d.verifies());
    let mut other = minted(&signer, gateway()).signed;
    other.record.service = Some("git".into());
    assert!(!other.verifies());
}

#[test]
fn minting_holds_the_lifetime_and_service_rules() {
    let signer = SecretKey::generate();
    let g = gateway();
    for ttl in [0, MAX_TTL_SECS + 1] {
        assert!(delegate_at(&signer, g, Proto::Ws, None, ttl, NOW).is_err());
    }
    assert!(delegate_at(&signer, g, Proto::Ws, None, MAX_TTL_SECS, NOW).is_ok());
    assert!(delegate_at(&signer, g, Proto::Ws, Some("echo"), 300, NOW).is_err());
    assert!(delegate_at(&signer, g, Proto::Quic, None, 300, NOW).is_err());
    assert!(delegate_at(&signer, g, Proto::Quic, Some("a b"), 300, NOW).is_err());
    let a = minted(&signer, g).signed.record;
    let b = minted(&signer, g).signed.record;
    assert_ne!(a.nonce, b.nonce);
    assert_ne!(a.ephemeral, b.ephemeral);
}

#[test]
fn targets_parse_to_a_protocol_and_one_service() {
    assert_eq!(parse_target("ws").unwrap(), (Proto::Ws, None));
    assert_eq!(parse_target("relay").unwrap(), (Proto::Relay, None));
    assert_eq!(
        parse_target("tcp:ssh").unwrap(),
        (Proto::Tcp, Some("ssh".into()))
    );
    assert_eq!(
        parse_target("quic:echo").unwrap(),
        (Proto::Quic, Some("echo".into()))
    );
    for bad in ["tcp", "quic", "brain", "tcp:", "tcp:a b", "acp"] {
        assert!(parse_target(bad).is_err(), "{bad}");
    }
}

#[test]
fn a_valid_delegation_is_admitted_once_and_counted() {
    let signer = SecretKey::generate();
    let audience = gateway();
    let d = minted(&signer, audience);
    let ledger = ledger();
    ledger
        .accept(&d.signed, d.key.public(), audience, NOW, |_| Ok(()))
        .unwrap();
    assert_eq!(ledger.counts(NOW)[&signer.public()], 1);
    assert_eq!(ledger.signers(NOW), vec![signer.public()]);
    // The same record again: the nonce (and the key) are spent.
    assert_eq!(
        ledger.accept(&d.signed, d.key.public(), audience, NOW, |_| Ok(())),
        Err(Refusal::Replayed)
    );
}

#[test]
fn every_refusal_has_its_own_word() {
    let signer = SecretKey::generate();
    let audience = gateway();
    let ledger = ledger();
    let check = |d: &Delegated, remote: EndpointId, aud: EndpointId, now: u64| {
        ledger.accept(&d.signed, remote, aud, now, |_| Ok(()))
    };
    let d = minted(&signer, audience);
    assert_eq!(
        check(&d, SecretKey::generate().public(), audience, NOW),
        Err(Refusal::Key)
    );
    assert_eq!(
        check(&d, d.key.public(), gateway(), NOW),
        Err(Refusal::Audience)
    );
    let mut forged = minted(&signer, audience);
    forged.signed.record.service = Some("git".into());
    assert_eq!(
        check(&forged, forged.key.public(), audience, NOW),
        Err(Refusal::Signature)
    );
    // Expired beyond the skew, early beyond the skew.
    let old = minted(&signer, audience);
    let late = old.signed.record.not_after + SKEW_SECS + 1;
    assert_eq!(
        check(&old, old.key.public(), audience, late),
        Err(Refusal::Expired)
    );
    let early = delegate_at(&signer, audience, Proto::Ws, None, 300, NOW + SKEW_SECS + 5).unwrap();
    assert_eq!(
        check(&early, early.key.public(), audience, NOW),
        Err(Refusal::Early)
    );
    // Issued before this helper started: refused, so a replay across a restart is refused without a file.
    let before = delegate_at(&signer, audience, Proto::Ws, None, 300, NOW - 11).unwrap();
    assert_eq!(
        check(&before, before.key.public(), audience, NOW),
        Err(Refusal::Restarted)
    );
    // A lifetime over the cap, signed as such (minting refuses it; a hand-made record is refused at the helper).
    let mut long = minted(&signer, audience);
    long.signed.record.not_after = NOW + MAX_TTL_SECS + 1;
    long.signed = SignedDelegation::sign(&signer, long.signed.record.clone());
    assert_eq!(
        check(&long, long.key.public(), audience, NOW),
        Err(Refusal::Lifetime)
    );
    // A ws record that names a service is not a delegable target.
    let mut odd = delegate_at(&signer, audience, Proto::Ws, None, 300, NOW).unwrap();
    odd.signed.record.service = Some("echo".into());
    odd.signed = SignedDelegation::sign(&signer, odd.signed.record.clone());
    assert_eq!(
        check(&odd, odd.key.public(), audience, NOW),
        Err(Refusal::Grant)
    );
    // The signer row says no (not paired, not an agent-signer, or may_delegate does not cover it).
    let fine = minted(&signer, audience);
    assert_eq!(
        ledger.accept(&fine.signed, fine.key.public(), audience, NOW, |_| Err(
            Refusal::Signer
        )),
        Err(Refusal::Signer)
    );
    assert!(ledger.counts(NOW).is_empty());
    let words: Vec<&str> = Refusal::ALL.iter().map(|r| r.word()).collect();
    for (i, word) in words.iter().enumerate() {
        assert!(!words[..i].contains(word), "{word} twice");
        assert_eq!(Refusal::from_word(word).map(Refusal::word), Some(*word));
    }
}

#[test]
fn revoking_the_signer_or_one_nonce_voids_unspent_admissions() {
    let signer = SecretKey::generate();
    let other = SecretKey::generate();
    let audience = gateway();
    let ledger = ledger();
    let a = minted(&signer, audience);
    let b = minted(&signer, audience);
    let c = minted(&other, audience);
    for d in [&a, &b, &c] {
        ledger
            .accept(&d.signed, d.key.public(), audience, NOW, |_| Ok(()))
            .unwrap();
    }
    // Only the signer may revoke its own nonce.
    assert!(ledger
        .void_nonce(other.public(), &a.signed.record.nonce)
        .is_none());
    assert_eq!(
        ledger
            .void_nonce(signer.public(), &a.signed.record.nonce)
            .map(|h| h.len()),
        Some(0)
    );
    assert_eq!(ledger.counts(NOW)[&signer.public()], 1);
    assert!(ledger.void_signer(signer.public()).is_empty());
    assert!(!ledger.counts(NOW).contains_key(&signer.public()));
    assert_eq!(ledger.counts(NOW)[&other.public()], 1);
    // A voided nonce stays spent: the record cannot be presented again.
    assert_eq!(
        ledger.accept(&a.signed, a.key.public(), audience, NOW, |_| Ok(())),
        Err(Refusal::Replayed)
    );
    // An expired admission stops counting.
    let later = c.signed.record.not_after + SKEW_SECS + 1;
    assert!(ledger.counts(later).is_empty());
}

#[test]
fn one_signer_cannot_fill_the_pending_table_for_the_others() {
    // A paired signer's unspent ws delegations stop at its own cap, below the global one.
    let (a, b) = (SecretKey::generate(), SecretKey::generate());
    let audience = gateway();
    let ledger = ledger();
    let ws = |signer: &SecretKey| {
        delegate_at(signer, audience, Proto::Ws, None, DEFAULT_TTL_SECS, NOW).unwrap()
    };
    let mut admitted = 0;
    let refused = loop {
        let d = ws(&a);
        match ledger.accept(&d.signed, d.key.public(), audience, NOW, |_| Ok(())) {
            Ok(()) => admitted += 1,
            Err(refusal) => break refusal,
        }
        assert!(admitted <= 4096, "signer A reached the global cap");
    };
    assert_eq!(refused, Refusal::Limit);
    assert_eq!(admitted, PENDING_PER_SIGNER);
    // Signer B (any ALPN) is unaffected.
    let d = ws(&b);
    ledger
        .accept(&d.signed, d.key.public(), audience, NOW, |_| Ok(()))
        .unwrap();
    let d = minted(&b, audience);
    ledger
        .accept(&d.signed, d.key.public(), audience, NOW, |_| Ok(()))
        .unwrap();
    // Spending or expiry of A's entries frees room again.
    let later = NOW + DEFAULT_TTL_SECS + SKEW_SECS + 1;
    let d = delegate_at(&a, audience, Proto::Ws, None, DEFAULT_TTL_SECS, later).unwrap();
    ledger
        .accept(&d.signed, d.key.public(), audience, later, |_| Ok(()))
        .unwrap();
}
