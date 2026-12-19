//! Presence's unit proofs: the beat's wire and signature, the helper's checks, and the view's join with
//! the paired list. The first failing test: a beat signed by an unpaired key is kept, and a revoked device keeps
//! showing online.

use super::*;
use crate::pairing::now_secs;
use crate::pairing::tests::scratch;

const NOW: u64 = 1_800_000_000;

fn gateway() -> EndpointId {
    SecretKey::generate().public()
}

fn beat(label: &str, sent_at: u64) -> Beat {
    Beat {
        label: label.to_string(),
        role: Role::Client,
        route: Route::IrohRelay,
        rtt_ms: Some(41),
        sent_at,
    }
}

/// A store with `label` paired to a fresh key; returns the store and that key.
fn paired(name: &str, label: &str) -> (Store, SecretKey) {
    let store = Store::open(&scratch(name)).unwrap();
    let key = pair_into(&store, label);
    (store, key)
}

fn pair_into(store: &Store, label: &str) -> SecretKey {
    let key = SecretKey::generate();
    let token = store.mint(label, now_secs()).unwrap();
    assert_eq!(
        store.redeem(&token, key.public(), now_secs()).unwrap(),
        label
    );
    key
}

#[test]
fn a_beat_round_trips_and_its_signature_binds_the_topic() {
    let key = SecretKey::generate();
    let topic = topic_for(gateway());
    let wire = seal(&key, topic, &beat("laptop", NOW)).unwrap();
    assert!(wire.len() <= MAX_BEAT);
    assert_eq!(
        open(topic, &wire),
        Some((key.public(), beat("laptop", NOW)))
    );
    // Another home's topic, one flipped bit, a truncation or a trailing byte: refused.
    assert_eq!(open(topic_for(gateway()), &wire), None);
    for at in [0, 5, 40, 45, 46, wire.len() - 1] {
        let mut bad = wire.clone();
        bad[at] ^= 1;
        assert_eq!(open(topic, &bad), None, "bit flipped at {at}");
    }
    assert_eq!(open(topic, &wire[..wire.len() - 1]), None);
    let mut long = wire.clone();
    long.push(0);
    assert_eq!(open(topic, &long), None);
    // No RTT is carried as absent, and labels outside the fleet shape are never sealed or opened.
    let none = Beat {
        rtt_ms: None,
        route: Route::Unknown,
        ..beat("phone", NOW)
    };
    assert_eq!(
        open(topic, &seal(&key, topic, &none).unwrap()).unwrap().1,
        none
    );
    assert!(seal(&key, topic, &beat("", NOW)).is_none());
    assert!(open(topic, &seal(&key, topic, &beat("a/b", NOW)).unwrap()).is_none());
}

#[test]
fn the_topic_is_derived_from_the_gateway_alone() {
    let gw = gateway();
    assert_eq!(topic_for(gw), topic_for(gw));
    assert_ne!(topic_for(gw), topic_for(gateway()));
    assert_ne!(topic_for(gw).as_bytes(), gw.as_bytes());
}

#[test]
fn a_beat_from_an_unpaired_key_is_dropped() {
    let (store, _laptop) = paired("unpaired", "laptop");
    let presence = Presence::new(
        store.clone(),
        topic_for(gateway()),
        AttestPolicy::unpinned(),
    );
    let stranger = SecretKey::generate();
    // A stranger claiming a paired device's label is still a stranger.
    let wire = seal(&stranger, presence.topic(), &beat("laptop", NOW)).unwrap();
    assert_eq!(presence.accept(&wire, NOW), Err(Dropped::Unpaired));
    assert_eq!((presence.accepted(), presence.dropped()), (0, 1));
    let rows = view(&store, NOW).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].online && rows[0].seen_at.is_none(), "{rows:?}");
}

#[test]
fn a_paired_beat_is_kept_and_reads_online_with_its_route() {
    let (store, laptop) = paired("kept", "laptop");
    let presence = Presence::new(
        store.clone(),
        topic_for(gateway()),
        AttestPolicy::unpinned(),
    );
    let wire = seal(&laptop, presence.topic(), &beat("laptop", NOW)).unwrap();
    presence.accept(&wire, NOW).unwrap();
    let rows = view(&store, NOW + ONLINE_WITHIN_SECS).unwrap();
    assert_eq!(
        rows,
        vec![PresenceRow {
            label: "laptop".into(),
            role: Role::Client,
            online: true,
            seen_at: Some(NOW),
            route: Some("iroh-relay"),
            rtt_ms: Some(41),
        }]
    );
    // Past two intervals it reads offline, last seen kept.
    let later = view(&store, NOW + ONLINE_WITHIN_SECS + 1).unwrap();
    assert!(!later[0].online && later[0].seen_at == Some(NOW));
    // The file is the owner's alone and names no address.
    let text = std::fs::read_to_string(store.dir().join(PRESENCE_FILE)).unwrap();
    assert!(text.contains("laptop") && !text.contains("http"));
}

#[test]
fn label_role_clock_and_replay_are_checked() {
    let (store, laptop) = paired("checks", "laptop");
    let _phone = pair_into(&store, "phone");
    let presence = Presence::new(
        store.clone(),
        topic_for(gateway()),
        AttestPolicy::unpinned(),
    );
    let topic = presence.topic();
    // The laptop's key may not beat as the phone, nor as a brain.
    let as_phone = seal(&laptop, topic, &beat("phone", NOW)).unwrap();
    assert_eq!(presence.accept(&as_phone, NOW), Err(Dropped::Mismatch));
    let as_brain = seal(
        &laptop,
        topic,
        &Beat {
            role: Role::Brain,
            ..beat("laptop", NOW)
        },
    )
    .unwrap();
    assert_eq!(presence.accept(&as_brain, NOW), Err(Dropped::Mismatch));
    // A clock more than SKEW_SECS off either way.
    for sent in [NOW - SKEW_SECS - 1, NOW + SKEW_SECS + 1] {
        let wire = seal(&laptop, topic, &beat("laptop", sent)).unwrap();
        assert_eq!(presence.accept(&wire, NOW), Err(Dropped::Clock));
    }
    // Garbage.
    assert_eq!(presence.accept(b"hello", NOW), Err(Dropped::Malformed));
    // The newest beat wins; a replay or an older one is dropped.
    let first = seal(&laptop, topic, &beat("laptop", NOW)).unwrap();
    presence.accept(&first, NOW).unwrap();
    assert_eq!(presence.accept(&first, NOW + 1), Err(Dropped::Old));
    let older = seal(&laptop, topic, &beat("laptop", NOW - 1)).unwrap();
    assert_eq!(presence.accept(&older, NOW + 1), Err(Dropped::Old));
    let newer = seal(&laptop, topic, &beat("laptop", NOW + 15)).unwrap();
    presence.accept(&newer, NOW + 15).unwrap();
    assert_eq!(presence.accepted(), 2);
    // A helper restarted on the same folder remembers the newest, so the replay stays dropped.
    let again = Presence::new(store.clone(), topic, AttestPolicy::unpinned());
    assert_eq!(again.accept(&newer, NOW + 16), Err(Dropped::Old));
}

#[test]
fn a_revoked_device_stops_showing_online_at_once() {
    let (store, laptop) = paired("revoked", "laptop");
    let presence = Presence::new(
        store.clone(),
        topic_for(gateway()),
        AttestPolicy::unpinned(),
    );
    let wire = seal(&laptop, presence.topic(), &beat("laptop", NOW)).unwrap();
    presence.accept(&wire, NOW).unwrap();
    assert!(view(&store, NOW).unwrap()[0].online);
    // Another process revokes it: the view drops it with no word from the helper.
    let other = Store::open_dir(store.dir().to_path_buf()).unwrap();
    assert!(other.revoke("laptop").unwrap().is_some());
    assert!(view(&store, NOW).unwrap().is_empty());
    // Its next beat is a stranger's.
    let next = seal(&laptop, presence.topic(), &beat("laptop", NOW + 15)).unwrap();
    assert_eq!(presence.accept(&next, NOW + 15), Err(Dropped::Unpaired));
    // Paired again under the same label with a new key: the old key's beat never shows for the new row.
    let _new = pair_into(&store, "laptop");
    let rows = view(&store, NOW).unwrap();
    assert!(!rows[0].online && rows[0].seen_at.is_none(), "{rows:?}");
}

#[test]
fn an_unreadable_presence_file_reads_as_nobody_online() {
    let (store, laptop) = paired("corrupt", "laptop");
    let presence = Presence::new(
        store.clone(),
        topic_for(gateway()),
        AttestPolicy::unpinned(),
    );
    presence
        .accept(
            &seal(&laptop, presence.topic(), &beat("laptop", NOW)).unwrap(),
            NOW,
        )
        .unwrap();
    store
        .write_json(PRESENCE_FILE, &serde_json::json!({"version": 9}))
        .unwrap();
    assert!(!view(&store, NOW).unwrap()[0].online);
}

#[test]
fn route_words_are_closed() {
    let words: Vec<&str> = Route::ALL.iter().map(|r| r.word()).collect();
    assert_eq!(words, ["unknown", "iroh-direct", "iroh-relay"]);
    for route in Route::ALL {
        assert_eq!(serde_json::to_value(route).unwrap(), route.word());
    }
    let direct = PathReport {
        via: Some("direct"),
        rtt_ms: Some(3),
        punch_ms: None,
    };
    assert_eq!(Route::of(&direct), Route::IrohDirect);
    assert_eq!(Route::of(&PathReport::default()), Route::Unknown);
}
