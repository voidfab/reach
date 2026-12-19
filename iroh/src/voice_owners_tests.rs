//! The owner registry's rule, without a network.
use super::*;

fn key(n: u8) -> PeerId {
    PeerId::from_bytes([n; 32])
}

const ACCEPTED: &str =
    r#"{"type":"capabilities_accepted","owner":{"owner_id":"o-1","lease_generation":1}}"#;
const RESUME: &str =
    r#"{"type":"hello","owner":{"mode":"resume","owner_id":"o-1","resume_token":"t"}}"#;
const FRESH: &str = r#"{"type":"hello","owner":{"mode":"fresh"}}"#;
const OTHER: &str =
    r#"{"type":"hello","owner":{"mode":"resume","owner_id":"o-2","resume_token":"t"}}"#;

#[tokio::test]
async fn a_resume_of_a_held_owner_from_the_same_key_ends_the_older_session() {
    let owners = Owners::default();
    let mut old = owners.seat(key(1));
    old.on_gateway_text(ACCEPTED);
    assert_eq!(owners.len(), 1);
    let stop = old.stopped();
    let ended = tokio::spawn(async move {
        stop.notified().await;
        old.end();
    });
    let new = owners.seat(key(1));
    let started = std::time::Instant::now();
    assert!(new.supersede(RESUME).await, "the older session is ended");
    assert!(
        started.elapsed() < SUPERSEDE_WAIT,
        "it waited for the end, not the bound"
    );
    ended.await.unwrap();
    assert!(owners.is_empty(), "the ended session left the registry");
}

#[tokio::test]
async fn another_key_a_fresh_hello_or_another_owner_ends_nothing() {
    let owners = Owners::default();
    let mut old = owners.seat(key(1));
    old.on_gateway_text(ACCEPTED);
    assert!(
        !owners.seat(key(2)).supersede(RESUME).await,
        "another device"
    );
    assert!(!owners.seat(key(1)).supersede(FRESH).await, "a fresh owner");
    assert!(!owners.seat(key(1)).supersede(OTHER).await, "another owner");
    assert!(!old.supersede(RESUME).await, "a session never ends itself");
    assert_eq!(owners.len(), 1);
}

#[tokio::test]
async fn a_superseded_session_that_never_ends_costs_at_most_the_bound() {
    let owners = Owners::default();
    let mut old = owners.seat(key(1));
    old.on_gateway_text(ACCEPTED);
    let new = owners.seat(key(1));
    assert!(new.supersede(RESUME).await);
    drop(old);
    assert!(owners.is_empty());
}

#[test]
fn only_an_accepted_owner_is_held_and_a_newer_holder_is_not_dropped_by_an_older_end() {
    let owners = Owners::default();
    let mut old = owners.seat(key(1));
    old.on_gateway_text(r#"{"type":"audio_chunk","owner":{"owner_id":"o-1"}}"#);
    old.on_gateway_text(r#"{"type":"error","code":"capabilities_accepted"}"#);
    assert!(
        owners.is_empty(),
        "only capabilities_accepted names the owner"
    );
    old.on_gateway_text(ACCEPTED);
    let mut new = owners.seat(key(1));
    new.on_gateway_text(ACCEPTED);
    old.end();
    assert_eq!(owners.len(), 1, "the newer session still holds the owner");
    new.end();
    assert!(owners.is_empty());
}
